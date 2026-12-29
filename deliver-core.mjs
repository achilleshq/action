// The push-and-open-a-pull-request logic, as a pure-of-environment function two
// callers share.
//
// WHY THIS FILE EXISTS, AND WHY IT READS NO ENVIRONMENT. `deliver-pr.mjs` used
// to hold both the reading of the environment (which patch, which issue) AND the
// git/gh machinery that pushes a branch and opens a proposal. `sweep.mjs` needs
// the second half without the first: it delivers many candidates in one run, so
// there is no single `CREDDA_PATCH_PATH` to read, and it is reached from
// `run.mjs`'s own step rather than from the delivery step. `.github/check-manifest.rb`
// assertion 7 scans every module a step's script imports and requires each
// environment name read there to be set by that step's `env:` block -- so if the
// shared push logic read `process.env`, every name it read would have to be added
// to the `Run Achilles` step too, for the sweep path, where those names do not
// belong. The way to be immune rather than careful is for this file to read NO
// environment at all: everything it needs arrives as an argument, and the two
// callers each read their own configuration in their own place.
//
// EVERY GUARDRAIL THE ORIGINAL HAD IS HERE UNCHANGED. No force-push on any path.
// An existing branch with an open pull request means the proposal already exists
// and this says so and stops. An existing branch with no open pull request means
// a human has been in there, and this refuses and names the branch. A `gh pr list`
// that FAILED is never read as "no open proposal". Nothing a reporter typed
// reaches a shell: every command is an argv array with no shell, and the body is
// passed as `--body-file`. Credda proposes and never merges: there is no merge
// call here.
//
// WHAT CHANGED IS ONLY THE SHAPE OF THE ANSWER. The original `process.exit`ed and
// wrote the job summary itself. This RETURNS a decision -- `opened`,
// `already-proposed` or `refused`, with the human sentence and, for a refusal,
// whether it was one GitHub named (a permission or protection refusal, which
// tells a sweep to stop attempting the rest) or one specific to this candidate (a
// patch that does not apply, which does not). The caller decides what a refusal
// means for the job: `deliver-pr.mjs` reddens it, exactly as before, and
// `sweep.mjs` records it and carries on.

import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';

import { explainForgeRefusal, patchRefusal, stagedLockfiles, stagedRefusal } from './delivery.mjs';

/**
 * The author and committer of a proposed fix.
 *
 * The branch is pushed with the credential `actions/checkout` persisted on
 * `origin`, which is the job's own `GITHUB_TOKEN`. That token acts as
 * `github-actions[bot]`, so the commit names that account and its noreply
 * address. The action has no input that sets another identity.
 */
export const COMMIT_IDENTITY = Object.freeze({
  name: 'github-actions[bot]',
  email: '41898282+github-actions[bot]@users.noreply.github.com',
});

/** Runs a command with no shell, in the given checkout, and returns its status. */
function run(command, args, cwd) {
  const result = spawnSync(command, args, {
    cwd,
    encoding: 'utf8',
    // The runner's own environment, unmodified. `gh` reads its token from it,
    // and `git` reads the credential `actions/checkout` persisted on `origin`.
    // Passed as the whole object rather than by name so this module reads no
    // environment variable of its own -- see the file header.
    env: process.env,
    maxBuffer: 32 * 1024 * 1024,
  });
  const said = `${result.stdout ?? ''}${result.stderr ?? ''}`;
  return { status: result.status, out: String(result.stdout ?? '').trim(), said };
}

/**
 * A refusal decision, tagging whether GitHub named it (so a sweep can stop).
 * `detail` can hold what git or gh printed. `advice` is only words of this action,
 * for a caller whose text may not repeat what they printed.
 */
function refused(headline, detail, said, advice = '') {
  return {
    outcome: 'refused',
    message: headline,
    detail: detail ?? '',
    advice,
    // A forge refusal (a missing scope, a protected branch, no credential) is
    // the same answer for every candidate in a sweep, so the caller stops
    // attempting the rest. A patch that does not apply is specific to one
    // candidate, and the caller carries on to the next.
    forgeRefusal: said !== undefined && explainForgeRefusal(said) !== null,
    url: '',
  };
}

/**
 * Pushes a verified patch to a deterministic branch and opens a pull request for
 * it, on the customer's own runner with the customer's own credentials.
 *
 * Reads no environment. Returns a decision and never exits the process.
 *
 * @param {{
 *   workspace: string,
 *   repository: string,
 *   branch: string,
 *   patchPath: string,
 *   bodyPath: string,
 *   commitSubject: string,
 *   commitBody: string,
 *   prTitle: string,
 *   baseBranch?: string,
 * }} input
 * @returns {{ outcome: 'opened'|'already-proposed'|'refused', message: string, detail: string, advice?: string, url: string, forgeRefusal: boolean }}
 */
export function deliverPullRequest({
  workspace,
  repository,
  branch,
  patchPath,
  bodyPath,
  commitSubject,
  commitBody,
  prTitle,
  baseBranch = '',
}) {
  if (!existsSync(patchPath)) {
    return refused(
      'The verified patch is not on disk, so nothing was pushed.',
      `Expected it at ${patchPath}. The step that runs Credda writes it and fails loudly when it ` +
        'cannot, so reaching here means the action manifest is wired wrong rather than that a run ' +
        'failed quietly.',
    );
  }

  const diff = readFileSync(patchPath, 'utf8');
  if (diff.trim() === '') {
    return refused(
      'The verified patch is empty, so there is nothing to propose.',
      'An empty document and an empty change are different facts, and opening a pull request ' +
        'containing no change would be a claim with nothing behind it.',
    );
  }

  // Before git sees it. A proposal never touches CI, registry configuration or
  // anything outside the repository, whichever mode produced the patch.
  const unsafe = patchRefusal(diff);
  if (unsafe !== null) {
    return refused(
      'The patch was not committed because it changes something a proposal never changes.',
      `Credda refused it before running git: ${unsafe} Nothing was pushed.`,
    );
  }

  const head = run('git', ['rev-parse', 'HEAD'], workspace);
  if (head.status !== 0) {
    return refused(
      'The workspace is not a git checkout, so no branch could be cut.',
      'This action expects `actions/checkout` to have run before it. ' + head.said,
    );
  }

  // Does the branch already exist on the remote? Asked before anything is
  // created, and answered without writing.
  const remote = run('git', ['ls-remote', '--heads', 'origin', `refs/heads/${branch}`], workspace);
  if (remote.status !== 0) {
    const named = explainForgeRefusal(remote.said);
    return refused(
      named ?? 'Could not read the remote, so nothing was pushed.',
      named === null ? remote.said : '',
      remote.said,
    );
  }

  if (remote.out !== '') {
    // An existing branch is never overwritten. `--head` also lists a fork's pull request from a branch of the same name,
    // which anyone can open: that one is not Credda's and must not be named as its proposal.
    const open = run(
      'gh',
      [
        'pr', 'list',
        '--repo', repository,
        '--head', branch,
        '--state', 'open',
        '--json', 'url,isCrossRepository',
        '--jq', 'map(select(.isCrossRepository | not)) | .[0].url // ""',
      ],
      workspace,
    );

    // A query that FAILED is not an answer of "none".
    if (open.status !== 0) {
      const named = explainForgeRefusal(open.said);
      const advice =
        named ??
        'The branch exists and may or may not have an open proposal on it, and Credda will not ' +
          'force-push over a branch whose state it cannot read. Check that the workflow grants ' +
          '`pull-requests: read` and that the run is authenticated, then re-run. No branch needs ' +
          'deleting on the strength of this message.';
      return refused(
        `Credda could not ask GitHub whether a pull request is already open for \`${branch}\`, so nothing was pushed.`,
        named ?? `${advice} GitHub said: ${open.said.trim()}`,
        open.said,
        advice,
      );
    }

    if (open.out !== '') {
      return {
        outcome: 'already-proposed',
        message:
          `Credda already proposed this fix: ${open.out}. The branch \`${branch}\` is the one that ` +
          'pull request is built from, and this re-run pushed nothing over it.',
        detail: '',
        url: open.out,
        forgeRefusal: false,
      };
    }

    const advice =
      'Credda will not force-push over a branch: a closed proposal, a maintainer\'s own commit and ' +
      'an abandoned experiment all look like this, and overwriting any of them is the one thing ' +
      'here that cannot be undone. Delete or rename the branch to have the next run propose again.';
    return refused(
      `The branch \`${branch}\` already exists and has no open pull request, so nothing was pushed.`,
      advice,
      undefined,
      advice,
    );
  }

  // The identity on the commit: the bot that owns the token the push uses, not
  // the person who triggered the run. See COMMIT_IDENTITY.
  run('git', ['config', 'user.name', COMMIT_IDENTITY.name], workspace);
  run('git', ['config', 'user.email', COMMIT_IDENTITY.email], workspace);

  const created = run('git', ['checkout', '-b', branch], workspace);
  if (created.status !== 0) {
    return refused(`Could not create the branch \`${branch}\`, so nothing was pushed.`, created.said, created.said);
  }

  // --index so the commit carries exactly what was verified.
  const applied = run('git', ['apply', '--index', '--whitespace=nowarn', patchPath], workspace);
  if (applied.status !== 0) {
    return refused(
      'The verified patch does not apply to this checkout, so nothing was committed.',
      'This is a finding about the run rather than a permission problem: the tree the patch was ' +
        'proven against and the tree in this job are not the same. The patch is in the report ' +
        'comment and on the job summary, unchanged.\n\n' +
        applied.said,
    );
  }

  // What git staged is what the commit will hold, whatever the text of the patch looked like.
  const staged = run('git', ['diff-index', '--cached', '--raw', '-z', '--no-renames', '--ignore-submodules=none', 'HEAD'], workspace);
  let changed = staged.status === 0 ? stagedRefusal(staged.out) : 'git could not list what the patch changes.';
  const lockfiles = changed === null ? stagedLockfiles(staged.out) : [];
  if (lockfiles.length > 0) {
    // Written by git from what it staged, as text, with plain names whatever the repository's configuration says.
    const diff = run(
      'git',
      [
        '-c', 'core.quotePath=false',
        'diff-index', '--cached', '-p', '--text', '--no-renames', '--no-color', '--no-ext-diff', '--no-textconv',
        '--src-prefix=a/', '--dst-prefix=b/', 'HEAD', '--', ...lockfiles.map((path) => `:(top,literal)${path}`),
      ],
      workspace,
    );
    changed = diff.status === 0 ? patchRefusal(diff.out) : 'git could not show what the patch changes in a lockfile.';
  }
  if (changed !== null) {
    return refused(
      'The patch was not committed because it changes something a proposal never changes.',
      `Credda refused it after git applied it: ${changed} Nothing was committed or pushed.`,
    );
  }

  const committed = run('git', ['commit', '-m', commitSubject, '-m', commitBody], workspace);
  if (committed.status !== 0) {
    return refused('Nothing was committed.', committed.said, committed.said);
  }

  const pushed = run('git', ['push', 'origin', `HEAD:refs/heads/${branch}`], workspace);
  if (pushed.status !== 0) {
    const named = explainForgeRefusal(pushed.said);
    return refused(
      named ?? `Could not push \`${branch}\`, so no pull request was opened.`,
      named === null ? pushed.said : '',
      pushed.said,
    );
  }

  // The base branch: the caller's when it names one (security mode proposes
  // against the branch it scanned), otherwise asked for rather than assumed; a
  // failure to read it is not fatal -- the default is then gh's own.
  const base = baseBranch
    ? { status: 0, out: baseBranch }
    : run(
        'gh',
        ['repo', 'view', repository, '--json', 'defaultBranchRef', '--jq', '.defaultBranchRef.name // ""'],
        workspace,
      );

  const args = [
    'pr', 'create',
    '--repo', repository,
    '--head', branch,
    '--title', prTitle,
    '--body-file', bodyPath,
  ];
  if (base.status === 0 && base.out !== '') args.push('--base', base.out);

  const opened = run('gh', args, workspace);
  if (opened.status !== 0) {
    const named = explainForgeRefusal(opened.said);
    return refused(
      named ?? `The branch \`${branch}\` was pushed, but the pull request could not be opened.`,
      named === null ? opened.said : '',
      opened.said,
    );
  }

  const url = opened.out.split('\n').filter((line) => line.startsWith('http')).at(-1) ?? '';
  return {
    outcome: 'opened',
    message:
      `Credda opened a pull request from \`${branch}\`${url === '' ? '' : `: ${url}`}. It carries the ` +
      'patch and the regression test that failed before it and passes after. Credda proposes; ' +
      'nothing here merges anything.',
    detail: '',
    url,
    forgeRefusal: false,
  };
}

/**
 * The caller's checkout, while proposals are cut from `baseSha`.
 *
 * `reset` checks `baseSha` out before a proposal, so a branch never carries the
 * one before it, and `release` puts HEAD back on the branch it was on. Checking
 * out would drop an uncommitted change to a tracked file, which an earlier step
 * of the job may have made for a later one. With such a change `refusal` says so,
 * and the caller proposes nothing.
 *
 * @param {string} workspace
 * @param {string} baseSha
 * @returns {{ refusal: string, reset: () => boolean, release: () => void }}
 */
export function holdCheckout(workspace, baseSha) {
  const changed = run('git', ['status', '--porcelain', '--untracked-files=no', '--ignore-submodules=all'], workspace);
  const branch = run('git', ['symbolic-ref', '--quiet', '--short', 'HEAD'], workspace);
  const checkout = (ref) => run('git', ['checkout', '--force', ref], workspace).status === 0;
  return {
    refusal:
      changed.status !== 0
        ? 'git could not say whether the workspace has uncommitted changes, so no branch was cut.'
        : changed.out !== ''
          ? 'The workspace has uncommitted changes to tracked files, and cutting a branch would discard them. ' +
            'Run this action before the step that makes them, or restore them first.'
          : '',
    reset: () => checkout(baseSha),
    release: () => void checkout(branch.status === 0 && branch.out !== '' ? branch.out : baseSha),
  };
}
