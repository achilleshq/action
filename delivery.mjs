// The decisions behind delivering a proven fix as a pull request.
//
// WHY THIS FILE IS SEPARATE FROM THE SCRIPT THAT PUSHES. Everything here is a
// pure function of values: whether to deliver, what to call the branch, and
// what to say when the answer is no. `deliver-pr.mjs` is the half that touches
// git, the network and a customer's repository, and it can only be exercised
// against a real repository. This half can be tested, and it is -- by
// `core/apps/cli/test/action-delivery.test.ts`, which imports this file out of
// the sibling checkout the way the other Action tests read `action.yml` and
// `run.mjs`. The gate that decides whether a stranger's repository gets a
// branch pushed to it is the last thing that should be reachable only through
// a live GitHub token.
//
// WHAT IS NOT DECIDED HERE, AND MUST NOT BE. Whether the run produced a change
// worth proposing. That is `carriesVerifiedChange` in the engine, computed on
// the executed record -- the terminal state, the patch row that survived, the
// verification verdict, and the regression test's FAIL-then-PASS pair -- and it
// arrives on the result file as `delivery.deliverable`. This file reads that
// boolean and never re-derives it, for the same reason `run.mjs` reads
// `establishedSomething` rather than keeping its own list of outcomes: two
// opinions about one run is how a surface comes to claim something the report
// denies. A pull request is a much louder claim than a comment, so the rule is
// stricter here, not looser.

import { createHash } from 'node:crypto';

/**
 * Whether this run may be delivered as a pull request, and why not when it may
 * not.
 *
 * Three ways to a `false`, and all three are said out loud rather than logged
 * as "skipped":
 *
 *   1. The customer did not ask for it. This is the default and it is not a
 *      failure -- it is the reason the published workflow can be pasted by
 *      someone who has not read it.
 *   2. The run produced nothing proven to deliver. The engine's own sentence is
 *      used verbatim; this file does not paraphrase a verdict it did not reach.
 *   3. The result file is not shaped like one this version can read. An absent
 *      or malformed `delivery` block reads as "no", never as "probably yes" --
 *      an older engine that predates the block must not have its silence taken
 *      for consent to push.
 *
 * @param {{ enabled: boolean, result: unknown }} input
 * @returns {{ deliver: boolean, reason: string }}
 */
export function decideDelivery({ enabled, result }) {
  if (!enabled) {
    return {
      deliver: false,
      reason:
        'open-pull-request is off, which is the default. Nothing was pushed and no pull request ' +
        'was opened; the report above is the whole of what this run delivered.',
    };
  }

  const delivery = isObject(result) && isObject(result.delivery) ? result.delivery : null;
  if (delivery === null) {
    return {
      deliver: false,
      reason:
        'this run recorded no delivery evidence at all, so there is nothing to check a pull ' +
        'request against. That is what an engine older than the delivery block looks like, and ' +
        'an unknown is read as a no rather than as a yes.',
    };
  }

  if (delivery.deliverable !== true) {
    const why = typeof delivery.reason === 'string' && delivery.reason !== ''
      ? delivery.reason
      : 'the run did not reach a verified change';
    return {
      deliver: false,
      reason:
        `no pull request was opened because ${why}. A pull request is a claim that something ` +
        'was proven, and this run did not prove it.',
    };
  }

  return {
    deliver: true,
    reason:
      'the run reached a verified change: a patch survived the run, a verification ran, and the ' +
      'regression test failed before it and passed after.',
  };
}

/**
 * The branch a proposal of `sweep` or `security` goes to: the one this run
 * scanned. `refusal` says why there is none, and is '' when there is one.
 *
 * A pull_request event checks out a merge commit GitHub made, a tag is not a
 * branch, a merge queue runs on a branch GitHub makes for one group and deletes, and
 * a checkout that is not at the run's own commit may hold commits the branch does
 * not have.
 *
 * @param {{ mode: string, headRef: string, refType: string, refName: string, runSha: string, checkedOut: string }} input
 * @returns {{ baseBranch: string, refusal: string }}
 */
export function proposalBase({ mode, headRef, refType, refName, runSha, checkedOut }) {
  const refusal = headRef
    ? `this run scanned the merge commit of a pull request, so a branch cut from it would carry that merge. Run ${mode} on push to the branch to have fixes proposed.`
    : refType !== 'branch' || !refName
      ? 'this run did not scan a branch, so there is no branch to propose against.'
      : refName.startsWith('gh-readonly-queue/')
        ? `this run scanned the temporary branch of a merge queue, and GitHub deletes it. Run ${mode} on push to the branch to have fixes proposed.`
        : runSha && checkedOut && runSha !== checkedOut
          ? 'the commit checked out is not the one this run was started for, so a branch cut from it could carry commits the ' +
            `branch does not have. Run ${mode} on a push to the branch, with no \`ref:\` on \`actions/checkout\` and no commit made before this step.`
          : '';
  return { baseBranch: refusal === '' ? refName : '', refusal };
}

/**
 * The branch a proposal is pushed to.
 *
 * DETERMINISTIC, and that is the whole of the idempotency argument. A workflow
 * triggered by `issues: labeled` fires again every time the label is removed and
 * re-applied, and a fresh branch per run would leave a repository carrying one
 * abandoned branch per re-label. The same issue produces the same name, so a
 * re-run meets its own previous branch and `deliver-pr.mjs` decides what to do
 * about it -- which is never to force-push over it.
 *
 * The issue number alone, not the investigation id: the id changes on every run
 * and would defeat the point. Nothing untrusted reaches this name -- an issue
 * NUMBER is an integer GitHub assigned, and it is coerced to one here rather
 * than trusted to be one.
 *
 * @param {number|string} issueNumber
 * @returns {string}
 */
export function branchNameFor(issueNumber) {
  const raw = String(issueNumber);
  // Strictly all digits, not `parseInt`'s prefix reading. `parseInt('1; rm -rf /')`
  // is 1, and a function that quietly accepts a string like that is a function
  // that has stopped checking its input -- even where the digits it salvages
  // would have produced a harmless name.
  const n = /^[0-9]+$/.test(raw) ? Number.parseInt(raw, 10) : Number.NaN;
  if (!Number.isInteger(n) || n <= 0) {
    throw new Error(
      `A pull request branch needs the issue number, and got '${String(issueNumber)}'. ` +
        'Nothing was pushed.',
    );
  }
  return `credda/fix-issue-${String(n)}`;
}

/**
 * The branch a sweep proposal is pushed to, named from a discovery candidate's
 * provenance rather than from an issue number.
 *
 * DETERMINISTIC AND DISTINCT PER CANDIDATE, and that is the whole of the
 * idempotency argument for sweep, the same reason `branchNameFor` above is
 * deterministic for the issue path. A candidate report is named
 * `NN-class-file-line.md`, where NN is its place in the run's list. The name is
 * made from the class, the file and the line, not from NN, so a candidate keeps
 * its branch when another one leaves the list, and `deliver-core.mjs` meets the
 * branch a previous run pushed. A short hash of the whole of that and of the
 * base branch keeps names apart that the length cut would join, and keeps one
 * finding proposed into two branches apart. `twin` tells apart two candidates of
 * one run that differ only in NN.
 *
 * The provenance is engine-generated text about the repository, not a reporter's
 * words, but it is still sanitised to a bounded `[a-z0-9-]` slug here rather than
 * trusted -- a branch ref that a repository path flowed into unfiltered is a
 * ref-injection waiting to happen. An empty slug throws, exactly as an unusable
 * issue number does above: a branch that cannot be named is a push that does not
 * happen.
 *
 * @param {string} provenance the candidate report's filename or stable id
 * @param {string} [baseBranch] the branch the proposal goes to
 * @param {number} [twin] 0 for the first candidate of a run with this name
 * @returns {string}
 */
export function branchNameForFinding(provenance, baseBranch = '', twin = 0) {
  const name = findingName(provenance);
  const slug = refSlug(name).slice(0, 69).replace(/-+$/g, '');
  if (slug === '') {
    throw new Error(
      `A sweep pull request branch needs a candidate provenance, and got '${String(provenance)}'. ` +
        'Nothing was pushed.',
    );
  }
  return `credda/sweep-${slug}-${shortHash([name, baseBranch, twin])}`;
}

/**
 * A candidate's provenance without its place in the list and without one
 * trailing extension (`.md`, `.json`), so two spellings of one candidate cannot
 * become two branches.
 */
export function findingName(provenance) {
  return String(provenance ?? '').replace(/\.[^./]*$/, '').replace(/^\d+-/, '');
}

/** Ten hex characters that stand for `parts`. */
export function shortHash(parts) {
  return createHash('sha256').update(JSON.stringify(parts)).digest('hex').slice(0, 10);
}

/** A bounded `[a-z0-9-]` slug, safe inside a branch ref. */
function refSlug(text) {
  return String(text)
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 80)
    .replace(/-+$/g, '');
}

/**
 * The branch a `security` fix is pushed to: one per proven class and language,
 * which is what the engine makes one fix attempt for. Deterministic, so a re-run
 * meets its own branch and the shared delivery says "already proposed" or
 * refuses, exactly as for sweep. The class is an engine token and is still
 * checked here rather than trusted.
 *
 * With `parts`, the name of a second proposal of that class and language: it
 * ends in a short hash of them, for the findings and the base branch that the
 * open proposal on the first name is not for.
 *
 * @param {string} cls the probe class, e.g. PROTOTYPE_POLLUTION
 * @param {string} language 'javascript' or 'python'
 * @param {unknown[]} [parts] what the second proposal is for
 * @returns {string}
 */
export function branchNameForSecurityFix(cls, language, parts) {
  if (!/^[A-Z][A-Z0-9_]{0,63}$/.test(String(cls))) {
    throw new Error(`A security fix branch needs a probe class, and got '${String(cls)}'. Nothing was pushed.`);
  }
  return `credda/security-fix-${refSlug(cls)}${language === 'python' ? '-python' : ''}${parts === undefined ? '' : `-${shortHash(parts)}`}`;
}

/**
 * The pull request title for a security fix. The class and CWE are engine
 * tokens, checked by shape; nothing from the repository is interpolated, and
 * there is no closing keyword, for the same reasons as `pullRequestTitle`.
 *
 * @param {string} cls
 * @param {string} cwe
 * @returns {string}
 */
export function pullRequestTitleForSecurityFix(cls, cwe) {
  const c = /^[A-Z][A-Z0-9_]{0,63}$/.test(String(cls)) ? String(cls) : 'a proven finding';
  const w = /^CWE-[0-9]{1,5}$/.test(String(cwe)) ? ` (${String(cwe)})` : '';
  return `Credda: a proven fix for ${c}${w}`;
}

/** Paths a proposal may never change: CI and workflow configuration. */
const CI_PATH = /^(?:\.github\/|\.gitlab-ci\.ya?ml$|\.gitlab\/|\.circleci\/|\.buildkite\/|\.travis\.ya?ml$|azure-pipelines\.ya?ml$|\.azure-pipelines\/|Jenkinsfile$|bitbucket-pipelines\.yml$|\.drone\.ya?ml$|\.woodpecker\/|\.woodpecker\.ya?ml$|appveyor\.ya?ml$|\.appveyor\.ya?ml$|\.pre-commit-config\.ya?ml$|\.husky\/)/i;
/** Files that choose where packages are downloaded from. Never changed by a proposal. */
const REGISTRY_CONFIG = /(?:^|\/)(?:\.npmrc|\.yarnrc|\.yarnrc\.yml|\.pypirc|pip\.conf|pip\.ini|\.pnpmfile\.cjs)$/i;
/** Files that tell git how to fetch or show the tree: a submodule URL, or attributes that hide a diff in review. */
const GIT_CONFIG = /(?:^|\/)\.git(?:modules|attributes)$|(?:^|\/)\.git(?:\/|$)/i;
/** Lockfiles. A proposal may change one only if it adds no URL to it. */
const LOCKFILE = /(?:^|\/)(?:package-lock\.json|npm-shrinkwrap\.json|pnpm-lock\.yaml|yarn\.lock|bun\.lockb?|poetry\.lock|Pipfile\.lock|uv\.lock|pdm\.lock|requirements[^/]*\.txt)$/;

const linkRefusal = (p) => `the patch makes or changes \`${p}\`, a symbolic link or a submodule, and a proposal may only change file contents.`;

/** Why a proposal may never change this path, or null when it may. */
function protectedPath(p) {
  if (GIT_CONFIG.test(p)) return `the patch changes \`${p}\`, and a proposal never changes git's own configuration files.`;
  if (CI_PATH.test(p)) return `the patch changes \`${p}\`, and a proposal never changes CI or workflow configuration.`;
  if (REGISTRY_CONFIG.test(p)) return `the patch changes \`${p}\`, and a proposal never changes where packages come from.`;
  return null;
}

/**
 * The same question once git has applied the patch, asked of what git staged:
 * a patch does not have to say that the file it changes is a symbolic link or a
 * submodule, and git reads some headers in more ways than `patchRefusal` does.
 *
 * @param {string} raw what `git diff-index --cached --raw -z --no-renames HEAD` printed
 * @returns {string|null}
 */
export function stagedRefusal(raw) {
  // ":<old mode> <new mode> <old id> <new id> <status>", then the path, each ended by a NUL.
  const fields = String(raw ?? '').split('\0');
  for (let i = 0; i + 1 < fields.length; i += 2) {
    const path = fields[i + 1];
    if (/^:(?:\d+ )?(?:120000|160000) /.test(fields[i])) return linkRefusal(path);
    const why = protectedPath(path);
    if (why !== null) return why;
  }
  return null;
}

/** A line of a lockfile with its escapes read: a JSON, YAML or TOML string can write a slash in several ways. */
const unescaped = (line) =>
  line.replace(/\\(?:\/|x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|U0000([0-9a-fA-F]{4}))/g, (_, x, u, long) => {
    const code = x ?? u ?? long;
    return code === undefined ? '/' : String.fromCharCode(parseInt(code, 16));
  });

/** A URL, or one that goes on in the next line of the same string. */
const URL_IN_LOCKFILE = /:\/\/|:\/?\\\s*$/;

/**
 * The lockfiles in the same listing. What git staged in them is put to
 * `patchRefusal` again, as the diff git itself writes.
 *
 * @param {string} raw what `git diff-index --cached --raw -z --no-renames HEAD` printed
 * @returns {string[]}
 */
export const stagedLockfiles = (raw) => String(raw ?? '').split('\0').filter((path, i) => i % 2 === 1 && LOCKFILE.test(path));

/**
 * Why a patch must not be committed, or null when it may be.
 *
 * Read from the diff text before git sees it. Every path a diff header names is
 * checked: nothing absolute, no `..`, `.` or empty segment, nothing under
 * `.github/` or any other CI configuration (in any case), no registry
 * configuration, no `.gitmodules` or `.gitattributes`, no name without the a/
 * and b/ prefixes git writes (git apply strips the first component of any
 * name, so `z/.github/x` is `.github/x` to it), no symbolic link or
 * submodule, and no lockfile line that adds a URL (a changed registry is how a
 * lockfile edit installs someone else's package). `git apply` already refuses a
 * path outside the checkout; this says so in a sentence before it is asked.
 * `stagedRefusal` asks again after git applied it.
 *
 * @param {string} diff a unified diff, as `git diff` writes it
 * @returns {string|null}
 */
export function patchRefusal(diff) {
  const text = String(diff ?? '');
  const paths = new Map();
  let current = null;
  let unprefixed = null;
  // Lines left in the current hunk, counted from its `@@` header the way git
  // apply counts them, so a header-shaped line inside a hunk is read as content
  // and a header after one is read as a header.
  let oldLeft = 0;
  let newLeft = 0;
  for (const line of text.split('\n')) {
    let named = null;
    if (oldLeft > 0 || newLeft > 0) {
      if (line.startsWith('\\')) continue;
      if (line.startsWith('-')) oldLeft -= 1;
      else if (line.startsWith('+')) newLeft -= 1;
      else {
        oldLeft -= 1;
        newLeft -= 1;
      }
      if (current !== null && LOCKFILE.test(current) && line.startsWith('+') && URL_IN_LOCKFILE.test(unescaped(line))) {
        return `the patch adds a URL to the lockfile \`${current}\`, and a proposal never changes where packages come from.`;
      }
      continue;
    }
    const hunk = /^@@ -\d+(?:,(\d+))? \+\d+(?:,(\d+))? @@/.exec(line);
    const header = /^diff --git a\/(.+) b\/(.+)$/.exec(line);
    if (line.startsWith('diff --git ') && header === null) {
      return 'the patch names a path git had to quote, and a proposal only changes plainly named files.';
    }
    if (hunk !== null) {
      oldLeft = hunk[1] === undefined ? 1 : Number(hunk[1]);
      newLeft = hunk[2] === undefined ? 1 : Number(hunk[2]);
    } else if (header !== null) {
      current = header[2];
      named = [header[1], header[2]];
    } else if (/^(?:---|\+\+\+|(?:rename|copy) (?:from|to)) .*(?:\r| \d{2,4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})/.test(line)) {
      // git ends a name at a carriage return, and at a date that follows a space. It writes neither itself.
      return 'the patch has a carriage return or a date after a file name, so git would read it under another name.';
    } else if (/^(?:---|\+\+\+) /.test(line)) {
      const p = line.slice(4).replace(/\t.*$/, '');
      if (p !== '/dev/null') {
        // git apply strips the first component of any name, so a name without
        // the a/ or b/ git writes is read here under the name git will use.
        if (!/^[ab]\//.test(p) && !p.startsWith('/')) unprefixed = unprefixed ?? p;
        named = [p.replace(/^[^/]*\//, (m) => (p.startsWith('/') ? m : ''))];
        if (line.startsWith('+++ ')) current = named[0];
      }
    } else if (/^(?:rename|copy) (?:from|to) /.test(line)) {
      named = [line.replace(/^(?:rename|copy) (?:from|to) /, '')];
    } else if (/^(?:new file mode|new mode|old mode|deleted file mode|index \S+) (?:120000|160000)$/.test(line)) {
      return linkRefusal(current ?? '?');
    }
    for (const p of named ?? []) paths.set(p, true);
  }
  if (paths.size === 0) return 'the patch names no file, so there is nothing to propose.';
  for (const p of paths.keys()) {
    if (p.startsWith('"')) return 'the patch names a path git had to quote, and a proposal only changes plainly named files.';
    if (p.startsWith('/') || /^[A-Za-z]:/.test(p) || p.split('/').includes('..') || p.includes('\\')) {
      return `the patch names \`${p}\`, which is outside the repository.`;
    }
    if (p.split('/').some((seg) => seg === '' || seg === '.')) {
      return 'the patch names a path with an empty or `.` segment, and a proposal only changes plainly named files.';
    }
    const why = protectedPath(p);
    if (why !== null) return why;
  }
  if (unprefixed !== null) {
    return 'the patch names a file without the a/ and b/ prefixes git writes, so git would read it under another name.';
  }
  return null;
}

/**
 * The pull request title for a sweep proposal.
 *
 * Generic on purpose, and NO CLOSING KEYWORD for the same reason as
 * `pullRequestTitle` below: a title is rendered in a dozen unaudited places, and
 * a discovery candidate's provenance carries a repository file path, which is
 * not interpolated into it. The branch name carries the identity; the linked
 * commit and the pull request body carry what the fix was.
 *
 * @returns {string}
 */
export function pullRequestTitleForFinding() {
  return 'Credda: a verified fix for a discovered issue';
}

/**
 * The pull request title.
 *
 * NO CLOSING KEYWORD, deliberately. `Fix #12` in a title or body closes the
 * issue the moment somebody merges, and Credda proposes -- deciding that the
 * report is answered is a maintainer's act, not a side effect of a title this
 * script wrote. The issue number is still named so the two are findable from
 * each other.
 *
 * The reporter's own words are not interpolated. They are untrusted text, this
 * title is rendered in a dozen places nobody audits, and the title is not where
 * a maintainer learns what the bug was -- the linked issue is.
 *
 * @param {number|string} issueNumber
 * @returns {string}
 */
export function pullRequestTitle(issueNumber) {
  const n = Number.parseInt(String(issueNumber), 10);
  return `Credda: a verified fix for issue #${String(n)}`;
}

/**
 * The sentence a customer gets when GitHub refuses the proposal, in place of
 * the API's own.
 *
 * Each of these is a setting somebody has to change, and the raw message says
 * so in the vocabulary of the API rather than of the settings page. A red job
 * is where most people will read about this for the first time, so it names
 * the switch.
 *
 * Returns null when the failure is not one of the known refusals, and the
 * caller then prints what git or gh actually said -- inventing a diagnosis for
 * an error nobody recognises is worse than quoting it.
 *
 * @param {string} text combined stdout and stderr of the failed command
 * @returns {string|null}
 */
export function explainForgeRefusal(text) {
  const said = String(text ?? '');

  if (/not permitted to create or approve pull requests/i.test(said)) {
    return (
      'GitHub refused to open the pull request because this organisation (or this repository) ' +
      'has "Allow GitHub Actions to create and approve pull requests" turned OFF. An admin turns ' +
      'it on under Settings -> Actions -> General -> Workflow permissions. Nothing else is ' +
      'wrong: the branch and the commit were pushed, and a person can open the pull request ' +
      'from that branch by hand in the meantime.'
    );
  }

  if (/refusing to allow (a )?(GitHub App|OAuth App|an? integration)/i.test(said)) {
    return (
      'GitHub refused the push because the token this job was given may not write to this ' +
      'repository. Opening a pull request needs `contents: write` and `pull-requests: write` in ' +
      'the calling workflow\'s `permissions:` block -- see README.md, "Opening a pull request". ' +
      'They are not in the default install on purpose.'
    );
  }

  if (/could not read Username|terminal prompts disabled|Authentication failed|Invalid username or password|no anonymous write access/i.test(said)) {
    return (
      'Git had no credential it could use for this repository, so nothing was pushed. This is not ' +
      'a missing permission and adding scopes will not fix it: Credda pushes with whatever ' +
      "credential `actions/checkout` left on `origin`, and has none of its own to fall back on. " +
      'The usual cause is that checkout step having been run with `persist-credentials: false`, ' +
      'which removes the token git would have used. Drop that setting on the checkout in this ' +
      'workflow, or configure a credential for `origin` yourself before Credda runs.'
    );
  }

  if (/403|Permission to .* denied|not authorized|Resource not accessible by integration/i.test(said)) {
    return (
      'GitHub returned a permission error. Opening a pull request needs BOTH `contents: write` ' +
      '(to push the branch) and `pull-requests: write` (to open the proposal) in the calling ' +
      "workflow's `permissions:` block, and the default install grants neither. Add them to the " +
      'workflow that runs Credda, not to anything of Credda\'s -- this job used your own ' +
      'GITHUB_TOKEN throughout.'
    );
  }

  if (/protected branch|required status check|branch protection/i.test(said)) {
    return (
      'A branch protection rule refused this push. Credda will not ask for a bypass and has no ' +
      'way to grant itself one; a maintainer decides whether the rule should exempt this branch ' +
      'prefix.'
    );
  }

  return null;
}

function isObject(value) {
  return typeof value === 'object' && value !== null;
}
