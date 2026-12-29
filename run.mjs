// The Credda action's runner: event in, report out, nothing else.
//
// WHAT CHANGED FROM THE IN-MONOREPO VERSION, AND WHAT DID NOT. This file is a
// port of core's `action/run.mjs`. Every rule it enforces is unchanged -- the
// untrusted-text handling, the one-predicate comment gate, the two exit codes
// triage is allowed to return, the fail-open metering. Three things moved:
//
//   1. The engine CLI is a PREBUILT BUNDLE, spawned as plain `node reef.mjs`
//      -- the bundle file still ships under its pre-rename name, and
//      `engine.lock.json` hashes it under that name. It used
//      to be `node --import tsx apps/cli/src/main.ts` against a checked-out
//      monorepo, which is why installing the action needed the monorepo to be
//      public. No package manager, no loader, no lockfile.
//   2. The metering client is a second prebuilt bundle beside it
//      (bundle/metering.mjs), imported by path exactly as the TypeScript
//      source used to be. It exports the same three names this file calls.
//   3. `CREDDA_ACTION_ROOT` is now `${{ github.action_path }}` itself, not
//      its parent. No path this file computes leaves the action's own
//      directory.
//
// AND ONE THING CHANGED AGAIN AFTER THAT. The bundle is no longer committed in
// the action repository. Committing it meant publishing the engine -- 27,957
// unminified lines with the agent prompts as plain string literals -- which is
// the thing `Credda-io/core` going private was for. So the action repository
// now holds a launcher and no engine: `launcher/fetch-engine.mjs` runs first,
// proves which repository is asking with a GitHub OIDC token, downloads the
// engine, VERIFIES IT AGAINST A DIGEST COMMITTED IN THIS REPOSITORY, and
// unpacks it under `CREDDA_ENGINE_ROOT`. This file reads that directory and
// is otherwise unchanged.
//
// The cost is stated where a customer will meet it rather than only here: the
// workflow needs `id-token: write` on top of `contents: read` and
// `issues: write`, and a Credda outage now stops a job that nothing could
// stop before. README.md has both under their own headings.
//
// SECURITY SHAPE, AND WHY THIS FILE EXISTS INSTEAD OF SHELL STEPS. An issue
// body is text a stranger typed. Interpolating it into a workflow `run:` block
// -- `echo "${{ github.event.issue.body }}"` -- executes whatever shell syntax
// the stranger put there, with the job's token in the environment. That is the
// canonical GitHub Actions injection, and the way to be immune rather than
// careful is to never let the body near a shell at all: this script reads it
// out of the event JSON with Node, writes it to a file, and hands the CLI the
// FILE NAME. The comment step posts with --body-file for the same reason, and
// because shells truncate multi-line arguments. Every mode below that reads an
// issue follows that shape; none has an exception.
//
// FIVE MODES, ONE RUNNER, AND WHY THEY ARE NOT FIVE SCRIPTS. `investigate` is
// the labelled path: a maintainer asks for a reproduction and gets a report.
// `triage` is the opened path: no sandbox, no install of the repository under
// test, no model call, no network -- it reads the report and either says what
// Credda could not use in it or says nothing at all. investigate and triage
// share the issue parsing, the untrusted-text handling, the comment gate and
// the posting shape, and every one of those is a thing that must not come to
// have two answers. discover, security and sweep (sweep.mjs) run on a push with
// no issue event. Each mode is one function.
//
// WHAT A FAILED INVESTIGATION MEANS HERE. `credda investigate` exits non-zero
// for outcomes that are not successes, and those runs still produce the
// product: a report that says what was established and what was not. So the
// gate is not the exit code, it is whether a result was recorded at all --
// result.json present means report, absent means Credda itself broke and the
// job should fail without posting anything.
//
// REPORTING IS NOT COMMENTING, AND THIS IS WHERE THEY SEPARATE. Every run that
// records a result produces a report, and this script always writes that report
// to the job summary, where the person who installed Credda will look. Only a
// run that established something about the repository earns a comment on the
// issue. An INCONCLUSIVE run produces a truthful document whose every section
// says nothing was established -- that document is about Credda, and posting
// it into someone's issue tracker is how the label gets removed and never put
// back. The decision itself is not made here: `establishedSomething` comes off
// the CLI's own result, so this file cannot hold a different opinion about what
// a success is than the report and the check run do.
//
// THE SAME RULE, IN TRIAGE'S SPELLING. `credda triage` exits 6 when it produced a
// comment and 0 when it correctly had nothing to say, and about half of real
// inbound is the second one. Silence is not a failure and must never fail a
// job. Anything else out of that command is Credda broken, and then nothing
// is posted.
//
// METERING IS ADVISORY AND CANNOT BREAK THE JOB. investigate, triage and
// security report one receipt per run; discover and sweep report none. Reported
// through the metering client, which is documented to fail open inside a
// bounded race and never to throw. The receipt goes to the endpoint the action
// defaults to; a caller who sets `metering-url` to the empty string gets no
// request of any kind. That is the ONLY switch, and it is an input rather than
// an environment variable on purpose -- see `meter()` below. What one receipt
// contains is written out in the `metering-url` input description in action.yml
// and in README.md, in the fields it actually sends.
//
// This file adds two guards of its own on top of the client's: an endpoint
// that is empty after trimming means no call is attempted at all, and the
// whole of `meter()` is inside a `try` whose `catch` returns null. A telemetry
// call that reddens a customer's build is the catastrophe that client was
// written against, and this is the caller refusing to be the hole in it.

import { spawnSync } from 'node:child_process';
import { appendFileSync, copyFileSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

import { decideDelivery, proposalBase } from './delivery.mjs';
import { decideDetails, hiddenCounts, parseExploitDetails, publicReport } from './exploit-details.mjs';
import { DEFAULT_LABELS, deprecationWarning, matchLabel, parseLabels } from './labels.mjs';
import {
  ARTIFACT_WARNING,
  byteSize,
  claimsSection,
  alsoThroughText,
  classToken,
  codeSpan,
  detailsHidden,
  exploitLanguage,
  extraProbeEnv,
  exercisedSentence,
  extraProbesLines,
  fenceFor,
  findingIntro,
  findingPackage,
  fitBody,
  fitMarkdown,
  hiddenFindings,
  LINE_BREAK,
  lostCount,
  lostPackages,
  lostText,
  missedText,
  nextSteps,
  nothingProvenText,
  interferedAlertNote,
  onlyInterfered,
  markdownText,
  oneLine,
  packageWords,
  parseExtraProbes,
  plain,
  ranText,
  reachRecord,
  reachSection,
  reachWarning,
  securityClaims,
  securityCounts,
  siteText,
  summaryLead,
  testedNothing,
  unprovenSection,
  unreadSource,
  updatesCodeScanning,
  workspaceReach,
} from './findings.mjs';
import { prCommentPlan, syncSecurityComment } from './pr-comment.mjs';
import { deliverSecurityFixes, deliveryRecord, fixesSummary } from './security-fix.mjs';
import { sweep } from './sweep.mjs';

function env(name, fallback = null) {
  const value = process.env[name];
  if (value !== undefined && value !== '') return value;
  if (fallback !== null) return fallback;
  console.error(`${name} is not set. This script only runs inside a GitHub Actions job.`);
  process.exit(1);
}

function output(name, value) {
  // GITHUB_OUTPUT is the supported channel; values here are ids and paths this
  // script produced itself, never reporter text.
  appendFileSync(env('GITHUB_OUTPUT'), `${name}=${value}\n`, 'utf8');
}

/** An input as it is named in a warning: one line, quoted, short. */
const asTyped = (value) => (String(value).trim() === '' ? 'blank' : JSON.stringify(oneLine(String(value).trim()).slice(0, 40)));

/**
 * An on/off input. Only `true` is on, as it always was: a workflow that says `True` was green with the feature off,
 * and turning it on now could push a branch it may not push, or call a paid model. Anything else that does not say
 * off (`True`, `yes`, `1`) stays off and is named, so a feature somebody asked for is never off in silence.
 */
function onOff(value, input) {
  const said = String(value).trim();
  if (said !== 'true' && !/^(?:false|no|off|0)$/i.test(said)) {
    console.log(`::warning::The \`${input}\` input is ${asTyped(value)}, so it is off. To turn it on, write 'true' in lower case.`);
  }
  return said === 'true';
}

/**
 * The `comment` input. Any value but `false` used to post, so `yes`, `on` and `1` still do, with a warning. A value
 * that says neither posts nothing: a comment nobody wanted cannot be taken back.
 */
function commentInput(value) {
  const said = String(value).trim().toLowerCase();
  if (said === 'true' || said === 'always' || said === 'false') return said;
  const yes = said === 'yes' || said === 'on' || said === '1';
  console.log(`::warning::The \`comment\` input is ${asTyped(value)}, which is not true, always or false, so ${yes ? 'it is read as true' : 'nothing is posted. The job summary has the full text'}.`);
  return yes ? 'true' : 'false';
}

/** The inputs each tracker needs. Its step in action.yml runs only when every one is set. */
const TRACKERS = {
  Linear: ['linear-api-key', 'linear-team-id'],
  Jira: ['jira-base-url', 'jira-email', 'jira-api-token', 'jira-project-key'],
};

/** One line per tracker with some of its inputs set and some empty, which files nothing. `set` is the names that are set. */
function halfSetTrackers(set) {
  const names = set.split(/\s+/);
  return Object.entries(TRACKERS).flatMap(([tracker, needs]) => {
    const missing = needs.filter((n) => !names.includes(n));
    if (missing.length === 0 || missing.length === needs.length) return [];
    return [`Achilles files nothing in ${tracker}: ${missing.map((n) => `\`${n}\``).join(', ')} ${missing.length === 1 ? 'is' : 'are'} empty. If a secret fills it, check the secret's name, and that this job may read it.`];
  });
}

const startedAt = Date.now();

const actionRoot = resolve(env('CREDDA_ACTION_ROOT'));
const workspace = resolve(env('GITHUB_WORKSPACE'));
/**
 * The label(s) that trigger a run. A COMMA-SEPARATED LIST. The default is
 * `credda`.
 *
 * WHY THE OLD NAME STILL WORKS. This action shipped as CodeReef with a default
 * label of `codereef`, and a repository using the default has that label on its
 * issues. Dropping it outright would leave those repositories silently inert:
 * the action starts and skips every issue because the label no longer matches,
 * and nothing errors. So `matchLabel` in labels.mjs still accepts `codereef`
 * wherever `credda` is accepted, and the run prints a deprecation warning
 * naming the rename. A later release drops the alias (CHANGELOG.md).
 *
 * The FIRST entry is the primary: it is the one the decline reply invites a
 * maintainer to add. '*' still means "any label" and is checked before the list.
 */
const expectedLabels = parseLabels(env('CREDDA_LABEL', DEFAULT_LABELS));
const anyLabel = expectedLabels.includes('*');
/** The name a message should NAME, when it names one. */
const primaryLabel = expectedLabels[0] ?? 'credda';
const sandbox = env('CREDDA_SANDBOX', 'docker');
const mode = env('CREDDA_MODE', 'investigate');
/*
 * The file cap for discovery, passed straight through to the CLI.
 *
 * A cap exists at all because the walk is over a customer's whole checkout and
 * a monorepo can be very large; the CLI has its own default and this only
 * overrides it when the caller asks.
 */
const maxDiscoverFiles = env('CREDDA_MAX_FILES', '4000');

/*
 * The most candidates a `sweep` run will ever reproduce and propose, and thus a
 * HARD CEILING on how many pull requests one sweep can open.
 *
 * Small by default and NEVER unbounded: discovery on a large tree can raise many
 * candidates, and a mode whose first run opens twenty pull requests gets
 * uninstalled the same afternoon. A value that is not a positive integer falls
 * back to the default rather than being trusted -- the whole point of the cap is
 * defeated by reading it loosely. Sweep slices to this number whatever discovery
 * found.
 */
const maxCandidates = (() => {
  const raw = env('CREDDA_MAX_CANDIDATES', '3');
  const n = /^[0-9]+$/.test(raw) ? Number.parseInt(raw, 10) : Number.NaN;
  if (Number.isInteger(n) && n > 0) return n;
  if (mode === 'sweep') console.log(`::warning::The \`max-candidates\` input is ${asTyped(raw)}, which is not a whole number above 0, so 3 is used.`);
  return 3;
})();

// The engine. A single prebuilt ESM file with its own createRequire shim, with
// the sandbox Dockerfile and the database migrations beside it -- the CLI finds
// both by probing its own directory, so this path is the only one that matters.
//
// IT IS NO LONGER IN THIS REPOSITORY. `launcher/fetch-engine.mjs` runs in the
// step before this one: it proves to Credda's service which repository is
// asking, downloads the engine, verifies it against the SHA-256 digest pinned
// in this repository's own `engine.lock.json`, and unpacks it. This variable is
// where it put it. Nothing here re-decides whether those bytes are acceptable
// -- that decision was made once, in one file, and duplicating it would create
// a second answer that could disagree.
//
// The layout under CREDDA_ENGINE_ROOT is the one this action used to ship
// in-repo (`package.json` at the root, engine under `bundle/`), so every path
// below is unchanged from the version that had the bundle committed.
const engineRoot = resolve(env('CREDDA_ENGINE_ROOT', actionRoot));
const creddaBundle = join(engineRoot, 'bundle', 'reef.mjs');
const meteringBundle = join(engineRoot, 'bundle', 'metering.mjs');

if (!existsSync(creddaBundle)) {
  console.error(
    `The Achilles engine is not at ${creddaBundle}. The step that downloads and verifies it should ` +
      'have run before this one and should have failed loudly if it could not -- so reaching here ' +
      'means the action manifest is broken, not that a download failed silently. Nothing was run.',
  );
  process.exit(1);
}

/*
 * THE EVENT, AND WHY IT IS NO LONGER MANDATORY.
 *
 * `investigate` and `triage` both start from an issue, so this used to be read
 * unconditionally at load: no GITHUB_EVENT_PATH meant no job. `discover`,
 * `security` and `sweep` start from the repository and run on push, where the
 * payload has no issue in it and may not be present at all -- so demanding one
 * here refused those modes before their first line ran.
 *
 * The demand moves to investigate and triage, the two modes that actually have
 * the requirement. It is
 * still a hard failure for them: an investigate job with no event is broken,
 * and guessing would be worse than stopping.
 */
const event = (() => {
  const path = process.env['GITHUB_EVENT_PATH'];
  if (path === undefined || path === '') return {};
  try {
    return JSON.parse(readFileSync(path, 'utf8'));
  } catch {
    return {};
  }
})();
const issue = event.issue;

function requireIssueEvent() {
  if (process.env['GITHUB_EVENT_PATH'] === undefined || process.env['GITHUB_EVENT_PATH'] === '') {
    console.error(
      `CREDDA_MODE is '${mode}', which runs on an issue, and GITHUB_EVENT_PATH is not set. ` +
        'This script only runs inside a GitHub Actions job.',
    );
    process.exit(1);
  }
}

const work = join(env('RUNNER_TEMP'), 'credda');
const home = join(work, 'home');

function credda(args, stdio, extraEnv = {}) {
  // Plain `node`, no loader. `cwd` is the verified engine's own directory so
  // that a relative path the CLI resolves resolves under the engine and never
  // under the repository being investigated; every path this script passes is
  // absolute anyway.
  return spawnSync(process.execPath, [creddaBundle, ...args], {
    cwd: engineRoot,
    stdio,
    env: {
      ...process.env,
      CREDDA_HOME: home,
      // A key set to undefined is left out of the child's environment.
      ...extraEnv,
    },
    maxBuffer: 64 * 1024 * 1024,
  });
}

/**
 * Ends the job red, and says so on the first line of the annotation list and on
 * the job summary.
 *
 * The three places this is called used to `console.error` and `process.exit(1)`.
 * The job did go red, so none of them was a silent failure -- but a bare
 * `console.error` is a log line and nothing else: it produces no annotation, so
 * the failure had no entry in the list a person reads before opening the log,
 * and it wrote nothing to the summary panel, where `skip()` above and
 * `deliver-pr.mjs` and the launcher all write theirs. Every other refusal in
 * this action already had this shape; these were the exception, and README.md's
 * "How it fails" opens by asserting that every failure names its own cause on
 * the first line of the annotation.
 *
 * The first line goes to `::error::` because that is all an annotation takes.
 */
function die(message) {
  console.log(`::error::${oneLine(message)}`);
  console.error(message);
  writeSummary(`### Achilles did not finish\n\n${message}\n`);
  process.exit(1);
}

/** Why the engine left no exit code: it never ran, or something stopped it. */
function noExit(ran) {
  if (ran.error === undefined && ran.signal) {
    return `The Achilles engine was stopped by ${ran.signal} before it finished, so nothing is reported. This is not a result about your code. ` +
      'A runner does that when it is out of memory or the job is cancelled.';
  }
  return `Achilles could not be started: ${ran.error?.message ?? 'unknown error'}`;
}

/** Prints what the engine wrote to stderr. It can quote the repository, so it cannot issue workflow commands. */
function showStderr(ran) {
  const said = String(ran.stderr ?? '').slice(0, 4000).trimEnd();
  if (said === '') return;
  const guard = `credda-${Math.random().toString(36).slice(2)}${Date.now().toString(36)}`;
  console.log(`::stop-commands::${guard}`);
  console.log(said);
  console.log(`::${guard}::`);
}

/**
 * Ends the job without running anything, and says so where a person will look.
 *
 * The reason used to go to `console.log` only. Every other route through this
 * file writes to the job summary -- a run that established nothing, a decline
 * reply that was produced and withheld, a triage that correctly had nothing to
 * ask for -- and these four were the exception: a green job whose summary panel
 * was empty, which is indistinguishable from Credda having done nothing at all.
 * A maintainer who labelled an issue and got a green tick with no summary has
 * no way to tell a deliberate skip from a broken install.
 *
 * The reasons themselves are already written for a reader, so they are used as
 * they are rather than restated. The leading sentence names what did not
 * happen, because the reason is a subordinate clause and a summary that opens
 * mid-explanation reads as a fragment.
 */
function skip(reason) {
  console.log(`Skipping: ${reason}`);
  writeSummary(`Achilles did not run on this event: ${reason}\n`);
  output('skipped', 'true');
  process.exit(0);
}

/**
 * The issue title and body, in one file, as the CLI wants them.
 *
 * Title first, because the CLI derives issueTitle from the description's first
 * line; then the body verbatim. An empty body is legal on GitHub and legal
 * here: the title alone is still a report to fail honestly against.
 */
function writeIssueFile() {
  mkdirSync(work, { recursive: true });
  const issueFile = join(work, 'issue.md');
  writeFileSync(issueFile, `${issue.title ?? 'Untitled issue'}\n\n${issue.body ?? ''}`, 'utf8');
  return issueFile;
}

/** The label names already on this issue, whichever shape the payload used. */
function labelsOnIssue() {
  if (!Array.isArray(issue?.labels)) return [];
  return issue.labels
    .map((label) => (typeof label === 'string' ? label : label?.name))
    .filter((name) => typeof name === 'string' && name !== '');
}

/**
 * The link back to this run, appended to everything this script posts.
 *
 * A comment nobody can trace to a job is a comment nobody can check, and both
 * modes publish under Credda's name on somebody else's thread.
 */
function runUrl() {
  return `${env('GITHUB_SERVER_URL', 'https://github.com')}/${env('GITHUB_REPOSITORY')}/actions/runs/${env('GITHUB_RUN_ID', '0')}`;
}

/** GitHub refuses a step's whole summary when it is over 1 MiB, so the rest is cut here, and the cut is said. */
const SUMMARY_LIMIT = 1_000_000;
let summaryUsed = 0;

function writeSummary(whole) {
  // GITHUB_STEP_SUMMARY is optional in the environment only because this script
  // is runnable outside a job for local checks, so a missing one is skipped
  // rather than fatal.
  const summaryFile = process.env['GITHUB_STEP_SUMMARY'];
  if (summaryFile === undefined || summaryFile === '' || summaryUsed >= SUMMARY_LIMIT) return;
  const text = fitMarkdown(whole, SUMMARY_LIMIT - summaryUsed, '**The rest of this summary was cut.** GitHub shows at most 1 MiB for one step.', byteSize);
  summaryUsed = text === whole ? summaryUsed + byteSize(text) : SUMMARY_LIMIT;
  appendFileSync(summaryFile, text, 'utf8');
}

/* --------------------------------- metering -------------------------------- */

/**
 * The version string that goes on a receipt.
 *
 * Read out of this action's own manifest rather than from `GITHUB_ACTION_REF`,
 * and that is not a stylistic choice. `GITHUB_ACTION_REF` is whatever the
 * caller pinned, and a caller who pins by commit SHA -- the thing every
 * hardening guide tells them to do -- would put a 40-character SHA in this
 * field. `buildRunReport` THROWS on a value shaped like a SHA, because the
 * endpoint's privacy statement says categorically that it cannot store one, and
 * that throw would land inside a customer's job. The manifest version is the
 * honest answer to "which Credda produced this run" and cannot be a SHA.
 */
function creddaVersion() {
  try {
    const parsed = JSON.parse(readFileSync(join(actionRoot, 'package.json'), 'utf8'));
    return typeof parsed.version === 'string' && parsed.version !== '' ? `v${parsed.version}` : 'unknown';
  } catch {
    return 'unknown';
  }
}

/**
 * Reports one run, and returns the entitlement decision or null.
 *
 * Null means no decision was reached, for any reason: no endpoint, a broken
 * import, a throw, a timeout, an unreachable host. Every caller treats null as
 * "carry on", which is the same policy `declineRepliesAllowed` applies to an
 * `'unknown'` entitlement, and for the same commercial reason -- an outage that
 * gives away a few decline replies costs almost nothing, and an outage that
 * silently disables a feature somebody pays for costs a customer.
 *
 * ON BY DEFAULT, AND AN EMPTY ENDPOINT STILL MEANS NO CALL. `action.yml`
 * defaults `metering-url` to `https://backend.credda.io/v1/runs`, the same
 * endpoint the client carries as `DEFAULT_ENDPOINT`, so a run receipt and the
 * licence check both happen without the customer having to assemble them --
 * which is what the paid plans are actually sold against, and a gate somebody
 * has to switch on for themselves is not a gate.
 *
 * That makes this an outbound call on every job, so it is written down rather
 * than inferred: the body is the nine fields `buildRunReport` produces, the
 * three identifiers in it are HMAC'd HERE on the customer's own runner, and the
 * licence key is the only unhashed identifier and travels only on a private
 * repository. The full list, and the list of what no field can carry, is in the
 * `metering-url` description in action.yml and in README.md.
 *
 * The endpoint is still passed EXPLICITLY rather than left to the client's own
 * default, because that keeps one switch: whatever `metering-url` resolves to
 * is what is dialled, and setting it to the empty string disables the call
 * outright here, before the client is even imported.
 *
 * THERE IS NO ENVIRONMENT-VARIABLE OPT-OUT, and this is the second time that
 * has had to be written down. README.md and the `metering-url` description both
 * used to offer `CREDDA_TELEMETRY=off` in the job environment; no file in this
 * repository ever read that name, so it was an opt-out that metered you. It is
 * not simply added here because `.github/check-manifest.rb` assertion 7 requires
 * every name a step reads to be set by that step's own `env:` block, and its
 * rationale rejects "the caller's job environment supplies it" by name -- an
 * `env:` key is what makes this action independent of what a caller happens to
 * have exported. Honouring a job-environment variable therefore needs either a
 * new input (which `metering-url: ''` already is) or an exemption in that gate.
 * Neither was worth a second switch, so the promise was removed instead of the
 * gate being weakened. If a `telemetry` input is ever wanted, it goes in
 * `action.yml`, into that step's `env:`, and is read HERE, above the import.
 *
 * The `try` around everything is the second guard. `reportRun` is built never
 * to throw, but this function also imports a module, reads an environment and
 * hashes two strings, and none of those promises anything. What must be true is
 * that no line in this file can end a customer's job, and the only way to have
 * that structurally is for the whole body to be inside a `catch` that returns.
 */
async function meter(outcome) {
  try {
    const endpoint = (process.env['CREDDA_METERING_URL'] ?? '').trim();
    if (endpoint === '') {
      console.log(
        'metering-url is empty, so no receipt was reported and no request of any kind was made.',
      );
      return null;
    }

    /*
     * https, for the same reason `engine-url` requires it.
     *
     * The report carries `licenseKey` -- action.yml calls it "a bearer
     * credential for entitlement", sent "IN THE CLEAR over TLS" -- alongside
     * HMACs of the org, the repository and the actor. That TLS promise was made
     * in the documentation and enforced nowhere: `metering-url` was passed
     * through to `reportRun` exactly as given, so a mirror, a corporate proxy
     * or a typo beginning `http://` POSTed the credential in plaintext.
     *
     * `engineUrlRefusal` in launcher/fetch-engine.mjs already makes this exact
     * argument for the sibling endpoint -- "over http the assertion is readable
     * by anything on the path", and a later integrity check "cannot un-send a
     * credential that left before it ran". One endpoint had the check and the
     * one carrying the longer-lived secret did not.
     *
     * Skipped rather than thrown, because metering fails open by design and a
     * receipt is not worth failing somebody's build over. Skipping sends
     * nothing, which is the safe half of fail-open; sending it anyway is not.
     * An operator who wants no metering at all sets `metering-url` to empty,
     * which is the branch directly above.
     */
    let parsed;
    try {
      parsed = new URL(endpoint);
    } catch {
      console.log(`metering-url is not a valid URL (${endpoint}), so no receipt was reported.`);
      return null;
    }
    if (parsed.protocol !== 'https:') {
      console.log(
        `metering-url must use https, but it is ${parsed.protocol} (${endpoint}). ` +
          'The receipt carries a licence key, which is a bearer credential, and Credda will not ' +
          'send it over a plaintext connection. No request was made and this run is unaffected.',
      );
      return null;
    }

    const client = await import(pathToFileURL(meteringBundle).href);

    const report = await client.buildRunReport({
      org: env('GITHUB_REPOSITORY_OWNER', 'unknown'),
      repo: env('GITHUB_REPOSITORY', 'unknown/unknown'),
      // GITHUB_ACTOR is the login that caused this workflow to run, which for
      // the issue-labelled trigger is whoever applied the label. It is hashed
      // inside buildRunReport and never sent in clear, and it is what a seat is
      // counted from -- a seat is a person who used Credda this month, not a
      // member of the organisation, because most members never label anything
      // and billing for them prices the product on a number nobody controls.
      actor: env('GITHUB_ACTOR', 'unknown'),
      outcome,
      durationMs: Date.now() - startedAt,
      actionVersion: creddaVersion(),
      isPrivate: event.repository?.private === true,
      licenseKey: process.env['CREDDA_LICENSE'] ?? '',
    });

    const decision = await client.reportRun(report, { endpoint });
    console.log(
      `Metering: entitlement ${decision.entitlement}, recorded ${decision.recorded ? 'yes' : 'no'}.`,
    );
    return decision;
  } catch (error) {
    // Swallowed on purpose and logged once. There is nothing a customer can do
    // about our receipt endpoint and nothing about their job that depends on it.
    console.log(`Metering was skipped: ${error instanceof Error ? error.message : String(error)}`);
    return null;
  }
}

/**
 * Whether a decline reply may be posted, given what metering said.
 *
 * On a private repository the engine endpoint already refused to serve the
 * engine without a licence. Within run.mjs, this is the only licence check:
 * decline replies are free on public repositories and need a licence on
 * private ones. It fails open in every direction -- no
 * decision, an unreachable endpoint, a malformed answer and an opt-out all end
 * up here as `true`.
 */
async function declineRepliesAllowed(decision) {
  if (decision === null) return true;
  try {
    const client = await import(pathToFileURL(meteringBundle).href);
    return client.declineRepliesAllowed(decision);
  } catch {
    return true;
  }
}

/* ------------------------------- investigate ------------------------------- */

/** Events that carry code and no issue: a workflow on one of these was meant to test the code. */
const CODE_EVENTS = new Set(['push', 'pull_request', 'pull_request_target', 'merge_group', 'schedule', 'workflow_dispatch']);

async function investigate() {
  // `mode` defaults to investigate, so a push workflow that leaves it out would end here green, having tested
  // nothing. The job stays green, as it always did, and now says so where it is seen.
  const eventName = process.env['GITHUB_EVENT_NAME'] ?? '';
  if (issue === undefined && CODE_EVENTS.has(eventName)) {
    console.log(`::warning title=Achilles tested nothing::This job ran in investigate mode, which waits for a labelled issue. To test your code, add \`mode: security\` under \`with:\`. It is green, and it is not a pass.`);
    writeSummary([
      '## Achilles tested nothing',
      '',
      `**This green job is not a pass.** It ran on \`${eventName}\` in \`investigate\` mode, which waits for a labelled issue and reads no code. That is the mode you get when the workflow sets none.`,
      '',
      'To test your code, add this line:',
      '',
      '```yaml',
      '      - uses: achilleshq/action@v1',
      '        with:',
      '          mode: security   # add this line',
      '```',
      '',
      'If you meant to reproduce labelled issues, run this workflow on `issues` events, with `types: [labeled]`.',
      '',
    ].join('\n'));
    console.log(`Skipping: event is ${eventName}, not an issue event.`);
    output('skipped', 'true');
    process.exit(0);
  }
  // Defence in depth: the workflow's `if:` should already gate on the label, but
  // an action that trusts its caller's gating runs on every labeled event the
  // day someone copies the workflow without the `if:`.
  const labelName = event.label?.name;
  const labelMatch = matchLabel(expectedLabels, labelName);
  if (issue === undefined || !labelMatch.match) {
    skip(
      `event is ${issue === undefined ? 'not an issue event' : `labeled '${labelName ?? ''}'`}, ` +
        `and this action runs on ${expectedLabels.length > 1 ? `these labels: ${expectedLabels.map((n) => `'${n}'`).join(', ')}` : `the '${primaryLabel}' label`}.` +
        (issue === undefined ? " To test this repository's code on a push or a pull request, set `mode: security`." : ''),
    );
  }

  if (labelMatch.deprecated) console.log(deprecationWarning(labelName));

  const issueFile = writeIssueFile();
  const resultFile = join(work, 'result.json');
  // An earlier step of this job may have left one. Read after an engine that wrote nothing, it would be posted as this run's.
  rmSync(resultFile, { force: true });

  console.log(`Investigating issue #${issue.number} against ${workspace} (sandbox: ${sandbox})`);

  /*
   * The investigation's log lines can quote reporter text, and the Actions
   * runner parses `::` workflow commands out of anything a step prints. The
   * surviving commands are the cosmetic ones (error/notice/add-mask), so the
   * blast radius is faked annotations rather than code execution, but the guard
   * GitHub built for exactly this costs two lines: commands are suspended around
   * the untrusted stream, keyed on a token the reporter cannot know.
   */
  const guard = `credda-${Math.random().toString(36).slice(2)}${Date.now().toString(36)}`;
  console.log(`::stop-commands::${guard}`);
  const run = credda(
    ['investigate', workspace, `@${issueFile}`, '--sandbox', sandbox, '--out', resultFile],
    'inherit',
  );
  console.log(`::${guard}::`);

  let result;
  try {
    result = JSON.parse(readFileSync(resultFile, 'utf8'));
  } catch {
    die(
      `Credda did not record a result (investigate exited ${run.status ?? 'null'}). ` +
        'This is a Credda failure, not a finding about the repository, and nothing will be posted.',
    );
  }

  console.log(`Investigation ${result.investigationId} reached ${result.outcome}`);

  /*
   * Older CLIs did not carry this field. `=== true` rather than a truthiness test
   * so an absent field reads as "did not establish anything" -- the quiet side is
   * the safe default, because the failure mode being avoided is posting, not
   * staying silent.
   */
  const established = result.establishedSomething === true;

  /*
   * Whether a comment will actually be posted, decided here rather than half here
   * and half in the step below.
   *
   * The gate used to live in two places that shared no input: this file knew
   * whether the run established anything, and the workflow step knew what the
   * `comment` input said. So the summary line asserted a comment had been posted
   * whenever the run established something -- untrue with `comment: false` -- and
   * asserted none had been, on `comment: always`, while one was being posted a
   * step later. Both halves are now one boolean, and the step below reads it
   * rather than re-deciding.
   */
  const commentMode = commentInput(env('CREDDA_COMMENT', 'true'));
  const willComment = commentMode !== 'false' && (commentMode === 'always' || established);

  const report = credda(['report', result.investigationId, '--markdown'], ['ignore', 'pipe', 'inherit']);
  if (report.status !== 0 || report.stdout === null || report.stdout.length === 0) {
    die(
      `Credda reached ${result.outcome} and then could not render the report for it ` +
        `(credda report exited ${report.status ?? 'null'} with no document). This is a Credda ` +
        'failure, not a finding about the repository, and nothing will be posted.',
    );
  }

  // Only once there is a report: a run that ended in our own failure above is not counted.
  // On a private repository the engine endpoint already refused to serve the
  // engine without a licence, so the receipt is reported and the entitlement is
  // deliberately not consulted here.
  await meter(result.outcome);

  const reportFile = join(work, 'report.md');
  const reportText = `${String(report.stdout).trimEnd()}\n\n[Action run](${runUrl()})\n`;
  writeFileSync(reportFile, reportText, 'utf8');
  // What the comment and the pull request carry. GitHub refuses a longer body outright, and the report would reach nobody.
  const bodyFile = join(work, 'body.md');
  writeFileSync(bodyFile, fitBody(reportText, runUrl()), 'utf8');

  /*
   * The job summary always gets the report, whatever the outcome.
   *
   * Nothing is suppressed by the comment gate below -- an operator debugging a
   * quiet run needs the same document a loud one produces, and needs it without
   * downloading an artifact or re-running anything.
   */
  const verdict = willComment
    ? 'The next step posts this report as a comment on the issue. If that fails, the job is red and says so.'
    : established
      ? `Reached ${result.outcome}, but commenting is disabled for this run, so nothing was posted. The report follows in full.`
      : `Reached ${result.outcome}, which established nothing about the repository, so no comment was posted. The report follows in full.`;
  writeSummary(`${verdict}

${readFileSync(reportFile, 'utf8')}
`);

  /*
   * ---------------------------- the delivery gate ---------------------------
   *
   * Whether this run's patch is pushed to a branch and offered as a pull
   * request. OFF unless the calling workflow asked for it, and off whatever the
   * workflow asked unless the run PROVED a change.
   *
   * The proof is not judged here. `result.delivery.deliverable` is computed by
   * the engine on the executed record -- the terminal state, the patch row that
   * survived, the verification verdict, and the regression test's FAIL-then-PASS
   * pair -- by the same predicate the GitHub App's delivery uses. This script
   * reads it, exactly as it reads `establishedSomething` rather than keeping a
   * list of outcomes. A pull request is the loudest claim this product makes,
   * and it must not be reachable from an opinion formed in the launcher.
   *
   * `decideDelivery` lives in `delivery.mjs` because it is a pure function of
   * two values and therefore the one part of this that a test can hold.
   */
  const openPullRequest = onOff(env('CREDDA_OPEN_PULL_REQUEST', 'false'), 'open-pull-request');
  const decision = decideDelivery({ enabled: openPullRequest, result });

  let patchFile = '';
  let deliveryNote = decision.reason;

  if (decision.deliver) {
    // Emitted by the engine, byte-exact, straight to a file. Not routed through
    // a shell and not reassembled from the result file: whitespace is the whole
    // of a diff.
    const patch = credda(['report', result.investigationId, '--patch'], ['ignore', 'pipe', 'inherit']);
    if (patch.status !== 0 || patch.stdout === null || String(patch.stdout).trim() === '') {
      // The engine said this run carries a verified change and then could not
      // produce it. That is an inconsistency in Credda, so nothing is pushed and
      // the refusal says whose fault it is.
      //
      // ANNOTATED RATHER THAN ONLY NOTED, AND DELIBERATELY NOT FATAL. The
      // customer asked for a pull request, the run proved a fix, and Credda
      // broke -- which `deliver-pr.mjs` treats as a red job in as many words
      // ("a green job would be this action denying something it failed to
      // do"). This one cannot exit: the posting step runs after this script,
      // so failing here would take the report comment down with it, and
      // action.yml puts the comment first precisely so a delivery problem
      // cannot cost the customer the report. So the job stays green and the
      // failure is raised to the annotation list instead of living only in a
      // summary paragraph a green job invites nobody to read.
      console.log(
        '::error::Credda recorded a verified change for this run and then could not emit the diff ' +
          'for it. Nothing was pushed. This is a Credda failure, not a finding about the repository.',
      );
      deliveryNote =
        'Credda recorded a verified change for this run and then could not emit the diff for it ' +
        `(credda report --patch exited ${String(patch.status ?? 'null')}). Nothing was pushed. ` +
        'This is a Credda failure, not a finding about the repository.';
      decision.deliver = false;
    } else {
      patchFile = join(work, 'verified.patch');
      writeFileSync(patchFile, String(patch.stdout), 'utf8');
    }
  }

  writeSummary(`\n${deliveryNote}\n`);

  // Written on every path that ran, not only on the path that did not. An
  // output that appears only when it is 'true' is one a caller has to test for
  // emptiness, and emptiness is what a broken step also produces.
  output('skipped', 'false');
  output('issue-number', String(issue.number));
  output('investigation-id', result.investigationId);
  output('outcome', result.outcome);
  output('established', established ? 'true' : 'false');
  output('should-post', willComment ? 'true' : 'false');
  output('report-path', reportFile);
  output('deliver', decision.deliver ? 'true' : 'false');
  output('patch-path', patchFile);
  // The two names are not a duplicate. `report-path` is part of this action's
  // published interface and means the report; `body-path` is what the single
  // posting step reads, and both modes write it, so there is one posting step
  // rather than one per mode with a predicate each.
  output('body-path', bodyFile);
}

/* ---------------------------------- triage --------------------------------- */

/**
 * The opened path: read the report, post what Credda could not use, or post
 * nothing.
 *
 * ## Two gates, both of which exist so a reporter never gets two bots
 *
 * `opened` only. An `edited` or `reopened` event would re-run this on a body
 * that has already been triaged, and the decline-reply renderer is a pure
 * function that remembers nothing, so the same comment would be posted again.
 * The workflow's own trigger should already say `types: [opened]`; this is the
 * same defence in depth the label check above is.
 *
 * Not when the issue already carries the investigate label. An issue opened
 * with the label on it is about to get a full sandboxed reproduction, and a
 * decline reply arriving first -- followed twenty minutes later by a report
 * that reproduces the bug -- reads as two unrelated bots disagreeing on one
 * thread. Where both would fire, the investigation wins: it is the one that
 * actually ran something.
 *
 * The other order, opened first and labelled later, cannot be gated away
 * because the reply is already posted by then. That one is handled in the copy
 * instead: the reply states that nothing was run and names the label that runs
 * it, so the report that arrives later is the follow-up the reply promised
 * rather than a contradiction of it.
 */
async function triage() {
  if (issue === undefined) skip('this is not an issue event, and triage runs on an opened issue.');
  if (event.action !== undefined && event.action !== 'opened') {
    skip(
      `the issue was '${event.action}', not 'opened'. Triage runs once, when an issue is filed; ` +
        'nothing here remembers what it has already said, so a second run would post the same comment twice.',
    );
  }

  const labels = labelsOnIssue();
  const alreadyLabelled = labels.some((name) => matchLabel(expectedLabels, name).match);
  if (alreadyLabelled) {
    skip(
      `this issue was opened already carrying ${anyLabel ? 'a label' : `one of the labels this action runs on (${expectedLabels.map((n) => `'${n}'`).join(', ')})`}, ` +
        'so a full investigation is about to run on it and a triage note would be the second bot on the thread.',
    );
  }

  const issueFile = writeIssueFile();

  /*
   * The checkout is passed whether or not one was made, and that is safe by
   * construction rather than by luck: `credda triage --repo` looks for a
   * package.json and, finding none, falls back to the reading that assumes
   * nothing is known about the repository. The failure being avoided is the
   * opposite one -- an empty GITHUB_WORKSPACE answering "no" to every "does this
   * file exist", which manufactures specific, quotable, entirely wrong refusals
   * about files that are sitting in the repository.
   */
  console.log(
    `Triaging issue #${issue.number} against ${workspace} ` +
      `(${existsSync(join(workspace, 'package.json')) ? 'checked out' : 'no manifest found; treating the repository as unknown'})`,
  );

  const guard = `credda-${Math.random().toString(36).slice(2)}${Date.now().toString(36)}`;
  console.log(`::stop-commands::${guard}`);
  // `--report-gaps`: without it a report with no code and no command gets no comment, and the reporter is never asked.
  const run = credda(['triage', issueFile, '--repo', workspace, '--report-gaps'], ['ignore', 'pipe', 'inherit']);
  console.log(`::${guard}::`);

  /*
   * 6 is a comment, 0 is correct silence, anything else is Credda broken.
   *
   * The two success codes are read explicitly rather than as "zero or not",
   * because this command's whole contract is that its two successes are
   * different answers and neither of them is a failure.
   */
  const status = run.status;
  if (status !== 0 && status !== 6) {
    die(
      `credda triage exited ${status ?? 'null'}, which is neither a comment (6) nor silence (0). ` +
        'This is a Credda failure, not a finding about the report, and nothing will be posted.',
    );
  }

  const comment = status === 6 ? String(run.stdout ?? '').trimEnd() : '';
  const spoke = comment !== '';

  const decision = await meter(spoke ? 'TRIAGE_COMMENT' : 'TRIAGE_SILENT');
  const entitled = await declineRepliesAllowed(decision);

  /*
   * One predicate, computed once here, exactly as the investigate path does.
   * `always` is accepted and means `true`: there is no "post regardless" for a
   * comment that does not exist, and inventing one would be inventing the
   * generic disclaimer this whole product refuses to post.
   */
  const commentMode = commentInput(env('CREDDA_COMMENT', 'true'));
  const willComment = commentMode !== 'false' && spoke && entitled;

  let commentFile = '';
  const reply = spoke ? `${comment}\n\n${footer()}\n` : '';
  if (spoke) {
    commentFile = join(work, 'decline-reply.md');
    writeFileSync(commentFile, fitBody(reply, runUrl()), 'utf8');
  }

  const verdict = willComment
    ? 'The next step posts this decline reply as a comment on the issue. If that fails, the job is red and says so.'
    : spoke
      ? `A decline reply was produced but not posted (${entitled ? `comment is '${commentMode}'` : 'this private repository has no licence'}). It follows in full.`
      : 'Credda had nothing specific to ask for in this report, so nothing was posted. That is the correct outcome for about half of all issues.';
  writeSummary(`${verdict}

${reply}
`);

  output('skipped', 'false');
  output('issue-number', String(issue.number));
  // Triage runs nothing and produces no patch, so it can never deliver one. The
  // output is written rather than left unset so the delivery step reads one
  // answer whichever mode ran, exactly as the posting step does.
  output('deliver', 'false');
  output('patch-path', '');
  output('triage-outcome', spoke ? 'COMMENT' : 'SILENT');
  output('should-post', willComment ? 'true' : 'false');
  output('comment-path', commentFile);
  output('body-path', commentFile);
}

/**
 * The two sentences appended to a decline reply, which the renderer does not
 * write and must not.
 *
 * The decline-reply renderer is a pure function pinned by golden files, and it
 * has no idea it is running inside an Action, which label triggers the
 * investigation, or that there is a job to link to. Those are facts about this
 * deployment, so they are added by this deployment.
 *
 * The label sentence is the whole answer to "what happens when an issue is
 * opened and then labelled". Without it, a decline reply followed by a full
 * report reads as two bots that have never met; with it, the report is the
 * thing the reply said could be asked for.
 */
function footer() {
  const invite = anyLabel
    ? 'A maintainer can label this issue to have Credda check it out, run what it can in a sandbox, and report what it did and did not establish.'
    : `A maintainer can add the \`${primaryLabel}\` label to have Credda check this repository out, run what it can in a sandbox, and report what it did and did not establish.`;
  return `---\n\nNothing was run to produce this note; it comes from reading the report alone. ${invite}\n\n[Action run](${runUrl()})`;
}

/* -------------------------------- discover -------------------------------- */

/**
 * Reports what nobody filed.
 *
 * `investigate` and `triage` both start from an issue somebody filed. This one
 * starts from the repository, as security and sweep do: it reads a checkout and
 * reports the defects nobody reported. Until this existed the only way to reach
 * the finders was to run the CLI by hand on a laptop.
 *
 * ## WHY IT IS AS CHEAP AS TRIAGE, NOT AS EXPENSIVE AS INVESTIGATE
 *
 * `credda discover` reads source and executes nothing -- not the repository's
 * code, not the programs it emits. So this mode starts no container, installs
 * nothing from the repository, makes no model call and needs no API key. It
 * wants a checkout and a Node process, which is the same shape as triage.
 *
 * The engine's own header explains why it executes nothing (a ReDoS candidate's
 * whole defect is that matching it hangs a CPU). This mode does not change that
 * decision and must not: a job that started running candidate programs against
 * a customer's dependencies would be a different product with a different
 * consent question.
 *
 * ## WHY IT POSTS NOTHING
 *
 * The findings go to the job summary and nowhere else. No issue is opened, no
 * comment is written, no pull request is raised. A first run on a repository
 * with a large dependency tree can raise a lot of candidates, and a tool whose
 * first act is to open twenty issues gets uninstalled the same afternoon.
 *
 * The summary is also the honest surface for what discovery produces: a STATED
 * finding is settled by reading, and every other row is a candidate whose
 * program has not been run. Those are different claims and a list of issues
 * would flatten them into one.
 */
async function discover() {
  const checkout = env('GITHUB_WORKSPACE');

  // --json so this reads events rather than scraping the rendered listing.
  // Failure to parse a line is not failure to run: the CLI is free to add event
  // types, and an unknown one must not take the job red.
  const ran = credda(['discover', checkout, '--json', '--max-files', maxDiscoverFiles], 'pipe');

  if (ran.error !== undefined || ran.status === null) die(noExit(ran));

  const events = [];
  for (const line of String(ran.stdout ?? '').split('\n')) {
    const trimmed = line.trim();
    if (!trimmed.startsWith('{')) continue;
    try {
      events.push(JSON.parse(trimmed));
    } catch {
      /* not an event this version writes */
    }
  }

  const candidates = events.filter((one) => one.type === 'discovery.candidate');
  const finished = events.find((one) => one.type === 'discovery.finished');

  if (finished === undefined) {
    // No finishing event means the run did not complete, and reporting "0
    // candidates" for a run that never finished is the worst thing this could
    // print: it reads exactly like a clean repository.
    showStderr(ran);
    die(`Achilles discovery did not finish (exit ${ran.status}), so nothing is reported. This is not a result about your code. The engine's own message is above this line in the log.`);
  }

  const stated = candidates.filter((one) => one.standing === 'STATED');
  const proposed = candidates.filter((one) => one.standing !== 'STATED');

  const unread = unreadSource(finished, readdirSync(checkout));
  writeSummary(discoverSummary(stated, proposed, finished, unread));
  if (unread.nothing) {
    console.log('::warning::The workspace is empty, so Achilles checked nothing. This job is green, and it is not a pass. Check that actions/checkout ran before this action.');
  }

  output('skipped', 'false');
  output('issue-number', '');
  // Discovery starts nothing and produces no patch, so it can never deliver
  // one. Written rather than left unset so the delivery step reads one answer
  // whichever mode ran, exactly as triage does.
  output('deliver', 'false');
  output('patch-path', '');
  output('should-post', 'false');
  output('comment-path', '');
  output('body-path', '');
  output('stated-findings', String(stated.length));
  output('candidates', String(candidates.length));

  /*
   * ALWAYS GREEN, findings or none.
   *
   * A candidate is a report and not a verdict, and a red check beside a list of
   * unproven candidates is a build failure a maintainer cannot act on. Even the
   * STATED rows are reports: they say a divergence is there, not that the
   * repository must not ship. Whether any of this should gate a merge is the
   * maintainer's decision, and the outputs above are how they would wire it.
   */
}

/** A candidate's title. It can quote the repository, so all of it is escaped but the code spans the engine writes. */
const candidateTitle = (title) =>
  oneLine(title).slice(0, 500).split(/((?<!`)`[^`]+`(?!`))/).map((part, i) => (i % 2 === 1 ? part : markdownText(part))).join('');

/** The job summary: what is settled, what is not, and what was looked for. */
function discoverSummary(stated, proposed, finished, unread) {
  const lines = ['## Credda discovery', ''];

  lines.push(
    `Read ${finished.filesRead} JavaScript or TypeScript file${finished.filesRead === 1 ? '' : 's'}. ` +
      'Nothing in this repository was executed.',
    '',
  );
  lines.push(...unread.lines);

  if (stated.length === 0 && proposed.length === 0 && !unread.nothing) {
    lines.push(
      'No candidate was written. That is not a statement that this repository has no defects, ' +
        'and it is not an audit -- it says the shapes Credda looks for were not seen in the files ' +
        'it read.',
      '',
    );
  }

  if (stated.length > 0) {
    lines.push(
      `### ${stated.length} settled by reading`,
      '',
      'Each of these is established by the repository itself -- a sibling that guards the same ' +
        'call, a declaration that contradicts the code beside it. Nothing was run to state them.',
      '',
    );
    for (const one of stated) {
      lines.push(`- **${one.class}** — ${candidateTitle(one.title)}`, `  ${codeSpan(`${one.file}${one.line > 0 ? `:${one.line}` : ''}`)}`, '');
    }
  }

  if (proposed.length > 0) {
    lines.push(
      `### ${proposed.length} candidate${proposed.length === 1 ? '' : 's'}, none of them run`,
      '',
      'Each carries a program that would settle it, and no program has been executed. These are ' +
        'questions, not findings, and they do not state a severity.',
      '',
      '<details><summary>Show candidates</summary>',
      '',
    );
    for (const one of proposed.slice(0, 50)) {
      lines.push(`- **${one.class}** — ${candidateTitle(one.title)}`, `  ${codeSpan(`${one.file}${one.line > 0 ? `:${one.line}` : ''}`)}`, '');
    }
    if (proposed.length > 50) lines.push(`_…and ${proposed.length - 50} more._`, '');
    lines.push('</details>', '');
  }

  if (finished.executionGated > 0) {
    lines.push(
      `${finished.executionGated} pattern${finished.executionGated === 1 ? ' was' : 's were'} ` +
        'enumerated and are not listed: whether one takes super-linear time is settled by running ' +
        'its program and by nothing else, and this run executed nothing.',
      '',
    );
  }

  lines.push(`[Action run](${runUrl()})`, '');
  return lines.join('\n');
}

/* -------------------------------- security -------------------------------- */

/**
 * Findings proven by exploit.
 *
 * `credda security` installs the repository's package with install scripts
 * off, then runs each exploit probe in a container with no network. A finding
 * is reported only when the probe's exploit ran and printed its own finding
 * sentence. Every other result (clean, no verdict, a crash of ours) is kept in
 * security.json and never called a finding.
 *
 * By default it posts nothing. The findings go to the job summary, and the
 * SARIF file goes to code scanning through the upload step in action.yml.
 * With `pr-comment: true` on a pull_request event it keeps one comment on the
 * pull request that lists only proven findings (pr-comment.mjs).
 *
 * `exploit-details` decides whether the texts everyone can read give the details
 * of a finding (exploit-details.mjs). In this function `full` is security.json as
 * the engine wrote it, for the files, the patches and the steps that send it where
 * the workflow's owner said. `result` is the public report, and every line, page
 * and comment is written from it.
 *
 * The job stays green whatever was found, so a team can gate on the
 * `security-findings` output when it chooses to. It goes red only when the
 * probes could not run, because "0 findings" from a run that never happened
 * reads exactly like a clean repository. The same when the scan of a workspace
 * package has no result: the summary, the comment and the outputs give what the
 * other packages gave and name that one, and then the job fails.
 */
async function security() {
  // `extra-probes`: the engine's flagged classes, for this run only. A name this
  // action does not know stops the job rather than probing less than was asked.
  const extra = parseExtraProbes(env('CREDDA_EXTRA_PROBES', ''));
  if (extra.error !== null) die(extra.error);
  const details = parseExploitDetails(env('CREDDA_EXPLOIT_DETAILS', ''));
  if (details.error !== null) die(details.error);
  // Before the engine runs, because the engine prints its findings itself.
  const { shown, line: detailsLine } = await decideDetails({
    setting: details.setting,
    event,
    attempt: process.env['GITHUB_RUN_ATTEMPT'] || '1',
    apiUrl: env('GITHUB_API_URL', 'https://api.github.com'),
    token: process.env['GH_TOKEN'] ?? '',
    repository: process.env['GITHUB_REPOSITORY'] ?? '',
    fetch: globalThis.fetch,
  });
  if (detailsLine !== '') console.log(detailsLine);
  const out = join(work, 'security');
  // An earlier step of this job may have left a report here, and it must never be read as this run's.
  rmSync(out, { recursive: true, force: true });
  mkdirSync(out, { recursive: true });
  // `fix: true` adds --fix: the customer's own model, or a fixed rule of an engine
  // that has them, writes a patch per proven class and the check-fix gates judge it. The engine never changes the
  // checkout, and the scan's exit code is the same with or without it.
  const fix = onOff(env('CREDDA_FIX', 'false'), 'fix');
  // With --fix the engine prints decline reasons a model wrote, so its output
  // cannot issue workflow commands, exactly as investigate brackets its own.
  const guard = `credda-${Math.random().toString(36).slice(2)}${Date.now().toString(36)}`;
  // The engine prints nothing until it ends. Without this line the log looks hung.
  console.log(
    "Installing this repository's package in a container, then running the exploit probes and the fuzzer. " +
      'The fuzzer has a 60-second budget for each package. Nothing more is printed until the end.',
  );
  console.log(`::stop-commands::${guard}`);
  // With the details hidden, what the engine prints goes nowhere, and it is not told of the summary or the outputs of this step.
  const ran = credda(
    ['security', workspace, '--out', out, ...(fix ? ['--fix'] : [])],
    shown ? 'inherit' : ['inherit', 'ignore', 'ignore'],
    { ...extraProbeEnv(extra.names), ...(shown ? {} : { GITHUB_STEP_SUMMARY: undefined, GITHUB_OUTPUT: undefined }) },
  );
  console.log(`::${guard}::`);

  if (ran.error !== undefined || ran.status === null) die(noExit(ran));
  const resultPath = join(out, 'security.json');
  const unfinished = () =>
    die(
      `Achilles security did not finish (exit ${ran.status}), so nothing is reported. This is not a result about your code. ` +
        `${shown ? "The engine's own message is above this line in the log." : "The engine's own message is not shown, because it can quote a finding. Set `exploit-details: 'show'` and run again to see it."} ` +
        "On a self-hosted runner, check that Docker is running and that the runner's user may use it.",
    );
  // 5 is also what the engine exits with when a workspace package has no result, where the report is whole for the others,
  // and when the scan ended and reached no code, where the report says why. Any other 5 is a scan that did not finish.
  if ((ran.status !== 0 && ran.status !== 5) || !existsSync(resultPath)) unfinished();

  let full;
  try {
    full = JSON.parse(readFileSync(resultPath, 'utf8'));
  } catch (error) {
    if (ran.status !== 0) unfinished();
    // The parser's message quotes the text it stopped at.
    die(`Achilles security wrote a result that could not be read${shown ? `: ${error.message}` : '.'}`);
  }
  const nothingTested = testedNothing(full) && reachWarning(full) !== null;
  if (ran.status !== 0 && ((lostPackages(full).length === 0 && !nothingTested) || !Array.isArray(full?.findings))) unfinished();
  // Without a list of findings there is no count, and "0" here would be a pass nobody measured.
  if (!Array.isArray(full?.findings)) {
    die('Achilles security wrote a result with no list of findings, so nothing is reported. This is an Achilles failure, not a result about your code.');
  }
  const result = publicReport(full, shown);
  const lost = lostPackages(result);
  const { findings, probes, fuzzed } = securityCounts(result);
  const sarif = join(out, 'security.sarif');

  // One receipt per run, as investigate and triage report theirs. Security used
  // to report none, so its runs never reached the seat count or the run quota.
  // The receipt is reported only once a result was read, as investigate does.
  // The entitlement is not consulted: on a private repository the engine
  // endpoint already refused to serve the engine without a licence, and the
  // security mode posts no decline reply for it to gate. `meter()` fails open
  // and never throws, so nothing here can change this job's outcome.
  // NOTHING_PROVEN, not CLEAN: no proven finding does not mean a clean repository.
  // A run that lost a package failed, and a failed run has never sent a receipt.
  if (lost.length === 0) await meter(findings.length > 0 ? 'SECURITY_PROVEN' : 'SECURITY_NOTHING_PROVEN');

  writeSummary(securitySummary(findings, probes, fuzzed, result));
  // For the steps after this one. 'false' has Slack, Linear and Jira point to the report and not to this page, and has
  // where-details.mjs say, once the upload has ended, where the details are. Written before anything that can fail or
  // take long, because the summary has just said that its end tells where they are.
  const keepReport = onOff(env('CREDDA_KEEP_REPORT', 'false'), 'keep-report');
  output('details-shown', shown ? 'true' : 'false');
  output('hidden-details', shown ? '' : JSON.stringify(hiddenCounts(result, { lost, kept: keepReport })));
  // `keep-report`: the engine's own files in a directory of their own, for the
  // caller's actions/upload-artifact step. Nothing is uploaded from here.
  let kept = '';
  if (keepReport) {
    kept = join(work, 'security-report');
    rmSync(kept, { recursive: true, force: true });
    mkdirSync(kept, { recursive: true });
    for (const name of ['security.json', 'security.md', 'security.sarif', 'unproven.sarif']) {
      if (existsSync(join(out, name))) copyFileSync(join(out, name), join(kept, name));
    }
  }
  output('security-report-path', kept);
  // The job is green either way, so these two endings get an annotation. It says where to read, and never changes the result.
  // A package that was not scanned has an annotation of its own, at the end, where the job fails for it.
  const where = `Read the job summary: ${runUrl()}`;
  if (findings.length > 0) {
    const classes = [...new Set(findings.map((f) => classToken(f.class)))].join(', ');
    console.log(`::warning::Achilles proved ${findings.length} finding${findings.length === 1 ? '' : 's'}: ${classes}.${lost.length > 0 ? '' : ' This job stays green.'} ${where}`);
  } else if (lost.length > 0) {
    console.log(`Nothing was proven in the packages that were scanned. ${where}`);
  } else if (reachWarning(result) !== null) {
    console.log(`::warning::${reachWarning(result).lead} This job is green, and it is not a pass. ${where}`);
  } else {
    console.log(`Nothing was proven. ${where}`);
  }
  if (extra.names.length > 0) {
    writeSummary(['### Extra probe classes', '', ...extraProbesLines(extra.names, result), '', ''].join('\n'));
  }

  let fixed = null;
  let fixDelivery = '';
  if (fix) {
    // The scanned branch is the base a proposal goes to. Without one, a fix is attached and not proposed.
    const { baseBranch, refusal } = scannedBase();
    // A fix inside one package of a workspace is attached, not proposed: opening those pull requests has not been run on a real runner yet.
    const packaged = Array.isArray(result?.fixes?.attempts) && result.fixes.attempts.some((a) => typeof a?.package === 'string');
    const baseRefusal = packaged
      ? 'this is a workspace (monorepo) report, and Achilles does not open pull requests for fixes inside a workspace package yet.'
      : refusal;
    const openPullRequest = onOff(env('CREDDA_OPEN_PULL_REQUEST', 'false'), 'open-pull-request');
    const patchDir = join(work, 'security-fixes');
    // The whole directory is the `fix-patches` output, so a patch an earlier step left would be handed over as this run's.
    rmSync(patchDir, { recursive: true, force: true });
    fixed = deliverSecurityFixes({
      result: full, view: result, bodyDir: join(work, 'security-fix-bodies'), outDir: out, patchDir, workspace, repository: env('GITHUB_REPOSITORY'), baseBranch, baseRefusal, openPullRequest, runUrl,
    });
    writeSummary(fixesSummary({ fixes: result.fixes, judged: full.fixes, result, ...fixed, openPullRequest, baseRefusal, workspace: workspaceReach(result) !== null }));
    // What delivery did, for the Slack, Linear and Jira steps that run after this one.
    fixDelivery = join(out, 'fix-delivery.json');
    writeFileSync(fixDelivery, JSON.stringify(deliveryRecord({ fixes: full.fixes, ...fixed, openPullRequest, baseRefusal })), 'utf8');
    for (const b of fixed.broken) {
      const cls = /^[A-Z][A-Z0-9_]{0,63}$/.test(String(b.attempt.class)) ? b.attempt.class : 'an unnamed class';
      console.log(`::error::The engine said FIX_PROVEN for ${cls} but ${b.why}. Nothing was proposed for it. This is an Achilles failure.`);
    }
  }

  for (const line of halfSetTrackers(env('CREDDA_TRACKER_INPUTS_SET', ' '))) {
    console.log(`::warning::${line}`);
    writeSummary(`**${line}**\n\n`);
  }

  // `pr-comment`: one sticky comment on a pull request, listing only proven
  // findings, or none. Off by default. Never on a fork's pull request, where the
  // token is read-only. A refused post is a warning and never fails the job.
  const plan = prCommentPlan({
    enabled: onOff(env('CREDDA_PR_COMMENT', 'false'), 'pr-comment'),
    eventName: process.env['GITHUB_EVENT_NAME'] ?? '',
    event,
  });
  if (plan.act) {
    const synced = await syncSecurityComment({
      fetch: globalThis.fetch,
      apiUrl: env('GITHUB_API_URL', 'https://api.github.com'),
      token: process.env['GH_TOKEN'] ?? '',
      repository: env('GITHUB_REPOSITORY'),
      number: plan.number,
      result,
      runUrl: runUrl(),
      headSha: plan.headSha,
    });
    console.log(synced.action === 'failed' ? `::warning::${oneLine(synced.line)}` : synced.line);
  } else if (plan.reason !== null) {
    console.log(plan.reason);
  }

  output('skipped', 'false');
  output('issue-number', '');
  output('deliver', 'false');
  output('patch-path', '');
  output('should-post', 'false');
  output('comment-path', '');
  output('body-path', '');
  output('security-findings', String(findings.length));
  // What was claimed and not proven. '' when security.json lists no probes, never a 0 nothing measured.
  output('security-claims', String(securityClaims(result)?.total ?? ''));
  // Empty when a package was not scanned, as it always was on a failed run: a caller's own upload step with
  // `if: always()` would close that package's alerts. `keep-report` keeps the file.
  // The same when the engine ended with 5, that nothing was tested: older engines end with 0 there, and keep the path.
  output('sarif-path', existsSync(sarif) && lost.length === 0 && ran.status !== 5 ? sarif : '');
  // Read by the upload step. GitHub marks an alert fixed when the next upload does not list it, so a run that
  // tested nothing uploads nothing: its empty file would close alerts nobody tested again.
  const tested = updatesCodeScanning(result);
  output('sarif-upload', existsSync(sarif) && tested ? 'true' : 'false');
  // Lower case first: the step's own `== 'true'` ignores case, so `True` has always uploaded.
  const uploads = onOff((process.env['CREDDA_UPLOAD_SARIF'] ?? 'false').toLowerCase(), 'upload-sarif');
  if (uploads && tested && existsSync(sarif) && interferedAlertNote(result) !== '') writeSummary(`${interferedAlertNote(result)}\n\n`);
  if (uploads && lost.length > 0) {
    const words = lostCount(lost);
    writeSummary(`**Code scanning was not updated.** ${words[0].toUpperCase()}${words.slice(1)}, and an upload would let GitHub mark earlier alerts of ${lost.length === 1 ? 'that package' : 'those packages'} as fixed. ` +
      `All alerts stay as they were, and new findings of this run are ${shown ? 'only on this page' : 'not in them'}. The next run that scans every package updates them.\n\n`);
  } else if (uploads && !tested) {
    const why = onlyInterfered(result) ? "A package interfered with a check, and no other check of a package's exports got an answer" : 'This run did not exercise your code';
    writeSummary(`**Code scanning was not updated.** ${why}, and an empty upload would let GitHub mark earlier alerts as fixed. They stay as they were. ` +
      'If you removed the code an alert names, dismiss that alert on GitHub: no run can test it again.\n\n');
  }
  // Counted off the engine's own status; empty when `fix` is off.
  const proven = Array.isArray(result.fixes?.attempts) ? result.fixes.attempts.filter((a) => a?.status === 'FIX_PROVEN').length : 0;
  output('security-fixes', fix ? String(proven) : '');
  output('fix-patches', fixed?.patchDir ?? '');
  // The proven findings in full, for the Slack, Linear and Jira steps.
  output('security-json-path', resultPath);
  output('fix-delivery-path', fixDelivery);
  // Numbers and one boolean only, so the value is one line with no repository text.
  output('security-reach', JSON.stringify(reachRecord(result)));
  if (!shown && kept !== '') writeSummary(`${ARTIFACT_WARNING}\n\n`);
  if (lost.length > 0) {
    const words = lostCount(lost);
    const names = lost.slice(0, 3).map((p) => oneLine(p.path).slice(0, 200)).join(', ');
    console.log(`::error::${oneLine(`${words[0].toUpperCase()}${words.slice(1)}: ${names}${lost.length > 3 ? ` and ${lost.length - 3} more` : ''}. ` +
      `This job fails for that. The results of the packages that were scanned are on the job summary. ${where}`)}`);
    process.exitCode = 1;
  }
}

/** The most the summary gives to exploit programs, and to the words of the findings, in bytes. Together they stay under SUMMARY_LIMIT. */
const SUMMARY_EXPLOIT_BUDGET = 512 * 1024;
const SUMMARY_FINDINGS_BUDGET = 320 * 1024;

/** The job summary: each proven finding with the exploit that proved it, then what the run reached. */
function securitySummary(findings, attempted, fuzzed, result) {
  const lines = ['## Achilles security', ''];
  // The answer first, then what to do, then the detail.
  const lead = summaryLead(result);
  if (lead !== null) lines.push(lead, '');
  // Then what this run cannot speak for.
  const notScanned = lostText(result);
  if (notScanned !== '') lines.push(notScanned, '');
  // A run that proved nothing and reached little says so first, so "No exploit
  // succeeded" below cannot be read as a pass. The rule is limitedReach in findings.mjs.
  const warning = reachWarning(result);
  if (warning !== null) {
    lines.push(`**${warning.lead}** ${warning.why}${warning.said ? ` The engine said: ${plain(warning.said, 300)}` : ''}`, '');
  }
  // A workspace (monorepo) report says how many of its packages were exercised
  // and names the ones that were not, so a partly exercised repository never
  // reads as clean. Paths are code spans and the engine's reasons are escaped.
  const ws = workspaceReach(result);
  if (ws !== null) {
    // The ones without a result are named above.
    const isLost = new Set(lostPackages(result).map((p) => p.path));
    const others = ws.missed.filter((m) => !isLost.has(m.path));
    const missed = others.length > 0
      ? ` It did not exercise ${missedText(others, codeSpan, plain)}. This run says nothing about the code of those packages.`
      : '';
    lines.push(`${warning === null ? `**${exercisedSentence(ws)}**` : exercisedSentence(ws)}${missed}`, '');
  } else if (warning === null && (result.workspace?.total ?? 0) > 0) {
    lines.push('**Achilles scanned only the root of this workspace.** Its packages were not scanned, so this run says nothing about them. *What this run reached* names them.', '');
  }
  lines.push(...nextSteps(result));
  lines.push(
    `${ranText(attempted, fuzzed)} against this repository, ` +
      'each in a container with no network. Only findings an exploit proved are listed.',
    '',
  );
  let budget = SUMMARY_EXPLOIT_BUDGET;
  let words = SUMMARY_FINDINGS_BUDGET;
  if (findings.length === 0) {
    lines.push(nothingProvenText(securityClaims(result)?.total), '');
  } else if (detailsHidden(result)) {
    lines.push(
      `### ${findings.length} proven finding${findings.length === 1 ? '' : 's'}`,
      '',
      'The function, the input and the exploit are not shown here, because everyone who can read this repository can read this page. The end of the page says where they are.',
      '',
      ...hiddenFindings(result),
    );
  } else {
    lines.push(`### ${findings.length} proven finding${findings.length === 1 ? '' : 's'}`, '');
    for (const [i, one] of findings.entries()) {
      const from = lines.length;
      lines.push(...findingIntro(one, i + 1, result));
      // The site's file name and the sentence come from the scanned repository,
      // so neither can form markup here: the path is a code span it cannot
      // close and the sentence is escaped. The class and CWE are engine tokens.
      const site = siteText(one.site, codeSpan);
      const cls = classToken(one.class);
      const cwe = /^CWE-[0-9]{1,5}$/.test(String(one.cwe)) ? one.cwe : '';
      const pkg = packageWords(oneLine(findingPackage(one, result)).slice(0, 200), codeSpan);
      lines.push(`- **${cls}**${cwe ? ` (${cwe})` : ''}${site ? ` ${site}` : ''}${pkg ? ` ${pkg}` : ''}`);
      // The whole sentence: it is the finding. A thrown probe error arrives with an `Error: ` prefix that says nothing.
      if (one.sentence) lines.push(`  ${plain(String(one.sentence).replace(/^Error: /, ''), 1200)}`);
      const also = alsoThroughText(one, codeSpan);
      if (also) lines.push(`  ${also}`);
      words -= byteSize(lines.slice(from).join('\n'));
      if (words < 0) {
        // The rest are counted, never dropped in silence. The sections after this one still fit.
        lines.length = from;
        const rest = findings.length - i;
        lines.push(
          `**${rest} more proven finding${rest === 1 ? ' is' : 's are'} not shown here,** because GitHub limits the size of this page. ` +
            "`security.json` lists every one: set `keep-report: 'true'` to keep it.",
          '',
        );
        break;
      }
      const program = one.program ? String(one.program) : '';
      const fence = fenceFor(program);
      // Every line ending, so no line of the program escapes the list item's indentation.
      const shown = program === '' ? [] : program.split(LINE_BREAK).map((line) => `  ${line}`);
      const size = byteSize(shown.join('\n'));
      if (program && size <= budget) {
        budget -= size;
        lines.push(
          '',
          '  <details><summary>The exploit that proved it</summary>',
          '',
          `  ${fence}${exploitLanguage(one)}`,
          ...shown,
          `  ${fence}`,
          '',
          '  </details>',
        );
      } else if (program) {
        lines.push(notScanned === ''
          ? `  The exploit is in the SARIF file (\`sarif-path\`), under this result's \`exploitProgram\`.`
          : "  The exploit is in `security.json`, as this finding's `program`: set `keep-report: 'true'` to keep it.");
      }
      lines.push('');
    }
  }
  lines.push(...claimsSection(result));
  lines.push(...unprovenSection(result, (t) => plain(t, 600)));
  lines.push(...reachSection(result));
  lines.push(`[Action run](${runUrl()})`, '');
  return lines.join('\n');
}

/** The branch this run scanned, for the modes that propose fixes, or why none is proposed. See `proposalBase`. */
function scannedBase() {
  const head = spawnSync('git', ['rev-parse', 'HEAD'], { cwd: workspace, encoding: 'utf8' });
  return proposalBase({
    mode,
    headRef: process.env['GITHUB_HEAD_REF'] ?? '',
    refType: process.env['GITHUB_REF_TYPE'] ?? '',
    refName: process.env['GITHUB_REF_NAME'] ?? '',
    runSha: process.env['GITHUB_SHA'] ?? '',
    checkedOut: head.status === 0 ? String(head.stdout).trim() : '',
  });
}

/* -------------------------------- dispatch -------------------------------- */

if (mode === 'triage') {
  requireIssueEvent();
  await triage();
} else if (mode === 'investigate') {
  requireIssueEvent();
  await investigate();
} else if (mode === 'discover') {
  await discover();
} else if (mode === 'security') {
  await security();
} else if (mode === 'sweep') {
  // discover + per-candidate investigate + open-a-PR-per-verified-fix. Runs on a
  // push like discover, so no issue event is required. The delivery gate is
  // read here and passed in; `sweep.mjs` reads no environment of its own.
  // So is the branch a proposal goes to.
  const base = scannedBase();
  await sweep({
    baseBranch: base.baseBranch,
    baseRefusal: base.refusal,
    credda,
    workspace,
    repository: env('GITHUB_REPOSITORY'),
    sandbox,
    work,
    maxFiles: maxDiscoverFiles,
    maxCandidates,
    openPullRequest: onOff(env('CREDDA_OPEN_PULL_REQUEST', 'false'), 'open-pull-request'),
    output,
    writeSummary,
    runUrl,
    die,
    noExit,
    showStderr,
  });
} else {
  die(`The \`mode\` input is '${oneLine(mode)}'. It must be 'security', 'discover', 'sweep', 'investigate' or 'triage'.`);
}
