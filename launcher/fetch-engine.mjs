// The launcher: prove which repository is asking, download the engine, verify
// it, put it on disk, and get out of the way.
//
// ## WHY THE ENGINE IS NOT IN THIS REPOSITORY
//
// A public action repository must contain whatever it runs, and this one used
// to: `bundle/reef.mjs` was the compiled engine, 27,957 lines, with every agent
// prompt in it as a plain string literal. Shipping that is shipping the engine
// in public, which is the decision `Credda-io/core` going private reversed.
// Minifying does not help -- the prompt strings survive any transform that
// keeps the program working.
//
// So the engine moved behind an authenticated endpoint and this repository kept
// only the launcher. That is what makes `uses: achilleshq/action@v1`
// work for an outsider again, and what makes a Marketplace listing possible,
// since a listing reads `action.yml` at the repository ROOT and nowhere else.
//
// ## HOW A JOB PROVES IT MAY HAVE THE ENGINE
//
// GitHub Actions OIDC. A job with `id-token: write` asks GitHub for a
// short-lived JWT whose claims GitHub signs: which repository is running, who
// owns it, whether it is public or private. Credda's Worker checks that
// signature against GitHub's published keys and reads the claims.
//
// The alternatives were considered and are worse. A shared download token
// distributed with the licence is a bearer secret that sits in a workflow file
// and leaks on the first gist. A private container image on GHCR needs a pull
// credential granted per user or org, which does not scale past a handful of
// customers and is the same leakable secret in a different wrapper. OIDC
// distributes nothing: there is no credential to leak because there is no
// credential.
//
// ## THE COST, WHICH IS REAL AND IS NOT BURIED
//
// The calling workflow now needs `id-token: write` on top of `contents: read`
// and `issues: write`. The site advertises the minimal permission set as a
// feature, and this is a regression in that story. It is stated in README.md
// under its own heading, in action.yml, and in the error message a job gets
// when the permission is missing -- because the first time most people will
// read about it is in a red job, and that message is where the fix has to be.
//
// `id-token: write` grants the job the ability to MINT a token that identifies
// it. It grants no access to anything of the customer's; it is not a write
// permission on any repository content, and a token minted for Credda's
// audience is useless anywhere else.
//
// ## WHAT BREAKS WHEN CREDDA IS DOWN
//
// The job does not start. Before this change nothing Credda operated could
// stop a customer's run; now our Worker, our bucket and GitHub's OIDC provider
// are all in front of every job. That was accepted deliberately as the price of
// making the engine private, and the only thing that makes it survivable in
// practice is that the failure says so: every message below names its own cause
// so that nobody spends an afternoon debugging their own repository over our
// outage.
//
// A customer who cannot tolerate that dependency has one supported way out --
// `engine-archive`, below -- which mirrors the artifact into their own storage
// and verifies it against the identical digest.
//
// ## THE ONE THING THIS FILE MUST NEVER GET WRONG
//
// It downloads code and the next step executes it inside the customer's
// checkout, in a job holding their GITHUB_TOKEN. Every byte is verified against
// a SHA-256 digest committed in THIS repository before anything is written to
// disk, and again per-file after unpacking. There is no flag that skips it. See
// integrity.mjs, which is deliberately a separate, short, directly tested file.

import { mkdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { appendFileSync } from 'node:fs';
import { dirname, join, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

import { parseLockfile, verifyDigest } from './integrity.mjs';
import { extract } from './untar.mjs';

/**
 * The audience the token is minted for, and the same string the Worker
 * requires.
 *
 * A copy rather than an import, and that is not laziness: this file runs before
 * any Credda code exists on the machine, so there is nothing to import it
 * from. A test in `@credda/metering` asserts the two are identical, which is
 * how a copy stays honest.
 *
 * The audience is what stops a token this job already minted for AWS or Vault
 * from opening Credda's endpoint, and stops one minted here from opening
 * theirs.
 *
 * ## WHY THIS MOVED, AND WHAT WAS CHECKED BEFORE IT DID
 *
 * This value changed from `https://metering.codereef.app/v1/engine` to the
 * `backend.credda.io` string below. That is the single most breakable edit in this
 * repository: if the verifier does not accept what this asks GitHub to mint,
 * every job in the fleet fails at the fetch step with `wrong-audience` -- for
 * customers who did nothing but run the workflow they already had, on a tag
 * they pinned and cannot un-pin retroactively.
 *
 * So it was gated on reading the verifier rather than on anybody's assurance.
 * As of 2026-08-27, `core/packages/metering/src/oidc.ts` declares
 *
 *     export const ACCEPTED_ENGINE_AUDIENCES = [
 *       'https://backend.credda.io/v1/engine',        // ENGINE_AUDIENCE_CREDDA
 *       'https://metering.codereef.app/v1/engine' // ENGINE_AUDIENCE_LEGACY
 *     ];
 *
 * and `verifyActionsToken` defaults its comparison to that whole set, matching
 * a token whose `aud` equals ANY member. Both the new and the old string are
 * accepted, so the two sides are no longer required to move in one instant.
 * That set is what makes this edit survivable; without it this constant would
 * have had to stay on the old value.
 *
 * ## THE ORDER, WHICH IS NOT SYMMETRIC
 *
 * THE WORKER DEPLOYS FIRST. ALWAYS. The verifier is the side that has to
 * already accept a value before the launcher may start sending it, and a
 * merged diff is not a deployed Worker. The dual-accept above exists in
 * SOURCE; until it is released to the Worker that actually answers
 * `/v1/engine`, the deployed verifier may still be the one-string version, and
 * a tag cut from this file would fail every install against it.
 *
 * The sequence, therefore: (1) the dual-accept Worker is deployed; (2) that is
 * confirmed against the running service, not the repository; (3) a tag
 * carrying this file is published; (4) the legacy audience is retired only
 * once no supported pin still requests it -- `oidc.ts` states the three
 * conditions for that, and pinned older tags are the one that takes longest.
 *
 * One companion constant tracks this one: `ENGINE_AUDIENCE` in `oidc.ts`,
 * documented there as "whatever the launcher requests TODAY". The drift test
 * at the bottom of `core/packages/metering/test/engine.test.ts` asserts it
 * equals this constant, and it has been moved to `ENGINE_AUDIENCE_CREDDA` to
 * match. It is bookkeeping, not the verifier's rule -- `ACCEPTED_ENGINE_AUDIENCES`
 * is -- so it records the state of the world rather than enforcing it. If this
 * constant is ever changed again, that one changes with it or the drift test
 * reddens, which is precisely what it is for.
 */
export const ENGINE_AUDIENCE = 'https://backend.credda.io/v1/engine';

/**
 * Where the engine is fetched from unless `engine-url` says otherwise.
 *
 * MOVED to `backend.credda.io` on 2026-10-24, together with the `v0.1.2` engine
 * store coming live. For most of this repository's history this stayed on
 * `metering.codereef.app` on purpose: unlike the audience above -- a string
 * compared against a set the verifier already accepts -- this is a URL that
 * must ANSWER, and moving it meant cutting a tag whose success could not be read
 * off a dev box. That precondition is now met and was met in order:
 *
 *   1. The engine store was populated -- `engine/v0.1.2/engine.tar.gz` uploaded
 *      to the backend's private storage, kept out of its expiry rule, with the
 *      backend granted read access to the engine archives.
 *   2. The backend was wired -- `ENGINE_S3_BUCKET` / `ENGINE_S3_REGION` set on
 *      the production host and `credda-api` restarted, so `POST /v1/engine`
 *      serves the bytes rather than answering `503 storage-unavailable`.
 *   3. The audience was already `https://backend.credda.io/v1/engine` (above),
 *      and the deployed verifier dual-accepts it alongside the legacy string,
 *      so the token this launcher mints is accepted.
 *
 * The one claim a laptop cannot make -- that a GitHub-signed OIDC token is
 * actually served the engine from this host -- is proved by `smoke.yml` on a
 * real runner before `@v1` is moved onto the commit carrying this change. That
 * is the release gate the old version of this comment reserved for.
 *
 * The legacy `metering.codereef.app/v1/engine` still answers (dual-accept), so a
 * runner on an older pinned tag keeps working until that host is retired -- the
 * three retirement conditions live in `core/packages/metering/src/oidc.ts`.
 */
export const DEFAULT_ENGINE_URL = 'https://backend.credda.io/v1/engine';

/**
 * Why `engine-url` is checked BEFORE a token is minted, and not after.
 *
 * `mintIdToken` produces a GitHub-signed OIDC assertion scoped to the calling
 * repository, and `download` sends it to whatever `engine-url` names. Until
 * this existed the value was tested only for emptiness, so
 * `engine-url: http://attacker.example/` on a customer's runner posted that
 * token to an arbitrary host in cleartext.
 *
 * The digest verification further down is not a mitigation for this. It stops
 * an unverified archive from EXECUTING, which is a different property; it
 * cannot un-send a credential that left before it ran. Ordering is the control:
 * refuse the endpoint first, mint second.
 *
 * https is required rather than encouraged. Over http the assertion is readable
 * by anything on the path, and no legitimate deployment fetches the engine over
 * plaintext. The HOST is deliberately left open -- self-hosted and staging
 * endpoints are supported, and it is the audience claim in `mintIdToken` that
 * binds the token to a service permitted to accept it, not an allowlist here.
 *
 * Returns the refusal message, or `null` when the URL is acceptable. Split out
 * from `main` so it can be exercised directly. No test calls it yet.
 */
export function engineUrlRefusal(endpoint) {
  let parsed;
  try {
    parsed = new URL(endpoint);
  } catch {
    return `engine-url is not a valid URL: ${endpoint}`;
  }
  if (parsed.protocol !== 'https:') {
    return (
      `engine-url must use https, but it is ${parsed.protocol} (${endpoint}). ` +
      'Achilles mints a repository-scoped OIDC token to authenticate this fetch and ' +
      'will not send it over a plaintext connection.'
    );
  }
  return null;
}

/** Largest archive accepted, in bytes. The real one is under 3 MB at v0.1.30. */
const MAX_ARCHIVE_BYTES = 32 * 1024 * 1024;

/** Per-attempt timeout for the download, in milliseconds. */
const REQUEST_TIMEOUT_MS = 60_000;

/** How many times a transient failure is retried. Refusals are never retried. */
const ATTEMPTS = 3;

const here = dirname(fileURLToPath(import.meta.url));
const actionRoot = resolve(here, '..');

/**
 * The one way this file ends badly.
 *
 * It sets `exitCode` and THROWS rather than calling `process.exit()`, and the
 * difference is not stylistic. `process.exit()` tears the process down while
 * the HTTP client still holds open handles, which on Windows trips an assertion
 * inside libuv -- so the job would fail (correctly, fail-closed) but report the
 * crash code 0xC0000409 instead of 1, and "Credda crashed" is a different and
 * much worse thing to read in a log than "Credda refused". Setting the code
 * and unwinding lets the runtime close its own handles and exit 1.
 *
 * Everything a caller needs is on the FIRST line, because `::error::` takes one
 * line into the job's annotation list, and that list is where somebody looks
 * before they open the log at all.
 */
class LauncherFailure extends Error {}

function fail(message) {
  console.log(`::error::${message.split('\n')[0]}`);
  console.error(message);
  // The job summary too: without it the summary page of a job that never started is empty.
  const summary = process.env['GITHUB_STEP_SUMMARY'];
  if (summary) appendFileSync(summary, `### Achilles did not start\n\n${message}\n\nNothing was tested, so this says nothing about your code.\n`, 'utf8');
  process.exitCode = 1;
  throw new LauncherFailure(message);
}

/* ------------------------------ the OIDC token ----------------------------- */

/**
 * True when this job runs on a pull request from a fork, read from the event GitHub wrote. False when that cannot be read,
 * and on `pull_request_target`: that job runs with the permissions of the base repository, so a missing token there is a
 * missing permission.
 */
function fromFork(env) {
  if (env['GITHUB_EVENT_NAME'] === 'pull_request_target') return false;
  try {
    const head = JSON.parse(readFileSync(env['GITHUB_EVENT_PATH'], 'utf8')).pull_request?.head;
    return head !== undefined && head.repo?.full_name !== env['GITHUB_REPOSITORY'];
  } catch {
    return false;
  }
}

/** A fork's pull request gets no OIDC token whatever the workflow asks for, so "add the permission" would be the wrong advice. */
const FORK_REFUSAL =
  'GitHub gives no OIDC token to a pull request from a fork, so Achilles cannot fetch its engine on this one.\n' +
  'Nothing is wrong with the pull request or the workflow permissions. To skip this job on forks, add this line to the job:\n\n' +
  "    if: github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository\n\n" +
  'The push to your main branch after the merge is still tested, if the workflow runs on push.';

/** What to add, with the permissions the mode needs and no others. */
function noTokenRefusal(mode) {
  const scopes = {
    security: ['security-events: write   # code scanning alerts'],
    discover: [],
    sweep: [],
  }[mode] ?? ['issues: write'];
  return (
    'This job needs `id-token: write`. Add it under `permissions:` in the workflow, then run again.\n' +
    'The whole block for this mode:\n\n' +
    ['permissions:', '  contents: read', '  id-token: write', ...scopes.map((s) => `  ${s}`)].map((l) => `    ${l}\n`).join('') +
    '\nAchilles uses it to prove to its own service which repository is asking for the engine. ' +
    'It grants no access to anything of yours. See "Why id-token: write" in the Achilles README.'
  );
}

/** What to do about a 402. `sent` is whether a licence reached this job at all. */
function licenceHelp(sent, url) {
  return (
    (sent
      ? '\nA licence did reach this job. The sentence above says why it was refused.\n'
      : '\nNo licence reached this job. Save yours as the secret `CREDDA_LICENSE`, then pass it to the action:\n\n' +
        '    with:\n' +
        '      license: ${{ secrets.CREDDA_LICENSE }}\n\n' +
        'If that line is already there, the secret is empty in this job. GitHub does not pass repository secrets to pull requests from forks, ' +
        'and Dependabot needs its own copy under Dependabot secrets.\n') +
    (url === '' ? '' : `No licence yet? Ask here: ${url}\n`)
  );
}

/**
 * Mints a GitHub Actions OIDC token for Credda's audience.
 *
 * The two environment variables are injected by the runner ONLY when the job
 * declares `id-token: write`, so their absence has exactly one cause and the
 * message says it rather than describing the symptom.
 *
 * `ACTIONS_ID_TOKEN_REQUEST_TOKEN` is a credential belonging to the runner. It
 * is used here and nowhere else, is never written to a file, never logged, and
 * never sent anywhere except the URL the runner itself supplied.
 */
export async function mintIdToken(env = process.env, fetchImpl = fetch, sleep = pause) {
  const url = env['ACTIONS_ID_TOKEN_REQUEST_URL'];
  const runnerToken = env['ACTIONS_ID_TOKEN_REQUEST_TOKEN'];
  if (!url || !runnerToken) {
    throw new Error(fromFork(env) ? FORK_REFUSAL : noTokenRefusal(env['CREDDA_MODE']));
  }

  const request = new URL(url);
  request.searchParams.set('audience', ENGINE_AUDIENCE);

  const ours = 'This is between the runner and GitHub; it is not a problem with your repository. Re-running the job usually clears it.';
  // Retried as the download is. A token costs nothing to ask for twice, and one dropped connection is not a reason to fail a build.
  for (let attempt = 1; ; attempt += 1) {
    let status;
    let value;
    let failed = null;
    try {
      const response = await fetchImpl(request.toString(), {
        headers: { authorization: `Bearer ${runnerToken}`, accept: 'application/json' },
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      });
      status = response.status;
      if (response.ok) value = (await response.json())?.value;
    } catch (error) {
      failed = reasonFor(error);
    }
    if (typeof value === 'string' && value !== '') return value;

    const retry = failed !== null || transient(status);
    if (retry && attempt < ATTEMPTS) {
      await sleep(attempt * 2000);
      continue;
    }
    if (failed !== null) throw new Error(`Achilles could not get a token from GitHub's OIDC provider (${failed}). ${ours}`);
    if (status < 200 || status > 299) throw new Error(`GitHub's OIDC provider answered ${status} when Achilles asked it for a token. ${ours}`);
    throw new Error("GitHub's OIDC provider returned no token value. Re-running the job usually clears it.");
  }
}

/* ------------------------------ the download ------------------------------ */

const pause = (ms) => new Promise((done) => setTimeout(done, ms));

/** What stopped a request, on one line, with the network's own code when there is one: "fetch failed, ECONNREFUSED". */
function reasonFor(error) {
  // Node quotes the text it could not parse, and here that text can be a token.
  if (error instanceof SyntaxError) return 'the answer was not JSON';
  const code = error?.cause?.code ?? error?.code;
  return `${String(error?.message ?? error).split('\n')[0]}${typeof code === 'string' ? `, ${code}` : ''}`;
}

/** Whether a status is worth retrying. A refusal never is; re-asking cannot change the answer. */
function transient(status) {
  return status === 408 || status === 429 || status >= 500;
}

/**
 * Downloads the engine archive, returning its bytes.
 *
 * A refusal is turned into the sentence the server sent. That sentence is
 * written on the server precisely so that this file does not have to guess
 * which of a dozen causes applied -- expired licence, wrong organisation, our
 * database down -- and so that the answer a customer reads is the one the
 * service actually decided.
 */
export async function download({ endpoint, version, licenseKey, token, fetchImpl = fetch, sleep }) {
  const wait = sleep ?? pause;
  let lastTransient = null;

  for (let attempt = 1; attempt <= ATTEMPTS; attempt += 1) {
    let response;
    let bytes = null;
    try {
      response = await fetchImpl(endpoint, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${token}`,
          'content-type': 'application/json',
          accept: 'application/octet-stream',
        },
        body: JSON.stringify({
          v: 1,
          version,
          ...(licenseKey ? { licenseKey } : {}),
        }),
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      });
      // Read inside the same `try`: a connection can drop half way through the body, and that is as transient as one that never opened.
      if (response.ok) bytes = Buffer.from(await response.arrayBuffer());
    } catch (error) {
      lastTransient =
        (response === undefined
          ? `Achilles could not reach its engine service at ${endpoint} (${reasonFor(error)}). `
          : `The download of the Achilles engine from ${endpoint} stopped part way (${reasonFor(error)}). `) +
        'This is an outage on our side or a network problem on the runner, not a problem with your repository.';
      if (attempt < ATTEMPTS) {
        await wait(attempt * 2000);
        continue;
      }
      throw new Error(lastTransient);
    }

    if (bytes !== null) {
      if (bytes.length === 0) throw new Error('Achilles received an empty engine archive.');
      if (bytes.length > MAX_ARCHIVE_BYTES) {
        throw new Error(
          `Achilles received an engine archive of ${bytes.length} bytes, past the ${MAX_ARCHIVE_BYTES} byte ceiling this launcher accepts.`,
        );
      }
      return bytes;
    }

    // A refusal carries a `message` written for a human. Read it if it is
    // there; never invent one on top of it.
    let served = '';
    try {
      const problem = await response.json();
      if (typeof problem?.message === 'string') served = problem.message;
      if (response.status === 402 && served !== '') {
        served += licenceHelp(Boolean(licenseKey), typeof problem?.checkoutUrl === 'string' ? problem.checkoutUrl : '');
      }
    } catch {
      /* a body that is not JSON tells us nothing; the status still does */
    }

    if (transient(response.status) && attempt < ATTEMPTS) {
      lastTransient = served;
      await wait(attempt * 2000);
      continue;
    }

    throw new Error(
      served !== ''
        ? `Achilles could not start: ${served}`
        : `The Achilles engine service answered ${response.status} and said nothing readable. ` +
          'This is an outage on our side, not a problem with your repository.',
    );
  }

  throw new Error(lastTransient ?? 'Achilles could not download its engine.');
}

/* ------------------------------ the integrity ----------------------------- */

/**
 * Verifies an archive and writes its contents, or writes nothing at all.
 *
 * THE ORDER HERE IS THE WHOLE SECURITY PROPERTY, so it is stated rather than
 * left to be inferred from the sequence of statements:
 *
 *   1. The archive as a whole is hashed and compared to the digest committed in
 *      this repository. A mismatch throws before a single byte touches disk.
 *   2. It is unpacked IN MEMORY, through a reader that can only produce members
 *      the lockfile already named (see untar.mjs).
 *   3. Every member is hashed and compared to its own pinned digest. A
 *      mismatch throws, still before anything is written.
 *   4. Only then is the directory created and the files written.
 *
 * Step 3 is not redundant given step 1. Step 1 proves the archive is the one
 * this release was built against; step 3 is what makes a bug in the unpacker --
 * an off-by-one that splices two members, say -- fail closed rather than
 * produce a file nobody checked. They are cheap and they fail differently.
 *
 * If any write fails partway, the directory is removed. A half-written engine
 * directory is the one state that could let a later run find files that were
 * never verified together.
 */
export function materialise(archive, lock, targetDir) {
  verifyDigest('the Achilles engine archive', archive, lock.archiveDigest);

  const members = extract(archive, new Set(Object.keys(lock.files)));

  for (const [name, bytes] of members) {
    verifyDigest(`the Achilles engine file '${name}'`, bytes, lock.files[name]);
  }

  const root = resolve(targetDir);
  try {
    rmSync(root, { recursive: true, force: true });
    mkdirSync(root, { recursive: true });
    for (const [name, bytes] of members) {
      const destination = resolve(root, name);
      // Belt and braces. The names came from the lockfile, which is in git, and
      // the allow-list already refused everything else -- but a path check next
      // to a filesystem write costs one line and does not depend on a property
      // established two files away staying true.
      if (destination !== root && !destination.startsWith(root + sep)) {
        throw new Error(`engine.lock.json names '${name}', which resolves outside the engine directory.`);
      }
      mkdirSync(dirname(destination), { recursive: true });
      writeFileSync(destination, bytes);
    }
  } catch (error) {
    rmSync(root, { recursive: true, force: true });
    throw error;
  }

  return root;
}

/* --------------------------------- the job -------------------------------- */

/**
 * Writes a step output, or refuses.
 *
 * IT USED TO SKIP WHEN `GITHUB_OUTPUT` WAS ABSENT, and that was the one place
 * in this file where something failing turned into something that reads like
 * success. `engine-root` is how the next step is told where the verified engine
 * is; unwritten, it is the empty string, and the log still ends with "Engine
 * v0.1.1 verified ... and unpacked to /...". The job then dies in run.mjs
 * saying the action manifest must be broken -- which would be a wrong answer to
 * a customer, about a file that is fine, on a run whose real fault was here.
 *
 * So it fails, and `run.mjs` has always failed on the same missing variable.
 * Two scripts in one job now hold one policy rather than opposite ones.
 */
function output(name, value) {
  const file = process.env['GITHUB_OUTPUT'];
  if (!file) {
    fail(
      `GITHUB_OUTPUT is not set, so Achilles cannot tell the next step where it put the verified engine (${name}). ` +
        'This script only runs inside a GitHub Actions job.',
    );
  }
  appendFileSync(file, `${name}=${value}\n`, 'utf8');
}

async function main() {
  const lock = parseLockfile(readFileSync(join(actionRoot, 'engine.lock.json'), 'utf8'));

  /*
   * The unpacked layout reproduces the one the action used to ship, and that is
   * deliberate rather than incidental.
   *
   *   <engineRoot>/package.json     copied from this repository
   *   <engineRoot>/bundle/reef.mjs  the engine, plus its Dockerfile and sql/
   *
   * `reef.mjs` answers `credda --version` by reading
   * `new URL('../package.json', import.meta.url)`, and it locates the sandbox
   * Dockerfile and the migrations by probing its own directory. Unpacking the
   * members straight into a flat directory would have made `credda --version`
   * print "unknown" -- which is also the value that goes onto every metering
   * receipt as `actionVersion`, so the whole fleet's receipts would have become
   * indistinguishable from each other, silently, with nothing failing.
   *
   * The package.json is COPIED from this repository rather than carried in the
   * archive, because it is the launcher's own manifest: it is in git, it
   * arrived with the tag the customer pinned, and putting it in the downloaded
   * artifact would mean the version string a receipt reports came from the
   * server instead of from the customer's own checkout of the action.
   */
  const engineRoot = join(process.env['RUNNER_TEMP'] ?? actionRoot, 'credda-engine', lock.version);
  const engineDir = join(engineRoot, 'bundle');

  /*
   * The mirror. A customer who cannot accept a hard runtime dependency on our
   * infrastructure points `engine-archive` at a copy of the same `.tar.gz` on
   * storage they control, and no request is made to Credda at all.
   *
   * This weakens NOTHING, which is the only reason it exists: a mirrored
   * archive goes through the identical digest check against the identical
   * lockfile, so the escape hatch cannot be used to run unverified code. It is
   * an availability escape hatch, not an integrity one, and there is no
   * integrity one.
   */
  const mirror = (process.env['CREDDA_ENGINE_ARCHIVE'] ?? '').trim();
  let archive;
  if (mirror !== '') {
    console.log(`Reading the Achilles engine ${lock.version} from ${mirror} (no request to Achilles).`);
    try {
      archive = readFileSync(mirror);
    } catch (error) {
      fail(
        `Achilles could not read the mirrored engine archive at ${mirror}: ${error.message}\n` +
          'engine-archive is set, so no download was attempted.',
      );
    }
  } else {
    const endpoint = (process.env['CREDDA_ENGINE_URL'] ?? DEFAULT_ENGINE_URL).trim();
    if (endpoint === '') {
      fail(
        'engine-url is empty and engine-archive is not set, so Achilles has no way to obtain its engine.',
      );
    }

    // Validate the endpoint BEFORE minting anything. The token below is a
    // GitHub-signed OIDC assertion scoped to the caller's repository, and
    // `download` sends it to whatever `endpoint` names. Until this check
    // existed, `engine-url: http://attacker.example/` on a customer's runner
    // handed that token to an arbitrary host in cleartext -- the digest
    // verification further down stops unverified code from EXECUTING, but it
    // cannot un-send a credential that was posted before it ran.
    //
    // https is required rather than merely recommended: over http the token is
    // readable by anything on the path, and there is no legitimate deployment
    // of this action that fetches its engine over plaintext. Host is left open
    // on purpose -- self-hosted and staging endpoints are supported, and the
    // audience check in `mintIdToken` is what binds the token to a service
    // that is allowed to accept it.
    const refusal = engineUrlRefusal(endpoint);
    if (refusal !== null) fail(refusal);

    let token;
    try {
      token = await mintIdToken();
    } catch (error) {
      fail(error.message);
    }

    console.log(`Fetching the Achilles engine ${lock.version} from ${endpoint}.`);
    try {
      archive = await download({
        endpoint,
        version: lock.version,
        licenseKey: (process.env['CREDDA_LICENSE'] ?? '').trim(),
        token,
      });
    } catch (error) {
      fail(error.message);
    }
  }

  try {
    rmSync(engineRoot, { recursive: true, force: true });
    materialise(archive, lock, engineDir);
    writeFileSync(
      join(engineRoot, 'package.json'),
      readFileSync(join(actionRoot, 'package.json')),
    );
  } catch (error) {
    rmSync(engineRoot, { recursive: true, force: true });
    fail(error.message);
  }

  console.log(
    `Engine ${lock.version} verified against engine.lock.json (sha256 ${lock.archiveDigest}) and unpacked to ${engineRoot}.`,
  );
  output('engine-root', engineRoot);
  output('engine-version', lock.version);
}

// Run only when executed, so the tests can import `materialise` and `download`
// without the file trying to mint a token.
//
// COMPARED BY REAL PATH, AND THAT IS THE WHOLE OF THIS FUNCTION. Node resolves
// the main module through its symlinks before it sets `import.meta.url`, and
// does not resolve `process.argv[1]`. So on any runner where the path
// `action.yml` interpolates -- `$GITHUB_ACTION_PATH` -- passes through a
// symlink, the two strings differ, this condition is false, and NOTHING RUNS:
// no download, no verification, no output, no message, and the step exits 0.
// The job then dies in `run.mjs` blaming the action manifest, which is a wrong
// answer to a customer about a file that is fine. Measured: invoking this file
// through a symlinked directory exited 0 having done nothing. Resolving both
// sides the same way is what makes "did not run" impossible to confuse with
// "ran and succeeded".
function isMainModule() {
  const real = (path) => {
    try {
      return realpathSync(path);
    } catch {
      return resolve(path);
    }
  };
  return real(process.argv[1]) === real(fileURLToPath(import.meta.url));
}

if (process.argv[1] && isMainModule()) {
  try {
    await main();
  } catch (error) {
    // `fail()` has already said everything there is to say and set the exit
    // code. Anything else reaching here is a bug in this file rather than a
    // refusal, and is reported as one -- with the same guarantee either way,
    // which is that a launcher that did not finish leaves no engine directory
    // behind for the next step to find.
    if (!(error instanceof LauncherFailure)) {
      console.log(`::error::The Achilles launcher failed unexpectedly: ${error.message}`);
      console.error(error);
      process.exitCode = 1;
    }
  }
}
