/*
 * Security mode's `pr-comment`: one proven comment on a pull request, or none.
 * pr-comment.mjs is run against a fake GitHub API (a `fetch` that keeps the
 * comments in memory), and run.mjs is run end to end with a stand-in engine and
 * a local HTTP server as GITHUB_API_URL. No engine, Docker or network.
 *
 * Run with `node --test .github/pr-comment.test.mjs`. Nothing is installed.
 */

import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';

import { findingFacts, findingIdentity, legacyCommentFingerprint } from '../finding-identity.mjs';
import { commentBody as writeComment, jobFrom, MARKER, MARKER_BEFORE, prCommentPlan, readHidden, readJobs, readWas, syncSecurityComment } from '../pr-comment.mjs';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const roots = [];
after(() => {
  for (const dir of roots) rmSync(dir, { recursive: true, force: true });
});

const RUN = 'https://github.com/acme/widgets/actions/runs/7';
const SHA = 'a'.repeat(40);
const REPO = 'acme/widgets';
/** A job as GitHub describes it to a step, in its own run unless a run is given. `matrix: undefined` is a manifest that does not pass it. */
let runs = 0;
const jobOf = ({ id = 'scan', matrix = 'null', run = String((runs += 1)), attempt = '1', step = '__achilleshq_action' } = {}) =>
  jobFrom({ GITHUB_JOB: id, GITHUB_WORKFLOW: 'CI', GITHUB_WORKFLOW_REF: `${REPO}/.github/workflows/ci.yml@refs/pull/12/merge`, GITHUB_ACTION: step, GITHUB_RUN_ID: run, GITHUB_RUN_ATTEMPT: attempt, ...(matrix === null ? {} : { CREDDA_JOB_MATRIX: matrix }) });
const commentBody = (args) => writeComment({ repository: REPO, job: jobOf(), ...args });
const securityFingerprint = (finding, result) => findingIdentity(REPO, findingFacts(finding, result));
const fixture = (path) => JSON.parse(readFileSync(new URL(`./fixtures/${path}`, import.meta.url), 'utf8'));

/** A source finding, as engine v0.1.17 and later write one. */
const regex = (line) => ({
  id: `REGEX_BLOWUP@src/parse.js:${line}`,
  language: 'javascript',
  class: 'REGEX_BLOWUP',
  cwe: 'CWE-1333',
  site: { kind: 'source', file: 'src/parse.js', line },
  sentence: 'A 30-character input takes over 2 seconds in this regular expression.',
});
const fuzzed = {
  id: 'PROTOTYPE_POLLUTION@fuzz:unflatten',
  language: 'javascript',
  class: 'PROTOTYPE_POLLUTION',
  cwe: 'CWE-1321',
  site: { kind: 'package', file: 'package.json' },
  sentence: 'Error: calling unflatten leaves a property on Object.prototype.',
  fuzz: { function: 'unflatten', seed: 1 },
};
const report = (findings) => ({ schemaVersion: 1, engineVersion: '0.1.30', installed: true, probes: [{ id: 'REGEX_BLOWUP', class: 'REGEX_BLOWUP', verdict: 'CLEAN', site: { kind: 'source' } }], findings });

/** The GitHub API, in memory: list, create and edit issue comments, and GET /user. */
function fakeGitHub({ comments = [], status = {}, viewer = null, app = null } = {}) {
  const state = { comments: comments.map((c) => ({ ...c })), requests: [], nextId: 100 };
  const reply = (code, json) => new Response(json === undefined ? null : JSON.stringify(json), { status: code });
  state.fetch = async (url, init = {}) => {
    const u = new URL(url);
    const method = init.method ?? 'GET';
    state.requests.push({ method, path: u.pathname, auth: init.headers?.authorization, redirect: init.redirect });
    if (status[method] !== undefined) return reply(status[method], { message: 'refused' });
    // What a token of an app or of a workflow gets: GraphQL names its bot, and REST refuses.
    if (u.pathname === '/graphql') return app === null ? reply(404, { message: 'Not Found' }) : reply(200, { data: { viewer: { login: app } } });
    if (method === 'GET' && u.pathname === '/user') return viewer === null ? reply(403, { message: 'Resource not accessible by integration' }) : reply(200, { login: viewer });
    if (method === 'GET' && /^\/repos\/acme\/widgets\/issues\/12\/comments$/.test(u.pathname)) {
      const page = Number(u.searchParams.get('page'));
      const per = Number(u.searchParams.get('per_page'));
      return reply(200, state.comments.slice((page - 1) * per, page * per));
    }
    if (method === 'POST' && u.pathname === '/repos/acme/widgets/issues/12/comments') {
      const c = { id: state.nextId++, body: JSON.parse(init.body).body, user: { login: 'github-actions[bot]', type: 'Bot' } };
      state.comments.push(c);
      return reply(201, c);
    }
    const edit = u.pathname.match(/^\/repos\/acme\/widgets\/issues\/comments\/([0-9]+)$/);
    if (method === 'PATCH' && edit) {
      const c = state.comments.find((x) => x.id === Number(edit[1]));
      if (!c) return reply(404, { message: 'Not Found' });
      c.body = JSON.parse(init.body).body;
      return reply(200, c);
    }
    if (method === 'DELETE' && edit) {
      state.comments = state.comments.filter((x) => x.id !== Number(edit[1]));
      return reply(204);
    }
    return reply(404, { message: 'Not Found' });
  };
  return state;
}

const sync = (gh, result, extra = {}) =>
  syncSecurityComment({ fetch: gh.fetch, apiUrl: 'https://api.github.test', token: 'ghs_secret_token', repository: 'acme/widgets', number: 12, result, runUrl: RUN, headSha: SHA, job: jobOf(), settleMs: 0, ...extra });

describe('the fingerprint in the comment', () => {
  it('is the same when the finding moves to another line', () => {
    assert.equal(securityFingerprint(regex(10), report([])), securityFingerprint(regex(212), report([])));
    assert.match(securityFingerprint(regex(10), report([])), /^creddafp[0-9a-f]{20}$/);
  });
  it('differs by class, file and function', () => {
    const base = securityFingerprint(regex(10), report([]));
    assert.notEqual(base, securityFingerprint({ ...regex(10), class: 'PATH_TRAVERSAL' }, report([])));
    assert.notEqual(base, securityFingerprint({ ...regex(10), site: { kind: 'source', file: 'src/other.js', line: 10 } }, report([])));
    const { fuzz, ...noFn } = fuzzed;
    assert.ok(fuzz);
    assert.notEqual(securityFingerprint(fuzzed, report([])), securityFingerprint(noFn, report([])));
  });
  it('differs by workspace package, read from the id prefix', () => {
    const ws = { workspace: { total: 2 }, workspaceScan: { exercised: 2 }, packages: [{ path: 'packages/a' }, { path: 'packages/b' }] };
    const a = { ...regex(3), id: 'packages/a/REGEX_BLOWUP@src/parse.js:3' };
    const b = { ...regex(3), id: 'packages/b/REGEX_BLOWUP@src/parse.js:3' };
    const fa = securityFingerprint(a, ws);
    const fb = securityFingerprint(b, ws);
    if (fa === fb) assert.fail('two packages gave one fingerprint');
  });
  it('keeps the comment the same when only line numbers moved, apart from the line shown', () => {
    const one = readHidden(commentBody({ result: report([regex(10)]), earlier: null, runUrl: RUN, headSha: SHA }));
    const two = readHidden(commentBody({ result: report([regex(99)]), earlier: null, runUrl: RUN, headSha: SHA }));
    assert.deepEqual(one, two);
  });
});

describe('prCommentPlan', () => {
  const pr = (head, base = 'acme/widgets') => ({ pull_request: { number: 12, head: { sha: SHA, repo: head === null ? null : { full_name: head } }, base: { repo: { full_name: base } } } });
  it('is silent when the input is off', () => {
    assert.deepEqual(prCommentPlan({ enabled: false, eventName: 'pull_request', event: pr('acme/widgets') }), { act: false, reason: null });
  });
  it('acts on a pull request from the same repository', () => {
    assert.deepEqual(prCommentPlan({ enabled: true, eventName: 'pull_request', event: pr('acme/widgets') }), { act: true, number: 12, headSha: SHA });
  });
  it('skips a fork, and a fork whose repository was deleted, with a reason', () => {
    for (const head of ['someone/widgets', null]) {
      const p = prCommentPlan({ enabled: true, eventName: 'pull_request', event: pr(head) });
      assert.equal(p.act, false);
      assert.match(p.reason, /comes from a fork\. GitHub gives a fork's pull request a read-only token/);
    }
  });
  it('skips other events, pull_request_target included, with a reason', () => {
    for (const eventName of ['push', 'pull_request_target', '']) {
      const p = prCommentPlan({ enabled: true, eventName, event: pr('acme/widgets') });
      assert.equal(p.act, false);
      assert.match(p.reason, /there is no pull request to comment on/);
    }
  });
});

describe('syncSecurityComment against a fake GitHub API', () => {
  it('first post: one comment, marker first, proven findings only', async () => {
    const gh = fakeGitHub();
    const r = await sync(gh, report([regex(10), fuzzed]));
    assert.equal(r.action, 'posted', r.line);
    assert.equal(gh.comments.length, 1);
    const body = gh.comments[0].body;
    assert.ok(body.startsWith(`${MARKER}\n`));
    assert.match(body, /### Achilles security: 2 proven findings/);
    assert.match(body, /\*\*REGEX_BLOWUP\*\* \(CWE-1333\) at `src\/parse\.js:10`/);
    assert.match(body, /\*\*PROTOTYPE_POLLUTION\*\* \(CWE-1321\) in the package \(through `package\.json`\) through `unflatten`/);
    assert.match(body, new RegExp(`Fingerprint \`${securityFingerprint(regex(10), {})}\``));
    assert.match(body, /calling unflatten leaves a property on Object\\\.prototype\\\./, 'the sentence, escaped, without "Error: "');
    assert.ok(body.includes(`job summary of [this run](${RUN})`));
    assert.match(body, /The pull request's head was `aaaaaaa` when this run started\./);
    assert.deepEqual(readHidden(body).proven, [securityFingerprint(regex(10), {}), securityFingerprint(fuzzed, {})]);
    assert.ok(gh.requests.every((q) => q.auth === 'Bearer ghs_secret_token' && q.redirect === 'error'));
    assert.ok(!r.line.includes('ghs_secret_token'));
  });

  it('update in place: the second run edits the same comment and posts no other', async () => {
    const gh = fakeGitHub({ comments: [{ id: 5, body: 'LGTM', user: { login: 'maintainer', type: 'User' } }] });
    await sync(gh, report([regex(10)]));
    const id = gh.comments[1].id;
    const r = await sync(gh, report([regex(40), fuzzed]));
    assert.equal(r.action, 'updated', r.line);
    assert.equal(gh.comments.length, 2);
    assert.equal(gh.comments[1].id, id);
    assert.match(gh.comments[1].body, /2 proven findings/);
    assert.match(gh.comments[1].body, /at `src\/parse\.js:40`/);
    assert.deepEqual(gh.requests.filter((q) => q.method !== 'GET').map((q) => q.method), ['POST', 'PATCH']);
  });

  it('a finding that stopped proving is named while others still prove', async () => {
    const gh = fakeGitHub();
    await sync(gh, report([regex(10), fuzzed]));
    await sync(gh, report([fuzzed]));
    const body = gh.comments[0].body;
    assert.match(body, /1 proven finding\n/);
    assert.match(body, /No longer proven on this run:\n\n- \*\*REGEX_BLOWUP\*\* \(`creddafp[0-9a-f]{20}`\) was proven on commit `aaaaaaa`\./);
  });

  it('a finding that stopped proving on a partly exercised run says it may not have been tested', async () => {
    const gh = fakeGitHub();
    await sync(gh, report([regex(10), fuzzed]));
    await sync(gh, { ...report([fuzzed]), untested: ['src/parse.js'] });
    assert.match(gh.comments[0].body, /No longer proven on this run:\n\n- .*\n\n\*\*Part of what was in scope was not exercised on this run,\*\* so a finding no longer proven may not have been tested\./);
    // A fully exercised run does not add it.
    const full = commentBody({ result: report([fuzzed]), earlier: gh.comments[0].body.replace(/^<!-- credda:proven .*$/m, `<!-- credda:proven ${securityFingerprint(regex(10), {})} -->`), runUrl: RUN, headSha: SHA });
    assert.doesNotMatch(full, /Part of what was in scope/);
  });

  it('past the listed limit, the rest are counted as findings, not as fingerprints on the summary', () => {
    const many = Array.from({ length: 22 }, (_, i) => ({ ...regex(1), site: { kind: 'source', file: `src/f${i}.js`, line: 1 } }));
    const body = commentBody({ result: report([...many, { ...many[21], site: { ...many[21].site, line: 9 } }]), earlier: null, runUrl: RUN, headSha: SHA });
    assert.match(body, /3 more proven findings are not listed here\. The job summary lists every proven finding\./);
    const one = commentBody({ result: report(many.slice(0, 21)), earlier: null, runUrl: RUN, headSha: SHA });
    assert.match(one, /1 more proven finding is not listed here\./);
  });

  it('a comment too long for GitHub lists fewer findings, counts them all and is still posted', async () => {
    const LIMIT = 65_536;
    const wordy = Array.from({ length: 20 }, (_, i) => Array.from({ length: 11 }, (_, k) => ({ ...regex(k + 1), site: { kind: 'source', file: `src/${'d-'.repeat(60)}${i}.js`, line: k + 1 }, sentence: 'x-'.repeat(400) }))).flat();
    const gh = fakeGitHub();
    assert.equal((await sync(gh, report(wordy))).action, 'posted');
    const body = gh.comments[0].body;
    assert.ok(body.length <= LIMIT, String(body.length));
    assert.match(body, /### Achilles security: 220 proven findings/);
    assert.equal((body.match(/^- \*\*REGEX_BLOWUP\*\*/gm) ?? []).length * 11 + Number(/^(\d+) more proven findings are not listed here\./m.exec(body)[1]), 220);
    assert.equal(readHidden(body).proven.length, 20, 'every fingerprint is kept');

    // Sixty legs with fifty findings each: the hidden lines alone are too long.
    const fifty = (j) => Array.from({ length: 50 }, (_, i) => pattern(1, `(a${j}x${i}+)+b`));
    const many = fakeGitHub();
    for (let j = 0; j < 60; j += 1) assert.match((await sync(many, report(fifty(j)), { job: jobOf({ matrix: `{"n":${j}}`, run: '1' }) })).action, /^(posted|updated)$/);
    assert.ok(many.comments[0].body.length <= LIMIT);
    assert.equal(readJobs(many.comments[0].body).size, 60);
  });

  it('findings the comment could not name one by one are not called gone', async () => {
    const sixty = Array.from({ length: 60 }, (_, i) => pattern(1, `(a${i}+)+b`));
    const gh = fakeGitHub();
    await sync(gh, report(sixty));
    await sync(gh, report([]));
    const body = gh.comments[0].body;
    assert.match(body, /### Achilles security: nothing proven on this run, and the earlier findings were not all tested again/);
    assert.equal((body.match(/^- \*\*REGEX_BLOWUP\*\*/gm) ?? []).length + Number(/^- and (\d+) more\.$/m.exec(body)[1]), 60);
  });

  it('a refused read names the permission and says nothing was posted', async () => {
    const gh = fakeGitHub({ status: { GET: 404 } });
    const r = await sync(gh, report([regex(1)]));
    assert.equal(r.action, 'failed');
    assert.match(r.line, /^The pull request's comments could not be read, so no comment was posted: GitHub answered 404\. The workflow needs `pull-requests: write`/);
    assert.equal(gh.comments.length, 0);
  });

  it('no post when clean and there is no earlier comment', async () => {
    const gh = fakeGitHub({ comments: [{ id: 5, body: 'LGTM', user: { login: 'maintainer', type: 'User' } }] });
    const r = await sync(gh, report([]));
    assert.equal(r.action, 'none');
    assert.equal(gh.comments.length, 1);
    assert.deepEqual(gh.requests.map((q) => q.method), ['GET']);
  });

  it('self-resolves: a clean run edits the earlier comment to say the findings no longer prove', async () => {
    const gh = fakeGitHub();
    await sync(gh, report([regex(10)]));
    const r = await sync(gh, report([]));
    assert.equal(r.action, 'updated', r.line);
    assert.equal(gh.comments.length, 1);
    const body = gh.comments[0].body;
    assert.ok(body.startsWith(MARKER));
    assert.match(body, /### Achilles security: the earlier findings no longer prove/);
    assert.ok(body.includes(`- **REGEX_BLOWUP** (\`${securityFingerprint(regex(10), {})}\`) was proven on commit \`aaaaaaa\`. On commit \`aaaaaaa\` its REGEX_BLOWUP checks ran and none proved it.`));
    assert.match(body, /That is not an audit/);
    assert.deepEqual(readHidden(body).proven, []);
    // A third clean run still names what stopped proving.
    await sync(gh, report([]));
    assert.ok(gh.comments[0].body.includes(securityFingerprint(regex(10), {})));
  });

  it('names the commit it was proven on and the commit it was tested again on', async () => {
    const before = commentBody({ result: report([regex(10)]), earlier: null, runUrl: RUN, headSha: 'a'.repeat(40) });
    const after = commentBody({ result: report([]), earlier: before, runUrl: RUN, headSha: 'b'.repeat(40) });
    assert.match(after, /was proven on commit `aaaaaaa`\. On commit `bbbbbbb` its REGEX_BLOWUP checks ran and none proved it\./);
    // A third run keeps the commit of the proof.
    const third = commentBody({ result: report([]), earlier: after, runUrl: RUN, headSha: 'c'.repeat(40) });
    assert.match(third, /was proven on commit `aaaaaaa`\. On commit `ccccccc` its/);
  });

  it('does not call a finding gone when its check abstained, timed out or never ran', () => {
    const before = commentBody({ result: report([regex(10)]), earlier: null, runUrl: RUN, headSha: 'a'.repeat(40) });
    const clean = { id: 'PATH_TRAVERSAL', class: 'PATH_TRAVERSAL', verdict: 'CLEAN', site: { kind: 'package' } };
    for (const probes of [[clean], ...['ABSTAINED', 'TIMED_OUT', 'CRASHED', 'NOT_RUN', 'CLAIMED', 'REFUSED'].map((verdict) => [clean, { id: 'REGEX_BLOWUP', class: 'REGEX_BLOWUP', verdict, site: { kind: 'source' } }])]) {
      const after = commentBody({ result: { ...report([]), probes }, earlier: before, runUrl: RUN, headSha: 'b'.repeat(40) });
      assert.doesNotMatch(after, /no longer prove/);
      assert.match(after, /not all tested again/);
      assert.match(after, /its check did not run to a clean result, so this does not show it is fixed\./);
    }
  });

  it('reads a comment an earlier version wrote, which names no class or commit', () => {
    const fp = legacyCommentFingerprint(regex(10), {});
    const old = `${MARKER}\n<!-- credda:proven ${fp} -->\n<!-- credda:gone -->\n`;
    const after = commentBody({ result: report([]), earlier: old, runUrl: RUN, headSha: SHA });
    assert.ok(after.includes(`- \`${fp}\` was proven on an earlier commit. On commit \`aaaaaaa\` it was not proven. The earlier comment does not say which check proved it, so this does not show it is fixed.`));
    assert.doesNotMatch(after, /no longer prove/);
  });

  /** The comment after `then` proved something and `now`, the next run of the same job, proved nothing. */
  const next = (then, now) => commentBody({ result: now, earlier: commentBody({ result: then, earlier: null, runUrl: RUN, headSha: 'a'.repeat(40) }), runUrl: RUN, headSha: 'b'.repeat(40) });
  const probe = (cls, more = {}) => ({ id: cls, class: cls, language: 'javascript', verdict: 'CLEAN', site: { kind: 'package', file: 'package.json' }, ...more });
  const notShown = (body, why) => {
    assert.doesNotMatch(body, /the earlier findings no longer prove/);
    assert.match(body, why);
    assert.match(body, /so this does not show it is fixed\./);
  };

  it('a clean check in another package does not take back a finding: a smaller scan, or a package that did not install', () => {
    const ws = (paths, findings, probes) => ({ ...report(findings), probes, workspaceScan: { considered: paths.length, exercised: paths.length }, packages: paths.map((path) => ({ path })) });
    const a = probe('PROTOTYPE_POLLUTION', { id: 'packages/a/PROTOTYPE_POLLUTION', package: 'packages/a' });
    const b = probe('PROTOTYPE_POLLUTION', { id: 'packages/b/PROTOTYPE_POLLUTION', package: 'packages/b' });
    const inB = { ...polluted('merge'), id: b.id, package: 'packages/b' };
    const then = ws(['packages/a', 'packages/b'], [inB], [a, { ...b, verdict: 'PROVEN' }]);
    notShown(next(then, ws(['packages/a'], [], [a])), /its check did not run to a clean result/);
    assert.match(next(then, ws(['packages/a', 'packages/b'], [], [a, b])), /the earlier findings no longer prove/);
  });

  it('nor does a clean check in the other language, or at another entry of the package', () => {
    const python = { ...polluted('load'), id: 'PATH_TRAVERSAL@py', class: 'PATH_TRAVERSAL', language: 'python' };
    notShown(next(report([python]), { ...report([]), probes: [probe('PATH_TRAVERSAL')] }), /its check did not run to a clean result/);
    assert.match(next(report([python]), { ...report([]), probes: [probe('PATH_TRAVERSAL', { id: python.id, language: 'python' })] }), /the earlier findings no longer prove/);
    const entry = { ...polluted('set'), id: 'PROTOTYPE_POLLUTION@set-deep' };
    notShown(next(report([entry]), { ...report([]), probes: [probe('PROTOTYPE_POLLUTION')] }), /its check did not run to a clean result/);
  });

  it('nor does a clean probe take back what the fuzzer proved', () => {
    notShown(next(report([fuzzed]), { ...report([]), probes: [probe('PROTOTYPE_POLLUTION')] }), /its check did not run to a clean result/);
  });

  it('another engine version that finds nothing does not say the finding is gone', () => {
    const body = next(report([regex(10)]), { ...report([]), engineVersion: '0.1.40' });
    notShown(body, /none proved it\. Engine 0\.1\.30 proved it and engine 0\.1\.40 ran now/);
    assert.match(body, /^### Achilles security: nothing proven on this run$/m);
  });

  it('a self-resolve on a run that could not exercise the code says so', async () => {
    const gh = fakeGitHub();
    await sync(gh, report([regex(10)]));
    await sync(gh, { schemaVersion: 1, installed: false, probes: [], findings: [] });
    assert.match(gh.comments[0].body, /\*\*Achilles could not exercise this repository's code\.\*\* .*says nothing about whether the code is safe/);
  });

  it('a person who pastes the marker does not get their comment edited', async () => {
    const forged = { id: 5, body: `${MARKER}\n<!-- credda:proven csec-0000000000000000 -->\nnot ours`, user: { login: 'mallory', type: 'User' } };
    const gh = fakeGitHub({ comments: [forged] });
    const r = await sync(gh, report([]));
    assert.equal(r.action, 'none');
    assert.equal(gh.comments[0].body, forged.body);
    const r2 = await sync(gh, report([regex(1)]));
    assert.equal(r2.action, 'posted');
    assert.equal(gh.comments[0].body, forged.body);
  });

  it('what another bot writes is not ours, so its hidden lines are not believed and it is not edited', async () => {
    const quoted = { id: 5, body: `${MARKER}\n<!-- credda:gone ${securityFingerprint(regex(1), {})} -->\nquoted by a helper`, user: { login: 'helper[bot]', type: 'Bot' } };
    const gh = fakeGitHub({ app: 'github-actions[bot]', comments: [quoted] });
    assert.equal((await sync(gh, report([]))).action, 'none');
    assert.equal((await sync(gh, report([regex(1)]))).action, 'posted');
    assert.deepEqual(gh.comments.map((c) => c.user.login), ['helper[bot]', 'github-actions[bot]']);
    assert.equal(gh.comments[0].body, quoted.body);
  });

  it("an app's token finds the comment its own bot wrote, also when GitHub does not say who it is", async () => {
    for (const app of ['acme-ci[bot]', null]) {
      const gh = fakeGitHub({ app, comments: [{ id: 5, body: `${MARKER}\nold`, user: { login: 'acme-ci[bot]', type: 'Bot' } }] });
      assert.equal((await sync(gh, report([regex(1)]))).action, 'updated');
      assert.equal(gh.comments.length, 1);
    }
  });

  it('a personal token finds the comment its own user wrote', async () => {
    const gh = fakeGitHub({ viewer: 'octocat', comments: [{ id: 5, body: `${MARKER}\nold`, user: { login: 'octocat', type: 'User' } }] });
    const r = await sync(gh, report([regex(1)]));
    assert.equal(r.action, 'updated');
    assert.equal(gh.comments.length, 1);
  });

  it('finds the comment past the first page', async () => {
    const filler = Array.from({ length: 100 }, (_, i) => ({ id: i + 1, body: 'chatter', user: { login: 'x', type: 'User' } }));
    const gh = fakeGitHub({ comments: [...filler, { id: 500, body: `${MARKER}\nold`, user: { login: 'github-actions[bot]', type: 'Bot' } }] });
    const r = await sync(gh, report([regex(1)]));
    assert.equal(r.action, 'updated');
    assert.equal(gh.comments.length, 101);
  });

  it('on a pull request with a great many comments it finds its own, and never adds one on every run', async () => {
    const filler = (n) => Array.from({ length: n }, (_, i) => ({ id: i + 1, body: 'chatter', user: { login: 'x', type: 'User' } }));
    const gh = fakeGitHub({ comments: filler(1200) });
    gh.nextId = 9000;
    assert.equal((await sync(gh, report([regex(1)]))).action, 'posted');
    assert.equal((await sync(gh, report([regex(1), fuzzed]))).action, 'updated');
    assert.equal(gh.comments.length, 1201);
    const huge = fakeGitHub({ comments: filler(5000) });
    const r = await sync(huge, report([regex(1)]));
    assert.equal(r.action, 'failed');
    assert.match(r.line, /^No comment was posted: this pull request has 5000 comments or more/);
    assert.equal(huge.comments.length, 5000);
  });

  it('a refused post is one line naming the permission, and never throws', async () => {
    const gh = fakeGitHub({ status: { POST: 403 } });
    const r = await sync(gh, report([regex(1)]));
    assert.equal(r.action, 'failed');
    assert.match(r.line, /GitHub answered 403\. The workflow needs `pull-requests: write`/);
    const down = await syncSecurityComment({ fetch: async () => { throw new TypeError('fetch failed'); }, apiUrl: 'https://api.github.test', token: 't0ken', repository: 'acme/widgets', number: 12, result: report([]), runUrl: RUN });
    assert.equal(down.action, 'failed');
    assert.match(down.line, /the request to GitHub failed \(TypeError\)/);
  });

  it('a rate limit is called one, and a missing permission still names the permission', async () => {
    const answer = (status, message, headers = {}) => sync({ fetch: async () => new Response(JSON.stringify({ message }), { status, headers }) }, report([regex(1)]));
    for (const r of [await answer(403, 'You have exceeded a secondary rate limit'), await answer(403, 'x', { 'x-ratelimit-remaining': '0' }), await answer(429, 'x', { 'retry-after': '60' })]) {
      assert.match(r.line, /That is a rate limit on this token, not a missing permission\. The next run tries again\./);
      assert.doesNotMatch(r.line, /pull-requests: write/);
    }
    assert.match((await answer(403, 'Resource not accessible by integration', { 'x-ratelimit-remaining': '4999' })).line, /needs `pull-requests: write`/);
  });

  it('hostile text from the scanned repository cannot write a hidden line or markup', () => {
    const hostile = { ...regex(1), site: { kind: 'source', file: 'a\n<!-- credda:proven csec-1111111111111111 -->', line: 1 }, sentence: '<!-- credda:gone csec-2222222222222222 --> [x](https://evil.test)' };
    const body = commentBody({ result: report([hostile]), earlier: null, runUrl: RUN, headSha: SHA });
    assert.deepEqual(readHidden(body), { proven: [securityFingerprint(hostile, {})], gone: [] });
    assert.doesNotMatch(body, /\]\(https:\/\/evil/);
  });
});

describe('text in the comment', () => {
  it('a control, a direction mark or half a character is shown as a mark, and the fingerprint still tells the names apart', () => {
    const at = (file) => ({ ...regex(1), site: { kind: 'source', file, line: 1 }, sentence: `Error: a\u0000b\u001b[31m \u202eback ${file}` });
    const body = commentBody({ result: report([at('src/\u202egnp.js'), at('src/\ufffdgnp.js'), at(`${'a'.repeat(199)}\u{1f600}`)]), earlier: null, runUrl: RUN, headSha: SHA });
    assert.doesNotMatch(body, /[\u0000-\u0009\u000b-\u001f\u202a-\u202e\u2066-\u2069]/);
    assert.doesNotMatch(body, /\p{Cs}/u);
    assert.match(body, /at `src\/\ufffdgnp\.js:1`/);
    assert.equal(readHidden(body).proven.length, 3);
  });

  it('a name or a number in the sentence is not a mention or a link, and other text is left alone', () => {
    const body = commentBody({ result: report([{ ...regex(1), sentence: 'Pattern: /(.+)@example.com #12 a@(b)# c/' }]), earlier: null, runUrl: RUN, headSha: SHA });
    assert.doesNotMatch(body, /@[A-Za-z0-9]|#[0-9]/);
    assert.ok(body.includes('\\@\u200bexample\\.com \\#\u200b12 a\\@\\(b\\)\\# c'));
  });
});

/* ------------------------------- one identity ------------------------------- */

/** A regular expression finding in the engine's own words, with its pattern, as workspace-findings.json has two. */
const pattern = (line, source, ms = 1234) => ({
  ...regex(line),
  sentence: `Error: This pattern's cost explodes with the length of its input. At 2000 characters it took ${ms}ms. The input is "a" repeated, then "!". Pattern: /${source}/`,
});
/** A package finding in the words of engine v0.1.31's witness. */
const polluted = (fn, via = '__proto__') => ({
  id: 'PROTOTYPE_POLLUTION',
  language: 'javascript',
  class: 'PROTOTYPE_POLLUTION',
  cwe: 'CWE-1321',
  site: { kind: 'package', file: 'package.json' },
  sentence: `Calling \`${fn}\` once with an input through \`${via}\` leaves a property on Object.prototype under a key only that input named; the same call through an ordinary key did not, and loading the package alone did not. Witnessed in two fresh processes, each with its own key. First: ${fn} fn(payload).`,
});
const injected = (arg) => ({
  ...polluted('run'),
  id: 'INJECTION_TO_EXECUTION',
  class: 'INJECTION_TO_EXECUTION',
  sentence: `An injection REACHED EXECUTION: calling \`run\` once with a payload in ${arg} form 2 created a file only that payload named, in a directory the package could not list; the same value passed as plain data created nothing.`,
});
const first = (findings, earlier = null, sha = SHA) => commentBody({ result: report(findings), earlier, runUrl: RUN, headSha: sha });

describe('one identity: what changes it and what does not', () => {
  const id = (f) => securityFingerprint(f, report([]));

  it('survives a moved line and new timings, on the two findings of one report', () => {
    const r = fixture('security-workspace/workspace-findings.json');
    const later = structuredClone(r);
    for (const f of later.findings) {
      f.id = f.id.replace(/:\d+$/, ':999');
      f.site.line = 999;
      f.sentence = f.sentence.replace(/\d+ms/g, '77ms');
    }
    const ids = (x) => x.findings.map((f) => securityFingerprint(f, x));
    assert.deepEqual(ids(later), ids(r));
    assert.equal(new Set(ids(r)).size, 2);
  });

  it('two patterns in one file are two flaws, and neither hides the other', () => {
    const both = first([pattern(10, '(a+)+b'), pattern(40, '(c+)+d')]);
    assert.equal(readHidden(both).proven.length, 2);
    assert.doesNotMatch(both, /findings here/);
  });

  it('two flaws of one function are two when the engine states another way in', () => {
    assert.notEqual(id(polluted('merge')), id(polluted('merge', 'constructor.prototype')));
    assert.notEqual(id(injected('argument #0, command')), id(injected('argument #1, command')));
    assert.notEqual(id(injected('argument #0, command')), id(injected('argument #0, code')));
    const traversal = (form) => ({ ...polluted('Store'), id: 'PATH_TRAVERSAL', class: 'PATH_TRAVERSAL', sentence: `A library write call reached a file OUTSIDE its base: the store \`Store\`, made with new C(base), a write through ${form}, wrote a file named with a value only that call carried outside the directory it was made with` });
    assert.equal(new Set(['the dotdot form', 'the null-byte form', 'every traversing form'].map((f) => id(traversal(f)))).size, 3);
    // How the call was made can change without the flaw changing, so it is not in the identity.
    assert.equal(id(polluted('merge')), id({ ...polluted('merge'), sentence: polluted('merge').sentence.replace('fn(payload)', 'fn({}, payload)') }));
    assert.equal(id(injected('argument #0, command')), id({ ...injected('argument #0, command'), sentence: injected('argument #0, command').sentence.replace('form 2', 'form 5') }));
  });

  it('reads the export from each report that names one', () => {
    const facts = (path, i = 0) => {
      const r = fixture(path);
      return findingFacts(r.findings[i], r);
    };
    assert.deepEqual(facts('finding-identity/flat.json'), { class: 'PROTOTYPE_POLLUTION', language: 'js', package: '', place: '', name: 'unflatten', way: '__proto__', pattern: '' });
    assert.deepEqual([facts('finding-identity/minimist.json').name, facts('finding-identity/minimist.json').way], ['<default>', 'constructor.prototype']);
    assert.deepEqual([facts('security-reach/ts-xss.json').name, facts('security-reach/ts-xss.json').way], ['renderSearchPage', 'argument #0']);
    const regexes = facts('security-workspace/workspace-findings.json');
    assert.deepEqual([regexes.package, regexes.place, regexes.pattern], ['tools/catalog', 'file tools/catalog/readCatalog.mjs', '/(a+)+\\/a\\.b$/']);
  });

  it('the sentences it reads were written by the engine this action runs', () => {
    // On an engine bump: run the new engine on these packages, check that the export and the way in are still read, then
    // replace the three reports. A new wording would give every finding a new identity, and a second issue.
    const { version } = JSON.parse(readFileSync(join(ROOT, 'engine.lock.json'), 'utf8'));
    for (const name of ['flat', 'minimist', 'adm-zip']) assert.equal(`v${fixture(`finding-identity/${name}.json`).engineVersion}`, version);
  });

  it('cannot name an export for archive traversal, so it claims none', () => {
    const r = fixture('finding-identity/adm-zip.json');
    assert.deepEqual(findingFacts(r.findings[0], r), { class: 'ARCHIVE_TRAVERSAL', language: 'js', package: '', place: '', name: '', way: '', pattern: '' });
    // "First:" in an older archive sentence is a file the exploit wrote, with a new name on each run. It is not an export.
    const old = (file) => ({ ...r.findings[0], sentence: `Extracting an archive into a directory wrote 2 file(s) OUTSIDE it. First: ../${file}, relative to the target.` });
    assert.equal(id(old('a1b2')), id(old('c3d4')));
  });

  it('a fuzz proof and a probe proof on one export are one finding, as the engine folds them', () => {
    const r = fixture('security-reach/flat-vulnerable.json');
    const [probe, fuzz, memory] = r.findings.map((f) => securityFingerprint(f, r));
    assert.equal(probe, fuzz);
    assert.notEqual(probe, memory);
    // The same probe proof, with the fuzz proof folded in on one run and not on the next.
    assert.equal(id({ ...polluted('merge'), alsoFuzz: { function: 'merge', root: 'index.js:walk' } }), id(polluted('merge')));
  });

  it('the place is the subpath entry when the engine probed one, and not how a finding was found', () => {
    const at = (entry) => id({ ...polluted('<default>'), id: `PROTOTYPE_POLLUTION@${entry}` });
    assert.equal(new Set([id(polluted('<default>')), at('set'), at('utils/set-deep')]).size, 3);
    assert.equal(at('py'), id(polluted('<default>')));
  });

  it('the root of a workspace keeps the identity it has as a report of one package', () => {
    const ws = { ...report([]), workspaceScan: { total: 2, exercised: 2 }, packages: [{ path: '.' }, { path: 'packages/a' }] };
    assert.equal(securityFingerprint(polluted('merge'), ws), id(polluted('merge')));
  });

  it('text from the repository cannot move from one part into another', () => {
    const r = (file, sentence) => ({ ...regex(1), site: { kind: 'source', file, line: 1 }, sentence });
    assert.notEqual(id(r('a.js\n', 'x')), id(r('a.js', '\nx')));
  });

  it('the order of the findings and the loss of one change no identity', () => {
    const all = [pattern(10, '(a+)+b'), regex(20), regex(60), polluted('merge'), fuzzed];
    const ids = (findings) => readHidden(first(findings)).proven;
    const whole = ids(all);
    assert.equal(whole.length, 4, 'the two findings with no pattern share one');
    assert.deepEqual(ids([...all].reverse()).sort(), [...whole].sort());
    for (let i = 0; i < all.length; i += 1) {
      const left = ids(all.filter((_, j) => j !== i));
      assert.ok(left.every((fp) => whole.includes(fp)), `without finding ${i}, the others keep theirs`);
      assert.equal(left.length, i === 1 || i === 2 ? 4 : 3);
    }
  });
});

describe('findings the report does not tell apart', () => {
  it('are counted and each place is shown', () => {
    const body = first([regex(10), regex(40)]);
    assert.equal(readHidden(body).proven.length, 1);
    assert.match(body, /### Achilles security: 2 proven findings/);
    assert.match(body, /\*\*2 findings here\.\*\* The report does not tell them apart, so they share one fingerprint\./);
    assert.match(body, /\n {2}- at `src\/parse\.js:10`: /);
    assert.match(body, /\n {2}- at `src\/parse\.js:40`: /);
  });

  it('are still counted when there are more than the comment places', () => {
    const body = first(Array.from({ length: 13 }, (_, i) => regex(i + 1)));
    assert.match(body, /\*\*13 findings here\.\*\*/);
    assert.match(body, /\n {2}- and 3 more, on the job summary\./);
  });

  it('keep the same identity when one of them goes', () => {
    assert.deepEqual(readHidden(first([regex(40)])).proven, readHidden(first([regex(10), regex(40)])).proven);
  });
});

describe('a comment written before finding-identity.mjs', () => {
  const { filed } = fixture('finding-identity/filed-before.json');
  const reports = { workspace: 'security-workspace/workspace-findings.json', flat: 'finding-identity/flat.json', minimist: 'finding-identity/minimist.json', 'adm-zip': 'finding-identity/adm-zip.json' };

  for (const [name, path] of Object.entries(reports)) {
    it(`${name}: the next run edits it and calls nothing gone`, async () => {
      const result = fixture(path);
      for (const f of result.findings) if (f.site.kind === 'source') f.site.line += 12;
      assert.match(filed[name].comment, /csec-[0-9a-f]{16}/);
      const gh = fakeGitHub({ comments: [{ id: 5, body: filed[name].comment, user: { login: 'github-actions[bot]', type: 'Bot' } }] });
      const r = await sync(gh, result);
      assert.equal(r.action, 'updated', r.line);
      assert.equal(gh.comments.length, 1);
      const hidden = readHidden(gh.comments[0].body);
      assert.deepEqual(hidden.proven, result.findings.map((f) => securityFingerprint(f, result)));
      assert.deepEqual(hidden.gone, []);
      assert.doesNotMatch(gh.comments[0].body, /No longer proven|csec-/);
    });
  }

  it('is taken over once, and one the older code writes after that is left to it', async () => {
    const bot = { login: 'github-actions[bot]', type: 'Bot' };
    const gh = fakeGitHub({ comments: [{ id: 5, body: filed.flat.comment, user: bot }] });
    assert.ok(filed.flat.comment.startsWith(MARKER_BEFORE));
    await sync(gh, fixture(reports.flat));
    // The older code looks for its own marker and reads none of these fingerprints, so it must not find this comment.
    assert.ok(gh.comments[0].body.startsWith(`${MARKER}\n`) && !gh.comments[0].body.startsWith(MARKER_BEFORE));
    gh.comments.unshift({ id: 4, body: filed.flat.comment, user: bot });
    await sync(gh, fixture(reports.minimist));
    assert.equal(gh.comments[0].body, filed.flat.comment);
    assert.match(gh.comments[1].body, /Calling \\`\\<default\\>\\` once/);
  });

  it('a finding that is gone keeps the value the old comment gave it', () => {
    const body = commentBody({ result: report([]), earlier: filed.flat.comment, runUrl: RUN, headSha: 'b'.repeat(40) });
    const [old] = readHidden(filed.flat.comment).proven;
    assert.deepEqual(readHidden(body).gone, [old]);
    assert.match(body, new RegExp(`\\*\\*PROTOTYPE_POLLUTION\\*\\* \\(\`${old}\`\\) was proven on commit \`aaaaaaa\``));
  });

  it('another export with the same old value is a new finding, and the old one is said to be gone', () => {
    const body = commentBody({ result: report([polluted('merge')]), earlier: filed.flat.comment, runUrl: RUN, headSha: 'b'.repeat(40) });
    assert.deepEqual(readHidden(body).gone, readHidden(filed.flat.comment).proven);
    assert.match(body, /No longer proven on this run:/);
  });
});

/* --------------------------- several jobs, one comment --------------------------- */

describe('jobs that share one comment', () => {
  const A = 'a'.repeat(40);
  const B = 'b'.repeat(40);
  const clean = report([]);
  const X = report([regex(10)]);
  const heading = (gh) => /^### .*$/m.exec(gh.comments[0].body)[0];
  const proves = (gh, finding, result = clean) => readHidden(gh.comments[0].body).proven.includes(securityFingerprint(finding, result));
  const ALL_CLEAR = /no longer prove|none proved it\.(?! If another job proved it, it may not be fixed\.)/;
  /** Two jobs, as two rows of `needs`-free jobs, two legs of a matrix the manifest passes, and two legs it does not. */
  const pairs = {
    'two jobs': [{ id: 'node' }, { id: 'browser' }],
    'two matrix legs, matrix known': [{ matrix: '{\n  "node": 18\n}' }, { matrix: '{\n  "node": 20\n}' }],
    'two matrix legs, matrix not passed': [{ matrix: null }, { matrix: null }],
  };

  for (const [name, [one, two]] of Object.entries(pairs)) {
    it(`${name}: a clean job does not take back what the other proved on the same commit`, async () => {
      for (const order of [[one, two], [two, one]]) {
        const gh = fakeGitHub();
        for (const j of order) await sync(gh, j === one ? X : clean, { job: jobOf({ ...j, run: 'r1' }) });
        assert.equal(gh.comments.length, 1);
        assert.equal(heading(gh), '### Achilles security: 1 proven finding');
        assert.ok(proves(gh, regex(10)));
        assert.doesNotMatch(gh.comments[0].body, ALL_CLEAR);
      }
    });

    it(`${name}: nor on the next commit, whichever comes first, and not even when the other never reports`, async () => {
      for (const order of [[one, two], [two, one], [two]]) {
        const gh = fakeGitHub();
        for (const j of [one, two]) await sync(gh, j === one ? X : clean, { job: jobOf({ ...j, run: 'r1' }), headSha: A });
        for (const j of order) {
          await sync(gh, j === one ? X : clean, { job: jobOf({ ...j, run: 'r2' }), headSha: B });
          assert.doesNotMatch(gh.comments[0].body, ALL_CLEAR);
        }
        if (order.includes(one)) {
          assert.equal(heading(gh), '### Achilles security: 1 proven finding');
          assert.ok(proves(gh, regex(10)));
        }
      }
    });
  }

  it('the job that proved it is the one that says it no longer proves', async () => {
    const gh = fakeGitHub();
    await sync(gh, X, { job: jobOf({ id: 'node', run: 'r1' }), headSha: A });
    await sync(gh, report([polluted('merge')]), { job: jobOf({ id: 'browser', run: 'r1' }), headSha: A });
    assert.equal(heading(gh), '### Achilles security: 2 proven findings');
    await sync(gh, clean, { job: jobOf({ id: 'node', run: 'r2' }), headSha: B });
    assert.equal(heading(gh), '### Achilles security: 1 proven finding');
    assert.match(gh.comments[0].body, /No longer proven on this run:\n\n- \*\*REGEX_BLOWUP\*\* \(`creddafp[0-9a-f]{20}`\) was proven on commit `aaaaaaa`\. On commit `bbbbbbb` its REGEX_BLOWUP checks ran and none proved it\.\n/);
    assert.match(gh.comments[0].body, / {2}Proven by job `CI \/ browser` on commit `aaaaaaa`\. No job has proven it again on commit `bbbbbbb` yet\./);
    const pollution = { ...clean, probes: [...clean.probes, { id: 'PROTOTYPE_POLLUTION', class: 'PROTOTYPE_POLLUTION', verdict: 'CLEAN' }] };
    await sync(gh, pollution, { job: jobOf({ id: 'browser', run: 'r2' }), headSha: B });
    assert.equal(heading(gh), '### Achilles security: the earlier findings no longer prove');
    assert.equal((gh.comments[0].body.match(/none proved it\./g) ?? []).length, 2);
  });

  it('a finding two jobs prove is one entry that names both, and stays while one of them proves it', async () => {
    const gh = fakeGitHub();
    const leg = (node, run) => jobOf({ matrix: JSON.stringify({ node }), run });
    await sync(gh, X, { job: leg(18, 'r1'), headSha: A });
    await sync(gh, X, { job: leg(20, 'r1'), headSha: A });
    assert.equal(heading(gh), '### Achilles security: 1 proven finding');
    assert.equal((gh.comments[0].body.match(/\*\*REGEX_BLOWUP\*\*/g) ?? []).length, 1);
    assert.match(gh.comments[0].body, / {2}Proven by job `CI \/ scan \(18\)` on commit `aaaaaaa`, job `CI \/ scan \(20\)` on commit `aaaaaaa`\.\n/);
    await sync(gh, clean, { job: leg(18, 'r2'), headSha: B });
    assert.equal(heading(gh), '### Achilles security: 1 proven finding');
    assert.ok(proves(gh, regex(10)));
    assert.doesNotMatch(gh.comments[0].body, ALL_CLEAR);
  });

  it('keeps the words of an entry another job wrote, and lists it once however often it is rewritten', async () => {
    const gh = fakeGitHub();
    await sync(gh, X, { job: jobOf({ id: 'node', run: 'r1' }) });
    const entry = /- \*\*REGEX_BLOWUP\*\*[^\n]*\n[^\n]*\n[^\n]*/.exec(gh.comments[0].body)[0];
    for (let i = 0; i < 4; i += 1) await sync(gh, report([fuzzed]), { job: jobOf({ id: 'browser' }) });
    assert.equal(gh.comments[0].body.replace(/^ {2}Proven by .*\n/gm, '').split(entry).length, 2);
    assert.equal((gh.comments[0].body.match(/ {2}Proven by job `CI \/ node`/g) ?? []).length, 1);
  });

  it('one job alone, known to be no matrix, reads as before: no job is named', async () => {
    const gh = fakeGitHub();
    await sync(gh, X, { headSha: A });
    assert.doesNotMatch(gh.comments[0].body, /Proven by job/);
    await sync(gh, clean, { headSha: B });
    assert.equal(heading(gh), '### Achilles security: the earlier findings no longer prove');
  });

  it('when the manifest does not pass the matrix, a clean run says what it does not know', async () => {
    const gh = fakeGitHub();
    await sync(gh, X, { job: jobOf({ matrix: null }), headSha: A });
    await sync(gh, clean, { job: jobOf({ matrix: null }), headSha: B });
    assert.equal(heading(gh), '### Achilles security: nothing proven on this run');
    assert.match(gh.comments[0].body, /none proved it\. If another job proved it, it may not be fixed\./);
  });

  it('the first run that knows its matrix takes over what it wrote before it did', async () => {
    const gh = fakeGitHub();
    await sync(gh, X, { job: jobOf({ matrix: null }), headSha: A });
    await sync(gh, X, { job: jobOf({ matrix: '{"node":18}' }), headSha: B });
    assert.equal(heading(gh), '### Achilles security: 1 proven finding');
    assert.doesNotMatch(gh.comments[0].body, /has not|No job has proven it again/);
  });

  it('two copies of one job that look alike, such as a reusable workflow called twice, are never sure for each other', async () => {
    const gh = fakeGitHub();
    const copy = (run) => ({ job: jobOf({ run }) });
    await sync(gh, X, { ...copy('r1'), headSha: A });
    await sync(gh, X, { ...copy('r1'), headSha: A });
    await sync(gh, clean, { ...copy('r2'), headSha: B });
    assert.doesNotMatch(gh.comments[0].body, ALL_CLEAR);
    assert.equal(heading(gh), '### Achilles security: nothing proven on this run');
    // A copy that proves nothing is noticed as well, when it ends after the one that proved something.
    const late = fakeGitHub();
    await sync(late, X, { ...copy('r1'), headSha: A });
    await sync(late, clean, { ...copy('r1'), headSha: A });
    await sync(late, clean, { ...copy('r2'), headSha: B });
    assert.doesNotMatch(late.comments[0].body, ALL_CLEAR);
  });

  it('a second attempt of the same run is a new answer from the same job', async () => {
    const gh = fakeGitHub();
    await sync(gh, X, { job: jobOf({ run: 'r1', attempt: '1' }) });
    await sync(gh, clean, { job: jobOf({ run: 'r1', attempt: '2' }) });
    assert.equal(heading(gh), '### Achilles security: the earlier findings no longer prove');
  });

  it('an older run, re-run or slow, does not take back what a newer run proved', async () => {
    const gh = fakeGitHub();
    await sync(gh, X, { job: jobOf({ run: '900' }), headSha: B });
    const before = gh.comments[0].body;
    for (const result of [clean, report([fuzzed])]) {
      const r = await sync(gh, result, { job: jobOf({ run: '700', attempt: '2' }), headSha: A });
      assert.equal(r.action, 'unchanged');
      assert.match(r.line, /^A newer run of this job wrote the Achilles comment on the pull request, so this older run left it as it is\./);
      assert.equal(gh.comments[0].body, before);
    }
    // A force push to older code is a newer run, and its word stands.
    await sync(gh, clean, { job: jobOf({ run: '901' }), headSha: A });
    assert.equal(heading(gh), '### Achilles security: the earlier findings no longer prove');
  });

  it('an older run of one job does not say that a newer run of another was not repeated', async () => {
    const gh = fakeGitHub();
    await sync(gh, X, { job: jobOf({ id: 'node', run: '900' }), headSha: B });
    await sync(gh, report([fuzzed]), { job: jobOf({ id: 'browser', run: '700' }), headSha: A });
    assert.equal(heading(gh), '### Achilles security: 2 proven findings');
    assert.doesNotMatch(gh.comments[0].body, /No job has proven it again/);
  });

  it('a clean job leaves the comment of another job as it is, and the log says so', async () => {
    const gh = fakeGitHub();
    await sync(gh, X, { job: jobOf({ id: 'node' }) });
    const r = await sync(gh, clean, { job: jobOf({ id: 'browser' }) });
    assert.equal(r.action, 'unchanged');
    assert.match(r.line, /^This job proved nothing\. The Achilles comment on the pull request holds what another job proved/);
    assert.deepEqual(gh.requests.map((q) => q.method), ['GET', 'POST', 'GET', 'GET'], 'the second job only read');
  });

  /** Holds each job's first request back until every job has made one, so all of them read before any of them writes. */
  const together = async (gh, calls) => {
    let waiting = 0;
    let go;
    const all = new Promise((open) => { go = open; });
    return Promise.all(calls.map(([result, extra]) => {
      let first = true;
      const fetch = async (url, init) => {
        const answer = await gh.fetch(url, init);
        if (first) {
          first = false;
          waiting += 1;
          if (waiting === calls.length) go();
          await all;
        }
        return answer;
      };
      return sync({ fetch }, result, extra);
    }));
  };

  it('jobs that post at the same moment end with one comment that holds them all', async () => {
    const gh = fakeGitHub();
    const ids = ['one', 'two', 'three'];
    const findings = [regex(10), fuzzed, { ...regex(10), site: { kind: 'source', file: 'src/other.js', line: 1 } }];
    const said = await together(gh, ids.map((id, i) => [report([findings[i]]), { job: jobOf({ id, run: 'r1' }) }]));
    assert.ok(said.every((r) => r.action === 'posted' || r.action === 'updated'), JSON.stringify(said));
    assert.equal(gh.comments.length, 1);
    assert.equal(heading(gh), '### Achilles security: 3 proven findings');
    for (const f of findings) assert.ok(proves(gh, f));
  });

  it('two matrix legs that post at the same moment end with one comment, also when the matrix is not passed', async () => {
    const gh = fakeGitHub();
    await together(gh, [[X, { job: jobOf({ matrix: null, run: 'r1' }) }], [report([regex(10), fuzzed]), { job: jobOf({ matrix: null, run: 'r1' }) }]]);
    assert.equal(gh.comments.length, 1);
    assert.equal(heading(gh), '### Achilles security: 2 proven findings');
  });

  it('a job whose words were written over puts them back', async () => {
    const gh = fakeGitHub();
    await sync(gh, report([polluted('old')]), { job: jobOf({ id: 'zero', run: 'r0' }) });
    await together(gh, [[X, { job: jobOf({ id: 'one', run: 'r1' }) }], [report([fuzzed]), { job: jobOf({ id: 'two', run: 'r1' }) }]]);
    assert.equal(gh.comments.length, 1);
    for (const f of [regex(10), fuzzed, polluted('old')]) assert.ok(proves(gh, f));
  });

  it('looks once after a write, and stops there when nothing was lost', async () => {
    const gh = fakeGitHub();
    await sync(gh, X);
    assert.deepEqual(gh.requests.map((q) => q.method), ['GET', 'POST', 'GET']);
    // A look that fails does not turn a comment that was posted into a failure.
    const down = fakeGitHub();
    let calls = 0;
    const r = await sync({ fetch: (url, init) => ((calls += 1) > 2 ? Promise.reject(new TypeError('fetch failed')) : down.fetch(url, init)) }, X);
    assert.equal(r.action, 'posted');
  });

  /** Puts back what the comment held before this job's write, as a job that read it earlier does, for the first `times` writes. */
  const overwriting = (gh, times) => {
    let left = times;
    return {
      fetch: async (url, init = {}) => {
        const before = init.method === 'PATCH' ? gh.comments[0].body : null;
        const answer = await gh.fetch(url, init);
        if (before !== null && (left -= 1) >= 0) gh.comments[0].body = before;
        return answer;
      },
    };
  };

  it('keeps trying while many other jobs write over it, and says so when it could not', async () => {
    const gh = fakeGitHub();
    await sync(gh, report([fuzzed]), { job: jobOf({ id: 'zero' }) });
    const r = await sync(overwriting(gh, 6), X, { job: jobOf({ id: 'one' }) });
    assert.equal(r.action, 'updated');
    assert.ok(proves(gh, regex(10)) && proves(gh, fuzzed));
    const never = fakeGitHub();
    await sync(never, report([fuzzed]), { job: jobOf({ id: 'zero' }) });
    const lost = await sync(overwriting(never, Infinity), X, { job: jobOf({ id: 'one' }) });
    assert.equal(lost.action, 'failed');
    assert.match(lost.line, /^Other jobs wrote over the Achilles comment .* it may not list what this job proved\. The job summary does\. This run is unaffected\.$/);
  });

  it('a comment deleted while this job was writing is posted again', async () => {
    const gh = fakeGitHub();
    await sync(gh, X, { job: jobOf({ run: '1' }) });
    let deleted = false;
    const r = await sync({
      fetch: (url, init = {}) => {
        if (init.method === 'PATCH' && !deleted) {
          deleted = true;
          gh.comments = [];
        }
        return gh.fetch(url, init);
      },
    }, report([regex(10), fuzzed]), { job: jobOf({ run: '2' }) });
    assert.equal(r.action, 'posted', r.line);
    assert.equal(gh.comments.length, 1);
    assert.equal(heading(gh), '### Achilles security: 2 proven findings');
  });

  it('one answer that did not come, or a 502, is tried once more and never makes two comments', async () => {
    const down = { drop: () => Promise.reject(new TypeError('fetch failed')), 502: () => new Response('<html>Bad gateway</html>', { status: 502 }) };
    for (const fail of Object.values(down)) {
      for (const method of ['GET', 'POST', 'PATCH']) {
        for (const arrived of [false, true]) {
          const gh = fakeGitHub();
          if (method === 'PATCH') await sync(gh, report([polluted('old')]), { job: jobOf({ run: '1' }) });
          let left = 1;
          const flaky = async (url, init = {}) => {
            if ((init.method ?? 'GET') !== method || (left -= 1) < 0) return gh.fetch(url, init);
            // The write can have arrived although its answer did not.
            if (arrived) await gh.fetch(url, init);
            return fail();
          };
          const r = await sync({ fetch: flaky }, X, { job: jobOf({ run: '2' }) });
          assert.equal(r.action, method === 'PATCH' ? 'updated' : 'posted', `${method}: ${r.line}`);
          assert.equal(gh.comments.length, 1);
          assert.ok(proves(gh, regex(10)));
          assert.equal(readJobs(gh.comments[0].body).get(jobOf().key).shared, false, 'its own write is not taken for another job');
        }
      }
      const gone = await sync({ fetch: fail }, X);
      assert.equal(gone.action, 'failed');
      assert.match(gone.line, /This run is unaffected\.$/);
    }
  });

  it('a comment a person edited in the browser, which leaves \\r\\n ends, keeps what each job wrote', async () => {
    const gh = fakeGitHub();
    await sync(gh, report([polluted('merge')]), { job: jobOf({ id: 'node' }) });
    gh.comments[0].body = gh.comments[0].body.replace('### Achilles', 'We are on it.\n\n### Achilles').replaceAll('\n', '\r\n');
    await sync(gh, X, { job: jobOf({ id: 'browser' }) });
    const body = gh.comments[0].body;
    assert.equal(heading(gh), '### Achilles security: 2 proven findings');
    assert.match(body, /\*\*PROTOTYPE_POLLUTION\*\* .*\n {2}Fingerprint .*\n {2}Proven by job `CI \/ node` .*\n {2}Calling /);
    assert.doesNotMatch(body, /not listed here/);
  });

  it('a comment whose hidden lines a person deleted still holds the findings it shows', async () => {
    const gh = fakeGitHub();
    await sync(gh, report([polluted('merge')]), { job: jobOf({ id: 'node' }) });
    gh.comments[0].body = gh.comments[0].body.split('\n').filter((l, i) => i === 0 || !l.startsWith('<!--')).join('\n');
    await sync(gh, X, { job: jobOf({ id: 'browser' }) });
    assert.equal(heading(gh), '### Achilles security: 1 proven finding');
    assert.match(gh.comments[0].body, /No longer proven on this run:\n\n- `creddafp[0-9a-f]{20}` was proven on an earlier commit\. .* does not say which check proved it, so this does not show it is fixed\./);
  });

  it('a file name with a line separator in it is not read as a hidden line', () => {
    const fp = securityFingerprint(polluted('merge'), {});
    for (const gap of ['\u2028', '\u2029', '\r']) {
      const file = `a${gap}<!-- credda:was ${fp} PATH_TRAVERSAL ${'d'.repeat(40)} -->${gap}b.js`;
      const body = first([polluted('merge'), { ...regex(1), site: { kind: 'source', file, line: 1 } }]);
      assert.deepEqual({ cls: readWas(body).get(fp).cls, sha: readWas(body).get(fp).sha }, { cls: 'PROTOTYPE_POLLUTION', sha: SHA });
    }
  });

  it('a job or matrix name cannot close the hidden line or form markup', async () => {
    const gh = fakeGitHub();
    const evil = jobFrom({ GITHUB_JOB: 'x', GITHUB_WORKFLOW: 'a --> <b>`[x](https://evil.test)', CREDDA_JOB_MATRIX: '{"v":"--> <!-- credda:proven csec-1111111111111111 -->"}', GITHUB_RUN_ID: '1' });
    await sync(gh, X, { job: evil });
    await sync(gh, report([fuzzed]), { job: jobOf() });
    const body = gh.comments[0].body;
    assert.equal(readHidden(body).proven.length, 2);
    const hidden = /^<!-- credda:jobs (.*) -->$/m.exec(body)[1];
    assert.doesNotMatch(hidden, /[-<>]/);
    assert.equal(JSON.parse(hidden)[evil.key].name, evil.name);
  });
});

/* ---------------------------- run.mjs end to end ---------------------------- */

/** run.mjs in security mode, with a stand-in engine and a local GitHub API. */
async function runSecurity({ findings, event, eventName = 'pull_request', prComment = 'true', ghStatus = {} }) {
  const root = mkdtempSync(join(tmpdir(), 'credda-prc-'));
  roots.push(root);
  const engine = join(root, 'engine');
  mkdirSync(join(engine, 'bundle'), { recursive: true });
  writeFileSync(join(engine, 'bundle', 'reef.mjs'), [
    "import { writeFileSync } from 'node:fs';",
    "import { join } from 'node:path';",
    'const args = process.argv.slice(2);',
    "const out = args[args.indexOf('--out') + 1];",
    `writeFileSync(join(out, 'security.json'), JSON.stringify(${JSON.stringify(report(findings))}));`,
    '',
  ].join('\n'));
  const eventPath = join(root, 'event.json');
  writeFileSync(eventPath, JSON.stringify(event));
  const ws = join(root, 'ws');
  mkdirSync(ws);
  const output = join(root, 'output');
  writeFileSync(output, '');
  writeFileSync(join(root, 'summary.md'), '');

  const gh = fakeGitHub({ status: ghStatus });
  const server = createServer(async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const r = await gh.fetch(`http://local${req.url}`, { method: req.method, headers: { authorization: req.headers.authorization }, body: Buffer.concat(chunks).toString('utf8') });
    res.writeHead(r.status, { 'content-type': 'application/json' });
    res.end(await r.text());
  });
  await new Promise((done) => server.listen(0, '127.0.0.1', done));
  const { port } = server.address();
  try {
    const child = spawn(process.execPath, [join(ROOT, 'run.mjs')], {
      env: {
        PATH: process.env.PATH,
        CREDDA_MODE: 'security',
        CREDDA_PR_COMMENT: prComment,
        CREDDA_ACTION_ROOT: ROOT,
        CREDDA_ENGINE_ROOT: engine,
        GITHUB_WORKSPACE: ws,
        RUNNER_TEMP: join(root, 'tmp'),
        GITHUB_OUTPUT: output,
        GITHUB_STEP_SUMMARY: join(root, 'summary.md'),
        GITHUB_REPOSITORY: 'acme/widgets',
        GITHUB_RUN_ID: '7',
        GITHUB_EVENT_NAME: eventName,
        GITHUB_EVENT_PATH: eventPath,
        GITHUB_API_URL: `http://127.0.0.1:${port}`,
        GH_TOKEN: 'ghs_secret_token',
        CREDDA_METERING_URL: '',
      },
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d) => { stdout += d; });
    child.stderr.on('data', (d) => { stderr += d; });
    const status = await new Promise((done) => child.on('close', done));
    return { status, stdout, stderr, gh, outputs: readFileSync(output, 'utf8') };
  } finally {
    server.close();
  }
}

const prEvent = (head) => ({ pull_request: { number: 12, head: { sha: SHA, repo: { full_name: head } }, base: { repo: { full_name: 'acme/widgets' } } } });

describe('run.mjs with pr-comment', () => {
  it('posts the one comment on a pull request from the same repository', async () => {
    const r = await runSecurity({ findings: [regex(10)], event: prEvent('acme/widgets') });
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.stdout, /Posted the Achilles comment on pull request #12\./);
    assert.equal(r.gh.comments.length, 1);
    assert.ok(r.gh.comments[0].body.startsWith(MARKER));
    assert.match(r.outputs, /^security-findings=1$/m);
  });

  it('makes no request on a fork and logs why', async () => {
    const r = await runSecurity({ findings: [regex(10)], event: prEvent('someone/widgets') });
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.stdout, /this pull request comes from a fork/);
    assert.equal(r.gh.requests.length, 0);
  });

  it('makes no request when the input is off, the default', async () => {
    const r = await runSecurity({ findings: [regex(10)], event: prEvent('acme/widgets'), prComment: 'false' });
    assert.equal(r.status, 0, r.stderr);
    assert.equal(r.gh.requests.length, 0);
    assert.doesNotMatch(r.stdout, /pr-comment/);
  });

  it('a refused post is a warning and the job stays green', async () => {
    const r = await runSecurity({ findings: [regex(10)], event: prEvent('acme/widgets'), ghStatus: { POST: 403 } });
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.stdout, /^::warning::The pull request comment was not posted: GitHub answered 403\. The workflow needs `pull-requests: write`/m);
    assert.doesNotMatch(r.stdout, /ghs_secret_token/);
  });

  it('another event makes no request and says why', async () => {
    const r = await runSecurity({ findings: [regex(10)], event: prEvent('acme/widgets'), eventName: 'push' });
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.stdout, /event is 'push', not 'pull_request'/);
    assert.equal(r.gh.requests.length, 0);
  });
});
