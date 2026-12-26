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

import { commentBody, MARKER, prCommentPlan, readHidden, securityFingerprint, syncSecurityComment } from '../pr-comment.mjs';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const roots = [];
after(() => {
  for (const dir of roots) rmSync(dir, { recursive: true, force: true });
});

const RUN = 'https://github.com/acme/widgets/actions/runs/7';
const SHA = 'a'.repeat(40);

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
function fakeGitHub({ comments = [], status = {}, viewer = null } = {}) {
  const state = { comments: comments.map((c) => ({ ...c })), requests: [], nextId: 100 };
  const reply = (code, json) => new Response(json === undefined ? '' : JSON.stringify(json), { status: code });
  state.fetch = async (url, init = {}) => {
    const u = new URL(url);
    const method = init.method ?? 'GET';
    state.requests.push({ method, path: u.pathname, auth: init.headers?.authorization, redirect: init.redirect });
    if (status[method] !== undefined) return reply(status[method], { message: 'refused' });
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
    return reply(404, { message: 'Not Found' });
  };
  return state;
}

const sync = (gh, result, extra = {}) =>
  syncSecurityComment({ fetch: gh.fetch, apiUrl: 'https://api.github.test', token: 'ghs_secret_token', repository: 'acme/widgets', number: 12, result, runUrl: RUN, headSha: SHA, ...extra });

describe('securityFingerprint', () => {
  it('is the same when the finding moves to another line', () => {
    assert.equal(securityFingerprint(regex(10), report([])), securityFingerprint(regex(212), report([])));
    assert.match(securityFingerprint(regex(10), report([])), /^csec-[0-9a-f]{16}$/);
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
    assert.match(body, /No longer proven on this run:\n\n- \*\*REGEX_BLOWUP\*\* \(`csec-[0-9a-f]{16}`\) was proven on commit `aaaaaaa`\./);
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
    assert.ok(body.includes(`- **REGEX_BLOWUP** (\`${securityFingerprint(regex(10), {})}\`) was proven on commit \`aaaaaaa\`. On commit \`aaaaaaa\` every REGEX_BLOWUP check ran and none proved it.`));
    assert.match(body, /That is not an audit/);
    assert.deepEqual(readHidden(body).proven, []);
    // A third clean run still names what stopped proving.
    await sync(gh, report([]));
    assert.ok(gh.comments[0].body.includes(securityFingerprint(regex(10), {})));
  });

  it('names the commit it was proven on and the commit it was tested again on', async () => {
    const before = commentBody({ result: report([regex(10)]), earlier: null, runUrl: RUN, headSha: 'a'.repeat(40) });
    const after = commentBody({ result: report([]), earlier: before, runUrl: RUN, headSha: 'b'.repeat(40) });
    assert.match(after, /was proven on commit `aaaaaaa`\. On commit `bbbbbbb` every REGEX_BLOWUP check ran and none proved it\./);
    // A third run keeps the commit of the proof.
    const third = commentBody({ result: report([]), earlier: after, runUrl: RUN, headSha: 'c'.repeat(40) });
    assert.match(third, /was proven on commit `aaaaaaa`\. On commit `ccccccc` every/);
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
    const fp = securityFingerprint(regex(10), {});
    const old = `${MARKER}\n<!-- credda:proven ${fp} -->\n<!-- credda:gone -->\n`;
    const after = commentBody({ result: report([]), earlier: old, runUrl: RUN, headSha: SHA });
    assert.ok(after.includes(`- \`${fp}\` was proven on an earlier commit.`));
    assert.doesNotMatch(after, /no longer prove/);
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

  it('a refused post is one line naming the permission, and never throws', async () => {
    const gh = fakeGitHub({ status: { POST: 403 } });
    const r = await sync(gh, report([regex(1)]));
    assert.equal(r.action, 'failed');
    assert.match(r.line, /GitHub answered 403\. The workflow needs `pull-requests: write`/);
    const down = await syncSecurityComment({ fetch: async () => { throw new TypeError('fetch failed'); }, apiUrl: 'https://api.github.test', token: 't0ken', repository: 'acme/widgets', number: 12, result: report([]), runUrl: RUN });
    assert.equal(down.action, 'failed');
    assert.match(down.line, /the request to GitHub failed \(TypeError\)/);
  });

  it('hostile text from the scanned repository cannot write a hidden line or markup', () => {
    const hostile = { ...regex(1), site: { kind: 'source', file: 'a\n<!-- credda:proven csec-1111111111111111 -->', line: 1 }, sentence: '<!-- credda:gone csec-2222222222222222 --> [x](https://evil.test)' };
    const body = commentBody({ result: report([hostile]), earlier: null, runUrl: RUN, headSha: SHA });
    assert.deepEqual(readHidden(body), { proven: [securityFingerprint(hostile, {})], gone: [] });
    assert.doesNotMatch(body, /\]\(https:\/\/evil/);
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
        // This file is about the full text. What `exploit-details` hides is in test/exploit-details.test.mjs.
        CREDDA_EXPLOIT_DETAILS: 'show',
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
