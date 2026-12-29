/*
 * A workspace scan that has no result for one package. The engine then writes
 * the whole report, marks that package with `notRun`, and exits 5. The job must
 * fail, and still show what the other packages gave.
 *
 * The reports are made up, in the engine's shape. The end-to-end cases run
 * run.mjs with a stand-in engine and a GitHub API on 127.0.0.1, so no engine,
 * Docker or outside network is used. `node --test` runs this file, and
 * test/integrations.test.mjs imports it, which is how CI does.
 */

import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';

import * as findingReaders from '../findings.mjs';
import { commentBody, MARKER, securityFingerprint } from '../pr-comment.mjs';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const roots = [];
after(() => {
  for (const dir of roots) rmSync(dir, { recursive: true, force: true });
});

const WHY = 'ENOSPC: no space left on device';
const RUN = 'https://github.com/acme/widgets/actions/runs/7';
const SHA = 'a'.repeat(40);
const probe = (pkg, verdict) => ({ id: `${pkg}/PROTOTYPE_POLLUTION`, class: 'PROTOTYPE_POLLUTION', language: 'javascript', verdict, site: { kind: 'package', file: `${pkg}/package.json` }, package: pkg, said: '' });
const finding = (pkg) => ({ id: `${pkg}/PROTOTYPE_POLLUTION`, class: 'PROTOTYPE_POLLUTION', cwe: 'CWE-1321', language: 'javascript', site: { kind: 'package', file: `${pkg}/package.json` }, package: pkg, sentence: 'A nested key reached Object.prototype.' });
const good = (path) => ({ path, scope: 'full', exercised: true, installed: true, summary: { attempted: 1 } });
const lost = (path, notRun = WHY, over = {}) => ({
  path, scope: 'full', exercised: false, notRun, installed: null, summary: { attempted: 0 },
  untested: [{ language: 'javascript', reason: `its scan has no result: ${notRun}` }], ...over,
});
/** A workspace report in the engine's shape, with the counts it derives from the packages. */
function report({ packages = [good('packages/a'), lost('packages/b')], findings = [], probes = [probe('packages/a', findings.length > 0 ? 'PROVEN' : 'CLEAN')] } = {}) {
  const full = packages.filter((p) => p.scope === 'full');
  return {
    schemaVersion: 1, engineVersion: '9.9.9', installed: true, probes, findings, packages,
    workspaceScan: {
      total: packages.length, cap: 10, considered: packages.length, scanned: full.length, exercised: full.filter((p) => p.exercised).length,
      notTested: packages.filter((p) => (p.scope === 'full' ? !p.exercised : p.notRun !== undefined)).map((p) => p.path),
      overCap: packages.filter((p) => p.scope !== 'full').map((p) => p.path),
    },
  };
}
const whole = (over = {}) => report({ packages: [good('packages/a'), good('packages/b')], ...over });

/** run.mjs in security mode. `exit` is the stand-in engine's exit code, and `raw` what it writes in place of `result`. */
async function runSecurity(result, { exit = 5, raw, comments = [], env = {} } = {}) {
  const root = mkdtempSync(join(tmpdir(), 'lost-package-'));
  roots.push(root);
  const engine = join(root, 'engine');
  mkdirSync(join(engine, 'bundle'), { recursive: true });
  writeFileSync(join(engine, 'bundle', 'reef.mjs'), [
    "import { writeFileSync } from 'node:fs';",
    "import { join } from 'node:path';",
    "const out = process.argv[process.argv.indexOf('--out') + 1];",
    `writeFileSync(join(out, 'security.json'), ${JSON.stringify(raw ?? JSON.stringify(result))});`,
    "writeFileSync(join(out, 'security.sarif'), '{\"runs\":[{\"results\":[]}]}');",
    `process.exit(${exit});`,
  ].join('\n'));
  const file = (name, text) => {
    writeFileSync(join(root, name), text);
    return join(root, name);
  };
  mkdirSync(join(root, 'ws'));
  const pr = { number: 12, head: { sha: SHA, repo: { full_name: 'acme/widgets' } }, base: { repo: { full_name: 'acme/widgets' } } };
  const kept = comments.map((c) => ({ ...c }));
  const server = createServer(async (req, res) => {
    let body = '';
    for await (const c of req) body += c;
    const say = (code, json) => {
      res.writeHead(code, { 'content-type': 'application/json' });
      res.end(JSON.stringify(json));
    };
    if (req.method === 'GET') return say(200, kept);
    if (req.method === 'POST') {
      kept.push({ id: 100, body: JSON.parse(body).body, user: { type: 'Bot' } });
      return say(201, kept.at(-1));
    }
    kept[0].body = JSON.parse(body).body;
    return say(200, kept[0]);
  });
  await new Promise((done) => server.listen(0, '127.0.0.1', done));
  try {
    const output = file('output', '');
    const summary = file('summary.md', '');
    const child = spawn(process.execPath, [join(ROOT, 'run.mjs')], {
      env: {
        PATH: process.env.PATH, CREDDA_MODE: 'security', CREDDA_PR_COMMENT: 'true', CREDDA_UPLOAD_SARIF: 'true', CREDDA_METERING_URL: '',
        CREDDA_ACTION_ROOT: ROOT, CREDDA_ENGINE_ROOT: engine, GITHUB_WORKSPACE: join(root, 'ws'), RUNNER_TEMP: join(root, 'tmp'),
        GITHUB_OUTPUT: output, GITHUB_STEP_SUMMARY: summary, GITHUB_REPOSITORY: 'acme/widgets', GITHUB_RUN_ID: '7',
        GITHUB_EVENT_NAME: 'pull_request', GITHUB_EVENT_PATH: file('event.json', JSON.stringify({ pull_request: pr })),
        GITHUB_API_URL: `http://127.0.0.1:${server.address().port}`, GH_TOKEN: 'token', ...env,
      },
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d) => { stdout += d; });
    child.stderr.on('data', (d) => { stderr += d; });
    const status = await new Promise((done) => child.on('close', done));
    const outputs = Object.fromEntries(readFileSync(output, 'utf8').split('\n').filter((l) => l !== '').map((l) => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1)]));
    return { status, stdout, stderr, outputs, summary: readFileSync(summary, 'utf8'), comments: kept };
  } finally {
    server.close();
  }
}

describe('a run that has no result for one package of a workspace', () => {
  it('fails, after the summary, the comment and the outputs gave the findings of the other packages', async () => {
    const r = await runSecurity(report({ findings: [finding('packages/a')] }));
    assert.equal(r.status, 1, r.stderr);
    assert.match(r.stdout, /^::error::The scan of 1 package has no result: packages\/b\. .*This job fails for that/m);
    assert.match(r.summary, /### 1 proven finding\n/);
    assert.match(r.summary, /in package `packages\/a`/);
    assert.match(r.summary, /\*\*Not scanned: `packages\/b` \(ENOSPC\\: no space left on device\)\.\*\*/);
    assert.doesNotMatch(r.summary + r.stdout, /did not finish|nothing is reported|stays green|green job as a pass|This job is green/);
    assert.equal(r.outputs['security-findings'], '1');
    assert.equal(JSON.parse(r.outputs['security-reach']).partial, true);
    assert.ok(existsSync(r.outputs['security-json-path']));
    assert.equal(r.comments.length, 1);
    assert.match(r.comments[0].body, /### Achilles security: 1 proven finding\n/);
    assert.match(r.comments[0].body, /\*\*Not scanned: `packages\/b` /);
  });

  it('fails whatever the exit code: an engine that exits 0 with such a package makes no green job', async () => {
    const r = await runSecurity(report({ findings: [finding('packages/a')] }), { exit: 0 });
    assert.equal(r.status, 1, r.stderr);
    assert.match(r.summary, /\*\*Not scanned: `packages\/b` /);
    assert.equal(r.outputs['sarif-upload'], 'false');
    assert.equal(r.outputs['sarif-path'], '');
  });

  it('does not touch code scanning, and hands no file to a step of the caller that would', async () => {
    const r = await runSecurity(report({ findings: [finding('packages/a')] }));
    assert.equal(r.outputs['sarif-upload'], 'false');
    assert.equal(r.outputs['sarif-path'], '');
    assert.match(r.summary, /\*\*Code scanning was not updated\.\*\* The scan of 1 package has no result, .*mark earlier alerts of that package as fixed/);
    const off = await runSecurity(report(), { env: { CREDDA_UPLOAD_SARIF: 'false' } });
    assert.doesNotMatch(off.summary, /Code scanning was not updated/);
  });

  it('with nothing proven it is no pass: it fails, says so, and posts no first comment', async () => {
    const r = await runSecurity(report());
    assert.equal(r.status, 1, r.stderr);
    assert.match(r.summary, /\*\*Not scanned: `packages\/b` /);
    assert.doesNotMatch(r.summary + r.stdout, /nothing to fix from this run\.|This job is green/);
    assert.equal(r.outputs['security-findings'], '0');
    assert.deepEqual(r.comments, []);
  });

  it('with no package scanned at all it fails too, and never calls the job green', async () => {
    const r = await runSecurity(report({ packages: [lost('packages/a'), lost('packages/b')], probes: [] }));
    assert.equal(r.status, 1, r.stderr);
    assert.match(r.summary, /could not exercise this repository's code/);
    assert.match(r.summary, /\*\*Not scanned: `packages\/a` .*; `packages\/b` /);
    assert.doesNotMatch(r.summary + r.stdout, /green job as a pass|This job is green/);
  });

  it('keep-report keeps the files', async () => {
    const r = await runSecurity(report(), { env: { CREDDA_KEEP_REPORT: 'true' } });
    for (const name of ['security.json', 'security.sarif']) assert.ok(existsSync(join(r.outputs['security-report-path'], name)), name);
  });
});

describe('what stays as it was', () => {
  for (const [name, options] of [
    ['exit 5 and a report that names no such package', { result: whole() }],
    ['exit 5 and a report of one package', { result: { schemaVersion: 1, findings: [], probes: [] } }],
    ['exit 5 and a report that cannot be read', { raw: '{' }],
    ['exit 5 and a report with no list of findings', { result: { ...report(), findings: undefined } }],
    ['another exit code, whatever the report names', { result: report(), exit: 4 }],
  ]) {
    it(`${name}: did not finish, and nothing is reported`, async () => {
      const r = await runSecurity(options.result, options);
      assert.equal(r.status, 1);
      assert.match(r.stdout, new RegExp(`^::error::Achilles security did not finish \\(exit ${options.exit ?? 5}\\), so nothing is reported\\.`, 'm'));
      assert.deepEqual(r.outputs, {});
      assert.deepEqual(r.comments, []);
    });
  }

  it('a whole workspace scan is green and uploads', async () => {
    const r = await runSecurity(whole(), { exit: 0 });
    assert.equal(r.status, 0, r.stderr);
    assert.equal(r.outputs['sarif-upload'], 'true');
    assert.notEqual(r.outputs['sarif-path'], '');
    assert.doesNotMatch(r.summary, /Not scanned/);
  });
});

describe('the words for a package that was not scanned', () => {
  it('an earlier finding is not called tested again, because it may have been in that package', () => {
    const before = whole({ findings: [finding('packages/b')] });
    const earlier = commentBody({ result: before, earlier: null, runUrl: RUN, headSha: 'b'.repeat(40) });
    assert.ok(earlier.startsWith(MARKER) && earlier.includes(securityFingerprint(finding('packages/b'), before)));
    const body = commentBody({ result: report(), earlier, runUrl: RUN, headSha: SHA });
    assert.match(body, /the earlier findings were not all tested again/);
    assert.match(body, /this does not show it is fixed/);
    assert.match(body, /\*\*Not scanned: `packages\/b` /);
    assert.doesNotMatch(body, /no longer prove|every PROTOTYPE_POLLUTION check ran/);
    const again = commentBody({ result: whole(), earlier, runUrl: RUN, headSha: SHA });
    assert.match(again, /the earlier findings no longer prove/);
    assert.doesNotMatch(again, /Not scanned/);
  });

  it('the reach section does not say that it was scanned, or that its regular expressions were read', () => {
    const over = { path: 'packages/c', scope: 'regex', scopeReason: 'over the cap of 10 packages', exercised: false, summary: {} };
    const text = findingReaders.reachSection(report({ packages: [good('packages/a'), lost('packages/b'), over, { ...over, path: 'packages/d', notRun: WHY }] })).join('\n');
    assert.match(text, /- Packages: 4 found, 1 scanned, 1 exercised, 0 not tested, 1 over the cap of 10, 2 without a result\./);
    assert.match(text, /Not scanned: the scan of these has no result.*\n\n- `packages\/b`: ENOSPC.*\n- `packages\/d`: ENOSPC/);
    assert.doesNotMatch(text, /Not tested: scanned/);
    const cap = text.slice(text.indexOf('Over the cap of 10: only'));
    assert.match(cap, /`packages\/c`/);
    assert.doesNotMatch(cap.split('\n').slice(0, 3).join('\n'), /packages\/d/);
  });

  it('a hostile path or reason forms no markup and no second line', () => {
    const line = findingReaders.lostText(report({ packages: [good('a'), lost('b`\n::error::x', '<img src=x>\n# y')] }));
    assert.equal(line.split('\n').length, 1);
    assert.doesNotMatch(line, /(?<!\\)[<>]/);
  });

  it('a long list is cut and counted', () => {
    const many = Array.from({ length: 8 }, (_, i) => lost(`packages/p${i}`));
    assert.match(findingReaders.lostText(report({ packages: [good('packages/a'), ...many] })), /; and 3 more\.\*\*/);
  });

  it('a report without the field reads as before', () => {
    assert.deepEqual(findingReaders.lostPackages(whole()), []);
    assert.deepEqual(findingReaders.lostPackages({ findings: [], packages: 'x' }), []);
    assert.equal(findingReaders.lostText(whole()), '');
  });
});
