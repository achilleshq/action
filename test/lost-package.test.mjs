/*
 * A workspace scan that has no result for one package. The engine then writes
 * the whole report, marks that package with `notRun`, and exits 5. The job must
 * fail, and still show what the other packages gave. The other scan that exits
 * 5 is one that ended and reached none of the code: that one stays a green job
 * with a warning.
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
        GITHUB_API_URL: `http://127.0.0.1:${server.address().port}`, GH_TOKEN: 'token',
        // This file is about the full text. What `exploit-details` hides is in test/exploit-details.test.mjs.
        CREDDA_EXPLOIT_DETAILS: 'show', ...env,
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

/** A report of one package whose scan ended and reached none of the code, in the engine's shape. */
const ABSTAINED = { id: 'PROTOTYPE_POLLUTION', class: 'PROTOTYPE_POLLUTION', language: 'javascript', verdict: 'ABSTAINED', site: { kind: 'package', file: 'package.json' }, said: 'no export could be loaded' };
const REGEX = { id: 'REGEX_BLOWUP@a.js:1', class: 'REGEX_BLOWUP', language: 'javascript', verdict: 'CLEAN', site: { kind: 'source', file: 'a.js', line: 1 }, said: '' };
/** Fuzz functions as an engine after v0.1.31 writes them: true for one that threw at every call. */
const called = (...threw) => ({ functions: threw.length, calls: 1000 * threw.length, targets: threw.map((t, i) => ({ name: `f${i}`, iterations: 1000, stoppedBy: 'iterations', ...(t ? { threw: true, allThrew: true } : {}) })) });
const single = (over = {}) => ({ schemaVersion: 1, engineVersion: '9.9.9', installed: true, findings: [], probes: [ABSTAINED], fuzz: { functions: 0, calls: 0 }, ...over });

describe('a scan that ended and reached none of the code', () => {
  for (const [name, result] of [
    ['no probe that calls the package had an answer', single()],
    ['the package did not install', single({ installed: false, installError: 'E404' })],
    ['there was nothing to scan', single({ installed: null, probes: [], fuzz: undefined, unsupported: { reason: 'there is no package.json at the root' } })],
    ['only a regular expression was read', single({ probes: [REGEX], fuzz: undefined })],
    ['only a regular expression was read, and the functions got no call', single({ probes: [REGEX], fuzz: { functions: 3, calls: 0 } })],
    ['every call of the probe and of the fuzzer threw', single({ fuzz: called(true, true) })],
    ['no probe applied, and every call of the fuzzer threw', single({ probes: [REGEX], fuzz: called(true) })],
    ['no package of a workspace was exercised', report({ packages: [{ ...good('packages/a'), exercised: false }], probes: [probe('packages/a', 'ABSTAINED')] })],
  ]) {
    it(`${name}: exit 5 is reported as exit 0 is, with the warning and no upload`, async () => {
      const five = await runSecurity(result, { env: { CREDDA_KEEP_REPORT: 'true' } });
      assert.equal(five.status, 0, five.stdout);
      assert.match(five.stdout, /^::warning::Achilles could not exercise this repository's code\. This job is green, and it is not a pass\./m);
      assert.match(five.summary, /^\*\*Achilles could not exercise this repository's code\.\*\*/m);
      assert.match(five.summary, /Do not read the green job as a pass\. Your code was not tested\./);
      assert.match(five.summary, /\*\*Code scanning was not updated\.\*\*/);
      assert.doesNotMatch(five.summary + five.stdout, /did not finish|nothing is reported|nothing to fix from this run|Not scanned/);
      assert.equal(five.outputs['security-findings'], '0');
      assert.equal(five.outputs['sarif-upload'], 'false');
      assert.equal(JSON.parse(five.outputs['security-reach']).limited, true);
      assert.ok(existsSync(join(five.outputs['security-report-path'], 'security.json')));
      assert.deepEqual(five.comments, []);
      const zero = await runSecurity(result, { exit: 0, env: { CREDDA_KEEP_REPORT: 'true' } });
      const paths = (r) => ({ ...r.outputs, 'security-json-path': '', 'security-report-path': '', 'sarif-path': '', 'fix-delivery-path': '' });
      assert.equal(zero.status, 0);
      // An upload step of the caller's own closes alerts too. An older engine ends with 0 here, and its path stays as it was.
      assert.equal(five.outputs['sarif-path'], '');
      assert.notEqual(zero.outputs['sarif-path'], '');
      assert.equal(zero.summary, five.summary);
      assert.deepEqual(paths(zero), paths(five));
    });
  }

  // The Python probe for regular expressions has the package as its place, unlike the JavaScript one.
  const python = (cls, verdict) => ({ id: `${cls}@py`, class: cls, language: 'python', verdict, site: { kind: 'package', file: 'pyproject.toml' }, said: '' });
  for (const verdict of ['CLEAN', 'CLAIMED', 'REFUSED']) {
    for (const functions of [0, 10]) {
      it(`a Python package where only the regular expression probe has an answer (${verdict}, ${functions} functions): no upload`, async () => {
        const r = await runSecurity({ schemaVersion: 1, engineVersion: '9.9.9', installed: null, findings: [], probes: [python('PATH_TRAVERSAL', 'ABSTAINED'), python('REGEX_BLOWUP', verdict)], pythonFuzz: { functions, calls: 0 } });
        assert.equal(r.status, 0, r.stdout);
        assert.match(r.stdout, /This job is green, and it is not a pass\./);
        assert.equal(r.outputs['sarif-upload'], 'false');
        assert.match(r.summary, /\*\*Code scanning was not updated\.\*\*/);
      });
    }
  }

  it('probes that never started are said to have failed, and the package is not blamed', async () => {
    for (const verdict of ['NOT_RUN', 'CRASHED']) {
      const r = await runSecurity(single({ probes: [{ ...ABSTAINED, verdict, said: 'runner failed: no space left on device' }], fuzz: { functions: 0, calls: 0, note: 'the fuzz driver failed: no space left on device' } }));
      assert.equal(r.status, 0, r.stdout);
      assert.match(r.summary, /none of the 1 probe that call the package's exports ran to its end/);
      assert.match(r.summary, /Run this job again\. The probes failed or never started/);
      assert.match(r.summary, /no space left on device/);
      assert.doesNotMatch(r.summary, /could drive|Check that your package loads|nothing to call/);
    }
    // One that ran and found nothing to drive is about the package again.
    const mixed = await runSecurity(single({ probes: [ABSTAINED, { ...ABSTAINED, id: 'B', class: 'PATH_TRAVERSAL', verdict: 'NOT_RUN' }] }));
    assert.match(mixed.summary, /found code they could drive/);
    assert.match(mixed.summary, /Check that your package loads/);
  });

  it('a Python package gets no advice on package.json', () => {
    const steps = (over) => findingReaders.nextSteps({ schemaVersion: 1, installed: null, findings: [], probes: [], ...over }).join('\n');
    const fuzz = { functions: 0, calls: 0, note: 'not run: there is no package.json' };
    for (const over of [
      { pythonFuzz: { functions: 0, calls: 0, note: 'the package did not build with pip' } },
      { probes: [python('PATH_TRAVERSAL', 'ABSTAINED')], pythonFuzz: { functions: 0, calls: 0 }, fuzz },
    ]) {
      assert.match(steps(over), /builds with `pip`/);
      assert.doesNotMatch(steps(over), /package\.json/);
    }
    assert.match(steps({ probes: [ABSTAINED, python('PATH_TRAVERSAL', 'ABSTAINED')], installed: true, fuzz }), /`package\.json` names/);
  });

  it('an extra probe that did not run is not counted as one that ran', () => {
    const p = (verdict) => ({ id: 'I', class: 'INJECTION_TO_EXECUTION', verdict });
    const line = (...probes) => findingReaders.extraProbesLines(['injection'], { engineVersion: '9.9.9', probes })[0];
    assert.match(line(p('NOT_RUN')), /: 1 probe did not run to the end\. This run says nothing about this class\.$/);
    assert.match(line(p('CRASHED')), /: 1 probe did not run to the end\. This run says nothing about this class\.$/);
    assert.match(line(p('TIMED_OUT')), /: 1 probe did not run to the end\. This run says nothing about this class\.$/);
    assert.match(line(p('CLEAN'), p('NOT_RUN')), /: 1 probe ran\. 1 probe did not run to the end\. Only a proven finding/);
    assert.match(line(p('CLEAN')), /: 1 probe ran\. Only a proven finding/);
  });

  it('with fix on and nothing proven it does not ask for a model key', async () => {
    const r = await runSecurity(single({ fixes: { provider: 'heuristic', modelBacked: false, counts: {}, attempts: [] } }), { env: { CREDDA_FIX: 'true' } });
    assert.equal(r.status, 0, r.stdout);
    assert.match(r.summary, /No finding was proven, so there was nothing to fix\./);
    assert.doesNotMatch(r.summary, /model key/);
  });

  for (const [name, result, why] of [
    ['with the details hidden it is reported too', single(), /./],
    ['with the details hidden it is reported too when every call threw', single({ probes: [REGEX], fuzz: called(true, true) }), /every call the fuzzer made threw/],
  ]) it(name, async () => {
    const r = await runSecurity(result, { env: { CREDDA_EXPLOIT_DETAILS: 'hide' } });
    assert.equal(r.status, 0, r.stdout);
    assert.match(r.stdout, /^::warning::Achilles could not exercise this repository's code\./m);
    assert.match(r.summary, /Your code was not tested\./);
    assert.match(r.summary, why);
    assert.equal(r.outputs['details-shown'], 'false');
    assert.equal(r.outputs['sarif-upload'], 'false');
  });
});

describe('what stays as it was', () => {
  for (const [name, options] of [
    ['exit 5 and a report that names no such package', { result: whole() }],
    ['exit 5 and a report of one package that was tested', { result: single({ probes: [{ ...ABSTAINED, verdict: 'CLEAN' }] }) }],
    ['exit 5 and a report of one package with a fuzz call', { result: single({ fuzz: { functions: 1, calls: 1 } }) }],
    ['exit 5 and a report of one package where one of two functions answered the fuzzer', { result: single({ fuzz: called(true, false) }) }],
    ['exit 5 and a report of one package with a proven finding', { result: single({ findings: [finding('.')] }) }],
    ['exit 5 and a verdict this action does not know', { result: single({ probes: [{ ...ABSTAINED, verdict: 'NEW_WORD' }] }) }],
    ['exit 5 and a fuzz record without its count of calls', { result: single({ fuzz: { functions: 0 } }) }],
    ['exit 5 and a report with no list of probes', { result: single({ probes: undefined }) }],
    ['exit 5 and a workspace that counts an exercised package while no probe has an answer', { result: whole({ probes: [] }) }],
    ['another exit code and a report that shows nothing was tested', { result: single(), exit: 3 }],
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
