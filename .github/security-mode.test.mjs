/*
 * Security mode in run.mjs. `extra-probes`: the names it takes, the engine
 * flags it sets for the `credda security` run, and the summary line per class.
 * And what the job summary and the log do with hostile text in security.json:
 * a file name, a sentence or an exploit program from the scanned repository,
 * or an engine field shaped like a workflow command. The end-to-end cases
 * run run.mjs with a stand-in engine (a script in a temp directory that records
 * its environment and writes a security.json), so no engine, Docker or network
 * is used. The class names, env vars and the `probes[].class` field are the
 * engine's own (core apps/cli/src/security.ts and
 * packages/repository/src/security-probes.ts).
 *
 * Run with `node --test .github/security-mode.test.mjs`. Nothing is installed.
 */

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';

import { byAge, claimsSection, extraProbeEnv, extraProbesLines, fitBody, fitMarkdown, newOrUnknown, parseExtraProbes, reachSection } from '../findings.mjs';
import { download, mintIdToken } from '../launcher/fetch-engine.mjs';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const roots = [];
after(() => {
  for (const dir of roots) rmSync(dir, { recursive: true, force: true });
});

describe('parseExtraProbes', () => {
  it('reads a comma-separated list, trimmed, once each', () => {
    assert.deepEqual(parseExtraProbes(''), { names: [], error: null });
    assert.deepEqual(parseExtraProbes(' injection , ssrf,,xss,ssrf '), { names: ['injection', 'ssrf', 'xss'], error: null });
  });
  it('an unknown name is an error that names it and the three it takes', () => {
    for (const bad of ['sqli', 'XSS', 'injection,rce', '__proto__', 'toString']) {
      const r = parseExtraProbes(bad);
      assert.deepEqual(r.names, []);
      assert.match(r.error, /is not a probe class this action knows\. Use a comma-separated list of injection, ssrf, xss, or leave it empty\./, bad);
    }
  });
  it('a name with a newline stays on one line, so it cannot write a workflow command', () => {
    const r = parseExtraProbes('x\n::add-mask::y');
    assert.equal(r.error.split('\n').length, 1);
  });
});

describe('extraProbeEnv', () => {
  it('sets 1 for each named class and unsets the rest', () => {
    assert.deepEqual(extraProbeEnv(['ssrf']), { CREDDA_INJECTION_PROBE: undefined, CREDDA_SSRF_PROBE: '1', CREDDA_XSS_PROBE: undefined });
  });
});

describe('extraProbesLines', () => {
  const probes = [{ id: 'SSRF', class: 'SSRF' }, { id: 'SSRF@a.js:1', class: 'SSRF' }, { id: 'PROTOTYPE_POLLUTION', class: 'PROTOTYPE_POLLUTION' }];
  it('counts the probes of a class that ran', () => {
    assert.deepEqual(extraProbesLines(['ssrf'], { engineVersion: '0.1.18', probes }), ['- `ssrf` (SSRF): 2 probes ran. This class can only be reported as a claim, never as proven.']);
    assert.match(extraProbesLines(['injection'], { engineVersion: '0.1.31', probes: [{ id: 'I', class: 'INJECTION_TO_EXECUTION' }] })[0], /1 probe ran\. Only a proven finding is listed above\./);
  });
  it('an engine older than the class says not available in this engine, never clean', () => {
    const [line] = extraProbesLines(['xss'], { engineVersion: '0.1.18', probes });
    assert.equal(line, '- `xss` (REFLECTED_XSS): not available in this engine (Achilles 0.1.18). It needs v0.1.19 or later. Nothing was probed for it.');
    assert.match(extraProbesLines(['injection'], { engineVersion: '0.1.17', probes })[0], /not available in this engine \(Achilles 0\.1\.17\)\. It needs v0\.1\.18 or later/);
  });
  it('an engine that has the class but probed nothing says no probe applied', () => {
    assert.match(extraProbesLines(['xss'], { engineVersion: '0.1.19', probes })[0], /no probe of this class applied to this repository, so none ran\./);
  });
  it('an engine version it cannot read says both possibilities', () => {
    assert.match(extraProbesLines(['xss'], { engineVersion: 'dev', probes })[0], /This engine may not have it \(it needs v0\.1\.19 or later\), or nothing in this repository matched it\./);
  });
});

/** run.mjs in security mode against a stand-in engine. */
function runSecurity({ extra = '', engineVersion = '0.1.18', probes = [], inherited = {}, report = {}, fix = false, metering = null, meteringUrl = '', event = null }) {
  const root = mkdtempSync(join(tmpdir(), 'credda-extra-'));
  roots.push(root);
  const engine = join(root, 'engine');
  mkdirSync(join(engine, 'bundle'), { recursive: true });
  const seen = join(root, 'seen.json');
  writeFileSync(join(engine, 'bundle', 'reef.mjs'), [
    "import { writeFileSync } from 'node:fs';",
    "import { join } from 'node:path';",
    'const args = process.argv.slice(2);',
    `writeFileSync(${JSON.stringify(seen)}, JSON.stringify({ args, env: Object.fromEntries(Object.entries(process.env).filter(([k]) => /_PROBE$/.test(k))) }));`,
    "const out = args[args.indexOf('--out') + 1];",
    // `report: null` stands in for an engine that exits without a result.
    report === null
      ? 'process.exit(3);'
      : `writeFileSync(join(out, 'security.json'), JSON.stringify(${JSON.stringify({ schemaVersion: 1, engineVersion, probes, findings: [], ...report })}));`,
    '',
  ].join('\n'));
  // A stand-in metering client, when a test passes its source. Absent, the
  // bundle is absent too, as in every test that does not set a metering-url.
  if (metering !== null) writeFileSync(join(engine, 'bundle', 'metering.mjs'), metering);
  let eventPath = '';
  if (event !== null) {
    eventPath = join(root, 'event.json');
    writeFileSync(eventPath, JSON.stringify(event));
  }
  const ws = join(root, 'ws');
  mkdirSync(ws);
  const summary = join(root, 'summary.md');
  const output = join(root, 'output');
  writeFileSync(summary, '');
  writeFileSync(output, '');
  const r = spawnSync(process.execPath, [join(ROOT, 'run.mjs')], {
    encoding: 'utf8',
    env: {
      PATH: process.env.PATH,
      ...inherited,
      CREDDA_MODE: 'security',
      CREDDA_EXTRA_PROBES: extra,
      CREDDA_FIX: fix ? 'true' : 'false',
      CREDDA_ACTION_ROOT: ROOT,
      CREDDA_ENGINE_ROOT: engine,
      GITHUB_WORKSPACE: ws,
      RUNNER_TEMP: join(root, 'tmp'),
      GITHUB_OUTPUT: output,
      GITHUB_STEP_SUMMARY: summary,
      GITHUB_REPOSITORY: 'acme/widgets',
      GITHUB_REPOSITORY_OWNER: 'acme',
      GITHUB_ACTOR: 'octocat',
      CREDDA_METERING_URL: meteringUrl,
      ...(eventPath === '' ? {} : { GITHUB_EVENT_PATH: eventPath }),
    },
  });
  let engineSaw = null;
  try {
    engineSaw = JSON.parse(readFileSync(seen, 'utf8'));
  } catch {
    engineSaw = null;
  }
  return { ...r, root, summary: readFileSync(summary, 'utf8'), engineSaw };
}

describe('run.mjs with extra-probes', () => {
  it('maps the names to the engine flags for the security run, and unsets one the job environment set', () => {
    const r = runSecurity({ extra: 'injection,ssrf', probes: [{ id: 'SSRF', class: 'SSRF' }], inherited: { CREDDA_XSS_PROBE: '1' } });
    assert.equal(r.status, 0, r.stderr);
    assert.equal(r.engineSaw.args[0], 'security');
    assert.deepEqual(r.engineSaw.env, { CREDDA_INJECTION_PROBE: '1', CREDDA_SSRF_PROBE: '1' });
    assert.match(r.summary, /### Extra probe classes/);
    assert.match(r.summary, /- `ssrf` \(SSRF\): 1 probe ran\./);
    assert.match(r.summary, /- `injection` \(INJECTION_TO_EXECUTION\): no probe of this class applied to this repository/);
  });

  it('says xss is not available in an engine older than v0.1.19', () => {
    const r = runSecurity({ extra: 'xss', engineVersion: '0.1.18' });
    assert.equal(r.status, 0, r.stderr);
    assert.deepEqual(r.engineSaw.env, { CREDDA_XSS_PROBE: '1' });
    assert.match(r.summary, /- `xss` \(REFLECTED_XSS\): not available in this engine \(Achilles 0\.1\.18\)\. It needs v0\.1\.19 or later\./);
  });

  it('empty sets no flag and writes no section', () => {
    const r = runSecurity({ extra: '' });
    assert.equal(r.status, 0, r.stderr);
    assert.deepEqual(r.engineSaw.env, {});
    assert.doesNotMatch(r.summary, /Extra probe classes/);
  });

  it('an unknown name fails the job before the engine runs', () => {
    const r = runSecurity({ extra: 'injection, sqli' });
    assert.equal(r.status, 1);
    assert.equal(r.engineSaw, null, 'the engine never started');
    assert.match(r.stdout, /^::error::extra-probes names "sqli", which is not a probe class this action knows\./m);
    assert.match(r.summary, /Achilles did not finish/);
  });
});

describe('run.mjs with hostile text in security.json', () => {
  const EVIL = 'https://evil.test';
  const hostile = {
    id: 'PROTOTYPE_POLLUTION@x',
    language: 'javascript',
    class: 'PROTOTYPE_POLLUTION',
    cwe: 'CWE-1321',
    site: { kind: 'source', file: `a\`<img src=${EVIL}/p.png>\`](${EVIL}).js`, line: 3 },
    sentence: `<img src=${EVIL}/x.png> [click](${EVIL}) ${EVIL}/autolink`,
    program: `console.log(1);\r# Injected heading\r<img src=${EVIL}/y.png>\rconsole.log(2);`,
  };

  it('a file name, a sentence and an exploit program cannot form markup in the job summary', () => {
    const r = runSecurity({ report: { findings: [hostile], probes: [{ id: 'PROTOTYPE_POLLUTION@x', class: 'PROTOTYPE_POLLUTION' }] } });
    assert.equal(r.status, 0, r.stderr);
    const lines = r.summary.split(/\r\n|\r|\n/);
    const item = lines.find((l) => l.startsWith('- **PROTOTYPE_POLLUTION**'));
    // The path is one code span whose fence is longer than any backtick run in it.
    assert.ok(item.endsWith(`at \`\`a\`<img src=${EVIL}/p.png>\`](${EVIL}).js:3\`\``), item);
    const sentence = lines[lines.indexOf(item) + 1];
    assert.ok(!/(^|[^\\])[<[]/.test(sentence), sentence);
    assert.ok(!sentence.includes('https://'), 'no bare URL left to autolink');
    // Every line of the program stays inside the list item.
    const open = lines.findIndex((l) => /^  ```+js$/.test(l));
    const close = lines.findIndex((l, i) => i > open && /^  ```+$/.test(l));
    assert.ok(open > 0 && close > open);
    for (const l of lines.slice(open, close + 1)) assert.ok(l.startsWith('  '), JSON.stringify(l));
    assert.ok(lines.slice(open, close).includes('  # Injected heading'));
  });

  it('a class shaped like a workflow command never reaches the log as one', () => {
    const report = {
      fixes: {
        provider: 'openai-compatible',
        modelBacked: true,
        counts: { proven: 1, rejected: 0, notAttempted: 0 },
        attempts: [{ class: 'PP\n::warning::pwned', language: 'javascript', findings: [], status: 'FIX_PROVEN', verdict: 'FIX_PROVEN', gates: [] }],
      },
    };
    const r = runSecurity({ report, fix: true });
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.stdout, /^::error::The engine said FIX_PROVEN for an unnamed class but it records no passing exploit gate\./m);
    assert.doesNotMatch(r.stdout, /^::warning::pwned/m);
  });

  it('an engine version with markup in it is not printed', () => {
    const r = runSecurity({ extra: 'xss', engineVersion: `0.1.19<img src=${EVIL}/v.png>` });
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.summary, /This engine may not have it/);
    assert.doesNotMatch(r.summary, /<img/);
  });
});

/*
 * Security runs report one metering receipt, as investigate and triage do, so
 * they reach the seat count and the run quota. The stand-in client below writes
 * what it was given to a file beside itself; the real one is the engine's
 * bundle/metering.mjs (core packages/metering/src/client.ts).
 */
describe('run.mjs security mode reports a metering receipt', () => {
  const URL_ = 'https://backend.credda.io/v1/runs';
  const client = (behaviour) => [
    "import { appendFileSync } from 'node:fs';",
    "const log = new URL('../metering-calls.jsonl', import.meta.url);",
    "export async function buildRunReport(facts) { appendFileSync(log, JSON.stringify({ call: 'build', facts }) + '\\n'); return { built: true, ...facts }; }",
    'export async function reportRun(report, options) {',
    "  appendFileSync(log, JSON.stringify({ call: 'report', report, options }) + '\\n');",
    behaviour === 'throw'
      ? "  throw new Error('metering endpoint unreachable');"
      : behaviour === '402'
        ? "  return { entitlement: 'payment-required', recorded: false };"
        : "  return { entitlement: 'allowed', recorded: true };",
    '}',
    '',
  ].join('\n');
  const calls = (root) => {
    try {
      return readFileSync(join(root, 'engine', 'metering-calls.jsonl'), 'utf8').trim().split('\n').map((l) => JSON.parse(l));
    } catch {
      return [];
    }
  };
  const proven = { id: 'PROTOTYPE_POLLUTION@src/a.js:1', class: 'PROTOTYPE_POLLUTION', cwe: 'CWE-1321', sentence: 's', program: 'p' };

  it('sends one receipt with SECURITY_PROVEN when a finding was proven, to the metering-url, with the licence on a private repository', () => {
    const r = runSecurity({
      report: { findings: [proven] },
      metering: client('ok'),
      meteringUrl: URL_,
      event: { repository: { private: true } },
      inherited: { CREDDA_LICENSE: 'test-licence-value' },
    });
    assert.equal(r.status, 0, r.stderr);
    const seen = calls(r.root);
    assert.deepEqual(seen.map((c) => c.call), ['build', 'report']);
    const { facts } = seen[0];
    assert.equal(facts.outcome, 'SECURITY_PROVEN');
    assert.equal(facts.org, 'acme');
    assert.equal(facts.repo, 'acme/widgets');
    assert.equal(facts.actor, 'octocat');
    assert.equal(facts.isPrivate, true);
    assert.equal(facts.licenseKey, 'test-licence-value');
    assert.deepEqual(seen[1].options, { endpoint: URL_ });
    assert.match(r.stdout, /^Metering: entitlement allowed, recorded yes\.$/m);
  });

  it('says SECURITY_NOTHING_PROVEN, never a clean result, when nothing was proven', () => {
    const r = runSecurity({ metering: client('ok'), meteringUrl: URL_, event: { repository: { private: false } } });
    assert.equal(r.status, 0, r.stderr);
    const [build] = calls(r.root);
    assert.equal(build.facts.outcome, 'SECURITY_NOTHING_PROVEN');
    assert.equal(build.facts.isPrivate, false);
  });

  it('the outcome tokens fit the metering protocol, so the server does not refuse them as bad-outcome', () => {
    // backend src/lib/metering/protocol.ts OUTCOME_TOKEN, and core's copy.
    for (const t of ['SECURITY_PROVEN', 'SECURITY_NOTHING_PROVEN']) assert.match(t, /^[A-Z][A-Z0-9_]{0,39}$/);
  });

  it('a metering client that throws does not change the job: green, summary and outputs written', () => {
    const r = runSecurity({ report: { findings: [proven] }, metering: client('throw'), meteringUrl: URL_ });
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.stdout, /^Metering was skipped: metering endpoint unreachable$/m);
    assert.match(r.summary, /### 1 proven finding/);
    assert.match(readFileSync(join(r.root, 'output'), 'utf8'), /^security-findings=1$/m);
  });

  it('a 402 from the meter does not stop or change a security run', () => {
    const r = runSecurity({ report: { findings: [proven] }, metering: client('402'), meteringUrl: URL_, event: { repository: { private: true } } });
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.summary, /### 1 proven finding/);
    assert.match(readFileSync(join(r.root, 'output'), 'utf8'), /^security-findings=1$/m);
  });

  it("metering-url: '' makes no call and does not load the client", () => {
    const r = runSecurity({ metering: client('ok'), meteringUrl: '' });
    assert.equal(r.status, 0, r.stderr);
    assert.deepEqual(calls(r.root), []);
    assert.match(r.stdout, /metering-url is empty, so no receipt was reported/);
  });

  it('a plaintext metering-url sends nothing', () => {
    const r = runSecurity({ metering: client('ok'), meteringUrl: 'http://backend.credda.io/v1/runs' });
    assert.equal(r.status, 0, r.stderr);
    assert.deepEqual(calls(r.root), []);
  });

  it('a run whose engine did not finish reports no receipt, as investigate does', () => {
    const r = runSecurity({ metering: client('ok'), meteringUrl: URL_, report: null });
    assert.notEqual(r.status, 0);
    assert.deepEqual(calls(r.root), []);
  });
});

/*
 * What a new user reads when the job cannot start. Each message says what to
 * change on its first line, because that line is the annotation, and the same
 * text goes to the job summary, which was empty for these runs before.
 */
describe('a run that cannot start says what to change', () => {
  const launcher = (env, event) => {
    const root = mkdtempSync(join(tmpdir(), 'credda-start-'));
    roots.push(root);
    const summary = join(root, 'summary.md');
    writeFileSync(summary, '');
    const eventPath = join(root, 'event.json');
    writeFileSync(eventPath, JSON.stringify(event ?? {}));
    const r = spawnSync(process.execPath, [join(ROOT, env.CREDDA_ENGINE_ROOT ? 'run.mjs' : 'launcher/fetch-engine.mjs')], {
      encoding: 'utf8',
      env: { PATH: process.env.PATH, RUNNER_TEMP: root, GITHUB_REPOSITORY: 'acme/widgets', GITHUB_STEP_SUMMARY: summary, GITHUB_OUTPUT: join(root, 'output'), GITHUB_EVENT_PATH: eventPath, ...env },
    });
    return { ...r, summary: readFileSync(summary, 'utf8') };
  };

  it('no id-token permission: the block for the mode, on the summary too', () => {
    const r = launcher({ CREDDA_MODE: 'security' }, { pull_request: { head: { repo: { full_name: 'acme/widgets' } } } });
    assert.equal(r.status, 1);
    assert.match(r.stdout, /^::error::This job needs `id-token: write`\. Add it under `permissions:` in the workflow/m);
    assert.match(r.summary, /### Achilles did not start/);
    assert.match(r.summary, /permissions:\n {6}contents: read\n {6}id-token: write\n {6}security-events: write/);
    assert.doesNotMatch(r.summary, /issues: write/);
    assert.match(launcher({ CREDDA_MODE: 'investigate' }).summary, /issues: write/);
  });

  it('a pull request from a fork is not told to add a permission it already has', () => {
    const r = launcher({ CREDDA_MODE: 'security' }, { pull_request: { head: { repo: { full_name: 'stranger/widgets' } } } });
    assert.equal(r.status, 1);
    assert.match(r.stdout, /^::error::GitHub gives no OIDC token to a pull request from a fork/m);
    assert.doesNotMatch(r.summary, /Add it under/);
    assert.match(r.summary, /if: github\.event_name != 'pull_request'/);
  });

  it('402: how to pass the licence when none reached the job, and not when one did', async () => {
    const message = 'This repository is private, and Credda needs a licence to run on a private repository.';
    const fetchImpl = async () => ({ ok: false, status: 402, json: async () => ({ message, checkoutUrl: 'https://example.test/plans' }) });
    const refusal = (licenseKey) => download({ endpoint: 'https://example.test', version: 'v0.1.31', licenseKey, token: 't', fetchImpl }).then(() => assert.fail('served'), (e) => e.message);
    const none = await refusal('');
    assert.equal(none.split('\n')[0], `Achilles could not start: ${message}`);
    assert.ok(none.includes('license: ${{ secrets.CREDDA_LICENSE }}'), none);
    assert.match(none, /^No licence yet\? Ask here: https:\/\/example\.test\/plans$/m);
    const refused = await refusal('some-key-value');
    assert.match(refused, /A licence did reach this job/);
    assert.doesNotMatch(refused, /some-key-value|secrets\.CREDDA_LICENSE/);
  });

  it('a push workflow that left out `mode` is told about security mode', () => {
    const root = mkdtempSync(join(tmpdir(), 'credda-start-'));
    roots.push(root);
    mkdirSync(join(root, 'bundle'));
    writeFileSync(join(root, 'bundle', 'reef.mjs'), '');
    const r = launcher({ CREDDA_ENGINE_ROOT: root, CREDDA_ACTION_ROOT: ROOT, GITHUB_WORKSPACE: root }, { ref: 'refs/heads/main' });
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.summary, /set `mode: security`/);
  });

  it('on an event that carries code it says so first: an annotation, and a summary that opens with "tested nothing"', () => {
    for (const name of ['push', 'pull_request', 'schedule']) {
      const root = mkdtempSync(join(tmpdir(), 'credda-start-'));
      roots.push(root);
      mkdirSync(join(root, 'bundle'));
      writeFileSync(join(root, 'bundle', 'reef.mjs'), '');
      const r = launcher({ CREDDA_ENGINE_ROOT: root, CREDDA_ACTION_ROOT: ROOT, GITHUB_WORKSPACE: root, GITHUB_EVENT_NAME: name }, { ref: 'refs/heads/main' });
      assert.equal(r.status, 0, 'the job stays green, as it always did');
      assert.match(r.stdout, /^::warning title=Achilles tested nothing::.*add `mode: security` under `with:`/m);
      assert.ok(r.summary.startsWith('## Achilles tested nothing'), r.summary);
      assert.match(r.summary, /mode: security {3}# add this line/);
    }
  });
});

describe('the end of a security run in the log', () => {
  it('a proven finding is an annotation that says the job stays green; nothing proven is a plain line', () => {
    const proven = runSecurity({ report: { findings: [{ id: 'PROTOTYPE_POLLUTION', class: 'PROTOTYPE_POLLUTION', cwe: 'CWE-1321', sentence: 's', program: 'p' }] } });
    assert.match(proven.stdout, /^::warning::Achilles proved 1 finding: PROTOTYPE_POLLUTION\. This job stays green\. Read the job summary: https:/m);
    const nothing = runSecurity({ report: { findings: [], probes: [{ id: 'A', class: 'A', verdict: 'CLEAN' }] } });
    assert.match(nothing.stdout, /^Nothing was proven\. Read the job summary: /m);
    assert.doesNotMatch(nothing.stdout, /^::warning/m);
  });
});

/**
 * run.mjs in any mode against a stand-in engine whose source is given. `steps`
 * runs it again in the same job (the same RUNNER_TEMP), as a workflow that uses
 * this action twice does, each time with its own engine source.
 */
const ENGINE_HEAD = "import { writeFileSync } from 'node:fs';\nimport { join } from 'node:path';\nconst args = process.argv.slice(2);\nconst opt = (n) => args[args.indexOf(n) + 1];\n";
const LABELED = { action: 'labeled', label: { name: 'credda' }, issue: { number: 7, title: 't', body: 'b' }, repository: { private: false } };
const CLEAN_REPORT = { schemaVersion: 1, engineVersion: '0.1.31', installed: true, findings: [], probes: [{ id: 'PROTOTYPE_POLLUTION', class: 'PROTOTYPE_POLLUTION', verdict: 'CLEAN' }], fuzz: { functions: 1, calls: 9 } };
const writeReport = (report) => `writeFileSync(join(opt('--out'), 'security.json'), ${JSON.stringify(typeof report === 'string' ? report : JSON.stringify(report))});`;

function runMode(mode, steps, env = {}, metering = null) {
  const root = mkdtempSync(join(tmpdir(), 'credda-mode-'));
  roots.push(root);
  mkdirSync(join(root, 'engine', 'bundle'), { recursive: true });
  mkdirSync(join(root, 'ws'));
  writeFileSync(join(root, 'event.json'), JSON.stringify(LABELED));
  if (metering !== null) writeFileSync(join(root, 'engine', 'bundle', 'metering.mjs'), metering);
  let last;
  for (const source of [steps].flat()) {
    writeFileSync(join(root, 'engine', 'bundle', 'reef.mjs'), ENGINE_HEAD + source);
    for (const f of ['summary.md', 'output']) writeFileSync(join(root, f), '');
    const r = spawnSync(process.execPath, [join(ROOT, 'run.mjs')], {
      encoding: 'utf8',
      maxBuffer: 64 * 1024 * 1024,
      env: {
        PATH: process.env.PATH, CREDDA_MODE: mode, CREDDA_ACTION_ROOT: ROOT, CREDDA_ENGINE_ROOT: join(root, 'engine'), CREDDA_METERING_URL: '',
        GITHUB_WORKSPACE: join(root, 'ws'), RUNNER_TEMP: join(root, 'tmp'), GITHUB_OUTPUT: join(root, 'output'), GITHUB_STEP_SUMMARY: join(root, 'summary.md'),
        GITHUB_REPOSITORY: 'acme/widgets', GITHUB_RUN_ID: '42', GITHUB_EVENT_PATH: join(root, 'event.json'), ...env,
      },
    });
    const output = readFileSync(join(root, 'output'), 'utf8');
    const outputs = Object.fromEntries(output.split('\n').filter((l) => l !== '').map((l) => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1)]));
    last = { ...r, root, outputs, summary: readFileSync(join(root, 'summary.md'), 'utf8'), annotations: r.stdout.split('\n').filter((l) => /^::(?:error|warning)/.test(l)) };
  }
  return last;
}

const INVESTIGATED = "if (args[0] === 'investigate') writeFileSync(opt('--out'), JSON.stringify({ investigationId: 'inv_1', outcome: 'SOME_OUTCOME', establishedSomething: true }));";
const REPORTS = "else process.stdout.write('# The report\\n');";

describe('a result left by an earlier step of the same job', () => {
  it('investigate: an engine that writes no result is red, and the old report is not posted again', () => {
    const r = runMode('investigate', [`${INVESTIGATED} ${REPORTS}`, `if (args[0] === 'investigate') process.exit(1); ${REPORTS}`]);
    assert.equal(r.status, 1, r.summary);
    assert.equal(r.outputs['should-post'], undefined);
    assert.match(r.annotations.join('\n'), /^::error::Credda did not record a result/m);
  });
  it('security: an engine that exits 0 and writes no report is red', () => {
    const r = runMode('security', [writeReport(CLEAN_REPORT), '']);
    assert.equal(r.status, 1, r.summary);
    assert.equal(r.outputs['security-findings'], undefined);
  });
  it('security with fix: fix-patches holds the patches of this run only', () => {
    const fixes = (cls) => `const patchFile = join(opt('--out'), 'fix-${cls}.patch'); writeFileSync(patchFile, 'diff ${cls}\\n');
      writeFileSync(join(opt('--out'), 'security.json'), JSON.stringify({ ...${JSON.stringify(CLEAN_REPORT)}, fixes: { modelBacked: true, provider: 'p', attempts: [{ status: 'FIX_PROVEN', verdict: 'FIX_PROVEN', class: '${cls}', language: 'javascript', findings: [], gates: [{ gate: 'exploit', status: 'PASS' }], patchFile }] } }));`;
    const r = runMode('security', [fixes('CLASS_A'), fixes('CLASS_B')], { CREDDA_FIX: 'true' });
    assert.equal(r.status, 0, r.stderr);
    assert.deepEqual(readdirSync(r.outputs['fix-patches']), ['fix-CLASS_B.md', 'fix-CLASS_B.patch']);
  });
  it('security with fix: a fix that was not judged is no proven fix in any output, and no annotation', () => {
    for (const [over, counts] of [[{ status: 'FIX_REJECTED', stoppedAt: 'not-judged' }, { rejected: 1 }], [{ status: 'NOT_JUDGED' }, { rejected: 0, notJudged: 1 }]]) {
      const attempts = [{ class: 'PROTOTYPE_POLLUTION', language: 'javascript', findings: [], verdict: 'UNPROVEN', gates: [{ gate: 'exploit', status: 'PASS' }], reason: 'The test suite was not run.', ...over }];
      const r = runMode('security', writeReport({ ...CLEAN_REPORT, fixes: { modelBacked: true, provider: 'p', counts: { proven: 0, notAttempted: 0, ...counts }, attempts } }), { CREDDA_FIX: 'true', CREDDA_OPEN_PULL_REQUEST: 'true' });
      assert.equal(r.status, 0, r.stderr);
      assert.deepEqual([r.outputs['security-fixes'], r.outputs['fix-patches'], r.annotations], ['0', '', []]);
      assert.equal(readFileSync(r.outputs['fix-delivery-path'], 'utf8'), '[]');
      assert.match(r.summary, /0 rejected, 1 not judged, 0 not attempted/);
      assert.match(r.summary, /- \*\*Not judged\*\* PROTOTYPE_POLLUTION/);
    }
  });
  it('sweep: the candidates of an earlier step are not investigated as this run\'s', () => {
    const r = runMode('sweep', ["if (args[0] === 'discover') writeFileSync(join(opt('--out'), '01-old.md'), 'c');", '']);
    assert.equal(r.status, 0, r.stderr);
    assert.equal(r.outputs.candidates, '0');
  });
});

describe('an engine that did not finish', () => {
  for (const mode of ['discover', 'sweep', 'security']) {
    it(`${mode}: stopped by the runner is red, and the annotation and the summary say so`, () => {
      const r = runMode(mode, "process.kill(process.pid, 'SIGKILL');");
      assert.equal(r.status, 1);
      assert.match(r.annotations.join('\n'), /^::error::The Achilles engine was stopped by SIGKILL before it finished, so nothing is reported\. This is not a result about your code\./);
      assert.match(r.summary, /### Achilles did not finish/);
    });
    it(`${mode}: a failing exit is red, and the annotation and the summary say so`, () => {
      const r = runMode(mode, "console.error('::error::forged'); process.exit(2);");
      assert.equal(r.status, 1);
      assert.match(r.stdout, /^::error::Achilles (?:discovery|security) did not finish \(exit 2\), so nothing is reported\./m);
      assert.match(r.summary, /### Achilles did not finish/);
      if (mode === 'security') return; // its stderr goes straight to the log, between the same two commands
      const lines = r.stdout.split('\n');
      const open = lines.findIndex((l) => l.startsWith('::stop-commands::'));
      const at = lines.indexOf('::error::forged');
      assert.ok(open !== -1 && at > open && lines.indexOf(`::${lines[open].slice('::stop-commands::'.length)}::`) > at, r.stdout);
    });
  }
});

const finishedEvent = (extra) => `console.log(JSON.stringify(${JSON.stringify({ type: 'discovery.finished', filesRead: 40, filesUnread: 0, truncated: false, executionGated: 0, ...extra })}));`;

describe('discover says what it did not read', () => {
  it('a walk that stopped at the cap is not reported as a whole repository with nothing in it', () => {
    const r = runMode('discover', finishedEvent({ filesRead: 4000, truncated: true }));
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.summary, /\*\*This repository was not read in full\.\*\* Achilles read 4000 JavaScript or TypeScript files\. In a large repository, a higher `max-files` reads more\./);
  });
  it('files it could not open are counted', () => {
    assert.match(runMode('discover', finishedEvent({ filesUnread: 3, truncated: true })).summary, /Achilles read 40 JavaScript or TypeScript files and could not open 3\./);
  });
  it('an empty workspace is a warning, and never "the shapes were not seen"', () => {
    const r = runMode('discover', finishedEvent({ filesRead: 0 }));
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.annotations.join('\n'), /^::warning::The workspace is empty, so Achilles checked nothing\. This job is green, and it is not a pass\./);
    assert.match(r.summary, /\*\*The workspace is empty, so Achilles checked nothing\.\*\*/);
    assert.doesNotMatch(r.summary, /No candidate was written/);
  });
  it('a Python repository: the engine counts 0 files and still finds, so the run never says nothing was checked', () => {
    // What engine main wrote on 2026-12-12 for a pyproject.toml and one module: filesRead counts JavaScript and TypeScript only.
    const found = `writeFileSync(join(args[1], 'm.py'), ''); console.log(JSON.stringify(${JSON.stringify({ type: 'discovery.candidate', standing: 'STATED', class: 'MUTABLE_DEFAULT_ARGUMENT', title: 'T', file: 'm.py', line: 1 })}));`;
    for (const mode of ['discover', 'sweep']) {
      const r = runMode(mode, `if (args[0] === 'discover') { ${found} ${finishedEvent({ filesRead: 0 })} }`);
      assert.equal(r.status, 0, r.stderr);
      assert.deepEqual(r.annotations, [], mode);
      assert.doesNotMatch(r.summary, /checked nothing|Read 0 files/, mode);
      assert.match(r.summary, /\*\*Achilles read no JavaScript or TypeScript file\.\*\* It also reads some other languages/, mode);
      if (mode === 'discover') assert.match(r.summary, /### 1 settled by reading/);
    }
  });
  it('a whole repository read says none of this', () => {
    const r = runMode('discover', finishedEvent({}));
    assert.deepEqual(r.annotations, []);
    assert.doesNotMatch(r.summary, /not read in full|read no |is empty/);
    assert.match(r.summary, /No candidate was written/);
  });
});

describe('sweep says what it checked', () => {
  const two = `if (args[0] === 'discover') { for (const n of ['01-a.md', '02-b.md']) writeFileSync(join(opt('--out'), n), 'c'); ${finishedEvent({})} }`;
  it('a candidate the engine failed on has no result, and is never "reproduced"', () => {
    const r = runMode('sweep', `${two} else process.exit(1);`);
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.summary, /### 2 with no result\n\nAchilles failed on these candidates, so this run gives no result for them\./);
    assert.doesNotMatch(r.summary, /reproduced|no fix proven/);
  });
  it('an investigation that could run nothing is listed with its outcome, and not called reproduced', () => {
    const r = runMode('sweep', `${two} else writeFileSync(opt('--out'), JSON.stringify({ investigationId: 'i', outcome: 'NO_CHECK', delivery: { deliverable: false, reason: 'nothing ran' } }));`);
    assert.match(r.summary, /### 2 investigated, no fix proven/);
    assert.match(r.summary, /`01-a\.md` \(NO_CHECK\)/);
    assert.doesNotMatch(r.summary, /were reproduced|2 reproduced/);
  });
  it('a walk that stopped early, and a walk of no files, are said', () => {
    assert.match(runMode('sweep', finishedEvent({ filesRead: 4000, truncated: true })).summary, /not read in full\.\*\* Achilles read 4000 JavaScript or TypeScript files\./);
    const none = runMode('sweep', finishedEvent({ filesRead: 0 }));
    assert.match(none.annotations.join('\n'), /The workspace is empty, so Achilles checked nothing/);
    assert.doesNotMatch(none.summary, /No candidate was written/);
  });
});

describe('code scanning is updated only by a run that tested the code', () => {
  const withSarif = (report) => `${writeReport(report)} writeFileSync(join(opt('--out'), 'security.sarif'), '{"runs":[{"results":[]}]}');`;
  const notInstalled = { ...CLEAN_REPORT, installed: false, probes: [{ id: 'P', class: 'P', verdict: 'ABSTAINED', site: { kind: 'package', file: 'package.json' } }], fuzz: { functions: 0, calls: 0 } };
  it('a run that could not exercise the code uploads nothing, so GitHub does not close earlier alerts as fixed', () => {
    const r = runMode('security', withSarif(notInstalled), { CREDDA_UPLOAD_SARIF: 'true' });
    assert.equal(r.status, 0, r.stderr);
    assert.equal(r.outputs['sarif-upload'], 'false');
    assert.notEqual(r.outputs['sarif-path'], '', 'the file is still named for the caller');
    assert.match(r.summary, /\*\*Code scanning was not updated\.\*\*/);
    assert.doesNotMatch(runMode('security', withSarif(notInstalled), { CREDDA_UPLOAD_SARIF: 'false' }).summary, /Code scanning was not updated/);
  });
  it('a run that tested the code uploads, proven or not', () => {
    const r = runMode('security', withSarif(CLEAN_REPORT), { CREDDA_UPLOAD_SARIF: 'true' });
    assert.equal(r.outputs['sarif-upload'], 'true');
    assert.doesNotMatch(r.summary, /Code scanning was not updated/);
    assert.equal(runMode('security', writeReport(CLEAN_REPORT)).outputs['sarif-upload'], 'false', 'no file, no upload');
  });
  it('a fixed finding closes: the probe that proved it now answers CLEAN, in a package with no function to fuzz', () => {
    const probe = (verdict) => [{ id: 'PATH_TRAVERSAL', class: 'PATH_TRAVERSAL', verdict, site: { kind: 'package', file: 'package.json' } }];
    const run = (over) => runMode('security', withSarif({ ...CLEAN_REPORT, fuzz: { functions: 0, calls: 0 }, ...over }), { CREDDA_UPLOAD_SARIF: 'true' });
    const fixed = run({ probes: probe('CLEAN') });
    assert.match(fixed.summary, /could not exercise/, 'the reach warning is unchanged');
    assert.equal(fixed.outputs['sarif-upload'], 'true');
    assert.doesNotMatch(fixed.summary, /Code scanning was not updated/);
    for (const verdict of ['ABSTAINED', 'TIMED_OUT', 'CRASHED', 'NOT_RUN']) assert.equal(run({ probes: probe(verdict) }).outputs['sarif-upload'], 'false', verdict);
    assert.equal(run({ probes: probe('CLEAN'), installed: false }).outputs['sarif-upload'], 'false', 'a failed install');
    assert.equal(run({ probes: [{ ...probe('CLEAN')[0], site: { kind: 'source', file: 'a.js', line: 1 } }] }).outputs['sarif-upload'], 'false', 'a pattern read from source');
  });
  it('a workspace: no package exercised uploads nothing, some exercised uploads', () => {
    const ws = (exercised) => ({ ...CLEAN_REPORT, installed: false, workspaceScan: { total: 2, considered: 2, scanned: 2, exercised, cap: 10, notTested: exercised === 0 ? ['a', 'b'] : ['b'], overCap: [] }, packages: [{ path: 'a', scope: 'full' }, { path: 'b', scope: 'full' }] });
    assert.equal(runMode('security', withSarif(ws(0)), { CREDDA_UPLOAD_SARIF: 'true' }).outputs['sarif-upload'], 'false');
    assert.equal(runMode('security', withSarif(ws(1)), { CREDDA_UPLOAD_SARIF: 'true' }).outputs['sarif-upload'], 'true');
  });
  it('the upload step reads that answer', () => {
    const yml = readFileSync(join(ROOT, 'action.yml'), 'utf8');
    const at = yml.indexOf('- name: Upload proven findings to code scanning');
    assert.match(yml.slice(at, yml.indexOf('continue-on-error', at)), /\n      if: inputs\.mode == 'security' && inputs\.upload-sarif == 'true' && steps\.credda\.outputs\.sarif-upload == 'true'\n/);
  });
});

describe('a security.json that holds no findings list is red, never "0 findings"', () => {
  for (const [name, text] of [['empty', ''], ['cut short', '{"findings":[{"id":'], ['null', 'null'], ['an array', '[]'], ['{}', '{}'], ['another shape', '{"schemaVersion":9,"results":[1],"probes":[]}']]) {
    it(name, () => {
      const r = runMode('security', writeReport(text));
      assert.equal(r.status, 1, r.summary);
      assert.equal(r.outputs['security-findings'], undefined);
      assert.match(r.annotations.join('\n'), /^::error::Achilles security wrote a result /);
    });
  }
});

describe('fitMarkdown', () => {
  it('leaves text that fits alone, and cuts the rest at a line end with the note outside any fence or <details>', () => {
    assert.equal(fitMarkdown('a\nb', 10, 'cut'), 'a\nb');
    const text = `# Report\n\n<details><summary>x</summary>\n\n\`\`\`\`js\n${'code();\n'.repeat(500)}\`\`\`\`\n\n</details>\n`;
    const out = fitMarkdown(text, 1000, 'The rest was cut.');
    assert.ok(out.length <= 1000, String(out.length));
    assert.match(out, /\ncode\(\);\n````\n<\/details>\n\nThe rest was cut\.\n$/);
  });
  it('one line over the limit keeps a piece of it', () => {
    const out = fitMarkdown('x'.repeat(5000), 1000, 'cut');
    assert.ok(out.length <= 1000 && out.startsWith('xxx') && out.endsWith('cut\n'));
  });
  it('a fence inside a list item is closed inside it, so the note is not read as code', () => {
    const out = fitMarkdown(`- **X**\n\n  \`\`\`js\n${'  code();\n'.repeat(400)}  \`\`\`\n`, 1000, 'cut');
    assert.match(out, /\n {2}code\(\);\n {2}```\n\ncut\n$/);
  });
  it('every open <details> is closed, whatever its attributes, so the note is never folded away', () => {
    const out = fitMarkdown(`<details open><summary>a</summary>\n\n<details><summary>b</summary>\n\n${'text\n'.repeat(400)}`, 1000, 'cut');
    assert.match(out, /\ntext\n<\/details><\/details>\n\ncut\n$/);
  });
  it('inline code that starts a line with three backticks opens no fence', () => {
    assert.match(fitMarkdown(`\`\`\`one\`\`\` is code\n\n${'text\n'.repeat(400)}`, 1000, 'cut'), /\ntext\n\ncut\n$/);
  });
  it('a character of two units is never cut in half', () => {
    for (const lead of ['', 'a', 'ab']) assert.ok(fitMarkdown(lead + '\u{1F600}'.repeat(5000), 1000, 'cut').isWellFormed(), lead);
  });
});

describe('a job summary GitHub would refuse for its size', () => {
  const LIMIT = 1024 * 1024;
  const many = (n, extra = {}) => Array.from({ length: n }, (_, i) => ({
    id: `PROTOTYPE_POLLUTION@src/f${i}.js:${i}`, class: 'PROTOTYPE_POLLUTION', cwe: 'CWE-1321', language: 'javascript', site: { kind: 'source', file: `src/f${i}.js`, line: i + 1 },
    sentence: `merge${i} leaves a property on Object.prototype. ${'detail '.repeat(60)}`, program: 'x();\n'.repeat(400), ...extra,
  }));
  it('1,000 findings: fits, counts every finding, says how many are not shown, and still says what was reached', () => {
    const r = runMode('security', writeReport({ ...CLEAN_REPORT, findings: many(1000) }));
    assert.equal(r.status, 0, r.stderr);
    assert.ok(Buffer.byteLength(r.summary) < LIMIT, String(Buffer.byteLength(r.summary)));
    assert.equal(r.outputs['security-findings'], '1000');
    assert.match(r.summary, /### 1000 proven findings/);
    const shown = r.summary.match(/^#### \d+\. /gm).length;
    assert.ok(shown > 50);
    assert.match(r.summary, new RegExp(`\\*\\*${1000 - shown} more proven findings are not shown here,\\*\\*`));
    assert.match(r.summary, /### What this run reached/);
  });
  it('an exploit program is measured in bytes as it is written, not in characters', () => {
    for (const program of ['中'.repeat(500_000), '\n'.repeat(500_000)]) {
      const r = runMode('security', writeReport({ ...CLEAN_REPORT, findings: many(1, { program }) }));
      assert.ok(Buffer.byteLength(r.summary) < LIMIT, String(Buffer.byteLength(r.summary)));
      assert.match(r.summary, /The exploit is in the SARIF file/);
    }
  });
  it('any other mode is cut at the limit, with a note', () => {
    const r = runMode('investigate', `${INVESTIGATED} else process.stdout.write('line of a report\\n'.repeat(90000));`);
    assert.equal(r.status, 0, r.stderr);
    assert.ok(Buffer.byteLength(r.summary) < LIMIT);
    assert.match(r.summary, /\*\*The rest of this summary was cut\.\*\*/);
  });
});

describe('a comment or pull request body GitHub would refuse for its length', () => {
  it('investigate: the body is cut to fit and links the run, and report-path keeps the whole report', () => {
    const r = runMode('investigate', `${INVESTIGATED} else process.stdout.write('line of a report\\n'.repeat(5000));`);
    assert.equal(r.status, 0, r.stderr);
    const body = readFileSync(r.outputs['body-path'], 'utf8');
    assert.ok(body.length <= 65_536, String(body.length));
    assert.match(body, /The full text is on the job summary of \[this run\]\(https:\/\/github\.com\/acme\/widgets\/actions\/runs\/42\)/);
    assert.ok(readFileSync(r.outputs['report-path'], 'utf8').length > 80_000);
    assert.ok(r.summary.length > 80_000);
  });
  it('triage: the job summary holds the whole reply, as the cut comment says it does', () => {
    const root = mkdtempSync(join(tmpdir(), 'credda-opened-'));
    roots.push(root);
    const opened = join(root, 'event.json');
    writeFileSync(opened, JSON.stringify({ action: 'opened', issue: { number: 7, title: 't', body: 'b' }, repository: { private: false } }));
    const r = runMode('triage', "process.stdout.write('line of a reply\\n'.repeat(5000) + 'THE END\\n'); process.exitCode = 6;", { GITHUB_EVENT_PATH: opened });
    assert.equal(r.status, 0, r.stderr);
    const body = readFileSync(r.outputs['body-path'], 'utf8');
    assert.ok(body.length <= 65_536 && !body.includes('THE END'));
    assert.match(body, /The full text is on the job summary/);
    assert.match(r.summary, /THE END/);
  });
  it('a cut pull request body does not send the reader to a job summary that lacks the text', () => {
    const out = fitBody('line\n'.repeat(20000), 'https://x.test/1', false);
    assert.ok(out.length <= 65_536);
    assert.match(out, /\*\*The rest was cut,\*\* because GitHub limits the length of this text\. It was written by \[this run\]\(https:\/\/x\.test\/1\)\./);
    for (const file of ['sweep.mjs', 'security-fix.mjs']) assert.match(readFileSync(join(ROOT, file), 'utf8'), /, runUrl\(\), false\)/, file);
  });
  it('a short report is posted as it is', () => {
    const r = runMode('investigate', `${INVESTIGATED} ${REPORTS}`);
    assert.equal(readFileSync(r.outputs['body-path'], 'utf8'), readFileSync(r.outputs['report-path'], 'utf8'));
  });
});

/*
 * security.json stays with the customer. An engine may add fields to it at any time, such as lines of the scanned code.
 * This action prints and sends only the fields it knows by name. Here every object of a report also holds fields nobody
 * reads, each with a marker and the place it was put, and the marker must not come out anywhere. Every request the
 * scripts make is answered by a stand-in and written to a file. Nothing leaves this machine.
 */
describe('a field of security.json that this action does not know', () => {
  const MARK = 'FIELDNOBODYREADS';
  /** A nested field with code, a script and printed text in it. */
  const detail = (t) => {
    const call = { path: t, shape: t, how: t, entry: t, method: t };
    const line = { file: t, line: 5, column: 3, function: t, text: t };
    return {
      tier: t, call, effect: t,
      arms: [{ id: t, role: t, mode: t, value: t, key: t, effect: true, found: [t], wallMs: 1 }],
      diagnosis: {
        call, pointer: { ...line, by: t, excerpt: { start: 4, lines: [t, t] }, callers: [line], dependency: t }, pointerNote: t,
        replay: { script: t, affected: true, output: t }, replayNote: t, replaySaid: t,
      },
    };
  };
  /** The same value with such fields in every object of it, at every depth. */
  const salted = (value, at = 'report') => {
    if (Array.isArray(value)) return value.map((v, i) => salted(v, `${at}[${i}]`));
    if (value === null || typeof value !== 'object') return value;
    const t = `${MARK} in ${at}`;
    const known = Object.entries(value).map(([k, v]) => [k, salted(v, `${at}.${k}`)]);
    return { ...Object.fromEntries(known), [MARK]: t, commit: t, branch: t, scanned: { commit: t, branch: t }, lines: [t], detail: detail(t) };
  };

  // Every request of run.mjs, notify.mjs and integrate.mjs, and the receipt, end up in this file.
  const RECORDER = `import { appendFileSync, existsSync, readFileSync } from 'node:fs';
    const file = process.env.RECORD;
    const seen = () => (existsSync(file) ? readFileSync(file, 'utf8').trim().split('\\n').map((l) => JSON.parse(l)) : []);
    globalThis.fetch = async (url, init = {}) => {
      const { host, pathname } = new URL(url);
      const body = String(init.body ?? '');
      const method = init.method ?? 'GET';
      const comment = seen().filter((r) => r.host === 'api.github.com' && r.body !== '').at(-1);
      appendFileSync(file, JSON.stringify({ host, method, url: String(url), headers: init.headers ?? {}, body }) + '\\n');
      const answer = (status, json) => new Response(JSON.stringify(json), { status });
      if (host === 'api.github.com' && method === 'GET') return answer(200, comment ? [{ id: 1, user: { type: 'Bot' }, body: JSON.parse(comment.body).body }] : []);
      if (host === 'api.linear.app') return answer(200, { data: body.includes('issueCreate') ? { issueCreate: { success: true, issue: { id: '1' } } } : { issues: { nodes: [] } } });
      if (host === 'acme.atlassian.net') return answer(200, pathname.includes('/search') ? { issues: [] } : { key: 'SEC-1' });
      return answer(method === 'POST' && host === 'api.github.com' ? 201 : 200, { id: 1 });
    };`;
  const RECEIPT = `import { appendFileSync } from 'node:fs';
    export async function buildRunReport(facts) { return facts; }
    export async function reportRun(report) { appendFileSync(process.env.RECORD, JSON.stringify({ host: 'receipt', body: JSON.stringify(report) }) + '\\n'); return { entitlement: 'allowed', recorded: true }; }`;
  const engineFor = (report) => `const report = ${JSON.stringify(report)};
    for (const a of report.fixes?.attempts ?? []) if (a.patch) { a.patchFile = join(opt('--out'), 'fix-' + a.class + '.patch'); writeFileSync(a.patchFile, a.patch); }
    writeFileSync(join(opt('--out'), 'security.json'), JSON.stringify(report));`;

  /** Runs the security step for each report in turn, as steps of one job, then each step after it. Returns all that came out, by where. */
  const everySurface = (...reports) => {
    const dir = mkdtempSync(join(tmpdir(), 'credda-fields-'));
    roots.push(dir);
    const record = join(dir, 'requests.jsonl');
    writeFileSync(join(dir, 'recorder.mjs'), RECORDER);
    const repo = { full_name: 'acme/widgets' };
    writeFileSync(join(dir, 'event.json'), JSON.stringify({ repository: { private: false }, pull_request: { number: 12, head: { sha: 'a'.repeat(40), repo }, base: { sha: 'b'.repeat(40), repo } } }));
    const shared = { NODE_OPTIONS: `--import=${join(dir, 'recorder.mjs')}`, RECORD: record, GITHUB_REPOSITORY: 'acme/widgets', GITHUB_RUN_ID: '42', CREDDA_ACTION_ROOT: ROOT, CREDDA_MODE: 'security' };
    const r = runMode('security', reports.map(engineFor), {
      ...shared, GITHUB_EVENT_NAME: 'pull_request', GITHUB_EVENT_PATH: join(dir, 'event.json'), GH_TOKEN: 'token', CREDDA_PR_COMMENT: 'true', CREDDA_FIX: 'true',
      CREDDA_OPEN_PULL_REQUEST: 'true', CREDDA_KEEP_REPORT: 'true', CREDDA_UPLOAD_SARIF: 'true', CREDDA_EXTRA_PROBES: 'injection,ssrf,xss', CREDDA_METERING_URL: 'https://backend.credda.io/v1/runs',
    }, RECEIPT);
    assert.equal(r.status, 0, r.stdout + r.stderr);
    assert.ok(readFileSync(r.outputs['security-json-path'], 'utf8').includes(MARK), 'the report itself has the marker');
    const later = {
      PATH: process.env.PATH, ...shared, GITHUB_STEP_SUMMARY: join(r.root, 'summary.md'), CREDDA_SECURITY_JSON: r.outputs['security-json-path'], CREDDA_FIX_DELIVERY: r.outputs['fix-delivery-path'],
      CREDDA_SECURITY_FINDINGS: r.outputs['security-findings'], CREDDA_NOTIFY_URL: 'https://hook.example.test/x', CREDDA_NOTIFY_ON: 'always', CREDDA_SLACK_WEBHOOK_URL: 'https://hooks.slack.com/services/T/B/C',
      CREDDA_LINEAR_API_KEY: 'linear-key', CREDDA_LINEAR_TEAM_ID: 'team', CREDDA_JIRA_BASE_URL: 'https://acme.atlassian.net', CREDDA_JIRA_EMAIL: 'bot@acme.test', CREDDA_JIRA_API_TOKEN: 'jira-token', CREDDA_JIRA_PROJECT_KEY: 'SEC',
    };
    let log = r.stdout + r.stderr;
    for (const [script, ...args] of [['notify.mjs'], ['integrate.mjs', 'slack'], ['integrate.mjs', 'linear'], ['integrate.mjs', 'jira']]) {
      const step = spawnSync(process.execPath, [join(ROOT, script), ...args], { encoding: 'utf8', env: later });
      assert.equal(step.status, 0, step.stderr);
      log += step.stdout + step.stderr;
    }
    const patches = r.outputs['fix-patches'];
    const out = {
      'the log and its annotations': log,
      'the job summary': readFileSync(join(r.root, 'summary.md'), 'utf8'),
      'the step outputs': JSON.stringify(r.outputs),
      'the record for later steps': readFileSync(r.outputs['fix-delivery-path'], 'utf8'),
      'the text of a fix pull request': patches === '' ? '' : readdirSync(patches).filter((f) => f.endsWith('.md')).map((f) => readFileSync(join(patches, f), 'utf8')).join('\n'),
    };
    for (const q of readFileSync(record, 'utf8').trim().split('\n').map((l) => JSON.parse(l))) out[`a request to ${q.host}`] = `${out[`a request to ${q.host}`] ?? ''}${JSON.stringify(q)}\n`;
    return out;
  };
  const leaks = (surfaces) => Object.entries(surfaces).flatMap(([where, text]) => [...new Set(text.match(new RegExp(`.{0,30}${MARK}.{0,80}`, 'gi')) ?? [])].map((m) => `${where}: ${m}`));

  const pkg = { kind: 'package', file: 'package.json' };
  const src = (line) => ({ kind: 'source', file: 'src/a.js', line });
  const fuzz = { function: 'merge', fuzzer: 'f', seed: 1, iteration: 2, input: '({})' };
  const finding = { id: 'PROTOTYPE_POLLUTION', language: 'javascript', class: 'PROTOTYPE_POLLUTION', cwe: 'CWE-1321', site: pkg, sentence: 'Calling `merge` once with an input leaves a property on Object.prototype.', programFile: 'p.cjs', program: 'p();', alsoThrough: [{ ...fuzz, function: 'set' }] };
  const attempt = (cls, status, more) => ({ class: cls, language: 'javascript', findings: [cls], status, reason: 'why', gates: [{ gate: 'exploit', status: 'PASS', reason: 'ok' }], ...more });
  const record = { functions: 2, calls: 9, hits: 2, proven: 1, targets: [{ name: 'merge', iterations: 9, stoppedBy: 'budget' }], note: 'a note',
    dropped: [{ kind: 'slow', target: 'merge', iteration: 3, reason: 'the reproducer claimed the hit again in a fresh container, and no oracle' }],
    reach: { from: 'src', node: '22.18.0', imported: ['src/a.js'], failed: [{ module: 'src/b.js', error: 'no such module' }], filesLoaded: 1, cap: 60 } };
  /** One package with something for every part of every surface. */
  const FULL = {
    ...CLEAN_REPORT, note: 'a note', leftBehind: ['/tmp/x'], notScanned: { total: 1, listed: [{ path: 'api', manifest: 'go.mod' }] }, untested: [{ language: 'python', reason: 'it did not build' }],
    findings: [finding, { ...finding, id: 'PROTOTYPE_POLLUTION@fuzz:merge', fuzz }, { ...finding, id: 'PATH_TRAVERSAL', class: 'PATH_TRAVERSAL', cwe: 'CWE-22', site: src(3) }],
    probes: ['PROVEN', 'CLAIMED', 'REFUSED', 'CLEAN', 'ABSTAINED', 'TIMED_OUT', 'CRASHED', 'NOT_RUN', 'SOMETHING_NEW'].map((verdict, i) => ({ id: `SSRF@${i}`, class: 'SSRF', language: 'javascript', verdict, site: i % 2 ? pkg : src(i), said: 'said' })),
    fuzz: record, pythonFuzz: record, python: { built: true, reach: { imported: ['a'], failed: [{ module: 'b', error: 'e' }], djangoMinimal: { apps: [], error: 'e' } }, dataFilesCopied: { files: 1, entries: [], skipped: [] } },
    unproven: [{ id: 'u', rule: 'R', reason: 'x' }], unprovenByDesign: [{ ...finding, reason: 'x' }],
    fixes: {
      provider: 'p', modelBacked: true, counts: { proven: 1, rejected: 1, declinedProven: 1, notAttempted: 1 },
      attempts: [
        attempt('PROTOTYPE_POLLUTION', 'FIX_PROVEN', { verdict: 'FIX_PROVEN', patch: 'diff --git a/a.js b/a.js\n', filesChanged: ['a.js'], targetVerdicts: [{ targetId: 'PROTOTYPE_POLLUTION', verdict: 'FIXED', decidedBy: ['exploit'] }] }),
        attempt('PATH_TRAVERSAL', 'FIX_REJECTED', { stoppedAt: 'check-fix', verdict: 'BROKE_FEATURE', gates: [{ gate: 'functional', status: 'FAIL', reason: 'broke' }] }),
        attempt('SSRF', 'DECLINED_PROVEN'), attempt('OTHER', 'NOT_ATTEMPTED'), attempt('OTHER', 'SOMETHING_NEW'),
      ],
    },
  };
  const FAILED = { ...CLEAN_REPORT, installed: false, installError: 'E404', probes: [{ id: 'A', class: 'A', verdict: 'ABSTAINED', site: pkg, said: 'said' }], fuzz: { functions: 0, calls: 0, note: 'not run' } };
  const spaces = (exercised) => ({
    ...CLEAN_REPORT, findings: exercised ? [{ ...finding, id: 'packages/a/PROTOTYPE_POLLUTION', package: 'packages/a' }] : [], workspaceScan: { total: 3, considered: 3, scanned: 2, exercised, cap: 2, notTested: ['packages/b'], overCap: ['packages/c'] },
    packages: [{ path: 'packages/a', name: 'a', scope: 'full', exercised: exercised > 0, summary: { attempted: 1, clean: 1 }, fuzz: record }, { path: 'packages/b', untested: [{ language: 'javascript', reason: 'why' }] }, { path: 'packages/c', scopeReason: 'over the cap' }],
  });

  it('comes out nowhere, when a report has something for every part of every surface', () => {
    const surfaces = everySurface(salted(FULL));
    // First, that each surface is there and says what it should, so that an empty one cannot pass.
    for (const where of ['the job summary', 'the text of a fix pull request', 'the record for later steps', 'the log and its annotations', ...['api.github.com', 'hooks.slack.com', 'api.linear.app', 'acme.atlassian.net'].map((h) => `a request to ${h}`)]) {
      assert.match(surfaces[where] ?? '', /PROTOTYPE_POLLUTION/, where);
    }
    assert.match(surfaces['a request to hook.example.test'], /provenFindings/);
    assert.match(surfaces['a request to receipt'], /SECURITY_PROVEN/);
    assert.match(surfaces['the step outputs'], /security-reach/);
    for (const part of ['### Fixes', 'not counted as findings', 'refused claim', 'listed as unproven', 'Not scanned:', 'temp directory', 'Python modules', 'Loaded from source', '### Extra probe classes']) assert.ok(surfaces['the job summary'].includes(part), part);
    assert.deepEqual(leaks(surfaces), []);
  });

  it('comes out nowhere, when the package did not install, for a workspace, and after an earlier comment', () => {
    for (const reports of [[FAILED], [spaces(1)], [spaces(0)], [FULL, { ...CLEAN_REPORT, engineVersion: '0.1.31' }]]) {
      const surfaces = everySurface(...reports.map((r) => salted(r)));
      assert.match(surfaces['the job summary'], /Achilles security/);
      assert.deepEqual(leaks(surfaces), []);
    }
  });

  it('comes out nowhere, for every report in the fixtures that an engine wrote', () => {
    const dir = join(ROOT, '.github', 'fixtures');
    const reports = readdirSync(dir, { recursive: true }).map(String).filter((f) => /^security-.*\.json$/.test(f)).map((f) => [f, JSON.parse(readFileSync(join(dir, f), 'utf8'))]).filter(([, r]) => Array.isArray(r.findings));
    assert.ok(reports.length >= 10, String(reports.length));
    for (const [file, report] of reports) assert.deepEqual(leaks(everySurface(salted(report))), [], file);
  });

  it('the search finds the marker when it is there, escaped or in another case', () => {
    assert.equal(leaks({ a: `x ${MARK} in report`, b: `**${MARK.toLowerCase()}**`, c: 'nothing' }).length, 2);
  });

  it('keep-report copies four files by name, whatever else the engine wrote beside them', () => {
    const FOUR = ['security.json', 'security.md', 'security.sarif', 'unproven.sarif'];
    const beside = ['finding-01-a.html', 'finding-01-a.md', 'finding-01-a-replay.cjs', 'security.html', 'security.json.bak', 'fix-A.patch', 'pages/index.html', 'pages/security.json'];
    const r = runMode('security', `const { mkdirSync } = await import('node:fs'); mkdirSync(join(opt('--out'), 'pages')); for (const f of ${JSON.stringify([...FOUR, ...beside])}) writeFileSync(join(opt('--out'), f), 'x'); ${writeReport(CLEAN_REPORT)}`, { CREDDA_KEEP_REPORT: 'true' });
    assert.equal(r.status, 0, r.stderr);
    assert.deepEqual(readdirSync(r.outputs['security-report-path'], { recursive: true }).sort(), FOUR);
  });
});

describe('an input that is blank, misspelt or of the wrong type', () => {
  const posts = (comment) => runMode('investigate', `${INVESTIGATED} ${REPORTS}`, { CREDDA_COMMENT: comment });
  it('comment: no, off and a typo post nothing and say so; True and FALSE are read as written', () => {
    for (const v of ['no', 'off', 'flase']) {
      const r = posts(v);
      assert.equal(r.status, 0, r.stderr);
      assert.equal(r.outputs['should-post'], 'false', v);
      assert.ok(r.annotations.includes(`::warning::The \`comment\` input is "${v}", which is not true, always or false, so nothing is posted. The job summary has the full text.`), r.stdout);
    }
    for (const v of ['yes', 'On', '1']) {
      const r = posts(v);
      assert.equal(r.outputs['should-post'], 'true', `${v} posts on @v1 today, and still does`);
      assert.ok(r.annotations.includes(`::warning::The \`comment\` input is "${v}", which is not true, always or false, so it is read as true.`), r.stdout);
    }
    for (const [v, post] of [['', 'true'], ['true', 'true'], ['True', 'true'], ['always', 'true'], ['FALSE', 'false'], ['false', 'false']]) {
      const r = posts(v);
      assert.equal(r.outputs['should-post'], post, v);
      assert.deepEqual(r.annotations, [], v);
    }
  });
  it('an on/off input: only true is on, as on @v1 today; True and yes are off and named, blank is the default', () => {
    const kept = (v) => runMode('security', writeReport(CLEAN_REPORT), { CREDDA_KEEP_REPORT: v });
    assert.notEqual(kept('true').outputs['security-report-path'], '');
    for (const v of ['True', 'yes']) {
      const r = kept(v);
      assert.equal(r.outputs['security-report-path'], '', v);
      assert.deepEqual(r.annotations, [`::warning::The \`keep-report\` input is "${v}", so it is off. To turn it on, write 'true' in lower case.`]);
    }
    for (const v of ['', 'false', 'False', 'no', 'off', '0']) assert.deepEqual(kept(v).annotations, [], `${v} is off, and off is what it says`);
  });
  it('open-pull-request: True stays a warning, because a job with no contents: write would turn red at the push', () => {
    const proven = `if (args[0] === 'investigate') writeFileSync(opt('--out'), JSON.stringify({ investigationId: 'i', outcome: 'O', establishedSomething: true, delivery: { deliverable: true, reason: 'r' } })); else process.stdout.write('text\\n');`;
    const deliver = (v) => runMode('investigate', proven, { CREDDA_OPEN_PULL_REQUEST: v });
    assert.equal(deliver('true').outputs.deliver, 'true');
    const r = deliver('True');
    assert.equal(r.outputs.deliver, 'false');
    assert.match(r.annotations.join('\n'), /^::warning::The `open-pull-request` input is "True", so it is off\./);
  });
  it('upload-sarif: blank switches the upload off, and says so', () => {
    assert.match(runMode('security', writeReport(CLEAN_REPORT), { CREDDA_UPLOAD_SARIF: '' }).annotations.join('\n'), /The `upload-sarif` input is blank, so it is off\./);
    assert.deepEqual(runMode('security', writeReport(CLEAN_REPORT), { CREDDA_UPLOAD_SARIF: 'True' }).annotations, [], 'the step uploads for True');
  });
  it('a value with a line break cannot write a second workflow command', () => {
    const r = runMode('security', writeReport(CLEAN_REPORT), { CREDDA_KEEP_REPORT: 'x\n::error::forged' });
    assert.ok(!r.stdout.split('\n').some((l) => l.startsWith('::error::forged')), r.stdout);
  });
  it('max-candidates: 0 and a word fall back to 3, and say so', () => {
    for (const v of ['0', 'two', '-1']) {
      assert.match(runMode('sweep', finishedEvent({}), { CREDDA_MAX_CANDIDATES: v }).annotations.join('\n'), new RegExp(`The \`max-candidates\` input is "${v}", which is not a whole number above 0, so 3 is used\\.`));
    }
    assert.deepEqual(runMode('sweep', finishedEvent({}), { CREDDA_MAX_CANDIDATES: '5' }).annotations, []);
  });
});

/** The shell of one step of action.yml, as the runner gives it to bash. */
function stepScript(name) {
  const yml = readFileSync(join(ROOT, 'action.yml'), 'utf8');
  const at = yml.indexOf(`- name: ${name}`);
  assert.ok(at > 0, `step ${name} exists`);
  return /\n      run: \|\n((?:        .*\n|\n)+)/.exec(yml.slice(at))[1].replace(/^        /gm, '');
}

describe('the step that posts the comment (action.yml)', () => {
  const script = stepScript('Post the comment');
  const post = (ghExit) => {
    const root = mkdtempSync(join(tmpdir(), 'credda-post-'));
    roots.push(root);
    writeFileSync(join(root, 'gh'), `#!/bin/sh\necho "$@" > ${join(root, 'args')}\n[ ${ghExit} = 0 ] || echo 'HTTP 403: Resource not accessible by integration' >&2\nexit ${ghExit}\n`, { mode: 0o755 });
    writeFileSync(join(root, 'summary'), '');
    const r = spawnSync('bash', ['-eo', 'pipefail', '-c', script], { encoding: 'utf8', env: { PATH: `${root}:${process.env.PATH}`, ISSUE_NUMBER: '7', GITHUB_REPOSITORY: 'acme/widgets', BODY_PATH: '/tmp/body.md', GITHUB_STEP_SUMMARY: join(root, 'summary') } });
    return { ...r, args: readFileSync(join(root, 'args'), 'utf8').trim(), summary: readFileSync(join(root, 'summary'), 'utf8') };
  };
  it('a refused post is red, names the permission, and the summary says the comment was not posted', () => {
    const r = post(1);
    assert.equal(r.status, 1);
    assert.match(r.stdout, /^::error::The Achilles comment on issue #7 could not be posted\..*'issues: write'/m);
    assert.match(r.summary, /### The comment was not posted/);
  });
  it('a post that worked says nothing more', () => {
    const r = post(0);
    assert.equal(r.status, 0, r.stderr);
    assert.equal(r.args, 'issue comment 7 --repo acme/widgets --body-file /tmp/body.md');
    assert.equal(r.stdout + r.summary, '');
  });
  it('the job summary does not claim the comment before it is posted', () => {
    assert.doesNotMatch(runMode('investigate', `${INVESTIGATED} ${REPORTS}`).summary, /was posted/);
  });
});

describe('a run that gave the customer nothing is not counted', () => {
  const METER = "export const buildRunReport = async (f) => f; export const reportRun = async (r) => { console.log('RECEIPT ' + r.outcome); return { entitlement: 'ok', recorded: true }; }; export const declineRepliesAllowed = () => true;";
  const receipts = (rest) => runMode('investigate', `${INVESTIGATED} ${rest}`, { CREDDA_METERING_URL: 'https://meter.test/v1/runs' }, METER);
  it('investigate: no receipt when the report could not be rendered, one when it was', () => {
    const failed = receipts('else process.exit(1);');
    assert.equal(failed.status, 1);
    assert.doesNotMatch(failed.stdout, /RECEIPT/);
    assert.equal(receipts(REPORTS).stdout.match(/RECEIPT SOME_OUTCOME/g).length, 1);
  });
});

describe('a Linear or Jira destination with only some of its inputs', () => {
  const run = (set) => runMode('security', writeReport(CLEAN_REPORT), { CREDDA_TRACKER_INPUTS_SET: set });
  it('names each input that is missing, in the log and on the summary', () => {
    // The runner leaves a space for each input that is empty.
    const linear = run(' linear-team-id    ');
    assert.deepEqual(linear.annotations, ["::warning::Achilles files nothing in Linear: `linear-api-key` is empty. If a secret fills it, check the secret's name, and that this job may read it."]);
    assert.match(linear.summary, /\*\*Achilles files nothing in Linear: `linear-api-key` is empty\./);
    assert.match(run('jira-base-url jira-project-key').annotations.join('\n'), /nothing in Jira: `jira-email`, `jira-api-token` are empty\./);
  });
  it('says nothing for a destination with every input, or none', () => {
    for (const set of ['', '     ', 'linear-api-key linear-team-id', 'jira-base-url jira-email jira-api-token jira-project-key']) assert.deepEqual(run(set).annotations, [], set);
  });
  it('action.yml passes the name of each input its step needs, and never a value', () => {
    const yml = readFileSync(join(ROOT, 'action.yml'), 'utf8');
    const block = /CREDDA_TRACKER_INPUTS_SET: >-\n((?: {10}.*\n)+)/.exec(yml)[1];
    for (const name of ['linear-api-key', 'linear-team-id', 'jira-base-url', 'jira-email', 'jira-api-token', 'jira-project-key']) {
      assert.ok(block.includes(`\${{ inputs.${name} != '' && '${name}' || '' }}`), name);
    }
  });
});

describe('discover with an odd file name', () => {
  it('a backtick or a line break in a path cannot close its code span', () => {
    const row = (standing) => `console.log(JSON.stringify(${JSON.stringify({ type: 'discovery.candidate', standing, class: 'C', title: 'T', file: 'src/a`<img src=x>\n# h.js', line: 3 })}));`;
    const r = runMode('discover', `${row('STATED')} ${row('PROPOSED')} ${finishedEvent({})}`);
    assert.equal(r.status, 0, r.stderr);
    assert.equal(r.summary.split('\n').filter((l) => l === '  ``src/a`<img src=x> # h.js:3``').length, 2, r.summary);
  });
});

describe('the engine fetch on a bad network', () => {
  /** Runs `use(url)` against a local server whose answer to request n is `answer(n, res)`. */
  const against = async (answer, use) => {
    let n = 0;
    const server = createServer((req, res) => answer((n += 1), res));
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    try {
      const got = await use(`http://127.0.0.1:${server.address().port}/`).then((value) => ({ value }), (error) => ({ error: error.message }));
      return { ...got, requests: n };
    } finally {
      server.closeAllConnections();
      await new Promise((r) => server.close(r));
    }
  };
  const now = async () => {};
  const fetchEngine = (url) => download({ endpoint: url, version: 'v0.1.31', licenseKey: '', token: 't', sleep: now });
  const mint = (url) => mintIdToken({ ACTIONS_ID_TOKEN_REQUEST_URL: `${url}?a=1`, ACTIONS_ID_TOKEN_REQUEST_TOKEN: 'runner-secret' }, fetch, now);
  const cut = (res) => {
    res.writeHead(200, { 'content-length': '1000' });
    res.write('x'.repeat(300));
    setTimeout(() => res.destroy(), 10);
  };

  it('a download that stops half way is tried again, and says what happened when it never finishes', async () => {
    const once = await against((n, res) => (n === 1 ? cut(res) : res.end('y'.repeat(1000))), fetchEngine);
    assert.equal(once.value?.length, 1000, once.error);
    const always = await against((n, res) => cut(res), fetchEngine);
    assert.equal(always.requests, 3);
    assert.match(always.error, /^The download of the Achilles engine from http:\S+ stopped part way \(.+\)\. This is an outage on our side or a network problem on the runner, not a problem with your repository\.$/);
  });
  it('a refusal is still never retried', async () => {
    const r = await against((n, res) => res.writeHead(403).end('{"message":"no"}'), fetchEngine);
    assert.equal(r.requests, 1);
    assert.equal(r.error, 'Achilles could not start: no');
  });
  it('a token request that drops or answers 503 is tried again', async () => {
    for (const first of [(res) => res.destroy(), (res) => res.writeHead(503).end()]) {
      const r = await against((n, res) => (n === 1 ? first(res) : res.end('{"value":"tok"}')), mint);
      assert.deepEqual(r, { value: 'tok', requests: 2 });
    }
  });
  it('a token request that never works names GitHub, not "fetch failed" alone, and never the runner token', async () => {
    const dropped = await against((n, res) => res.destroy(), mint);
    assert.equal(dropped.requests, 3);
    assert.match(dropped.error, /^Achilles could not get a token from GitHub's OIDC provider \(fetch failed, \w+\)\. This is between the runner and GitHub/);
    const refused = await against((n, res) => res.writeHead(403).end(), mint);
    assert.equal(refused.requests, 1);
    assert.match(refused.error, /^GitHub's OIDC provider answered 403 /);
    assert.ok(!`${dropped.error}${refused.error}`.includes('runner-secret'));
    const garbled = await against((n, res) => res.end('eyTOKEN'), mint);
    assert.match(garbled.error, /\(the answer was not JSON\)/);
    assert.ok(!garbled.error.includes('eyTOKEN'));
  });
});

/*
 * `compare-with-base`. The engine's part is `credda security --base` in v0.1.31 (core dd03c99e, apps/cli/src/security-attribution.ts).
 *
 * WHERE THE DATA COMES FROM. The findings and probes have the shape of the engine's own tests for it
 * (apps/cli/test/security-attribution.test.ts: `finding`, `probe`, `report`). Every `attribution` below is what the engine's
 * own attributeReport() wrote for them, run on 2026-12-12 from that commit, with the commit ids replaced. No engine, Docker
 * or network runs here: what a real scan labels is checked on a Linux machine by a person.
 */
const BASE_SHA = 'b'.repeat(40);
const PKG_SITE = { kind: 'package', file: 'package.json' };
const engineFinding = (id, attribution, extra = {}) => ({
  id, language: 'javascript', class: id.split('/').pop(), cwe: 'CWE-1321', site: PKG_SITE, sentence: `${id} proven`, program: '/* p */', programFile: 'p.cjs', oracle: 'witness-single-input',
  ...(attribution === null ? {} : { attribution }), ...extra,
});
const OLD = { label: 'PRE_EXISTING', reason: 'also proven at the base', base: [{ verdict: 'PROVEN', said: 'proven at PATH_TRAVERSAL' }] };
const NEW = {
  label: 'INTRODUCED', reason: 'the base ran clean: clean; all 1 PROTOTYPE_POLLUTION probe of the package ran clean',
  base: [{ verdict: 'CLEAN', said: 'clean; all 1 PROTOTYPE_POLLUTION probe of the package ran clean' }],
};
const UNKNOWN = {
  label: 'UNATTRIBUTED', reason: 'the base was ABSTAINED: Nothing measured: no exported function took an archive.',
  base: [{ verdict: 'ABSTAINED', said: 'Nothing measured: no exported function took an archive.' }],
};
const BASE_FAILED = {
  label: 'UNATTRIBUTED', reason: 'a rerun did not run: the base tree cccccccccccc came out with 3 of its 9 files missing (a.js, b.js, c.js)',
  base: [{ verdict: 'FAILED', said: 'the base tree cccccccccccc came out with 3 of its 9 files missing (a.js, b.js, c.js)' }],
};
const proven = (f) => ({ id: f.id, language: f.language, class: f.class, cwe: f.cwe, site: f.site, verdict: 'PROVEN', said: 'proven', oracle: f.oracle });
/** A report as the engine writes it: with the top-level record when `--base` was given, without it when not. */
function engineReport(findings, { compared = true } = {}) {
  const count = (label) => findings.filter((f) => f.attribution?.label === label).length;
  return {
    schemaVersion: 1, tool: 'credda security', engineVersion: '0.1.31', installed: true, fuzz: { functions: 1, calls: 9 }, findings,
    probes: [...findings.map(proven), { ...proven(engineFinding('REDIRECT_CREDENTIAL_LEAK', null)), verdict: 'CLAIMED' }],
    ...(compared
      ? {
        attribution: {
          version: 1, base: { ref: BASE_SHA, sha: BASE_SHA, mergeBase: 'c'.repeat(40) }, head: 'd'.repeat(40), runs: { base: findings.length === 0 ? 0 : 1, head: 0 },
          counts: { introduced: count('INTRODUCED'), preExisting: count('PRE_EXISTING'), unattributed: count('UNATTRIBUTED') }, comment: findings.filter((f) => f.attribution?.label === 'INTRODUCED').map((f) => f.id),
        },
      }
      : {}),
  };
}
const unlabelled = (findings) => engineReport(findings.map(({ attribution: _a, ...f }) => f), { compared: false });
const MIXED = [engineFinding('PATH_TRAVERSAL', OLD), engineFinding('PROTOTYPE_POLLUTION', NEW), engineFinding('ARCHIVE_TRAVERSAL', UNKNOWN)];

/** The repository a pull request comes from: the base moved after the pull request opened, and GitHub remade the merge commit. */
const history = (() => {
  let made = null;
  const git = (cwd, ...args) => {
    const r = spawnSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', '-c', 'commit.gpgsign=false', ...args], { cwd, encoding: 'utf8' });
    assert.equal(r.status, 0, `${args.join(' ')}: ${r.stderr}`);
    return r.stdout.trim();
  };
  return () => {
    if (made !== null) return made;
    const root = mkdtempSync(join(tmpdir(), 'credda-base-'));
    roots.push(root);
    const up = join(root, 'up');
    mkdirSync(up);
    git(up, 'init', '-q', '-b', 'main');
    const commit = (name) => {
      writeFileSync(join(up, name), name);
      git(up, 'add', '.');
      git(up, 'commit', '-qm', name);
      return git(up, 'rev-parse', 'HEAD');
    };
    const opened = commit('one');
    git(up, 'checkout', '-qb', 'pr');
    const head = commit('the-change');
    git(up, 'checkout', '-q', 'main');
    const moved = commit('merged-by-somebody-else');
    git(up, 'checkout', '-q', '--detach');
    git(up, 'merge', '-q', '--no-ff', '-m', 'Merge', 'pr');
    git(up, 'update-ref', 'refs/pull/1/merge', 'HEAD');
    const merge = git(up, 'rev-parse', 'HEAD');
    // After that run: the author merges the base in and pushes again. And one who committed on a laptop and then ran `git pull`.
    git(up, 'checkout', '-q', '-b', 'pushed-again', 'pr');
    git(up, 'merge', '-q', '--no-ff', '-m', 'Merge main', 'main');
    const again = commit('one-more');
    git(up, 'checkout', '-q', '-b', 'pulled', opened);
    commit('on-the-laptop');
    git(up, 'merge', '-q', '--no-ff', '-m', 'Merge the pushed branch', 'pr');
    git(up, 'checkout', '-q', 'main');
    /** What actions/checkout does: one ref, at a depth, checked out detached. */
    const checkout = (name, ref, depth) => {
      const dir = join(root, name);
      mkdirSync(dir);
      git(dir, 'init', '-q');
      git(dir, 'fetch', '-q', ...(depth ? [`--depth=${depth}`] : []), `file://${up}`, ref);
      git(dir, 'checkout', '-q', '--detach', 'FETCH_HEAD');
      return dir;
    };
    const eventOf = (name, base, change) => {
      writeFileSync(join(root, name), JSON.stringify({ action: 'reopened', number: 1, pull_request: { number: 1, base: { ref: 'main', sha: base }, head: { ref: 'pr', sha: change } } }));
      return join(root, name);
    };
    const event = eventOf('event.json', opened, head);
    made = {
      root, opened, head, moved, merge, again, event, eventOf, git, checkout,
      full: checkout('full', 'refs/pull/1/merge', 0), shallow: checkout('shallow', 'refs/pull/1/merge', 1), two: checkout('two', 'refs/pull/1/merge', 2), branch: checkout('branch', 'refs/heads/pr', 0),
    };
    return made;
  };
})();

/** A security run on a pull_request event with the input on. The engine prints the arguments it was given. */
const ARGS = "console.log('ENGINE ' + JSON.stringify(args)); ";
const onPull = (report, { workspace = history().full, event = history().event, env = {}, engine = ARGS + writeReport(report) } = {}) => {
  const r = runMode('security', engine, { CREDDA_COMPARE_WITH_BASE: 'true', GITHUB_EVENT_NAME: 'pull_request', GITHUB_SHA: history().merge, GITHUB_WORKSPACE: workspace, GITHUB_EVENT_PATH: event, ...env });
  const ran = r.stdout.split('\n').filter((l) => l.startsWith('ENGINE ')).map((l) => JSON.parse(l.slice(7)));
  return { ...r, ran, base: ran.map((a) => (a.includes('--base') ? a[a.indexOf('--base') + 1] : null)), count: r.outputs['security-new-or-unknown'] };
};

describe('compare-with-base: the commit the engine is given', () => {
  it("the merge commit's first parent, not the older base the event still names", () => {
    const r = onPull(engineReport(MIXED));
    assert.equal(r.status, 0, r.stderr);
    assert.notEqual(history().opened, history().moved);
    assert.deepEqual(r.base, [history().moved]);
  });
  it("the event's base when the pull request's own commit is checked out", () => {
    assert.deepEqual(onPull(engineReport(MIXED), { workspace: history().branch }).base, [history().opened]);
  });
  it('a checkout two commits deep holds the first parent, and that is enough', () => {
    assert.deepEqual(onPull(engineReport(MIXED), { workspace: history().two }).base, [history().moved]);
  });
  it('a pull request that merged its base in, with its own commit checked out: the newer base its event names', () => {
    const { checkout, eventOf, moved, again } = history();
    assert.deepEqual(onPull(engineReport(MIXED), { workspace: checkout('again', 'refs/heads/pushed-again', 0), event: eventOf('again.json', moved, again) }).base, [moved]);
  });
  // Each of these was given a base, and the engine then calls an old or a self-made flaw "older": the gate passed.
  it('no base for a commit this event is not about: the base branch itself, an old run on a newer branch, a merge the author made', () => {
    const { checkout, eventOf, moved, head } = history();
    const cases = {
      'the base branch, which would be compared with itself': ['refs/heads/main', eventOf('on-base.json', moved, head)],
      'the base branch, and an event that names an older base': ['refs/heads/main', history().event],
      'an old run started again after the branch moved': ['refs/heads/pushed-again', history().event],
      "the author's own merge, whose first parent is the author's commit": ['refs/heads/pulled', history().event],
    };
    for (const [i, [name, [ref, event]]] of Object.entries(cases).entries()) {
      const r = onPull(unlabelled([MIXED[0]]), { workspace: checkout(`not-this-${i}`, ref, 0), event });
      assert.deepEqual(r.base, [null], name);
      assert.equal(r.count, '1', name);
      assert.match(r.annotations[0], /^::warning::Achilles did not compare .* Use `actions\/checkout` without `ref:`\./, name);
    }
  });
  it('no base when the base already holds the commit, or when the event names no head commit', () => {
    const { checkout, eventOf, moved, opened } = history();
    const held = onPull(unlabelled([MIXED[0]]), { workspace: checkout('held', 'refs/heads/main', 0), event: eventOf('held.json', moved, moved) });
    assert.deepEqual([held.base, held.count], [[null], '1']);
    assert.match(held.summary, /The base already holds the commit checked out, so there is nothing to compare it with\./);
    const headless = onPull(unlabelled([MIXED[0]]), { event: eventOf('headless.json', opened, undefined) });
    assert.deepEqual([headless.base, headless.count], [[null], '1']);
    assert.match(headless.summary, /The event names no head commit\./);
  });
  it('stands beside --fix', () => {
    const [args] = onPull(engineReport(MIXED), { env: { CREDDA_FIX: 'true' } }).ran;
    assert.deepEqual(args.slice(-3), ['--base', history().moved, '--fix']);
  });
  it('git answers from the checkout alone: every question is asked with no way to a server', () => {
    const { root } = history();
    const bin = join(root, 'bin');
    const seen = join(root, 'asked.txt');
    mkdirSync(bin);
    const real = spawnSync('/bin/sh', ['-c', 'command -v git'], { encoding: 'utf8' }).stdout.trim();
    writeFileSync(join(bin, 'git'), `#!/bin/sh\necho "$GIT_ALLOW_PROTOCOL $GIT_NO_LAZY_FETCH $GIT_TERMINAL_PROMPT" >> '${seen}'\nexec '${real}' "$@"\n`, { mode: 0o755 });
    const r = onPull(unlabelled(MIXED), { workspace: history().shallow, env: { PATH: `${bin}:${process.env.PATH}` } });
    assert.match(r.summary, /The checkout is shallow/);
    assert.deepEqual(readFileSync(seen, 'utf8').trim().split('\n'), ['none 1 0', 'none 1 0', 'none 1 0']);
  });
  it('a base that is not a commit id reaches neither git nor the engine', () => {
    for (const sha of ['--upload-pack=touch pwned', '$(touch pwned)', 'main', '', null, 'B'.repeat(40)]) {
      const event = join(history().root, 'odd-event.json');
      writeFileSync(event, JSON.stringify({ pull_request: { number: 1, base: { sha }, head: { sha: history().head } } }));
      const r = onPull(unlabelled(MIXED), { event });
      assert.deepEqual(r.base, [null], String(sha));
      assert.match(r.summary, /\*\*Not compared with the base\.\*\* The event names no base commit\./);
      assert.equal(r.count, '3');
    }
  });
});

describe('compare-with-base: off, or on any other event, the run is what it was', () => {
  const without = (r) => ({ summary: r.summary, annotations: r.annotations, outputs: r.outputs['security-findings'], upload: r.outputs['sarif-upload'], engine: r.base });
  it('a push, a schedule and a manual run give the engine no base and write the same page', () => {
    const report = unlabelled(MIXED);
    const off = onPull(report, { env: { CREDDA_COMPARE_WITH_BASE: 'false' } });
    assert.deepEqual(off.base, [null]);
    assert.match(off.summary, /### 3 proven findings\n/);
    assert.doesNotMatch(off.summary, /compared|older|new-or-unknown/i);
    for (const name of ['push', 'schedule', 'workflow_dispatch']) {
      const event = join(history().root, 'push.json');
      writeFileSync(event, JSON.stringify({ ref: 'refs/heads/main' }));
      assert.deepEqual(without(onPull(report, { event, env: { GITHUB_EVENT_NAME: name } })), without(off), name);
    }
  });
  it('pull_request_target is not compared, and says so: its checkout is the base branch', () => {
    const r = onPull(unlabelled(MIXED), { env: { GITHUB_EVENT_NAME: 'pull_request_target' } });
    assert.deepEqual(r.base, [null]);
    assert.match(r.annotations.join('\n'), /^::warning::compare-with-base is on, but this run's event is 'pull_request_target', not 'pull_request', so nothing is compared\./);
  });
  it('a merge queue is not compared, and says so: it is the last run before the merge', () => {
    const event = join(history().root, 'queue.json');
    writeFileSync(event, JSON.stringify({ action: 'checks_requested', merge_group: { base_sha: history().opened, head_sha: history().head } }));
    const r = onPull(unlabelled(MIXED), { event, env: { GITHUB_EVENT_NAME: 'merge_group' } });
    assert.deepEqual([r.base, r.count], [[null], '3']);
    assert.match(r.annotations.join('\n'), /^::warning::compare-with-base is on, but this run's event is 'merge_group', not 'pull_request', so nothing is compared\./);
  });
  it('a value that is not true or false is off, says so, and counts every proven finding', () => {
    const r = onPull(unlabelled([MIXED[0]]), { env: { CREDDA_COMPARE_WITH_BASE: 'yes' } });
    assert.deepEqual([r.base, r.count], [[null], '1']);
    assert.match(r.annotations.join('\n'), /^::warning::The `compare-with-base` input is .*, so it is off\. To turn it on, write 'true' in lower case\./);
  });
  it('nothing was compared, so the output counts every proven finding', () => {
    assert.equal(onPull(unlabelled(MIXED), { env: { CREDDA_COMPARE_WITH_BASE: 'false' } }).count, '3');
  });
});

describe('compare-with-base: a comparison that could not run', () => {
  const says = (r, why) => {
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.summary, why);
    assert.match(r.annotations[0], /^::warning::Achilles did not compare this pull request with its base\. /);
    assert.match(r.annotations[0], why);
  };
  it('a shallow checkout keeps the result, names fetch-depth: 0 and counts every finding', () => {
    const r = onPull(unlabelled(MIXED), { workspace: history().shallow });
    says(r, /The checkout is shallow, so it does not hold the base commit\. Set `fetch-depth: 0` under `with:` on the `actions\/checkout` step of this job\./);
    assert.deepEqual(r.base, [null], 'the engine is not asked for what it would refuse without a report');
    assert.equal(r.outputs['security-findings'], '3');
    assert.equal(r.count, '3');
    assert.match(r.summary, /\*\*Not compared with the base\.\*\*.* So this run cannot say whether the 3 proven findings are new, and `security-new-or-unknown` counts them as new\./);
    assert.match(r.summary, /### 3 proven findings\n/);
    assert.doesNotMatch(r.summary, /introduced|older finding/);
  });
  it('says so when nothing was proven too, before the first finding makes it matter', () => {
    const r = onPull(engineReport([], { compared: false }), { workspace: history().shallow });
    says(r, /fetch-depth: 0/);
    assert.equal(r.count, '0');
    assert.match(r.summary, /Nothing was proven on this run, so there was no finding to compare\./);
  });
  it('an engine that refuses the base before it scans is run again without it', () => {
    const r = onPull(null, { engine: `${ARGS} if (args.includes('--base')) process.exit(2); ${writeReport(unlabelled(MIXED))}` });
    says(r, /The engine refused the base commit\. Its own message is in this step's log\./);
    assert.deepEqual(r.base, [history().moved, null]);
    assert.equal(r.count, '3');
  });
  it('any other failure of the engine is red, as it was, and is not run twice', () => {
    const r = onPull(null, { engine: `${ARGS} process.exit(8);` });
    assert.equal(r.status, 1);
    assert.equal(r.ran.length, 1);
    assert.equal(r.count, undefined);
  });
  it('an engine that takes the base and writes no comparison', () => {
    const r = onPull(unlabelled(MIXED));
    says(r, /The engine was given the base commit and wrote no comparison\. This is an Achilles failure\./);
    assert.equal(r.count, '3');
  });
  it('a comparison whose counts are not those of its findings: no label in it is believed', () => {
    const good = engineReport([MIXED[0]]);
    assert.equal(newOrUnknown(good), 0);
    for (const counts of [{ introduced: 1, preExisting: 0, unattributed: 0 }, { introduced: 0, preExisting: 2, unattributed: 0 }, {}, undefined]) {
      const r = onPull({ ...good, attribution: { ...good.attribution, counts } });
      says(r, /The engine's comparison does not match its own findings, so it is not used\. This is an Achilles failure\./);
      assert.equal(r.count, '1', JSON.stringify(counts));
      assert.doesNotMatch(r.summary, /older finding|\*\*Compared with the base:\*\* 1/);
    }
    for (const attribution of ['yes', 1, [], null]) assert.equal(onPull({ ...good, attribution }).count, '1', JSON.stringify(attribution));
  });
  it('a directory that is not a checkout, a checkout of something else, and a fork that does not hold the base', () => {
    const { root, git, moved, head, eventOf, branch } = history();
    const bare = join(root, 'no-git');
    mkdirSync(bare, { recursive: true });
    says(onPull(unlabelled(MIXED), { workspace: bare }), /git could not read the checkout: `fatal: not a git repository.*`\. Check that `actions\/checkout` ran/);
    const other = join(root, 'other');
    mkdirSync(other, { recursive: true });
    git(other, 'init', '-q');
    git(other, 'commit', '-q', '--allow-empty', '-m', 'x');
    says(onPull(unlabelled(MIXED), { workspace: other }), /The commit checked out is not the head of this pull request, or GitHub's merge of it\./);
    const fork = onPull(unlabelled(MIXED), { workspace: branch, event: eventOf('fork.json', moved, head) });
    says(fork, /The checkout does not hold the base `[0-9a-f]{12}`\. Use `actions\/checkout` with `fetch-depth: 0`, and without `repository:` and `ref:`\./);
    assert.equal(fork.count, '3');
  });
});

describe('compare-with-base: what the job summary and the annotation say', () => {
  it('introduced first, then older, then not compared, each with the reason the engine gives', () => {
    const r = onPull(engineReport(MIXED));
    const at = (text) => {
      const i = r.summary.indexOf(text);
      assert.ok(i > 0, `${text}\n${r.summary}`);
      return i;
    };
    const order = [
      '**Compared with the base:** 1 introduced by this pull request (PROTOTYPE_POLLUTION), 1 older (PATH_TRAVERSAL), 1 not compared (ARCHIVE_TRAVERSAL).',
      '### 1 finding this pull request introduced\n', '#### 1. Prototype pollution', '**Compared with the base:** the base ran clean',
      '### 1 older finding\n', 'a finding of the same class in the same package on the base commit', 'or puts one in the place of the old one, this run does not tell it from the old one', '#### 2. Path traversal', '**Compared with the base:** also proven at the base',
      '### 1 finding that could not be compared\n', '#### 3. Archive traversal', '**Compared with the base:** the base was ABSTAINED',
    ].map(at);
    assert.deepEqual(order, [...order].sort((a, b) => a - b));
    assert.doesNotMatch(r.summary, /### 3 proven findings/);
    assert.match(r.summary, /fail the job when the `security-new-or-unknown` output is above 0\. On this run it is 2\./);
    assert.match(r.annotations.join('\n'), /^::warning::Achilles proved 3 findings: 1 introduced by this pull request \(PROTOTYPE_POLLUTION\), 1 older \(PATH_TRAVERSAL\), 1 not compared \(ARCHIVE_TRAVERSAL\)\. This job stays green\./);
    assert.equal(r.annotations.length, 1);
  });
  it('only older findings: the count is 0, and they are still listed and still an annotation', () => {
    const r = onPull(engineReport([MIXED[0]]));
    assert.equal(r.count, '0');
    assert.equal(r.outputs['security-findings'], '1');
    assert.match(r.summary, /### 1 older finding\n/);
    assert.doesNotMatch(r.summary, /pull request introduced\n|could not be compared\n/);
    assert.match(r.annotations.join('\n'), /proved 1 finding: 1 older \(PATH_TRAVERSAL\)/);
  });
  it('a base that did not run compares nothing, and no finding is called older or new', () => {
    const r = onPull(engineReport([engineFinding('PROTOTYPE_POLLUTION', BASE_FAILED)]));
    assert.equal(r.count, '1');
    assert.match(r.summary, /### 1 finding that could not be compared\n/);
    assert.match(r.summary, /a rerun did not run\\: the base tree cccccccccccc/);
  });
  it('claims are said not to be compared, and the reach counts are said to be of this code only', () => {
    const r = onPull(engineReport(MIXED));
    assert.match(r.summary, /Claims are not compared with the base, so a claim here may be older than this pull request\./);
    assert.match(r.summary, /- Comparison with the base: Achilles started 1 more scan on the base commit \(`cccccccccccc`\)\. The counts on this page are only for the first scan of this code\./);
    assert.match(reachSection(engineReport([])).join('\n'), /nothing was proven, so there was nothing to compare and the base was not scanned/);
    assert.doesNotMatch(claimsSection(engineReport(MIXED)).join('\n'), /not compared/);
  });
  it('a workspace: each package is compared on its own', () => {
    const at = (p, attribution) => engineFinding(`${p}/PROTOTYPE_POLLUTION`, attribution, { package: p });
    const report = {
      ...engineReport([at('packages/a', NEW), at('packages/b', OLD)]),
      workspaceScan: { total: 2, cap: 10, considered: 2, scanned: 2, exercised: 2, notTested: [], overCap: [] },
      packages: ['packages/a', 'packages/b'].map((path) => ({ path, scope: 'full', exercised: true })),
    };
    const r = onPull(report);
    assert.equal(r.count, '1');
    const [introduced, older] = r.summary.split('### 1 older finding');
    assert.match(introduced, /in package `packages\/a`/);
    assert.match(older, /in package `packages\/b`/);
  });
  it('a reason that quotes the repository cannot form markup or a second line', () => {
    const r = onPull(engineReport([engineFinding('PROTOTYPE_POLLUTION', { ...UNKNOWN, reason: 'the base was CRASHED: <img src=x> [a](https://evil.test)\n# heading\n::error::forged' })]));
    const line = r.summary.split('\n').find((l) => l.startsWith('**Compared with the base:** the base was CRASHED'));
    assert.ok(line.includes('\\<img') && !/(^|[^\\])[<[]/.test(line), line);
    assert.doesNotMatch(r.summary, /^# heading/m);
    assert.ok(!r.stdout.includes('forged'));
  });
  it('code scanning keeps every proven finding: one left out of the file would be closed as fixed', () => {
    const r = onPull(null, { engine: `${writeReport(engineReport([MIXED[0]]))} writeFileSync(join(opt('--out'), 'security.sarif'), '{"runs":[{"results":[{}]}]}');`, env: { CREDDA_UPLOAD_SARIF: 'true' } });
    assert.equal(r.outputs['sarif-upload'], 'true');
    assert.match(readFileSync(r.outputs['sarif-path'], 'utf8'), /"results":\[\{\}\]/);
  });
});

describe('security-new-or-unknown: what it counts', () => {
  const one = (attribution, oracle = 'witness-external') => engineReport([engineFinding('PROTOTYPE_POLLUTION', attribution, { oracle })]);
  it('leaves out only a finding the engine proved at the base', () => {
    assert.deepEqual([NEW, UNKNOWN, BASE_FAILED, null, { label: 'SOMETHING_LATER' }, {}].map((a) => newOrUnknown(one(a))), [1, 1, 1, 1, 1, 1]);
    assert.equal(newOrUnknown(one(OLD)), 0);
    assert.equal(byAge(one({ label: 'SOMETHING_LATER' })).unknown.length, 1);
  });
  it('a label with no record of a comparison beside it is not believed', () => {
    const { attribution: _a, ...report } = one(OLD);
    assert.equal(newOrUnknown(report), 1);
  });
  it('leaves out what the engine marks as a claim, and the summary says so', () => {
    assert.deepEqual(['witness-external', 'witness-single-input', 'claim'].map((o) => newOrUnknown(one(NEW, o))), [1, 1, 0]);
    const r = onPull(one(NEW, 'claim'));
    assert.equal(r.count, '0');
    assert.match(r.summary, /No witness run confirmed 1 of the findings, so `security-new-or-unknown` does not count it\./);
  });
  it('counts a finding of an engine that names no oracle, as v0.1.30 and older do: 0 there would pass a proven finding', () => {
    // The finding of core docs/measurements/fix-real-code-2026-12/logs/minimist.security.json, without its program.
    const finding = { id: 'PROTOTYPE_POLLUTION', language: 'javascript', class: 'PROTOTYPE_POLLUTION', cwe: 'CWE-1321', site: PKG_SITE, sentence: 'proven', program: '', programFile: 'p.cjs' };
    const older = { ...unlabelled([]), findings: [finding] };
    // That engine has no --base either: it exits 2, and runs again without it.
    const r = onPull(null, { engine: `${ARGS} if (args.includes('--base')) process.exit(2); ${writeReport(older)}` });
    assert.deepEqual([r.outputs['security-findings'], r.count], ['1', '1']);
    assert.doesNotMatch(r.summary, /No witness run confirmed/);
    assert.equal(onPull(older, { env: { CREDDA_COMPARE_WITH_BASE: 'false' } }).count, '1');
  });
});

/**
 * A workflow expression, by GitHub's rules: two values of different types are compared as numbers, '' and a missing value
 * are 0, and other text is not a number, which makes `>` false. Only what the gate uses. Its answers below were also
 * read off GitHub's own evaluator (@actions/expressions, in the VS Code extension 0.32.3) on 2026-12-12, and agreed.
 */
function githubExpression(text, context) {
  const tokens = text.match(/'[^']*'|\d+|==|!=|>|&&|\|\||[()]|[\w.-]+/g);
  const number = (v) => (v === null ? 0 : typeof v === 'boolean' ? Number(v) : Number(v));
  const equal = (a, b) => (typeof a === typeof b && a !== null ? a === b : number(a) === number(b));
  const primary = () => {
    const token = tokens.shift();
    if (token === '(') {
      const v = either();
      assert.equal(tokens.shift(), ')');
      return v;
    }
    if (token.startsWith("'")) return token.slice(1, -1);
    if (/^\d+$/.test(token)) return Number(token);
    return token.split('.').reduce((o, key) => o?.[key] ?? null, context);
  };
  const compare = () => {
    const a = primary();
    if (!['==', '!=', '>'].includes(tokens[0])) return a;
    const op = tokens.shift();
    const b = primary();
    return op === '>' ? number(a) > number(b) : equal(a, b) === (op === '==');
  };
  const chain = (next, op, stop) => () => {
    let v = next();
    while (tokens[0] === op) {
      tokens.shift();
      const w = next();
      v = stop(v) ? v : w;
    }
    return v;
  };
  const both = chain(compare, '&&', (v) => !v);
  const either = chain(both, '||', (v) => Boolean(v));
  const v = either();
  assert.equal(tokens.length, 0, `read to the end: ${tokens.join(' ')}`);
  return Boolean(v);
}

describe('the gate example in action.yml', () => {
  const yml = readFileSync(join(ROOT, 'action.yml'), 'utf8');
  const gate = /^ {4}# {7}- if: (.+)$/m.exec(yml)[1];
  const stops = (outputs, event = 'pull_request', expression = gate) => githubExpression(expression, { github: { event_name: event }, steps: { achilles: { outputs } } });
  it('stops a pull request on a new finding and on one that could not be compared, and lets older ones through', () => {
    assert.equal(stops(onPull(engineReport([MIXED[1]])).outputs), true, 'introduced');
    assert.equal(stops(onPull(engineReport([MIXED[2]])).outputs), true, 'not compared');
    assert.equal(stops(onPull(engineReport([engineFinding('PROTOTYPE_POLLUTION', BASE_FAILED)])).outputs), true, 'the base did not run');
    assert.equal(stops(onPull(engineReport([MIXED[0]])).outputs), false, 'older');
    assert.equal(stops(onPull(engineReport([])).outputs), false, 'nothing proven');
  });
  it('stops a pull request with a proven finding when the checkout is shallow or the input is off', () => {
    assert.equal(stops(onPull(unlabelled([MIXED[0]]), { workspace: history().shallow }).outputs), true);
    assert.equal(stops(onPull(unlabelled([MIXED[0]]), { env: { CREDDA_COMPARE_WITH_BASE: 'false' } }).outputs), true);
  });
  it('stops when there is no answer to read, which `> 0` and `!= \'0\'` written alone do not', () => {
    const name = 'steps.achilles.outputs.security-new-or-unknown';
    for (const outputs of [{}, { 'security-new-or-unknown': '' }]) assert.equal(stops(outputs), true);
    assert.equal(stops({}, 'pull_request', `${name} > 0`), false);
    assert.equal(stops({ 'security-new-or-unknown': '' }, 'pull_request', `${name} > 0`), false);
    assert.equal(stops({}, 'pull_request', `${name} != '0'`), false);
  });
  it('written the short way, it still stops on every run of this action that proved something not known to be older', () => {
    for (const report of [engineReport([MIXED[1]]), engineReport([MIXED[2]]), unlabelled([MIXED[0]])]) {
      for (const short of ['> 0', "!= '0'"]) assert.equal(stops(onPull(report).outputs, 'pull_request', `steps.achilles.outputs.security-new-or-unknown ${short}`), true, short);
    }
  });
  it('does nothing on a push', () => {
    assert.equal(stops({ 'security-new-or-unknown': '4' }, 'push'), false);
  });
  it('reads an output the action declares, and the example turns on the input it declares', () => {
    assert.match(yml, /\n {2}security-new-or-unknown:\n[\s\S]*?value: \$\{\{ steps\.credda\.outputs\.security-new-or-unknown \}\}/);
    assert.match(yml, /\n {2}compare-with-base:\n/);
    assert.match(yml, /\n {4}# {11}compare-with-base: 'true'\n/);
    // The gate also stops when there is no answer, so its message cannot say that something was proven.
    assert.match(yml, /echo "::error::Achilles proved a finding that may be new in this pull request, or the scan gave no answer\./);
    // Whoever reads only the output's description still meets the limit.
    assert.match(yml, /\n {2}security-new-or-unknown:\n[\s\S]*?same class in the same package, and does not count it\.[\s\S]*?\n {4}value:/);
    assert.match(yml, /\n {8}CREDDA_COMPARE_WITH_BASE: \$\{\{ inputs\.compare-with-base \}\}\n/);
  });
});
