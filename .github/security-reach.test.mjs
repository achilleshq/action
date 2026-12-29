/*
 * What a security run reached: the job summary's "What this run reached"
 * section, the limited-reach rule, the `security-reach` output, `keep-report`
 * and the Slack line. The fixtures are security.json files the engine wrote
 * (see fixtures/security-reach/PROVENANCE.md). The end-to-end cases run run.mjs
 * with a stand-in engine that writes a fixture, so no engine, Docker or network
 * is used.
 *
 * Run with `node --test .github/security-reach.test.mjs`. Nothing is installed.
 */

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';

import { alsoThroughText, CANNOT_PROVE, claimsSection, codeSpan, exportName, findingIntro, FUZZ_CLAIM, limitedReach, nextSteps, partialReach, PROVEN_WORDS, ranText, reachRecord, reachSection, reachSummaryText, reachWarning, securityClaims, securityCounts, summaryLead, unprovenSection } from '../findings.mjs';
import { readFindings, slackMessage } from '../integrations.mjs';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const FIXTURES = join(ROOT, '.github', 'fixtures', 'security-reach');
const fixture = (name) => JSON.parse(readFileSync(join(FIXTURES, `${name}.json`), 'utf8'));
const roots = [];
after(() => {
  for (const dir of roots) rmSync(dir, { recursive: true, force: true });
});

describe('the limited-reach rule on real engine output', () => {
  it('the TypeScript repository the engine could not load warns, and says why', () => {
    const r = fixture('ts-not-loaded');
    assert.deepEqual(limitedReach(r), {
      reasons: ['no exported function could be fuzzed', "none of the 6 probes that call the package's exports found code they could drive"],
      said: "the package could not be loaded for fuzzing: Cannot find module '/w'",
    });
    assert.equal(reachRecord(r).limited, true);
  });
  it('the same repository loaded from source, 36 functions fuzzed, does not warn', () => {
    assert.equal(reachWarning(fixture('ts-loaded')), null);
    assert.equal(reachWarning(fixture('ts-xss')), null);
  });
  it('flat with 2 functions fuzzed and one probe clean does not warn; flat with findings does not either', () => {
    assert.equal(reachWarning(fixture('flat-clean')), null);
    assert.equal(reachWarning(fixture('flat-vulnerable')), null);
  });
  it('a package that did not install, a source load that imported nothing, or a run that ran nothing, warns', () => {
    assert.match(limitedReach({ installed: false, findings: [], probes: [{ id: 'X', verdict: 'CLEAN', site: { kind: 'source' } }] }).reasons[0], /did not install/);
    const r = fixture('ts-loaded');
    r.fuzz.reach.imported = [];
    assert.ok(limitedReach(r).reasons.includes('no source module could be imported'));
    assert.deepEqual(limitedReach({ findings: [], probes: [] }).reasons, ['no probe ran and no function was fuzzed']);
  });
  it('a probe that timed out or crashed is not clean, so it does not count as reach', () => {
    const probes = [{ id: 'A', verdict: 'TIMED_OUT', site: { kind: 'package' } }, { id: 'B', verdict: 'CRASHED', site: { kind: 'package' } }];
    assert.equal(limitedReach({ findings: [], probes, fuzz: { functions: 3 } }).reasons.length, 1);
  });
});

describe('What this run reached', () => {
  it('the could-not-load run', () => {
    assert.deepEqual(reachSection(fixture('ts-not-loaded')), [
      '### What this run reached',
      '',
      "- Probes: 23 attempted (6 through the package's exports, 17 at a line of source). 0 proven, 17 clean, 6 abstained, 0 timed out, 0 crashed, 0 not run.",
      '- Fuzzing: 0 exported functions, 0 calls. 0 oracle hits, 0 proven, 0 dropped.',
      "- Engine note on fuzzing: the package could not be loaded for fuzzing\\: Cannot find module \\'\\/w\\'",
      '',
      'What each result means:',
      '',
      '- Clean: the probe ran against code it could drive and no exploit succeeded.',
      '- Abstained: the probe had nothing it could drive or measure, so it says nothing about that class.',
      '',
    ]);
  });
  it('the source-loaded run has the load line', () => {
    assert.ok(reachSection(fixture('ts-loaded')).includes(
      '- Loaded from source: no build output, so Node v22.23.5 type stripping loaded the entry `src/index.ts`. 12 source files loaded, 0 modules failed.',
    ));
  });
  it('an engine without fuzz.reach (v0.1.17) gets no load line, and no field reads undefined or 0 of 0', () => {
    const lines = reachSection(fixture('flat-clean')).join('\n');
    assert.doesNotMatch(lines, /Loaded from source|undefined|NaN|null|0 of 0/);
    assert.match(lines, /- Fuzzing: 2 exported functions, 638010 calls\./);
  });
  it('a record with no fuzz stage and no probes list says only that', () => {
    assert.deepEqual(reachSection({ findings: [] }).slice(2, 3), ['- security.json records nothing about what this run reached.']);
    const r = reachRecord({ findings: [] });
    assert.deepEqual({ functions: r.functions, probes: r.probes, sourceFiles: r.sourceFiles }, { functions: null, probes: null, sourceFiles: null });
  });
  it('modules sources, the cap, and more than five failures', () => {
    const failed = Array.from({ length: 7 }, (_, i) => ({ module: `src/m${i}.ts`, error: 'SyntaxError' }));
    const line = reachSection({ findings: [], fuzz: { functions: 1, reach: { from: 'modules', imported: ['a', 'b'], failed, overCap: 4, cap: 32, filesLoaded: 9, node: 'v22.1.0' } } })
      .find((l) => l.startsWith('- Loaded'));
    assert.equal(line, '- Loaded from source: no build output, so Node v22.1.0 type stripping loaded the modules under src/. 2 imported, 9 source files loaded, cap 32, ' +
      '4 over the cap not imported, 7 modules failed: `src/m0.ts` (SyntaxError); `src/m1.ts` (SyntaxError); `src/m2.ts` (SyntaxError); `src/m3.ts` (SyntaxError); `src/m4.ts` (SyntaxError); and 2 more.');
  });
});

describe('security-reach and the Slack line', () => {
  it('numbers and two booleans, on one line', () => {
    const value = JSON.stringify(reachRecord(fixture('ts-loaded')));
    assert.equal(value, '{"limited":false,"functions":36,"probes":{"proven":0,"claimed":0,"refused":0,"clean":18,"abstained":5,"timedOut":0,"crashed":0,"notRun":0},"sourceFiles":{"loaded":12,"failed":0},"partial":false,"packages":null}');
  });
  it('the Slack line counts what ran', () => {
    assert.equal(reachSummaryText(fixture('flat-clean')), 'Reached: 6 probes (1 clean, 5 abstained); 2 exported functions fuzzed, 638010 calls.');
  });
  it('a limited run never posts as "No exploit succeeded", and the warning comes first', () => {
    const file = join(mkdtempSync(join(tmpdir(), 'credda-reach-')), 'security.json');
    roots.push(join(file, '..'));
    writeFileSync(file, JSON.stringify(fixture('ts-not-loaded')));
    const loaded = readFindings(file);
    const m = slackMessage({ repository: 'acme/widgets', mode: 'security', outcome: '', runUrl: null, findings: [], unprovenCount: 0, statedFindings: 0, ...loaded });
    assert.equal(m.blocks[0].text.text, 'Achilles could not exercise the code in acme/widgets');
    const texts = m.blocks.map((b) => b.text?.text ?? b.elements?.[0]?.text ?? '');
    const warn = texts.findIndex((t) => t.startsWith("Achilles could not exercise this repository's code. No exported function"));
    const nothing = texts.findIndex((t) => t.includes('No exploit succeeded'));
    assert.ok(warn > 0 && nothing > warn, JSON.stringify(texts));
    assert.ok(texts[warn].endsWith("The engine said: the package could not be loaded for fuzzing: Cannot find module '/w'"));
    assert.ok(texts.includes('Reached: 23 probes (17 clean, 6 abstained); 0 exported functions fuzzed, 0 calls.'));
  });
});

describe('hostile text in the reach record', () => {
  const EVIL = 'https://evil.test';
  const hostile = {
    findings: [],
    probes: [{ id: 'PATH_TRAVERSAL', verdict: 'ABSTAINED', site: { kind: 'package' }, said: `<!channel> <${EVIL}|click> [x](${EVIL})` }],
    note: `top\n::warning::pwned`,
    leftBehind: [`/tmp/a\`<img src=${EVIL}/l.png>\``],
    fuzz: {
      functions: 0,
      calls: 0,
      note: `![i](${EVIL}/n.png) <b>bold</b>\r# heading`,
      reach: {
        from: 'entry',
        imported: [],
        failed: [{ module: `src/\`<img src=${EVIL}/m.png>\`.ts`, error: `<script>x</script> [y](${EVIL})\n::error::pwned` }],
        overCap: 0,
        cap: 32,
        filesLoaded: 1,
        node: `v22<img src=${EVIL}/v.png>`,
      },
    },
  };

  it('a module name, an error, a note and a temp directory cannot form markup or a second line', () => {
    const [heading, ...lines] = reachSection(hostile);
    assert.equal(heading, '### What this run reached');
    for (const l of lines) {
      assert.ok(!/[\r\n]/.test(l), JSON.stringify(l));
      assert.ok(!l.startsWith('#') && !l.startsWith('::'), l);
    }
    const text = lines.join('\n');
    // Each name sits in one code span whose fence is longer than any backtick run in it.
    const moduleSpan = `\`\`src/\`<img src=${EVIL}/m.png>\`.ts\`\``;
    const dirSpan = `\`\` /tmp/a\`<img src=${EVIL}/l.png>\` \`\``;
    assert.ok(text.includes(`${moduleSpan} (\\<script\\>x\\<\\/script\\> \\[y\\]\\(https\\:\\/\\/evil\\.test\\))`), text);
    assert.ok(text.includes(dirSpan), text);
    // Outside those spans, nothing unescaped is left to form a tag, a link or an image.
    const outside = text.replace(moduleSpan, '').replace(dirSpan, '');
    assert.ok(!/(^|[^\\])[<[!]/m.test(outside.replace(/^- /gm, '')), outside);
    assert.doesNotMatch(outside, /pwned|heading/, 'only the first line of any engine text');
    assert.match(text, /Node type stripping loaded its entry\./, 'an engine Node version with markup is not printed');
  });

  it('the warning on the job summary escapes the engine words', () => {
    const w = reachWarning(hostile);
    assert.equal(w.said, `![i](${EVIL}/n.png) <b>bold</b>`, 'first line only');
  });

  it('Slack escapes the engine words in the warning', () => {
    const m = slackMessage({ repository: 'a/b', mode: 'security', outcome: '', runUrl: null, findings: [], unprovenCount: 0, statedFindings: 0, warning: reachWarning(hostile), reach: reachSummaryText(hostile) });
    const text = JSON.stringify(m.blocks);
    assert.doesNotMatch(text, /<b>|<!channel>/);
    assert.match(text, /&lt;b&gt;bold&lt;\/b&gt;/);
  });
});

/** run.mjs in security mode against a stand-in engine that writes `report` and the two other report files. */
function runSecurity(report, keep) {
  const root = mkdtempSync(join(tmpdir(), 'credda-reach-'));
  roots.push(root);
  const engine = join(root, 'engine');
  mkdirSync(join(engine, 'bundle'), { recursive: true });
  writeFileSync(join(engine, 'bundle', 'reef.mjs'), [
    "import { writeFileSync } from 'node:fs';",
    "import { join } from 'node:path';",
    "const out = process.argv[process.argv.indexOf('--out') + 1];",
    `writeFileSync(join(out, 'security.json'), ${JSON.stringify(JSON.stringify(report))});`,
    "writeFileSync(join(out, 'security.md'), '# Credda security report\\n');",
    "writeFileSync(join(out, 'security.sarif'), '{}');",
    '',
  ].join('\n'));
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
      CREDDA_MODE: 'security',
      // This file is about the full text. What `exploit-details` hides is in test/exploit-details.test.mjs.
      CREDDA_EXPLOIT_DETAILS: 'show',
      CREDDA_KEEP_REPORT: keep ? 'true' : 'false',
      CREDDA_ACTION_ROOT: ROOT,
      CREDDA_ENGINE_ROOT: engine,
      GITHUB_WORKSPACE: ws,
      RUNNER_TEMP: join(root, 'tmp'),
      GITHUB_OUTPUT: output,
      GITHUB_STEP_SUMMARY: summary,
      GITHUB_REPOSITORY: 'acme/widgets',
    },
  });
  const outputs = Object.fromEntries(readFileSync(output, 'utf8').split('\n').filter((l) => l !== '').map((l) => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1)]));
  return { ...r, summary: readFileSync(summary, 'utf8'), outputs };
}

describe('run.mjs', () => {
  it('a run that could not load the package leads with the warning, before "No exploit succeeded"', () => {
    const r = runSecurity(fixture('ts-not-loaded'), false);
    assert.equal(r.status, 0, r.stderr);
    const warn = r.summary.indexOf("**Achilles could not exercise this repository's code.** No exported function could be fuzzed");
    assert.ok(warn > 0 && warn < r.summary.indexOf('Ran 23 exploit probes'), r.summary);
    assert.ok(r.summary.indexOf('No exploit succeeded') > warn);
    assert.ok(r.summary.includes("The engine said: the package could not be loaded for fuzzing\\: Cannot find module \\'\\/w\\'"));
    assert.ok(r.summary.indexOf('### What this run reached') > r.summary.indexOf('No exploit succeeded'));
    assert.equal(JSON.parse(r.outputs['security-reach']).limited, true);
    assert.equal(r.outputs['security-report-path'], '');
  });

  it('a run that reached the code has no warning', () => {
    const r = runSecurity(fixture('ts-loaded'), false);
    assert.equal(r.status, 0, r.stderr);
    assert.doesNotMatch(r.summary, /could not exercise/);
    assert.match(r.summary, /### What this run reached\n\n- Probes: 23 attempted/);
  });

  it('keep-report copies the engine files to the directory it names', () => {
    const r = runSecurity(fixture('flat-clean'), true);
    assert.equal(r.status, 0, r.stderr);
    const dir = r.outputs['security-report-path'];
    assert.ok(dir !== '' && existsSync(dir));
    assert.deepEqual(readdirSync(dir).sort(), ['security.json', 'security.md', 'security.sarif']);
    assert.deepEqual(JSON.parse(readFileSync(join(dir, 'security.json'), 'utf8')), fixture('flat-clean'));
  });
});

describe('engine v0.1.21 fields', () => {
  it('names directories no scan read, and counts the run as partial', () => {
    const result = { findings: [], notScanned: { total: 7, listed: [{ path: 'backend', manifest: 'pyproject.toml' }, { path: 'tools/`x`', manifest: 'package.json' }] } };
    const line = reachSection(result).find((l) => l.startsWith('- **Not scanned:**'));
    assert.equal(line, '- **Not scanned:** 7 directories have a manifest of their own that this run did not read: `backend`, `` tools/`x` `` and 5 more. This run says nothing about that code.');
    assert.equal(partialReach(result), true);
    assert.equal(reachRecord(result).partial, true);
    assert.equal(partialReach({ findings: [] }), false);
    assert.equal(reachSection({ findings: [], notScanned: { total: 1, listed: [{ path: 'api' }] } }).find((l) => l.includes('Not scanned')), '- **Not scanned:** 1 directory has a manifest of its own that this run did not read: `api`. This run says nothing about that code.');
  });

  it('says where the modules came from, what was compiled and which components were set aside', () => {
    const reach = { from: 'modules', imported: ['lib/a.ts', 'app/api/x/route.ts'], failed: [{ module: 'app/page.tsx', error: 'css' }], overCap: 0, cap: 32, filesLoaded: 3, node: 'v22.1.0', compiled: 1, components: 2 };
    const line = reachSection({ findings: [], fuzz: { functions: 1, reach } }).find((l) => l.startsWith('- Loaded from source'));
    assert.match(line, /loaded the modules under `lib\/`, `app\/`\. 2 imported, 3 source files loaded, cap 32, 1 JSX or decorator file compiled with TypeScript first, 2 React components set aside and not called, /);
  });

  it('a fuzz record that listed functions and made no call is not said to have fuzzed them', () => {
    const result = { findings: [], probes: [{ id: 'A', verdict: 'CLEAN' }], pythonFuzz: { functions: 10, calls: 0, hits: 0, proven: 0, dropped: [] } };
    const { probes, fuzzed } = securityCounts(result);
    assert.equal(ranText(probes, fuzzed), 'Ran 1 exploit probe');
    assert.ok(reachSection(result).some((l) => l.includes('Python fuzzing: 10 exported functions found, none called, so nothing was fuzzed.')));
    assert.match(reachSummaryText(result), /10 Python exported functions found, none called/);
    assert.equal(securityCounts({ fuzz: { functions: 2, calls: 5 }, pythonFuzz: { functions: 3 } }).fuzzed, 5);
  });

  it('engine v0.1.24: a folded finding names its other exports, and asset stubs are counted', () => {
    assert.equal(alsoThroughText({ alsoThrough: [{ function: 'full_load' }, { function: 'a`b' }] }, codeSpan), `The same defect was also reached through ${codeSpan('full_load')}, ${codeSpan('a`b')}. It is listed once.`);
    assert.equal(alsoThroughText({ alsoThrough: [{ function: 'a' }, { function: 'b' }, { function: 'c' }] }, codeSpan, 2), 'The same defect was also reached through `a`, `b` and 1 more. It is listed once.');
    assert.equal(alsoThroughText({}, codeSpan), '');
    const reach = { from: 'modules', imported: ['lib/a.ts'], failed: [], overCap: 0, cap: 32, filesLoaded: 2, node: 'v22.1.0', assetStubs: 3 };
    assert.match(reachSection({ findings: [], fuzz: { functions: 1, calls: 5, reach } }).find((l) => l.startsWith('- Loaded from source')), /3 imported stylesheet, image or font files replaced with an empty stub, /);
  });
  it('engine v0.1.25: template-source proofs are listed as unproven, and functions the budget missed are counted', () => {
    assert.deepEqual(unprovenSection({ findings: [] }), []);
    const one = { class: 'UNCONTROLLED_RECURSION', cwe: 'CWE-674', site: { kind: 'package', file: 'pyproject.toml' }, sentence: 'Error: deep <b>', reason: 'r', alsoThrough: [{ function: 'Template' }] };
    const lines = unprovenSection({ unprovenByDesign: [one] }, (t) => t.replace(/</g, '&lt;'));
    assert.equal(lines[0], '### 1 listed as unproven');
    assert.match(lines[2], /not counted as findings/);
    assert.match(lines[4], /^- \*\*UNCONTROLLED_RECURSION\*\* \(CWE-674\)/);
    assert.equal(lines[5], '  deep &lt;b>');
    assert.match(lines[6], /also reached through `Template`/);
    const many = unprovenSection({ unprovenByDesign: Array.from({ length: 12 }, () => one) });
    assert.ok(many.includes('- and 2 more, in `security.json` under `unprovenByDesign`.'));
    const z = { functions: 4, calls: 900, hits: 0, proven: 0, dropped: [], targets: [{ name: 'a', stoppedBy: 'time' }, { name: 'b', stoppedBy: 'time' }, { name: 'c', stoppedBy: 'not reached: the fuzz budget ran out before this function\'s turn' }, { name: 'd', stoppedBy: 'not reached: x' }] };
    assert.equal(securityCounts({ pythonFuzz: z }).fuzzed, 2);
    assert.ok(reachSection({ findings: [], pythonFuzz: z }).some((l) => l.includes('Python fuzzing: 2 of 4 exported functions fuzzed, 900 calls. 2 not reached, because the fuzz budget ran out first. 0 oracle hits, 0 proven, 0 dropped.')));
  });
  it('engine v0.1.28: minimal Django settings and copied data files are said; a folded probe finding with no fuzz record names its exports', () => {
    const python = (reach, extra = {}) => ({ findings: [], python: { reach: { imported: ['rest_framework'], failed: [], ...reach }, ...extra } });
    const dj = reachSection(python({ djangoMinimal: { apps: ['django.contrib.auth', 'rest_framework'] } }));
    assert.ok(dj.includes("- Django settings: nothing in the checkout configures them, so minimal settings were used (Django's defaults, no database)."));
    const failed = reachSection(python({ djangoMinimal: { apps: [], error: 'LookupError: <b>x</b>' } })).find((l) => l.startsWith('- Django settings'));
    assert.ok(failed.includes('and Django did not start with them: LookupError'));
    assert.ok(failed.includes('\\<b\\>') && !failed.includes(' <b>'), 'the engine\'s text is escaped');
    assert.ok(!reachSection(python({})).some((l) => l.startsWith('- Django settings')));
    const data = reachSection(python({}, { dataFilesCopied: { files: 365, bytes: 5118947, entries: ['CHANGELOG.md'], skipped: [], capped: false } }));
    assert.ok(data.includes('- Python data files: 365 root-level and data files were copied beside the modules, so reads beside the code find them.'));
    assert.ok(reachSection(python({}, { dataFilesCopied: { files: 1, entries: ['a'], skipped: [], capped: true } })).includes('- Python data files: 1 root-level and data file was copied beside the modules, so reads beside the code find them (stopped at the cap).'));
    assert.ok(!reachSection(python({}, { dataFilesCopied: { files: 0, entries: [], skipped: ['x'], capped: false } })).some((l) => l.startsWith('- Python data files')));
    // mkdocs, 2026-11-30: the probe finding is kept and the fuzz proofs fold into it, so there is alsoThrough and no fuzz.
    assert.equal(alsoThroughText({ id: 'UNSAFE_DESERIALIZATION@py:deserialization', alsoThrough: [{ function: 'mkdocs.utils.yaml_load', root: 'mkdocs/utils/yaml.py:yaml_load' }] }, codeSpan), 'The same defect was also reached through `mkdocs.utils.yaml_load`. It is listed once.');
  });
});

describe('claims (engine v0.1.31: CLAIMED and REFUSED)', () => {
  const site = { kind: 'package', file: 'package.json' };
  const probe = (cls, verdict, language = 'javascript') => ({ id: `${cls}${language}${verdict}`, class: cls, verdict, language, site, said: '' });
  // The reason texts are the engine's own, from reproducerDropReason in core dd03c99e.
  const claimedHit = (kind) => ({ kind, target: 'parse', iteration: 1, reason: 'the reproducer claimed the hit again in a fresh container, and no witness covers a fuzz reproducer yet, so it is not a finding (CLAIMED: x)' });
  const report = () => ({
    engineVersion: '0.1.31',
    installed: true,
    findings: [],
    probes: [
      probe('REGEX_BLOWUP', 'CLAIMED'),
      { ...probe('REGEX_BLOWUP', 'CLAIMED'), id: 'REGEX_BLOWUP@src/a.js:3' },
      probe('SSRF', 'CLAIMED', 'python'),
      probe('PROTOTYPE_POLLUTION', 'REFUSED'),
      probe('ARCHIVE_TRAVERSAL', 'CLEAN'),
    ],
    fuzz: {
      functions: 2, calls: 10, hits: 3, proven: 0,
      dropped: [claimedHit('slow'), claimedHit('oom'), { kind: 'recursion', target: 'parse', iteration: 2, reason: 'the reproducer did not trigger again in a fresh container (CLEAN: Not reproduced)' }],
    },
  });

  it('counts claims and refused claims per class, names Python, and leaves out a fuzz hit that did not fire again', () => {
    assert.deepEqual(securityClaims(report()), {
      total: 5,
      claimed: [['REGEX_BLOWUP', 2], ['SSRF (Python)', 1], ['fuzzer: slow input', 1], ['fuzzer: memory exhaustion', 1]],
      refused: [['PROTOTYPE_POLLUTION', 1]],
    });
  });
  it('the engine wording and coverage this action relies on were read from the engine it ships', () => {
    // An engine bump fails here on purpose. Before changing the version, read in that engine's source
    // (core packages/repository/src/probe-verdict.ts): reproducerDropReason() for the sentence below, and
    // WITNESSABLE_CLASSES for CANNOT_PROVE. If `fuzz.dropped[]` has a `verdict` by then, read that instead.
    const lock = JSON.parse(readFileSync(join(ROOT, 'engine.lock.json'), 'utf8'));
    assert.equal(lock.version, 'v0.1.31', 'the engine changed: check FUZZ_CLAIM and CANNOT_PROVE against it, then update this line');
    const sentence = 'the reproducer claimed the hit again in a fresh container, and no witness covers a fuzz reproducer yet, so it is not a finding (CLAIMED: x)';
    assert.equal(claimedHit('slow').reason, sentence);
    assert.ok(sentence.startsWith(FUZZ_CLAIM));
    // PROVEN_WORDS explains exactly the classes in WITNESSABLE_CLASSES, no more.
    assert.deepEqual(Object.keys(PROVEN_WORDS).sort(), ['ARCHIVE_TRAVERSAL', 'INJECTION_TO_EXECUTION', 'PATH_TRAVERSAL', 'PROTOTYPE_POLLUTION']);
  });
  it('a report with no probe list has no count, never zero', () => {
    assert.equal(securityClaims({ findings: [] }), null);
  });
  it('a pollution hit on an export already proven for pollution is not listed as a claim again; another export or kind is', () => {
    const finding = { id: 'PROTOTYPE_POLLUTION', class: 'PROTOTYPE_POLLUTION', language: 'javascript', site, sentence: 'Calling `parse` once with an input leaves a property. First: parse fn({}, payload).', program: 'x' };
    const r = { ...report(), probes: [], findings: [finding] };
    r.fuzz.dropped = [claimedHit('pollution')];
    assert.equal(securityClaims(r).total, 0);
    assert.doesNotMatch(claimsSection(r).join('\n'), /not counted as findings/);
    r.fuzz.dropped = [{ ...claimedHit('pollution'), target: 'merge' }, claimedHit('slow')];
    assert.equal(securityClaims(r).total, 2);
    assert.equal(securityClaims({ ...r, findings: [] }).total, 2);
  });
  it('a class or a fuzz kind with markup in it is never printed', () => {
    const r = report();
    r.probes = [probe('<b>X</b>\n::error::', 'CLAIMED')];
    r.fuzz.dropped = [claimedHit('constructor')];
    assert.deepEqual(securityClaims(r).claimed, [['UNNAMED_CLASS', 1], ['fuzzer: other', 1]]);
  });
  it('the summary says what each verdict means, and never "a verdict this action does not know"', () => {
    const text = reachSection(report()).join('\n');
    assert.match(text, /0 proven, 3 claimed, 1 refused, 1 clean/);
    assert.match(text, /- Claimed: the probe says it succeeded, and nothing independent confirmed it\./);
    assert.match(text, /- Refused: the probe claimed a success/);
    assert.doesNotMatch(text, /does not know/);
  });
  it('a claim or a refused claim reached the code, so reach is not limited', () => {
    for (const verdict of ['CLAIMED', 'REFUSED']) {
      assert.deepEqual(limitedReach({ findings: [], probes: [probe('X', verdict)], fuzz: { functions: 1 } }).reasons, []);
    }
  });
  it('run.mjs: security-claims holds the claims, security-findings stays 0, and nothing says "No exploit succeeded"', () => {
    const r = runSecurity(report(), false);
    assert.equal(r.status, 0, r.stderr);
    assert.equal(r.outputs['security-claims'], '5');
    assert.equal(r.outputs['security-findings'], '0');
    assert.deepEqual(JSON.parse(r.outputs['security-reach']).probes, { proven: 0, claimed: 3, refused: 1, clean: 1, abstained: 0, timedOut: 0, crashed: 0, notRun: 0 });
    assert.ok(r.summary.includes('No finding was proven. 5 claims were not confirmed'), r.summary);
    assert.doesNotMatch(r.summary, /No exploit succeeded/);
    assert.ok(r.summary.includes('### 5 claims, not counted as findings'));
    assert.ok(r.summary.includes('- REGEX_BLOWUP: 2\n- SSRF (Python): 1'));
    assert.ok(r.summary.includes('### 1 refused claim\n'));
    assert.ok(r.summary.startsWith('## Achilles security\n\n**Nothing was proven. 5 claims need a person to look.**\n'), r.summary);
    assert.ok(r.summary.includes('- REGEX_BLOWUP in the package (through `package.json`)\n'));
    assert.ok(r.summary.includes('- fuzzer: slow input in `parse`\n'), 'where each claim is, without a second run');
  });
  it('run.mjs: a run with no claim still says a green job is not a full pass, and lists what cannot be proven', () => {
    const r = runSecurity(fixture('ts-loaded'), false);
    assert.equal(r.outputs['security-claims'], '0');
    assert.ok(r.summary.includes(`**A green job is not a full pass.** Achilles cannot report these as proven yet, only as claims: ${CANNOT_PROVE}.`));
    assert.match(CANNOT_PROVE, /every class in Python$/);
    assert.doesNotMatch(r.summary, /not counted as findings/);
    assert.equal(claimsSection({ findings: [] }).length, 2);
  });
  it('run.mjs: no probe list leaves security-claims empty', () => {
    assert.equal(runSecurity({ findings: [] }, false).outputs['security-claims'], '');
  });
  it('Slack gives the number of claims and does not say no exploit succeeded', () => {
    const file = join(mkdtempSync(join(tmpdir(), 'credda-reach-')), 'security.json');
    roots.push(join(file, '..'));
    writeFileSync(file, JSON.stringify(report()));
    const loaded = readFindings(file);
    assert.equal(loaded.claims, 5);
    const m = JSON.stringify(slackMessage({ repository: 'acme/widgets', mode: 'security', outcome: '', runUrl: null, findings: [], unprovenCount: 0, statedFindings: 0, ...loaded }));
    assert.match(m, /No finding was proven in acme\/widgets/);
    assert.match(m, /5 claim\(s\), not findings/);
    assert.doesNotMatch(m, /No exploit succeeded/);
  });
});

describe('the top of the job summary', () => {
  const pkg = { kind: 'package', file: 'package.json' };
  // A witnessed sentence as engine v0.1.31 writes it (core packages/repository/src/witness-verdict.ts, sentenceOf).
  const pollution = { id: 'PROTOTYPE_POLLUTION', class: 'PROTOTYPE_POLLUTION', cwe: 'CWE-1321', language: 'javascript', site: pkg, programFile: 'credda-prototype-pollution-probe.cjs', program: 'p',
    sentence: 'Calling `applyPreferences` once with an input through `__proto__` leaves a property on Object.prototype under a key only that input named. First: applyPreferences fn({}, payload).' };

  it('a finding says what it is, what an attacker could do, where, the usual fix and how to replay it', () => {
    const text = findingIntro(pollution, 1, { findings: [pollution] }).join('\n');
    assert.ok(text.startsWith('#### 1. Prototype pollution in `applyPreferences`\n'));
    for (const label of ['What it is:', 'What an attacker could do, if untrusted input reaches it:', 'Where:', 'Usual fix:', 'Replay it:']) assert.ok(text.includes(`**${label}** `), label);
    assert.ok(text.includes('run `node credda-prototype-pollution-probe.cjs` there'));
    assert.doesNotMatch(text, /Node 22\.18/);
    assert.match(findingIntro(pollution, 1, { fuzz: { reach: {} } }).join('\n'), /use Node 22\.18 or later, or build it first/);
  });

  it('a class the engine cannot prove gets its name and no invented words', () => {
    const text = findingIntro({ class: 'REGEX_BLOWUP', site: { kind: 'source', file: 'a.js', line: 3 } }, 2, {}).join('\n');
    assert.equal(text, '#### 2. REGEX_BLOWUP\n');
    assert.doesNotMatch(findingIntro({ class: 'constructor' }, 1, {}).join('\n'), /undefined/);
  });

  it('reads the export from each witnessed sentence, and drops a name with markup in it', () => {
    assert.equal(exportName(pollution), 'applyPreferences');
    assert.equal(exportName({ sentence: 'An injection REACHED EXECUTION: calling `run` once with a payload' }), 'run');
    assert.equal(exportName({ sentence: 'A library write call reached a file OUTSIDE its base: the store `FileStore`, made with x' }), 'FileStore');
    assert.equal(exportName({ sentence: 'Extracting an archive into a directory wrote file(s) OUTSIDE it' }), '');
    assert.equal(exportName({ sentence: 'x', fuzz: { function: '<img src=x>' } }), '');
    const evil = findingIntro({ ...pollution, sentence: 'First: <b>x</b>\n# y', programFile: '`$(id)`.cjs' }, 1, {}).join('\n');
    assert.doesNotMatch(evil, /<b>|\$\(id\)/);
  });

  it('what to do next fits how the run ended', () => {
    assert.match(nextSteps({ findings: [pollution] }).join('\n'), /It does not show that your product passes it such input/);
    const notLoaded = nextSteps(fixture('ts-not-loaded')).join('\n');
    assert.match(notLoaded, /Your code was not tested/);
    assert.match(notLoaded, /`\/w` is your repository inside the sandbox/);
    assert.match(nextSteps({ findings: [], probes: [], installed: false, installError: 'E404 <b>' }).join('\n'), /without your `\.npmrc`.*E404 \\<b\\>/);
    assert.match(nextSteps(fixture('ts-loaded')).join('\n'), /There is nothing to fix from this run\./);
    assert.equal(summaryLead(fixture('ts-not-loaded')), null, 'the reach warning leads instead');
  });
});
