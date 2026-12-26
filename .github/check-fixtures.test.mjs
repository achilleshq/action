/*
 * check-fixtures.mjs on good and bad examples, and once as CI runs it. Every project
 * name here is invented. A bad path is put together from two parts, so that the check
 * does not stop at this file.
 *
 * Run with `node --test .github/check-fixtures.test.mjs`. Nothing is installed.
 */

import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';

import { ALLOWED, checkAll } from './check-fixtures.mjs';

const WORK = '/home/runner/work';
const TEMP = `${WORK}/_temp`;
const NAME = 'somebody-else';
const FILE = '.github/fixtures/new/report.json';
const report = (more = {}) => ({ schemaVersion: 1, checkout: `${TEMP}/example-garden`, probes: [], findings: [], ...more });
const check = (value, file = FILE) => checkAll([{ file, text: typeof value === 'string' ? value : JSON.stringify(value) }]);
/** One problem, which says what it is, and does not hold the name. */
const refused = (lines, why, name = NAME) => {
  assert.equal(lines.length, 1, lines.join('\n'));
  assert.match(lines[0], why);
  assert.ok(!lines[0].includes(name), lines[0]);
};
const UNLISTED = /^\S+ names a project that is not on the list: 'so\.\.\.' \(13 characters\)\.$/;

describe('a fixture that may be here', () => {
  it('names a project on the list, as a path, with a version, or as owner and name', () => {
    for (const name of ALLOWED.keys()) assert.deepEqual(check(name.includes('/') ? report({ checkout: undefined, repository: name }) : report({ checkout: `${TEMP}/${name}/packages/a` })), [], name);
    for (const more of [{ checkout: 'flat@5.0.0' }, { checkout: null, target: 'minimist@1.2.5' }, { checkout: `${WORK}/flat/flat` }, { repository: 'https://github.com/acme/widgets.git' }]) assert.deepEqual(check(report(more)), [], JSON.stringify(more));
  });

  it('is JSON that is not a report and names nothing', () => {
    assert.deepEqual(check({ jobs: [{ name: 'build', conclusion: 'failure' }] }), []);
  });

  it('holds paths of the container, of this action, and folders called home', () => {
    assert.deepEqual(check(report({ note: "Cannot find module '/w/lib/index.js' imported from /fuzz/worker.cjs", patchFile: `${TEMP}/credda/security/fix.patch`, file: 'src/pages/home/index.ts' })), []);
  });

  it('holds a fuzz record, whose target and root are places in the code', () => {
    const fuzz = { function: 'a.b', root: 'index.js:walk' };
    assert.deepEqual(check(report({ fuzz: { dropped: [{ target: 'packages/oven/heat.count' }] }, findings: [{ fuzz, alsoFuzz: fuzz, alsoThrough: [fuzz] }], workspaceScan: { root: { scanned: false, reason: 'no code' } } })), []);
  });
});

describe('a fixture that may not', () => {
  it('names another project in checkout, target, repository or root', () => {
    for (const key of ['checkout', 'target', 'repository', 'root']) {
      for (const value of [NAME, `${NAME}@1.2.3`, `${TEMP}/${NAME}`, `${WORK}/${NAME}/${NAME}`, `${TEMP}/${NAME}/packages/a`]) refused(check(report({ [key]: value })), UNLISTED);
    }
  });

  it('names one deeper, in any string that holds a checkout path or a GitHub address', () => {
    refused(check({ runs: [{ result: { log: [`scanned ${TEMP}/${NAME}/src, 3 files`] } }] }), UNLISTED);
    refused(check(report({ note: `see https://github.com/some-owner/${NAME}/issues/4` })), /not on the list: 'so\.\.\.' \(24 characters\)/);
    refused(check({ fuzz: { checkout: `${TEMP}/${NAME}` } }), UNLISTED);
  });

  it('keeps the package names of another workspace under a name that is on the list', () => {
    refused(check(report({ packages: [{ path: 'packages/a', name: `@${NAME}/a` }] })), UNLISTED);
  });

  it('is a report that names no project, at any depth', () => {
    for (const bad of [{ findings: [] }, { probes: [] }, report({ checkout: undefined }), report({ checkout: null }), report({ checkout: '' }), report({ checkout: TEMP }), { saved: [{ report: { findings: [] } }] }]) {
      refused(check(bad), /is a report that does not say which project it is about/);
    }
  });

  it('is not valid JSON, and its text is not repeated', () => {
    refused(check(`{ "checkout": "${NAME}", }`), /^\S+ is not valid JSON/);
    refused(check(''), /^\S+ is not valid JSON/);
  });

  it("holds a path on a person's machine", () => {
    for (const path of ['/Users/someone/code/flat', '/home/someone/flat', '/private/tmp/x/flat', 'C:\\Users\\someone\\flat']) refused(check(report({ log: `read ${path}` })), /holds a path on a person's machine/, 'someone');
  });

  it('is named after the project in it, and the line does not say the name there either', () => {
    refused(check(report({ checkout: `${TEMP}/${NAME}` }), `.github/fixtures/${NAME}/${NAME}.json`), /^\.github\/fixtures\/so\.\.\.\/so\.\.\.\.json names/);
    refused(check(report({ checkout: `${TEMP}/ab` })), /'a\.\.\.' \(2 characters\)/, "'ab");
  });
});

describe('tests and Markdown', () => {
  it('are read for checkout paths only, so invented findings in them are no false alarm', () => {
    const words = `REGEX_BLOWUP at src/parse.js:10. Pattern: /(a+)+b/. See https://github.com/some-owner/${NAME}. Rewritten to \`${TEMP}/<name>\`, under ${TEMP}.`;
    for (const file of ['.github/x.test.mjs', 'test/x.test.mjs', '.github/fixtures/new/PROVENANCE.md']) {
      assert.deepEqual(check(words, file), []);
      refused(check(`${words} ${TEMP}/${NAME}/a`, file), /holds the checkout path of a project that is not on the list: 'so\.\.\.'/);
    }
    assert.deepEqual(check(`${TEMP}/${NAME}`, 'docs/other.md'), [], 'other folders are not read');
  });
});

describe('the list', () => {
  it('says of every name that it is ours, made up, or published with an advisory', () => {
    for (const [name, why] of ALLOWED) assert.match(why, /^(?:our own |made up|GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}$)/, name);
  });
});

describe('as CI runs it', () => {
  const roots = [];
  after(() => {
    for (const dir of roots) rmSync(dir, { recursive: true, force: true });
  });
  const run = (files) => {
    const root = mkdtempSync(join(tmpdir(), 'credda-fixtures-'));
    roots.push(root);
    mkdirSync(join(root, '.github', 'fixtures'), { recursive: true });
    copyFileSync(fileURLToPath(new URL('./check-fixtures.mjs', import.meta.url)), join(root, '.github', 'check-fixtures.mjs'));
    for (const [name, text] of Object.entries(files)) writeFileSync(join(root, '.github', 'fixtures', name), text);
    execFileSync('git', ['init', '-q'], { cwd: root });
    return spawnSync(process.execPath, ['.github/check-fixtures.mjs'], { cwd: root, encoding: 'utf8' });
  };

  it('passes on good fixtures, and reads a file that is not committed yet', () => {
    const r = run({ 'a.json': JSON.stringify(report()) });
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.stdout, /^1 JSON fixture\(s\)/);
  });

  it('fails on a bad one, says what to do, and prints the name nowhere', () => {
    const r = run({ 'a.json': JSON.stringify(report()), [`${NAME}.json`]: JSON.stringify(report({ checkout: `${TEMP}/${NAME}` })) });
    assert.equal(r.status, 1);
    assert.match(r.stderr, /What to do: use a made-up project, or a package whose flaw is published and fixed/);
    assert.ok(!`${r.stdout}${r.stderr}`.includes(NAME), r.stderr);
  });

  it('fails when it finds no fixture at all', () => {
    assert.match(run({}).stderr, /No JSON fixture was found/);
  });
});
