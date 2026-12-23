// Where a proposed fix goes, what its branch is called, and what delivery leaves
// in the workspace. run.mjs and the delivery modules run against a stand-in
// engine, a local bare repository as origin and a gh stub. No network.

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';

import { branchNameForFinding } from '../delivery.mjs';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const roots = [];
after(() => {
  for (const dir of roots) rmSync(dir, { recursive: true, force: true });
});

function git(cwd, ...args) {
  const r = spawnSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.test', ...args], { cwd, encoding: 'utf8' });
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`);
  return r.stdout.trim();
}

const PATCH = ['diff --git a/a.txt b/a.txt', '--- a/a.txt', '+++ b/a.txt', '@@ -1 +1 @@', '-before', '+after', ''].join('\n');

/** origin.git, a clone of it on `branch`, a gh stub, and a stand-in engine that verifies every candidate. */
function scenario({ branch = 'main', candidates = ['01-undeclared-dependency-a-js-3.md'] } = {}) {
  const root = mkdtempSync(join(tmpdir(), 'achilles-branches-'));
  roots.push(root);
  const origin = join(root, 'origin.git');
  const ws = join(root, 'ws');
  git(root, 'init', '-q', '--bare', '-b', 'main', origin);
  git(root, 'clone', '-q', origin, ws);
  writeFileSync(join(ws, 'a.txt'), 'before\n');
  writeFileSync(join(ws, 'notes.txt'), 'committed\n');
  git(ws, 'checkout', '-q', '-b', 'main');
  git(ws, 'add', '-A');
  git(ws, 'commit', '-q', '-m', 'seed');
  git(ws, 'push', '-q', 'origin', 'main');
  if (branch !== 'main') {
    git(ws, 'checkout', '-q', '-b', branch);
    git(ws, 'commit', '-q', '--allow-empty', '-m', 'not merged yet');
    git(ws, 'push', '-q', 'origin', branch);
  }

  const bin = join(root, 'bin');
  mkdirSync(bin);
  const log = join(root, 'gh.log');
  writeFileSync(log, '');
  writeFileSync(
    join(bin, 'gh'),
    [
      '#!/bin/sh',
      `printf '%s\\n' "$*" >> '${log}'`,
      'case "$1 $2" in',
      '  "pr list") exit 0 ;;',
      '  "repo view") echo main; exit 0 ;;',
      '  "pr create") echo https://github.example/acme/widgets/pull/7; exit 0 ;;',
      'esac',
      'exit 1',
      '',
    ].join('\n'),
  );
  chmodSync(join(bin, 'gh'), 0o755);

  mkdirSync(join(root, 'engine', 'bundle'), { recursive: true });
  writeFileSync(
    join(root, 'engine', 'bundle', 'reef.mjs'),
    `import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
const args = process.argv.slice(2);
const opt = (name) => args[args.indexOf(name) + 1];
if (args[0] === 'discover') for (const n of ${JSON.stringify(candidates)}) writeFileSync(join(opt('--out'), n), 'a report');
if (args[0] === 'investigate') writeFileSync(opt('--out'), JSON.stringify({ investigationId: 'inv_1', outcome: 'FIXED', delivery: { deliverable: true } }));
if (args[0] === 'report') process.stdout.write(args.includes('--patch') ? ${JSON.stringify(PATCH)} : '# The report\\n');
`,
  );

  const sweep = (env = {}) => {
    for (const f of ['summary.md', 'output']) writeFileSync(join(root, f), '');
    const r = spawnSync(process.execPath, [join(ROOT, 'run.mjs')], {
      encoding: 'utf8',
      env: {
        PATH: `${bin}:${process.env.PATH}`, CREDDA_MODE: 'sweep', CREDDA_ACTION_ROOT: ROOT, CREDDA_ENGINE_ROOT: join(root, 'engine'),
        CREDDA_METERING_URL: '', CREDDA_OPEN_PULL_REQUEST: 'true', GITHUB_WORKSPACE: ws, RUNNER_TEMP: join(root, 'tmp'),
        GITHUB_OUTPUT: join(root, 'output'), GITHUB_STEP_SUMMARY: join(root, 'summary.md'), GITHUB_REPOSITORY: 'acme/widgets',
        GITHUB_RUN_ID: '42', GITHUB_REF_TYPE: 'branch', GITHUB_REF_NAME: branch, GITHUB_SHA: git(ws, 'rev-parse', 'HEAD'), ...env,
      },
    });
    assert.equal(r.status, 0, r.stdout + r.stderr);
    return { stdout: r.stdout, summary: readFileSync(join(root, 'summary.md'), 'utf8') };
  };
  const heads = () => git(origin, 'for-each-ref', '--format=%(refname:short)', 'refs/heads').split('\n');
  return { root, origin, ws, bin, sweep, heads, gh: () => readFileSync(log, 'utf8') };
}

const created = (s) => s.gh().split('\n').filter((line) => line.startsWith('pr create'));

describe('sweep proposes against the branch it scanned', () => {
  it('a push to a branch opens the pull request against that branch', () => {
    const s = scenario({ branch: 'feature/x' });
    s.sweep();
    assert.equal(created(s).length, 1);
    assert.match(created(s)[0], / --base feature\/x$/);
  });

  for (const [what, env, said] of [
    ['a pull_request event', { GITHUB_HEAD_REF: 'topic' }, /merge commit of a pull request/],
    ['a tag', { GITHUB_REF_TYPE: 'tag', GITHUB_REF_NAME: 'v1' }, /did not scan a branch/],
    ['a checkout that is not at the run\'s commit', { GITHUB_SHA: '0'.repeat(40) }, /not the one this run was started for/],
  ]) {
    it(`${what}: nothing is pushed and no pull request is opened`, () => {
      const s = scenario();
      const r = s.sweep(env);
      assert.deepEqual(s.heads(), ['main']);
      assert.equal(s.gh(), '');
      assert.match(r.summary, said);
      assert.match(r.stdout, /^::warning::Achilles opened no pull request: /m);
    });
  }
});

describe('a sweep branch is named for the finding, not for its place in the list', () => {
  it('a candidate keeps its branch when an earlier one is gone', () => {
    const name = '02-undeclared-dependency-b-js-4';
    assert.equal(branchNameForFinding(`${name}.md`, 'main'), branchNameForFinding('01-undeclared-dependency-b-js-4.md', 'main'));
    assert.match(branchNameForFinding(`${name}.md`, 'main'), /^credda\/sweep-undeclared-dependency-b-js-4-[0-9a-f]{10}$/);
  });
  it('two findings stay apart: another line, another base branch, a long path cut short, one name twice', () => {
    const long = `01-stateful-matcher-${'deep-'.repeat(20)}`;
    const names = [
      branchNameForFinding('01-x-a-js-3.md', 'main'),
      branchNameForFinding('01-x-a-js-4.md', 'main'),
      branchNameForFinding('01-x-a-js-3.md', 'release'),
      branchNameForFinding('02-x-a-js-3.md', 'main', 1),
      branchNameForFinding(`${long}a-js-3.md`, 'main'),
      branchNameForFinding(`${long}b-js-3.md`, 'main'),
    ];
    assert.equal(new Set(names).size, names.length);
    for (const n of names) assert.ok(n.length <= 'credda/sweep-'.length + 80, n);
  });
  it('a run with two reports that differ only in their number opens two pull requests', () => {
    const s = scenario({ candidates: ['01-x-a-txt-1.md', '02-x-a-txt-1.md'] });
    s.sweep();
    assert.equal(created(s).length, 2);
  });
});
