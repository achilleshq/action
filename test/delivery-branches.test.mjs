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
import { sendNotification } from '../notification.mjs';
import { deliverSecurityFixes } from '../security-fix.mjs';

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

/** A security report with one proven prototype pollution in `file`, its patch written beside it. */
function proven(s, file) {
  const out = mkdtempSync(join(s.root, 'security-'));
  const patchFile = join(out, 'fix-PROTOTYPE_POLLUTION.patch');
  writeFileSync(patchFile, PATCH);
  const id = `PROTOTYPE_POLLUTION@${file}:1`;
  const result = {
    findings: [{ id, class: 'PROTOTYPE_POLLUTION', cwe: 'CWE-1321', language: 'javascript', site: { file, line: 1 }, sentence: 'x' }],
    fixes: {
      attempts: [{ status: 'FIX_PROVEN', verdict: 'FIX_PROVEN', class: 'PROTOTYPE_POLLUTION', language: 'javascript', findings: [id], filesChanged: [file], gates: [{ gate: 'exploit', status: 'PASS' }], patchFile }],
    },
  };
  return { result, out };
}

/**
 * A gh stub that keeps the pull requests it opens and lists them by head, as
 * `pr list --json url,baseRefName,body` or as the one URL the delivery asks for.
 */
function keepingGh(s) {
  const prs = join(s.root, 'prs.json');
  writeFileSync(prs, '[]');
  writeFileSync(
    join(s.bin, 'gh'),
    `#!/usr/bin/env node
const fs = require('node:fs');
const args = process.argv.slice(2);
const opt = (name) => args[args.indexOf(name) + 1];
const prs = JSON.parse(fs.readFileSync(${JSON.stringify(prs)}, 'utf8'));
if (args[1] === 'create') {
  const url = 'https://github.example/acme/widgets/pull/' + (prs.length + 1);
  prs.push({ url, head: opt('--head'), baseRefName: opt('--base'), body: fs.readFileSync(opt('--body-file'), 'utf8') });
  fs.writeFileSync(${JSON.stringify(prs)}, JSON.stringify(prs));
  console.log(url);
} else {
  const open = prs.filter((p) => p.head === opt('--head'));
  console.log(args.includes('--jq') ? (open[0]?.url ?? '') : JSON.stringify(open));
}
`,
  );
  return () => JSON.parse(readFileSync(prs, 'utf8'));
}

/** Delivers the proven fix in `file` against `baseBranch`, from the commit the workspace is on. */
function deliver(s, file, baseBranch = 'main') {
  const { result, out } = proven(s, file);
  const path = process.env.PATH;
  process.env.PATH = `${s.bin}:${path}`;
  try {
    const done = deliverSecurityFixes({
      result, outDir: out, patchDir: join(out, 'patches'), workspace: s.ws, repository: 'acme/widgets',
      baseBranch, baseRefusal: '', openPullRequest: true, runUrl: () => 'https://github.com/acme/widgets/actions/runs/42',
    });
    return [...done.delivery.values()][0];
  } finally {
    process.env.PATH = path;
  }
}

describe('a security fix is "already proposed" only when the open pull request is for it', () => {
  const first = 'credda/security-fix-prototype-pollution';

  it('a finding in another file gets its own pull request, once', () => {
    const s = scenario();
    const prs = keepingGh(s);
    assert.equal(deliver(s, 'a.js').outcome, 'opened');
    const other = deliver(s, 'b.js');
    assert.equal(other.outcome, 'opened', other.message);
    assert.deepEqual(prs().map((p) => p.head.replace(/-[0-9a-f]{10}$/, '-<id>')), [first, `${first}-<id>`]);
    for (const file of ['a.js', 'b.js']) assert.equal(deliver(s, file).outcome, 'already-proposed', file);
    assert.equal(prs().length, 2);
  });

  it('the same finding against another base branch gets its own pull request', () => {
    const s = scenario();
    const prs = keepingGh(s);
    deliver(s, 'a.js');
    git(s.ws, 'push', '-q', 'origin', 'HEAD:refs/heads/release');
    assert.equal(deliver(s, 'a.js', 'release').outcome, 'opened');
    assert.deepEqual(prs().map((p) => p.baseRefName), ['main', 'release']);
  });

  it('the second pull request still counts when the first branch is gone', () => {
    const s = scenario();
    const prs = keepingGh(s);
    deliver(s, 'a.js');
    deliver(s, 'b.js');
    git(s.origin, 'branch', '-q', '-D', first);
    assert.equal(deliver(s, 'b.js').outcome, 'already-proposed');
    assert.equal(prs().length, 2);
  });
});

describe('delivery leaves the caller\'s checkout as it was', () => {
  it('sweep: an uncommitted change to a tracked file is kept, and nothing is proposed', () => {
    const s = scenario();
    writeFileSync(join(s.ws, 'notes.txt'), 'stamped by an earlier step\n');
    const r = s.sweep();
    assert.equal(readFileSync(join(s.ws, 'notes.txt'), 'utf8'), 'stamped by an earlier step\n');
    assert.equal(created(s).length, 0);
    assert.match(r.summary, /uncommitted changes to tracked files/);
  });
  it('security: the same', () => {
    const s = scenario();
    const prs = keepingGh(s);
    writeFileSync(join(s.ws, 'notes.txt'), 'stamped by an earlier step\n');
    const d = deliver(s, 'a.js');
    assert.equal(d.outcome, 'refused');
    assert.match(d.message, /uncommitted changes to tracked files/);
    assert.equal(readFileSync(join(s.ws, 'notes.txt'), 'utf8'), 'stamped by an earlier step\n');
    assert.equal(prs().length, 0);
  });
  it('sweep: HEAD is back on its branch afterwards, and untracked files are kept', () => {
    const s = scenario();
    writeFileSync(join(s.ws, 'built.txt'), 'output of an earlier step\n');
    s.sweep();
    assert.equal(created(s).length, 1);
    assert.equal(git(s.ws, 'symbolic-ref', '--short', 'HEAD'), 'main');
    assert.equal(readFileSync(join(s.ws, 'built.txt'), 'utf8'), 'output of an earlier step\n');
  });
  it('security: HEAD is back on its branch afterwards', () => {
    const s = scenario();
    keepingGh(s);
    assert.equal(deliver(s, 'a.js').outcome, 'opened');
    assert.equal(git(s.ws, 'symbolic-ref', '--short', 'HEAD'), 'main');
  });
});

describe('notify-url', () => {
  const facts = { investigationId: '', repository: 'acme/widgets', outcome: '', statedFindings: 1, established: false, reportUrl: null, actionVersion: 'v0' };
  const send = async (url) => {
    const calls = [];
    const fetch = async (to, init) => {
      calls.push({ to, init });
      return { ok: true, status: 200 };
    };
    return { calls, ...(await sendNotification({ url, facts, fetch })) };
  };

  it('makes no request to a URL that is not https', async () => {
    const r = await send('http://hooks.example.test/services/SECRETPART');
    assert.equal(r.calls.length, 0);
    assert.equal(r.sent, false);
    assert.match(r.line, /must start with https:\/\//);
    assert.doesNotMatch(r.line, /SECRETPART/);
  });
  it('follows no redirect', async () => {
    const r = await send('https://hooks.example.test/x');
    assert.equal(r.calls[0].init.redirect, 'error');
  });
});
