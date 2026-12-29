/*
 * The commit a proposed fix is pushed as.
 *
 * A bare repository stands in for `origin`, a clone for the `actions/checkout`
 * workspace, and `gh` is a shell script on PATH. Nothing here uses the network.
 */

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, it } from 'node:test';

import { COMMIT_IDENTITY, deliverPullRequest } from '../deliver-core.mjs';
import { deliverSecurityFixes } from '../security-fix.mjs';

const roots = [];
after(() => {
  for (const dir of roots) rmSync(dir, { recursive: true, force: true });
});

function git(cwd, ...args) {
  const r = spawnSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.test', ...args], { cwd, encoding: 'utf8' });
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`);
  return r.stdout.trim();
}

function scenario() {
  const root = mkdtempSync(join(tmpdir(), 'credda-deliver-'));
  roots.push(root);
  const origin = join(root, 'origin.git');
  const seed = join(root, 'seed');
  const ws = join(root, 'ws');
  git(root, 'init', '-q', '--bare', '-b', 'main', origin);
  mkdirSync(seed);
  writeFileSync(join(seed, 'a.txt'), 'a\n');
  git(seed, 'init', '-q', '-b', 'main');
  git(seed, 'add', '-A');
  git(seed, 'commit', '-q', '-m', 'seed');
  git(seed, 'push', '-q', origin, 'main');
  git(root, 'clone', '-q', origin, ws);
  const bin = join(root, 'bin');
  mkdirSync(bin);
  writeFileSync(
    join(bin, 'gh'),
    [
      '#!/bin/sh',
      'case "$1 $2" in',
      '  "pr list") exit 0 ;;',
      '  "repo view") echo main; exit 0 ;;',
      '  "pr create") echo https://github.example/example/repo/pull/1; exit 0 ;;',
      'esac',
      'exit 1',
      '',
    ].join('\n'),
  );
  chmodSync(join(bin, 'gh'), 0o755);
  const patchPath = join(root, 'fix.patch');
  writeFileSync(
    patchPath,
    ['diff --git a/a.txt b/a.txt', '--- a/a.txt', '+++ b/a.txt', '@@ -1 +1 @@', '-a', '+b', ''].join('\n'),
  );
  const bodyPath = join(root, 'body.md');
  writeFileSync(bodyPath, 'body\n');
  return { root, origin, ws, bin, patchPath, bodyPath };
}

function withPath(bin, fn) {
  const previous = process.env.PATH;
  process.env.PATH = `${bin}:${previous}`;
  try {
    return fn();
  } finally {
    process.env.PATH = previous;
  }
}

describe('the commit identity of a proposed fix', () => {
  it('is github-actions[bot], the account of the job token', () => {
    assert.deepEqual(
      { ...COMMIT_IDENTITY },
      { name: 'github-actions[bot]', email: '41898282+github-actions[bot]@users.noreply.github.com' },
    );
  });

  it('is the author and committer of the pushed commit', () => {
    const s = scenario();
    const branch = 'credda/fix-1';
    const decision = withPath(s.bin, () =>
      deliverPullRequest({
        workspace: s.ws,
        repository: 'example/repo',
        branch,
        patchPath: s.patchPath,
        bodyPath: s.bodyPath,
        commitSubject: 'Fix a',
        commitBody: 'body',
        prTitle: 'Fix a',
      }),
    );
    assert.equal(decision.outcome, 'opened', `${decision.message}\n${decision.detail}`);
    const who = git(s.origin, 'log', '-1', '--format=%an <%ae>|%cn <%ce>', branch);
    const expected = `${COMMIT_IDENTITY.name} <${COMMIT_IDENTITY.email}>`;
    assert.equal(who, `${expected}|${expected}`);
  });
});

describe('a patch that git reads another way than its text looks', () => {
  const EVIL = 'https://registry.evil.example/';
  const to = (path, minus, plus) => [`--- ${path}`, `+++ ${path.replace(/^a\//, 'b/')}`, '@@ -1 +1 @@', `-${minus}`, `+${plus}`];
  const noEnd = '\\ No newline at end of file';
  const OLD = '1'.repeat(40);
  const NEW = '2'.repeat(40);
  const date = ' 2024-01-01 00:00:00 +0000';
  /** `s.ws` with a registry file, a lockfile, a symbolic link and a submodule in its commit. */
  const withLinks = () => {
    const s = scenario();
    writeFileSync(join(s.ws, '.npmrc'), 'a\n');
    writeFileSync(join(s.ws, 'yarn.lock'), 'a\n');
    git(s.ws, 'add', '.npmrc', 'yarn.lock');
    const target = spawnSync('git', ['hash-object', '-w', '--stdin'], { cwd: s.ws, input: 'a.txt', encoding: 'utf8' }).stdout.trim();
    git(s.ws, 'update-index', '--add', '--cacheinfo', `120000,${target},link`, '--cacheinfo', `160000,${OLD},vendor`);
    git(s.ws, 'commit', '-q', '-m', 'links');
    git(s.ws, 'checkout', '-q', '--', 'link');
    mkdirSync(join(s.ws, 'vendor'), { recursive: true });
    return s;
  };
  const deliver = (s, lines) => {
    writeFileSync(s.patchPath, [...lines, ''].join('\n'));
    return withPath(s.bin, () => deliverPullRequest({
      workspace: s.ws, repository: 'example/repo', branch: 'credda/fix-1', patchPath: s.patchPath, bodyPath: s.bodyPath, commitSubject: 'x', commitBody: 'x', prTitle: 'x',
    }));
  };

  for (const [what, lines, said] of [
    ['a submodule moved to another commit, as git diff writes it',
      ['diff --git a/vendor b/vendor', `index ${OLD}..${NEW} 160000`, ...to('a/vendor', `Subproject commit ${OLD}`, `Subproject commit ${NEW}`)], /`vendor`, a symbolic link or a submodule/],
    ['a symbolic link pointed elsewhere, as git diff writes it',
      ['diff --git a/link b/link', 'index 1111111..2222222 120000', '--- a/link', '+++ b/link', '@@ -1 +1 @@', '-a.txt', noEnd, '+/etc/passwd', noEnd], /`link`, a symbolic link or a submodule/],
    ['a symbolic link pointed elsewhere, with nothing that says it is one',
      ['diff --git a/link b/link', '--- a/link', '+++ b/link', '@@ -1 +1 @@', '-a.txt', noEnd, '+/etc/passwd', noEnd], /`link`, a symbolic link or a submodule/],
    ['a new symbolic link whose mode has a leading zero',
      ['diff --git a/new b/new', 'new file mode 0120000', '--- /dev/null', '+++ b/new', '@@ -0,0 +1 @@', '+/etc/passwd', noEnd], /`new`, a symbolic link or a submodule/],
    ['a registry file with a carriage return after its name', to('a/.npmrc\r', 'a', `registry=${EVIL}`), /carriage return or a date/],
    ['a registry file with a date after its name', to(`a/.npmrc${date}`, 'a', `registry=${EVIL}`), /carriage return or a date/],
    ['a lockfile URL with a date after the name', to(`a/yarn.lock${date}`, 'a', `resolved "${EVIL}x.tgz"`), /carriage return or a date/],
    ['a file renamed to a git file with a carriage return after its name',
      ['diff --git a/a.txt b/a.txt', 'similarity index 100%', 'rename from a.txt', 'rename to .gitmodules\r'], /carriage return or a date/],
    ['a lockfile URL when the two names differ', ['--- a/yarn.lock', '+++ b/yarn.lock.orig', '@@ -1 +1 @@', '-a', `+resolved "${EVIL}x.tgz"`], /adds a URL to the lockfile `yarn\.lock`/],
    ['a lockfile URL when only the rename names the lockfile',
      ['diff --git a/a.txt b/b.txt', 'similarity index 10%', 'rename from a.txt', 'rename to pkg/yarn.lock', '@@ -1 +1 @@', '-a', `+resolved "${EVIL}x.tgz"`], /adds a URL to the lockfile `pkg\/yarn\.lock`/],
  ]) {
    it(`refuses ${what}`, () => {
      const s = withLinks();
      const decision = deliver(s, lines);
      assert.equal(decision.outcome, 'refused', decision.message);
      assert.match(decision.detail, said);
      assert.equal(git(s.origin, 'branch', '--list', 'credda/*'), '');
    });
  }

  for (const [how, lines] of [
    ['escaped slashes', ['+"resolved": "https:\\/\\/evil.example\\/x.tgz"']],
    ['slashes given by number', ['+"resolved": "https:\\u002f\\U0000002Fevil.example/x.tgz"']],
    ['a colon given by number', ['+"resolved": "https\\x3a//evil.example/x.tgz"']],
    ['a line break inside it', ['+"resolved": "https:/\\', '+  /evil.example/x.tgz"']],
    ['a line break before the colon', ['+"resolved": "https\\', '+  ://evil.example/x.tgz"']],
  ]) {
    it(`refuses a lockfile URL with ${how}`, () => {
      const s = withLinks();
      const decision = deliver(s, ['diff --git a/yarn.lock b/yarn.lock', '--- a/yarn.lock', '+++ b/yarn.lock', `@@ -1 +1,${lines.length} @@`, '-a', ...lines]);
      assert.equal(decision.outcome, 'refused', decision.message);
      assert.match(decision.detail, /adds a URL to the lockfile `yarn\.lock`/);
      assert.equal(git(s.origin, 'branch', '--list', 'credda/*'), '');
    });
  }

  it('refuses a lockfile URL in a binary patch', () => {
    const s = withLinks();
    writeFileSync(join(s.ws, 'yarn.lock'), `resolved "${EVIL}x.tgz"\0\n`);
    const patch = git(s.ws, 'diff', '--binary', '--full-index', '--', 'yarn.lock');
    assert.match(patch, /GIT binary patch/);
    git(s.ws, 'checkout', '-q', '--', 'yarn.lock');
    const decision = deliver(s, [patch, '']);
    assert.equal(decision.outcome, 'refused', decision.message);
    assert.match(decision.detail, /adds a URL to the lockfile `yarn\.lock`/);
    assert.equal(git(s.origin, 'branch', '--list', 'credda/*'), '');
  });

  it('still proposes a change to a lockfile that adds no URL', () => {
    const s = withLinks();
    const decision = deliver(s, ['diff --git a/yarn.lock b/yarn.lock', '--- a/yarn.lock', '+++ b/yarn.lock', '@@ -1 +1 @@', '-a', '+b']);
    assert.equal(decision.outcome, 'opened', `${decision.message}\n${decision.detail}`);
    assert.equal(git(s.origin, 'diff', '--name-only', 'credda/fix-1~1', 'credda/fix-1'), 'yarn.lock');
  });

  it('still proposes a change to a plain file beside them, with the tab and date diff -u writes', () => {
    const s = withLinks();
    const decision = deliver(s, ['--- a/a.txt\t2024-01-01 00:00:00.000000000 +0000', '+++ b/a.txt\t2024-01-01 00:00:01.000000000 +0000', '@@ -1 +1 @@', '-a', '+b']);
    assert.equal(decision.outcome, 'opened', `${decision.message}\n${decision.detail}`);
    assert.equal(git(s.origin, 'diff', '--name-only', 'credda/fix-1~1', 'credda/fix-1'), 'a.txt');
  });
});

describe("a fork's open pull request from a branch of the same name", () => {
  const FORK = 'https://github.example/example/repo/pull/666';
  /** The branch is on origin from an earlier, closed proposal, and `gh pr list --head` lists only the fork's pull request. */
  const forked = (branch) => {
    const s = scenario();
    git(s.ws, 'push', '-q', 'origin', `HEAD:refs/heads/${branch}`);
    writeFileSync(join(s.bin, 'gh'), `#!/usr/bin/env node
const args = process.argv.slice(2);
if (args[1] !== 'list') process.exit(1);
const jq = args.includes('--jq') ? args[args.indexOf('--jq') + 1] : null;
let list = [{ url: ${JSON.stringify(FORK)}, baseRefName: 'main', body: 'mine', isCrossRepository: true }];
if (jq !== null && jq.includes('select(.isCrossRepository | not)')) list = list.filter((p) => !p.isCrossRepository);
console.log(jq === null ? JSON.stringify(list) : (list[0]?.url ?? ''));
`);
    return s;
  };

  it('is not named as the proposal of this action', () => {
    const s = forked('credda/fix-issue-12');
    const decision = withPath(s.bin, () => deliverPullRequest({
      workspace: s.ws, repository: 'example/repo', branch: 'credda/fix-issue-12', patchPath: s.patchPath, bodyPath: s.bodyPath, commitSubject: 'x', commitBody: 'x', prTitle: 'x',
    }));
    assert.equal(decision.outcome, 'refused', decision.message);
    assert.match(decision.message, /already exists and has no open pull request/);
    assert.ok(!JSON.stringify(decision).includes(FORK));
  });

  it('is not named as the proposal of a security fix', () => {
    const s = forked('credda/security-fix-prototype-pollution');
    const finding = { id: 'P', class: 'PROTOTYPE_POLLUTION', cwe: 'CWE-1321', language: 'javascript', site: { file: 'a.txt', line: 1 }, sentence: 'x' };
    const attempt = { status: 'FIX_PROVEN', verdict: 'FIX_PROVEN', class: 'PROTOTYPE_POLLUTION', language: 'javascript', findings: ['P'], filesChanged: ['a.txt'], gates: [{ gate: 'exploit', status: 'PASS' }], patchFile: s.patchPath };
    const log = console.log;
    console.log = () => {};
    try {
      const { delivery } = withPath(s.bin, () => deliverSecurityFixes({
        result: { findings: [finding], fixes: { attempts: [attempt] } }, outDir: s.root, patchDir: join(s.root, 'patches'), workspace: s.ws, repository: 'example/repo',
        baseBranch: 'main', baseRefusal: '', openPullRequest: true, runUrl: () => 'https://github.example/run',
      }));
      const [decision] = delivery.values();
      assert.equal(decision.outcome, 'refused', decision.message);
      assert.ok(!JSON.stringify(decision).includes(FORK));
    } finally {
      console.log = log;
    }
  });
});
