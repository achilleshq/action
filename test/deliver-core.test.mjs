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
