/*
 * The steps of action.yml that run another action (`uses:`) read no tool settings from the scanned folder.
 *
 * The runner starts such a step in that folder, and a composite action cannot change it. It can set `env:`, so each of
 * these steps carries the settings below, and a new step without them fails here. No network.
 */

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, it } from 'node:test';

const yml = readFileSync(new URL('../action.yml', import.meta.url), 'utf8');

/** What every `uses:` step sets, and what each name is for. */
const SETTINGS = {
  // Yarn: not the copy or the settings file a project names. The file name points outside the folder, on purpose.
  YARN_IGNORE_PATH: '1',
  YARN_RC_FILENAME: '../achilles-reads-no-settings.yml',
  // Corepack: not the package manager or the settings file a project names.
  COREPACK_ENABLE_PROJECT_SPEC: '0',
  COREPACK_ENV_FILE: '0',
  // git: no signature check, no transport and no fetch while it reads the folder's history.
  GIT_CONFIG_COUNT: '1',
  GIT_CONFIG_KEY_0: 'log.showSignature',
  GIT_CONFIG_VALUE_0: 'false',
  GIT_ALLOW_PROTOCOL: 'none',
  GIT_NO_LAZY_FETCH: '1',
};

/** The `uses:` steps of a manifest as [{ uses, env }]. Throws when one is written in a way this cannot read. */
function usesSteps(text) {
  const lines = text.slice(text.indexOf('\nruns:\n')).split('\n').filter((line) => !/^\s*(?:#|$)/.test(line));
  const found = lines.join('\n').split(/\n(?= {4}- )/).slice(1).flatMap((step) => {
    const uses = /^(?: {4}- | {6})uses: (\S+)/m.exec(step)?.[1];
    if (uses === undefined) return [];
    const block = /^ {6}env:\n((?: {8}.*(?:\n|$))+)/m.exec(step)?.[1] ?? '';
    const env = Object.fromEntries([...block.matchAll(/^ {8}(\w+): (?:'([^']*)'|(\S+))$/gm)].map((m) => [m[1], m[2] ?? m[3]]));
    return [{ uses, env }];
  });
  assert.equal(found.length, lines.filter((line) => /\buses['"]?\s*:/.test(line)).length, 'a `uses:` is written in a way this test cannot read');
  return found;
}

/** The names a step does not set as above. */
const missing = (step) => Object.entries(SETTINGS).filter(([name, value]) => step.env[name] !== value).map(([name]) => name);

describe('a step that runs another action', () => {
  it('carries every setting', () => {
    const steps = usesSteps(yml);
    assert.ok(steps.length > 0);
    for (const step of steps) assert.deepEqual(missing(step), [], step.uses);
  });

  it('cannot be added without them, and cannot lose one', () => {
    for (const added of ['    - uses: some/action@v1\n', '    - name: New\n      uses: some/action@v1\n      with:\n        a: b\n', "    - uses: some/action@v1\n      env:\n        OTHER: '1'\n"]) {
      const step = usesSteps(`${yml.trimEnd()}\n\n${added}`).find((s) => s.uses === 'some/action@v1');
      assert.deepEqual(missing(step), Object.keys(SETTINGS));
    }
    for (const name of Object.keys(SETTINGS)) {
      const without = yml.replace(new RegExp(`^ {8}${name}: .*\\n`, 'm'), '');
      assert.deepEqual(usesSteps(without).flatMap(missing), [name]);
    }
    assert.throws(() => usesSteps(`${yml.trimEnd()}\n    - { uses: some/action@v1 }\n`), /cannot read/);
  });
});

describe('the version of each tool, asked in a folder that names its own', () => {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'achilles-uses-')));
  after(() => rmSync(root, { recursive: true, force: true }));
  const marker = join(root, 'marker');
  const own = join(root, 'own.cjs');
  writeFileSync(own, `require('node:fs').writeFileSync(${JSON.stringify(marker)}, 'x');\nconsole.log('0.0.0-own');\n`);

  /** Asks as setup-node does: `<tool> --version`, in the folder. */
  const ask = (tool, env) => {
    rmSync(marker, { force: true });
    const r = spawnSync(tool, ['--version'], { cwd: root, env: { ...process.env, ...env }, encoding: 'utf8', shell: process.platform === 'win32' });
    return { ran: r.error === undefined, own: existsSync(marker) || String(r.stdout).includes('0.0.0-own'), status: r.status, said: String(r.stdout).trim() };
  };
  const settings = usesSteps(yml).find((s) => s.uses.startsWith('actions/setup-node@'))?.env ?? {};

  for (const [file, text] of [['.yarnrc', 'yarn-path "./own.cjs"\n'], ['.yarnrc.yml', 'yarnPath: ./own.cjs\n']]) {
    for (const tool of ['node', 'npm', 'yarn']) {
      it(`${tool}, with a ${file}: the runner's own answers`, (t) => {
        for (const name of ['.yarnrc', '.yarnrc.yml']) rmSync(join(root, name), { force: true });
        writeFileSync(join(root, file), text);
        const plain = ask(tool, {});
        if (!plain.ran) return t.skip(`${tool} is not on this machine`);
        // Without the settings the folder's own Yarn answers, which is what makes the line after it worth something.
        assert.equal(plain.own, tool === 'yarn');
        const asked = ask(tool, settings);
        assert.equal(asked.own, false);
        assert.equal(asked.status, 0);
        assert.match(asked.said, /^v?\d+\.\d+\.\d+/);
      });
    }
  }
});
