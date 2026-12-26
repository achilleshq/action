/** `mode: triage` asks the engine to answer a report that has no code in it, and posts what it says. */
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { after, it } from 'node:test';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const root = mkdtempSync(join(tmpdir(), 'credda-gaps-'));
after(() => rmSync(root, { recursive: true, force: true }));

it('triage passes --report-gaps, so a report with no code gets the comment the engine makes for it', () => {
  mkdirSync(join(root, 'engine', 'bundle'), { recursive: true });
  mkdirSync(join(root, 'ws'));
  // As the engine does: with the flag a comment and exit 6, without it silence and exit 0.
  writeFileSync(
    join(root, 'engine', 'bundle', 'reef.mjs'),
    "const args = process.argv.slice(2);\nif (args[0] === 'triage' && args.includes('--report-gaps')) { process.stdout.write('Credda found no code block and no command.\\n'); process.exitCode = 6; }\n",
  );
  writeFileSync(join(root, 'event.json'), JSON.stringify({ action: 'opened', issue: { number: 7, title: 'It broke', body: 'The merge is broken.' }, repository: { private: false } }));
  for (const f of ['summary.md', 'output']) writeFileSync(join(root, f), '');
  const r = spawnSync(process.execPath, [join(ROOT, 'run.mjs')], {
    encoding: 'utf8',
    env: {
      PATH: process.env.PATH, CREDDA_MODE: 'triage', CREDDA_ACTION_ROOT: ROOT, CREDDA_ENGINE_ROOT: join(root, 'engine'), CREDDA_METERING_URL: '',
      GITHUB_WORKSPACE: join(root, 'ws'), RUNNER_TEMP: join(root, 'tmp'), GITHUB_OUTPUT: join(root, 'output'), GITHUB_STEP_SUMMARY: join(root, 'summary.md'),
      GITHUB_REPOSITORY: 'acme/widgets', GITHUB_RUN_ID: '42', GITHUB_EVENT_PATH: join(root, 'event.json'),
    },
  });
  assert.equal(r.status, 0, r.stderr);
  const output = readFileSync(join(root, 'output'), 'utf8');
  assert.match(output, /^triage-outcome=COMMENT$/m);
  const path = /^comment-path=(.+)$/m.exec(output)[1];
  assert.match(readFileSync(path, 'utf8'), /no code block and no command/);
});
