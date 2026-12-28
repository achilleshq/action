/*
 * Security mode's `fix` input: what reaches the summary, what reaches a pull
 * request, and what is refused before git runs.
 *
 * The security.json files under fixtures/security-fix/ were written by the
 * engine (`credda security --fix`, v0.1.18 dev build) through this Action's own
 * run step; PROVENANCE.md there says how. Delivery runs against a real git
 * repository: a bare repository stands in for `origin`, a clone for the
 * `actions/checkout` workspace, and `gh` is a shell script on PATH that records
 * its argv. Nothing here uses the network.
 *
 * What is NOT established here: that GitHub accepts the push or the
 * `gh pr create` call, or that a real model writes a patch the gates prove.
 */

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { chmodSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';

import { branchNameForSecurityFix, patchRefusal, proposalBase, pullRequestTitleForSecurityFix } from '../delivery.mjs';
import { fixFor } from '../findings.mjs';
import { deliverSecurityFixes, deliveryRecord, fixesSummary, plain, provenFixes, securityFixBody } from '../security-fix.mjs';

const FIXTURES = fileURLToPath(new URL('./fixtures/security-fix/', import.meta.url));
const SOURCE = fileURLToPath(new URL('../security-fix.mjs', import.meta.url));
const roots = [];
after(() => {
  for (const dir of roots) rmSync(dir, { recursive: true, force: true });
});
function temp() {
  const dir = mkdtempSync(join(tmpdir(), 'credda-secfix-'));
  roots.push(dir);
  return dir;
}

/** A fixture's security.json, with its patch files moved into a fresh output directory. */
function fixture(name) {
  const out = temp();
  const result = JSON.parse(readFileSync(join(FIXTURES, name, 'security.json'), 'utf8'));
  for (const a of result.fixes?.attempts ?? []) {
    if (typeof a.patchFile === 'string') {
      const base = a.patchFile.split('/').pop();
      cpSync(join(FIXTURES, name, base), join(out, base));
      a.patchFile = join(out, base);
    }
  }
  return { result, out };
}

const runUrl = () => 'https://github.com/example/flat/actions/runs/1';

function git(cwd, ...args) {
  const r = spawnSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.test', ...args], { cwd, encoding: 'utf8' });
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`);
  return r.stdout.trim();
}

/** origin.git, a clone of it holding the pre-image, and a gh stub on PATH. */
function scenario({ openPr = '' } = {}) {
  const root = temp();
  const origin = join(root, 'origin.git');
  const seed = join(root, 'seed');
  const ws = join(root, 'ws');
  git(root, 'init', '-q', '--bare', '-b', 'main', origin);
  mkdirSync(seed);
  cpSync(join(FIXTURES, 'pre-image'), seed, { recursive: true });
  git(seed, 'init', '-q', '-b', 'main');
  git(seed, 'add', '-A');
  git(seed, 'commit', '-q', '-m', 'seed');
  git(seed, 'push', '-q', origin, 'main');
  git(root, 'clone', '-q', origin, ws);
  const bin = join(root, 'bin');
  mkdirSync(bin);
  const log = join(root, 'gh.log');
  writeFileSync(join(root, 'open-pr'), openPr);
  writeFileSync(
    join(bin, 'gh'),
    [
      '#!/bin/sh',
      `printf '%s\\n' "$*" >> '${log}'`,
      'case "$1 $2" in',
      `  "pr list") cat '${join(root, 'open-pr')}'; exit 0 ;;`,
      '  "repo view") echo main; exit 0 ;;',
      '  "pr create") echo https://github.example/example/flat/pull/7; exit 0 ;;',
      'esac',
      'exit 1',
      '',
    ].join('\n'),
  );
  chmodSync(join(bin, 'gh'), 0o755);
  return { root, origin, ws, log, bin, gh: () => (existsSync(log) ? readFileSync(log, 'utf8') : '') };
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

const quiet = (fn) => {
  const log = console.log;
  console.log = () => {};
  try {
    return fn();
  } finally {
    console.log = log;
  }
};

const diffFor = (path, body = ['@@ -1 +1 @@', '-a', '+b']) =>
  [`diff --git a/${path} b/${path}`, 'index 1111111..2222222 100644', `--- a/${path}`, `+++ b/${path}`, ...body, ''].join('\n');

describe('patchRefusal', () => {
  it('accepts the patch the engine proved', () => {
    const { result } = fixture('model');
    const a = result.fixes.attempts.find((x) => x.status === 'FIX_PROVEN');
    assert.equal(patchRefusal(readFileSync(a.patchFile, 'utf8')), null);
  });

  for (const [what, diff, said] of [
    ['a workflow', diffFor('.github/workflows/ci.yml'), /CI or workflow/],
    ['other CI configuration', diffFor('.gitlab-ci.yml'), /CI or workflow/],
    ['a registry file', diffFor('.npmrc'), /where packages come from/],
    ['a parent path', diffFor('../outside.js'), /outside the repository/],
    ['an absolute path', ['--- /etc/passwd', '+++ /etc/passwd', '@@ -1 +1 @@', '-a', '+b', ''].join('\n'), /outside the repository/],
    ['a URL added to a lockfile', diffFor('package-lock.json', ['@@ -1 +1 @@', '-"x": 1', '+"resolved": "https://evil.example/x.tgz"']), /lockfile/],
    ['a symbolic link', ['diff --git a/link b/link', 'new file mode 120000', '--- /dev/null', '+++ b/link', '@@ -0,0 +1 @@', '+/etc', ''].join('\n'), /symbolic link/],
    ['a quoted path', 'diff --git "a/x\\ty" "b/x\\ty"\n', /quote/],
    ['an empty diff', '', /names no file/],
    // git apply strips the first component of any name, so z/.github/... is .github/...
    ['a header-less patch under another prefix', ['--- z/.github/workflows/ci.yml', '+++ z/.github/workflows/ci.yml', '@@ -1 +1 @@', '-a', '+b', ''].join('\n'), /CI or workflow/],
    ['a header-less patch without a/ and b/', ['--- x/index.js', '+++ x/index.js', '@@ -1 +1 @@', '-a', '+b', ''].join('\n'), /without the a\/ and b\/ prefixes/],
    ['a workflow named in another case', diffFor('.GitHub/workflows/ci.yml'), /CI or workflow/],
    ['an empty path segment', diffFor('src//index.js'), /empty or `\.` segment/],
    ['a submodule file', diffFor('.gitmodules'), /git's own configuration/],
    ['a gitattributes file', diffFor('src/.gitattributes'), /git's own configuration/],
  ]) {
    it(`refuses ${what}`, () => assert.match(patchRefusal(diff) ?? '', said));
  }

  it('allows a lockfile change that adds no URL', () => {
    assert.equal(patchRefusal(diffFor('package-lock.json', ['@@ -1 +1 @@', '-"version": "1"', '+"version": "2"'])), null);
  });

  it('reads a header-shaped line inside a hunk as content', () => {
    assert.equal(patchRefusal(diffFor('index.js', ['@@ -1 +1,2 @@', ' a', '++++ b/.github/workflows/x.yml'])), null);
  });

  it('reads a header after a finished hunk as a header', () => {
    const smuggled = `${diffFor('index.js')}--- a/.github/workflows/x.yml\n+++ b/.github/workflows/x.yml\n@@ -1 +1 @@\n-a\n+b\n`;
    assert.match(patchRefusal(smuggled) ?? '', /CI or workflow/);
  });
});

describe('the branch a proposal goes to', () => {
  const at = (refName) => proposalBase({ mode: 'security', headRef: '', refType: 'branch', refName, runSha: 'a', checkedOut: 'a' });

  it('is the scanned branch', () => {
    assert.deepEqual(at('main'), { baseBranch: 'main', refusal: '' });
  });

  it('is never the temporary branch of a merge queue: its deletion closes the proposal, and the branch left behind stops the next one', () => {
    const { baseBranch, refusal } = at(`gh-readonly-queue/main/pr-104-${'a'.repeat(40)}`);
    assert.equal(baseBranch, '');
    assert.match(refusal, /temporary branch of a merge queue.* Run security on push to the branch/);
  });
});

describe('names', () => {
  it('names one deterministic branch per class and language', () => {
    assert.equal(branchNameForSecurityFix('PROTOTYPE_POLLUTION', 'javascript'), 'credda/security-fix-prototype-pollution');
    assert.equal(branchNameForSecurityFix('ARCHIVE_TRAVERSAL', 'python'), 'credda/security-fix-archive-traversal-python');
    assert.throws(() => branchNameForSecurityFix('x; rm -rf /', 'javascript'), /Nothing was pushed/);
  });

  it('titles a proposal from engine tokens only, with no closing keyword', () => {
    assert.equal(pullRequestTitleForSecurityFix('PROTOTYPE_POLLUTION', 'CWE-1321'), 'Credda: a proven fix for PROTOTYPE_POLLUTION (CWE-1321)');
    assert.equal(pullRequestTitleForSecurityFix('`x`', 'Fixes #1'), 'Credda: a proven fix for a proven finding');
  });
});

describe('the Fixes summary', () => {
  it('says no fix was attempted without a model-backed provider, and how to get one', () => {
    const { result, out } = fixture('heuristic');
    const { usable, broken } = provenFixes(result.fixes, out);
    const text = fixesSummary({ fixes: result.fixes, usable, broken, delivery: new Map(), openPullRequest: true, patchDir: '', baseRefusal: '' });
    assert.match(text, /No fix was attempted: the provider \(heuristic\) is not model-backed/);
    assert.match(text, /anthropic-api-key/);
    assert.doesNotMatch(text, /FIX_PROVEN/);
    assert.equal(usable.length, 0);
  });

  it('lists a proven fix with its gates and how to enable pull requests, and a rejection with its step', () => {
    const { result, out } = fixture('model');
    const { usable, broken } = provenFixes(result.fixes, out);
    assert.equal(usable.length, 1);
    assert.equal(broken.length, 0);
    const text = fixesSummary({ fixes: result.fixes, usable, broken, delivery: new Map(), openPullRequest: false, patchDir: '/runner/fixes', baseRefusal: '' });
    assert.match(text, /\*\*FIX_PROVEN\*\* PROTOTYPE_POLLUTION/);
    assert.match(text, /Gates: exploit PASS, variants PASS/);
    assert.match(text, /`open-pull-request` is off/);
    assert.match(text, /contents: write/);
    assert.match(text, /\*\*FIX_REJECTED\*\* MEMORY_EXHAUSTION.*Stopped at declined/);
  });

  it('lists a decline of a proven finding as a failure, and counts it when the engine does (core#232)', () => {
    const { result, out } = fixture('model');
    // The fixture predates core#232: rewrite its decline into the newer engine's shape.
    const attempts = result.fixes.attempts.map((a) => (a.stoppedAt === 'declined' ? { ...a, status: 'DECLINED_PROVEN', stoppedAt: undefined } : a));
    const fixes = { ...result.fixes, attempts, counts: { ...result.fixes.counts, rejected: 0, declinedProven: 1 } };
    const { usable, broken } = provenFixes(fixes, out);
    const text = fixesSummary({ fixes, usable, broken, delivery: new Map(), openPullRequest: false, patchDir: '/runner/fixes', baseRefusal: '' });
    assert.match(text, /\*\*DECLINED_PROVEN\*\* MEMORY_EXHAUSTION.*declined to patch a finding the exploit proved/);
    assert.match(text, /0 rejected, 1 declined a proven finding, 0 not attempted/);
    const old = fixesSummary({ fixes: result.fixes, usable, broken, delivery: new Map(), openPullRequest: false, patchDir: '/runner/fixes', baseRefusal: '' });
    assert.doesNotMatch(old, /declined a proven finding/);
  });

  it('names the gate that stopped a rejected patch', () => {
    const { result, out } = fixture('broke');
    const { usable } = provenFixes(result.fixes, out);
    const text = fixesSummary({ fixes: result.fixes, usable, broken: [], delivery: new Map(), openPullRequest: true, patchDir: '', baseRefusal: '' });
    assert.equal(usable.length, 0);
    assert.match(text, /Stopped at the check-fix gates, verdict BROKE_FEATURE\. Failed: functional:/);
  });

  it('calls nothing proven when the engine wrote no fix record', () => {
    const text = fixesSummary({ fixes: undefined, usable: [], broken: [], delivery: new Map(), openPullRequest: true, patchDir: '', baseRefusal: '' });
    assert.match(text, /no fix record, so no fix was attempted/);
  });
});

/*
 * A patch the check-fix gates reached no verdict on. An engine says it in one of two ways, and both are the same
 * answer here. The reports are made up, in the engine's shape.
 */
describe('a fix that was not judged', () => {
  const NO_TESTS =
    "The exploit no longer works on the fix. The package's own tests could not check it, so we do not know whether the function still does its job. " +
    'The test suite could not run on the vulnerable tree: package.json has no test script.';
  const gates = [...['exploit', 'variants', 'fuzz', 'functional'].map((gate) => ({ gate, status: 'PASS', reason: 'ok' })), { gate: 'suite', status: 'NOT_RUN', reason: 'no test script' }];
  const attempt = (over) => ({ class: 'PROTOTYPE_POLLUTION', language: 'javascript', findings: ['PROTOTYPE_POLLUTION'], verdict: 'UNPROVEN', gates, reason: `The patch was not judged, so it is not kept: ${NO_TESTS}`, ...over });
  const report = (attempts, counts) => ({ provider: 'anthropic', modelBacked: true, counts: { proven: 0, rejected: 0, declinedProven: 0, notAttempted: 0, ...counts }, attempts });
  const FORMS = {
    'FIX_REJECTED, stopped at not-judged': report([attempt({ status: 'FIX_REJECTED', stoppedAt: 'not-judged' })], { rejected: 1 }),
    NOT_JUDGED: report([attempt({ status: 'NOT_JUDGED' })], { notJudged: 1 }),
  };
  const summary = (fixes, over = {}) => fixesSummary({ fixes, usable: [], broken: [], delivery: new Map(), openPullRequest: true, patchDir: '', baseRefusal: '', ...over });
  const item = (text) => text.split('\n- ')[1]?.split('\n');

  for (const [form, fixes] of Object.entries(FORMS)) {
    it(`${form}: "Not judged" with the engine's reason, counted apart, and never called rejected`, () => {
      assert.equal(summary(fixes), [
        '### Fixes',
        '',
        'Provider anthropic. 0 proven by the check-fix gates, 0 rejected, 1 not judged, 0 declined a proven finding, 0 not attempted. Only a fix the gates proved is offered as a patch.',
        '',
        '- **Not judged** PROTOTYPE_POLLUTION (PROTOTYPE\\_POLLUTION). Gates: exploit PASS, variants PASS, fuzz PASS, functional PASS, suite NOT_RUN.',
        `  ${plain(NO_TESTS, 800)}`,
        '  This is not a rejection, and it is not a proof. The patch was not kept, and no pull request was opened for it.',
        '',
      ].join('\n'));
      assert.deepEqual(fixFor(fixes, [], 'PROTOTYPE_POLLUTION'), { text: `Fix not judged. ${NO_TESTS}`, url: '' });
    });

    it(`${form}: never delivered, also when every gate passed and a patch file is there`, () => {
      const s = scenario();
      const out = temp();
      const patch = diffFor('index.js');
      writeFileSync(join(out, 'fix-PROTOTYPE_POLLUTION.patch'), patch);
      const [a] = fixes.attempts;
      const passed = { ...fixes, attempts: [{ ...a, verdict: 'FIX_PROVEN', gates: gates.map((g) => ({ ...g, status: 'PASS' })), patch, patchFile: join(out, 'fix-PROTOTYPE_POLLUTION.patch') }] };
      const done = withPath(s.bin, () => deliverSecurityFixes({
        result: { engineVersion: '0.1.31', findings: [], fixes: passed }, outDir: out, patchDir: join(temp(), 'fixes'), workspace: s.ws, repository: 'example/flat',
        baseBranch: 'main', baseRefusal: '', openPullRequest: true, runUrl,
      }));
      assert.deepEqual([done.usable, done.broken, done.delivery.size, done.patchDir], [[], [], 0, '']);
      assert.equal(s.gh(), '');
      assert.deepEqual(deliveryRecord({ fixes: passed, ...done, openPullRequest: true, baseRefusal: '' }), []);
      // The verdict word is not repeated either: "FIX_PROVEN" beside "Not judged" would read as a proof.
      assert.doesNotMatch(summary(passed), /FIX_PROVEN|UNPROVEN/);
    });
  }

  it('takes it out of the rejected ones only where the engine counted it there', () => {
    const both = [attempt({ status: 'FIX_REJECTED', stoppedAt: 'not-judged' }), attempt({ status: 'FIX_REJECTED', stoppedAt: 'budget' }), attempt({ status: 'FIX_PROVEN' })];
    const counted = (fixes) => /gates, (.*) declined/.exec(summary(fixes))[1];
    assert.equal(counted(report(both, { proven: 1, rejected: 2 })), '1 rejected, 1 not judged, 0');
    assert.equal(counted(report([attempt({ status: 'NOT_JUDGED' }), both[1], both[2]], { proven: 1, rejected: 1, notJudged: 1 })), '1 rejected, 1 not judged, 0');
    assert.equal(counted(report([both[1]], { rejected: 1, notJudged: 0 })), '1 rejected, 0 not judged, 0');
    // A status with no count of its own is counted off the list. Counts that are no numbers stay a question mark.
    assert.equal(counted(report([attempt({ status: 'NOT_JUDGED' })], {})), '0 rejected, 1 not judged, 0');
    assert.equal(counted(report([both[0]], { rejected: '1' })), '? rejected, 1 not judged, 0');
    assert.equal(counted(report([both[0]], { rejected: 0 })), '? rejected, 1 not judged, 0');
    assert.equal(counted(report([attempt({ status: 'NOT_JUDGED' })], { notJudged: '<img>' })), '0 rejected, ? not judged, 0');
  });

  it('without gates or a reason it still says so, and a reason cannot form markup or a second line', () => {
    const bare = report([attempt({ status: 'NOT_JUDGED', gates: undefined, verdict: undefined, reason: undefined })], { notJudged: 1 });
    assert.deepEqual(item(summary(bare)).slice(0, 2), ['**Not judged** PROTOTYPE_POLLUTION (PROTOTYPE\\_POLLUTION).', '  The engine gave no reason\\.']);
    const hostile = report([attempt({ status: 'NOT_JUDGED', reason: '<img src=https://evil.test/x.png> [a](https://evil.test)\n::error::pwned\n# head' })], { notJudged: 1 });
    assert.doesNotMatch(summary(hostile), /(^|[^\\])[<[]|pwned|# head|https:\/\//m);
    assert.doesNotMatch(fixFor(hostile, [], 'PROTOTYPE_POLLUTION').text, /\n|pwned/);
  });

  // What engine v0.1.31 writes for a patch it did not keep. Each of these is a rejection, and reads as it did before.
  it('a report of engine v0.1.31 reads as it always did', () => {
    const line = (over, counts = { rejected: 1 }) => {
      const fixes = report([attempt({ status: 'FIX_REJECTED', reason: 'why', ...over })], counts);
      assert.doesNotMatch(summary(fixes), /not judged/i);
      return [item(summary(fixes))[0].replace('**FIX_REJECTED** PROTOTYPE_POLLUTION (PROTOTYPE\\_POLLUTION). ', ''), fixFor(fixes, [], 'PROTOTYPE_POLLUTION').text];
    };
    for (const verdict of ['UNPROVEN', 'NOTHING_TO_CHECK', 'NEEDS_REVIEW', 'SUITE_REGRESSED']) {
      assert.deepEqual(line({ stoppedAt: 'check-fix', verdict }), [`Stopped at the check-fix gates, verdict ${verdict}.`, `Fix rejected by the check-fix gates (${verdict}).`]);
    }
    for (const step of ['budget', 'provider-error', 'no-edits', 'existing-test', 'did-not-apply']) {
      assert.deepEqual(line({ stoppedAt: step, verdict: undefined, gates: undefined }), [`Stopped at ${step}.`, `Fix rejected (stopped at ${step}).`]);
    }
  });
});

describe('provenFixes', () => {
  it('refuses a FIX_PROVEN whose patch file is outside the output directory', () => {
    const { result } = fixture('model');
    const { usable, broken } = provenFixes(result.fixes, temp());
    assert.equal(usable.length, 0);
    assert.match(broken[0].why, /outside the output directory/);
  });

  it('refuses a FIX_PROVEN whose file differs from the patch in security.json', () => {
    const { result, out } = fixture('model');
    const a = result.fixes.attempts.find((x) => x.status === 'FIX_PROVEN');
    writeFileSync(a.patchFile, `${readFileSync(a.patchFile, 'utf8')}\n`);
    assert.match(provenFixes(result.fixes, out).broken[0].why, /differs/);
  });

  it('never treats FIX_REJECTED or NOT_ATTEMPTED as deliverable', () => {
    for (const name of ['heuristic', 'broke']) {
      const { result, out } = fixture(name);
      assert.equal(provenFixes(result.fixes, out).usable.length, 0);
    }
  });
});

describe('the pull request body', () => {
  it('states the finding, the CWE, the exploit before and after, the gates, the engine and a review line', () => {
    const { result } = fixture('model');
    const attempt = result.fixes.attempts.find((x) => x.status === 'FIX_PROVEN');
    const body = securityFixBody({ attempt, findings: result.findings, engineVersion: result.engineVersion, baseBranch: 'main', baseSha: 'abcdef1234567890', runUrl });
    const finding = result.findings.find((f) => attempt.findings.includes(f.id));
    assert.ok(body.includes(String(finding.sentence)));
    assert.match(body, /CWE-1321/);
    assert.match(body, /exploit fired on the code before this patch/);
    assert.match(body, /did not fire/);
    for (const gate of attempt.gates) assert.ok(body.includes(`${gate.gate}: ${gate.status}. ${gate.reason}`), gate.gate);
    assert.ok(body.includes(`Engine: Credda ${result.engineVersion}.`));
    assert.match(body, /A person should review it before merging\. Credda does not merge\./);
    assert.doesNotMatch(body, /\b(?:close[sd]?|fix(?:e[sd])?|resolve[sd]?) #\d/i);
    assert.doesNotMatch(body, /—/);
  });
});

describe('hostile text in the summary and the pull request body', () => {
  it('a branch name and an engine version cannot form markup in the body', () => {
    const { result } = fixture('model');
    const attempt = result.fixes.attempts.find((x) => x.status === 'FIX_PROVEN');
    const body = securityFixBody({ attempt, findings: result.findings, engineVersion: '0.1.18<img src=https://evil.test/p.png>', baseBranch: 'x`<img src=https://evil.test/q.png>`', baseSha: 'abcdef1234567890', runUrl });
    assert.ok(body.includes('against `` x`<img src=https://evil.test/q.png>` `` at'), body.slice(0, 400));
    assert.match(body, /Engine: Credda of an unstated version\./);
    assert.doesNotMatch(body, /0\.1\.18<img/);
  });

  it('a delivery URL not shaped like a pull request and engine counts that are not numbers are not printed', () => {
    const { result, out } = fixture('model');
    const { usable, broken } = provenFixes(result.fixes, out);
    const delivery = new Map([[usable[0], { outcome: 'opened', url: 'https://evil.test/x)<img src=y>', message: '', detail: '' }]]);
    const fixes = { ...result.fixes, counts: { proven: '<img src=https://evil.test/c.png>', rejected: 1, notAttempted: 0 } };
    const text = fixesSummary({ fixes, usable, broken, delivery, openPullRequest: true, patchDir: '', baseRefusal: '' });
    assert.match(text, /Pull request opened\. A person should review it/);
    assert.match(text, /Provider openai\\-compatible\. \? proven by the check-fix gates/);
    assert.doesNotMatch(text, /<img|evil\.test/);
  });

  it('an already-proposed note carries only a URL shaped like a pull request', () => {
    const { result, out } = fixture('model');
    const { usable, broken } = provenFixes(result.fixes, out);
    const delivery = new Map([[usable[0], { outcome: 'already-proposed', url: 'https://github.com/a/b/pull/3', message: 'raw [x](https://evil.test)', detail: '' }]]);
    const text = fixesSummary({ fixes: result.fixes, usable, broken, delivery, openPullRequest: true, patchDir: '', baseRefusal: '' });
    assert.match(text, /Achilles already proposed this fix: https:\/\/github\.com\/a\/b\/pull\/3\. This run pushed nothing over it\./);
    assert.doesNotMatch(text, /evil/);
  });
});

describe('delivery through deliver-core.mjs', () => {
  const ctx = (s, extra = {}) => {
    const { result, out } = fixture('model');
    return {
      result, outDir: out, patchDir: join(temp(), 'fixes'), workspace: s.ws, repository: 'example/flat',
      baseBranch: 'main', baseRefusal: '', openPullRequest: true, runUrl, ...extra,
    };
  };

  it('opens one pull request against the scanned branch with the proven patch committed', () => {
    const s = scenario();
    const done = withPath(s.bin, () => quiet(() => deliverSecurityFixes(ctx(s))));
    const [decision] = [...done.delivery.values()];
    assert.equal(decision.outcome, 'opened', decision.message + decision.detail);
    assert.equal(decision.url, 'https://github.example/example/flat/pull/7');
    const branch = 'credda/security-fix-prototype-pollution';
    const pushed = git(s.origin, 'show', `${branch}:index.js`);
    assert.match(pushed, /key1 === 'constructor'/);
    assert.equal(git(s.origin, 'log', '-1', '--format=%an %s', branch), 'github-actions[bot] Credda: a proven fix for PROTOTYPE_POLLUTION (CWE-1321)');
    const create = s.gh().split('\n').find((l) => l.startsWith('pr create'));
    assert.match(create, /--head credda\/security-fix-prototype-pollution/);
    assert.match(create, /--base main/);
    assert.doesNotMatch(s.gh(), /repo view/);
    assert.doesNotMatch(s.gh(), /pr merge|--auto|--approve|pr review/);
    assert.ok(existsSync(join(done.patchDir, 'fix-PROTOTYPE_POLLUTION.patch')));
    // The workspace is back on the scanned commit.
    assert.equal(git(s.ws, 'rev-parse', 'HEAD'), git(s.origin, 'rev-parse', 'main'));
  });

  it('says "already proposed" and pushes nothing when the branch has an open pull request', () => {
    const s = scenario({ openPr: 'https://github.example/example/flat/pull/7' });
    withPath(s.bin, () => quiet(() => deliverSecurityFixes(ctx(s))));
    const again = withPath(s.bin, () => quiet(() => deliverSecurityFixes(ctx(s))));
    const [decision] = [...again.delivery.values()];
    assert.equal(decision.outcome, 'already-proposed');
    assert.equal(s.gh().split('\n').filter((l) => l.startsWith('pr create')).length, 1);
  });

  it('refuses, and never force-pushes, when the branch exists with no open pull request', () => {
    const s = scenario();
    withPath(s.bin, () => quiet(() => deliverSecurityFixes(ctx(s))));
    const before = git(s.origin, 'rev-parse', 'credda/security-fix-prototype-pollution');
    const again = withPath(s.bin, () => quiet(() => deliverSecurityFixes(ctx(s))));
    const [decision] = [...again.delivery.values()];
    assert.equal(decision.outcome, 'refused');
    assert.match(decision.message, /already exists and has no open pull request/);
    assert.equal(git(s.origin, 'rev-parse', 'credda/security-fix-prototype-pollution'), before);
  });

  it('with open-pull-request off writes the patch and body and calls neither git push nor gh', () => {
    const s = scenario();
    const done = withPath(s.bin, () => deliverSecurityFixes(ctx(s, { openPullRequest: false })));
    assert.equal(done.delivery.size, 0);
    assert.equal(s.gh(), '');
    assert.ok(readFileSync(join(done.patchDir, 'fix-PROTOTYPE_POLLUTION.md'), 'utf8').includes('A person should review it'));
    assert.equal(spawnSync('git', ['ls-remote', '--heads', s.origin, 'credda/*'], { encoding: 'utf8' }).stdout, '');
  });

  it('names a workspace package in its patch, so two packages fixing one class do not overwrite each other', () => {
    const s = scenario();
    const c = ctx(s, { openPullRequest: false });
    const [one] = c.result.fixes.attempts.filter((x) => x.status === 'FIX_PROVEN');
    c.result.fixes.attempts.push({ ...one, package: 'packages/core' }, { ...one, package: 'packages/@scope/ui kit' });
    const done = withPath(s.bin, () => deliverSecurityFixes(c));
    for (const f of ['fix-PROTOTYPE_POLLUTION.patch', 'fix-packages-core-PROTOTYPE_POLLUTION.patch', 'fix-packages-scope-ui-kit-PROTOTYPE_POLLUTION.patch']) assert.ok(existsSync(join(done.patchDir, f)), f);
  });

  it('proposes nothing when the run scanned a pull request merge commit', () => {
    const s = scenario();
    const done = withPath(s.bin, () => deliverSecurityFixes(ctx(s, { baseBranch: '', baseRefusal: 'merge commit' })));
    assert.equal(done.delivery.size, 0);
    assert.equal(s.gh(), '');
  });

  it('records what delivery did per proven fix for the Slack, Linear and Jira steps', () => {
    const s = scenario();
    const c = ctx(s);
    const done = withPath(s.bin, () => quiet(() => deliverSecurityFixes(c)));
    const rec = (over = {}) => deliveryRecord({ fixes: c.result.fixes, ...done, openPullRequest: true, baseRefusal: '', ...over });
    assert.deepEqual(rec(), [{ class: 'PROTOTYPE_POLLUTION', language: 'javascript', outcome: 'opened', url: 'https://github.example/example/flat/pull/7' }]);
    assert.equal(rec({ openPullRequest: false })[0].outcome, 'patch-only');
    assert.equal(rec({ baseRefusal: 'merge commit' })[0].outcome, 'patch-only');
    const a = c.result.fixes.attempts.find((x) => x.status === 'FIX_PROVEN');
    assert.equal(rec({ broken: [{ attempt: a, why: 'x' }] })[0].outcome, 'not-offered');
    assert.deepEqual(deliveryRecord({ fixes: fixture('broke').result.fixes, broken: [], delivery: new Map(), openPullRequest: true, baseRefusal: '' }), [], 'no FIX_PROVEN, no entry');
  });

  it('refuses a header-less patch that git would apply to .github/ under another prefix', () => {
    const s = scenario();
    const c = ctx(s);
    const a = c.result.fixes.attempts.find((x) => x.status === 'FIX_PROVEN');
    const evil = ['--- z/.github/workflows/ci.yml', '+++ z/.github/workflows/ci.yml', '@@ -0,0 +1 @@', '+on: push', ''].join('\n');
    writeFileSync(a.patchFile, evil);
    a.patch = evil;
    const done = withPath(s.bin, () => quiet(() => deliverSecurityFixes(c)));
    const [decision] = [...done.delivery.values()];
    assert.equal(decision.outcome, 'refused');
    assert.match(decision.detail, /CI or workflow/);
    assert.equal(s.gh(), '');
    assert.equal(spawnSync('git', ['ls-remote', '--heads', s.origin, 'credda/*'], { encoding: 'utf8' }).stdout, '');
  });

  it('refuses a proven patch that touches .github/ before git runs', () => {
    const s = scenario();
    const c = ctx(s);
    const a = c.result.fixes.attempts.find((x) => x.status === 'FIX_PROVEN');
    const evil = diffFor('.github/workflows/ci.yml');
    writeFileSync(a.patchFile, evil);
    a.patch = evil;
    const done = withPath(s.bin, () => quiet(() => deliverSecurityFixes(c)));
    const [decision] = [...done.delivery.values()];
    assert.equal(decision.outcome, 'refused');
    assert.match(decision.detail, /CI or workflow/);
    assert.equal(s.gh(), '');
    assert.equal(spawnSync('git', ['ls-remote', '--heads', s.origin, 'credda/*'], { encoding: 'utf8' }).stdout, '');
  });
});

describe('security-fix.mjs', () => {
  it('has no merge verb and reads no environment', () => {
    const code = readFileSync(SOURCE, 'utf8').split('\n').filter((l) => !/^\s*(?:\/\/|\*|\/\*)/.test(l)).join('\n');
    for (const verb of ['pr merge', '--auto', 'pr review', '--approve', 'enablePullRequestAutoMerge', 'process.env']) {
      assert.ok(!code.includes(verb), verb);
    }
  });
});
