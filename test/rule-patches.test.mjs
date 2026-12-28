/*
 * Two things a newer engine writes that engine v0.1.31 does not:
 *
 *  - a patch written by a fixed rule, with `writtenBy` on the attempt. It can be
 *    there with `modelBacked: false`, because no model is asked for it;
 *  - the probe verdict TAMPERED: the package interfered with the check of a claim.
 *
 * And that a report of an engine without them reads as it did. The reports are
 * made up, in the engine's shape. No dependency; `node --test` runs it, and
 * test/integrations.test.mjs imports it, which is how CI does.
 */

import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, it } from 'node:test';

import { claimsSection, interferedAlertNote, limitedReach, nextSteps, nothingProvenText, onlyInterfered, reachRecord, reachSection, securityClaims, summaryLead, updatesCodeScanning } from '../findings.mjs';
import { fixesSummary, provenFixes, ruleOf, securityFixBody, securityFixCommitBody } from '../security-fix.mjs';

const out = mkdtempSync(join(tmpdir(), 'rule-patches-'));
after(() => rmSync(out, { recursive: true, force: true }));
const patch = 'diff --git a/index.js b/index.js\n--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-a\n+b\n';
const patchFile = join(out, 'fix-PROTOTYPE_POLLUTION.patch');
writeFileSync(patchFile, patch);

const finding = { id: 'PROTOTYPE_POLLUTION', class: 'PROTOTYPE_POLLUTION', cwe: 'CWE-1321', language: 'javascript', site: { kind: 'package', file: 'package.json' }, sentence: 'x' };
const proven = (over = {}) => ({
  class: 'PROTOTYPE_POLLUTION', language: 'javascript', findings: ['PROTOTYPE_POLLUTION'], status: 'FIX_PROVEN', verdict: 'FIX_PROVEN', reason: 'ok',
  gates: [{ gate: 'exploit', status: 'PASS', reason: 'ok' }], filesChanged: ['index.js'], patch, patchFile, ...over,
});
const report = (attempts, modelBacked, counts = {}) => ({
  provider: modelBacked ? 'anthropic' : 'heuristic', modelBacked, counts: { proven: 0, rejected: 0, declinedProven: 0, notAttempted: 0, ...counts }, attempts,
});
const summary = (fixes) => fixesSummary({ fixes, ...provenFixes(fixes, out), delivery: new Map(), openPullRequest: false, patchDir: '/runner/fixes', baseRefusal: '' });
const body = (attempt) => securityFixBody({ attempt, findings: [finding], engineVersion: '0.1.31', baseBranch: 'main', baseSha: 'a'.repeat(40), runUrl: () => 'https://github.com/example/flat/actions/runs/1' });

describe('a patch written by a fixed rule', () => {
  for (const modelBacked of [false, true]) {
    it(`${modelBacked ? 'with' : 'without'} a model set up: it is listed, and the summary, the pull request and the commit say a rule wrote it`, () => {
      const fixes = report([proven({ writtenBy: 'guard-keys' })], modelBacked, { proven: 1 });
      const text = summary(fixes);
      assert.doesNotMatch(text, /No fix was attempted/);
      assert.match(text, /1 proven by the check-fix gates/);
      assert.match(text, /\*\*FIX_PROVEN\*\* PROTOTYPE_POLLUTION .*The patch was written by a fixed rule of the engine \(guard-keys\), and no model was asked for it\./);
      assert.equal(/No model was asked: none is set up\./.test(text), !modelBacked);
      for (const t of [text, body(fixes.attempts[0]), securityFixCommitBody(fixes.attempts[0])]) {
        assert.match(t, /fixed rule of the engine \(guard-keys\)/);
        assert.doesNotMatch(t, /by your own model/i);
      }
    });
  }

  it('only attempts that never ran are "no fix was attempted"', () => {
    const none = report([proven({ status: 'NOT_ATTEMPTED', writtenBy: 'guard-keys', patch: undefined, patchFile: undefined })], false, { notAttempted: 1 });
    assert.match(summary(none), /No fix was attempted: the provider \(heuristic\) is not model-backed/);
    assert.match(summary(none), /A fixed rule of the engine was tried and wrote no patch:\n\n- PROTOTYPE_POLLUTION \(guard-keys\): ok\n/);
    const old = report([proven({ status: 'NOT_ATTEMPTED', patch: undefined, patchFile: undefined })], false, { notAttempted: 1 });
    assert.doesNotMatch(summary(old), /fixed rule/);
    const unjudged = report([proven({ status: 'NOT_JUDGED', stoppedAt: 'not-judged', verdict: 'UNPROVEN', writtenBy: 'guard-keys' })], false, { notJudged: 1 });
    assert.match(summary(unjudged), /0 rejected, 1 not judged/);
    assert.doesNotMatch(summary(unjudged), /No fix was attempted/);
  });

  it('in a workspace too, the summary gives the rule\'s reason and the way to have a model asked', () => {
    const attempt = proven({ package: 'packages/a', status: 'NOT_ATTEMPTED', reason: 'No patch was written by rule: the key is computed.', writtenBy: 'guard-keys', patch: undefined, patchFile: undefined });
    const inWorkspace = (a, modelBacked = false) => {
      const fixes = report([a], modelBacked, { notAttempted: 1 });
      return fixesSummary({ fixes, ...provenFixes(fixes, out), delivery: new Map(), openPullRequest: false, patchDir: '/runner/fixes', baseRefusal: '', workspace: true });
    };
    const ruled = inWorkspace(attempt);
    assert.match(ruled, /pass your own model key/);
    assert.match(ruled, /tried and wrote no patch:\n\n- PROTOTYPE_POLLUTION \(guard-keys\): No patch was written by rule/);
    assert.doesNotMatch(ruled, /scan that package on its own/);
    // No rule and no model, as engine v0.1.31 writes it: what is missing is a model key, not another scan.
    const old = inWorkspace({ ...attempt, writtenBy: undefined });
    assert.match(old, /pass your own model key/);
    assert.doesNotMatch(old, /scan that package on its own|fixed rule/);
    // The root's own code, with a model: the engine's reason is listed.
    assert.match(inWorkspace({ ...attempt, package: '.', writtenBy: undefined, reason: 'the finding is in the root' }, true), /\*\*NOT_ATTEMPTED\*\* PROTOTYPE_POLLUTION[^]*the finding is in the root/);
  });

  it('a rule name that is no engine token is not printed, and is still not credited to a model', () => {
    const odd = proven({ writtenBy: '<b>x</b>\n::error::' });
    assert.equal(ruleOf(odd), 'unnamed');
    assert.doesNotMatch(body(odd), /<b>|::error::|your own model/);
  });

  it('a patch of an engine without rules is a model\'s, word for word as before', () => {
    assert.equal(ruleOf(proven()), null);
    assert.ok(body(proven()).includes('The patch was written by your own model and checked by the gates above. A person should review it before merging. Credda does not merge.'));
    assert.equal(securityFixCommitBody(proven()), 'Written by your own model through Credda and judged FIX_PROVEN by the check-fix gates. The pull request lists each gate as the engine reported it. Credda proposes; a human decides.');
    assert.doesNotMatch(summary(report([proven()], true, { proven: 1 })), /fixed rule|No model was asked/);
  });
});

describe('a check the package interfered with', () => {
  const probe = (cls, verdict) => ({ id: cls, class: cls, verdict, language: 'javascript', site: { kind: 'package', file: 'package.json' }, said: '' });
  const run = (...probes) => ({ installed: true, findings: [], probes, fuzz: { functions: 1, calls: 5, hits: 0, proven: 0, dropped: [] } });
  const mixed = run(probe('PATH_TRAVERSAL', 'TAMPERED'), probe('ARCHIVE_TRAVERSAL', 'CLEAN'));

  it('is a claim with no answer: counted, named and placed, and nothing says the run is clean', () => {
    assert.deepEqual(securityClaims(mixed), { total: 1, claimed: [], refused: [], tampered: [['PATH_TRAVERSAL', 1]] });
    const text = [summaryLead(mixed), nothingProvenText(securityClaims(mixed).total), ...nextSteps(mixed), ...claimsSection(mixed), ...reachSection(mixed)].join('\n');
    assert.match(text, /1 claim needs a person to look/);
    assert.match(text, /- PATH_TRAVERSAL, interfered with: 1/);
    assert.match(text, /- PATH_TRAVERSAL in the package .*where the package interfered with the check/);
    assert.match(text, /0 proven, 1 interfered with, 1 clean/);
    assert.doesNotMatch(text, /No exploit succeeded|nothing to fix|does not know/);
    assert.equal(reachRecord(mixed).probes.tampered, 1);
  });

  it('reached the code; alone, it does not replace the results in code scanning', () => {
    const alone = run(probe('PATH_TRAVERSAL', 'TAMPERED'), probe('ARCHIVE_TRAVERSAL', 'ABSTAINED'));
    assert.deepEqual(limitedReach(alone).reasons, []);
    assert.deepEqual([onlyInterfered(alone), updatesCodeScanning(alone)], [true, false]);
    assert.deepEqual([onlyInterfered(mixed), updatesCodeScanning(mixed)], [false, true]);
  });

  it('alone in a workspace report, it does not replace the results either', () => {
    const ws = (...probes) => ({ ...run(...probes), packages: [{ path: 'a', exercised: true }], workspaceScan: { total: 1, considered: 1, scanned: 1, exercised: 1, cap: 10, notTested: [], overCap: [] } });
    const alone = ws(probe('PATH_TRAVERSAL', 'TAMPERED'), probe('ARCHIVE_TRAVERSAL', 'ABSTAINED'));
    assert.deepEqual([onlyInterfered(alone), updatesCodeScanning(alone)], [true, false]);
    const answered = ws(probe('PATH_TRAVERSAL', 'TAMPERED'), probe('ARCHIVE_TRAVERSAL', 'CLEAN'));
    assert.deepEqual([onlyInterfered(answered), updatesCodeScanning(answered)], [false, true]);
  });

  it('alone at a line of the source, it does not replace the results either', () => {
    const regex = { ...probe('REGEX_BLOWUP', 'TAMPERED'), site: { kind: 'source', file: 'a.js', line: 3 } };
    const ws = (...probes) => ({ ...run(...probes), packages: [{ path: 'a', exercised: true }], workspaceScan: { total: 1, considered: 1, scanned: 1, exercised: 1, cap: 10, notTested: [], overCap: [] } });
    for (const alone of [run(regex), ws(regex, probe('PATH_TRAVERSAL', 'ABSTAINED'))]) assert.deepEqual([onlyInterfered(alone), updatesCodeScanning(alone)], [true, false]);
    const answered = ws(regex, probe('PATH_TRAVERSAL', 'CLEAN'));
    assert.deepEqual([onlyInterfered(answered), updatesCodeScanning(answered)], [false, true]);
  });

  it('beside a check that got an answer, the run uploads, and there is a note that a closed alert is no fix', () => {
    assert.match(interferedAlertNote(mixed), /interfered with a check of PATH_TRAVERSAL, .*that is not evidence of a fix\.$/);
    assert.equal(interferedAlertNote(run(probe('PATH_TRAVERSAL', 'REFUSED'))), '');
    assert.doesNotMatch(interferedAlertNote(run(probe('<b>x</b>', 'TAMPERED'))), /<b>/);
  });

  it('a report without one has no key for it', () => {
    const old = run(probe('PATH_TRAVERSAL', 'REFUSED'), probe('ARCHIVE_TRAVERSAL', 'CLEAN'));
    assert.deepEqual(securityClaims(old), { total: 0, claimed: [], refused: [['PATH_TRAVERSAL', 1]] });
    assert.equal('tampered' in reachRecord(old).probes, false);
    assert.doesNotMatch(reachSection(old).join('\n'), /interfered/);
  });
});
