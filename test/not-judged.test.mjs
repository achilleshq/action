/*
 * A fix the check-fix gates gave no answer on. Newer engines store it as
 * NOT_JUDGED and count it under `counts.notJudged`, apart from `counts.rejected`,
 * which then holds only fixes the gates judged bad. Older engines have no
 * `notJudged` field and keep such a fix as FIX_REJECTED.
 *
 * The security.json records below are written by hand in the engine's shape.
 * Run with `node --test test/not-judged.test.mjs`. Nothing is installed.
 */

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { fixFor } from '../findings.mjs';
import { fixesSummary, provenFixes } from '../security-fix.mjs';

const notJudged = {
  status: 'NOT_JUDGED',
  class: 'PROTOTYPE_POLLUTION',
  language: 'javascript',
  findings: ['PROTOTYPE_POLLUTION@fuzz:merge'],
  stoppedAt: 'not-judged',
  reason: 'The patch was not judged, so it is not kept: the package has no tests that run.',
};

function summary(fixes) {
  const { usable, broken } = provenFixes(fixes, '/nowhere');
  return fixesSummary({ fixes, usable, broken, delivery: new Map(), openPullRequest: false, patchDir: '/runner/fixes', baseRefusal: '' });
}

describe('a fix that was not judged', () => {
  const fixes = {
    provider: 'anthropic',
    modelBacked: true,
    counts: { proven: 0, rejected: 0, notJudged: 1, declinedProven: 0, notAttempted: 0 },
    attempts: [notJudged],
  };

  it('is counted as not judged in the summary, not dropped and not called rejected', () => {
    const text = summary(fixes);
    assert.match(text, /0 proven by the check-fix gates, 0 rejected, 1 not judged, 0 declined a proven finding, 0 not attempted\./);
    // The finding id is Markdown-escaped in the summary.
    assert.match(text, /\*\*NOT_JUDGED\*\* PROTOTYPE_POLLUTION \([^)]*merge\)\. Not judged: the check-fix gates gave no answer on the patch\./);
    assert.doesNotMatch(text, /FIX_REJECTED|Fix rejected|1 rejected/);
  });

  it('is named not judged on its finding, not rejected', () => {
    const fix = fixFor(fixes, [], 'PROTOTYPE_POLLUTION@fuzz:merge');
    assert.deepEqual(fix, { text: 'Fix not judged: the check-fix gates gave no answer, so no patch was kept.', url: '' });
  });
});

describe('a report from an engine without counts.notJudged', () => {
  const fixes = {
    provider: 'anthropic',
    modelBacked: true,
    counts: { proven: 0, rejected: 1, declinedProven: 0, notAttempted: 0 },
    attempts: [{ ...notJudged, status: 'FIX_REJECTED' }],
  };

  it('reads as before: no not judged count, the attempt listed as FIX_REJECTED with its step', () => {
    const text = summary(fixes);
    assert.match(text, /0 proven by the check-fix gates, 1 rejected, 0 declined a proven finding, 0 not attempted\./);
    assert.doesNotMatch(text, /not judged,/);
    assert.match(text, /\*\*FIX_REJECTED\*\* PROTOTYPE_POLLUTION.*Stopped at not-judged/);
    assert.deepEqual(fixFor(fixes, [], 'PROTOTYPE_POLLUTION@fuzz:merge'), { text: 'Fix rejected (stopped at not-judged).', url: '' });
  });
});
