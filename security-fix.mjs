// `fix: true` in security mode: report what `credda security --fix` proved, and
// propose each proven fix through the shared delivery.
//
// WHAT THE ENGINE DOES AND WHAT THIS DOES. The engine gets one patch per proven
// class, from the customer's own model or, in an engine that has them, from a
// fixed rule (`writtenBy` on the attempt, and no model asked). It applies it to a temp copy, and runs the
// check-fix gates on it. It writes the verdict under `fixes` in security.json
// and, for FIX_PROVEN only, the patch to `fix-<CLASS>.patch` beside it. This
// file judges nothing. It reads that record, writes it to the job summary, and
// hands each FIX_PROVEN patch to `deliverPullRequest` in `deliver-core.mjs`, the
// same function investigate and sweep push through, with its refusals, its
// no-force-push rule and its "already proposed" check unchanged.
//
// READS NO ENVIRONMENT, for the reason `deliver-core.mjs` gives: `run.mjs` reads
// the inputs in its own step and passes them in.
//
// UNTRUSTED TEXT. A decline reason can be the model's own words and a finding
// sentence names repository code, so neither is written to the summary or the
// pull request body as markdown: sentences go in fenced blocks and short
// reasons are escaped. The patch reaches git as a file the engine wrote, inside
// the output directory this run chose, and nothing in it is executed here.

import { spawnSync } from 'node:child_process';
import { copyFileSync, existsSync, mkdirSync, readFileSync, realpathSync, statSync, writeFileSync } from 'node:fs';
import { isAbsolute, join, relative, sep } from 'node:path';

import { deliverPullRequest, holdCheckout } from './deliver-core.mjs';
import { branchNameForSecurityFix, pullRequestTitleForSecurityFix, shortHash } from './delivery.mjs';
import { ARTIFACT_WARNING, codeSpan, detailsHidden, engineVersionText, fitBody, markdownText, notJudged, notJudgedReason, plain, pullRequestUrl, securityCounts, siteText } from './findings.mjs';

export { plain };

/** An engine token (a status, class, gate or verdict) as is, or '?' when it is not shaped like one. */
function token(text) {
  return /^[A-Za-z][A-Za-z0-9_-]{0,63}$/.test(String(text ?? '')) ? String(text) : '?';
}

/** A fenced block the text cannot close. */
function fenced(text) {
  const body = String(text ?? '');
  const fence = '`'.repeat(Math.max(3, ...(body.match(/`+/g) ?? []).map((run) => run.length + 1)));
  return [`${fence}text`, body, fence];
}

function inside(dir, file) {
  try {
    const rel = relative(realpathSync(dir), realpathSync(file));
    return rel !== '' && rel.split(sep)[0] !== '..' && !isAbsolute(rel);
  } catch {
    return false;
  }
}

/**
 * The FIX_PROVEN attempts this run can hand to delivery, and why any other
 * FIX_PROVEN attempt cannot be. Consistency only: the engine's status is the
 * verdict and is never re-derived. A patch file outside the output directory,
 * missing, empty, different from the patch in security.json, or not paired with
 * a passing exploit gate is a Credda inconsistency, and nothing is proposed.
 *
 * @param {unknown} fixes the `fixes` key of security.json
 * @param {string} outDir the directory `--out` named
 */
export function provenFixes(fixes, outDir) {
  const attempts = Array.isArray(fixes?.attempts) ? fixes.attempts : [];
  const usable = [];
  const broken = [];
  for (const a of attempts) {
    if (a?.status !== 'FIX_PROVEN') continue;
    const why = (() => {
      if (a.verdict !== 'FIX_PROVEN') return 'its check-fix verdict is not FIX_PROVEN';
      const exploit = Array.isArray(a.gates) ? a.gates.find((g) => g?.gate === 'exploit') : undefined;
      if (exploit?.status !== 'PASS') return 'it records no passing exploit gate';
      if (typeof a.patchFile !== 'string' || !existsSync(a.patchFile) || !statSync(a.patchFile).isFile()) return 'its patch file is missing';
      if (!inside(outDir, a.patchFile)) return 'its patch file is outside the output directory';
      const diff = readFileSync(a.patchFile, 'utf8');
      if (diff.trim() === '') return 'its patch file is empty';
      if (typeof a.patch === 'string' && a.patch !== diff) return 'its patch file differs from the patch in security.json';
      return null;
    })();
    if (why === null) usable.push(a);
    else broken.push({ attempt: a, why });
  }
  return { usable, broken };
}

/**
 * What one fix is for, as tokens: each of its findings by class, file and fuzzed
 * function (never the line, which moves), and each file the patch changes. The
 * pull request body carries them in a hidden line.
 */
function coverTokens(attempt, findings) {
  const own = findings.filter((f) => (attempt.findings ?? []).includes(f.id));
  return [...new Set([
    ...own.map((f) => shortHash([String(f.class), String(f.site?.file ?? ''), String(f.fuzz?.function ?? '')])),
    ...(Array.isArray(attempt.filesChanged) ? attempt.filesChanged : []).map((file) => shortHash(['changed', String(file)])),
  ])].sort();
}

/**
 * The same for a public body with the details hidden: how many findings of the class, and each file the patch
 * changes, which the pull request shows anyway. No token names a function, because exported names are few and public
 * and a hash of one could be found by trying them all.
 *
 * The price: a new finding of the class in the same files has the same tokens. So a pull request that matches only by
 * these is called one for the class and the files, and never the fix for this finding (`loose` below).
 */
function hiddenCoverTokens(attempt, findings) {
  const n = findings.filter((f) => (attempt.findings ?? []).includes(f.id)).length;
  return [...new Set([
    shortHash(['count only', String(attempt.class), String(n)]),
    ...(Array.isArray(attempt.filesChanged) ? attempt.filesChanged : []).map((file) => shortHash(['changed', String(file)])),
  ])].sort();
}

/** A word for a test in a path: `test/a.js`, `a.spec.ts`, `test_a.py`, `__tests__/a.js`, `conftest.py`. */
const TEST_WORD = /(?:^|[/._-])(?:(?:conf)?tests?\d*|specs?|fixtures?|e2e)(?=$|[/._\s-])/i;
/** The same written in camel case: `mergeTest.js`, `testMerge.js`. */
const TEST_CAMEL = /[a-z0-9](?:Test|Spec)s?(?=$|[/._\s-])|(?:^|[/._-])[tT]est(?=[A-Z])/;

/**
 * Whether a patch adds or changes a test. The test of a proven fix makes the proven call, so a pull request with one
 * shows the exploit. An engine that writes a test names it in `test`. A model's patch says it only by its paths, so
 * every line that can name a file is read. One that only looks like it is counted too: that holds a patch back, and
 * never lets one out.
 */
export function carriesTest(attempt, diff) {
  if ((attempt?.test ?? null) !== null) return true;
  return String(diff).split('\n').some((line) => {
    const named = /^(?:diff --git |--- |\+\+\+ |(?:rename|copy) (?:from|to) )(.+)$/.exec(line)?.[1];
    return named !== undefined && (TEST_WORD.test(named) || TEST_CAMEL.test(named));
  });
}

const COVERS = /^<!-- credda:covers((?: [0-9a-f]{10})*) -->\r?$/m;

/**
 * Whether an open pull request is this fix: it goes to the same base branch and
 * lists every token of one set. `sets` has the tokens of a body with details and
 * of one without, because the pull request can have been opened either way. A
 * body with no such line says nothing about its findings, so only its base
 * branch is compared.
 */
function proposes(pr, baseBranch, sets) {
  if (pr?.baseRefName !== baseBranch) return false;
  const listed = COVERS.exec(String(pr.body ?? ''));
  if (listed === null) return true;
  const has = new Set(listed[1].trim().split(' '));
  return sets.some((tokens) => tokens.every((t) => has.has(t)));
}

/**
 * The open pull requests from `branch` of this repository, or [] when GitHub gave no list: the delivery asks again and
 * reports that. `--head` also lists a fork's from a branch of the same name, and anyone can open one of those.
 */
function openFrom(branch, repository, workspace) {
  const r = spawnSync(
    'gh',
    ['pr', 'list', '--repo', repository, '--head', branch, '--state', 'open', '--json', 'url,baseRefName,body,isCrossRepository'],
    { cwd: workspace, encoding: 'utf8' },
  );
  try {
    const list = r.status === 0 ? JSON.parse(r.stdout) : [];
    return Array.isArray(list) ? list.filter((pr) => pr?.isCrossRepository !== true) : [];
  } catch {
    return [];
  }
}

/**
 * The branch one fix goes to: the class's own, unless the pull request open on it
 * is for other findings or another base branch. Then a second name made from
 * both, which a re-run meets again. `sets` has the tokens this run writes first,
 * then the ones a run with the other `exploit-details` writes. `exact` is the one
 * of them that names the findings. `loose` is true when the open pull request
 * matches only by the other, so it can be for another finding of the class.
 */
function securityFixBranch({ cls, language, sets, exact, baseBranch, repository, workspace }) {
  const first = branchNameForSecurityFix(cls, language);
  const seconds = sets.map((tokens) => branchNameForSecurityFix(cls, language, [baseBranch, tokens]));
  const [second] = seconds;
  const remote = spawnSync('git', ['ls-remote', '--heads', 'origin', ...[first, ...seconds].map((name) => `refs/heads/${name}`)], { cwd: workspace, encoding: 'utf8' });
  const heads = String(remote.stdout ?? '').split('\n').map((line) => line.split('\t')[1] ?? '');
  for (const [i, name] of seconds.entries()) {
    if (heads.includes(`refs/heads/${name}`) && openFrom(name, repository, workspace).length > 0) return { branch: name, loose: sets[i] !== exact };
  }
  if (!heads.includes(`refs/heads/${first}`)) return { branch: first, loose: false };
  const open = openFrom(first, repository, workspace);
  if (open.length === 0) return { branch: first, loose: false };
  if (!open.some((pr) => proposes(pr, baseBranch, sets))) return { branch: second, loose: false };
  return { branch: first, loose: !open.some((pr) => proposes(pr, baseBranch, [exact])) };
}

/**
 * The rule that wrote this attempt's patch, or null for a model's patch. An
 * engine that has rules sets `writtenBy` on such an attempt; an older engine
 * never does, and all its patches are a model's. A name that is not shaped like
 * an engine token still means a rule, so the patch is never credited to a model.
 */
export function ruleOf(attempt) {
  const by = attempt?.writtenBy;
  if (by === undefined || by === null) return null;
  return /^[a-z][a-z0-9-]{0,63}$/.test(String(by)) ? String(by) : 'unnamed';
}

/** Who wrote the patch, as the start of a sentence. */
function authorText(attempt) {
  const rule = ruleOf(attempt);
  return rule === null ? 'written by your own model' : `written by a fixed rule of the engine (${rule}), and no model was asked for it`;
}

/** The body of the commit that carries one proven fix. */
export function securityFixCommitBody(attempt) {
  const rule = ruleOf(attempt);
  return (rule === null
    ? 'Written by your own model through Credda and judged FIX_PROVEN by the check-fix gates. The '
    : `Written by a fixed rule of the engine (${rule}), with no model asked, and judged FIX_PROVEN by the check-fix gates. The `) +
    'pull request lists each gate as the engine reported it. Credda proposes; a human decides.';
}

/** The pull request body for one proven fix. */
export function securityFixBody({ attempt, findings, engineVersion, baseBranch, baseSha, runUrl }) {
  const own = findings.filter((f) => (attempt.findings ?? []).includes(f.id));
  const cwe = own.find((f) => /^CWE-[0-9]+$/.test(String(f.cwe)))?.cwe ?? '';
  const lines = [
    `## ${pullRequestTitleForSecurityFix(attempt.class, cwe)}`,
    '',
    `<!-- credda:covers ${coverTokens(attempt, findings).join(' ')} -->`,
    '',
    `Credda security ran an exploit against ${codeSpan(baseBranch)} at ${plain(baseSha.slice(0, 12), 12)} and it proved ` +
      `${own.length === 1 ? 'this finding' : `these ${String(own.length)} findings`}` +
      `${/^CWE-[0-9]+$/.test(cwe) ? ` (${cwe})` : ''}:`,
    '',
  ];
  for (const f of own) {
    const site = siteText(f.site) || 'at a site the engine did not state';
    lines.push(`- ${plain(f.id, 120)} (${plain(f.cwe, 20)}) ${plain(site, 200)}`, '', ...fenced(String(f.sentence ?? '')), '');
  }
  lines.push(
    'The exploit fired on the code before this patch; that is how the finding was proven. On the patched ' +
      'code the check-fix exploit gate reran it and it did not fire.',
    '',
    'The check-fix gates, as the engine reported them for this patch:',
    '',
    ...fenced([
      `verdict: ${String(attempt.verdict)}. ${String(attempt.reason ?? '')}`,
      ...(attempt.gates ?? []).map((g) => `${String(g.gate)}: ${String(g.status)}. ${String(g.reason ?? '')}`),
      ...(attempt.targetVerdicts ?? []).map((t) => `${String(t.targetId)}: ${String(t.verdict)} (decided by ${(t.decidedBy ?? []).join(', ')})`),
    ].join('\n')),
    '',
  );
  if (Array.isArray(attempt.filesChanged) && attempt.filesChanged.length > 0) {
    lines.push('Files changed:', '', ...fenced(attempt.filesChanged.map(String).join('\n')), '');
  }
  lines.push(
    `Engine: Credda ${engineVersionText(engineVersion) || 'of an unstated version'}.`,
    '',
    ruleOf(attempt) === null
      ? 'The patch was written by your own model and checked by the gates above. A person should review it before merging. Credda does not merge.'
      : `The patch was ${authorText(attempt)}. It was checked by the gates above. A person should review it before merging. Credda does not merge.`,
    '',
    `[Action run](${runUrl()})`,
    '',
  );
  return lines.join('\n');
}

/**
 * The pull request body when the details are hidden: the class and the count, each check with its result, and where
 * the rest is. `attempt` and `findings` are those of the public report, so there is nothing else in them to print.
 */
export function hiddenFixBody({ attempt, findings, tokens, engineVersion, baseBranch, baseSha, runUrl }) {
  const own = findings.filter((f) => (attempt.findings ?? []).includes(f.id));
  const cwe = own.find((f) => /^CWE-[0-9]{1,5}$/.test(String(f.cwe)))?.cwe ?? '';
  return [
    `## ${pullRequestTitleForSecurityFix(attempt.class, cwe)}`,
    '',
    `<!-- credda:covers ${tokens.join(' ')} -->`,
    '',
    `Credda security ran an exploit against ${codeSpan(baseBranch)} at ${plain(baseSha.slice(0, 12), 12)} and it proved ` +
      `${own.length === 1 ? 'one finding' : `${String(own.length)} findings`} of the class ${token(attempt.class)}${cwe ? ` (${cwe})` : ''}.`,
    '',
    'The exploit fired on the code before this patch; that is how the finding was proven. On the patched ' +
      'code the check-fix exploit gate reran it and it did not fire.',
    '',
    'The check-fix gates, as the engine reported them for this patch:',
    '',
    ...(attempt.gates ?? []).map((g) => `- ${token(g.gate)}: ${token(g.status)}`),
    '',
    `The function, the input and the exploit are not in this text, because everyone who can read this repository can read it. The job summary of [this run](${runUrl()}) says where they are.`,
    '',
    `Engine: Credda ${engineVersionText(engineVersion) || 'of an unstated version'}.`,
    '',
    `The patch was ${authorText(attempt)}. It was checked by the gates above. A person should review it before merging. Credda does not merge.`,
    '',
    `[Action run](${runUrl()})`,
    '',
  ].join('\n');
}

const REASON_HIDDEN = "Why a patch was rejected, not judged or not written is not shown here, because it can quote a finding. `security.json` has it: set `keep-report: 'true'` to keep it.";

/**
 * The "Fixes" section of the job summary. `result` is the public report `fixes` came from, and `judged` the same
 * attempts as delivery was given them, in the same order. Without them `fixes` is both.
 */
export function fixesSummary({ fixes, judged = fixes, result = null, usable, broken, delivery, openPullRequest, patchDir, baseRefusal, workspace = false }) {
  const hidden = detailsHidden(result);
  const lines = ['### Fixes', ''];
  if (fixes === undefined || fixes === null || typeof fixes !== 'object') {
    lines.push('The engine wrote no fix record, so no fix was attempted. The findings above are unchanged.', '');
    return lines.join('\n');
  }
  // On a workspace (monorepo) report an engine before v0.1.21 attempts no fix and records one
  // NOT_ATTEMPTED per package and class. That is said once, not once per entry. A later engine
  // does attempt fixes there and names the package on each attempt, so its reasons are given below.
  const all = Array.isArray(fixes.attempts) ? fixes.attempts : [];
  if (workspace && all.every((a) => a?.status === 'NOT_ATTEMPTED' && a.package === undefined)) {
    const n = new Set(all.flatMap((a) => (Array.isArray(a?.findings) ? a.findings.map(String) : []))).size;
    lines.push(
      all.length === 0
        ? 'No finding was proven, so there was nothing to fix.'
        : `No fix was attempted for ${n === 1 ? 'the proven finding' : `the ${n} proven findings`} above. This is a workspace (monorepo) ` +
          'report, and Achilles attempts fixes on one package at a time. To have one attempted, scan that package on its own: ' +
          'see *Monorepos* in the Achilles action README. The findings above are unchanged.',
      '',
    );
    return lines.join('\n');
  }
  if (all.length === 0 && Array.isArray(result?.findings) && result.findings.length === 0) {
    lines.push('No finding was proven, so there was nothing to fix.', '');
    return lines.join('\n');
  }
  // Decided from the attempts: an engine with rules can write a patch with no model set up.
  if (fixes.modelBacked !== true && all.every((a) => a?.status === 'NOT_ATTEMPTED')) {
    lines.push(
      `No fix was attempted: the provider (${plain(fixes.provider, 60)}) is not model-backed and cannot write a patch. ` +
        'To have Achilles attempt fixes, pass your own model key: `anthropic-api-key`, or `model-api-key` with ' +
        '`model-base-url`. The findings above are unchanged.',
      '',
    );
    // A rule that was tried and wrote nothing says why. Its reason can name repository code.
    const tried = all.filter((a) => ruleOf(a) !== null);
    if (tried.length > 0) lines.push('A fixed rule of the engine was tried and wrote no patch:', '', ...tried.map((a) => `- ${token(a.class)} (${ruleOf(a)})${hidden ? '' : `: ${plain(a.reason, 400)}`}`), '', ...(hidden ? [REASON_HIDDEN, ''] : []));
    return lines.join('\n');
  }
  const c = fixes.counts ?? {};
  const n = (v) => (Number.isInteger(v) && v >= 0 ? String(v) : '?');
  // Patches that were not judged are counted apart. An engine with no `counts.notJudged` has them in `counts.rejected`.
  const open = all.filter(notJudged);
  const within = (c.notJudged ?? null) === null ? open.filter((a) => a.status === 'FIX_REJECTED').length : 0;
  const rejected = within === 0 ? (c.rejected ?? 0) : Number.isInteger(c.rejected) ? c.rejected - within : undefined;
  const unjudged = c.notJudged ?? (open.length > 0 ? open.length : undefined);
  lines.push(
    `Provider ${plain(fixes.provider, 60)}. ${n(c.proven ?? 0)} proven by the check-fix gates, ` +
      `${n(rejected)} rejected, ` +
      `${unjudged === undefined ? '' : `${n(unjudged)} not judged, `}` +
      // Engines from core#232 on count a decline of a proven finding apart from a rejection.
      `${c.declinedProven === undefined ? '' : `${n(c.declinedProven)} declined a proven finding, `}` +
      `${n(c.notAttempted ?? 0)} not attempted. Only a fix the gates ` +
      'proved is offered as a patch.',
    '',
  );
  if (fixes.modelBacked === false) {
    lines.push(
      'No model was asked: none is set up. The engine wrote what it could by fixed rules, which cover only some findings. ' +
        'To have a model asked for the others, pass your own model key: `anthropic-api-key`, or `model-api-key` with `model-base-url`.',
      '',
    );
  }
  const attempts = Array.isArray(fixes.attempts) ? fixes.attempts : [];
  if (attempts.length === 0) lines.push('No finding was proven, so there was nothing to fix.', '');
  for (const [i, a] of attempts.entries()) {
    const n = (a.findings ?? []).length;
    const which = hidden ? `${n} finding${n === 1 ? '' : 's'}` : (a.findings ?? []).map((id) => plain(id, 80)).join(', ');
    const head = `- **${notJudged(a) ? 'Not judged' : token(a.status)}** ${token(a.class)}${a.language === 'python' ? ', Python' : ''} (${which})`;
    const gates = (a.gates ?? []).map((g) => `${token(g.gate)} ${token(g.status)}`).join(', ');
    const by = ruleOf(a) === null || a.status === 'NOT_ATTEMPTED' ? '' : ` The patch was ${authorText(a)}.`;
    if (a.status === 'FIX_PROVEN') {
      const bad = broken.find((b) => b.attempt === judged.attempts[i]);
      const d = delivery.get(judged.attempts[i]);
      let note;
      if (bad !== undefined) note = `Not offered: the engine said FIX_PROVEN but ${bad.why}. This is an Achilles failure.`;
      else if (!openPullRequest) {
        note = `The patch is in \`fix-patches\` (${plain(patchDir, 300)}). No pull request was opened: \`open-pull-request\` ` +
          'is off. Set it to `true` and grant `contents: write` and `pull-requests: write` to have one opened.';
      } else if (baseRefusal !== '') note = `No pull request was opened: ${baseRefusal} The patch is in \`fix-patches\`.`;
      else if (d === undefined) note = 'No pull request was attempted.';
      else if (d.outcome === 'opened') note = `Pull request opened${pullRequestUrl(d.url) === '' ? '' : `: ${pullRequestUrl(d.url)}`}. A person should review it before merging.`;
      else if (d.outcome === 'already-proposed' && d.loose === true) {
        note = `A pull request for this class and the same files is already open${pullRequestUrl(d.url) === '' ? '' : `: ${pullRequestUrl(d.url)}`}. This run pushed nothing over it. ` +
          'Check that it covers this finding: its text does not say which function it is for. If it does not, merge or close it and delete its branch, and the next run proposes this fix.';
      } else if (d.outcome === 'already-proposed') note = `Achilles already proposed this fix${pullRequestUrl(d.url) === '' ? '' : `: ${pullRequestUrl(d.url)}`}. This run pushed nothing over it.`;
      else if (d.outcome === 'not-attempted') note = d.message;
      // The detail can hold what git or gh printed, which can name a file. The advice is only our own words.
      else note = `No pull request was opened. ${d.message} ${hidden ? d.advice ?? '' : plain(d.detail, 400)}`.trim();
      lines.push(`${head}. Gates: ${gates}.${by}`, `  ${note}`, '');
    } else if (notJudged(a)) {
      // No verdict word here: a patch can stop at "not judged" with every gate passed, and that is still no proof.
      lines.push(
        `${head}.${gates === '' ? '' : ` Gates: ${gates}.`}${by}`,
        ...(hidden ? [] : [`  ${markdownText(notJudgedReason(a, 800))}`]),
        '  This is not a rejection, and it is not a proof. The patch was not kept, and no pull request was opened for it.',
        '',
      );
    } else if (a.status === 'FIX_REJECTED') {
      const failed = (a.gates ?? []).filter((g) => g.status === 'FAIL').map((g) => (hidden ? token(g.gate) : `${token(g.gate)}: ${plain(g.reason, 200)}`));
      const where = a.stoppedAt === 'check-fix' && a.verdict !== undefined
        ? `Stopped at the check-fix gates, verdict ${token(a.verdict)}${failed.length > 0 ? `. Failed: ${failed.join('; ')}` : ''}.`
        : `Stopped at ${a.stoppedAt === undefined ? 'an unnamed step' : token(a.stoppedAt)}.`;
      lines.push(`${head}. ${where}${by}`, ...(hidden ? [] : [`  ${plain(a.reason, 400)}`]), '');
    } else if (a.status === 'DECLINED_PROVEN') {
      lines.push(`${head}. The model declined to patch a finding the exploit proved. This counts as a failure.`, ...(hidden ? [] : [`  ${plain(a.reason, 400)}`]), '');
    } else {
      lines.push(`${head}.${hidden ? '' : ` ${plain(a.reason, 400)}`}`, '');
    }
  }
  if (hidden && attempts.some((a) => a.status !== 'FIX_PROVEN')) {
    lines.push(REASON_HIDDEN, '');
  }
  if (hidden && patchDir !== '') lines.push(ARTIFACT_WARNING, '');
  return lines.join('\n');
}

/**
 * What delivery did with each FIX_PROVEN attempt, for the Slack, Linear and Jira
 * steps, which run after this step and cannot see its result. Only outcomes the
 * delivery reported: `not-offered` (the attempt failed provenFixes), `patch-only`
 * (no pull request was asked for, or the scanned ref has no branch), or the
 * outcome and URL deliverPullRequest returned.
 */
export function deliveryRecord({ fixes, broken, delivery, openPullRequest, baseRefusal }) {
  const attempts = Array.isArray(fixes?.attempts) ? fixes.attempts : [];
  return attempts.filter((a) => a?.status === 'FIX_PROVEN').map((a) => {
    const d = delivery.get(a);
    const outcome = broken.some((b) => b.attempt === a)
      ? 'not-offered'
      : !openPullRequest || baseRefusal !== ''
        ? 'patch-only'
        : d === undefined ? 'not-attempted' : String(d.outcome);
    return {
      class: String(a.class), language: String(a.language), outcome, url: outcome === 'opened' || outcome === 'already-proposed' ? String(d?.url ?? '') : '',
      ...(outcome === 'already-proposed' && d?.loose === true ? { loose: true } : {}),
    };
  });
}

/**
 * Writes the proven patches and their bodies to `patchDir`, and, when
 * `openPullRequest` is on and the run scanned a branch, opens one pull request
 * per proven fix through `deliverPullRequest`. Never exits the process.
 *
 * `view` is the public report. With its details hidden the pull request gets
 * hiddenFixBody, written to `bodyDir`; the body in `patchDir` stays whole. And a
 * patch with a test in it is not proposed, because the diff would show the exploit.
 *
 * @returns {{ usable: object[], broken: object[], delivery: Map<object, object>, patchDir: string }}
 */
export function deliverSecurityFixes({ result, view = result, bodyDir = '', outDir, patchDir, workspace, repository, baseBranch, baseRefusal, openPullRequest, runUrl }) {
  const { usable, broken } = provenFixes(result.fixes, outDir);
  const delivery = new Map();
  if (usable.length === 0) return { usable, broken, delivery, patchDir: '' };

  const head = spawnSync('git', ['rev-parse', 'HEAD'], { cwd: workspace, encoding: 'utf8' });
  const baseSha = head.status === 0 ? String(head.stdout).trim() : '';
  mkdirSync(patchDir, { recursive: true });
  const { findings } = securityCounts(result);
  const hidden = detailsHidden(view);
  const prepared = usable.map((attempt) => {
    // A workspace attempt (engine v0.1.21) is per package and class, so the package is in the name: two packages can fix the same class.
    const pkg = typeof attempt.package === 'string' ? `${attempt.package.replace(/[^A-Za-z0-9_]+/g, '-').replace(/^-|-$/g, '').slice(0, 80)}-` : '';
    const name = `fix-${pkg}${String(attempt.class).replace(/[^A-Za-z0-9_]/g, '')}${attempt.language === 'python' ? '-python' : ''}`;
    const patchPath = join(patchDir, `${name}.patch`);
    const fullPath = join(patchDir, `${name}.md`);
    copyFileSync(attempt.patchFile, patchPath);
    const about = { engineVersion: String(result.engineVersion ?? 'unknown'), baseBranch: baseBranch || 'the scanned commit', baseSha: baseSha || 'unknown', runUrl };
    writeFileSync(fullPath, fitBody(securityFixBody({ attempt, findings, ...about }), runUrl(), false), 'utf8');
    const exact = coverTokens(attempt, findings);
    const sets = [exact, hiddenCoverTokens(attempt, findings)];
    if (!hidden) return { attempt, patchPath, bodyPath: fullPath, sets, exact, withheld: false };
    sets.reverse();
    const bodyPath = join(bodyDir, `${name}.md`);
    mkdirSync(bodyDir, { recursive: true });
    writeFileSync(bodyPath, fitBody(hiddenFixBody({
      attempt: view.fixes.attempts[result.fixes.attempts.indexOf(attempt)], findings: view.findings, tokens: sets[0], ...about,
    }), runUrl(), false), 'utf8');
    return { attempt, patchPath, bodyPath, sets, exact, withheld: carriesTest(attempt, readFileSync(patchPath, 'utf8')) };
  });

  if (!openPullRequest || baseRefusal !== '') return { usable, broken, delivery, patchDir };
  if (baseSha === '') {
    for (const p of prepared) {
      delivery.set(p.attempt, { outcome: 'refused', message: 'The workspace is not a git checkout, so no branch could be cut.', detail: '', url: '', forgeRefusal: false });
    }
    return { usable, broken, delivery, patchDir };
  }

  const held = holdCheckout(workspace, baseSha);
  if (held.refusal !== '') {
    console.log(`::warning::Credda opened no pull request. ${held.refusal}`);
    for (const p of prepared) delivery.set(p.attempt, { outcome: 'refused', message: held.refusal, detail: '', url: '', forgeRefusal: false });
    return { usable, broken, delivery, patchDir };
  }

  let forgeBlocked = false;
  for (const p of prepared) {
    if (p.withheld) {
      const why = 'No pull request was opened, because the patch adds or changes a test, and a test can show the exploit to everyone who can read this repository.';
      delivery.set(p.attempt, {
        outcome: 'not-attempted',
        message: `${why} The patch is in \`fix-patches\`. Set \`exploit-details: 'show'\` to have it proposed.`,
        detail: '', url: '', forgeRefusal: false,
      });
      console.log(`::warning::${token(p.attempt.class)}: ${why} The job summary says what to do.`);
      continue;
    }
    if (forgeBlocked) {
      delivery.set(p.attempt, {
        outcome: 'not-attempted',
        message: 'Not attempted: GitHub refused an earlier push for a reason that applies to every fix, so the rest were not tried.',
        detail: '', url: '', forgeRefusal: false,
      });
      continue;
    }
    // Each proposal is cut from the scanned commit, never from a previous fix's branch.
    held.reset();
    let branch;
    let loose;
    try {
      ({ branch, loose } = securityFixBranch({
        cls: p.attempt.class, language: p.attempt.language, sets: p.sets, exact: p.exact, baseBranch, repository, workspace,
      }));
    } catch (error) {
      delivery.set(p.attempt, { outcome: 'refused', message: error.message, detail: '', url: '', forgeRefusal: false });
      continue;
    }
    const cwe = findings.find((f) => (p.attempt.findings ?? []).includes(f.id))?.cwe ?? '';
    // The shared delivery refuses a patch that touches CI, registry
    // configuration or anything outside the repository (`patchRefusal`).
    const decision = deliverPullRequest({
      workspace,
      repository,
      branch,
      patchPath: p.patchPath,
      bodyPath: p.bodyPath,
      commitSubject: pullRequestTitleForSecurityFix(p.attempt.class, cwe),
      commitBody: securityFixCommitBody(p.attempt),
      prTitle: pullRequestTitleForSecurityFix(p.attempt.class, cwe),
      baseBranch,
    });
    delivery.set(p.attempt, loose ? { ...decision, loose } : decision);
    if (decision.outcome === 'refused') {
      console.log(`::warning::Credda did not open a pull request for the ${String(p.attempt.class)} fix. ${decision.message.split('\n')[0]}`);
      if (decision.forgeRefusal) forgeBlocked = true;
    }
  }
  held.release();
  return { usable, broken, delivery, patchDir };
}
