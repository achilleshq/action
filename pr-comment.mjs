// One proven pull request comment, or none, for `mode: security`.
//
// The rules, in the order they are checked:
//   * Off by default. `pr-comment: true` turns it on, and only a `pull_request`
//     event has a pull request to comment on. Any other event says why in one
//     log line and makes no request.
//   * Never on a fork's pull request. GitHub gives that job a read-only token,
//     so a post would fail; the run says why and makes no request.
//   * One comment per pull request, found by MARKER on its first line and
//     written by github-actions or by this token's own user or app. What another
//     person or bot writes is not ours, whatever its first line says.
//   * Only PROVEN findings are listed. A clean run with no earlier comment
//     posts nothing. A clean run with an earlier comment edits it to say the
//     earlier findings no longer prove.
//   * Only the job that proved a finding may say it no longer proves. Two jobs of
//     one commit, such as the legs of a matrix, write the same comment, and a job
//     that found nothing says nothing about what another one proved. The comment
//     keeps, per job, what it proved and on which commit (`credda:jobs`). Nor does
//     an older run of that job, and only the same check, in the same package and
//     by the same engine, shows that a finding is gone.
//   * It never fails the job. A 10 s timeout per request, no redirects, and one
//     more try in a run when GitHub did not answer or answered 5xx. Every failure is
//     one line, and nothing here throws. After a write it looks once more, in case
//     another job wrote at the same moment.
//
// The token is never in a returned line: only status codes and this file's own
// words are.
//
// Everything here is a function of values plus a `fetch` handed in, so
// .github/pr-comment.test.mjs runs it against a fake GitHub API.

import { createHash } from 'node:crypto';

import { aboutAnother, findingFacts, groupByIdentity, IDENTITY, legacyCommentFingerprint, sharedText, shown } from './finding-identity.mjs';
import { codeSpan, engineVersionText, findingPackage, nothingProvenText, oneLine, packageWords, partialReach, plain, reachWarning, securityClaims, siteText } from './findings.mjs';

/**
 * The hidden first line that names the Achilles comment. It is not the one this
 * action wrote before finding-identity.mjs: that code can read none of the
 * fingerprints below, and would write over this comment to say that they no longer
 * prove. A workflow that still runs it keeps a comment of its own.
 */
export const MARKER = '<!-- achilles:security -->';
/** The first line it wrote then. Such a comment is taken over, unless there is already one with MARKER. */
export const MARKER_BEFORE = '<!-- credda:security -->';

const TIMEOUT_MS = 10_000;
/** How long to wait, at least, before looking again for what another job wrote at the same moment. */
const SETTLE_MS = 1_000;
/** The most times the comment is read and written in one run. Only jobs that keep writing over each other need more than two. */
const MAX_ROUNDS = 10;
/** The wait before round `n`: at most twice SETTLE_MS at first, then longer and further apart, so that many jobs stop meeting. */
const settle = (n, ms) => new Promise((wake) => setTimeout(wake, ms * (1 + Math.random() * 2 ** Math.min(n - 1, 4))));
/** The most comment pages read: 50 pages of 100. */
const MAX_PAGES = 50;
/** The most fingerprints listed in full. The rest are counted and left on the job summary. */
export const MAX_LISTED = 20;
/** The most fingerprints the hidden lines carry. */
const MAX_REMEMBERED = 50;
/** How many findings that share one fingerprint are placed one by one. The rest are counted. */
const MAX_HERE = 10;
/** GitHub refuses a comment over 65,536 characters, and then nobody gets it. */
const MAX_BODY = 65_000;
/** How many entries are listed, and how many fingerprints each job keeps, from the first of these that fits. */
const SIZES = [[MAX_LISTED, MAX_REMEMBERED], [10, MAX_REMEMBERED], [4, MAX_REMEMBERED], [0, MAX_REMEMBERED], [0, 10]];

/**
 * Whether to act on this event, before any request is made.
 * Returns `{ act: true, number, headSha }` or `{ act: false, reason }`, where
 * `reason` is null when the input is off (nothing to say) and one sentence otherwise.
 */
export function prCommentPlan({ enabled, eventName, event }) {
  if (!enabled) return { act: false, reason: null };
  if (eventName !== 'pull_request') {
    return { act: false, reason: `pr-comment is on, but this run's event is ${eventName ? `'${oneLine(eventName).slice(0, 40)}'` : 'not named'}, not 'pull_request', so there is no pull request to comment on.` };
  }
  const pr = event?.pull_request;
  const number = pr?.number;
  if (!Number.isInteger(number) || number <= 0) {
    return { act: false, reason: 'pr-comment is on, but the event has no pull request number, so nothing was posted.' };
  }
  const head = pr?.head?.repo?.full_name;
  const base = pr?.base?.repo?.full_name;
  if (typeof head !== 'string' || typeof base !== 'string' || head.toLowerCase() !== base.toLowerCase()) {
    return { act: false, reason: 'pr-comment is on, but this pull request comes from a fork. GitHub gives a fork\'s pull request a read-only token, so Achilles does not try to comment. The findings are on the job summary.' };
  }
  const sha = String(pr?.head?.sha ?? '');
  return { act: true, number, headSha: /^[0-9a-f]{40}$/.test(sha) ? sha : '' };
}

/**
 * The proven findings, one entry per fingerprint (finding-identity.mjs), in the
 * engine's order. An entry with more than one finding is one the report does not
 * tell apart, and the comment says how many there are.
 */
export function provenEntries(result, repository) {
  return groupByIdentity(repository, Array.isArray(result?.findings) ? result.findings : [], (f) => findingFacts(f, result));
}

/**
 * The lines of a comment. A person who edits one in the browser leaves \r\n ends.
 * Only \n ends a line: `^` and `$` with the m flag also match at U+2028, which a
 * file name in the comment can hold, so a hidden line is matched against a whole line.
 */
const linesOf = (body) => String(body ?? '').split(/\r?\n/);
const matched = (body, re) => linesOf(body).map((line) => re.exec(line)).filter((m) => m !== null);

/** The fingerprints in a comment's hidden lines: `proven` this comment listed and `gone` it said no longer prove. */
export function readHidden(body) {
  const read = (name) => {
    const [m] = matched(body, new RegExp(`^<!-- credda:${name}((?: [a-z0-9-]+)*) -->$`));
    return m === undefined ? [] : m[1].trim().split(' ').filter((t) => IDENTITY.test(t));
  };
  return { proven: read('proven'), gone: read('gone') };
}

/**
 * What an earlier comment remembered of each fingerprint: its class, the last head
 * commit it was proven on, the check that proved it (checkOf) and the engine's
 * version. Each of the last three is '' when the comment does not say it.
 */
export function readWas(body) {
  const was = new Map();
  for (const m of matched(body, /^<!-- credda:was ([a-z0-9-]+) ([A-Z][A-Z0-9_]{0,63})(?: ([0-9a-f]{40}))?(?: ([0-9a-f]{12}|fuzz))?(?: v([0-9][0-9A-Za-z.-]{0,60}))? -->$/)) {
    if (IDENTITY.test(m[1])) was.set(m[1], { cls: m[2], sha: m[3] ?? '', check: m[4] ?? '', engine: m[5] ?? '' });
  }
  return was;
}

/**
 * Which check proves a finding: one hash of its class, language, package and subpath
 * entry. A clean check of the same class in another package, or in the other
 * language, says nothing about it. The fuzzer lists only what it proved, so no
 * report says that it tried a function again and found nothing.
 */
function checkOf(finding, result) {
  if (finding?.fuzz !== undefined) return 'fuzz';
  const facts = findingFacts(finding, result);
  return jobKey(facts.class, facts.language, facts.package, facts.place.startsWith('entry ') ? facts.place : '');
}

/** Whether this run made `check` again and found nothing: at least one probe of it ran, and every one came back CLEAN. */
function ranClean(result, check) {
  const probes = (Array.isArray(result?.probes) ? result.probes : []).filter((p) => checkOf(p, result) === check);
  return probes.length > 0 && probes.every((p) => p.verdict === 'CLEAN');
}

/* ------------------------------ which job said it ------------------------------ */

const sha256 = (text) => createHash('sha256').update(text).digest('hex');
const jobKey = (...parts) => sha256(JSON.stringify(parts)).slice(0, 12);
/** Whether run `a` started after run `b`. GitHub counts run ids up, and a re-run keeps the id of its run and the commit it was for. */
const later = (a, b) => Number.parseInt(a, 10) > Number.parseInt(b, 10);

/**
 * Which job this is, out of the variables GitHub sets on every step, so run.mjs
 * passes nothing. `key` is the workflow file, the job id, this step and the matrix
 * values. `run` is the run and its attempt: a job writes once in one.
 *
 * GitHub gives a step no variable for the matrix. action.yml can pass it as
 * CREDDA_JOB_MATRIX, `toJSON(matrix)`. Without it the legs of a matrix look like
 * one job, so `alone` is false and nothing here says that a finding is gone for
 * good. `base` is the key this job has without its matrix values.
 */
export function jobFrom(env) {
  const get = (name) => String(env[name] ?? '').trim();
  const said = get('CREDDA_JOB_MATRIX');
  const matrix = said === 'null' || said === '{}' ? '' : said;
  let values = [];
  try {
    values = Object.values(JSON.parse(matrix)).filter((v) => ['string', 'number', 'boolean'].includes(typeof v));
  } catch {
    // Not a matrix, or not one this can read. The key still holds its text.
  }
  const id = get('GITHUB_JOB');
  const parts = [get('GITHUB_WORKFLOW_REF').split('@')[0] || get('GITHUB_WORKFLOW'), id, get('GITHUB_ACTION')];
  const name = [get('GITHUB_WORKFLOW'), id].filter((v) => v !== '').join(' / ');
  return {
    key: jobKey(...parts, matrix),
    base: jobKey(...parts, ''),
    name: shown(`${name}${values.length > 0 ? ` (${values.join(', ')})` : ''}`).slice(0, 100),
    alone: said !== '',
    run: id === '' ? '' : `${get('GITHUB_RUN_ID')}.${get('GITHUB_RUN_ATTEMPT')}`,
  };
}

/** How many findings a job's record names one by one. Fewer than its `total` when they did not all fit. */
const countOf = (j) => [...j.proven.values()].reduce((n, c) => n + c, 0);

/** The key of what a comment holds that names no job: one written before this file kept them. */
const UNNAMED = '';

/**
 * What an earlier comment says each job proved: key to `{ name, run, sha, total,
 * shared, proven, gone }`. `proven` is fingerprint to count, `gone` is fingerprint
 * to `{ clean, sure, sha, engine }`: whether the check ran clean, whether the job
 * that said so is known to be the one that had proven it, on which commit and with
 * which engine.
 */
export function readJobs(body) {
  const jobs = new Map();
  const line = matched(body, /^<!-- credda:jobs (\{.*\}) -->$/)[0]?.[1];
  let said = null;
  try {
    said = line === undefined ? null : JSON.parse(line);
  } catch {
    said = null;
  }
  if (said === null) {
    const { proven: hidden, gone } = readHidden(body);
    // Also the ones it shows, in case a person deleted the hidden lines with an edit.
    const proven = [...new Set([...hidden, ...matched(body, /^ {2}Fingerprint `([a-z0-9-]+)`/).map((m) => m[1]).filter((fp) => IDENTITY.test(fp))])];
    if (proven.length + gone.length > 0) {
      jobs.set(UNNAMED, { name: '', run: '', sha: '', total: 0, shared: true, proven: new Map(proven.map((fp) => [fp, 1])), gone: new Map(gone.map((fp) => [fp, { clean: false, sure: false, sha: '', engine: '' }])) });
    }
    return jobs;
  }
  const fps = (o) => Object.entries(o ?? {}).filter(([fp]) => IDENTITY.test(fp));
  const commit = (v) => (/^[0-9a-f]{40}$/.test(String(v)) ? String(v) : '');
  const count = (v) => (Number.isInteger(v) && v > 0 ? v : 1);
  for (const [key, j] of Object.entries(said)) {
    if (j === null || typeof j !== 'object') continue;
    jobs.set(key, {
      name: shown(j.name).slice(0, 100),
      run: String(j.run ?? ''),
      sha: commit(j.sha),
      total: Number.isInteger(j.total) && j.total > 0 ? j.total : 0,
      shared: j.shared === true,
      proven: new Map(fps(j.proven).map(([fp, n]) => [fp, count(n)])),
      gone: new Map(fps(j.gone).map(([fp, g]) => [fp, { clean: g?.clean === true, sure: g?.sure === true, sha: commit(g?.sha), engine: engineVersionText(g?.engine) }])),
    });
  }
  return jobs;
}

/** The hidden line readJobs reads. `-`, `<` and `>` are written as escapes, so no job name can end the HTML comment. */
function jobsLine(jobs, max) {
  const some = (map) => Object.fromEntries([...map].slice(0, max));
  const all = Object.fromEntries([...jobs].map(([key, j]) => [key, { ...j, proven: some(j.proven), gone: some(j.gone) }]));
  return `<!-- credda:jobs ${JSON.stringify(all).replace(/[-<>]/g, (c) => `\\u00${c.charCodeAt(0).toString(16)}`)} -->`;
}

/** "job `CI / scan (18)` on commit `aaaaaaa`", for at most five jobs. */
function byJobs(jobs) {
  const named = jobs.slice(0, 5).map((j) => `${j.name ? `job ${codeSpan(j.name)}` : 'a job'}${j.sha ? ` on commit \`${j.sha.slice(0, 7)}\`` : ''}`);
  return `${named.join(', ')}${jobs.length > 5 ? ` and ${jobs.length - 5} more` : ''}`;
}

/** An entry another job wrote, as the earlier comment shows it, without the line that says which jobs proved it. Null when it was past the listed limit. */
function writtenEntry(earlier, fp) {
  const block = linesOf(earlier).join('\n').split('\n\n').find((b) => b.split('\n')[1] === `  Fingerprint \`${fp}\`.`);
  return block === undefined ? null : block.split('\n').filter((l) => !l.startsWith(BY));
}
const BY = '  Proven by ';

/** Whether the check that proved a finding ran again and came back clean. */
const testedAgain = (was, g) => g.clean && (was?.check ?? '') !== '';
const otherEngine = (was, g) => was.engine !== '' && g.engine !== '' && was.engine !== g.engine;

/** One finding that was proven before and is not proven now: both commits, and whether it was really tested again. */
function goneLine(fp, was, g) {
  const on = g.sha ? `commit \`${g.sha.slice(0, 7)}\`` : 'this run';
  const before = was ? `**${was.cls}** (\`${fp}\`) was proven on ${was.sha ? `commit \`${was.sha.slice(0, 7)}\`` : 'an earlier commit'}.` : `\`${fp}\` was proven on an earlier commit.`;
  if ((was?.check ?? '') === '') return `- ${before} On ${on} it was not proven. The earlier comment does not say which check proved it, so this does not show it is fixed.`;
  if (!g.clean) return `- ${before} On ${on} it was not proven, but its check did not run to a clean result, so this does not show it is fixed.`;
  const ran = `- ${before} On ${on} its ${was.cls} checks ran and none proved it.`;
  if (otherEngine(was, g)) return `${ran} Engine ${was.engine} proved it and engine ${g.engine} ran now, so this does not show it is fixed.`;
  return g.sure ? ran : `${ran} If another job proved it, it may not be fixed.`;
}

const hiddenLine = (name, fps, max) => `<!-- credda:${name}${fps.slice(0, max).map((f) => ` ${f}`).join('')} -->`;
const plural = (n, one) => `${n} ${one}${n === 1 ? '' : 's'}`;

/** Where a finding is, in code spans: its site and the function a fuzz proof called. */
function placeText(finding) {
  const site = siteText(finding.site, (s) => codeSpan(shown(s).slice(0, 200)));
  const fn = typeof finding.fuzz?.function === 'string' && finding.fuzz.function !== '' ? ` through ${codeSpan(shown(finding.fuzz.function).slice(0, 120))}` : '';
  return `${site}${fn}`.trim();
}

/**
 * The engine's sentence, escaped. It can quote the repository, and a pattern such as
 * `@example\.com` reads as a mention of a person, which a backslash may not stop. So
 * `@name` and `#12` get a zero-width space, as they do for Slack.
 */
const sentenceText = (finding, max) =>
  plain(shown(finding.sentence).replace(/^Error: /, ''), max).replace(/\\([@#])(?=[A-Za-z0-9])/g, '\\$1\u200b');

/** One entry as a list item. Text from the scanned repository is a code span or escaped. */
function entryLines({ fingerprint, findings }, result) {
  const finding = findings[0];
  const cls = /^[A-Z][A-Z0-9_]{0,63}$/.test(String(finding.class)) ? finding.class : 'UNNAMED_CLASS';
  const cwe = /^CWE-[0-9]{1,5}$/.test(String(finding.cwe)) ? ` (${finding.cwe})` : '';
  const place = placeText(finding);
  const pkg = packageWords(shown(findingPackage(finding, result)).slice(0, 200), codeSpan);
  const lines = [`- **${cls}**${cwe}${place ? ` ${place}` : ''}${pkg ? ` ${pkg}` : ''}`, `  Fingerprint \`${fingerprint}\`.`];
  if (findings.length === 1) {
    if (finding.sentence) lines.push(`  ${sentenceText(finding, 500)}`);
    return lines;
  }
  lines.push(`  **${sharedText(findings.length).replace('.', '.**')}`);
  for (const f of findings.slice(0, MAX_HERE)) lines.push(`  - ${[placeText(f), f.sentence ? sentenceText(f, 300) : ''].filter((s) => s !== '').join(': ') || 'no place stated'}`);
  if (findings.length > MAX_HERE) lines.push(`  - and ${findings.length - MAX_HERE} more, on the job summary.`);
  return lines;
}

/**
 * The comment body, or null when there is nothing to say: no proven finding
 * and no earlier comment. `earlier` is the earlier comment's body, or null. It is
 * returned as it is when this job has nothing to add to what other jobs wrote.
 * `job` is jobFrom's answer.
 */
export function commentBody({ result, earlier, runUrl, headSha = '', repository = '', job = jobFrom({}) }) {
  const entries = provenEntries(result, repository);
  if (entries.length === 0 && earlier === null) return null;
  const jobs = readJobs(earlier);
  const run = job.run || runUrl;
  const own = jobs.get(job.key);
  // A job writes once in a run. What is here under this job's key from this same run was written by another copy of it.
  const beside = own !== undefined && own.run === run;
  // This is an older run, re-run or slow, and a newer one has spoken since. What it found is about an older commit.
  if (own !== undefined && later(own.run, run)) return earlier;
  // What names no job, or this job before its matrix values were known. The first job to come takes it over, unsure.
  const adopted = [UNNAMED, job.base].filter((key) => key !== job.key && jobs.has(key)).map((key) => jobs.get(key));
  if (entries.length === 0 && adopted.length === 0 && (own === undefined || (beside && (own.shared || !job.alone)))) return earlier;

  const now = new Map(entries.map((e) => [e.fingerprint, e.findings.length]));
  const was = readWas(earlier);
  const engine = engineVersionText(result?.engineVersion).replace(/^v/, '');
  for (const e of entries) {
    const f = e.findings.find((x) => x.fuzz === undefined) ?? e.findings[0];
    was.set(e.fingerprint, { cls: String(f.class), sha: headSha, check: checkOf(f, result), engine });
  }
  // A comment written before finding-identity.mjs carries older values. One that a finding of this run had then is
  // that finding, listed under its new value, so it is not gone, unless the old comment named another export or
  // pattern beside it. Any other value is remembered as it was written.
  const saidOf = (fp) => linesOf(earlier).join('\n').split(`\`${fp}\``)[1]?.split('\n\n')[0];
  const renamed = new Set();
  for (const f of entries.flatMap((e) => e.findings)) {
    const old = legacyCommentFingerprint(f, result);
    if (!aboutAnother(saidOf(old), findingFacts(f, result))) renamed.add(old);
  }

  const record = { name: job.name, run, sha: headSha, total: entries.reduce((n, e) => n + e.findings.length, 0), shared: own?.shared ?? false, proven: now, gone: new Map() };
  // What this job proved before and the comment could not name one by one.
  let unnamed = 0;
  const missed = (fp, sure) => {
    if (!now.has(fp) && !renamed.has(fp)) record.gone.set(fp, { clean: ranClean(result, was.get(fp)?.check), sure, sha: headSha, engine });
  };
  for (const j of adopted) for (const fp of [...j.proven.keys(), ...j.gone.keys()]) missed(fp, false);
  if (beside) {
    record.shared = true;
    record.total = Math.max(record.total, own.total);
    record.proven = new Map([...now, ...[...own.proven].map(([fp, n]) => [fp, Math.max(n, now.get(fp) ?? 0)])]);
    for (const [fp, g] of own.gone) record.gone.set(fp, g);
  } else if (own !== undefined) {
    for (const fp of own.proven.keys()) missed(fp, job.alone && !own.shared);
    for (const [fp, g] of own.gone) missed(fp, g.sure);
    if (now.size === 0) unnamed = Math.max(0, own.total - countOf(own));
  }
  jobs.delete(UNNAMED);
  jobs.delete(job.base);
  jobs.set(job.key, record);

  // A finding is proven while any job's last word is that it is, and gone only when no job says so.
  const proven = new Map([...now.keys()].map((fp) => [fp, { count: 0, by: [] }]));
  for (const j of jobs.values()) {
    for (const [fp, n] of j.proven) {
      const p = proven.get(fp) ?? { count: 0, by: [] };
      proven.set(fp, { count: Math.max(p.count, n), by: [...p.by, j] });
    }
  }
  const gone = new Map();
  for (const [key, j] of jobs) {
    for (const [fp, g] of j.gone) {
      if (proven.has(fp)) j.gone.delete(fp);
      else gone.set(fp, gone.has(fp) ? { ...g, clean: g.clean && gone.get(fp).clean, sure: g.sure && gone.get(fp).sure } : g);
    }
    if (j.proven.size + j.gone.size === 0) jobs.delete(key);
  }

  const commit = headSha ? ` The pull request's head was \`${headSha.slice(0, 7)}\` when this run started.` : '';
  const where = jobs.size > 1
    ? `Each job's full report is on its own job summary. The last one to write here was in [this run](${runUrl}).`
    : `The full report is on the job summary of [this run](${runUrl}).`;
  const write = (maxListed, maxRemembered) => {
    const remembered = [...proven.keys(), ...gone.keys()].slice(0, maxRemembered).flatMap((fp) => {
      const w = was.get(fp);
      return w && /^[A-Z][A-Z0-9_]{0,63}$/.test(w.cls) ? [`<!-- credda:was ${fp} ${[w.cls, w.sha, w.check, w.engine && `v${w.engine}`].filter((v) => v).join(' ')} -->`] : [];
    });
    const goneLines = [...gone].slice(0, MAX_LISTED).map(([fp, g]) => goneLine(fp, was.get(fp), g));
    const goneLeft = Math.max(0, gone.size - MAX_LISTED) + unnamed;
    if (goneLeft > 0) goneLines.push(`- and ${goneLeft} more.`);
    const lines = [MARKER, hiddenLine('proven', [...proven.keys()], maxRemembered), hiddenLine('gone', [...gone.keys()], maxRemembered), ...remembered, jobsLine(jobs, maxRemembered), ''];
    if (proven.size > 0) {
      const counted = [...proven.values()].reduce((n, p) => n + p.count, 0);
      // A job remembers a limited number of fingerprints, and its own total is never cut.
      const n = Math.max(counted, ...[...jobs.values()].filter((j) => j.proven.size > 0).map((j) => j.total));
      lines.push(`### Achilles security: ${plural(n, 'proven finding')}`, '');
      lines.push('Each finding below was proven by running an exploit in a container with no network. Patterns no exploit proved are not listed.', '');
      let listed = 0;
      for (const [fp, p] of [...proven].slice(0, maxListed)) {
        const entry = entries.find((e) => e.fingerprint === fp);
        const text = entry === undefined ? writtenEntry(earlier, fp) : entryLines(entry, result);
        if (text === null) continue;
        if (jobs.size > 1 || entry === undefined) {
          const old = headSha !== '' && p.by.every((j) => j.sha !== headSha && !later(j.run, run));
          text.splice(2, 0, `${BY}${byJobs(p.by)}.${old ? ` No job has proven it again on commit \`${headSha.slice(0, 7)}\` yet. If that job no longer runs, delete this comment and run Achilles again.` : ''}`);
        }
        lines.push(...text, '');
        listed += p.count;
      }
      if (n > listed) {
        // The job summary lists findings, not these fingerprints, so the rest are counted as findings.
        lines.push(`${plural(n - listed, 'more proven finding')} ${n - listed === 1 ? 'is' : 'are'} not listed here. The job summary lists every proven finding.`, '');
      }
      if (goneLines.length > 0) {
        lines.push('No longer proven on this run:', '', ...goneLines, '');
        // A finding in code this run did not exercise was not tested, so its absence is not a fix.
        if (partialReach(result)) lines.push('**Part of what was in scope was not exercised on this run,** so a finding no longer proven may not have been tested. The job summary says what was not exercised.', '');
      }
    } else {
      const all = [...gone];
      const retested = all.length > 0 && unnamed === 0 && all.every(([fp, g]) => testedAgain(was.get(fp), g));
      const heading = !retested
        ? 'nothing proven on this run, and the earlier findings were not all tested again'
        : all.every(([fp, g]) => g.sure && !otherEngine(was.get(fp), g))
          ? 'the earlier findings no longer prove'
          : 'nothing proven on this run';
      lines.push(`### Achilles security: ${heading}`, '', ...goneLines, '');
      const warning = reachWarning(result);
      if (warning !== null) lines.push(`**${warning.lead}** ${warning.why}`, '');
      else if (partialReach(result)) lines.push('**Part of what was in scope was not exercised on this run.** The job summary says what.', '');
      lines.push(nothingProvenText(securityClaims(result)?.total), '');
    }
    lines.push(`${where}${commit} Achilles edits this comment in place on each run.`, '');
    return lines.join('\n');
  };
  // Words are left out before a fingerprint is, and the count is never cut.
  let body = '';
  for (const [maxListed, maxRemembered] of SIZES) {
    body = write(maxListed, maxRemembered);
    if (body.length <= MAX_BODY) break;
  }
  // A cut above can leave half of a surrogate pair, which is not text GitHub has to accept.
  return body.replace(/\p{Cs}/gu, '\ufffd');
}

/** One GitHub API request. Returns `{ status, json }`; a network failure is `{ status: 0, said }`. */
async function call(fetch, url, { method = 'GET', token, body, timeoutMs }) {
  try {
    const response = await fetch(url, {
      method,
      redirect: 'error',
      signal: AbortSignal.timeout(timeoutMs),
      headers: {
        accept: 'application/vnd.github+json',
        authorization: `Bearer ${token}`,
        'x-github-api-version': '2022-11-28',
        'user-agent': 'credda-action',
        ...(body === undefined ? {} : { 'content-type': 'application/json' }),
      },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    const raw = await response.text().catch(() => '');
    let json = null;
    try {
      json = raw === '' ? null : JSON.parse(raw);
    } catch {
      json = null;
    }
    // GitHub answers a rate limit with 403 or 429, and names it in one of these ways.
    const limited = (response.status === 403 || response.status === 429) &&
      (response.headers.get('x-ratelimit-remaining') === '0' || response.headers.has('retry-after') || /rate limit/i.test(String(json?.message ?? '')));
    return { status: response.status, json, limited };
  } catch (error) {
    const code = error?.cause?.code ?? error?.code;
    return { status: 0, said: `${error?.name ?? 'Error'}${code ? ` ${code}` : ''}` };
  }
}

function refused(what, r) {
  // 'read' is the list of comments, not Credda's comment, which may not exist yet.
  const lead = what === 'read' ? "The pull request's comments could not be read, so no comment was posted" : `The pull request comment was not ${what}`;
  if (r.status === 0) return `${lead}: the request to GitHub failed (${oneLine(r.said).slice(0, 80)}). This run is unaffected.`;
  const why = r.limited
    ? ' That is a rate limit on this token, not a missing permission. The next run tries again.'
    : r.status === 403 || r.status === 404
    ? ' The workflow needs `pull-requests: write` in its permissions block.'
    : '';
  return `${lead}: GitHub answered ${r.status}.${why} This run is unaffected.`;
}

/** The bot every workflow's own GITHUB_TOKEN writes as. */
const ACTIONS_BOT = 'github-actions[bot]';

/** Who this token writes as, or null when GitHub does not say. GraphQL answers for an app's token too, and REST only for a person's. */
async function whoAmI(fetch, api, opts) {
  const asked = await call(fetch, `${api.replace(/\/v3$/, '')}/graphql`, { ...opts, method: 'POST', body: { query: '{ viewer { login } }' } });
  if (typeof asked.json?.data?.viewer?.login === 'string') return asked.json.data.viewer.login;
  const me = await call(fetch, `${api}/user`, opts);
  return me.status === 200 && typeof me.json?.login === 'string' ? me.json.login : null;
}

/**
 * Whether the comment is this token's own, so that its hidden lines can be believed.
 * GitHub is asked only when the writer is not github-actions. When it does not
 * say, a bot's comment is taken as ours: another one would be posted on every run.
 */
async function isOurs(comment, viewer, ask) {
  const login = String(comment.user?.login ?? '');
  const bot = comment.user?.type === 'Bot';
  if (bot && login === ACTIONS_BOT) return true;
  if (viewer.login === undefined) viewer.login = await ask();
  if (viewer.login === null) return bot;
  return bot ? login.replace(/\[bot\]$/, '') === viewer.login.replace(/\[bot\]$/, '') : login === viewer.login;
}

/**
 * The oldest Achilles comment on the pull request: MARKER on its first line, and
 * written by us. When there is none, the oldest that begins with MARKER_BEFORE.
 * Returns `{ comment }` (null when there is none) or `{ failed }`, a line.
 */
async function findComment(fetch, api, where, opts, viewer) {
  let before = null;
  for (let page = 1; page <= MAX_PAGES; page += 1) {
    const r = await call(fetch, `${api}/repos/${where}/comments?per_page=100&page=${page}`, opts);
    if (r.status !== 200 || !Array.isArray(r.json)) return { failed: refused('read', r), answer: r };
    for (const c of r.json) {
      if (typeof c?.body !== 'string' || !Number.isInteger(c?.id)) continue;
      const now = c.body.startsWith(MARKER);
      if (!now && (before !== null || !c.body.startsWith(MARKER_BEFORE))) continue;
      if (!(await isOurs(c, viewer, () => whoAmI(fetch, api, opts)))) continue;
      if (now) return { comment: c };
      before = c;
    }
    if (r.json.length < 100) return { comment: before };
  }
  if (before !== null) return { comment: before };
  // Posting without knowing would add one more comment on every run.
  return { failed: `No comment was posted: this pull request has ${MAX_PAGES * 100} comments or more, and the Achilles comment is not among the first ${MAX_PAGES * 100}. The findings are on the job summary.` };
}

/**
 * Posts, edits or leaves alone Credda's one comment on a pull request.
 * Returns `{ action, line }`: action is 'posted', 'updated', 'unchanged',
 * 'none' (nothing to say) or 'failed'. Never throws.
 *
 * GitHub has no way to edit a comment only if nobody else did. Two jobs that end at
 * the same moment can each post one, or write over what the other just wrote. So
 * after a write this waits `settleMs` or more, reads again and, when this job's own
 * record is not in the oldest comment, writes it there too. A comment this call
 * posted beside an older one is deleted once its findings are in that one. When
 * other jobs still wrote over this one at the end, the line says so.
 */
export async function syncSecurityComment({ fetch, apiUrl, token, repository, number, result, runUrl, headSha = '', job = jobFrom(process.env), timeoutMs = TIMEOUT_MS, settleMs = SETTLE_MS }) {
  try {
    if (!token) return { action: 'failed', line: 'The pull request comment was not posted: no GitHub token reached this step. This run is unaffected.' };
    if (!/^[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+$/.test(String(repository))) return { action: 'failed', line: 'The pull request comment was not posted: GITHUB_REPOSITORY is not owner/name. This run is unaffected.' };
    const api = String(apiUrl || 'https://api.github.com').replace(/\/+$/, '');
    const opts = { token, timeoutMs };
    const where = `${repository}/issues/${number}`;
    const viewer = {};
    const mine = provenEntries(result, repository);
    let posted = null;
    // What this run wrote, as its line says it. `sent` is the same for a write GitHub gave no clear answer to.
    let done = null;
    let sent = null;
    let spare = 1;
    const again = (r, gone = false) => (r.status === 0 || r.status >= 500 || gone) && (spare -= 1) >= 0;
    /** How this ends when the comment does not hold what this job wrote. */
    const writtenOver = () =>
      done === null || mine.length === 0 ? done : { action: 'failed', line: 'Other jobs wrote over the Achilles comment on the pull request at the same moment, so it may not list what this job proved. The job summary does. This run is unaffected.' };

    for (let round = 0; round < MAX_ROUNDS; round += 1) {
      if (round > 0) await settle(round, settleMs);
      const found = await findComment(fetch, api, where, opts, viewer);
      if (found.failed !== undefined) {
        // What was written stands. Only the look after it failed.
        if (done !== null) return done;
        if (found.answer !== undefined && again(found.answer)) continue;
        return { action: 'failed', line: found.failed };
      }
      const earlier = found.comment;
      if ((done ?? sent) !== null && earlier !== null && holds(earlier.body, job, runUrl, mine, done !== null)) {
        if (posted !== null && posted !== earlier.id) await call(fetch, `${api}/repos/${repository}/issues/comments/${posted}`, { ...opts, method: 'DELETE' });
        return done ?? sent;
      }

      const body = commentBody({ result, earlier: earlier === null ? null : earlier.body, runUrl, headSha, repository, job });
      if (body === null) return { action: 'none', line: 'No exploit proved a finding and there is no earlier Achilles comment, so nothing was posted on the pull request.' };
      if (earlier === null) {
        // Posted a moment ago and not listed yet. Posting again would make two.
        if (posted !== null) return done;
        const said = { action: 'posted', line: `Posted the Achilles comment on pull request #${number}.` };
        const r = await call(fetch, `${api}/repos/${where}/comments`, { ...opts, method: 'POST', body: { body } });
        if (r.status === 201) {
          posted = r.json?.id ?? null;
          done = said;
        } else if (again(r)) sent = said;
        else return { action: 'failed', line: refused('posted', r) };
        continue;
      }
      if (earlier.body === body) {
        if (done !== null) return done;
        if (later(readJobs(body).get(job.key)?.run, job.run)) {
          return { action: 'unchanged', line: 'A newer run of this job wrote the Achilles comment on the pull request, so this older run left it as it is. What this run found is on its job summary.' };
        }
        const others = mine.length === 0 && readHidden(body).proven.length > 0;
        return { action: 'unchanged', line: others ? 'This job proved nothing. The Achilles comment on the pull request holds what another job proved, so it was left as it is.' : 'The Achilles comment on the pull request already says this.' };
      }
      const said = { action: 'updated', line: `Updated the Achilles comment on pull request #${number}.` };
      const r = await call(fetch, `${api}/repos/${repository}/issues/comments/${earlier.id}`, { ...opts, method: 'PATCH', body: { body } });
      if (r.status === 200) done = said;
      // 404 is a comment that a person, or another job, deleted after it was read here.
      else if (again(r, r.status === 404)) sent = said;
      else return writtenOver() ?? { action: 'failed', line: refused('updated', r) };
    }
    return writtenOver();
  } catch (error) {
    return { action: 'failed', line: `The pull request comment was not posted: ${oneLine(error?.name ?? 'Error')}. This run is unaffected.` };
  }
}

/** Whether a comment holds what this job wrote in this run: its record, with every finding it proved. */
function holds(body, job, runUrl, entries, wrote) {
  const j = readJobs(body).get(job.key);
  // A job with nothing proven and nothing gone keeps no record, and has nothing to lose once it wrote.
  if (j === undefined) return wrote && entries.length === 0;
  const has = (max) => entries.slice(0, max).every((e) => j.proven.has(e.fingerprint));
  return j.run === (job.run || runUrl) && (has(MAX_REMEMBERED) || (countOf(j) < j.total && has(SIZES.at(-1)[1])));
}
