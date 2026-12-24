// One proven pull request comment, or none, for `mode: security`.
//
// The rules, in the order they are checked:
//   * Off by default. `pr-comment: true` turns it on, and only a `pull_request`
//     event has a pull request to comment on. Any other event says why in one
//     log line and makes no request.
//   * Never on a fork's pull request. GitHub gives that job a read-only token,
//     so a post would fail; the run says why and makes no request.
//   * One comment per pull request, found by MARKER on its first line and
//     written by a bot (or by the token's own user, for a personal token). A
//     person who pastes the marker into their own comment does not make it ours.
//   * On a run that compared the pull request with its base, only the findings
//     the pull request introduced are listed. The others are counted, with the
//     reason, so "not listed" is never read as "not proven". A run that could
//     not compare lists every proven finding and says so.
//   * Only PROVEN findings are listed. A clean run with no earlier comment
//     posts nothing. A clean run with an earlier comment edits it to say the
//     earlier findings no longer prove.
//   * It never fails the job. One attempt per request, a 10 s timeout, no
//     redirects. Every failure is one line, and nothing here throws.
//
// The token is never in a returned line: only status codes and this file's own
// words are.
//
// Everything here is a function of values plus a `fetch` handed in, so
// .github/pr-comment.test.mjs runs it against a fake GitHub API.

import { createHash } from 'node:crypto';

import { codeSpan, comparison, findingPackage, nothingProvenText, oneLine, packageWords, partialReach, plain, reachWarning, securityClaims, siteText } from './findings.mjs';

/** The hidden first line that names Credda's comment. */
export const MARKER = '<!-- credda:security -->';

const TIMEOUT_MS = 10_000;
/** The most comment pages read: 10 pages of 100. */
const MAX_PAGES = 10;
/** The most fingerprints listed in full. The rest are counted and left on the job summary. */
export const MAX_LISTED = 20;
/** The most fingerprints the hidden lines carry. */
const MAX_REMEMBERED = 50;

const FINGERPRINT = /^csec-[0-9a-f]{16}$/;

/**
 * A finding's fingerprint: one token from its class, its package, its file and
 * its function. Not its line number, so a finding that moves down a file when
 * code is added above it keeps its fingerprint. Two findings of one class in
 * one file and function share one.
 */
export function securityFingerprint(finding, result) {
  const parts = [
    String(finding?.class ?? ''),
    findingPackage(finding, result),
    String(finding?.site?.file ?? ''),
    typeof finding?.fuzz?.function === 'string' ? finding.fuzz.function : '',
  ];
  return `csec-${createHash('sha256').update(parts.join('\n')).digest('hex').slice(0, 16)}`;
}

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
 * The proven findings, one entry per fingerprint, in the engine's order.
 * `count` is how many proven findings share the fingerprint.
 */
export function provenEntries(result, findings = Array.isArray(result?.findings) ? result.findings : []) {
  const byFp = new Map();
  for (const f of findings) {
    const fp = securityFingerprint(f, result);
    const seen = byFp.get(fp);
    if (seen) seen.count += 1;
    else byFp.set(fp, { fingerprint: fp, finding: f, count: 1 });
  }
  return [...byFp.values()];
}

/**
 * The findings the comment lists: with a comparison the engine wrote and that
 * matches its own findings, those it names in `attribution.comment`, introduced
 * by this pull request and proven by a witness. Otherwise every proven finding.
 */
export function commentFindings(result) {
  const findings = Array.isArray(result?.findings) ? result.findings : [];
  const record = comparison(result);
  if (record === null) return findings;
  const ids = new Set(Array.isArray(record.comment) ? record.comment.map(String) : []);
  return findings.filter((f) => ids.has(String(f?.id)));
}

/** Why a compared finding is not listed: `older`, `unsure`, or `claim` when no witness proved it. */
function unlistedReason(finding) {
  const label = finding?.attribution?.label;
  // The engine leaves an INTRODUCED finding out of its list for one reason only: no witness proved it.
  if (finding?.oracle === 'claim' || label === 'INTRODUCED') return 'claim';
  return label === 'PRE_EXISTING' ? 'older' : 'unsure';
}

/** The fingerprints in a comment's hidden lines: `proven` this comment listed and `gone` it said no longer prove. */
export function readHidden(body) {
  const read = (name) => {
    const m = String(body ?? '').match(new RegExp(`^<!-- credda:${name}((?: [a-z0-9-]+)*) -->$`, 'm'));
    return m ? m[1].trim().split(' ').filter((t) => FINGERPRINT.test(t)) : [];
  };
  return { proven: read('proven'), gone: read('gone') };
}

/** What an earlier comment remembered of each fingerprint: its class, and the last head commit it was proven on ('' when unknown). */
export function readWas(body) {
  const was = new Map();
  for (const m of String(body ?? '').matchAll(/^<!-- credda:was (csec-[0-9a-f]{16}) ([A-Z][A-Z0-9_]{0,63})(?: ([0-9a-f]{40}))? -->$/gm)) was.set(m[1], { cls: m[2], sha: m[3] ?? '' });
  return was;
}

/** Whether this run tested `cls` again and found nothing: at least one check of it ran, and every one came back CLEAN. */
function ranClean(result, cls) {
  const probes = (Array.isArray(result?.probes) ? result.probes : []).filter((p) => p?.class === cls);
  return probes.length > 0 && probes.every((p) => p.verdict === 'CLEAN');
}

/** One finding that was proven before and is not proven now: both commits, and whether it was really tested again. */
function goneLine(fp, was, result, headSha, claimed) {
  const on = headSha ? `commit \`${headSha.slice(0, 7)}\`` : 'this run';
  const before = was ? `**${was.cls}** (\`${fp}\`) was proven on ${was.sha ? `commit \`${was.sha.slice(0, 7)}\`` : 'an earlier commit'}.` : `\`${fp}\` was proven on an earlier commit.`;
  if (claimed) return `- ${before} On ${on} it was found again, but no witness proved it.`;
  if (was && ranClean(result, was.cls)) return `- ${before} On ${on} every ${was.cls} check ran and none proved it.`;
  return `- ${before} On ${on} it was not proven, but its check did not run to a clean result, so this does not show it is fixed.`;
}

const hiddenLine = (name, fps) => `<!-- credda:${name}${fps.slice(0, MAX_REMEMBERED).map((f) => ` ${f}`).join('')} -->`;
const plural = (n, one) => `${n} ${one}${n === 1 ? '' : 's'}`;

/** One finding as a list item. Text from the scanned repository is a code span or escaped. */
function entryLines({ fingerprint, finding, count }, result) {
  const cls = /^[A-Z][A-Z0-9_]{0,63}$/.test(String(finding.class)) ? finding.class : 'UNNAMED_CLASS';
  const cwe = /^CWE-[0-9]{1,5}$/.test(String(finding.cwe)) ? ` (${finding.cwe})` : '';
  const site = siteText(finding.site, (s) => codeSpan(oneLine(s).slice(0, 200)));
  const fn = typeof finding.fuzz?.function === 'string' && finding.fuzz.function !== '' ? ` through ${codeSpan(oneLine(finding.fuzz.function).slice(0, 120))}` : '';
  const pkg = packageWords(oneLine(findingPackage(finding, result)).slice(0, 200), codeSpan);
  const lines = [`- **${cls}**${cwe}${site ? ` ${site}` : ''}${fn}${pkg ? ` ${pkg}` : ''}`, `  Fingerprint \`${fingerprint}\`${count > 1 ? `, shared by ${count} proven findings` : ''}.`];
  if (finding.sentence) lines.push(`  ${plain(String(finding.sentence).replace(/^Error: /, ''), 500)}`);
  return lines;
}

/**
 * The comment body, or null when there is nothing to say: no proven finding
 * and no earlier comment. `earlier` is the earlier comment's body, or null.
 * `compare` is what run.mjs knows of the comparison with the base: null when
 * there was none to make, otherwise `{ why }`, empty when it ran.
 */
export function commentBody({ result, earlier, runUrl, headSha, compare = null }) {
  const all = Array.isArray(result?.findings) ? result.findings : [];
  const shown = compare !== null && compare.why === '' ? commentFindings(result) : all;
  const entries = provenEntries(result, shown);
  const now = entries.map((e) => e.fingerprint);
  if (entries.length === 0 && earlier === null) return null;
  const before = earlier === null ? { proven: [], gone: [] } : readHidden(earlier);
  const unlisted = all.filter((f) => !shown.includes(f)).map((f) => ({ finding: f, fp: securityFingerprint(f, result), why: unlistedReason(f) }));
  const has = (why) => unlisted.filter((u) => u.why === why);
  const [older, unsure, claims] = [has('older'), has('unsure'), has('claim')];
  const stillProven = [...unsure, ...older];
  const earlierFps = [...new Set([...before.proven, ...before.gone])].filter((f) => !now.includes(f));
  // Listed before, proven again, and not listed now: never "no longer proven".
  const still = earlierFps.flatMap((fp) => stillProven.find((u) => u.fp === fp) ?? []);
  const gone = earlierFps.filter((fp) => !still.some((u) => u.fp === fp));
  const commit = headSha ? ` The pull request's head was \`${headSha.slice(0, 7)}\` when this run started.` : '';
  const where = `The full report is on the job summary of [this run](${runUrl}).`;
  const was = earlier === null ? new Map() : readWas(earlier);
  for (const e of entries) was.set(e.fingerprint, { cls: String(e.finding.class), sha: headSha ?? '' });
  for (const u of still) was.set(u.fp, { cls: String(u.finding.class), sha: headSha ?? '' });
  const provenNow = [...now, ...still.map((u) => u.fp)];
  const remembered = [...provenNow, ...gone].slice(0, MAX_REMEMBERED).flatMap((fp) => {
    const w = was.get(fp);
    return w && /^[A-Z][A-Z0-9_]{0,63}$/.test(w.cls) ? [`<!-- credda:was ${fp} ${w.cls}${w.sha ? ` ${w.sha}` : ''} -->`] : [];
  });
  const goneLines = gone.slice(0, MAX_LISTED).map((fp) => goneLine(fp, was.get(fp), result, headSha, claims.some((u) => u.fp === fp)));
  if (gone.length > MAX_LISTED) goneLines.push(`- and ${gone.length - MAX_LISTED} more.`);
  const retested = gone.length > 0 && gone.every((fp) => was.has(fp) && ranClean(result, was.get(fp).cls));
  const stillLines = still.slice(0, MAX_LISTED).map((u) => `- **${/^[A-Z][A-Z0-9_]{0,63}$/.test(String(u.finding.class)) ? u.finding.class : 'UNNAMED_CLASS'}** (\`${u.fp}\`) is still proven. ${
    u.why === 'older' ? 'It was not introduced by this pull request.' : 'This run could not tell whether this pull request introduced it.'}`);
  if (still.length > MAX_LISTED) stillLines.push(`- and ${still.length - MAX_LISTED} more.`);
  if (stillLines.length > 0) stillLines.unshift('Listed before and still proven:', '');
  // Counted, never listed: "not listed" must not be read as "not proven".
  const notListed = [];
  // The engine's word is about the class in the package, not the one line of code (see findingGroups in findings.mjs).
  if (older.length > 0) notListed.push(`${plural(older.length, 'proven finding')} ${older.length === 1 ? 'is' : 'are'} older: the base has a proven finding of the same class in the same package.`);
  if (unsure.length > 0) notListed.push(`For ${plural(unsure.length, 'proven finding')} this run could not tell whether this pull request introduced ${unsure.length === 1 ? 'it' : 'them'}.`);
  if (notListed.length > 0) notListed.push(`${stillProven.length === 1 ? 'It is' : 'They are'} on the job summary and not listed here.`);
  const lines = [MARKER, hiddenLine('proven', provenNow), hiddenLine('gone', gone), ...remembered, ''];
  if (entries.length > 0) {
    const introduced = compare !== null && compare.why === '';
    lines.push(`### Achilles security: ${plural(shown.length, 'proven finding')}${introduced ? ' introduced by this pull request' : ''}`, '');
    if (compare !== null && !introduced) lines.push(`**Not compared with the base,** so a finding below may be older than this pull request. ${compare.why}`, '');
    lines.push('Each finding below was proven by running an exploit in a container with no network. Patterns no exploit proved are not listed.', '');
    for (const e of entries.slice(0, MAX_LISTED)) lines.push(...entryLines(e, result), '');
    if (entries.length > MAX_LISTED) {
      // The job summary lists findings, not these fingerprints, so the rest are counted as findings.
      const rest = entries.slice(MAX_LISTED).reduce((n, e) => n + e.count, 0);
      lines.push(`${plural(rest, 'more proven finding')} ${rest === 1 ? 'is' : 'are'} not listed here. The job summary lists every proven finding.`, '');
    }
    if (stillLines.length > 0) lines.push(...stillLines, '');
    if (gone.length > 0) {
      lines.push('No longer proven on this run:', '', ...goneLines, '');
      // A finding in code this run did not exercise was not tested, so its absence is not a fix.
      if (partialReach(result)) lines.push('**Part of what was in scope was not exercised on this run,** so a finding no longer proven may not have been tested. The job summary says what was not exercised.', '');
    }
    if (notListed.length > 0) lines.push(notListed.join(' '), '');
  } else if (stillProven.length > 0) {
    // Something is proven, so nothing here may read as a clean run.
    lines.push(`### Achilles security: ${plural(stillProven.length, 'proven finding')}, none ${unsure.length > 0 ? 'shown to be introduced' : 'introduced'} by this pull request`, '');
    lines.push(notListed.join(' '), '');
    if (stillLines.length > 0) lines.push(...stillLines, '');
    if (goneLines.length > 0) lines.push('No longer proven on this run:', '', ...goneLines, '');
    if (partialReach(result)) lines.push('**Part of what was in scope was not exercised on this run.** The job summary says what.', '');
  } else {
    lines.push(retested ? '### Achilles security: the earlier findings no longer prove' : '### Achilles security: nothing proven on this run, and the earlier findings were not all tested again', '');
    lines.push(...(gone.length > 0 ? goneLines : ['An earlier run listed findings here. On this run no exploit proved them again.']), '');
    const warning = reachWarning(result);
    if (warning !== null) lines.push(`**${warning.lead}** ${warning.why}`, '');
    else if (partialReach(result)) lines.push('**Part of what was in scope was not exercised on this run.** The job summary says what.', '');
    lines.push(nothingProvenText(Math.max(securityClaims(result)?.total ?? 0, claims.length)), '');
  }
  lines.push(`${where}${commit} Achilles edits this comment in place on each run.`, '');
  return lines.join('\n');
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
    return { status: response.status, json };
  } catch (error) {
    const code = error?.cause?.code ?? error?.code;
    return { status: 0, said: `${error?.name ?? 'Error'}${code ? ` ${code}` : ''}` };
  }
}

function refused(what, r) {
  // 'read' is the list of comments, not Credda's comment, which may not exist yet.
  const lead = what === 'read' ? "The pull request's comments could not be read, so no comment was posted" : `The pull request comment was not ${what}`;
  if (r.status === 0) return `${lead}: the request to GitHub failed (${oneLine(r.said).slice(0, 80)}). This run is unaffected.`;
  const why = r.status === 403 || r.status === 404
    ? ' The workflow needs `pull-requests: write` in its permissions block.'
    : '';
  return `${lead}: GitHub answered ${r.status}.${why} This run is unaffected.`;
}

/**
 * Posts, edits or leaves alone Credda's one comment on a pull request.
 * Returns `{ action, line }`: action is 'posted', 'updated', 'unchanged',
 * 'none' (nothing to say) or 'failed'. Never throws.
 */
export async function syncSecurityComment({ fetch, apiUrl, token, repository, number, result, runUrl, headSha = '', compare = null, timeoutMs = TIMEOUT_MS }) {
  try {
    if (!token) return { action: 'failed', line: 'The pull request comment was not posted: no GitHub token reached this step. This run is unaffected.' };
    if (!/^[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+$/.test(String(repository))) return { action: 'failed', line: 'The pull request comment was not posted: GITHUB_REPOSITORY is not owner/name. This run is unaffected.' };
    const api = String(apiUrl || 'https://api.github.com').replace(/\/+$/, '');
    const opts = { token, timeoutMs };

    // Find the earlier comment: the marker on its first line, written by a bot or
    // by this token's own user. The token's user is asked for only when a marker
    // comment by a person exists; GITHUB_TOKEN cannot answer it, and need not.
    let earlier = null;
    let viewer;
    for (let page = 1; page <= MAX_PAGES && earlier === null; page += 1) {
      const r = await call(fetch, `${api}/repos/${repository}/issues/${number}/comments?per_page=100&page=${page}`, opts);
      if (r.status !== 200 || !Array.isArray(r.json)) return { action: 'failed', line: refused('read', r) };
      for (const c of r.json) {
        if (typeof c?.body !== 'string' || !c.body.startsWith(MARKER) || !Number.isInteger(c?.id)) continue;
        if (c.user?.type !== 'Bot') {
          if (viewer === undefined) {
            const me = await call(fetch, `${api}/user`, opts);
            viewer = me.status === 200 && typeof me.json?.login === 'string' ? me.json.login : null;
          }
          if (viewer === null || c.user?.login !== viewer) continue;
        }
        earlier = c;
        break;
      }
      if (r.json.length < 100) break;
    }

    const body = commentBody({ result, earlier: earlier === null ? null : earlier.body, runUrl, headSha, compare });
    if (body === null && (result?.findings ?? []).length > 0) return { action: 'none', line: 'No proven finding was shown to be introduced by this pull request and there is no earlier Achilles comment, so nothing was posted. The job summary lists what was proven.' };
    if (body === null) return { action: 'none', line: 'No exploit proved a finding and there is no earlier Achilles comment, so nothing was posted on the pull request.' };
    if (earlier !== null) {
      if (earlier.body === body) return { action: 'unchanged', line: 'The Achilles comment on the pull request already says this.' };
      const r = await call(fetch, `${api}/repos/${repository}/issues/comments/${earlier.id}`, { ...opts, method: 'PATCH', body: { body } });
      if (r.status !== 200) return { action: 'failed', line: refused('updated', r) };
      return { action: 'updated', line: `Updated the Achilles comment on pull request #${number}.` };
    }
    const r = await call(fetch, `${api}/repos/${repository}/issues/${number}/comments`, { ...opts, method: 'POST', body: { body } });
    if (r.status !== 201) return { action: 'failed', line: refused('posted', r) };
    return { action: 'posted', line: `Posted the Achilles comment on pull request #${number}.` };
  } catch (error) {
    return { action: 'failed', line: `The pull request comment was not posted: ${oneLine(error?.name ?? 'Error')}. This run is unaffected.` };
  }
}
