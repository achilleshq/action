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

import { codeSpan, detailsHidden, findingPackage, lostPackages, lostText, nothingProvenText, oneLine, packageWords, partialReach, plain, reachWarning, securityClaims, siteText } from './findings.mjs';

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

/** A token for a class and nothing else, for a comment whose details are hidden. */
const classFingerprint = (cls) => `csec-${createHash('sha256').update(`class only\n${String(cls ?? '')}`).digest('hex').slice(0, 16)}`;

/**
 * A finding's fingerprint: one token from its class, its package, its file and
 * its function. Not its line number, so a finding that moves down a file when
 * code is added above it keeps its fingerprint. Two findings of one class in
 * one file and function share one.
 *
 * With the details hidden it is made from the class alone. Exported names are few and public, so a hash of one could
 * be found by trying them all.
 */
export function securityFingerprint(finding, result) {
  if (detailsHidden(result)) return classFingerprint(finding?.class);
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
export function provenEntries(result) {
  const findings = Array.isArray(result?.findings) ? result.findings : [];
  const byFp = new Map();
  for (const f of findings) {
    const fp = securityFingerprint(f, result);
    const seen = byFp.get(fp);
    if (seen) seen.count += 1;
    else byFp.set(fp, { fingerprint: fp, finding: f, count: 1 });
  }
  return [...byFp.values()];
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

/**
 * Whether this run tested `cls` again and found nothing: at least one check of it ran, and every one came back CLEAN.
 * Never when a package's scan has no result: it lists no check, and the finding may have been in it.
 */
function ranClean(result, cls) {
  if (lostPackages(result).length > 0) return false;
  const probes = (Array.isArray(result?.probes) ? result.probes : []).filter((p) => p?.class === cls);
  return probes.length > 0 && probes.every((p) => p.verdict === 'CLEAN');
}

/** One finding that was proven before and is not proven now: both commits, and whether it was really tested again. */
function goneLine(fp, was, result, headSha) {
  const on = headSha ? `commit \`${headSha.slice(0, 7)}\`` : 'this run';
  const before = was ? `**${was.cls}** (\`${fp}\`) was proven on ${was.sha ? `commit \`${was.sha.slice(0, 7)}\`` : 'an earlier commit'}.` : `\`${fp}\` was proven on an earlier commit.`;
  if (was && ranClean(result, was.cls)) return `- ${before} On ${on} every ${was.cls} check ran and none proved it.`;
  return `- ${before} On ${on} it was not proven, but its check did not run to a clean result, so this does not show it is fixed.`;
}

const hiddenLine = (name, fps) => `<!-- credda:${name}${fps.slice(0, MAX_REMEMBERED).map((f) => ` ${f}`).join('')} -->`;
const plural = (n, one) => `${n} ${one}${n === 1 ? '' : 's'}`;

/** One finding as a list item. Text from the scanned repository is a code span or escaped. */
function entryLines({ fingerprint, finding, count }, result) {
  const cls = /^[A-Z][A-Z0-9_]{0,63}$/.test(String(finding.class)) ? finding.class : 'UNNAMED_CLASS';
  const cwe = /^CWE-[0-9]{1,5}$/.test(String(finding.cwe)) ? ` (${finding.cwe})` : '';
  if (detailsHidden(result)) return [`- **${cls}**${cwe}: ${plural(count, 'proven finding')}`];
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
 */
export function commentBody({ result, earlier, runUrl, headSha }) {
  const entries = provenEntries(result);
  const now = entries.map((e) => e.fingerprint);
  if (entries.length === 0 && earlier === null) return null;
  const hidden = detailsHidden(result);
  const before = earlier === null ? { proven: [], gone: [] } : readHidden(earlier);
  const was = earlier === null ? new Map() : readWas(earlier);
  let past = [...before.proven, ...before.gone];
  if (hidden) {
    // An earlier comment can carry fingerprints made from a file and a function. Each becomes the one of its class, and
    // one whose class the comment did not say is left out.
    for (const [, w] of [...was]) was.set(classFingerprint(w.cls), w);
    past = past.flatMap((fp) => (was.has(fp) ? [classFingerprint(was.get(fp).cls)] : []));
  }
  // The other way round, an earlier comment made with the details hidden names a class. It is not gone while the class is proven.
  const provenClass = new Set(entries.map((e) => classFingerprint(e.finding.class)));
  const gone = [...new Set(past)].filter((f) => !now.includes(f) && !provenClass.has(f));
  const commit = headSha ? ` The pull request's head was \`${headSha.slice(0, 7)}\` when this run started.` : '';
  // The summary has a section on where the details are only when the run has some (whereDetailsAre in exploit-details.mjs).
  const hasDetails = entries.length > 0 || (securityClaims(result)?.total ?? 0) > 0 || (Array.isArray(result?.unprovenByDesign) && result.unprovenByDesign.length > 0);
  const where = hidden
    ? hasDetails
      ? `${entries.length > 0 ? 'The function, the input and the exploit are not in this comment.' : 'The details of a run are not in this comment.'} The job summary of [this run](${runUrl}) says where they are.`
      : `The job summary of [this run](${runUrl}) says what the run reached.`
    : `The full report is on the job summary of [this run](${runUrl}).`;
  for (const e of entries) was.set(e.fingerprint, { cls: String(e.finding.class), sha: headSha ?? '' });
  const remembered = [...now, ...gone].slice(0, MAX_REMEMBERED).flatMap((fp) => {
    const w = was.get(fp);
    return w && /^[A-Z][A-Z0-9_]{0,63}$/.test(w.cls) ? [`<!-- credda:was ${fp} ${w.cls}${w.sha ? ` ${w.sha}` : ''} -->`] : [];
  });
  const goneLines = gone.slice(0, MAX_LISTED).map((fp) => goneLine(fp, was.get(fp), result, headSha));
  if (gone.length > MAX_LISTED) goneLines.push(`- and ${gone.length - MAX_LISTED} more.`);
  const retested = gone.length > 0 && gone.every((fp) => was.has(fp) && ranClean(result, was.get(fp).cls));
  const lines = [MARKER, hiddenLine('proven', now), hiddenLine('gone', gone), ...remembered, ''];
  const notScanned = lostText(result) === '' ? [] : [lostText(result), ''];
  if (entries.length > 0) {
    const n = (result.findings ?? []).length;
    lines.push(`### Achilles security: ${plural(n, 'proven finding')}`, '');
    lines.push('Each finding below was proven by running an exploit in a container with no network. Patterns no exploit proved are not listed.', '', ...notScanned);
    for (const e of entries.slice(0, MAX_LISTED)) lines.push(...entryLines(e, result), '');
    if (entries.length > MAX_LISTED) {
      // The job summary lists findings, not these fingerprints, so the rest are counted as findings.
      const rest = entries.slice(MAX_LISTED).reduce((n, e) => n + e.count, 0);
      lines.push(`${plural(rest, 'more proven finding')} ${rest === 1 ? 'is' : 'are'} not listed here. The job summary lists every proven finding.`, '');
    }
    if (gone.length > 0) {
      lines.push('No longer proven on this run:', '', ...goneLines, '');
      // A finding in code this run did not exercise was not tested, so its absence is not a fix.
      if (partialReach(result)) lines.push('**Part of what was in scope was not exercised on this run,** so a finding no longer proven may not have been tested. The job summary says what was not exercised.', '');
    }
  } else {
    lines.push(retested ? '### Achilles security: the earlier findings no longer prove' : '### Achilles security: nothing proven on this run, and the earlier findings were not all tested again', '', ...notScanned);
    lines.push(...(gone.length > 0 ? goneLines : ['An earlier run listed findings here. On this run no exploit proved them again.']), '');
    const warning = reachWarning(result);
    if (warning !== null) lines.push(`**${warning.lead}** ${warning.why}`, '');
    else if (partialReach(result)) lines.push('**Part of what was in scope was not exercised on this run.** The job summary says what.', '');
    lines.push(nothingProvenText(securityClaims(result)?.total), '');
  }
  lines.push(`${where}${commit} Achilles edits this comment in place on each run.`, '');
  return lines.join('\n');
}

/** One GitHub API request. Returns `{ status, json }`; a network failure is `{ status: 0, said }`. Never throws. */
export async function githubCall(fetch, url, { method = 'GET', token, body, timeoutMs }) {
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
export async function syncSecurityComment({ fetch, apiUrl, token, repository, number, result, runUrl, headSha = '', timeoutMs = TIMEOUT_MS }) {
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
      const r = await githubCall(fetch, `${api}/repos/${repository}/issues/${number}/comments?per_page=100&page=${page}`, opts);
      if (r.status !== 200 || !Array.isArray(r.json)) return { action: 'failed', line: refused('read', r) };
      for (const c of r.json) {
        if (typeof c?.body !== 'string' || !c.body.startsWith(MARKER) || !Number.isInteger(c?.id)) continue;
        if (c.user?.type !== 'Bot') {
          if (viewer === undefined) {
            const me = await githubCall(fetch, `${api}/user`, opts);
            viewer = me.status === 200 && typeof me.json?.login === 'string' ? me.json.login : null;
          }
          if (viewer === null || c.user?.login !== viewer) continue;
        }
        earlier = c;
        break;
      }
      if (r.json.length < 100) break;
    }

    const body = commentBody({ result, earlier: earlier === null ? null : earlier.body, runUrl, headSha });
    if (body === null) return { action: 'none', line: 'No exploit proved a finding and there is no earlier Achilles comment, so nothing was posted on the pull request.' };
    if (earlier !== null) {
      if (earlier.body === body) return { action: 'unchanged', line: 'The Achilles comment on the pull request already says this.' };
      const r = await githubCall(fetch, `${api}/repos/${repository}/issues/comments/${earlier.id}`, { ...opts, method: 'PATCH', body: { body } });
      if (r.status !== 200) return { action: 'failed', line: refused('updated', r) };
      return { action: 'updated', line: `Updated the Achilles comment on pull request #${number}.` };
    }
    const r = await githubCall(fetch, `${api}/repos/${repository}/issues/${number}/comments`, { ...opts, method: 'POST', body: { body } });
    if (r.status !== 201) return { action: 'failed', line: refused('posted', r) };
    return { action: 'posted', line: `Posted the Achilles comment on pull request #${number}.` };
  } catch (error) {
    return { action: 'failed', line: `The pull request comment was not posted: ${oneLine(error?.name ?? 'Error')}. This run is unaffected.` };
  }
}
