// Slack, Linear and Jira delivery for what `mode: security` proved.
//
// The rules are the ones notification.mjs states, kept:
//   * The customer's data goes only to destinations the customer configured. Nothing
//     here sends anything to Credda.
//   * Opt-in and off by default: action.yml skips each step unless its inputs are set.
//   * It can never fail the job. One attempt per request, a 10 s timeout, no
//     redirects, and every failure is one line. Nothing in this file throws to its caller.
//   * Secrets arrive only as inputs the customer mapped from their own secrets. They
//     are masked by integrate.mjs and scrubbed from every line this file returns.
//
// What is sent is what security.json already holds for each PROVEN finding: class,
// CWE, site, the probe's sentence and the exploit program. Unproven patterns are a
// count, labelled unproven, and never an issue. The sentence and the site come from
// the scanned repository, so each format escapes them.
//
// Everything here is a function of values plus a `fetch` handed in, so
// test/integrations.test.mjs runs it against a local HTTP server.

import { readFileSync } from 'node:fs';
import { isIP } from 'node:net';

import { aboutAnother, findingFacts, findingIdentity, groupByIdentity, legacyIssueFingerprint, sharedText, shown } from './finding-identity.mjs';
import {
  exercisedSentence,
  exploitLanguage,
  fenceFor,
  findingPackage,
  fixFor,
  markdownText,
  missedText,
  nothingProvenText,
  packageWords,
  PROVEN_WORDS,
  ranText,
  reachSummaryText,
  reachWarning,
  securityClaims,
  securityCounts,
  siteText,
  workspaceReach,
} from './findings.mjs';
import { decideNotification } from './notification.mjs';

const TIMEOUT_MS = 10_000;
export const LINEAR_API = 'https://api.linear.app/graphql';
/** Slack's limit on a section's text. */
export const SLACK_TEXT_LIMIT = 3000;
/**
 * The largest issue description sent. Jira Cloud refuses a field over 32,767
 * characters; this is measured on the JSON sent, which is longer than the text.
 * Linear gets the same cap.
 */
export const DESCRIPTION_LIMIT = 30_000;

/** Replaces every secret in a line, so no failure message can carry one. */
export function scrub(text, secrets) {
  let out = String(text);
  for (const secret of secrets) {
    if (typeof secret === 'string' && secret.length >= 4) out = out.split(secret).join('***');
  }
  return out;
}

/** Whether a host name or address is loopback, private, link-local or a bare intranet name. */
export function privateHost(hostname) {
  const host = hostname.replace(/^\[|\]$/g, '').toLowerCase().replace(/\.$/, '');
  if (isIP(host) === 4) {
    const [a, b] = host.split('.').map(Number);
    return a === 0 || a === 10 || a === 127 || (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 192 && b === 0) ||
      (a === 198 && (b === 18 || b === 19)) || a >= 224;
  }
  if (isIP(host) === 6) {
    const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(host);
    if (mapped) return privateHost(mapped[1]);
    // 64:ff9b::/96 is NAT64: an IPv4 address, private ones included, inside an IPv6 one.
    return host === '::' || host === '::1' || /^f[cd]/.test(host) || /^fe[89ab]/.test(host) || host.startsWith('::ffff:') ||
      host.startsWith('64:ff9b:') || /^ff/.test(host);
  }
  return !host.includes('.') || /\.(localhost|local|internal|lan|home\.arpa)$/.test(host);
}

/**
 * An https URL on a public host, or the reason it is not one. Literal addresses
 * and names are checked; what a public name resolves to is not.
 */
export function checkUrl(value, input) {
  let url;
  try {
    url = new URL(value);
  } catch {
    return `${input} is not a URL`;
  }
  if (url.protocol !== 'https:') return `${input} must be an https URL`;
  if (url.username !== '' || url.password !== '') return `${input} must not carry a user name or password`;
  if (privateHost(url.hostname)) return `${input} must name a public host, not a loopback or private one`;
  return null;
}

const firstLine = (text) => shown(text).trim();

/** The first line of a text, cut to `max` with "..." as the job summary cuts it. Not escaped: slackText escapes the whole block. */
const cutLine = (text, max) => {
  const line = shown(text);
  return line.length > max ? `${line.slice(0, max)}...` : line;
};

/**
 * Cuts text to `max` characters with a stated note, at a space when one is near,
 * so nothing is shortened without saying so.
 */
export function cap(text, max, note = ' [cut; the full text is on the run page]') {
  const s = String(text);
  if (s.length <= max) return s;
  const room = Math.max(0, max - note.length);
  const space = s.lastIndexOf(' ', room);
  return `${s.slice(0, space > room * 0.8 ? space : room)}${note}`;
}

/**
 * The proven findings and the run's counts out of a security.json, through the
 * same reader the job summary uses. Returns null when the file is missing or
 * unreadable, so a caller can say so in one line. With `fix` on, `deliveryPath`
 * is the record run.mjs wrote of what delivery did, and each finding carries
 * `fix` from fixFor; with `fix` off, `fix` is null.
 */
export function readFindings(path, deliveryPath = '') {
  let parsed;
  try {
    parsed = JSON.parse(readFileSync(path, 'utf8'));
  } catch {
    return null;
  }
  let delivered = [];
  try {
    delivered = deliveryPath === '' ? [] : JSON.parse(readFileSync(deliveryPath, 'utf8'));
  } catch {
    delivered = [];
  }
  const { findings, probes, fuzzed } = securityCounts(parsed);
  const proven = findings.map((f) => ({
    id: String(f.id ?? f.class),
    class: String(f.class ?? 'UNKNOWN'),
    cwe: f.cwe ? String(f.cwe) : '',
    language: exploitLanguage(f),
    site: firstLine(siteText(f.site)),
    fuzzFunction: typeof f.fuzz?.function === 'string' ? firstLine(f.fuzz.function) : '',
    sentence: firstLine(f.sentence),
    // The job summary's own plain words for the class, or null for a class it has none for.
    words: Object.hasOwn(PROVEN_WORDS, f.class) ? PROVEN_WORDS[f.class] : null,
    program: typeof f.program === 'string' ? f.program : '',
    fix: fixFor(parsed.fixes, delivered, f.id),
    // '' on a report of one package; the path (or `.`) on a workspace report, from the id's prefix.
    package: firstLine(findingPackage(f, parsed)),
    // What its fingerprint is made of, read from the engine's own fields before they are put in words.
    facts: findingFacts(f, parsed),
  }));
  const w = workspaceReach(parsed);
  return {
    proven,
    unproven: Array.isArray(parsed.unproven) ? parsed.unproven.length : 0,
    probes,
    fuzzed,
    claims: securityClaims(parsed)?.total ?? 0,
    reach: reachSummaryText(parsed),
    warning: reachWarning(parsed),
    // A workspace report's "Achilles exercised 3 of 30 packages", with the ones it did not (untrusted text), or null.
    workspace: w === null ? null : { lead: exercisedSentence(w), missed: w.missed, partial: w.missed.length > 0 },
  };
}

/** What a finding's fingerprint is made of. A finding from readFindings carries it already. */
const factsOf = (f) => f.facts ?? findingFacts(f);

/** The finding's one identity, the same value the pull request comment shows. See finding-identity.mjs. */
export const fingerprint = (repository, f) => findingIdentity(repository, factsOf(f));

/** "PROTOTYPE_POLLUTION through unflatten (fuzzing)" or "PROTOTYPE_POLLUTION at src/a.js:3". */
const findingWords = (f) =>
  `${f.fuzzFunction ? `${f.class} through ${f.fuzzFunction} (fuzzing)` : `${f.class}${f.site ? ` ${f.site}` : ''}`}${f.package ? ` ${packageWords(f.package)}` : ''}`;

/* ---------------------------------- Slack ---------------------------------- */

/**
 * Whether Slack hears about this run. `findings` (the default) is the existing
 * decideNotification rule, so a clean run is quiet; security mode counts proven
 * findings. `always` posts every run.
 */
export function decideSlack({ notifyOn, mode, provenFindings, statedFindings, established }) {
  const always = notifyOn === 'always';
  const bad = notifyOn !== '' && notifyOn !== 'findings' && notifyOn !== 'always';
  const prefix = bad ? `notify-on '${notifyOn}' is not 'findings' or 'always', so 'findings' applies. ` : '';
  if (always) return { notify: true, reason: 'notify-on is always.' };
  if (mode === 'security') {
    return provenFindings > 0
      ? { notify: true, reason: `${prefix}the run proved ${provenFindings} finding(s).` }
      : { notify: false, reason: `${prefix}no finding was proven and notify-on is findings, so Slack was not told.` };
  }
  const d = decideNotification({ url: 'x', statedFindings, established });
  return { notify: d.notify, reason: prefix + d.reason };
}

/**
 * Text for a Slack mrkdwn field. `&`, `<` and `>` are Slack's control characters,
 * so `<!channel>` and `<url|text>` arrive as text; a bare @channel, @here or
 * @everyone gets a zero-width space so no client reads it as a mention.
 */
export const mrkdwn = (text) =>
  String(text).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/@(?=(channel|here|everyone)\b)/gi, '@​');

/** Escaped mrkdwn cut to fit `max` after escaping, with the note. */
const slackText = (raw, max) => {
  let room = max;
  let out = mrkdwn(cap(raw, room));
  while (out.length > max) out = mrkdwn(cap(raw, (room -= out.length - max)));
  return out;
};

/**
 * Block Kit message. At most 5 proven findings; unproven only as a labelled count.
 * `reach` is findings.mjs's one line of counts and `warning` its reachWarning, so
 * a run that could not exercise the code never posts as "No exploit succeeded".
 * `unreadable` says security.json could not be read here, so `findings` is empty
 * whatever the run proved: `statedFindings`, its own output, is the count then.
 */
export function slackMessage({ repository, mode, outcome, runUrl, findings, unprovenCount, statedFindings, probes = 0, fuzzed = 0, claims = 0, reach = '', warning = null, workspace = null, unreadable = false }) {
  const security = mode === 'security';
  const unread = security && unreadable;
  const count = security && !unread ? findings.length : statedFindings;
  const limited = security && count === 0 && warning !== null;
  // A workspace where some packages were not exercised never posts as "No exploit succeeded".
  const partial = security && count === 0 && !limited && workspace?.partial === true;
  // The headline, and the Outcome field.
  const verdict = () => {
    if (!security) {
      if (outcome !== '') return [`Achilles reached ${outcome} in ${repository}`, outcome];
      if (count > 0) return [`Achilles stated ${count} finding${count === 1 ? '' : 's'} in ${repository}`, 'findings stated, not proven'];
      // `notify-on: always` also posts these. Only discover tells this step how much it stated. Sweep, triage and a
      // skipped event tell it nothing, so nothing is claimed for them.
      return mode === 'discover' ? [`Achilles stated no finding in ${repository}`, 'no finding stated'] : [`Achilles gave no outcome in ${repository}`, 'none given to this message. Read the job summary'];
    }
    if (count > 0) return [`Achilles proved ${count} finding${count === 1 ? '' : 's'} in ${repository}`, 'findings proven by exploit'];
    if (unread) return [`Achilles could not read its own report in ${repository}`, 'not known: the report could not be read'];
    if (limited) return [`Achilles could not exercise the code in ${repository}`, 'could not exercise the code'];
    if (partial) return [`${workspace.lead.replace(/\.$/, '')} in ${repository}`, 'nothing proven in the packages exercised'];
    return [claims > 0 ? `No finding was proven in ${repository}` : `No exploit succeeded in ${repository}`, 'nothing proven'];
  };
  const [headline, said] = verdict();
  const blocks = [
    { type: 'header', text: { type: 'plain_text', text: cap(headline, 150, '...') } },
    {
      type: 'section',
      fields: [
        { type: 'mrkdwn', text: `*Repository*\n${slackText(repository, 1900)}` },
        { type: 'mrkdwn', text: `*Outcome*\n${slackText(said, 1900)}` },
        { type: 'mrkdwn', text: `*${security ? 'Proven findings' : 'Stated findings'}*\n${unread && count === 0 ? 'not known' : count}` },
      ],
    },
  ];
  if (limited) {
    // The engine's words are the repository's text, escaped by slackText like every other field.
    const engine = warning.said ? ` The engine said: ${warning.said}` : '';
    blocks.push({ type: 'section', text: { type: 'mrkdwn', text: slackText(`${warning.lead} ${warning.why}${engine}`, SLACK_TEXT_LIMIT) } });
  }
  if (security && workspace !== null) {
    // The paths and the engine's reasons are the repository's text, escaped by slackText.
    const missed = workspace.missed.length > 0 ? ` It did not exercise ${missedText(workspace.missed, (s) => s, cutLine)}.` : '';
    blocks.push({ type: 'section', text: { type: 'mrkdwn', text: slackText(`${workspace.lead}${missed}`, SLACK_TEXT_LIMIT) } });
  }
  if (unread) {
    blocks.push({ type: 'section', text: { type: 'mrkdwn', text: `This step could not read the run's report (security.json), so ${count > 0 ? 'the findings are not listed here' : 'this message says nothing about what was found'}. Read the job summary.` } });
  } else if (security && count === 0) {
    blocks.push({ type: 'section', text: { type: 'mrkdwn', text: slackText(`${ranText(probes, fuzzed)}. ${nothingProvenText(claims)}`, SLACK_TEXT_LIMIT) } });
  }
  for (const f of findings.slice(0, 5)) {
    const head = `*${mrkdwn(f.class)}*${f.cwe ? ` (${mrkdwn(f.cwe)})` : ''}`;
    const where = `${f.fuzzFunction ? ` through ${f.fuzzFunction} (fuzzing)` : f.site ? ` ${f.site}` : ''}${f.package ? ` ${packageWords(f.package)}` : ''}`;
    // The URL passed pullRequestUrl, so it holds no character mrkdwn acts on.
    const fix = f.fix ? `\n${mrkdwn(f.fix.text)}${f.fix.url ? ` <${f.fix.url}|${f.fix.url}>` : ''}` : '';
    const room = SLACK_TEXT_LIMIT - head.length - fix.length - 1;
    blocks.push({ type: 'section', text: { type: 'mrkdwn', text: `${head}${slackText(`${where}\n${f.words ? `${f.words.what} Usual fix: ${f.words.fix}\n` : ''}${f.sentence}`, room)}${fix}` } });
  }
  if (findings.length > 5) {
    blocks.push({ type: 'context', elements: [{ type: 'mrkdwn', text: `${findings.length - 5} more proven finding(s) on the job summary.` }] });
  }
  if (security && reach) {
    blocks.push({ type: 'context', elements: [{ type: 'mrkdwn', text: slackText(reach, SLACK_TEXT_LIMIT) }] });
  }
  if (security && claims > 0) {
    blocks.push({ type: 'context', elements: [{ type: 'mrkdwn', text: `${claims} claim(s), not findings: nothing independent confirmed them. The job summary counts them by class.` }] });
  }
  if (security && unprovenCount > 0) {
    blocks.push({ type: 'context', elements: [{ type: 'mrkdwn', text: `${unprovenCount} unproven pattern(s), not findings: no exploit ran for them.` }] });
  }
  if (runUrl) {
    blocks.push({ type: 'section', text: { type: 'mrkdwn', text: `<${runUrl}|View the run>` } });
  }
  return { text: mrkdwn(headline), blocks };
}

async function request(fetch, url, init, timeoutMs) {
  const response = await fetch(url, { ...init, redirect: 'error', signal: AbortSignal.timeout(timeoutMs) });
  const raw = await response.text().catch(() => '');
  let json = null;
  try {
    json = raw === '' ? null : JSON.parse(raw);
  } catch {
    json = null;
  }
  return { status: response.status, ok: response.ok, json, page: /^\s*</.test(raw) };
}

/** An error as one line with no secret in it. */
function errorText(error, secrets) {
  const code = error?.cause?.code ?? error?.code;
  return firstLine(scrub(error instanceof Error ? `${error.name}${code ? ` ${code}` : ''}: ${error.message}` : String(error), secrets));
}

const failure = (label, error, secrets) => `${label} was not delivered: ${errorText(error, secrets)}. This run is unaffected.`;

/** Posts the Slack message. Never throws; the URL is never in the returned line. */
export async function sendSlack({ webhookUrl, message, fetch, timeoutMs = TIMEOUT_MS }) {
  let path = '';
  try {
    path = new URL(webhookUrl).pathname;
  } catch {
    path = '';
  }
  const secrets = [webhookUrl, path];
  try {
    const r = await request(fetch, webhookUrl, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(message),
    }, timeoutMs);
    if (!r.ok) return { sent: false, line: `Slack was not delivered: the webhook answered ${r.status}. This run is unaffected.` };
    // Slack answers `ok`. A web page is a sign-in or an error page at some other address.
    if (r.page) return { sent: false, line: `Slack was not delivered: the address answered ${r.status} with a web page, which a Slack webhook does not. Check slack-webhook-url. This run is unaffected.` };
    return { sent: true, line: 'Slack message sent.' };
  } catch (error) {
    return { sent: false, line: failure('Slack', error, secrets) };
  }
}

/* ------------------------------ issue bodies ------------------------------ */

const issueTitle = (f, count) => {
  const many = count > 1 ? ` (${count} findings here)` : '';
  return `${cap(`Achilles: ${findingWords(f)}`, 255 - many.length, '...')}${many}`;
};

/** How many findings of one issue are named one by one. The rest are counted. */
const MAX_HERE = 10;
/** The highest count an issue carries as a token. Past it, one more finding in the same place files nothing new. */
const MAX_COUNT_TOKEN = 50;

/**
 * The tokens an issue for `count` findings carries: the fingerprint, then one for
 * each count from 2 up. An open issue that states 2 does not cover 3, so the
 * search is for the count's own token, and no finding joins an issue that does
 * not count it.
 */
const countTokens = (fp, count) => [fp, ...Array.from({ length: Math.min(count, MAX_COUNT_TOKEN) - 1 }, (_, i) => `${fp}n${i + 2}`)];

/** What an issue says when it stands for more than one finding: the count, then each one. [] for one finding. */
function hereLines(all) {
  if (all.length < 2) return [];
  return [
    `${sharedText(all.length)} An older open issue with this fingerprint may be about some of them.`,
    ...all.slice(0, MAX_HERE).map((f, i) => `${i + 1}. ${cap(shown(f.id), 300, '...')}${f.site ? `, ${cap(f.site, 300, '...')}` : ''}: ${cap(f.sentence, 300, '...')}`),
    ...(all.length > MAX_HERE ? [`And ${all.length - MAX_HERE} more on the run's job summary.`] : []),
    'An exploit program below is for the first one. The others are in the SARIF file, under exploitProgram.',
  ];
}

/** Says where the exploit is when it does not fit. */
const programNote = (f, runUrl) =>
  `The exploit program (${f.program.length} characters) is too long for this description. ` +
  `It is on the run's job summary${runUrl ? ` (${runUrl})` : ''} and in the SARIF file, under this result's exploitProgram.`;

export { markdownText };

/** `all` is every finding the issue stands for, `f` first. */
export function linearDescription(f, runUrl, fp, all = [f]) {
  const head = [
    ...(f.words ? [`${f.words.what} Usual fix: ${f.words.fix}`, ''] : []),
    markdownText(f.sentence),
    '',
    ...hereLines(all).flatMap((line) => [markdownText(line), '']),
    `CWE: ${markdownText(f.cwe || 'n/a')}`,
    `Site: ${markdownText(f.site || 'not stated')}`,
    ...(f.package ? [`Package: ${markdownText(f.package === '.' ? 'the workspace root' : f.package)}`] : []),
    `Achilles finding id: ${markdownText(shown(f.id))}`,
    `Achilles fingerprint: ${fp}`,
    ...(all.length > 1 ? [`Achilles count: ${countTokens(fp, all.length).slice(1).join(' ')}`] : []),
    ...(f.fix ? [`${markdownText(f.fix.text)}${f.fix.url ? ` ${f.fix.url}` : ''}`] : []),
    '',
  ];
  const tail = runUrl ? [`Run: ${runUrl}`] : [];
  if (f.program) {
    const fence = fenceFor(f.program);
    const full = [...head, 'The exploit program that proved it:', '', `${fence}${f.language}`, f.program, fence, '', ...tail].join('\n');
    if (full.length <= DESCRIPTION_LIMIT) return full;
    head.push(markdownText(programNote(f, null)), '');
  }
  return cap([...head, ...tail].join('\n'), DESCRIPTION_LIMIT);
}

const p = (...content) => ({ type: 'paragraph', content });
// ADF text nodes may not be empty, so an empty value becomes a dash.
const t = (text, marks) => ({ type: 'text', text: String(text) === '' ? '-' : String(text), ...(marks ? { marks } : {}) });

/** The issue description in Atlassian Document Format. Text nodes are plain text, so no markup forms. */
export function jiraDescription(f, runUrl, fp, all = [f]) {
  const content = [
    ...(f.words ? [p(t(`${f.words.what} Usual fix: ${f.words.fix}`))] : []),
    p(t(cap(f.sentence || f.class, 2000))),
    ...hereLines(all).map((line) => p(t(line))),
    p(t(`CWE: ${f.cwe || 'n/a'}`)),
    p(t(`Site: ${cap(f.site || 'not stated', 2000)}`)),
    ...(f.package ? [p(t(`Package: ${cap(f.package === '.' ? 'the workspace root' : f.package, 2000)}`))] : []),
    p(t(`Achilles finding id: ${cap(shown(f.id), 2000)}`)),
    p(t(`Achilles fingerprint: ${fp}`)),
    ...(f.fix ? [f.fix.url ? p(t(`${f.fix.text} `), t(f.fix.url, [{ type: 'link', attrs: { href: f.fix.url } }])) : p(t(f.fix.text))] : []),
  ];
  const run = runUrl ? [p(t('Run: '), t(runUrl, [{ type: 'link', attrs: { href: runUrl } }]))] : [];
  if (f.program) {
    const code = { type: 'codeBlock', attrs: { language: f.language === 'python' ? 'python' : 'javascript' }, content: [t(f.program)] };
    const full = { type: 'doc', version: 1, content: [...content, p(t('The exploit program that proved it:')), code, ...run] };
    if (JSON.stringify(full).length <= DESCRIPTION_LIMIT) return full;
    content.push(p(t(programNote(f, null))));
  }
  return { type: 'doc', version: 1, content: [...content, ...run] };
}

/* --------------------------- one issue per identity --------------------------- */

/** The tracker answered, and the answer was no. Anything else that goes wrong is a request that did not arrive. */
class Refused extends Error {}
/** After this many refused issues the rest are not tried: the tracker refuses all of them, not one. */
const MAX_REFUSED = 3;

/** Every text in a Jira document, one line per block. A tracker answered it, so nothing about its shape is assumed. */
const adfText = (node) =>
  node === null || typeof node !== 'object'
    ? ''
    : `${typeof node.text === 'string' ? node.text : ''}${Array.isArray(node.content) ? node.content.map(adfText).join('') : ''}${node.type === 'text' ? '' : '\n'}`;

/**
 * Files one issue per identity and skips what is already open. `search(token)` and
 * `searchTitle(start)` answer the tracker's open issues as `{ key, title, text,
 * has(token) }`; `create(issue)` files one or throws. One issue the tracker refuses
 * does not stop the ones after it. A failed search, or a request that did not arrive,
 * stops it. The first failure is returned as `error`, and nothing is thrown.
 *
 * An issue filed before finding-identity.mjs carries the older value, a hash of the
 * engine's id. It is looked for by that value, and, when the id ends in a line, by
 * title too, because the line may have moved between that run and this one. The
 * title gives the old line, and the old value made from it must be in the issue, so
 * a title alone never matches. One old issue stands for one finding, and an old
 * issue that names another export or pattern does not stand for this one.
 */
async function fileOnce({ repository, findings, max, search, searchTitle, create }) {
  const groups = groupByIdentity(repository, findings, factsOf);
  const done = { created: 0, skipped: 0, groups: groups.length, error: null };
  let refused = 0;
  const used = new Set();
  const take = (issues, f) => {
    const issue = issues.find((i) => !used.has(i.key) && !aboutAnother(i.text, factsOf(f)));
    if (issue?.key) used.add(issue.key);
    return issue !== undefined;
  };
  const filedBefore = async (f) => {
    if (take(await search(legacyIssueFingerprint(repository, f.language, f.id)), f)) return true;
    const atLine = /^(.*@.+:)\d+$/.exec(f.id)?.[1];
    if (atLine === undefined || !f.site) return false;
    // "REGEX_BLOWUP at src/a.js:", which is how the title of an issue filed for a line begins after the product's name.
    const start = `${f.class} ${f.site.replace(/\d+$/, '')}`;
    const moved = (await searchTitle(start)).filter((i) => {
      const line = /^\d+/.exec(i.title.split(start)[1] ?? '')?.[0];
      return line !== undefined && i.has(legacyIssueFingerprint(repository, f.language, `${atLine}${line}`));
    });
    return take(moved, f);
  };
  try {
    for (const { fingerprint: fp, findings: all } of groups) {
      if (done.created >= max) break;
      const tokens = countTokens(fp, all.length);
      let open = (await search(tokens.at(-1))).length > 0;
      if (!open) {
        open = true;
        // Each one is looked for, so each old issue is spoken for, and one that is missing files the issue.
        for (const f of all) open = (await filedBefore(f)) && open;
      }
      if (open) {
        done.skipped += 1;
        continue;
      }
      try {
        await create({ fp, all, tokens });
        done.created += 1;
      } catch (error) {
        done.error ??= error;
        refused += 1;
        if (!(error instanceof Refused) || refused >= MAX_REFUSED) break;
      }
    }
  } catch (error) {
    done.error ??= error;
  }
  return done;
}

/** What the log and the job summary say: what was filed, also when something failed after it. */
function issueLine(name, { created, skipped, groups, error }, findings, max, secrets) {
  if (error !== null && created + skipped === 0) return failure(name, error, secrets);
  const left = groups - skipped - created;
  const why = error === null ? ` (max-issues ${max})` : `. The first failure was ${errorText(error, secrets)}. This run is unaffected`;
  const shared = findings.length > groups ? ` The ${findings.length} proven findings make ${groups} issue(s), because the report does not tell some of them apart.` : '';
  return `${name}: ${created} issue(s) created, ${skipped} already open${left > 0 ? `, ${left} not filed${why}` : ''}.${shared}`;
}

/* ---------------------------------- Linear ---------------------------------- */

const LINEAR_OPEN = 'state: { type: { nin: ["completed", "canceled"] } }';
const LINEAR_SEARCH =
  'query($teamId: ID!, $fp: String!) { issues(first: 5, filter: { team: { id: { eq: $teamId } }, ' +
  `description: { contains: $fp }, ${LINEAR_OPEN} }) { nodes { id identifier title description } } }`;
const LINEAR_SEARCH_TITLE =
  'query($teamId: ID!, $title: String!) { issues(first: 50, filter: { team: { id: { eq: $teamId } }, ' +
  `title: { contains: $title }, description: { contains: "creddafp" }, ${LINEAR_OPEN} }) { nodes { id identifier title description } } }`;
const LINEAR_CREATE =
  'mutation($input: IssueCreateInput!) { issueCreate(input: $input) { success issue { id identifier url } } }';

/**
 * One Linear issue per identity, skipping any already open, capped at `max`
 * created. Any failure is one line. Unproven patterns are never passed in.
 */
export async function deliverLinear({ apiKey, teamId, repository, findings, runUrl, max, fetch, apiUrl = LINEAR_API, timeoutMs = TIMEOUT_MS }) {
  const headers = { 'content-type': 'application/json', authorization: apiKey };
  const gql = async (query, variables) => {
    const r = await request(fetch, apiUrl, { method: 'POST', headers, body: JSON.stringify({ query, variables }) }, timeoutMs);
    if (!r.ok) throw new Refused(`Linear answered ${r.status}`);
    if (r.json === null || (Array.isArray(r.json.errors) && r.json.errors.length > 0)) {
      // The server's own words reach the log and the job summary, so only letters, digits and plain punctuation pass.
      const said = firstLine(r.json?.errors?.[0]?.message ?? 'no JSON body').replace(/[^A-Za-z0-9 ,'_-]/g, ' ');
      throw new Refused(`Linear returned errors: ${cap(said, 120, '...')}`);
    }
    return r.json.data;
  };
  const issues = (data) => {
    // No list is no answer. Read as an empty one, it would file every finding again on every run.
    if (!Array.isArray(data?.issues?.nodes)) throw new Error('Linear answered without a list of issues');
    return data.issues.nodes.map((n) => {
      const text = String(n?.description ?? '');
      return { key: n?.id, title: String(n?.title ?? ''), text, has: (token) => text.includes(token) };
    });
  };
  const done = await fileOnce({
    repository,
    findings,
    max,
    search: async (fp) => issues(await gql(LINEAR_SEARCH, { teamId, fp })),
    searchTitle: async (title) => issues(await gql(LINEAR_SEARCH_TITLE, { teamId, title })),
    create: async ({ fp, all }) => {
      const made = await gql(LINEAR_CREATE, {
        input: { teamId, title: issueTitle(all[0], all.length), description: linearDescription(all[0], runUrl, fp, all) },
      });
      if (made?.issueCreate?.success !== true) throw new Refused('Linear did not confirm issueCreate');
    },
  });
  const line = issueLine('Linear', done, findings, max, [apiKey]);
  return { created: done.created, skipped: done.skipped, line };
}

/* ----------------------------------- Jira ----------------------------------- */

const jqlString = (s) => `"${String(s).replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;

/**
 * One Jira Cloud issue per identity (REST v3). De-duplication is a JQL search
 * for the finding's fingerprint, which is also set as a label so the match is
 * exact rather than a text-index guess.
 */
export async function deliverJira({ baseUrl, email, apiToken, projectKey, issueType, repository, findings, runUrl, max, fetch, timeoutMs = TIMEOUT_MS }) {
  const basic = Buffer.from(`${email}:${apiToken}`).toString('base64');
  const auth = `Basic ${basic}`;
  const headers = { 'content-type': 'application/json', accept: 'application/json', authorization: auth };
  const base = baseUrl.replace(/\/+$/, '');
  const labelled = async (label, maxResults, order = '') => {
    const jql = `project = ${jqlString(projectKey)} AND statusCategory != Done AND labels = ${jqlString(label)}${order}`;
    const found = await request(fetch, `${base}/rest/api/3/search/jql`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ jql, maxResults, fields: ['summary', 'labels', 'description'] }),
    }, timeoutMs);
    if (!found.ok) throw new Error(`Jira search answered ${found.status}`);
    // A sign-in page answers 200 to everything. Only Jira's own answer has this list.
    if (!Array.isArray(found.json?.issues)) throw new Error(`Jira search answered ${found.status} without a list of issues. Check that jira-base-url is the address of your Jira Cloud site`);
    return found.json.issues.map((i) => ({
      key: i?.key,
      title: String(i?.fields?.summary ?? ''),
      text: adfText(i?.fields?.description ?? null),
      has: (token) => Array.isArray(i?.fields?.labels) && i.fields.labels.includes(token),
    }));
  };
  const done = await fileOnce({
    repository,
    findings,
    max,
    search: (fp) => labelled(fp, 5),
    // Every issue filed here has the label `credda`. Their titles are compared in fileOnce, because Jira's own text
    // search splits words its own way. Oldest first: an issue with the older value predates every one with the new value.
    searchTitle: () => labelled('credda', 100, ' ORDER BY created ASC'),
    create: async ({ fp, all, tokens }) => {
      const made = await request(fetch, `${base}/rest/api/3/issue`, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          fields: {
            project: { key: projectKey },
            issuetype: { name: issueType },
            summary: issueTitle(all[0], all.length),
            description: jiraDescription(all[0], runUrl, fp, all),
            labels: ['credda', ...tokens],
          },
        }),
      }, timeoutMs);
      if (!made.ok) throw new Refused(`Jira create answered ${made.status}`);
      if (typeof made.json?.key !== 'string' || made.json.key === '') throw new Refused(`Jira create answered ${made.status} without the key of a new issue`);
    },
  });
  const line = issueLine('Jira', done, findings, max, [apiToken, email, auth, basic]);
  return { created: done.created, skipped: done.skipped, line };
}
