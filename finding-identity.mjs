// The one identity of a proven finding. The pull request comment, the Linear
// issue and the Jira issue for one finding all carry the same value, so a person
// can search for it in any of the three.
//
// WHAT IT IS MADE OF, and nothing else:
//   * the repository, because one Linear team or Jira project can serve many;
//   * the class, the language and the workspace package;
//   * the place: the source file, or the subpath entry of the package. Never the
//     line, so code added above a finding does not change it;
//   * the name: the export the exploit called, or the root a reproducer named;
//   * the way in, when the engine states one: the key path of a pollution, the
//     argument of an injection, the path form of a traversal. One function can
//     have two of these, and fixing one does not fix the other;
//   * for a regular expression, its own text. Two in one file are two flaws.
//
// It is a function of ONE finding. It never looks at the others, so their order
// and their number cannot change it, and one that disappears leaves the rest as
// they were. Seeds, inputs, timings, counts and call shapes are left out because
// they can differ on two runs of the same code.
//
// The engine settles "is this the same finding" the same way where it can: it
// folds a fuzz proof into a probe's finding when class, language, package and
// export agree, and two proofs that name one root into one (`mergeSameDefect` in
// core's apps/cli/src/security.ts). Its `--base` comparison goes by id, which can
// carry a line, and answers "may have moved" when the id is not there. An issue
// tracker needs an answer, so the line is dropped here instead.
//
// WHAT IT CANNOT TELL APART. Findings that agree on all of the above share one
// identity, and the count is shown ("2 findings here") in the comment and in the
// issue. Across two runs, with one finding in each, these read as one finding:
//   * a class whose sentence names no export. Archive traversal is one: for
//     adm-zip the engine says that extracting an archive wrote files outside the
//     directory, and not through which function. If one extractor is fixed and
//     another is not, the next report reads the same;
//   * one export reached by two call shapes, such as fn(payload) and
//     fn({}, payload);
//   * two flaws of one class in one file when the sentence carries no pattern.
//     The line differs, but it also differs when one flaw moves.
// And the engine reports one finding for each class and entry, with the first
// export that fired: flat 5.0.2 without its guard said "2 of 87 probed calls did
// it" and named one. The others are not in the report, so no identity can show them.
//
// READING A SENTENCE IS A STOPGAP, as findings.mjs says of its own. The engine
// knows the export and the way in and writes them only as words in `sentence`.
// Two fields in security.json would replace `sentenceFacts`. Until then
// .github/pr-comment.test.mjs pins the sentences of real reports and the engine
// version they came from, so an engine bump fails there, not silently.

import { createHash } from 'node:crypto';

import { findingPackage, LINE_BREAK, oneLine } from './findings.mjs';

/** One identity, or the older `csec-` value a comment written before this file carries. */
export const IDENTITY = /^(?:creddafp[0-9a-f]{20}|csec-[0-9a-f]{16})$/;

const sha = (text) => createHash('sha256').update(text).digest('hex');

/**
 * The name, the way in and the pattern an engine sentence states, each '' when it
 * does not. `cls` is the finding's class: "First:" names an export in a pollution
 * sentence and a written file in an older archive one.
 */
export function sentenceFacts(text, cls) {
  const said = String(text ?? '');
  const one = (re) => re.exec(said)?.[1] ?? '';
  const reproducer = /^Credda (?:fuzz finding|python probe) \([A-Z_]+\):/m.test(said);
  const name =
    (reproducer ? one(/ Root: (\S{1,300}) Export: /) || one(/ Export: (\S+)/) : '') ||
    one(/(?:[Cc]alling|Parsing text with|the store) `([^`]{1,200})`/) ||
    (cls === 'PROTOTYPE_POLLUTION' ? one(/ First: (\S+)/) : '') ||
    one(/: export "([^"]{1,200})", argument #/);
  const way =
    one(/ with an input through `([^`]{1,60})`/) ||
    one(/ with a payload in (argument #\d+, [\w[\]]+) form /) ||
    one(/, a write through (?:the )?(\S+(?: traversing)? form)[ ,]/) ||
    one(/: export "[^"]{1,200}", (argument #\d+)/);
  return { name, way, pattern: cls === 'REGEX_BLOWUP' ? one(/ Pattern: (\/.*)$/m) : '' };
}

/** The source file, or the subpath entry of a package. '' for the package itself. */
function placeOf(finding, pkg) {
  if (finding?.site?.file && finding.site.kind !== 'package') return `file ${finding.site.file}`;
  const id = String(finding?.id ?? '');
  const own = pkg !== '' && id.startsWith(`${pkg}/`) ? id.slice(pkg.length + 1) : id;
  const cls = `${finding?.class}@`;
  const at = own.startsWith(cls) ? own.slice(cls.length) : '';
  // `fuzz:fn` is how it was found, not where, and `py` is the Python package itself.
  return at === '' || at === 'py' || at.startsWith('fuzz:') ? '' : `entry ${at.replace(/:\d+$/, '')}`;
}

/**
 * What the identity is made of, out of one finding of a security.json. `result`
 * is the report it came from, read only for the workspace's package paths.
 */
export function findingFacts(finding, result) {
  const cls = String(finding?.class ?? '');
  const said = sentenceFacts(oneLine(finding?.sentence).trim(), cls);
  // A finding at the root reads the same on a workspace report as on a report of one package.
  const pkg = findingPackage(finding, result).replace(/^\.$/, '');
  // `alsoFuzz` is the fuzz proof the engine folded in, on the export the probe drove.
  const name = finding?.fuzz?.root ?? finding?.fuzz?.function ?? (said.name || finding?.alsoFuzz?.function);
  return {
    class: cls,
    language: finding?.language === 'python' ? 'python' : 'js',
    package: pkg,
    place: placeOf(finding, pkg),
    name: String(name ?? ''),
    way: said.way,
    pattern: said.pattern,
  };
}

/**
 * The identity: `creddafp` and 20 hex characters. NEVER RENAME THIS PREFIX or
 * change what is hashed without a way to find the values already filed: Linear
 * and Jira find the open issue of a finding by this exact text.
 */
export function findingIdentity(repository, facts) {
  const parts = ['identity-2', repository, facts.class, facts.language, facts.package, facts.place, facts.name, facts.way, facts.pattern];
  return `creddafp${sha(JSON.stringify(parts.map((x) => String(x ?? '')))).slice(0, 20)}`;
}

/**
 * Findings by identity, in the engine's order: `[{ fingerprint, findings }]`. More
 * than one finding in a group means the report does not tell them apart, and
 * whoever shows the group says how many there are.
 */
export function groupByIdentity(repository, findings, factsOf) {
  const groups = new Map();
  for (const f of findings) {
    const fingerprint = findingIdentity(repository, factsOf(f));
    const group = groups.get(fingerprint);
    if (group) group.findings.push(f);
    else groups.set(fingerprint, { fingerprint, findings: [f] });
  }
  return [...groups.values()];
}

/**
 * The first line of a text the engine or the repository wrote, as a person is to
 * see it. A character with no shape of its own (a control, a direction mark, half a
 * surrogate pair) can reorder the words around it or make a service refuse the whole
 * text, so a mark stands in its place. Never hash this: the identity reads the raw text.
 */
export const shown = (text) => oneLine(text).replace(/\t/g, ' ').replace(/[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/gu, '\ufffd');

/** Why a group has one fingerprint, said wherever one is shown. */
export const sharedText = (n) => `${n} findings here. The report does not tell them apart, so they share one fingerprint.`;

/* ---------------------------- values already filed ---------------------------- */

/**
 * The value Linear and Jira issues carried before this file: a hash of the
 * repository, the language and the engine's id, which can end in a line.
 */
export const legacyIssueFingerprint = (repository, language, id) => `creddafp${sha(`${repository}\n${language}\n${id}`).slice(0, 20)}`;

/** The value the pull request comment carried before this file. */
export function legacyCommentFingerprint(finding, result) {
  const parts = [
    String(finding?.class ?? ''),
    findingPackage(finding, result),
    String(finding?.site?.file ?? ''),
    typeof finding?.fuzz?.function === 'string' ? finding.fuzz.function : '',
  ];
  return `csec-${sha(parts.join('\n')).slice(0, 16)}`;
}

/**
 * Whether an issue's own text says it is about another flaw than `facts`. The old
 * value is one per class and package, so an old issue about `unflatten` also
 * matches a new finding in `merge`. Only a stated difference counts: an issue
 * that states nothing is taken as the same one, so nothing is filed twice.
 * Markdown escapes are dropped from both sides before they are compared.
 */
export function aboutAnother(issueText, facts) {
  const bare = (s) => String(s ?? '').replaceAll('\\', '');
  // The exploit program follows the sentence and may hold any text.
  const head = bare(String(issueText ?? '').split('The exploit program')[0]);
  const said = head.split(LINE_BREAK).map((line) => sentenceFacts(line.trim(), facts.class));
  return ['name', 'way', 'pattern'].some((key) => {
    const stated = said.map((s) => s[key]).find((v) => v !== '');
    if (stated === undefined || facts[key] === '') return false;
    // A long pattern was cut where it was shown, with a mark. What is left of it is compared.
    const kept = stated.replace(/(?:\.\.\.| \[cut; .*)$/, '');
    return kept === stated ? stated !== bare(facts[key]) : !bare(facts[key]).startsWith(kept);
  });
}
