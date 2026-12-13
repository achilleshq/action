#!/usr/bin/env node
/*
 * This repository is public, and a scan result says what is wrong with somebody's
 * code. The rule is in SYNC.md: no result about a project that is not ours, unless
 * its advisory is public and fixed. This check fails when a fixture names a project
 * that is not on the list below.
 *
 * WHAT IT READS.
 *   * Every JSON file under a folder named `fixtures`, at any depth. A project is
 *     named by `checkout`, `target`, `repository` or `root`, by a path under
 *     /home/runner/work/, by a GitHub address, and by the npm scope of a workspace
 *     package. A report that names no project fails too, and so does a file that is
 *     not valid JSON, because neither can be judged.
 *   * The scripts and the Markdown files under .github and test, for paths under
 *     /home/runner/work/ only. Whether a sentence or a pattern in a test is copied
 *     from a real report cannot be told from its text: the tests are full of
 *     invented ones in the engine's own words. That part is for the reviewer.
 *
 * It compares names. It cannot tell that a name on the list was written over the
 * name of a real project.
 *
 * WHAT IT PRINTS. The logs of this repository are public, so a name that is not on
 * the list is never printed: its first two characters and its length are enough for
 * the person who added it. For the same reason no such name may be written here.
 */
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

/** Every project a fixture may name, and why it may. An advisory id means: published, and fixed. */
export const ALLOWED = new Map([
  ['toolshed', 'our own demo repository'],
  ['acme/widgets', 'made up: the repository the tests run in'],
  ['example-garden', 'made up'],
  ['example-bakery', 'made up'],
  ['example-museum', 'made up'],
  ['flat', 'GHSA-2j2x-2gpw-g8fm'],
  ['minimist', 'GHSA-xvch-5gv4-984h'],
  ['adm-zip', 'GHSA-3v6h-hqm4-2rg6'],
]);

const WHAT_TO_DO =
  'What to do: use a made-up project, or a package whose flaw is published and fixed, and name it with its advisory in the PROVENANCE.md of its folder. Then add the name to ALLOWED in .github/check-fixtures.mjs. The rule is in SYNC.md.\n' +
  'If this is a real result about a project that is not ours, take it out and tell the owners of this repository. What was pushed is already public.';

/** Where this action works inside the runner's temporary folder. It is not a project. */
const OWN_FOLDER = 'credda';
/** Inside these the engine's `target` and `root` are a function and a place in the code. */
const ABOUT_CODE = new Set(['fuzz', 'pythonFuzz', 'alsoFuzz', 'alsoThrough']);
const NAMING = new Set(['checkout', 'target', 'repository', 'root']);

const RUNNER = /\/home\/runner\/work\/(?:_temp\/)?([^/\s"'`\\)<>$|]+)/g;
const GITHUB = /github\.com[/:]([A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+)/g;
/** A folder on a person's machine, which no fixture should carry. */
const MACHINE = /(?<![\w.-])(?:\/Users\/|\/home\/(?!runner\/)|\/private\/(?:tmp|var)\/|\/var\/folders\/|[A-Za-z]:\\+Users\\)/;

const trimmed = (name) => name.replace(/[.,;:]+$/, '').replace(/\.git$/, '');
const start = (name) => `${name.slice(0, Math.min(2, name.length - 1))}...`;
const shown = (name) => `'${start(name)}' (${name.length} characters)`;
const notListed = (names) => [...new Set(names)].filter((name) => !ALLOWED.has(name));

const runnerNames = (text) => [...text.matchAll(RUNNER)].map((m) => trimmed(m[1])).filter((name) => name !== '' && name !== '_temp' && name !== OWN_FOLDER);
const githubNames = (text) => [...text.matchAll(GITHUB)].map((m) => trimmed(m[1])).filter((name) => !name.startsWith('advisories/'));

/** The project in the value of `checkout`, `target`, `repository` or `root`: a path, an address, `owner/name`, or a name with or without a version. */
function namedBy(value) {
  const known = [...runnerNames(value), ...githubNames(value)];
  if (known.length > 0 || value.includes('/home/runner/work')) return known;
  const bare = value.trim().replace(/^[a-z+]+:\/\//i, '').replace(/[/\\]+$/, '');
  const path = /^(?:[/\\.]|[A-Za-z]:\\)/.test(bare);
  const name = path ? bare.split(/[/\\]/).pop() : trimmed(bare.replace(/(.)@[^/@]*$/, '$1'));
  return /^\.*$/.test(name) ? [] : [name];
}

/** What is wrong with one JSON fixture: `problems`, sentences without the names, and `names`, the ones that are not on the list. */
function judgeFixture(text) {
  let data;
  try {
    data = JSON.parse(text);
  } catch {
    // The parser quotes the text it failed on, so its message is not repeated.
    return { names: [], problems: ['is not valid JSON, so nobody can say whose result it is.'] };
  }
  const names = new Set();
  let report = false;
  let machine = false;
  const walk = (value, key, aboutCode) => {
    if (typeof value === 'string') {
      const naming = NAMING.has(key) && !(aboutCode && (key === 'target' || key === 'root'));
      for (const name of naming ? namedBy(value) : [...runnerNames(value), ...githubNames(value)]) names.add(name);
      if (MACHINE.test(value)) machine = true;
    } else if (Array.isArray(value)) {
      for (const item of value) {
        const scope = key === 'packages' ? /^@([^/]+)\//.exec(String(item?.name ?? ''))?.[1] : undefined;
        if (scope !== undefined) names.add(scope);
        walk(item, key, aboutCode);
      }
    } else if (value !== null && typeof value === 'object') {
      if ('findings' in value || 'probes' in value) report = true;
      for (const [k, inner] of Object.entries(value)) walk(inner, k, aboutCode || ABOUT_CODE.has(k));
    }
  };
  walk(data, '', false);
  const unknown = notListed(names);
  const problems = unknown.map((name) => `names a project that is not on the list: ${shown(name)}.`);
  if (machine) problems.push("holds a path on a person's machine. Write it as /home/runner/work/_temp/<project>.");
  if (report && names.size === 0) problems.push('is a report that does not say which project it is about. Set `checkout` to /home/runner/work/_temp/<project>.');
  return { names: unknown, problems };
}

/** The same for a script or a Markdown file, by the runner's paths in it only. */
function judgeText(text) {
  const names = notListed(runnerNames(text));
  return { names, problems: names.map((name) => `holds the checkout path of a project that is not on the list: ${shown(name)}.`) };
}

export const isFixture = (file) => /(?:^|\/)fixtures\/.*\.(?:json|sarif)$/i.test(file);
export const isText = (file) => /^(?:\.github|test)\//.test(file) && /\.(?:mjs|md)$/.test(file);

/** Every problem in a list of `{ file, text }`, as lines that can be printed in public. A file is often named after the project in it. */
export const checkAll = (files) =>
  files.flatMap(({ file, text }) => {
    const { names, problems } = isFixture(file) ? judgeFixture(text) : isText(file) ? judgeText(text) : { names: [], problems: [] };
    const path = names.reduce((shorter, name) => shorter.replaceAll(name, start(name)), file);
    return problems.map((problem) => `${path} ${problem}`);
  });

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  // Files that are not committed yet are read as well, so this can be run before a push and not only after it.
  const listed = execFileSync('git', ['ls-files', '-z', '--cached', '--others', '--exclude-standard'], { encoding: 'utf8' }).split('\0');
  const files = [...new Set(listed)].filter((file) => isFixture(file) || isText(file)).flatMap((file) => {
    try {
      return [{ file, text: readFileSync(file, 'utf8') }];
    } catch {
      return []; // Deleted here, and still in the index.
    }
  });
  const fixtures = files.filter(({ file }) => isFixture(file)).length;
  const lines = checkAll(files);
  if (fixtures === 0) lines.push('No JSON fixture was found, so this check looked at nothing. Run it at the root of the repository.');
  if (lines.length > 0) {
    console.error(`These files may not be ours to publish:\n\n${lines.map((line) => `  ${line}`).join('\n')}\n\n${WHAT_TO_DO}`);
    process.exit(1);
  }
  console.log(`${fixtures} JSON fixture(s) and ${files.length - fixtures} script(s) and Markdown file(s) name only projects on the list.`);
}
