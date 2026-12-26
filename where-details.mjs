// The end of the job summary of a security run whose details are hidden: where they are, or how to see them.
//
// A step of its own, after the SARIF upload, because only then is it known whether the alerts were updated. action.yml
// runs it only when `hidden-details` is set, so a run that shows its details has no such step. The words are in
// exploit-details.mjs. Every path ends in exit 0: the run is over, and this line must not redden it.

import { appendFileSync } from 'node:fs';

import { whereDetailsAre } from './exploit-details.mjs';

const get = (name) => (process.env[name] ?? '').trim();

/**
 * The page that lists this ref's alerts: the pull request's or the branch's. For any other ref, such as a tag, the page
 * without a filter, and `listed` is false.
 */
function alerts() {
  const page = `${get('GITHUB_SERVER_URL') || 'https://github.com'}/${get('GITHUB_REPOSITORY')}/security/code-scanning`;
  const pull = /^refs\/pull\/([0-9]+)\//.exec(get('GITHUB_REF'));
  const branch = get('GITHUB_REF_TYPE') === 'branch' ? get('GITHUB_REF_NAME') : '';
  const only = pull !== null ? `pr:${pull[1]}` : branch !== '' ? `branch:${branch}` : '';
  // Parentheses would end the markdown link, and encodeURIComponent leaves them.
  if (only === '') return { alertsUrl: page, listed: false };
  return { alertsUrl: `${page}?query=${encodeURIComponent(`is:open ${only}`).replace(/[()]/g, (c) => (c === '(' ? '%28' : '%29'))}`, listed: true, pull: pull !== null };
}

try {
  const { summary, warning } = whereDetailsAre({
    counts: JSON.parse(get('CREDDA_HIDDEN_DETAILS')),
    // As the upload step's own condition reads it: any case of `true`.
    uploadOn: get('CREDDA_UPLOAD_SARIF').toLowerCase() === 'true',
    // Empty when the job ended before run.mjs could say it. Then the upload did not run, and nothing is known of the file.
    ready: get('CREDDA_SARIF_UPLOAD') !== 'false',
    outcome: get('CREDDA_SARIF_OUTCOME'),
    ...alerts(),
  });
  const file = get('GITHUB_STEP_SUMMARY');
  if (summary !== '' && file !== '') appendFileSync(file, `${summary}\n`, 'utf8');
  if (warning !== '') console.log(`::warning::${warning}`);
  else if (summary !== '') console.log('The end of the job summary says where the details of this run are.');
} catch (error) {
  console.log(`::warning::Where the details of this run are could not be written (${error?.name ?? 'Error'}). Set \`keep-report: 'true'\` or \`exploit-details: 'show'\` to see them.`);
}
