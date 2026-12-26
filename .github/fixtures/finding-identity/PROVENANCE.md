# Where these fixtures came from

- `flat.json`, `minimist.json` and `adm-zip.json`: written by `credda security`,
  engine v0.1.31, run by this action on a GitHub runner on 2026-12-12. Each is a
  scan of a release with a flaw that is published and fixed:
  - `flat` 5.0.0: GHSA-2j2x-2gpw-g8fm (CVE-2020-36632), fixed in 5.0.1.
  - `minimist` 1.2.5: GHSA-xvch-5gv4-984h (CVE-2021-44906), fixed in 1.2.6.
  - `adm-zip` 0.4.7: GHSA-3v6h-hqm4-2rg6 (CVE-2018-1002204), fixed in 0.4.11.
- `filed-before.json`: what this action's own code at commit `05aff7ee` makes of
  those three reports and of `../security-workspace/workspace-findings.json`,
  which is made up: the pull request comment, and the title, text and labels of
  each Linear and Jira issue. It is how a comment and an issue look that were
  filed before finding-identity.mjs. Do not make it again with newer code.

Changes made after the engine wrote the three reports, and only these: the
checkout's path was rewritten to `/home/runner/work/_temp/<name>`, each finding's
`program` (the exploit) was replaced by a note giving its length, and the
top-level keys these tests do not read were left out.
