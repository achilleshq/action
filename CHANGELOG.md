# Changelog

Behaviour changes a workflow author needs to know about. Engine versions are
recorded in `engine.lock.json` and the release notes of each tag. Each dated
section is live on `@v1` from that date (UTC).

## Unreleased

Not on `@v1` yet.

### Changed: on a public repository, the log and the job summary no longer give the exploit

- **Before:** in security mode the log, the job summary, the pull request comment
  and a fix pull request gave the sentence, the function, the input and the working
  exploit of each finding. On a public repository everyone could read them.
- **Now:** a new input, `exploit-details`, decides. `auto`, the default, hides the
  details on a public repository and shows them on a private or internal one. `show`
  always shows them, and `hide` never does. An unknown value fails the job. Hidden,
  those texts give the class, the count, the usual fix, what the run reached and the
  check names. When the event does not say whether the repository is public, GitHub's
  API is asked with `github-token`, and no answer means hide.
- **Where the details are:** in the code scanning alerts. The job summary ends with
  a link to them. When the alerts were not updated, it says why and what to do. Claims
  and unproven results never go to code scanning, so for them it points to
  `keep-report` or `show`.
- **Fixes:** with the details hidden, a patch that adds or changes a test is not
  proposed, because the test makes the call the exploit made. It stays in
  `fix-patches`. `show` has it proposed.
- **Unchanged:** private and internal repositories under `auto`, all of `show`,
  `keep-report`, `fix-patches`, `security-json-path`, the SARIF upload, and the text sent
  to Slack, Linear and Jira, but for where it says the rest can be read. On a public
  repository every signed-in GitHub user can download an artifact, and the job summary
  now says so.
- **What to do:** on a public repository, check that the job has
  `security-events: write`, so the alerts get the findings. If you want the old
  text there, set `exploit-details: 'show'`. Summaries and comments of earlier runs
  are not changed: delete the ones you do not want public.

### Changed: a patch written by a fixed rule, and a check the package interfered with

- **Before:** the job summary said no fix was attempted whenever no model was set
  up, and every proven patch was described as written by your own model. A probe
  with the verdict `TAMPERED` was counted as "a verdict this action does not know".
- **Now:** both are ready for a newer engine. The summary goes by the attempts,
  and the summary, the commit and the pull request say when a fixed rule wrote the
  patch. A `TAMPERED` probe is listed as a claim the package interfered with, and
  counts in `security-claims`. If nothing was proven and no other check of a
  package's exports got an answer, code scanning is not updated. Otherwise it is, and the summary
  says that GitHub may mark an earlier alert of the interfered class as fixed and
  that this is not evidence of a fix. With no model set up, the summary names each
  rule that wrote no patch, and gives its reason unless the details are hidden. Reports of engine v0.1.31 read as before, but for
  one line: with proven findings in a monorepo and no model set up, the summary asks
  for a model key. It used to say that the package has to be scanned on its own.
- **What to do:** nothing.

### Changed: a monorepo scan that has no result for one package still reports the others

- **Before:** the engine stopped with an error, the job failed, and nothing was
  reported.
- **Now:** ready for a newer engine, which keeps the results of the other packages
  and exits 5. The job still fails. First the job summary, the pull request comment
  and the outputs give the findings of the packages that were scanned, and name the
  ones that were not. Code scanning is not updated, so no earlier alert of a package
  that was not scanned is closed, and `sarif-path` is empty. The comment does not say
  that an earlier finding was tested again. Any other failure reads as before.
- **What to do:** nothing.

### Changed: a scan that tested none of your code is still reported when the engine exits 5

- **Before:** a newer engine exits 5, not 0, when its scan ended and reached none of
  the code. This action would have read that as a scan that did not finish.
- **Now:** ready for that engine. The job stays green with the same warning as today:
  the summary opens with *Achilles could not exercise this repository's code* and says
  why, and code scanning is not updated. An exit of 5 whose report does not show this,
  and does not name a package without a result, is still a failure. One more case has
  the warning: no probe but those of regular expressions got an answer, and the fuzzer
  called no function, or every call it made threw. When the probes failed or never started, the summary says that
  and asks for another run. It used to blame the package. Python packages no longer
  get advice on `package.json`. A run like this never updates
  code scanning, where a Python one could. A probe of `extra-probes` that did not run to its end is
  no longer counted as one that ran, and with `fix` on and nothing proven the summary no
  longer asks for a model key.
  On an exit of 5, `sarif-path` is empty, so an upload step of your own closes no alert.
- **What to do:** nothing. To fail the job for it, read `limited` in `security-reach`. If a
  step of your own uploads `sarif-path`, let it run only when that is not empty.

### Changed: `triage` asks for code when a report has none

- **Before:** an issue with no code block and no command got no comment.
- **Now:** it gets one that asks for them, and says when the report names no
  version or shows no error text. That comment needs an engine newer than v0.1.31;
  with v0.1.31 such an issue is still silent. When v0.1.31 already comments, because
  it could not use something in the report, the comment now also names a missing
  version or error text. A complete report still gets no comment.

### Added: the `security-claims` output, and claims named on the job summary

- **Before:** the job summary counted claims as "with a verdict this action does
  not know", and no output held them.
- **Now:** the job summary counts claims and refused claims by class. Every
  security summary has one line listing what cannot be reported as proven yet, so
  a green job is not read as a full pass. `security-claims` holds the number of
  claims, `security-reach` counts `claimed` and `refused` probes, and Slack gives
  the number of claims. `security-findings` is unchanged.
- **Reach:** a probe that ended in a claim or a refused claim now counts as having
  reached your code, so `security-reach` says `limited` less often.
- **What to do:** nothing. Do not gate a merge on `security-claims` blindly: on our
  npm scorecard 12 of 29 claims also fired on versions that were already fixed
  (engine `0b178cfe`, 2026-12-07, one run per mode).

### Changed: the security job summary gives the answer first

- **Before:** the summary opened with how many probes ran. A finding was the
  engine's class name and sentence. A claim had a count and no place.
- **Now:** it opens with what was proven, or that nothing was, then what to do
  next. Each finding says in plain words what it is, what an attacker could do if
  untrusted input reaches it, where it is, the usual fix and the command that
  replays it. Each claim says where it is. The engine's own lines are all still
  there. Security mode's summary, Slack headline and pull request comment say
  Achilles where they said Credda.
- **What to do:** nothing, unless a script of yours searches the summary or the
  comment for `Credda security`. Outputs and the hidden `<!-- credda:security -->`
  marker are unchanged.

### Changed: messages for a run that cannot start, and annotations for how it ended

- **Before:** a job that could not fetch the engine left an empty job summary. A
  missing `id-token: write` was answered with investigate mode's permissions in
  every mode, and a pull request from a fork was told to add a permission it
  already had. A security run printed nothing for the length of the run, and a
  proven finding showed only on the job summary of a green job.
- **Now:** each of these says what to change, on the annotation and on the job
  summary. A refused private repository is shown the `license` line to add. A
  push workflow with no `mode` is told to set `mode: security`. A proven finding,
  or a run that could not exercise the code, is also a warning annotation. The job
  result is the same as before in every case. The step names now say Achilles.
- **Also:** this action no longer lets `setup-node` restore or save your npm cache
  when your `package.json` has a `packageManager` field. It installs nothing.
- **What to do:** nothing, unless a script of yours matches the step names *Fetch
  and verify the Credda engine* or *Run Credda*.

### Changed: a run says when it did not check something

- **Before:** some runs read better than they were. `discover` and `sweep` did not
  say when a large repository was read only in part, or when there was no checkout.
  `sweep` called a candidate "reproduced" when the engine had failed on it. A
  security run that tested nothing still uploaded an empty file, and GitHub could
  then close earlier alerts as fixed. A second use of this action in one job could
  post the report of the first.
- **Now:** the job summary says each of these. A run that tested nothing leaves code
  scanning as it was. A result with no list of findings fails the job. An engine the
  runner stopped is named as that, and a failed `discover` or `sweep` has an
  annotation and a job summary.
- **Inputs:** a value this action cannot read is a warning. `comment: no`, `off` or an
  unknown word now posts nothing; it used to post. `yes`, `on` and `1` still post.
  The other on/off inputs do what they did: only `true` turns one on. A Linear or Jira
  destination with an input missing is named. The log names the host of `notify-url`
  and never the whole address.
- **Limits:** a job summary over 1 MiB, or a comment or pull request body over 65,536
  characters, is cut with a note. GitHub used to refuse it whole.
- **Network:** an engine download that stops part way, and the request for the GitHub
  token, are tried three times.
- **What to do:** check that `comment` is `true`, `always` or `false` if you set it. If
  you removed code that an open alert names, dismiss that alert on GitHub.

### Changed: a fix that was not judged is not called rejected

- **Before:** with `fix` on, a patch on which the check-fix gates reached no
  verdict, for example because the package has no tests that run, would read as
  rejected.
- **Now:** the job summary, Slack, Linear and Jira say *Not judged*, with the
  engine's reason, and the job summary counts these apart. Engine v0.1.31 does not
  report this outcome, so its runs read as before.
- **Outputs:** unchanged. `security-fixes` counts proven fixes only. A fix that was
  not judged has no patch in `fix-patches`, and no pull request is opened for it.
- **What to do:** nothing. A script of yours that reads `fixes` in `security.json`
  should treat `NOT_JUDGED`, and `FIX_REJECTED` with `stoppedAt` set to
  `not-judged`, as no verdict.

### Fixed: patches that changed a link, a submodule or a protected file without looking like it

- **Before:** a proposal could carry a patch that moved a submodule to another commit
  or pointed an existing symbolic link elsewhere. A patch could also change `.npmrc`,
  `.gitmodules` or a lockfile's URLs when a carriage return or a date followed the
  file name, because git leaves those out of the name.
- **Now:** all of these are refused, and nothing is pushed. After git applied a patch,
  and before the commit, the action also checks what git staged.
- **What to do:** nothing.

### Fixed: a fork's pull request is no longer named as the proposal of this action

- **Before:** when a branch of an earlier, closed proposal was still there, anyone
  could open a pull request from a fork with a branch of the same name. The job then
  said that Achilles already proposed the fix, and linked to that pull request.
- **Now:** only a pull request from a branch of your own repository counts. In this
  case the job says that the branch exists and has no open pull request.
- **What to do:** nothing.

### Fixed: no fix is proposed to the temporary branch of a merge queue

- **Before:** on `merge_group`, `security` with `fix` and `sweep` opened a pull request
  against the `gh-readonly-queue/...` branch. GitHub deletes that branch, which closes
  the pull request, and the branch it left behind stopped later runs from proposing.
- **Now:** nothing is proposed there. The patch is still in `fix-patches`, and the job
  summary says to run on push.
- **What to do:** nothing. If a run on a merge queue left `credda/` branches with a
  closed pull request, delete them.

### Fixed: the advice for a missing token on `pull_request_target`

- **Before:** a job on `pull_request_target` without `id-token: write` was told, for a
  pull request from a fork, that GitHub gives it no token, with an `if:` line that does
  not match that event.
- **Now:** it is told to add the permission, which is what is missing there.
- **What to do:** nothing.

### Fixed: a title on the `discover` summary is shown as text

- **Before:** the title of a candidate can quote your README or a file name, and it was
  not escaped. `parse<T>(x)` lost its `<T>`, and a link, an image or a `</details>` in a
  documented example took effect on the job summary.
- **Now:** it reads as it is written.
- **What to do:** nothing.

## 2026-12-12: engine v0.1.31

### Changed: security mode reports PROVEN only when a separate witness run confirms it

- **Before:** a finding could be reported as proven from the probe's own run.
- **Now:** a probe's own output is only a claim. It becomes PROVEN when a
  separate witness run repeats the exploit in fresh processes, next to a control
  run, and sees the effect. The witness covers four classes, in JavaScript and
  TypeScript packages: prototype pollution, injection to execution (with
  `extra-probes: injection`), path traversal that writes a file, and archive
  traversal.
- **Not covered yet, so never reported as a finding:** slow regular
  expressions, credentials sent across a redirect, signature and
  certificate-chain verification bypass, SSRF, reflected XSS, path traversal that
  only reads, any hit made through an MCP tool, fuzz findings, and every class in
  Python packages. These probes
  still run. A hit has the verdict `CLAIMED`, or `REFUSED` when a witness
  checked it and it did not hold, in `security.json`. The job summary counts both as
  "with a verdict this action does not know". A fuzz hit is listed under
  `dropped` in the fuzz record instead.
- **What to do:** if you gate on `security-findings`, a `0` no longer speaks for
  the classes the witness does not cover. To see the claims, set
  `keep-report: 'true'` and look for `CLAIMED`
  and `dropped` in `security.json`. Treat a claim
  as something to check, not as a proof.

### Added: `ci-verdict`, labels for failed jobs on the job summary (off by default)

- **Before:** the action said nothing about the other jobs in a run.
- **Now:** with `ci-verdict: 'true'`, a last step reads the jobs of the same
  workflow run from GitHub's API and labels each one that finished without
  passing: `CI, not the code` or `no verdict`. Each row has an Evidence
  column: the job conclusion value (such as `cancelled` or `timed_out`), or the
  failing step's name with the ci-verdict rule and the pattern that matched.
  When no rule matched, the label is `no verdict`. A failing step whose name
  also names tests is never labelled CI by its name. The decisions are ci-verdict's own
  code, vendored unchanged. It writes to the job summary only, downloads no
  log, reruns nothing, never comments and never changes the job result. No
  label is proven. ci-verdict's precision has not been measured on labelled
  real runs, and the summary says so.
- **What to do:** nothing, unless you want it. To turn it on, set
  `ci-verdict: 'true'`, add `actions: read` to your workflow's `permissions:`
  block, and put the job after the jobs you want labelled. Without a
  `permissions:` block, whether the token can read the jobs depends on your
  repository's or organization's default token permissions. See
  "Labelling failed jobs" in README.md.

### Added: `pr-comment`, one proven comment on a pull request (off by default)

- **Before:** security mode posted nothing. Findings went to the job summary
  and to code scanning.
- **Now:** with `pr-comment: 'true'` on a `pull_request` event, security mode
  keeps one comment on the pull request, found by the hidden line
  `<!-- credda:security -->` and edited in place on each run. It lists only
  proven findings, each with a fingerprint from its class, package, file and
  function (not its line), the probe's sentence and a link to the run. A run
  that proves nothing posts nothing, unless an earlier comment exists: then it
  is edited to say the earlier findings no longer prove. Nothing is attempted
  on a pull request from a fork, and the log says why. A refused post is a
  warning and never changes the job result.
- **What to do:** nothing, unless you want it. To turn it on, set
  `pr-comment: 'true'` and add `pull-requests: write` to your workflow's
  `permissions:` block. See "One comment on the pull request" in README.md.

## 2026-12-07

### Changed: security runs report a metering receipt

- **Before:** `mode: security` reported no receipt, so its runs were not counted
  toward seats or the monthly run allowance.
- **Now:** a security run that produced a result reports one receipt, the same
  nine fields investigate and triage send, with the outcome `SECURITY_PROVEN` or
  `SECURITY_NOTHING_PROVEN`. It fails open exactly as the other modes do: a
  metering failure or a 402 from the meter never changes the job.
- **If the receipt fails:** the run is not counted toward seats or the run
  allowance. The job log prints one line saying no receipt was reported, with
  the reason, and the run still finishes with its normal result.
- **What to do:** nothing. `metering-url: ''` still turns the request off.

### Changed: the `label` default is `credda`

- **Before:** `label` defaulted to `credda,codereef`, carrying both names through
  the CodeReef to Credda rename.
- **Now:** `label` defaults to `credda`. A `codereef` label is still accepted
  wherever `credda` is, and the run log shows a deprecation warning asking you to
  rename the label. A workflow that sets `label: credda,codereef` explicitly gets
  both, with no warning. In triage mode, an issue opened carrying `codereef` is
  still treated as labelled.
- **What to do:** create the `credda` label, relabel open issues, and change any
  `if: github.event.label.name == 'codereef'` in your workflow to `credda`. See
  "If your issues use the `codereef` label" in README.md.
- **Next:** a later release drops the `codereef` alias. This file will say which.
