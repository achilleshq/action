# Achilles GitHub Action

Achilles runs exploits against your own package, in a sandbox on your own
runner. It reports a vulnerability only when an exploit worked and a separate
witness run confirmed it.

**Pre-release.** A public repository needs no licence and no signup. A private
one needs a licence: [ask for one](https://achilleshq.ai/contact).

## Add it to a repository

Save this as `.github/workflows/achilles.yml`:

```yaml
name: Achilles
on:
  pull_request:
  push:
    branches: [main]
permissions:
  contents: read           # check out the code
  id-token: write          # tell our service which repository is asking for the engine
  security-events: write   # list proven findings under the Security tab
jobs:
  security:
    # GitHub gives a pull request from a fork no id-token, so skip those.
    if: github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository
    runs-on: ubuntu-latest   # Linux with Docker is required
    timeout-minutes: 30
    steps:
      - uses: actions/checkout@v5
      # If your package.json points at built files, build them here first.
      - uses: achilleshq/action@v1
        with:
          mode: security   # required: the default mode waits for a labelled issue
          # license: ${{ secrets.CREDDA_LICENSE }}   # private repositories only
```

**What it costs.** About two minutes of one Linux runner on a small package. On
2026-12-12, with engine v0.1.31, the whole job took 1 min 21 s on our TypeScript
test package when nothing was proven and 1 min 50 s when one finding was. Over
a minute of each was the fuzzer, which has a 60-second budget for each package.
In a monorepo up to 10 packages are scanned, each with its own budget, so expect
far longer. No model is called and no API key is needed.

**What it installs.** Your package's dependencies, in a container, from the public
npm registry or PyPI. Your `.npmrc` and your lockfile are not used. So private
packages do not install, and the versions tested can differ from the ones you
ship. See [How your package is installed](#how-your-package-is-installed).

**What is sent to us.** Not your code. Two requests:

1. One fetches the engine. It carries a token signed by GitHub that names, in
   plain text, the repository, its owner, the login that started the run, the
   branch and the commit.
2. One is a receipt: hashed names, whether anything was proven, and how long the
   run took. A guessed name can be checked against its hash, so the hashes are
   not a secret.

If you set `license`, both can carry the key. See
[Exactly what is sent](#exactly-what-is-sent) and
[Which hosts a run contacts](#which-hosts-a-run-contacts).

**What you will see.** The job is green whatever it finds. Open the run and read
the job summary:

| The summary says | What it means | What to do |
| --- | --- | --- |
| *1 proven finding* (or more) | An exploit worked on your code and a separate witness run confirmed it. | Read the finding. The exploit program is under it. On a public repository the end of the summary says where both are. |
| *No exploit succeeded* | Not a full pass. It covers only the classes below and the code the run reached. | Read *What this run reached* on the summary. |
| *could not exercise this repository's code* | Your code was not tested. | The summary says why. Often the package was not built, or exports no functions. |

A probe that says it succeeded, with nothing to confirm it, is a claim and not a
finding. Today the summary only counts claims, under *What this run reached*, as
"with a verdict this action does not know". They are in `security.json`.

**Who can read it.** Anyone who can read the repository can read the summary and
the log. So on a public repository they give the class and the count of each
finding, and not the function, the input or the exploit. The details go to the
code scanning alerts, and the end of the summary says where they are. On a
private repository the summary holds the working exploit program of each finding.
The `exploit-details` input changes both: see
[Who sees the details](#who-sees-the-details-exploit-details). **Not on `@v1`
yet:** there the summary holds the exploit on a public repository too.

**What it can prove.** Four classes, in JavaScript and TypeScript packages:
prototype pollution, path traversal that writes a file, archive traversal, and
injection to execution (with `extra-probes: injection`). Everything else it
checks, and everything in Python, is reported only as a claim. The full table is
in [Security mode](#security-mode).

**If the job is red,** it could not run. The first line of the error says what to
change, and [How it fails](#how-it-fails) lists each case.

**On a private repository,** do this before the first run:

- Save your licence as the Actions secret `CREDDA_LICENSE` and uncomment the
  `license` line. Without it the job fails at the fetch step.
- Save the same licence as a Dependabot secret too. GitHub gives a Dependabot pull
  request no Actions secrets, so without it that job is red.
- For the alerts under the Security tab, add `actions: read` under `permissions:`
  and turn on GitHub Code Security. Without both, the job still passes and the
  findings stay on the summary.
- A dependency that is only in a private registry makes the install fail, and then
  your code is not tested.

**To block a merge on a proven finding,** add a step that fails the job, and make
its check required: see
[Failing the job](#failing-the-job-on-a-proven-finding). The other modes start
from an issue or only read the source: see [Five modes](#five-modes).

## What it does

In `security` mode a finding counts only when an exploit proved it. In
`discover` mode Achilles reads your source and runs nothing, so it reports stated
findings and unrun candidates, never proven ones. In `investigate` mode you
label a bug report or a security vulnerability and Achilles reproduces the
failure and diagnoses the cause; a patch proven by a test needs your own model
key and is not measured yet on real code. See [Five modes](#five-modes).
Opening a pull request is `open-pull-request` below: opt-in, off by default.
It proposes. It never merges.

**What has been proven.** The install path: a public repository outside our
organisation resolved this action, minted its OIDC token, was served the engine
with no signup and no licence, verified the digest, ran `triage` and posted its
comment. What has *not* been proven anywhere but our own repositories is
`investigate` -- the sandbox, the reproduction, the report. Treat the first
investigation in your repository as an experiment, not a service.

**How access is decided.** The engine service reads whether the calling
repository is public or private from the OIDC token GitHub signs. A private
repository needs a licence and is refused with a `402` at the fetch step until
it has one; a public one is not asked for a licence. Your own Actions minutes
are the other cost of a run, and `investigate` spends more of them than
`triage` does.

## Five modes

| `mode` | Fires on | Cost | What arrives |
| --- | --- | --- | --- |
| `security` | **a push or a schedule. Nobody has to file anything** | a Linux runner, Docker, an install of your package in a container, minutes | a job summary of the findings an exploit proved, each with the exploit, and the same findings in your repository's code scanning alerts. With `fix` and your own model key, a patch per proven class that the check-fix gates proved, and -- if you asked for it -- a pull request for each |
| `discover` | **a push. Nobody has to file anything** | one download and one Node process, seconds | a job summary listing the defects Achilles found in your code |
| `sweep` | **a push. Nobody has to file anything** | a runner, Docker, and a reproduction per candidate, minutes | a job summary, and -- if you asked for it -- a pull request per verified fix |
| `investigate` (default) | a label | a runner, Docker, an install of your repository, minutes | a reproduction report |
| `triage` | an issue being opened | one download and one Node process, seconds | a short note saying what Achilles could not use in the report -- **or nothing** |

`security`, `discover` and `sweep` run on a push or a schedule and need nobody
to file anything. `investigate` and `triage` start from an issue.

`discover` **runs none of your code**. It reads source and reports what it found; it
starts no container, installs nothing from your repository, makes no model call
and needs no API key. Some of what it finds is settled by reading -- a function
that calls what its siblings guard, a declaration the code beside it
contradicts -- and the summary says so. Everything else is a **candidate**: a
question with a program attached that has not been run. The summary never calls
one of those a finding.

It **posts nothing**. No issue, no comment, no pull request. Findings go to the
job summary, because a tool whose first act is to open twenty issues gets
uninstalled the same afternoon. `stated-findings` and `candidates` are outputs,
so gating a merge on either is your decision to wire up rather than ours to
make.

```yaml
# .github/workflows/credda-discover.yml
name: Achilles
on: push

permissions:
  contents: read          # read the code. It posts nothing.
  id-token: write         # mint the OIDC token that fetches the engine

jobs:
  discover:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - uses: achilleshq/action@v1
        with:
          mode: discover
```

### Security mode

`mode: security` runs the Achilles exploit probes against your repository's own
code and reports a finding only when it is proven: an exploit succeeded, and a
separate witness run saw it succeed again in fresh processes, next to a control
run. The witness does not cover every class yet, so coverage has two parts
(engine v0.1.31):

| | Classes | Languages |
| --- | --- | --- |
| **Can be reported as proven** | prototype pollution; path traversal that writes a file; archive traversal; injection to execution (with `extra-probes: injection`) | JavaScript, TypeScript |
| **Checked, reported only as claims** | regular expressions that take super-linear time; credentials sent across a redirect; signature or certificate-chain verification bypass; path traversal that only reads; server-side request forgery and reflected cross-site scripting (with `extra-probes`); any hit made through an MCP tool; every hit of the fuzzer | JavaScript, TypeScript |
| **Checked, reported only as claims** | every class | Python |

**A claim is not a finding.** The probe says it succeeded, and nothing
independent confirmed it. Claims are not in `security-findings` and not in code
scanning. They are in `security.json`, as probes with the verdict `CLAIMED`; a
fuzz hit is under `dropped` in the fuzz record. Set `keep-report: 'true'` to keep
that file. `REFUSED` means a witness checked a claim and it did not hold. An engine
after v0.1.31 can also write `TAMPERED`: the package interfered with the check of a
claim, so there is no answer. It is counted as a claim, never as clean. If a probe
that calls your package's exports did get an answer, code scanning is still updated,
and GitHub may then mark an earlier alert of that class as fixed. That is not evidence of a fix. On
`main`, and on `@v1` from its next move, the job summary also counts claims by
class and the `security-claims` output holds their number.

The fuzzer calls the package's exported functions for about a minute. The probes
read JavaScript and TypeScript packages, and Python packages with a manifest at
the repository root.

Your package is installed in a container, and every probe runs in a second
container with no network, a memory cap and a timeout. npm installs with
install scripts off. pip has no such switch, so a Python package's build code
runs in the install container. Your checkout is copied first, so nothing is
written into it. [How your package is installed](#how-your-package-is-installed)
says which registry is used and what does not install.

On a private repository each finding on the job summary carries the exploit
program that proved it, so anyone who can read the summary can run it again, with
`node` from the package's own directory. It runs without a sandbox on your
machine, so use a throwaway copy. On a public repository the summary has no
exploit unless you ask for it: see
[Who sees the details](#who-sees-the-details-exploit-details).
Results that were not proven (clean, no verdict, or a
probe of ours that crashed) are never called findings. Their counts are on the
job summary under *What this run reached*, and the rest stays in
`security.json` on the runner.

The proven findings are also uploaded as SARIF to GitHub code scanning and
appear under the repository's Security tab. Achilles stores none of them. The
file uploaded is `security.sarif`, which holds proven findings only. Unproven
patterns, when the CLI's unproven tier is on, are written to a separate
`unproven.sarif` that this action does not upload. Set `upload-sarif: 'false'`
to keep the findings on the job summary only. On a public repository that summary
has no details, so use `keep-report` with it.

On a **private** repository, GitHub accepts code scanning uploads only when
GitHub Code Security is enabled for it: "For private and internal repositories,
code scanning is available when GitHub Code Security features are enabled for
the repository"
([GitHub docs](https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/uploading-a-sarif-file-to-github)).
GitHub Code Security is a paid product on the GitHub Team and Enterprise plans.
On a private repository the upload also needs one more line under `permissions:`,
which GitHub's example on that page marks as needed there only:

```yaml
  actions: read            # private repositories only
```

Without both, the upload is refused, the job still passes, and the proven findings
stay on the job summary, with their details. Set `upload-sarif: 'false'` to skip the upload.

The workflow is at the [top of this page](#add-it-to-a-repository). To run it on
a schedule as well, add this under `on:`:

```yaml
  schedule:
    - cron: '0 6 * * 1'
```

#### How your package is installed

This is what engine v0.1.31 does. The scan works on a copy of your checkout,
without `.git` and without `node_modules`.

**JavaScript and TypeScript.** npm installs the copy in a `node:22-slim`
container, whichever package manager you use.

- **Only the public npm registry.** The address is fixed to `registry.npmjs.org`,
  and no input changes it. The copy's `.npmrc` is deleted. Registry settings for
  yarn and pnpm are not read.
- **Private packages do not install.** No registry token is used. npm asks the
  public registry for every dependency by name, so the names of your private
  packages are sent to it. If a public package has the same name and a matching
  version, npm installs that one.
- **The lockfile is not followed.** `package-lock.json` and `npm-shrinkwrap.json`
  are deleted from the copy. `yarn.lock` and `pnpm-lock.yaml` are not followed
  either. npm picks versions that match the ranges in your `package.json` on the
  day of the run. They can differ from the versions you ship, and from one run to
  the next. The report does not list them.
- Dependencies only, not `devDependencies`. In a monorepo, a development
  dependency that the package's own source imports is installed too.
- A dependency written as a URL in `package.json` is fetched from that URL. One
  hosted in git does not install, because the image has no git.
- When npm refuses the tree over a peer dependency conflict, the install is tried
  once more with `--legacy-peer-deps`, and the report says so.

**When the install fails, the job stays green.** The job summary opens by saying
that this repository's code could not be exercised because the package did not
install, and quotes npm's error. (With the details hidden, the default on a public
repository, the error can be left out: see
[Who sees the details](#who-sees-the-details-exploit-details). The summary then says
how to see it.) `security-reach` has `limited: true`. In a
monorepo where only some packages failed it has `partial: true`, and the summary
names them. The same error is in `security.json`, as `installError`.

**Python.** pip runs in a `python:<version>-slim` container (3.10 to 3.14, 3.12
unless your project asks for another).

- pip builds and installs the package at the repository root, then the
  dependencies it declares, all from PyPI. `uv.lock`, `poetry.lock` and
  `Pipfile.lock` are not read.
- When the package does not build, its modules are copied from the source, and
  the dependencies come from `pyproject.toml`, the first requirements file found,
  or `Pipfile`.
- A private index is not used. Pip options in a requirements file, such as
  `--index-url`, are not applied, and a dependency given as a git address, a URL
  or a path is not fetched.
- Wheels come first. A dependency without one is built, and build code runs with
  network access in the install container.
- What did not install is in `security.json`, under `python`:
  `dependenciesFailed`, `skippedRequires` and `buildError`.

**With `fix`,** one more install runs, to check a patch against your own test
suite. For a JavaScript package that one does read the `.npmrc` in your
repository, and `package-lock.json` when there is one. The container does not get
the runner's environment, so a registry token kept in a secret is not there.

#### Failing the job on a proven finding

Give the step an id and check the count after it:

```yaml
      - uses: achilleshq/action@v1
        id: achilles
        with:
          mode: security
      - if: steps.achilles.outputs.security-findings != '0'
        run: |
          echo "::error::Achilles proved a finding. See the job summary."
          exit 1
```

**A red job does not block a merge on its own.** Make its check required in your
branch rules. In the workflow at the top of this page the check is called
`security`. Two cases to know:

- A pull request from a fork skips this job, and GitHub reports a skipped job as
  passed, even when the check is required
  ([GitHub docs](https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/control-jobs-with-conditions)).
  So it can be merged untested. The push to your main branch after the merge is
  tested.
- On a private repository, a Dependabot pull request stays red until the licence
  is a Dependabot secret too.

Without the second step the job stays green whatever is found. The
`security-findings` output counts only proven findings. A count above zero is safe to block a merge on. **A count
of zero is not a full pass:** it says nothing about the classes in the second
part of the table above, or about Python. The job goes
red only when the probes could not run, because a count of zero from a run that
never happened would read exactly like a clean repository.

**Do not gate a merge on `security-claims` blindly.** On our npm scorecard, 12 of
29 claims also fired on versions that were already fixed (engine `0b178cfe`,
2026-12-07, one run per mode, npm packages only). Use it to decide what a person
should look at.

#### What this run reached

Under the findings, the job summary has a *What this run reached* section. It is
built only from what the engine wrote in `security.json`: the probes and how
each ended, the functions fuzzed and the calls made, how the package was loaded
from source and which modules failed and why (engine v0.1.19 or later), the
engine's notes, and any temp directory Achilles could not delete. A line the
engine wrote nothing for is left out.

- *Clean* means the probe ran against code it could drive and no exploit
  succeeded.
  For slow regular expressions, *clean* also depends on your runner. Today the
  check compares the time a pattern takes with a fixed limit, so a faster machine
  can call a slow pattern clean. We have seen one engine claim a pattern on one
  machine and call it clean on another.
- *Abstained* means the probe had nothing it could drive or measure, so it says
  nothing about that class.
- *Timed out*, *crashed* and *not run* also say nothing about that class. A
  crash is a failure of Achilles.
- *With a verdict this action does not know* counts claims and refused claims. From
  the next `@v1` move the summary names them instead:
- *Claimed* means the probe says it succeeded and nothing independent confirmed
  it. *Refused* means a witness checked the claim and it did not hold. Neither is
  a finding, and neither is clean.

The section also lists what the engine marked *NOT TESTED*, with the engine's
reason: a language whose package was never loaded (`untested`, engine v0.1.19
or later), a checkout with nothing it could scan (`unsupported`), and a scan
of a workspace root that scanned only the root (engine v0.1.19).

When a run proved nothing and reached too little to mean anything, the summary
opens with *Achilles could not exercise this repository's code*, says why, and
quotes the engine. The Slack message says the same. Reach is limited when no
finding was proven and any of these holds:

1. `installed` is `false`: the package did not install.
2. there is a fuzz record and it fuzzed 0 functions.
3. at least one probe calls the package's exports (`site.kind` is `package`)
   and none of them ended clean.
4. the engine loaded the package from source and imported no module.
5. no probe ran and no function was fuzzed.
6. none of these, and still no probe but those of regular expressions got an
   answer, and the fuzzer called no function or every call it made threw.

A workspace report has its own rule. See *Monorepos*.

The same facts are in the `security-reach` output as one line of JSON:

```json
{"limited":false,"functions":36,"probes":{"proven":0,"claimed":0,"refused":0,"clean":18,"abstained":5,"timedOut":0,"crashed":0,"notRun":0},"sourceFiles":{"loaded":12,"failed":0},"partial":false,"packages":null}
```

- `limited` is the rule above: nothing proven, and the code could not be
  exercised.
- `partial` is true when part of what was in scope was not exercised. On a
  workspace report: at least one package was not tested or was over the cap.
  On a report of one package: the engine listed something as *NOT TESTED*. An
  engine older than v0.1.19 writes no such list, so `partial` is `false` there.
- `claimed` and `refused` are on `main` only, until `@v1` moves.
- `packages` is `null` on a report of one package. On a workspace report it
  holds the package counts: `found`, `scanned`, `exercised`, `notTested` and
  `overCap`.

A field the engine did not write is `null`. The job does not fail on either
boolean. To fail it yourself when anything was not exercised:

```yaml
      - uses: achilleshq/action@v1
        id: credda
        with:
          mode: security
      - if: fromJSON(steps.credda.outputs.security-reach).limited || fromJSON(steps.credda.outputs.security-reach).partial
        run: |
          echo "::error::Achilles did not exercise all of this repository's code. See the job summary."
          exit 1
```

Gate on `limited` alone to fail only when nothing was exercised.

#### Monorepos

Engine v0.1.20 and later scan every package of a workspace: `workspaces` in
package.json, `pnpm-workspace.yaml` or `lerna.json`. It installs, probes and
fuzzes at most 10 packages. The rest are over the cap: only their regular
expressions are read. v0.1.19 scans only the root, and the summary says so.

On a workspace report the job summary opens with how many packages Achilles
exercised, such as *Achilles exercised 3 of 30 packages*, and names the ones it
did not, each with the engine's reason. It never reads as a clean pass while a
package was not exercised. *What this run reached* counts the packages found,
scanned, exercised, not tested and over the cap, then gives one line per
exercised package and lists the rest with their reasons. Long lists are cut
and say how many are not shown; `keep-report` keeps the full `security.json`.
When the scan of a package has no result, for example because the disk was full,
an engine after v0.1.31 keeps what it found in the other packages. The job then fails. The
job summary and the pull request comment still give the findings of the packages
that were scanned, and name the one that was not. Code scanning is not updated,
because an upload would let GitHub close the earlier alerts of that package, and
`sarif-path` is empty. The steps after it, such as Slack, Linear and Jira, do not
run. Read an output of such a run in a step with `if: always()`.

Each proven finding names its package. The engine starts a package's finding
ids with the package path, and that prefix is what names it.

On a workspace report, reach is limited only when no finding was proven and no
package was exercised. `installed` is `false` there when any one package did
not install, so it is not used. When some packages were exercised and some
were not, `limited` is `false` and `partial` is `true`.

**Fixes in a monorepo.** Engine v0.1.21 and later attempt one fix per package
and class, with the patch written as a diff from the repository root. A
finding in the workspace root's own code is recorded as not attempted. This
action attaches each proven patch in `fix-patches`, with the package in the
file name. It does not open pull requests for fixes inside a workspace
package yet, even with `open-pull-request: 'true'`, and the *Fixes* section
says so. This path has been run with a stand-in model only.

#### Who sees the details: `exploit-details`

**Not on `@v1` yet.** A finding is an exploit that works. Everyone can read the
log, the job summary, the annotations and the pull requests of a public
repository, so by default those texts do not give the exploit there.

| `exploit-details` | What it does |
| --- | --- |
| `auto` (default) | Hides the details on a public repository. Shows them on a private or internal one. |
| `show` | Always shows them. |
| `hide` | Never shows them. |

Any other value fails the job. `auto` reads the event. When the event does not say
whether the repository is public, as on a schedule, and on a second attempt of a
run, it asks GitHub's API with `github-token`. No answer means hide.

| | Shown | Hidden |
| --- | --- | --- |
| Class, CWE, count, usual fix, what the run reached, check names | yes | yes |
| The sentence, the function, the input, the place, the exploit program, how to replay it | yes | no |
| The engine's own notes and reasons | yes | only from a run with nothing they could quote (below) |
| Everything else the engine prints | yes | no |

A run has nothing to quote when it has no finding, no claim, no unproven result, no
fuzzer hit and no fix attempt, when no probe was refused, timed out or crashed, and
when every package was scanned. In any other run the notes and reasons are left out,
such as why an install failed or why a package was not tested. The summary then says
how to see them.

This covers the log, the job summary, the annotations, the `pr-comment` comment,
and the body of a pull request that `fix` opens. These get the details either way:
code scanning, `security-json-path`, `keep-report`, `fix-patches`, and your Slack,
Linear and Jira.

With the details hidden, the job summary ends with *Where the details are*. It
links the code scanning alerts. When the alerts were not updated, it says why and
what to do: the `security-events: write` permission is missing, `upload-sarif` is
off, GitHub refused the upload, or a package was not scanned. Claims and unproven
results never go to code scanning. For them use `keep-report`, which has everything.
`show` prints where they are, and not the exploit of an unproven result or what the
probe of a claim printed.

**A fix with a test in it is not proposed while the details are hidden.** The test
makes the call the exploit made, so the diff of the pull request would show it. The
patch stays in `fix-patches`, and the summary says so. The patches an engine writes by
a fixed rule carry such a test. Set `exploit-details: 'show'` to have them proposed.

**An artifact is not private.** On a public repository every signed-in GitHub user
can download the artifacts of a run. `keep-report` and `fix-patches` hold the
details whatever `exploit-details` is.

What `hide` does not do:

- It is not secrecy. The class is public, and so is your code. A pull request with a
  fix shows the lines it changes, and a patch can have comments that explain it. A
  test is found by the engine's word for it or by its path (`test/`, `a.spec.js`), so
  one in a file with another name is proposed with the rest.
- It does not hold against a pull request that edits the workflow. GitHub runs a
  `pull_request` event with the workflow file of the pull request, so anyone who can
  start that run can set `exploit-details: 'show'` or print the report. Require approval
  for workflow runs from forks, and do not approve one that edits the workflow.
- It changes nothing that is already public. Summaries of earlier runs stay, and a
  comment that is edited keeps its old text in GitHub's edit history.
- Runs from when a repository was private become public with it.
- On a pull request, GitHub can show a new code scanning alert next to the changed
  line, and people who can read the pull request can see it there. We have not
  checked how much of the alert that shows. To avoid it, set
  `upload-sarif: 'false'` for `pull_request` events.
- With debug logging on, GitHub's upload step can print more than usual. We have
  not checked what.

#### Keeping the report: `keep-report`

`security.json` and the rest of the engine's report are deleted with the job.
`keep-report: 'true'` copies `security.json`, `security.md`, `security.sarif` and
`unproven.sarif` (when written) to a directory named in the
`security-report-path` output. This action uploads nothing itself; add the step
to your workflow:

```yaml
      - uses: achilleshq/action@v1
        id: credda
        with:
          mode: security
          keep-report: 'true'
      # always(): a run that could not scan one package fails, and still has a report.
      - if: always() && steps.credda.outputs.security-report-path != ''
        uses: actions/upload-artifact@v4
        with:
          name: credda-security-report
          path: ${{ steps.credda.outputs.security-report-path }}
```

These files hold the exploit programs that proved each finding. Anyone who can
download the run's artifacts can read and run them. **On a public repository that
is every signed-in GitHub user.** The files are whole whatever `exploit-details` is.

#### One comment on the pull request: `pr-comment`

Off by default. With `pr-comment: 'true'`, a security run on a `pull_request`
event keeps one comment on the pull request. It finds its own comment by a
hidden first line, `<!-- credda:security -->`, and edits it in place on each
run, so a pull request never collects a stack of them.

- The comment lists only findings an exploit proved. Each has a fingerprint
  built from its class, package, file and function. The line number is not in
  it, so a finding that moves down a file keeps its fingerprint. Each also
  carries the probe's own sentence and a link to the full report: the job
  summary of the run, which shows the exploit that proved each finding or
  says where it is.
- With the details hidden (`exploit-details`, the default on a public repository)
  the comment gives each class with its count and CWE. It has one fingerprint per
  class, in a hidden line, made from the class alone.
- A run that proves nothing posts nothing, unless an earlier comment exists.
  Then that comment is edited to say the earlier findings no longer prove, and
  names their fingerprints. If the run could not exercise the code, the
  comment says that too, so "no longer prove" is not read as "fixed". A run
  that still proves other findings names the ones that stopped proving, and
  says so if part of what was in scope was not exercised.
- On a pull request from a fork, GitHub gives the job a read-only token, so
  nothing is attempted. The log says why, and the findings stay on the job
  summary.
- A refused post is a warning in the log. The job result does not change.

It needs `pull-requests: write`, which a default install does not grant:

```yaml
on:
  pull_request:
permissions:
  contents: read
  id-token: write
  security-events: write
  pull-requests: write   # pr-comment only
jobs:
  security:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - uses: achilleshq/action@v1
        with:
          mode: security
          pr-comment: 'true'
```

The comment is posted with the `github-token` input, which defaults to the
job's own `GITHUB_TOKEN`. Comments that carry the hidden line but were written
by a person are left alone.

This fingerprint (`csec-` and 16 hex characters) is not the one Linear and
Jira issues carry. That one is built from the engine's finding id, which has
the line in it. See *De-duplication* under *Slack, Linear and Jira*.

#### Extra probe classes: `extra-probes`

The engine keeps three newer probe classes behind flags, each off by default.
`extra-probes` turns on the ones you name, for the `credda security` run only:

| Name | Class | Languages | Engine |
| --- | --- | --- | --- |
| `injection` | injection to execution (CWE-94, CWE-77, CWE-78, CWE-1336) | JavaScript, Python | v0.1.18 or later |
| `ssrf` | server-side request forgery (CWE-918) | JavaScript, Python | v0.1.18 or later |
| `xss` | reflected cross-site scripting (CWE-79) | JavaScript | v0.1.19 or later |

```yaml
      - uses: achilleshq/action@v1
        with:
          mode: security
          extra-probes: injection, ssrf
```

These classes are newer than the others. Only `injection` in JavaScript and
TypeScript can be reported as proven. `ssrf`, `xss` and every Python probe are
reported only as claims (see *Security mode*). The job summary gets an *Extra
probe classes* section with one line per name: how many of its probes ran, or
that no probe of the class applied to this repository. When the engine is older
than the class, the line says it is not available in this engine, so a missing
class never reads as a clean result. An unknown name fails the job.

#### Proposing fixes: `fix`

`fix: 'true'` asks your own model for a patch for each class of finding an
exploit proved. It needs a model key: `anthropic-api-key`, or `model-api-key`
with `model-base-url` (see *Using your own model*). An engine that has fixed
rules tries those first, and asks no model for a patch a rule wrote. Engine
v0.1.31 has none. The patch is applied to a
temp copy, never to your checkout, and judged by the check-fix gates: the
exploit again, a fixed list of its variants, a fuzz of the patched functions, a
functional control, and your test suite. Only a patch the engine marks
`FIX_PROVEN` is kept. It needs engine v0.1.18 or later.

The job summary gets a *Fixes* section: per class, whether the fix was proven,
rejected (and at which gate) or not attempted (and why). With no model key, only
fixed rules are tried. Engine v0.1.31 has none, so nothing is attempted. The
summary says so, and the job ends exactly as it would without `fix`. The commit
and the pull request say whether a model or a rule wrote the patch, and the summary says so when a rule did.

Each proven patch is written to the directory in the `fix-patches` output, with
the full pull request body beside it. If you upload that directory as an artifact
of a public repository, every signed-in GitHub user can download it. With `open-pull-request: 'true'` and the two
write scopes, Achilles opens one pull request per proven fix against the branch it
scanned, through the same delivery code `investigate` and `sweep` use: one
branch per class (`credda/security-fix-<class>`), no force-push, an open
proposal met with "already proposed", and the same refusals. The body states the
finding, the CWE, that the exploit fired before the patch and not after, each
gate as the engine reported it, and the engine version. With the details hidden
(`exploit-details`, the default on a public repository) it gives the class, the
count and each gate's name and result, and the *Fixes* section leaves out reasons.
A patch with a test in it is then not proposed. A person should review
it before merging. Achilles never merges. A run on a `pull_request` event scans a
merge commit, so its fixes are attached and not proposed.

When the pull request open on a class's branch is for other findings or another
base branch, the new fix goes to `credda/security-fix-<class>-<id>` instead. A pull
request opened with the details hidden does not say which finding it is for. An open
one with the same class, the same number of findings and the same files then stops a
new proposal, and the summary asks you to check that it covers the finding.

```yaml
on:
  push:
    branches: [main]
permissions:
  contents: write          # push the fix branch
  pull-requests: write     # open the proposal
  id-token: write
  security-events: write
jobs:
  security:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - uses: achilleshq/action@v1
        id: credda
        with:
          mode: security
          fix: 'true'
          open-pull-request: 'true'
          anthropic-api-key: ${{ secrets.ANTHROPIC_API_KEY }}
      # Without open-pull-request, keep the proven patches as an artifact.
      - if: steps.credda.outputs.fix-patches != ''
        uses: actions/upload-artifact@v4
        with:
          name: credda-fixes
          path: ${{ steps.credda.outputs.fix-patches }}
```

### Sweep mode

`sweep` is `discover` carried all the way to a proposal. It discovers the defects
nobody filed, reproduces the first `max-candidates` of them in a sandbox exactly
as `investigate` does, and -- for the ones that reach a **verified** change -- opens
**one pull request each**, through the same delivery code the single-investigate
path uses. It is the surface that lets Achilles run its own loop: find, reproduce,
fix, verify, propose, with nobody labelling anything.

It **proposes nothing on a default install.** Delivery happens only when
`open-pull-request: true` **and** your workflow grants `contents: write` +
`pull-requests: write`. With `open-pull-request` off, or without those scopes,
sweep still discovers and reproduces, and the job summary says of every verified
candidate that it **would** be proposed -- nothing is pushed, and the run holds a
token that cannot write to your repository. When the scopes are missing the first
push is refused by GitHub with a message naming the two lines to add; sweep
records it, stops attempting the rest, and the job stays green.

Three guardrails hold it:

- **A hard cap.** `max-candidates` (default 3, never unbounded) is the most
  candidates one sweep reproduces, and thus the most pull requests it can open in
  a single run. A mode whose first run opens twenty pull requests gets
  uninstalled the same afternoon.
- **One idempotent pull request per finding.** Each candidate's branch is named
  from its class, file and line and from the base branch, so a re-run meets its
  own previous branches when other candidates have left the list. A finding whose
  line moves gets a new name. An existing branch with an open
  proposal is left alone and reported; a branch with no open proposal is refused
  rather than overwritten. Achilles never force-pushes.
- **Achilles proposes and never merges.** There is no merge call anywhere on this
  path.

A pull request goes to the branch the run scanned. A run on `pull_request`, on a
tag, or on a checkout that is not at the run's own commit opens none, and the job
summary says why. So does a run, sweep or security, whose workspace has
uncommitted changes to tracked files: cutting a branch would discard them. A run
that opens pull requests leaves the checkout on the branch it found it on.

```yaml
# .github/workflows/credda-sweep.yml
name: Achilles sweep
on: push        # or a schedule

permissions:
  contents: write         # push each fix branch
  pull-requests: write    # open each proposal
  id-token: write         # mint the OIDC token that fetches the engine

jobs:
  sweep:
    runs-on: ubuntu-latest    # a Linux runner with Docker; sweep reproduces in a sandbox
    steps:
      - uses: actions/checkout@v5
      - uses: achilleshq/action@v1
        with:
          mode: sweep
          open-pull-request: true
          max-candidates: '3'
          # anthropic-api-key: ${{ secrets.ANTHROPIC_API_KEY }}   # a model-backed provider fixes far more than the heuristic one
```

Drop `open-pull-request`, `contents: write` and `pull-requests: write` and the
same workflow becomes a dry run: it discovers, reproduces, and reports on the job
summary what it would have proposed, opening nothing.

`triage` runs no repository code, starts no container, installs nothing from
your repository, makes no model call and needs no API key. It reads the issue
and renders a decline reply, and it says nothing at all unless the report
contains something specific a reporter could add. Measured over 729 real inbound
issues from 40 repositories, roughly a quarter produce a specific request and
about half contain nothing a reporter could be asked for, so **silence is the
most common outcome** rather than the exception.

**Triage never claims a bug is absent.** It executes nothing, so it establishes
nothing, and the note it posts says so in its first sentence.

## Setup

Achilles is pre-release and is not offered to customers yet. This section
documents the configuration as it runs with the early teams we work with.

**What to pin.** `@v1` is a moving tag. We move it with each engine release, so a
workflow on `@v1` can change without a change on your side. To stay on one
version, pin a commit. This is the commit `@v1` points at on 2026-12-14, with
engine v0.1.31:

```yaml
      - uses: achilleshq/action@20bfde4efb7ec6881499c8fd06de7b8d70baa30b
```

A commit fixes the action and, through its `engine.lock.json`, the engine. It does
not fix the container images, which are used by tag (such as `node:22-slim`), or
the versions of your dependencies that a scan installs. There is no fixed version
tag for a current engine yet. The only release, `v1.0.0`, pins engine v0.1.5, so
do not use it. `main` can be ahead of `@v1`: what is not on `@v1` yet is under
*Unreleased* in `CHANGELOG.md`.

```yaml
# .github/workflows/credda.yml
name: Achilles on labeled issues

on:
  issues:
    types: [labeled]

permissions:
  contents: read   # checkout of the repository under test
  issues: write    # the one report comment
  id-token: write  # mint an OIDC token to fetch the engine -- see below
  # Not `contents: write`, and not `pull-requests: write`. Those two are what
  # opening a pull request needs, and this install opens none: `open-pull-request`
  # is off by default, so it reports and stops. See "Opening a pull request"
  # below for what turning it on costs.

jobs:
  investigate:
    if: github.event.label.name == 'credda'
    runs-on: ubuntu-latest
    timeout-minutes: 30
    # One Achilles run per issue at a time. Removing and re-applying the label
    # fires this workflow again, and two runs on one issue race to comment --
    # and, with `open-pull-request` on, race to push the same branch, since the
    # branch name is derived from the issue number. `cancel-in-progress: false`
    # queues the second rather than killing a reproduction halfway through.
    concurrency:
      group: credda-issue-${{ github.event.issue.number }}
      cancel-in-progress: false
    steps:
      - uses: actions/checkout@v5
      - uses: achilleshq/action@v1
        with:
          # Named explicitly. It is also the default, and the action re-checks
          # the applied label against this input.
          label: credda
          # Optional. Without it the deterministic heuristic provider runs:
          # it reproduces and reports, and cannot reason over prose.
          # anthropic-api-key: ${{ secrets.ANTHROPIC_API_KEY }}
```

Then create the label the workflow triggers on, once, from a clone of the
repository (or from anywhere, with `--repo owner/name`):

```
gh label create credda --description 'Achilles reproduces this bug in a sandbox and comments what it established.'
```

That is the whole install on a public repository. No GitHub App, no webhook
endpoint, no hosting, no database, no signup, and no credential beyond the job's
own token unless you choose to add a model key.

On a **private** repository, add one more line, and without it the job fails at
the fetch step with a `402`:

```yaml
      - uses: achilleshq/action@v1
        with:
          license: ${{ secrets.CREDDA_LICENSE }}
```

`runs-on: ubuntu-latest` is not decoration: `investigate` refuses to start on a
runner where its Docker sandbox is unavailable rather than running your code on
the host.

### If your workflow says `Credda-io/action@v1`

This repository moved from `Credda-io` to `achilleshq`. Change the line to
`uses: achilleshq/action@v1`, the one every example above shows.

### If your issues use the `codereef` label

Until this change the `label` default was `credda,codereef`, so a repository set up
under the CodeReef name kept working. The default is now `credda`. A `codereef`
label is still accepted wherever `credda` is, so nothing goes quiet, but the run log
shows a warning:

```
Warning: The 'codereef' label is deprecated. Credda still runs on it for now, but a later release will not. ...
```

To move: create the `credda` label (`gh label create credda`), relabel open issues,
and change `codereef` to `credda` in your workflow's `if:` if it names the label. A
workflow that sets `label: credda,codereef` explicitly gets both with no warning.
A later release drops `codereef`; `CHANGELOG.md` will say which.

### Why `id-token: write`

**This is a third permission, and it is new.** This action used to need exactly
`contents: read` and `issues: write`, and the short permission list was
advertised as a feature. It is three lines now rather than two, and that is a
real regression in that story rather than a detail to skip past.

The Achilles engine is not in this repository. This repository is a *launcher*:
it downloads the engine at run time from the Achilles service, checks it
against a digest committed here, and runs it. The service has to decide whether
the job asking is entitled -- free on a public repository, licensed on a private
one -- and the way it decides is a **GitHub Actions OIDC token**. With
`id-token: write`, the job can ask GitHub for a short-lived token stating which
repository is running, who owns it, and whether it is public or private. GitHub
signs those statements; Achilles checks the signature. GitHub also puts other
facts about the run in the same token, such as who started it, the branch and the
commit. They are listed in [Exactly what is sent](#exactly-what-is-sent).

What `id-token: write` grants:

- the ability for **this job** to **mint** a token that says which repository it
  is. That is the whole of it.

What it does not grant:

- no read or write access to your code, issues, packages or secrets;
- no access for Achilles to your repository -- the token travels from your
  runner to our service and proves your identity to us, never ours to you;
- no use anywhere else: it is minted for the Achilles audience and is rejected by
  any other service, and a token you already mint for AWS or Vault is rejected
  by ours.

The alternatives were worse. A download token issued with your licence is a
bearer secret sitting in a workflow file, and it leaks the first time somebody
pastes that file into a gist. A private container image pulled with a shared
credential is the same secret in a different wrapper, and per-customer registry
access does not scale past a handful of customers. OIDC distributes nothing, so
there is nothing to leak.

**If you would rather not grant it**, see *Running without depending on
Achilles* below -- a copy of the engine on your own storage removes the OIDC step
entirely.

### What happens when Achilles is down

**Your job does not start.** That is the second cost of the same change and it
deserves to be blunt: before the engine moved out of this repository, nothing
Achilles operated could stop your build. Now our service is in front of every
run.

When it happens the failure names itself. The step is called *Fetch and verify
the Credda engine* and the message says whose problem it is:

```
Credda could not reach its engine service at https://backend.credda.io/v1/engine
(<the network error>). This is an outage on our side or a network problem on the
runner, not a problem with your repository.
```

The download is attempted **three times** -- so twice more after the first
failure, two seconds apart and then four -- before the job fails. Only timeouts,
`408`, `429` and `5xx` are retried. A refusal is not: if the service answers
`402` because a private repository has no licence, re-asking cannot change the
answer, and the sentence the job prints is the one the service wrote rather than
one this action guessed.

**Nothing else about Achilles changed:** the metering receipt still fails open
and still cannot redden a build (see *It cannot break your job*). Only the
engine download is load-bearing, because it is the code itself.

### Running without depending on Achilles

Two inputs remove both requests to us. They are separate:

```yaml
- uses: achilleshq/action@20bfde4efb7ec6881499c8fd06de7b8d70baa30b
  with:
    engine-archive: /opt/credda/engine-v0.1.31.tar.gz   # no engine request, no token
    metering-url: ''                                    # no receipt
```

`engine-archive` alone stops the engine request, and then `id-token: write` is not
needed. The receipt is still sent until `metering-url` is empty.

The path is read on the runner, so getting the file there is your step, not
ours: a checkout, an `actions/cache` restore, an `aws s3 cp`, whatever you
already use. The copy is checked against the same digest in the same
`engine.lock.json`, so this weakens nothing. The archive for a given commit never
changes. `@v1` does move, and then an old copy fails the digest check, so pin a
commit when you keep a copy.

**How to get the archive.** There is no download page and no release file. The
service gives the archive only to a GitHub Actions job that shows its token, so a
job on a runner that can reach `backend.credda.io` has to save it once. This job
does that with the launcher's own code:

```yaml
name: Save the engine archive
on: workflow_dispatch
permissions:
  contents: read
  id-token: write
jobs:
  save:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
        with:
          repository: achilleshq/action
          ref: 20bfde4efb7ec6881499c8fd06de7b8d70baa30b   # the commit you pin
      - env:
          CREDDA_LICENSE: ${{ secrets.CREDDA_LICENSE }}   # private repositories only
        run: |
          node --input-type=module -e '
            import { readFileSync, writeFileSync } from "node:fs";
            import { DEFAULT_ENGINE_URL, download, mintIdToken } from "./launcher/fetch-engine.mjs";
            import { parseLockfile, verifyDigest } from "./launcher/integrity.mjs";
            const lock = parseLockfile(readFileSync("engine.lock.json", "utf8"));
            const bytes = await download({
              endpoint: DEFAULT_ENGINE_URL,
              version: lock.version,
              licenseKey: process.env.CREDDA_LICENSE ?? "",
              token: await mintIdToken(),
            });
            verifyDigest("the engine archive", bytes, lock.archiveDigest);
            writeFileSync(`engine-${lock.version}.tar.gz`, bytes);
          '
      # Next: copy engine-v0.1.31.tar.gz to storage your runners can read.
```

**What this does not give you.** A security run still pulls its container images
and installs your dependencies from the public registries. No input points those
at a mirror. So on a runner with no outside access at all, the install fails for
any package that has dependencies, and the run does not test your code.

### How the engine gets here, and why you can trust it

The thing this launcher must never get wrong is that it downloads code and then
executes it inside your checkout, in a job holding your `GITHUB_TOKEN`. So:

1. `engine.lock.json` in **this repository** pins the SHA-256 of the engine
   archive and of every file inside it. It arrives with the tag you pinned, over
   git, in the same commit as the code that reads it. The server's own answer is
   never consulted for the decision.
2. The archive is downloaded **into memory** and hashed. On a mismatch the job
   fails and **nothing is written to disk and nothing is executed**.
3. It is unpacked in memory by a reader that can only produce files the lockfile
   already names -- no symlinks, no absolute paths, no traversal, no extras.
4. Every file is hashed against its own pinned digest.
5. Only then is anything written.

There is no flag that skips any of this. The consequence, stated plainly: if our
service, our storage, or the network between them were compromised, an attacker
could **stop** your job and could not make it run anything.

The honest note in the other direction: the engine is not secret from you.
Anything that runs on your runner is readable by you, by construction. Keeping
it out of a public repository stops casual copying and makes the paid tier
enforceable; it is not a claim that the code is hidden from the people running
it.

### Adding the triage job

A second job in the same workflow, on the same trigger block. Both jobs want the
same permissions and the same token, and both carry the **same** `concurrency`
group -- the one already on the investigate job above, keyed on the issue
number. That is what stops a triage run and an investigation racing to comment
on one issue, and it only does it if both jobs name the same group: a group on
one job alone serialises that job against itself and nothing else.

```yaml
on:
  issues:
    types: [labeled, opened]   # `opened` is what arms triage

jobs:
  triage:
    if: github.event.action == 'opened'
    runs-on: ubuntu-latest
    timeout-minutes: 10
    concurrency:
      group: credda-issue-${{ github.event.issue.number }}
      cancel-in-progress: false
    steps:
      # Optional. Without it triage still runs; with it, a refusal can say
      # "this repository holds no `repro.js`" instead of staying quiet.
      - uses: actions/checkout@v5
      - uses: achilleshq/action@v1
        with:
          mode: triage
```

An issue that is opened *already carrying* the trigger label gets no triage
note: an investigation is about to run on it, and one thread does not need two
bots. The other order -- opened, then labelled later -- cannot be prevented,
because the note is already posted; the note names the label that runs the full
investigation, so the report that arrives later is the follow-up it pointed at.

> **Do not pin a branch.** A branch is whatever was last pushed to it. `@v1` is a
> tag we move at each engine release. A commit SHA never moves. If your policy
> does not allow a moving tag, pin the commit, as [Setup](#setup) shows.

### Why you create the label rather than the workflow creating it for you

Creating a label needs only the `issues: write` this workflow already has, so
the permission is not what stops it. The timing is. This workflow runs *because*
a label was applied, so a step that created the label would run strictly after
the one moment it was needed -- the first person to reach for `credda` still
has to type it into an empty label picker. Anything that fixes that has to fire
on an earlier event, such as a small `ensure-label` job on `workflow_dispatch`
and on pushes that touch the workflow file. The one-line `gh` command above buys
the same thing for a repository that would rather keep the workflow to one
trigger.

## Inputs

| Input | Default | What it does |
| --- | --- | --- |
| `mode` | `investigate` | `investigate` reproduces a labelled issue; `triage` reads a newly opened one; `discover` reads the repository and reports what nobody filed; `sweep` discovers, reproduces, and opens a pull request per verified fix; `security` runs exploit probes and reports only proven findings. |
| `upload-sarif` | `'true'` | **Security mode only.** Uploads proven findings to GitHub code scanning. Needs `security-events: write`. A refused upload does not fail the job. |
| `exploit-details` | `auto` | **Security mode only.** Whether the log, the job summary, the annotations, the pull request comment and a fix pull request give the details of a finding. `auto` hides them on a public repository and shows them on a private or internal one; `show` always shows them; `hide` never does. An unknown value fails the job. See *Who sees the details*. |
| `extra-probes` | `''` | **Security mode only, opt-in.** A comma-separated list of `injection`, `ssrf` and `xss`, the probe classes the engine keeps behind flags. An unknown name fails the job. See *Extra probe classes*. |
| `fix` | `'false'` | **Security mode only, opt-in.** Asks your own model for a patch per proven finding class and keeps only a patch the check-fix gates prove. Needs a model key. Engines after v0.1.31 can also write some patches by a fixed rule, without one. With `open-pull-request` on, opens a pull request for each fix the gates proved. See *Proposing fixes*. |
| `keep-report` | `'false'` | **Security mode only, opt-in.** Copies `security.json`, `security.md` and the SARIF files to the directory in `security-report-path`, for your own `actions/upload-artifact` step. They hold the exploit programs, and on a public repository every signed-in GitHub user can download an artifact. See *Keeping the report*. |
| `pr-comment` | `'false'` | **Security mode only, opt-in.** On a `pull_request` event, keeps one comment on the pull request listing only proven findings, edited in place on each run. Posts nothing when nothing is proven and there is no earlier comment. Needs `pull-requests: write`. Never posts on a pull request from a fork. See *One comment on the pull request*. |
| `ci-verdict` | `'false'` | **Any mode, opt-in.** Labels each failed job of this workflow run as `CI, not the code` or `no verdict`, using [ci-verdict](https://github.com/achilleshq/ci-verdict) on GitHub's job data, and writes the table to the job summary. Each row cites the evidence it rests on. Nothing is rerun, so no label is proven. **ci-verdict's precision has not been measured on labelled real runs.** Needs `actions: read`. Never comments and never fails the job. See *Labelling failed jobs*. |
| `max-files` | `'4000'` | In `discover` and `sweep` mode, the most source files to read. Ignored by the other modes. |
| `max-candidates` | `'3'` | **Sweep mode only.** The most discovered candidates one sweep reproduces and proposes -- a hard cap on the pull requests a single run can open. Never unbounded. |
| `label` | `credda` | Comma-separated list of labels that trigger an investigation (`*` accepts any). The first entry is the one Achilles names when it invites a maintainer to apply a label. In triage mode, the labels Achilles stays quiet for. The old CodeReef label, `codereef`, is still accepted wherever `credda` is, with a deprecation warning; see [If your issues use the `codereef` label](#if-your-issues-use-the-codereef-label). |
| `sandbox` | `docker` | Execution plane for repository code. `docker` is the only isolated plane, and needs a Linux runner. |
| `anthropic-api-key` | `''` | Optional. Without it the deterministic heuristic provider runs. Pass a secret. |
| `model-base-url` | `''` | Optional. Base URL of your own OpenAI-compatible endpoint, such as a vLLM server. See *Using your own model*. |
| `model-api-key` | `''` | Optional. Key for that endpoint. Required when either other `model-` input is set. Pass a secret. |
| `model-name` | `''` | Optional. Model id the endpoint serves. Empty uses `qwen/qwen2.5-coder-32b-instruct`. |
| `github-token` | `${{ github.token }}` | Posts the report comment, posts or edits security mode's `pr-comment` when that is on, reads this run's jobs when `ci-verdict` is on, and -- only when `open-pull-request` is on -- makes the `gh` calls that open the proposal. The branch itself is pushed with the credential `actions/checkout` persisted, not with this value, so passing your own token here changes who opens the pull request and not who pushes the branch. |
| `comment` | `'true'` | `true` comments when something was established, `always` comments regardless, `false` never. |
| `open-pull-request` | `'false'` | **Opt-in, off by default.** `true` commits a *verified* fix to a branch and opens a pull request. Requires you to grant `contents: write` and `pull-requests: write` on your own `GITHUB_TOKEN`. A run that did not produce a verified fix opens nothing. See *Opening a pull request*. |
| `notify-url` | `''` | **Opt-in, off by default.** A URL to POST the run's facts to when it established something or stated a finding. A `hooks.slack.com` URL gets one sentence in Slack's `{text}` shape. Sent from your runner to your URL; nothing reaches Achilles, and the report itself is never sent. A failure cannot fail your job. See *Notifying a channel*. |
| `slack-webhook-url` | `''` | **Opt-in, off by default.** A Slack incoming-webhook URL, mapped from a secret. Posts one Block Kit message. See *Slack, Linear and Jira*. |
| `notify-on` | `'findings'` | When the Slack message is sent: `findings` (only when the run proved or stated something) or `always`. |
| `linear-api-key`, `linear-team-id` | `''` | **Opt-in.** Security mode files one Linear issue per proven finding. Both are required. |
| `jira-base-url`, `jira-email`, `jira-api-token`, `jira-project-key` | `''` | **Opt-in.** Security mode files one Jira Cloud issue per proven finding. All four are required. The URL must be https on a public host. |
| `jira-issue-type` | `'Bug'` | The Jira issue type to create. |
| `max-issues` | `'10'` | The most issues one run may create in Linear, and the most in Jira (each has its own cap). |
| `license` | `''` | **Required on a private repository**, which will not start without one. A public one does not need it, and our service does not read it there, but the engine request carries it whenever it is set. It also enables decline replies on a private repository. Pass a secret, never a literal. |
| `metering-url` | `https://backend.credda.io/v1/runs` | Where one run receipt goes. Set to `''` to send no receipt. The engine request is separate: see `engine-archive`. |
| `engine-url` | `https://backend.credda.io/v1/engine` | Where the engine is fetched from. Whatever it returns is still checked against the digest in this repository's `engine.lock.json`, so pointing it somewhere hostile produces a failed job, not a compromised one. |
| `engine-archive` | `''` | Path on the runner to a mirrored copy of the engine archive. When set, **no engine request is made and no OIDC token is minted**; the copy goes through the identical digest check. The receipt is still sent unless `metering-url` is `''`. |

Every input has a default and none is required on a public repository, so
`uses:` with no `with:` block at all is a working configuration, for the default
`investigate` mode on a labelled issue. On a push it skips and tests nothing.

### The defaults point at `backend.credda.io`

Both `metering-url` and `engine-url` default to **`backend.credda.io`**, where
the Achilles metering and engine-delivery service runs. `metering-url` moved when
metering was ported into credda-backend (2026-09-06); `engine-url` moved on
2026-10-24, once the engine store was populated and the backend was serving
`/v1/engine` — the last of the two to move because it is the one input that can
genuinely fail a build, so it changed only after a real runner was *observed*
being served the engine. That proof is `smoke.yml`: it fetches the engine with a
GitHub-signed OIDC token and checks the bytes against `engine.lock.json`. The
client carries the same `metering-url` string as `DEFAULT_ENDPOINT`
(`core/packages/metering/src/client.ts`), which the engine repository's
`client.test.ts` asserts, so the launcher and the client never disagree about
where a receipt goes.

The OIDC audience the launcher requests (`ENGINE_AUDIENCE` in
`launcher/fetch-engine.mjs`) is also `https://backend.credda.io/v1/engine`. An
audience is a string the service compares, not an address anything connects to,
and the verifier accepts both the current and the legacy name
(`ACCEPTED_ENGINE_AUDIENCES` in the engine repository), so a workflow pinned to
an older tag keeps working: the legacy `metering.codereef.app` endpoint stays
answering until no supported pin still uses it.

Not `api.credda.io`: that host redirects to credda.io and routes no `/v1/*`
path. The runtime endpoints are on `backend.credda.io`.

If you have pinned either input explicitly, nothing here affects you.

## Outputs

| Output | Mode | Value |
| --- | --- | --- |
| `security-findings` | security | How many findings were proven. Claims are not counted, so `0` says nothing about the classes that can only be reported as claims. See *Security mode*. |
| `security-claims` | security | **Not on `@v1` yet.** How many probe successes and fuzzer hits nothing independent confirmed. Not findings, and many are wrong: 12 of 29 fired on already fixed versions on our npm scorecard. See *Security mode* before you gate on it. Empty when the engine listed no probes. |
| `sarif-path` | security | Absolute path of the SARIF file on the runner. It holds the details of each finding. Empty when a package of a monorepo was not scanned, or when the engine ended with 5, that nothing was tested. In a step of your own, test that it is not empty. |
| `security-fixes` | security | With `fix` on, how many fixes the check-fix gates proved (`FIX_PROVEN`). Empty when `fix` is off. |
| `fix-patches` | security | With `fix` on, a directory on the runner holding each proven patch and its full pull request body, for `actions/upload-artifact`. On a public repository every signed-in GitHub user can download an artifact. Empty when no fix was proven. |
| `security-json-path` | security | Absolute path of `security.json` on the runner: the proven findings in full. |
| `security-reach` | security | One line of JSON: `limited`, `functions`, `probes` by verdict, `sourceFiles`, `partial` and `packages`. `limited` is true when the run proved nothing and could not exercise the code. `partial` is true when part of what was in scope was not exercised. `packages` holds a workspace's package counts, or `null`. A field the engine did not write is `null`. See *What this run reached* and *Monorepos*. |
| `security-report-path` | security | With `keep-report` on, a directory on the runner holding `security.json`, `security.md` and the SARIF files, for `actions/upload-artifact`. They hold the exploit programs, and on a public repository every signed-in GitHub user can download an artifact. Empty otherwise. |
| `engine-version` | either | The engine version this run verified and executed, from `engine.lock.json`. The same number as the action's own release. |
| `should-post` | either | Whether a comment was posted. One predicate, computed in `run.mjs`, read by the posting step. `false` in `discover` and `sweep`, which run on a push and have no issue to comment on, and in `security`, whose `pr-comment` does not use it. |
| `candidates` | discover, sweep | How many candidates the run produced. In `sweep`, how many discovery wrote before the `max-candidates` cap. |
| `stated-findings` | discover, sweep | In `discover`, findings settled by reading. In `sweep`, the count of candidates that reached a verified change -- the run's real yield. |
| `investigation-id` | investigate | The investigation id, for `credda inspect` / `credda report`. |
| `outcome` | investigate | Terminal outcome, e.g. `REPRODUCED_AND_DIAGNOSED` or `NO_RUNNABLE_CHECK`. |
| `established` | investigate, sweep | In `investigate`, whether the run established anything about the repository. In `sweep`, `true` when at least one candidate reached a verified change. |
| `report-path` | investigate | Absolute path of the Markdown report on the runner. |
| `pull-request-opened` | investigate | Whether this run had a verified fix to deliver and went on to deliver it. `false` whenever `open-pull-request` is off, and `false` when it is on and the run produced no verified fix. Both are correct outcomes. It is written *before* the push, so on a job that did not succeed, read the step rather than this. |
| `triage-outcome` | triage | `COMMENT` when Achilles had something specific to ask for, `SILENT` when it correctly had nothing to say. Both are successes. |
| `comment-path` | triage | Absolute path of the decline reply on the runner, or empty when silent. |
| `skipped` | either | `true` when this event was not one Achilles acts on -- the wrong label, the wrong issue action, or an issue opened already labelled -- and `false` when it ran. A skip is a success, and it is the one outcome that otherwise looks identical to a run that never started. The reason is on the job summary. |

## What it needs, and what it refuses

- **A Linux runner with Docker** (`ubuntu-latest` is both), in `investigate`,
  `sweep` and `security` mode. In `investigate` and `sweep`, repository code
  executes only inside the Achilles sandbox, which has its network removed before
  anything from the repository runs. Security mode runs every probe in a
  container with no network. The action refuses a non-Linux runner for the
  docker plane in `investigate`, and for every `security` run, rather than
  degrading to host execution. `triage` and `discover` run no repository code
  at all, so they do not ask for that and the check is skipped for them.
- **Least privilege, with one addition that is called out rather than folded
  in.** The `investigate` install needs `contents: read`, `issues: write` and
  `id-token: write`, nothing else. Security mode needs `contents: read`,
  `id-token: write` and `security-events: write`, the last for the code
  scanning upload, which needs `actions: read` as well on a private repository.
  Not `contents: write` and not `pull-requests: write`: on a default install
  this launcher creates no branch, pushes no commit and opens no pull request,
  so it asks for neither, and the token it holds cannot write to your
  repository whatever happens inside the engine. Those two scopes are needed
  only by the opt-in `open-pull-request` feature, which is off unless you turn
  it on and which is documented in *Opening a pull request* below. Security
  mode's opt-in `pr-comment` needs `pull-requests: write` alone, to post one
  comment; see *One comment on the pull request*. `id-token: write` is the
  price of the engine no longer being published in this repository; it lets the
  job mint a token saying which repository it is and grants no access to
  anything of yours. See *Why `id-token: write`* above,
  including how to drop it entirely by mirroring the artifact. If a fork of this
  workflow asks for more than its mode needs, that is the fork's decision and
  not this action's requirement.
- **The issue text is treated as hostile.** It is read from the event JSON,
  written to a file, and passed by file name everywhere: `@file` into the CLI,
  `--body-file` into the comment. It is never interpolated into a shell, and
  the runner's workflow-command parsing is suspended around the one stream that
  quotes it.
- **The action installs nothing on the runner except Node.** It runs no package
  manager there. It sets up Node 24, which the hosted runners largely have
  already. On `@v1` today that step can also restore and save GitHub's npm cache,
  when your `package.json` names npm in `packageManager`.

  The engine is the one download the action makes itself, checked against a
  SHA-256 digest committed in this repository before a byte reaches the disk.
  See *How the engine gets here* and *What happens when Achilles is down* above.

  The engine then does its own work in containers, and that work installs
  packages. `security` mode installs your package with npm or pip: see
  [How your package is installed](#how-your-package-is-installed). `investigate`
  and `sweep` build a sandbox image and install your repository's dependencies in
  it. `discover` and `triage` install nothing.

### Which hosts a run contacts

**Read from the code of `@v1` (engine v0.1.31) on 2026-12-12. Not yet recorded on
a run.** Use it to plan a firewall rule, and test the rule before you rely on it.
The runner's own traffic to GitHub, and the other steps of your workflow, are not
listed. Where a tool picks its own host (apt, pip, rustup, Maven), the table names
that tool's default.

| Host | Modes | Why | What removes it |
| --- | --- | --- | --- |
| The address GitHub gives the job for tokens, under `actions.githubusercontent.com` | all | To get the signed token | `engine-archive` |
| `backend.credda.io` (`/v1/engine`) | all | The engine archive | `engine-archive` |
| `backend.credda.io` (`/v1/runs`) | `security`, `investigate`, `triage` | The receipt | `metering-url: ''` |
| GitHub, or `nodejs.org` | all | Node 24, when the runner does not have it, and the npm cache described above | nothing |
| Docker Hub | `security` | `node:22-slim`, and `python:<version>-slim` for a Python package. An image already on the runner is not pulled again | nothing |
| `registry.npmjs.org` | `security` | Your package's dependencies | nothing |
| `pypi.org`, `files.pythonhosted.org` | `security`, with a Python package at the root | Dependencies, build tools and the Atheris fuzzer | nothing |
| Debian's package servers | `security`, when a claim goes to the witness, and with `extra-probes: ssrf` | Tools for a second image, built on the runner | nothing |
| Any URL your `package.json` or a dependency names, and any host a Python package's build code calls | `security` | The install step has network access | nothing |
| GitHub's API | `security` | The code scanning upload | `upload-sarif: 'false'` |
| GitHub's API | `security` | Whether the repository is public, when the event does not say (a schedule, a second attempt) | `exploit-details: 'show'` or `'hide'` |
| GitHub's API | the mode that uses each input | Comments, pull requests and failed job labels | `comment: 'false'`; `pr-comment`, `open-pull-request` and `ci-verdict` are off by default |
| Docker Hub, Debian, `go.dev`, `sh.rustup.rs` and `static.rust-lang.org`, `rubygems.org`, `dlcdn.apache.org`, `repo.maven.apache.org`, `builds.dotnet.microsoft.com`, `github.com`, `registry.npmjs.org` | `investigate`, `sweep` | Building the sandbox image | nothing |
| The hosts your repository's own install uses | `investigate`, `sweep` | Installing its dependencies in the sandbox, before the network is removed | nothing |
| `api.anthropic.com`, or your `model-base-url`, or `integrate.api.nvidia.com` when only a model key is set | `security` with `fix`, `investigate`, `sweep` | Your own model. It is sent parts of your source code | Off until you pass a key |
| Your webhook, `hooks.slack.com`, `api.linear.app`, your Jira site | the mode that uses each input | Messages and issues you asked for | Off by default |

The containers that run exploit probes, the fuzzer and the witness have no
network.

### Using your own model

Achilles can reason with any OpenAI-compatible endpoint instead of Anthropic,
such as a vLLM server or NVIDIA NIM. You pay for the GPU and Achilles pays nothing.

```yaml
      - uses: achilleshq/action@v1
        with:
          model-base-url: http://gpu-host:8000/v1
          model-api-key: ${{ secrets.CREDDA_MODEL_API_KEY }}
          model-name: Qwen/Qwen2.5-Coder-32B-Instruct
```

The inputs map onto the engine's `CREDDA_OPENAI_BASE_URL`,
`CREDDA_OPENAI_API_KEY` and `CREDDA_OPENAI_MODEL`. Setting any of them also
sets `CREDDA_PROVIDER=openai-compatible`, so your endpoint is used even if
`anthropic-api-key` is passed as well, and a missing key fails the run instead
of letting it continue without a model. Leave `model-base-url` empty with a key
set to use NVIDIA NIM.

- **The runner must reach the endpoint.** Model calls are made by the engine
  on the runner, outside the sandbox. A model on a private network needs a
  self-hosted runner that can reach it. The default docker sandbox still
  needs Linux and Docker on that runner in `investigate` mode.
- **Repository code never reaches it.** With the docker sandbox, repository
  code runs in a container whose network is removed before any of it runs, and
  whose environment is built explicitly, so neither the endpoint nor its key is
  visible to it.
- **Cost is not metered.** Achilles has no price for your endpoint, so the run
  reports the cost as unknown rather than as zero.

### Opening a pull request

**Off by default.** Everything above ends with a report: Achilles reproduces the
reported failure, diagnoses it, and -- with a model-backed provider -- writes a
patch and proves it with a regression test that fails on the unpatched tree and
passes after. Until you turn this on, that patch reaches you as text inside an
issue comment and goes no further.

Turning it on has Achilles commit the patch and the regression test to a new
branch and open a pull request whose body is the same report. It is one input:

```yaml
permissions:
  contents: write        # replaces `contents: read`: push the branch
  issues: write          # the report comment
  id-token: write        # mint an OIDC token to fetch the engine
  pull-requests: write   # open the proposal

# ...
      - uses: achilleshq/action@v1
        with:
          open-pull-request: 'true'
```

**Those two write scopes are on your own `GITHUB_TOKEN`, granted by you, in
your own workflow file.** There is no OAuth app in this path, no GitHub App, no
credential of ours, and no copy of your code on our side. The push and
the pull request are made by your job, on your runner, with a token GitHub
minted for that job and destroyed when it ends. Nothing you grant here reaches
us.

Which is also the one thing to check if your checkout is hardened: the branch is
pushed with the credential `actions/checkout` persisted on `origin`, so
`persist-credentials: false` on that step leaves nothing to push with. Achilles
has no credential of its own to fall back on -- that is the property, not a gap
-- so it names that setting and stops. The `github-token` input is read by `gh`
for the proposal itself and is not what git pushes with.

**It never merges.** There is no merge call anywhere on this path: no
auto-merge, no review approval, no branch-protection bypass. A pull request is
a claim made to a human, and the human decides. A test fails if a merge verb
appears.

**It refuses to propose an unproven fix, even when it is on.** The gate is the
engine's own record of what was *executed*: the run must have reached
`READY_FOR_REVIEW`, a patch row must have survived it, a verification must have
run, the regression test must have **failed before the change and passed
after**, and the verdict must be `VERIFIED` — or `PARTIALLY_VERIFIED` where the
recorded signals prove the reported failure changed shape rather than survived,
which is the second of the gate's two paths and not a softer reading of the
first. A run that reproduced your bug and stopped there pushes nothing and
says so on the job summary. That decision is made once, in the engine, and the
launcher reads the answer -- it has no opinion of its own about what counts as
proven.

**It will not clobber a branch.** The branch name is `credda/fix-issue-<n>`, so
a re-run on the same issue meets the branch its previous run pushed. If a pull
request is still open from it, the job says so and stops. If the branch exists
with no open pull request -- somebody closed it, or committed to it -- the job
refuses and names the branch. There is no force-push on any path.

**What it does when your admin has said no.** If the organisation has *Allow
GitHub Actions to create and approve pull requests* turned off, the branch is
pushed and `gh` refuses the proposal; the job fails naming that setting and its
location in Settings, and telling you the branch is there to open by hand. A
missing write scope, a branch protection rule and a patch that no longer
applies each get their own named message rather than the API's.

**What no patch may change, in any mode.** Before git sees a patch, Achilles
refuses it if it touches `.github/` or any other CI configuration, a registry
file such as `.npmrc`, `.gitmodules` or `.gitattributes`, a path outside the
repository, a symbolic link or a submodule, or adds a URL to a lockfile. It also
refuses a file named without the `a/` and `b/` prefixes git writes, because git
would read that name as another path. Once git has applied the patch, Achilles
checks what git staged for the same things before it commits. Nothing is pushed
and the summary names the path.

**What has not been proven about this feature.** It has not been run against a
real repository from this checkout. The gate, the branch naming and the refusal
messages are covered by tests; the push, the `gh pr create` call and the
permission errors they produce are not, and cannot be from here.

#### How this feature arrived

**What this launcher runs today, and the promise this paragraph used to make.**
It said: "when the fix stage lands the workflow will ask for `contents: write`
and `pull-requests: write`, and this file will say so before it does." The fix
stage has landed. ADR 0019 in the engine repository put the fixer and the
verifier back on the investigation path on 2026-08-27, and on 2026-08-28 the
engine's forge delivery path was wired to open a pull request for a run that
reaches `READY_FOR_REVIEW` still carrying a patch, on either of two verdicts: a
`VERIFIED` one, or -- since 2026-08-28 -- a `PARTIALLY_VERIFIED` one whose
recorded signals prove the reported failure changed shape rather than survived.
So, saying it before it does:

**Opening a pull request needs `contents: write` and `pull-requests: write`.**
Those are the two scopes, they are what the engine's own GitHub App now asks an
operator for (`docs/setup.md` in the engine repository), and they are the ones
this file promised to name.

**This Action now opens pull requests, and the default install still asks for
neither scope.** This paragraph used to say the launcher "pushes no branch and
opens no pull request", that the proposal came from the engine's GitHub App
rather than from CI, and that the permission block would gain the two lines on
the same commit as the code. The code landed on 2026-08-29 -- `deliver-pr.mjs`,
run from this Action, on your runner, with your own `GITHUB_TOKEN` -- and this
paragraph was not corrected with it. It is corrected here, which is a day late:
a README that denies a feature the same file documents two sections down leaves
a reader to guess which half is current.

What is unchanged, and is the reason the permission block below still grants no
write scope: `open-pull-request` defaults to `'false'`. A default install pushes
no branch and opens no proposal, and its token could not if it tried. The two
scopes are yours to grant, in your own workflow, on the run you decide should
propose -- see *Opening a pull request* above.

**What the write scopes never buy, here or anywhere.** Achilles does not merge.
There is no merge call in the engine and no merge method on its forge contract,
and a test fails if one appears. `pull-requests: write` opens a proposal; a
human decides.

### Slack, Linear and Jira

**All three are off by default, and each is opt-in on its own.** A step runs
only when its own inputs are set, so a default install makes none of these
requests. Every request goes from your runner to the service you named.
Nothing is sent to Achilles.

Pass credentials only as inputs mapped from your own secrets. The action masks
each one before it prints anything. No log line and no job summary line carries
a webhook URL, key, token or Authorization header.

Each request is one attempt with a ten-second timeout, and redirects are not
followed. A destination that fails, answers 4xx or 5xx, or times out does not
fail the job and does not stop the others. Its result, with the status code,
is one line in the log and one in the job summary.

Each URL must be https on a public host. Loopback, private and link-local
addresses are refused, as are single-label names such as `https://jira`. This
checks the address you typed, not what a public name resolves to.

```yaml
on:
  push:
    branches: [main]

permissions:
  contents: read
  id-token: write
  security-events: write

jobs:
  credda:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - uses: achilleshq/action@v1
        with:
          mode: security
          # Slack: one message when something was proven.
          slack-webhook-url: ${{ secrets.SLACK_WEBHOOK_URL }}
          notify-on: findings          # or 'always'
          # Linear: one issue per proven finding.
          linear-api-key: ${{ secrets.LINEAR_API_KEY }}
          linear-team-id: ${{ vars.LINEAR_TEAM_ID }}
          # Jira Cloud: one issue per proven finding.
          jira-base-url: https://acme.atlassian.net
          jira-email: ${{ secrets.JIRA_EMAIL }}
          jira-api-token: ${{ secrets.JIRA_API_TOKEN }}
          jira-project-key: SEC
          max-issues: '10'
```

**Slack.** One Block Kit message with the repository, the outcome and the
count of proven findings. In security mode it lists up to 5 proven findings
(class, CWE, where, one sentence) and links the run. It never carries an
exploit program. Claims and unproven patterns appear only as labelled counts.
With `notify-on: findings` (the default) a run that proved nothing sends
nothing. With `always` that run sends one message saying no exploit succeeded,
and that this is not an audit. Outside security mode the message follows the
same rule as `notify-url`.

**Linear.** Security mode only. One issue per proven finding. The description
holds the sentence, the CWE, the site, the finding id, a fingerprint and the
run link, then the exploit program in a fenced block.

**Jira.** Security mode only. The same content as a `Bug` (or
`jira-issue-type`) through Jira Cloud's REST v3, in Atlassian Document Format.
Jira Server and Data Center do not have this API, so they are not supported.

**With `fix`.** When `fix` is on, the Slack message and each Linear or Jira
issue say what happened to the fix for that finding's class: fix proven by the
check-fix gates, with the pull request URL when one was opened; fix rejected,
with the engine's verdict or the step it stopped at; or not attempted. This
comes from the engine's fix record in `security.json` and from what delivery
reported. A model's own words are never sent. An issue that is already open is
skipped, so it does not get the outcome of a later run.

**De-duplication.** The fingerprint is a hash of the repository, the language
and the engine's finding id. The id has no seed in it, so the same finding
has the same fingerprint on every run. On a workspace report the id starts with
the package path, so the same finding in two packages gets two fingerprints,
and a report of one package keeps the fingerprints it always had. On a
workspace report the issue title and description also name the package, and
the Slack message says how many packages were exercised. Before it files, each step searches for
the fingerprint among open issues: Linear in the description, Jira in a label
it also writes. A finding already open is skipped. A closed one is filed again
if it comes back. A finding at a file and line gets a new fingerprint when its
line moves.

**Sizes.** Text from the scanned repository is escaped for each format, so a
file name or sentence cannot form a link or a mention. Slack text is cut to
Slack's limits with a note that says so. An issue description is kept under
30,000 characters. An exploit program that does not fit is left out whole,
with a note that points to the run's job summary, or to `security.json` when
`exploit-details` keeps the exploit off that page. A program is never cut.

`max-issues` caps how many issues one run creates in each tracker. Findings
beyond it stay on the job summary, and the log line says how many were not
filed.

**With `exploit-details`.** Slack, Linear and Jira get the full text whatever it is,
because you chose who reads them. With the details hidden, a line about a failed
delivery on the log or the job summary leaves out the service's own words.

**What has not been proven.** These steps were tested against a local HTTP
server standing in for each API, with request shapes written from the vendors'
public documentation. No real Slack, Linear or Jira account was used.

### Notifying a channel

**Off by default.** Achilles can post a run's facts to a channel
from your runner, to your URL, and nowhere else. Set one input:

```yaml
      - uses: achilleshq/action@v1
        with:
          notify-url: ${{ secrets.CREDDA_NOTIFY_URL }}
```

A `hooks.slack.com` incoming webhook gets one sentence in Slack's `{text}`
shape; any other URL gets a JSON body with seven fields: `investigationId`,
`repository`, `outcome`, `statedFindings`, `established`, `reportUrl` (this
run's URL on GitHub, or `null`) and `actionVersion`. Every one of them is
already an output of this action or a value GitHub provides; the step never
opens the report, so the body cannot carry issue text, code, paths or a
reporter's words.

**Why this runs on your runner and not on our side.** The Achilles backend is
never sent what a run found. The receipt below says whether something was proven,
and not what or where. So no server of ours could write this message. The POST
leaves your runner with your data for the address you typed. Nothing about it
reaches Achilles.

**It sends nothing for a run that found nothing.** The request is made only
when the run established something (investigate mode) or stated at least one
finding (discover mode); otherwise the step says so in the log and sends
nothing. When `notify-url` is empty the step is skipped and says nothing at all.

**The URL must start with `https://`, and a redirect is not followed.** With any
other URL no request is made, and the log says so.

**It cannot fail your job.** One request, a ten-second timeout, no retry. A
refusal, a hang or a 500 is one line in the log naming the status or the error,
and the job stays whatever colour the steps before it made it.

### Labelling failed jobs

**Off by default, in any mode.** With `ci-verdict: 'true'`, a last step reads
the jobs of the same workflow run from GitHub's API and writes one table to the
job summary. Each job that finished without passing gets one label:

- `CI, not the code`: a [ci-verdict](https://github.com/achilleshq/ci-verdict)
  rule matched. Either GitHub's own job conclusion decided (`cancelled`,
  `timed_out`, `action_required`), or the failing step's name matched one of
  ci-verdict's setup patterns, such as a checkout, an install or a cache. The
  second is a heuristic.
- `no verdict`: no rule matched, or the jobs could not be read. It is not a
  claim that the code is at fault, and not a claim that it is not.

**Every label cites its evidence.** The table has an Evidence column. A row
labelled by GitHub's conclusion shows that value and the rule, for example
`job conclusion: cancelled; rule: JOB_CANCELLED`. A row labelled by a step
shows the step's name, the rule and the exact pattern that matched, for example
`failing step: Install dependencies; rule: FAILING_STEP_IS_INFRASTRUCTURE
(heuristic), pattern: /^install (the )?(dependencies|...)\b/i`. A `no verdict`
row shows the conclusion, the failing step and `no rule matched`.

**A step named for tests is never labelled CI by its name.** If the failing
step's name also names tests (`tests`, `spec`, `pytest`, `jest` and similar),
its name is not used as evidence, even when it matches a setup pattern. So
`Checkout flow tests` or `Login tests` get `no verdict`, and the Evidence column
says which pattern matched and why it was not applied. The conclusion rule is
separate: a test job that GitHub concluded as `timed_out` is labelled CI by
that value, and the row says a test that hangs also times out.

**ci-verdict's precision is not measured.** Nobody has scored its labels
against a labelled set of real runs. Its own README says so, under "Has any of
this been measured? No". The conclusion rule reads back a value GitHub
documents. The step-name rule is a heuristic with no measured error rate.

```yaml
permissions:
  actions: read          # to read this run's jobs
  # ...plus whatever your Achilles job already needs
jobs:
  credda:
    needs: [test]        # the jobs you want labelled
    if: always()         # run even when they failed
    steps:
      - uses: achilleshq/action@v1
        with:
          ci-verdict: 'true'
```

**What it does not do.** It downloads no log and reruns nothing, so no label is
a proven result. Jobs still running when the step reads the list, its own
job included, are not labelled, which is why the job above `needs:` the others.
It reads at most 1,000 jobs, and says so on the summary when it reached that
cap. It never comments, never changes the job result, and a refused request is
one line in the summary. Without a `permissions:` block, whether the token can
read the jobs depends on your repository's or organization's default token
permissions, so set `actions: read` as above. The decisions are ci-verdict's own code, vendored
unchanged under `vendor/ci-verdict/`; `SYNC.md` names the commit.

## How it fails

Every failure below names its own cause on the first line of the annotation,
because that list is what somebody reads before they open the log.

| What went wrong | Step that goes red | What you do |
| --- | --- | --- |
| The job has no `id-token: write` | *Fetch and verify the Credda engine* | Add the line. The message prints the line to add. |
| Private repository, no licence | *Fetch and verify the Credda engine* | `402`, with the sentence the service wrote and a link to ask for a licence. Pass it as `license: ${{ secrets.CREDDA_LICENSE }}`. For a Dependabot pull request, save it as a Dependabot secret too. Public repositories never see this. |
| A pull request from a fork | *Fetch and verify the Credda engine* | Skip the job on forks, with the `if:` line in [the workflow](#add-it-to-a-repository). GitHub gives those jobs no id-token, so adding the permission does not help. |
| `mode: security` on a runner that is not Linux | *Refuse a runner that cannot run the exploit probes* | Set `runs-on: ubuntu-latest`. |
| `mode: security`, and the engine stopped before it wrote a result | *Run Credda* | Read the engine's message just above the error. With the details hidden (`exploit-details`, the default on a public repository) it is not printed: set `exploit-details: 'show'` and run again to see it. On a self-hosted runner, check that Docker is running. |
| `mode: security`, and the scan of a package in a monorepo has no result | *Run Credda* | Run the job again. The job summary names the package and has the findings of the other packages. It gives the reason too, unless the details are hidden (`exploit-details`, the default on a public repository). Code scanning is not updated. |
| Your package did not load, or exports nothing | none | The job is green, and the summary says your code was not tested and what to check. See *What this run reached*. |
| `mode: security`, and a dependency did not install, such as one from a private registry | none | The job is green, and the summary says your code was not exercised. Private registries are not supported. See *How your package is installed*. |
| Our service or bucket is down | *Fetch and verify the Credda engine* | Nothing on your side. Three attempts, then the job fails saying it is our outage. Mirror the archive if you cannot tolerate it. |
| The downloaded bytes do not match `engine.lock.json` | *Fetch and verify the Credda engine* | The job fails printing both digests and `NOTHING WAS EXECUTED`. Nothing was written to disk. |
| `sandbox: docker` on a non-Linux runner | *Refuse a plane the runner cannot isolate* | Use `ubuntu-latest`. The action refuses rather than falling back to running your code on the host. |
| No `mode` on a push workflow | none | The job is green and tested nothing, because the default mode waits for a labelled issue. Set `mode: security`. |
| The event is not the label this action runs on | *Run Credda* | Nothing. The step logs `Skipping:` and exits 0 -- a green job, not a red one. |
| The metering receipt fails | none | Nothing. It cannot redden a build, in any direction. See *It cannot break your job*. |
| `open-pull-request: 'true'`, and the org forbids Actions opening pull requests | *Open a pull request with the verified fix* | An admin turns on *Allow GitHub Actions to create and approve pull requests* under Settings -> Actions -> General. The branch was pushed; anyone can open the proposal by hand meanwhile. |
| `open-pull-request: 'true'` without `contents: write` / `pull-requests: write` | *Open a pull request with the verified fix* | Add both to your workflow's `permissions:` block. The message names them. The report comment is already posted by then. |
| `open-pull-request: 'true'`, and your checkout ran with `persist-credentials: false` | *Open a pull request with the verified fix* | Drop that setting on this workflow's `actions/checkout` step, or configure a credential for `origin` yourself. It removes the token git pushes with, and Achilles has none of its own to fall back on. Adding scopes will not fix it, so the message says that rather than quoting git. |
| `pr-comment: 'true'` without `pull-requests: write` | none | Add it to your workflow's `permissions:` block. The *Run Credda* log has a warning naming it. The job result does not change. |
| `pr-comment: 'true'` on a pull request from a fork | none | Nothing. The token is read-only there, so nothing is attempted, and the log says so. |
| `open-pull-request: 'true'` and the run proved no fix | none | Nothing. No pull request is opened, the job stays green, and the job summary says which of the conditions was not met. |

A run that reproduces nothing is **not** a failure: the job is green, the report
says what it could not establish, and whether a comment is posted is the
`comment` input's decision.

## What comes back

The same document `credda report <id> --markdown` emits: a lead sentence stating
the strongest claim the evidence supports, the captured failure signature, the
evidence ledger, a **Root Cause** section, a **What was not done** section, and
an ordinal confidence class with the list of what this record does not
establish. If the reported failure could not be reproduced, the report says that
plainly instead of guessing.

The Root Cause section is named for what it holds when there is something to
hold, which is rarer than the heading suggests: it names a cause only where a
hypothesis was confirmed, and otherwise says "No hypothesis was confirmed, so
this report names no cause for the failure" and quotes the unconfirmed
hypothesis as unconfirmed. Do not read the heading as a promise.

Reruns post a fresh comment: remove and re-add the label to run again after a
push.

## Receipts, and what a licence buys

`investigate`, `triage` and `security` runs each report **one receipt**, to
`https://backend.credda.io/v1/runs`. `discover` and `sweep` report none. **This is on by default**, and it is
what the run count and the licence check are made of. On a private repository,
add your licence:

```yaml
with:
  license: ${{ secrets.CREDDA_LICENSE }}   # private repositories only
```

**What a licence now buys, and what changed about it.** Two things:

1. **Running at all on a private repository.** The engine endpoint refuses a
   private repository without a licence that verifies, is unexpired, is not
   revoked, and is bound to that repository's owner -- and the owner is read out
   of the OIDC token GitHub signed rather than out of anything the action sends,
   so it cannot be asserted around. This is new: before the engine moved out of
   this repository, a private repository could run everything and only lost
   decline replies.
2. **Decline replies on a private repository**, exactly as before, decided on
   the metering endpoint, which still fails open in every direction.

**Public repositories are unchanged in every respect.** They are never asked for
a licence by either endpoint, and every mode runs on them with no signup. That is not a policy applied on trust: the engine endpoint reads
`repository_visibility` out of a claim GitHub signed.

### Exactly what is sent

Two requests go to `backend.credda.io`, both over TLS. Neither carries your code.

#### 1. The engine request, in every mode

A `POST` to `/v1/engine` before anything runs, tried up to three times. It is not
sent when `engine-archive` is set.

| What | Value | Form |
| --- | --- | --- |
| `Authorization` header | the token GitHub signed for this job | **plain text: anyone who holds it can read it** |
| `v` | the integer `1` | plain |
| `version` | the engine version, e.g. `v0.1.31` | plain |
| `licenseKey` | the `license` input | **plain, whenever the input is set, on a public repository too** |

GitHub writes the token, and this action cannot leave anything out of it.
[GitHub's list](https://docs.github.com/en/actions/reference/security/oidc) is the
full one. It includes, in plain text:

- the repository and its owner, by name and by id, and whether it is public;
- the login and id of the account that started the run;
- the branch or tag, and the commit SHA. On a pull request, the source and target
  branches, and a ref that holds its number;
- the workflow's name and file, the event, and the run id and number;
- the job's environment and your enterprise, when there is one, and any custom
  repository properties your organisation adds to these tokens.

Our service checks GitHub's signature. It uses the owner and the visibility to
decide whether to serve the engine. It writes none of the token to its database.
Its request log holds the time, the path, the status and the duration, with no
headers and no body. What the web server in front of it logs, such as your
runner's IP address, is not written down yet.

#### 2. The receipt, in `investigate`, `triage` and `security` mode

One `POST` to `/v1/runs`, at most once per job, after the run has a result. A scan
that fails sends none. It has nine fields and there are no others:

| Field | Value | Form |
| --- | --- | --- |
| `v` | protocol version | the integer `1` |
| `orgHash` | your owner login | **HMAC-SHA256, hashed on your runner** |
| `repoHash` | `owner/repo` | **HMAC-SHA256, hashed on your runner** |
| `actorHash` | the login that triggered the run | **HMAC-SHA256, hashed on your runner** |
| `outcome` | one bounded uppercase token. In `security` mode `SECURITY_PROVEN` or `SECURITY_NOTHING_PROVEN`, so it says whether anything was proven | plain |
| `durationMs` | how long the run took | a number |
| `actionVersion` | the action's own release, e.g. `v0.1.31` | plain |
| `isPrivate` | whether the repository is private | `true` / `false` |
| `licenseKey` | the `license` input | **plain, private repositories only** |

In the receipt, `licenseKey` is sent only when `isPrivate` is true and the input is
not empty. The server has to read it to check it. It stores the eight-character id
inside the key and not the key.

#### What the hashes are worth

**Treat them as names that take one guess to check.** The key for version 1
receipts, which is what `@v1` sends, is one fixed value. It is the same for every
customer, and it is in the engine on your runner, so it is public. Anyone who has a
receipt and that key can hash a name they suspect and compare. GitHub logins and
public repository names can be tried from a list. The name of a private repository
has to be guessed. So the hashes keep readable names out of our receipts table.
They do not make it anonymous, to us or to anyone who gets a copy of it.

The plain names do leave your runner, in the engine request above. They are not
stored with the receipt.

### What is never sent

Neither request has a field for source code, diffs, patches, exploit programs,
what a finding is or where it is, package names, the issue title or body, any
comment, command lines, stdout, stderr or stack traces, email addresses, or
anything about model spend or token counts.

The **receipt** also has no field for a name in the clear, a URL, a branch, a
commit SHA, a pull request number or a file path. `outcome` and `actionVersion` are
refused if they merely *look* like a commit SHA, checked on your runner and again
at the server. A stored receipt has the server's own UTC calendar **day**, not a
time. The engine request's token does carry the names, the branch, the commit and
the workflow file, as listed above.

### Turning it off

For the receipt there is **one** switch, and with it **no receipt is sent** -- not a
shortened one, not a stripped one:

```yaml
with:
  metering-url: ''        # in the workflow
```

The engine request is separate. `engine-archive` removes it: see
[Running without depending on Achilles](#running-without-depending-on-achilles).

It is read before the metering client is imported and before anything is
hashed: `run.mjs` trims the value, and an empty one returns before the `import`.
Turning it off disables nothing you are paying for -- with metering off, a
decline reply on a private repository is still posted.

There is no environment-variable equivalent. Earlier revisions of this page
offered `CREDDA_TELEMETRY: off` in the job environment; **nothing in this
repository ever read that name**, so setting it did nothing and the receipt was
sent anyway. It is documented here rather than quietly deleted because a
workflow may still be carrying it: if yours sets `CREDDA_TELEMETRY`, that
workflow is metering, and `metering-url: ''` is what actually stops it.

### It cannot break your job

The call is bounded by a two-second race, never retries, never throws, and every
failure -- unreachable, hung, malformed, 500, 402 -- is treated as "carry on".
The whole of the reporting function in `run.mjs` sits inside one `try` whose
`catch` returns null, and every caller reads null as "carry on".

A licence does two things on a private repository: it lets the engine be
fetched at all, and it enables **decline replies**. Public repositories need no
licence and are never asked for one. If the metering endpoint is
unreachable, hung, or answers something unexpected, the reply is posted anyway.

## Timing

Every mode first fetches and verifies the engine: one request, an archive of
about 2.9 MB at v0.1.30, hashed in memory. On a hosted runner that is seconds, and it is paid on
every job -- the runner is fresh each time, so nothing about it is cached
between runs.

`security` on our small TypeScript test package, engine v0.1.31, 2026-12-12:

| Stage | Nothing proven | One finding |
| --- | --- | --- |
| Fetch and verify the engine | 0.6 s | 1.3 s |
| Exploit probes and the witness | 9.7 s | 34.1 s |
| Fuzzer, 60-second budget | 65.5 s | 68.5 s |
| Whole job | 81 s | 110 s |

`investigate`, after the fetch, builds the sandbox image (minutes of `apt` on top of
`node:24-bookworm-slim`). Within one job, a rebuild is triggered only by a
change to the engine's `Dockerfile`, since the image tag is derived from that
file's bytes; across jobs on hosted runners, expect to pay for it again. Budget
`timeout-minutes: 30` and expect most runs to finish in a few minutes.

`triage` does none of that, and pays for no install at all. The engine starts in
about a tenth of a second and the triage decision itself is well under a second
on a real report, so after the fetch a triage job is a checkout, a Node setup
and a second or so of work.

## What this repository is

**Status:** Pre-release. Achilles is being built with early teams and is not
offered to customers yet. The source here is public. Default branch `main`.

- **Owner:** Engineering: Martin Muskov
- **Links:** [Confluence home](https://credda.atlassian.net/wiki/spaces/credda/overview), [Jira Engineering board](https://credda.atlassian.net/jira/software/projects/EN/boards)

Achilles is Code Security and Quality for the Agentic Era. It finds security
risks and bugs in software and proposes the fix as a pull request. A person
reviews every change: Achilles proposes and never merges.

The engine is private and is not in this repository. This repository is the
*launcher*: a GitHub Action that mints a GitHub OIDC token, fetches the engine
from the Achilles service, checks it against the digests committed in
`engine.lock.json`, and only then runs it. See *How the engine gets here, and
why you can trust it* above. The [docs page](https://achilleshq.ai/docs)
has the concepts. The reference for the routes this action calls opens there to
teams on the waitlist.

Some things keep the name from before Achilles for compatibility: the `credda` CLI
and issue label, the `CREDDA_*` environment variables, the
`credda/security-fix-<class>` and `credda/fix-issue-<n>` branch names, and the
`<!-- credda:security -->` comment marker. On `@v1` today the step names, the job
summaries, the start-up messages, the pull request and tracker titles and the
engine's own log lines say Credda too. On `main`, and on `@v1` from its next move,
security mode, the step names and the start-up messages say Achilles.

## What is in this repository

```
action.yml                 the action metadata (root, so it can be listed)
run.mjs                    the runner: event in, report out. Dispatches the five
                           modes; imports sweep.mjs for the sweep branch,
                           security-fix.mjs for security mode's fix input,
                           pr-comment.mjs for its pr-comment input and
                           exploit-details.mjs for what its public texts may hold
labels.mjs                 which issue labels the action acts on: the `credda`
                           default, `*`, and the deprecated `codereef` alias.
                           Imported by run.mjs; never a step of its own
security-fix.mjs           security mode with fix on: writes the engine's fix
                           verdicts to the job summary and proposes each
                           FIX_PROVEN patch through deliver-core.mjs, then records
                           what delivery did for the Slack, Linear and Jira steps.
                           Imported by run.mjs; never a step of its own
pr-comment.mjs             security mode with pr-comment on: the fingerprint, the
                           fork check, and the one comment it posts, edits or
                           leaves alone through the GitHub API, with a fetch
                           handed in. Imported by run.mjs; never a step of its own
sweep.mjs                  the sweep orchestration: discover, reproduce each
                           candidate up to max-candidates, and open a pull request
                           per verified fix through the shared delivery code.
                           Imported by run.mjs; never a step of its own
delivery.mjs               the pure decisions: the single predicate that decides
                           whether a run has a verified fix to deliver, the
                           branch names for the issue, sweep and security paths,
                           and the paths no patch may touch (CI, registry
                           configuration, outside the repository). Imported by
                           run.mjs, deliver-pr.mjs, deliver-core.mjs, sweep.mjs
                           and security-fix.mjs; never executed as a step of its own
exploit-details.mjs        who sees the details of a finding: the exploit-details
                           input, whether the repository is public, the one
                           function that decides what a public text may hold, and
                           the words that say where the rest is. Imported by
                           run.mjs and where-details.mjs; never a step of its own
where-details.mjs          the end of the job summary when the details are hidden,
                           after the SARIF upload: where they are, or why the
                           alerts were not updated and what to do
deliver-core.mjs           the git-and-gh machinery that pushes a branch and opens
                           one pull request, reading no environment so the
                           single-investigate path, the sweep loop and security
                           fixes share it. It never force-pushes and never merges
deliver-pr.mjs             the single-investigate entry: reads this run's one
                           patch, issue and body from the environment, names the
                           branch from the issue number, and delivers it through
                           deliver-core.mjs. Reached only when open-pull-request is
                           on AND the run produced a verified fix. It never merges
notification.mjs           the decision, the body and the one bounded POST behind
                           notify-url, with fetch handed in so it can be tested
                           with no network. Imported by notify.mjs; never a step
findings.mjs               how security.json is read: the counts, the site text, the
                           exploit fence, each finding's fix outcome, and what the
                           run reached with the limited-reach rule. Imported by run.mjs,
                           integrations.mjs and security-fix.mjs, so the job
                           summary, a tracker issue and a fix pull request
                           describe a finding the same way
integrations.mjs           the Slack message, the Linear and Jira issue bodies, the
                           de-duplication searches and the bounded requests, with
                           fetch handed in so they can be tested with no network.
                           Imported by integrate.mjs; never a step of its own
integrate.mjs              delivers proven findings to Slack, Linear or Jira, one
                           destination per step. Reached only when that
                           destination's inputs are set; it masks each secret and
                           never fails the job
ci-verdict.mjs             labels each failed job of this run from GitHub's job
                           data and writes the table to the job summary.
                           Reached only when ci-verdict is on; it never comments
                           and never fails the job
vendor/ci-verdict/         attribution.js and payload.js, compiled unchanged from
                           achilleshq/ci-verdict. Imported by ci-verdict.mjs;
                           SYNC.md names the commit and the digests
notify.mjs                 POSTs the run's facts to the URL in notify-url, from the
                           customer's runner. Reached only when that input is set;
                           it never opens the report and never fails the job
engine.lock.json           the SHA-256 of the engine archive and of every file
                           in it -- the trust anchor. Generated; never edited.
launcher/fetch-engine.mjs  mints the token, downloads, verifies, unpacks
launcher/integrity.mjs     the digest check: the security boundary of the
                           product, kept short and separate so it can be read
launcher/untar.mjs         a tar reader that can only produce pinned files
launcher/*.d.mts           types for the three files above
package.json               not installed from, and there is no lockfile because
                           there are no dependencies. It carries the one version
                           string that names both this action and its engine.
README.md                  this file
CHANGELOG.md               behaviour changes a workflow author needs to know about
SYNC.md                    why the release procedure lives in the private engine
                           repository
LICENSE                    Apache-2.0
.gitignore                 one line: `node_modules/`, which nothing here creates
.github/workflows/ci.yml   three jobs on every pull request and push to main: the
                           two checks below and the node --test suites. What can
                           be proved with no engine, no network and no customer
.github/workflows/release-canary.yml  runs the pinned engine through this action
                           on one package with a known flaw and on its fixed
                           version. `@v1` moves only to a commit where it is green
.github/workflows/smoke.yml  asks the real endpoint for the real artifact with a
                           real OIDC token and checks the bytes against the
                           lockfile -- the one claim a laptop cannot prove
.github/check-shipped.mjs  proves the tree a customer fetches is complete: every
                           module parses, every import and every path action.yml
                           runs is TRACKED, and both files name one version
.github/check-manifest.rb  proves action.yml is valid YAML and would install, and
                           that every name its expressions, and its steps'
                           scripts, reach for is one that exists
test/integrations.test.mjs  node:test over integrations.mjs and integrate.mjs, against
                           a local HTTP server standing in for Slack, Linear and
                           Jira. No dependency; `node --test` runs it
test/fake-fetch.mjs        loaded only by that test with `--import`: sends each
                           request integrate.mjs makes to the local server. No
                           step loads it, so a real run cannot be redirected
test/deliver-core.test.mjs  node:test over the commit deliver-core.mjs pushes: its
                           author and committer, against a local bare repository
                           and a gh stub. No network; `node --test` runs it
.github/uses-steps.test.mjs  node:test over action.yml: a step that runs another
                           action reads no tool settings from the scanned
                           folder. No network; `node --test` runs it
test/rule-patches.test.mjs  node:test over a patch written by a fixed rule and a
                           check the package interfered with. No dependency;
                           integrations.test.mjs imports it, so CI runs it
test/lost-package.test.mjs  node:test over a monorepo scan with no result for one
                           package. A stand-in engine and a GitHub API on
                           127.0.0.1; integrations.test.mjs imports it
test/exploit-details.test.mjs  node:test over exploit-details: every public text
                           with a marker in each hidden field, who decides that a
                           repository is public, and each way the alerts can miss a
                           finding. A stand-in engine, a GitHub API on 127.0.0.1
                           and a gh stub; integrations.test.mjs imports it
test/triage-gaps.test.mjs  node:test over the flag triage passes to the engine;
                           integrations.test.mjs imports it
test/delivery-branches.test.mjs  node:test over where a proposed fix goes, what its
                           branch is called, what delivery leaves in the checkout,
                           and the notify-url request. A stand-in engine, a local
                           bare repository and a gh stub. No network
.github/labels.test.mjs    node:test over labels.mjs and the label default in
                           action.yml and run.mjs. No dependency; `node --test` runs it
.github/notify.test.mjs    node:test over notification.mjs: the body, the Slack
                           shape, silence with nothing to say, and a failed POST
                           that fails nothing. No dependency; `node --test` runs it
.github/security-fix.test.mjs  node:test over security-fix.mjs and the patch
                           refusals in delivery.mjs, with security.json files the
                           engine wrote, a local bare repository as origin and a
                           gh stub. No network; `node --test` runs it
.github/security-mode.test.mjs  node:test over security mode in run.mjs: the
                           extra-probes names, the engine flags they set, the
                           summary line per class, and hostile text in
                           security.json, with run.mjs run against a stand-in
                           engine. No network; `node --test` runs it
.github/ci-verdict.test.mjs  node:test over ci-verdict.mjs against a fake GitHub
                           API, and over the script itself against a local
                           server. No network; `node --test` runs it
.github/pr-comment.test.mjs  node:test over pr-comment.mjs against a fake GitHub
                           API, and over run.mjs with pr-comment on against a
                           local server. No network; `node --test` runs it
.github/security-reach.test.mjs  node:test over what a security run reached: the
                           summary section, the limited-reach rule, the
                           security-reach output, keep-report and the Slack line,
                           on engine outputs and on hostile module names and notes.
                           No network; `node --test` runs it
.github/security-workspace.test.mjs  node:test over workspace (monorepo) reports:
                           the limited and partial rules, the summary lead and
                           per-package reach, findings by package in the summary,
                           Slack, Linear and Jira, fingerprints, the Fixes
                           section, hostile paths and reasons, and every
                           single-package summary held to what it was before.
                           No network; `node --test` runs it
.github/canary.mjs         the verdict on one release-canary target
.github/canary.test.mjs    node:test over that verdict, on real engine outputs. No
                           network; `node --test` runs it
.github/fixtures/security-fix/  those engine outputs, and where they came from
.github/fixtures/security-reach/  real engine outputs for that test, and where they
                           came from
.github/fixtures/security-workspace/  real workspace reports the engine wrote on
                           three public monorepos, and where they came from
.github/ISSUE_TEMPLATE/    the two reports worth having: an install that failed,
                           and a run whose report was wrong
.github/CODEOWNERS         who reviews: the engineering owners
.github/pull_request_template.md  what every pull request states
.github/SECURITY.md        where to send a vulnerability, and what to expect back
```

That is the whole repository, and it is checked rather than asserted:
`.github/check-shipped.mjs` compares that listing against `git ls-files` in both
directions, so a file added here without a line above, or a line above naming a
path that no longer exists, fails CI. There is no `node_modules`, no lockfile,
no build step, and nothing here is compiled before it runs. The one exception
is `vendor/ci-verdict/`: two files compiled from ci-verdict's TypeScript in its
own repository and committed exactly as `tsc` wrote them.

**There is no engine here, and that is the point.** It used to be committed as
`bundle/reef.mjs`, which meant the engine -- 27,957 unminified lines with the
agent prompts as plain string literals -- was published in a public repository.
Minifying does not help: a string literal survives it.

The engine source lives in a separate, private repository. The artifact and its
lockfile are regenerated there; `SYNC.md` says why.

## Quick start for contributors

There is nothing to install. No package manager runs here, there are no
dependencies and there is no build step. From a checkout, with Node 24 and
Ruby, run what `.github/workflows/ci.yml` runs:

```
node .github/check-shipped.mjs   # the shipped tree is complete and matches the inventory below
ruby .github/check-manifest.rb   # action.yml is valid YAML and would install
node --test .github/uses-steps.test.mjs \
  .github/notify.test.mjs .github/security-fix.test.mjs \
  .github/security-mode.test.mjs .github/security-reach.test.mjs \
  test/integrations.test.mjs .github/security-workspace.test.mjs \
  .github/labels.test.mjs .github/pr-comment.test.mjs .github/ci-verdict.test.mjs
```

The OIDC success path runs only in `smoke.yml` on GitHub. The layout of the
repository, file by file, is in
[What is in this repository](#what-is-in-this-repository).

## Contributing

Issues and pull requests are welcome. The issue templates cover the two
reports worth having: an install that failed, and a run whose report was
wrong. Every pull request fills in `.github/pull_request_template.md`, and CI
runs the checks listed in [Quick start for contributors](#quick-start-for-contributors).
The organisation-wide guide is
[CONTRIBUTING.md](https://github.com/achilleshq/.github/blob/main/CONTRIBUTING.md).
The release procedure lives in the private engine repository; `SYNC.md` says
why.

## Security

Report a vulnerability privately, through GitHub's private vulnerability
reporting on this repository. [.github/SECURITY.md](.github/SECURITY.md) says
what to send, and what this action's attack surface is. Do not open a public
issue for something exploitable.

## Licence

Apache-2.0. See [LICENSE](LICENSE).

**Trademarks.** The code is licensed under Apache-2.0. The Achilles name and logo are trademarks of Credda, Inc. and are not covered by that licence (Apache-2.0, section 6). Forks and derived works must not use them.
