# achilleshq/action: working notes for agents

Read `README.md` first ("Quick start for contributors" has the local checks). The default branch is `main`.

## Hosted CI

- **Test locally first.** Push only work that already passed the local checks. Never push to find out whether CI passes.
- **One push per finished batch, by one session.** Agents commit and report; they do not push.
- **No re-run before the log is read and the cause is fixed.** No manual workflow run without a maintainer's word.
- **When maintainers pause hosted CI, every pushed commit message carries `[skip ci]`.** GitHub then starts no push or pull request run for it. `@v1` still needs a green `release-canary` run, so it never moves to such a commit.

What the workflows enforce: a draft pull request runs nothing, a newer push cancels the older run (except `release-canary` on `main`, whose runs are the release record), a push to a work branch runs nothing, everything runs on Linux, and every job has `timeout-minutes`. Keep these when you edit `.github/workflows/`.
