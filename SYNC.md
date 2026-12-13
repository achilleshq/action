# Releasing this action

The release procedure lives with the engine, in the private tree, and not here.

## Why it moved

It described how to build and upload the engine artifact: the layout of the
private repository, which of its files matter and why, the R2 bucket the
artifact is served from, and the wrangler commands that put it there. None of
that is a credential and none of it defeats the digest check in
`engine.lock.json` -- the bucket has no public access, and a runner refuses any
archive whose SHA-256 does not match the lockfile committed beside it.

It was still a map of the thing this repository exists to avoid publishing.
Nobody outside the organisation can act on it, because the engine repository is
private, so publishing it bought a reader nothing and cost a description of the
private tree.

**It is in the git history of this repository, so moving it does not unpublish
it.** Removing it from history means rewriting and force-pushing published
commits, which is a separate decision.

## Whose results may be here

No scan result about a project that is not ours goes into a public repository, unless its advisory is public and fixed.

A fixture for a new case is made from a made-up project, or from a package with
a published and fixed flaw that its folder's `PROVENANCE.md` names together with
the advisory. `.github/check-fixtures.mjs` holds the list of allowed names and
runs in CI.

## RELEASING: before `@v1` moves

`@v1` may only move to a commit on `main` whose `release-canary` run is green.
That run uses the engine this commit pins, through this commit's action, on one
package with a known flaw and on the version that fixed it. It fails when the
flaw is not proven, when the fixed version is reported, and when the fixed
version was not really tested. Ask for it with the full commit:

```
gh run list -R achilleshq/action -w release-canary -c <commit> --json conclusion,headSha,url
```

No run listed is not a pass. Start one on `main` with
`gh workflow run release-canary -R achilleshq/action --ref main`, and check that
its commit is the one being tagged. The run needs the engine to be in the store
already, so the order is: upload the engine, merge the lockfile, wait for the
canary, move the tag.

## What is public here, and stays public

Everything a person needs to audit what runs in their CI:

- `action.yml`, every input and what it defaults to.
- `run.mjs` and `launcher/`, the whole download-verify-execute path.
- `engine.lock.json`, the digests the launcher checks the engine against.

The engine is fetched, not vendored, and is verified against those digests
before a line of it runs.

## Vendored: ci-verdict

`vendor/ci-verdict/attribution.js` and `vendor/ci-verdict/payload.js` are
compiled from `Credda-io/ci-verdict` at commit
`ed2010b0f9842fc77ffd01e8f355f9fd944a6fde`, with
that repository's own `tsconfig.build.json` and TypeScript 5.9.3, declarations
and source maps off. They are committed byte for byte as `tsc` wrote them, with
no edits. Only these two of its modules are used: `ci-verdict.mjs` calls
`jobFactsFrom`, `classifyJobOutcome`, `findFailedStep` and
`classifyFailingStep`, and nothing else.

SHA-256:

```
9a3f8dcc4ff586e9cdd0d55b07df47773198901a3d788e7d0f79ac64d08e6e6a  vendor/ci-verdict/attribution.js
6e8607e1eff0db88cae2cfb217f923dff30b592e0fd609ad70bac789068287b7  vendor/ci-verdict/payload.js
```

To refresh: in a ci-verdict checkout at the new commit, run
`npx tsc -p tsconfig.build.json --declaration false --declarationMap false --sourceMap false`,
copy `dist/attribution.js` and `dist/payload.js` here, and update the commit
and digests above. `.github/ci-verdict.test.mjs` checks the digests match.
