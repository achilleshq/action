# Where these fixtures came from

These three reports are made up. No engine wrote them and no project was
scanned. The owners, projects, packages, files, functions, patterns, times and
counts of files and calls are invented.

- `workspace-clean.json`: `example-garden`, 8 packages. 8 scanned, 1
  exercised, nothing proven.
- `workspace-over-cap.json`: `example-bakery`, 24 packages. 10 scanned, 5
  exercised, 14 over the cap, nothing proven.
- `workspace-findings.json`: `example-museum`, 30 packages. 10 scanned, 3
  exercised, 20 over the cap, and 2 proven findings.

How they were built: a script filled a list of invented packages into the shape
of a workspace report. The keys, their order and the sentences around the names
are what the first engine that scans every package of a workspace writes, so
`engineVersion` is that build's own number (1.2.0) and not a release.

The two findings are of the class `REGEX_BLOWUP`, and their patterns come from
textbooks. Since v0.1.31 the engine reports a slow pattern only as a claim, so a
report of today does not hold such a finding. They are here because the tests
need a finding with a line number, and this is the only class that has one.
Comments and issues from older reports can still be open, and a finding that
moved must be found again in them.
