---
name: audit
description: Audit the security of crop as a whole, or of one primitive, rather than a diff. It checks each primitive against the security rules in AGENTS.md, fuzzes longer, and proves the tests catch broken security checks by running them against mutants in an overlay. Reports only.
argument-hint: "[file or primitive, e.g. mac.go]"
disable-model-invocation: true
allowed-tools: AskUserQuestion, Agent, Read, Grep, Glob, Bash(just vuln), Bash(GOTOOLCHAIN=go1.27.5 just vuln), Bash(just cover), Bash(GOWORK=off go vet ./...), Bash(GOWORK=off go test -race ./...), Bash(GOWORK=off go test -overlay:*), Bash(sh .claude/skills/review-loop/snapshot.sh), Bash(git rev-parse HEAD)
---

# Security audit

Audit crop's security: the whole library, or the file or primitive in `$ARGUMENTS`. A review
(`/check`, `/review-loop`) judges a change; an audit judges the code as it stands, and whether
its tests would notice if a security check broke.

**Report only.** Never edit the repository. Mutants and notes go into the session's
scratchpad. A vulnerability found here is reported privately, as `SECURITY.md` describes, and
never in a public issue, pull request or commit message.

## Step 0 — Scope

- Name the scope: every primitive in the _Layout_ table of `AGENTS.md`, or the one asked for.
- Take a snapshot: `sh .claude/skills/review-loop/snapshot.sh` prints a git tree of the working
  tree, local changes included. Note it and `git rev-parse HEAD`; the report names both.
- Other sessions may edit the checkout during the audit. Take another snapshot at the end; if
  it differs, name the files that changed (`git diff --stat <start> <end>`) under Limits.

## Step 1 — Automated baseline

Run each command on its own, and report each failure. The vulnerability scan comes in Step 5.

- `GOWORK=off go vet ./...` and `just cover`: the tests with the race detector, and the coverage
  floor.
- `FUZZTIME=2m just fuzz`: every fuzz target, for longer than CI does. At 2 minutes per
  target this takes longer than a Bash call may run in the foreground, so run it in the
  background (`run_in_background`) and wait for it to finish.
  - A crash saves its input under `testdata/fuzz/`. That file is a finding: name it and keep it.
  - Don't fix the bug in the audit.
  - `scripts/fuzz.sh` stops at the first crash. Fuzz each target after it on its own, in the
    background as well: `GOWORK=off go test -run='^$' -fuzz='^<target>$' -fuzztime=2m .`.

## Step 2 — Inventory the security checks

For each primitive in scope, list with `file:line`:

- every security check it makes: validation of input and keys, constant-time comparisons,
  size bounds, single-use flags, sequence checks, `Burn` and its lock, and domain separation;
- the contract each doc comment states;
- the guarantees in `doc.go` (_Using crop safely_) that the primitive takes part in;
- its rows in the inventory of `REVIEW_CRYPTO.md`: the external cryptographic calls it makes,
  each with the contract its call site relies on.

This list drives Steps 3 and 4.

## Step 3 — Attack each primitive

Start one read-only `general-purpose` agent per primitive, one after another, with this brief:

> Audit `<file>` of crop, a Go cryptography library at `<repository path>` in which every line
> is security-critical. Find a way to break it. Read-only: never edit files.
>
> Use as checklists the _Security_ rules in `AGENTS.md`, section 1 of `REVIEW.md`, and for
> each call into external cryptographic code section 2 of `REVIEW_CRYPTO.md`, whose inventory
> lists the calls of `<file>` with the contracts they rely on: check each contract against the
> source of the Go release and module version that crop builds with. Check
> that each doc comment's contract holds in the code, on every path. Check the algorithm
> against its published specification where one applies (for example RFC 7748, RFC 8032,
> RFC 2104, or the BLAKE3 paper): sizes, encodings, and the edge cases those documents
> require. Fetch a specification only from its publisher: RFCs from `www.rfc-editor.org`, the
> BLAKE3 paper from `github.com/BLAKE3-team/BLAKE3-specs`.
>
> Report only what you can back with a concrete attack: the inputs or calls an attacker
> controls, and what they gain. Report at most 10 findings, graded as `REVIEW.md` says, each on
> one line as `grade | file:line | defect | attack | fix`. Nothing else.

Verify every finding yourself by reading the code it cites. Drop a false positive only with
evidence.

## Step 4 — Do the tests catch broken checks?

`AGENTS.md` requires a test that feeds each security check the attack it stops. Prove it for
every check from Step 2.

Run every test of this step with the race detector: a mutant that drops a lock shows up only
as a data race. Use only the flags shown here, as `go test` runs whatever program `-exec` or
`-toolexec` names.

First, `GOWORK=off go test -race ./...` must pass without any mutant. Otherwise every mutant
would seem to fail a test. If it fails, don't fix it:

- If tests fail, add their names to every mutant run as `-skip '^(TestA|TestB)$'`, anchored,
  as `-skip` also matches part of a name. List them under Limits. A crasher that Step 1 saved
  under `testdata/fuzz/` fails the test of its fuzz target.
- Rerun the baseline with that `-skip`, and add names until it passes. A test that panics
  stops the test binary, so the tests after it only report their failures once it is
  skipped.
- If it does not build or vet, no mutant result can be read: skip the mutants, and report the
  failure under Limits.

Then, for each check:

1. Write a mutant into the scratchpad: a copy of the file with that one check broken, which
   still compiles. Disable the check rather than delete it (`if false && <condition> {`), make a
   constant-time compare always succeed (`subtle.ConstantTimeCompare(a, a)`), and keep every
   variable and import in use (`_ = x`).
2. Write an overlay file next to it: `{"Replace": {"<absolute path of the file>": "<absolute
   path of the mutant>"}}`.
3. Run `GOWORK=off go test -overlay <overlay file> -race ./...`. The overlay changes the build
   only, never the working tree, so this is safe while other sessions edit the checkout. The
   tests also run each fuzz target on its seed corpus.
4. The mutant is killed only if a named test fails (`--- FAIL`). A build failure or a vet error
   proves nothing: fix the mutant and run it again. A mutant that passes everything is a
   security check without a test: a finding.

Mutate one check per run, so that each result names exactly one check.

## Step 5 — Vulnerability scan

Run `just vuln` only now, after the last mutant run. Its advisories come from the curated Go
vulnerability database, but running it last keeps every advisory out of the context while the
mutant runs of Step 4 execute code you write without a prompt.

Judge a finding in the standard library as Step 1 of `/update-deps` does. If the `go` line
of `go.mod` admits a release of its minor version without the fix, crop admits a Go with a
flaw that it reaches, which is a finding. If only a local Go of a newer minor version lacks
the fix, it is a note about the local Go.

## Step 6 — Report

- **Scope:** the commit, the snapshot tree, and the primitives audited.
- **Baseline:** the result of each command in Steps 1 and 5.
- **Findings:** graded as `REVIEW.md` says, most severe first. Each one gives its attack
  scenario and a fix.
- **Mutation table:** one row per check: `file:line`, what the mutant broke, and whether a test
  caught it (killed) or not (survived, with the test that is missing).
- **Limits:** what the audit did not cover, such as timing measurements or compiler output.

Then ask with `AskUserQuestion` which findings to turn into changes. Each change is one concern:
for each, tell the user to run `/build <finding>`, which only the user can start.

A real vulnerability goes the `SECURITY.md` way first: open a draft security advisory on
GitHub, and push its fix only to the advisory's temporary private fork. `/build` writes commit
messages and a PR description that explain the attack, so they must not reach the public
repository before the advisory is published.
