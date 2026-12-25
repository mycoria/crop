---
name: check
description: Review crop's changes before they are pushed — run everything CI runs, then grade the change as REVIEW.md describes. Reports only; fixes only after you confirm.
argument-hint: "[path or scope hint]"
allowed-tools: AskUserQuestion, Agent, Read, Grep, Glob, Bash(gofmt -l .), Bash(just lint), Bash(just cover), Bash(just test-secret), Bash(just test-386), Bash(just fuzz), Bash(just vuln), Bash(GOTOOLCHAIN=go1.27.5 just vuln), Bash(just modules), Bash(git status --short --untracked-files=all), Bash(git remote -v)
---

# Check before pushing

Review the change on this branch, its commits and the working tree, and say what to fix
before it reaches GitHub. This uses local state only: no `gh`, no `git fetch`.

Scope hint: `$ARGUMENTS`, e.g. a file to focus on.

## Step 1 — Find the change

- **Base:** the merge base with the upstream `master`.
  - `git remote -v` names the remote for `github.com/mycoria/crop` (`origin` in a fresh clone).
  - Then run `git merge-base <remote>/master HEAD`.
- **The change:**
  - `git log --oneline <base>..HEAD` lists the commits.
  - `git diff <base>` shows the commits and the uncommitted edits to tracked files.
  - `git status --short --untracked-files=all` lists the untracked files, also those inside
    untracked directories; read those whole.
- If nothing changed, say so and stop.

## Step 2 — Run the checks

Run what CI runs, one command at a time: `gofmt -l .`, `just lint`, `just cover`,
`just test-secret`, `just test-386`, `just fuzz`, `just vuln` and `just modules`.

- Don't run `just check`: it stops at the first failing step, while CI runs the remaining
  steps after a failure.
- Show only the failing output. Each file that `gofmt -l .` lists, and each failure, is a 🔴
  finding. Ignore what `gofmt -l .` lists under `.claude/`: the worktrees of other sessions,
  which git ignores and CI never sees.
- Except a `just vuln` finding in the standard library, which is about the Go that ran the
  scan. Judge it as Step 1 of `/update-deps` does. If the `go` line of `go.mod` admits a
  release of its minor version without the fix, crop admits a Go with a flaw that it
  reaches: report it as a finding about the `go` line, which only the maintainer raises. If
  only a local Go of a newer minor version lacks the fix, report it as a note about the
  local Go.

## Step 3 — Review

Read `REVIEW.md` and review the change by its _What to check_, in its order. If the change
adds or changes a call into external cryptographic code, also work through the checklist in
`REVIEW_CRYPTO.md` for each such call, and check that its comment and inventory row are true.
Read the surrounding code and the callers wherever the diff alone does not show whether the
change is right. A finding needs a concrete scenario; drop what you cannot back with one.

**If this session wrote the change,** your reading is anchored on the reasoning that produced
it. Then also start one `general-purpose` agent with this brief, filled in:

> Review a change to crop, a Go cryptography library in which every line is security-critical,
> in the repository at `<path>`: `git diff <base>` plus the untracked files `<list>`. Judge it as
> `REVIEW.md` describes, by the rules in `AGENTS.md`, and every call into external cryptographic
> code by the checklist in `REVIEW_CRYPTO.md`. Assume it is wrong somewhere and find where.
> Read-only: never edit, write or delete files. Verify each finding in the code, and report only
> what has a concrete failure scenario. Report at most 10 findings, graded as `REVIEW.md` says,
> each on one line as `grade | file:line | defect | scenario | fix`. Nothing else.

Verify each of its findings yourself before reporting it, and re-grade where it overrates.

## Step 4 — Report

- Report every finding graded as `REVIEW.md` (_Reporting findings_) says, with `file:line` and
  a fix:
  - first the findings that normal use runs into;
  - then the edge cases, by impact.
- Report a problem in code the change did not touch once, marked as pre-existing.
- Name every change to an approval-only item (`AGENTS.md`, _Compatibility and wire formats_)
  as needing the maintainer's approval.
- If the change is clean, say so plainly.
- End with a one-line verdict that names the blocking findings.

## Step 5 — Fix on request

Ask with `AskUserQuestion` which 🔴 and 🟠 findings to fix, and edit only after the answer.
Follow `AGENTS.md` and keep comments true. Then run the checks of Step 2 again and report the
result. Never commit or push.
