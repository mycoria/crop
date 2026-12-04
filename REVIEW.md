# Reviewing changes to CROP

How to review a pull request to this repository, for maintainers and for AI reviewers such as
Copilot code review and Claude. The rules a change must follow are in
[`AGENTS.md`](AGENTS.md); this file says what to check and how to report it.

CI already runs gofmt, golangci-lint, the tests with the race detector, a coverage floor, the
fuzz targets and govulncheck. Don't repeat what they report. Spend the review on what tools
cannot see.

## What to check, in order

### 1. Security

Ask of every changed line: _what can a peer, or whoever controls stored data, make this code
do?_

- **Primitives** are vetted ones, used as documented: key, nonce and output sizes, options,
  and the security level they claim. Nothing is implemented by hand.
- **Secret data is compared in constant time** with `crypto/subtle`, and nothing branches or
  indexes on it.
- **Untrusted input is validated before use**, and every invalid input returns an error.
  Look for panics reachable from input: slicing with a peer-controlled length, nil
  interfaces, sizes on which `make` or the ed25519 package panic. Sizes are bounded before
  expensive work.
- **Keys are validated**: all-zero keys, non-canonical encodings where the algorithm defines a
  canonical one (see _Security_ in `AGENTS.md`), and small-order points are rejected, and
  private keys match their public keys.
- **Domains are separated**: every derived key and hash has a context and party unique to its
  use, structured data goes through `ValueHasher`, and no two code paths can derive the same
  key for different purposes. The algorithm is bound into keys derived for it.
- **Single-use stays single-use**: nonces are fresh, challenges, key exchanges and sequence
  numbers are accepted once, and nothing changes state before the input is authenticated.
- **Key material**: what is copied and what is shared matches the doc comment; transient
  secrets are cleared on every path; after `Burn`, every call that can fail fails with
  `ErrBurned`, its doc comment claims no more wiping than it does, and its lock keeps it from
  racing a use.
- **Errors and logs** carry no secrets.
- **Misuse**: could a caller who reads only the doc comment use the API unsafely? Are the
  defaults the safe choice?

### 2. Correctness

Error paths and their cleanup, integer overflow and truncation in length and sequence
arithmetic, off-by-one errors at window and buffer edges, and concurrency: shared state behind
a mutex, and no lock held while calling code that takes it again.

### 3. Compatibility

- Exported symbols are not removed or renamed, and behaviour that callers rely on is kept.
- No byte written into a hash, key derivation, MAC or key encoding changes for an existing
  algorithm. Existing vectors in `vectors_test.go` are untouched; new algorithms bring new
  vectors.
- Nothing on the approval-only list in `AGENTS.md` changed without the maintainer's approval.

### 4. Tests

Would a test fail without the change? Is every new security check tested with the attack it
stops? Does every new parser of untrusted input have a fuzz target? Is every new primitive
tested against published vectors, and CROP's construction around it pinned in
`vectors_test.go`? Is a new algorithm in the lists that drive the shared tests (see _Adding an
algorithm_ in `AGENTS.md`)? Are the tests deterministic in what they assert?

### 5. Simplicity and docs

Is this the simplest change that does the job, with one concern only? Do the doc comments
state the new contract, and does every comment read true without knowing the change?

### Supply chain

For changes to `go.mod`, `go.sum`, `tools/`, `.github/`, `.golangci.yml`, `scripts/`, the
`Justfile`, `.claude/` or `.mcp.json`:

- **A new dependency** is justified, maintained, licensed compatibly, and its own dependency
  graph is small.
- **Version bumps** are at least 7 days old unless they fix a vulnerability; majors and minors
  of 0.x modules come with a read of their changelog. `go.sum` changes only as `go.mod` does.
- **Workflows** pin actions to full commit SHAs, grant each job only the permissions it needs,
  check out with `persist-credentials: false`, don't use `pull_request_target`, and never
  interpolate `${{ github.event.* }}` or other user-controlled values into a `run:` script.
- **Checks** are not weakened without a stated reason, e.g. by turning off or excluding a
  linter for library code, shortening the fuzz time or dropping a CI step or flag; the
  coverage floor is never lowered to make a change pass. CI stays green when a check is
  weakened, so only the review can catch it.
- **Claude Code settings** in `.claude/` and `.mcp.json`:
  - A skill that reads text written by outsiders, such as PR comments or release notes,
    pre-approves (`allowed-tools`) only `Read`, `Grep`, `Glob`, `AskUserQuestion` and exact
    commands whose arguments that text cannot change: no `Edit`, `Write` or `Skill`, and no
    prefix rule (`:*`). Text from curated sources, such as the Go vulnerability database that
    `govulncheck` quotes or an RFC from its publisher, does not count as outsiders' text.
  - A prefix rule such as `Bash(go test:*)` also approves `go test -exec <program>`: a skill
    that needs one says which flags to use, and only the user can start it.
  - Any other Claude Code configuration, such as `.claude/settings.json`, a subagent in
    `.claude/agents/`, `.mcp.json` or `hooks` in a skill, needs the maintainer's approval
    (`AGENTS.md`, _Compatibility and wire formats_): it applies to every session.

## Reporting findings

One finding per comment, on the line it concerns, graded as
`<severity> > <likelihood> > <impact>: <what happens>`:

- **Severity**: 🔴 must fix · 🟠 should fix · 💎 optional, but a real gain in quality.
- **Likelihood** of the situation that triggers it: `mainstream` (normal use) · `uncommon` ·
  `rare` · `exotic` (contrived). A peer that can choose its input makes an attack `mainstream`.
- **Impact** if it stays: `high impact` (security loss or a silently wrong result) ·
  `medium impact` (a visible failure) · `low impact` (cosmetic).

Then give the concrete scenario — the inputs or calls, and what goes wrong — and a fix when it
is clear. For example, on a hypothetical `decodeFrame`:

> 🔴 > mainstream > high impact: a peer can crash the receiver. `decodeFrame` slices
> `msg[:headerSize]` before checking `len(msg)`, so a 3-byte message panics. Check the length
> first and return `ErrInvalidFormat`.

- **Verify before you report.** Read the surrounding code and the callers; if you cannot name a
  scenario, it is not a finding.
- **Stay on the change.** Report a problem in code the change did not touch once, marked as
  pre-existing, and don't block on it.
- **No noise.** No style preferences, nothing the linters catch, no restating what the code
  does. A review with no findings is a good review when the change is right.

## For authors

A pull request does one thing. Its description says what changes and why, its security impact,
its compatibility impact (API and wire formats), and how it was tested. Commit subjects follow
the history: an imperative sentence in sentence case without a prefix or a final period, such
as `Reject all-zero MAC keys and key maker material`; the body explains why.
