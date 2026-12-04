# Security policy

CROP is a cryptographic library: a bug in it can break the security of every program that
uses it. Thank you for reporting one responsibly.

## Reporting a vulnerability

**Do not open a public issue or pull request for a vulnerability.** Report it privately
through GitHub: open the repository's **Security** tab and choose **Report a vulnerability**.

Please include what is affected (function, version or commit), how to reproduce it — ideally
a failing test — and what an attacker gains. We will confirm the report, keep you informed
while we work on a fix, and credit you in the advisory unless you prefer otherwise.

## What counts as a vulnerability

A way to break what CROP guarantees: the package documentation ([`doc.go`](doc.go), _Using crop
safely_) says what CROP checks and what a program using it remains responsible for. A program that skips one of those
responsibilities has a vulnerability of its own; please report it to that program. If you are
unsure, report it here.

## Supported versions

Only the latest release gets security fixes. CROP is a Go module; update with
`go get github.com/mycoria/crop@latest`.

## How fixes are published

A fix is released as a new version together with a GitHub security advisory, which the Go
vulnerability database draws on, so that `govulncheck` reports affected programs. Every
release with a known vulnerability is retracted in `go.mod`, so that `go get` and `go list -m -u`
steer users away from it.
