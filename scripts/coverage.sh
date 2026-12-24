#!/bin/sh
# Runs the tests with the race detector, and again without assembly, and fails
# if the total statement coverage of the first run drops below the floor:
# COVERAGE_MIN percent, default below. CI and `just cover` share this script,
# so the two cannot drift. Raise the floor when coverage rises; the uncovered
# rest is code no test can reach, such as the default cases after IsValid
# checks. The total is the one `go tool cover -func` reports, which leaves out
# statements in package-level initializers, so it can be a little higher than
# the one `go test` prints. Go releases can count statements differently, so
# measure with the release CI runs, the latest patch release of the minor
# version in go.mod, before changing the floor.
set -eu

cd "$(dirname "$0")/.."

min="${COVERAGE_MIN:-97}"
go test -race -coverprofile=coverage.out ./...
# The LZ4 library has assembly for the platform that CI runs on. Its Go code,
# which other platforms and programs built with the tag run, must reject the
# same input.
go test -tags noasm ./...

total=$(go tool cover -func=coverage.out | awk '/^total:/ { sub("%", "", $NF); print $NF }')
if [ -z "$total" ]; then
	echo "Could not read the total coverage from coverage.out." >&2
	exit 1
fi
if awk -v total="$total" -v min="$min" 'BEGIN { exit !(total < min) }'; then
	echo "Coverage ${total}% is below the floor of ${min}%." >&2
	exit 1
fi
echo "Coverage ${total}% (floor ${min}%)."
