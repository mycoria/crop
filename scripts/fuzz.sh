#!/bin/sh
# Runs every fuzz target briefly, as a smoke test. CI and `just fuzz` share
# this loop, so the two cannot drift. FUZZTIME sets the per-target fuzzing
# time (default 10s). Fails when no fuzz targets are found.
set -eu

cd "$(dirname "$0")/.."

# The list output ends with a summary line, which the grep drops.
targets=$(go test -list '^Fuzz' . | grep '^Fuzz')
# Minimizing a new interesting input may take up to 60s by default, which
# would spend a short run's whole time minimizing instead of fuzzing.
for target in $targets; do
	go test -run='^$' -fuzz="^${target}\$" -fuzztime="${FUZZTIME:-10s}" -fuzzminimizetime=1s .
done
