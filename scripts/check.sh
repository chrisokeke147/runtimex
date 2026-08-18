#!/usr/bin/env bash
#
# Everything CI runs, without requiring make.
#
# Kept equivalent to the `check` target in the Makefile so that a developer on
# Windows (where make is often absent) gets the same gates as CI.
set -uo pipefail

fail=0
step() { printf '\n=== %s ===\n' "$*"; }
check() { if [ "$1" -ne 0 ]; then fail=1; fi; }

# The race detector needs cgo, which needs a C toolchain. CI always has one.
if command -v gcc >/dev/null 2>&1; then
  RACE="-race"
else
  RACE=""
  echo "note: gcc not found, running tests without the race detector"
fi

step "gofmt"
unformatted=$(gofmt -l . | grep -v '^$' || true)
if [ -n "$unformatted" ]; then
  echo "These files need gofmt:"; echo "$unformatted"; fail=1
else
  echo "ok"
fi

step "go vet"
go vet ./...; check $?

step "build"
go build ./...; check $?

step "boundary gates"
bash scripts/check-boundaries.sh; check $?

step "tests"
# shellcheck disable=SC2086
# -coverpkg is required: the enforcement suites live in tests/security, and
# without it Go attributes no coverage to the packages they actually exercise.
go test $RACE -count=1 -coverpkg=./... -coverprofile=coverage.out -covermode=atomic ./...; check $?

step "coverage"
go tool cover -func=coverage.out | tail -1

printf '\n'
if [ "$fail" -ne 0 ]; then
  echo "CHECK FAILED"
  exit 1
fi
echo "all checks passed"
