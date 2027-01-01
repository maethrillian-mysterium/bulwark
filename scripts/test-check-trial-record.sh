#!/usr/bin/env bash
# Tests for scripts/check-trial-record.sh, in a throwaway repository whose
# tried commit sits on a branch that was squash-merged, as in a real release.
set -euo pipefail

check="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/check-trial-record.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.com GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.com
fail=0

origin="$tmp/origin"
git init -q -b main "$origin"
git -C "$origin" config uploadpack.allowAnySHA1InWant true # as GitHub does
cd "$origin"
mkdir -p cmd
echo 'package main' > cmd/main.go
echo base > README.md
git add -A && git commit -qm base
git checkout -qb work
echo 'package main // fixed' > cmd/main.go
git commit -qam fix
tried="$(git rev-parse HEAD)"
git checkout -q main
git merge -q --squash work >/dev/null
git commit -qm 'fix (#1)'

good="$(jq -n --arg c "$tried" '{commit: $c, date: "2026-01-02", result: "pass",
  updates_expected: 3, updates_found: 3, refused_checks: 0, docker_hub_pulls: 2}')"

# expect <accept|reject> <label> <record or ""> [<file to change after the trial>]
expect() {
  local got=reject clone="$tmp/clone"
  git checkout -q --detach main
  if [ -n "$3" ]; then mkdir -p docs/release/trials; printf '%s\n' "$3" > docs/release/trials/v1.0.0.json; fi
  if [ -n "${4:-}" ]; then mkdir -p "$(dirname "$4")"; echo changed >> "$4"; fi
  git add -A && git commit -q --allow-empty -m "$2"
  git branch -qf release-under-test
  # A clone of one branch does not have the tried commit; the check fetches it.
  rm -rf "$clone"
  git clone -q --single-branch --no-tags -b release-under-test "file://$origin" "$clone"
  if (cd "$clone" && bash "$check" v1.0.0 >"$tmp/out" 2>&1); then got=accept; fi
  if [ "$got" = "$1" ]; then
    echo "PASS ($1) : $2"
  else
    echo "FAIL: expected $1, got $got: $2" >&2
    cat "$tmp/out" >&2
    fail=1
  fi
}
with() { printf '%s' "$good" | jq "$1"; }

expect accept "same code after a squash merge" "$good"
for f in README.md docs/release/notes/v1.0.0.md .github/workflows/x.yml scripts/x.sh internal/x/x_test.go internal/x/testdata/a.golden configs/a.yaml Makefile; do
  expect accept "changed after the trial: $f" "$good" "$f"
done
for f in cmd/main.go go.mod Dockerfile .goreleaser.yaml web/README.md internal/x/docs/x.go internal/x/new.md; do
  expect reject "changed after the trial: $f" "$good" "$f"
done
expect reject "no record" ""
expect reject "not JSON" "pass"
expect reject "two documents" "$good $good"
expect reject "failed trial" "$(with '.result = "fail"')"
expect reject "missed update" "$(with '.updates_found = 2')"
expect reject "nothing to find" "$(with '.updates_found = 0 | .updates_expected = 0')"
expect reject "refused check" "$(with '.refused_checks = 1')"
expect reject "too many pulls" "$(with '.docker_hub_pulls = 51')"
expect reject "unknown commit" "$(with '.commit = "0123456789012345678901234567890123456789"')"
expect reject "short commit" "$(with '.commit = .commit[0:12]')"
expect reject "branch name as commit" "$(with '.commit = "main"')"
for field in commit date result updates_expected updates_found refused_checks docker_hub_pulls; do
  expect reject "missing field: $field" "$(with "del(.$field)")"
done

exit "$fail"
