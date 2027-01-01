#!/usr/bin/env bash
# No release without a trial scan of the same code on a real host.
#
#   scripts/check-trial-record.sh <tag> [<commit>]     (default commit: HEAD)
#
# Reads docs/release/trials/<tag>.json as it is in <commit> and exits 0 only if
# the trial passed and nothing that ships has changed since the commit that was
# tried. The tag preflight in release.yml runs it; run it before tagging too.
#
# Why: rc.3 missed Docker Hub updates and rc.4 used up Docker Hub's pull limit.
# Both had passed CI, and both faults show in the first scan of a large host.
# The record is a maintainer's statement, reviewed like code. This script cannot
# know that the scan was really made. See docs/release/README.md, "Trial scan".
set -euo pipefail

die() { echo "::error::trial record: $*" >&2; exit 1; }

[ $# -ge 1 ] && [ $# -le 2 ] || die "usage: check-trial-record.sh <tag> [<commit>]"
tag="$1"
commit="$(git rev-parse --verify --quiet "${2:-HEAD}^{commit}")" || die "no such commit: ${2:-HEAD}"
record="docs/release/trials/${tag}.json"
cd "$(git rev-parse --show-toplevel)"

json="$(git show "${commit}:${record}" 2>/dev/null)" \
  || die "$record is not in $commit; make a trial scan of this code and commit its record before tagging"
printf '%s' "$json" | jq -es 'length == 1 and (.[0] | type == "object")' >/dev/null 2>&1 \
  || die "$record is not one JSON object"

fail=0
require() { # <jq filter> <message>
  if ! printf '%s' "$json" | jq -e "$1" >/dev/null 2>&1; then
    echo "::error::trial record: $record: $2" >&2
    fail=1
  fi
}
# A missing field fails. The numbers are the faults of rc.3 (missed updates) and
# rc.4 (refused checks, too many pulls).
require '.commit | type == "string" and test("\\A[0-9a-f]{40}\\z")' 'commit must be the full SHA that was tried'
require '.date | type == "string" and test("\\A[0-9]{4}-[0-9]{2}-[0-9]{2}\\z")' 'date must be YYYY-MM-DD'
require '.result == "pass"' 'result is not "pass"'
require '(.updates_expected | type == "number" and . == floor) and .updates_expected > 0' \
  'updates_expected must be above 0; a scan with nothing to find proves nothing'
require '(.updates_found | type == "number") and .updates_found == .updates_expected' \
  'updates_found differs from updates_expected'
require '.refused_checks == 0' 'a registry refused checks (refused_checks must be 0)'
require '(.docker_hub_pulls | type == "number") and .docker_hub_pulls >= 0 and .docker_hub_pulls <= 50' \
  'docker_hub_pulls must be 0 to 50, half of the limit without a login'
[ "$fail" -eq 0 ] || exit 1

tried="$(printf '%s' "$json" | jq -r .commit)"
# A trial is usually made on a pull request branch, which a squash merge leaves
# out of main's history.
if ! git cat-file -e "${tried}^{commit}" 2>/dev/null; then
  git fetch --quiet --no-tags origin "$tried" || true
  git cat-file -e "${tried}^{commit}" 2>/dev/null || die "cannot fetch the tried commit $tried"
fi

# Only files that are not part of the program or the image may differ. Anything
# not listed counts as code. .github holds the build recipe of the release: a
# trial does not use it, and the release dry run tests it.
changed="$(git diff --no-ext-diff --no-renames --name-only "$tried" "$commit" -- . \
  ':(exclude,glob)*.md' \
  ':(exclude)docs' \
  ':(exclude).github' \
  ':(exclude)scripts' \
  ':(exclude)smoke' \
  ':(exclude)test' \
  ':(exclude,glob)**/*_test.go' \
  ':(exclude,glob)**/testdata/**' \
  ':(exclude)configs' \
  ':(exclude)renovate.json' \
  ':(exclude).golangci.yml' \
  ':(exclude)Makefile' \
  ':(exclude).grype.yaml' \
  ':(exclude).env.example' \
  ':(exclude)docker-compose.example.yaml')"
if [ -n "$changed" ]; then
  echo "::error::trial record: the code changed after the trial of $tried; make a new trial scan. Changed:" >&2
  printf '%s\n' "$changed" >&2
  exit 1
fi
echo "trial record ok: $tag at $commit has the code tried as $tried"
