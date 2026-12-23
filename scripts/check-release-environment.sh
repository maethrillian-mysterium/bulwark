#!/usr/bin/env bash
# Fail-closed check of the `release` GitHub environment. Reads the JSON of
# GET /repos/{owner}/{repo}/environments/release on stdin and exits 0 only if
# the environment really gates a publish: at least one required reviewer, no
# admin bypass, and selected-refs-only deployment.
#
# Why: a job that names an environment that does not exist makes GitHub create
# it with no protection, and the publish then runs without approval. The tag
# preflight runs this first, in a job that names no environment, so a missing
# or weakened environment stops the release instead of opening it.
#
# A missing field counts as a failure. See docs/release/README.md.
set -euo pipefail

json="$(cat)"

# A bad or empty document must fail as such, not as a missing setting.
if ! printf '%s' "$json" | jq -es 'length == 1 and (.[0] | type == "object")' >/dev/null 2>&1; then
  echo "::error::release environment: response is not a JSON object" >&2
  exit 1
fi

fail=0
require() { # <jq filter> <message>
  if ! printf '%s' "$json" | jq -e "$1" >/dev/null 2>&1; then
    echo "::error::release environment: $2" >&2
    fail=1
  fi
}

require '.name == "release"' 'not found, or not named "release"'
require '[.protection_rules[]? | select(.type == "required_reviewers") | .reviewers[]?] | length > 0' \
  'no required reviewer'
require '.can_admins_bypass == false' 'administrators can bypass the protection rules'
require '.deployment_branch_policy.custom_branch_policies == true' \
  'deployments are not limited to selected tags'

if [ "$fail" -ne 0 ]; then
  echo "Create or fix it as described in docs/release/README.md, then re-run this job." >&2
  exit 1
fi
echo "release environment ok"
