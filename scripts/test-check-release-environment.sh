#!/usr/bin/env bash
# Tests for scripts/check-release-environment.sh: one document that must pass
# and, for each protection, a variant without it that must fail.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
check="$here/check-release-environment.sh"
fail=0

good='{
  "name": "release",
  "can_admins_bypass": false,
  "protection_rules": [
    {"type": "required_reviewers", "prevent_self_review": false,
     "reviewers": [{"type": "User", "reviewer": {"login": "maintainer"}}]},
    {"type": "branch_policy"}
  ],
  "deployment_branch_policy": {"protected_branches": false, "custom_branch_policies": true}
}'

expect() { # <accept|reject> <label> <json>
  local got=reject
  if printf '%s' "$3" | bash "$check" >/dev/null 2>&1; then got=accept; fi
  if [ "$got" = "$1" ]; then
    echo "PASS ($1) : $2"
  else
    echo "FAIL: expected $1, got $got: $2" >&2
    fail=1
  fi
}
without() { printf '%s' "$good" | jq "$1"; }

expect accept "documented settings" "$good"
expect reject "auto-created, unprotected environment" \
  '{"name":"release","can_admins_bypass":true,"protection_rules":[],"deployment_branch_policy":null}'
expect reject "no reviewer rule" "$(without 'del(.protection_rules[0])')"
expect reject "reviewer rule with an empty list" "$(without '.protection_rules[0].reviewers = []')"
expect reject "admin bypass on" "$(without '.can_admins_bypass = true')"
expect reject "admin bypass field missing" "$(without 'del(.can_admins_bypass)')"
expect reject "any branch or tag" "$(without '.deployment_branch_policy = null')"
expect reject "another environment" "$(without '.name = "staging"')"
expect reject "API 404 body" '{"message":"Not Found","status":"404"}'
expect reject "empty response" ''
expect reject "not JSON" '<html></html>'
expect reject "two documents" "$good $good"

exit "$fail"
