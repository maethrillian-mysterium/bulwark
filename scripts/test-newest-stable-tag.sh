#!/usr/bin/env bash
# Tests newest-stable-tag.sh.
set -euo pipefail
cd "$(dirname "$0")"
fail=0
check() { # want tag existing-tags...
  local want="$1" tag="$2" got
  shift 2
  got="$(printf '%s\n' "$@" | bash ./newest-stable-tag.sh "$tag")"
  if [ "$got" = "$want" ]; then
    echo "ok: $tag among [$*] -> $got"
  else
    echo "FAIL: $tag among [$*]: want $want, got $got" >&2
    fail=1
  fi
}
check true v1.0.0 v1.0.0-rc.1 v1.0.0-rc.2 v1.0.0
check true v1.0.0
check false v1.0.0-rc.2 v1.0.0-rc.1 v1.0.0-rc.2
check false v1.0.1 v1.0.0 v1.0.1 v1.1.0
check true v1.10.0 v1.9.0 v1.10.0
check false v1.9.1 v1.9.0 v1.10.0 v1.9.1
check true v1.1.0 v1.0.0 v1.1.0 v1.2.0-rc.1
exit "$fail"
