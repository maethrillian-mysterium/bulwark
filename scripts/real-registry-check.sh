#!/usr/bin/env bash
# Runs a bulwark scan with a real Docker Engine against the real Docker Hub,
# ghcr.io and lscr.io, and fails when an update is missed or invented.
#
#   scripts/real-registry-check.sh <bulwark binary>
#
# Why: the unit tests use a registry and an engine that we wrote. rc.3 passed
# them and missed every Docker Hub update, because a real engine records Docker
# Hub images under another name than the tests did.
#
# For each repository it pulls an old tag and the next one, and creates two
# containers from the old image (never started): one on the old tag, which is
# up to date, and one on the new tag, which looks like a container whose tag has
# moved since. That is eight small pulls, four of them from Docker Hub.
#
# It retags images, and removes those tags again at the end, so do not run it on
# a host whose containers matter.
set -euo pipefail

bulwark="$(realpath "${1:?usage: real-registry-check.sh <bulwark binary>}")"

# <repository> <old tag> <new tag>. Small images whose tags no longer move.
# An official Docker Hub image, a user's one, and the two other registries, with
# repositories that Docker Hub does not have, so asking the wrong one fails.
repositories="\
busybox 1.35.0 1.36.0
traefik/whoami v1.10.0 v1.11.0
ghcr.io/home-assistant/amd64-base 3.20 3.21
lscr.io/linuxserver/baseimage-alpine 3.20 3.21"

prefix="bulwark-registry-check"
retagged=()
cleanup() {
  docker ps -aq --filter "name=^${prefix}-" | xargs -r docker rm -f >/dev/null
  if [ "${#retagged[@]}" -gt 0 ]; then docker rmi "${retagged[@]}" >/dev/null || true; fi
}
trap cleanup EXIT
cleanup

pull() { # a registry that is down or refuses must not read as a bulwark fault
  local try
  for try in 1 2 3; do
    if docker pull -q "$1" >/dev/null; then return 0; fi
    sleep $((try * 10))
  done
  echo "::error::cannot pull $1, so this run says nothing about bulwark; run it again later" >&2
  exit 1
}
digest_of() { # <repository> <reference>: the digest the engine records
  docker image inspect "$2" --format '{{range .RepoDigests}}{{println .}}{{end}}' \
    | sed -n "s|^$1@||p" | head -n 1
}

expected='[]'
n=0
while read -r repo old new; do
  n=$((n + 1))
  pull "$repo:$new"
  new_digest="$(digest_of "$repo" "$repo:$new")"
  pull "$repo:$old"
  old_digest="$(digest_of "$repo" "$repo:$old")"
  if [ -z "$new_digest" ] || [ -z "$old_digest" ] || [ "$new_digest" = "$old_digest" ]; then
    echo "::error::$repo: $old and $new must be two images with a recorded digest" >&2
    exit 1
  fi
  docker tag "$repo:$old" "$repo:$new"
  retagged+=("$repo:$new")
  docker create --name "${prefix}-${n}-current" "$repo:$old" true >/dev/null
  docker create --name "${prefix}-${n}-behind" "$repo:$new" true >/dev/null
  expected="$(jq -c --arg p "${prefix}-${n}" --arg o "$old_digest" --arg w "$new_digest" \
    '. + [{container: "\($p)-current", update: false, running: $o, registry: $o},
          {container: "\($p)-behind", update: true, running: $o, registry: $w}]' <<<"$expected")"
done <<<"$repositories"

# --all: the containers were never started. A registry can fail once, so a scan
# with an error is repeated.
for try in 1 2 3; do
  results="$("$bulwark" scan --all --json --no-fetch-notes)"
  actual="$(jq -c --arg p "${prefix}-" '[.[] | select(.container | startswith($p))
    | {container, image, update: .update_available, running: .local_digest, registry: .registry_digest,
       unknown: (.update_unknown // false), error: (.error // "")}]' <<<"$results")"
  if jq -e 'all(.error == "")' <<<"$actual" >/dev/null; then break; fi
  if [ "$try" -lt 3 ]; then sleep $((try * 10)); fi
done
jq -r '.[] | "\(.container)  \(.image)  update=\(.update)  \(.error)"' <<<"$actual"

if ! jq -e 'all(.error == "")' <<<"$actual" >/dev/null; then
  echo "::error::bulwark could not check an image that docker could pull (see above)" >&2
  exit 1
fi
if ! jq -en --argjson want "$expected" --argjson got "$actual" '
    ($got | length) == ($want | length)
    and ($got | all(.unknown == false))
    and (($got | map({container, update, running, registry}) | sort_by(.container)) == ($want | sort_by(.container)))' >/dev/null; then
  echo "::error::bulwark missed or invented an update" >&2
  jq -n --argjson want "$expected" --argjson got "$actual" '{want: $want, got: $got}' >&2
  exit 1
fi
echo "ok: $((n * 2)) containers judged correctly against the real registries"
