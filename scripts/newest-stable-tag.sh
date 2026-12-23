#!/usr/bin/env bash
# Prints "true" if the tag in $1 is a stable vX.Y.Z and no higher stable tag is
# in the list on stdin (one tag per line), else "false". release.yml uses it to
# decide whether a release moves the :latest image tag.
set -euo pipefail
tag="${1:?usage: newest-stable-tag.sh TAG < tags}"
stable='^v[0-9]+\.[0-9]+\.[0-9]+$'
if ! [[ "$tag" =~ $stable ]]; then
  cat > /dev/null
  echo false
  exit 0
fi
highest="$({ cat; echo "$tag"; } | grep -E "$stable" | sort -V | tail -n 1)"
if [ "$highest" = "$tag" ]; then echo true; else echo false; fi
