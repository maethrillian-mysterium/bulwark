#!/usr/bin/env bash
# Tests for forge-sign.sh: a local bare repository stands in for GitHub and a
# fake `gh` implements the few API calls the script makes.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
t="$(mktemp -d)"; trap 'rm -rf "$t"' EXIT
export GIT_CONFIG_GLOBAL=/dev/null GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=noreply@example.com
export GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=noreply@example.com
export REMOTE="$t/remote.git" PRS="$t/prs" VERIFIED=true TREE="" APPS="$t/apps"
mkdir -p "$t/bin"; : >"$PRS"; : >"$APPS"

cat >"$t/bin/gh" <<'GH'
#!/usr/bin/env bash
set -euo pipefail
args="$*"
field() { local a; for a in "${argv[@]}"; do case "$a" in "$1="*) echo "${a#*=}" ;; esac; done; }
argv=("$@")
case "$args" in
  *"POST repos/o/r/git/commits"*)
    in="$(cat)"; tree="$(jq -r .tree <<<"$in")"; p=()
    for x in $(jq -r '.parents[]' <<<"$in"); do p+=(-p "$x"); done
    sha="$(jq -r .message <<<"$in" | git --git-dir="$REMOTE" commit-tree "$tree" "${p[@]}")"
    [ "$VERIFIED" != true ] || echo "$sha" >>"$APPS"
    jq -n --arg s "$sha" --arg t "${TREE:-$tree}" --argjson v "$VERIFIED" \
      '{sha:$s, tree:{sha:$t}, verification:{verified:$v, reason:"test"}}' ;;
  *"POST repos/o/r/git/refs"*) git --git-dir="$REMOTE" update-ref "$(field ref)" "$(field sha)" "" ;;
  *"PATCH repos/o/r/git/refs/heads/"*)
    [[ "$args" == *"force=false"* ]] || { echo "fake gh: forced" >&2; exit 8; }
    ref="refs/heads/$(sed -E 's#.*git/refs/heads/([^ ]+).*#\1#' <<<"$args")"
    git --git-dir="$REMOTE" merge-base --is-ancestor "$ref" "$(field sha)" || { echo "fake gh: not a fast-forward" >&2; exit 8; }
    git --git-dir="$REMOTE" update-ref "$ref" "$(field sha)" ;;
  *"api repos/o/r/commits/"*)
    sha="${2##*/}"
    if grep -q "$sha" "$APPS"; then echo "true app[bot] web-flow"
    elif git --git-dir="$REMOTE" log -1 --format=%s "$sha" | grep -q signed; then echo "true human web-flow"
    else echo "false app[bot] app[bot]"; fi ;;
  *"GET repos/o/r/pulls"*) [[ "$args" == *"state=open"* ]] || exit 7; tail -1 "$PRS" ;;
  *"POST repos/o/r/pulls"*) cat >"$PRS.json"; echo "app[bot] https://example.com/pull/1" >>"$PRS"; echo https://example.com/pull/1 ;;
  *) echo "fake gh: unexpected: $args" >&2; exit 9 ;;
esac
GH
chmod +x "$t/bin/gh"

git init -q --bare -b main "$REMOTE"
git clone -q "$REMOTE" "$t/w" 2>/dev/null; cd "$t/w"; git checkout -q -b main
echo one >a; printf '#!/bin/sh\n' >run.sh; chmod +x run.sh; git add .; git commit -qm base; git push -q origin main

run() { # <source> [env...] -> exit status; output in $t/out
  local s="$1"; shift
  (cd "$t/w" && env PATH="$t/bin:$PATH" GH_TOKEN=x REPO=o/r BASE_BRANCH=main APP_LOGIN="app[bot]" SOURCE_REF="$s" "$@" bash "$here/forge-sign.sh") >"$t/out" 2>&1
}
r() { git --git-dir="$REMOTE" "$@"; }
n=0
ok() { n=$((n + 1)); "$@" || { echo "FAIL (#$n): $*" >&2; cat "$t/out" >&2; exit 1; }; }
refuses() { local why="$1"; shift; n=$((n + 1)); if run "$@"; then echo "FAIL (#$n): accepted $*" >&2; exit 1; fi
  grep -q "$why" "$t/out" || { echo "FAIL (#$n): wrong reason for $*" >&2; cat "$t/out" >&2; exit 1; }; }
same_tree() { [ "$(r rev-parse "$1^{tree}")" = "$(r rev-parse "$2^{tree}")" ]; }

git checkout -q -b work/x; echo 'echo hi' >>run.sh; echo two >b; git add .
git commit -qm 'feat: first' -m 'why'; git push -q origin work/x

for bad in '-x' 'a b' 'x;id' '/a' 'a:b'; do refuses 'unsupported characters' "$bad"; done
for bad in 'a..b' 'a//b' 'a/' 'a.lock'; do refuses 'not a valid branch name' "$bad"; done
for bad in main bot/x; do refuses 'must be a work branch' "$bad"; done
refuses 'not signed' work/x VERIFIED=false
refuses 'unexpected tree' work/x TREE=0000
ok test -z "$(r for-each-ref refs/heads/bot)"            # nothing published unsigned

r update-ref refs/heads/a/refs/heads/bot/work/x work/x    # tail-matching decoy
ok run work/x
ok same_tree bot/work/x work/x                           # content and modes identical
ok test "$(r rev-list --count main..bot/work/x)" = 1
ok test "$(jq -r .title "$PRS.json")" = 'feat: first'
ok test "$(jq -r .draft "$PRS.json")" = false

before="$(r rev-parse bot/work/x)"
ok run work/x                                            # nothing new: no commit, same PR
ok test "$(r rev-parse bot/work/x)" = "$before"

echo three >b; git commit -qam 'fix: review'; git push -q origin work/x
ok run work/x                                            # follow-up is appended
ok test "$(r rev-parse bot/work/x^)" = "$before"
ok same_tree bot/work/x work/x
ok test "$(wc -l <"$PRS")" = 1

git checkout -q main; echo new >c; git add .; git commit -qm more; git push -q origin main
git checkout -q work/x; git merge -q -m 'merge main' main; git push -q origin work/x
ok run work/x                                            # main merged into the source
ok same_tree bot/work/x work/x
ok test "$(r merge-base main bot/work/x)" = "$(r rev-parse main)"

git checkout -q main; echo newer >c; git commit -qam newer; git push -q origin main
r update-ref refs/heads/bot/work/x "$(r commit-tree "$(r rev-parse 'main^{tree}')" -p bot/work/x -p main -m 'signed: not a clean merge')"
git checkout -q work/x; echo four >b; git commit -qam 'fix: again'; git push -q origin work/x
refuses 'the App did not make' work/x                    # merge that drops the PR's own files

clean="$(r merge-tree --write-tree bot/work/x^ main)"
r update-ref refs/heads/bot/work/x "$(r commit-tree "$clean" -p bot/work/x^ -p main -m 'signed: Update branch')"
refuses 'has a newer main' work/x                        # would silently revert main
git merge -q -m 'merge main' main; git push -q origin work/x
ok run work/x                                            # clean "Update branch" merge is accepted
ok same_tree bot/work/x work/x

good="$(r rev-parse bot/work/x)"
for msg in 'signed: reviewer suggestion' 'raw push'; do   # signed by someone else, then unsigned
  r update-ref refs/heads/bot/work/x "$(r commit-tree "$(r rev-parse 'work/x^{tree}')" -p "$good" -m "$msg")"
  refuses 'the App did not make' work/x
done
r update-ref refs/heads/bot/work/x "$good"
cp "$PRS" "$PRS.bak"; echo 'human https://example.com/pull/2' >>"$PRS"
git commit -q --allow-empty -m x; echo five >b; git commit -qam five; git push -q origin work/x
refuses 'not opened by the App' work/x
ok test "$(r rev-parse bot/work/x)" = "$good"            # nothing pushed into that PR
mv "$PRS.bak" "$PRS"
ok run work/x

r update-ref refs/heads/bot/work/x "$(r commit-tree "$(r rev-parse 'work/x^{tree}')" -p bot/work/x -p main -m 'unverified clean merge')"
refuses 'the App did not make' work/x
r update-ref refs/heads/bot/work/x "$(tail -1 "$APPS")"

git checkout -q main; echo theirs >b; git add b; git commit -qm conflict; git push -q origin main
git checkout -q work/x; git merge -q -s ours -m 'keep ours' main; git push -q origin work/x
ok run work/x                                            # same tree, but main must come along
ok test "$(r merge-base main bot/work/x)" = "$(r rev-parse main)"

good="$(r rev-parse bot/work/x)"
for msg in 'docs: x [skip ci]' $'docs: x\n\nskip-checks: true'; do
  git commit -q --allow-empty -m "$msg"; echo "$msg" >b; git commit -qa --amend --no-edit; git push -q origin work/x
  refuses 'skip CI' work/x
done
ok test "$(r rev-parse bot/work/x)" = "$good"

real_git="$(command -v git)"                             # a failing history walk must not pass as "no commits"
# shellcheck disable=SC2016
printf '#!/bin/sh\n[ "$1 $#" != "rev-list 2" ] || exit 3\nexec "%s" "$@"\n' "$real_git" >"$t/bin/git"; chmod +x "$t/bin/git"
echo six >b; git commit -qam 'fix: six'; git push -q origin work/x
n=$((n + 1)); if run work/x; then echo "FAIL (#$n): accepted a failed rev-list" >&2; exit 1; fi
ok test "$(r rev-parse bot/work/x)" = "$good"
rm "$t/bin/git"; ok run work/x

git checkout -q -b empty main; git push -q origin empty
refuses 'changes nothing' empty
echo "forge-sign: OK ($n checks)"
