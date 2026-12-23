#!/usr/bin/env bash
# Turn an agent-pushed branch into one App-authored, GitHub-signed commit on
# bot/<source>, with a pull request opened by the App.
#
# Runs only from .github/workflows/forge-sign.yml, from the default branch's
# copy, holding an App installation token. The source branch is DATA: nothing
# from it is ever checked out or executed.
#
# How: the source branch's tree already exists in the repository, so the script
# asks the Git Data API for a new commit that points at that exact tree. Content
# and file modes are therefore identical by construction. GitHub signs a commit
# an App creates this way as long as no author or committer is supplied. The
# branch is only created or moved after the signature is confirmed.
#
# Environment: GH_TOKEN (App installation token), REPO (owner/name), SOURCE_REF,
# BASE_BRANCH, APP_LOGIN (the App's bot login). Optional: TITLE, BODY, DRAFT=true.
set -euo pipefail

: "${GH_TOKEN:?}" "${REPO:?}" "${SOURCE_REF:?}" "${BASE_BRANCH:?}" "${APP_LOGIN:?}"

die() { echo "::error::forge-sign: $*" >&2; exit 1; }

# Allow-list, so a crafted name can never reach a ref path or a git option.
[[ "$SOURCE_REF" =~ ^[A-Za-z0-9][A-Za-z0-9._/-]{0,150}$ ]] || die "source_ref has unsupported characters"
case "$SOURCE_REF" in
  *..* | *//* | */ | *.lock) die "source_ref is not a valid branch name" ;;
  "$BASE_BRANCH" | bot/*) die "source_ref must be a work branch, not ${SOURCE_REF}" ;;
esac
target="bot/${SOURCE_REF}"

git fetch --quiet --no-tags origin \
  "+refs/heads/${BASE_BRANCH}:refs/remotes/origin/${BASE_BRANCH}" \
  "+refs/heads/${SOURCE_REF}:refs/remotes/origin/${SOURCE_REF}"
base="refs/remotes/origin/${BASE_BRANCH}"
src="$(git rev-parse "refs/remotes/origin/${SOURCE_REF}^{commit}")"
tree="$(git rev-parse "${src}^{tree}")"
fork="$(git merge-base "$base" "$src")" || die "source_ref shares no history with ${BASE_BRANCH}"
[ "$tree" != "$(git rev-parse "${fork}^{tree}")" ] || die "source_ref changes nothing against ${BASE_BRANCH}"

# Every commit already on the bot branch must be the App's own, or a clean merge
# of the base branch ("Update branch"). Otherwise the App would vouch for a
# commit it never made, or overwrite one a reviewer added to the pull request.
check_bot_branch() { # <head>
  local sha shas info p1 p2 merged
  # Assigned first: a failure inside `for ... in $(...)` would check nothing.
  shas="$(git rev-list "${base}..$1")"
  for sha in $shas; do
    info="$(gh api "repos/${REPO}/commits/${sha}" --jq '"\(.commit.verification.verified) \(.author.login) \(.committer.login)"')"
    [ "$info" != "true ${APP_LOGIN} web-flow" ] || continue
    read -r _ p1 p2 _ < <(git rev-list --parents -n1 "$sha") || true
    if [ "${info%% *}" = true ] && [ -n "$p2" ] && git merge-base --is-ancestor "$p2" "$base" &&
      merged="$(git merge-tree --write-tree "$p1" "$p2")" &&
      [ "$merged" = "$(git rev-parse "${sha}^{tree}")" ]; then
      continue
    fi
    die "${target} has commit ${sha} that the App did not make; bring it into ${SOURCE_REF}, delete ${target} and run again"
  done
}

# Checked before anything is written, so the App never pushes into a pull
# request someone else opened.
found="$(gh api -X GET "repos/${REPO}/pulls" -f state=open -f "base=${BASE_BRANCH}" \
  -f "head=${REPO%%/*}:${target}" --jq '.[0] | select(.) | "\(.user.login) \(.html_url)"')"
[ -z "$found" ] || [ "${found%% *}" = "$APP_LOGIN" ] || die "an open pull request for ${target} was not opened by the App: ${found#* }"
url="${found#* }"

# ls-remote matches ref name tails, so compare the full name.
prev="$(git ls-remote origin "refs/heads/${target}" | awk -v r="refs/heads/${target}" '$2 == r { print $1 }')"
if [ -z "$prev" ]; then
  parents=("$fork")
  message="$(git log --reverse --format=%B "${fork}..${src}")"
else
  # Second and later runs append, so review history on the PR survives.
  git fetch --quiet --no-tags origin "$prev"
  check_bot_branch "$prev"
  # Same content is not enough: a conflict resolved in the source's favour has
  # to carry the new base commit over, or the pull request stays conflicted.
  if [ "$tree" = "$(git rev-parse "${prev}^{tree}")" ] && git merge-base --is-ancestor "$fork" "$prev"; then
    echo "::notice::${target} already matches ${SOURCE_REF}; no new commit"
    parents=()
  else
    # Taking the source tree wholesale would revert any base commit that the
    # bot branch has and the source lacks (after an "Update branch" click).
    git merge-base --is-ancestor "$(git merge-base "$base" "$prev")" "$src" ||
      die "${target} has a newer ${BASE_BRANCH}; merge ${BASE_BRANCH} into ${SOURCE_REF} and run again"
    parents=("$prev")
    git merge-base --is-ancestor "$fork" "$prev" || parents+=("$fork")
    message="$(git log -1 --format=%B "$src")"
  fi
fi

if [ "${#parents[@]}" -gt 0 ]; then
  # GitHub honours these anywhere in the head commit's message, which would leave
  # the pull request without its checks.
  ! grep -qiE '\[(skip ci|ci skip|no ci|skip actions|actions skip)\]|^skip-checks:' <<<"$message" ||
    die "a commit message on ${SOURCE_REF} asks GitHub to skip CI; reword it and run again"
  # Payloads go through stdin, never argv. No author/committer: supplying one
  # makes GitHub leave the commit unsigned.
  result="$(printf '%s' "$message" |
    jq -Rs --arg tree "$tree" '{message: ., tree: $tree, parents: $ARGS.positional}' --args "${parents[@]}" |
    gh api -X POST "repos/${REPO}/git/commits" --input -)"
  commit="$(jq -r '.sha' <<<"$result")"
  [ "$(jq -r '.verification.verified' <<<"$result")" = true ] ||
    die "commit ${commit} is not signed ($(jq -r '.verification.reason' <<<"$result")); ${target} left untouched"
  [ "$(jq -r '.tree.sha' <<<"$result")" = "$tree" ] || die "commit ${commit} has an unexpected tree"
  if [ -z "$prev" ]; then
    gh api -X POST "repos/${REPO}/git/refs" -f "ref=refs/heads/${target}" -f "sha=${commit}" >/dev/null
  else
    # Not forced: a concurrent push to the bot branch fails here.
    gh api -X PATCH "repos/${REPO}/git/refs/heads/${target}" -f "sha=${commit}" -F force=false >/dev/null
  fi
  echo "::notice::signed commit ${commit} on ${target}"
fi

if [ -z "$url" ]; then
  # GitHub's limits are 256 and 65536 characters.
  title="${TITLE:-$(git log --reverse --format=%s "${fork}..${src}" | sed -n 1p)}"
  body="${BODY:-$(git log --reverse --format=%b "${fork}..${src}")}"
  url="$(printf '%s' "${body:0:60000}" |
    jq -Rs --arg title "${title:0:250}" --arg head "$target" --arg base "$BASE_BRANCH" \
      --argjson draft "$([ "${DRAFT:-}" = true ] && echo true || echo false)" \
      '{title: $title, body: ., head: $head, base: $base, draft: $draft}' |
    gh api -X POST "repos/${REPO}/pulls" --input - --jq '.html_url')"
fi
echo "::notice::pull request ${url}"
echo "Pull request: ${url}" >>"${GITHUB_STEP_SUMMARY:-/dev/null}"
