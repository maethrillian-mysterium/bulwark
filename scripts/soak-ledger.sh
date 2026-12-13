#!/usr/bin/env bash
# soak-ledger.sh - append one soak-ledger entry for a bulwark data dir.
#
# Records the evidence listed in docs/v1-plan.md section 2C: uptime, cycles,
# updates applied, rollbacks (with their outcome), alerts delivered and disk
# usage. See docs/soak.md for how and when to run it.
#
# Usage:
#   soak-ledger.sh --data-dir DIR [--container NAME] [--since TIME]
#                  [--since-last-entry] [--verify-horizon DURATION]
#                  [--ack-removed NAME]...
#                  [--ledger FILE] [--format md|json] [--no-docker]
#
#   --data-dir    bulwark data dir holding audit.jsonl and history/scan-*.json
#                 (required)
#   --container   bulwark container name: enables uptime, restart count, alert
#                 counts and a cross-check of rollback/failure records against
#                 its logs, and the docker disk summary
#   --since       start of the window, strictly RFC 3339, for example
#                 2026-01-01T00:00:00Z or 2026-01-01T00:00:00+02:00
#                 (default: the whole log)
#   --since-last-entry
#                 needs --ledger FILE: the window starts at the "generated"
#                 time of the last entry already in FILE, so daily windows
#                 are contiguous. If that entry is INCOMPLETE (or has no
#                 VERDICT line) its window never got a full check, so the
#                 window starts where that entry's started, going back
#                 through consecutive such entries to the first one after a
#                 complete entry. A FAIL entry is complete. md: the "## Soak
#                 ledger entry <time>" headings, "- Window since:" and
#                 "VERDICT:" lines; json: "generated", "window_since" and
#                 "verdict". A last entry dated in the future is exit 1. A
#                 FILE with no entry needs --since (used then), else exit 1.
#   --verify-horizon DURATION
#                 cumulative runs only (ignored with --since-last-entry, where
#                 every rollback after the last complete entry is checked):
#                 good rollbacks older than this (relative to now) are not
#                 checked against today's engine: "unverified (older than
#                 verification horizon)". 36h, 2d, 90m (1-6 digits, m, h or d); exactly
#                 0 = no limit (0h is refused). Default 36h.
#   --ack-removed NAME
#                 repeatable. With --since-last-entry a rollback whose container
#                 is gone is an INCOMPLETE gap; naming the container here says
#                 the maintainer removed it on purpose: that rollback is then
#                 "unverified (removed by operator)", listed in the entry
#                 notes, and not a gap.
#   --ledger      append the entry to FILE instead of printing it
#   --format      md (default) or json (one compact JSON object per entry)
#   --no-docker   do not use docker at all (no rollback verification, no
#                 leftover-container check, no log cross-check); for
#                 hand-made logs and tests. Without it, docker being
#                 unreachable is an INCOMPLETE gap, never silent.
#
# Output: the entry goes to --ledger, else stdout. The verdict line is always
# on stdout, exactly one of (strongest first):
#   VERDICT: FAIL - bad rollback                (exit 2)
#   VERDICT: INCOMPLETE - <reason(s)>           (exit 3)
#   VERDICT: rollback exercised, good           (exit 0)
#   VERDICT: no rollback exercised yet          (exit 0)
# Exit 1 is a usage, input or unexpected script error.
#
# The ledger fails closed: evidence it cannot read or that may be missing is
# never read as "good". INCOMPLETE is given for any of: audit lines that are
# not one JSON object per line (a torn write, pretty-printed JSON), events
# whose time cannot be parsed (counted as inside the window), an
# audit.cleared tombstone in the window, a missing audit.jsonl, rotated
# audit.jsonl.* files (not read), docker unreachable without --no-docker (the
# engine checks, the leftover check and the logs of --container were not
# done), a docker inspect error other than "No such container", and (docker
# reachable) a leftover container named *-bulwark-old (engine-wide; the names
# are listed). With --container, a count mismatch between bulwark's own log
# records and the audit log for rolled-back or failed applies is INCOMPLETE
# too. If the container's logs begin after --since (recreated container,
# rotated logs), only audit events from that point on are compared and the
# entry says so (informational, not a gap). A bad rollback outranks
# INCOMPLETE, which outranks "good" and "no rollback".
#
# "Good" starts as bulwark's own claim (apply.rolled_back). When docker is
# reachable each good rollback is checked against the engine: the container
# must be running, not restarting (crash-looping), not unhealthy, and its
# image must not carry the audited target digest, or the rollback counts as
# bad. Its start time must not be later than the rollback's audit time plus
# 120s (the updater starts the old container, then writes the audit event):
# a later start with a restart count above 0 is bad (it restarted by itself
# since, a crash loop); a later start with no automatic restart is unverified
# (a manual restart, check by hand). A health check still "starting" leaves it
# unverified. In daily mode (--since-last-entry) anything unverified (health
# starting, container gone, image missing, inspect error, no digest, restarted
# since, --no-docker) is an INCOMPLETE gap, so the window is re-covered by the
# next run; only a superseded rollback and one named by --ack-removed are
# excused. In cumulative runs unverified is informational. A rollback whose
# container was updated again later (a later apply.success or apply.rolled_back
# for it, or an apply.failed that touched the container: "rollback failed" or
# a "stop old:" / "rename old:" cause; a pull or verify failure does not count)
# is "superseded" and counts as good-unverified, since the engine now shows the
# later state. In cumulative runs a rollback older than --verify-horizon is
# unverified for the same reason. With --no-docker the rollback stays "good" but is marked
# unverified, and the verdict line says so. With --container, a "updater: ROLLBACK FAILED" log record with no
# matching audit event is a bad rollback. Startup recovery (cmd/bulwark/
# recover.go) audits like an apply but logs one "updater: startup recovery"
# record with an action attribute: those are counted by outcome in the
# cross-check, and an audited recovery failure ("Undoing the update failed" or
# "it needs a human") is a bad rollback. A startup-recovery rollback has no
# target digest, so it is verified on running/health/restart state alone.
#
# "Good" attests CONTAINER rollback only. Data restore from a snapshot is not
# audited; a line says "data restore: logged" only when a "filesystem snapshot
# restored" record in the container's logs is paired with that rollback: the
# restore record (it carries no container name) is followed, in log order, by
# the next "apply: rolled back" record, which names the container; each
# restore is used once. Otherwise "data restore: not evidenced". The log text
# matched here is pinned by internal/updater/errtext_ledger_test.go
# (ErrRollbackFailed) and the updater/apply log calls.
#
# Needs bash, jq and coreutils (GNU date, du). The docker CLI is needed for the
# engine checks (use --no-docker to run without).
# It prints only audit fields and counts. Audit detail text is bulwark's raw
# error text, so this script scrubs it (URL userinfo and query strings,
# Authorization headers, bearer tokens, token/password/secret/key values in
# = , : and JSON forms; control, bidi and line-separator characters become
# spaces) before printing;
# skim the output anyway before sharing it.

set -eEuo pipefail
# Any unexpected failure (a jq error, a failed command) is exit 1, never 2 or
# 3, which carry verdict meaning.
trap 'echo "soak-ledger: unexpected error near line $LINENO" >&2; exit 1' ERR

usage() {
  sed -n '2,/^$/p' "$0" | sed 's/^# \{0,1\}//' >&2
  exit 1
}

die() {
  echo "soak-ledger: $*" >&2
  exit 1
}

data_dir=""
container=""
since=""
ledger=""
format="md"
no_docker=0
since_last=0
horizon="36h"
ack_removed=()

while [ $# -gt 0 ]; do
  case "$1" in
    --data-dir) [ $# -ge 2 ] || die "--data-dir needs a value"; data_dir="$2"; shift 2 ;;
    --container) [ $# -ge 2 ] || die "--container needs a value"; container="$2"; shift 2 ;;
    --since) [ $# -ge 2 ] || die "--since needs a value"; since="$2"; shift 2 ;;
    --ledger) [ $# -ge 2 ] || die "--ledger needs a value"; ledger="$2"; shift 2 ;;
    --since-last-entry) since_last=1; shift ;;
    --ack-removed) [ $# -ge 2 ] || die "--ack-removed needs a container name"; ack_removed+=("$2"); shift 2 ;;
    --verify-horizon) [ $# -ge 2 ] || die "--verify-horizon needs a value"; horizon="$2"; shift 2 ;;
    --format) [ $# -ge 2 ] || die "--format needs a value"; format="$2"; shift 2 ;;
    --no-docker) no_docker=1; shift ;;
    -h | --help) usage ;;
    *) die "unknown argument: $1 (try --help)" ;;
  esac
done

[ -n "$data_dir" ] || die "--data-dir is required"
[ -d "$data_dir" ] || die "data dir not found: $data_dir"
case "$format" in md | json) ;; *) die "--format must be md or json" ;; esac
command -v jq >/dev/null 2>&1 || die "jq is required"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

rfc3339='^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?(Z|[+-][0-9]{2}:[0-9]{2})$'

# --since-last-entry: the window starts where the last COMPLETE entry in
# --ledger was generated, so consecutive runs leave no gap. An entry that is
# INCOMPLETE (or has no VERDICT line) did not establish its window, so the
# next run starts that window again: back through consecutive such entries to
# the first one after a complete entry (that entry's generated time) or to the
# first entry (its window start). A FAIL entry is complete. --since is the
# fallback when the ledger has no entry yet (entry zero).
if [ "$since_last" = 1 ]; then
  [ -n "$ledger" ] || die "--since-last-entry needs --ledger FILE"
  : >"$work/entries.tsv"
  if [ -f "$ledger" ]; then
    # A ledger written in the other format would be read as "no entry" (md) or
    # fail late (json), and the new entry would be appended in the wrong format.
    first_line="$(grep -m1 -v '^[[:space:]]*$' "$ledger" || true)"
    if [ "$format" = "md" ] && [[ "$first_line" =~ ^[[:space:]]*\{ ]]; then
      die "$ledger looks like a json ledger (first line is a JSON object) but --format is md; use --format json, or the right ledger file"
    fi
    if [ "$format" = "json" ] && grep -q '^## Soak ledger entry' "$ledger"; then
      die "$ledger looks like a markdown ledger (## Soak ledger entry) but --format is json; use --format md, or the right ledger file"
    fi
    # One line per entry: generated, window_since, verdict class (ok|incomplete|none).
    if [ "$format" = "json" ]; then
      grep -v '^[[:space:]]*$' "$ledger" >"$work/ledger.lines" || true
      jq -r '[(.generated // ""), (.window_since // ""),
              (if (.verdict | type) != "string" then "none" elif (.verdict | startswith("VERDICT: INCOMPLETE")) then "incomplete" else "ok" end)] | join("\t")' \
        "$work/ledger.lines" >"$work/entries.tsv" 2>/dev/null ||
        die "a line of $ledger is not a json ledger entry (--format json?)"
    else
      awk '
        function flush() { if (gen != "") print gen "\t" ws "\t" (v == "" ? "none" : v) }
        /^## Soak ledger entry [0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$/ { flush(); gen = $0; sub(/^## Soak ledger entry /, "", gen); ws = ""; v = ""; next }
        /^- Window since: / && gen != "" && ws == "" { ws = $0; sub(/^- Window since: /, "", ws); next }
        /^VERDICT: / && gen != "" && v == "" { v = ($0 ~ /^VERDICT: INCOMPLETE/) ? "incomplete" : "ok"; next }
        END { flush() }
      ' "$ledger" >"$work/entries.tsv"
    fi
  fi
  n_entries="$(wc -l <"$work/entries.tsv")"
  if [ "$n_entries" -gt 0 ]; then
    mapfile -t e_gen < <(cut -f1 "$work/entries.tsv")
    mapfile -t e_since < <(cut -f2 "$work/entries.tsv")
    mapfile -t e_class < <(cut -f3 "$work/entries.tsv")
    li=$((n_entries - 1))
    [ -n "${e_gen[li]}" ] || die "the last entry of $ledger has no generated time"
    [[ "${e_gen[li]}" =~ $rfc3339 ]] || die "cannot read the last entry time from $ledger: ${e_gen[li]}"
    last_epoch="$(date -u -d "${e_gen[li]}" +%s 2>/dev/null)" || die "the last entry time of $ledger is not a valid time: ${e_gen[li]}"
    [ "$last_epoch" -le "$(date -u +%s)" ] || die "the last entry of $ledger is dated ${e_gen[li]}, in the future (clock wrong, or wrong ledger?)"
    i=$li
    if [ "${e_class[i]}" = "ok" ]; then
      since="${e_gen[i]}"
    else
      while :; do
        cand="${e_since[i]}"
        if [ "$i" -eq 0 ]; then
          since="$cand"
          break
        fi
        i=$((i - 1))
        if [ "${e_class[i]}" = "ok" ]; then
          since="${e_gen[i]}"
          break
        fi
      done
      [ -n "$since" ] || die "an incomplete entry in $ledger has no window start; give --since"
      [ "$since" != "beginning of log" ] || since="" # the first entry covered the whole log
    fi
    if [ -n "$since" ]; then
      [[ "$since" =~ $rfc3339 ]] || die "cannot read the window start from $ledger: $since"
    fi
  elif [ -z "$since" ]; then
    die "--since-last-entry: $ledger has no entry yet; pass --since (for example SOAK_START) for the first run"
  fi
fi

since_epoch=0
if [ -n "$since" ]; then
  [[ "$since" =~ $rfc3339 ]] || die "--since must be RFC 3339, for example 2026-01-01T00:00:00Z: $since"
  since_epoch="$(date -u -d "$since" +%s 2>/dev/null)" || die "--since is not a valid time: $since"
fi

# --verify-horizon: seconds. Exactly "0" = no limit; "0h", "0d" and the like
# are refused (a zero number with a unit is a typo, not "no limit").
horizon_secs=0
if [ "$horizon" != "0" ]; then
  [[ "$horizon" =~ ^([0-9]{1,6})([mhd])$ ]] || die "--verify-horizon must be 0 or 1-6 digits with m, h or d (36h, 2d, 90m): $horizon"
  case "${BASH_REMATCH[2]}" in
    m) mult=60 ;;
    h) mult=3600 ;;
    d) mult=86400 ;;
  esac
  horizon_secs=$((10#${BASH_REMATCH[1]} * mult)) || die "--verify-horizon is not a valid number: $horizon"
  [ "$horizon_secs" -gt 0 ] || die "--verify-horizon $horizon is zero; use 0 for no limit"
fi

now_epoch="$(date -u +%s)"
generated="$(date -u -d "@$now_epoch" +%Y-%m-%dT%H:%M:%SZ)"

# --- docker reachability -----------------------------------------------------
have_docker=0
if [ "$no_docker" = 0 ] && command -v docker >/dev/null 2>&1 && timeout 10 docker info >/dev/null 2>&1; then
  have_docker=1
fi

incomplete=() # reasons the evidence cannot be trusted as complete
notes=()      # informational, not gaps

# oneline TEXT: control characters and non-ASCII to spaces, at most 200 chars.
oneline() {
  printf '%s' "$1" | tr -c '[:print:]' ' ' | tr -s ' ' | cut -c1-200
}

# Docker unreachable without --no-docker is never silent: the engine checks,
# the leftover check and the container logs were not done.
engine_checks="done"
if [ "$no_docker" = 1 ]; then
  engine_checks="skipped (--no-docker)"
  notes+=("engine checks skipped (--no-docker): rollbacks are not verified against the engine, no leftover -bulwark-old check, no log cross-check, no uptime or alert counts")
elif [ "$have_docker" = 0 ]; then
  engine_checks="not done (docker unreachable)"
  skipped="rollback verification against the engine, the leftover -bulwark-old container check"
  [ -z "$container" ] || skipped="$skipped, the logs of container $(oneline "$container") (log cross-check, alerts)"
  incomplete+=("docker unreachable (docker CLI missing or docker info failed), so not checked: $skipped; pass --no-docker only if that is intended")
fi

# --- the container and its logs (with --container) ---------------------------
# The verification horizon belongs to cumulative runs only. A daily
# (--since-last-entry) window holds exactly the rollbacks no complete entry has
# checked yet, so none of them is skipped for age.
verify_cutoff="null"
[ "$since_last" = 1 ] || [ "$horizon_secs" -eq 0 ] || verify_cutoff=$((now_epoch - horizon_secs))

# no_such FILE: true when FILE is docker's "no such container/image" error.
no_such() { grep -qiE 'no such (container|object|image)' "$1" 2>/dev/null; }

uptime_text="n/a"
restarts="n/a"
created=""
started_at=""
if [ -n "$container" ] && [ "$have_docker" = 1 ]; then
  if info="$(timeout 10 docker container inspect -f '{{.Name}} {{.State.StartedAt}} {{.RestartCount}} {{.State.Running}} {{.Created}}' "$container" 2>"$work/inspect.err")"; then
    read -r cname started_at restarts running created <<<"$info"
    if [ "$cname" != "/$container" ]; then
      restarts="n/a"
      started_at=""
      created=""
      incomplete+=("docker resolved $(oneline "$container") to a container named $(oneline "$cname"), not the one asked for")
    elif [ "$running" = "true" ]; then
      s_epoch="$(date -u -d "$started_at" +%s 2>/dev/null || echo "")"
      if [ -n "$s_epoch" ]; then
        secs=$((now_epoch - s_epoch))
        uptime_text="$((secs / 86400))d $((secs % 86400 / 3600))h $((secs % 3600 / 60))m (since $started_at)"
      fi
    else
      uptime_text="not running"
    fi
  elif no_such "$work/inspect.err"; then
    incomplete+=("container $(oneline "$container") not found")
  else
    incomplete+=("could not inspect container $(oneline "$container"): $(oneline "$(head -n 1 "$work/inspect.err")")")
  fi
fi

# bulwark's own log records are a second witness for what the audit log says.
# Read the whole retained log with timestamps: its first line says where the
# logs begin (a recreated container or rotation leaves them starting after
# --since), and the lines inside the window are kept for the counts.
logs_read=0
log_from=0
: >"$work/container.log"
if [ -n "$container" ] && [ "$have_docker" = 1 ]; then
  if timeout 60 docker logs --timestamps "$container" >"$work/container.raw" 2>&1; then
    logs_read=1
    since19=""
    [ -z "$since" ] || since19="$(date -u -d "@$since_epoch" +%Y-%m-%dT%H:%M:%S)"
    awk -v s="$since19" '
      BEGIN { keep = (s == "") }
      /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9:.]+Z / { keep = (s == "" || substr($1, 1, 19) >= s); sub(/^[^ ]+ /, "") }
      keep { print }
    ' "$work/container.raw" >"$work/container.log"
    first_ts="$(sed -n -E '1s/^([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+Z) .*/\1/p' "$work/container.raw")"
    if [ -n "$first_ts" ] && first_epoch="$(date -u -d "$first_ts" +%s 2>/dev/null)" && [ "$first_epoch" -gt "$since_epoch" ]; then
      log_from="$first_epoch"
      about=""
      [ -z "$created" ] || about=" (container created $created, started $started_at)"
      if [ -n "$since" ]; then
        notes+=("logs begin at $first_ts, after --since $since$about; cross-check covers $first_ts onward")
      else
        notes+=("logs begin at $first_ts$about; cross-check covers $first_ts onward")
      fi
    fi
  else
    incomplete+=("could not read the logs of container $(oneline "$container")")
  fi
fi

# --- audit log ---------------------------------------------------------------
audit="$data_dir/audit.jsonl"
rotated=""
for f in "$audit"?*; do
  [ -e "$f" ] || continue
  rotated="${rotated:+$rotated, }$(basename "$f")"
done
[ -z "$rotated" ] || incomplete+=("rotated audit files not read: $rotated")
if [ -f "$audit" ]; then
  # One audit event is exactly one JSON object on one line. A line that is
  # not (a torn write, a pretty-printed event) is kept as a marker so it is
  # counted, never silently dropped.
  jq -cR '
    if test("^\\s*$") then empty
    else ((try fromjson catch null) | if type == "object" then . else {"_unparseable": true} end)
    end' "$audit" >"$work/events.jsonl"
else
  : >"$work/events.jsonl"
  incomplete+=("audit.jsonl is missing from the data dir")
fi

jq -s --argjson since "$since_epoch" --argjson logfrom "$log_from" --argjson cutoff "$verify_cutoff" '
  # Epoch seconds from an RFC 3339 time: UTC (Z) or a numeric offset, with or
  # without fractional seconds (Go writes RFC3339Nano). null when it will not
  # parse.
  def ts:
    (.time // null) as $t
    | if ($t | type) != "string" then null
      else
        ([$t | capture("^(?<d>[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})(?<f>\\.[0-9]+)?(?<z>Z|[+-][0-9]{2}:[0-9]{2})$")] | .[0]) as $c
        | if $c == null then null
          else (($c.d + "Z") | try fromdateiso8601 catch null) as $e
            | if $e == null then null
              else $e - (if $c.z == "Z" then 0
                         else (($c.z[1:3] | tonumber) * 3600 + ($c.z[4:6] | tonumber) * 60) * (if $c.z[0:1] == "-" then -1 else 1 end)
                         end)
              end
          end
      end;
  # Audit detail is bulwark'"'"'s raw error text: redact what can carry a secret.
  def scrub:
    gsub("(?<s>[A-Za-z][A-Za-z0-9+.-]*://)[^/\\s@]*@"; "\(.s)REDACTED@")
    | gsub("(?<u>[A-Za-z][A-Za-z0-9+.-]*://[^\\s?#]*)\\?[^\\s#\"'"'"')\\]>]*"; "\(.u)?REDACTED")
    | gsub("(?<a>authorization[\"'"'"']?\\s*[:=]\\s*[\"'"'"']?((basic|bearer|digest|token)\\s+)?)[A-Za-z0-9._~+/=-]+"; "\(.a)REDACTED"; "i")
    | gsub("(?<b>bearer)\\s+[A-Za-z0-9._~+/=-]+"; "\(.b) REDACTED"; "i")
    | gsub("(?<k>[\"'"'"']?[A-Za-z0-9_.-]*(token|password|passwd|secret|key)[\"'"'"']?\\s*[:=]\\s*[\"'"'"']?)[^\\s,;&\"'"'"'}\\]]+"; "\(.k)REDACTED"; "i");
  # Control characters (newlines, escapes, NUL, DEL) become spaces.
  # Also C1 controls, bidi overrides and isolates, and line/paragraph separators.
  def flat: gsub("[\\x00-\\x1f\\x7f\u0080-\u009f\u2028\u2029\u202a-\u202e\u2066-\u2069]"; " ");
  def dry: ((.detail // "") | tostring | startswith("dry-run"));
  def detail: ((.detail // "") | tostring);
  # A failed apply that leaves the service possibly down: a failed rollback, or
  # a startup recovery that could not undo the update or left it for a human
  # (cmd/bulwark/recover.go recoveryLine; pinned by recover_ledger_test.go).
  def badfail: detail | (contains("rollback failed") or contains("Undoing the update failed") or contains("it needs a human"));
  def brief: {
    time: ((.time // "") | tostring | flat | scrub),
    epoch: ts,
    container: ((.container // "") | tostring | flat | scrub),
    digest: ((.digest // "") | tostring | flat),
    detail: (detail | flat | scrub)
  };
  . as $all
  | ($all | map(select(._unparseable == true)) | length) as $dropped
  | ($all | map(select(._unparseable != true))) as $objs
  | ($objs | to_entries) as $E
  # The first later apply outcome (whole log, not just the window) for the
  # same container that left it in a new state: it supersedes an earlier
  # rollback. A failure that touched the container ("rollback failed", or the
  # "stop old:" or "rename old:" cause of stop_failed_restored)
  # counts; a pull or verify failure does not.
  | def later($i; $c):
      [$E[] | select(.key > $i and .value.container == $c
          and ((.value.action == "apply.success" and (.value | dry | not))
               or (.value.action == "apply.rolled_back" and (.value | dry | not))
               or (.value.action == "apply.failed"
                   and (.value | detail | (contains("rollback failed") or test("(^|; )(stop|rename) old:"))))))]
      | .[0] | if . == null then null else (.value.time // "?" | tostring | flat | scrub) end;
  # An event whose time will not parse is inside the window.
  ($objs | map(select(ts == null)) | length) as $badtime
  | ($E | map(select((.value | ts) == null or (.value | ts) >= $since))) as $win
  | ($win | map(.value)) as $ev
  # Events the container logs can be compared with: from where the logs begin.
  | ($ev | map(select(ts == null or ts >= $logfrom))) as $lev
  | {
      dropped_lines: $dropped,
      bad_time: $badtime,
      cleared: ($ev | map(select(.action == "audit.cleared")) | map(brief)),
      applied: ($ev | map(select(.action == "apply.success" and (dry | not))) | map(brief)),
      good: ($win | map(select(.value.action == "apply.rolled_back" and (.value | dry | not)))
              | map((.value | brief) + {superseded: later(.key; .value.container),
                                         old: ((.value | ts) != null and $cutoff != null and (.value | ts) < $cutoff),
                                         recovery: (.value | detail | startswith("Startup recovery:"))})),
      bad: ($ev | map(select(.action == "apply.failed" and badfail)) | map(brief)),
      other: ($ev | map(select(.action == "apply.failed" and (badfail | not))) | map(brief)),
      cmp: {
        rb: ($lev | map(select(.action == "apply.rolled_back" and (dry | not))) | length),
        rbf: ($lev | map(select(.action == "apply.failed" and (detail | contains("rollback failed")))) | length),
        fail: ($lev | map(select(.action == "apply.failed")) | length)
      },
      canary_rolled_back: ($ev | map(select(.action == "canary.rolled_back")) | length),
      blocked: ($ev | map(select(.action == "apply.blocked")) | length)
    }
' "$work/events.jsonl" >"$work/audit-summary.json"

dropped="$(jq -r '.dropped_lines' "$work/audit-summary.json")"
bad_time="$(jq -r '.bad_time' "$work/audit-summary.json")"
cleared_n="$(jq -r '.cleared | length' "$work/audit-summary.json")"
[ "$dropped" -eq 0 ] || incomplete+=("$dropped audit line(s) unreadable (not one JSON object per line)")
[ "$bad_time" -eq 0 ] || incomplete+=("$bad_time audit event(s) with an unparseable time (counted as inside the window)")
[ "$cleared_n" -eq 0 ] || incomplete+=("audit log cleared in the window (audit.cleared)")

# --- cross-check against the container logs ------------------------------------
# A rollback that failed outright must be in the audit log, and the number of
# rolled-back and failed applies must agree (from where the logs begin).

# log_count MSG: number of log records whose message is MSG (text or json).
log_count() {
  local a b
  a="$(grep -cF "\"msg\":\"$1\"" "$work/container.log" || true)"
  b="$(grep -cF "msg=\"$1\"" "$work/container.log" || true)"
  echo $((a + b))
}

# restore_pairs: for each "updater: filesystem snapshot restored" record, the
# NEXT "apply: rolled back" record in log order, as "time<TAB>container". The
# restore record carries no container name, so it is the rolled-back record
# that names it. A restore is paired once: it is consumed by that record.
restore_pairs() {
  awk '
    function rx(m, kind) {
      if (kind == "text") return "^time=[^ ]+ level=[A-Za-z]+ msg=\"" m "\""
      return "^[{]\"time\":\"[^\"]*\",\"level\":\"[^\"]*\",\"msg\":\"" m "\""
    }
    function is(m) { return ($0 ~ rx(m, "text") || $0 ~ rx(m, "json")) }
    function field(    t, c) {
      t = ""; c = ""
      if (match($0, /^time=[^ ]+/)) t = substr($0, 6, RLENGTH - 5)
      else if (match($0, /^[{]"time":"[^"]*"/)) t = substr($0, 10, RLENGTH - 10)
      if (match($0, /msg="apply: rolled back" container=("[^"]*"|[^ ]+)/)) {
        c = substr($0, RSTART, RLENGTH); sub(/^.*container=/, "", c); gsub(/"/, "", c)
      } else if (match($0, /"msg":"apply: rolled back","container":"[^"]*"/)) {
        c = substr($0, RSTART, RLENGTH); sub(/^.*"container":"/, "", c); sub(/"$/, "", c)
      }
      return t "\t" c
    }
    is("updater: filesystem snapshot restored") { pending = 1; next }
    is("apply: rolled back") { if (pending) { print field(); pending = 0 } next }
    # A restore belongs to the apply that restored it. Another apply starting
    # or ending, or a failed rollback, means no rolled-back record follows it.
    is("apply: failed") || is("apply: success") || is("apply: starting") || is("updater: ROLLBACK FAILED") || is("updater: startup recovery") { pending = 0 }
  ' "$work/container.log"
}

# rec_count ACTIONS: number of "updater: startup recovery" records whose
# action attribute is one of ACTIONS (a regex alternation). Startup recovery
# (internal/updater/recover.go) writes its audit events through
# cmd/bulwark/recover.go but logs only this one record per container, not
# "apply: rolled back" / "apply: failed", so the cross-check counts it by
# outcome: rolled_back is an audited apply.rolled_back, failed and needs_human
# an audited apply.failed (completed is an apply.success, not compared).
rec_count() {
  { grep -F -e '"msg":"updater: startup recovery"' -e 'msg="updater: startup recovery"' "$work/container.log" || true; } |
    { grep -cE "(action=\"?|\"action\":\")($1)[\" ,}]" || true; }
}

extra_bad_json="[]"
if [ "$logs_read" = 1 ]; then
  a_rb="$(jq '.cmp.rb' "$work/audit-summary.json")"
  a_rbf="$(jq '.cmp.rbf' "$work/audit-summary.json")"
  a_fail="$(jq '.cmp.fail' "$work/audit-summary.json")"
  l_rb=$(($(log_count "apply: rolled back") + $(rec_count 'rolled_back')))
  l_fail=$(($(log_count "apply: failed") + $(rec_count 'failed|needs_human')))
  l_rbf="$(log_count "updater: ROLLBACK FAILED")"
  if [ "$l_rbf" -gt "$a_rbf" ]; then
    extra_bad_json="$(jq -n --arg d "container logs have $l_rbf ROLLBACK FAILED record(s), the audit log has $a_rbf rollback-failed event(s) in the window" \
      '[{time: "", container: "(from logs)", digest: "", detail: $d}]')"
  fi
  [ "$l_rb" -eq "$a_rb" ] || incomplete+=("container logs have $l_rb \"apply: rolled back\" record(s), the audit log has $a_rb in the window")
  [ "$l_fail" -eq "$a_fail" ] || incomplete+=("container logs have $l_fail \"apply: failed\" record(s), the audit log has $a_fail in the window")
fi
: >"$work/restores.tsv"
restore_pairs >"$work/restore-pairs.tsv"
while IFS=$'\t' read -r rt rc; do
  re="$(date -u -d "$rt" +%s 2>/dev/null)" || continue
  printf '%s\t%s\n' "$re" "$rc" >>"$work/restores.tsv"
done <"$work/restore-pairs.tsv"
restored_json="$(jq -Rn '[inputs | split("\t") | select(length == 2) | {epoch: (.[0] | tonumber), container: .[1]}]' "$work/restores.tsv")"

# --- verify good rollbacks against the engine --------------------------------
# verify_rollback NAME DIGEST SUPERSEDED OLD EPOCH RECOVERY: prints
# "state<TAB>reason". State is one of
#   verified    checked against the engine and fine
#   failed      the engine shows it bad (a bad rollback)
#   superseded  a later apply changed the container; not checkable, not a gap
#   acked       container gone and named by --ack-removed; not a gap
#   unverified  could not be checked; a gap in daily mode (--since-last-entry),
#               informational in cumulative runs
#   gap         an engine error: always a gap
# Daily mode is strict on purpose: a rollback counts as good only when verified,
# so a window that holds one the engine could not confirm is re-covered next
# run. Only a superseded one (and an operator-acknowledged removal) is excused.
acked() {
  local a
  for a in ${ack_removed[@]+"${ack_removed[@]}"}; do
    [ "$a" != "$1" ] || return 0
  done
  return 1
}
# Slack between the rollback audit time and the old container's start: the
# updater starts the old container (updater.go rollback) and only then the
# apply.rolled_back audit event is written (cmd/bulwark/apply.go), so a start
# at or before the audit time is the rollback itself. A later start means the
# container restarted since.
start_slack=120
verify_rollback() {
  local name="$1" digest="$2" sup="$3" old="$4" epoch="$5" recovery="$6" info cname running restarting health img started rc digests s_epoch
  if [ -n "$sup" ]; then
    printf 'superseded\tsuperseded by later update at %s\n' "$sup"
    return 0
  fi
  if [ "$have_docker" != 1 ]; then
    printf 'unverified\tdocker not used or not reachable\n'
    return 0
  fi
  if [ "$old" = "true" ]; then
    printf 'unverified\tolder than verification horizon\n'
    return 0
  fi
  if [ -z "$name" ]; then
    printf 'unverified\taudit event has no container\n'
    return 0
  fi
  if ! info="$(timeout 10 docker container inspect -f '{{.Name}} {{.State.Running}} {{.State.Restarting}} {{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}} {{.Image}} {{.State.StartedAt}} {{.RestartCount}}' "$name" 2>"$work/inspect.err")"; then
    if no_such "$work/inspect.err"; then
      if acked "$name"; then
        printf 'acked\tcontainer %s removed by operator (--ack-removed)\n' "$name"
      else
        printf 'unverified\tcontainer %s gone; if the service was removed on purpose, record that and rerun with --ack-removed %s\n' "$name" "$name"
      fi
    else
      printf 'gap\tcould not inspect container %s: %s\n' "$(oneline "$name")" "$(oneline "$(head -n 1 "$work/inspect.err")")"
    fi
    return 0
  fi
  read -r cname running restarting health img started rc <<<"$info"
  if [ "$cname" != "/$name" ]; then
    # docker resolved the name to a different container (for example an id
    # prefix): nothing here describes the container the audit means.
    if acked "$name"; then
      printf 'acked\tcontainer %s removed by operator (--ack-removed)\n' "$name"
    else
      printf 'unverified\tcontainer %s gone (the name resolves to another container); if the service was removed on purpose, record that and rerun with --ack-removed %s\n' "$name" "$name"
    fi
    return 0
  fi
  if [ "$restarting" = "true" ]; then
    printf 'failed\tcontainer %s is restarting (crash-looping)\n' "$name"
    return 0
  fi
  if [ "$running" != "true" ]; then
    printf 'failed\tcontainer %s is not running\n' "$name"
    return 0
  fi
  if [ "$health" = "unhealthy" ]; then
    printf 'failed\tcontainer %s is unhealthy\n' "$name"
    return 0
  fi
  # Restarted since the rollback? A container that has restarted on its own
  # (RestartCount above 0 and a start after the audit time) is a crash loop
  # that happens to be up right now: bad. One with no automatic restarts was
  # restarted by hand or by the host: that cannot be told from a failure
  # here, so it is a gap for the maintainer to settle, not a pass.
  s_epoch="$(date -u -d "$started" +%s 2>/dev/null || echo "")"
  if [ -z "$epoch" ] || [ "$epoch" = "null" ] || [ -z "$s_epoch" ]; then
    printf 'unverified\tcould not compare the start time of %s with the rollback time\n' "$name"
    return 0
  fi
  if [ "$s_epoch" -gt $((epoch + start_slack)) ]; then
    if [ "${rc:-0}" -gt 0 ] 2>/dev/null; then
      printf 'failed\tcontainer %s restarted by itself since the rollback (restart count %s, started %s)\n' "$name" "$rc" "$started"
    else
      printf 'unverified\tcontainer %s restarted since the rollback (started %s); check manually\n' "$name" "$started"
    fi
    return 0
  fi
  if [ "$health" = "starting" ]; then
    printf 'unverified\thealth check of %s still starting\n' "$name"
    return 0
  fi
  if [ "$recovery" = "true" ]; then
    # Startup recovery audits no target digest: running, not restarting, not
    # unhealthy and not restarted since is all that can be checked.
    printf 'verified\t\n'
    return 0
  fi
  if [ -z "$digest" ]; then
    printf 'unverified\taudit event has no digest\n'
    return 0
  fi
  if ! digests="$(timeout 10 docker image inspect -f '{{range .RepoDigests}}{{.}} {{end}}' "$img" 2>"$work/inspect.err")"; then
    if no_such "$work/inspect.err"; then
      printf 'unverified\tthe image of %s is missing from the engine\n' "$name"
    else
      printf 'gap\tcould not inspect the image of container %s: %s\n' "$(oneline "$name")" "$(oneline "$(head -n 1 "$work/inspect.err")")"
    fi
    return 0
  fi
  case "$digests" in
    *"@$digest"*) printf 'failed\tcontainer %s runs the audited target digest\n' "$name" ;;
    *) printf 'verified\t\n' ;;
  esac
}

: >"$work/verify.tsv"
jq -r '.good[] | [(if .container == "" then "-" else .container end), (if .digest == "" then "-" else .digest end), (.superseded // "-"), (.old | tostring), (.epoch | tostring), (.recovery | tostring), .time] | @tsv' "$work/audit-summary.json" >"$work/good.tsv"
# "-" stands for an empty field: tab is IFS whitespace, so read would collapse
# adjacent empty fields.
while IFS=$'\t' read -r name digest sup old epoch recovery atime; do
  [ "$name" != "-" ] || name=""
  [ "$digest" != "-" ] || digest=""
  [ "$sup" != "-" ] || sup=""
  line="$(verify_rollback "$name" "$digest" "$sup" "$old" "$epoch" "$recovery")"
  state="${line%%$'\t'*}"
  reason="${line#*$'\t'}"
  case "$state" in
    gap) incomplete+=("$reason") ;;
    unverified) [ "$since_last" != 1 ] || incomplete+=("rollback of $(oneline "${name:-?}") at $(oneline "$atime") not verified: $reason") ;;
    acked) notes+=("rollback of $(oneline "$name") at $(oneline "$atime"): unverified (removed by operator, --ack-removed)") ;;
  esac
  # superseded, acked and unverified read the same in the entry.
  case "$state" in superseded | acked) state=unverified ;; esac
  printf '%s\t%s\n' "$state" "$reason" >>"$work/verify.tsv"
done <"$work/good.tsv"
jq -Rn '[inputs | split("\t") | {state: .[0], reason: .[1]}]' "$work/verify.tsv" >"$work/verify.json"

# Data restore: each paired restore (see restore_pairs) is consumed by the
# first rollback of that container within 5 minutes of it, in audit order.
jq --slurpfile v "$work/verify.json" --argjson restored "$restored_json" --argjson extra "$extra_bad_json" '
  .good |= (to_entries | map(.value + {state: $v[0][.key].state, reason: $v[0][.key].reason}))
  | .good |= (reduce .[] as $g ({pool: $restored, out: []};
      ($g.epoch) as $e
      | (.pool | map(. as $r | $e != null and $r.container == $g.container and (($r.epoch - $e) | fabs) <= 300) | index(true)) as $i
      | if $i == null then .out += [$g + {data_restore: "not evidenced"}]
        else .pool |= (.[:$i] + .[$i + 1:]) | .out += [$g + {data_restore: "logged"}] end)
    | .out)
  | .bad += (.good | map(select(.state == "failed")
      | {time, container, digest, detail: ("rollback not verified: " + .reason + " (audit: " + .detail + ")")}))
  | .bad += $extra
  | .good |= (map(select(.state != "failed"))
      | map(.verification = (if .state == "verified" then "verified" else "unverified (" + .reason + ")" end)
            | del(.state, .reason, .superseded, .old)))
  | .good |= map(del(.epoch, .recovery)) | .bad |= map(del(.epoch)) | .other |= map(del(.epoch)) | .applied |= map(del(.epoch))
' "$work/audit-summary.json" >"$work/audit-final.json"
mv "$work/audit-final.json" "$work/audit-summary.json"

# --- leftover rollback containers --------------------------------------------
# Engine-wide on purpose: any *-bulwark-old container, not only bulwark's own.
# A cron run that overlaps an in-flight update can see one transiently.
if [ "$have_docker" = 1 ]; then
  if names="$(timeout 20 docker ps -a --format '{{.Names}}' 2>/dev/null)"; then
    leftover="$(printf '%s\n' "$names" | grep -E -- '-bulwark-old$' | paste -sd, - || true)"
    [ -z "$leftover" ] || incomplete+=("leftover container(s) $leftover (engine-wide check): an update or rollback did not finish")
  else
    incomplete+=("could not list containers to check for leftover -bulwark-old containers")
  fi
fi

# --- cycles ------------------------------------------------------------------
cycles=0
# bulwark does not audit scan.recorded, so cycles come from the history files.
cycles_source="scan history files (history/scan-*.json, one per scan including one-shot manual scans; bulwark keeps the newest 100)"
for f in "$data_dir"/history/scan-*.json "$data_dir"/scan-*.json; do
  [ -f "$f" ] || continue
  t="$(jq -r '.record.started_at // empty' "$f" 2>/dev/null || true)"
  [ -n "$t" ] || continue
  e="$(date -u -d "$t" +%s 2>/dev/null || echo 0)"
  if [ "$e" -ge "$since_epoch" ]; then
    cycles=$((cycles + 1))
  fi
done

# --- alerts, disk ------------------------------------------------------------
# channel_counts MARKER: count the log records whose message is MARKER, per
# the record's own channel attribute (the first attribute after msg), as
# "name<TAB>count" lines. Handles the text (msg="..." channel=ntfy) and json
# ("msg":"...","channel":"ntfy") log formats. A channel= inside a later
# attribute (an err text) is not read.
channel_counts() {
  local m="$1"
  { grep -F "\"msg\":\"$m\"" "$work/container.log" 2>/dev/null || true; grep -F "msg=\"$m\"" "$work/container.log" 2>/dev/null || true; } |
    sed -nE \
      -e "s/^\\{\"time\":\"[^\"]*\",\"level\":\"[^\"]*\",\"msg\":\"$m\",\"channel\":\"([^\"]*)\".*/\\1/p;t" \
      -e "s/^[^\"]*msg=\"$m\" channel=\"([^\"]*)\".*/\\1/p;t" \
      -e "s/^[^\"]*msg=\"$m\" channel=([^ ]+).*/\\1/p" |
    sort | uniq -c | awk '{ n = $1; $1 = ""; sub(/^ /, ""); print $0 "\t" n }' || true
}

alerts_json='"n/a"'
if [ "$logs_read" = 1 ]; then
  channel_counts "notifier dispatched" >"$work/alerts-ok.tsv"
  channel_counts "notifier failed" >"$work/alerts-bad.tsv"
  tsv_to_obj() {
    jq -Rn '[inputs | split("\t") | select(length == 2) | {key: .[0], value: (.[1] | tonumber)}] | from_entries' "$1"
  }
  alerts_json="$(jq -n --argjson ok "$(tsv_to_obj "$work/alerts-ok.tsv")" --argjson bad "$(tsv_to_obj "$work/alerts-bad.tsv")" '{delivered: $ok, failed: $bad}')"
fi

du_text="$(du -sh "$data_dir" 2>/dev/null | cut -f1 || true)"
[ -n "$du_text" ] || du_text="n/a"
df_json='"n/a"'
if [ "$have_docker" = 1 ]; then
  if df_out="$(timeout 30 docker system df 2>/dev/null)"; then
    df_json="$(printf '%s\n' "$df_out" | jq -Rs 'split("\n") | map(select(length > 0))')"
  fi
fi

# --- verdict -----------------------------------------------------------------
# The same gap can be raised once per rollback: list it once.
if [ "${#incomplete[@]}" -gt 0 ]; then
  mapfile -t incomplete < <(printf '%s\n' "${incomplete[@]}" | awk '!seen[$0]++')
fi
bad_n="$(jq '.bad | length' "$work/audit-summary.json")"
good_n="$(jq '.good | length' "$work/audit-summary.json")"
unverified="$(jq -r '[.good[] | select(.verification != "verified") | .verification | sub("^unverified \\("; "") | sub("\\)$"; "")] | unique | join("; ")' "$work/audit-summary.json")"
exit_code=0
if [ "$bad_n" -gt 0 ]; then
  verdict="VERDICT: FAIL - bad rollback"
  exit_code=2
elif [ "${#incomplete[@]}" -gt 0 ]; then
  reasons="$(printf '%s; ' "${incomplete[@]}")"
  verdict="VERDICT: INCOMPLETE - ${reasons%; }"
  exit_code=3
elif [ "$good_n" -gt 0 ]; then
  verdict="VERDICT: rollback exercised, good"
  [ -z "$unverified" ] || verdict="$verdict (unverified: $unverified)"
else
  verdict="VERDICT: no rollback exercised yet"
fi

notes_json="[]"
if [ "${#notes[@]}" -gt 0 ]; then
  notes_json="$(printf '%s\n' "${notes[@]}" | jq -R . | jq -s .)"
fi
incomplete_json="[]"
if [ "${#incomplete[@]}" -gt 0 ]; then
  incomplete_json="$(printf '%s\n' "${incomplete[@]}" | jq -R . | jq -s .)"
fi

# --- assemble ----------------------------------------------------------------
jq -n \
  --arg generated "$generated" \
  --arg since "$since" \
  --arg container "$container" \
  --arg uptime "$uptime_text" \
  --arg restarts "$restarts" \
  --arg cycles_source "$cycles_source" \
  --argjson cycles "$cycles" \
  --argjson audit "$(cat "$work/audit-summary.json")" \
  --argjson alerts "$alerts_json" \
  --argjson incomplete "$incomplete_json" \
  --arg data_dir_size "$du_text" \
  --argjson docker_df "$df_json" \
  --arg verdict "$verdict" \
  --arg engine_checks "$engine_checks" \
  --arg horizon "$horizon" \
  --argjson notes "$notes_json" '
  {
    generated: $generated,
    window_since: (if $since == "" then "beginning of log" else $since end),
    container: (if $container == "" then "n/a" else $container end),
    engine_checks: $engine_checks,
    verify_horizon: (if $horizon == "0" then "none" else $horizon end),
    uptime: $uptime,
    restarts: $restarts,
    cycles: {count: $cycles, source: $cycles_source},
    updates_applied: {count: ($audit.applied | length), items: $audit.applied},
    rollbacks: {good: $audit.good, bad: $audit.bad},
    other_failures: $audit.other,
    canary_rollbacks: $audit.canary_rolled_back,
    attests: "container rollback only (good); data restore only as stated per rollback line",
    blocked_updates: $audit.blocked,
    alerts: $alerts,
    notes: $notes,
    evidence_gaps: $incomplete,
    disk: {data_dir_size: $data_dir_size, docker_system_df: $docker_df},
    verdict: $verdict
  }' >"$work/entry.json"

render_md() {
  jq -r '
    def items: if length == 0 then "  - none" else map("  - \(.time) \(.container): \(.detail)" + (if .verification then " [\(.verification)]" else "" end) + (if .data_restore then " [data restore: \(.data_restore)]" else "" end)) | join("\n") end;
    def alerts_md:
      if (.alerts | type) == "string" then "n/a (no --container or docker unreachable)"
      else "delivered " + (.alerts.delivered | to_entries | map("\(.key)=\(.value)") | join(", ") | if . == "" then "none" else . end)
        + "; failed " + (.alerts.failed | to_entries | map("\(.key)=\(.value)") | join(", ") | if . == "" then "none" else . end)
        + " (dispatch batches per channel, not individual alerts)"
      end;
    "## Soak ledger entry \(.generated)\n",
    "- Attests: \(.attests)",
    "- Window since: \(.window_since)",
    "- Container: \(.container)",
    "- Engine checks: \(.engine_checks); rollback verification horizon: \(.verify_horizon)",
    "- Uptime: \(.uptime); restart count: \(.restarts)",
    "- Cycles: \(.cycles.count) (source: \(.cycles.source))",
    "- Updates applied: \(.updates_applied.count)",
    (.updates_applied.items | items),
    "- Rollbacks, good: \(.rollbacks.good | length)",
    (.rollbacks.good | items),
    "- Rollbacks, bad: \(.rollbacks.bad | length)",
    (.rollbacks.bad | items),
    "- Other failures (includes stop_failed_restored): \(.other_failures | length)",
    (.other_failures | items),
    "- Canary rollbacks (informational, not counted above): \(.canary_rollbacks)",
    "- Updates held by the trust gate: \(.blocked_updates)",
    "- Alerts: \(alerts_md)",
    "- Notes: \(.notes | length)",
    (if (.notes | length) == 0 then "  - none" else (.notes | map("  - " + .) | join("\n")) end),
    "- Evidence gaps: \(.evidence_gaps | length)",
    (if (.evidence_gaps | length) == 0 then "  - none" else (.evidence_gaps | map("  - " + .) | join("\n")) end),
    "- Disk: data dir \(.disk.data_dir_size)",
    (if (.disk.docker_system_df | type) == "array" then (.disk.docker_system_df | map("    " + .) | join("\n")) else "  - docker system df: n/a" end),
    "",
    .verdict,
    ""
  ' "$work/entry.json"
}

if [ "$format" = "json" ]; then
  render() { jq -c . "$work/entry.json"; }
else
  render() { render_md; }
fi

if [ -n "$ledger" ]; then
  mkdir -p "$(dirname "$ledger")"
  render >>"$ledger"
  echo "$verdict"
else
  render
  if [ "$format" = "json" ]; then
    echo "$verdict"
  fi
fi

exit "$exit_code"
