#!/usr/bin/env bash
# soak-ledger.sh - append one soak-ledger entry for a bulwark data dir.
#
# Records the evidence listed in docs/v1-plan.md section 2C: uptime, cycles,
# updates applied, rollbacks (with their outcome), alerts delivered and disk
# usage. See docs/soak.md for how and when to run it.
#
# Usage:
#   soak-ledger.sh --data-dir DIR [--container NAME] [--since RFC3339]
#                  [--ledger FILE] [--format md|json] [--no-docker]
#
#   --data-dir    bulwark data dir holding audit.jsonl and history/scan-*.json
#                 (required)
#   --container   bulwark container name: enables uptime, restart count, alert
#                 counts (from its logs) and the docker disk summary
#   --since       start of the window, RFC3339 (default: the whole log)
#   --ledger      append the entry to FILE instead of printing it
#   --format      md (default) or json (one compact JSON object per entry)
#   --no-docker   do not use docker at all (no rollback verification, no
#                 leftover-container check); for hand-made logs and tests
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
# audit.cleared tombstone in the window, a missing audit.jsonl, and (docker
# reachable) a leftover container named *-bulwark-old. A bad rollback
# outranks INCOMPLETE, which outranks "good" and "no rollback".
#
# "Good" starts as bulwark's own claim (apply.rolled_back). When docker is
# reachable each good rollback is checked against the engine: the container
# must be running and its image must not carry the audited target digest, or
# the rollback counts as bad. Without docker the rollback stays "good" but is
# marked unverified, and the verdict line says so.
#
# Needs bash, jq and coreutils (GNU date, du). The docker CLI is optional.
# It prints only audit fields and counts. Audit detail text is bulwark's raw
# error text, so this script scrubs it (URL userinfo and query strings,
# bearer tokens, token/password/secret/key values) before printing; skim the
# output anyway before sharing it.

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

while [ $# -gt 0 ]; do
  case "$1" in
    --data-dir) [ $# -ge 2 ] || die "--data-dir needs a value"; data_dir="$2"; shift 2 ;;
    --container) [ $# -ge 2 ] || die "--container needs a value"; container="$2"; shift 2 ;;
    --since) [ $# -ge 2 ] || die "--since needs a value"; since="$2"; shift 2 ;;
    --ledger) [ $# -ge 2 ] || die "--ledger needs a value"; ledger="$2"; shift 2 ;;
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

since_epoch=0
if [ -n "$since" ]; then
  since_epoch="$(date -u -d "$since" +%s 2>/dev/null)" || die "--since is not a valid RFC3339 time: $since"
fi

now_epoch="$(date -u +%s)"
generated="$(date -u -d "@$now_epoch" +%Y-%m-%dT%H:%M:%SZ)"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# --- docker reachability -----------------------------------------------------
have_docker=0
if [ "$no_docker" = 0 ] && command -v docker >/dev/null 2>&1 && timeout 10 docker info >/dev/null 2>&1; then
  have_docker=1
fi

incomplete=() # reasons the evidence cannot be trusted as complete

# --- audit log ---------------------------------------------------------------
audit="$data_dir/audit.jsonl"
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

jq -s --argjson since "$since_epoch" '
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
    | gsub("(?<b>bearer)\\s+[A-Za-z0-9._~+/=-]+"; "\(.b) REDACTED"; "i")
    | gsub("(?<k>(token|password|secret|key)\\s*=\\s*)[^\\s,;&\"'"'"']+"; "\(.k)REDACTED"; "i");
  def dry: ((.detail // "") | tostring | startswith("dry-run"));
  def detail: ((.detail // "") | tostring);
  def brief: {
    time: ((.time // "") | tostring | scrub),
    container: ((.container // "") | tostring | scrub),
    digest: ((.digest // "") | tostring),
    detail: (detail | gsub("[\r\n]+"; " ") | scrub)
  };
  . as $all
  | ($all | map(select(._unparseable == true)) | length) as $dropped
  | ($all | map(select(._unparseable != true))) as $objs
  # An event whose time will not parse is inside the window.
  | ($objs | map(select(ts == null)) | length) as $badtime
  | ($objs | map(select(ts == null or ts >= $since))) as $ev
  | {
      dropped_lines: $dropped,
      bad_time: $badtime,
      cleared: ($ev | map(select(.action == "audit.cleared")) | map(brief)),
      scan_recorded: ($ev | map(select(.action == "scan.recorded")) | length),
      applied: ($ev | map(select(.action == "apply.success" and (dry | not))) | map(brief)),
      good: ($ev | map(select(.action == "apply.rolled_back" and (dry | not))) | map(brief)),
      bad: ($ev | map(select(.action == "apply.failed" and (detail | contains("rollback failed")))) | map(brief)),
      other: ($ev | map(select(.action == "apply.failed" and (detail | contains("rollback failed") | not))) | map(brief)),
      blocked: ($ev | map(select(.action == "apply.blocked")) | length)
    }
' "$work/events.jsonl" >"$work/audit-summary.json"

dropped="$(jq -r '.dropped_lines' "$work/audit-summary.json")"
bad_time="$(jq -r '.bad_time' "$work/audit-summary.json")"
cleared_n="$(jq -r '.cleared | length' "$work/audit-summary.json")"
[ "$dropped" -eq 0 ] || incomplete+=("$dropped audit line(s) unreadable (not one JSON object per line)")
[ "$bad_time" -eq 0 ] || incomplete+=("$bad_time audit event(s) with an unparseable time (counted as inside the window)")
[ "$cleared_n" -eq 0 ] || incomplete+=("audit log cleared in the window (audit.cleared)")

# --- verify good rollbacks against the engine --------------------------------
# verify_rollback NAME DIGEST: prints "state<TAB>reason", state being verified,
# unverified or failed.
verify_rollback() {
  local name="$1" digest="$2" info running img digests
  if [ "$have_docker" != 1 ]; then
    printf 'unverified\tdocker not used or not reachable\n'
    return 0
  fi
  if ! info="$(timeout 10 docker inspect -f '{{.State.Running}} {{.Image}}' "$name" 2>/dev/null)"; then
    printf 'unverified\tcontainer %s not found\n' "$name"
    return 0
  fi
  running="${info%% *}"
  img="${info#* }"
  if [ "$running" != "true" ]; then
    printf 'failed\tcontainer %s is not running\n' "$name"
    return 0
  fi
  if [ -z "$digest" ]; then
    printf 'unverified\taudit event has no digest\n'
    return 0
  fi
  if ! digests="$(timeout 10 docker image inspect -f '{{range .RepoDigests}}{{.}} {{end}}' "$img" 2>/dev/null)"; then
    printf 'unverified\tcould not inspect the image of %s\n' "$name"
    return 0
  fi
  case "$digests" in
    *"@$digest"*) printf 'failed\tcontainer %s runs the audited target digest\n' "$name" ;;
    *) printf 'verified\t\n' ;;
  esac
}

: >"$work/verify.tsv"
while IFS=$'\t' read -r name digest; do
  verify_rollback "$name" "$digest" >>"$work/verify.tsv"
done < <(jq -r '.good[] | [.container, .digest] | @tsv' "$work/audit-summary.json")
jq -Rn '[inputs | split("\t") | {state: .[0], reason: .[1]}]' "$work/verify.tsv" >"$work/verify.json"

jq --slurpfile v "$work/verify.json" '
  .good |= (to_entries | map(.value + {state: $v[0][.key].state, reason: $v[0][.key].reason}))
  | .bad += (.good | map(select(.state == "failed")
      | {time, container, digest, detail: ("rollback not verified: " + .reason + " (audit: " + .detail + ")")}))
  | .good |= (map(select(.state != "failed"))
      | map(.verification = (if .state == "verified" then "verified" else "unverified (" + .reason + ")" end)
            | del(.state, .reason)))
' "$work/audit-summary.json" >"$work/audit-final.json"
mv "$work/audit-final.json" "$work/audit-summary.json"

# --- leftover rollback containers --------------------------------------------
if [ "$have_docker" = 1 ]; then
  if names="$(timeout 20 docker ps -a --format '{{.Names}}' 2>/dev/null)"; then
    leftover="$(printf '%s\n' "$names" | grep -E -- '-bulwark-old$' | paste -sd, - || true)"
    [ -z "$leftover" ] || incomplete+=("leftover container(s) $leftover: an update or rollback did not finish")
  else
    incomplete+=("could not list containers to check for leftover -bulwark-old containers")
  fi
fi

# --- cycles ------------------------------------------------------------------
cycles_source=""
cycles=0
scan_recorded="$(jq -r '.scan_recorded' "$work/audit-summary.json")"
if [ "$scan_recorded" -gt 0 ]; then
  cycles_source="audit scan.recorded events"
  cycles="$scan_recorded"
else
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
fi

# --- docker: uptime, restarts, alerts, disk ----------------------------------
uptime_text="n/a"
restarts="n/a"
if [ -n "$container" ] && [ "$have_docker" = 1 ]; then
  if info="$(timeout 10 docker inspect -f '{{.State.StartedAt}} {{.RestartCount}} {{.State.Running}}' "$container" 2>/dev/null)"; then
    started="${info%% *}"
    rest="${info#* }"
    restarts="${rest%% *}"
    running="${rest##* }"
    if [ "$running" = "true" ]; then
      s_epoch="$(date -u -d "$started" +%s 2>/dev/null || echo "")"
      if [ -n "$s_epoch" ]; then
        secs=$((now_epoch - s_epoch))
        uptime_text="$((secs / 86400))d $((secs % 86400 / 3600))h $((secs % 3600 / 60))m (since $started)"
      fi
    else
      uptime_text="not running"
    fi
  fi
fi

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
if [ -n "$container" ] && [ "$have_docker" = 1 ]; then
  log_args=()
  [ -n "$since" ] && log_args+=(--since "$since")
  if timeout 60 docker logs "${log_args[@]}" "$container" >"$work/container.log" 2>&1; then
    channel_counts "notifier dispatched" >"$work/alerts-ok.tsv"
    channel_counts "notifier failed" >"$work/alerts-bad.tsv"
    tsv_to_obj() {
      jq -Rn '[inputs | split("\t") | select(length == 2) | {key: .[0], value: (.[1] | tonumber)}] | from_entries' "$1"
    }
    alerts_json="$(jq -n --argjson ok "$(tsv_to_obj "$work/alerts-ok.tsv")" --argjson bad "$(tsv_to_obj "$work/alerts-bad.tsv")" '{delivered: $ok, failed: $bad}')"
  fi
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
  --arg verdict "$verdict" '
  {
    generated: $generated,
    window_since: (if $since == "" then "beginning of log" else $since end),
    container: (if $container == "" then "n/a" else $container end),
    uptime: $uptime,
    restarts: $restarts,
    cycles: {count: $cycles, source: $cycles_source},
    updates_applied: {count: ($audit.applied | length), items: $audit.applied},
    rollbacks: {good: $audit.good, bad: $audit.bad},
    other_failures: $audit.other,
    blocked_updates: $audit.blocked,
    alerts: $alerts,
    evidence_gaps: $incomplete,
    disk: {data_dir_size: $data_dir_size, docker_system_df: $docker_df},
    verdict: $verdict
  }' >"$work/entry.json"

render_md() {
  jq -r '
    def items: if length == 0 then "  - none" else map("  - \(.time) \(.container): \(.detail)" + (if .verification then " [\(.verification)]" else "" end)) | join("\n") end;
    def alerts_md:
      if (.alerts | type) == "string" then "n/a (no --container or docker unreachable)"
      else "delivered " + (.alerts.delivered | to_entries | map("\(.key)=\(.value)") | join(", ") | if . == "" then "none" else . end)
        + "; failed " + (.alerts.failed | to_entries | map("\(.key)=\(.value)") | join(", ") | if . == "" then "none" else . end)
        + " (dispatch batches per channel, not individual alerts)"
      end;
    "## Soak ledger entry \(.generated)\n",
    "- Window since: \(.window_since)",
    "- Container: \(.container)",
    "- Uptime: \(.uptime); restart count: \(.restarts)",
    "- Cycles: \(.cycles.count) (source: \(.cycles.source))",
    "- Updates applied: \(.updates_applied.count)",
    (.updates_applied.items | items),
    "- Rollbacks, good: \(.rollbacks.good | length)",
    (.rollbacks.good | items),
    "- Rollbacks, bad: \(.rollbacks.bad | length)",
    (.rollbacks.bad | items),
    "- Other failures: \(.other_failures | length)",
    (.other_failures | items),
    "- Updates held by the trust gate: \(.blocked_updates)",
    "- Alerts: \(alerts_md)",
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
