#!/usr/bin/env bash
# soak-ledger.sh - append one soak-ledger entry for a bulwark data dir.
#
# Records the evidence listed in docs/v1-plan.md section 2C: uptime, cycles,
# updates applied, rollbacks (with their outcome), alerts delivered and disk
# usage. See docs/soak.md for how and when to run it.
#
# Usage:
#   soak-ledger.sh --data-dir DIR [--container NAME] [--since RFC3339]
#                  [--ledger FILE] [--format md|json]
#
#   --data-dir    bulwark data dir holding audit.jsonl and history/scan-*.json
#                 (required)
#   --container   bulwark container name: enables uptime, restart count, alert
#                 counts (from its logs) and the docker disk summary
#   --since       start of the window, RFC3339 (default: the whole log)
#   --ledger      append the entry to FILE instead of printing it
#   --format      md (default) or json (one compact JSON object per entry)
#
# Output: the entry goes to --ledger, else stdout. The verdict line is always
# on stdout, exactly one of:
#   VERDICT: FAIL - bad rollback            (exit 2)
#   VERDICT: rollback exercised, good       (exit 0)
#   VERDICT: no rollback exercised yet      (exit 0)
# Exit 1 is a usage or input error.
#
# Needs bash, jq and coreutils (GNU date, du). The docker CLI is optional.
# It prints only audit fields and counts. Audit details are scrubbed by
# bulwark before they are written; this script adds no environment dumps.

set -euo pipefail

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

while [ $# -gt 0 ]; do
  case "$1" in
    --data-dir) [ $# -ge 2 ] || die "--data-dir needs a value"; data_dir="$2"; shift 2 ;;
    --container) [ $# -ge 2 ] || die "--container needs a value"; container="$2"; shift 2 ;;
    --since) [ $# -ge 2 ] || die "--since needs a value"; since="$2"; shift 2 ;;
    --ledger) [ $# -ge 2 ] || die "--ledger needs a value"; ledger="$2"; shift 2 ;;
    --format) [ $# -ge 2 ] || die "--format needs a value"; format="$2"; shift 2 ;;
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

# --- audit log ---------------------------------------------------------------
audit="$data_dir/audit.jsonl"
if [ -f "$audit" ]; then
  # Skip lines that are not JSON objects rather than failing the ledger.
  jq -cR 'fromjson? | select(type == "object")' "$audit" >"$work/events.jsonl"
else
  : >"$work/events.jsonl"
fi

jq -s --argjson since "$since_epoch" '
  def ts: ((.time // "") | sub("\\.[0-9]+"; "") | try fromdateiso8601 catch 0);
  def dry: ((.detail // "") | startswith("dry-run"));
  def brief: {time: (.time // ""), container: (.container // ""), detail: ((.detail // "") | gsub("[\r\n]+"; " "))};
  map(select(ts >= $since)) as $ev
  | {
      scan_recorded: ($ev | map(select(.action == "scan.recorded")) | length),
      applied: ($ev | map(select(.action == "apply.success" and (dry | not)))),
      good: ($ev | map(select(.action == "apply.rolled_back" and (dry | not))) | map(brief)),
      bad: ($ev | map(select(.action == "apply.failed" and ((.detail // "") | contains("rollback failed")))) | map(brief)),
      other: ($ev | map(select(.action == "apply.failed" and ((.detail // "") | contains("rollback failed") | not))) | map(brief)),
      blocked: ($ev | map(select(.action == "apply.blocked")) | length)
    }
  | .applied |= map(brief)
' "$work/events.jsonl" >"$work/audit-summary.json"

# --- cycles ------------------------------------------------------------------
cycles_source=""
cycles=0
scan_recorded="$(jq -r '.scan_recorded' "$work/audit-summary.json")"
if [ "$scan_recorded" -gt 0 ]; then
  cycles_source="audit scan.recorded events"
  cycles="$scan_recorded"
else
  cycles_source="scan history files (history/scan-*.json; bulwark keeps the newest 100)"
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
have_docker=0
if command -v docker >/dev/null 2>&1 && timeout 10 docker info >/dev/null 2>&1; then
  have_docker=1
fi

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

# channel_counts MARKER: count log lines containing MARKER per channel, as
# "name count" lines. Handles the text (channel=ntfy) and json ("channel":"ntfy")
# log formats.
channel_counts() {
  grep -F "$1" "$work/container.log" 2>/dev/null |
    sed -nE 's/.*"channel":"([^"]*)".*/\1/p; t; s/.*channel="([^"]*)".*/\1/p; t; s/.*channel=([^ ]+).*/\1/p' |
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
exit_code=0
if [ "$bad_n" -gt 0 ]; then
  verdict="VERDICT: FAIL - bad rollback"
  exit_code=2
elif [ "$good_n" -gt 0 ]; then
  verdict="VERDICT: rollback exercised, good"
else
  verdict="VERDICT: no rollback exercised yet"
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
    disk: {data_dir_size: $data_dir_size, docker_system_df: $docker_df},
    verdict: $verdict
  }' >"$work/entry.json"

render_md() {
  jq -r '
    def items: if length == 0 then "  - none" else map("  - \(.time) \(.container): \(.detail)") | join("\n") end;
    def alerts_md:
      if (.alerts | type) == "string" then "n/a (no --container or docker unreachable)"
      else "delivered " + (.alerts.delivered | to_entries | map("\(.key)=\(.value)") | join(", ") | if . == "" then "none" else . end)
        + "; failed " + (.alerts.failed | to_entries | map("\(.key)=\(.value)") | join(", ") | if . == "" then "none" else . end)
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
