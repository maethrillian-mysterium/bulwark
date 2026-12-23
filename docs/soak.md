# Soak kit

This is the maintainer's runbook for the 28-day soak of the v1 release
candidate. Everything here runs from your own machine and on your own host.
Automated agents must not touch the soak host.

## What the soak proves

Section 2C of [the v1 plan](v1-plan.md) defines "proven in production": a
signed release candidate runs on a real host for 28 consecutive days with no
manual intervention in bulwark itself, applies real updates, and exercises at
least one rollback that comes out good. A bad rollback fails the soak.

CI proves the machinery on every engine version it supports
(`.github/workflows/integration.yml`, including a rollback drill through the
real CLI). What that drill proves is **container rollback**: after a failed
update the original container is back on the original image, healthy, with its
anonymous volume re-attached. It does **not** prove data restore: CI runs with
no snapshot backend and its failing image never writes to `/data`. Data
restore from a filesystem snapshot is proven only by the rollback drill below,
on your ZFS host.

The soak proves it against your real services, your real snapshots and your
real alert channels over time. The evidence is the **soak ledger**, written by
`scripts/soak-ledger.sh`.

## Pre-soak checklist

Work through this in order. Do not re-enable bulwark's compose profile until
every item holds; that moment starts the clock.

1. **Engine and compose versions.**
   - `docker version --format '{{.Server.Version}} {{.Server.APIVersion}}'`
     shows the engine you expect (the soak host runs 29.x; Docker 29.x reports
     API 1.52 or newer, and bulwark negotiates down to its own cap, 1.52).
   - `docker compose version` works.
   - The release candidate you deploy includes the Engine 29 create fix
     (U10a). On a 29.x engine without it, every update fails and rolls back.
2. **Socket proxy in place.** bulwark reaches the engine only through the
   `socket-proxy` service from `docker-compose.example.yaml` (cetusguard,
   pinned). Uncomment its four apply rules; allow nothing beyond them. Then:
   - `docker.host: tcp://socket-proxy:2375` in the soak config.
   - The raw `/var/run/docker.sock` mount is gone from the bulwark service
     (only the proxy mounts it, read-only).
   - Check from inside: `docker exec bulwark bulwark scan --config /config/bulwark.yaml --data-dir /tmp/check`
     lists your containers.
3. **Release candidate image.** `BULWARK_VERSION` in your `.env` is the
   signed RC tag, not `latest`. Verify the signature and SBOM before pulling
   (see `docs/release/`).
4. **ZFS snapshots.** The service needs a working snapshot backend because
   `--apply` refuses to start without one.
   - Pass `/dev/zfs` into the container as a **device** in the compose file:
     `devices: ["/dev/zfs:/dev/zfs"]` (not a volume mount); Step 12 of
     [DEPLOY.md](DEPLOY.md) says the same. Do **not** bind-mount the host's `zfs` and
     `zpool` binaries: they are linked against the host's glibc and the image
     is Alpine, so they will not run there. The image ships its own `zfs`
     userland. Its OpenZFS version must match the host's OpenZFS
     version: compare `docker exec bulwark zfs version` with `zfs version` on
     the host. If they do not match, stop and report it; do not
     work around it with host binaries.
   - Delegate to the uid bulwark runs as, on each dataset it snapshots:
     `zfs allow -u <uid-or-user> snapshot,rollback,destroy,mount <pool>/<dataset>`.
     These are the subcommands bulwark runs: `zfs snapshot`, `zfs rollback`,
     `zfs destroy` and `zfs list`.
   - Prove it before the soak, as that uid: take a snapshot of a scratch
     dataset, roll back to it, destroy it. On Linux a non-root user may be
     refused the unmount that a rollback needs; if so, run bulwark as root in
     its container and accept the wider blast radius, or fix the delegation.
     Find this out now, not during the drill.
   - Keep periodic snapshot tasks (TrueNAS or OpenZFS scheduled snapshots,
     sanoid and similar) off the datasets bulwark manages, or schedule them
     away from bulwark's apply window. A rollback is refused when any newer
     snapshot or bookmark exists on the dataset, so a periodic snapshot that
     fires between bulwark's snapshot and a rollback leaves the service down.
     See Step 12 of [DEPLOY.md](DEPLOY.md).
   - Bind-mount the host's `/mnt` into bulwark at the same path with
     `rslave` propagation (long form: `type: bind`, `source: /mnt`,
     `target: /mnt`, `bind: { propagation: rslave }`), so snapshot targets can
     be inferred from each container's bind mounts.
5. **Soak config** (next section) is in your deployment repo, not this one,
   and `bulwark run --config` starts with it (strict validation accepts it).
6. **Record trust labels** through the operator channel. A trust label that is
   not recorded is ignored and its container stays held. For bulwark itself:
   `docker exec bulwark bulwark labels trust --data-dir /data bulwark bulwark.enable=false`.
   Repeat for every `bulwark.snapshot.*`, `bulwark.hook.*` and
   `bulwark.enable` label you rely on, then `bulwark labels list --data-dir /data`
   to confirm. See [label-provenance.md](label-provenance.md).
7. **Vulnerability scan source.** A directory of `trivy image --format json`
   reports, mounted into bulwark, named by `security.cve_source.trivy.report_dir`.
   Nothing auto-applies without a report for the target digest.
8. **Alert channels.** Send a test through each channel from the running
   container and confirm you received it on your phone or in your inbox
   (`docker exec bulwark bulwark notify-test --config /config/bulwark.yaml`).
9. **Dead-man monitor.** bulwark pings a monitor URL after every cycle
   (healthchecks.io style) and the monitor alerts you when the pings stop.
   It is the only thing that tells you bulwark itself died, so do not start
   the clock without it. Create the check on a monitor you own:
   - period = `schedule.scan_interval` (6h in the example config), grace
     about 1h;
   - an alert route that does not depend on bulwark's own channels (not the
     ntfy topic or mailbox bulwark uses), or one outage silences both.

   bulwark pings the monitor itself (`notifications.deadman` in the config
   below, from U17): `url` after every healthy cycle and, when set,
   `fail_url` after an unhealthy one (including a rollback that failed or a
   scan that could not be recorded). The URLs carry the check id, so it is a
   secret: keep it in the environment (`BULWARK_DEADMAN_CHECK_ID` in the
   config below). After the first cycle, confirm in the monitor
   that a ping arrived, and that the check goes red when you stop the
   container for longer than period plus grace.

10. **Start the clock.** Re-enable the compose profile, note the UTC time, and
    write it down as `SOAK_START`. Run the ledger once (below) to get entry
    zero.

## Soak config

A starting point, for your deployment repo. Hostnames and addresses are
placeholders.

```yaml
docker:
  host: tcp://socket-proxy:2375

label_mode: opt-out

schedule:
  scan_interval: "6h"

snapshots:
  backend: zfs
  allow_apply_without_backend: false

health:
  timeout: 60s   # a HEALTHCHECK's first probe is always waited for, even if longer
  interval: 2s
  threshold: 2
  grace_period: 10s

security:
  enabled: true
  severity_threshold: high
  cve_source:
    type: trivy
    trivy:
      report_dir: "${BULWARK_TRIVY_REPORT_DIR}"

verify:
  signature:
    mode: block               # with no identities, every update waits for your pin
  vuln:
    mode: block
    block_threshold: high

notifications:
  ntfy:
    enabled: true
    server_url: "https://ntfy.example.com"
    topic: "bulwark-soak"
    token: "${BULWARK_NTFY_TOKEN}"
    min_level: safe
  smtp:
    enabled: true
    host: "smtp.example.com"
    port: 587
    username: "bulwark@example.com"
    password: "${BULWARK_SMTP_PASSWORD}"
    from: "bulwark@example.com"
    to: ["you@example.com"]
    tls: true
  # Dead-man ping (substitute your monitor's URL form). The check id makes
  # the URLs secrets: keep it in the environment, not in this file.
  deadman:
    url: "https://hc-ping.example.com/${BULWARK_DEADMAN_CHECK_ID}"
    fail_url: "https://hc-ping.example.com/${BULWARK_DEADMAN_CHECK_ID}/fail"
  # Instead of (or in addition to) smtp, a second or third channel can use
  # the shoutrrr URL form (notifications.shoutrrr), for example:
  # shoutrrr:
  #   enabled: true
  #   min_level: safe
  #   urls:
  #     - "${BULWARK_SHOUTRRR_URL}"

logging:
  level: info
  format: text
```

Two channels is the minimum, and they should reach you by different paths
(push plus email, not two chat rooms on the same service). `min_level: safe`
so that you also see every applied update.

Secrets come from `${VAR}` or `VAR_FILE`, never inline ([secrets.md](secrets.md)).
For a shoutrrr URL, keep the whole URL in the environment: it embeds the
token.

## Applying updates during the soak

bulwark applies an update only when a vulnerability scan covers its digest
and a human approved that digest (or it is SAFE with a verified trusted
signature, which this config does not enable). So each update is a short
routine:

1. `docker exec bulwark bulwark queue list --data-dir /data` shows what is
   waiting and the target digest of each.
2. Make sure a trivy report for that digest is in the report dir
   (`trivy image --format json -o <report_dir>/<name>.json <image>@<digest>`).
3. Approve it, bound to the digest you reviewed:
   `docker exec bulwark bulwark queue approve --data-dir /data --digest sha256:<reviewed digest> <container>`
   (flags go before the container name). The digest is the target digest
   from step 1; an approval for a different digest does not apply.
4. The next cycle applies it. The notification and the audit log say what
   happened.

Patch updates on a floating tag need the image to carry an
`org.opencontainers.image.version` label and a tag that pins a version
prefix (for example `postgres:16`). Images without one stay REVIEW, which is
expected.

## Rollback drill

You need at least one exercised rollback. A natural one counts; a deliberate
one is better because you choose the day and can watch it.

### The sacrificial service

A tiny service on its own dataset, with a healthcheck, that you do not care
about. Version 1.0.0 is healthy and writes a marker file. Version 1.0.1 first
**overwrites the marker**, then fails its healthcheck. After a good rollback
the marker must be the original again, which proves the snapshot restore and
not just the container swap.

The base is Alpine, not busybox, because the update has to pass the
vulnerability gate: trivy finds no package list in a busybox image, and
bulwark refuses a report without one.

```dockerfile
# Dockerfile.v1  (tag 1.0.0)
FROM alpine:3.25
RUN apk upgrade --no-cache
LABEL org.opencontainers.image.version=1.0.0
HEALTHCHECK --interval=2s --timeout=1s --retries=1 CMD true
CMD ["sh","-c","[ -f /data/marker ] || echo original > /data/marker; exec tail -f /dev/null"]
```

```dockerfile
# Dockerfile.v2  (tag 1.0.1)
FROM alpine:3.25
RUN apk upgrade --no-cache
LABEL org.opencontainers.image.version=1.0.1
HEALTHCHECK --interval=2s --timeout=1s --retries=1 CMD false
CMD ["sh","-c","echo overwritten-by-bad-update > /data/marker; exec tail -f /dev/null"]
```

### Staging it in a registry

bulwark talks to registries over HTTPS only, and the engine (not bulwark)
pulls the new image, so the registry has to work for both, under the same
name from the engine on the host and from bulwark's container.

- **Default: a private repo on a real registry you already use**, for example
  `ghcr.io/<owner>/bulwark-drill`. The engine needs a `docker login` for it on
  the host and bulwark needs pull credentials (see Step 13 of
  [DEPLOY.md](DEPLOY.md)). No trust-store changes anywhere. The commands
  below use `registry.example.com/drill/app`; substitute your repo.
- **Alternative: a local `registry:2` with TLS.** A self-signed certificate
  has to be trusted twice: by bulwark (give its container the CA through
  `SSL_CERT_FILE`) **and by the engine**, which is a change on the host:
  place the CA at `/etc/docker/certs.d/<host:port>/ca.crt`. The registry's
  `host:port` must resolve to the same registry from the host and from inside
  bulwark's container (a `localhost` name does not).

Then:

1. Build and push v1 as both `1.0.0` and the floating tag `1`:
   `docker build -f Dockerfile.v1 -t registry.example.com/drill/app:1.0.0 .`,
   `docker tag registry.example.com/drill/app:1.0.0 registry.example.com/drill/app:1`,
   push both.
2. Create the dataset (`zfs create tank/drill`), then run the service on
   `registry.example.com/drill/app:1` named `drill-app`, with `/data` bind
   mounted from the dataset, `--restart unless-stopped` (the service must never
   stop on its own: a stopped `drill-app` would read as a missed update or a
   false bad rollback) and the labels `bulwark.enable=true` and
   `bulwark.snapshot.dataset=tank/drill`. Record both with
   `docker exec bulwark bulwark labels trust --data-dir /data drill-app bulwark.enable=true bulwark.snapshot.dataset=tank/drill`.
3. Wait until healthy. Check the starting state:
   `cat /mnt/tank/drill/marker` prints `original`.
4. Build v2, push it as `1.0.1`, then move the floating tag: `docker tag
   registry.example.com/drill/app:1.0.1 registry.example.com/drill/app:1` and
   push `:1`. If you built on the soak host itself, now point the local tag
   back at the running version: `docker tag registry.example.com/drill/app:1.0.0
   registry.example.com/drill/app:1` (do not push it). Otherwise the engine
   reports `drill-app` by bare image ID instead of by its tag, and bulwark
   cannot look up its update.
5. Run a scan so the update shows up, put a clean trivy report for the new
   digest in the report dir (`trivy image --format json` as in the routine
   above; if it lists findings at or above your blocking severity, rebuild v2
   on a newer Alpine), and approve it as in that routine.

### Running and checking it

Let the next cycle run, or trigger a scan through the running daemon (see
Step 16 of [DEPLOY.md](DEPLOY.md)):
`curl -X POST -H @/path/to/bulwark-auth-header http://127.0.0.1:8080/api/v1/scans`
(202 Accepted). Keep the token out of the command line, where `ps` shows it:
put the single line `Authorization: Bearer <token>` in a file with mode 0600
and pass it with `-H @file` (curl 7.55 or newer), or put `header = "Authorization: Bearer <token>"`
in a 0600 config file and pass it with `-K`. The scheme and port match your
compose file: plain `http` on `${BULWARK_BIND_ADDR}:8080` (loopback) as in `docker-compose.example.yaml`,
`https` only if a TLS proxy fronts it. This needs the API enabled with a
bearer token as in DEPLOY.md; otherwise wait for the next cycle. Do not run a
second `bulwark scan --apply` in the container while the daemon runs: there is no cross-process apply lock yet, so two
applies could act on the same container.
A good rollback means all of these:

1. `docker ps -a` shows `drill-app` running, and no `drill-app-bulwark-old`
   or other leftover.
2. It runs the old image:
   `docker inspect -f '{{index .Config.Labels "org.opencontainers.image.version"}}' drill-app` prints `1.0.0`.
3. The data is restored: `cat /mnt/tank/drill/marker` prints `original`, not
   `overwritten-by-bad-update`. Record this result (the command, its output
   and the time) in `soak-notes.md`: the ledger cannot see it, and ledger
   files take no notes.
4. The audit log has `apply.rolled_back` for `drill-app` and no `apply.failed`
   containing `rollback failed`.
5. You received the rolled-back alert on **both** channels.
6. `scripts/soak-ledger.sh` (below) prints `VERDICT: rollback exercised, good`
   and the drill's line says `[verified]`. If the daemon logged the snapshot
   restore, the line also says `[data restore: logged]`.

Any step failing means the rollback was bad. That fails the soak: fix it, and
the clock restarts.

Run these checks on **natural** rollbacks too, not only the drill. The ledger
only knows what the audit log claims; steps 1 to 3 are what show the service
is really back on the old image with its data intact.

Run the ledger (step 6) before you clean up: it checks the live container
against the audit entry.

Clean up afterwards: remove `drill-app`, its dataset and its trust records
(`bulwark labels revoke --data-dir /data drill-app`).

## The ledger

`scripts/soak-ledger.sh` needs bash, jq and coreutils on the host (check
`jq --version`); the docker CLI is needed for the engine checks, uptime,
restarts, alert counts and the disk summary (without it, pass `--no-docker`
and the entry says the engine checks were skipped).

```sh
scripts/soak-ledger.sh --data-dir /mnt/<pool>/apps/bulwark/data \
  --container bulwark --since 2026-01-01T00:00:00Z \
  --ledger /mnt/<pool>/apps/bulwark/soak-ledger.md --since-last-entry
```

Flags: `--data-dir` (required), `--container`, `--since` (strictly RFC 3339,
for example `2026-01-01T00:00:00Z`; anything else is a usage error),
`--since-last-entry` (needs `--ledger FILE`: the window starts at the
`generated` time of the last entry in that file, so daily windows are
contiguous with no gap; an event exactly at a boundary may appear in two
entries, so do not double-count cycles when adding entries up. If the last
entry is `INCOMPLETE` (or has no `VERDICT:` line) the window starts again where
that entry's window started, back through consecutive such entries to the
first one after a complete entry, so a rerun re-covers it. A `FAIL` entry is
complete. For `md` the script reads the `## Soak ledger entry <time>`
headings, `- Window since:` and `VERDICT:` lines, for `json` the `generated`,
`window_since` and `verdict` fields; a last entry dated in the future is exit 1;
a file with no entry yet needs `--since`, which is then used, otherwise exit 1), `--verify-horizon DURATION` (see below; ignored with `--since-last-entry`), `--ack-removed NAME` (repeatable, see "Daily mode is strict"), `--ledger FILE`
(append there instead of printing), `--format md|json`, `--no-docker` (do not
use docker at all; the entry says "engine checks skipped (--no-docker)").

Each run appends one entry: uptime and restart count, cycles, updates applied,
rollbacks with time, container and detail (good and bad listed separately),
other failures (this includes `stop_failed_restored`), canary rollbacks
(informational, listed separately), alerts delivered and failed per channel,
and disk use. Each entry states what "good" attests: **container rollback
only**. Data restore is stated per rollback line: `[data restore: logged]`
only when the container's logs hold the updater's "filesystem snapshot
restored" record near that time (needs `--container`), otherwise
`[data restore: not evidenced]`. The
last line of an entry, and the only thing printed to the terminal with
`--ledger`, is exactly one of:

- `VERDICT: FAIL - bad rollback` (exit code 2)
- `VERDICT: INCOMPLETE - <reasons>` (exit code 3)
- `VERDICT: rollback exercised, good`
- `VERDICT: no rollback exercised yet`

They are listed strongest first. The ledger fails closed: it never reports
"good" from evidence it could not read. `INCOMPLETE` means one of: audit lines
that are not one JSON object per line (a torn write, pretty-printed JSON); an
event whose time cannot be parsed (counted as inside the window); an
`audit.cleared` tombstone in the window (the audit log was truncated on
purpose, so earlier evidence is gone); a missing `audit.jsonl`; rotated
`audit.jsonl.*` files next to it (they are not read, so evidence may be in
them); with `--container`, a mismatch between bulwark's own log records
("apply: rolled back", "apply: failed") and the audit log counts in the
window, or logs that cannot be read; **docker unreachable without
`--no-docker`** (the engine checks, the leftover check and the logs of
`--container` were not done; the gap names what was skipped, and only
`--no-docker` silences it); a docker inspect error other than "No such
container"; in daily mode, any good rollback the engine could not confirm
(see "Daily mode is strict"); or, with docker reachable, a leftover `*-bulwark-old` container
anywhere on the engine (an update or rollback did not finish; the names are
listed). A cron run that overlaps an in-flight update can see a transient
`-bulwark-old` and report INCOMPLETE: rerun after the cycle finishes. Look at the "Evidence gaps" lines in the entry, fix the
cause, and run it again (if it stays INCOMPLETE, see "When a rerun cannot
clear INCOMPLETE" below). The next `--since-last-entry` run covers the
incomplete entry's window again, so nothing in it is skipped; the incomplete
entry stays in the ledger as the record of the gap. A bad rollback still outranks `INCOMPLETE`. An
unexpected script error exits 1, never 2 or 3.

"Good" starts as bulwark's own claim. With docker reachable the ledger checks
each good rollback against the engine: the container must be running, not
restarting (crash-looping), not `unhealthy`, and its image must not be the
audited target digest, and each rollback line says `[verified]`. If that
check fails the rollback counts as bad. It must also not have been started
after the rollback was audited (the updater starts the old container, then
writes the audit event, so the container's `StartedAt` is at or before the
audit time; the ledger allows 120 seconds of slack). A later start means the
container restarted since the rollback and says nothing about the rollback
itself: with a restart count above 0 (it restarted by itself, a crash loop that
happens to be up right now) the rollback is **bad**; with a restart count of 0
(someone restarted it by hand, or the host rebooted and it came back) it is
**unverified, "restarted since the rollback; check manually"**. A health check
still `starting` also leaves it unverified. If the same container was updated
again later (a later `apply.success` or `apply.rolled_back`, or an
`apply.failed` that touched the container: its detail has `rollback failed`, or
a `stop old:` or `rename old:` cause; a pull or verify failure does not
count), for example the same digest re-applied after you re-approved it, the
rollback is marked `superseded by later update at <time>` and counts as good
but unverified, since the engine now shows the later state.

**Daily mode is strict.** With `--since-last-entry`, a rollback counts as good
only when verified against the engine. Anything that cannot be verified is an
INCOMPLETE gap, so the window is re-covered by the next run: health `starting`,
container not found ("container NAME gone"), image missing from the engine,
inspect error, docker unreachable or `--no-docker`, an audit event with no
container or digest, or restarted since the rollback with no automatic
restarts. The one exception is a superseded rollback (a later apply on the
same container), which the later state replaces. If you removed the service on
purpose, name it with `--ack-removed NAME` (repeatable; add it to the cron line
for that run): the rollback is then printed as `unverified (removed by
operator, --ack-removed)` in the entry's notes and the line, and is not a gap.
It excuses nothing but a container that is gone. A restart you did by hand is
not excused by a flag; see "When a rerun cannot clear INCOMPLETE" below
(the clock restarts).

**Verification horizon (cumulative runs only):** without `--since-last-entry`, a
rollback older than `--verify-horizon` (default `36h`; `90m`, `2d`; `0` = no
limit), measured from now, is marked `unverified (older than verification
horizon)` and is not checked against the engine, so a weekly cumulative run
does not re-judge old rollbacks on today's state; the daily entry written soon
after each rollback is their evidence. With `--since-last-entry` no horizon
applies: every rollback after the last complete entry has never been checked
by a complete entry, however old, so it is checked now (an INCOMPLETE day
followed by a rollback that is then 60 hours old is still checked, and fails if
the container is down). In cumulative runs the unverified causes above are
informational, not gaps. A rollback recorded by startup recovery (see below)
has no target digest, so it is verified on running, health and restart state
alone.

Startup recovery: after a crash mid-update bulwark's startup recovery audits
like an apply but logs one `updater: startup recovery` record with an `action`
attribute instead of `apply: rolled back` / `apply: failed`. The log cross-check
counts those records by action (`rolled_back` as a rolled-back apply, `failed`
and `needs_human` as a failed one), so a clean recovery does not leave a
permanent INCOMPLETE. A recovery audited as failed with "Undoing the update
failed" or "it needs a human" in its detail may have left the service down and
is a **bad rollback**, like `rollback failed`.

With
`--container`, a `ROLLBACK FAILED` record in bulwark's logs that has no
matching bad audit event also fails the ledger. With
`--no-docker` the rollback stays good, is marked `[unverified (...)]`, and
the verdict line says so (in daily mode it is also INCOMPLETE); verify by hand with the drill steps above. Docker
being unreachable without `--no-docker` is INCOMPLETE, not a quiet skip. The
check looks at the container as it is now, so run the ledger daily and soon
after a rollback, not weeks later.

Data restore: the updater's `filesystem snapshot restored` record names no
container, and `apply: rolled back` names it. The ledger pairs each restore
record with the **next** `apply: rolled back` record in log order, takes the
container from that record, uses each restore once, and labels a rollback
`[data restore: logged]` only if it is paired (same container, within five
minutes of the audit time). Everything else is `not evidenced`.

Log cross-check window: the container's logs are read whole, with
timestamps. If they begin after `--since` (the bulwark container was
recreated, or the log driver rotated older lines away), the entry says "logs
begin at X, after --since; cross-check covers X onward" as a note (not a gap)
and compares the audit events only from X on. Earlier rollbacks are then
covered by the audit log alone, so keep the daily entries.

Notes on the numbers:

- **Cycles** come from the scan history files, and bulwark keeps only the
  newest 100, so a window longer than about 25 days at a 6 hour interval
  undercounts. Run the ledger daily with `--since-last-entry` and add the daily
  numbers up. Every scan writes a history file, so a one-shot manual
  `bulwark scan` against the soak data dir counts as a cycle in the ledger.
- **Alerts** come from the container's logs (the `notifier dispatched` and
  `notifier failed` records, read by each record's own `channel`), so they
  cover only what the container's log driver still holds. With the example
  compose file's 3 x 10 MB rotation, run it daily. The counts are dispatch
  batches per channel, not individual alerts: one batch can carry several
  events.
- A dry run is never counted as an applied update.
- The ledger reads `audit.jsonl` only. If the audit log rotates (it should
  not during a soak), the ledger says so as INCOMPLETE.

### When a rerun cannot clear INCOMPLETE

Most INCOMPLETE causes clear by themselves: fix the cause (docker reachable,
the cycle finished, the container healthy) and the next cron run re-covers the
window. A rerun can **not** clear these, so the cron line repeats the same
INCOMPLETE every day:

- a torn or unparseable audit line anywhere in `audit.jsonl`;
- an audit event with an unparseable time;
- an `audit.cleared` event in the window;
- `audit.jsonl` missing mid-period (same class as `audit.cleared`: earlier
  evidence is gone, even though bulwark recreates the file);
- rotated `audit.jsonl.*` files next to the audit log;
- a rolled-back container restarted or recreated after the rollback, by hand
  or by a host or engine reboot;
- an audit event with no container or digest;
- an image missing from the engine;
- an audit/log count mismatch (with `--container`): it persists until the
  logs rotate or the container is recreated;
- a real `*-bulwark-old` leftover that stays (removing it by hand is a manual
  intervention, so the clock restarts);
- a container gone without `--ack-removed` (for a service you removed on
  purpose, `--ack-removed NAME` on the cron line is the fix, and no restart is
  needed).

Any INCOMPLETE still reported after you fixed what its "Evidence gaps" lines
name and reran once is in this class: restart the clock.

A last entry dated in the future is not INCOMPLETE but exit 1. If the ledger
path was wrong, fix the path (no restart). If the host clock was wrong, fix the
clock first, then restart the clock.

### Restarting the clock

Every clock restart uses this one procedure: an INCOMPLETE a rerun cannot
clear, a bad rollback or other FAIL after its fix, a change to deciding code,
a manual intervention. (A FAIL entry is complete, so the daily windows move on
by themselves, but the ledger's whole-file checks, such as torn lines,
unparseable times and rotated files, would carry old evidence into the new
period, so the audit log is moved aside after a FAIL as well.)

Do it with the daemon between scan cycles and with no apply running, and do no
CLI or API actions meanwhile. The audit file is recreated empty, so an event
written between the move and the recreate would otherwise land in the archived
file. Work in the data dir:

1. Choose a file label `STAMP`, such as `date -u +%Y%m%dT%H%M%SZ`. It only
   names the archives; it is not the clock start.
2. Read the audit log's mode and owner: `stat -c '%a %u %g' audit.jsonl`
   (if it is missing, use mode `600` and the owner of the data dir).
3. Move the audit log, and every rotated `audit.jsonl.*` file, aside to names
   that the script's `audit.jsonl?*` glob does not match:
   `mv audit.jsonl audit.<STAMP>.jsonl`, and for each `audit.jsonl.N`,
   `mv audit.jsonl.N audit.<STAMP>.rotated.N`. Then at once recreate the log
   with the same owner and mode:
   `install -m <mode> -o <uid> -g <gid> /dev/null audit.jsonl`. The cron user
   must still be able to read it. (Or move the archives out of the data dir.)
4. Archive the ledger, `.md` or `.json` as you have it:
   `mv soak-ledger.md soak-ledger.<STAMP>.md` (or `.json`).
5. Only now take `T` = now, in RFC 3339 UTC (`date -u +%Y-%m-%dT%H:%M:%SZ`):
   right after the moves and recreate, still between scan cycles.
6. Set `SOAK_START` to `T`, and change `--since` in the cron line to `T`.
7. The next daily run starts the new ledger.

Do not edit `audit.jsonl` in place. The image runs as user `bulwark`; an edit as
root can change the file's owner and silently stop all auditing. Do not
hand-edit or hand-close INCOMPLETE entries either, and do not add notes to
ledger files (json ledgers reject them). To record why you restarted, keep a
separate `soak-notes.md`.

To avoid this: do not restart or recreate a rolled-back container by hand until
a complete daily entry has verified it, and run the ledger before you remove a
drill service (or pass `--ack-removed`).

### Daily run

Plain cron on the host. `--since-last-entry` starts each window where the
previous entry in the ledger was generated, so windows are contiguous (a
`--since '24 hours ago'` window leaves gaps whenever a run is late or
skipped). Pass `--since` with `SOAK_START` as well: it is used only while the
ledger has no entry yet, so the same line also writes entry zero. After an
`INCOMPLETE` entry, fix the cause and let the same cron line run again (or run
it by hand): it re-covers the incomplete window automatically.

```cron
30 3 * * * /mnt/<pool>/apps/bulwark/scripts/soak-ledger.sh --data-dir /mnt/<pool>/apps/bulwark/data --container bulwark --ledger /mnt/<pool>/apps/bulwark/soak-ledger.md --since-last-entry --since 2026-01-01T00:00:00Z
```

Pick the minute and hour away from your scan cycle times. With a 6h
`scan_interval` the cycles run 6 hours apart from when bulwark started (look at
`started_at` in a `history/scan-*.json` file to see yours); a ledger run
that lands on a cycle can see an update or rollback in flight (a transient
`-bulwark-old` container, a health check still `starting`) and report
INCOMPLETE for nothing. Run it about half way between two cycles: cycles at
`:00` of 00, 06, 12 and 18 UTC leave `03:30` clear, as in the line above
(adjust to your own cycle times; the cron time is the host's time zone).

Keep the scripts (and the ledger) under `/mnt/<pool>/...` on TrueNAS: that
survives system upgrades, which replace the root filesystem. On TrueNAS use a
Cron Job under System Settings with the same command and run it as a user
that can read the data dir and talk to docker. The script writes the ledger
file itself with `--ledger`, so the entry is kept whatever the job does with
output. Leave "Hide Standard Output" off as well, otherwise you will not see
the verdict line in the job's mail or log. Do not add `--no-docker` to the
cron line: without docker the run is INCOMPLETE on purpose.

Once a week, and at the end of the soak, run it with `--since` set to
`SOAK_START` and **without** `--since-last-entry`, either printing to the
screen or into a separate file (`soak-cumulative.md`, not the daily ledger:
a cumulative entry in the daily file would move the next daily window). The
default `--verify-horizon 36h` keeps that run from re-judging old rollbacks
against today's engine state (the horizon is a cumulative-run setting only; the
daily run has none).

## What restarts the clock

Only a change to code that decides or performs an update: classify, verify,
snapshot, apply, rollback, notify. Documentation, CI, the MCP surface and the
dashboard do not. An urgent security fix in one of those paths ships
mid-soak and extends the clock by 7 days instead of restarting it.

Restart the clock (and note the new `SOAK_START`) when:

- a rollback is bad (a service left down, on the wrong image, or with its
  data not restored to the pre-update snapshot), once it is fixed;
- you change a deciding or performing path in the release candidate;
- bulwark itself needed a manual intervention to keep running;
- an INCOMPLETE that a rerun cannot clear (see "When a rerun cannot clear
  INCOMPLETE"), at the time `T` of the restart procedure.

Any FAIL restarts it too, including the automatic restart after a rollback
(see "Pass and fail"). Every restart uses "Restarting the clock".

## Pass and fail

The soak **passes** when all of these hold:

1. 28 consecutive days from the current `SOAK_START` with no manual
   intervention in bulwark itself (the dead-man monitor shows no gap and
   restarts are explained).
2. Real updates were applied within the current `SOAK_START` period
   (`apply.success` entries for your actual services, not only the drill).
3. At least one rollback was exercised within the current `SOAK_START` period
   and came out good: a `[verified]`
   daily ledger entry for the drill (or a natural one), **plus** a result
   of the drill's marker check recorded in `soak-notes.md` (step 3 above: `original`, not
   `overwritten-by-bad-update`). The ledger attests container rollback only;
   the marker check is the evidence for data restore.
4. Every INCOMPLETE daily entry in the current clock period (entries
   generated after `SOAK_START`) is followed by a
   later entry that covers it and is not INCOMPLETE (the script does this
   automatically on a rerun); no entry in the current period is FAIL; and a
   final **cumulative entry** in `soak-cumulative.md` (run it with `--ledger
   soak-cumulative.md`, default horizon, so old rollbacks are not re-judged on
   current state; their daily `[verified]` entries are the evidence) runs
   `--since <current SOAK_START>` and its verdict is `rollback exercised,
   good` (not merely not INCOMPLETE or FAIL). After a
   restart the audit log holds only the new period, and the run reads only
   container logs from `--since`, so logs before `T` are excluded. If bulwark
   logged an apply record in the same second as `T`, the counts could differ,
   which is why the restart is done between scan cycles. The daily entries
   must be contiguous (`--since-last-entry`).
5. Within the current `SOAK_START` period, alerts reached you on both channels
   for the applied updates and for the rollback, with no `failed` counts you cannot explain.

It **fails** on any bad rollback, and the clock restarts after the fix. This
is strict on purpose: any FAIL restarts the clock. That includes a single
automatic restart after a rollback (for example a transient `unhealthy` at
night): a crash after a rollback can mean the data was not restored, so the
ledger cannot tell it from a bad rollback. Investigate it, fix what you find,
and restart the clock; do not argue it away. Use "Restarting the clock".

## What to send back

The current ledger (`soak-ledger.md`) plus every archived ledger
(`soak-ledger.<STAMP>.md` or `.json`) with its `STAMP` and the `T` of each
restart, `soak-cumulative.md`, and `soak-notes.md` (required: it holds the
drill's marker-check result and the reasons for restarts). Add the audit log
(`audit.jsonl`, and any `audit.<STAMP>.jsonl` and `audit.<STAMP>.rotated.N`) if
anything in it needs explaining. None of
these is guaranteed free of secrets. The audit `detail` field is raw error text from
the engine, registries and notifiers, which can quote URLs and headers. The
ledger scrubs what it prints (URL userinfo and query strings, bearer tokens,
`Authorization` headers, and token, password, secret and key values in
`=`, `:` and JSON `"password":"..."` forms; control characters become
spaces), but that is a best-effort filter, and `audit.jsonl` is not scrubbed at all. Skim them before
sharing.

## Known limits

- **Data restore is not audited.** The audit log records that a rollback
  happened, not whether the filesystem snapshot was restored or which one.
  The ledger can only quote the updater's own log line ("filesystem snapshot
  restored"), and only with `--container`. Until the updater audits the
  snapshot id and the restore result, the drill's marker check (pass
  criterion 3) is the evidence for data restore. This is a follow-up for the
  updater.
- The engine check looks at the container as it is when the ledger runs, not
  at the moment of the rollback.
- A `needs_human` startup recovery is counted as a bad rollback even if the
  service is up now (conservative).
- A paused container passes the engine check as running.
- The engine check covers the updated container only. It does not check the
  network dependents (`network_mode: container:X` containers) that bulwark
  recreates with it (U09); their health is not in the ledger.
