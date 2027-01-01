# Bulwark v1 plan: definition of done and work breakdown

Status: **proposal, awaiting maintainer approval.** Section 6 decisions accepted
by the maintainer on 2026-12-12. Written 2026-12-12 against
`main` at `ea92a3d`. Nothing here is merged policy until the maintainer approves
the pull request that adds it.

## 1. What v1 means

v1 is the first release the maintainer will run unattended on their own Docker
hosts and recommend to others. It is a **successor to Watchtower's purpose**
(Watchtower was archived on 2025-12-17) plus the supply-chain trust gate that
neither Watchtower nor DIUN has.

Scope boundaries (decided):

- **Admission gate for Docker and Compose hosts.** No Kubernetes admission
  webhook, no Swarm, Nomad or containerd providers.
- **Agents and MCP may read, explain and dry-run.** Approve, pin and
  break-glass stay on a channel only the maintainer controls; no agent-facing
  surface can reach them.
- **Trust for publishers that do not sign:** every update is scanned; a digest
  is pinned only after the maintainer reviews it; an unpinned update stays
  REVIEW and never auto-applies.

Portability (decided):

| Tier | Platforms | Promise |
|---|---|---|
| 1 | Linux amd64, Docker Engine 25+ (API 1.44+), Compose v2, rootful | Tested in CI (Ubuntu) and in production (TrueNAS SCALE) |
| 2 | Rootless Docker, arm64, Docker Desktop / OrbStack / Colima on macOS | Best effort; bug reports accepted |
| 3 | Podman, Windows | Untested; bulwark refuses a runtime it does not recognise |

Bulwark negotiates the Docker API version and finds the Docker connection the
way the `docker` CLI does (`DOCKER_HOST`, then the current context, then the
default socket).

## 2. Definition of done

v1 ships when **all** of the following hold. Each line names the unit that
produces its evidence.

**A. Hardened**

1. `make gate-full`, `make smoke`, gitleaks, the PII check, `make sec` and
   `make vuln` all run on every pull request and are green on `main`
   (U01, U02).
2. Every configuration key and label bulwark documents has a consumer, and
   setting one that has none is a startup error, not a silent no-op (U03).
3. The safety defects are fixed with regression tests: container overrides
   and their hooks are honoured (U05); failed and rolled-back updates notify at
   every risk level (U06); Docker calls have per-operation timeouts (U07);
   `network_mode: service:X` dependents are restarted or the update is held
   for review (U09).
4. Every finding of the correctness sweep (U04: C1 to C6, H1 to H9, M1 to M5)
   is fixed with a regression test (U10a to U10k, U06). In particular, an
   update never auto-applies without a passing trust check, and a rollback
   that did not restore cleanly is reported as a failed rollback.
5. A final adversarial review of everything merged since `ea92a3d` finds no
   open blocker (U22).

**B. Feature parity** with the combined feature set of Watchtower and DIUN,
minus the items listed as out of scope in the README and the two items moved
after v1 in section 6 (U11 to U13, U16, U17). The read-only MCP surface (U18)
is v1.1.

**C. Proven in production**

0. **Soak-host prerequisites** (host-side changes; each needs the maintainer's
   approval and runs from the maintainer's own machine, not from a cloud
   session):
   - The production host runs Docker Engine 29.x, so U10a must be merged
     and in the release candidate before bulwark applies anything there.
   - The host's Docker socket lockdown is in place: bulwark reaches the engine
     only through a socket proxy that resolves from its network, its
     `docker.host` points at that proxy, the proxy allows the `VERSION`
     endpoint (U08 negotiates the API version like the Docker CLI), and the
     raw `docker.sock` mount is removed.
   - A soak-host config is committed to the maintainer's deployment (not this
     repo) with snapshots on and a working backend, at least two notification
     channels that reach the maintainer, verify on with the signature axis in
     `block`, and the dead-man alert from U20. U03's strict validation must
     accept it.
   - Snapshots on ZFS need the bulwark container to have `/dev/zfs` passed
     in and `zfs allow` delegation on its datasets for the user it runs as,
     because U10f makes `--apply` refuse to start without a working snapshot
     backend.
   - When bulwark runs in a container, snapshot auto-pick works only if the
     host's `/mnt` is bind-mounted into bulwark at the same path with `rslave`
     propagation (U10h). U19 documents this in the deployment guide.
   - The soak config records every trust label it relies on through the
     operator channel (U10l), including `bulwark.enable=false` on bulwark's
     own container; an unrecorded trust label is ignored and the container
     stays held.
   - `--apply` refuses to start without a blocking vulnerability scan (U10e):
     the soak config sets `verify.vuln.block_threshold` and
     `security.cve_source`.
   - Expect more REVIEW items: after U10g, official images without an OCI
     version label (for example `postgres`) on floating tags stay REVIEW.
     Reading version evidence such as `PG_VERSION` is a post-v1 idea.
   - Bulwark's compose profile is re-enabled only after the items above hold;
     the soak clock starts at that point.
1. A release candidate built by the release workflow, signed, with SBOM and
   provenance (U21), runs on the maintainer's TrueNAS host for **28
   consecutive days** with no manual intervention in bulwark itself.
2. During those 28 days bulwark applies real updates, and at least one
   rollback is **exercised** (a deliberate drill on a sacrificial service is
   acceptable, and a natural one counts too).
3. **Any bad rollback fails the soak** and restarts the clock after the fix.
   A bad rollback is one that leaves a service down, on the wrong image, or
   with its data not restored to the pre-update snapshot.
4. **What restarts the clock:** only a change to code that decides or
   performs an update (classify, verify, snapshot, apply, rollback, notify).
   Docs, CI, the MCP surface and the dashboard do not. An urgent security fix
   in one of those paths ships mid-soak and extends the clock by 7 days
   instead of restarting it.
5. Evidence is captured by the soak ledger (U20): uptime, cycles, updates
   applied, rollbacks with their outcome, alerts delivered, and disk usage.

**D. Documented**

1. README matches the code: comparison table corrected, CLI table complete,
   badges and module path right, no broken links, roadmap current,
   out-of-scope list explicit, portability tiers stated (U19).
2. A "Coming from Watchtower or DIUN" guide maps every flag and label to its
   bulwark equivalent or says it is out of scope (U19).
3. Only user-facing docs are published: install, configuration, upgrade,
   threat model, platform support, admit gate and pinning. The plan, research,
   perf and design notes are not (U19).

## 3. How the work runs

- **One unit = one thread = one pull request.** Each PR follows
  `.openhands/microagents/repo.md`: Conventional Commits, `make gate-full`
  green, tests with every change, PII-clean, never pushed to `main`, and it
  **waits for the maintainer's approval; agents never merge.**
- **Reviews.** Every PR gets an independent review by a fresh session on a
  model at least as strong as the one that built it, and never by the session
  that wrote it. Security-sensitive units get an Opus adversarial review.
- **Model tiers.** Haiku for mechanical sweeps; Sonnet for building; Opus for
  security, architecture and review.
- **File ownership.** Each unit lists the files it owns. Two units that own the
  same file never run at the same time; the dependency column enforces that.
  Three files are shared hotspots and follow one rule: a unit may add **one
  registration line** to `internal/config/config.go` (the `Config` struct),
  `cmd/bulwark/run.go` (wiring) or `configs/bulwark.example.yaml`, and keeps
  everything else in new files. The later PR rebases. README edits are held for
  U19, except U03, which corrects the example config.
- **Unimplemented keys.** After U03 lands, any key a later unit will implement
  (for example `notifications.shoutrrr`) is a startup error until that unit
  lands and removes it from the "not implemented" list. Nothing advertised is
  ever silently ignored.

## 4. Units in launch order

Waves can start once every dependency in the wave before has merged. Units in
the same wave run in parallel.

### Wave 0: gates and foundations

| ID | Unit | Owns (files) | Depends on | Build / review tier | Acceptance test |
|---|---|---|---|---|---|
| U01 | **CI toolchain alignment** (run together with the repo-settings hardening work). One Go version everywhere (go.mod says 1.25 with toolchain 1.26.5; `ci.yml` jobs still use 1.22; repo.md and the badge say 1.22). Bump the gosec pin to a release that builds on go1.26.5. Run `sec` and `vuln` on pull requests, not only after merge. | `Makefile`, `.github/workflows/ci.yml`, `.github/workflows/expanded.yml`, `.openhands/microagents/repo.md` | none; check required-check names with the repo-settings work | Sonnet / Opus | A PR run shows `sec` and `vuln` jobs; `make tools sec vuln` succeed on go1.26.5; every workflow uses the go.mod version (grep shows no `1.22`). |
| U02 | **Triage and fix gosec and govulncheck findings** so U01's jobs can block. Each finding fixed or suppressed with a written justification. | files named by the findings (capture, store, registry) | U01 | Opus / Opus (fresh session) | `make sec` and `make vuln` exit 0; every suppression has a comment with its reason; the jobs are required. |
| U03 | **Strict configuration.** One validation pass that rejects any set key or label with no consumer, and a "not implemented yet" list for keys later units will wire. Resolve the precedence bugs (`health.timeout` default overriding `--health-timeout`; `schedule.check` default overriding `scan_interval`). Wire the cheap knobs now: `logging.level` / `logging.format`, `health.interval` / `threshold` / `grace_period`, `snapshots.retention`, labels `bulwark.schedule`, `bulwark.health.timeout`, `bulwark.policy.*`, or remove any that are not worth keeping. | `internal/config/*` (new `strict.go`), `internal/docker/labels.go`, `configs/bulwark.example.yaml`, logger setup in `cmd/bulwark/run.go` | none | Sonnet / Opus | Table-driven test: every key in the example config is either consumed (test proves the effect) or on the not-implemented list (test proves startup fails). An unknown key fails startup. |
| U04 | **Wider correctness sweep (read-only).** Adversarial audit of update, rollback, snapshot, notify, scheduler, approval queue and config paths for fail-open and silent-failure defects the earlier review missed. Output: one finding per issue with file:line and a reproducer, each becoming a new unit or folded into an existing one. | none (no code) | none | Opus / maintainer triage | A findings list where every item is proved (test or code path) or labelled inferred; none says "probably fine". |

### Wave 1: safety defects (block the soak)

The U04 sweep (2026-12-12) confirmed U05 to U09 and found 6 critical, 9 high
and 5 medium defects. Its finding ids (C1 to C6, H1 to H9, M1 to M5) are cited
below. Every critical and high finding is a v1 blocker, and so is every medium,
each folded into a unit.

`cmd/bulwark/apply.go`, `cmd/bulwark/scan.go`, `internal/scanner/scanner.go`
and `internal/updater/updater.go` are touched by several units, so ownership
there is by **named function**: two units may run in parallel only when the
functions they own are disjoint, and the later PR rebases.

| ID | Unit | Owns | Depends on | Tier | Acceptance test |
|---|---|---|---|---|---|
| U10a | **Docker 29 create fix (C1).** Send `Content-Type: application/json` on every request with a body. Today every update fails on Engine 29.x with a 400 and rolls back, every cycle. | `internal/docker/client.go` (`do`) | none | Sonnet / Opus | Test asserts the header on create and on every other body-carrying call; a fake daemon that rejects a missing header (as Engine 29 does) passes. U20 adds the real-engine run. |
| U10b | **Recreate fidelity (C2, C3).** Rebuild the create config by diffing the container's config against the **old image's** config and keeping only user-set fields, the way Compose does, so the new image's Env, Cmd, Entrypoint, labels, healthcheck, workdir and user take effect. Carry anonymous `volume` mounts across the recreate. | `internal/docker/write.go` (`NewCreateConfigFromInspect` and helpers) | U10a | Opus / Opus | Real-engine test from the sweep's reproducer: v1 to v2 where ENV, CMD, a label and a VOLUME change; after update the container logs v2, carries v2's label, and the file written to the anonymous volume under v1 is still there. |
| U10c | **Label trust boundary (C4, M3).** Honour `bulwark.verify.break-glass`, `bulwark.hook.*`, `bulwark.enable` and `bulwark.snapshot.*` only from operator-controlled sources (configstore, or a container label that is absent from the image's own labels). Break-glass requires an expiry. Default `hooks_root` to a fixed directory and refuse hook paths outside it. | `internal/verify/gate.go` (break-glass source), `internal/docker/labels.go` (source tagging), `internal/hooks/`, `cmd/bulwark/apply.go` (break-glass and hook label reads) | U03 | Opus / Opus (fresh) | Test: an image with a baked break-glass label stays blocked in block mode; the same label set by the operator with a future expiry passes, with an expired one blocks; a hook path outside `hooks_root` is refused. |
| U10d | **Rollback outcome model (C5, C6, H6, M4).** Rollback returns a distinct outcome: `rolled_back`, `rollback_failed` or `stop_failed_restored`. Never start the old container on data whose restore failed; restart the old container when stop or rename fails; give the data restore its own deadline (from the backend, not the 60s cap); stop leaking the snapshot on rename failure. Every non-clean outcome is a failure event. | `internal/updater/updater.go` (`rollbackPreserved`, the stop, rename and rollback paths) | none | Opus / Opus (fresh) | Unit tests from the sweep's reproducers: restore failure yields `rollback_failed` and the old container stays stopped; second rename failure yields `rollback_failed`; stop failure leaves the old container running; a slow fake restore of 5 minutes completes. |
| U10e | **Apply eligibility (H9, H1).** Enforce decision C in code: with `--apply`, an update auto-applies only if verify ran and passed and the target is pinned or signed under block mode; anything else is REVIEW. Verify defaults on when `--apply` is set; the signature axis defaults to `block`. Remember failed (container, digest) pairs; a digest that rolled back needs a human re-approval. | `cmd/bulwark/apply.go` (`eligibleForApply`), `internal/config/verify.go` (defaults), new `internal/store/failed.go` | U03 | Opus / Opus (fresh) | Tests: an unsigned, unpinned SAFE update with default config is REVIEW; a digest that rolled back is not re-applied next cycle and is applied after re-approval; startup with `--apply` and verify explicitly off logs a loud warning. |
| U06 | **Failures always notify (U06 plus H2).** Failure, rollback, rollback-failed and verify-blocked events bypass `min_level`, dedup and the approval filter on every channel; `adjustEventActions` maps failed applies to a failure action; remove the Home Assistant workaround; retitle the trust-gate block so it is not called "BREAKING". | `internal/notifier/notifier.go`, `from_scan.go`, `homeassistant.go`, `internal/store/notifications.go` (dedup key), `cmd/bulwark/scan.go` (`filterByApproval`, `filterByDedup`), `cmd/bulwark/apply.go` (`adjustEventActions`) | none | Sonnet / Opus | Tests from the sweep: a rollback after an earlier "update available" for the same digest is delivered; the rollback of an approved update is delivered; a failed SAFE apply reaches a channel whose `min_level` is `review`; routine SAFE successes still respect `min_level`. |
| U10f | **Snapshot guard fails closed (H3).** Startup fails when the configured backend cannot be built (unknown, unimplemented such as `lvm` and `volume`, or its tool missing from the image); the official image ships the tools for the backends it advertises or stops advertising them; a container that wants a snapshot but has no target is held as REVIEW. | `cmd/bulwark/auth.go` (`enforceSnapshotApply`), `cmd/bulwark/scan.go` (`buildSnapshotBackend`), `Dockerfile`, new `cmd/bulwark/snapshot_hold.go` | none | Sonnet / Opus | Tests: `backend: lvm` and `backend: zfs` without the `zfs` tool fail startup; a container with no inferred target is REVIEW with a reason; the image built from the Dockerfile runs `zfs version` (or the docs drop zfs). |
| U10g | **Floating tags are not automatically SAFE (H4).** Compare `org.opencontainers.image.version` (or release notes) of the old and new digests; a digest change on a tag that is not patch-precise (`16`, `stable`, `lts`, `latest`) whose version cannot be shown to be a patch bump is REVIEW. Rationale note required (classifier policy). | `internal/classifier/`, `internal/scanner/scanner.go` (the current and available tag hand-off), rationale note | none | Opus / Opus (fresh) | Tests: `postgres:16` moving 16.3 to 16.4 is SAFE; `nextcloud:stable` moving 29 to 30 is REVIEW; a floating tag with no version label is REVIEW. |
| U10h | **Snapshot backend safety (H5, H7, M5).** ZFS: no `rollback -r`; refuse rollback when newer non-bulwark snapshots exist (hold, alert); refuse auto-infer when another running container binds into the same dataset. Proxmox: manual-restore only. Auto-infer: map bind paths through the host's mount table, return the Btrfs subvolume root, and log a miss at warning level. | `internal/snapshot/zfs.go`, `internal/snapshot/proxmox.go`, `internal/snapshot/detect/` | none | Opus / Opus | Tests: a newer foreign snapshot blocks ZFS rollback with a failure event; two containers sharing a dataset make auto-infer refuse; the Proxmox backend never calls rollback; a Btrfs bind inside a subvolume resolves to the subvolume root. |
| U10i | **Apply lock and crash recovery (H8, M1).** One process-wide apply mutex shared by the scheduler and `POST /api/v1/scans`; the recreate section runs on a context the 5-minute scan timeout cannot cancel; at startup, reconcile any `<name>-bulwark-old` container (restore or clean up, and notify); bulwark excludes itself from updates by default. | `internal/api/state.go` (scan job), `internal/scheduler/`, new `cmd/bulwark/recover.go`, recreate context in `internal/updater/updater.go` (`Apply` entry only) | U10d | Opus / Opus | Tests: two concurrent scan triggers serialise; cancelling the scan context mid-recreate still finishes or rolls back cleanly; a leftover `-bulwark-old` with a journal entry at startup is restored and reported, and one with no journal entry is only reported, never started; bulwark's own container is skipped without a label. |
| U10k | **Health and snapshot retention (M2).** A container with no HEALTHCHECK must stay Running with no restarts for a stability window (default 60s) to count as healthy; keep the pre-update snapshot until the next successful cycle or `snapshots.retention`, whichever is later, instead of destroying it at once. Covers the Proxmox snapshots U10h now keeps for manual restore. | `internal/updater/updater.go` (health wait, snapshot destroy) | U10d, U03 | Sonnet / Opus | Tests: a container that crash-loops under a restart policy fails health; the snapshot survives a successful update and is destroyed on the next successful cycle. |
| U10l | **Label provenance.** U10c treats a container label as operator-set when it differs from the current image's labels, but a label copied from an *earlier* image by another tool (an older bulwark, Watchtower, a Portainer recreate) still looks operator-set. Record operator-set trust labels (break-glass, hooks, enable, snapshot) in bulwark's config store at the moment the operator sets them, or bind break-glass to a secret the image cannot know; a trust label not recorded there is ignored. | `internal/configstore/` (operator label record), `internal/verify/gate.go` and `internal/hooks/` (source check), migration note in `docs/` | U05 | Opus / Opus (fresh) | Tests: a break-glass label inherited from an older image and carried by a recreate is ignored; the same label recorded through the operator channel is honoured until expiry; an upgrade from a pre-U10l deployment does not silently trust existing labels. Must land before U21. |
| U10m | **Hold and scan follow-ups.** A held container does not stop the rest of its compose stack; dry-run reports "would apply" for held containers; `scan --apply` holds every `bulwark.snapshot.auto` container because it never loads the mount table (soak blocker); remove the dead auto-infer branch; from U03: a dashboard health edit is dropped silently when a flag pins the value, scans are not serialised on every entry point, and the JSON config check accepts a stray closing brace. | per finding, in `cmd/bulwark/` and `internal/config/` | U10h | Sonnet / Opus | One regression test per item; `scan --apply` on a host with a ZFS-backed bind snapshots instead of holding. |
| U10n | **Trust-gate follow-ups.** An approval binds to the digest the reviewer confirmed, not the tag; verify-before-pull never honours break-glass when the vulnerability scan *errored*; a held dependency whose scan errored stack-skips its dependents; a Trivy or Grype report with no `Results` is an error, not clean (fail closed); the failed-digest memory is safe across processes and keyed by container ID or digest, not name. | `internal/verify/`, `internal/cve/`, `cmd/bulwark/apply.go` (eligibility), `internal/store/failed.go` | U10e | Opus / Opus (fresh) | One regression test per item: approving tag X then a new digest under X is not applied; a scanner error with break-glass set blocks; an empty-Results report blocks; two processes recording a failure both see it. |
| U10o | **Fail-closed stack holds across errored scans.** A container whose update-check scan errors, or learns no running or registry digest, keeps any hold it had at its last evaluation (trust-gate block, snapshot hold, unusable labels, failed or refused update, stack-skip behind one), not only a failed update as in U10n. Holds persist in `<data-dir>/stack-holds.json` and are cleared only by a definite non-hold verdict. | `cmd/bulwark/apply.go` (hold bookkeeping), `cmd/bulwark/cycle.go`, new `internal/store/holds.go`, `internal/store/failed.go` | U10n; merges after U09 and U10i | Opus / Opus (fresh) | Tests: each hold kind survives a following cycle whose scan errors, and its compose stack stays held; the hold clears only after a clean non-hold verdict; holds survive a restart. |
| U05 | **Container overrides and their hooks honoured.** `overrides.containers` (glob names) feeds risk override and pre/post-update and rollback hooks, merged with labels in a documented precedence, using U10c's trusted-source rules. | `internal/scanner/scanner.go` (stack and container override), `internal/config/override.go`, `cmd/bulwark/apply.go` (hook resolution) | U03, U10c | Sonnet / Opus | Test: a `*-db` override with `risk_override: review` turns a SAFE patch into REVIEW; its `pre_update_hook` runs before apply and blocks on failure. The example config's overrides block works as written. |
| U07 | **Docker timeouts.** Drop the global 30s HTTP timeout; per-operation contexts (stop = container grace period plus margin, pull = streaming with an idle timeout, inspect = short). Failed-stop recovery moved to U10d. | `internal/docker/client.go`, `internal/docker/write.go` (stop and pull calls) | U10a, U10b | Sonnet / Opus | Fake-daemon tests: a 90s stop grace period succeeds; a stalled pull fails after the idle timeout; inspect still times out quickly. |
| U08 | **Docker connection and runtime.** API version negotiation (minimum 1.44), connection discovery like the `docker` CLI (`DOCKER_HOST`, current context, default socket), `docker.tls` wired (client certs, CA), and refusal of unrecognised runtimes (Podman and others) with a clear error. | new `internal/docker/connect.go`, `internal/docker/version.go`; `client.go` constructor only | U07 | Sonnet / Opus | Tests against a fake daemon reporting API 1.43 (refused), 1.44 and latest (accepted), a Podman `/version` (refused), a TLS daemon with and without certs, and a context file selecting a non-default socket. |
| U09 | **Shared-network dependents.** Detect containers with `network_mode: container:<id>` or compose `service:X`; after their parent is recreated, restart them in order, health-verify them, and roll back the parent if they fail. Fallback if the restart cannot be verified: hold the update as REVIEW. | new `internal/updater/netdeps.go`, `cmd/bulwark/apply.go` (apply ordering) | U05, U07, U10d | Sonnet / Opus | Integration test: a parent and a dependent sharing its network; updating the parent leaves the dependent running with network access; a dependent that fails health rolls the parent back. |

### Wave 2: parity features (run in parallel)

| ID | Unit | Owns | Depends on | Tier | Acceptance test |
|---|---|---|---|---|---|
| U11 | **Old image cleanup.** Opt-in; after a successful health verify, remove the superseded image but keep the one rollback needs until the next successful update; never remove an image another container uses. | new `internal/updater/cleanup.go`, image delete in new `internal/docker/images.go` | U07, U09, U10d | Sonnet / Opus | Test: after two successful updates only the current and previous images remain; a shared image is never removed; a rolled-back update removes nothing. |
| U12 | **Notification services and templates.** Shoutrrr URL format implemented natively (no shoutrrr dependency), first for ntfy, Discord, Slack, email, Gotify, Pushover, Telegram and generic webhooks; user-supplied Go templates for title and body, with a template test command. Other services after v1. | new files in `internal/notifier/` | U06 | Sonnet / Opus | Golden-file tests per service URL; a user template renders every event type; `notify-test` exercises a template. |
| U13 | **Label modes.** Opt-in mode (`bulwark.enable=true` required), per-container monitor-only label, explicit `depends-on` label. | `internal/docker/labels.go`, `internal/scanner/` new file | U03, U05, U10c | Sonnet / Sonnet | Tests: in opt-in mode an unlabelled container is ignored; monitor-only produces a notification and never applies; `depends-on` orders apply. |
| U16 | **Image cooldown.** Minimum image age before an update is eligible, globally and per container; a supply-chain delay, applied before verify. | new `internal/scanner/cooldown.go` | U03 | Sonnet / Opus | Test: an image younger than the cooldown is deferred with a reason; it becomes eligible once old enough. |
| U17 | **Small parity items.** Per-image API trigger (`?image=`), scan jitter, dead-man ping (healthchecks.io style URL after each cycle), include-restarting containers, and an explicit insecure or plain-HTTP registry option that is off by default and logged loudly. Also: a review-queue entry for a new reference (for example a new tag from DIUN) is pre-filled with the scan result, changelog and signature status, so approving it is one action. | `internal/api/` new handler file, new `internal/scheduler/jitter.go`, new `internal/notifier/deadman.go`, registry option in `internal/registry/` | U03 | Sonnet / Opus | One test per item; a new-tag review entry shows all three fields; the insecure-registry option is refused unless the registry is named explicitly. |

### Wave 3: proof, docs and release

| ID | Unit | Owns | Depends on | Tier | Acceptance test |
|---|---|---|---|---|---|
| U19 | **Documentation pass.** Correct the Watchtower table (hooks, metrics, labels, templated notifications exist there), CLI table (`admit`, `capture`, `canary`, `pin`), Go badge, module path, the broken "design notes" links (map to `docs/design/decision-*.md`), roadmap, out-of-scope list, portability tiers, the opt-out wording in the compose example, the deployment guidance that the compose `stop_grace_period` for bulwark is longer than the health timeout (worst-case rollback of a hung stop is up to 10 minutes plus fixed 60s steps) and that `scan --apply` must use the daemon's `--data-dir`, "Coming from Watchtower or DIUN" guide, the published-docs decision, and the deployment guide's ZFS step (the image ships its own zfs userland, whose OpenZFS version must match the host's OpenZFS version (compare `zfs version` inside the container with the host) and `/dev/zfs` is passed as a device, not as a volume; found by U20). | `README.md`, `docs/`, `docker-compose.example.yaml` | Waves 1 and 2 | Sonnet / Opus | Link checker finds no broken links; every CLI subcommand in `main.go` appears in the README; every Watchtower flag and label appears in the migration guide. |
| U20 | **Integration matrix and soak kit.** CI end-to-end on Ubuntu against Docker Engine 25 and current: real update, forced health failure, rollback, notification. Soak kit: deployment notes for TrueNAS, a rollback drill on a sacrificial service, a dead-man alert, and a ledger script that records the evidence in section 2C. | `.github/workflows/integration.yml`, `test/integration/`, new `docs/soak.md`, new `scripts/soak-ledger.sh` | Waves 1 and 2 | Sonnet / Opus (pass and fail criteria) | CI job green on both engine versions; the drill run in CI produces a ledger entry marked "rollback exercised, good". |
| U21 | **Release candidate.** Version stamping, signed release artefacts, SBOM and provenance from `release.yml`, `v1.0.0-rc.1` tag process (the maintainer pushes the tag). | `.github/workflows/release.yml`, `docs/release/` | U19, U20, U10l | Sonnet / Opus | A dry run of the release workflow on a branch produces signed artefacts that `cosign verify` accepts, with an SBOM attached. |
| U22 | **Final adversarial review and public scrub.** Fresh Opus review of everything merged since `ea92a3d`, plus the pre-merge PII and secret scrub for a public repo. Confirms the U10m follow-ups landed. Also fixes or closes what U20 found: the `scan.recorded` audit action is never emitted; the `/metrics` apply, dispatch and scan counters are never incremented; `store.Audit` drops write errors silently; startup-recovery and snapshot-restore log records lack a container attribute. | none | U21 | Opus | No open blocker; scrub clean. |
| S | **28-day soak** on the maintainer's TrueNAS host (maintainer operated). | n/a | U22, section 2C item 0 | n/a | Section 2C holds. |

## 5. Parallelism at a glance

- Wave 0: U01, U03, U04 start together; U02 follows U01.
- Wave 1, **start now in parallel** (no open dependency, disjoint files or functions): U10a, U10d, U06, U10f, U10g, U10h.
- Wave 1, next: U10b after U10a; U07 after U10b; U08 after U07; U10i after U10d; U10c and U10e once U03 lands; U10k after U10d and U03; U05 after U10c; U09 after U05, U07 and U10d.
- Wave 2: U12, U16, U17 in parallel once their wave 1 dependencies land; U13 after U05; U11 after U09.
- Wave 3: U19 and U20 in parallel; then U21, U22, soak.

Critical path: U10a, U10b, U07, U09 (with U03, U10c, U05 feeding it), U11, U19 and U20, U21, U22, soak.

## 6. Decisions (maintainer, 2026-12-12)

1. **Notifications:** shoutrrr's URL format is implemented natively, so
   Watchtower users can reuse their URLs without bulwark depending on a fork of
   an archived project. First services: ntfy, Discord, Slack, email, Gotify,
   Pushover, Telegram, generic webhooks (U12).
2. **Soak clock:** restarts only for changes to classify, verify, snapshot,
   apply, rollback or notify code; an urgent security fix mid-soak extends it
   by 7 days instead (section 2C).
3. **New tags:** a newly discovered tag stays REVIEW until the maintainer pins
   it, patch releases included. The review is pre-filled with the scan result,
   changelog and signature status so approving is one action. This governs
   tags arriving through DIUN in v1 and native discovery after v1.
4. **Published docs:** user-facing only (section 2D).
5. **Moved after v1:** U14 (scope / multiple instances) and U15 (native
   new-tag discovery; DIUN covers it in v1). Their specs stay below for later.
6. **Read-only MCP server (U18) is v1.1** (maintainer, 2026-12-12), so it
   does not reset the soak. Its spec moves to section 7.

## 7. After v1

Four improvements come first, in this order (maintainer, 2027-01-01). None of
them starts on `main` before v1.0.0: they touch code the soak is proving.

| ID | Unit | Owns | Depends on | Tier | Acceptance test |
|---|---|---|---|---|---|
| U23 | **Smarter vulnerability blocking.** Today the gate looks only at the candidate: any finding at or above `verify.vuln.block_threshold` blocks it, even when the running image has the same finding. Compare the two images instead, and block only when the update is worse than what is running or when a blocking finding already has a fixed version. Still fails closed: a candidate without a usable scan, or a finding of unknown severity, blocks as today, and when there is no running image or no scan of it (including `admit`) today's rule applies. Policy change, so it needs a design note that settles how the two conditions combine. | `internal/verify/gate.go`, the report parsers in `internal/cve/` (they do not read the fixed version yet) | none | Opus / Opus (fresh) | Tests: same unfixed finding in both images passes; a new blocking finding blocks; a blocking finding with a fixed version blocks; an unscanned running image gives today's verdict; an unscanned candidate or an unknown severity blocks. |
| U24 | **Clearer warnings when scans fail.** A cycle in which some containers could not be checked still sends the healthy dead-man ping; failed checks count as broken only when every container errored. That was chosen so one flaky registry does not page, but it also hides a partial failure from the uptime monitor. Report a partly failed cycle as its own state, with the counts, and decide when it stops being healthy (for example, a share of containers or several cycles in a row). Containers that can never be checked, such as local builds, must not raise it on every scan. | `cmd/bulwark/cycle.go` (`cycleHealthError`), `internal/notifier/deadman.go`, `docs/DEPLOY.md` | none | Sonnet / Opus | Tests: one failed check in one cycle does not page; a partial failure past the limit does, and names the counts; a host with only local builds failing stays healthy; a fully failed cycle still reports broken. |
| U15 | **New-tag discovery.** Watch registries for newer tags (semver, with include/exclude/sort/max), feed them into classify and verify. A new tag is a new reference, so under the trust rule it is REVIEW until pinned. Classifier changes carry tests and a rationale note. | new `internal/registry/tags.go`, new `internal/scanner/tagwatch.go`, classifier rationale note | U03 | Opus / Opus | Fake registry: running `1.2.3` with `1.2.4` and `2.0.0` published offers both with correct risk; neither auto-applies while unpinned; include/exclude filters work. |
| U25 | **Better version detection.** On a floating tag, bulwark learns the version only from the `org.opencontainers.image.version` label. Images without it, such as the official `postgres`, always wait for review. Add a second source: the version in the image's own environment (for example `PG_VERSION`), read from the image and never from the container. Missing, conflicting or inherited values stay REVIEW. Classifier change, so it carries tests and a rationale note (see [the floating-tags note](design/decision-floating-tags.md)). | `internal/classifier/floating.go`, `internal/scanner/versions.go`, `internal/registry/imageversion.go` | none | Opus / Opus | Tests: `postgres:16` moving 16.3 to 16.4 with only `PG_VERSION` set is a patch; a major move, a missing value, a label that disagrees, and a value inherited from a base image are REVIEW; new registry reads stay inside the pull budget and happen once per digest. |

Also after v1, in no set order, except that U18 stays v1.1:

- Label records (from U10l): edit them in the dashboard, bind each record to
  its compose project, and list stale records.

| ID | Unit | Owns | Depends on | Tier | Acceptance test |
|---|---|---|---|---|---|
| U14 | **Scope (multiple instances).** A `scope` setting and label so two bulwark instances on one host manage disjoint sets; a lock so one instance never acts on another's containers. | new `internal/scope/`, one filter call in the scanner | U13 | Sonnet / Opus | Test: two instances with scopes A and B each update only their own containers; an unscoped container is handled only by the unscoped instance. |
| U18 | **Read-only MCP server.** Tools to list containers and pending updates, explain a verdict, show history and audit, and dry-run a scan. No tool can approve, pin, apply or break-glass; those functions are not linked into the MCP surface. Token-scoped, off by default. | new `internal/mcp/`, new `cmd/bulwark/mcp.go` | U03 | Opus / Opus (fresh) | Test enumerates every MCP tool and asserts none reaches a write path (build-time check that the package does not import the approve, pin or apply code); dry-run produces no Docker write calls. |
