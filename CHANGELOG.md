# Changelog

All notable changes to Bulwark are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/). Release candidates are tagged
`vX.Y.Z-rc.N`.

## [1.1.0] - Unreleased

### Added

- `bulwark mcp`, a read-only MCP server for AI agents. It lists containers and
  pending updates, explains verdicts, shows scan history and the audit log,
  and dry-runs a scan. It cannot approve, pin, apply or use break-glass. Off
  unless you start it, with its own token. See [docs/mcp.md](docs/mcp.md).

## [1.0.0-rc.5] - Unreleased

### Changed

- The version of the running image is read from the local Docker engine instead
  of the registry. The version of a new image is read once per digest, only
  when it can change the verdict, and remembered in
  `<data-dir>/image-versions.json`.

### Fixed

- A scan of a large host no longer uses up Docker Hub's pull limit. rc.4 could
  spend all 100 anonymous pulls in one scan, after which Docker Hub refused
  further checks and updates were missed. All update checks, which Docker Hub
  does not count, now come first, and optional reads stop at half of the limit
  a registry reports, or of Docker Hub's limit where a registry reports none.
- A check that a registry refused for its request limit says that bulwark
  cannot tell whether an update exists. The scan summary, the log line of a
  scan, `bulwark queue list`, the dashboard and the queue page say how many
  containers could not be checked, instead of reading as all clear.
- Signed storage links no longer appear in registry error texts, which are part
  of alerts and the history.

## [1.0.0-rc.4] - Unreleased

### Changed

- More than five waiting updates in one scan arrive as one list per channel
  instead of one message each. Failures, holds and applied updates are never
  part of that list, and failures are sent first. The generic webhooks are not grouped.
- An update whose running image the registry does not know, such as a local
  build, is REVIEW and never SAFE.

### Fixed

- Updates of Docker Hub images are detected. Every earlier build reported "no
  update" for most of them.
- When Docker does not record which registry version a container runs, the
  result is `UNKNOWN` instead of "no update": in the scan output, the history,
  the dashboard, the API (`update_unknown`) and the log.
- A container whose tag has moved to another image, which Docker then lists by
  image ID, is checked under its original name instead of failing with a
  registry error.
- An alert that a channel failed to deliver is no longer recorded as sent. The
  next scan that finds the same update retries it on that channel only.
- A new tag announced through the DIUN webhook is reported for review when
  bulwark cannot tell which container it is for. Before, it was dropped.
- An empty `approvals.json` is treated as damage and holds every update.
  Before, it was read as "no decisions", which dropped earlier rejections.

## [1.0.0-rc.3] - Unreleased

### Changed

- **Repository, container image and Go module moved to the
  `maethrillian-mysterium` GitHub organization.** The repository is now
  `github.com/maethrillian-mysterium/bulwark`, the container image is
  `ghcr.io/maethrillian-mysterium/bulwark`, and the Go module path is
  `github.com/maethrillian-mysterium/bulwark`. Images already published at
  `ghcr.io/ranklancer/bulwark` stay at the old path and are not updated; pull
  new releases from the new path, update `image:` in your compose files, and
  re-point any cosign or `gh attestation verify` identity to the new owner.
  Releases up to `v1.0.0-rc.2` were signed at the old path and keep the old
  identity (see [docs/release/README.md](docs/release/README.md#verifying-a-release)).
  GitHub redirects the old repository URL.
- `:latest` now means the newest stable release. Builds of `main` are tagged
  `:edge` (and `:main`, as before). `:latest` does not move again until
  `v1.0.0`; if you run it to follow `main`, switch to `:edge`.
- The image is scanned for known vulnerabilities before a release, on image
  changes and daily (#121).

### Fixed

- The image's Alpine packages are upgraded at build time, which fixes three
  busybox CVEs (#121).

## [1.0.0-rc.2] - Unreleased

### Changed

- The example Compose file uses a deny-by-default socket proxy (cetusguard),
  with the apply and image-cleanup rules commented out (#117).
- A release tag publishes only after approval in the protected `release`
  environment (#116, #117).

### Fixed

- An update applied after its "needs review" alert is now reported. Before,
  the alert was dropped as a repeat for 24 hours (#120).

## [1.0.0-rc.1] - Unreleased

First release candidate. It covers everything merged since the public
baseline (`ea92a3d`). `v1.0.0` follows after the release candidate has run
unattended on the maintainer's own host for 28 days with an exercised
rollback (see [docs/soak.md](docs/soak.md) and
[docs/v1-plan.md](docs/v1-plan.md)).

### Upgrade notes (breaking)

Read these before upgrading an existing deployment.

- **Strict configuration.** An unknown config key, or a documented key that
  nothing consumes yet, now fails startup instead of being ignored. Run
  `bulwark validate-config --config bulwark.yaml` before restarting.
- **`queue approve` and `queue reject` need `--digest`.** Pass the full digest
  you reviewed, as shown by `bulwark queue list`. An approval binds to that
  digest, not to the tag, so a new digest pushed under the same tag needs a new
  approval.
- **Trust labels count only once recorded.** `bulwark.verify.break-glass` (and
  its expiry), `bulwark.hook.*`, `bulwark.snapshot.*` and `bulwark.enable` are
  honoured only while their value matches a record made with
  `bulwark labels trust`. After the upgrade, every container carrying one of
  these labels is held from auto-apply until you record it. This includes
  `bulwark.enable=false` on bulwark's own container in the example compose
  file. See [docs/label-provenance.md](docs/label-provenance.md).
- **`--apply` needs a blocking vulnerability scan.** Without
  `verify.vuln.block_threshold` and `security.cve_source`, nothing
  auto-applies; updates are only reported. Unpinned and unsigned updates stay
  in REVIEW, and a digest that failed or rolled back is not retried until
  you re-approve it.
- **Floating tags are no longer automatically SAFE.** A digest change on a tag
  such as `16`, `stable` or `latest` is SAFE only when the image's
  `org.opencontainers.image.version` shows a patch bump. Images without that
  label (for example `postgres`) stay REVIEW.
- **Restarting containers are skipped by default.** `docker.include_restarting`
  defaults to `false`.
- **Docker Engine 25 or newer (API 1.44) is required.** Older daemons are
  refused at startup, and so is Podman or any runtime that does not identify
  as a Docker Engine. See [docs/platform-support.md](docs/platform-support.md).
- **`--apply` refuses to start without a working snapshot backend**, unless
  `snapshots.allow_apply_without_backend` is set. A container that wants a
  snapshot but has no target is held.
- **New state files in the data directory:** `apply-journal.json`,
  `apply.lock`, `failed-applies.json`, `first-seen.json`, `image-cleanup.json`,
  `snapshot-retention.json` and `stack-holds.json`. Run `scan --apply` by hand
  only with the daemon's own `--data-dir`, or it will not see these.
- **Bulwark never updates its own container.**

### Added

- Opt-in and monitor-only label modes, and an explicit `depends-on` label
  (#86).
- Image cooldown: an update is deferred until bulwark has known its digest for
  a minimum age, globally or per container (#95).
- Opt-in cleanup of superseded images, keeping the image a rollback needs
  (#104).
- Native shoutrrr-format notification URLs for eight services, with
  user-supplied templates for titles and bodies (#96).
- Per-container overrides, with their hooks, from `overrides.containers`
  (#81).
- Docker API version negotiation, CLI-style discovery of the daemon
  (`DOCKER_HOST`, then the current context, then the default socket) and TLS
  settings (#93).
- Restart of containers that share another container's network after the
  parent is recreated, rolling the parent back if they fail health, or holding
  the update when that cannot be verified (#99).
- Health stability window for containers with no `HEALTHCHECK`, and retention
  of the pre-update snapshot until the next successful cycle (#97).
- Crash recovery: updates in flight when bulwark stopped are reconciled at
  the next start, and applies are serialised across the scheduler, the API and
  `scan --apply` (#89).
- Small Watchtower parity items: per-image API trigger, scan jitter, dead-man
  ping, include-restarting option, an explicit plain-HTTP registry option, and
  review-queue entries pre-filled with scan result, changelog and signature
  status (#98).
- `bulwark labels trust|list|revoke` to record trust labels (#87).
- Integration matrix against Docker Engine 25 and current, a CLI rollback
  drill, and the soak kit (`docs/soak.md`, `scripts/soak-ledger.sh`) (#101).
- Release pipeline: GHCR image, release archives for linux amd64 and arm64
  with checksums, CycloneDX SBOMs, keyless cosign signatures and GitHub build
  provenance attestations, plus a dry run that exercises all of it on a branch
  (see [docs/release/README.md](docs/release/README.md)).
- A migration guide for Watchtower and DIUN users
  ([docs/migrating-from-watchtower-diun.md](docs/migrating-from-watchtower-diun.md))
  and a platform support page.

### Changed

- Recreate now keeps the new image's own environment, command, entrypoint,
  labels, healthcheck, working directory and user, and carries anonymous
  volumes across (#75).
- Docker calls use per-operation timeouts instead of a blanket 30 seconds
  (#91).
- Failed, rolled-back and held updates always notify, whatever `min_level`,
  deduplication or the approval filter say (#70).
- Rollback reports a distinct outcome (`rolled_back`, `rollback_failed`,
  `stop_failed_restored`) and never starts the old container on data whose
  restore failed (#66).
- Snapshot backends fail closed: startup fails when the configured backend
  cannot be built, and ZFS and Proxmox rollbacks are safer (#68, #74).
- A container whose scan errors keeps any hold it had at its last evaluation;
  holds are stored in `stack-holds.json` (#102).
- Release image builds cross-compile instead of emulating build stages (#85).
- The README, deployment guide and compose example match the code (#106).

### Fixed

- Docker Engine 29 rejected every create call with a 400 because no
  `Content-Type` was sent; every update failed and rolled back (#65).
- Container overrides and their hooks were parsed but never applied (#81).
- Several rollback paths could leave a service down or on the wrong image
  (#66, #74).
- A held container no longer stops the rest of its compose stack from being
  evaluated; dry-run reports held containers; `scan --apply` snapshots
  auto-inferred datasets instead of holding them (#83, #88).
- Snapshot command errors no longer include credentials (#79).
- The binary's build date was the repository's last-update time; it is now the
  commit time (release and CI image builds).

### Security

- Trust labels (break-glass, hooks, snapshot targets, `bulwark.enable`) are
  honoured only when the operator recorded them, so a label baked into an
  image or inherited from an earlier image cannot grant anything (#80, #87).
  Break-glass needs an expiry of at most 30 days, and hook paths must sit
  under `hooks_root`.
- An update auto-applies only if verify ran and passed and the target is
  pinned or signed; a digest that failed is not retried until re-approved
  (#78, #94).
- Approvals bind to the reviewed digest; a scanner error never honours
  break-glass; an empty Trivy or Grype report is an error, not clean (#94).
- CI and workflow hardening: pinned actions, least-privilege permissions,
  gitleaks scoped to the tested ref, gosec and govulncheck on pull requests
  (#64, #72, #73).

[1.0.0-rc.3]: https://github.com/maethrillian-mysterium/bulwark/compare/v1.0.0-rc.2...v1.0.0-rc.3
[1.0.0-rc.2]: https://github.com/ranklancer/bulwark/compare/v1.0.0-rc.1...v1.0.0-rc.2
[1.0.0-rc.1]: https://github.com/ranklancer/bulwark/compare/ea92a3d...v1.0.0-rc.1
