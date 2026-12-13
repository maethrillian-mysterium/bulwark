# Bulwark Deploy-Time Trust Gate

Status: P0 (signature + vulnerability axes, break-glass). Provenance (SLSA) and
the external admission API are planned for P1.

This document is maintained in accordance with ISO/IEC/IEEE 15289:2019
(information item content) and ISO/IEC/IEEE 26515:2018 (user documentation in an
agile life cycle). It contains no personally identifying information and no
secret material; all identifiers below are placeholders.

## 1. Scope

This document describes the configuration, behaviour, and operational
considerations of Bulwark's deploy-time trust gate (`verify:` configuration
block). It applies to the `bulwark run` daemon apply path. It does not cover the
stability classifier or the security-urgency axis, which are documented
separately.

## 2. Purpose

Bulwark automates safe container image updates. The trust gate exists to let
that automation proceed with confidence: it is a *trust engine*, not a friction
wall. Before an already-eligible update is applied, the gate confirms the exact
image about to be deployed is trusted. A passing verdict lets the normal
auto-apply flow continue; only a failing verdict holds or overrides the update.

## 3. Concepts

### 3.1 Axes

The gate evaluates up to two independent axes on the digest-pinned image:

- Signature — the image digest must carry a valid cosign signature from a
  trusted keyless identity (certificate SAN + OIDC issuer) or a trusted public
  key. Verification is performed by invoking a *pinned* `cosign` binary (see
  §4.1 and [the signature verifier decision](design/decision-signature-verifier.md)); Bulwark does not embed signing/verification cryptography
  and does not trust an unpinned `cosign` on `PATH`.
- Vulnerability — the image must carry no vulnerability at or above a configured
  severity threshold. Vulnerability data is read from the same pluggable CVE
  source used by the security-urgency feature (Trivy/Grype reports).

### 3.2 Modes

Each axis has an enforcement mode: `off` (not evaluated), `warn` (evaluated;
failures are surfaced but do not block), or `block` (evaluated; failures block
apply, subject to break-glass).

### 3.3 Verdicts

Evaluation yields one verdict per candidate image:

- `allow` — every enabled axis passed. Auto-apply proceeds.
- `warn` — an axis failed only in warn mode. Auto-apply proceeds; the failure is
  surfaced.
- `block` — a block-mode axis failed and no break-glass applied. The update is
  held; the updater is never invoked.
- `break_glass` — a block-mode axis failed but a valid break-glass override let
  the apply proceed. The override is recorded.

### 3.4 Fail-closed

The gate is fail-closed. In block mode, an axis that cannot be evaluated — a
verifier or source error, a missing `cosign` binary, or a missing dependency —
is treated as a failure, not a pass. When `verify.enabled` is false the gate is
inert.

### 3.5 What auto-applies (scan, then pin)

With `--apply`, an update auto-applies only when **all** of these hold:

0. The gate runs a blocking vulnerability scan on it (`verify.vuln.block_threshold`
   plus `security.enabled: true` and a `security.cve_source` report_dir).
   Without one, nothing auto-applies, approved or not, and `--apply` only
   notifies; the daemon says so at startup. A digest with no scan report yet
   is unscanned, not clean: it is blocked until a report for it appears. So
   is a Trivy report that scanned no packages: one with no `os-pkgs` or
   `lang-pkgs` Result (Trivy lists every scanned package target, even a clean
   one), such as an empty report or a secret-only scan. A Grype report with no
   `matches` field (truncated, or not a Grype report) is an error too. Grype
   writes `"matches": []` both for a clean image and for one where it found
   no packages to match, so those two cannot be told apart from the report.
   The first report in the directory that names the digest is used, so keep
   only vulnerability reports there: a secret-scan report for the same digest
   that sorts first blocks the update. A Trivy report counts as scanned when
   any package target was analysed, so one with only language packages (Trivy
   could not detect the OS, or ran with `--pkg-types library`) reads as
   scanned although the OS packages were not.
   Reports must name the scanned image with its digest: a docker-scout or
   registry-advisory report identified only by its filename never matches a
   digest, so those images stay blocked (and get no security urgency).
1. It is SAFE or REVIEW (BREAKING never auto-applies), its `bulwark.*` labels
   are usable, and it has a registry digest.
2. Either a human approved (pinned) that exact digest with `bulwark queue
   approve` (or the dashboard), **or** it is SAFE and the gate verified its
   signature against a trusted identity or key with the signature axis in
   `block` mode. A break-glass label does not stand in for a pin. It can still
   override a blocking verdict (including a known vulnerability) on an update
   that is pinned or signed, but never for a digest that was not scanned: the
   gate itself refuses a break-glass while a vulnerability scan
   errored, so the deploy-time check and the updater's verify-before-pull
   agree.
3. The gate passes it. For a pinned digest the signature axis is evaluated in
   `warn` (the pin stands in for the publisher's signature, and a missing
   signature is still reported as would-block); the vulnerability and
   provenance axes enforce as configured.
4. No human rejected the digest.
5. That digest has not failed or rolled back before, or a human approved it
   again after the failure. Failures are remembered in
   `<data-dir>/failed-applies.json`, never pruned. The hold is keyed by the
   digest: a digest that failed on one container is held for every container
   that would move onto it, and renaming or recreating the container does not
   shed it; each container needs its own re-approval. Writes are serialised
   across processes (an flock on `failed-applies.lock`), so the daemon and a
   `scan --apply` sharing the data dir never drop each other's record. An
   unreadable file holds every update, and a failure that cannot be written is
   held in memory until restart (also when another process holds the write
   lock for more than 30 seconds). A held container still holds its compose
   project and its `bulwark.depends-on` dependents in a cycle where its own
   scan errors: its last candidate digest is taken from its newest good scan
   (one that learned both digests) in history (the last 20 recorded scans) and judged the same way, and its
   own failures recorded after that scan, or with no such scan, hold until
   re-approved. A container that was held for a failed update when it was
   last evaluated keeps holding while its scan errors even after a
   re-approval (the stack-hold memory below): the approval takes effect on
   the next scan that succeeds. Recreating it releases nothing. Any failure counts, including a pull or
   pre-update hook failure that never touched the container, so a transient
   registry error also needs a re-approval; a shutdown that interrupts an
   update before any rollback is not counted. Until re-approved, a held update
   keeps notifying as "needs review", even if it was approved before.

Everything else stays REVIEW and is reported as "needs review". `--apply`
without a data dir applies nothing, because nothing can be pinned or
remembered.

A check that cannot run never releases a hold. Every `--apply` cycle (not a
dry-run) records in `<data-dir>/stack-holds.json` which containers it held
and why: a trust-gate block, a snapshot hold, unusable labels, a failed
update, an update the updater refused without touching anything
(verify-before-pull, shared-network dependents), or an update stack-skipped
behind one of those or behind a container held from this memory. In a later cycle
where such a container's scan errors, or succeeds without learning both its
running and its registry digest, it keeps holding its compose project and its
`bulwark.depends-on` dependents, whatever changed since (a new approval, a
fixed label). An incomplete scan that would have been stack-skipped this
cycle (its compose project held or failed, or a dependency held, failed or
itself such a scan, to any depth) also holds its own `bulwark.depends-on`
dependents, as that stack-skip would have. The same holds when its scan succeeds
but a check on it cannot run (a signature check that errored, a cooldown that
could not be measured, unreadable failure or approval state). In an
urgent-only or per-image run, a container outside the selection that has
such a record rides along as a hold, whatever its scan says.

A record is cleared only by a cycle that reaches a definite verdict on the
container that is not a hold: no update (both digests known), BREAKING,
REVIEW awaiting approval, rejected, deferred by a measured cooldown, SAFE
without a verified signature, applied, or marked `bulwark.monitor-only`
(which never holds anything) with a scan that learned both digests. A cycle
whose checks could not run (unreadable failure, approval or first-seen state,
no blocking vulnerability scan, a signature check that errored, an apply
cancelled before it ran) and a skipped
container (excluded, opted out, crash-looping) keep the record as it is. A
crash-looping container holds its stack live for as long as it crash-loops,
and neither it nor a skip behind it is recorded (nor is a skip behind a
failure this cycle, which the failure memory covers, or behind an unselected
peer of a per-image trigger, which holds live). A record matches the
container's ID, or its name in the same compose project, so recreating it
releases nothing. Writers in different processes serialise on
`stack-holds.lock`, and a clear never drops a hold recorded after the scan
it judges started. An unreadable or damaged file holds every container whose
scan errors or misses a digest (an image without a registry digest, too) and
is never overwritten; restore or delete it after review
(deleting it releases every remembered hold, except holds a running process could not write yet, which its next write records again). A record that cannot be written
is held in memory and written by the next write that succeeds; until then it
lasts until the process exits, which for a one-shot `scan --apply` is the
end of that run. A container that was
held and whose registry lookup now always fails (a locally built image)
therefore keeps its stack and its dependents held until the lookup works
again, until it is recreated in another compose project, or until the file is
cleared.

## 4. Configuration reference

The `verify:` block (see `configs/bulwark.example.yaml`):

- `enabled` (bool) — master switch. Unset: on with `--apply`, off otherwise.
  An explicit `false` with `--apply` scans nothing, so nothing auto-applies;
  the daemon logs a loud startup warning.
- `signature.mode` (`off`|`warn`|`block`) — defaults to `block`. `block` with
  no identity and no key is valid: no publisher is trusted, so every update
  waits for a human pin (a startup advisory says so).
- `signature.identities[]` — allowed keyless signers, each `{ san, issuer }`.
  `san` is a regular expression matched against the certificate SAN. Any single
  match trusts the image.
- `signature.key` — path/ref to a cosign public key for keyed verification. When
  set, keyed verification is attempted first. Provide via `${VAR}` and a mounted
  secret; never commit key material.
- `signature.verifier` (`cosign`|`sigstore-go`) — signature backend. Defaults to
  `cosign`. `sigstore-go` is experimental and rejected at startup (see §4.1 and
  [the signature verifier decision](design/decision-signature-verifier.md)).
- `signature.cosign.binary` — path to the cosign executable (default: resolve
  `cosign` on `PATH`).
- `signature.cosign.version` — expected `cosign version` token (e.g. `2.4.1`).
  Required when the signature axis is in `block` with an identity or key.
- `signature.cosign.digest` — expected SHA-256 of the cosign binary (bare hex or
  `sha256:`-prefixed). Required when the signature axis is in `block` with an
  identity or key; a public, non-secret integrity value.
- `vuln.mode` (`off`|`warn`|`block`) — defaults to `block` when a threshold is
  set.
- `vuln.block_threshold` (`off`|`high`|`critical`) — the lowest severity that
  fails the axis. `off` disables the axis. Requires a configured
  `security.cve_source`.

At least one axis must be active when `enabled` is true; an all-inactive block
is rejected at startup.

## 4.1 Signature verifier backends

Signature verification is pluggable behind the `SignatureVerifier` interface.
Two implementations are planned; the first is the enabled default.

- cosign-binary (now, hardened) — the default. Shells out to a pinned `cosign`
  binary (version + sha256 digest, verified before use, fail-closed). Smallest
  dependency footprint; native support for registry image references.
- sigstore-go (fast-follow, not enabled) — an in-process backend built on
  sigstore-go bundle verification. Present as an interface-conformant stub and
  rejected at startup; the dependency is intentionally not yet added because it
  materially enlarges the module. For registry image references specifically,
  cosign's own verification package (the Kyverno pattern) is the recorded
  in-process option.

The trade-offs (module size, error typing, registry-image-verification
maturity) and the full rationale are recorded in
[the signature verifier decision](design/decision-signature-verifier.md).

## 5. Break-glass

A deliberate, audited override for shipping an image that would otherwise be
blocked (for example, a vendor image that is not yet signed). It accepts a
known risk, so it is never honoured while a vulnerability scan
could not run on the digest (no report, an empty report, a scanner error):
nobody knows what that image contains. It is set with container labels:

- `bulwark.verify.break-glass` — a non-empty human reason. Required to activate.
- `bulwark.verify.break-glass-expires` — RFC3339 timestamp, at most 30 days
  ahead. Required: a break-glass with no expiry, or with a past, unparseable or
  too-distant one, is not honoured (fail-closed), and a container carrying a
  break-glass with a missing, unparseable or too-distant expiry is held from
  auto-apply until the label is fixed.

Only the operator can grant break-glass. Docker copies an image's own `LABEL`s
onto every container made from it, so the scanner compares each container's
`bulwark.*` labels with its running image's labels and drops any the image
supplied before the gate sees them. A label the operator set in compose (or
with `docker run --label`) to a value that differs from the image's is kept. If
the running image cannot be inspected, the container is held from auto-apply,
because the source of its labels cannot be established. When bulwark recreates
a container it removes the old image's `bulwark.*` labels from the new
container, so they are never carried forward and mistaken for the operator's.

The same rule covers every `bulwark.*` label except `bulwark.risk` (which can
only raise risk). An image-baked hook, snapshot, `bulwark.monitor-only` or
`bulwark.enable: "false"` label holds the container from auto-apply rather than letting it update
without that step; it is still scanned and notified about. To override an
image's label, set the same key on the container to a different value (`""`
for no hook).

If the operator sets a label to exactly the value the image bakes in, the two
cannot be told apart, so the label is treated as the image's: it is ignored
and not carried onto the recreated container. Use a different value (for a
hook, a different path to the same script) or the dashboard's per-container
settings.

That check compares against the image the container runs now, so a label that
another tool (an older bulwark, Watchtower, a "recreate" button) copied from an
earlier image would still look operator-set. Break-glass, hooks, snapshot
targets and `bulwark.enable` are therefore also checked against the operator's
record in bulwark's config store: record them with `bulwark labels trust`, or
they are ignored and the container is held. See
[label-provenance.md](label-provenance.md), which also covers upgrading.

Upgrading:

- `bulwark queue approve` and `queue reject` need `--digest <the digest you
  reviewed>`, and `POST /api/v1/queue` needs `registry_digest` (both
  dashboards send it). Scripts that decided by container name alone now fail
  instead of deciding about whatever the tag points at.
- A break-glass no longer covers a digest whose vulnerability scan errored or
  found no report (in `block` or `warn` mode), at verify-before-pull and in
  `bulwark admit` too.
- An existing but empty `failed-applies.json` now holds every update (it can
  only be damage); restore or delete it after review.
- A container whose scan errors now keeps any hold it had at its last
  evaluation, not only a failed update (`stack-holds.json`, above). The
  file starts empty, so holds made before the upgrade are not remembered.
- Break-glass, hook, snapshot and `bulwark.enable` labels must be recorded with
  `bulwark labels trust` before they count; until then their containers are
  held ([label-provenance.md](label-provenance.md)).
- A break-glass label with no expiry, or one more than 30 days ahead, now holds
  its container, even with the verify gate disabled.
- Hooks run only from `hooks.hooks_root` (default `/hooks`; it must be an
  absolute path other than `/`), and hook paths must be absolute, so a hook
  elsewhere fails and a failing pre-update hook aborts the update.
- A container with operator-only `bulwark.*` labels needs its running image to
  be inspectable (`GET /images/{id}/json`; allow it on a socket proxy), or it
  is held from auto-apply.

Break-glass is intentionally easy to set but never silent: every honoured
override is written to the append-only audit log and counted in metrics.

## 6. Observability

Every verdict is surfaced through existing channels:

- Audit log (`audit.jsonl`): `apply.blocked` and `apply.break_glass` actions,
  with container, image, level, digest, and rationale.
- Live event stream: `apply.blocked` and `apply.break_glass` events.
- Notifiers: a blocked update is reported with the `Blocked` action.
- Metrics (`/metrics`): `bulwark_verify_verdicts_total{decision=...}`.

## 7. Runtime prerequisites

- A `cosign` binary matching the pinned `verify.signature.cosign.version` and
  `verify.signature.cosign.digest` must be available to the daemon for the
  signature axis. Its integrity is checked before first use; a missing or
  mismatched binary fails closed (blocks) rather than trusting ambient tooling.
- The vulnerability axis requires a configured `security.cve_source` (Trivy or
  Grype report directory).
- Signing key material and any webhook secrets are provisioned as Docker secrets
  sourced from the operator's secret manager; they are never stored in the
  configuration file or the repository.

## 8. Behaviour matrix (block mode)

| Signature | Vulnerability | Break-glass | Verdict      | Apply |
|-----------|---------------|-------------|--------------|-------|
| trusted   | clean         | -           | allow        | yes   |
| trusted   | >= threshold  | none        | block        | no    |
| untrusted | clean         | none        | block        | no    |
| untrusted | any           | valid       | break_glass  | yes   |
| untrusted | any           | expired     | block        | no    |
| unevaluable (error) | -   | none        | block        | no    |

## 9. Security considerations

- The gate verifies the digest-pinned reference that will actually be deployed,
  not merely the tag.
- Fail-closed ensures a broken verifier or missing tool cannot silently admit an
  untrusted image.
- Break-glass is bounded (optional expiry) and always audited, so operational
  overrides remain accountable.
- The gate complements, and does not replace, network- and identity-layer
  controls in front of the daemon.

## 10. Limitations and planned work

- The gate and the eligibility rule (§3.5) enforce on both apply paths
  (`bulwark run --apply` and the one-shot `bulwark scan --apply`). With
  `--dry-run` the verdict is evaluated and reported (a block shows as held,
  and holds its compose stack) without anything being pulled.
- P1: SLSA provenance via `cosign verify-attestation`, an external
  `GET /verify?image=...@digest` admission API for pre-reconcile checks, and a
  signed "verified digest" artifact.

## 11. Progressive enforcement: from pinned-only to signed

An **unset** `verify.signature.mode` resolves to **`block`** (maintainer
decision C, which replaced the earlier warn-first default). With no
`identities[]` and no `key`, block trusts no publisher: nothing auto-applies
until a human pins it. No signature is checked in that state, so each pinned
apply is audited as `apply.would_block` with `verifier_unavailable`.

`warn` is still available as an explicit observe-only setting, but under
decision C it never lets an unpinned update through: only a verified signature
in `block` mode does.

Recommended rollout:

1. **Start pinned-only.** Run `--apply` with the default verify block and a
   blocking vulnerability axis (required for any auto-apply). Approve updates
   as they arrive.
   To learn which publishers sign (and their SAN/OIDC issuer), run
   `cosign verify` by hand or set `signature.mode: warn` with candidate
   identities and a pinned cosign, then read the `apply.would_block` telemetry.
2. **Populate `identities[]`.** Add the intended signers (and/or a `key`) and
   pin cosign (`version` + `digest`). Signers are only ever *suggested* from
   telemetry; Bulwark never auto-writes them into the trusted set.
3. **Let signed SAFE updates flow.** From then on a SAFE update with a verified
   trusted signature auto-applies without a pin; everything else still waits
   for one.

