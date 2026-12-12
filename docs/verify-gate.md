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
  §4.1 and the design notes); Bulwark does not embed signing/verification cryptography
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
inert and apply behaviour is unchanged.

## 4. Configuration reference

The `verify:` block (see `configs/bulwark.example.yaml`):

- `enabled` (bool) — master switch. `false` (default) is a no-op.
- `signature.mode` (`off`|`warn`|`block`) — defaults to `block` when `enabled`
  and left unset.
- `signature.identities[]` — allowed keyless signers, each `{ san, issuer }`.
  `san` is a regular expression matched against the certificate SAN. Any single
  match trusts the image.
- `signature.key` — path/ref to a cosign public key for keyed verification. When
  set, keyed verification is attempted first. Provide via `${VAR}` and a mounted
  secret; never commit key material.
- `signature.verifier` (`cosign`|`sigstore-go`) — signature backend. Defaults to
  `cosign`. `sigstore-go` is experimental and rejected at startup (see §4.1 and
  the design notes).
- `signature.cosign.binary` — path to the cosign executable (default: resolve
  `cosign` on `PATH`).
- `signature.cosign.version` — expected `cosign version` token (e.g. `2.4.1`).
  Required when the signature axis is active.
- `signature.cosign.digest` — expected SHA-256 of the cosign binary (bare hex or
  `sha256:`-prefixed). Required when the signature axis is active; a public,
  non-secret integrity value.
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
maturity) and the full rationale are recorded in the design notes
(`docs/the design notes-signature-verifier.md`).

## 5. Break-glass

A deliberate, audited override for shipping an image that would otherwise be
blocked (for example, a vendor image that is not yet signed). It is set with
container labels:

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

- The gate enforces on both apply paths (`bulwark run --apply` and the
  one-shot `bulwark scan --apply`). With `--dry-run` the verdict is
  evaluated and reported (a block shows as held, and holds its compose
  stack) without anything being pulled.
- P1: SLSA provenance via `cosign verify-attestation`, an external
  `GET /verify?image=...@digest` admission API for pre-reconcile checks, and a
  signed "verified digest" artifact.

## 11. Progressive enforcement: the warn → block runbook (the design notes)

Per [the design notes](the design notes-progressive-enforcement-signature-gate.md), a freshly
enabled signature axis with an **unset** `verify.signature.mode` resolves to
**`warn`**, not `block`. `verify.enabled` defaults to `false`, so this default is
only ever reached once an operator turns the gate on; an explicit
`mode: block` is honoured unchanged.

Warn is an observe-only state: the gate performs real verification (when a
cosign pin is available) and, for every image that *would* block, records a
`apply.would_block` audit entry and an `apply.would_block` bus event carrying a
remediation code (`signature_untrusted`, `verifier_unavailable`, or
`vulnerable`) — then lets the apply proceed. Nothing is held.

Recommended rollout:

1. **Enable in warn.** Set `verify.enabled: true` and leave
   `verify.signature.mode` unset (or `warn`). Optionally leave `identities[]`
   empty and the cosign pin unset — warn validates without them.
2. **Observe.** Over a representative window, review the `apply.would_block`
   telemetry: the set of images that would block and, for keyless signers you
   already trust, their observed SAN/OIDC issuer.
3. **Populate `identities[]`.** Add the intended signers (and/or a `key`) and
   pin cosign (`version` + `digest`). Signers are only ever *suggested* from
   telemetry; Bulwark never auto-writes them into the trusted set.
4. **Flip to `block`.** Set `verify.signature.mode: block` once the would-block
   set has converged to only genuinely untrusted images. Fail-closed
   enforcement resumes; `block` requires a trust anchor and a pinned verifier.

The immediate opt-out at any point is an explicit `verify.signature.mode: block`
(or `off`) — no code change required.
