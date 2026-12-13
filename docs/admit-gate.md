# `bulwark admit` — deploy-time supply-chain admission gate (the admission-gate design, Phase 1)

`bulwark admit` evaluates the **supply-chain posture** of the images in one or
more compose files and returns **ALLOW / WARN / BREAK_GLASS / BLOCK**. It exits
non-zero on **BLOCK**, so it gates a deploy:

```sh
bulwark admit compose.yaml && docker compose up -d
```

It is the deploy-boundary counterpart to digest pinning (digest pinning) and the trust engine trust
engine (`internal/verify`): digest pinning makes images *pinnable*, the trust engine verifies a pinned
image's signature / SBOM / provenance / vulnerabilities during bulwark's own
update loop, and the admission gate runs that same trust engine at the moment a workload is
deployed — plus a new **pin-state axis**. See the admission-gate design for the full design.

> **Note:** `admit && up` gates *nothing* out of the box. With the default `--pin-mode warn` and no `--config` verify policy, every image resolves to ALLOW/WARN and the deploy always proceeds. To actually stop a deploy, wire a config with the trust axes enabled and ratchet `--pin-mode block` once coverage supports it.

## Axes

| Axis | Question | Source |
|---|---|---|
| pin-state | is the image digest-pinned? | ref carries `@sha256:` **or** the pin store holds a digest |
| signature | signed by a trusted identity? | the trust engine (`internal/verify`) |
| provenance / SBOM | trusted SLSA provenance / SBOM present? | the trust engine (SBOM warn-only, per an internal note) |
| vulnerability | free of CVEs at/above the block threshold? | the trust engine via the scan source |

An **unpinned** image cannot have its signature/SBOM/provenance/vulnerabilities
verified — there is no digest to attest — so the pin-state axis is the gate for
it. To enforce the trust axes you must first enforce pinning: **pin, then
verify.** The trust axes only run for pinned images.

## Modes & progressive enforcement

Each axis is Off / Warn / Block. The pin-state axis is set with `--pin-mode`
(`off|warn|block`, default **warn**); the signature/provenance/vulnerability
modes come from the verify policy in `--config`. Warn-default means adopting the
gate never breaks a running homelab — ratchet each axis to `block` as coverage
improves (see [progressive enforcement](design/decision-progressive-enforcement.md)).

## Exit-code contract

- `allow`, `warn`, `break_glass` → exit **0** (deploy proceeds).
- `block` → exit **non-zero** (deploy refused).

Only BLOCK stops a deploy. WARN is advisory (visible in the report, exit 0). A
valid, **audited** break-glass converts a would-be block into `break_glass`
(exit 0, recorded on the audit trail) — the same mechanism the trust engine uses; there is no
un-audited override.

## Fail-closed

In block mode an axis that **cannot be evaluated** (verifier/source/network
error, or a missing dependency) is treated as a **failure, not a pass** — the
gate never silently allows an image it could not check.

## Usage

```sh
bulwark admit [--config bulwark.yaml] [--data-dir DIR] [--pin-mode off|warn|block] \
              [--format text|json] <compose.yaml> [<compose.yaml> ...]
```

- `--data-dir` — reads `pins.json` so a tag captured/pinned by `bulwark capture`
  counts as pinned even when the compose file still shows the tag.
- `--format json` — machine-readable per-image + aggregate verdict for pipelines.

## Scope (Phase 1) & limitations

- Targets are **compose files** parsed directly. Resolving any `capture.Source`
  backend (Dockge, Portainer, Komodo, quadlets, Unraid) and emitting the exact
  pinned digests to deploy is **Phase 2**.
- Enforcement is the **exit code** the operator wires in (`admit && up`).
  Transparent interception (a `docker compose` CLI plugin / pre-`up` hook) is
  **Phase 3**; until then an operator can run `docker compose up` directly and
  skip the gate (documented residual `T-shim`).
- Break-glass labels are supported by the engine but not yet extracted from
  compose service labels in Phase 1.

## `${VAR}`-expansion digests (Phase 2)

A digest can arrive through `.env`/`${VAR}` expansion rather than being written
literally — `image: nginx@${DIGEST}` (with `DIGEST=sha256:…` in a co-located
`.env`), or a fully var-defined `image: ${IMG}`. admit resolves these the way the
compose parser does and treats the **resolved digest** as pinned; the trust engine
verifies that concrete digest. Each image reports its pin provenance —
`pinned` (literal digest), `pinned(var)` (`.env`/`${VAR}`-resolved), or
`pinned(store)` (captured by `bulwark capture`); JSON carries `pin_source`.

admit resolves `${VAR}` from the **co-located `.env` only** — a subset of the
sources `docker compose` uses (it also honours shell env). So admit *under*-resolves
in the safe direction: an unresolved `${VAR}`, or a var that expands to a tag (no
digest), reads as **UNPINNED**. Residual `T-env-drift`: a shell override at deploy
could differ from `.env`; run `admit` in the same environment as `up`, and hard-pin
the digest for the strongest guarantee. See the admission-gate design §12.

## Pin-store composition (fail-closed)

A pin-store record counts only when the compose reference (after `${VAR}`
expansion) names the **same registry, repository and tag** as the captured
`ref`. If compose names a different image (or an unresolved variable), the
store pin is ignored and the image reads **UNPINNED**, so `--pin-mode block`
refuses it and `warn` surfaces it, so the gate does not verify a stored image
for a different image than compose names. A record with no captured `ref` cannot be matched
and is ignored the same way, and so is the store when the compose reference
carries any `@` digest other than a canonical `@sha256:<64 hex>` (sha512,
truncated, malformed): that image reads **UNPINNED**.

A store pin matches on `repo:tag`, so it does **not** prove compose deploys the
stored digest. When compose names `repo:tag` with no digest, admit verifies the
digest captured in the store, but `docker compose up` pulls whatever that tag
points to at deploy time. A store pin on a mutable tag is therefore only as
good as the tag: if the tag moves after capture, the verified image and the
deployed image can differ. To enforce what is deployed, pin the digest in
compose itself (`image: repo:tag@sha256:...`).

`pinned(store)` composes a digest-pinned reference from a captured base ref and
the digest recorded by `bulwark capture`. This composition is **fail-closed**: a
store pin is reported only when a well-formed reference can be *positively*
constructed. The base is rejected — the image reads **UNPINNED** rather than
emitting a malformed reference — when it:

| Rejected base | Why |
|---|---|
| carries any `$` — `${VAR}`, `${VAR:-def}`, or a bare `$VAR` | an unexpanded variable can't be attested; `$` is never valid in an image reference |
| already contains `@` (e.g. `img@sha256:short`) | splicing a digest would produce a doubled `@sha256:` |
| carries a character outside `registry[:port]/name[:tag]` | junk/whitespace/shell metacharacters must not be spliced |
| pairs with a non-canonical stored digest (not `sha256:<64hex>`) | only a canonical digest is ever composed |

This closes a fail-open where a bare `$VAR` base (which the earlier `${`-only
guard missed) would compose a malformed `img@$VAR@sha256:…` reference and still
report `pinned=true`. Under `--pin-mode block` an unverifiable base now blocks;
under `warn` it is surfaced. The composition never reports a pin it cannot attest.
