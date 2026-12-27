# Bulwark documentation

## User documentation

These are the documents we publish and keep current for people who run bulwark.

| Topic | Document |
|---|---|
| Overview, install and quick start | [README](../README.md) |
| Deploying: compose, reverse proxy, TLS, snapshots, upgrades | [DEPLOY.md](DEPLOY.md) |
| Configuration reference | [`configs/bulwark.example.yaml`](../configs/bulwark.example.yaml) and the README's Configuration section |
| Secrets and `_FILE` | [secrets.md](secrets.md) |
| Trust gate (signatures, vulnerabilities, break-glass) | [verify-gate.md](verify-gate.md) |
| Security posture and supply-chain trust | [README, Security posture](../README.md#security-posture), [verify-gate.md](verify-gate.md), [slsa-supply-chain.md](slsa-supply-chain.md), [`SECURITY.md`](../SECURITY.md) |
| Admission gate for compose deploys | [admit-gate.md](admit-gate.md) |
| Digest pinning | [pinning-doctrine.md](pinning-doctrine.md) |
| Label modes: opt-in, monitor-only, depends-on | [label-modes.md](label-modes.md) |
| Trust-label records and upgrading | [label-provenance.md](label-provenance.md) |
| Image cooldown | [cooldown.md](cooldown.md) |
| Read-only MCP server for AI agents | [mcp.md](mcp.md) |
| Platform support (tiers) | [platform-support.md](platform-support.md) |
| Coming from Watchtower or DIUN | [migrating-from-watchtower-diun.md](migrating-from-watchtower-diun.md) |
| Smoke-test playbook | [UAT.md](UAT.md) |
| Source adapters (Dockge, Komodo, Portainer, Unraid, Podman quadlets) | [adapters/](adapters/scan-sources.md) |

## Background reading (design rationale)

Short decision notes that explain why a feature works the way it does. The
README links to them; the behaviour they describe is documented above.

- [`design/decision-signature-verifier.md`](design/decision-signature-verifier.md)
- [`design/decision-progressive-enforcement.md`](design/decision-progressive-enforcement.md)
- [`design/decision-floating-tags.md`](design/decision-floating-tags.md)
- [`design/decision-admit-var-digest.md`](design/decision-admit-var-digest.md)
- [`design/decision-mcp-read-only.md`](design/decision-mcp-read-only.md)
- [`design/decision-testing-quality-tiers.md`](design/decision-testing-quality-tiers.md)

## Internal engineering notes

The rest of this directory is maintainer material, not user documentation. It
records how the project is planned, measured and decided, may be out of date,
and is not part of the published docs:

- the release plan (`v1-plan.md`) and the soak run notes (`soak.md`);
- performance audits and plans (`perf-*.md`, `perf/`);
- research and spikes (`mutation-testing-spike-*.md`, `verify-before-pull.md`);
- CI and release process notes (`ci/`, `release/`).

The decision notes above are the one exception. The rest stays in the repository for transparency. Do not rely on them for how
bulwark behaves; the user documentation above and the code are authoritative.
