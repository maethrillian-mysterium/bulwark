# Releasing Bulwark

Bulwark verifies other people's images, so its own releases are signed,
carry an SBOM and have build provenance. Everything is produced by one
workflow, `.github/workflows/release.yml`, driven by
[`.goreleaser.yaml`](../../.goreleaser.yaml). No long-lived signing key
exists: signatures are keyless (Sigstore, using the workflow's OIDC identity).

## What a release contains

| Artefact | Where | Integrity |
|---|---|---|
| Container image, `linux/amd64` and `linux/arm64` | `ghcr.io/ranklancer/bulwark:<version>` | cosign signature by digest, BuildKit SBOM and max-mode provenance attached to the image index, GitHub build provenance attestation |
| `bulwark_<version>_linux_amd64.tar.gz`, `..._linux_arm64.tar.gz` | GitHub release | listed in `checksums.txt`, GitHub build provenance attestation |
| `checksums.txt` | GitHub release | cosign bundle `checksums.txt.sigstore.json`, GitHub build provenance attestation |
| `<archive>.cyclonedx.json`, one per archive | GitHub release | listed in `checksums.txt` |

Each archive holds the `bulwark` binary (with the web dashboard embedded),
`LICENSE`, `NOTICE` and `README.md`. `bulwark version` prints the version, the
full commit SHA and the commit date.

Tag pushes (`v1.2.3` or `v1.2.3-rc.1`) produce all of the above. Pushes to
`main` update only the `:main` and `:latest` image tags.

## The workflow

| Trigger | Jobs |
|---|---|
| Push of a `v*` tag | `preflight`, then `build-and-push` (image) and `binaries` (archives and a **draft** GitHub release) |
| Push to `main` | `build-and-push` |
| Pull request touching `release.yml`, `.goreleaser.yaml`, `Dockerfile` or `go.mod` | `dry-run` (same-repository PRs only; forks get no OIDC token) |
| `workflow_dispatch` from a branch other than `main` | `dry-run` |

`preflight` refuses a tag that is not `vMAJOR.MINOR.PATCH` or
`vMAJOR.MINOR.PATCH-rc.N`, whose commit is not an ancestor of `origin/main`,
or that has no `docs/release/notes/<tag>.md`.

## The dry run

The dry run proves the release machinery works before a tag exists. It builds
everything the real release builds and verifies it, but cannot publish: its
token has no `contents: write` or `packages: write`, the image goes to a
throwaway registry on `localhost:5000` and no GitHub release is created. It:

1. runs `goreleaser release --snapshot --clean` (binaries, archives,
   checksums, CycloneDX SBOMs and the keyless cosign bundle);
2. runs `cosign verify-blob --bundle` on `checksums.txt` with the exact
   signing identity of that run;
3. runs `sha256sum -c checksums.txt`;
4. checks every SBOM is CycloneDX;
5. extracts the `linux/amd64` binary and checks `bulwark version` shows the
   snapshot version and the full commit SHA;
6. attests the archives and checks them with `gh attestation verify`;
7. builds the multi-arch image into the local registry with SBOM and max-mode
   provenance, signs it by digest, runs `cosign verify` with the exact
   identity, checks an SBOM exists for both platforms and that the image's
   `bulwark version` is stamped;
8. uploads `dist/` as the `release-dry-run` workflow artifact (kept 7 days).

Trigger it by opening a pull request that touches one of the release files, or
by running the workflow by hand from a branch:

```sh
gh workflow run release.yml --ref my-branch
gh run watch
```

On a pull request the signing identity ends in `@refs/pull/<N>/merge`; on a
dispatch it ends in `@refs/heads/<branch>`. Dry-run signatures are real
Sigstore signatures but belong to a throwaway ref, and nothing from a dry run
is a release.

## Cutting a release (maintainer)

Only the maintainer pushes release tags. For `v1.0.0-rc.1`:

1. **Preconditions.** Every pull request the release depends on is merged,
   `main` is green (CI, integration, workflow-lint, gitleaks) and a dry run on
   the current `main` content has passed. `CHANGELOG.md` has the version's
   section and `docs/release/notes/v1.0.0-rc.1.md` exists on `main`.
2. **Tag the commit on `main`**, signed:

   ```sh
   git fetch origin main
   git tag -s v1.0.0-rc.1 <main-sha> -m "Bulwark v1.0.0-rc.1"
   git push origin v1.0.0-rc.1
   ```

3. **Watch the run** (`gh run watch`). `preflight` must pass first. If it
   fails, delete the tag locally and on the remote, fix the cause and tag
   again; nothing was published.
4. **Review the draft release** on GitHub: the notes, the assets (two
   archives, two SBOMs, `checksums.txt`, `checksums.txt.sigstore.json`) and,
   from a clean directory, the verification commands below against the new
   tag.
5. **Publish the draft.** Published releases are immutable: assets and tag
   cannot be changed afterwards, so a mistake means a new tag. A tag with a
   `-rc.N` suffix is marked as a pre-release automatically.

The image is pushed by the tag run itself, before the draft is reviewed. If
the review finds a problem, do not reuse the tag: cut the next `-rc.N`.

## Verifying a release

Replace `v1.0.0-rc.1` and the image digest with your own. The identity is
exact: the release workflow, at the tag.

### Container image

```sh
IMAGE=ghcr.io/ranklancer/bulwark
TAG=v1.0.0-rc.1
DIGEST="$(docker buildx imagetools inspect "$IMAGE:${TAG#v}" --format '{{ .Manifest.Digest }}')"

cosign verify \
  --certificate-identity "https://github.com/ranklancer/bulwark/.github/workflows/release.yml@refs/tags/$TAG" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  "$IMAGE@$DIGEST"

gh attestation verify "oci://$IMAGE@$DIGEST" -R ranklancer/bulwark \
  --signer-workflow ranklancer/bulwark/.github/workflows/release.yml
```

Image tags are `1.0.0-rc.1` (no leading `v`). Pin the digest in your compose
file once verified.

### Release archives

Download the assets from the release page into an empty directory, then:

```sh
TAG=v1.0.0-rc.1

# 1. The checksums file was signed by the release workflow at this tag.
cosign verify-blob \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity "https://github.com/ranklancer/bulwark/.github/workflows/release.yml@refs/tags/$TAG" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  checksums.txt

# 2. Your downloads match the signed checksums.
sha256sum -c checksums.txt --ignore-missing

# 3. Build provenance for an archive.
gh attestation verify bulwark_1.0.0-rc.1_linux_amd64.tar.gz -R ranklancer/bulwark \
  --signer-workflow ranklancer/bulwark/.github/workflows/release.yml

# 4. The SBOM is CycloneDX.
jq -e '.bomFormat == "CycloneDX"' bulwark_1.0.0-rc.1_linux_amd64.tar.gz.cyclonedx.json
```

`cosign verify` and `verify-blob` need cosign v3 or newer, which reads the
Sigstore bundle format.

## Pinned tool versions

| Tool | Version | Where set |
|---|---|---|
| Go | the `toolchain` line in `go.mod` | `go-version-file` / Dockerfile build arg |
| GoReleaser | v2.20.6 | `release.yml` (`goreleaser-action` `version:`) |
| syft | v1.57.2 | `release.yml` (`download-syft` `syft-version:`) |
| cosign | the `cosign-installer` default (v3.x) | `sigstore/cosign-installer` pin in `release.yml` |
| Node | 22 | `release.yml`, for the web bundle |

Every action in the workflow is pinned to a full commit SHA with a version
comment. Renovate proposes bumps; change `goreleaser-action` and the
`version:` input together.

## Troubleshooting

- **`preflight` says the commit is not an ancestor of `origin/main`.** The tag
  points at a commit that is not on `main` (a branch commit or a rewritten
  history). Delete the tag and retag a `main` commit.
- **`goreleaser` complains about a dirty tree.** Something other than the
  placeholder `internal/api/ui-react/dist/index.html` changed during the build.
  The workflow hides that one file with `git update-index --skip-worktree`.
- **`gh attestation verify` fails right after the run.** Attestations can take
  a minute to become queryable; retry.
