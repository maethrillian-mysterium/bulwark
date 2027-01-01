# Releasing Bulwark

Bulwark verifies other people's images, so its own releases are signed,
carry an SBOM and have build provenance. Everything is produced by one
workflow, `.github/workflows/release.yml`, driven by
[`.goreleaser.yaml`](../../.goreleaser.yaml). No long-lived signing key
exists: signatures are keyless (Sigstore, using the workflow's OIDC identity).

## What a release contains

| Artefact | Where | Integrity |
|---|---|---|
| Container image, `linux/amd64` and `linux/arm64` | `ghcr.io/maethrillian-mysterium/bulwark:<version>` (also `:v<version>`) | cosign signature by digest, BuildKit SBOM and max-mode provenance attached to the image index, GitHub build provenance attestation |
| `bulwark_<version>_linux_amd64.tar.gz`, `..._linux_arm64.tar.gz` | GitHub release | listed in `checksums.txt`, GitHub build provenance attestation |
| `checksums.txt` | GitHub release | cosign bundle `checksums.txt.sigstore.json`, GitHub build provenance attestation |
| `<archive>.cyclonedx.json`, one per archive | GitHub release | listed in `checksums.txt` |

Each archive holds the `bulwark` binary (with the web dashboard embedded),
`LICENSE`, `NOTICE` and `README.md`. `bulwark version` prints the version, the
full commit SHA and the commit date.

Tag pushes (`v1.2.3` or `v1.2.3-rc.1`) produce all of the above. Pushes to
`main` update only the `:main` and `:edge` image tags. Image tags per event:

| Event | Image tags |
|---|---|
| Push to `main` | `main`, `edge` |
| Release candidate tag `v1.0.0-rc.1` | `1.0.0-rc.1`, `v1.0.0-rc.1` |
| Stable tag `v1.0.0` | `1.0.0`, `1.0`, `v1.0.0`, and `latest` if it is the highest stable version |

`:edge` is the tip of `main`: unreleased and not approved by anyone. `:latest`
is the newest stable release, never a release candidate. Before this rule
`:latest` followed `main`; it now stays where it was until `v1.0.0`. `:1.0`
floats over the patch releases of a stable minor line. Pin production to a versioned tag.

## The workflow

| Trigger | Jobs |
|---|---|
| Push of a `v*` tag (a real push only) | `preflight` and `image-scan`, then `build-and-push` (image) and, after `web`, `binaries` (archives and a **draft** GitHub release) |
| Push to `main` | `build-and-push` |
| Pull request touching `release.yml`, `.goreleaser.yaml`, the `install-release-tools` action, `Dockerfile`, `go.mod`, `web/package.json` or `web/package-lock.json` | `web`, then `dry-run` (same-repository PRs only; forks get no OIDC token) |
| `workflow_dispatch` from `main` or a branch (not a tag) | `web`, then `dry-run` |

A `workflow_dispatch` never publishes: `preflight`, `build-and-push` and
`binaries` require a push event, so dispatching with `--ref vX` or from `main`
cannot republish a tag or move `:main`, `:edge` or `:latest`.

The `web` job builds the dashboard bundle with only `contents: read` and no
OIDC token, and uploads it as an artifact; `binaries` and `dry-run` download it.
No job holding the OIDC token runs npm on the runner. (The image build runs
`npm ci` inside BuildKit, which has no access to the runner environment or the
OIDC request token.) Only GitHub-owned actions, `docker/*`
and `sigstore/cosign-installer` are used (the repository's Actions allow-list);
GoReleaser and syft are installed by the local composite action
`.github/actions/install-release-tools`, which verifies each tarball against a
sha256 hard-coded in the action.

`preflight` refuses a tag that is not `vMAJOR.MINOR.PATCH` or
`vMAJOR.MINOR.PATCH-rc.N`, whose commit is on neither `main` nor the tag's own
`release/MAJOR.MINOR` branch, or that has no `docs/release/notes/<tag>.md` or no
passed [trial scan](#trial-scan) of the same code. It also refuses every tag while
the `release` environment is missing or unprotected
(`scripts/check-release-environment.sh`). This guards against maintainer
mistakes only: whoever can push a tag controls the `release.yml` at that tag, so
the [tag ruleset](#tag-ruleset-maintainer-one-time) is the real control.

`image-scan` (`.github/workflows/image-scan.yml`) builds the image and scans it
with Grype. It fails on a HIGH or CRITICAL finding that has a fix and is not
accepted in [`.grype.yaml`](../../.grype.yaml), and a failed scan stops the
release before the approval prompts appear. It also runs daily and on pull
requests that change the image's inputs. It scans a separate build of the same
commit, not the published digest, and covers `linux/amd64` only.

## The dry run

The dry run proves the release machinery works before a tag exists. It builds
everything the real release builds and verifies it, but cannot publish: its
token has no `contents: write`, `packages: write` or `attestations: write`, the
image goes to a throwaway registry on `localhost:5000`, no GitHub release is
created and no GitHub provenance attestation is made (unreviewed code must not
get public provenance). It:

1. runs `goreleaser release --snapshot --clean` (binaries, archives,
   checksums, CycloneDX SBOMs and the keyless cosign bundle);
2. runs `cosign verify-blob --bundle` on `checksums.txt` with the exact
   signing identity of that run;
3. runs `sha256sum -c checksums.txt`;
4. checks every SBOM is CycloneDX;
5. extracts the `linux/amd64` binary and checks `bulwark version` shows the
   snapshot version, the full commit SHA and the UTC commit date;
6. builds the multi-arch image into the local registry with SBOM and max-mode
   provenance (stamped with the same snapshot version string and commit date
   as the binaries), signs it by digest, runs `cosign verify` with the exact
   identity, checks an SBOM and a provenance attestation exist for both platforms and that the image's
   `bulwark version` is stamped;
7. uploads `dist/` as the `release-dry-run` workflow artifact (kept 7 days).

Trigger it by opening a pull request that touches one of the release files, or
by running the workflow by hand from `main` or a branch (it is read-only, so
this is safe):

```sh
gh workflow run release.yml --ref my-branch
gh run watch
```

A pull request runs the `release.yml` of its own merge ref, so "cannot
publish" is a property of the reviewed workflow file, not of pull requests in
general: review changes to `release.yml` with that in mind.

On a pull request the signing identity ends in `@refs/pull/<N>/merge`; on a
dispatch it ends in `@refs/heads/<branch>`. Dry-run signatures are real
Sigstore signatures but belong to a throwaway ref, and nothing from a dry run
is a release.

## Scale and registry checks

rc.3 missed Docker Hub updates because a real engine names those images
differently than our tests did, and rc.4 used up Docker Hub's pull limit in one
scan of a large host. Three checks cover those two kinds of fault:

| Check | Finds | When |
|---|---|---|
| 300 containers against a registry that enforces Docker Hub's pull limit (`make check-pull-limit`) | a scan that uses more than half the limit, is refused, or misses an update | every pull request, in the required check `build & test` |
| `real-registry` workflow (`scripts/real-registry-check.sh`) | an engine or a registry that behaves differently than our tests | weekly, and by hand before a tag |
| [Trial scan](#trial-scan) | what only a large real host shows | before every tag; `preflight` refuses a tag without it |

### Trial scan

Before a tag, scan the maintainer's host with a build of the exact commit. The
scan only reads: no `--apply` and no `--notify`, and a copy of the data folder.

1. Build the commit and check that `bulwark version` prints its full SHA.
2. Read what is left of Docker Hub's limit, scan, and read it again:
   `bulwark scan --config <config> --data-dir <copy> --json`.
3. Compare the digests with the registries without bulwark, and count the
   updates there should be.
4. Commit the result as `docs/release/trials/<tag>.json`. The pull request that
   was tried is the best place, because the record is not code:

   ```json
   {
     "commit": "<full SHA that was tried>",
     "date": "2026-12-27",
     "result": "pass",
     "updates_expected": 62,
     "updates_found": 62,
     "refused_checks": 0,
     "docker_hub_pulls": 2
   }
   ```

`updates_expected` is the independent count. `refused_checks` counts the checks a
registry refused for its request limit (429), and `docker_hub_pulls` is how far
Docker Hub's remaining number fell. Put no host names, addresses or container
names in the file.

`scripts/check-trial-record.sh <tag> <commit>` accepts the record only if the
trial passed and nothing that ships differs between the tried commit and the
tagged one. Documents, tests, workflows, scripts, linter settings and the example
files may differ; anything else needs a new trial. The workflows include the
build recipe of the release, which the [dry run](#the-dry-run) tests, not the trial. A stable tag on the code of its release
candidate can therefore name the same tried commit. The trial does not cover the
Alpine packages in the image, which `image-scan` checks. The record is a
statement that is reviewed like code: the script cannot know that the scan was
really made.

## Cutting a release (maintainer)

Only the maintainer pushes release tags. For `v1.0.0-rc.1`:

1. **Preconditions.** Every pull request the release depends on is merged,
   `main` is green (CI, integration, workflow-lint, gitleaks) and a dry run on
   the current `main` content has passed (`gh workflow run release.yml --ref
   main`). The [trial scan](#trial-scan) of this code passed and its record is on
   `main`; `bash scripts/check-trial-record.sh v1.0.0-rc.1 <main-sha>` says so.
   The newest `real-registry` run is green and not older than the last change to
   the code (`gh workflow run real-registry.yml --ref main` starts one).
   `CHANGELOG.md` has the version's section and
   `docs/release/notes/v1.0.0-rc.1.md` exists on `main`. The latest `image-scan`
   run passed, and every entry in `.grype.yaml` still has a valid reason. A tag ruleset and the `release` environment (both below)
   must exist before the first tag.
2. **Tag the commit on `main`**, signed:

   ```sh
   git fetch origin main
   git tag -s v1.0.0-rc.1 <main-sha> -m "Bulwark v1.0.0-rc.1"
   git push origin v1.0.0-rc.1
   ```

3. **Watch the run** (`gh run watch`). `preflight` must pass first. Then
   approve the two `release` environment prompts (image, binaries) once the
   preflight result looks right. If it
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
the review finds a problem, do not reuse the tag: cut the next `-rc.N`. For a
stable tag, `:latest` and `:1.0` have already moved, so cut a patch release.
Delete a stable tag that never published an image, or it keeps lower versions
from taking `:latest`.

### Release branches

A tag may point at `main` or at `release/MAJOR.MINOR` for its own version
(`v1.0.1` at `release/1.0`, never at `release/1.1`). A release branch lets
`main` take new work while a release candidate soaks, and lets a patch ship
without it.

1. **Cut the branch** from the commit that is soaking, or from a later `main`
   commit whose only changes since are ones the soak rules allow
   ([what restarts the clock](../soak.md#what-restarts-the-clock)). A tag runs
   the workflows of its own commit, so the branch must contain the
   `release.yml` that accepts release branches.
2. **Protect it** before using it: a branch ruleset on `refs/heads/release/**`
   with the same rules as `main` (pull request required, the same required
   checks, no force push, no deletion).
3. **Fix on `main` first, then cherry-pick** with `git cherry-pick -x` through a
   pull request to the release branch. Take only fixes, release notes and the
   changelog section. If `main` no longer has the broken code, fix it on the
   release branch and say so in the pull request.
4. **Tag the release branch.** Preconditions and steps are the ones above, read
   with the release branch in place of `main`. Copy the changelog section and
   release notes back to `main` afterwards.

Pull requests to `release/**` run the same checks as pull requests to `main`. A
push there runs nothing and publishes no image, so keep the "branch must be up
to date" rule on. Before tagging, run the lanes that otherwise run only on `main`
or on a schedule:

```sh
gh workflow run release.yml --ref release/1.0      # dry run
gh workflow run integration.yml --ref release/1.0
gh workflow run expanded.yml --ref release/1.0     # govulncheck, fuzzing
gh workflow run image-scan.yml --ref release/1.0   # also weekly during a soak
gh workflow run real-registry.yml --ref release/1.0
```

### Tag ruleset (maintainer, one-time)

Before the first tag, the maintainer creates a ruleset on `refs/tags/v*` so
only the maintainer can create, update or delete release tags (repository
admin role, id 5, bypasses always). This is a one-time step and needs admin
rights; run it with an authenticated `gh`:

```sh
gh api -X POST repos/maethrillian-mysterium/bulwark/rulesets --input - <<'JSON'
{
  "name": "release tags",
  "target": "tag",
  "enforcement": "active",
  "conditions": { "ref_name": { "include": ["refs/tags/v*"], "exclude": [] } },
  "rules": [ { "type": "creation" }, { "type": "update" }, { "type": "deletion" } ],
  "bypass_actors": [
    { "actor_id": 5, "actor_type": "RepositoryRole", "bypass_mode": "always" }
  ]
}
JSON
```

### The release environment (maintainer, one-time)

The jobs that publish on a tag push, `build & push image` and `binaries &
draft release`, reference a GitHub environment named `release`. Environment
protection rules are enforced by GitHub, outside the workflow file, so a
tag run cannot publish until the maintainer approves each of those two jobs.
Tag runs therefore show two approval prompts: one for the image job, one for
the binaries job.

The environment is used only on real tag runs:

- `binaries` already runs only for pushed `v*` tags, so it names `release`
  unconditionally.
- `build & push image` also runs on pushes to `main` (to update `:main` and
  `:edge`). It uses `environment: ${{ startsWith(github.ref,
  'refs/tags/v') && 'release' || '' }}`, so a main push gets an empty
  environment name, which means no environment and no approval. GitHub's
  documentation allows an expression for `environment.name` but does not
  state what an empty result means; the empty-string-means-none behaviour is
  relied on from practice. If a main push ever fails with an environment
  error, split the tag path into its own job rather than approving every
  main push.
- The pull request and `workflow_dispatch` dry run jobs never reference the
  environment, so they neither wait nor fail.

The keyless cosign certificate identity is the workflow path plus ref
(`.../release.yml@refs/tags/<tag>`) and the OIDC issuer. An environment does
not change either, so the verification commands below are unchanged. (The
OIDC token gains an `environment` claim, which the identity does not pin.)

Agents and workflow tokens get 403 on environment administration, so the
maintainer creates it by hand. GitHub creates a missing environment with no
protection when a job names it, so `preflight` checks it first, in a job that
names no environment. It refuses the tag unless the environment has a required
reviewer, no administrator bypass and a selected branches and tags policy. It
does not check who the reviewer is or that the only rule is the tag `v*`. The
check runs once per tag run: do not delete or weaken the environment and then
use "Re-run failed jobs" on an old run, which would not repeat it.

Settings (repository Settings > Environments > New environment):

| Setting | Value |
| --- | --- |
| Name | `release` |
| Required reviewers | `ranklancer` |
| Prevent self-review | OFF. The maintainer is the only reviewer and the person who pushed the tag; with it ON nobody could ever approve a release. The gate is a deliberate second look, not a second person. |
| Deployment branches and tags | Selected branches and tags; one rule: tag `v*`. No branch rules. |
| Allow administrators to bypass configured protection rules | OFF. `preflight` refuses the tag if it is on. |
| Environment secrets and variables | None. The jobs use only the workflow token and OIDC. |

Equivalent commands with an authenticated `gh` (admin rights):

```sh
gh api -X PUT repos/maethrillian-mysterium/bulwark/environments/release --input - <<'JSON'
{
  "prevent_self_review": false,
  "can_admins_bypass": false,
  "reviewers": [ { "type": "User", "id": 43620530 } ],
  "deployment_branch_policy": { "protected_branches": false, "custom_branch_policies": true }
}
JSON
gh api -X POST repos/maethrillian-mysterium/bulwark/environments/release/deployment-branch-policies \
  -f name='v*' -f type=tag
```

`can_admins_bypass` is `false` so that repository admins cannot skip the
required-reviewer approval or the tag-only deployment rule.

Check with `gh api repos/maethrillian-mysterium/bulwark/environments/release`: the
`protection_rules` must list `required_reviewers` and `branch_policy`. Pipe
the same output into `bash scripts/check-release-environment.sh` to run the
check `preflight` runs.

## Verifying a release

Replace `v1.0.0-rc.3` and the image digest with your own. The identity is
exact: the release workflow, at the tag. `gh attestation verify` needs
`gh auth login` first; `--cert-identity` pins the exact workflow and tag
(it replaces `--signer-workflow`, which cannot be combined with it).

`v1.0.0-rc.1` and `v1.0.0-rc.2` were published before the repository moved.
Their images stay at `ghcr.io/ranklancer/bulwark` and their signatures carry
the old identity permanently. To verify one, put `ranklancer` in place of
`maethrillian-mysterium` in the image path and in every certificate identity
below.

### Container image

```sh
IMAGE=ghcr.io/maethrillian-mysterium/bulwark
TAG=v1.0.0-rc.3
DIGEST="$(docker buildx imagetools inspect "$IMAGE:${TAG#v}" --format '{{ .Manifest.Digest }}')"

cosign verify \
  --certificate-identity "https://github.com/maethrillian-mysterium/bulwark/.github/workflows/release.yml@refs/tags/$TAG" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  "$IMAGE@$DIGEST"

gh attestation verify "oci://$IMAGE@$DIGEST" -R maethrillian-mysterium/bulwark \
  --cert-identity "https://github.com/maethrillian-mysterium/bulwark/.github/workflows/release.yml@refs/tags/$TAG"
```

A release is tagged both `1.0.0-rc.3` and `v1.0.0-rc.3` (the image tag set
includes the plain semver tag and the git tag as is). Tags can be moved, so
pin the verified digest (`image: ghcr.io/maethrillian-mysterium/bulwark@sha256:...`) in
your compose file rather than a tag.

### Release archives

Download the assets from the release page into an empty directory, then:

```sh
TAG=v1.0.0-rc.3

# 1. The checksums file was signed by the release workflow at this tag.
cosign verify-blob \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity "https://github.com/maethrillian-mysterium/bulwark/.github/workflows/release.yml@refs/tags/$TAG" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  checksums.txt

# 2. Your downloads match the signed checksums.
sha256sum -c checksums.txt --ignore-missing

# 3. Build provenance for an archive.
gh attestation verify bulwark_1.0.0-rc.3_linux_amd64.tar.gz -R maethrillian-mysterium/bulwark \
  --cert-identity "https://github.com/maethrillian-mysterium/bulwark/.github/workflows/release.yml@refs/tags/$TAG"

# 4. The SBOM is CycloneDX.
jq -e '.bomFormat == "CycloneDX"' bulwark_1.0.0-rc.3_linux_amd64.tar.gz.cyclonedx.json
```

`cosign verify` and `verify-blob` need cosign v3 or newer, which reads the
Sigstore bundle format.

## Verifying the tag signature

Release tags are SSH-signed by the maintainer. The trusted keys are committed
in `.github/allowed_signers` (the directory that already holds repository
trust configuration such as workflows; git itself does not care where the
file lives). After cloning:

```sh
git fetch --tags
git -c gpg.format=ssh -c gpg.ssh.allowedSignersFile=.github/allowed_signers \
  -c gpg.ssh.revocationFile=.github/revoked_signers \
  tag -v v1.0.0-rc.1
```

Expect a `Good "git" signature for 43620530+ranklancer@users.noreply.github.com`
line naming one of the fingerprints in the table below. git does not compare the
principal with the tagger email, so check yourself that the line names
`43620530+ranklancer@users.noreply.github.com`. Take both files from a commit
you already trust, not from the tag being checked.

`.github/revoked_signers` lists compromised public keys, one per line;
ssh-keygen ignores blank lines and lines starting with `#`. It currently
holds only comments, so no key is revoked.

The `allowed_signers` options are comma-separated with no spaces:
`namespaces="git"` restricts the key to git signatures, and `valid-after` and
`valid-before` are `YYYYMMDD` dates; a trailing `Z` means UTC, otherwise the
verifier's local time is used. git passes the tagger timestamp from the tag
object to ssh-keygen as the verification time, and the signer chooses that
timestamp. The window is therefore a hygiene and rotation aid, not a security
control: tags signed inside the window keep verifying after `valid-before`
passes, and an attacker holding the key can backdate a tag into the window.
Only `.github/revoked_signers` actually stops a key from verifying.

## Signing key lifecycle

The maintainer signs from two machines, each with its own key. Both are valid;
the laptop key does not replace the first one.

| Item | Desktop key | Laptop key |
| --- | --- | --- |
| Type and fingerprint | ed25519, `SHA256:L4xw6h8NPTSgS5O63JveesZVb+xtETb+TaBdF5FlBZg` | ed25519, `SHA256:/XQqZYsZYBRDtmbIeOc9BIYvdKpWhkisSUbZ+/ZxcBQ` |
| First tag | `v1.0.0-rc.1` | `v1.0.0-rc.3` |
| Valid from | 2026-12-01 (UTC) | 2026-12-27 (UTC) |
| Valid before | 2027-12-31 (UTC, start of the day) | 2027-12-31 (UTC, start of the day) |
| Source | Extracted from the SSH signature of the published tag `v1.0.0-rc.1`, which GitHub marks Verified | Public key read on the laptop and matched to the signing key on the maintainer's GitHub account |

Review both well before they expire.

**Maintainer, please confirm:** both fingerprints must match your SSH
signing keys on GitHub (Settings > SSH and GPG keys, type "Signing Key"). If
one does not, stop and fix `.github/allowed_signers` before the next tag.

Because the window is checked against the signer-chosen tagger date, expiry
does not break verification of old tags, and no workaround is needed. Rotate
before `valid-before` anyway so new tags are signed with a fresh key.

### Rotation

1. Generate the new key on a hardware token or another secure host
   (`ssh-keygen -t ed25519`). The private key never enters this repository
   or CI.
2. Add the public key to GitHub as a **Signing Key**.
3. In one pull request: add a new line to `.github/allowed_signers` with
   `valid-after` set to the first day of use, and set `valid-before` on the
   old line to the changeover date (hygiene only, see above). Never delete
   old lines, so old tags keep verifying.
4. Merge before the next tag, then configure `user.signingkey` for the new
   key and sign the next tag with it.
5. Remove the old key from GitHub only after the new key has signed a tag
   that shows Verified. (Removing a key changes how GitHub displays tags it
   signed.)

### Revocation (suspected compromise)

Setting `valid-before` is not a revocation: the attacker chooses the tagger
date, so a backdated tag still falls inside the window.

1. In a pull request, add the compromised public key (`<type> <base64>`, one
   per line) to `.github/revoked_signers`. Keep its line in
   `allowed_signers` unchanged, and add the fingerprint, the date and what is
   known to a short revocation note under `docs/release/`.
2. Verify the effect: `git -c gpg.format=ssh
   -c gpg.ssh.allowedSignersFile=.github/allowed_signers
   -c gpg.ssh.revocationFile=.github/revoked_signers tag -v <tag>` must now
   fail for any tag signed by that key.
3. Remove the key from GitHub Settings > SSH and GPG keys at once. GitHub's
   Verified badge for tags signed by that key changes as a result.
4. Do not re-tag or move published tags. Publish a notice (GitHub security
   advisory or release notes) naming the affected tags, and cut a fresh
   release with the replacement key through the rotation steps above.
5. Releases stay independently verifiable through the keyless Sigstore
   signatures and the build-provenance attestations. Both are bound to the
   workflow identity, not to the tag key.

### Vigilant mode

Turn on GitHub vigilant mode (Settings > SSH and GPG keys > Flag unsigned
commits as unverified) so any commit or tag that claims the maintainer's
identity without a valid signature is visibly marked. Caveat: squash and
merge commits created by GitHub's web UI are signed by GitHub's own key, so
they still show Verified; they are not signed by the maintainer's key and do
not verify against `allowed_signers`.

## Pinned tool versions

| Tool | Version | Where set |
|---|---|---|
| Go | the `toolchain` line in `go.mod` | `go-version-file` / Dockerfile build arg |
| GoReleaser | v2.20.6 | `.github/actions/install-release-tools` (version and sha256) |
| syft | v1.57.2 | `.github/actions/install-release-tools` (version and sha256) |
| Grype | v0.124.0 | `.github/workflows/image-scan.yml` (version and sha256; the database is always current) |
| cosign | the `cosign-installer` default (v3.x) | `sigstore/cosign-installer` pin in `release.yml` |
| Node | 22 | `release.yml`, for the web bundle |
| BuildKit | v0.35.2, by digest | `release.yml` `driver-opts` (bumped by hand; Renovate does not see it) |
| BuildKit SBOM scanner | docker/buildkit-syft-scanner 1.13.0, by digest | `release.yml` `sbom:` (bumped by hand) |

Every action in the workflow is pinned to a full commit SHA with a version
comment. Renovate proposes bumps. To bump GoReleaser or syft, change the
version and the sha256 in the composite action together, taking the sha256 from
the project's published checksums file.

## Troubleshooting

- **`preflight` says the commit is on neither `origin/main` nor the release
  branch.** The tag points at some other branch, at another version's release
  branch, or at rewritten history. Delete the tag and retag the right commit.
- **`goreleaser` complains about a dirty tree.** Something other than the
  placeholder `internal/api/ui-react/dist/index.html` changed during the build.
  The workflow hides that one file with `git update-index --skip-worktree`.
- **`gh attestation verify` fails right after the run.** Attestations can take
  a minute to become queryable; retry.
