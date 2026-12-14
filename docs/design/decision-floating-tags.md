# Design note: floating tags are not automatically SAFE

Status: implemented (v1 unit U10g, finding H4 of the full-fleet sweep). Component: `internal/classifier` (`floating.go`), `internal/scanner` (version hand-off), `internal/registry` (`imageversion.go`).

## Problem

The scanner compares a container's tag with the same tag in the registry. When only the digest moves, the classifier reported `digest` ("rebuilt without a version bump"), which the default policy maps to SAFE.

That is true for a patch-precise tag such as `1.2.3`: a new digest there is a rebuild of the same release. It is false for a floating tag. `postgres:16`, `nextcloud:stable`, `node:lts` and `alpine:3.19` all move to new upstream releases under the same name. Before this change `nextcloud:stable` going from 29 to 30 was auto-applied as SAFE, migrated data in place, and passed health. A false SAFE is the failure bulwark exists to prevent.

## Decision

A tag is **patch-precise** only when it parses as a full `major.minor.patch` version whose suffix, if any, is made solely of recognised pre-release tokens (numbers, and `rc`, `alpha`, `beta`, `pre` carrying a number, as in `rc1` or `beta.2`) or a LinuxServer.io `-lsN` marker. Every other tag **floats**: `16`, `16.3`, `stable`, `lts`, `3.19-alpine`, `1.2.3-stable`, `1.2.3-alpine`, `1.2.3-foo`, `1.2.3-rc`, `sha-…`. An unrecognised suffix word is not proof of a fixed version, so it fails closed. `latest` keeps its own policy row and is unchanged.

A digest change on a floating tag is judged on evidence of what each digest contains: the `org.opencontainers.image.version` label in the image config of the running digest and the candidate digest. The scanner reads both from the registry. Every manifest, index and config body is checked against the digest that named it, so a registry cannot answer with a different image's version.

| Evidence | Kind | Risk |
|---|---|---|
| The tag pins no version number (`stable`, `lts`, `edge`, `develop`) | `digest` | the stricter of the Digest row and REVIEW, whatever the labels say |
| Both labels name the same version (same numeric core) **and** both labels are precise releases (at least three numeric components, optionally a leading `v` and a `-lsN` marker; two labels equal in text may also carry a pre-release suffix that the strict `major.minor.patch` grammar accepts) | `digest` (or `lsio-rebuild` for a trusted rebuilder) | the Digest policy row (default SAFE) |
| Same number of numeric components, at least two, all equal except the last, the last strictly greater, no suffix other than `-lsN`; with two components, only under a tag that pins exactly the first one | `patch` | the stricter of the Patch and Digest rows (default SAFE) |
| Anything else (including labels of the same core that are not both precise, whether equal or differing only in text, such as `2` on tag `2`, `2-ls5` → `2-ls6`, `v2` → `2`, `16.4` → `v16.4`, `16.4-ls1` → `16.4-ls2` on tag `16`, or `16.3` on tag `16.3`): a label missing or unreadable, non-numeric, a minor or major move, a downgrade, a change in component count, a pre-release or variant suffix, a label that contradicts the tag's own numeric prefix (`16` with `15.x`) | `digest` | the stricter of the Digest row and REVIEW |

The check fails closed: only the two shapes it can positively recognise are allowed through. Release-note keywords still ratchet the result upward afterwards, and stack and label overrides still apply on top. No policy row is ever lowered by this check.

`Classify` without evidence (the DIUN webhook and the `classify` CLI) treats every floating digest change as unproven, so it is REVIEW there too.

## Trade-offs

- **Named tags are never proven.** Docker copies `LABEL`s from the base image. An application that sets no version label of its own reports its base's version (for example `24.04`) on both digests while the application itself moves a major. A tag with no number gives nothing to check the label against, so `stable`, `lts`, `edge` and `develop` are always REVIEW.
- **Inherited labels on numbered tags.** The same inheritance can still fool a numbered tag when the base's version happens to start with the tag's number (an app tagged `24` built on a base labelled `24.04`). That is a residual risk; an operator who runs such an image sets `risk_override: review` for it.
- **Vague labels prove nothing.** A label as vague as the tag is equal on both digests while the release moves (tag `2`, label `2`, 2.1 to 2.5), so a rebuild counts only when both labels are precise (three or more numeric components), whether or not their text is identical. Images that label only `16.4` under `16` therefore stay REVIEW; that is the cost of not letting a publisher ship a minor move as SAFE.
- **Variant tags need a label too.** Because an unrecognised suffix floats, a digest change on `1.2.3-alpine` is SAFE only when both digests carry version labels that start with `1.2.3` and show the same version or a patch-only bump of a four-part version that extends it; without labels it is REVIEW. That trades some extra reviews for never trusting a suffix bulwark does not understand.
- **Two-component versions under a major tag count as patch-shaped.** PostgreSQL numbers its patch releases `16.3`, `16.4`, so `16.3` to `16.4` under the tag `16` must be a patch bump. A project that uses two components as `major.minor` under a major tag (Alpine's `3` moving `3.19` to `3.20`) gets the same answer. Under any other tag a two-component bump is unproven. An operator who wants stricter handling sets `risk_override: review` for that container or stack.
- **Many images carry no version label.** Docker Official Images (`postgres`, `nextcloud` and others) set no `org.opencontainers.image.version` label; they record the version only in an environment variable such as `PG_VERSION`. Their floating tags are therefore always REVIEW, including the `postgres:16` case above until a second evidence source exists. That is the intended fail-closed outcome and matches the maintainer's rule that an update that cannot be proven safe waits for review. For v1 there is no second evidence source: unlabelled images stay REVIEW, in line with the maintainer's scan-then-pin rule. After v1, reading the version from the image's environment (`PG_VERSION`, `NEXTCLOUD_VERSION`) or from release notes is a possible addition; it would be a separate classifier change with its own note.
- **Cost.** Version reads happen only for a floating tag with a pending digest change: up to three small registry reads per digest (index, platform manifest, config), two digests per container. Precise tags and unchanged digests cost nothing extra.
- **Platform choice.** For a multi-arch index the `linux/<bulwark's architecture>` entry is read, else the first real platform. The version label is normally the same on every platform of one index.
