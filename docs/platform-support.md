# Platform support

Bulwark recreates containers, restores data and rolls back unattended, so it
only promises what it can show evidence for. Platforms fall into three tiers.

| Tier | Platforms | Promise |
|---|---|---|
| 1 | Linux amd64, Docker Engine 25 or newer (API 1.44+), Compose v2, rootful Docker | Supported. Tested in CI (Ubuntu); the maintainer's pre-1.0 soak runs on TrueNAS SCALE. |
| 2 | Rootless Docker, arm64, Docker Desktop, OrbStack and Colima on macOS | Best effort. Bug reports are accepted, but these are not part of the regular test matrix. |
| 3 | Podman, Windows | Untested and unsupported. Bulwark refuses a runtime it does not recognise. |

## How bulwark talks to Docker

- **API version.** At startup bulwark asks the daemon for its API version and
  pins every call to it, the way the `docker` CLI does. It needs API 1.44
  (Docker Engine 25) or newer and refuses an older daemon with an error naming
  both versions. Against a daemon newer than the newest API bulwark has been
  tested with, it asks for that tested version instead.
- **Finding the daemon.** With `docker.host` empty (or no `--docker-host`),
  bulwark finds the connection like the `docker` CLI: `DOCKER_HOST`, then
  `DOCKER_CONTEXT` or the current context, then `/var/run/docker.sock`. See
  the README for the accepted forms, TLS options and the socket-proxy pattern.
- **Socket proxy.** If you put a proxy in front of the daemon, it must allow
  `GET /version` so this check can run.
- **Runtime check.** Bulwark accepts a daemon only if it identifies as a Docker
  Engine. A daemon that names Podman, or that does not report an Engine
  component, is refused at startup with an `unsupported container runtime`
  error. Podman's Docker-compatible API is close enough to look like it works
  and different enough in create defaults, health and network modes to break
  a rollback, so it is refused instead of half supported.

## Tier 1

Linux on amd64 with Docker Engine 25 or newer, Compose v2, and a rootful
daemon. The snapshot backends (ZFS, Btrfs, Restic) are unit-tested with a fake
command runner, not against real pools or repositories in CI; ZFS is
exercised for real by the maintainer's pre-1.0 soak on TrueNAS SCALE.

ZFS inside the container needs `/dev/zfs` passed as a device
and `zfs allow` delegation; see [DEPLOY.md](DEPLOY.md), Step 12.

## Tier 2

Expected to work, not guaranteed.

- **arm64.** The release image is built for linux/amd64 and linux/arm64, and
  CI builds both, but the end-to-end suite runs on amd64.
- **Rootless Docker.** The socket path and user namespaces differ from the
  rootful case, and the snapshot backends that need host devices or
  delegation (ZFS, Btrfs) may not be usable from a rootless daemon.
- **Docker Desktop, OrbStack, Colima.** These run the engine in a VM. Bind
  mounts and any snapshot target refer to paths inside that VM, so filesystem
  snapshots usually do not apply; container-level rollback does.

## Tier 3

- **Podman.** Refused at startup, as above. Bulwark's source adapters can pin
  images in Podman quadlet files, but bulwark does not drive a Podman engine.
- **Windows.** Not tested; the official image is Linux only.

If you hit a problem on a Tier 2 platform, open an issue with the output of
`bulwark version` and `docker version`.
