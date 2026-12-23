# Deploying Bulwark

This guide walks through standing up Bulwark on your own host, behind a
reverse proxy with a hostname like `bulwark.example.com`. Examples use the
RFC documentation domain throughout — when you adopt this on your network,
substitute your real hostname in your *own* untracked files.

> The Bulwark project itself never commits real hostnames or IPs (see the
> [PII rule](../CONTRIBUTING.md)). Keep your real values out of any file
> tracked in version control.

> ### ⚠ Docker socket = root on the host
>
> Bulwark reads (and, with `--apply`, writes) `/var/run/docker.sock`.
> Anyone who can reach Bulwark's `--apply` path effectively has root on
> the host: they can recreate any container with any image. Treat the
> Bulwark listener accordingly:
>
> - Bind to `127.0.0.1` and put a TLS-terminating reverse proxy in front,
>   OR bind to a private LAN address that no untrusted network can reach.
> - Configure `api.auth.type: forward-proxy` (Authelia/Authentik) or at
>   minimum `bearer` with a strong shared secret.
> - Leave the built-in per-IP rate limiter on (it is always enabled and not
>   configurable) so a leaked bearer can't be used to hammer the daemon.
> - Run Bulwark with `cap_drop: ALL` and `no-new-privileges:true` so a
>   process compromise doesn't escape its own container.
>
> The same property is true of every other Docker-update tool — it's
> fundamental to the role, not specific to Bulwark — but worth saying
> out loud.

---

## Topology

The recommended deployment mounts Bulwark in your existing Docker host
alongside the containers it manages, behind your existing reverse proxy:

```
┌──────────────┐   https://bulwark.example.com    ┌──────────────────┐
│  browser /   │ ───────────────────────────────▶ │ reverse proxy    │
│  cron / curl │                                  │ (Traefik/nginx)  │
└──────────────┘                                  └────────┬─────────┘
                                                           │
                                                  http://bulwark:8080
                                                           │
                                                  ┌────────▼─────────┐
                                                  │  bulwark         │
                                                  │  ─ scan loop     │
                                                  │  ─ DIUN webhook  │
                                                  │  ─ /api/v1/*     │
                                                  │  ─ dashboard     │
                                                  └────────┬─────────┘
                                                           │ /var/run/docker.sock
                                                  ┌────────▼─────────┐
                                                  │  Docker daemon   │
                                                  └──────────────────┘
```

The dashboard, the API, and the DIUN webhook receiver all share the same
port. There's no separate UI service to deploy.

---

## Step 1 — host filesystem layout

```sh
mkdir -p /opt/bulwark/{config,data,hooks}
```

Place a config file at `/opt/bulwark/config/bulwark.yaml` (start from
[`configs/bulwark.example.yaml`](../configs/bulwark.example.yaml) and trim
to what you need). Persist a strong DIUN/API token in a `.env` file
alongside, e.g.:

```sh
# /opt/bulwark/.env  (DO NOT commit this file)
BULWARK_VERSION=<release tag>    # pin the image; never :latest
BULWARK_DIUN_TOKEN=$(openssl rand -hex 32)
BULWARK_HASS_TOKEN=...           # if you wired Home Assistant
BULWARK_SLACK_WEBHOOK=...        # if you wired Slack
```

Both files are referenced by the YAML's `${VAR}` placeholders so secrets
never appear in tracked config.

---

## Step 2 — docker compose

```yaml
# /opt/bulwark/docker-compose.yaml
services:
  bulwark:
    image: ghcr.io/maethrillian-mysterium/bulwark:${BULWARK_VERSION}   # pin in .env (never :latest)
    container_name: bulwark
    restart: unless-stopped
    # Longer than bulwark's longest update step; see "Deployment notes" below.
    stop_grace_period: 35m
    command:
      - run
      - --config=/config/bulwark.yaml
      - --data-dir=/data
      - --listen=:8080
      - --scan-interval=6h
      # add --apply only when you're ready to let Bulwark recreate containers
      # add --no-fetch-notes if you don't want GitHub release-notes lookups
    env_file:
      - .env
    environment:
      - TZ=UTC
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
      - ./config:/config:ro
      - ./data:/data
      - ./hooks:/hooks:ro
    security_opt:
      - no-new-privileges:true
    cap_drop:
      - ALL
    # No public ports — the reverse proxy reaches Bulwark over the Docker
    # network. Add `ports: ["8080:8080"]` if you want to expose it directly.
    networks:
      - proxy

networks:
  proxy:
    external: true
```

This minimal file mounts the raw Docker socket. The recommended setup puts a
socket proxy in front of the daemon so bulwark never sees the raw socket: see
[`docker-compose.example.yaml`](../docker-compose.example.yaml) and
[Deployment notes](#deployment-notes).

If you don't already have a `proxy` network, create one with
`docker network create proxy`, attach your reverse proxy to it, and
attach Bulwark too.

---

## Step 3 — reverse proxy

### Traefik (label-based routing)

Add to the `bulwark` service in `docker-compose.yaml`:

```yaml
    labels:
      - "traefik.enable=true"
      - "traefik.http.routers.bulwark.rule=Host(`bulwark.example.com`)"
      - "traefik.http.routers.bulwark.entrypoints=websecure"
      - "traefik.http.routers.bulwark.tls.certresolver=lan"     # your resolver
      - "traefik.http.services.bulwark.loadbalancer.server.port=8080"
```

For LAN-only deployments (no public-internet exposure), use a self-signed
cert resolver or Traefik's built-in `tls=true` without a resolver — the
browser warning is harmless on a trusted network.

### nginx

```nginx
# /etc/nginx/sites-enabled/bulwark
server {
  listen 443 ssl http2;
  server_name bulwark.example.com;

  # Substitute your cert path
  ssl_certificate     /etc/ssl/private/bulwark.crt;
  ssl_certificate_key /etc/ssl/private/bulwark.key;

  # Restrict to LAN
  allow 192.0.2.0/24;       # replace with your LAN range
  deny  all;

  location / {
    proxy_pass         http://127.0.0.1:8080;
    proxy_http_version 1.1;
    proxy_set_header   Host $host;
    proxy_set_header   X-Real-IP $remote_addr;
    proxy_set_header   X-Forwarded-Proto $scheme;
  }
}
```

### Caddy

```
bulwark.example.com {
  @lan remote_ip 192.0.2.0/24
  handle @lan {
    reverse_proxy bulwark:8080
  }
  respond 403
}
```

---

## Step 4 — start the daemon

```sh
cd /opt/bulwark
docker compose up -d
docker compose logs -f bulwark
```

Expected log lines on a healthy startup:

```
serve: ready  addr=:8080 docker=true notifiers=N store=true schedule=6h0m0s
api:   listening  addr=:8080
run/scheduler: tick complete  duration=...
```

The first scan runs immediately; subsequent scans follow `--scan-interval`
or `--cron` if you configured one.

---

## Step 5 — verify

Open `https://bulwark.example.com/` in a browser. The dashboard renders
three sections (pending decisions, recent scans, dedup state). Paste your
DIUN/API token into the field at the top and click Save.

From a shell:

```sh
TOKEN=...        # the token you put in .env
HOST=bulwark.example.com

curl -s "https://$HOST/healthz"
curl -sH "Authorization: Bearer $TOKEN" "https://$HOST/api/v1/scans?limit=5" | jq
curl -sH "Authorization: Bearer $TOKEN" "https://$HOST/api/v1/queue" | jq
```

To scan now but apply only to some images, name them (`repository` or
`repository:tag`, comma-separated or repeated, at most 32; anything that is
not a valid reference is a 400):

```sh
curl -sX POST -H "Authorization: Bearer $TOKEN" \
  "https://$HOST/api/v1/scans?image=ghcr.io/example/app,registry.example.com/team/db:16"
# 202 {"scheduled":true,"images":["ghcr.io/example/app","registry.example.com/team/db:16"]}
```

The cycle still scans every container (history stays correct); only the apply
step is limited to containers whose image repository matches, and whose tag
matches when you gave one. Failing closed, a selected container is
stack-skipped (and notified as such) whenever an unselected peer in its compose
project or `bulwark.depends-on` set (either direction) is failed-held,
restarting, or has an update a full cycle might apply: the trust gate, labels
and snapshot target of an unselected container are not evaluated, so Bulwark
cannot know that it would not hold. Select the whole stack, or let the next
full cycle handle it. A POST with no query is unchanged. Any query parameter
other than `image` (a typo such as `?images=` or `?Image=`) is a 400: it never
silently runs a full cycle. Same auth and CSRF rules as a plain trigger.

Then walk the [UAT smoke-test playbook](UAT.md) — sections 1 through 9 are
read-only; sections 10–12 are destructive (`--apply`) and should be run
against a throwaway test container first.

---

## Step 6 — SSO + MFA via forward-proxy auth (recommended)

Bulwark does **not** ship with built-in OIDC, SAML, or MFA. The homelab-
friendly answer is to put a reverse proxy in front that terminates auth
and forwards an `Authorization` decision to Bulwark via headers. Authelia,
Authentik, Pomerium, oauth2-proxy, and Cloudflare Access all support this
pattern; they all give you OIDC and SSO, and Authelia / Authentik give
you TOTP / WebAuthn / push MFA out of the box.

### Bulwark side

```yaml
# in your bulwark.yaml
api:
  auth:
    type: forward-proxy
    trusted_proxies:
      - 192.0.2.0/24       # CIDR your reverse proxy connects from
    user_header:    Remote-User       # what Authelia / Authentik / oauth2-proxy set
    groups_header:  Remote-Groups
    required_group: ops               # optional — only ops can see Bulwark
```

Requests from outside the trusted CIDR are rejected with 403 before the
headers are even read. That's the property that makes header-spoofing
attacks fail closed.

### Authelia (Traefik forward-auth middleware)

```yaml
# Traefik labels on the Bulwark service
- "traefik.http.routers.bulwark.middlewares=authelia@docker"
- "traefik.http.middlewares.authelia.forwardauth.address=http://authelia:9091/api/verify?rd=https%3A%2F%2Fauth.example.com"
- "traefik.http.middlewares.authelia.forwardauth.trustForwardHeader=true"
- "traefik.http.middlewares.authelia.forwardauth.authResponseHeaders=Remote-User,Remote-Groups,Remote-Name,Remote-Email"
```

Then in your Authelia `configuration.yml`:

```yaml
access_control:
  default_policy: deny
  rules:
    - domain: bulwark.example.com
      policy: two_factor          # require TOTP/WebAuthn for Bulwark
      subject: "group:ops"        # gate to a group (matches required_group)
```

### Authentik (proxy outpost)

Create an "Application" with provider type "Proxy" (Forward auth single
application). Set the External Host to `https://bulwark.example.com`. The
outpost's Traefik integration emits the `X-Authentik-User` /
`X-Authentik-Groups` headers — point Bulwark at them:

```yaml
# bulwark.yaml
api:
  auth:
    type: forward-proxy
    trusted_proxies:
      - 192.0.2.0/24
    user_header:    X-Authentik-Username
    groups_header:  X-Authentik-Groups
```

### oauth2-proxy

```yaml
# bulwark.yaml — defaults already match oauth2-proxy
api:
  auth:
    type: forward-proxy
    trusted_proxies:
      - 192.0.2.0/24
    user_header:    X-Auth-Request-User
    groups_header:  X-Auth-Request-Groups
```

`oauth2-proxy` itself is configured in front of the reverse proxy with
your IdP of choice (Google, GitHub, Okta, Keycloak, etc.).

### Audit trail

When forward-proxy auth is configured, every approval recorded via
`POST /api/v1/queue` (or the Approve / Reject buttons in the dashboard)
is bound to the digest the reviewer saw (a decision must send it as
`registry_digest`, and is refused with 409 if a newer image appeared under the
tag since) and captures the user from the proxy's identity header — so a
`bulwark queue list` query later shows who approved what:

```sh
$ bulwark queue list --data-dir /opt/bulwark/data --json | jq '.[0]'
{
  "container": "sonarr",
  "decision":  "approved",
  "decided_by": "alice",       # came from Remote-User
  "decided_at": "2026-05-02T15:30:00Z",
  "note":       "tested in dev"
}
```

---

## Step 7 — point DIUN at Bulwark (optional)

If you already run [DIUN](https://crazymax.dev/diun/), add Bulwark as a
webhook destination so DIUN's image discovery feeds Bulwark's classifier:

```yaml
# diun's notif config
notif:
  webhook:
    endpoint: https://bulwark.example.com/api/v1/webhooks/diun
    method: POST
    headers:
      Authorization: "Bearer ${BULWARK_DIUN_TOKEN}"
```

Bulwark logs every received webhook and runs the same dedup +
classification + notification pipeline as the periodic scan.

A **new tag** of an image a container runs (running `app:1.2.3`, DIUN reports
`app:1.2.4`) is matched to that container by repository, but only when exactly
one container runs that repository; with several, nothing is reconciled and a
warning is logged. With reconcile enabled it is queued as a **candidate** that
stays in review until you promote it. `GET /api/v1/candidates` and
`bulwark canary status` show each candidate pre-filled with its `review`:
signature status, vulnerability scan result and changelog link, so approving
is one action. Anything never recorded reads `unknown`, `not scanned` or
`none recorded`; a passing scan reads `passed (none at or above <threshold>)`,
never plain "clean". A new tag is assessed at most REVIEW ("new tag: review
until pinned"), never SAFE. It never overwrites an existing pin for that
stack/service whose state is captured (`capture --apply`), `promoted` or an
active `canary`: it is held (audit `reconcile.held`) until you promote or clear
the current pin; it only creates a record or replaces another reconcile
proposal. An active canary is held for every update, new tag or not. The hold
is re-checked under a cross-process lock (`pins.json.lock`) right before the
write, so a canary started meanwhile by the CLI is never overwritten. A
reconcile record carries `"proposed": true` and is a proposal, not a pin:
`bulwark admit` reports that image as unpinned. A captured pin (also recorded as
`candidate`, but written into the compose file) and a legacy `pins.json`
without the field both count as pinned. A proposal does not inherit the backup
path of the record it replaces (its digest was never written to compose), so
`canary rollback` cannot restore a stale file.

> The DIUN webhook uses its own `api.diun.token` (machine-to-machine
> bearer), not `api.auth`. If neither `api.diun.token` nor
> `api.diun.hmac_secret` is set, the webhook fails closed and requires the
> `api.auth` credential instead (for `type: bearer`, send
> `Authorization: Bearer <api.auth.token>` from DIUN's webhook headers; under
> `forward-proxy` DIUN needs its own token since it carries no identity
> headers). With `api.auth.type: none` it stays anonymous, subject to the
> loopback-bind rule. Server-to-server callers don't have a human
> identity to forward — keep them on a separate shared secret. If you
> route the DIUN webhook through the same reverse proxy that handles
> SSO for the dashboard, exempt the `/api/v1/webhooks/diun` path from
> the forward-auth middleware so DIUN's POSTs don't get redirected to
> a login page.

### Hardening DIUN with HMAC replay protection

If the DIUN webhook traverses a network where bearer tokens could be
captured and replayed (lossy WiFi, shared LANs, anywhere without TLS),
add HMAC-SHA256 signatures on top of the bearer. Bulwark accepts a
`X-Bulwark-Timestamp` + `X-Bulwark-Signature` pair signing the body,
gated on `api.diun.hmac_secret`:

```yaml
# bulwark.yaml
api:
  diun:
    token:       "${BULWARK_DIUN_TOKEN}"
    hmac_secret: "${BULWARK_DIUN_HMAC_SECRET}"   # 32+ random bytes
```

DIUN itself can't compute an HMAC over the body. Bulwark ships a tiny
sidecar — `cmd/bulwark-diun-relay` — that DIUN posts to in cleartext;
the relay signs and forwards to Bulwark. Single binary, stdlib only.

```yaml
# docker-compose snippet — add alongside Bulwark
services:
  bulwark-diun-relay:
    image: ghcr.io/maethrillian-mysterium/bulwark-diun-relay:latest
    container_name: bulwark-diun-relay
    restart: unless-stopped
    command:
      - --listen=:8090
      - --upstream=http://bulwark:8080/api/v1/webhooks/diun
      - --secret-file=/run/secrets/bulwark_diun_hmac_secret
      - --bearer=${BULWARK_DIUN_TOKEN}        # forwarded as Authorization
    secrets:
      - bulwark_diun_hmac_secret
    networks:
      - proxy
secrets:
  bulwark_diun_hmac_secret:
    file: ./secrets/bulwark_diun_hmac_secret   # 32+ random bytes; chmod 600
```

DIUN points at the relay (NOT directly at Bulwark):

```yaml
notif:
  webhook:
    endpoint: http://bulwark-diun-relay:8090/
    method: POST
```

The relay sees the body in cleartext on the loopback Docker network, signs
it, and forwards to Bulwark over the same network. The replay window
is 5 minutes — captured webhooks past that fail signature verification.

---

## Step 8 — Bearer auth + the dashboard sign-in flow

The dashboard's `/login` page exchanges a bearer token for an
HTTP-only session cookie. Two paths to a token:

```sh
# A. Generated by `bulwark init` (writes a starter config with a
#    literal token at mode 0600, prints the token to stdout once).
bulwark init --output ./config/bulwark.yaml

# B. Hand-rolled, env-var substituted (matches configs/bulwark.minimal.yaml):
echo "BULWARK_API_TOKEN=$(openssl rand -hex 32)" >> .env
```

In `bulwark.yaml`:

```yaml
api:
  auth:
    type: bearer
    token: "${BULWARK_API_TOKEN}"   # or a literal value
```

Operators visit `https://bulwark.example.com/`, paste the token at
`/login`, and the daemon issues a 12-hour HttpOnly + SameSite=Lax
cookie. The bearer token never lives in `localStorage`. The `Secure`
flag is set automatically when the daemon receives the request over
TLS or when a trusted proxy forwards `X-Forwarded-Proto: https`
(see Step 10).

`POST /api/v1/sessions` is the underlying endpoint; CSRF middleware
enforces same-origin on the login form. Logout is `DELETE
/api/v1/sessions`.

---

## Step 9 — Forward-proxy auth (Authelia / Authentik recipe)

For SSO + MFA, terminate auth in your reverse-proxy stack and trust
the resulting identity headers. Bulwark's `forward-proxy` mode is
designed for Authelia, Authentik, oauth2-proxy, Pomerium, and
Cloudflare Access — they all use the same Remote-User pattern.

```yaml
# bulwark.yaml
api:
  listen: "127.0.0.1:8080"      # bind to localhost; only the proxy can reach Bulwark
  auth:
    type: forward-proxy
    trusted_proxies:
      - 192.0.2.0/24             # the network your proxy lives in (RFC-reserved here)
    user_header:    Remote-User
    groups_header:  Remote-Groups
    required_group: bulwark-operators
```

Key safeties:

- Requests from outside `trusted_proxies` are rejected with 403
  before identity headers are read — neutralises header-spoofing
  attacks.
- `required_group` is the operator allowlist. Empty allows any
  authenticated user.
- The `forward-proxy` mode is mutually exclusive with `bearer`. If
  you need both (humans via SSO, machines via bearer for DIUN),
  expose two listeners on different paths or front the bearer-only
  endpoint with a separate proxy rule.

Authelia + nginx ingress example:

```nginx
# nginx /etc/nginx/sites-enabled/bulwark
location /api/verify {
    internal;
    proxy_pass http://authelia.example.com/api/verify;
    proxy_set_header X-Original-URL $scheme://$http_host$request_uri;
}

location / {
    auth_request /api/verify;
    auth_request_set $user $upstream_http_remote_user;
    auth_request_set $groups $upstream_http_remote_groups;
    proxy_set_header Remote-User $user;
    proxy_set_header Remote-Groups $groups;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_pass http://127.0.0.1:8080;
}
```

---

## Step 10 — Reverse-proxy headers (REQUIRED behind TLS proxies)

Every TLS-terminating reverse proxy must forward
`X-Forwarded-Proto: https` to Bulwark. Without it, the daemon sees
plain HTTP and refuses to set the `Secure` flag on session cookies
— which means browsers happily send the cookie back over plain
HTTP if a downgrade attack succeeds.

**nginx**:
```nginx
proxy_set_header X-Forwarded-Proto $scheme;
proxy_set_header X-Forwarded-Host  $host;
proxy_set_header Host              $host;
```

**Traefik (label form)**:
```yaml
labels:
  traefik.http.middlewares.bulwark-headers.headers.customrequestheaders.X-Forwarded-Proto: https
  traefik.http.routers.bulwark.middlewares: bulwark-headers
```

**Caddy (Caddyfile)**:
```caddy
bulwark.example.com {
  reverse_proxy 127.0.0.1:8080 {
    header_up X-Forwarded-Proto https
  }
}
```

Bulwark only honours `X-Forwarded-Proto: https` (case-insensitive,
leftmost value if comma-separated). Spoofing this header on plain
HTTP is harmless: modern browsers refuse to accept Secure cookies
on non-HTTPS responses (RFC 6265bis), so the worst case is a
failed login on a misconfigured client — not credential theft.

---

## Step 11 — Docker socket GID

Most Linux hosts ship `/var/run/docker.sock` owned by `root:docker`
with mode 660. The `bulwark` user inside the container isn't in the
host's `docker` group, so `--apply` writes will fail with `EACCES`
even though scans (read-only) work fine.

Find the host's docker GID and pass it through:

```sh
# On the host:
getent group docker | cut -d: -f3
# → e.g. 999

# In docker-compose.yaml:
services:
  bulwark:
    group_add:
      - "999"   # or whatever you got above
```

Alternatives (less safe): run as `user: 0:0`, or run the container
with `--privileged`. Both broaden the blast radius of a process
compromise.

---

## Step 12 — Snapshot backends

Pick one based on what your host already runs. All three options
share the same `bulwark.snapshot.dataset` per-container label.

The official image ships the userland tools for all three CLI backends (`zfs`,
`btrfs`, `restic`), so you do not bind-mount any binaries. What the container
needs is access to the host's storage. At startup bulwark runs the tool
(`zfs version`, `btrfs --version`, `restic version`) and `--apply` refuses to
start if it cannot run, so a missing binary shows up at start, and usually
so does a missing `/dev/zfs` device (this depends on the OpenZFS version, so
do not rely on it). That probe is only `zfs version`: a missing `zfs allow`
delegation does not show up until the first `zfs snapshot`, so prove it
yourself (see the ZFS delegation step below) before relying on it.

**ZFS.** Bulwark runs `zfs snapshot`, `zfs rollback`, `zfs destroy` and
`zfs list` against the dataset named by `bulwark.snapshot.dataset` (or
inferred from a container's bind mounts).

- Pass `/dev/zfs` as a **device**, not a volume:

  ```yaml
  services:
    bulwark:
      devices:
        - /dev/zfs:/dev/zfs
  ```

- Do **not** bind-mount the host's `zfs` or `zpool` binaries. They are linked
  against the host's libc and libraries, and the image is Alpine, so they will
  not run there. The `zfs` in the image talks to the host's kernel module
  through `/dev/zfs`, so its OpenZFS version must match the host's OpenZFS
  version: compare `docker exec bulwark zfs version` with `zfs version` on
  the host. If they do not match, ZFS snapshots from the
  container will not work; run bulwark on the host instead.
- Delegate the operations to the user bulwark runs as, on each dataset it
  snapshots. The `bulwark` user exists only in the image, not on the host, so
  `zfs allow -u` needs its numeric uid:

  ```sh
  docker run --rm --entrypoint id ghcr.io/maethrillian-mysterium/bulwark:<tag> bulwark
  zfs allow -u <uid> snapshot,rollback,destroy,mount <pool>/<dataset>
  ```

  On Linux a non-root user may be refused the unmount a rollback needs. The
  startup probe does not test any of this, so prove the delegation as the
  container's uid on a scratch dataset before you rely on it:

  ```sh
  docker exec bulwark zfs snapshot <pool>/<scratch>@probe
  docker exec bulwark zfs rollback <pool>/<scratch>@probe
  docker exec bulwark zfs destroy <pool>/<scratch>@probe
  ```

  Running the container as root also works, with a wider blast radius.
- **Keep periodic snapshot tasks off bulwark-managed datasets.** Bulwark's
  ZFS rollback is deliberately refused when any snapshot or bookmark newer
  than its own exists on the dataset (it will not destroy someone else's
  snapshots to roll back). A periodic snapshot task (a TrueNAS or OpenZFS
  scheduled snapshot, `zfs-auto-snapshot`, sanoid and similar) that fires
  between bulwark's pre-update snapshot and a rollback therefore makes the
  rollback fail and leaves the service stopped for manual recovery. Exclude
  datasets bulwark manages from periodic snapshot tasks, or schedule those
  tasks well away from bulwark's apply window.
- To infer snapshot targets from containers' bind mounts, bulwark needs the
  host's mount table, so bind-mount the host path that holds your datasets
  (for example `/mnt` on TrueNAS SCALE) into bulwark at the **same path**
  with `rslave` propagation. For ZFS this bind is read-only: inference only
  reads (the mount table and `zfs list`), and the ZFS operations go through
  `/dev/zfs`:

  ```yaml
  volumes:
    - type: bind
      source: /mnt
      target: /mnt
      read_only: true
      bind:
        propagation: rslave
  ```

```yaml
# bulwark.yaml
snapshots:
  backend: zfs
```

**Btrfs.** The image has `btrfs`. Bind-mount the **parent directory** of
each subvolume you want snapshotted, read-write, at the same path inside the
container, with permission to snapshot them. Subvolume targets follow the
`bulwark.snapshot.dataset` label semantics. Unlike ZFS, Btrfs snapshots are
made through the path: bulwark creates `.bulwark-snapshots` in the
subvolume's parent directory and snapshots into it, and a restore renames
the live subvolume aside, which fails when the subvolume itself is the
bind-mount point.

**Restic.** The image has `restic`. Provide a password file the `bulwark` user
can read, and a repository (local, SFTP, S3, B2, or any restic backend).

```yaml
volumes:
  - ./secrets/restic.password:/secrets/restic.password:ro
  - ./restic-repo:/restic-repo
```

```yaml
# bulwark.yaml
snapshots:
  backend: restic
  restic:
    repository:    /restic-repo
    password_file: /secrets/restic.password
```

Create the password file on the host with `umask 077; echo $REPO_PASSWORD >
restic.password`.

**Retention.** The pre-update snapshot of a *successful* update is kept
rather than destroyed at once, so the data can still be restored by
hand (for Proxmox, the VM/LXC snapshot is the only restore point).
`snapshots.retention` (default `24h`; `0s` = destroy at the next
successful cycle) sets the minimum age. A kept snapshot is destroyed by
the first successful `--apply` scan cycle that starts after the update
*and* once the retention has elapsed, whichever is later. Retained
snapshots are recorded in `snapshot-retention.json` under `--data-dir`;
without a data dir there is nowhere to record them and they are
destroyed immediately, as before.

Pruning happens only in a cycle that ran inside the maintenance window
(or when no window is configured). A cycle outside the window, including
an urgent-only apply (`auto_apply_urgent_safe`), never prunes, so with a
narrow window retention lasts until the next window.

**restic: Bulwark only forgets.** Destroying a restic snapshot runs
`restic forget <id>` without `--prune` (a prune of a large or remote
repository outlives the 2-minute destroy timeout and would be killed). The
space is reclaimed only when your own restic maintenance runs
`restic prune` (or `restic forget --prune`) on the repository; schedule it.

Proxmox snapshot and destroy calls only submit the request; Bulwark does not
wait for or check the result of the asynchronous Proxmox task. Snapshot
names always keep their full timestamp (only the container label is
shortened to fit Proxmox's 40-character limit).

A failed destroy is retried next cycle; if the backend lists other
snapshots for the target but not this one (it was removed by hand), the
record is dropped. An empty or failed listing (an unmounted dataset, an
unreachable repository) keeps the record, so a record whose snapshot was
the last one on its target and was deleted by hand stays until you clear
it manually (see "Orphaned and stuck records" below). IDs match when equal
or when one is a prefix of the other (at least 8 characters), because
restic may report a short ID at backup time. One prune
pass is bounded to 5 minutes (2 minutes per destroy); records not
reached wait for the next cycle. A container whose update rolled back or
failed keeps its earlier record only through that cycle: once a later
cycle succeeds and the retention has elapsed, it is destroyed like any
other.

**A snapshot kept after a failed rollback is never destroyed
automatically** (for example the Proxmox snapshot you must restore by
hand). It is not in the retention file; delete it yourself once you no
longer need it.

*Orphaned and stuck records.* Each record stores the backend, the
snapshot target and the backend identity (Proxmox: node/kind/vmid;
restic: the repository location without credentials). A prune never
destroys through a backend whose name or identity differs from the
record: it logs a warning and keeps the record. Switching backend,
changing the Proxmox guest or restic repository, or removing
`--data-dir` therefore orphans the retained snapshots; they are left for
manual cleanup (for example `zfs list -t snapshot | grep bulwark-`;
Bulwark names its snapshots `bulwark-...`). To clear a stuck record
(for example one for a backend you no longer use): stop bulwark, edit or
delete `snapshot-retention.json` under the data dir, start bulwark. The
file is never reset automatically; a corrupt file is reported as an
error. Restoring a snapshot that contains the data dir itself (a whole
Proxmox guest, or the dataset holding `snapshot-retention.json`) rolls
the file back too: records for snapshots taken after that point are
lost and those snapshots must be deleted by hand.

**Health for containers without a HEALTHCHECK.** Such a container is
healthy only once it has stayed Running, with no restart, for
`health.stability_window` (default `60s`) and the grace period. Any
restart during the wait (restart-policy crash loop) fails the update
and rolls it back, with or without a HEALTHCHECK. `health.timeout`
(default `120s`, also the `--health-timeout` default) should be longer
than the window plus two `health.interval`s. The window never
blocks an existing setup: if the timeout (config, `--health-timeout`,
dashboard override or the `bulwark.health.timeout` label, such as an old
`60s`) is too short for it (the window is shortened to the timeout minus two
`health.interval`s), the window is shortened for that update and a
warning says so; if the shortened window is under 10s, crash-loop
detection for containers without a HEALTHCHECK is effectively off and an
ERROR says so, with the `health.timeout` to raise it to. Only a
`health.stability_window` you set explicitly in the config whose window
plus two `health.interval`s does not fit the config's own `health.timeout`
is refused at load. An unset or
empty `stability_window` means `60s`.

**Health for containers with a HEALTHCHECK.** Docker reports `starting`
until the first probe finishes, which can take the container's
`start_period` + `interval` + probe `timeout` (Docker's defaults when unset:
30s interval, 30s timeout, no start period). Every health wait covers at
least that, plus one `health.interval` poll: the updated container, each
`network_mode` dependent that is recreated, and the restarts after a
rollback. If the effective timeout is shorter (config, `--health-timeout`,
dashboard override or the `bulwark.health.timeout` label), it is extended for
that wait and a warning names the container; it is never refused. The
extension is capped at 10 minutes (the same cap as the stop grace): a
HEALTHCHECK whose first probe can take longer than that does not extend the
wait, and a warning says so.

---

## Step 13 — Private registry credentials

Two parallel paths; you can use either or both. YAML hosts win when
both are configured.

**Path A — Docker CLI managed (recommended for hand-managed hosts)**:

```sh
docker login ghcr.io
# Writes ~/.docker/config.json on the host.
```

In compose, mount the file read-only into the container:

```yaml
volumes:
  - ~/.docker/config.json:/home/bulwark/.docker/config.json:ro
```

In `bulwark.yaml`:

```yaml
registries:
  use_docker_config: true
```

Bulwark resolves credentials in this order: explicit YAML hosts
first, then the Docker config (auths block, credHelpers per host,
credsStore as global fallback).

**Path B — explicit YAML (recommended for CI-managed credentials)**:

```yaml
registries:
  hosts:
    ghcr.io:
      identity_token: "${GITHUB_TOKEN}"
    registry.example.com:
      username: my-user
      password: "${REGISTRY_EXAMPLE_PASSWORD}"
```

OAuth2 registries (GHCR private images, Docker Hub PATs) accept
the token via the password slot of HTTP Basic; Bulwark handles the
`<token>:<oauth-token>` convention automatically.

---

## Step 14 — DIUN HMAC + the relay sidecar

Stock DIUN sends plain webhooks. To get replay-resistance from the
client side, deploy the bundled `bulwark-diun-relay` between DIUN
and the daemon: it signs each forwarded request with a shared HMAC
secret and a timestamp, and Bulwark rejects signatures older than
5 minutes.

```yaml
# bulwark.yaml
api:
  diun:
    token: "${BULWARK_DIUN_TOKEN}"
    hmac_secret: "${BULWARK_DIUN_HMAC_SECRET}"
```

```yaml
# docker-compose snippet — alongside Bulwark
services:
  bulwark-diun-relay:
    image: ghcr.io/maethrillian-mysterium/bulwark-diun-relay:latest
    environment:
      - BULWARK_URL=http://bulwark:8080/api/v1/webhooks/diun
      - BULWARK_TOKEN=${BULWARK_DIUN_TOKEN}
      - BULWARK_HMAC_SECRET=${BULWARK_DIUN_HMAC_SECRET}
    ports:
      - "8081:8080"

  diun:
    # … point DIUN's webhook at http://bulwark-diun-relay:8080
```

Bearer-only DIUN deployments still work — leave `hmac_secret` empty
in `bulwark.yaml` and DIUN keeps posting plain webhooks.

---

## Step 15 — Native HA / SMTP / digest notifier recipes

Three notifiers added in Phase 13. All are off by default; enable
each in the `notifications:` block.

**Home Assistant**:

```yaml
notifications:
  homeassistant:
    enabled: true
    url:   "http://homeassistant.example.com:8123"
    token: "${BULWARK_HASS_TOKEN}"
    safe:     { persistent: true,  push: false }
    review:   { persistent: true,  push: true }
    breaking: { persistent: true,  push: true,  critical: true }
    rollback: { persistent: true,  push: true,  critical: true }
```

`persistent` hits `notify.persistent_notification` (the dashboard
banner). `push` hits the Companion app via `notify.notify`.
`critical: true` adds the iOS critical-alert flag that bypasses Do
Not Disturb.

**SMTP**:

```yaml
notifications:
  smtp:
    enabled:  true
    host:     "smtp.example.com"
    port:     587
    username: "bulwark@example.com"
    password: "${BULWARK_SMTP_PASSWORD}"
    from:     "bulwark@example.com"
    to:       ["ops@example.com"]
    tls:      true
```

Multipart/alternative envelope: text/plain + text/html parts. HTML
fields are auto-escaped; injecting `<script>` into a container
name doesn't escape into the rendered email.

**Digest mode** — coalesce non-urgent notifications into a single
batch dispatched on a cron schedule:

```yaml
notifications:
  digest:
    enabled:  true
    schedule: "0 8 * * *"     # daily at 08:00 local time
```

BREAKING events + rollbacks + stack-skipped events still fire
immediately. Only SAFE/REVIEW events queue for the digest.

---

## Step 16 — Maintenance windows + dry-run + manual scan trigger

Three production-safety knobs added in Phase 11.

**Maintenance windows** gate the apply phase. Scans + notifications
keep running; only mutating containers is constrained.

```yaml
schedule:
  maintenance_windows:
    - start: "02:00"
      end:   "06:00"
      days:  [monday, tuesday, wednesday, thursday, friday]
    - start: "00:00"
      end:   "23:59"
      days:  [saturday, sunday]
```

**Dry-run** runs the eligibility + notification pipeline, including
the trust gate, snapshot target and compose-stack holds, but never
calls the updater:

```sh
bulwark run --apply --dry-run --config /config/bulwark.yaml --data-dir /data
```

Audit events get `"detail": "dry-run"` (other entries, such as holds,
stack-skips, break-glass and would-block, start with `dry-run: `)
so you can grep for what *would* have happened without anything
actually moving.

**Manual scan trigger** — POST `/api/v1/scans` runs a scan
immediately, queue-jumping the next periodic firing:

```sh
curl -X POST -H "Authorization: Bearer ${BULWARK_API_TOKEN}" \
     https://bulwark.example.com/api/v1/scans
# 202 Accepted; the new scan appears in `bulwark history list`
# within seconds.
```

---

## Step 17 — Prometheus scrape config

Mount the `/metrics` endpoint in your existing scrape job:

```yaml
# prometheus.yml
scrape_configs:
  - job_name: bulwark
    metrics_path: /metrics
    static_configs:
      - targets: ['bulwark.example.com:443']
        labels:
          service: bulwark
    scheme: https
    bearer_token: ${BULWARK_API_TOKEN}
```

Counters exposed: scans, apply outcomes, notification dispatches,
http_requests by route+status, rate-limited requests, decisions.
The `http_requests` series is high-cardinality friendly: routes
are normalised (no per-id paths) so dashboards with rate panels
don't explode.

---

## Troubleshooting

| Symptom | Likely cause | Fix |
| ------- | ------------ | --- |
| `docker: socket not found` on startup | socket not mounted | Confirm the `/var/run/docker.sock:...:ro` bind is present |
| `docker: permission denied` | container running as a user without docker-group access | Add `user: 0:0` to the compose service, or grant the container's UID `docker` group |
| Dashboard loads but every API call returns 401 | Token in `.env` doesn't match the one in `bulwark.yaml` (or vice versa) | One token, one source — env-var substitution is your friend |
| "no scan history yet" on `bulwark queue approve` | scans haven't been recorded — `--data-dir` not set or scheduler hasn't fired yet | Wait for the first scan, or trigger one with `docker exec bulwark bulwark scan --data-dir /data --notify` |
| `--apply` refuses to start: `zfs version` failed | `/dev/zfs` is not passed into the container, or the image's OpenZFS version does not match the host's (a plain `zfs version` usually still exits 0 on a mismatch; it is only caught by the delegation proof steps) | Add `devices: ["/dev/zfs:/dev/zfs"]` (a device, not a volume), compare `zfs version` inside the container with the host's (the OpenZFS versions must match), and delegate with `zfs allow` (Step 12). Do not bind-mount host `zfs` binaries. |

---

## Old image cleanup

`cleanup.images` (default `false`) removes the image an update replaced, so
repeated updates do not fill the disk. It is opt-in.

```yaml
# bulwark.yaml
cleanup:
  images: true
```

- It needs `--apply` and `--data-dir`. With `cleanup.images: true`, an
  `--apply` start without `--data-dir` is refused with an error. Without
  `--apply` nothing is recorded or removed (startup logs a line saying so).
- Recording is always on for an `--apply` run that has a data dir, whether or
  not `cleanup.images` is set: each superseded image, each pin (below) and
  each in-flight update is written to `image-cleanup.json`. Only the sweep
  (the removal) is gated by `cleanup.images`, so turning it on later finds
  complete records. Images superseded by an older Bulwark were never
  recorded, but one of them can still be removed: an image that Bulwark
  recorded as superseded for one container may also be the unrecorded
  rollback image of another container that no record protects. Bulwark keeps
  every image a container (running or stopped) uses, but nothing else.
- Every Bulwark process on one Docker daemon must share one `--data-dir`
  when `cleanup.images` is on. A process with its own data dir does not see
  the others' records, pins or in-flight updates and could remove an image
  they still need.
- Only images Bulwark itself superseded are removed, never anything else on
  the host (no general prune). Removal passes `noprune=true`, so untagged
  parent images are never removed with it.
- The rollback image is the container's newest recorded superseded image
  (order is the record sequence, never the clock). It is kept until the
  *next* successful update of the same container. After two successful
  updates only the current and previous images remain, once the snapshot
  retention (`snapshots.retention`, default 24h) has passed when snapshots are
  configured: an image behind a retained snapshot is kept as long as that
  snapshot exists, because restoring it may need the image; a snapshot pruned
  in a cycle releases its image in the same cycle.
- A snapshot that a rollback keeps is pinned: after a failed rollback the
  snapshot is kept for good, and after a clean rollback that restored it the
  snapshot is never destroyed or retained either, so it stays on disk. The
  image the container ran is recorded as pinned and is never removed. Removing
  a pinned record (`"pinned": true` in `image-cleanup.json`) is a manual edit.
  No pin is written when the snapshot was destroyed (an update aborted before
  any new container ran). Startup recovery pins the old image the same way
  for any snapshot it leaves on disk.
- Failed-rollback snapshots from BEFORE this release were not pinned. If you
  have such snapshots (or any kept snapshot you may still restore), add a
  pinned record for the image each one needs BEFORE you enable
  `cleanup.images`. Add an entry to the `images` array of
  `image-cleanup.json` (use a `seq` higher than every existing one, and raise
  `next_seq` above it; stop Bulwark while you edit). The image ID is the one
  the container ran before the failed update. Take it from the restored
  container or from the `<name>-bulwark-old` container
  (`docker inspect --format '{{.Image}}' <container>`), or from the old image
  in Bulwark's history/audit record of that update. Do NOT resolve a tag such
  as `app:latest` (`docker image inspect <tag>`): the tag already points at the
  newly pulled image, so you would pin the wrong one. Rollbacks during
  `--apply` runs without `--data-dir` were never pinned either.

  ```json
  {
    "container": "sonarr",
    "image_id": "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    "seq": 7,
    "superseded_at": "2026-01-02T03:04:05Z",
    "pinned": true,
    "snapshot_id": "tank/data/sonarr@bulwark-pre",
    "backend": "zfs"
  }
  ```

  A file that does not exist yet starts as
  `{"version": 2, "next_seq": 8, "images": [ ...records... ]}`.
- Retained snapshots written by an older Bulwark do not name their image.
  While any exists, cleanup removes nothing: it logs a warning that lists
  those records (container/snapshot id) each pass. It resumes when those
  records are pruned (snapshot retention expiry) or when you remove them:
  after confirming you no longer need the snapshot, delete it with your
  backend and remove its entry from the retention file in the data dir.
- Two safety markers stop the sweep entirely. (1) An `--apply` run writes a
  lease record (naming the image the container runs) to `image-cleanup.json`
  before it pulls and drops it when the update returns. Updates, startup
  recovery and the sweep all hold the apply lock, so a lease the sweep sees
  means a crashed update, never another process mid-update. Startup recovery
  drops the leases of the updates it resolves (after pinning the image of a
  snapshot it keeps); the sweep converts any other lease at once into a pin
  of its image, which is never removed, and logs a warning. A lease that
  names no image blocks
  the sweep with the marker instead. (2) If a pin or a lease could not be
  written, Bulwark logs an error and appends a line (UTC time and reason,
  fsynced) to the file `image-cleanup.blocked` in the data dir; while it
  exists the sweep removes nothing and logs a warning with its path. Check
  `image-cleanup.json` and your kept snapshots, then delete the marker to
  resume.
- An image used by any container (running, stopped, created, held, or a
  `*-bulwark-old` leftover) is never removed, nor one that is another
  container's rollback image. A container whose update did not apply in the
  cycle keeps all its images. Removal never uses force: Docker refuses an
  image that is still in use or referenced in more than one repository
  (several tags in one repository are untagged and the image is deleted),
  and a reply that only untagged it does not count as removed; Bulwark keeps the record and retries
  later. A container that reports no image ID makes the pass remove nothing.
- Any doubt keeps the image: an unreadable record file, container list or
  retention file removes nothing, and a corrupt `image-cleanup.json` is
  reported as an error, never reset. At most 20 records are kept per
  container; older ones are forgotten, not removed.
- The sweep runs after any `--apply` scan cycle that returned no error, under
  the same gate as snapshot pruning: not in a dry run, not outside the
  maintenance window, and not for a per-image API trigger.
- Behind a socket proxy, image DELETE must be allowed: enable the commented
  image-cleanup rule in `docker-compose.example.yaml`, or set `IMAGES=1` and
  `POST=1` on a tecnativa-style proxy.

---

## Small options

All are off by default; see `configs/bulwark.example.yaml` for the keys.

- **`schedule.jitter`**: a random delay in `[0, jitter]` before each scheduled
  scan (max 1h, shorter than `scan_interval`). API triggers and the startup
  scan are never delayed. The delay comes first and a maintenance window is
  checked after it, so `jitter` must be shorter than every
  `schedule.maintenance_windows` entry (a longer one is rejected at startup).
  Fire the cron (`schedule.check`) at the window start: a cycle whose jittered
  start lands outside the window does not apply. At startup a WARN is logged
  when, over the next week, a cron fire inside a window plus `jitter` can pass
  that window's end (a warning only, never an error).
- **`notifications.deadman.url` / `fail_url`**: healthchecks.io / Uptime Kuma
  push style. After each scan cycle Bulwark GETs `url` when the cycle is
  healthy and `fail_url` when it is not (nothing if unset, so the missing ping
  is the alarm). A cycle is unhealthy when: listing the containers failed;
  every scanned (non-skipped) container errored; an apply ended
  `rollback_failed` or `stop_failed_restored`; the scan could not be
  recorded to the store; or notifications were dispatched but every channel
  that was handed them failed, so no channel delivered anything (a
  rollback/failure alert, which bypasses `min_level`, is attempted on every
  channel and counts the same way). No configured notifier, or channels that
  only filtered events out, is not a failure. Some containers erroring (one flaky private registry)
  and a good rollback are healthy; they are logged and notified separately.
  Use `https://` URLs (the token travels in the URL). 10s timeout, http/https only,
  redirects not followed. A WARN at startup flags an `http://` URL (host only).
  The URL is a secret: keep it in `${VAR}` / `VAR_FILE`; it is never logged
  (only the host) and the dashboard shows it as `***`.
- **`docker.include_restarting`**: containers Docker reports as `restarting`
  are skipped (reason shown in the scan) unless this is `true`. A skipped
  restarting container still holds its compose project and the containers that
  name it in `bulwark.depends-on`: they are stack-skipped, not applied around it.
  Only the restarting skip holds: a restarting container that is excluded,
  opted out (`bulwark.enable=false`) or not opted in (opt-in mode) is skipped
  for that reason and holds nothing.
- **`registries.plain_http` / `registries.insecure_tls`**: name each registry
  explicitly (`host[:port]`, exact match, no wildcards, never Docker Hub).
  Each is logged at WARN on startup. The Docker daemon needs its own
  `insecure-registries` entry to actually pull from such a registry. The
  `reconcile`, `capture` and `check` CLI commands do not honour these two
  lists yet: against such a registry they fail closed (`bulwark run`, `serve`
  and `scan` do honour them). A registry's bearer-token realm must be `https://`
  (credentials are sent to it); an `http://` realm is refused unless its
  `host[:port]` is itself listed in `plain_http`, and any other scheme is refused.

---

## Deployment notes

### `stop_grace_period` for bulwark

Set `stop_grace_period` on the bulwark service. The example compose uses
`35m`, which covers managed containers whose own stop grace is up to about
5m, at default health settings and with no `network_mode` dependents (the
arithmetic is below). Compute a larger value if you have containers with a
longer grace, a longer health timeout, or network dependents. Docker sends
bulwark SIGTERM and kills it when the period ends. On SIGTERM bulwark starts
no further update and waits for the running scan cycle, scheduled or started
from the API or dashboard. An update that has already started stopping a
container is finished or rolled back before bulwark exits (shutdown does not
cancel it), and its notification is still sent (with up to 30s for the
send), so a kill in the middle of a rollback is what the grace period is
meant to prevent. An update that had not yet touched its container (still
waiting for the lock, verifying, pulling or snapshotting) is dropped without
an alarm and picked up by the first scan cycle after the next start; if its pre-update hook had already
run, bulwark reports the interruption, since no rollback hook follows.

A kill is not data loss. The update is journaled in
`<data-dir>/apply-journal.json`, and the next start of `run --apply` (or of
`scan --apply` with a `--data-dir`, but not `--dry-run`) finishes or undoes
it, or reports it for a human, from the journal before its first scan (see
[Interrupted updates](#interrupted-updates)). Too short a grace period delays
that recovery to the next start and skips the clean finish: the service may
stay down until bulwark restarts, and recovery does not run rollback hooks.
This holds only with a `--data-dir` and `--apply`: without a data dir there
is no journal.

The bound below assumes the worst case: a health-check failure on the
container with the longest stop grace, with a hung Docker daemon, so that
every step runs to its deadline. The rollback stops containers a second time,
and each step has its own deadline, detached from shutdown. Per container, in
order (the 60s figures are bulwark's fixed per-step budget):

1. the recreate section, on one budget: stop the old container (its stop
   grace G plus 15s settle: 10s engine default, `StopTimeout` if set, 10
   minutes when unreadable or "wait forever"), then 4 x 60s for rename,
   create, start and one recovery step, then the health wait
   `max(health.timeout, start_period + health.interval, first probe)`
   (default `health.timeout` 120s; first probe = HEALTHCHECK `start_period`
   + `interval` + `timeout`, at most 10m, see above) plus one more poll;
2. rollback, each step on a fresh context: the stray-joiner check (60s);
   inspect the new container (60s); stop it (60s plus its grace, or 60s plus
   10 minutes when the inspect fails, as it does with a hung daemon);
   forced remove (60s); the shared-dataset re-check before a restore, when
   the targets were inferred (60s); the data restore (its own deadline,
   below); rename back, restore the restart policy and start the old
   container (60s); when the data was not restored (a refused or timed-out
   restore or re-check), keeping the old container stopped instead (60s);
   then the old container's health: an inspect (60s) and a health wait
   like step 1's (the same `max(...)` term plus one poll), since a restarted
   old container must pass health before the rollback counts as clean;
   the rollback hook, when one is configured (60s);
3. per `network_mode` dependent (`service:` or `container:`): its own
   stop, recreate and health wait in step 1 and, after a rollback, its
   restart: its stop grace plus about 2m15s plus its health wait.

As a rule of thumb, with G the largest stop grace of a managed container
(Docker and bulwark both cap it at 10 minutes):

```
stop_grace_period >= G + max(G, 10m)
                   + 2 * max(health.timeout, start_period + health.interval,
                             first probe)
                   + 14m
```

The 14m covers the fixed 60s steps above and the two extra health polls
(about 13m19s when every optional step runs), which leaves room for the up to 30s
bulwark allows for sending the update's notification after shutdown began. `health.interval` is
bulwark's own setting (default 2s), not the container's `HEALTHCHECK`
interval. The second term is `max(G, 10m)` because a hung daemon makes the
rollback's stop use the 10 minute cap whatever the container's grace. The
example `30m` is G = 5m: 5m + 10m + 2m + 2m (default health timeout, twice) + 14m = 33m, rounded up to 35m.
For each `network_mode` dependent, add its step-1 terms and its restart
(step 3); the data restore runs only when the new container had started, has
a deadline of its own set by the snapshot backend (2 hours for every
current backend, restic included), and is not counted in this formula.
A restore a kill interrupts is picked up by startup recovery.

### `scan --apply` by hand needs the daemon's `--data-dir`

The journal of in-flight updates (`apply-journal.json`), the apply lock
(`apply.lock`), digest pins (`pins.json`), stack holds (`stack-holds.json`),
the failed-digest memory, the image-cleanup state (`image-cleanup.json`), the
snapshot retention records and the trust-label records (`config.enc`) all live
in the data directory. Run
`docker exec bulwark bulwark scan --apply --data-dir /data ...`, always with
the daemon's own `--data-dir` (the image sets no default, so it must be
passed explicitly). With another directory, or none:

- the manual run and the daemon do not share the apply lock, so two updates
  can run at once;
- the manual run cannot see an update the daemon has in flight, and neither
  can recover the other's;
- it has no pins, holds or failed-digest memory, so it can apply a digest the
  daemon would hold;
- it has no trust-label records, so every trust label is ignored and its
  container is held;
- image-cleanup and snapshot-retention records are not shared, so a snapshot
  or image the daemon is keeping can be missed.

### The socket proxy must allow `GET /version`

At startup bulwark asks the daemon for its API version (`/version`) and pins
every call to it, like the `docker` CLI. It needs 1.44 or newer (Docker
Engine 25+) and refuses a daemon that does not identify as Docker Engine,
Podman included. A socket proxy must therefore allow `GET /version`, or every
command fails at startup. The example compose has the rule; on a
`tecnativa/docker-socket-proxy` it is `VERSION=1`.

### Defaults to know

- `health.timeout`: `120s` (also the `--health-timeout` default). A container
  with no HEALTHCHECK must stay Running, with no restart, for
  `health.stability_window` (default `60s`) to count as healthy. A container
  with a HEALTHCHECK is always waited for at least its first probe (up to
  10m), even when this is shorter.
- `snapshots.retention`: `24h`. After a successful update the pre-update
  snapshot is kept until the first successful scan cycle that starts after the
  update **and** the retention has elapsed, whichever is later. `0s` destroys
  it at the next successful cycle. Needs `--data-dir`; without one the
  snapshot is destroyed at once. A snapshot kept after a failed rollback is
  never destroyed automatically.
- `--scan-interval`: `6h`. `cleanup.images`: off. `label_mode`: `opt-out`.

---

## Updating Bulwark itself

```sh
docker compose pull bulwark
docker compose up -d bulwark
```

Bulwark never updates its own container, with or without the
`bulwark.enable: "false"` label in the example compose: stopping itself
would cut the update off half way. It finds its own container from
`/proc/self/mountinfo` (or the cgroup, or a short-ID hostname) and holds
any update for it, so you still hear that a new version exists.
If you keep the label, record it once
(`docker exec bulwark bulwark labels trust --data-dir /data bulwark bulwark.enable=false`),
or bulwark reports it as an unrecorded trust label on every scan; see
[label-provenance.md](label-provenance.md).

## Interrupted updates

Only one update runs at a time, across the scheduler, `POST /api/v1/scans`
and a `bulwark scan --apply` that shares the daemon's `--data-dir` (it waits
on `<data-dir>/apply.lock`). Run `scan --apply` only with the daemon's own
`--data-dir` (inside the container, `--data-dir /data`): with
another directory the two processes cannot see each other's updates. Once
an update has started stopping a container, a scan timeout no longer cuts
it short and bulwark's own shutdown no longer cancels it. Docker still kills
bulwark when its stop grace period runs out (10s by default) and the next
start recovers the update, so give the bulwark service a longer
`stop_grace_period` (the example compose uses `35m`; see
[Deployment notes](#deployment-notes)) if you want a `docker compose down`
to let a running update finish, scheduled or started from the API or
dashboard.

If bulwark is killed part way (a restart, an OOM kill, a reboot), the next
`bulwark run --apply` (or `scan --apply --data-dir ...`) finishes or undoes
it before its first scan, from the journal in `<data-dir>/apply-journal.json`,
and sends a "Startup recovery" notification for each container (recovery runs
under `run --apply` and under `scan --apply` with a `--data-dir`, not with
`--dry-run`, and a recovered rollback does not fire the rollback hook). In several cases nothing is changed and the update is reported for a
human, e.g. the old container is running again or is gone:

- the new container had passed its health check and is running: the update
  is completed (if it is not running, everything is kept for a human);
- the new container had started and is still running, but there is no
  snapshot to restore: both containers are kept as they are (the new one
  keeps serving) and the update is reported for a human, because the new
  image may already have changed the data;
- otherwise the new container is removed, the snapshot restored if the new
  container had started, and the old container renamed back and started,
  followed by the containers sharing its network (`network_mode:
  service:`/`container:`) that were running before the update;
- bulwark stopped while re-attaching those containers to the new one: all
  of them are left as found and reported for a human;
- a `<name>-bulwark-old` container with no journal entry (an older bulwark,
  no `--data-dir`, a failure already reported) is never started: it is left
  as found and reported for a human on every start, and while it exists
  `<name>` is not updated.

While an update is in flight, and whenever bulwark leaves an old container
stopped on purpose (its data could not be restored), that container's
restart policy is set to `no`, so a Docker or host restart cannot start it
beside its replacement or on the wrong data; if the daemon refuses that
change, the update stops and the old container is restarted. Bulwark puts
the policy back whenever it starts the container again, and a "needs a
human" report names the policy it had. Without `--data-dir` there is no
journal, so nothing is recovered automatically; leftovers are only reported.
