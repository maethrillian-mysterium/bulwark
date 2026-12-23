# Coming from Watchtower or DIUN

Bulwark is a successor to Watchtower's purpose, not a flag-for-flag clone. The
Watchtower repository was archived on 2025-12-17. DIUN is still maintained and
solves a different problem: it only detects new images and notifies, it never
updates anything. Bulwark can replace Watchtower outright, and it can sit next
to DIUN.

This guide maps every Watchtower flag, environment variable and label, and
DIUN's configuration keys and labels, to bulwark. Where bulwark has no
equivalent, it says so, and whether that is a deliberate choice ("out of
scope") or a later addition ("after v1").

## Things that behave differently

Read these before the tables.

- **Updates are gated, not automatic.** Watchtower applies every new image.
  Bulwark classifies each update as SAFE, REVIEW or BREAKING, runs it through
  the verify gate, and with `--apply` applies it unattended only if a human
  approved that exact digest (`bulwark queue approve`) or it is SAFE and
  signed by a trusted identity, and a vulnerability scan passed. Everything
  else stays in the queue and notifies you. Plan to approve updates for
  images whose publishers do not sign. See the README and
  [verify-gate.md](verify-gate.md).
- **Applying is opt-in.** `bulwark run` without `--apply` only scans and
  notifies, which is Watchtower's `--monitor-only`.
- **Snapshots and rollback.** `--apply` needs a snapshot backend
  (`snapshots.backend`) unless you set `snapshots.allow_apply_without_backend`
  explicitly. A failed health check rolls the container back.
- **`bulwark.*` labels are trust labels.** Labels such as `bulwark.enable`,
  `bulwark.hook.*` and `bulwark.snapshot.*` only count once you record them with
  `bulwark labels trust`; see [label-provenance.md](label-provenance.md). A
  label an image publisher baked in is ignored. An unknown `bulwark.*` label
  is not silently ignored: the container is held and the scan says why.
- **Strict configuration.** A config key that bulwark does not consume is a
  startup error. Run `bulwark validate-config --config bulwark.yaml`.
- **Cron has five fields.** Watchtower's `--schedule` has six (a leading
  seconds field). Drop the seconds when you move to `--cron`.
- **Default interval is 6 hours**, not 24.

## Watchtower flags and environment variables

Bulwark's daemon is `bulwark run`. `bulwark scan` is the one-shot command.
Where the table says "config", the key is in
[`configs/bulwark.example.yaml`](../configs/bulwark.example.yaml).

| Watchtower | Bulwark |
|---|---|
| `TZ` | `TZ`, the same variable (the example compose sets it). |
| `--cleanup`, `WATCHTOWER_CLEANUP` | `cleanup.images: true` (config, off by default). Bulwark keeps the previous image until the next successful update of that container and while its retained snapshot exists, and never removes an image another container uses. |
| `--remove-volumes`, `WATCHTOWER_REMOVE_VOLUMES` | Out of scope, not planned. It destroys data, which conflicts with snapshots and rollback. Bulwark carries anonymous volumes across a recreate. |
| `--debug` / `-d`, `WATCHTOWER_DEBUG` | `logging.level: debug`, or `-v` on `run`, `scan` and `serve`. |
| `--trace`, `WATCHTOWER_TRACE` | No equivalent. The most verbose level is `debug`, and secret values are never written to logs. |
| `--log-level`, `WATCHTOWER_LOG_LEVEL` | `logging.level` (debug, info, warn, error). |
| `--log-format` / `-l`, `WATCHTOWER_LOG_FORMAT` | `logging.format` (`text` or `json`). |
| `--no-color`, `NO_COLOR` | `bulwark scan --no-color`. The daemon's logs are plain text or JSON. |
| `--host` / `-H`, `DOCKER_HOST` | `docker.host` or `--docker-host`. With neither set, bulwark finds the daemon like the `docker` CLI: `DOCKER_HOST`, then the current context, then `/var/run/docker.sock`. A socket proxy is the recommended setup. |
| `--api-version` / `-a`, `DOCKER_API_VERSION` | No setting. Bulwark negotiates the API version at startup and requires 1.44 or newer (Docker Engine 25+). The socket proxy must allow `GET /version`. See [platform-support.md](platform-support.md). |
| `--include-restarting`, `WATCHTOWER_INCLUDE_RESTARTING` | `docker.include_restarting: true`. |
| `--include-stopped` / `-S`, `WATCHTOWER_INCLUDE_STOPPED` | `--all` on `run` and `scan`. |
| `--revive-stopped`, `WATCHTOWER_REVIVE_STOPPED` | Out of scope, not planned. Bulwark does not start containers that were stopped. |
| `--interval` / `-i`, `WATCHTOWER_POLL_INTERVAL` | `--scan-interval` (a duration such as `6h`, not seconds) or `schedule.scan_interval`. `--cron` or `schedule.check` replaces it. |
| `--schedule` / `-s`, `WATCHTOWER_SCHEDULE` | `--cron "0 3 * * *"` or `schedule.check` (five fields). Add `schedule.maintenance_windows` to limit when updates apply, and `schedule.jitter` to spread scans out. |
| `--label-enable`, `WATCHTOWER_LABEL_ENABLE` | `label_mode: opt-in` (config). Only containers with `bulwark.enable: "true"` are managed; see [label-modes.md](label-modes.md). |
| Positional container names (`watchtower nginx redis`) | No positional arguments. Either set `label_mode: opt-in` and give those containers `bulwark.enable: "true"`, or keep the default opt-out mode and list everything else under `exclude.containers` (config). |
| `--disable-containers` / `-x`, `WATCHTOWER_DISABLE_CONTAINERS` | `exclude.containers`, `exclude.stacks` and `exclude.images` (config), or the label `bulwark.enable: "false"`. |
| `--monitor-only`, `WATCHTOWER_MONITOR_ONLY` | Run without `--apply`: bulwark scans and notifies. Per container, use the label `bulwark.monitor-only: "true"`. |
| `--label-take-precedence`, `WATCHTOWER_LABEL_TAKE_PRECEDENCE` | No equivalent needed. Applying is a daemon-wide switch (`--apply`), and a container's `bulwark.monitor-only` label always stops its apply. |
| `--no-restart`, `WATCHTOWER_NO_RESTART` | Out of scope, not planned. Bulwark's model is verify, snapshot, recreate, health-check. |
| `--no-pull`, `WATCHTOWER_NO_PULL` | Out of scope, not planned, for the same reason. Bulwark checks for updates by comparing registry digests without pulling, and pulls only to apply. |
| `--no-startup-message`, `WATCHTOWER_NO_STARTUP_MESSAGE` | Not needed: bulwark sends no startup notification. |
| `--run-once` / `-R`, `WATCHTOWER_RUN_ONCE` | `bulwark scan --apply` (add `--notify` to send notifications). Use the daemon's `--data-dir`; see [DEPLOY.md](DEPLOY.md#deployment-notes). |
| `--http-api-update`, `WATCHTOWER_HTTP_API_UPDATE` | `POST /api/v1/scans` triggers a cycle (optional `?image=` limits what is applied). It is always available when the API is enabled, alongside the schedule. |
| `--http-api-token`, `WATCHTOWER_HTTP_API_TOKEN` | `api.auth` with `type: bearer` and a token, or `forward-proxy` for SSO. Secrets can come from `${VAR}` or `VAR_FILE`; see [secrets.md](secrets.md). |
| `--http-api-periodic-polls`, `WATCHTOWER_HTTP_API_PERIODIC_POLLS` | No setting. The schedule and the API trigger always run together. |
| `--http-api-metrics`, `WATCHTOWER_HTTP_API_METRICS` | Prometheus metrics are served at `GET /metrics` on the API listener. See DEPLOY.md, Prometheus scrape config. |
| `--scope`, `WATCHTOWER_SCOPE` | Not in v1. Scope (two instances managing disjoint containers) is planned for after v1. Until then run one bulwark per Docker host and use `exclude` or `label_mode: opt-in`. |
| `--rolling-restart`, `WATCHTOWER_ROLLING_RESTART` | No setting. Bulwark always applies one container at a time, in dependency order, and only one update runs at a time. |
| `--stop-timeout`, `WATCHTOWER_TIMEOUT` | No global setting. Bulwark honours each container's own `stop_grace_period` (the engine default is 10s) and its stop signal. |
| `--tlsverify`, `DOCKER_TLS_VERIFY`, `DOCKER_CERT_PATH` | `docker.tls.enabled`, `docker.tls.ca`, `docker.tls.cert`, `docker.tls.key`. With `docker.host` empty, bulwark also reads `DOCKER_TLS_VERIFY` and `DOCKER_CERT_PATH` like the CLI. Certificates are always verified. |
| `--warn-on-head-failure`, `WATCHTOWER_WARN_ON_HEAD_FAILURE` | No equivalent. |
| `--health-check` | Use the HTTP endpoints `GET /healthz` and `GET /readyz`. The compose example's healthcheck calls `/healthz`. |
| `--porcelain` / `-P`, `WATCHTOWER_PORCELAIN` | `bulwark scan --json`. |
| `--enable-lifecycle-hooks`, `WATCHTOWER_LIFECYCLE_HOOKS` | No switch. Hooks run when a `bulwark.hook.*` label is set and recorded, and the script is under `hooks.hooks_root` (default `/hooks`). |
| `--help` | `bulwark <command> --help`. |

### Notification flags

Watchtower sends notifications through shoutrrr. Bulwark implements the
shoutrrr URL format natively for ntfy, Discord, Slack, SMTP, Gotify, Pushover,
Telegram and generic webhooks (`notifications.shoutrrr.urls`, a YAML list), so
most existing URLs carry over. Any other scheme is a startup error. The
parameters each scheme accepts are in the README. Bulwark also has native
channels: `notifications.slack`, `discord`, `smtp`, `ntfy`, `homeassistant`
and `generic`.

| Watchtower | Bulwark |
|---|---|
| `--notifications`, `WATCHTOWER_NOTIFICATIONS` (legacy channel selector) | Enable the channel in config (`notifications.<channel>.enabled`). |
| `--notification-url`, `WATCHTOWER_NOTIFICATION_URL` | `notifications.shoutrrr.urls` (a list, not space-separated). Keep tokens in `${VAR}`. |
| `--notification-template`, `WATCHTOWER_NOTIFICATION_TEMPLATE` | `notifications.shoutrrr.templates.title` and `.body`. These are Go `text/template`s over bulwark's own event fields (for example `{{ .Container }}`, `{{ .From }}`, `{{ .To }}`), not Watchtower's session data, so existing templates need rewriting. Preview with `bulwark notify-test --render`. |
| `--notification-report`, `WATCHTOWER_NOTIFICATION_REPORT` | No equivalent. Bulwark sends one event per container; `notifications.digest` batches non-urgent events on a schedule. |
| `--notifications-level`, `WATCHTOWER_NOTIFICATIONS_LEVEL` | `min_level` on each channel (`safe`, `review` or `breaking`). Failures, rollbacks and trust-gate blocks always bypass it. |
| `--notifications-hostname`, `WATCHTOWER_NOTIFICATIONS_HOSTNAME` | No setting. Put the host name in a title template. |
| `--notifications-delay`, `WATCHTOWER_NOTIFICATIONS_DELAY` | No equivalent. Use digest mode for batching. |
| `--notification-title-tag`, `WATCHTOWER_NOTIFICATION_TITLE_TAG` | Add the prefix in the title template. Failure titles keep their built-in marker. |
| `--notification-skip-title`, `WATCHTOWER_NOTIFICATION_SKIP_TITLE` | No equivalent. Titles come from templates, and shoutrrr's `title` parameter is not accepted. |
| `--notification-log-stdout`, `WATCHTOWER_NOTIFICATION_LOG_STDOUT` | No equivalent; there is no `logger://` scheme. Bulwark logs what it sends. |
| `--notification-email-from`, `-to`, `-server`, `-server-port`, `-server-user`, `-server-password` (and their `WATCHTOWER_NOTIFICATION_EMAIL_*` variables) | `notifications.smtp` in config, or an `smtp://` shoutrrr URL (`from`, `to`, host and port, user and password in the URL). Credentials are only sent over TLS (localhost excepted). |
| `--notification-email-server-tls-skip-verify` | Not supported. Certificates are always verified. |
| `--notification-email-delay` | No equivalent. |
| `--notification-email-subjecttag` | The `subject` parameter of the `smtp://` URL, or the title template. |
| `--notification-slack-hook-url`, `--notification-slack-identifier`, `--notification-slack-channel` (and `WATCHTOWER_NOTIFICATION_SLACK_*`) | `notifications.slack`, or a `slack://` URL: the webhook form, or the bot form `slack://xoxb:TOKEN@CHANNEL` with `botname`. |
| `--notification-msteams-hook`, `--notification-msteams-data` (and the `WATCHTOWER_NOTIFICATION_MSTEAMS_*` variables) | Teams is supported only as a notifier configured in the dashboard (stored in bulwark's config store), not in YAML and not as a shoutrrr URL. There is no equivalent of the log-data option. For YAML-only setups, use a generic webhook to a Teams workflow. |
| `WATCHTOWER_NOTIFICATION_GOTIFY_URL`, `--notification-gotify-token`, `--notification-gotify-tls-skip-verify` | A `gotify://host/APP_TOKEN` URL. `disabletls` selects plain HTTP; skipping certificate verification is not supported. |

### Registry credentials and Docker config

| Watchtower | Bulwark |
|---|---|
| `REPO_USER`, `REPO_PASS` | `registries.hosts.<host>.username` and `.password` (or `identity_token`), with `${VAR}` or `_FILE` for the secret. |
| `DOCKER_CONFIG` (directory holding `config.json`) | `registries.use_docker_config: true` and `registries.docker_config_path`. Bulwark reads `auths`, `credHelpers` and `credsStore`. The official image ships no credential helpers; mount one if you need it. |

## Watchtower labels

| Watchtower label | Bulwark |
|---|---|
| `com.centurylinklabs.watchtower` (bare, `"true"`; marks Watchtower's own container) | No equivalent needed. Bulwark finds its own container itself and never updates it (it holds the update and notifies). Drop the label with Watchtower. If you want the exclusion explicit, label bulwark `bulwark.enable: "false"` and record it with `bulwark labels trust`, as the compose example does. |
| `com.centurylinklabs.watchtower.enable` | `bulwark.enable`. `"false"` excludes the container; `"true"` includes it under `label_mode: opt-in`. Record it with `bulwark labels trust`. |
| `com.centurylinklabs.watchtower.monitor-only` | `bulwark.monitor-only: "true"`. |
| `com.centurylinklabs.watchtower.no-pull` | Out of scope, not planned (see `--no-pull`). |
| `com.centurylinklabs.watchtower.scope` | After v1 (see `--scope`). |
| `com.centurylinklabs.watchtower.depends-on` | `bulwark.depends-on` (comma-separated names). Compose `depends_on` is also honoured, and containers using `network_mode: service:X` or `container:X` are restarted and health-checked after their parent is recreated, or the update is held for review. |
| `com.centurylinklabs.watchtower.stop-signal` | No label. Bulwark uses the container's own configured stop signal and `stop_grace_period`. |
| `com.centurylinklabs.watchtower.lifecycle.pre-check` | No equivalent. |
| `com.centurylinklabs.watchtower.lifecycle.post-check` | No equivalent. |
| `com.centurylinklabs.watchtower.lifecycle.pre-update` | `bulwark.hook.pre-update`. The script runs on bulwark's side (not inside the managed container) and a failure aborts the update. It must be under `hooks.hooks_root`, and the label must be recorded with `bulwark labels trust`. |
| `com.centurylinklabs.watchtower.lifecycle.post-update` | `bulwark.hook.post-update`, with the same rules. |
| `com.centurylinklabs.watchtower.lifecycle.pre-update-timeout`, `.post-update-timeout` | No label. A hook has a 60 second timeout. |
| (none) | New in bulwark: `bulwark.hook.rollback`, `bulwark.risk`, `bulwark.health.timeout`, `bulwark.snapshot.dataset`, `bulwark.snapshot.auto`, `bulwark.verify.break-glass`, `bulwark.verify.break-glass-expires`. |

Watchtower hooks run commands inside the container with `sh`. Bulwark hooks are
scripts you mount into the bulwark container, so a hook that did
`docker exec`-style work inside the target must be rewritten, for example to
call that service's own API or CLI from the script.

## DIUN configuration

DIUN watches registries and sends notifications; bulwark scans, decides,
applies and notifies. Bulwark keeps no DIUN-style watch list: it scans the
containers running on the Docker host.

| DIUN | Bulwark |
|---|---|
| `db.path` | `--data-dir` (history, dedup, queue, pins and more). |
| `watch.workers` | `--concurrency`. |
| `watch.schedule` | `--cron`, `--scan-interval`, `schedule.check` or `schedule.scan_interval`. |
| `watch.jitter` | `schedule.jitter`. |
| `watch.firstCheckNotif` | No setting. |
| `watch.runOnStartup` | On by default. `--no-initial-scan` turns it off. |
| `defaults.watchMode`, `sortTags`, `maxTags`, `includeTags`, `excludeTags` | New-tag discovery (offering `1.2.4` when you run `1.2.3`) is not in v1; native discovery comes after v1. Keep DIUN for this and send its webhook to bulwark (below). Bulwark itself follows the tag a container runs and notices digest changes. |
| `defaults.notifyOn` | `min_level` on each channel, plus deduplication of repeated events (`--dedup-ttl`). |
| `metrics.*` | `GET /metrics` on the API listener. |
| `notif.amqp`, `notif.rocketchat` | No equivalent. Use a generic webhook to a bridge. |
| `notif.discord` | `notifications.discord`, or a `discord://TOKEN@WEBHOOK_ID` URL in `notifications.shoutrrr.urls`. |
| `notif.pushover` | A `pushover://shoutrrr:API_TOKEN@USER_KEY/` URL in `notifications.shoutrrr.urls`. |
| `notif.apprise`, `notif.elasticsearch`, `notif.matrix`, `notif.mqtt`, `notif.signalrest` | No equivalent. Use a generic webhook to a bridge. |
| `notif.gotify` | A `gotify://` URL in `notifications.shoutrrr.urls`. |
| `notif.mail` | `notifications.smtp` or an `smtp://` URL. |
| `notif.ntfy` | `notifications.ntfy` or an `ntfy://` URL. |
| `notif.script` | No equivalent. Bulwark's hooks run around updates; they are not notifiers. Use a generic webhook. |
| `notif.slack` | `notifications.slack` or a `slack://` URL. |
| `notif.teams` | The Teams notifier in the dashboard (see above). |
| `notif.telegram` | A `telegram://` URL. |
| `notif.webhook` | `notifications.generic`, or a `generic://` URL. Bulwark's webhook payload is its own, not DIUN's. |
| `regopts` (`name`, `selector`, `username`, `password`) | `registries.hosts.<host>` with `username` and `password` or `identity_token`. |
| `regopts.timeout` | No setting. |
| `regopts.insecureTLS` | `registries.insecure_tls` and `registries.plain_http`, which list each registry explicitly (never Docker Hub) and warn at startup. |
| `providers.docker` | The native scanner. `endpoint`, `apiVersion`, `tlsCertsPath` and `tlsVerify` map to `docker.host`, the negotiated API version and `docker.tls.*`. |
| `providers.docker.watchStopped` | `--all`. |
| `providers.docker.watchByDefault: false` | `label_mode: opt-in`. |
| `providers.swarm`, `kubernetes`, `nomad`, `containerd` | Out of scope. Bulwark manages Docker and Compose hosts only. |
| `providers.file`, Dockerfile provider | No equivalent for watching. `bulwark admit` and `bulwark capture` read compose files for different purposes (a deploy gate and digest pinning). |

## DIUN labels

| DIUN label | Bulwark |
|---|---|
| `diun.enable` | `bulwark.enable: "true"` under `label_mode: opt-in`. Under the default opt-out mode every container is managed. |
| `diun.regopt` | `registries.hosts.<host>` (credentials are per registry host). |
| `diun.watch_mode`, `diun.sort_tags`, `diun.max_tags`, `diun.include_tags`, `diun.exclude_tags` | After v1 (new-tag discovery). |
| `diun.notify_on` | Channel `min_level`; `bulwark.monitor-only: "true"` makes a container notify-only. |
| `diun.assume_immutable_tags` | No equivalent. |
| `diun.hub_link` | No equivalent. Bulwark finds release notes from the image's source. |
| `diun.platform` | Out of scope; bulwark follows the platform the container runs. |
| `diun.metadata.*` | No equivalent. |

## Using DIUN and bulwark together

- **Keep DIUN for notification-only images.** Because DIUN never updates
  anything, you can keep it for images you want to hear about but not
  manage with bulwark (exclude them from bulwark with `exclude.images` or
  `bulwark.enable: "false"`), and for registries or hosts that bulwark does not
  cover.
- **Feed DIUN's updates to bulwark.** Bulwark has a DIUN webhook receiver at
  `POST /api/v1/webhooks/diun`. By default it only classifies what DIUN
  reports and notifies you. It queues a candidate (kept in review until you
  pin it, with the scan result, changelog and signature status pre-filled)
  only when the verify gate is explicitly configured **and** a `--data-dir`
  is set, and only for updates that pass verification. Set `api.diun.token`
  (optionally with HMAC replay protection; DIUN cannot sign requests itself, so
  put the `bulwark-diun-relay` sidecar in front, see DEPLOY.md): it is optional on its own, and
  an empty token means anonymous access, but bulwark refuses to start with
  reconcile enabled and no token or HMAC secret. Recommended in every case.
  See [DEPLOY.md](DEPLOY.md), Step 7.
