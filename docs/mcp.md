# Read-only MCP server

`bulwark mcp` lets AI agents look at what bulwark knows, over the
[Model Context Protocol](https://modelcontextprotocol.io). Agents can read,
explain and dry-run. They cannot approve, reject, pin, apply or use
break-glass: this server has no such tool, and the code behind those actions
is not reachable from it. A person does that in the dashboard or the CLI.

It is off unless you start it. It runs as its own process next to the daemon,
so it can have less access than the daemon has.

## Tools

| Tool | What it returns |
|---|---|
| `bulwark_list_containers` | Containers in the latest recorded scan (or an older one), with update status and risk |
| `bulwark_list_pending_updates` | Updates found by the latest scan, with risk, version change and whether a person approved or rejected each, and how many containers could not be checked |
| `bulwark_explain_verdict` | Everything about one container: risk and why, digests, vulnerabilities closed, decision, holds, earlier failures, and what has to happen next |
| `bulwark_list_scans` | Scan history with counts |
| `bulwark_list_audit_events` | Applies, failures, rollbacks, holds, decisions, canary steps and scans |
| `bulwark_dry_run_scan` | A scan run now that records, notifies and changes nothing |

What agents do not see: who made a decision, the note they left, the reason
given for a break-glass, changes to bulwark's settings, notifiers and trust
labels, and the text of release notes. Common forms of credentials and of
host file paths are masked in every answer. Error texts can still name
registries and hosts.

The audit log is read from its end, about the newest 15,000 events.

**The dry run** compares running images with their registries and classifies
the difference. It does not run the signature and vulnerability gate, and each
answer lists what it did not check. It asks the same registries as the daemon, so
it runs at most once per `--dry-run-interval` (default `1h`); calls in between
get the last result. The interval starts again when the server restarts.

Two things can make its verdict differ from the daemon's:

- To save the registry's pull limit for the daemon, it never reads a new
  image's version label itself. It uses the ones the daemon has read. Until
  then, an update to a floating tag such as `:16` shows as
  review. The daemon may rate it lower or, with a stricter patch policy, higher.
- It does not read release notes unless you pass `--fetch-notes`, so the
  daemon may rate an update riskier than the dry run does.

## Start it

Create a token of at least 32 characters. Use a new one: bulwark refuses to
start if it sees that this is also the API or DIUN token, because the API
token can approve updates.

```sh
mkdir -p secrets
(umask 077; openssl rand -hex 32 > ./secrets/mcp_token)
# The file must belong to the user inside the image, which is not root:
sudo chown "$(docker run --rm --entrypoint id ghcr.io/maethrillian-mysterium/bulwark:<release tag> -u bulwark)" ./secrets/mcp_token
```

Add a service next to the one in [`docker-compose.example.yaml`](../docker-compose.example.yaml):

```yaml
services:
  bulwark-mcp:
    image: ghcr.io/maethrillian-mysterium/bulwark:${BULWARK_VERSION}
    container_name: bulwark-mcp
    restart: unless-stopped
    depends_on:
      - socket-proxy
    command:
      - mcp
      - --data-dir=/data
      - --docker-host=tcp://socket-proxy:2375
      - --listen=:8090
    environment:
      BULWARK_MCP_TOKEN_FILE: /run/secrets/mcp_token
    secrets:
      - mcp_token
    volumes:
      - ./data:/data:ro            # the daemon's data directory, read-only
    ports:
      - "127.0.0.1:8090:8090"
    security_opt:
      - no-new-privileges:true
    cap_drop:
      - ALL
    read_only: true
    networks:
      - bulwark-internal           # to reach socket-proxy
      - bulwark-egress             # to reach registries for the dry run
    mem_limit: 128m
    healthcheck:
      test: ["CMD", "wget", "-qO-", "http://127.0.0.1:8090/healthz"]
      interval: 30s
      timeout: 5s
      retries: 3
    labels:
      bulwark.enable: "false"      # record it: see label-provenance.md

secrets:
  mcp_token:
    file: ./secrets/mcp_token
```

- **Mount the data directory read-only.** The server never writes to it, and
  `:ro` makes that hold whatever happens inside the container.
- **Socket proxy.** The server's Docker client refuses anything but `GET` and
  `HEAD`. If you turned on the apply rules of your socket proxy, give the MCP
  server a second proxy that has only the read rules.
- **No Docker or registry access wanted?** Use `--no-docker` and drop the
  proxy and the egress network. The dry-run tool is then not offered; the
  others work from the records.
- **Same verdicts as the daemon.** If the daemon has a `bulwark.yaml` that
  changes classification, exclusions, registries or the cooldown, mount it
  read-only and pass `--config`. Do not pass the API token along: a
  `${BULWARK_API_TOKEN}` in that file may stay unset here.
- **Beyond this host**, put a TLS reverse proxy in front, as for the dashboard
  ([DEPLOY.md](DEPLOY.md)). The token is sent with every request.

The data directory also holds the encrypted settings and their key, so whoever
takes over this process could read notifier credentials. No tool returns them.

## Connect a client

The endpoint is `http://<host>:8090/mcp`, transport Streamable HTTP, with the
header `Authorization: Bearer <token>`. For clients that take JSON:

```json
{
  "mcpServers": {
    "bulwark": {
      "type": "http",
      "url": "http://127.0.0.1:8090/mcp",
      "headers": { "Authorization": "Bearer ${BULWARK_MCP_TOKEN}" }
    }
  }
}
```

The server is stateless and speaks protocol revision 2026-07-28 as well as
2025-11-25 and 2025-06-18. It refuses requests that carry an
`Origin` header, so a web page cannot use it. Each client address gets 30
requests at once and two per second after that.

## Flags

| Flag | Default | Meaning |
|---|---|---|
| `--data-dir` | `$BULWARK_DATA_DIR` | The daemon's data directory. Required. |
| `--listen` | `127.0.0.1:8090` | Listen address |
| `--config` | none | The daemon's `bulwark.yaml` |
| `--docker-host` | discovered | Docker endpoint for the dry run |
| `--no-docker` | off | Do not connect to Docker; no dry-run tool |
| `--dry-run-interval` | `1h` | Minimum time between dry runs, at least `5m` |
| `--fetch-notes` | off | Read GitHub release notes in a dry run. Set `BULWARK_GITHUB_TOKEN` (or `_FILE`) with it, or it spends the hourly quota the daemon shares |
| `-v` | off | Verbose logging |

The token has no flag; it comes from `BULWARK_MCP_TOKEN` or
`BULWARK_MCP_TOKEN_FILE` ([secrets.md](secrets.md)).

## Why it is built this way

See [design/decision-mcp-read-only.md](design/decision-mcp-read-only.md).
