# Design note: the MCP server is read-only by construction

Status: implemented for v1.1 (unit U18). Components: `internal/mcp`, `internal/mcpsource`, `cmd/bulwark/mcp.go`, and the `ReadOnly` types in `internal/store`, `internal/configstore` and `internal/docker`.

## Problem

Agents are useful for reading bulwark's output: what is pending, why it is held, what changed. They are the wrong party to approve it. An agent reads text that image publishers wrote, so a publisher could try to talk one into an approval. The maintainer's rule is that agents may read, explain and dry-run, and that approving, pinning, applying and break-glass stay with a person.

## Decision

The boundary is which code the server can reach, not a permission it checks.

1. **A separate command with its own token.** `bulwark mcp` is not part of the daemon. It can run with a read-only data mount and a socket proxy that allows only reads. It refuses a token it can see is also the API or DIUN token, because the API token approves updates. It cannot see a token that only the daemon was given, so the documentation asks for a new one.
2. **No write path to call.** `internal/mcp` imports only the standard library and gets data through an interface that has no writing method. Records come from `store.ReadOnly` and `configstore.ReadOnly`, which have none either and create no files. The Docker client refuses everything but `GET` and `HEAD` before a request leaves the process.
3. **A fixed tool list.** Tests pin the tool names, the methods of the read-only types, the packages the server links, and the names `cmd/bulwark/mcp.go` uses from the shared command package. Another test calls every tool against a filled data directory and a Docker API, and checks that no file changed and that Docker saw only reads.

Adding a tool or widening what one returns changes what agents can do or see. That is the maintainer's decision, not a refactor.

## What agents see

- The audit log is an allow-list of update events. Settings, notifier and trust-label changes are left out, and so is any new action until someone lists it.
- Who decided, the note they left and the reason given for a break-glass are withheld. They are for people.
- Release-note text and vulnerability titles are withheld. They are publisher or third-party prose, the likeliest carrier of instructions aimed at an agent. The release URL and the vulnerability IDs are given instead.
- Names, image references, rationales and errors can still contain such text. Control and invisible characters are removed, common forms of credentials and of host file paths are masked, each string is capped, and the server tells the client to treat them as data. This lowers the risk of prompt injection and does not remove it. The boundary above is what limits the damage.
- When the server itself cannot read something, the cause goes to its log and the agent is told only that it failed. Errors that are part of a record, such as a failed registry lookup, are shown, and can name registries and hosts.
- Damage is reported, not skipped: a record that cannot be read is named in the answer, because silence would read as "clear".
- `next_step` is advice in plain words, written apart from the code that decides. A test compares the two for every combination of risk, decision and earlier failure.

## Dry run

The dry run is the daemon's scanner with read-only dependencies. It looks up first-seen times for the image cooldown without recording them. It does not run the signature and vulnerability gate, and says so, so an agent cannot report that an update would be applied.

It asks the same registries as the daemon, and a registry can limit that. An agent in a loop could use up the limit and blind the real scans, so one result is served for a whole interval, failures included, and only one scan runs at a time. The interval lives in memory, because the server writes nothing, so a restart resets it. For that reason a client must not be able to crash the server: recorded data is decoded for one call at a time, and only the end of the audit log is read. The dry run sends only the requests that find updates, which Docker Hub does not count as pulls. Version labels, which do count, come from the daemon's cache: a registry that reports no limit gives this process no way to see what the daemon has spent, and each would take half of the assumed limit. An update whose version the daemon has not read stays at REVIEW. Release notes are off by default for a sharper reason: GitHub's anonymous quota is per address, and a daemon that cannot fetch notes can miss a breaking-change keyword and rate an update lower than it should.

## Alternatives

- **An endpoint in the daemon.** Less to deploy, but the same process holds the approve and apply code, a writable data directory and the notifier credentials, and a crash or leak there stops updates.
- **The API with a read-only token scope.** The API has one token that can do everything. Scopes would be a permission check in front of write handlers, which is the design this note rejects.
- **The official Go SDK.** It is the better choice for a server that streams, samples or keeps sessions. This one answers five methods with plain JSON, and the SDK would add a dependency tree next to the update path. The cost is that a new protocol revision needs a change here.
- **stdio transport.** An agent would start the binary itself, with its own access to the data directory. The token and the read-only mount would mean little.
