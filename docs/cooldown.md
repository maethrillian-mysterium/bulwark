# Image cooldown

A supply-chain delay: an update is not eligible to apply until Bulwark has
known its image digest for a minimum time. It runs before the trust gate
([verify-gate.md](verify-gate.md)), so a freshly published image gets time to be
noticed, yanked or reported before anything pulls it. Off by default.

```yaml
cooldown:
  min_age: 7d        # Go duration (72h) or whole days (7d); max 90d; "0"/empty = off

overrides:
  containers:
    "*-db":
      cooldown: 14d  # replaces min_age for matching containers; "0" disables it
```

## What "age" means

Age is the time since Bulwark **first saw** that registry digest for that
repository, remembered in `<data-dir>/first-seen.json`. It is not the image's
own `created` timestamp: the publisher controls that field (an attacker can
backdate it, reproducible builds pin it to 1970), so it would defeat the delay.

Consequences:

- On a fresh data dir every pending update waits one full cooldown.
- Without a data dir the age cannot be measured, so every update is deferred.
- If `first-seen.json` is unreadable or corrupt, every update is deferred
  (logged at Warn, reason "first-seen memory unreadable or unwritable") and the
  file is left untouched until you fix or remove it. Fail closed.
- A first-seen time in the future (the clock moved back) is rewritten to now.
- Entries older than 180 days are pruned.

## Behaviour

- A deferred update is still scanned, classified and notified about; its
  rationale starts with `DEFERRED by cooldown:` and the time it becomes
  eligible. Its risk level is unchanged.
- It is not applied and the verify gate is not evaluated for it.
- It is not a hold: a deferred container does not stop its Compose peers from
  updating.
- Approving in the queue or dashboard approves whatever digest the latest scan
  holds, and that approval bypasses the cooldown. Before approving, check the
  `DEFERRED by cooldown, first seen ...` text in the rationale. Binding an
  approval to the digest the reviewer saw is a planned follow-up.
- Deferral is not a stack hold and does not block `bulwark.depends-on`
  dependents (same as an update awaiting review).
- Liveness: a tag republished more often than `min_age` (nightly, latest)
  never becomes eligible, because each new digest restarts the clock. Use a
  shorter per-container cooldown, `0`, or approve manually.
- With `security.auto_apply_urgent_safe`, the cooldown also delays
  CVE-closing SAFE updates. This is deliberate: a malicious image can claim to
  close CVEs.
- When several `overrides.containers` patterns set `cooldown`, the longest
  wins. A per-container value replaces the global `min_age`, shorter or longer.
- Values must be `0` or at least `1m` and at most 90 days. Invalid values
  (negative, unparseable, sub-minute, over 90 days) are startup errors. An
  unparseable per-container value that reaches the scanner anyway is reported
  as a problem for that container and holds it; it never falls back to the
  global value.
  `overrides.stacks.*.cooldown` is not supported.
