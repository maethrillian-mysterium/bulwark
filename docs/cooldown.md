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
- If `first-seen.json` is unreadable the update is deferred and the file is left
  untouched. Fail closed.
- Entries older than 180 days are pruned.

## Behaviour

- A deferred update is still scanned, classified and notified about; its
  rationale starts with `DEFERRED by cooldown:` and the time it becomes
  eligible. Its risk level is unchanged.
- It is not applied and the verify gate is not evaluated for it.
- It is not a hold: a deferred container does not stop its Compose peers from
  updating.
- Approving that exact digest (`bulwark queue`) bypasses the cooldown: the
  operator vouches for it.
- When several `overrides.containers` patterns set `cooldown`, the longest
  wins. A per-container value replaces the global `min_age`, shorter or longer.
- Invalid values (negative, unparseable, over 90 days) are startup errors.
  `overrides.stacks.*.cooldown` is not supported.
