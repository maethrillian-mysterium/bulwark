# Label modes

Container labels decide what bulwark manages. Three labels and one config key
shape that. Like every `bulwark.*` label they only count when you set them on
the container (compose `labels:` or `docker run --label`); a label an image
publisher baked in is ignored.

## Opt-in mode

```yaml
label_mode: opt-in   # default: opt-out
```

In `opt-out` mode (the default) bulwark manages every container except those
labelled `bulwark.enable: "false"`. In `opt-in` mode bulwark manages only
containers labelled `bulwark.enable: "true"`; every other container is ignored
(no scan, no notification). An unparseable value, an image-baked
`bulwark.enable: "true"` (the skip reason says so) or an image that cannot be
inspected never opts a container in. An unparseable or unverifiable label is
held: the container is scanned and reported but never applied. If an image bakes
in `bulwark.enable: "true"`, opt in with a different spelling such as `"yes"`.
`bulwark.enable` is a trust label: it counts only once you record it with
`bulwark labels trust` ([label-provenance.md](label-provenance.md)), so an
opt-in copied onto a container from an earlier image does not manage it. An
unrecorded `bulwark.enable` that is not an opt-in (`"false"`, a typo) holds the
container, and like any hold it also holds the rest of its compose project
until you record or remove the label.
`bulwark scan --apply` without `--config` runs in opt-out mode. Any other `label_mode` value is a startup error.

## Monitor-only

```yaml
labels:
  bulwark.monitor-only: "true"
```

The container is scanned and notified about like any other, with the
rationale prefixed `MONITOR-ONLY`, but bulwark never applies an update to it,
not even an approved one and not in dry-run. An invalid value holds the
container. A `bulwark.monitor-only` baked into the image is ignored and holds
the container from auto-apply; to monitor it, set the label on the container
with a different spelling of the same value (for example `"yes"` for a baked
`"true"`).

## Depends-on

```yaml
labels:
  bulwark.depends-on: "db,cache"
```

Comma-separated names that must be applied before this container. Names match
compose service names or container names within the same compose project;
standalone containers (no compose project) match container names among other
standalone containers. This adds to compose's own `depends_on`. It orders applies,
and a dependent is skipped (reported as stack-skipped) when a dependency named
by container name failed, rolled back or was held earlier in the same cycle.
Unknown names are ignored with a warning; cycles are tolerated with a warning. Names
may use letters, digits, `_`, `.` and `-`, at most 32 per label.
