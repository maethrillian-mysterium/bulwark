package detect

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
)

// BindMount is the host:container half of a Docker bind mount as it
// appears in HostConfig.Binds. Source is always absolute on the host.
type BindMount struct {
	Source      string
	Destination string
	// ReadOnly is true for a ":ro" bind or a Mounts entry with ReadOnly.
	ReadOnly bool
}

// ParseHostConfigBinds extracts the bind mounts from a container's
// raw HostConfig JSON blob: the .HostConfig.Binds strings
// ("/host/path:/container/path[:options]") and the .HostConfig.Mounts
// entries of type "bind" (the long `--mount` / Compose syntax, which
// never appears in Binds). Volume references (no leading slash, or a
// Mounts type other than bind) are filtered out: they're managed by
// Docker, not by the host filesystem Bulwark can snapshot.
//
// A nil or empty rawHostConfig returns nil, no error — the caller's
// "no binds means no auto-target" fallback handles this naturally.
func ParseHostConfigBinds(rawHostConfig json.RawMessage) ([]BindMount, error) {
	if len(rawHostConfig) == 0 {
		return nil, nil
	}
	var hc struct {
		Binds  []string `json:"Binds"`
		Mounts []struct {
			Type     string `json:"Type"`
			Source   string `json:"Source"`
			Target   string `json:"Target"`
			ReadOnly bool   `json:"ReadOnly"`
		} `json:"Mounts"`
	}
	if err := json.Unmarshal(rawHostConfig, &hc); err != nil {
		return nil, err
	}
	out := make([]BindMount, 0, len(hc.Binds))
	for _, b := range hc.Binds {
		bm, ok := parseBindEntry(b)
		if !ok {
			continue
		}
		out = append(out, bm)
	}
	for _, m := range hc.Mounts {
		if m.Type != "bind" || !strings.HasPrefix(m.Source, "/") || m.Target == "" {
			continue
		}
		out = append(out, BindMount{Source: m.Source, Destination: m.Target, ReadOnly: m.ReadOnly})
	}
	return out, nil
}

// parseBindEntry splits one HostConfig.Binds entry into source +
// destination, dropping the optional ":ro" / ":Z" / ... options. Named
// volumes (entries whose source doesn't start with "/") are rejected
// — Bulwark can't snapshot them via the host filesystem.
func parseBindEntry(entry string) (BindMount, bool) {
	if entry == "" {
		return BindMount{}, false
	}
	// Docker bind notation: source:dest[:options]. Windows paths
	// complicate things on that platform; Bulwark targets Linux hosts
	// where the bind is always absolute and uses '/' separators, so
	// the first ':' marks the source/dest boundary safely.
	idx := strings.Index(entry, ":")
	if idx <= 0 {
		return BindMount{}, false
	}
	src := entry[:idx]
	rest := entry[idx+1:]

	// Named volume: source doesn't start with '/'. Skip.
	if !strings.HasPrefix(src, "/") {
		return BindMount{}, false
	}

	dest, opts := rest, ""
	if i := strings.Index(rest, ":"); i >= 0 {
		dest, opts = rest[:i], rest[i+1:]
	}
	if dest == "" {
		return BindMount{}, false
	}
	ro := false
	for _, o := range strings.Split(opts, ",") {
		if o == "ro" {
			ro = true
		}
	}
	return BindMount{Source: src, Destination: dest, ReadOnly: ro}, true
}

// ErrNoTarget means none of the container's writable bind mounts lives
// on a filesystem bulwark can snapshot (or the host path could not be
// mapped).
var ErrNoTarget = errors.New("no writable bind mount on a snapshot-capable filesystem")

// ErrAmbiguousTarget means the container's writable binds span more than
// one dataset or subvolume, or one of them lies on a snapshot-capable
// filesystem but cannot be mapped. One snapshot would not cover all its
// data, so auto-inference refuses.
var ErrAmbiguousTarget = errors.New("writable binds do not resolve to exactly one snapshot target")

// ErrSharedTarget means another running container binds into the
// inferred snapshot target. Restoring that snapshot would revert the
// other container's data underneath it, so auto-inference refuses.
var ErrSharedTarget = errors.New("snapshot target is shared with another running container")

// resolved is one bind mapped to a snapshot target. root is the host
// path the target covers: the dataset's mountpoint or the subvolume path.
type resolved struct {
	target, root string
}

// resolveBind maps a bind source to its snapshot target. found reports
// whether the source lies on a candidate filesystem at all (fsType, when
// set, restricts candidates to the active backend's filesystem; the root
// filesystem "/" is never a candidate, so binds like /etc/localtime or
// the Docker socket can never select the OS root dataset). r.target is
// "" when the source is on a candidate filesystem but cannot be mapped.
func (t *MountTable) resolveBind(source, fsType string) (r resolved, found bool) {
	clean := filepath.Clean(source)
	m, ok := t.FindContaining(source)
	// A dataset bulwark cannot confirm as mounted (deeper than the match,
	// at the same path, or with no confirmed ancestor at all), or a
	// mount of another filesystem type, may hold the bind: the data may
	// live there rather than in the matched mount. Unknown, so the
	// caller refuses. OS-pool datasets are never candidates.
	for _, u := range t.unconfirmed {
		if t.onRootFilesystem(u) || !pathContains(u.MountPoint, clean) {
			continue
		}
		if !ok || len(u.MountPoint) > len(m.MountPoint) ||
			(u.MountPoint == m.MountPoint && u.Source != m.Source) {
			return resolved{}, true
		}
	}
	if !ok || t.onRootFilesystem(m) || (fsType != "" && m.FSType != fsType) {
		return resolved{}, false
	}
	// Another mount at or below the matched mountpoint that holds the
	// bind (including one mounted on top of the dataset's own path, or a
	// second snapshot-capable row at the same path) means the data may
	// not be in the matched mount.
	for _, o := range t.other {
		if pathContains(o, clean) && len(o) >= len(m.MountPoint) {
			return resolved{}, true
		}
	}
	for _, a := range t.all {
		if a.MountPoint == m.MountPoint && (a.Source != m.Source || a.FSType != m.FSType) {
			return resolved{}, true
		}
	}
	tgt := t.InferSnapshotTarget(m, source)
	if tgt == "" {
		return resolved{}, true
	}
	if m.FSType == "zfs" {
		return resolved{target: tgt, root: m.MountPoint}, true
	}
	return resolved{target: tgt, root: tgt}, true
}

// onRootFilesystem reports whether m belongs to the filesystem that holds
// "/": for ZFS, any dataset in a pool the zfs tool marked as an OS pool or
// in the pool of a "/" row (TrueNAS SCALE and
// root-on-ZFS distributions split the OS into child datasets such as
// .../var, which holds the Docker socket); for Btrfs, any mount of the
// root's device. OS data is never a snapshot target.
func (t *MountTable) onRootFilesystem(m Mount) bool {
	if m.MountPoint == "/" {
		return true
	}
	if m.FSType == "zfs" && t.osPools[poolOf(m.Source)] {
		return true
	}
	for _, r := range t.all {
		if r.MountPoint != "/" || r.FSType != m.FSType {
			continue
		}
		if m.FSType == "zfs" {
			return poolOf(r.Source) == poolOf(m.Source)
		}
		return r.Source == m.Source
	}
	return false
}

func poolOf(dataset string) string {
	if i := strings.Index(dataset, "/"); i >= 0 {
		return dataset[:i]
	}
	return dataset
}

// coversOtherFilesystem reports whether a writable bind at src contains a
// separate dataset or mounted subvolume below it, or the ZFS target has a
// legacy-mounted child whose path is unknown. Either way one snapshot of
// the target would not cover everything the container writes.
func (t *MountTable) coversOtherFilesystem(src string, target resolved, fsType string) bool {
	src = filepath.Clean(src)
	for _, m := range append(append([]Mount(nil), t.all...), t.unconfirmed...) {
		if m.MountPoint != src && pathContains(src, m.MountPoint) && !t.onRootFilesystem(m) {
			return true
		}
	}
	for _, o := range t.other {
		if pathContains(src, o) {
			return true
		}
	}
	if fsType == "zfs" || fsType == "" {
		// A legacy child of the target with no row has an unknown host
		// path and may sit under the bind. (Legacy datasets elsewhere,
		// such as TrueNAS's <pool>/.system, are not considered.)
		for name := range t.legacy {
			if !strings.HasPrefix(name, target.target+"/") {
				continue
			}
			known := false
			for _, m := range t.all {
				if m.FSType == "zfs" && m.Source == name {
					known = true
				}
			}
			if !known {
				return true
			}
		}
	}
	return false
}

// ResolveTarget infers the snapshot target for a container and refuses
// when restoring it would be unsafe. Rules:
//
//   - Only writable binds choose the target; read-only binds and binds on
//     filesystems bulwark cannot snapshot (including "/") are ignored.
//   - The writable binds on candidate filesystems must all resolve to one
//     target (ErrNoTarget for none, ErrAmbiguousTarget for several, for
//     one that cannot be mapped, or for one that contains a separate
//     dataset or mounted subvolume, or a legacy-mounted child dataset
//     whose path is unknown).
//   - The filesystem holding "/" is never a candidate (see
//     onRootFilesystem), and with fsType "zfs" a table whose ZFS rows
//     did not come from the zfs tool is refused.
//   - Another container in others (name -> binds; the caller passes the
//     other running containers, not this one) makes the target shared
//     (ErrSharedTarget) when one of its binds lies inside the target and
//     resolves to the same target or cannot be mapped, or when a writable
//     bind of its covers the target from above (Docker binds are
//     recursive). A bind inside the target on a separate child dataset
//     or subvolume is not affected by the restore and does not count.
//
// fsType, when non-empty, limits candidates to that filesystem ("zfs" or
// "btrfs", the active backend). Fail-closed: callers must not fall back
// to "no snapshot" on error.
func ResolveTarget(self []BindMount, others map[string][]BindMount, tbl *MountTable, fsType string) (string, error) {
	if tbl == nil {
		return "", fmt.Errorf("%w: no mount table", ErrNoTarget)
	}
	if fsType == "zfs" && tbl.zfsUnverified {
		return "", fmt.Errorf("%w: the zfs tool did not report dataset mountpoints", ErrNoTarget)
	}
	var chosen resolved
	var targets []string
	writable := 0
	for _, b := range self {
		if b.ReadOnly {
			continue
		}
		writable++
		r, found := tbl.resolveBind(b.Source, fsType)
		if !found {
			continue
		}
		if r.target == "" {
			return "", fmt.Errorf("%w: a writable bind could not be mapped to a dataset or subvolume", ErrAmbiguousTarget)
		}
		if chosen.target == "" {
			chosen = r
		}
		if r.target != chosen.target && !containsString(targets, r.target) {
			targets = append(targets, r.target)
		}
	}
	if chosen.target == "" {
		return "", fmt.Errorf("%w (%d writable binds checked)", ErrNoTarget, writable)
	}
	if len(targets) > 0 {
		return "", fmt.Errorf("%w: %s and %s", ErrAmbiguousTarget, chosen.target, strings.Join(targets, ", "))
	}
	for _, b := range self {
		if b.ReadOnly {
			continue
		}
		if r, found := tbl.resolveBind(b.Source, fsType); found && tbl.coversOtherFilesystem(b.Source, r, fsType) {
			return "", fmt.Errorf("%w: a writable bind of %s contains another dataset or subvolume", ErrAmbiguousTarget, chosen.target)
		}
	}
	names := make([]string, 0, len(others))
	for n := range others {
		names = append(names, n)
	}
	sort.Strings(names)
	var sharers []string
	for _, n := range names {
		for _, b := range others[n] {
			if tbl.sharesTarget(b, chosen, fsType) {
				sharers = append(sharers, n)
				break
			}
		}
	}
	if len(sharers) > 0 {
		return "", fmt.Errorf("%w: %s is also used by %s", ErrSharedTarget, chosen.target, strings.Join(sharers, ", "))
	}
	return chosen.target, nil
}

// sharesTarget applies ResolveTarget's sharing rule to one bind of
// another container. Unknown counts as shared.
func (t *MountTable) sharesTarget(b BindMount, target resolved, fsType string) bool {
	src := filepath.Clean(b.Source)
	if pathContains(target.root, src) {
		r, _ := t.resolveBind(src, fsType)
		return r.target == "" || r.target == target.target
	}
	// The other container binds an ancestor of the target: the restore
	// changes files it can write to. Read-only observers (a monitoring
	// agent binding "/" read-only) are not counted.
	return !b.ReadOnly && pathContains(src, target.root)
}

func containsString(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
