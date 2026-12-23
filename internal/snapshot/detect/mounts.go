package detect

import (
	"bufio"
	"bytes"
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/snapshot"
)

// Mount represents one line from /proc/mounts in the form Bulwark cares
// about. Source is the device or dataset name (zfs dataset for zfs,
// device path for btrfs); MountPoint is the absolute host path the fs
// is mounted at; FSType is "zfs" / "btrfs" / etc.
type Mount struct {
	Source     string
	MountPoint string
	FSType     string
}

// MountTable holds the zfs + btrfs mounts the daemon has discovered,
// keyed by HOST path. Docker reports bind sources as host paths, so the
// table must speak host paths too, even when bulwark runs in a
// container with its own mount namespace:
//
//   - ZFS entries come from `zfs list -o name,mountpoint,mounted`. The
//     mountpoint property is the dataset's host mount path (altroot
//     included, as on TrueNAS's /mnt) whatever namespace asks, so this
//     is the host's table for ZFS. bulwark's own /proc/mounts is used
//     for ZFS only when the zfs tool cannot be run.
//   - Btrfs entries come from /proc/mounts. They are host paths when
//     bulwark runs on the host, or when the host path is bound into the
//     bulwark container at the same path.
//
// The list is sorted by MountPoint length descending so FindContaining
// picks the deepest match (closest to the operator's bind path) on the
// first hit.
type MountTable struct {
	all []Mount
	// stat reports (device, inode) for a path; used to find a Btrfs
	// subvolume root. Defaults to statDevIno.
	stat func(path string) (dev, ino uint64, err error)

	// zfsUnverified is true when the table was loaded from the host but
	// the zfs tool did not answer, so ZFS rows (if any) are bulwark's own
	// namespace paths and cannot be trusted as host paths.
	zfsUnverified bool
	// legacy holds datasets with mountpoint=legacy; a legacy dataset
	// without a row in all is one whose host mount path is unknown.
	legacy map[string]bool
	// osPools holds ZFS pools that carry the operating system (see
	// zfsListing); no dataset in them is ever a snapshot target.
	osPools map[string]bool
	// unconfirmed: see zfsListing.
	unconfirmed []Mount
	// other holds mount points of filesystems bulwark cannot snapshot
	// (nfs, ext4, tmpfs, ...) from /proc/mounts. One nested inside a
	// dataset means files below it are not in that dataset.
	other []string
	// reload rebuilds the table from the host; nil for tables built by
	// NewMountTable.
	reload func(ctx context.Context) (*MountTable, error)
}

// Fresh returns a newly loaded table when this one was loaded from the
// host, so datasets created since startup (TrueNAS makes one per app)
// are seen; otherwise it returns t. A reload error is returned, not
// papered over with the stale table.
func (t *MountTable) Fresh(ctx context.Context) (*MountTable, error) {
	if t == nil || t.reload == nil {
		return t, nil
	}
	return t.reload(ctx)
}

// zfsListTimeout bounds the startup `zfs list`; a hung zfs tool must not
// hang daemon start.
const zfsListTimeout = 30 * time.Second

// LoadMountTable builds the host mount table: ZFS from the zfs tool when
// it runs, Btrfs (and ZFS as a fallback) from /proc/mounts.
func LoadMountTable() (*MountTable, error) {
	return loadHost(context.Background())
}

func loadHost(ctx context.Context) (*MountTable, error) {
	ctx, cancel := context.WithTimeout(ctx, zfsListTimeout)
	defer cancel()
	tbl, err := loadMountTable(ctx, os.DirFS("/"), snapshot.ExecRunner{})
	if tbl != nil {
		tbl.reload = loadHost
	}
	return tbl, err
}

func loadMountTable(ctx context.Context, probeFS fs.FS, r snapshot.Runner) (*MountTable, error) {
	tbl, err := loadMountTableFromFS(probeFS)
	if err != nil {
		return tbl, err
	}
	if r == nil || !r.Available(ctx, "zfs") {
		tbl.zfsUnverified = true
		return tbl, nil
	}
	listing, ok := listZFSMounts(ctx, r)
	if !ok {
		tbl.zfsUnverified = true
		return tbl, nil
	}
	tbl.legacy, tbl.osPools = listing.legacy, listing.osPools
	legacy := listing.legacy
	// libzfs's "mounted" matches by dataset name in bulwark's namespace,
	// not by path. A row is confirmed only when bulwark also sees the
	// dataset mounted at its host mountpoint, so the host path, and any
	// other filesystem mounted under it, is visible here. Inside a
	// container that needs the host data path bound at the same path
	// (with rslave propagation so later mounts appear).
	visible := map[Mount]bool{}
	for _, m := range tbl.all {
		if m.FSType == "zfs" {
			visible[Mount{Source: m.Source, MountPoint: filepath.Clean(m.MountPoint), FSType: "zfs"}] = true
		}
	}
	var zfsMounts []Mount
	tbl.unconfirmed = listing.unconfirmed
	for _, m := range listing.mounts {
		if visible[m] {
			zfsMounts = append(zfsMounts, m)
		} else {
			tbl.unconfirmed = append(tbl.unconfirmed, m)
		}
	}
	// The zfs tool answered: its host mountpoints replace whatever ZFS
	// rows bulwark's own namespace showed, except for datasets with
	// mountpoint=legacy, whose mount path only /proc/mounts knows.
	merged := make([]Mount, 0, len(tbl.all)+len(zfsMounts))
	for _, m := range tbl.all {
		if m.FSType != "zfs" || legacy[m.Source] {
			merged = append(merged, m)
		}
	}
	merged = append(merged, zfsMounts...)
	sortDeepestFirst(merged)
	tbl.all = merged
	return tbl, nil
}

func loadMountTableFromFS(probeFS fs.FS) (*MountTable, error) {
	f, err := probeFS.Open("proc/mounts")
	if err != nil {
		// No /proc/mounts (containers without /proc bind, BSDs, etc.):
		// return an empty table; auto-inference then misses and the
		// updater refuses the update rather than skip the snapshot.
		return &MountTable{}, nil
	}
	defer f.Close()

	mounts := []Mount{}
	var other []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 3 {
			continue
		}
		fstype := fields[2]
		// Only fs types Bulwark can snapshot today become rows. Adding
		// new backends extends this allowlist.
		if fstype != "zfs" && fstype != "btrfs" {
			if mp := unescapeMount(fields[1]); mp != "/" {
				other = append(other, filepath.Clean(mp))
			}
			continue
		}
		// Decode space → \040 escapes (mount paths can contain spaces).
		mounts = append(mounts, Mount{
			Source:     unescapeMount(fields[0]),
			MountPoint: unescapeMount(fields[1]),
			FSType:     fstype,
		})
	}
	// Deepest mount point first so FindContaining's linear scan hits
	// the most specific match before any parent.
	sortDeepestFirst(mounts)
	return &MountTable{all: mounts, other: other}, nil
}

// zfsListing is what `zfs list` tells bulwark about the host's datasets.
type zfsListing struct {
	mounts []Mount
	// legacy holds datasets with mountpoint=legacy (mounted through
	// fstab, so their path comes from /proc/mounts).
	legacy map[string]bool
	// osPools holds pools that carry the operating system: a dataset
	// with mountpoint "/" or any dataset under <pool>/ROOT/ (the boot
	// environment layout of TrueNAS SCALE's boot-pool, Proxmox and
	// Ubuntu root-on-ZFS, where the root itself is often legacy-mounted
	// and so invisible from inside a container).
	osPools map[string]bool
	// unconfirmed holds datasets that may be mounted on the host but
	// whose mount bulwark cannot confirm (see listZFSMounts).
	unconfirmed []Mount
}

// listZFSMounts lists the host's ZFS filesystems. A dataset with a real
// mountpoint is a row only when `mounted` says yes. libzfs answers that
// from bulwark's own mount namespace, so inside a container a dataset the
// host mounted after bulwark started (bind propagation is private by
// default) or a locked encrypted dataset reads "no"; such datasets (and
// any mountpoint claimed by two mounted datasets) go to unconfirmed, and
// a bind under one is refused rather than attributed to the parent
// dataset. canmount=off datasets are never mounted, so their paths belong
// to the parent and they are skipped. "none" and "-" are skipped.
func listZFSMounts(ctx context.Context, r snapshot.Runner) (zfsListing, bool) {
	out, err := r.Run(ctx, "zfs", "list", "-H", "-t", "filesystem", "-o", "name,mountpoint,mounted,canmount")
	if err != nil {
		return zfsListing{}, false
	}
	l := zfsListing{legacy: map[string]bool{}, osPools: map[string]bool{}}
	byPath := map[string][]Mount{}
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		// -H separates fields with a single tab; mountpoints may hold spaces.
		fields := strings.Split(sc.Text(), "\t")
		if len(fields) != 4 {
			continue
		}
		name, mp, mounted, canmount := fields[0], fields[1], fields[2], fields[3]
		if strings.Contains(name, "/ROOT/") || filepath.Clean(mp) == "/" {
			l.osPools[poolOf(name)] = true
		}
		if mp == "legacy" {
			l.legacy[name] = true
			continue
		}
		if !strings.HasPrefix(mp, "/") || (canmount == "off" && mounted != "yes") {
			continue
		}
		m := Mount{Source: name, MountPoint: filepath.Clean(mp), FSType: "zfs"}
		if mounted != "yes" {
			l.unconfirmed = append(l.unconfirmed, m)
			continue
		}
		byPath[m.MountPoint] = append(byPath[m.MountPoint], m)
	}
	if sc.Err() != nil {
		return zfsListing{}, false
	}
	for _, ms := range byPath {
		if len(ms) == 1 {
			l.mounts = append(l.mounts, ms[0])
		} else {
			l.unconfirmed = append(l.unconfirmed, ms...)
		}
	}
	return l, true
}

func sortDeepestFirst(mounts []Mount) {
	sort.SliceStable(mounts, func(i, j int) bool {
		return len(mounts[i].MountPoint) > len(mounts[j].MountPoint)
	})
}

// FindContaining returns the deepest known snapshot-capable mount that
// contains hostPath, or ok=false when no such mount exists. The
// returned Mount is safe to pass to InferSnapshotTarget.
func (t *MountTable) FindContaining(hostPath string) (Mount, bool) {
	if t == nil || hostPath == "" {
		return Mount{}, false
	}
	// Canonicalise: trim trailing slash + resolve "."/".." segments.
	clean := filepath.Clean(hostPath)
	if !strings.HasPrefix(clean, "/") {
		// Bind sources are always absolute when Docker hands them back;
		// anything else is malformed and shouldn't auto-snapshot.
		return Mount{}, false
	}
	for _, m := range t.all {
		if pathContains(m.MountPoint, clean) {
			return m, true
		}
	}
	return Mount{}, false
}

// pathContains reports whether the candidate path lives at or under the
// parent path. Both paths must already be filepath.Clean'd.
func pathContains(parent, candidate string) bool {
	if parent == candidate {
		return true
	}
	if parent == "/" {
		return true
	}
	return strings.HasPrefix(candidate, parent+"/")
}

// InferSnapshotTarget translates a Mount + host bind path into the
// argument the snapshot backend wants: for ZFS the dataset name, for
// Btrfs the path of the subvolume that contains hostPath (the btrfs
// backend snapshots a subvolume, so a plain directory inside one would
// fail). Returns "" when the target cannot be determined.
func (t *MountTable) InferSnapshotTarget(m Mount, hostPath string) string {
	clean := filepath.Clean(hostPath)
	switch m.FSType {
	case "zfs":
		// The ZFS backend snapshots the whole dataset (not its children),
		// so every path inside the mount maps to the same dataset.
		return m.Source
	case "btrfs":
		stat := statDevIno
		if t != nil && t.stat != nil {
			stat = t.stat
		}
		return btrfsSubvolumeRoot(stat, m.MountPoint, clean)
	}
	return ""
}

// btrfsFirstFreeObjectID is the inode number of every Btrfs subvolume's
// root directory (BTRFS_FIRST_FREE_OBJECTID, documented in btrfs-progs'
// subvolume introduction).
const btrfsFirstFreeObjectID = 256

// btrfsSubvolumeRoot walks up from path while the parent is on the same
// device: each Btrfs subvolume has its own anonymous st_dev, so the
// topmost directory sharing path's device (bounded by the mount point)
// is the subvolume root. The result must also carry inode 256; anything
// else, or any stat failure (for example a host path not visible inside
// bulwark's container), yields "".
func btrfsSubvolumeRoot(stat func(string) (uint64, uint64, error), mountPoint, path string) string {
	dev, ino, err := stat(path)
	if err != nil {
		return ""
	}
	cur := path
	for cur != mountPoint && cur != "/" {
		parent := filepath.Dir(cur)
		pdev, pino, err := stat(parent)
		if err != nil || pdev != dev {
			break
		}
		cur, ino = parent, pino
	}
	if ino != btrfsFirstFreeObjectID {
		return ""
	}
	return cur
}

// unescapeMount decodes /proc/mounts's octal-escape sequences. The
// kernel only emits four: space (\040), tab (\011), newline (\012),
// backslash (\134). We handle them inline rather than reaching for a
// general unescape library.
func unescapeMount(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			switch s[i : i+4] {
			case `\040`:
				b.WriteByte(' ')
				i += 3
				continue
			case `\011`:
				b.WriteByte('\t')
				i += 3
				continue
			case `\012`:
				b.WriteByte('\n')
				i += 3
				continue
			case `\134`:
				b.WriteByte('\\')
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// NewMountTable builds a table from explicit mounts. Used by callers'
// tests; production code calls LoadMountTable.
func NewMountTable(mounts []Mount) *MountTable {
	all := append([]Mount(nil), mounts...)
	sortDeepestFirst(all)
	return &MountTable{all: all}
}
