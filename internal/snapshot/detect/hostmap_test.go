package detect

import (
	"context"
	"encoding/json"
	"errors"
	"runtime"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/maethrillian-mysterium/bulwark/internal/snapshot"
)

const zfsListCmd = "zfs list -H -t filesystem -o name,mountpoint,mounted,canmount"

// fakeStat models a Btrfs tree: each path maps to (dev, ino).
type fakeStat map[string][2]uint64

func (f fakeStat) stat(p string) (uint64, uint64, error) {
	v, ok := f[p]
	if !ok {
		return 0, 0, errors.New("no such file")
	}
	return v[0], v[1], nil
}

// TestLoadMountTable_ZFSFromToolUsesHostMountpoints: inside a container
// bulwark's /proc/mounts shows container paths; the zfs tool reports the
// host mountpoint, which is what Docker's bind sources use.
func TestLoadMountTable_ZFSFromToolUsesHostMountpoints(t *testing.T) {
	// /mnt is bound into bulwark at the same path, so tank, tank/apps and
	// "my app" are visible at their host paths; tank/media is mounted
	// only at a container path (/data), so it is not confirmed.
	probe := fstest.MapFS{"proc/mounts": &fstest.MapFile{Data: []byte(
		"tank/media /data zfs rw 0 0\n" +
			"tank /mnt/tank zfs rw 0 0\n" +
			"tank/apps /mnt/tank/apps zfs rw 0 0\n" +
			"tank/apps/my\\040app /mnt/tank/apps/my\\040app zfs rw 0 0\n" +
			"/dev/sdc /mnt/btrfs btrfs rw 0 0\n")}}
	r := snapshot.NewFakeRunner()
	r.On(zfsListCmd, []byte(
		"tank\t/mnt/tank\tyes\ton\n"+
			"tank/apps\t/mnt/tank/apps\tyes\ton\n"+
			"tank/media\t/mnt/tank/media\tyes\ton\n"+
			"tank/apps/my app\t/mnt/tank/apps/my app\tyes\ton\n"+
			"tank/legacy\tlegacy\tyes\ton\n"+
			"tank/off\t/mnt/tank/off\tno\toff\n"), nil)
	tbl, err := loadMountTable(context.Background(), probe, r)
	if err != nil {
		t.Fatal(err)
	}
	if m, ok := tbl.FindContaining("/mnt/tank/apps/sonarr/config"); !ok || m.Source != "tank/apps" {
		t.Fatalf("host path -> %+v ok=%v, want tank/apps", m, ok)
	}
	if m, ok := tbl.FindContaining("/mnt/tank/apps/my app/x"); !ok || m.Source != "tank/apps/my app" {
		t.Fatalf("path with space -> %+v ok=%v", m, ok)
	}
	if _, ok := tbl.FindContaining("/data/sonarr"); ok {
		t.Error("container-namespace zfs row must be replaced by the tool's host rows")
	}
	if _, err := ResolveTarget([]BindMount{{Source: "/mnt/tank/media/x"}}, nil, tbl, "zfs"); !errors.Is(err, ErrAmbiguousTarget) {
		t.Errorf("dataset not visible at its host path: err = %v, want ErrAmbiguousTarget", err)
	}
	if m, ok := tbl.FindContaining("/mnt/tank/off/x"); !ok || m.Source != "tank" {
		// an unmounted canmount=off child: the path lives on the parent
		t.Errorf("unmounted child -> %+v %v, want parent tank", m, ok)
	}
	if m, ok := tbl.FindContaining("/mnt/btrfs/x"); !ok || m.FSType != "btrfs" {
		t.Error("btrfs rows from /proc/mounts must be kept")
	}
}

func TestLoadMountTable_ZFSToolFailureFallsBackToProcMounts(t *testing.T) {
	probe := fstest.MapFS{"proc/mounts": &fstest.MapFile{Data: []byte("tank/data /mnt/data zfs rw 0 0\n")}}
	for name, setup := range map[string]func(*snapshot.FakeRunner){
		"tool missing": func(r *snapshot.FakeRunner) { r.SetAvailable("zfs", false) },
		"tool errors":  func(r *snapshot.FakeRunner) { r.On(zfsListCmd, nil, errors.New("no /dev/zfs")) },
	} {
		t.Run(name, func(t *testing.T) {
			r := snapshot.NewFakeRunner()
			setup(r)
			tbl, _ := loadMountTable(context.Background(), probe, r)
			if m, ok := tbl.FindContaining("/mnt/data/x"); !ok || m.Source != "tank/data" {
				t.Fatalf("fallback lost /proc/mounts row: %+v %v", m, ok)
			}
		})
	}
}

// TestBtrfs_BindInsideSubvolumeResolvesToSubvolumeRoot: /mnt/pool is the
// mounted top subvolume (dev 40); /mnt/pool/apps/sonarr is a nested
// subvolume (dev 41, root inode 256); the bind is a plain directory
// inside it. The target must be the subvolume root, not the bind path.
func TestBtrfs_BindInsideSubvolumeResolvesToSubvolumeRoot(t *testing.T) {
	fs := fakeStat{
		"/mnt/pool":                     {40, 256},
		"/mnt/pool/apps":                {40, 300},
		"/mnt/pool/apps/sonarr":         {41, 256},
		"/mnt/pool/apps/sonarr/config":  {41, 260},
		"/mnt/pool/apps/sonarr/config2": {41, 261},
		"/mnt/pool/plain":               {40, 400},
		"/mnt/pool/plain/dir":           {40, 401},
	}
	tbl := &MountTable{all: []Mount{{Source: "/dev/sdb", MountPoint: "/mnt/pool", FSType: "btrfs"}}, stat: fs.stat}
	got, ok := resolveAlone([]BindMount{{Source: "/mnt/pool/apps/sonarr/config", Destination: "/config"}}, tbl)
	if !ok || got != "/mnt/pool/apps/sonarr" {
		t.Fatalf("target = %q ok=%v, want /mnt/pool/apps/sonarr", got, ok)
	}
	// A plain directory in the mounted top subvolume resolves to the mount point.
	if got, _ := resolveAlone([]BindMount{{Source: "/mnt/pool/plain/dir"}}, tbl); got != "/mnt/pool" {
		t.Errorf("plain dir target = %q, want /mnt/pool", got)
	}
	// Not visible (e.g. host path not bound into bulwark): miss, no guess.
	if got, ok := resolveAlone([]BindMount{{Source: "/mnt/pool/hidden"}}, tbl); ok {
		t.Errorf("invisible path resolved to %q; want miss", got)
	}
}

func TestBtrfs_RootWithoutSubvolumeInodeMisses(t *testing.T) {
	fs := fakeStat{"/mnt/b": {40, 300}, "/mnt/b/x": {40, 301}}
	tbl := &MountTable{all: []Mount{{Source: "/dev/sdb", MountPoint: "/mnt/b", FSType: "btrfs"}}, stat: fs.stat}
	if got, ok := resolveAlone([]BindMount{{Source: "/mnt/b/x"}}, tbl); ok {
		t.Fatalf("got %q; a root without inode 256 is not a subvolume", got)
	}
}

func TestParseHostConfigBinds_IncludesBindTypeMounts(t *testing.T) {
	raw := json.RawMessage(`{"Binds":["/srv/a:/a"],"Mounts":[
		{"Type":"bind","Source":"/srv/b","Target":"/b"},
		{"Type":"volume","Source":"vol","Target":"/v"},
		{"Type":"tmpfs","Target":"/t"}]}`)
	got, err := ParseHostConfigBinds(raw)
	if err != nil {
		t.Fatal(err)
	}
	want := []BindMount{{Source: "/srv/a", Destination: "/a"}, {Source: "/srv/b", Destination: "/b"}}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func zfsTable() *MountTable {
	return &MountTable{all: []Mount{
		{Source: "tank/apps/db", MountPoint: "/mnt/tank/apps/db", FSType: "zfs"},
		{Source: "tank/apps", MountPoint: "/mnt/tank/apps", FSType: "zfs"},
	}}
}

// TestResolveTarget_SharedDatasetRefuses: two containers binding into the
// same dataset; auto-infer for either must refuse.
func TestResolveTarget_SharedDatasetRefuses(t *testing.T) {
	self := []BindMount{{Source: "/mnt/tank/apps/sonarr", Destination: "/config"}}
	others := map[string][]BindMount{
		"radarr": {{Source: "/mnt/tank/apps/radarr", Destination: "/config"}},
		"db":     {{Source: "/mnt/tank/apps/db/data", Destination: "/var/lib/db"}},
	}
	_, err := ResolveTarget(self, others, zfsTable(), "zfs")
	if !errors.Is(err, ErrSharedTarget) {
		t.Fatalf("err = %v, want ErrSharedTarget", err)
	}
	if !strings.Contains(err.Error(), "radarr") || strings.Contains(err.Error(), "db,") {
		t.Errorf("error should name only radarr: %v", err)
	}
}

func TestResolveTarget_ExclusiveDatasetOK(t *testing.T) {
	self := []BindMount{{Source: "/mnt/tank/apps/db/data"}}
	others := map[string][]BindMount{
		"radarr":  {{Source: "/mnt/tank/apps/radarr"}},     // sibling in the parent dataset: separate
		"web":     {{Source: "/srv/www"}},                  // not on a snapshot fs
		"monitor": {{Source: "/mnt/tank", ReadOnly: true}}, // read-only ancestor: observer only
	}
	got, err := ResolveTarget(self, others, zfsTable(), "zfs")
	if err != nil || got != "tank/apps/db" {
		t.Fatalf("got %q, %v; want tank/apps/db", got, err)
	}
}

func TestResolveTarget_NoTarget(t *testing.T) {
	_, err := ResolveTarget([]BindMount{{Source: "/srv/x"}}, nil, zfsTable(), "")
	if !errors.Is(err, ErrNoTarget) || strings.Contains(err.Error(), "/srv/x") {
		t.Fatalf("err = %v, want ErrNoTarget without host paths", err)
	}
	if _, err := ResolveTarget(nil, nil, nil, ""); !errors.Is(err, ErrNoTarget) {
		t.Fatalf("nil table: err = %v", err)
	}
}

// An unresolvable Btrfs path under the target counts as shared.
func TestResolveTarget_BtrfsUnknownUnderTargetIsShared(t *testing.T) {
	fs := fakeStat{"/mnt/pool": {40, 256}, "/mnt/pool/a": {40, 300}}
	tbl := &MountTable{all: []Mount{{Source: "/dev/sdb", MountPoint: "/mnt/pool", FSType: "btrfs"}}, stat: fs.stat}
	_, err := ResolveTarget([]BindMount{{Source: "/mnt/pool/a"}},
		map[string][]BindMount{"other": {{Source: "/mnt/pool/not-visible"}}}, tbl, "btrfs")
	if !errors.Is(err, ErrSharedTarget) {
		t.Fatalf("err = %v, want ErrSharedTarget", err)
	}
}

func TestStatDevIno(t *testing.T) {
	if _, _, err := statDevIno(t.TempDir()); err != nil && runtime.GOOS == "linux" {
		t.Fatalf("stat temp dir: %v", err)
	}
	if _, _, err := statDevIno("/nonexistent/bulwark/path"); err == nil {
		t.Fatal("want error for a missing path")
	}
}

func rootZFSTable() *MountTable {
	return &MountTable{all: []Mount{
		{Source: "tank/apps/db", MountPoint: "/mnt/tank/apps/db", FSType: "zfs"},
		{Source: "tank/apps", MountPoint: "/mnt/tank/apps", FSType: "zfs"},
		{Source: "rpool/ROOT/os", MountPoint: "/", FSType: "zfs"},
	}}
}

// A root-on-ZFS host: /etc/localtime and the Docker socket live on the OS
// root dataset. They must never become the target, and the data bind
// listed after them must.
func TestResolveTarget_RootDatasetNeverChosen(t *testing.T) {
	self := []BindMount{
		{Source: "/etc/localtime", ReadOnly: true},
		{Source: "/var/run/docker.sock"},
		{Source: "/mnt/tank/apps/db/data"},
	}
	others := map[string][]BindMount{"clock": {{Source: "/etc/localtime", ReadOnly: true}}}
	got, err := ResolveTarget(self, others, rootZFSTable(), "zfs")
	if err != nil || got != "tank/apps/db" {
		t.Fatalf("got %q, %v; want tank/apps/db", got, err)
	}
	if _, err := ResolveTarget([]BindMount{{Source: "/var/lib/x"}}, nil, rootZFSTable(), "zfs"); !errors.Is(err, ErrNoTarget) {
		t.Fatalf("root-only binds: err = %v, want ErrNoTarget", err)
	}
}

func TestResolveTarget_ReadOnlyBindsDoNotChoose(t *testing.T) {
	self := []BindMount{{Source: "/mnt/tank/apps/media", ReadOnly: true}, {Source: "/mnt/tank/apps/db/data"}}
	got, err := ResolveTarget(self, nil, zfsTable(), "zfs")
	if err != nil || got != "tank/apps/db" {
		t.Fatalf("got %q, %v; want tank/apps/db", got, err)
	}
}

func TestResolveTarget_TwoDatasetsIsAmbiguous(t *testing.T) {
	self := []BindMount{{Source: "/mnt/tank/apps/conf"}, {Source: "/mnt/tank/apps/db/data"}}
	if _, err := ResolveTarget(self, nil, zfsTable(), "zfs"); !errors.Is(err, ErrAmbiguousTarget) {
		t.Fatalf("err = %v, want ErrAmbiguousTarget", err)
	}
	// Two binds into the same dataset are fine.
	self = []BindMount{{Source: "/mnt/tank/apps/db/a"}, {Source: "/mnt/tank/apps/db/b"}}
	if got, err := ResolveTarget(self, nil, zfsTable(), "zfs"); err != nil || got != "tank/apps/db" {
		t.Fatalf("got %q, %v", got, err)
	}
}

// Docker binds are recursive: a container binding the parent directory
// writable sees the restored dataset's files.
func TestResolveTarget_WritableAncestorBindIsShared(t *testing.T) {
	self := []BindMount{{Source: "/mnt/tank/apps/db/data"}}
	others := map[string][]BindMount{"filebrowser": {{Source: "/mnt/tank/apps"}}}
	if _, err := ResolveTarget(self, others, zfsTable(), "zfs"); !errors.Is(err, ErrSharedTarget) {
		t.Fatalf("err = %v, want ErrSharedTarget", err)
	}
}

func TestResolveTarget_BackendFilesystemFilter(t *testing.T) {
	if _, err := ResolveTarget([]BindMount{{Source: "/mnt/tank/apps/db"}}, nil, zfsTable(), "btrfs"); !errors.Is(err, ErrNoTarget) {
		t.Fatalf("zfs path with btrfs backend: err = %v, want ErrNoTarget", err)
	}
}

func TestParseBindEntry_ReadOnly(t *testing.T) {
	for entry, want := range map[string]bool{"/a:/a:ro": true, "/a:/a:rw,Z": false, "/a:/a:Z,ro": true, "/a:/a": false} {
		b, ok := parseBindEntry(entry)
		if !ok || b.ReadOnly != want {
			t.Errorf("%s: ReadOnly = %v ok=%v, want %v", entry, b.ReadOnly, ok, want)
		}
	}
}

// A dataset with mountpoint=legacy keeps its /proc/mounts row when the
// zfs tool answers, so a bind into it is not attributed to its parent.
func TestLoadMountTable_LegacyDatasetKept(t *testing.T) {
	probe := fstest.MapFS{"proc/mounts": &fstest.MapFile{Data: []byte(
		"tank/docker/db /mnt/tank/docker/db zfs rw 0 0\ntank/docker /stale zfs rw 0 0\n")}}
	r := snapshot.NewFakeRunner()
	r.On(zfsListCmd, []byte("tank/docker\t/mnt/tank/docker\tyes\ton\ntank/docker/db\tlegacy\tyes\ton\n"), nil)
	tbl, _ := loadMountTable(context.Background(), probe, r)
	if m, ok := tbl.FindContaining("/mnt/tank/docker/db/x"); !ok || m.Source != "tank/docker/db" {
		t.Fatalf("legacy child -> %+v %v, want tank/docker/db", m, ok)
	}
	if _, ok := tbl.FindContaining("/stale/x"); ok {
		t.Fatal("non-legacy /proc row must still be dropped")
	}
}

// TrueNAS SCALE splits the OS into child datasets of boot-pool; the
// Docker socket lives on .../var. Neither it nor any other boot-pool
// dataset may become a target.
func splitBootPoolTable() *MountTable {
	return NewMountTable([]Mount{
		{Source: "boot-pool/ROOT/25.10", MountPoint: "/", FSType: "zfs"},
		{Source: "boot-pool/ROOT/25.10/var", MountPoint: "/var", FSType: "zfs"},
		{Source: "boot-pool/ROOT/25.10/etc", MountPoint: "/etc", FSType: "zfs"},
		{Source: "tank/apps/x", MountPoint: "/mnt/tank/apps/x", FSType: "zfs"},
	})
}

func TestResolveTarget_SplitBootPoolNeverChosen(t *testing.T) {
	tbl := splitBootPoolTable()
	// Scenario A: only the socket on a snapshot fs -> no target.
	if got, err := ResolveTarget([]BindMount{{Source: "/var/run/docker.sock"}}, nil, tbl, "zfs"); !errors.Is(err, ErrNoTarget) {
		t.Fatalf("socket-only: got %q, %v; want ErrNoTarget", got, err)
	}
	// Scenario B: app data plus socket -> the app dataset, not ambiguous.
	got, err := ResolveTarget([]BindMount{{Source: "/var/run/docker.sock"}, {Source: "/mnt/tank/apps/x/config"}}, nil, tbl, "zfs")
	if err != nil || got != "tank/apps/x" {
		t.Fatalf("app+socket: got %q, %v; want tank/apps/x", got, err)
	}
}

func TestResolveTarget_ZFSUnverifiedRefuses(t *testing.T) {
	tbl := zfsTable()
	tbl.zfsUnverified = true
	if _, err := ResolveTarget([]BindMount{{Source: "/mnt/tank/apps/db"}}, nil, tbl, "zfs"); !errors.Is(err, ErrNoTarget) {
		t.Fatalf("err = %v, want ErrNoTarget", err)
	}
}

// A writable bind that contains a separate child dataset would be only
// partly covered by one snapshot.
func TestResolveTarget_BindContainingChildDatasetIsAmbiguous(t *testing.T) {
	tbl := &MountTable{all: []Mount{
		{Source: "tank/apps/nc", MountPoint: "/mnt/tank/apps/nc", FSType: "zfs"},
		{Source: "tank/apps/nc/data", MountPoint: "/mnt/tank/apps/nc/data", FSType: "zfs"},
	}}
	if _, err := ResolveTarget([]BindMount{{Source: "/mnt/tank/apps/nc"}}, nil, tbl, "zfs"); !errors.Is(err, ErrAmbiguousTarget) {
		t.Fatalf("err = %v, want ErrAmbiguousTarget", err)
	}
}

// A legacy-mounted child whose path bulwark cannot see (containerised)
// may sit under the bind: refuse.
func TestResolveTarget_UnknownLegacyChildIsAmbiguous(t *testing.T) {
	tbl := zfsTable()
	tbl.legacy = map[string]bool{"tank/apps/db/wal": true, "tank/other": true}
	if _, err := ResolveTarget([]BindMount{{Source: "/mnt/tank/apps/db/data"}}, nil, tbl, "zfs"); !errors.Is(err, ErrAmbiguousTarget) {
		t.Fatalf("err = %v, want ErrAmbiguousTarget", err)
	}
	// Legacy datasets elsewhere (TrueNAS's tank/.system, boot
	// environments) do not block a typical app.
	tbl.legacy = map[string]bool{"tank/.system": true, "tank/.system/cores": true, "boot-pool/ROOT/25.10": true}
	if _, err := ResolveTarget([]BindMount{{Source: "/mnt/tank/apps/db/data"}}, nil, tbl, "zfs"); err != nil {
		t.Fatalf("unrelated legacy datasets: %v", err)
	}
}

func TestMountTable_Fresh(t *testing.T) {
	static := NewMountTable(nil)
	if got, err := static.Fresh(context.Background()); err != nil || got != static {
		t.Fatalf("static table: %v %v", got, err)
	}
	newer := zfsTable()
	tbl := &MountTable{reload: func(context.Context) (*MountTable, error) { return newer, nil }}
	if got, _ := tbl.Fresh(context.Background()); got != newer {
		t.Fatal("Fresh did not reload")
	}
	tbl.reload = func(context.Context) (*MountTable, error) { return nil, errors.New("boom") }
	if _, err := tbl.Fresh(context.Background()); err == nil {
		t.Fatal("reload error must surface")
	}
	var nilTbl *MountTable
	if got, err := nilTbl.Fresh(context.Background()); got != nil || err != nil {
		t.Fatal("nil table")
	}
}

func TestLoadMountTable_NoZFSToolMarksUnverified(t *testing.T) {
	r := snapshot.NewFakeRunner()
	r.SetAvailable("zfs", false)
	tbl, _ := loadMountTable(context.Background(), fstest.MapFS{}, r)
	if !tbl.zfsUnverified {
		t.Fatal("want zfsUnverified")
	}
}

// Inside a container bulwark's own "/" is overlay and TrueNAS's boot
// environment is legacy-mounted, so no "/" row exists. The pool is still
// recognised as the OS pool from its ROOT/ layout, and its datasets that
// carry a real mountpoint (here /var, bound into bulwark for the socket)
// are never targets.
func TestLoadMountTable_ContainerisedOSPoolExcluded(t *testing.T) {
	probe := fstest.MapFS{"proc/mounts": &fstest.MapFile{Data: []byte(
		"overlay / overlay rw 0 0\n" +
			"boot-pool/ROOT/25.10/var /var zfs rw 0 0\n" +
			"boot-pool/.system /var/db/system zfs rw 0 0\n" +
			"tank/apps/x /mnt/tank/apps/x zfs rw 0 0\n")}}
	r := snapshot.NewFakeRunner()
	r.On(zfsListCmd, []byte(
		"boot-pool\tnone\tno\ton\n"+
			"boot-pool/ROOT\tnone\tno\ton\n"+
			"boot-pool/ROOT/25.10\tlegacy\tno\tnoauto\n"+
			"boot-pool/ROOT/25.10/var\t/var\tyes\ton\n"+
			"boot-pool/.system\t/var/db/system\tyes\ton\n"+
			"tank/apps/x\t/mnt/tank/apps/x\tyes\ton\n"), nil)
	tbl, err := loadMountTable(context.Background(), probe, r)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := ResolveTarget([]BindMount{{Source: "/var/run/docker.sock"}}, nil, tbl, "zfs"); !errors.Is(err, ErrNoTarget) {
		t.Fatalf("socket on boot-pool: got %q, %v; want ErrNoTarget", got, err)
	}
	got, err := ResolveTarget([]BindMount{{Source: "/var/run/docker.sock"}, {Source: "/var/db/system/x"}, {Source: "/mnt/tank/apps/x/config"}}, nil, tbl, "zfs")
	if err != nil || got != "tank/apps/x" {
		t.Fatalf("got %q, %v; want tank/apps/x", got, err)
	}
	// Root-on-ZFS with a "/" mountpoint marks its pool too.
	r2 := snapshot.NewFakeRunner()
	r2.On(zfsListCmd, []byte("rpool/os\t/\tno\ton\nrpool/data\t/srv\tyes\ton\n"), nil)
	tbl2, _ := loadMountTable(context.Background(), fstest.MapFS{"proc/mounts": &fstest.MapFile{Data: []byte("rpool/data /srv zfs rw 0 0\n")}}, r2)
	if _, err := ResolveTarget([]BindMount{{Source: "/srv/app"}}, nil, tbl2, "zfs"); !errors.Is(err, ErrNoTarget) {
		t.Fatalf("rpool data: err = %v, want ErrNoTarget", err)
	}
}

// A dataset whose mount bulwark cannot confirm (locked encryption key on
// the host, or mounted on the host after bulwark started and not
// propagated into its container) must not let a bind under it resolve to
// the parent dataset.
func TestLoadMountTable_UnconfirmedChildRefuses(t *testing.T) {
	r := snapshot.NewFakeRunner()
	r.On(zfsListCmd, []byte(
		"tank\t/mnt/tank\tyes\ton\n"+
			"tank/enc\t/mnt/tank/enc\tno\ton\n"+
			"tank/new\t/mnt/tank/new\tno\tnoauto\n"+
			"tank/off\t/mnt/tank/off\tno\toff\n"+
			"tank/a\t/mnt/tank/dup\tyes\ton\n"+
			"tank/b\t/mnt/tank/dup\tyes\ton\n"), nil)
	tbl, _ := loadMountTable(context.Background(), fstest.MapFS{"proc/mounts": &fstest.MapFile{Data: []byte(
		"tank /mnt/tank zfs rw 0 0\ntank/a /mnt/tank/dup zfs rw 0 0\ntank/b /mnt/tank/dup zfs rw 0 0\n")}}, r)
	for _, p := range []string{"/mnt/tank/enc/app", "/mnt/tank/new/app", "/mnt/tank/dup/app"} {
		if got, err := ResolveTarget([]BindMount{{Source: p}}, nil, tbl, "zfs"); !errors.Is(err, ErrAmbiguousTarget) {
			t.Errorf("%s: got %q, %v; want ErrAmbiguousTarget", p, got, err)
		}
	}
	// canmount=off: the path belongs to the parent.
	if got, err := ResolveTarget([]BindMount{{Source: "/mnt/tank/off/app"}}, nil, tbl, "zfs"); err != nil || got != "tank" {
		t.Errorf("canmount=off child: got %q, %v; want tank", got, err)
	}
	// A writable bind of the parent that contains an unconfirmed child.
	if _, err := ResolveTarget([]BindMount{{Source: "/mnt/tank"}}, nil, tbl, "zfs"); !errors.Is(err, ErrAmbiguousTarget) {
		t.Errorf("parent bind over unconfirmed child: err = %v", err)
	}
}

// Round-5 review cases: an unconfirmed dataset with no confirmed ancestor,
// one stacked at the same mountpoint, and a non-ZFS mount nested inside a
// dataset must each make the bind unknown, never silently dropped or
// attributed to the dataset around it.
func TestResolveTarget_HiddenHoldersRefuse(t *testing.T) {
	base := func() *MountTable {
		tbl := NewMountTable([]Mount{{Source: "tank/apps", MountPoint: "/mnt/tank/apps", FSType: "zfs"}})
		return tbl
	}
	tbl := base()
	tbl.unconfirmed = []Mount{{Source: "tank2/db", MountPoint: "/mnt/tank2/db", FSType: "zfs"}}
	self := []BindMount{{Source: "/mnt/tank/apps/a"}, {Source: "/mnt/tank2/db/a"}}
	if _, err := ResolveTarget(self, nil, tbl, "zfs"); !errors.Is(err, ErrAmbiguousTarget) {
		t.Errorf("unconfirmed without ancestor: err = %v", err)
	}
	tbl = base()
	tbl.unconfirmed = []Mount{{Source: "tank/x", MountPoint: "/mnt/tank/apps", FSType: "zfs"}}
	if _, err := ResolveTarget([]BindMount{{Source: "/mnt/tank/apps/a"}}, nil, tbl, "zfs"); !errors.Is(err, ErrAmbiguousTarget) {
		t.Errorf("unconfirmed at same mountpoint: err = %v", err)
	}
	tbl = base()
	tbl.other = []string{"/mnt/tank/apps/nfs"}
	if _, err := ResolveTarget([]BindMount{{Source: "/mnt/tank/apps/nfs/a"}}, nil, tbl, "zfs"); !errors.Is(err, ErrAmbiguousTarget) {
		t.Errorf("bind on nested nfs: err = %v", err)
	}
	if _, err := ResolveTarget([]BindMount{{Source: "/mnt/tank/apps"}}, nil, tbl, "zfs"); !errors.Is(err, ErrAmbiguousTarget) {
		t.Errorf("bind containing nested nfs: err = %v", err)
	}
	if got, err := ResolveTarget([]BindMount{{Source: "/mnt/tank/apps/b"}}, nil, tbl, "zfs"); err != nil || got != "tank/apps" {
		t.Errorf("sibling of nested nfs: got %q, %v", got, err)
	}
}

// A filesystem mounted on top of the dataset's own path holds the data,
// not the dataset under it.
func TestResolveTarget_OverMountRefuses(t *testing.T) {
	tbl := NewMountTable([]Mount{{Source: "tank/apps/app", MountPoint: "/mnt/tank/apps/app", FSType: "zfs"}})
	tbl.other = []string{"/mnt/tank/apps/app"}
	for _, p := range []string{"/mnt/tank/apps/app", "/mnt/tank/apps/app/data"} {
		if _, err := ResolveTarget([]BindMount{{Source: p}}, nil, tbl, "zfs"); !errors.Is(err, ErrAmbiguousTarget) {
			t.Errorf("%s: err = %v, want ErrAmbiguousTarget", p, err)
		}
	}
	tbl = NewMountTable([]Mount{
		{Source: "tank/apps/app", MountPoint: "/mnt/tank/apps/app", FSType: "zfs"},
		{Source: "/dev/sdb", MountPoint: "/mnt/tank/apps/app", FSType: "btrfs"},
	})
	if _, err := ResolveTarget([]BindMount{{Source: "/mnt/tank/apps/app/x"}}, nil, tbl, "zfs"); !errors.Is(err, ErrAmbiguousTarget) {
		t.Errorf("stacked zfs+btrfs: err = %v, want ErrAmbiguousTarget", err)
	}
}
