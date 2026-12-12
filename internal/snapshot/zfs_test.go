package snapshot

import (
	"context"
	"errors"
	"strings"
	"testing"
)

const zfsListNewer = "zfs list -H -p -d 1 -t snapshot,bookmark -o name,createtxg -s createtxg tank/data"

func TestZFS_RestoreLatestUsesPlainRollback(t *testing.T) {
	r := NewFakeRunner()
	id := "tank/data@bulwark-x-20260501T000000Z"
	r.On(zfsListNewer, []byte("tank/data@auto-2026-04-30_00-00\t100\n"+id+"\t110\n"), nil)
	b := &ZFSBackend{Runner: r}
	if err := b.Restore(context.Background(), id); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	calls := r.Calls()
	if len(calls) != 2 || calls[0] != zfsListNewer || calls[1] != "zfs rollback "+id {
		t.Fatalf("calls = %v, want [list, plain rollback]", calls)
	}
}

// TestZFS_RestoreRefusesNewerForeignSnapshot: a TrueNAS periodic
// snapshot taken during the update window must survive; Restore refuses
// and never runs any rollback.
func TestZFS_RestoreRefusesNewerForeignSnapshot(t *testing.T) {
	r := NewFakeRunner()
	id := "tank/data@bulwark-x-20260501T000000Z"
	r.On(zfsListNewer, []byte(id+"\t110\ntank/data@auto-2026-05-01_00-15\t111\n"), nil)
	b := &ZFSBackend{Runner: r}
	err := b.Restore(context.Background(), id)
	if !errors.Is(err, ErrNewerSnapshots) {
		t.Fatalf("err = %v, want ErrNewerSnapshots", err)
	}
	if !strings.Contains(err.Error(), "tank/data@auto-2026-05-01_00-15") {
		t.Errorf("error should name the newer snapshot: %v", err)
	}
	assertNoRollback(t, r)
}

// A newer bulwark snapshot (another update on a shared dataset) and a
// newer bookmark block the rollback too: plain rollback would fail and -r
// would destroy them.
func TestZFS_RestoreRefusesNewerBulwarkSnapshotOrBookmark(t *testing.T) {
	for _, newer := range []string{
		"tank/data@bulwark-y-20260501T000100Z",
		"tank/data#repl-bookmark",
	} {
		r := NewFakeRunner()
		id := "tank/data@bulwark-x-20260501T000000Z"
		r.On(zfsListNewer, []byte(id+"\t110\n"+newer+"\t120\n"), nil)
		b := &ZFSBackend{Runner: r}
		if err := b.Restore(context.Background(), id); !errors.Is(err, ErrNewerSnapshots) {
			t.Fatalf("newer %s: err = %v, want ErrNewerSnapshots", newer, err)
		}
		assertNoRollback(t, r)
	}
}

func TestZFS_RestoreFailsClosed(t *testing.T) {
	id := "tank/data@bulwark-x-20260501T000000Z"
	cases := map[string]func(r *FakeRunner){
		"list error":       func(r *FakeRunner) { r.On(zfsListNewer, nil, errors.New("boom")) },
		"snapshot missing": func(r *FakeRunner) { r.On(zfsListNewer, []byte("tank/data@other\t5\n"), nil) },
		"bad txg":          func(r *FakeRunner) { r.On(zfsListNewer, []byte(id+"\tx\n"), nil) },
		"bad line":         func(r *FakeRunner) { r.On(zfsListNewer, []byte(id+"\n"), nil) },
		"empty list":       func(r *FakeRunner) {},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			r := NewFakeRunner()
			setup(r)
			b := &ZFSBackend{Runner: r}
			if err := b.Restore(context.Background(), id); err == nil {
				t.Fatal("Restore succeeded; want error")
			}
			assertNoRollback(t, r)
		})
	}
	for _, bad := range []string{"", "tank/data", "@snap", "tank/data@"} {
		r := NewFakeRunner()
		if err := (&ZFSBackend{Runner: r}).Restore(context.Background(), bad); err == nil {
			t.Errorf("Restore(%q) succeeded; want error", bad)
		}
		if len(r.Calls()) != 0 {
			t.Errorf("Restore(%q) ran commands: %v", bad, r.Calls())
		}
	}
}

func TestZFS_RollbackErrorSurfaced(t *testing.T) {
	r := NewFakeRunner()
	id := "tank/data@bulwark-x-20260501T000000Z"
	r.On(zfsListNewer, []byte(id+"\t110\n"), nil)
	r.On("zfs rollback "+id, nil, errors.New("more recent snapshots exist"))
	if err := (&ZFSBackend{Runner: r}).Restore(context.Background(), id); err == nil {
		t.Fatal("want rollback error surfaced")
	}
}

func assertNoRollback(t *testing.T, r *FakeRunner) {
	t.Helper()
	for _, c := range r.Calls() {
		if strings.HasPrefix(c, "zfs rollback") {
			t.Fatalf("rollback must not run, calls = %v", r.Calls())
		}
	}
}

// A replication tool's bookmark of bulwark's own snapshot shares its
// createtxg and must not block the rollback, even when it sorts after it.
func TestZFS_RestoreIgnoresBookmarkOfSameTxg(t *testing.T) {
	r := NewFakeRunner()
	id := "tank/data@bulwark-x-20260501T000000Z"
	r.On(zfsListNewer, []byte(id+"\t110\ntank/data#zrepl_CURSOR\t110\n"), nil)
	if err := (&ZFSBackend{Runner: r}).Restore(context.Background(), id); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if c := r.Calls(); c[len(c)-1] != "zfs rollback "+id {
		t.Fatalf("calls = %v", c)
	}
}

func TestZFS_NewerListIsCapped(t *testing.T) {
	r := NewFakeRunner()
	id := "tank/data@bulwark-x-20260501T000000Z"
	list := id + "\t1\n"
	for i := 0; i < 8; i++ {
		list += "tank/data@auto-" + string(rune('a'+i)) + "\t" + string(rune('2'+i)) + "\n"
	}
	r.On(zfsListNewer, []byte(list), nil)
	err := (&ZFSBackend{Runner: r}).Restore(context.Background(), id)
	if !errors.Is(err, ErrNewerSnapshots) || !strings.Contains(err.Error(), "and 3 more") {
		t.Fatalf("err = %v, want capped list", err)
	}
}
