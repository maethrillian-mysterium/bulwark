package configstore

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	tlBG  = "bulwark.verify.break-glass"
	tlExp = "bulwark.verify.break-glass-expires"
)

func TestTrustLabels_RoundTripAndReopen(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	exp := now.Add(48 * time.Hour).Format(time.RFC3339)
	if err := s.TrustLabels("sonarr", map[string]string{
		"bulwark.hook.pre-update": "/hooks/backup.sh",
		tlBG:                      "vendor not signing yet",
		tlExp:                     exp,
	}, now); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"bulwark.hook.pre-update": "/hooks/backup.sh", tlBG: "vendor not signing yet", tlExp: exp}
	if got := s.TrustedLabels("sonarr"); !reflect.DeepEqual(got, want) {
		t.Fatalf("TrustedLabels = %v, want %v", got, want)
	}
	if got := s.TrustedLabels("radarr"); got != nil {
		t.Fatalf("another container has no record, got %v", got)
	}
	s2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := s2.TrustedLabels("sonarr"); !reflect.DeepEqual(got, want) {
		t.Fatalf("after reopen TrustedLabels = %v, want %v", got, want)
	}
	if rec := s2.AllTrustedLabels()["sonarr"]["bulwark.hook.pre-update"]; !rec.RecordedAt.Equal(now) {
		t.Fatalf("RecordedAt = %v, want %v", rec.RecordedAt, now)
	}
	// The returned map is a copy.
	s2.TrustedLabels("sonarr")["bulwark.hook.pre-update"] = "/bin/sh"
	if s2.TrustedLabels("sonarr")["bulwark.hook.pre-update"] != "/hooks/backup.sh" {
		t.Fatal("TrustedLabels must return a copy")
	}
}

func TestTrustLabels_Refused(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	future := now.Add(24 * time.Hour).Format(time.RFC3339)
	cases := []struct {
		name, container string
		labels          map[string]string
		want            string
	}{
		{"not a trust label", "c", map[string]string{"bulwark.risk": "safe"}, "not a trust label"},
		{"unknown key", "c", map[string]string{"com.example": "x"}, "not a trust label"},
		{"empty value", "c", map[string]string{"bulwark.hook.pre-update": ""}, "empty value"},
		{"control char", "c", map[string]string{"bulwark.hook.pre-update": "/hooks/a\n"}, "control character"},
		{"break-glass without expiry", "c", map[string]string{tlBG: "r"}, "must expire"},
		{"expiry without reason", "c", map[string]string{tlExp: future}, "the reason"},
		{"expiry too far", "c", map[string]string{tlBG: "r", tlExp: now.Add(90 * 24 * time.Hour).Format(time.RFC3339)}, "days ahead"},
		{"expiry in the past", "c", map[string]string{tlBG: "r", tlExp: now.Add(-time.Minute).Format(time.RFC3339)}, "in the past"},
		{"expiry unparseable", "c", map[string]string{tlBG: "r", tlExp: "tomorrow"}, "RFC3339"},
		{"bad snapshot target", "c", map[string]string{"bulwark.snapshot.dataset": "-r tank"}, "snapshot.dataset"},
		{"bad enable", "c", map[string]string{"bulwark.enable": "maybe"}, "boolean"},
		{"no labels", "c", map[string]string{}, "no labels"},
		{"empty name", " ", map[string]string{"bulwark.enable": "false"}, "name is required"},
		{"name with slash", "/c", map[string]string{"bulwark.enable": "false"}, "starts with"},
		{"name with space", "a b", map[string]string{"bulwark.enable": "false"}, "whitespace"},
		{"value too long", "c", map[string]string{"bulwark.hook.pre-update": "/" + strings.Repeat("a", maxTrustedValueLen)}, "unreasonably long"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, err := Open(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			err = s.TrustLabels(tc.container, tc.labels, now)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want it to mention %q", err, tc.want)
			}
			if got := s.AllTrustedLabels(); len(got) != 0 {
				t.Fatalf("a refused record must not be stored: %v", got)
			}
		})
	}
}

// A break-glass reason recorded later must still pair with a valid expiry
// already on record: the whole record is validated, not just the new keys.
func TestTrustLabels_ValidatesWholeRecord(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	if err := s.TrustLabels("c", map[string]string{"bulwark.hook.pre-update": "/hooks/a.sh"}, now); err != nil {
		t.Fatal(err)
	}
	if err := s.TrustLabels("c", map[string]string{tlBG: "r"}, now); err == nil {
		t.Fatal("a reason with no expiry on record must be refused")
	}
	if err := s.TrustLabels("c", map[string]string{tlBG: "r", tlExp: now.Add(time.Hour).Format(time.RFC3339)}, now); err != nil {
		t.Fatal(err)
	}
	if got := len(s.TrustedLabels("c")); got != 3 {
		t.Fatalf("record has %d keys, want 3 (new keys merge with old)", got)
	}
}

func TestRevokeLabels(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if err := s.TrustLabels("c", map[string]string{"bulwark.hook.pre-update": "/hooks/a.sh", "bulwark.enable": "false"}, now); err != nil {
		t.Fatal(err)
	}
	if err := s.RevokeLabels("c", []string{"bulwark.enable", "bulwark.hook.rollback"}); err != nil {
		t.Fatal(err)
	}
	if got := s.TrustedLabels("c"); !reflect.DeepEqual(got, map[string]string{"bulwark.hook.pre-update": "/hooks/a.sh"}) {
		t.Fatalf("after revoking one key: %v", got)
	}
	if err := s.RevokeLabels("c", []string{"bulwark.hook.pre-update"}); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.AllTrustedLabels()["c"]; ok {
		t.Fatal("a container with no keys left must have no record")
	}
	if err := s.TrustLabels("c", map[string]string{"bulwark.enable": "false"}, now); err != nil {
		t.Fatal(err)
	}
	if err := s.RevokeLabels("c", nil); err != nil {
		t.Fatal(err)
	}
	if got := s.TrustedLabels("c"); got != nil {
		t.Fatalf("revoke with no keys must drop the whole record: %v", got)
	}
	if err := s.RevokeLabels("never-recorded", nil); err != nil {
		t.Fatalf("revoking nothing is not an error: %v", err)
	}
}

func TestTrustedLabels_NilStore(t *testing.T) {
	var s *Store
	if s.TrustedLabels("c") != nil || s.AllTrustedLabels() != nil {
		t.Fatal("a nil store records nothing")
	}
	if s.TrustLabels("c", map[string]string{"bulwark.enable": "false"}, time.Now()) == nil {
		t.Fatal("TrustLabels on a nil store must fail")
	}
	if s.RevokeLabels("c", nil) == nil || s.Reload() == nil {
		t.Fatal("RevokeLabels and Reload on a nil store must fail")
	}
}

// The daemon holds the store open while the CLI writes to it. The daemon's
// next write must not overwrite the CLI's record (or a revocation), and
// Reload must pick the record up.
func TestStore_CrossProcessWritesKept(t *testing.T) {
	dir := t.TempDir()
	daemon, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	cli, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := cli.TrustLabels("db", map[string]string{"bulwark.hook.pre-update": "/hooks/dump.sh"}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if daemon.TrustedLabels("db") != nil {
		t.Fatal("precondition: the daemon has not reloaded yet")
	}
	if err := daemon.Reload(); err != nil {
		t.Fatal(err)
	}
	if daemon.TrustedLabels("db")["bulwark.hook.pre-update"] != "/hooks/dump.sh" {
		t.Fatal("Reload must pick up the CLI's record")
	}

	// CLI revokes; the daemon then saves an unrelated dashboard edit from its
	// stale copy. The revocation must survive.
	if err := cli.RevokeLabels("db", nil); err != nil {
		t.Fatal(err)
	}
	ds := "tank/db"
	if err := daemon.SetContainerOverride("db", ContainerOverride{SnapshotDataset: &ds}); err != nil {
		t.Fatal(err)
	}
	fresh, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := fresh.TrustedLabels("db"); got != nil {
		t.Fatalf("a daemon write must not resurrect a revoked record: %v", got)
	}
	if _, ok := fresh.ContainerOverride("db"); !ok {
		t.Fatal("the daemon's own edit must be saved")
	}
}

func TestStore_ConcurrentMutatorsSerialised(t *testing.T) {
	dir := t.TempDir()
	const n = 8
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		s, err := Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		name := "c" + string(rune('a'+i))
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- s.TrustLabels(name, map[string]string{"bulwark.enable": "false"}, time.Now())
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	fresh, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := len(fresh.AllTrustedLabels()); got != n {
		t.Fatalf("%d of %d records survived concurrent writers from separate Store instances", got, n)
	}
}

// Reload fails, and leaves memory alone, when the file is corrupt; callers
// then honour no trust label for that cycle.
func TestStore_ReloadCorrupt(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.TrustLabels("c", map[string]string{"bulwark.enable": "false"}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, FileName), []byte("garbage that is longer than a nonce"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.Reload(); err == nil {
		t.Fatal("Reload of a corrupt file must fail")
	}
	if _, err := s.Mutate(func(*Data) error { return nil }); err == nil {
		t.Fatal("Mutate over a corrupt file must fail rather than overwrite it")
	}
}

// Upgrade: a store written before trust-label records existed loads with no
// records, so nothing already on a container is trusted.
func TestStore_PreProvenanceStoreHasNoRecords(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	// What an older release wrote: version 1, a container override, no
	// trusted_labels key at all.
	ds := "tank/app"
	if _, err := s.Mutate(func(d *Data) error {
		d.Containers = map[string]ContainerOverride{"app": {SnapshotDataset: &ds}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	snap := s.Snapshot()
	if snap.TrustedLabels != nil {
		t.Fatal("precondition: no records")
	}
	reopened, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := reopened.AllTrustedLabels(); len(got) != 0 {
		t.Fatalf("an old store must yield no trust records, got %v", got)
	}
}

// Deleting config.enc withdraws every trust record: the daemon must neither
// keep honouring the records it holds in memory nor write them back.
func TestStore_DeletedFileWithdrawsRecords(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.TrustLabels("c", map[string]string{"bulwark.enable": "false"}, time.Now()); err != nil {
		t.Fatal(err)
	}
	ds := "tank/x"
	if err := s.SetContainerOverride("x", ContainerOverride{SnapshotDataset: &ds}); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, FileName)); err != nil {
		t.Fatal(err)
	}
	if err := s.Reload(); err != nil {
		t.Fatal(err)
	}
	if got := s.TrustedLabels("c"); got != nil {
		t.Fatalf("records must go with the file: %v", got)
	}
	// Put one back in memory, delete again, then a dashboard edit: the
	// write must not resurrect it.
	if err := s.TrustLabels("c", map[string]string{"bulwark.enable": "false"}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, FileName)); err != nil {
		t.Fatal(err)
	}
	if err := s.SetContainerOverride("y", ContainerOverride{SnapshotDataset: &ds}); err != nil {
		t.Fatal(err)
	}
	fresh, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := fresh.AllTrustedLabels(); len(got) != 0 {
		t.Fatalf("a write after the file was deleted must not restore trust records: %v", got)
	}
}

// The clock passed in bounds the expiry on both sides.
func TestTrustLabels_PinnedClockBoundsExpiry(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	// Recorded "a year ago" with an expiry 40 days after that: within 30
	// days of the wall clock's past, but too far from the given clock.
	then := time.Now().AddDate(-1, 0, 0)
	exp := then.Add(40 * 24 * time.Hour).UTC().Format(time.RFC3339)
	err = s.TrustLabels("c", map[string]string{tlBG: "r", tlExp: exp}, then)
	if err == nil || !strings.Contains(err.Error(), "days ahead") {
		t.Fatalf("err = %v, want the 30-day cap against the given clock", err)
	}
}

// Processes starting together on a fresh data dir agree on one key.
func TestLoadOrGenerateKey_ConcurrentFirstUseAgrees(t *testing.T) {
	for round := 0; round < 20; round++ {
		dir := t.TempDir()
		const n = 6
		keys := make([][]byte, n)
		errs := make([]error, n)
		var wg sync.WaitGroup
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				keys[i], errs[i] = LoadOrGenerateKey(dir)
			}(i)
		}
		wg.Wait()
		onDisk, err := os.ReadFile(filepath.Join(dir, KeyFileName))
		if err != nil {
			t.Fatal(err)
		}
		for i := range keys {
			if errs[i] != nil {
				t.Fatal(errs[i])
			}
			if string(keys[i]) != string(onDisk) {
				t.Fatalf("round %d: caller %d got a key that is not the one on disk", round, i)
			}
		}
	}
}

// A config.key that exists but cannot be read (a dangling symlink) is an
// error, not an endless retry.
func TestLoadOrGenerateKey_DanglingSymlink(t *testing.T) {
	dir := t.TempDir()
	if err := os.Symlink(filepath.Join(dir, "missing"), filepath.Join(dir, KeyFileName)); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := LoadOrGenerateKey(dir); done <- err }()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "cannot be read") {
			t.Fatalf("err = %v, want a clear error", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("LoadOrGenerateKey did not return")
	}
}

// An expired break-glass already on record does not stop the operator
// recording another label for the container.
func TestTrustLabels_ExpiredRecordDoesNotBlockOthers(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	then := time.Now().Add(-2 * time.Hour)
	if err := s.TrustLabels("c", map[string]string{tlBG: "r", tlExp: then.Add(time.Hour).UTC().Format(time.RFC3339)}, then); err != nil {
		t.Fatal(err)
	}
	if err := s.TrustLabels("c", map[string]string{"bulwark.hook.pre-update": "/hooks/a.sh"}, time.Now()); err != nil {
		t.Fatalf("an expired break-glass on record must not block an unrelated record: %v", err)
	}
}

func TestTrustLabels_NewReasonNeedsUsableExpiry(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	then := time.Now().Add(-2 * time.Hour)
	if err := s.TrustLabels("c", map[string]string{tlBG: "r", tlExp: then.Add(time.Hour).UTC().Format(time.RFC3339)}, then); err != nil {
		t.Fatal(err)
	}
	if err := s.TrustLabels("c", map[string]string{tlBG: "new reason"}, time.Now()); err == nil {
		t.Fatal("a new reason paired with an expired expiry on record must be refused")
	}
}

func TestRevokeLabels_BreakGlassPair(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if err := s.TrustLabels("c", map[string]string{tlBG: "r", tlExp: now.Add(time.Hour).UTC().Format(time.RFC3339)}, now); err != nil {
		t.Fatal(err)
	}
	if err := s.RevokeLabels("c", []string{tlBG}); err != nil {
		t.Fatal(err)
	}
	if got := s.TrustedLabels("c"); got != nil {
		t.Fatalf("revoking the reason must also revoke its expiry: %v", got)
	}
	if err := s.TrustLabels("c", map[string]string{"bulwark.enable": "false"}, now); err != nil {
		t.Fatalf("later records must still validate: %v", err)
	}
}
