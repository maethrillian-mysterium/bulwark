package store

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"testing"
	"time"
)

func rec(id, name, digest string, at time.Time) FailedApplyRecord {
	return FailedApplyRecord{ContainerID: id, ContainerName: name, RegistryDigest: digest, FailedAt: at}
}

func TestFailedApply_RecordLookupAndRepeat(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if r, err := st.LookupFailedDigest("sha256:new"); err != nil || r != nil {
		t.Fatalf("fresh store: %v %v", r, err)
	}
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	first := rec("id1", "web", "sha256:new", t0)
	first.RolledBack = true
	if err := st.RecordFailedApply(first); err != nil {
		t.Fatal(err)
	}
	// Same digest on the same container (by ID, under a new name): a repeat.
	again := rec("id1", "web-renamed", "sha256:new", t0.Add(time.Hour))
	again.Detail = "again"
	if err := st.RecordFailedApply(again); err != nil {
		t.Fatal(err)
	}
	r, err := st.LookupFailedDigest("sha256:new")
	if err != nil || r == nil {
		t.Fatalf("lookup: %v %v", r, err)
	}
	if r.Attempts != 2 || !r.FailedAt.Equal(t0.Add(time.Hour)) || r.Detail != "again" || r.ContainerID != "id1" {
		t.Fatalf("repeat failure must update the record, got %+v", r)
	}
	if other, _ := st.LookupFailedDigest("sha256:other"); other != nil {
		t.Fatal("a different digest never failed")
	}
	fi, err := os.Stat(st.failedPath())
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("failed-applies file must be 0600: %v %v", fi, err)
	}
}

// U10n: a hold follows the digest, not the container name. A container that
// is renamed or recreated (new ID, new name) still sees the failed digest,
// and so does any other container that would move onto it.
func TestFailedApply_HoldIsKeyedByDigest(t *testing.T) {
	st, _ := Open(t.TempDir())
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	if err := st.RecordFailedApply(rec("id1", "app", "sha256:bad", t0)); err != nil {
		t.Fatal(err)
	}
	r, err := st.LookupFailedDigest("sha256:bad")
	if err != nil || r == nil || r.ContainerName != "app" {
		t.Fatalf("the digest must stay held whatever container asks: %+v %v", r, err)
	}
	// A second container failing the same digest keeps its own record; the
	// lookup returns the newest.
	if err := st.RecordFailedApply(rec("id2", "app2", "sha256:bad", t0.Add(time.Minute))); err != nil {
		t.Fatal(err)
	}
	if r, _ := st.LookupFailedDigest("sha256:bad"); r == nil || r.ContainerID != "id2" || r.Attempts != 1 {
		t.Fatalf("newest record wins, separate attempts per container: %+v", r)
	}
	byID, err := st.FailedAppliesForContainer("id1", "")
	if err != nil || len(byID) != 1 || byID[0].ContainerName != "app" {
		t.Fatalf("by ID: %+v %v", byID, err)
	}
	byName, _ := st.FailedAppliesForContainer("", "app2")
	if len(byName) != 1 || byName[0].ContainerID != "id2" {
		t.Fatalf("by name: %+v", byName)
	}
	if none, _ := st.FailedAppliesForContainer("id9", "other"); len(none) != 0 {
		t.Fatalf("unrelated container: %+v", none)
	}
}

func TestFailedApply_Validation(t *testing.T) {
	var nilStore *Store
	if err := nilStore.RecordFailedApply(FailedApplyRecord{}); err != nil {
		t.Fatal("nil store records nothing")
	}
	if r, err := nilStore.LookupFailedDigest("sha256:x"); r != nil || err != nil {
		t.Fatal("nil store looks up nothing")
	}
	if rs, err := nilStore.FailedAppliesForContainer("id", "web"); rs != nil || err != nil {
		t.Fatal("nil store looks up nothing")
	}
	st, _ := Open(t.TempDir())
	if err := st.RecordFailedApply(FailedApplyRecord{ContainerName: "web"}); err == nil {
		t.Fatal("a digest is required")
	}
	if err := st.RecordFailedApply(FailedApplyRecord{RegistryDigest: "sha256:x"}); err == nil {
		t.Fatal("a container ID or name is required")
	}
}

// A file written before container IDs were recorded (name and digest only)
// still holds its digest.
func TestFailedApply_ReadsNameOnlyFile(t *testing.T) {
	st, _ := Open(t.TempDir())
	legacy := `{"version":1,"entries":[{"container_name":"web","registry_digest":"sha256:old","failed_at":"2026-12-01T00:00:00Z","attempts":1}]}`
	if err := os.WriteFile(st.failedPath(), []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	if r, err := st.LookupFailedDigest("sha256:old"); err != nil || r == nil {
		t.Fatalf("legacy record must hold: %+v %v", r, err)
	}
	if rs, _ := st.FailedAppliesForContainer("someid", "web"); len(rs) != 1 {
		t.Fatalf("legacy record found by name: %+v", rs)
	}
}

// A corrupt file is UNKNOWN state, not "never failed": lookups error so the
// caller holds the update.
func TestFailedApply_CorruptFailsClosed(t *testing.T) {
	st, _ := Open(t.TempDir())
	if err := os.WriteFile(st.failedPath(), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := st.LookupFailedDigest("sha256:x"); err == nil {
		t.Fatal("corrupt failed-applies file must be an error")
	}
	if _, err := st.FailedAppliesForContainer("id", "web"); err == nil {
		t.Fatal("corrupt failed-applies file must be an error")
	}
	if err := st.RecordFailedApply(rec("", "web", "sha256:x", time.Time{})); err == nil {
		t.Fatal("recording over a corrupt file must not silently reset it")
	}
	// An existing empty file is damage (writes are atomic JSON documents),
	// not "never failed".
	if err := os.WriteFile(st.failedPath(), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := st.LookupFailedDigest("sha256:x"); err == nil {
		t.Fatal("an empty failed-applies file must be an error")
	}
}

// A writer that cannot get the lock in time returns an error (the caller
// keeps the record in memory) instead of stalling the apply cycle.
func TestFailedApply_LockWaitIsBounded(t *testing.T) {
	st, _ := Open(t.TempDir())
	unlock, err := st.lockFailed()
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	old := failedLockWait
	failedLockWait = 100 * time.Millisecond
	t.Cleanup(func() { failedLockWait = old })
	done := make(chan error, 1)
	go func() { done <- st.RecordFailedApply(rec("", "web", "sha256:x", time.Time{})) }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("must fail while another holder keeps the lock")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("lock wait is not bounded")
	}
}

func TestFailedApply_NoRecordIsDropped(t *testing.T) {
	st, _ := Open(t.TempDir())
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	const n = 600
	for i := 0; i < n; i++ {
		if err := st.RecordFailedApply(rec("", "c", "sha256:"+time.Duration(i).String(), t0.Add(time.Duration(i)*time.Minute))); err != nil {
			t.Fatal(err)
		}
	}
	if r, _ := st.LookupFailedDigest("sha256:0s"); r == nil {
		t.Fatal("the oldest failure must still hold (dropping it would fail open)")
	}
}

const (
	helperEnvDir = "BULWARK_FAILED_HELPER_DIR"
	helperEnvID  = "BULWARK_FAILED_HELPER_ID"
	helperPerRun = 25
)

// TestFailedApply_HelperProcess is not a test: TestFailedApply_CrossProcess
// runs the test binary again with it selected, as a second bulwark process
// writing to the same data dir.
func TestFailedApply_HelperProcess(t *testing.T) {
	dir := os.Getenv(helperEnvDir)
	if dir == "" {
		t.Skip("helper process only")
	}
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	id := os.Getenv(helperEnvID)
	for i := 0; i < helperPerRun; i++ {
		if err := st.RecordFailedApply(rec("id-"+id, "c-"+id, fmt.Sprintf("sha256:%s-%d", id, i), time.Time{})); err != nil {
			t.Fatal(err)
		}
	}
}

// U10n: two (here, several) processes recording failures in one data dir
// concurrently all see every record afterwards. Without the cross-process
// lock their load-modify-write cycles overwrite each other and records are
// lost, which would let a failed digest re-apply (fail open).
func TestFailedApply_CrossProcess(t *testing.T) {
	if testing.Short() {
		t.Skip("spawns processes")
	}
	dir := t.TempDir()
	const procs = 6
	var wg sync.WaitGroup
	errs := make(chan error, procs)
	for p := 0; p < procs; p++ {
		wg.Add(1)
		go func(p int) {
			defer wg.Done()
			cmd := exec.Command(os.Args[0], "-test.run=^TestFailedApply_HelperProcess$", "-test.count=1") // #nosec G204 -- the test binary itself
			cmd.Env = append(os.Environ(), helperEnvDir+"="+dir, helperEnvID+"="+strconv.Itoa(p))
			if out, err := cmd.CombinedOutput(); err != nil {
				errs <- fmt.Errorf("helper %d: %v\n%s", p, err, out)
			}
		}(p)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	st, _ := Open(dir)
	for p := 0; p < procs; p++ {
		for i := 0; i < helperPerRun; i++ {
			d := fmt.Sprintf("sha256:%d-%d", p, i)
			if r, err := st.LookupFailedDigest(d); err != nil || r == nil {
				t.Fatalf("record %s lost across processes: %v %v", d, r, err)
			}
		}
	}
	all, _ := st.FailedAppliesForContainer("", "c-0")
	if len(all) != helperPerRun {
		t.Fatalf("process 0 wrote %d records, %d survived", helperPerRun, len(all))
	}
}
