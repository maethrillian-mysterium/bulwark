package store

import (
	"os"
	"testing"
	"time"
)

func TestFailedApply_RecordLookupAndRepeat(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	key := FailedApplyKey{ContainerName: "web", RegistryDigest: "sha256:new"}
	if rec, err := st.LookupFailedApply(key); err != nil || rec != nil {
		t.Fatalf("fresh store: %v %v", rec, err)
	}
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	if err := st.RecordFailedApply(FailedApplyRecord{FailedApplyKey: key, RolledBack: true, FailedAt: t0}); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordFailedApply(FailedApplyRecord{FailedApplyKey: key, FailedAt: t0.Add(time.Hour), Detail: "again"}); err != nil {
		t.Fatal(err)
	}
	rec, err := st.LookupFailedApply(key)
	if err != nil || rec == nil {
		t.Fatalf("lookup: %v %v", rec, err)
	}
	if rec.Attempts != 2 || !rec.FailedAt.Equal(t0.Add(time.Hour)) || rec.Detail != "again" {
		t.Fatalf("repeat failure must update the record, got %+v", rec)
	}
	if other, _ := st.LookupFailedApply(FailedApplyKey{ContainerName: "web", RegistryDigest: "sha256:other"}); other != nil {
		t.Fatal("a different digest never failed")
	}
	fi, err := os.Stat(st.failedPath())
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("failed-applies file must be 0600: %v %v", fi, err)
	}
}

func TestFailedApply_Validation(t *testing.T) {
	var nilStore *Store
	if err := nilStore.RecordFailedApply(FailedApplyRecord{}); err != nil {
		t.Fatal("nil store records nothing")
	}
	if rec, err := nilStore.LookupFailedApply(FailedApplyKey{}); rec != nil || err != nil {
		t.Fatal("nil store looks up nothing")
	}
	st, _ := Open(t.TempDir())
	if err := st.RecordFailedApply(FailedApplyRecord{FailedApplyKey: FailedApplyKey{ContainerName: "web"}}); err == nil {
		t.Fatal("a digest is required")
	}
}

// A corrupt file is UNKNOWN state, not "never failed": lookups error so the
// caller holds the update.
func TestFailedApply_CorruptFailsClosed(t *testing.T) {
	st, _ := Open(t.TempDir())
	if err := os.WriteFile(st.failedPath(), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := st.LookupFailedApply(FailedApplyKey{ContainerName: "web", RegistryDigest: "sha256:x"}); err == nil {
		t.Fatal("corrupt failed-applies file must be an error")
	}
	if err := st.RecordFailedApply(FailedApplyRecord{FailedApplyKey: FailedApplyKey{ContainerName: "web", RegistryDigest: "sha256:x"}}); err == nil {
		t.Fatal("recording over a corrupt file must not silently reset it")
	}
	if err := os.WriteFile(st.failedPath(), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if rec, err := st.LookupFailedApply(FailedApplyKey{ContainerName: "web", RegistryDigest: "sha256:x"}); rec != nil || err != nil {
		t.Fatal("an empty file is an empty store")
	}
}

func TestFailedApply_NoRecordIsDropped(t *testing.T) {
	st, _ := Open(t.TempDir())
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	const n = 600
	for i := 0; i < n; i++ {
		if err := st.RecordFailedApply(FailedApplyRecord{
			FailedApplyKey: FailedApplyKey{ContainerName: "c", RegistryDigest: "sha256:" + time.Duration(i).String()},
			FailedAt:       t0.Add(time.Duration(i) * time.Minute),
		}); err != nil {
			t.Fatal(err)
		}
	}
	if rec, _ := st.LookupFailedApply(FailedApplyKey{ContainerName: "c", RegistryDigest: "sha256:0s"}); rec == nil {
		t.Fatal("the oldest failure must still hold (dropping it would fail open)")
	}
}
