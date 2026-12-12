package store

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestFirstSeen_RecordsOnceAndPersists(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 5, 1, 9, 0, 0, 0, time.UTC)
	got, err := s.FirstSeen("example.com/app", "sha256:aaa", t0)
	if err != nil || !got.Equal(t0) {
		t.Fatalf("first call = %v, %v", got, err)
	}
	got, err = s.FirstSeen("example.com/app", "sha256:aaa", t0.Add(time.Hour))
	if err != nil || !got.Equal(t0) {
		t.Fatalf("second call must return the recorded time, got %v, %v", got, err)
	}
	// A different digest or repository is a different record.
	if got, _ := s.FirstSeen("example.com/app", "sha256:bbb", t0.Add(time.Hour)); !got.Equal(t0.Add(time.Hour)) {
		t.Fatalf("new digest = %v", got)
	}
	s2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := s2.FirstSeen("example.com/app", "sha256:aaa", t0.Add(48*time.Hour)); !got.Equal(t0) {
		t.Fatalf("not persisted: %v", got)
	}
	fi, err := os.Stat(s.firstSeenPath())
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("file mode = %v, %v", fi, err)
	}
}

func TestFirstSeen_CorruptFileIsErrorAndUntouched(t *testing.T) {
	s, _ := Open(t.TempDir())
	if err := os.WriteFile(s.firstSeenPath(), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.FirstSeen("example.com/app", "sha256:aaa", time.Now()); err == nil {
		t.Fatal("corrupt file must be an error")
	}
	b, _ := os.ReadFile(s.firstSeenPath())
	if string(b) != "{not json" {
		t.Fatalf("corrupt file was overwritten: %q", b)
	}
}

func TestFirstSeen_PrunesOldEntries(t *testing.T) {
	s, _ := Open(t.TempDir())
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	old := now.Add(-181 * 24 * time.Hour)
	if _, err := s.FirstSeen("example.com/old", "sha256:old", old); err != nil {
		t.Fatal(err)
	}
	keep := now.Add(-179 * 24 * time.Hour)
	if _, err := s.FirstSeen("example.com/keep", "sha256:keep", keep); err != nil {
		t.Fatal(err)
	}
	// Writing a new record prunes the >180d entry.
	if _, err := s.FirstSeen("example.com/new", "sha256:new", now); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(s.firstSeenPath())
	if strings.Contains(string(b), "sha256:old") || !strings.Contains(string(b), "sha256:keep") || !strings.Contains(string(b), "sha256:new") {
		t.Fatalf("prune wrong:\n%s", b)
	}
}

func TestFirstSeen_NilAndEmptyAreErrors(t *testing.T) {
	var s *Store
	if _, err := s.FirstSeen("r", "d", time.Now()); err == nil {
		t.Fatal("nil store must error")
	}
	s, _ = Open(t.TempDir())
	if _, err := s.FirstSeen("", "d", time.Now()); err == nil {
		t.Fatal("empty repository must error")
	}
}

func TestFirstSeen_FutureEntryRewrittenToNow(t *testing.T) {
	dir := t.TempDir()
	s, _ := Open(dir)
	t0 := time.Date(2026, 5, 1, 9, 0, 0, 0, time.UTC)
	future := t0.Add(1000 * time.Hour)
	if _, err := s.FirstSeen("example.com/app", "sha256:aaa", future); err != nil {
		t.Fatal(err)
	}
	// Another digest recorded in the future must not be kept forever either.
	if _, err := s.FirstSeen("example.com/app", "sha256:bbb", future.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	got, err := s.FirstSeen("example.com/app", "sha256:aaa", t0)
	if err != nil || !got.Equal(t0) {
		t.Fatalf("future entry must be rewritten to now, got %v, %v", got, err)
	}
	s2, _ := Open(dir)
	if got, _ := s2.FirstSeen("example.com/app", "sha256:aaa", t0.Add(time.Hour)); !got.Equal(t0) {
		t.Fatalf("rewrite not persisted: %v", got)
	}
	if got, _ := s2.FirstSeen("example.com/app", "sha256:bbb", t0.Add(2*time.Hour)); !got.Equal(t0) {
		t.Fatalf("other future entry must be clamped to now, got %v", got)
	}
}
