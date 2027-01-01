package store

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Whoever adds a method here widens what the MCP server can do. It must read.
func TestReadOnly_MethodSet(t *testing.T) {
	want := []string{"GetScan", "ImageVersions", "ListApprovals", "LookupFailedDigest", "LookupFirstSeen", "ScanIDs", "StackHoldsForContainer", "TailAudit"}
	typ := reflect.TypeFor[*ReadOnly]()
	var got []string
	for i := range typ.NumMethod() {
		got = append(got, typ.Method(i).Name)
	}
	if !slices.Equal(got, want) {
		t.Errorf("methods = %v, want %v", got, want)
	}
	for i := range typ.Elem().NumField() {
		if f := typ.Elem().Field(i); f.IsExported() || f.Anonymous {
			t.Errorf("field %s exposes the writable store", f.Name)
		}
	}
}

func TestOpenReadOnly_CreatesNothing(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", filepath.Join(dir, "missing"), file} {
		if _, err := OpenReadOnly(bad); err == nil {
			t.Errorf("OpenReadOnly(%q) succeeded", bad)
		}
	}
	empty := t.TempDir()
	r, err := OpenReadOnly(empty)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	_, e1 := r.ScanIDs()
	_, e2 := r.ListApprovals()
	_, e3 := r.TailAudit(100)
	_, e4 := r.LookupFailedDigest("sha256:x")
	_, e5 := r.StackHoldsForContainer("i", "n", "p")
	seen, e6 := r.LookupFirstSeen("repo", "sha256:x", now)
	for i, err := range []error{e1, e2, e3, e4, e5, e6} {
		if err != nil {
			t.Errorf("read %d of an empty directory: %v", i+1, err)
		}
	}
	if !seen.Equal(now) {
		t.Errorf("unseen digest = %v, want now", seen)
	}
	if left, _ := os.ReadDir(empty); len(left) != 0 {
		t.Errorf("reading created %v", left)
	}
}

func TestReadOnly_LookupFirstSeenMatchesFirstSeen(t *testing.T) {
	dir := t.TempDir()
	w, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)
	if _, err := w.FirstSeen("repo", "sha256:x", t0); err != nil {
		t.Fatal(err)
	}
	r, err := OpenReadOnly(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := r.LookupFirstSeen("repo", "sha256:x", t0.Add(time.Hour)); err != nil || !got.Equal(t0) {
		t.Errorf("recorded digest: %v, %v", got, err)
	}
	early := t0.Add(-time.Hour)
	if got, err := r.LookupFirstSeen("repo", "sha256:x", early); err != nil || !got.Equal(early) {
		t.Errorf("record from the future: %v, %v; want now", got, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "first-seen.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := r.LookupFirstSeen("repo", "sha256:x", t0); err == nil {
		t.Error("a damaged file must be an error, so the update is deferred")
	}
}

func TestReadOnly_TailAudit(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	r, err := OpenReadOnly(dir)
	if err != nil {
		t.Fatal(err)
	}
	line := func(i int) string { return `{"action":"a` + strconv.Itoa(i) + `"}` + "\n" }
	write := func(s string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	read := func(n int64) (string, AuditTail) {
		t.Helper()
		tail, err := r.TailAudit(n)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, e := range tail.Events {
			got = append(got, e.Action)
		}
		return strings.Join(got, " "), tail
	}

	write(line(1) + "garbage\n\n" + line(2) + line(3) + `{"action":"half-writ`)
	if got, tail := read(1 << 20); got != "a3 a2 a1" || tail.Damaged != 1 || tail.Partial {
		t.Errorf("whole log: %q %+v", got, tail)
	}
	write(line(1) + line(2) + line(3))
	n := int64(len(line(1)))
	if got, tail := read(2*n + 3); got != "a3 a2" || tail.Damaged != 0 || !tail.Partial {
		t.Errorf("tail: %q %+v", got, tail)
	}
	if got, tail := read(n - 2); got != "" || !tail.Partial {
		t.Errorf("window inside one line: %q %+v", got, tail)
	}
}

func TestReadOnly_EmptyApprovalsFileIsDamage(t *testing.T) {
	dir := t.TempDir()
	r, err := OpenReadOnly(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(r.s.approvalsPath(), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := r.ListApprovals(); err == nil {
		t.Error("an empty approvals file read as no decisions")
	}
}
