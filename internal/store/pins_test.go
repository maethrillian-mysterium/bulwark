package store

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPinStore_RoundTripAndPersist(t *testing.T) {
	dir := t.TempDir()
	ps := OpenPinStore(dir)
	rec := PinRecord{
		Ref:         "nginx:1.27",
		IndexDigest: "sha256:" + strings.Repeat("a", 64),
		MediaType:   "application/vnd.oci.image.index.v1+json",
		Arches:      []string{"linux/amd64", "linux/arm64"},
		Source:      "file:dockge-main",
		ComposePath: "/mnt/stacks/web/compose.yaml",
		BackupPath:  "/data/pin-backups/web/x.yaml",
		Service:     "web",
		CanaryState: "candidate",
	}
	if err := ps.Set("web/web", rec); err != nil {
		t.Fatalf("Set: %v", err)
	}
	got, ok, err := ps.Get("web/web")
	if err != nil {
		t.Fatalf("Get: unexpected error: %v", err)
	}
	if !ok || got.IndexDigest != rec.IndexDigest || got.CanaryState != "candidate" {
		t.Fatalf("Get mismatch: %+v", got)
	}
	if got.CapturedAt == "" {
		t.Error("CapturedAt should default to now")
	}
	// Persisted: a fresh store reads the same file.
	ps2 := OpenPinStore(dir)
	all, err := ps2.List()
	if err != nil || len(all) != 1 {
		t.Fatalf("List after reopen: %v (n=%d)", err, len(all))
	}
	if _, ok := all["web/web"]; !ok {
		t.Errorf("pin not persisted across reopen: %+v", all)
	}
}

// TestPinStore_GetDistinguishesNotFoundFromReadError locks in the 3-case
// pin-state model (the admission-gate design fail-closed fix, an internal audit): Get must distinguish a
// genuinely-empty/never-populated store (case 2: ok=false, err=nil) from a
// store whose underlying file exists but cannot be read or parsed (case 3:
// ok=false, err!=nil). Collapsing these into the same zero-value result is
// exactly the fail-open bug this test guards against.
func TestPinStore_GetDistinguishesNotFoundFromReadError(t *testing.T) {
	t.Run("case 2: store not yet created is legitimate not-found", func(t *testing.T) {
		ps := OpenPinStore(t.TempDir())
		got, ok, err := ps.Get("stack/app")
		if err != nil {
			t.Fatalf("a never-created store must not error: %v", err)
		}
		if ok {
			t.Fatalf("expected not-found for an empty store, got a hit: %+v", got)
		}
	})

	t.Run("case 3: an unreadable existing store surfaces a distinct error", func(t *testing.T) {
		dir := t.TempDir()
		ps := OpenPinStore(dir)
		if err := ps.Set("stack/app", PinRecord{Ref: "nginx:1.27", IndexDigest: "sha256:" + strings.Repeat("e", 64)}); err != nil {
			t.Fatal(err)
		}
		// Force a genuine read error: replace pins.json with a directory so
		// os.ReadFile fails with a non-NotExist error regardless of the
		// process's privilege level.
		p := dir + "/pins.json"
		if err := os.RemoveAll(p); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(p, 0o755); err != nil {
			t.Fatal(err)
		}

		_, ok, err := ps.Get("stack/app")
		if err == nil {
			t.Fatal("expected Get to surface the read error, got nil")
		}
		if ok {
			t.Fatal("a read-error result must not report ok=true")
		}
	})
}

func TestPinRecordReviewBackwardCompatible(t *testing.T) {
	dir := t.TempDir()
	// A pins.json written before Review existed.
	legacy := `{"version":1,"pins":{"web/app":{"ref":"nginx:1.27","index_digest":"sha256:abc","captured_at":"2026-01-01T00:00:00Z","canary_state":"candidate"}}}`
	if err := os.WriteFile(filepath.Join(dir, "pins.json"), []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	ps := OpenPinStore(dir)
	rec, ok, err := ps.Get("web/app")
	if err != nil || !ok {
		t.Fatalf("Get: %v %v", ok, err)
	}
	if rec.Review != nil {
		t.Fatal("legacy pin must have no review")
	}
	rv := rec.ReviewOrDefault()
	if rv.Signature != ReviewSignatureUnknown || rv.Scan != ReviewScanNotScanned || rv.Changelog != ReviewChangelogNone {
		t.Fatalf("legacy default review looks clean or empty: %+v", rv)
	}
	// Round trip with a review; omitted again when nil.
	rec.Review = &PinReview{Signature: ReviewSignatureVerified, Scan: ReviewScanClean, Changelog: "https://example.com/r"}
	if err := ps.Set("web/app", rec); err != nil {
		t.Fatal(err)
	}
	got, _, _ := ps.Get("web/app")
	if got.Review == nil || got.Review.Signature != ReviewSignatureVerified {
		t.Fatalf("review lost: %+v", got.Review)
	}
	rec.Review = nil
	_ = ps.Set("web/app", rec)
	raw, _ := os.ReadFile(filepath.Join(dir, "pins.json"))
	if strings.Contains(string(raw), "review") {
		t.Fatalf("nil review must be omitted from JSON: %s", raw)
	}
	// Keep a partially filled review honest.
	part := PinRecord{Review: &PinReview{Signature: ReviewSignatureVerified}}.ReviewOrDefault()
	if part.Scan != ReviewScanNotScanned {
		t.Fatalf("partial review scan = %q", part.Scan)
	}
}

func TestPinReview_ScanDisplay(t *testing.T) {
	cases := map[string]PinReview{
		"passed (none at or above critical)":            {Scan: ReviewScanClean, BlockThreshold: "critical"},
		"passed (none at or above the block threshold)": {Scan: ReviewScanClean},
		"passed (none at or above high); 3 below it":    {Scan: ReviewScanClean, BlockThreshold: "high", BelowThreshold: 3},
		"vulnerable":  {Scan: ReviewScanVulnerable, BlockingVulns: 2, HighestSeverity: "high"},
		"not scanned": {Scan: ReviewScanNotScanned},
		"unknown":     {Scan: ReviewScanUnknown},
	}
	for want, r := range cases {
		if got := r.ScanDisplay(); got != want {
			t.Errorf("ScanDisplay(%+v) = %q, want %q", r, got, want)
		}
	}
}

func TestPinStore_LegacyRecordWithoutProposedReadsAsCaptured(t *testing.T) {
	dir := t.TempDir()
	legacy := `{"version":1,"pins":{"web/web":{"ref":"nginx:1.27","index_digest":"sha256:` + strings.Repeat("a", 64) + `","captured_at":"2024-01-01T00:00:00Z","canary_state":"candidate"}}}`
	if err := os.WriteFile(filepath.Join(dir, "pins.json"), []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	got, ok, err := OpenPinStore(dir).Get("web/web")
	if err != nil || !ok {
		t.Fatalf("Get: ok=%v err=%v", ok, err)
	}
	if got.Proposed {
		t.Fatal("a legacy record without `proposed` must read as captured (Proposed=false)")
	}
}

func TestPinStore_SetIfRereadsAndGuards(t *testing.T) {
	dir := t.TempDir()
	ps := OpenPinStore(dir)
	// No record: predicate sees nil, write happens.
	err := ps.SetIf("a/b", PinRecord{Ref: "x:1", IndexDigest: "sha256:1"}, func(e *PinRecord) error {
		if e != nil {
			t.Fatal("expected no existing record")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// A record written by ANOTHER store handle (a second process) after this
	// handle was opened is seen by the predicate, and a refusal writes nothing.
	other := OpenPinStore(dir)
	if err := other.Set("a/b", PinRecord{Ref: "x:1", IndexDigest: "sha256:2", CanaryState: CanaryActive}); err != nil {
		t.Fatal(err)
	}
	refused := errors.New("refused")
	err = ps.SetIf("a/b", PinRecord{Ref: "x:1", IndexDigest: "sha256:3"}, func(e *PinRecord) error {
		if e == nil || e.IndexDigest != "sha256:2" || e.CanaryState != CanaryActive {
			t.Fatalf("predicate must see the current record, got %+v", e)
		}
		return refused
	})
	if !errors.Is(err, refused) {
		t.Fatalf("err = %v, want predicate error", err)
	}
	if got, _, _ := ps.Get("a/b"); got.IndexDigest != "sha256:2" {
		t.Fatalf("refused SetIf must not write, got %+v", got)
	}
}

// The flock serialises writers: while a SetIf predicate is running, a Set from
// another handle blocks until it returns.
func TestPinStore_SetIfHoldsCrossHandleLock(t *testing.T) {
	dir := t.TempDir()
	ps := OpenPinStore(dir)
	inPred := make(chan struct{})
	release := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- ps.SetIf("a/b", PinRecord{Ref: "x:1", IndexDigest: "sha256:1"}, func(*PinRecord) error {
			close(inPred)
			<-release
			return nil
		})
	}()
	<-inPred
	setDone := make(chan struct{})
	go func() {
		_ = OpenPinStore(dir).Set("c/d", PinRecord{Ref: "y:1", IndexDigest: "sha256:9"})
		close(setDone)
	}()
	select {
	case <-setDone:
		t.Fatal("a Set from another handle must block while SetIf holds the lock")
	case <-time.After(150 * time.Millisecond):
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	select {
	case <-setDone:
	case <-time.After(5 * time.Second):
		t.Fatal("Set never proceeded after release")
	}
}
