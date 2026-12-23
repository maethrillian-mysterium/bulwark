package main

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/configstore"
	"github.com/maethrillian-mysterium/bulwark/internal/docker"
	"github.com/maethrillian-mysterium/bulwark/internal/store"
	"github.com/maethrillian-mysterium/bulwark/internal/verify"
)

// U10l acceptance: label provenance. U10c can only compare a container's
// labels with the image it runs now. A label copied from an EARLIER image by
// another tool (an older bulwark, Watchtower, a Portainer recreate) differs
// from the current image and looks operator-set; only the operator's record
// in the config store makes a trust label count.

// initStore creates the config store the daemon would have made in dir.
func initStore(t *testing.T, dir string) {
	t.Helper()
	if _, err := configstore.Open(dir); err != nil {
		t.Fatal(err)
	}
}

// v2Image is the image the container runs now: it carries no bulwark labels.
var v2Image = map[string]string{"org.opencontainers.image.version": "4.0.10"}

// recordViaCLI records labels for "sonarr" through the operator channel
// (bulwark labels trust) and returns the daemon's view of the record.
func recordViaCLI(t *testing.T, dir string, now time.Time, pairs ...string) map[string]string {
	t.Helper()
	initStore(t, dir)
	var out, errb bytes.Buffer
	args := append([]string{"trust", "--data-dir", dir, "sonarr"}, pairs...)
	if err := cmdLabelsWith(args, &out, &errb, labelsDeps{Now: func() time.Time { return now }}); err != nil {
		t.Fatalf("labels trust: %v (%s)", err, errb.String())
	}
	cs, err := configstore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	return daemonTrustedLabels(cs, slog.Default())("sonarr")
}

func TestLabelProvenance_InheritedBreakGlassIgnored(t *testing.T) {
	// v1 baked a break-glass; an older tool recreated the container on v2
	// and copied v1's labels across as explicit container labels.
	inherited := map[string]string{
		verify.LabelBreakGlass:        "publisher says trust me",
		verify.LabelBreakGlassExpires: time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339),
	}
	r, oc, present, pulls := labelTrustRunRecorded(t, inherited, v2Image, nil)
	attempted := !heldFromApply(present, oc) // U10e: a pinned label hold is a held outcome
	if attempted || pulls != 0 || oc.Success || oc.BreakGlass {
		t.Fatalf("an inherited break-glass must not pass the gate (container held); outcome=%+v attempted=%v pulls=%d", oc, attempted, pulls)
	}
	if _, still := r.Container.Labels[verify.LabelBreakGlass]; still {
		t.Fatal("an unrecorded break-glass must be dropped from the scan result")
	}
	if !strings.Contains(strings.Join(r.LabelProblems, ";"), "not recorded as operator-set") {
		t.Fatalf("the operator must be told why: %v", r.LabelProblems)
	}
}

func TestLabelProvenance_RecordedBreakGlassHonouredUntilExpiry(t *testing.T) {
	t.Run("recorded with a future expiry passes the gate", func(t *testing.T) {
		exp := time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)
		labels := map[string]string{verify.LabelBreakGlass: "vendor not signing yet", verify.LabelBreakGlassExpires: exp}
		rec := recordViaCLI(t, t.TempDir(), time.Now(),
			verify.LabelBreakGlass+"=vendor not signing yet", verify.LabelBreakGlassExpires+"="+exp)
		_, oc, attempted, pulls := labelTrustRunRecorded(t, labels, v2Image, rec)
		if !attempted || !oc.Success || oc.Blocked || pulls != 1 {
			t.Fatalf("a recorded break-glass must let the update through; outcome=%+v pulls=%d", oc, pulls)
		}
	})

	t.Run("recorded but expired blocks", func(t *testing.T) {
		// Recorded two hours ago with a one-hour window: valid when
		// recorded, expired now.
		then := time.Now().Add(-2 * time.Hour)
		exp := then.Add(time.Hour).UTC().Format(time.RFC3339)
		labels := map[string]string{verify.LabelBreakGlass: "short window", verify.LabelBreakGlassExpires: exp}
		rec := recordViaCLI(t, t.TempDir(), then,
			verify.LabelBreakGlass+"=short window", verify.LabelBreakGlassExpires+"="+exp)
		_, oc, attempted, pulls := labelTrustRunRecorded(t, labels, v2Image, rec)
		if !attempted || !oc.Blocked || pulls != 0 {
			t.Fatalf("an expired break-glass must block even when recorded; outcome=%+v pulls=%d", oc, pulls)
		}
	})

	t.Run("a label that no longer matches the record is ignored", func(t *testing.T) {
		exp := time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)
		rec := recordViaCLI(t, t.TempDir(), time.Now(),
			verify.LabelBreakGlass+"=recorded reason", verify.LabelBreakGlassExpires+"="+exp)
		labels := map[string]string{verify.LabelBreakGlass: "some other reason", verify.LabelBreakGlassExpires: exp}
		_, oc, _, pulls := labelTrustRunRecorded(t, labels, v2Image, rec)
		if oc.Success || pulls != 0 {
			t.Fatalf("a changed value is not the recorded one; outcome=%+v pulls=%d", oc, pulls)
		}
	})

	t.Run("revoked record is ignored at the next cycle", func(t *testing.T) {
		dir := t.TempDir()
		exp := time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)
		labels := map[string]string{verify.LabelBreakGlass: "r", verify.LabelBreakGlassExpires: exp}
		cs, err := configstore.Open(dir) // the daemon's long-lived store
		if err != nil {
			t.Fatal(err)
		}
		recordViaCLI(t, dir, time.Now(), verify.LabelBreakGlass+"=r", verify.LabelBreakGlassExpires+"="+exp)
		if got := daemonTrustedLabels(cs, slog.Default())("sonarr"); len(got) != 2 {
			t.Fatalf("daemon must pick up the record at the next cycle: %v", got)
		}
		var out, errb bytes.Buffer
		if err := cmdLabelsWith([]string{"revoke", "--data-dir", dir, "sonarr"}, &out, &errb, labelsDeps{}); err != nil {
			t.Fatal(err)
		}
		rec := daemonTrustedLabels(cs, slog.Default())("sonarr")
		_, oc, _, pulls := labelTrustRunRecorded(t, labels, v2Image, rec)
		if oc.Success || pulls != 0 {
			t.Fatalf("a revoked break-glass must not pass; outcome=%+v pulls=%d", oc, pulls)
		}
	})
}

// Upgrading from a release without records must not silently trust what is
// already on the container: hooks, snapshot targets, opt-outs and
// break-glass are all held until the operator records them.
func TestLabelProvenance_UpgradeDoesNotTrustExistingLabels(t *testing.T) {
	dir := t.TempDir()
	// A pre-U10l data dir: a config store with a container override and no
	// trust records.
	cs, err := configstore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	ds := "tank/other"
	if err := cs.SetContainerOverride("other", configstore.ContainerOverride{SnapshotDataset: &ds}); err != nil {
		t.Fatal(err)
	}
	existing := map[string]string{
		"bulwark.hook.pre-update":     "/hooks/backup.sh",
		"bulwark.snapshot.dataset":    "tank/sonarr",
		verify.LabelBreakGlass:        "set last year",
		verify.LabelBreakGlassExpires: time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339),
	}
	for _, lookup := range []struct {
		name string
		fn   func(string) map[string]string
	}{
		{"daemon", daemonTrustedLabels(cs, slog.Default())},
		{"scan CLI", trustedLabelLookup(dir, slog.Default())},
		{"scan CLI without --data-dir", trustedLabelLookup("", slog.Default())},
	} {
		t.Run(lookup.name, func(t *testing.T) {
			var rec map[string]string
			if lookup.fn != nil {
				rec = lookup.fn("sonarr")
			}
			r, oc, present, pulls := labelTrustRunRecorded(t, existing, v2Image, rec)
			attempted := !heldFromApply(present, oc)
			if attempted || pulls != 0 || oc.Success {
				t.Fatalf("existing trust labels must hold the container after an upgrade; outcome=%+v pulls=%d", oc, pulls)
			}
			if got := len(r.LabelProblems); got != 4 {
				t.Fatalf("want one hold reason per unrecorded trust label, got %v", r.LabelProblems)
			}
			for _, k := range []string{"bulwark.hook.pre-update", "bulwark.snapshot.dataset", verify.LabelBreakGlass} {
				if _, kept := r.Container.Labels[k]; kept {
					t.Errorf("%s must not reach the apply pipeline unrecorded", k)
				}
			}
		})
	}
	// An unrecorded opt-out is held, not turned into an update.
	r, oc, present, pulls := labelTrustRunRecorded(t, map[string]string{"bulwark.enable": "false"}, v2Image, nil)
	attempted := !heldFromApply(present, oc)
	if r.Skipped || attempted || pulls != 0 || len(r.LabelProblems) == 0 {
		t.Fatalf("an unrecorded opt-out must hold (still scanned); skipped=%v attempted=%v problems=%v", r.Skipped, attempted, r.LabelProblems)
	}
}

// A daemon whose store cannot be re-read honours no trust label that cycle,
// rather than a record that may since have been revoked.
func TestLabelProvenance_UnreadableStoreFailsClosed(t *testing.T) {
	dir := t.TempDir()
	cs, err := configstore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := cs.TrustLabels("sonarr", map[string]string{"bulwark.enable": "false"}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, configstore.FileName), []byte("corrupt corrupt corrupt corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if fn := daemonTrustedLabels(cs, slog.Default()); fn != nil {
		t.Fatalf("an unreadable store must yield no record lookup, got %v", fn("sonarr"))
	}
	if fn := trustedLabelLookup(dir, slog.Default()); fn != nil {
		t.Fatal("scan must not trust anything from an unreadable store")
	}
}

func TestCmdLabels(t *testing.T) {
	t.Setenv("BULWARK_DATA_DIR", "")
	dir := t.TempDir()
	// A data dir the daemon never initialised (e.g. a typo'd --data-dir)
	// is refused, not silently given a fresh store nobody reads.
	if err := cmdLabelsWith([]string{"trust", "--data-dir", filepath.Join(dir, "typo"), "db", "bulwark.enable=false"}, &bytes.Buffer{}, &bytes.Buffer{}, labelsDeps{}); err == nil {
		t.Fatal("labels trust on an uninitialised data dir must fail")
	}
	if _, err := os.Stat(filepath.Join(dir, "typo")); err == nil {
		t.Fatal("labels must not create a data dir")
	}
	initStore(t, dir)
	run := func(args ...string) (string, error) {
		var out, errb bytes.Buffer
		err := cmdLabelsWith(args, &out, &errb, labelsDeps{})
		return out.String() + errb.String(), err
	}
	if out, err := run("list", "--data-dir", dir); err != nil || !strings.Contains(out, "No trust labels recorded") {
		t.Fatalf("empty list: %v %q", err, out)
	}
	if _, err := run("trust", "--data-dir", dir, "db", "bulwark.hook.pre-update=/hooks/dump.sh", "bulwark.enable=false"); err != nil {
		t.Fatal(err)
	}
	out, err := run("list", "--data-dir", dir)
	if err != nil || !strings.Contains(out, "/hooks/dump.sh") || !strings.Contains(out, "bulwark.enable") {
		t.Fatalf("list: %v %q", err, out)
	}
	if out, err := run("list", "--data-dir", dir, "--json"); err != nil || !strings.Contains(out, `"db"`) {
		t.Fatalf("list --json: %v %q", err, out)
	}
	if _, err := run("revoke", "--data-dir", dir, "db", "bulwark.enable"); err != nil {
		t.Fatal(err)
	}
	if out, _ := run("list", "--data-dir", dir); strings.Contains(out, "bulwark.enable") {
		t.Fatalf("revoked key still listed: %q", out)
	}
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	events, _ := st.ReadAudit(10)
	var trusted, revoked bool
	for _, e := range events {
		trusted = trusted || (e.Action == store.ActionLabelsTrusted && e.Container == "db")
		revoked = revoked || (e.Action == store.ActionLabelsRevoked && e.Container == "db")
	}
	if !trusted || !revoked {
		t.Fatalf("record and revoke must be audited: %+v", events)
	}

	for _, bad := range [][]string{
		{},
		{"nope"},
		{"trust", "--data-dir", dir, "db"},
		{"trust", "--data-dir", dir, "db", "novalue"},
		{"trust", "--data-dir", dir, "db", "bulwark.enable=false", "bulwark.enable=true"},
		{"trust", "--data-dir", dir, "db", "bulwark.risk=safe"},
		{"trust", "db", "bulwark.enable=false"},
		{"revoke", "--data-dir", dir},
		{"list", "--data-dir", dir, "extra"},
	} {
		if _, err := run(bad...); err == nil {
			t.Errorf("labels %v must fail", bad)
		}
	}
	if out, err := run("help"); err != nil || !strings.Contains(out, "Trust labels") {
		t.Fatalf("help: %v %q", err, out)
	}
}

// The daemon re-reads the record every scan cycle: a record made with the
// CLI while it runs takes effect at a later cycle, and so does a revocation.
func TestLabelProvenance_DaemonPicksUpRecordEachCycle(t *testing.T) {
	t.Setenv("BULWARK_DATA_DIR", "")
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	dockerStub := &runTestDocker{
		containers: []docker.Container{{
			ID: "c1", Name: "sonarr", Image: ltImage, ImageID: "sha256:local",
			Labels: map[string]string{"bulwark.enable": "false"},
		}},
		images: map[string]*docker.ImageInspect{
			"sha256:local": {RepoDigests: []string{"lscr.io/linuxserver/sonarr@sha256:old"}},
		},
	}
	regStub := &runTestRegistry{digestForTag: map[string]string{ltImage: "sha256:new"}}
	addr := freePort(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		var stdout, stderr bytes.Buffer
		done <- cmdRunWith([]string{"--config", writeCfg(t, "snapshots:\n  backend: none\n  allow_apply_without_backend: true\n"), "--listen", addr, "--scan-interval", "20ms", "--no-fetch-notes", "--data-dir", dir},
			&stdout, &stderr, runDeps{Docker: dockerStub, Registry: regStub, Store: st, Ctx: ctx})
	}()
	waitForReady(t, addr)

	// latest reports whether the container was skipped (opt-out honoured) in
	// the second scan started after `after`. The first may still use the old
	// record: a cycle re-reads the config store just before it stamps StartedAt.
	latest := func(after time.Time) bool {
		t.Helper()
		first := true
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			scans, _ := st.ListScans(1)
			if len(scans) > 0 && scans[0].StartedAt.After(after) {
				if first {
					first, after = false, scans[0].StartedAt
					continue
				}
				full, err := st.GetScan(scans[0].ID)
				if err == nil && len(full.Results) == 1 {
					return full.Results[0].Skipped
				}
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal("no new scan recorded")
		return false
	}

	if latest(time.Now()) {
		t.Fatal("an unrecorded opt-out must not be honoured (container held, not skipped)")
	}
	var out, errb bytes.Buffer
	if err := cmdLabelsWith([]string{"trust", "--data-dir", dir, "sonarr", "bulwark.enable=false"}, &out, &errb, labelsDeps{}); err != nil {
		t.Fatalf("labels trust: %v (%s)", err, errb.String())
	}
	if !latest(time.Now()) {
		t.Fatal("the daemon must honour a record made while it runs, at the next cycle")
	}
	if err := cmdLabelsWith([]string{"revoke", "--data-dir", dir, "sonarr"}, &out, &errb, labelsDeps{}); err != nil {
		t.Fatal(err)
	}
	if latest(time.Now()) {
		t.Fatal("the daemon must drop a revoked record at the next cycle")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("daemon did not stop")
	}
}
