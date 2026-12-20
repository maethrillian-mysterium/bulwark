package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/configstore"
	"github.com/maethrillian-mysterium/bulwark/internal/store"
	"github.com/maethrillian-mysterium/bulwark/internal/updater"
)

func writeSnapshotYAML(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "bulwark.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// A broken backend must refuse --apply even with an injected updater and
// even when allow_apply_without_backend is set.
const brokenBackendYAML = "snapshots:\n  backend: lvm\n  allow_apply_without_backend: true\n"

func TestRun_ApplyRefusesBrokenSnapshotBackend(t *testing.T) {
	st, _ := store.Open(t.TempDir())
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	deps := runDeps{
		Docker:   &runTestDocker{},
		Registry: &runTestRegistry{},
		Store:    st,
		Updater:  &updater.Updater{Docker: &stubUpdaterDocker{}},
		Ctx:      ctx,
	}
	var stdout, stderr bytes.Buffer
	err := cmdRunWith([]string{
		"--listen", freePort(t), "--apply", "--no-initial-scan", "--no-fetch-notes",
		"--config", writeSnapshotYAML(t, brokenBackendYAML),
	}, &stdout, &stderr, deps)
	if err == nil || !strings.Contains(err.Error(), "--apply refuses to run") {
		t.Fatalf("run --apply with backend lvm must fail startup, got %v", err)
	}
}

// The backend decision must include the encrypted configstore's UI settings:
// yaml says none, the dashboard set a broken proxmox backend.
func TestRun_ApplyRefusesBrokenUISnapshotBackend(t *testing.T) {
	dataDir := t.TempDir()
	cs, err := configstore.Open(dataDir)
	if err != nil {
		t.Fatalf("configstore.Open: %v", err)
	}
	backend := "proxmox" // no URL/token: NewProxmox rejects it
	if err := cs.SetSettings(configstore.SettingsOverride{Snapshots: &configstore.SnapshotsOverride{Backend: &backend}}); err != nil {
		t.Fatalf("SetSettings: %v", err)
	}

	st, _ := store.Open(t.TempDir())
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	deps := runDeps{
		Docker:   &runTestDocker{},
		Registry: &runTestRegistry{},
		Store:    st,
		Updater:  &updater.Updater{Docker: &stubUpdaterDocker{}},
		Ctx:      ctx,
	}
	var stdout, stderr bytes.Buffer
	err = cmdRunWith([]string{
		"--listen", freePort(t), "--apply", "--no-initial-scan", "--no-fetch-notes",
		"--data-dir", dataDir,
		"--config", writeSnapshotYAML(t, "snapshots:\n  backend: none\n  allow_apply_without_backend: true\n"),
	}, &stdout, &stderr, deps)
	if err == nil || !strings.Contains(err.Error(), "proxmox") {
		t.Fatalf("UI-configured broken proxmox backend must fail run --apply startup, got %v", err)
	}
}

func TestScan_ApplyRefusesBrokenSnapshotBackend(t *testing.T) {
	deps := scanDeps{
		Docker:   &fakeDocker{},
		Registry: &fakeRegistry{digests: map[string]string{}},
		Updater:  &updater.Updater{Docker: &stubUpdaterDocker{}},
	}
	var stdout, stderr bytes.Buffer
	err := cmdScanWith([]string{
		"--no-fetch-notes", "--no-color", "--apply",
		"--config", writeSnapshotYAML(t, brokenBackendYAML),
	}, &stdout, &stderr, deps)
	if err == nil || !strings.Contains(err.Error(), "--apply refuses to run") {
		t.Fatalf("scan --apply with backend lvm must fail, got %v", err)
	}
}

// withNoSnapshotBackendConfig appends a --config that accepts container-level
// rollback only, for scan --apply tests that exercise the apply path and not
// the snapshot guard (which now runs for injected updaters too).
func withNoSnapshotBackendConfig(t *testing.T, args ...string) []string {
	t.Helper()
	return append(args, "--config", writeSnapshotYAML(t, "snapshots:\n  backend: none\n  allow_apply_without_backend: true\n"))
}
