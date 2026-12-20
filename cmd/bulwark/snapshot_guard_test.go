package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/maethrillian-mysterium/bulwark/internal/config"
	"github.com/maethrillian-mysterium/bulwark/internal/snapshot"
)

// useFakeSnapshotRunner swaps the CLI runner for a FakeRunner reporting every
// tool as available (or not) and restores it on cleanup.
func useFakeSnapshotRunner(t *testing.T, available bool) *snapshot.FakeRunner {
	t.Helper()
	fr := snapshot.NewFakeRunner()
	for _, tool := range []string{"zfs", "btrfs", "restic"} {
		fr.SetAvailable(tool, available)
	}
	prev := snapshotCLIRunner
	snapshotCLIRunner = fr
	t.Cleanup(func() { snapshotCLIRunner = prev })
	return fr
}

func TestEnforceSnapshotApply_UnimplementedBackendsFailStartup(t *testing.T) {
	useFakeSnapshotRunner(t, true)
	for _, name := range []string{"lvm", "volume", "bogus"} {
		cfg := &config.Config{}
		cfg.Snapshots.Backend = name
		// allow_apply_without_backend must NOT paper over a broken backend.
		cfg.Snapshots.AllowApplyWithoutBackend = true
		b, err := enforceSnapshotApply(true, cfg, nil, discardLogger())
		if err == nil || b != nil {
			t.Fatalf("backend %q with --apply must fail startup, got %v, %v", name, b, err)
		}
		if !strings.Contains(err.Error(), "not implemented") || strings.Contains(err.Error(), "lvm/") {
			t.Errorf("backend %q: unexpected error text: %v", name, err)
		}
	}
}

func TestEnforceSnapshotApply_ToolMissingFailsStartup(t *testing.T) {
	useFakeSnapshotRunner(t, false)
	for _, name := range []string{"zfs", "btrfs"} {
		cfg := &config.Config{}
		cfg.Snapshots.Backend = name
		_, err := enforceSnapshotApply(true, cfg, nil, discardLogger())
		if err == nil {
			t.Fatalf("backend %s with the tool missing must fail startup", name)
		}
		if !strings.Contains(err.Error(), "`"+name+"` command was not found") {
			t.Errorf("error should name the missing tool, got %v", err)
		}
	}
}

func TestEnforceSnapshotApply_ResticMisconfiguredFailsStartup(t *testing.T) {
	useFakeSnapshotRunner(t, true)
	cfg := &config.Config{}
	cfg.Snapshots.Backend = "restic"
	_, err := enforceSnapshotApply(true, cfg, nil, discardLogger())
	if err == nil || !strings.Contains(err.Error(), "restic") {
		t.Fatalf("restic without repository/password_file must fail startup, got %v", err)
	}
	cfg.Snapshots.Restic.Repository = "/srv/restic-repo"
	pwFile := filepath.Join(t.TempDir(), "restic-pw")
	if err := os.WriteFile(pwFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.Snapshots.Restic.PasswordFile = pwFile
	b, err := enforceSnapshotApply(true, cfg, nil, discardLogger())
	if err != nil || b == nil || b.Name() != "restic" {
		t.Fatalf("configured restic must build, got %v, %v", b, err)
	}
}

func TestEnforceSnapshotApply_ProxmoxMisconfiguredFailsStartup(t *testing.T) {
	cfg := &config.Config{}
	cfg.Snapshots.Backend = "proxmox"
	if _, err := enforceSnapshotApply(true, cfg, nil, discardLogger()); err == nil {
		t.Fatal("proxmox with empty settings must fail startup")
	}
}

func TestBuildSnapshotBackend_ObservationalStaysWarnAndNil(t *testing.T) {
	cfg := &config.Config{}
	cfg.Snapshots.Backend = "lvm"
	if b := buildSnapshotBackend(cfg, nil, discardLogger()); b != nil {
		t.Fatalf("observational builder must warn and return nil, got %v", b)
	}
}

func TestEnforceSnapshotApply_ZFSProbeFailureFailsStartup(t *testing.T) {
	fr := useFakeSnapshotRunner(t, true) // on PATH...
	fr.On("zfs version", []byte("failed to open /dev/zfs: Permission denied\nsecond line"), errors.New("exit status 1"))
	cfg := &config.Config{}
	cfg.Snapshots.Backend = "zfs"
	b, err := enforceSnapshotApply(true, cfg, nil, discardLogger())
	if err == nil || b != nil {
		t.Fatalf("zfs on PATH but `zfs version` failing must fail startup, got %v, %v", b, err)
	}
	for _, want := range []string{"`zfs version`", "failed to open /dev/zfs: Permission denied", "--device /dev/zfs", "zfs allow"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error should contain %q, got %v", want, err)
		}
	}
	if strings.Contains(err.Error(), "second line") {
		t.Errorf("only the first output line may be echoed, got %v", err)
	}
}

func TestEnforceSnapshotApply_ProbeSuccessReturnsBackend(t *testing.T) {
	fr := useFakeSnapshotRunner(t, true)
	fr.On("zfs version", []byte("zfs-2.2.0\n"), nil)
	fr.On("btrfs --version", []byte("btrfs-progs v6\n"), nil)
	for _, name := range []string{"zfs", "btrfs"} {
		cfg := &config.Config{}
		cfg.Snapshots.Backend = name
		b, err := enforceSnapshotApply(true, cfg, nil, discardLogger())
		if err != nil || b == nil || b.Name() != name {
			t.Fatalf("%s with a working tool must build, got %v, %v", name, b, err)
		}
	}
	calls := strings.Join(fr.Calls(), "\n")
	if !strings.Contains(calls, "zfs version") || !strings.Contains(calls, "btrfs --version") {
		t.Errorf("probes must run through the runner, calls=%v", fr.Calls())
	}
}

func TestEnforceSnapshotApply_BtrfsProbeFailureFailsStartup(t *testing.T) {
	fr := useFakeSnapshotRunner(t, true)
	fr.On("btrfs --version", nil, errors.New("exit status 127"))
	cfg := &config.Config{}
	cfg.Snapshots.Backend = "btrfs"
	_, err := enforceSnapshotApply(true, cfg, nil, discardLogger())
	if err == nil || !strings.Contains(err.Error(), "`btrfs --version`") {
		t.Fatalf("btrfs probe failure must fail startup naming the command, got %v", err)
	}
}

func TestEnforceSnapshotApply_ResticProbeFailures(t *testing.T) {
	fr := useFakeSnapshotRunner(t, true)
	cfg := &config.Config{}
	cfg.Snapshots.Backend = "restic"
	cfg.Snapshots.Restic.Repository = "/srv/restic-repo"
	cfg.Snapshots.Restic.PasswordFile = filepath.Join(t.TempDir(), "missing-pw")
	_, err := enforceSnapshotApply(true, cfg, nil, discardLogger())
	if err == nil || !strings.Contains(err.Error(), "password_file is not readable") {
		t.Fatalf("unreadable restic password file must fail startup, got %v", err)
	}

	pw := filepath.Join(t.TempDir(), "pw")
	if err := os.WriteFile(pw, []byte("hunter2-secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.Snapshots.Restic.PasswordFile = pw
	fr.On("restic version", []byte("hunter2-secret leaked"), errors.New("exit status 1"))
	_, err = enforceSnapshotApply(true, cfg, nil, discardLogger())
	if err == nil || !strings.Contains(err.Error(), "`restic version`") {
		t.Fatalf("restic version failure must fail startup, got %v", err)
	}
	if strings.Contains(err.Error(), "hunter2") || strings.Contains(err.Error(), "leaked") {
		t.Errorf("restic probe output must never be echoed: %v", err)
	}
}
