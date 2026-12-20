package main

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/maethrillian-mysterium/bulwark/internal/config"
	"github.com/maethrillian-mysterium/bulwark/internal/updater"
	"github.com/maethrillian-mysterium/bulwark/internal/verify"
)

// loadTestConfig writes yaml to a temp file and loads it the way the CLI does.
func loadTestConfig(t *testing.T, yaml string) *config.Config {
	t.Helper()
	p := filepath.Join(t.TempDir(), "bulwark.yaml")
	if err := os.WriteFile(p, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := config.Load(p)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	return c
}

func TestAttachVerifyGate(t *testing.T) {
	quiet := slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil))

	t.Run("enabled wires the gate", func(t *testing.T) {
		enabled := &config.Config{Verify: config.VerifyConfig{
			Enabled:   true,
			Signature: config.VerifySignatureConfig{Mode: "warn"},
		}}
		u := &updater.Updater{}
		g, err := attachVerifyGate(u, enabled, quiet)
		if err != nil {
			t.Fatalf("attachVerifyGate: %v", err)
		}
		if u.Verify == nil || g == nil {
			t.Fatal("scan --apply must wire verify-before-pull when verification is enabled")
		}
		// The same gate must come back for the apply phase's deploy-time
		// check (holds and dry-run preview).
		if g == nil || u.Verify != updater.Verifier(g) {
			t.Fatal("attachVerifyGate must return the gate it wired")
		}
	})
	t.Run("unset enabled defaults on with apply", func(t *testing.T) {
		u := &updater.Updater{}
		g, err := attachVerifyGate(u, &config.Config{}, quiet)
		if err != nil {
			t.Fatalf("attachVerifyGate: %v", err)
		}
		if g == nil || u.Verify == nil {
			t.Fatal("verify must default on for scan --apply")
		}
		if g.Policy.Signature.Mode != verify.ModeBlock {
			t.Fatalf("signature axis must default to block, got %v", g.Policy.Signature.Mode)
		}
	})
	t.Run("nil loaded uses the defaults (on)", func(t *testing.T) {
		u := &updater.Updater{}
		g, err := attachVerifyGate(u, nil, quiet)
		if err != nil {
			t.Fatalf("attachVerifyGate: %v", err)
		}
		if g == nil || u.Verify == nil {
			t.Fatal("verify must default on for scan --apply without a config file")
		}
	})
	t.Run("explicit off is honoured with a loud warning", func(t *testing.T) {
		var logs bytes.Buffer
		u := &updater.Updater{}
		g, err := attachVerifyGate(u, loadTestConfig(t, "verify:\n  enabled: false\n"), slog.New(slog.NewTextHandler(&logs, nil)))
		if err != nil {
			t.Fatalf("attachVerifyGate: %v", err)
		}
		if g != nil || u.Verify != nil {
			t.Fatal("must not wire a gate when verification is explicitly off")
		}
		if !strings.Contains(logs.String(), "level=WARN") || !strings.Contains(logs.String(), "NOTHING will auto-apply") {
			t.Fatalf("explicit verify off with --apply must log a loud warning, got %q", logs.String())
		}
	})
	t.Run("nil updater is a safe no-op", func(t *testing.T) {
		if g, err := attachVerifyGate(nil, &config.Config{}, quiet); err != nil || g != nil {
			t.Fatalf("attachVerifyGate(nil,...): %v %v", g, err)
		}
	})
}
