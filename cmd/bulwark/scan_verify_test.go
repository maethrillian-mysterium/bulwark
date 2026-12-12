package main

import (
	"testing"

	"github.com/ranklancer/bulwark/internal/config"
	"github.com/ranklancer/bulwark/internal/updater"
)

func TestAttachVerifyGate(t *testing.T) {
	enabled := &config.Config{Verify: config.VerifyConfig{
		Enabled:    true,
		Signature:  config.VerifySignatureConfig{Mode: "off"},
		Provenance: config.VerifyProvenanceConfig{Mode: "off"},
	}}
	disabled := &config.Config{Verify: config.VerifyConfig{Enabled: false}}

	t.Run("enabled wires the gate", func(t *testing.T) {
		u := &updater.Updater{}
		g, err := attachVerifyGate(u, enabled)
		if err != nil {
			t.Fatalf("attachVerifyGate: %v", err)
		}
		if u.Verify == nil {
			t.Fatal("scan --apply must wire verify-before-pull when verification is enabled")
		}
		// The same gate must come back for the apply phase's deploy-time
		// check (holds and dry-run preview).
		if g == nil || u.Verify != updater.Verifier(g) {
			t.Fatal("attachVerifyGate must return the gate it wired")
		}
	})
	t.Run("disabled is a no-op", func(t *testing.T) {
		u := &updater.Updater{}
		if _, err := attachVerifyGate(u, disabled); err != nil {
			t.Fatalf("attachVerifyGate: %v", err)
		}
		if u.Verify != nil {
			t.Fatal("must not wire a gate when verification is disabled")
		}
	})
	t.Run("nil loaded is a no-op", func(t *testing.T) {
		u := &updater.Updater{}
		if _, err := attachVerifyGate(u, nil); err != nil {
			t.Fatalf("attachVerifyGate: %v", err)
		}
		if u.Verify != nil {
			t.Fatal("must not wire a gate for a nil config")
		}
	})
	t.Run("nil updater is a safe no-op", func(t *testing.T) {
		if _, err := attachVerifyGate(nil, enabled); err != nil {
			t.Fatalf("attachVerifyGate(nil,...): %v", err)
		}
	})
}
