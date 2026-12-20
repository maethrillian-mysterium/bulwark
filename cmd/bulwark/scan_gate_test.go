package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/docker"
	"github.com/maethrillian-mysterium/bulwark/internal/store"
	"github.com/maethrillian-mysterium/bulwark/internal/updater"
)

// scan --apply hands its verify gate to the apply phase: a block-mode axis
// that cannot be evaluated (vuln block, no vulnerability source) holds the
// update before anything is pulled, in a real run and in dry-run.
func TestScanApply_TrustGateHoldsBeforePull(t *testing.T) {
	for _, dry := range []bool{false, true} {
		st, _ := store.Open(t.TempDir())
		fd := &fakeDocker{
			containers: []docker.Container{{
				ID: "old-id", Name: "sonarr",
				Image:   "lscr.io/linuxserver/sonarr:4.0.10-ls45",
				ImageID: "sha256:l1",
				Labels:  map[string]string{},
			}},
			images: map[string]*docker.ImageInspect{
				"sha256:l1": {RepoDigests: []string{"lscr.io/linuxserver/sonarr@sha256:old"}},
			},
		}
		fr := &fakeRegistry{digests: map[string]string{"lscr.io/linuxserver/sonarr:4.0.10-ls45": "sha256:new"}}
		stubDoc := &stubUpdaterDocker{
			startupHealth: docker.HealthHealthy,
			containers: map[string]*docker.ContainerInspect{
				"old-id": {ID: "old-id", Name: "/sonarr", ImageRef: "lscr.io/linuxserver/sonarr:4.0.10-ls45", Running: true,
					Config: json.RawMessage(`{"Image":"x"}`), HostConfig: json.RawMessage(`{}`), NetworkSettings: json.RawMessage(`{}`)},
			},
		}
		upd := &updater.Updater{Docker: stubDoc, HealthTimeout: 100 * time.Millisecond, HealthInterval: time.Millisecond, StartupGrace: time.Millisecond}
		pinAll(t, st, fd, fr) // U10e: only a pinned (or signed) update reaches the gate
		deps := scanDeps{Docker: fd, Registry: fr, Store: st, Updater: upd, Now: func() time.Time { return time.Date(2026, 5, 1, 9, 0, 0, 0, time.UTC) }}
		cfg := writeSnapshotYAML(t, "snapshots:\n  backend: none\n  allow_apply_without_backend: true\n"+
			"verify:\n  enabled: true\n  signature:\n    mode: off\n  provenance:\n    mode: off\n  vuln:\n    mode: block\n    block_threshold: critical\n")
		args := []string{"--no-fetch-notes", "--no-color", "--apply", "--config", cfg}
		if dry {
			args = append(args, "--dry-run")
		}
		var stdout, stderr bytes.Buffer
		if err := cmdScanWith(args, &stdout, &stderr, deps); err != nil {
			t.Fatalf("dry=%v scan: %v\nstderr: %s", dry, err, stderr.String())
		}
		if n := atomic.LoadInt32(&stubDoc.pulls); n != 0 {
			t.Fatalf("dry=%v: blocked update was pulled (%d)", dry, n)
		}
		events, _ := st.ReadAudit(10)
		blocked := false
		for _, e := range events {
			if e.Action == store.ActionApplied {
				t.Fatalf("dry=%v: recorded an apply for a blocked update: %+v", dry, e)
			}
			if e.Action == store.ActionApplyBlocked && strings.Contains(e.Detail, "vuln") {
				blocked = true
			}
		}
		if !blocked {
			t.Fatalf("dry=%v: no apply.blocked from the trust gate: %+v", dry, events)
		}
	}
}
