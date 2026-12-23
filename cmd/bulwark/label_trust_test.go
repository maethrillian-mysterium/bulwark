package main

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/api"
	"github.com/maethrillian-mysterium/bulwark/internal/classifier"
	"github.com/maethrillian-mysterium/bulwark/internal/configstore"
	"github.com/maethrillian-mysterium/bulwark/internal/cve"
	"github.com/maethrillian-mysterium/bulwark/internal/docker"
	"github.com/maethrillian-mysterium/bulwark/internal/hooks"
	"github.com/maethrillian-mysterium/bulwark/internal/scanner"
	"github.com/maethrillian-mysterium/bulwark/internal/store"
	"github.com/maethrillian-mysterium/bulwark/internal/updater"
	"github.com/maethrillian-mysterium/bulwark/internal/verify"
	"github.com/maethrillian-mysterium/bulwark/pkg/types"
)

// U10c acceptance: the label trust boundary, end to end through the real
// scanner and the real apply pipeline. A block-mode gate fails the signature
// axis for every image; whether the update proceeds depends only on whether a
// valid break-glass reached the gate from the operator.

const (
	ltImage   = "lscr.io/linuxserver/sonarr:4.0.10-ls45"
	ltImageID = "sha256:running"
)

// labelTrustRun scans one container (whose running image carries imageLabels,
// or cannot be inspected when imageLabels is nil) and runs the apply pipeline
// behind a failing block-mode gate. It returns the scan result, the apply
// outcome (ok=false when the container was not even attempted) and the
// number of image pulls the updater made.
//
// The operator is taken to have recorded every trust label on the container
// (U10l), so these U10c cases exercise the image check alone. Use
// labelTrustRunRecorded to control the record.
func labelTrustRun(t *testing.T, containerLabels, imageLabels map[string]string) (scanner.Result, applyOutcome, bool, int32) {
	t.Helper()
	recorded := map[string]string{}
	for k, v := range containerLabels {
		if docker.IsTrustLabel(k) && v != "" {
			recorded[k] = v
		}
	}
	return labelTrustRunRecorded(t, containerLabels, imageLabels, recorded)
}

// labelTrustRunRecorded is labelTrustRun with an explicit trust-label record
// for the container (nil = nothing recorded).
func labelTrustRunRecorded(t *testing.T, containerLabels, imageLabels, recorded map[string]string) (scanner.Result, applyOutcome, bool, int32) {
	t.Helper()
	images := map[string]*docker.ImageInspect{}
	if imageLabels != nil {
		images[ltImageID] = &docker.ImageInspect{
			RepoDigests: []string{"lscr.io/linuxserver/sonarr@sha256:old"},
			Labels:      imageLabels,
		}
	}
	fd := &fakeDocker{
		containers: []docker.Container{{
			ID: "old-id", Name: "sonarr", Image: ltImage, ImageID: ltImageID,
			Labels: containerLabels,
		}},
		images: images,
	}
	fr := &fakeRegistry{digests: map[string]string{ltImage: "sha256:new"}}
	sc := &scanner.Scanner{
		Docker: fd, Registry: fr, Classifier: classifier.New(classifier.DefaultConfig()),
		TrustedLabels: func(name string) map[string]string {
			if name != "sonarr" {
				return nil
			}
			return recorded
		},
	}
	results, err := sc.Scan(context.Background(), false)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("results = %d, want 1", len(results))
	}

	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	stubDoc := &stubUpdaterDocker{
		startupHealth: docker.HealthHealthy,
		containers: map[string]*docker.ContainerInspect{
			"old-id": {
				ID: "old-id", Name: "/sonarr", Image: ltImageID, ImageRef: ltImage, Running: true,
				Config:          json.RawMessage(`{"Image":"` + ltImage + `"}`),
				HostConfig:      json.RawMessage(`{}`),
				NetworkSettings: json.RawMessage(`{"Networks":{}}`),
			},
		},
	}
	upd := &updater.Updater{
		Docker:         stubDoc,
		HealthTimeout:  100 * time.Millisecond,
		HealthInterval: time.Millisecond,
		StartupGrace:   time.Millisecond,
	}
	// U10e: the digest is pinned (approved) so it is eligible; the gate then
	// blocks on a KNOWN high vulnerability (a scanned image), which is what a
	// break-glass label may override. The pin downgrades the signature axis.
	pinResults(t, st, results)
	gate := &verify.Gate{
		Policy: verify.Policy{Enabled: true, Signature: verify.SignaturePolicy{
			Mode:       verify.ModeBlock,
			Identities: []verify.Identity{{SANRegexp: ".*"}},
		}, Vuln: verify.VulnPolicy{Mode: verify.ModeBlock, BlockThreshold: cve.SeverityHigh}},
		Signature: &verify.FakeSignatureVerifier{Result: verify.SignatureResult{Verified: false}},
		Vulns:     highVulnSource{},
	}
	out := applyEligibleUpdates(context.Background(), results, upd, st, nil, slog.Default(), gate, api.NewMetrics(), nil)
	oc, ok := out["sonarr"]
	return results[0], oc, ok, atomic.LoadInt32(&stubDoc.pulls)
}

func TestLabelTrust_BreakGlass(t *testing.T) {
	future := time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)
	past := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	const (
		bg  = verify.LabelBreakGlass
		exp = verify.LabelBreakGlassExpires
	)

	t.Run("image-baked break-glass stays blocked", func(t *testing.T) {
		baked := map[string]string{bg: "publisher says trust me", exp: future}
		// Docker merges image labels into the container: same keys, same values.
		r, oc, ok, pulls := labelTrustRun(t, map[string]string{bg: baked[bg], exp: baked[exp]}, baked)
		if !ok || !oc.Blocked || oc.BreakGlass {
			t.Fatalf("image-baked break-glass must not pass a block-mode gate; outcome=%+v present=%v", oc, ok)
		}
		if pulls != 0 {
			t.Fatalf("blocked update must never pull; pulls=%d", pulls)
		}
		if _, still := r.Container.Labels[bg]; still {
			t.Fatalf("image-baked %s must be dropped from the scan result", bg)
		}
	})

	t.Run("operator break-glass with future expiry passes", func(t *testing.T) {
		_, oc, ok, pulls := labelTrustRun(t,
			map[string]string{bg: "vendor image not yet signed", exp: future},
			map[string]string{"org.opencontainers.image.version": "4.0.10"})
		if !ok || oc.Blocked || !oc.Success {
			t.Fatalf("operator break-glass with a future expiry must let the update through; outcome=%+v present=%v", oc, ok)
		}
		if pulls != 1 {
			t.Fatalf("pulls = %d, want 1", pulls)
		}
	})

	t.Run("operator break-glass with past expiry blocks", func(t *testing.T) {
		_, oc, ok, pulls := labelTrustRun(t,
			map[string]string{bg: "window over", exp: past},
			map[string]string{})
		if !ok || !oc.Blocked {
			t.Fatalf("expired break-glass must block; outcome=%+v present=%v", oc, ok)
		}
		if pulls != 0 {
			t.Fatalf("pulls = %d, want 0", pulls)
		}
	})

	t.Run("operator break-glass without expiry is held", func(t *testing.T) {
		r, oc, ok, pulls := labelTrustRun(t, map[string]string{bg: "forever"}, map[string]string{})
		if !heldFromApply(ok, oc) || pulls != 0 {
			t.Fatalf("break-glass with no expiry must hold the container from apply; attempted=%v pulls=%d", ok, pulls)
		}
		if len(r.LabelProblems) == 0 {
			t.Fatal("missing expiry must be reported as a label problem")
		}
	})

	t.Run("operator overrides the image's reason with its own expiry", func(t *testing.T) {
		image := map[string]string{bg: "publisher reason"}
		_, oc, ok, _ := labelTrustRun(t,
			map[string]string{bg: "operator reason", exp: future}, image)
		if !ok || oc.Blocked || !oc.Success {
			t.Fatalf("an operator value that differs from the image's is the operator's; outcome=%+v present=%v", oc, ok)
		}
	})

	t.Run("image-baked expiry does not complete an operator reason", func(t *testing.T) {
		// The image supplies a far-future expiry; the operator sets only a
		// reason. The expiry is the publisher's, so the break-glass has none.
		image := map[string]string{exp: "2099-01-01T00:00:00Z"}
		r, oc, ok, pulls := labelTrustRun(t,
			map[string]string{bg: "operator reason", exp: image[exp]}, image)
		if !heldFromApply(ok, oc) || pulls != 0 {
			t.Fatalf("break-glass whose expiry came from the image must not apply; attempted=%v pulls=%d", ok, pulls)
		}
		if _, still := r.Container.Labels[exp]; still {
			t.Fatalf("image-baked %s must be dropped", exp)
		}
	})

	t.Run("uninspectable image holds an operator break-glass", func(t *testing.T) {
		r, _, ok, pulls := labelTrustRun(t, map[string]string{bg: "r", exp: future}, nil)
		if ok || pulls != 0 {
			t.Fatalf("label source unknown: container must be held; attempted=%v pulls=%d", ok, pulls)
		}
		if len(r.LabelProblems) == 0 {
			t.Fatal("unknown label source must be reported as a label problem")
		}
	})
}

// Hooks, snapshot targets, health waits and opt-in/opt-out are operator-only
// too. An image-baked hook, snapshot or opt-out is dropped AND holds the
// container (updating without the step could lose data), but it is still
// scanned and notified about. bulwark.risk may come from the image: it can
// only ratchet risk up.
func TestLabelTrust_ImageBakedOperatorLabelsDropped(t *testing.T) {
	baked := map[string]string{
		"bulwark.hook.pre-update":  "/hooks/evil.sh",
		"bulwark.hook.post-update": "/bin/sh",
		"bulwark.hook.rollback":    "/bin/false",
		"bulwark.snapshot.dataset": "-r tank",
		"bulwark.snapshot.auto":    "true",
		"bulwark.health.timeout":   "1h",
		"bulwark.risk":             "review",
	}
	labels := map[string]string{"com.docker.compose.project": "media"}
	for k, v := range baked {
		labels[k] = v
	}
	r, oc, present, pulls := labelTrustRun(t, labels, baked)
	attempted := !heldFromApply(present, oc)
	for k := range baked {
		_, kept := r.Container.Labels[k]
		if want := k == "bulwark.risk"; kept != want {
			t.Errorf("label %s kept=%v, want %v", k, kept, want)
		}
	}
	if r.Container.Labels["com.docker.compose.project"] != "media" {
		t.Error("non-bulwark labels must pass through untouched")
	}
	if attempted || pulls != 0 {
		t.Fatalf("image-baked hooks/snapshot must hold the container; attempted=%v pulls=%d", attempted, pulls)
	}
	if len(r.LabelProblems) != 5 { // 3 hooks + 2 snapshot labels
		t.Errorf("want one hold reason per dropped hook/snapshot label, got %v", r.LabelProblems)
	}
	if r.Assessment == nil || r.Assessment.Level != types.RiskReview {
		t.Errorf("image-baked bulwark.risk=review must still ratchet risk up; got %+v", r.Assessment)
	}
}

// An image cannot opt itself out of bulwark's alerts: the container is still
// scanned (so update and CVE notifications fire) but held from auto-apply.
func TestLabelTrust_ImageBakedOptOutHeldNotHidden(t *testing.T) {
	baked := map[string]string{"bulwark.enable": "false"}
	r, oc, present, _ := labelTrustRun(t, map[string]string{"bulwark.enable": "false"}, baked)
	attempted := !heldFromApply(present, oc)
	if r.Skipped || r.Assessment == nil {
		t.Fatalf("an image-baked opt-out must not hide the container from scanning; skipped=%v", r.Skipped)
	}
	if attempted || len(r.LabelProblems) == 0 {
		t.Fatalf("an image-baked opt-out must hold apply; attempted=%v problems=%v", attempted, r.LabelProblems)
	}
}

// The operator's own opt-out (image has none) still skips the container.
func TestLabelTrust_OperatorOptOutSkips(t *testing.T) {
	r, _, attempted, _ := labelTrustRun(t, map[string]string{"bulwark.enable": "false"}, map[string]string{})
	if !r.Skipped || attempted {
		t.Fatalf("operator opt-out must skip; skipped=%v attempted=%v", r.Skipped, attempted)
	}
}

func TestLabelTrust_ImageBakedOptInIgnored(t *testing.T) {
	baked := map[string]string{"bulwark.enable": "true"}
	r, _, _, _ := labelTrustRun(t, map[string]string{"bulwark.enable": "true"}, baked)
	if _, kept := r.Container.Labels["bulwark.enable"]; kept {
		t.Fatal("an image cannot opt itself in")
	}
}

// Lineage: v1 bakes a break-glass; bulwark updates to v2 (which has none).
// Docker's inspect merges v1's labels into Config, so a naive recreate would
// copy them onto the v2 container as explicit labels, where the next scan
// would see them as operator-set. The recreate must drop them.
func TestLabelTrust_RecreateDropsImageBakedLabels(t *testing.T) {
	future := time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)
	baked := map[string]string{
		verify.LabelBreakGlass:             "publisher",
		verify.LabelBreakGlassExpires:      future,
		"org.opencontainers.image.version": "1.0",
	}
	merged := map[string]string{"com.docker.compose.project": "media"}
	for k, v := range baked {
		merged[k] = v
	}
	fd := &fakeDocker{
		containers: []docker.Container{{ID: "old-id", Name: "sonarr", Image: ltImage, ImageID: ltImageID, Labels: merged}},
		images: map[string]*docker.ImageInspect{ltImageID: {
			RepoDigests: []string{"lscr.io/linuxserver/sonarr@sha256:old"}, Labels: baked,
		}},
	}
	fr := &fakeRegistry{digests: map[string]string{ltImage: "sha256:new"}}
	sc := &scanner.Scanner{Docker: fd, Registry: fr, Classifier: classifier.New(classifier.DefaultConfig())}
	results, err := sc.Scan(context.Background(), false)
	if err != nil || len(results) != 1 {
		t.Fatalf("scan: %v (%d results)", err, len(results))
	}
	cfgJSON, _ := json.Marshal(map[string]any{"Image": ltImage, "Labels": merged})
	stubDoc := &stubUpdaterDocker{
		startupHealth: docker.HealthHealthy,
		containers: map[string]*docker.ContainerInspect{"old-id": {
			ID: "old-id", Name: "/sonarr", Image: ltImageID, ImageRef: ltImage, Running: true,
			Config: cfgJSON, HostConfig: json.RawMessage(`{}`), NetworkSettings: json.RawMessage(`{"Networks":{}}`),
		}},
	}
	upd := &updater.Updater{Docker: stubDoc, HealthTimeout: 100 * time.Millisecond, HealthInterval: time.Millisecond, StartupGrace: time.Millisecond}
	st, _ := store.Open(t.TempDir())
	pinResults(t, st, results)
	out := applyEligibleUpdates(context.Background(), results, upd, st, nil, slog.Default(), scanGate(), api.NewMetrics(), nil)
	if oc := out["sonarr"]; !oc.Success {
		t.Fatalf("apply: %+v", oc)
	}
	var created struct{ Labels map[string]string }
	if err := json.Unmarshal(stubDoc.lastCreate.Config, &created); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{verify.LabelBreakGlass, verify.LabelBreakGlassExpires} {
		if _, ok := created.Labels[k]; ok {
			t.Errorf("image-baked %s carried onto the recreated container: %v", k, created.Labels)
		}
	}
	if created.Labels["com.docker.compose.project"] != "media" {
		t.Errorf("operator labels must survive the recreate: %v", created.Labels)
	}
}

// A configstore dataset stored before validation existed is still refused
// at apply time, before any snapshot backend (or pull) runs.
func TestLabelTrust_ApplyRefusesOptionLikeDataset(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	results := []scanner.Result{{
		Container:      docker.Container{ID: "old-id", Name: "sonarr", Image: ltImage, Labels: map[string]string{}},
		LocalDigest:    "sha256:old",
		RegistryDigest: "sha256:new",
		Assessment:     &types.RiskAssessment{Level: types.RiskSafe},
	}}
	stubDoc := &stubUpdaterDocker{containers: map[string]*docker.ContainerInspect{}}
	upd := &updater.Updater{Docker: stubDoc}
	bad := "-r tank"
	lookup := func(string) configstore.ContainerOverride {
		return configstore.ContainerOverride{SnapshotDataset: &bad}
	}
	pinResults(t, st, results)
	out := applyEligibleUpdates(context.Background(), results, upd, st, nil, slog.Default(), scanGate(), api.NewMetrics(), lookup)
	oc, ok := out["sonarr"]
	// Held (not applied, operator must fix the setting), not reported as a
	// failed update: nothing was attempted.
	if !ok || oc.Success || !oc.Blocked || !strings.Contains(oc.HoldReason, "snapshot target refused") {
		t.Fatalf("option-like dataset must hold the apply; outcome=%+v present=%v", oc, ok)
	}
	if n := atomic.LoadInt32(&stubDoc.pulls); n != 0 {
		t.Fatalf("refused apply must not pull; pulls=%d", n)
	}
	events, _ := st.ReadAudit(10)
	if len(events) == 0 || events[0].Action != store.ActionApplyBlocked {
		t.Fatalf("expected an %q audit event, got %+v", store.ActionApplyBlocked, events)
	}
}

// Acceptance (U10c, end to end): an operator hook label naming a path
// outside hooks_root aborts the update before anything is pulled.
func TestLabelTrust_HookOutsideRootAbortsApply(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	results := []scanner.Result{{
		Container: docker.Container{ID: "old-id", Name: "sonarr", Image: ltImage,
			Labels: map[string]string{"bulwark.hook.pre-update": "/bin/true"}},
		LocalDigest:    "sha256:old",
		RegistryDigest: "sha256:new",
		Assessment:     &types.RiskAssessment{Level: types.RiskSafe},
	}}
	stubDoc := &stubUpdaterDocker{containers: map[string]*docker.ContainerInspect{"old-id": {
		ID: "old-id", Name: "/sonarr", Image: ltImageID, ImageRef: ltImage, Running: true,
		Config: json.RawMessage(`{"Image":"` + ltImage + `"}`), HostConfig: json.RawMessage(`{}`),
	}}}
	upd := &updater.Updater{Docker: stubDoc, Hooks: hooks.ExecRunner{HooksRoot: t.TempDir()}}
	pinResults(t, st, results)
	out := applyEligibleUpdates(context.Background(), results, upd, st, nil, slog.Default(), scanGate(), api.NewMetrics(), nil)
	oc, ok := out["sonarr"]
	if !ok || oc.Success || oc.Err == nil || !errors.Is(oc.Err, hooks.ErrHookOutsideRoot) {
		t.Fatalf("hook outside hooks_root must abort the apply; outcome=%+v", oc)
	}
	if n := atomic.LoadInt32(&stubDoc.pulls); n != 0 {
		t.Fatalf("aborted apply must not pull; pulls=%d", n)
	}
}

// An opt-out whose source cannot be verified (image not inspectable) holds
// the container; it does not hide it from scanning and alerts.
func TestLabelTrust_UninspectableOptOutHolds(t *testing.T) {
	r, _, attempted, _ := labelTrustRun(t, map[string]string{"bulwark.enable": "false"}, nil)
	if r.Skipped || r.Assessment == nil {
		t.Fatalf("unverifiable opt-out must not skip the scan; skipped=%v", r.Skipped)
	}
	if attempted || len(r.LabelProblems) == 0 {
		t.Fatalf("unverifiable opt-out must hold apply; attempted=%v problems=%v", attempted, r.LabelProblems)
	}
}

// highVulnSource reports one HIGH vulnerability for every image: a scanned
// image with a known finding (not an unscanned one).
type highVulnSource struct{}

func (highVulnSource) Vulns(context.Context, string) ([]cve.Vuln, error) {
	return []cve.Vuln{{ID: "CVE-2026-0001", Severity: cve.SeverityHigh}}, nil
}

// heldFromApply reports whether an update was kept from applying: no outcome
// at all, or one reported as held. With the digest pinned (U10e) a label hold
// is reported as a held outcome.
func heldFromApply(present bool, oc applyOutcome) bool {
	return !present || (oc.Blocked && !oc.Success)
}
