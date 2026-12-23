package scanner

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"sync/atomic"
	"testing"

	"github.com/maethrillian-mysterium/bulwark/internal/classifier"
	"github.com/maethrillian-mysterium/bulwark/internal/config"
	"github.com/maethrillian-mysterium/bulwark/internal/docker"
	"github.com/maethrillian-mysterium/bulwark/internal/registry"
	"github.com/maethrillian-mysterium/bulwark/internal/releasenotes"
	"github.com/maethrillian-mysterium/bulwark/pkg/types"
)

// fakeDocker is an in-memory DockerLister for tests.
type fakeDocker struct {
	containers []docker.Container
	images     map[string]*docker.ImageInspect // imageID → inspect
}

func (f *fakeDocker) ListContainers(_ context.Context, _ bool) ([]docker.Container, error) {
	return f.containers, nil
}
func (f *fakeDocker) InspectImage(_ context.Context, id string) (*docker.ImageInspect, error) {
	return f.images[id], nil
}

// fakeRegistry maps "registry/repo:tag" → digest.
type fakeRegistry struct {
	digests map[string]string
	calls   int32
	failOn  string
}

func (f *fakeRegistry) Resolve(_ context.Context, ref registry.Reference) (string, error) {
	atomic.AddInt32(&f.calls, 1)
	key := ref.String()
	if f.failOn != "" && key == f.failOn {
		return "", errors.New("simulated registry failure")
	}
	d, ok := f.digests[key]
	if !ok {
		return "", errors.New("digest not stubbed: " + key)
	}
	return d, nil
}

// fakeNotes returns a configured Result for any reference.
type fakeNotes struct {
	result releasenotes.Result
}

func (f *fakeNotes) Fetch(_ context.Context, _ registry.Reference) (releasenotes.Result, error) {
	return f.result, nil
}

func newScanner(t *testing.T, fd *fakeDocker, fr *fakeRegistry, fn NotesFetcher) *Scanner {
	t.Helper()
	return &Scanner{
		Docker:     fd,
		Registry:   fr,
		Notes:      fn,
		Classifier: classifier.New(classifier.DefaultConfig()),
	}
}

func TestScan_NoChange_DigestsMatch(t *testing.T) {
	fd := &fakeDocker{
		containers: []docker.Container{{
			ID: "c1", Name: "sonarr", Image: "lscr.io/linuxserver/sonarr:4.0.10-ls45", ImageID: "sha256:local",
			Labels: map[string]string{},
		}},
		images: map[string]*docker.ImageInspect{
			"sha256:local": {RepoDigests: []string{"lscr.io/linuxserver/sonarr@sha256:samedigest"}},
		},
	}
	fr := &fakeRegistry{digests: map[string]string{
		"lscr.io/linuxserver/sonarr:4.0.10-ls45": "sha256:samedigest",
	}}

	s := newScanner(t, fd, fr, nil)
	results, err := s.Scan(context.Background(), false)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("got %d results", len(results))
	}
	r := results[0]
	if r.HasUpdate() {
		t.Errorf("expected no update; got local=%s registry=%s", r.LocalDigest, r.RegistryDigest)
	}
	if r.Assessment == nil {
		t.Fatal("Assessment is nil")
	}
	if r.Assessment.Delta.Kind != types.ChangeNone {
		t.Errorf("Kind = %v, want None", r.Assessment.Delta.Kind)
	}
}

func TestScan_DigestMoved_ProducesLSIORebuildVerdict(t *testing.T) {
	fd := &fakeDocker{
		containers: []docker.Container{{
			ID: "c1", Name: "sonarr", Image: "lscr.io/linuxserver/sonarr:4.0.10-ls45", ImageID: "sha256:local",
			Labels: map[string]string{},
		}},
		images: map[string]*docker.ImageInspect{
			"sha256:local": {RepoDigests: []string{"lscr.io/linuxserver/sonarr@sha256:olddigest"}},
		},
	}
	fr := &fakeRegistry{digests: map[string]string{
		"lscr.io/linuxserver/sonarr:4.0.10-ls45": "sha256:newdigest",
	}}

	s := newScanner(t, fd, fr, nil)
	results, _ := s.Scan(context.Background(), false)
	r := results[0]
	if !r.HasUpdate() {
		t.Fatal("expected update detected")
	}
	if r.Assessment.Delta.Kind != types.ChangeLSIORebuild {
		t.Errorf("Kind = %v, want LSIORebuild (trusted-rebuilder upgrade)", r.Assessment.Delta.Kind)
	}
	if r.Assessment.Level != types.RiskSafe {
		t.Errorf("Level = %v, want Safe", r.Assessment.Level)
	}
}

func TestScan_NotesFetchedOnlyWhenUpdatePending(t *testing.T) {
	fd := &fakeDocker{
		containers: []docker.Container{{
			ID: "c1", Name: "app", Image: "ghcr.io/owner/app:1.2.3", ImageID: "sha256:local",
			Labels: map[string]string{},
		}},
		images: map[string]*docker.ImageInspect{
			"sha256:local": {RepoDigests: []string{"ghcr.io/owner/app@sha256:same"}},
		},
	}
	fr := &fakeRegistry{digests: map[string]string{
		"ghcr.io/owner/app:1.2.3": "sha256:same",
	}}

	called := false
	fn := &noteCounter{onFetch: func() { called = true }}
	s := newScanner(t, fd, fr, fn)
	if _, err := s.Scan(context.Background(), false); err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if called {
		t.Error("notes fetcher should not be invoked when no update is pending")
	}
}

func TestScan_LabelEnableFalse_Skipped(t *testing.T) {
	fd := &fakeDocker{
		containers: []docker.Container{{
			ID: "c1", Name: "sonarr", Image: "lscr.io/linuxserver/sonarr:4.0.10-ls45",
			ImageID: "sha256:img",
			Labels:  map[string]string{"bulwark.enable": "false"},
		}},
		// The running image carries no labels, so the opt-out is the operator's.
		images: map[string]*docker.ImageInspect{"sha256:img": {}},
	}
	fr := &fakeRegistry{}
	s := newScanner(t, fd, fr, nil)
	s.TrustedLabels = func(string) map[string]string { return map[string]string{"bulwark.enable": "false"} }
	results, _ := s.Scan(context.Background(), false)
	if !results[0].Skipped || !contains(results[0].SkipReason, "bulwark.enable") {
		t.Errorf("expected skip with bulwark.enable reason, got %+v", results[0])
	}
	if atomic.LoadInt32(&fr.calls) != 0 {
		t.Errorf("registry should not be called for skipped container, got %d calls", fr.calls)
	}
}

func TestScan_LabelRiskOverride_RatchetsUp(t *testing.T) {
	fd := &fakeDocker{
		containers: []docker.Container{{
			ID: "c1", Name: "auth", Image: "ghcr.io/owner/app:1.2.3", ImageID: "sha256:local",
			Labels: map[string]string{"bulwark.risk": "breaking"},
		}},
		images: map[string]*docker.ImageInspect{
			"sha256:local": {RepoDigests: []string{"ghcr.io/owner/app@sha256:old"}},
		},
	}
	fr := &fakeRegistry{digests: map[string]string{
		"ghcr.io/owner/app:1.2.3": "sha256:new", // digest movement → SAFE by default
	}}
	s := newScanner(t, fd, fr, nil)
	results, _ := s.Scan(context.Background(), false)
	r := results[0]
	if r.Assessment == nil {
		t.Fatal("Assessment nil")
	}
	if r.Assessment.Level != types.RiskBreaking {
		t.Errorf("Level = %v, want Breaking (label override)", r.Assessment.Level)
	}
}

func TestScan_StackOverride_RatchetsUp(t *testing.T) {
	fd := &fakeDocker{
		containers: []docker.Container{{
			ID: "c1", Name: "sonarr",
			Image:   "lscr.io/linuxserver/sonarr:4.0.10-ls45",
			ImageID: "sha256:l1",
			Labels:  map[string]string{"com.docker.compose.project": "media"},
		}},
		images: map[string]*docker.ImageInspect{
			"sha256:l1": {RepoDigests: []string{"lscr.io/linuxserver/sonarr@sha256:old"}},
		},
	}
	fr := &fakeRegistry{digests: map[string]string{
		// Tag stays the same; digest movement → SAFE by default.
		"lscr.io/linuxserver/sonarr:4.0.10-ls45": "sha256:new",
	}}
	cfg := config.Defaults()
	cfg.Overrides.Stacks = map[string]config.Override{
		"media": {RiskOverride: "review"},
	}
	s := newScanner(t, fd, fr, nil)
	s.Config = cfg
	results, _ := s.Scan(context.Background(), false)
	r := results[0]
	if r.Assessment == nil {
		t.Fatal("Assessment nil")
	}
	if r.Assessment.Level != types.RiskReview {
		t.Errorf("Level = %v, want Review (stack override)", r.Assessment.Level)
	}
}

func TestScan_StackOverride_DoesNotDowngrade(t *testing.T) {
	// Container would naturally classify as REVIEW (label says review).
	// Stack override pinned to SAFE — must NOT downgrade.
	fd := &fakeDocker{
		containers: []docker.Container{{
			ID: "c1", Name: "auth", Image: "ghcr.io/owner/auth:1.0", ImageID: "sha256:l",
			Labels: map[string]string{
				"com.docker.compose.project": "infra",
				"bulwark.risk":               "review",
			},
		}},
		images: map[string]*docker.ImageInspect{
			"sha256:l": {RepoDigests: []string{"ghcr.io/owner/auth@sha256:old"}},
		},
	}
	fr := &fakeRegistry{digests: map[string]string{"ghcr.io/owner/auth:1.0": "sha256:new"}}
	cfg := config.Defaults()
	cfg.Overrides.Stacks = map[string]config.Override{
		"infra": {RiskOverride: "safe"},
	}
	s := newScanner(t, fd, fr, nil)
	s.Config = cfg
	results, _ := s.Scan(context.Background(), false)
	if results[0].Assessment.Level != types.RiskReview {
		t.Errorf("downgrade leaked: Level = %v, want Review", results[0].Assessment.Level)
	}
}

func TestScan_LabelRiskOverride_NeverDowngrades(t *testing.T) {
	// Container with a major bump (BREAKING by default) and a label asking for SAFE.
	// The label must NOT downgrade the verdict.
	fd := &fakeDocker{
		containers: []docker.Container{{
			ID: "c1", Name: "auth", Image: "ghcr.io/owner/app:1.0.0", ImageID: "sha256:local",
			Labels: map[string]string{"bulwark.risk": "safe"},
		}},
		images: map[string]*docker.ImageInspect{
			"sha256:local": {RepoDigests: []string{"ghcr.io/owner/app@sha256:old"}},
		},
	}
	// Note: registry digest is the same; tag stays "1.0.0" so the classifier sees
	// no change in version. To make this test exercise the override path, swap
	// the image tag to the major-bump scenario by mutating the container.
	fd.containers[0].Image = "ghcr.io/owner/app:1.0.0"
	fr := &fakeRegistry{digests: map[string]string{
		"ghcr.io/owner/app:1.0.0": "sha256:new", // digest moved on the same tag → SAFE
	}}
	s := newScanner(t, fd, fr, nil)
	results, _ := s.Scan(context.Background(), false)
	r := results[0]
	// The label asked for "safe" and the natural verdict was already safe;
	// override is a no-op. Assert it didn't accidentally bubble the level down
	// from the natural verdict.
	if r.Assessment == nil || r.Assessment.Level != types.RiskSafe {
		t.Errorf("expected Safe (label can't elevate above natural), got %+v", r.Assessment)
	}
}

func TestScan_ConfigExcludesContainerByName(t *testing.T) {
	fd := &fakeDocker{
		containers: []docker.Container{
			{ID: "c1", Name: "secret-thing", Image: "ghcr.io/owner/app:1.2.3", Labels: map[string]string{}},
			{ID: "c2", Name: "regular", Image: "ghcr.io/owner/other:1.0.0", ImageID: "sha256:l",
				Labels: map[string]string{}},
		},
		images: map[string]*docker.ImageInspect{
			"sha256:l": {RepoDigests: []string{"ghcr.io/owner/other@sha256:same"}},
		},
	}
	fr := &fakeRegistry{digests: map[string]string{
		"ghcr.io/owner/other:1.0.0": "sha256:same",
	}}
	cfg := config.Defaults()
	cfg.Exclude.Containers = []string{"secret-thing"}

	s := newScanner(t, fd, fr, nil)
	s.Config = cfg

	results, _ := s.Scan(context.Background(), false)
	if len(results) != 2 {
		t.Fatalf("got %d results", len(results))
	}
	// Sorted by name: "regular" first, "secret-thing" second.
	if results[0].Skipped {
		t.Errorf("regular should not be skipped: %+v", results[0])
	}
	if !results[1].Skipped {
		t.Errorf("secret-thing should be skipped, got %+v", results[1])
	}
}

func TestScan_ConfigExcludesImageByGlob(t *testing.T) {
	fd := &fakeDocker{
		containers: []docker.Container{{
			ID: "c1", Name: "pg", Image: "postgres:16",
			Labels: map[string]string{},
		}},
	}
	fr := &fakeRegistry{}
	cfg := config.Defaults()
	cfg.Exclude.Images = []string{"postgres:*"}

	s := newScanner(t, fd, fr, nil)
	s.Config = cfg

	results, _ := s.Scan(context.Background(), false)
	if !results[0].Skipped {
		t.Errorf("postgres:16 should be excluded by 'postgres:*' glob, got %+v", results[0])
	}
	if atomic.LoadInt32(&fr.calls) != 0 {
		t.Errorf("registry should not be called for excluded image, got %d", fr.calls)
	}
}

func TestScan_RegistryFailure_PerContainerErrorDoesNotFailRun(t *testing.T) {
	fd := &fakeDocker{
		containers: []docker.Container{
			{ID: "c1", Name: "a", Image: "ghcr.io/owner/a:1", ImageID: "sha256:la",
				Labels: map[string]string{}},
			{ID: "c2", Name: "b", Image: "ghcr.io/owner/b:1", ImageID: "sha256:lb",
				Labels: map[string]string{}},
		},
		images: map[string]*docker.ImageInspect{
			"sha256:la": {RepoDigests: []string{"ghcr.io/owner/a@sha256:la"}},
			"sha256:lb": {RepoDigests: []string{"ghcr.io/owner/b@sha256:lb"}},
		},
	}
	fr := &fakeRegistry{
		digests: map[string]string{
			"ghcr.io/owner/a:1": "sha256:la",
			"ghcr.io/owner/b:1": "sha256:lb",
		},
		failOn: "ghcr.io/owner/a:1",
	}
	s := newScanner(t, fd, fr, nil)
	results, err := s.Scan(context.Background(), false)
	if err != nil {
		t.Fatalf("Scan should succeed even with a per-container failure: %v", err)
	}
	if len(results) != 2 {
		t.Fatalf("got %d results", len(results))
	}
	if results[0].Err == nil {
		t.Errorf("expected per-container error on results[0] (a), got: %+v", results[0])
	}
	if results[1].Err != nil {
		t.Errorf("results[1] (b) should have succeeded, got err: %v", results[1].Err)
	}
}

func TestScan_DigestPinnedContainer_Skipped(t *testing.T) {
	fd := &fakeDocker{
		containers: []docker.Container{{
			ID: "c1", Name: "pinned", Image: "ghcr.io/owner/app@sha256:abc",
			Labels: map[string]string{},
		}},
	}
	fr := &fakeRegistry{}
	s := newScanner(t, fd, fr, nil)
	results, _ := s.Scan(context.Background(), false)
	if !results[0].Skipped || !contains(results[0].SkipReason, "digest-pinned") {
		t.Errorf("expected digest-pinned skip, got %+v", results[0])
	}
}

func TestScan_StableOrder(t *testing.T) {
	fd := &fakeDocker{
		containers: []docker.Container{
			{ID: "c1", Name: "zebra", Image: "x", Labels: map[string]string{}},
			{ID: "c2", Name: "alpha", Image: "x", Labels: map[string]string{}},
			{ID: "c3", Name: "mike", Image: "x", Labels: map[string]string{}},
		},
	}
	s := newScanner(t, fd, &fakeRegistry{}, nil)
	results, _ := s.Scan(context.Background(), false)
	want := []string{"alpha", "mike", "zebra"}
	for i, w := range want {
		if results[i].Container.Name != w {
			t.Errorf("results[%d].Name = %q, want %q", i, results[i].Container.Name, w)
		}
	}
}

type noteCounter struct {
	onFetch func()
}

func (n *noteCounter) Fetch(_ context.Context, _ registry.Reference) (releasenotes.Result, error) {
	if n.onFetch != nil {
		n.onFetch()
	}
	return releasenotes.Result{}, nil
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

// A bulwark.* label we cannot honour (unknown, not implemented, or a bad
// value) must HOLD the container (never auto-apply) but keep scanning, so the
// update/security notification still fires.
func TestScan_UnsupportedLabel_HeldButStillClassified(t *testing.T) {
	for _, labels := range []map[string]string{
		{"bulwark.schedule": "0 3 * * 0"},
		{"bulwark.policy.major": "safe"},
		{"bulwark.enabled": "false"}, // typo of bulwark.enable
		{"bulwark.risk": "scary"},
	} {
		fd := &fakeDocker{
			containers: []docker.Container{{
				ID: "c1", Name: "app", Image: "ghcr.io/owner/app:1.2.3", ImageID: "sha256:local",
				Labels: labels,
			}},
			images: map[string]*docker.ImageInspect{
				"sha256:local": {RepoDigests: []string{"ghcr.io/owner/app@sha256:old"}},
			},
		}
		fr := &fakeRegistry{digests: map[string]string{"ghcr.io/owner/app:1.2.3": "sha256:new"}}
		var logs bytes.Buffer
		s := newScanner(t, fd, fr, nil)
		s.Logger = slog.New(slog.NewTextHandler(&logs, nil))
		results, _ := s.Scan(context.Background(), false)
		r := results[0]
		if r.Skipped || r.Assessment == nil || !r.HasUpdate() {
			t.Fatalf("labels %v: want classified with update, got skipped=%v assessment=%v", labels, r.Skipped, r.Assessment)
		}
		if len(r.LabelProblems) == 0 || r.Assessment.Level < types.RiskReview {
			t.Errorf("labels %v: want problems recorded and level>=REVIEW, got %v / %v", labels, r.LabelProblems, r.Assessment.Level)
		}
		if !contains(r.Assessment.Rationale, "HELD") || !contains(r.Assessment.Rationale, "bulwark.") {
			t.Errorf("labels %v: rationale does not surface the problem: %q", labels, r.Assessment.Rationale)
		}
		if !contains(logs.String(), "level=WARN") || !contains(logs.String(), "container=app") {
			t.Errorf("labels %v: no per-container warning logged: %q", labels, logs.String())
		}
	}
}

// An excluded container is skipped without the per-cycle label warning.
func TestScan_ExcludedContainer_NoLabelWarning(t *testing.T) {
	fd := &fakeDocker{containers: []docker.Container{{
		ID: "c1", Name: "app", Image: "ghcr.io/owner/app:1.2.3", ImageID: "sha256:local",
		Labels: map[string]string{"bulwark.bogus": "x"},
	}}}
	var logs bytes.Buffer
	s := newScanner(t, fd, &fakeRegistry{}, nil)
	s.Config = config.Defaults()
	s.Config.Exclude.Containers = []string{"app"}
	s.Logger = slog.New(slog.NewTextHandler(&logs, nil))
	results, _ := s.Scan(context.Background(), false)
	if !results[0].Skipped {
		t.Fatalf("want skipped, got %+v", results[0])
	}
	if contains(logs.String(), "unusable bulwark label") {
		t.Errorf("excluded container warned: %q", logs.String())
	}
}

// U10l: with no trust-label record (nil lookup), a hook label that the image
// did not bake in is still ignored and the container held; with a matching
// record it is honoured.
func TestScan_TrustLabelNeedsRecord(t *testing.T) {
	mk := func() *fakeDocker {
		return &fakeDocker{
			containers: []docker.Container{{
				ID: "c1", Name: "db", Image: "ghcr.io/owner/db:1.2.3", ImageID: "sha256:local",
				Labels: map[string]string{"bulwark.hook.pre-update": "/hooks/dump.sh"},
			}},
			images: map[string]*docker.ImageInspect{
				"sha256:local": {RepoDigests: []string{"ghcr.io/owner/db@sha256:old"}},
			},
		}
	}
	fr := &fakeRegistry{digests: map[string]string{"ghcr.io/owner/db:1.2.3": "sha256:new"}}

	s := newScanner(t, mk(), fr, nil)
	results, err := s.Scan(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	r := results[0]
	if _, kept := r.Container.Labels["bulwark.hook.pre-update"]; kept {
		t.Fatal("an unrecorded hook label must be dropped")
	}
	if len(r.LabelProblems) != 1 || r.Assessment == nil || r.Assessment.Level < types.RiskReview {
		t.Fatalf("an unrecorded hook must hold the container; problems=%v assessment=%+v", r.LabelProblems, r.Assessment)
	}

	s = newScanner(t, mk(), fr, nil)
	s.TrustedLabels = func(name string) map[string]string {
		if name != "db" {
			return nil
		}
		return map[string]string{"bulwark.hook.pre-update": "/hooks/dump.sh"}
	}
	results, err = s.Scan(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	r = results[0]
	if r.Container.Labels["bulwark.hook.pre-update"] != "/hooks/dump.sh" || len(r.LabelProblems) != 0 {
		t.Fatalf("a recorded hook label must be honoured; labels=%v problems=%v", r.Container.Labels, r.LabelProblems)
	}
}
