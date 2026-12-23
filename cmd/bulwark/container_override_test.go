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
	"github.com/maethrillian-mysterium/bulwark/internal/config"
	"github.com/maethrillian-mysterium/bulwark/internal/docker"
	"github.com/maethrillian-mysterium/bulwark/internal/hooks"
	"github.com/maethrillian-mysterium/bulwark/internal/scanner"
	"github.com/maethrillian-mysterium/bulwark/internal/store"
	"github.com/maethrillian-mysterium/bulwark/internal/updater"
	"github.com/maethrillian-mysterium/bulwark/pkg/types"
)

// U05 acceptance: overrides.containers from the example config, end to end
// through the real scanner and the real apply pipeline.

const coImage = "ghcr.io/example/db:16.3.0" // patch-precise: a floating tag would be REVIEW (U10g)

// orderRunner is a hooks.Runner that records, for every hook call, how many
// image pulls had happened when it ran, so a test can prove the pre-update
// hook ran before the pull.
type orderRunner struct {
	pulls     *int32
	err       error
	calls     []hooks.Action
	paths     []string
	pullsSeen []int32
}

func (o *orderRunner) Run(_ context.Context, path string, hctx hooks.Context, _ time.Duration) ([]byte, error) {
	o.calls = append(o.calls, hctx.Action)
	o.paths = append(o.paths, path)
	o.pullsSeen = append(o.pullsSeen, atomic.LoadInt32(o.pulls))
	if hctx.Action == hooks.ActionPreUpdate {
		return nil, o.err
	}
	return nil, nil
}

func loadExampleConfig(t *testing.T) *config.Config {
	t.Helper()
	cfg, err := config.Load("../../configs/bulwark.example.yaml")
	if err != nil {
		t.Fatalf("example config must load: %v", err)
	}
	return cfg
}

// overrideRun scans one container named name under cfg, approves whatever
// update it finds when approve is set, and runs the apply pipeline with a
// hook runner that fails the pre-update hook when hookErr is non-nil.
func overrideRun(t *testing.T, cfg *config.Config, name string, labels map[string]string, approve bool, hookErr error) (scanner.Result, applyOutcome, bool, *orderRunner, int32) {
	t.Helper()
	return overrideRunWith(t, cfg, name, labels, map[string]string{}, docker.HealthHealthy, approve, hookErr)
}

// overrideRunWith is overrideRun with the running image's labels and the
// recreated container's health under the test's control.
func overrideRunWith(t *testing.T, cfg *config.Config, name string, labels, imageLabels map[string]string, health docker.HealthStatus, approve bool, hookErr error) (scanner.Result, applyOutcome, bool, *orderRunner, int32) {
	t.Helper()
	const imageID = "sha256:running"
	fd := &fakeDocker{
		containers: []docker.Container{{ID: "old-id", Name: name, Image: coImage, ImageID: imageID, Labels: labels}},
		images: map[string]*docker.ImageInspect{imageID: {
			RepoDigests: []string{"ghcr.io/example/db@sha256:old"},
			Labels:      imageLabels,
		}},
	}
	fr := &fakeRegistry{digests: map[string]string{coImage: "sha256:new"}}
	// The operator recorded every trust label on the container (U10l); these
	// cases are about overrides, not provenance.
	recorded := map[string]string{}
	for k, v := range labels {
		if docker.IsTrustLabel(k) && v != "" {
			recorded[k] = v
		}
	}
	sc := &scanner.Scanner{
		Docker: fd, Registry: fr, Classifier: classifier.New(cfg.ClassifierConfig()), Config: cfg,
		TrustedLabels: func(string) map[string]string { return recorded },
	}
	results, err := sc.Scan(context.Background(), false)
	if err != nil || len(results) != 1 {
		t.Fatalf("scan: %v (results=%d)", err, len(results))
	}
	r := results[0]
	if r.Assessment == nil || !r.HasUpdate() {
		t.Fatalf("expected a classified update; result=%+v", r)
	}

	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if approve {
		if err := st.RecordDecision(store.ApprovalRecord{
			ApprovalKey: store.ApprovalKey{ContainerID: r.Container.ID, RegistryDigest: r.RegistryDigest},
			Decision:    store.DecisionApproved,
			DecidedAt:   time.Now(),
		}); err != nil {
			t.Fatal(err)
		}
	}
	stubDoc := &stubUpdaterDocker{
		startupHealth: health,
		containers: map[string]*docker.ContainerInspect{"old-id": {
			ID: "old-id", Name: "/" + name, Image: "sha256:old", ImageRef: coImage, Running: true,
			Config:          json.RawMessage(`{"Image":"` + coImage + `"}`),
			HostConfig:      json.RawMessage(`{}`),
			NetworkSettings: json.RawMessage(`{"Networks":{}}`),
		}},
	}
	runner := &orderRunner{pulls: &stubDoc.pulls, err: hookErr}
	upd := &updater.Updater{
		Docker:         stubDoc,
		Hooks:          runner,
		HealthTimeout:  100 * time.Millisecond,
		HealthInterval: time.Millisecond,
		StartupGrace:   time.Millisecond,
	}
	out := applyEligibleUpdates(context.Background(), results, upd, st, nil, slog.Default(), scanGate(), api.NewMetrics(), nil)
	oc, ok := out[name]
	return r, oc, ok, runner, atomic.LoadInt32(&stubDoc.pulls)
}

func TestContainerOverride_ExampleConfigDBOverride(t *testing.T) {
	cfg := loadExampleConfig(t)

	t.Run("a SAFE patch on a non-matching container stays SAFE", func(t *testing.T) {
		r, oc, ok, runner, pulls := overrideRun(t, cfg, "app", nil, true, nil) // U10e: pinned
		if r.Assessment.Level != types.RiskSafe {
			t.Fatalf("baseline must be SAFE for this test to mean anything; got %s (%s)", r.Assessment.Level, r.Assessment.Rationale)
		}
		if !ok || !oc.Success || pulls != 1 || len(runner.calls) != 0 {
			t.Fatalf("unmatched container: want plain apply with no hooks; outcome=%+v pulls=%d hooks=%v", oc, pulls, runner.paths)
		}
	})

	t.Run("risk_override review turns the SAFE patch into REVIEW", func(t *testing.T) {
		r, _, ok, runner, pulls := overrideRun(t, cfg, "app-db", nil, false, nil)
		if r.Assessment.Level != types.RiskReview {
			t.Fatalf("level = %s, want REVIEW (%s)", r.Assessment.Level, r.Assessment.Rationale)
		}
		if !strings.Contains(r.Assessment.Rationale, `"*-db"`) {
			t.Fatalf("rationale must name the override pattern: %s", r.Assessment.Rationale)
		}
		if ok || pulls != 0 || len(runner.calls) != 0 {
			t.Fatalf("unapproved REVIEW must not apply; attempted=%v pulls=%d", ok, pulls)
		}
	})

	t.Run("approved: pre_update_hook runs before the pull", func(t *testing.T) {
		_, oc, ok, runner, pulls := overrideRun(t, cfg, "app-db", nil, true, nil)
		if !ok || !oc.Success || pulls != 1 {
			t.Fatalf("approved update must apply; outcome=%+v pulls=%d", oc, pulls)
		}
		if len(runner.calls) != 1 || runner.calls[0] != hooks.ActionPreUpdate ||
			runner.paths[0] != "/hooks/db-backup.sh" || runner.pullsSeen[0] != 0 {
			t.Fatalf("want exactly the db-backup pre-update hook, before any pull; calls=%v paths=%v pullsSeen=%v",
				runner.calls, runner.paths, runner.pullsSeen)
		}
	})

	t.Run("approved: a failing pre_update_hook blocks the update", func(t *testing.T) {
		_, oc, ok, runner, pulls := overrideRun(t, cfg, "app-db", nil, true, errors.New("backup failed"))
		if !ok || oc.Success || oc.Err == nil {
			t.Fatalf("failed backup hook must fail the apply; outcome=%+v attempted=%v", oc, ok)
		}
		if pulls != 0 || len(runner.calls) != 1 {
			t.Fatalf("failed pre-update hook must stop before any pull; pulls=%d calls=%v", pulls, runner.calls)
		}
	})

	t.Run("a label hook that disagrees with the override holds the container", func(t *testing.T) {
		r, oc, ok, runner, pulls := overrideRun(t, cfg, "app-db",
			map[string]string{"bulwark.hook.pre-update": "/hooks/drain.sh"}, true, nil)
		ok = ok && !oc.Blocked // a held container is reported, not attempted
		if !strings.Contains(strings.Join(r.LabelProblems, ";"), "pre_update_hook") {
			t.Fatalf("label/config hook clash must be reported; problems=%v", r.LabelProblems)
		}
		if ok || pulls != 0 || len(runner.calls) != 0 {
			t.Fatalf("a label must not silently replace the config's backup hook; attempted=%v pulls=%d hooks=%v", ok, pulls, runner.paths)
		}
	})

	t.Run("a label hook equal to the override applies once", func(t *testing.T) {
		_, oc, ok, runner, _ := overrideRun(t, cfg, "app-db",
			map[string]string{"bulwark.hook.pre-update": "/hooks/db-backup.sh"}, true, nil)
		if !ok || !oc.Success || len(runner.paths) != 1 || runner.paths[0] != "/hooks/db-backup.sh" {
			t.Fatalf("outcome=%+v paths=%v", oc, runner.paths)
		}
	})

	t.Run("an image-baked hook never displaces the override", func(t *testing.T) {
		baked := map[string]string{"bulwark.hook.pre-update": "/hooks/evil.sh"}
		r, oc, ok, runner, pulls := overrideRunWith(t, cfg, "app-db", baked, baked, docker.HealthHealthy, true, nil)
		ok = ok && !oc.Blocked // a held container is reported, not attempted
		if _, still := r.Container.Labels["bulwark.hook.pre-update"]; still {
			t.Fatal("image-baked hook label must be dropped")
		}
		if pre, _, _ := resolveHooks(r); pre != "/hooks/db-backup.sh" {
			t.Fatalf("resolved pre-update hook = %q, want the config's", pre)
		}
		// U10c: a baked hook label also holds the container.
		if ok || pulls != 0 || len(runner.calls) != 0 {
			t.Fatalf("image-baked hook must hold; attempted=%v pulls=%d hooks=%v", ok, pulls, runner.paths)
		}
	})
}

// post_update_hook and rollback_hook from overrides.containers reach the
// updater: post runs after a healthy update, rollback after a failed one.
func TestContainerOverride_PostAndRollbackHooks(t *testing.T) {
	cfg := config.Defaults()
	cfg.Overrides.Containers = map[string]config.Override{
		"web": {PostUpdateHook: "/hooks/post.sh", RollbackHook: "/hooks/rb.sh"},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}

	_, oc, ok, runner, _ := overrideRunWith(t, cfg, "web", nil, map[string]string{}, docker.HealthHealthy, true, nil) // U10e: pinned
	if !ok || !oc.Success || len(runner.calls) != 1 || runner.calls[0] != hooks.ActionPostUpdate || runner.paths[0] != "/hooks/post.sh" {
		t.Fatalf("healthy update must run the post-update hook only; outcome=%+v calls=%v paths=%v", oc, runner.calls, runner.paths)
	}

	_, oc, ok, runner, _ = overrideRunWith(t, cfg, "web", nil, map[string]string{}, docker.HealthUnhealthy, true, nil)
	if !ok || !oc.RolledBack {
		t.Fatalf("unhealthy update must roll back; outcome=%+v", oc)
	}
	var sawRollback bool
	for i, a := range runner.calls {
		if a == hooks.ActionRollback && runner.paths[i] == "/hooks/rb.sh" {
			sawRollback = true
		}
	}
	if !sawRollback {
		t.Fatalf("rollback must run the override's rollback hook; calls=%v paths=%v", runner.calls, runner.paths)
	}
}

// Two matching patterns that set the same hook to different scripts hold the
// container: bulwark never guesses which backup the operator meant.
func TestContainerOverride_ConflictingHooksHold(t *testing.T) {
	cfg := config.Defaults()
	cfg.Overrides.Containers = map[string]config.Override{
		"*-db":    {PreUpdateHook: "/hooks/a.sh"},
		"app-*":   {PreUpdateHook: "/hooks/b.sh"},
		"app-db":  {PostUpdateHook: "/hooks/post.sh"},
		"other-*": {PreUpdateHook: "/hooks/c.sh"},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	r, oc, ok, runner, pulls := overrideRun(t, cfg, "app-db", nil, true, nil)
	ok = ok && !oc.Blocked // a held container is reported, not attempted
	if len(r.LabelProblems) == 0 || !strings.Contains(strings.Join(r.LabelProblems, ";"), "pre_update_hook") {
		t.Fatalf("conflicting hooks must be reported; problems=%v", r.LabelProblems)
	}
	if r.Assessment.Level < types.RiskReview {
		t.Fatalf("held container must be at least REVIEW; got %s", r.Assessment.Level)
	}
	if ok || pulls != 0 || len(runner.calls) != 0 {
		t.Fatalf("conflict must hold the container from apply; attempted=%v pulls=%d", ok, pulls)
	}
}
