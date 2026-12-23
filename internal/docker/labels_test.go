package docker

import (
	"strings"
	"testing"
	"time"

	"github.com/maethrillian-mysterium/bulwark/pkg/types"
)

func TestParseLabels_DefaultsToEnabled(t *testing.T) {
	got := ParseLabels(nil)
	if !got.Enabled {
		t.Error("expected default Enabled=true (opt-out model)")
	}
	if got.RiskOverride != types.RiskUnknown {
		t.Errorf("RiskOverride = %v, want Unknown", got.RiskOverride)
	}
}

func TestParseLabels_OptOut(t *testing.T) {
	got := ParseLabels(map[string]string{"bulwark.enable": "false"})
	if got.Enabled {
		t.Error("bulwark.enable=false should disable")
	}
	got = ParseLabels(map[string]string{"bulwark.enable": "no"})
	if got.Enabled {
		t.Error("bulwark.enable=no should disable")
	}
	got = ParseLabels(map[string]string{"bulwark.enable": "garbage"})
	if len(got.Problems) != 1 {
		t.Errorf("unparseable bulwark.enable must be reported as a problem (fail closed), got %v", got.Problems)
	}
}

func TestParseLabels_AllOverrides(t *testing.T) {
	in := map[string]string{
		"bulwark.enable":           "true",
		"bulwark.risk":             "review",
		"bulwark.hook.pre-update":  "/hooks/pre.sh",
		"bulwark.hook.post-update": "/hooks/post.sh",
		"bulwark.hook.rollback":    "/hooks/rb.sh",
		"bulwark.health.timeout":   "300s",
		"bulwark.snapshot.dataset": "pool/docker/myapp",
		"bulwark.snapshot.auto":    "true",
		"unrelated":                "ignored",
	}
	got := ParseLabels(in)
	if len(got.Problems) != 0 {
		t.Fatalf("valid labels produced problems: %v", got.Problems)
	}
	if got.RiskOverride != types.RiskReview {
		t.Errorf("RiskOverride = %v", got.RiskOverride)
	}
	if got.PreUpdateHook != "/hooks/pre.sh" || got.PostUpdateHook != "/hooks/post.sh" || got.RollbackHook != "/hooks/rb.sh" {
		t.Errorf("hooks = %+v", got)
	}
	if got.HealthTimeout != 300*time.Second {
		t.Errorf("HealthTimeout = %v", got.HealthTimeout)
	}
	if got.SnapshotDataset != "pool/docker/myapp" || !got.SnapshotAuto {
		t.Errorf("snapshot = %q auto=%v", got.SnapshotDataset, got.SnapshotAuto)
	}
}

// Every bulwark.* label with no consumer (or a bad value) is a Problem so the
// scanner can fail closed; non-bulwark labels are never reported.
func TestParseLabels_ProblemsFailClosed(t *testing.T) {
	cases := map[string]string{
		"bulwark.schedule":       "0 3 * * 0", // removed: per-container cron has no consumer
		"bulwark.policy.patch":   "safe",      // removed: per-container policy has no consumer
		"bulwark.policy.major":   "safe",
		"bulwark.unrecognized":   "x",
		"bulwark.enabled":        "false", // typo of bulwark.enable
		"bulwark.risk":           "scary",
		"bulwark.enable":         "flase",
		"bulwark.health.timeout": "soon",
		"bulwark.snapshot.auto":  "maybe",
	}
	for k, v := range cases {
		got := ParseLabels(map[string]string{k: v, "unrelated": "x"})
		if len(got.Problems) != 1 || !strings.Contains(got.Problems[0], k) {
			t.Errorf("%s=%s: Problems = %v, want exactly one naming the label", k, v, got.Problems)
		}
	}
	if got := ParseLabels(map[string]string{"bulwark.health.timeout": "-5s"}); len(got.Problems) != 1 {
		t.Errorf("non-positive health timeout must be a problem: %v", got.Problems)
	}
}
