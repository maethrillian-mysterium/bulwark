package classifier

import (
	"context"
	"strings"
	"testing"

	"github.com/maethrillian-mysterium/bulwark/pkg/types"
)

func classifyFloating(t *testing.T, c *Classifier, repo, tag string, ev *VersionEvidence, notes *ReleaseNotes) *types.RiskAssessment {
	t.Helper()
	got, err := c.ClassifyWithEvidence(context.Background(),
		types.ImageInfo{Repository: repo, Tag: tag, Digest: "sha256:old"},
		types.ImageInfo{Repository: repo, Tag: tag, Digest: "sha256:new"},
		notes, ev)
	if err != nil {
		t.Fatalf("ClassifyWithEvidence: %v", err)
	}
	return got
}

// Acceptance tests from the v1 plan, unit U10g.
func TestClassifyFloating_Acceptance(t *testing.T) {
	c := New(DefaultConfig())

	t.Run("postgres:16 moving 16.3 to 16.4 is SAFE", func(t *testing.T) {
		got := classifyFloating(t, c, "docker.io/library/postgres", "16",
			&VersionEvidence{Current: "16.3", Available: "16.4"}, nil)
		if got.Level != types.RiskSafe {
			t.Fatalf("Level = %v, want SAFE (%s)", got.Level, got.Rationale)
		}
		if got.Delta.Kind != types.ChangePatch {
			t.Errorf("Kind = %v, want patch", got.Delta.Kind)
		}
	})
	t.Run("nextcloud:stable moving 29 to 30 is REVIEW", func(t *testing.T) {
		got := classifyFloating(t, c, "docker.io/library/nextcloud", "stable",
			&VersionEvidence{Current: "29.0.9", Available: "30.0.2"}, nil)
		if got.Level != types.RiskReview {
			t.Fatalf("Level = %v, want REVIEW (%s)", got.Level, got.Rationale)
		}
	})
	t.Run("floating tag with no version label is REVIEW", func(t *testing.T) {
		for _, ev := range []*VersionEvidence{nil, {}, {Current: "16.3"}, {Available: "16.4"}} {
			got := classifyFloating(t, c, "docker.io/library/postgres", "16", ev, nil)
			if got.Level != types.RiskReview {
				t.Errorf("ev=%+v: Level = %v, want REVIEW", ev, got.Level)
			}
			if got.Confidence != types.ConfidenceLow {
				t.Errorf("ev=%+v: Confidence = %v, want low", ev, got.Confidence)
			}
			if !strings.Contains(got.Rationale, OCIVersionLabel) {
				t.Errorf("ev=%+v: rationale should name the label: %q", ev, got.Rationale)
			}
		}
	})
}

// Classify (no evidence) is the path DIUN and the CLI use: a floating digest
// change must not be SAFE there either.
func TestClassifyFloating_PlainClassifyIsReview(t *testing.T) {
	c := New(DefaultConfig())
	got, err := c.Classify(context.Background(),
		types.ImageInfo{Repository: "docker.io/library/postgres", Tag: "16", Digest: "sha256:old"},
		types.ImageInfo{Repository: "docker.io/library/postgres", Tag: "16", Digest: "sha256:new"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got.Level != types.RiskReview {
		t.Fatalf("Level = %v, want REVIEW", got.Level)
	}
}

func TestClassifyFloating_Table(t *testing.T) {
	c := New(DefaultConfig())
	cases := []struct {
		name      string
		tag       string
		cur, avl  string
		wantLevel types.RiskLevel
		wantKind  types.ChangeKind
	}{
		{"same version rebuild", "16", "16.4.1", "16.4.1", types.RiskSafe, types.ChangeDigest},
		{"three-part patch under major tag", "20", "20.11.0", "20.11.1", types.RiskSafe, types.ChangePatch},
		{"named tag never proven", "lts", "20.11.0", "20.11.1", types.RiskReview, types.ChangeDigest},
		{"inherited base label under stable", "stable", "24.04", "24.04", types.RiskReview, types.ChangeDigest},
		{"two-part bump under stable", "stable", "29.0", "29.1", types.RiskReview, types.ChangeDigest},
		{"two-part bump under two-part tag", "16.3", "16.3", "16.4", types.RiskReview, types.ChangeDigest},
		{"two-part rebuild under two-part tag is not proven", "16.3", "16.3", "16.3", types.RiskReview, types.ChangeDigest},
		{"vague equal labels under major tag", "2", "2", "2", types.RiskReview, types.ChangeDigest},
		{"vague equal labels under variant tag", "3-alpine", "3", "3", types.RiskReview, types.ChangeDigest},
		{"two-part equal labels under major tag", "16", "16.4", "16.4", types.RiskReview, types.ChangeDigest},
		{"vague lsio labels differing in text", "2", "2-ls5", "2-ls6", types.RiskReview, types.ChangeDigest},
		{"vague labels differing by v prefix", "2", "v2", "2", types.RiskReview, types.ChangeDigest},
		{"two-part labels differing by v prefix", "16", "16.4", "v16.4", types.RiskReview, types.ChangeDigest},
		{"two-part lsio labels under major tag", "16", "16.4-ls1", "16.4-ls2", types.RiskReview, types.ChangeDigest},
		{"precise lsio rebuild stays safe", "4", "4.0.10-ls45", "4.0.10-ls46", types.RiskSafe, types.ChangeDigest},
		{"precise v-prefix rebuild stays safe", "16", "v16.4.1", "16.4.1", types.RiskSafe, types.ChangeDigest},
		{"three-part patch under two-part tag", "3.19", "3.19.1", "3.19.2", types.RiskSafe, types.ChangePatch},
		{"named-suffix tag rebuild", "1.2.3-stable", "1.2.3", "1.2.3", types.RiskSafe, types.ChangeDigest},
		{"named-suffix tag moved", "1.2.3-stable", "1.2.3", "1.2.4", types.RiskReview, types.ChangeDigest},
		{"unknown suffix rebuild proven", "1.2.3-foo", "1.2.3", "1.2.3", types.RiskSafe, types.ChangeDigest},
		{"unknown suffix moved", "1.2.3-foo", "1.2.3", "1.2.4", types.RiskReview, types.ChangeDigest},
		{"three-part minor under major tag", "20", "20.11.1", "20.12.0", types.RiskReview, types.ChangeDigest},
		{"major jump under stable", "stable", "29.0.9", "30.0.0", types.RiskReview, types.ChangeDigest},
		{"single component bump", "latest-major", "30", "31", types.RiskReview, types.ChangeDigest},
		{"downgrade", "16", "16.4", "16.3", types.RiskReview, types.ChangeDigest},
		{"component count change", "16", "16.4", "16.4.1", types.RiskReview, types.ChangeDigest},
		{"prerelease suffix", "16", "16.4", "16.5-rc1", types.RiskReview, types.ChangeDigest},
		{"same prerelease rebuild", "17", "17.0.0-beta1", "17.0.0-beta1", types.RiskSafe, types.ChangeDigest},
		{"variant suffix differs", "stable", "1.2.3-alpine", "1.2.4-debian", types.RiskReview, types.ChangeDigest},
		{"non-numeric label", "stable", "stable", "stable", types.RiskReview, types.ChangeDigest},
		{"tag prefix mismatch", "16", "15.3", "15.4", types.RiskReview, types.ChangeDigest},
		{"tag prefix two parts", "3.19-alpine", "3.19.1", "3.19.2", types.RiskSafe, types.ChangePatch},
		{"tag prefix two parts mismatch", "3.19-alpine", "3.20.0", "3.20.1", types.RiskReview, types.ChangeDigest},
		{"v prefix", "v2", "v2.4.1", "v2.4.2", types.RiskSafe, types.ChangePatch},
		{"lsio marker patch", "4.0", "4.0.10-ls45", "4.0.11-ls46", types.RiskSafe, types.ChangePatch},
		{"lsio marker under develop", "develop", "4.0.10-ls45", "4.0.11-ls46", types.RiskReview, types.ChangeDigest},
		{"date-like version", "stable", "2024.10.1", "2024.11.0", types.RiskReview, types.ChangeDigest},
		{"absurd component", "stable", "1.2.3", "1.2.12345678901", types.RiskReview, types.ChangeDigest},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := classifyFloating(t, c, "registry.example.com/app", tc.tag,
				&VersionEvidence{Current: tc.cur, Available: tc.avl}, nil)
			if got.Level != tc.wantLevel {
				t.Errorf("Level = %v, want %v (%s)", got.Level, tc.wantLevel, got.Rationale)
			}
			if got.Delta.Kind != tc.wantKind {
				t.Errorf("Kind = %v, want %v", got.Delta.Kind, tc.wantKind)
			}
		})
	}
}

// A precise tag ignores version evidence entirely: "1.2.3" with a new digest
// is still the existing digest (rebuild) path.
func TestClassifyFloating_PreciseTagUnaffected(t *testing.T) {
	c := New(DefaultConfig())
	got := classifyFloating(t, c, "registry.example.com/app", "1.2.3",
		&VersionEvidence{Current: "1.2.3", Available: "9.0.0"}, nil)
	if got.Level != types.RiskSafe || got.Delta.Kind != types.ChangeDigest {
		t.Fatalf("got %v/%v, want SAFE digest", got.Level, got.Delta.Kind)
	}
}

func TestClassifyFloating_TrustedRebuilderWithoutEvidence(t *testing.T) {
	c := New(DefaultConfig())
	got := classifyFloating(t, c, "lscr.io/linuxserver/sonarr", "develop", nil, nil)
	if got.Level != types.RiskReview || got.Delta.Kind != types.ChangeDigest {
		t.Fatalf("got %v/%v, want REVIEW digest", got.Level, got.Delta.Kind)
	}
	// With a proven upstream bump (not a rebuild) the LSIO promotion must not
	// hide it.
	got = classifyFloating(t, c, "lscr.io/linuxserver/sonarr", "develop",
		&VersionEvidence{Current: "4.0.10-ls45", Available: "4.1.0-ls46"}, nil)
	if got.Level != types.RiskReview {
		t.Fatalf("Level = %v, want REVIEW for an upstream minor bump", got.Level)
	}
}

// Policy rows never get lowered: a stricter Digest row wins over Patch, and
// an unproven change takes the stricter of Digest and REVIEW.
func TestClassifyFloating_NeverLowersPolicy(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Policy.Digest = types.RiskBreaking
	c := New(cfg)
	for _, ev := range []*VersionEvidence{nil, {Current: "16.3", Available: "16.4"}, {Current: "16.4", Available: "16.4"}} {
		got := classifyFloating(t, c, "docker.io/library/postgres", "16", ev, nil)
		if got.Level != types.RiskBreaking {
			t.Errorf("ev=%+v: Level = %v, want BREAKING from the Digest row", ev, got.Level)
		}
	}
	cfg = DefaultConfig()
	cfg.Policy.Patch = types.RiskReview
	c = New(cfg)
	got := classifyFloating(t, c, "docker.io/library/postgres", "16",
		&VersionEvidence{Current: "16.3", Available: "16.4"}, nil)
	if got.Level != types.RiskReview {
		t.Errorf("Level = %v, want REVIEW from the Patch row", got.Level)
	}
}

// Release-note keywords still ratchet a proven patch bump upward.
func TestClassifyFloating_KeywordsStillRatchet(t *testing.T) {
	c := New(DefaultConfig())
	got := classifyFloating(t, c, "docker.io/library/postgres", "16",
		&VersionEvidence{Current: "16.3", Available: "16.4"},
		&ReleaseNotes{Body: "BREAKING CHANGE: config format", Resolved: true})
	if got.Level != types.RiskBreaking {
		t.Fatalf("Level = %v, want BREAKING", got.Level)
	}
}

func TestIsFloatingTag(t *testing.T) {
	for tag, want := range map[string]bool{
		"":               false,
		"1.2.3":          false,
		"v1.2.3":         false,
		"1.2.3-ls45":     false,
		"1.2.3-alpine":   true,
		"1.2.3-foo":      true,
		"1.2.3-rc1":      false,
		"1.2.3-rc":       true,
		"1.2.3-beta":     true,
		"1.2.3-beta.x":   true,
		"1.2.3-":         true,
		"1.2.3-_-.":      true,
		"1.2.3--ls45":    true,
		"1.2.3+-ls45":    true,
		"1.2.3-rc+2":     true,
		"1.2.3-rc..1":    true,
		"V1.2.3-RC1":     false,
		"version-1.2.3":  false,
		"1.2.3-1-ls45":   false,
		"1.2.3-beta.2":   false,
		"1.2.3+20240101": false,
		"1.2.3-stable":   true,
		"8.0.0-edge":     true,
		"2.0.0+nightly":  true,
		"1.2.3-rc.1":     false,
		"1.2.3-SNAPSHOT": true,
		"1.2.3-stable1":  true,
		"1.2.3-unstable": true,
		"1.2.3-canary":   true,
		"16":             true,
		"16.3":           true,
		"stable":         true,
		"lts":            true,
		"latest":         true,
		"3.19-alpine":    true,
		"sha-abcdef012":  true,
	} {
		if got := IsFloatingTag(tag); got != want {
			t.Errorf("IsFloatingTag(%q) = %v, want %v", tag, got, want)
		}
	}
}

func TestParseLabelVersion(t *testing.T) {
	for _, s := range []string{"", "stable", "v", ".1", "1234567890.1"} {
		if _, ok := parseLabelVersion(s); ok {
			t.Errorf("parseLabelVersion(%q) ok, want not ok", s)
		}
	}
	lv, ok := parseLabelVersion(" version-1.2.3-ls9 ")
	if !ok || len(lv.parts) != 3 || !lv.lsio {
		t.Errorf("parseLabelVersion lsio: %+v ok=%v", lv, ok)
	}
	lv, ok = parseLabelVersion("1.2.")
	if !ok || len(lv.parts) != 2 || lv.suffix != "." || lv.lsio {
		t.Errorf("parseLabelVersion trailing dot: %+v ok=%v", lv, ok)
	}
}

// An unrecognised tag suffix is not proof of a fixed version: without
// evidence a digest change on "1.2.3-foo" is REVIEW.
func TestClassifyFloating_UnknownSuffixWithoutEvidenceIsReview(t *testing.T) {
	c := New(DefaultConfig())
	for _, tag := range []string{"1.2.3-foo", "1.2.3-alpine", "1.2.3-SNAPSHOT"} {
		got := classifyFloating(t, c, "registry.example.com/app", tag, nil, nil)
		if got.Level != types.RiskReview {
			t.Errorf("%s: Level = %v, want REVIEW", tag, got.Level)
		}
	}
	got := classifyFloating(t, c, "registry.example.com/app", "1.2.3-rc1", nil, nil)
	if got.Level != types.RiskSafe {
		t.Errorf("1.2.3-rc1: Level = %v, want SAFE (precise pre-release rebuild)", got.Level)
	}
}

// A candidate may be left unread only where no candidate could prove the
// change.
func TestEvidenceCanMatter_NeverHidesAProof(t *testing.T) {
	labels := []string{"", "stable", "4", "4.0", "4.1", "4.0.10", "4.0.11", "v4.0.10", "version-4.0.10", "4.0.10-ls45", "4.0.10-ls46", "4.0.11-ls1", "4.0.10-rc1", "16.3", "16.4", "5.0.0"}
	proofs := 0
	for _, tag := range []string{"stable", "4", "4.0", "4.0.10-alpine", "16", "16-alpine", "v4"} {
		for _, cur := range labels {
			for _, avl := range labels {
				outcome, _ := judgeFloating(tag, &VersionEvidence{Current: cur, Available: avl})
				if outcome == floatingUnproven {
					continue
				}
				proofs++
				if !EvidenceCanMatter(tag, cur) {
					t.Errorf("tag %q %q -> %q is provable but would not be read", tag, cur, avl)
				}
			}
		}
	}
	if proofs == 0 {
		t.Fatal("no provable case tried")
	}
	if !EvidenceCanMatter("4", "4.0.10-ls45") || EvidenceCanMatter("stable", "4.0.10") || EvidenceCanMatter("4", "5.0.0") {
		t.Error("wrong answer for a LinuxServer, named or mismatching tag")
	}
}
