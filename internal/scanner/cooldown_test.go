package scanner

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/config"
	"github.com/maethrillian-mysterium/bulwark/internal/docker"
	"github.com/maethrillian-mysterium/bulwark/pkg/types"
)

var cdNow = time.Date(2026, 6, 10, 12, 0, 0, 0, time.UTC)

func cdFixture(t *testing.T, cfg *config.Config, withUpdate bool) (*Scanner, *int) {
	t.Helper()
	newDigest := "sha256:new"
	if !withUpdate {
		newDigest = "sha256:old"
	}
	fd := &fakeDocker{
		containers: []docker.Container{{
			ID: "c1", Name: "web", Image: "example.com/org/app:1.2.3", ImageID: "sha256:local",
			Labels: map[string]string{},
		}},
		images: map[string]*docker.ImageInspect{
			"sha256:local": {RepoDigests: []string{"example.com/org/app@sha256:old"}},
		},
	}
	fr := &fakeRegistry{digests: map[string]string{"example.com/org/app:1.2.3": newDigest}}
	s := newScanner(t, fd, fr, nil)
	s.Config = cfg
	s.Now = func() time.Time { return cdNow }
	calls := new(int)
	return s, calls
}

func cdCfg(minAge string) *config.Config {
	c := config.Defaults()
	c.Cooldown.MinAge = minAge
	return c
}

func scanOneResult(t *testing.T, s *Scanner) Result {
	t.Helper()
	res, err := s.Scan(context.Background(), false)
	if err != nil || len(res) != 1 {
		t.Fatalf("scan: %v %v", res, err)
	}
	return res[0]
}

// lastNow records the now argument of the most recent fake FirstSeen call.
var lastNow time.Time

func firstSeenAt(calls *int, at time.Time) func(string, string, time.Time) (time.Time, error) {
	return func(repo, digest string, now time.Time) (time.Time, error) {
		*calls++
		lastNow = now
		if repo != "example.com/org/app" || digest != "sha256:new" {
			return time.Time{}, errors.New("unexpected key " + repo + " " + digest)
		}
		return at, nil
	}
}

func TestCooldown_YoungerIsDeferredWithReason(t *testing.T) {
	s, calls := cdFixture(t, cdCfg("72h"), true)
	first := cdNow.Add(-24 * time.Hour)
	s.FirstSeen = firstSeenAt(calls, first)
	base := scanOneResult(t, func() *Scanner { s2, _ := cdFixture(t, nil, true); return s2 }())
	r := scanOneResult(t, s)
	if !r.Deferred() {
		t.Fatal("expected deferred")
	}
	if !lastNow.Equal(cdNow) {
		t.Fatalf("FirstSeen got now=%v, want the scanner clock %v", lastNow, cdNow)
	}
	until := first.Add(72 * time.Hour)
	if !r.CooldownUntil.Equal(until) {
		t.Fatalf("until = %v, want %v", r.CooldownUntil, until)
	}
	if !strings.Contains(r.CooldownReason, until.Format(time.RFC3339)) || !strings.Contains(r.CooldownReason, first.Format(time.RFC3339)) {
		t.Fatalf("reason = %q", r.CooldownReason)
	}
	if !strings.HasPrefix(r.Assessment.Rationale, "DEFERRED by cooldown: ") {
		t.Fatalf("rationale = %q", r.Assessment.Rationale)
	}
	if r.Assessment.Level != base.Assessment.Level {
		t.Fatalf("level changed: %v vs %v", r.Assessment.Level, base.Assessment.Level)
	}
	if r.Assessment.Level != types.RiskSafe {
		t.Fatalf("level = %v", r.Assessment.Level)
	}
}

func TestCooldown_EligibleWhenOldEnoughAndAtBoundary(t *testing.T) {
	for name, first := range map[string]time.Time{
		"older":    cdNow.Add(-73 * time.Hour),
		"boundary": cdNow.Add(-72 * time.Hour),
	} {
		s, calls := cdFixture(t, cdCfg("72h"), true)
		s.FirstSeen = firstSeenAt(calls, first)
		r := scanOneResult(t, s)
		if r.Deferred() || r.CooldownReason != "" || strings.Contains(r.Assessment.Rationale, "DEFERRED") {
			t.Errorf("%s: must be eligible, got %q", name, r.CooldownReason)
		}
	}
}

func TestCooldown_FailsClosed(t *testing.T) {
	t.Run("nil FirstSeen", func(t *testing.T) {
		s, _ := cdFixture(t, cdCfg("1h"), true)
		r := scanOneResult(t, s)
		if !r.Deferred() || !strings.Contains(r.CooldownReason, "cannot be measured") || !r.CooldownUntil.IsZero() {
			t.Fatalf("got %+v", r)
		}
	})
	t.Run("FirstSeen error", func(t *testing.T) {
		s, _ := cdFixture(t, cdCfg("1h"), true)
		s.FirstSeen = func(string, string, time.Time) (time.Time, error) { return time.Time{}, errors.New("disk on fire") }
		r := scanOneResult(t, s)
		if !r.Deferred() || !strings.Contains(r.CooldownReason, "first-seen memory unreadable or unwritable: disk on fire") {
			t.Fatalf("got %q", r.CooldownReason)
		}
	})
	t.Run("future first-seen counts as age zero", func(t *testing.T) {
		s, calls := cdFixture(t, cdCfg("1h"), true)
		s.FirstSeen = firstSeenAt(calls, cdNow.Add(500*time.Hour))
		r := scanOneResult(t, s)
		if !r.Deferred() || !r.CooldownUntil.Equal(cdNow.Add(time.Hour)) {
			t.Fatalf("got %+v", r)
		}
		if !strings.Contains(r.CooldownReason, "clock moved back") {
			t.Fatalf("reason = %q", r.CooldownReason)
		}
	})
	t.Run("unparseable setting defers", func(t *testing.T) {
		s, calls := cdFixture(t, cdCfg("bogus"), true)
		s.FirstSeen = firstSeenAt(calls, cdNow.Add(-1000*time.Hour))
		if r := scanOneResult(t, s); !r.Deferred() {
			t.Fatal("must defer on a setting that does not parse")
		}
	})
}

func TestCooldown_NotConsultedWithoutUpdateOrCooldown(t *testing.T) {
	s, calls := cdFixture(t, cdCfg("72h"), false)
	s.FirstSeen = firstSeenAt(calls, cdNow)
	if r := scanOneResult(t, s); r.Deferred() || *calls != 0 {
		t.Fatalf("no update: deferred=%v calls=%d", r.Deferred(), *calls)
	}
	for _, cfg := range []*config.Config{cdCfg(""), cdCfg("0"), nil} {
		s, calls := cdFixture(t, cfg, true)
		s.FirstSeen = firstSeenAt(calls, cdNow)
		if r := scanOneResult(t, s); r.Deferred() || *calls != 0 {
			t.Fatalf("cooldown off: deferred=%v calls=%d", r.Deferred(), *calls)
		}
	}
}

func TestCooldown_PerContainerOverride(t *testing.T) {
	young := cdNow.Add(-48 * time.Hour)
	cases := []struct {
		name     string
		global   string
		override string
		deferred bool
	}{
		{"shorter than global", "72h", "24h", false},
		{"zero disables", "72h", "0", false},
		{"longer than global", "24h", "7d", true},
		{"override with no global", "", "7d", true},
	}
	for _, tc := range cases {
		cfg := cdCfg(tc.global)
		cfg.Overrides.Containers = map[string]config.Override{"web": {Cooldown: tc.override}}
		s, calls := cdFixture(t, cfg, true)
		s.FirstSeen = firstSeenAt(calls, young)
		if r := scanOneResult(t, s); r.Deferred() != tc.deferred {
			t.Errorf("%s: deferred = %v, want %v (%s)", tc.name, r.Deferred(), tc.deferred, r.CooldownReason)
		}
	}
}
