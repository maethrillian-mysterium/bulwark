package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseCooldown(t *testing.T) {
	ok := map[string]time.Duration{
		"":     0,
		"0":    0,
		"72h":  72 * time.Hour,
		"7d":   7 * 24 * time.Hour,
		"90d":  90 * 24 * time.Hour,
		"90m":  90 * time.Minute,
		"1m":   time.Minute,
		"0s":   0,
		" 1d ": 24 * time.Hour,
	}
	for in, want := range ok {
		got, err := ParseCooldown(in)
		if err != nil || got != want {
			t.Errorf("ParseCooldown(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	for _, in := range []string{"-1h", "abc", "91d", "2161h", "-3d", "1.5d", "d", "7days", "1ns", "30s", "59s"} {
		if _, err := ParseCooldown(in); err == nil {
			t.Errorf("ParseCooldown(%q) must fail", in)
		}
	}
}

func cdLoad(t *testing.T, body string) (*Config, error) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "bulwark.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(p)
}

func TestCooldownConfigLoads(t *testing.T) {
	cfg, err := cdLoad(t, "cooldown:\n  min_age: 7d\noverrides:\n  containers:\n    web:\n      cooldown: \"0\"\n")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Cooldown.MinAge != "7d" {
		t.Fatalf("min_age = %q", cfg.Cooldown.MinAge)
	}
	if ov := cfg.Overrides.ForContainer("web"); !ov.CooldownSet || ov.Cooldown != 0 {
		t.Fatalf("web override = %+v", ov)
	}
}

func TestCooldownConfigRejectsBadValuesNamingTheKey(t *testing.T) {
	cases := []struct{ key, body string }{
		{"cooldown.min_age", "cooldown:\n  min_age: -1h\n"},
		{"cooldown.min_age", "cooldown:\n  min_age: abc\n"},
		{"cooldown.min_age", "cooldown:\n  min_age: 91d\n"},
		{"overrides.containers.web.cooldown", "overrides:\n  containers:\n    web:\n      cooldown: 91d\n"},
		{"overrides.containers.web.cooldown", "overrides:\n  containers:\n    web:\n      cooldown: nope\n"},
		{"overrides.stacks.media.cooldown", "overrides:\n  stacks:\n    media:\n      cooldown: 1d\n"},
	}
	for _, tc := range cases {
		_, err := cdLoad(t, tc.body)
		if err == nil || !strings.Contains(err.Error(), tc.key) {
			t.Errorf("%q: want error naming %s, got %v", tc.body, tc.key, err)
		}
	}
}

func TestForContainer_CooldownLongestWins(t *testing.T) {
	a := map[string]Override{"web*": {Cooldown: "3d"}, "*-1": {Cooldown: "10d"}, "web-1": {Cooldown: "1d"}}
	// Whatever the map order, the longest matching value wins.
	for i := 0; i < 20; i++ {
		ov := Overrides{Containers: a}.ForContainer("web-1")
		if !ov.CooldownSet || ov.Cooldown != 10*24*time.Hour || ov.CooldownPattern != "*-1" {
			t.Fatalf("got %+v", ov)
		}
	}
	// "0" on one pattern does not beat a longer one, and alone it is set.
	ov := Overrides{Containers: map[string]Override{"a": {Cooldown: "0"}}}.ForContainer("a")
	if !ov.CooldownSet || ov.Cooldown != 0 {
		t.Fatalf("explicit 0 must be set: %+v", ov)
	}
	if ov := (Overrides{Containers: map[string]Override{"a": {}}}).ForContainer("a"); ov.CooldownSet {
		t.Fatal("no cooldown key must leave CooldownSet false")
	}
}

func TestParseCooldown_SubMinuteMessage(t *testing.T) {
	_, err := ParseCooldown("30s")
	if err == nil || !strings.Contains(err.Error(), "must be 0 or at least 1m") {
		t.Fatalf("err = %v", err)
	}
}

func TestForContainer_CooldownWhitespaceAndUnparseable(t *testing.T) {
	ov := Overrides{Containers: map[string]Override{"web": {Cooldown: "  "}}}.ForContainer("web")
	if ov.CooldownSet || len(ov.Problems) != 0 {
		t.Fatalf("whitespace-only must be unset: %+v", ov)
	}
	ov = Overrides{Containers: map[string]Override{"web": {Cooldown: " 7d "}}}.ForContainer("web")
	if !ov.CooldownSet || ov.Cooldown != 7*24*time.Hour {
		t.Fatalf("padded value must parse: %+v", ov)
	}
	ov = Overrides{Containers: map[string]Override{"web": {Cooldown: "bogus"}}}.ForContainer("web")
	if ov.CooldownSet || len(ov.Problems) != 1 || !strings.Contains(ov.Problems[0], "web") {
		t.Fatalf("unparseable must be a problem naming the container pattern: %+v", ov)
	}
}
