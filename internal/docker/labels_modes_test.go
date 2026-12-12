package docker

import (
	"strings"
	"testing"
)

func TestParseLabels_OptedIn(t *testing.T) {
	cases := []struct {
		labels map[string]string
		want   bool
	}{
		{nil, false},
		{map[string]string{"bulwark.enable": "true"}, true},
		{map[string]string{"bulwark.enable": "false"}, false},
		{map[string]string{"bulwark.enable": "maybe"}, false},
		{map[string]string{"bulwark.enable": ""}, false},
	}
	for _, c := range cases {
		if got := ParseLabels(c.labels).OptedIn; got != c.want {
			t.Errorf("%v: OptedIn=%v want %v", c.labels, got, c.want)
		}
	}
}

func TestParseLabels_MonitorOnly(t *testing.T) {
	if !ParseLabels(map[string]string{"bulwark.monitor-only": "yes"}).MonitorOnly {
		t.Error("yes should enable monitor-only")
	}
	if ParseLabels(map[string]string{"bulwark.monitor-only": "off"}).MonitorOnly {
		t.Error("off should not")
	}
	p := ParseLabels(map[string]string{"bulwark.monitor-only": "x"})
	if p.MonitorOnly || len(p.Problems) != 1 {
		t.Errorf("invalid value must be a problem, not monitor-only: %+v", p)
	}
}

func TestParseLabels_DependsOn(t *testing.T) {
	p := ParseLabels(map[string]string{"bulwark.depends-on": " db, cache ,db"})
	if len(p.Problems) != 0 || strings.Join(p.DependsOn, ",") != "db,cache" {
		t.Fatalf("got %+v", p)
	}
	if p := ParseLabels(map[string]string{"bulwark.depends-on": ""}); len(p.DependsOn) != 0 || len(p.Problems) != 0 {
		t.Errorf("empty = none: %+v", p)
	}
	for _, bad := range []string{"db,,cache", "-db", "a/b", "db;x", strings.Repeat("a", 129)} {
		if p := ParseLabels(map[string]string{"bulwark.depends-on": bad}); len(p.Problems) == 0 || len(p.DependsOn) != 0 {
			t.Errorf("%q should be a problem: %+v", bad, p)
		}
	}
	many := ""
	for i := 0; i < maxDependsOn+1; i++ {
		many += "n" + string(rune('a'+i%26)) + string(rune('a'+i/26)) + ","
	}
	if p := ParseLabels(map[string]string{"bulwark.depends-on": strings.TrimSuffix(many, ",")}); len(p.Problems) == 0 {
		t.Error("too many names should be a problem")
	}
}

func TestOperatorLabels_BakedMonitorOnlyHolds(t *testing.T) {
	baked := map[string]string{"bulwark.monitor-only": "true", "bulwark.depends-on": "x"}
	src := OperatorLabels(baked, baked)
	if len(src.Removed) != 2 {
		t.Fatalf("both baked labels must be dropped: %+v", src)
	}
	if len(src.Problems) != 1 || !strings.Contains(src.Problems[0], "monitor-only") {
		t.Fatalf("baked monitor-only must hold, baked depends-on need not: %v", src.Problems)
	}
	// Operator sets a different spelling: kept.
	src = OperatorLabels(map[string]string{"bulwark.monitor-only": "yes"}, baked)
	if _, ok := src.Labels["bulwark.monitor-only"]; !ok || len(src.Problems) != 0 {
		t.Fatalf("operator value must be kept: %+v", src)
	}
}
