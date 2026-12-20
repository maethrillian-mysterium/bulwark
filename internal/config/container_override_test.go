package config

import (
	"strings"
	"testing"

	"github.com/maethrillian-mysterium/bulwark/pkg/types"
)

func TestForContainer_Merge(t *testing.T) {
	o := Overrides{Containers: map[string]Override{
		"*-db":     {RiskOverride: "review", PreUpdateHook: "/hooks/backup.sh"},
		"app-db":   {RiskOverride: "breaking", PreUpdateHook: "/hooks/backup.sh", RollbackHook: "/hooks/rb.sh"},
		"cache-?":  {RiskOverride: "review"},
		"nomatch*": {RiskOverride: "breaking"},
	}}

	got := o.ForContainer("app-db")
	if got.Risk != types.RiskBreaking || got.RiskPattern != "app-db" {
		t.Fatalf("risk = %s from %q, want breaking from app-db", got.Risk, got.RiskPattern)
	}
	if got.PreUpdateHook != "/hooks/backup.sh" || got.RollbackHook != "/hooks/rb.sh" || got.PostUpdateHook != "" {
		t.Fatalf("hooks = %+v", got)
	}
	if len(got.Problems) != 0 {
		t.Fatalf("identical hook from two patterns is not a conflict: %v", got.Problems)
	}
	if strings.Join(got.Patterns, ",") != "*-db,app-db" {
		t.Fatalf("patterns = %v", got.Patterns)
	}

	if got := o.ForContainer("other-db"); got.Risk != types.RiskReview || got.PreUpdateHook != "/hooks/backup.sh" {
		t.Fatalf("other-db = %+v", got)
	}
	if got := o.ForContainer("cache-1"); got.Risk != types.RiskReview || got.PreUpdateHook != "" {
		t.Fatalf("cache-1 = %+v", got)
	}
	if got := o.ForContainer("web"); got.Risk != types.RiskUnknown || len(got.Patterns) != 0 {
		t.Fatalf("web must match nothing: %+v", got)
	}
	// A glob matches the whole name, not a substring.
	if got := o.ForContainer("app-db-replica"); len(got.Patterns) != 0 {
		t.Fatalf("app-db-replica must match nothing: %+v", got)
	}
}

func TestForContainer_ConflictIsReportedAndClearsTheHook(t *testing.T) {
	o := Overrides{Containers: map[string]Override{
		"*-db":  {PreUpdateHook: "/hooks/a.sh"},
		"app-*": {PreUpdateHook: "/hooks/b.sh"},
		"app-?": {PreUpdateHook: "/hooks/c.sh"},
	}}
	for i := 0; i < 20; i++ { // map order must not matter
		got := o.ForContainer("app-db")
		if got.PreUpdateHook != "" || len(got.Problems) != 1 || !strings.Contains(got.Problems[0], "pre_update_hook") {
			t.Fatalf("conflict: %+v", got)
		}
	}
}

func TestValidateContainerOverrides(t *testing.T) {
	cases := []struct {
		name string
		root string
		ov   map[string]Override
		want string // "" = valid
	}{
		{"example shape", "", map[string]Override{"*-db": {RiskOverride: "review", PreUpdateHook: "/hooks/db-backup.sh"}}, ""},
		{"custom root", "/srv/hooks", map[string]Override{"db": {RollbackHook: "/srv/hooks/sub/rb.sh"}}, ""},
		{"bad risk", "", map[string]Override{"db": {RiskOverride: "meh"}}, "risk_override"},
		{"bad glob", "", map[string]Override{"db[": {RiskOverride: "review"}}, "not a valid name pattern"},
		{"empty key", "", map[string]Override{" ": {RiskOverride: "review"}}, "empty container name"},
		{"relative hook", "", map[string]Override{"db": {PreUpdateHook: "hooks/x.sh"}}, "absolute path"},
		{"outside root", "", map[string]Override{"db": {PostUpdateHook: "/bin/sh"}}, "outside hooks.hooks_root"},
		{"dotdot escape", "", map[string]Override{"db": {PreUpdateHook: "/hooks/../bin/sh"}}, "outside hooks.hooks_root"},
		{"root itself", "", map[string]Override{"db": {PreUpdateHook: "/hooks"}}, "outside hooks.hooks_root"},
		{"sibling prefix", "", map[string]Override{"db": {PreUpdateHook: "/hooks-evil/x.sh"}}, "outside hooks.hooks_root"},
		{"control char", "", map[string]Override{"db": {PreUpdateHook: "/hooks/x\n.sh"}}, "absolute path"},
		{"trailing space in hook", "", map[string]Override{"db": {PreUpdateHook: "/hooks/x.sh "}}, "absolute path"},
		{"leading slash name", "", map[string]Override{"/app-db": {RiskOverride: "review"}}, "without the leading slash"},
		{"slash in name", "", map[string]Override{"a/b": {RiskOverride: "review"}}, "without the leading slash"},
		{"space in name", "", map[string]Override{"db ": {RiskOverride: "review"}}, "without the leading slash"},
		{"shell negation", "", map[string]Override{"[!a]-db": {RiskOverride: "review"}}, "[^...]"},
		{"go negation ok", "", map[string]Override{"[^a]-db": {RiskOverride: "review"}}, ""},
		{"dots and underscores ok", "", map[string]Override{"my_app.db-[0-9]": {RiskOverride: "review"}}, ""},
		{"safe cannot lower", "", map[string]Override{"db": {RiskOverride: "safe"}}, "can only raise risk"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := Defaults()
			c.Hooks.HooksRoot = tc.root
			c.Overrides.Containers = tc.ov
			err := c.Validate()
			if tc.want == "" {
				if err != nil {
					t.Fatalf("want valid, got %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want error containing %q, got %v", tc.want, err)
			}
		})
	}
}
