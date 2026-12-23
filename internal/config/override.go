package config

import (
	"errors"
	"fmt"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/maethrillian-mysterium/bulwark/internal/hooks"
	"github.com/maethrillian-mysterium/bulwark/pkg/types"
)

// UISettings carries the UI-mutable subset of a Config. Pointer fields
// signal "not set, fall back to the yaml-loaded value"; non-nil fields
// replace the corresponding yaml setting. Mirrors
// configstore.SettingsOverride one-for-one but lives in this package so
// config + configstore stay free of an import cycle.
//
// Why a separate type (vs. importing configstore here): config is
// imported by every package that touches a yaml field; configstore
// depends on config (for HA notify-level shape + Effective merge).
// Keeping the override type local keeps the dependency one-way.
//
// Distinct from the pre-existing Override type, which lives under
// Overrides{Stacks,Containers} and addresses per-Compose-stack or
// per-container risk overrides. The dashboard's Settings page is a
// different abstraction entirely (daemon-wide defaults).
type UISettings struct {
	Schedule       *ScheduleUISettings
	Classification *ClassificationUISettings
	Health         *HealthUISettings
	Logging        *LoggingUISettings
	Snapshots      *SnapshotsUISettings
}

// HealthUISettings mirrors configstore.HealthOverride.
type HealthUISettings struct {
	Timeout     *string
	Interval    *string
	Threshold   *int
	GracePeriod *string
}

// LoggingUISettings mirrors configstore.LoggingOverride.
type LoggingUISettings struct {
	Level  *string
	Format *string
}

// SnapshotsUISettings mirrors configstore.SnapshotsOverride.
type SnapshotsUISettings struct {
	Backend *string
	Proxmox *ProxmoxUISettings
}

// ProxmoxUISettings mirrors configstore.ProxmoxOverride.
type ProxmoxUISettings struct {
	URL         *string
	Token       *string
	Node        *string
	VMID        *int
	Kind        *string
	InsecureTLS *bool
}

// ScheduleUISettings mirrors configstore.ScheduleOverride.
type ScheduleUISettings struct {
	CheckCron *string
}

// ClassificationUISettings mirrors configstore.ClassificationOverride.
type ClassificationUISettings struct {
	DefaultRisk       *string
	Policies          *PolicyUISettings
	ChangelogMaxChars *int
}

// PolicyUISettings mirrors configstore.PolicyOverride.
type PolicyUISettings struct {
	Patch       *string
	Minor       *string
	Major       *string
	Digest      *string
	Latest      *string
	LSIORebuild *string
	Prerelease  *string
}

// WithUISettings returns a copy of c with the override applied. nil
// override returns the input unchanged. The original *Config is never
// mutated — callers receive a fresh pointer so the yaml-loaded source
// of truth remains pristine for use cases that need it (e.g. the
// dashboard's "Advanced YAML view" tab).
func (c *Config) WithUISettings(o *UISettings) *Config {
	if c == nil {
		return nil
	}
	out := *c
	if o == nil {
		return &out
	}
	if o.Schedule != nil && o.Schedule.CheckCron != nil {
		out.Schedule.Check = *o.Schedule.CheckCron
	}
	if o.Classification != nil {
		if o.Classification.DefaultRisk != nil {
			out.Classification.DefaultRisk = *o.Classification.DefaultRisk
		}
		if o.Classification.ChangelogMaxChars != nil {
			out.Classification.ChangelogMaxChars = *o.Classification.ChangelogMaxChars
		}
		if o.Classification.Policies != nil {
			p := out.Classification.Policies
			if o.Classification.Policies.Patch != nil {
				p.Patch = *o.Classification.Policies.Patch
			}
			if o.Classification.Policies.Minor != nil {
				p.Minor = *o.Classification.Policies.Minor
			}
			if o.Classification.Policies.Major != nil {
				p.Major = *o.Classification.Policies.Major
			}
			if o.Classification.Policies.Digest != nil {
				p.Digest = *o.Classification.Policies.Digest
			}
			if o.Classification.Policies.Latest != nil {
				p.Latest = *o.Classification.Policies.Latest
			}
			if o.Classification.Policies.LSIORebuild != nil {
				p.LSIORebuild = *o.Classification.Policies.LSIORebuild
			}
			if o.Classification.Policies.Prerelease != nil {
				p.Prerelease = *o.Classification.Policies.Prerelease
			}
			out.Classification.Policies = p
		}
	}
	if o.Health != nil {
		if o.Health.Timeout != nil {
			out.Health.Timeout = *o.Health.Timeout
		}
		if o.Health.Interval != nil {
			out.Health.Interval = *o.Health.Interval
		}
		if o.Health.Threshold != nil {
			out.Health.Threshold = *o.Health.Threshold
		}
		if o.Health.GracePeriod != nil {
			out.Health.GracePeriod = *o.Health.GracePeriod
		}
	}
	if o.Logging != nil {
		if o.Logging.Level != nil {
			out.Logging.Level = *o.Logging.Level
		}
		if o.Logging.Format != nil {
			out.Logging.Format = *o.Logging.Format
		}
	}
	if o.Snapshots != nil {
		if o.Snapshots.Backend != nil {
			out.Snapshots.Backend = *o.Snapshots.Backend
		}
		if o.Snapshots.Proxmox != nil {
			p := &out.Snapshots.Proxmox
			if o.Snapshots.Proxmox.URL != nil {
				p.URL = *o.Snapshots.Proxmox.URL
			}
			if o.Snapshots.Proxmox.Token != nil {
				p.Token = *o.Snapshots.Proxmox.Token
			}
			if o.Snapshots.Proxmox.Node != nil {
				p.Node = *o.Snapshots.Proxmox.Node
			}
			if o.Snapshots.Proxmox.VMID != nil {
				p.VMID = *o.Snapshots.Proxmox.VMID
			}
			if o.Snapshots.Proxmox.Kind != nil {
				p.Kind = *o.Snapshots.Proxmox.Kind
			}
			if o.Snapshots.Proxmox.InsecureTLS != nil {
				p.InsecureTLS = *o.Snapshots.Proxmox.InsecureTLS
			}
		}
	}
	return &out
}

// ContainerOverride is the merged view of every overrides.containers entry
// whose name pattern matches one container. Build it with
// Overrides.ForContainer.
//
// Merge rules, chosen so the result never depends on map order and never
// silently picks one of two operator intents:
//   - Risk is the highest risk_override among the matching entries. Like
//     every other risk override it can only raise the classifier's verdict.
//   - Each hook is taken from the matching entries that set it. When two
//     matching entries set the same hook to different paths, the hook is left
//     empty and the clash is reported in Problems; the scanner then holds the
//     container from auto-apply until the config is fixed (fail closed).
//   - Cooldown is the LONGEST cooldown among the matching entries (fail safe).
type ContainerOverride struct {
	Risk           types.RiskLevel // RiskUnknown when no matching entry sets risk_override
	RiskPattern    string          // the pattern that supplied Risk
	PreUpdateHook  string
	PostUpdateHook string
	RollbackHook   string
	// Cooldown is the longest per-container cooldown among the matching
	// entries; CooldownSet is true when any matching entry sets one (including
	// "0"). When set it replaces the global cooldown.min_age for this
	// container, shorter or longer.
	Cooldown        time.Duration
	CooldownSet     bool
	CooldownPattern string
	// Patterns lists every matching overrides.containers key, sorted.
	Patterns []string
	// Problems lists conflicts between matching entries.
	Problems []string
}

// ForContainer merges every overrides.containers entry whose key matches the
// container name. Keys are path.Match glob patterns ("*-db", "postgres-?"),
// so a plain name matches only itself. Names are Docker container names
// without the leading slash.
func (o Overrides) ForContainer(name string) ContainerOverride {
	var out ContainerOverride
	if name == "" || len(o.Containers) == 0 {
		return out
	}
	for pattern := range o.Containers {
		if ok, err := path.Match(pattern, name); err == nil && ok {
			out.Patterns = append(out.Patterns, pattern)
		}
	}
	sort.Strings(out.Patterns)
	hookFrom := map[string]string{}
	mergeHook := func(field, pattern, value string, slot *string) {
		if value == "" {
			return
		}
		prev, seen := hookFrom[field]
		switch {
		case !seen:
			hookFrom[field] = pattern
			*slot = value
		case prev == "":
			// already in conflict; stays empty
		case *slot != value:
			out.Problems = append(out.Problems, fmt.Sprintf(
				"overrides.containers %q and %q set different %s for this container", prev, pattern, field))
			hookFrom[field] = ""
			*slot = ""
		}
	}
	for _, pattern := range out.Patterns {
		ov := o.Containers[pattern]
		if lvl := types.ParseRiskLevel(ov.RiskOverride); lvl != types.RiskUnknown && lvl > out.Risk {
			out.Risk = lvl
			out.RiskPattern = pattern
		}
		if cd := strings.TrimSpace(ov.Cooldown); cd != "" {
			d, err := ParseCooldown(cd)
			switch {
			case err != nil:
				// Load rejects these, but a UI/configstore override may not
				// have been validated. Never fall back to the global value.
				out.Problems = append(out.Problems, fmt.Sprintf(
					"overrides.containers %q: %v", pattern, err))
			case !out.CooldownSet || d > out.Cooldown:
				out.Cooldown, out.CooldownSet, out.CooldownPattern = d, true, pattern
			}
		}
		mergeHook("pre_update_hook", pattern, ov.PreUpdateHook, &out.PreUpdateHook)
		mergeHook("post_update_hook", pattern, ov.PostUpdateHook, &out.PostUpdateHook)
		mergeHook("rollback_hook", pattern, ov.RollbackHook, &out.RollbackHook)
	}
	return out
}

// nameOrGlobRune reports whether r may appear in an overrides.containers key:
// a Docker container name character or path.Match glob syntax.
func nameOrGlobRune(r rune) bool {
	switch {
	case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		return true
	}
	return strings.ContainsRune("_.-*?[]^\\", r)
}

// validateContainerOverrides checks overrides.containers at startup: every key
// must be a valid glob, risk_override must parse, and every hook must be an
// absolute path inside hooks_root. The hook runner still re-checks the
// symlink-resolved path at run time; this only moves the obvious mistakes to
// startup so a backup hook never turns out to be dead on the first update.
func (c *Config) validateContainerOverrides() error {
	root := strings.TrimSpace(c.Hooks.HooksRoot)
	if root == "" {
		root = hooks.DefaultHooksRoot
	}
	root = filepath.Clean(root)
	keys := make([]string, 0, len(c.Overrides.Containers))
	for k := range c.Overrides.Containers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, key := range keys {
		ov := c.Overrides.Containers[key]
		if strings.TrimSpace(key) == "" {
			return errors.New("overrides.containers has an empty container name")
		}
		// Docker names are [a-zA-Z0-9][a-zA-Z0-9_.-]* (the API's leading
		// slash is stripped). A key with any other character, apart from the
		// path.Match glob syntax, could never match and its risk_override or
		// hook would be dead config. "!" is refused on purpose: shell-style
		// "[!a]" means "! or a" to path.Match, so it would invert the match.
		if bad := strings.IndexFunc(key, func(r rune) bool { return !nameOrGlobRune(r) }); bad >= 0 {
			hint := "write the name as shown by docker ps, without the leading slash"
			if key[bad] == '!' {
				hint = "negate a character class with [^...], not [!...]"
			}
			return fmt.Errorf("overrides.containers.%s: %q cannot appear in a container name pattern (%s)", key, key[bad:bad+1], hint)
		}
		if _, err := path.Match(key, ""); err != nil {
			return fmt.Errorf("overrides.containers.%s: %q is not a valid name pattern: %w", key, key, err)
		}
		if ov.RiskOverride != "" {
			switch types.ParseRiskLevel(ov.RiskOverride) {
			case types.RiskUnknown:
				return fmt.Errorf("overrides.containers.%s.risk_override %q is invalid", key, ov.RiskOverride)
			case types.RiskSafe:
				return fmt.Errorf("overrides.containers.%s.risk_override %q has no effect: overrides can only raise risk (use review or breaking)", key, ov.RiskOverride)
			}
		}
		if _, err := ParseCooldown(ov.Cooldown); err != nil {
			return fmt.Errorf("overrides.containers.%s.cooldown: %w", key, err)
		}
		for _, h := range []struct{ field, p string }{
			{"pre_update_hook", ov.PreUpdateHook}, {"post_update_hook", ov.PostUpdateHook}, {"rollback_hook", ov.RollbackHook},
		} {
			field, p := h.field, h.p
			if p == "" {
				continue
			}
			if p != strings.TrimSpace(p) || strings.ContainsFunc(p, unicode.IsControl) || !filepath.IsAbs(p) {
				return fmt.Errorf("overrides.containers.%s.%s %q must be an absolute path", key, field, p)
			}
			rel, err := filepath.Rel(root, filepath.Clean(p))
			if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				return fmt.Errorf("overrides.containers.%s.%s %q is outside hooks.hooks_root %s", key, field, p, root)
			}
		}
	}
	return nil
}
