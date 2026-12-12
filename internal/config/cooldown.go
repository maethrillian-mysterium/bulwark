package config

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// MaxCooldown caps cooldown.min_age and overrides.containers.*.cooldown. A
// cooldown longer than this is almost certainly a typo ("700d" for "7d") and
// would silently freeze updates, so it is rejected at load.
const MaxCooldown = 90 * 24 * time.Hour

// CooldownConfig is the supply-chain delay: the minimum time bulwark must
// have known a candidate image digest before it is eligible to apply. Empty
// (the default) turns the delay off. See docs/cooldown.md.
type CooldownConfig struct {
	MinAge string `yaml:"min_age"` // "72h", "7d", "0"; "" = off
}

// ParseCooldown parses a cooldown value: a Go duration ("72h", "90m") or a
// whole number of days with a "d" suffix ("7d"). "" and "0" mean no cooldown.
// Negative values, values above MaxCooldown and non-zero values under 1m
// are errors.
func ParseCooldown(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, nil
	}
	var d time.Duration
	if days, ok := strings.CutSuffix(s, "d"); ok {
		n, err := strconv.ParseUint(days, 10, 32)
		if err != nil {
			return 0, fmt.Errorf("invalid cooldown %q: want a duration like 72h or whole days like 7d", s)
		}
		if n > uint64(MaxCooldown/(24*time.Hour)) {
			return 0, fmt.Errorf("cooldown %q exceeds the 90 day maximum", s)
		}
		d = time.Duration(n) * 24 * time.Hour
	} else {
		var err error
		d, err = time.ParseDuration(s)
		if err != nil {
			return 0, fmt.Errorf("invalid cooldown %q: want a duration like 72h or whole days like 7d", s)
		}
	}
	if d < 0 {
		return 0, fmt.Errorf("cooldown %q must not be negative", s)
	}
	if d > MaxCooldown {
		return 0, fmt.Errorf("cooldown %q exceeds the 90 day maximum", s)
	}
	if d > 0 && d < time.Minute {
		return 0, fmt.Errorf("cooldown %q must be 0 or at least 1m", s)
	}
	return d, nil
}

// validateCooldown checks the global cooldown.min_age.
func (c *Config) validateCooldown() error {
	if _, err := ParseCooldown(c.Cooldown.MinAge); err != nil {
		return fmt.Errorf("cooldown.min_age: %w", err)
	}
	return nil
}
