package notifier

import (
	"errors"
	"fmt"
	"slices"

	"github.com/maethrillian-mysterium/bulwark/internal/config"
	"github.com/maethrillian-mysterium/bulwark/pkg/types"
)

// FromConfig builds the set of notifiers indicated by the loaded YAML config.
// Disabled blocks are skipped. Each channel's MinLevel is parsed from the
// "min_level" YAML key — empty or unrecognised values default to RiskReview
// (the same default the constructors apply).
//
// The first error encountered is returned along with whatever channels were
// successfully built up to that point — partial success is intentional, so
// a typo in one webhook URL doesn't disable the rest.
func FromConfig(c *config.Config) ([]Notifier, error) {
	if c == nil {
		return nil, nil
	}
	var (
		out  []Notifier
		errs []error
	)

	if c.Notifications.Slack.Enabled {
		min := parseMin(c.Notifications.Slack.MinLevel)
		n, err := NewSlack(c.Notifications.Slack.WebhookURL, c.Notifications.Slack.Channel, min, "slack")
		if err != nil {
			errs = append(errs, fmt.Errorf("notifications.slack: %w", err))
		} else {
			out = append(out, n)
		}
	}
	if c.Notifications.Discord.Enabled {
		min := parseMin(c.Notifications.Discord.MinLevel)
		n, err := NewDiscord(c.Notifications.Discord.WebhookURL, min, "discord")
		if err != nil {
			errs = append(errs, fmt.Errorf("notifications.discord: %w", err))
		} else {
			out = append(out, n)
		}
	}
	if c.Notifications.HomeAssistant.Enabled {
		n, err := NewHomeAssistant(c.Notifications.HomeAssistant, "homeassistant")
		if err != nil {
			errs = append(errs, fmt.Errorf("notifications.homeassistant: %w", err))
		} else {
			out = append(out, n)
		}
	}
	if c.Notifications.SMTP.Enabled {
		// SMTP doesn't carry a min_level field in the YAML schema yet —
		// default to RiskReview the same way other channels do until the
		// schema gains one.
		n, err := NewSMTP(c.Notifications.SMTP, types.RiskReview, "smtp")
		if err != nil {
			errs = append(errs, fmt.Errorf("notifications.smtp: %w", err))
		} else {
			out = append(out, n)
		}
	}
	if c.Notifications.Ntfy.Enabled {
		min := parseMin(c.Notifications.Ntfy.MinLevel)
		n, err := NewNtfy(
			c.Notifications.Ntfy.ServerURL,
			c.Notifications.Ntfy.Topic,
			c.Notifications.Ntfy.Token,
			min,
			"ntfy",
		)
		if err != nil {
			errs = append(errs, fmt.Errorf("notifications.ntfy: %w", err))
		} else {
			out = append(out, n)
		}
	}
	for i, gc := range c.Notifications.Generic {
		if !gc.Enabled {
			continue
		}
		name := gc.Name
		if name == "" {
			name = fmt.Sprintf("generic[%d]", i)
		}
		// Delivery is tracked by channel name, so two must not share one.
		if slices.ContainsFunc(out, func(n Notifier) bool { return n.Name() == name }) {
			name = fmt.Sprintf("%s (generic[%d])", name, i)
		}
		n, err := NewGeneric(gc.URL, gc.Method, gc.Headers, parseMin(gc.MinLevel), name)
		if err != nil {
			errs = append(errs, fmt.Errorf("notifications.generic[%s]: %w", name, err))
			continue
		}
		out = append(out, n)
	}
	// Shoutrrr URL channels. Startup fails on a bad URL via ValidateShoutrrr
	// (called by the commands); here a bad URL just degrades like the rest.
	shout, serr := buildShoutrrr(c.Notifications.Shoutrrr)
	for _, ch := range shout {
		out = append(out, ch)
	}
	if serr != nil {
		errs = append(errs, serr)
	}

	if len(errs) > 0 {
		return out, errors.Join(errs...)
	}
	return out, nil
}

// parseMin maps a YAML string to a RiskLevel, falling back to RiskReview
// (the default per-channel threshold) for missing or invalid values.
func parseMin(s string) types.RiskLevel {
	if s == "" {
		return types.RiskReview
	}
	if lvl := types.ParseRiskLevel(s); lvl != types.RiskUnknown {
		return lvl
	}
	return types.RiskReview
}
