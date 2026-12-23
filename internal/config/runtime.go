package config

import (
	"fmt"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/maethrillian-mysterium/bulwark/internal/scheduler"
	"github.com/maethrillian-mysterium/bulwark/pkg/types"
)

// validateSchedule rejects schedule settings that would otherwise be dropped
// with a log line at runtime: unparseable cron / interval / maintenance
// windows, and setting both schedule.check and schedule.scan_interval (one of
// them would silently lose).
func (c *Config) validateSchedule() error {
	s := c.Schedule
	if s.Check != "" && s.ScanInterval != "" {
		return fmt.Errorf("schedule.check and schedule.scan_interval are both set; set only one (check is a cron expression, scan_interval a duration)")
	}
	if s.Check != "" {
		if _, err := scheduler.ParseCron(s.Check); err != nil {
			return fmt.Errorf("schedule.check %q: %w", s.Check, err)
		}
	}
	if s.ScanInterval != "" {
		d, err := time.ParseDuration(s.ScanInterval)
		if err != nil {
			return fmt.Errorf("schedule.scan_interval %q: %w", s.ScanInterval, err)
		}
		if d < 0 {
			return fmt.Errorf("schedule.scan_interval %q must not be negative", s.ScanInterval)
		}
	}
	jitter, err := c.JitterDuration()
	if err != nil {
		return err
	}
	if jitter > 0 && s.ScanInterval != "" {
		if iv, perr := time.ParseDuration(s.ScanInterval); perr == nil && iv > 0 && jitter >= iv {
			return fmt.Errorf("schedule.jitter %q must be shorter than schedule.scan_interval %q", s.Jitter, s.ScanInterval)
		}
	}
	for i, mw := range s.MaintenanceWindows {
		w, err := scheduler.ParseWindow(mw.Start, mw.End, mw.Days)
		if err != nil {
			return fmt.Errorf("schedule.maintenance_windows[%d]: %w", i, err)
		}
		// Jitter delays the cycle start and the window is checked after the
		// delay, so a delay as long as the window can push every cycle out of
		// it. (A zero-length window never opens and is ignored here.)
		if length := windowLength(w); jitter > 0 && length > 0 && jitter >= length {
			return fmt.Errorf("schedule.jitter %q must be shorter than schedule.maintenance_windows[%d] (%s): the window is checked after the jitter delay", s.Jitter, i, length)
		}
	}
	if c.Notifications.Digest.Enabled && c.Notifications.Digest.Schedule != "" {
		if _, err := scheduler.ParseCron(c.Notifications.Digest.Schedule); err != nil {
			return fmt.Errorf("notifications.digest.schedule %q: %w", c.Notifications.Digest.Schedule, err)
		}
	}
	if c.API.DIUN.DedupTTL != "" {
		if _, err := time.ParseDuration(c.API.DIUN.DedupTTL); err != nil {
			return fmt.Errorf("api.diun.dedup_ttl %q: %w", c.API.DIUN.DedupTTL, err)
		}
	}
	return nil
}

// validateDeadman checks the dead-man ping URLs. Errors never echo a URL: it
// embeds a secret token.
func (c *Config) validateDeadman() error {
	d := c.Notifications.Deadman
	if d.URL == "" && d.FailURL == "" {
		return nil
	}
	if d.URL == "" {
		return fmt.Errorf("notifications.deadman.fail_url is set without notifications.deadman.url")
	}
	for key, v := range map[string]string{"url": d.URL, "fail_url": d.FailURL} {
		if v == "" {
			continue
		}
		if err := validateDeadmanURL(v); err != nil {
			return fmt.Errorf("notifications.deadman.%s %w", key, err)
		}
	}
	return nil
}

// validateDeadmanURL mirrors notifier.ValidateDeadmanURL (config cannot import
// notifier). The returned error never contains raw.
func validateDeadmanURL(raw string) error {
	if strings.TrimSpace(raw) != raw || strings.ContainsAny(raw, " \t\r\n") {
		return fmt.Errorf("must not contain whitespace")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("is not a valid URL")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("must use the http or https scheme (is a ${VAR} unset?)")
	}
	if u.Hostname() == "" {
		return fmt.Errorf("has no host")
	}
	return nil
}

// MaxJitter bounds schedule.jitter: a longer random delay would make "scan
// every N hours" meaningless for any sane interval.
const MaxJitter = time.Hour

// JitterDuration parses schedule.jitter. Empty is zero (no jitter). A
// negative, unparseable or over-MaxJitter value is an error.
func (c *Config) JitterDuration() (time.Duration, error) {
	if c == nil || strings.TrimSpace(c.Schedule.Jitter) == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(strings.TrimSpace(c.Schedule.Jitter))
	if err != nil {
		return 0, fmt.Errorf("schedule.jitter %q: %w", c.Schedule.Jitter, err)
	}
	if d < 0 {
		return 0, fmt.Errorf("schedule.jitter %q must not be negative", c.Schedule.Jitter)
	}
	if d > MaxJitter {
		return 0, fmt.Errorf("schedule.jitter %q must not exceed %s", c.Schedule.Jitter, MaxJitter)
	}
	return d, nil
}

// HealthSettings is the parsed form of the health block. A zero field means
// "unset: use the updater's built-in default".
type HealthSettings struct {
	Timeout     time.Duration
	Interval    time.Duration
	Threshold   int
	GracePeriod time.Duration
	// StabilityWindow: see HealthConfig.StabilityWindow.
	StabilityWindow time.Duration
}

// Bounds for the post-update health wait live in pkg/types (shared leaf).
const (
	MinHealthTimeout = types.MinHealthTimeout
	MaxHealthTimeout = types.MaxHealthTimeout
)

// Built-in health defaults used by validation when a value is unset (these
// equal the updater's own defaults and Defaults()).
const (
	defaultHealthTimeout  = 120 * time.Second
	defaultHealthInterval = 2 * time.Second
	DefaultHealthGrace    = 5 * time.Second
	// DefaultStabilityWindow is how long a container without a HEALTHCHECK
	// must stay Running with no restart to count as healthy.
	DefaultStabilityWindow = 60 * time.Second
	// DefaultSnapshotRetention is snapshots.retention when unset.
	DefaultSnapshotRetention = 24 * time.Hour
)

func parsePositiveDuration(key, v string) (time.Duration, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("%s %q: %w", key, v, err)
	}
	if d <= 0 {
		return 0, fmt.Errorf("%s %q must be positive", key, v)
	}
	return d, nil
}

// HealthSettings parses the health block. Load validates it, so callers on a
// loaded config can rely on a nil error.
func (c *Config) HealthSettings() (HealthSettings, error) {
	var hs HealthSettings
	var err error
	if hs.Timeout, err = parsePositiveDuration("health.timeout", c.Health.Timeout); err != nil {
		return hs, err
	}
	if hs.Timeout != 0 && (hs.Timeout < MinHealthTimeout || hs.Timeout > MaxHealthTimeout) {
		return hs, fmt.Errorf("health.timeout %q must be between %s and %s", c.Health.Timeout, MinHealthTimeout, MaxHealthTimeout)
	}
	if hs.Interval, err = parsePositiveDuration("health.interval", c.Health.Interval); err != nil {
		return hs, err
	}
	if hs.GracePeriod, err = parsePositiveDuration("health.grace_period", c.Health.GracePeriod); err != nil {
		return hs, err
	}
	if hs.StabilityWindow, err = parsePositiveDuration("health.stability_window", c.Health.StabilityWindow); err != nil {
		return hs, err
	}
	if hs.StabilityWindow == 0 {
		hs.StabilityWindow = DefaultStabilityWindow // unset or "" = the default
	}
	if c.Health.Threshold < 0 {
		return hs, fmt.Errorf("health.threshold %d must not be negative", c.Health.Threshold)
	}
	hs.Threshold = c.Health.Threshold
	return hs, nil
}

func (c *Config) validateHealth() error {
	hs, err := c.HealthSettings()
	if err != nil {
		return err
	}
	// Config-only validation checks the grace period only when it is set
	// explicitly; the built-in default is checked on resolved values at startup.
	if err := checkHealth(hs, false); err != nil {
		return err
	}
	// The stability window is a no-HEALTHCHECK concept and must never brick an
	// existing config, so only an EXPLICIT window that cannot fit the
	// config's own timeout is refused here. The built-in default window is
	// clamped to the timeout at run time (with a warning) instead.
	if strings.TrimSpace(c.Health.StabilityWindow) != "" {
		timeout, interval := hs.Timeout, hs.Interval
		if timeout == 0 {
			timeout = defaultHealthTimeout
		}
		if interval == 0 {
			interval = defaultHealthInterval
		}
		if timeout <= hs.StabilityWindow+2*interval {
			return fmt.Errorf("health.stability_window (%s) plus two health.intervals (%s each) must be shorter than health.timeout (%s), otherwise every update of a container without a HEALTHCHECK would be rolled back; raise health.timeout or lower health.stability_window", hs.StabilityWindow, interval, timeout)
		}
	}
	return nil
}

// CheckHealthCombination cross-checks resolved health values (zero = the
// updater's built-in default): threshold consecutive healthy polls take about
// threshold*interval, which must fit inside the timeout, and the timeout must
// outlast the startup grace; otherwise every update would be rolled back.
func CheckHealthCombination(hs HealthSettings) error { return checkHealth(hs, true) }

func checkHealth(hs HealthSettings, defaultGrace bool) error {
	timeout, interval, threshold, grace := hs.Timeout, hs.Interval, hs.Threshold, hs.GracePeriod
	if timeout == 0 {
		timeout = defaultHealthTimeout
	}
	if interval == 0 {
		interval = defaultHealthInterval
	}
	if threshold == 0 {
		threshold = 1
	}
	if grace == 0 && defaultGrace {
		grace = DefaultHealthGrace
	}
	if time.Duration(threshold)*interval >= timeout {
		return fmt.Errorf("health.threshold (%d) * health.interval (%s) = %s must be shorter than health.timeout (%s), otherwise every update would be rolled back",
			threshold, interval, time.Duration(threshold)*interval, timeout)
	}
	if grace != 0 && grace >= timeout {
		return fmt.Errorf("health.grace_period (%s) must be shorter than health.timeout (%s), otherwise every update would be rolled back", grace, timeout)
	}
	return nil
}

// RetentionValue is the snapshots.retention setting: a duration string. It
// is its own type so the pre-U10k map form is refused with a migration hint
// instead of a generic YAML type error.
type RetentionValue string

// UnmarshalYAML accepts only a scalar.
func (r *RetentionValue) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind != yaml.ScalarNode {
		return fmt.Errorf("line %d: snapshots.retention must be a duration string such as \"24h\" (\"0s\" = destroy at the next successful scan cycle), not a map or list; the old keep_last form was never implemented", n.Line)
	}
	*r = RetentionValue(n.Value)
	return nil
}

// SnapshotRetention parses snapshots.retention: empty means the 24h default,
// "0s" is valid (destroy at the next successful cycle), negative is refused.
func (c *Config) SnapshotRetention() (time.Duration, error) {
	v := strings.TrimSpace(string(c.Snapshots.Retention))
	if v == "" {
		return DefaultSnapshotRetention, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("snapshots.retention %q: %w (use a duration such as \"24h\")", v, err)
	}
	if d < 0 {
		return 0, fmt.Errorf("snapshots.retention %q must not be negative", v)
	}
	return d, nil
}

// Logging levels and formats accepted by logging.level / logging.format.
const (
	LogFormatJSON = "json"
	LogFormatText = "text"
)

// validateHooks requires hooks.hooks_root, when set, to be an absolute path
// other than the filesystem root: "/" would let a label name any executable,
// the "any path" mode that must not exist. Empty means the fixed default.
func (c *Config) validateHooks() error {
	root := strings.TrimSpace(c.Hooks.HooksRoot)
	if root == "" {
		return nil
	}
	if !filepath.IsAbs(root) {
		return fmt.Errorf("hooks.hooks_root %q must be an absolute path", c.Hooks.HooksRoot)
	}
	if filepath.Clean(root) == string(filepath.Separator) {
		return fmt.Errorf("hooks.hooks_root %q must not be the filesystem root", c.Hooks.HooksRoot)
	}
	return nil
}

func (c *Config) validateLogging() error {
	switch strings.ToLower(strings.TrimSpace(c.Logging.Level)) {
	case "", "debug", "info", "warn", "warning", "error":
	default:
		return fmt.Errorf("logging.level %q is not debug/info/warn/error", c.Logging.Level)
	}
	switch strings.ToLower(strings.TrimSpace(c.Logging.Format)) {
	case "", LogFormatJSON, LogFormatText:
	default:
		return fmt.Errorf("logging.format %q is not json/text", c.Logging.Format)
	}
	return nil
}

// windowLength is how long one opening of w lasts (0 for a window that never
// opens). A window whose end is before its start wraps past midnight.
func windowLength(w scheduler.Window) time.Duration {
	switch {
	case w.EndMin > w.StartMin:
		return time.Duration(w.EndMin-w.StartMin) * time.Minute
	case w.EndMin < w.StartMin:
		return time.Duration(1440-w.StartMin+w.EndMin) * time.Minute
	}
	return 0
}
