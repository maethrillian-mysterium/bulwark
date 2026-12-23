package verify

import (
	"strings"
	"time"

	"github.com/maethrillian-mysterium/bulwark/pkg/types"
)

// Break-glass is expressed as container labels so a deliberate, one-off deploy
// of an otherwise-blocked image is easy to authorize — but never silent and
// never open-ended. Every honored override is stamped into the append-only
// audit log and counted in /metrics.
//
// Trust boundary: the gate only sees labels the operator set. The scanner
// strips bulwark.* labels baked into the image by its publisher before any
// caller builds an Input (docker.OperatorLabels), so an image can never
// authorize its own way past a block-mode gate. It also drops a break-glass
// the operator has not recorded with "bulwark labels trust"
// (docker.RecordedLabels), because one copied from an earlier image by
// another tool would otherwise look operator-set.
const (
	// LabelBreakGlass carries the human reason for the override. A non-empty
	// value is required to activate break-glass.
	LabelBreakGlass = "bulwark.verify.break-glass"
	// LabelBreakGlassExpires bounds the override with an RFC3339 timestamp.
	// It is REQUIRED: a break-glass without an expiry, or with a past,
	// unparseable or too-distant one (beyond types.MaxBreakGlassWindow), is
	// not honored (fail-closed).
	LabelBreakGlassExpires = "bulwark.verify.break-glass-expires"
)

// BreakGlass describes a parsed break-glass override.
type BreakGlass struct {
	Reason  string
	Expires time.Time // the (required) expiry; zero only when not honored
	Expired bool      // true when the expiry is in the past or unparseable
	// TooFar is true when the expiry lies beyond types.MaxBreakGlassWindow.
	TooFar bool
	// NoExpiry is true when a reason was given without the required expiry.
	NoExpiry bool
}

// parseBreakGlass reads the break-glass labels. ok is true only when a
// non-empty reason is present AND an expiry is set AND that expiry is in the
// future relative to now, no further ahead than types.MaxBreakGlassWindow.
// A too-distant expiry yields ok=false with TooFar=true. A missing expiry yields ok=false with NoExpiry=true;
// a past (or unparseable) one yields ok=false with Expired=true, so callers can
// say why the override was refused rather than silently blocking.
func parseBreakGlass(labels map[string]string, now time.Time) (bg BreakGlass, ok bool) {
	reason := strings.TrimSpace(labels[LabelBreakGlass])
	if reason == "" {
		return BreakGlass{}, false
	}
	bg.Reason = reason
	raw := strings.TrimSpace(labels[LabelBreakGlassExpires])
	if raw == "" {
		bg.NoExpiry = true
		return bg, false
	}
	exp, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		bg.Expired = true
		return bg, false
	}
	bg.Expires = exp
	if !now.Before(exp) {
		bg.Expired = true
		return bg, false
	}
	if exp.After(now.Add(types.MaxBreakGlassWindow)) {
		bg.TooFar = true
		return bg, false
	}
	return bg, true
}
