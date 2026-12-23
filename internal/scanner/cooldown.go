package scanner

import (
	"fmt"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/config"
	"github.com/maethrillian-mysterium/bulwark/pkg/types"
)

// Deferred reports whether the image cooldown defers this update: it is not
// yet old enough (or its age cannot be measured), so the apply pipeline must
// not touch it. The update is still classified and notified about.
func (r Result) Deferred() bool { return r.CooldownReason != "" }

// effectiveCooldown returns the minimum age for r: the per-container override
// when one is set (it may be shorter than the global value, even 0), else the
// global cooldown.min_age. A value that does not parse yields an error so the
// caller defers (config load already rejects these).
func (s *Scanner) effectiveCooldown(r Result) (time.Duration, error) {
	if r.Override.CooldownSet {
		return r.Override.Cooldown, nil
	}
	if s.Config == nil {
		return 0, nil
	}
	return config.ParseCooldown(s.Config.Cooldown.MinAge)
}

// applyCooldown defers r when its candidate digest is younger than the
// effective cooldown. Age is the time since bulwark first saw the digest
// (Scanner.FirstSeen), never the image's own created timestamp, which the
// publisher controls. It changes only the rationale, never the risk level.
func (s *Scanner) applyCooldown(r *Result, a *types.RiskAssessment) {
	if !r.HasUpdate() {
		return
	}
	minAge, perr := s.effectiveCooldown(*r)
	if perr == nil && minAge <= 0 {
		return
	}
	reason := s.cooldownReason(r, minAge, perr)
	if reason == "" {
		return
	}
	r.CooldownReason = reason
	a.Rationale = "DEFERRED by cooldown: " + reason + ". (" + a.Rationale + ")"
}

func (s *Scanner) cooldownReason(r *Result, minAge time.Duration, perr error) string {
	if perr != nil {
		return "cooldown setting unusable: " + perr.Error()
	}
	if s.FirstSeen == nil {
		return "no data dir: the cooldown cannot be measured"
	}
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	t := now()
	first, err := s.FirstSeen(r.Reference.FullName(), r.RegistryDigest, t)
	if err != nil {
		s.logger().Warn("cooldown: first-seen memory unreadable or unwritable; deferring update",
			"container", r.Container.Name, "err", err)
		return "first-seen memory unreadable or unwritable: " + err.Error()
	}
	note := ""
	if first.After(t) {
		first = t // clock moved back: treat as brand new (defence; the store rewrites it)
		note = " (clock moved back)"
	}
	until := first.Add(minAge)
	if t.Before(until) {
		r.CooldownUntil = until
		return fmt.Sprintf("image first seen %s%s, younger than the %s cooldown; eligible after %s",
			first.UTC().Format(time.RFC3339), note, minAge, until.UTC().Format(time.RFC3339))
	}
	return ""
}
