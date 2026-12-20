package verify

import (
	"context"
	"fmt"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/cve"
	"github.com/maethrillian-mysterium/bulwark/pkg/types"
)

// Gate is the deploy-time trust engine. It composes the signature and
// vulnerability axes into a single Verdict for one candidate image.
type Gate struct {
	Policy     Policy
	Signature  SignatureVerifier  // nil => signature axis cannot be evaluated
	Provenance ProvenanceVerifier // nil => provenance axis cannot be evaluated
	Vulns      cve.Source         // nil => vulnerability axis cannot be evaluated
	Now        func() time.Time   // injectable clock; nil => time.Now
}

// Input is one image about to be applied.
type Input struct {
	PinnedRef string // digest-pinned reference the daemon will deploy
	// Labels are the container's operator-set labels (break-glass lives
	// here). The scanner builds them: image-baked bulwark.* labels are
	// dropped (docker.OperatorLabels), and so is any break-glass whose value
	// the operator has not recorded in the config store
	// (docker.RecordedLabels), so a break-glass inherited from an earlier
	// image never reaches the gate. Callers must not pass raw Docker labels.
	Labels map[string]string
}

// Evaluate runs the enabled axes and returns a Verdict.
//
// It is fail-closed: in ModeBlock, an axis that cannot be evaluated (verifier or
// source error, or a nil dependency) is treated as a failure, not a pass. A
// valid break-glass label converts a would-be block into an audited
// DecisionBreakGlass. When verify is disabled, every image is allowed with no
// behavior change.
func (g Gate) Evaluate(ctx context.Context, in Input) Verdict {
	now := time.Now
	if g.Now != nil {
		now = g.Now
	}

	if !g.Policy.Enabled {
		return Verdict{Decision: DecisionAllow, Reasons: []string{"verify disabled"}}
	}

	v := Verdict{Decision: DecisionAllow}
	blocking := false
	warning := false

	// --- signature axis ---
	if sp := g.Policy.Signature; sp.Mode != ModeOff {
		var sr SignatureResult
		if g.Signature == nil {
			sr = SignatureResult{Evaluated: true, Err: fmt.Errorf("no signature verifier configured")}
		} else {
			sr = g.Signature.Verify(ctx, in.PinnedRef, sp)
		}
		v.Signature = sr
		if sr.Err != nil || !sr.Verified {
			reason := "signature: untrusted or unsigned"
			if sr.Err != nil {
				reason = "signature: unable to verify (" + sr.Err.Error() + ")"
			}
			v.Reasons = append(v.Reasons, reason)
			switch sp.Mode {
			case ModeBlock:
				blocking = true
			case ModeWarn:
				warning = true
			}
		} else {
			v.Reasons = append(v.Reasons, "signature: trusted")
		}
	}

	// --- provenance axis (the trust engine: SLSA provenance / SBOM attestation) ---
	if pp := g.Policy.Provenance; pp.enabled() {
		var pr ProvenanceResult
		if g.Provenance == nil {
			pr = ProvenanceResult{Evaluated: true, Err: fmt.Errorf("no provenance verifier configured")}
		} else {
			pr = g.Provenance.VerifyProvenance(ctx, in.PinnedRef, pp)
		}
		v.Provenance = pr
		if pr.Err != nil || !pr.Verified {
			reason := "provenance: untrusted or missing attestation"
			if pr.Err != nil {
				reason = "provenance: unable to verify (" + pr.Err.Error() + ")"
			}
			v.Reasons = append(v.Reasons, reason)
			switch pp.Mode {
			case ModeBlock:
				blocking = true
			case ModeWarn:
				warning = true
			}
		} else {
			v.Reasons = append(v.Reasons, "provenance: trusted builder")
			// SBOM is warn-only (an internal note): a required-but-absent SBOM never blocks.
			if pp.RequireSBOM && pr.SBOMChecked && !pr.HasSBOM {
				v.Reasons = append(v.Reasons, "provenance: SBOM attestation missing (warn-only)")
				warning = true
			}
		}
	}

	// --- vulnerability axis ---
	if vp := g.Policy.Vuln; vp.enabled() {
		vr := VulnResult{Evaluated: true, Threshold: vp.BlockThreshold}
		if g.Vulns == nil {
			vr.Err = fmt.Errorf("no vulnerability source configured")
		} else if vulns, err := g.Vulns.Vulns(ctx, in.PinnedRef); err != nil {
			vr.Err = err
		} else {
			for _, vu := range vulns {
				// Fail closed on an ungradable finding: a KNOWN vulnerability whose
				// severity could not be determined (SeverityUnknown, e.g. an OSV advisory
				// carrying only a CVSS vector) is treated as blocking — the image IS
				// affected; we must not pass it just because we cannot grade it.
				if vu.Severity >= vp.BlockThreshold || vu.Severity == cve.SeverityUnknown {
					vr.Blocking = append(vr.Blocking, vu)
					if vu.Severity > vr.Highest {
						vr.Highest = vu.Severity
					}
				} else {
					vr.BelowThreshold++
				}
			}
		}
		v.Vuln = vr
		if vr.Err != nil || len(vr.Blocking) > 0 {
			var reason string
			if vr.Err != nil {
				reason = "vulnerability: unable to scan (" + vr.Err.Error() + ")"
			} else if vr.Highest == cve.SeverityUnknown {
				// Block driven solely by ungradable (Unknown-severity) findings:
				// report it as such rather than a misleading severity band (#63).
				reason = fmt.Sprintf("vulnerability: %d ungradable finding(s) - blocked (fail-closed)",
					len(vr.Blocking))
			} else {
				reason = fmt.Sprintf("vulnerability: %d at/above %s (highest %s)",
					len(vr.Blocking), vp.BlockThreshold, vr.Highest)
			}
			v.Reasons = append(v.Reasons, reason)
			switch vp.Mode {
			case ModeBlock:
				blocking = true
			case ModeWarn:
				warning = true
			}
		} else {
			v.Reasons = append(v.Reasons, "vulnerability: clean")
		}
	}

	// A break-glass accepts a KNOWN risk: a named signature, provenance or
	// vulnerability failure the operator has looked at. A vulnerability axis
	// that could not scan this digest (no source, no report, an unreadable or
	// empty report) is not a known risk; nobody knows what the image
	// contains. Break-glass never covers it, whatever the axis mode and for
	// any caller of the gate (deploy-time gate, verify-before-pull, admit).
	vulnUnscanned := v.Vuln.Evaluated && v.Vuln.Err != nil

	// --- combine (block > break-glass > warn > allow) ---
	switch {
	case blocking:
		bg, ok := parseBreakGlass(in.Labels, now())
		if ok && vulnUnscanned {
			v.Decision = DecisionBlock
			v.Reasons = append(v.Reasons, "break-glass not honoured: the vulnerability scan did not run on this digest (break-glass covers a known risk, never an unscanned image)")
		} else if ok {
			v.BreakGlass = &bg
			v.Decision = DecisionBreakGlass
			v.Reasons = append(v.Reasons, "break-glass override: "+bg.Reason+" (expires "+bg.Expires.Format(time.RFC3339)+")")
		} else {
			v.Decision = DecisionBlock
			switch {
			case bg.NoExpiry:
				v.Reasons = append(v.Reasons, "break-glass present but has no "+LabelBreakGlassExpires+" — blocking")
			case bg.TooFar:
				v.Reasons = append(v.Reasons, fmt.Sprintf("break-glass expiry is more than %d days ahead — blocking", int(types.MaxBreakGlassWindow.Hours()/24)))
			case bg.Reason != "" && bg.Expired:
				v.Reasons = append(v.Reasons, "break-glass present but expired — blocking")
			}
		}
	case warning:
		v.Decision = DecisionWarn
	default:
		v.Decision = DecisionAllow
	}
	return v
}
