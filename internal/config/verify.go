package config

import (
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/maethrillian-mysterium/bulwark/internal/cve"
	"github.com/maethrillian-mysterium/bulwark/internal/verify"
)

// Signature verifier backends selectable via verify.signature.verifier.
const (
	// sigVerifierCosign shells out to a pinned cosign binary. Default backend.
	sigVerifierCosign = "cosign"
	// sigVerifierSigstore is the planned sigstore-go bundle backend. It is
	// experimental and rejected at startup until implemented (see the design notes).
	sigVerifierSigstore = "sigstore-go"
)

// VerifyConfig is the deploy-time trust gate. With --apply it is on unless the
// config says `enabled: false` (see ApplyVerifyDefaults); without --apply it is
// only on when the config enables it. When on, an image must clear the enabled
// axes before apply proceeds, and the policy is fail-closed (an axis that
// cannot be evaluated blocks rather than passes). An unset signature mode is
// block; see signatureMode.
type VerifyConfig struct {
	Enabled    bool                   `yaml:"enabled"`
	Signature  VerifySignatureConfig  `yaml:"signature"`
	Provenance VerifyProvenanceConfig `yaml:"provenance"`
	Vuln       VerifyVulnConfig       `yaml:"vuln"`

	// enabledWritten records that the config file wrote verify.enabled, so an
	// explicit `enabled: false` (operator opted out) can be told apart from an
	// unset key (default on with --apply). Set by decodeStrict.
	enabledWritten bool
}

// VerifySignatureConfig configures cosign signature verification.
type VerifySignatureConfig struct {
	Mode       string                 `yaml:"mode"`     // off | warn | block (default block)
	Verifier   string                 `yaml:"verifier"` // cosign (default) | sigstore-go (experimental, not enabled)
	Identities []VerifyIdentityConfig `yaml:"identities"`
	Key        string                 `yaml:"key"`    // path/ref to a public key for keyed verify
	Cosign     VerifyCosignConfig     `yaml:"cosign"` // pinned cosign binary for the cosign backend
}

// VerifyCosignConfig pins the cosign binary the signature axis shells out to,
// so the trust gate verifies against a known-good tool instead of whatever
// cosign happens to be on PATH. Both version and digest are required when the
// signature axis is active (fail-closed: the gate must not trust ambient tools).
// A digest is public integrity metadata, not a secret; it is safe in config.
type VerifyCosignConfig struct {
	Binary  string `yaml:"binary"`  // path to the cosign executable ("" => resolve "cosign" on PATH)
	Version string `yaml:"version"` // expected `cosign version` token, e.g. "2.4.1"
	Digest  string `yaml:"digest"`  // expected sha256 of the binary (bare hex or sha256:-prefixed)
}

// VerifyIdentityConfig is one allowed keyless signer.
type VerifyIdentityConfig struct {
	SAN    string `yaml:"san"`    // regexp matched against the certificate SAN
	Issuer string `yaml:"issuer"` // OIDC issuer to pin (optional but recommended)
}

// VerifyProvenanceConfig configures the trust engine provenance/SBOM axis. It is additive
// and opt-in: inert until the operator sets a mode or a builder_id. Once opted
// in, an unset mode resolves to warn (the design notes, an internal note). A missing SBOM is
// warn-only (an internal note); an empty builder_id is never auto-trusted (an internal note). The
// axis reuses the signature axis's pinned cosign binary.
type VerifyProvenanceConfig struct {
	Mode           string   `yaml:"mode"`            // off | warn | block (warn on a fresh opt-in)
	BuilderID      string   `yaml:"builder_id"`      // trusted builder identity (certificate SAN regexp)
	Issuer         string   `yaml:"issuer"`          // optional OIDC issuer pin for the builder cert
	SourceRepo     string   `yaml:"source_repo"`     // optional source-repo pin (reserved)
	RequireSBOM    bool     `yaml:"require_sbom"`    // also require an SBOM attestation (warn-only if missing)
	PredicateTypes []string `yaml:"predicate_types"` // provenance predicate types (default: slsaprovenance)
}

// VerifyVulnConfig configures the vulnerability axis, reusing the #8 CVE source.
type VerifyVulnConfig struct {
	Mode           string `yaml:"mode"`            // off | warn | block (default block when threshold set)
	BlockThreshold string `yaml:"block_threshold"` // off | high | critical
}

// signatureMode returns the effective signature mode. An UNSET mode resolves
// to block (maintainer decision C: an update auto-applies only when it is
// signed by a trusted identity or a human pinned it). Block with no trusted
// identity or key is valid: no publisher is trusted, so every update waits for
// a human pin. Operators who want observe-only telemetry set "warn" explicitly.
func (c *Config) signatureMode() verify.Mode {
	if strings.TrimSpace(c.Verify.Signature.Mode) == "" {
		return verify.ModeBlock
	}
	m, _ := verify.ParseMode(c.Verify.Signature.Mode)
	return m
}

// provenanceMode returns the effective provenance-axis mode. The axis is
// additive and opt-in: it is ModeOff until the operator sets a mode, a
// builder_id, require_sbom, or predicate_types. Once opted in, an unset mode
// resolves to warn (the design notes progressive enforcement, an internal note).
func (c *Config) provenanceMode() verify.Mode {
	pv := c.Verify.Provenance
	modeSet := strings.TrimSpace(pv.Mode) != ""
	configured := modeSet || strings.TrimSpace(pv.BuilderID) != "" || pv.RequireSBOM || len(pv.PredicateTypes) > 0
	if !configured {
		return verify.ModeOff
	}
	if !modeSet {
		return verify.ModeWarn
	}
	m, _ := verify.ParseMode(pv.Mode)
	return m
}

// signatureVerifierKind returns the effective signature backend token,
// defaulting to cosign when unset.
func (c *Config) signatureVerifierKind() string {
	v := strings.ToLower(strings.TrimSpace(c.Verify.Signature.Verifier))
	if v == "" {
		return sigVerifierCosign
	}
	return v
}

// vulnAxis returns the effective vuln mode and threshold, applying the default
// that a set threshold with an unset mode blocks.
func (c *Config) vulnAxis() (verify.Mode, cve.Severity) {
	thr := parseVerifyThreshold(c.Verify.Vuln.BlockThreshold)
	if thr == cve.SeverityUnknown {
		return verify.ModeOff, cve.SeverityUnknown
	}
	if strings.TrimSpace(c.Verify.Vuln.Mode) == "" {
		return verify.ModeBlock, thr
	}
	m, _ := verify.ParseMode(c.Verify.Vuln.Mode)
	return m, thr
}

// parseVerifyThreshold maps the config token to a severity. Only high/critical
// are valid block thresholds; everything else disables the axis.
func parseVerifyThreshold(s string) cve.Severity {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return cve.SeverityCritical
	case "high":
		return cve.SeverityHigh
	default:
		return cve.SeverityUnknown
	}
}

// validateVerify rejects a malformed verify block at startup so an operator who
// thinks they enabled the trust gate doesn't silently get nothing. No-op when
// verify.enabled is false.
func (c *Config) validateVerify() error {
	if !c.Verify.Enabled {
		return nil
	}
	if _, err := verify.ParseMode(c.Verify.Signature.Mode); err != nil {
		return fmt.Errorf("verify.signature.mode: %w", err)
	}
	if _, err := verify.ParseMode(c.Verify.Vuln.Mode); err != nil {
		return fmt.Errorf("verify.vuln.mode: %w", err)
	}
	if _, err := verify.ParseMode(c.Verify.Provenance.Mode); err != nil {
		return fmt.Errorf("verify.provenance.mode: %w", err)
	}
	// A block-mode provenance axis with a real trusted builder is fail-closed
	// and needs the pinned cosign it shells out to. (An empty builder degrades
	// to warn in VerifyPolicy, so it never reaches this requirement.)
	if c.provenanceMode() == verify.ModeBlock && strings.TrimSpace(c.Verify.Provenance.BuilderID) != "" {
		if err := validateCosignPin(c.Verify.Signature.Cosign); err != nil {
			return fmt.Errorf("verify.provenance (block) needs a pinned cosign: %w", err)
		}
	}
	switch strings.ToLower(strings.TrimSpace(c.Verify.Vuln.BlockThreshold)) {
	case "", "off", "high", "critical":
	default:
		return fmt.Errorf("verify.vuln.block_threshold %q is not off/high/critical", c.Verify.Vuln.BlockThreshold)
	}

	sigMode := c.signatureMode()
	if sigMode != verify.ModeOff {
		// Any identity that IS listed must carry a SAN, in either mode.
		for i, id := range c.Verify.Signature.Identities {
			if strings.TrimSpace(id.SAN) == "" {
				return fmt.Errorf("verify.signature.identities[%d].san must not be empty", i)
			}
		}
		// block mode with a trust anchor (identity or key) must name a
		// pinned verifier: the gate never trusts ambient tooling. block with
		// NO anchor is valid and fail-closed: no image can pass the axis, so
		// nothing auto-applies unless a human pinned (approved) its digest.
		// warn mode is observe-only, valid with no anchor and no cosign pin.
		if sigMode == verify.ModeBlock && c.signatureAnchored() {
			if err := c.validateSignatureVerifier(); err != nil {
				return err
			}
		}
	}

	vulnMode, _ := c.vulnAxis()
	if sigMode == verify.ModeOff && c.provenanceMode() == verify.ModeOff && vulnMode == verify.ModeOff {
		return fmt.Errorf("verify.enabled=true but none of the signature, provenance, or vuln axes is active")
	}
	return nil
}

// cveReportDirConfigured reports whether a CVE report source can be built
// (mirrors buildCVESource: security on and a report_dir for the chosen type).
func (c *Config) cveReportDirConfigured() bool {
	if !c.Security.Enabled {
		return false
	}
	s := c.Security.CVESource
	var dir string
	switch strings.ToLower(strings.TrimSpace(s.Type)) {
	case "", "trivy":
		dir = s.Trivy.ReportDir
	case "grype":
		dir = s.Grype.ReportDir
	case "docker-scout":
		dir = s.DockerScout.ReportDir
	case "registry":
		dir = s.Registry.ReportDir
	}
	return strings.TrimSpace(dir) != ""
}

// signatureAnchored reports whether the signature axis has anything to verify
// against: at least one trusted identity or a public key.
func (c *Config) signatureAnchored() bool {
	return len(c.Verify.Signature.Identities) > 0 || strings.TrimSpace(c.Verify.Signature.Key) != ""
}

// validateSignatureVerifier enforces backend selection and, for cosign, the
// mandatory binary pin. Called only when the signature axis is active.
func (c *Config) validateSignatureVerifier() error {
	switch c.signatureVerifierKind() {
	case sigVerifierCosign:
		return validateCosignPin(c.Verify.Signature.Cosign)
	case sigVerifierSigstore:
		return fmt.Errorf("verify.signature.verifier %q is experimental and not enabled in this build; use %q (see docs/verify-gate.md and docs/design/decision-signature-verifier.md)", sigVerifierSigstore, sigVerifierCosign)
	default:
		return fmt.Errorf("verify.signature.verifier %q is not recognised (want %q or %q)", c.Verify.Signature.Verifier, sigVerifierCosign, sigVerifierSigstore)
	}
}

// validateCosignPin requires both a version and a sha256 digest so the gate
// verifies against a known-good binary and never trusts ambient tooling.
func validateCosignPin(cc VerifyCosignConfig) error {
	ver := strings.TrimSpace(cc.Version)
	dig := normalizeCosignDigest(cc.Digest)
	if ver == "" || dig == "" {
		return fmt.Errorf("verify.signature.cosign: both version and digest (sha256) must be pinned when the signature axis is active — the gate must not trust ambient cosign tooling")
	}
	if !isSHA256Hex(dig) {
		return fmt.Errorf("verify.signature.cosign.digest must be a sha256 hex string (64 hex chars, optionally sha256:-prefixed)")
	}
	return nil
}

// normalizeCosignDigest lowercases and strips an optional "sha256:" prefix.
func normalizeCosignDigest(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	return strings.TrimPrefix(s, "sha256:")
}

// isSHA256Hex reports whether s is exactly 64 lowercase hex characters.
func isSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, r := range s {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
			return false
		}
	}
	return true
}

// VerifyPolicy converts the validated config into a runtime verify.Policy. Call
// Validate first; VerifyPolicy assumes well-formed input and applies the
// fail-closed defaults.
func (c *Config) VerifyPolicy() verify.Policy {
	pol := verify.Policy{Enabled: c.Verify.Enabled}
	if !c.Verify.Enabled {
		return pol
	}
	sp := verify.SignaturePolicy{Mode: c.signatureMode(), Key: strings.TrimSpace(c.Verify.Signature.Key)}
	for _, id := range c.Verify.Signature.Identities {
		sp.Identities = append(sp.Identities, verify.Identity{
			SANRegexp: strings.TrimSpace(id.SAN),
			Issuer:    strings.TrimSpace(id.Issuer),
		})
	}
	pol.Signature = sp
	if pmode := c.provenanceMode(); pmode != verify.ModeOff {
		builder := strings.TrimSpace(c.Verify.Provenance.BuilderID)
		// an internal note: an empty builder set can never pass; degrade block -> warn so it
		// never halts the fleet on an unpopulated trust set (never auto-trust).
		if pmode == verify.ModeBlock && builder == "" {
			pmode = verify.ModeWarn
		}
		pol.Provenance = verify.ProvenancePolicy{
			Mode:             pmode,
			BuilderIDRegexp:  builder,
			Issuer:           strings.TrimSpace(c.Verify.Provenance.Issuer),
			SourceRepoRegexp: strings.TrimSpace(c.Verify.Provenance.SourceRepo),
			RequireSBOM:      c.Verify.Provenance.RequireSBOM,
			PredicateTypes:   c.Verify.Provenance.PredicateTypes,
		}
	}
	vmode, thr := c.vulnAxis()
	pol.Vuln = verify.VulnPolicy{Mode: vmode, BlockThreshold: thr}
	return pol
}

// SignatureVerifier builds the configured signature verifier, or nil when the
// signature axis is off or has no trust anchor (nothing could verify, so the
// gate reports the axis as unverifiable without shelling out). Assumes
// validateVerify has already accepted the config; it still returns an error for
// an unusable backend so a wiring mistake fails closed rather than panicking.
func (c *Config) SignatureVerifier() (verify.SignatureVerifier, error) {
	if !c.Verify.Enabled || c.signatureMode() == verify.ModeOff || !c.signatureAnchored() {
		return nil, nil
	}
	switch c.signatureVerifierKind() {
	case sigVerifierCosign:
		return &verify.CosignVerifier{
			Bin:     strings.TrimSpace(c.Verify.Signature.Cosign.Binary),
			Version: strings.TrimSpace(c.Verify.Signature.Cosign.Version),
			Digest:  normalizeCosignDigest(c.Verify.Signature.Cosign.Digest),
		}, nil
	case sigVerifierSigstore:
		return nil, fmt.Errorf("verify.signature.verifier %q is experimental and not enabled", sigVerifierSigstore)
	default:
		return nil, fmt.Errorf("verify.signature.verifier %q is not recognised", c.Verify.Signature.Verifier)
	}
}

// ProvenanceVerifier builds the configured provenance verifier, or nil when the
// provenance axis is off. It reuses the signature axis's pinned cosign binary so
// both axes verify against the same known-good tool. Assumes validateVerify has
// accepted the config.
func (c *Config) ProvenanceVerifier() (verify.ProvenanceVerifier, error) {
	if !c.Verify.Enabled || c.provenanceMode() == verify.ModeOff {
		return nil, nil
	}
	return &verify.CosignProvenanceVerifier{Cosign: &verify.CosignVerifier{
		Bin:     strings.TrimSpace(c.Verify.Signature.Cosign.Binary),
		Version: strings.TrimSpace(c.Verify.Signature.Cosign.Version),
		Digest:  normalizeCosignDigest(c.Verify.Signature.Cosign.Digest),
	}}, nil
}

// VerifyWarnings returns non-fatal advisories about the verify config that the
// daemon logs at startup. Currently: the internal note provenance block->warn degrade
// (a block-mode provenance axis with an empty builder_id can never pass, so
// VerifyPolicy silently downgrades it to warn — surface that to the operator).
func (c *Config) VerifyWarnings() []string {
	if !c.Verify.Enabled {
		return nil
	}
	var w []string
	if c.signatureMode() == verify.ModeBlock && !c.signatureAnchored() {
		w = append(w, "verify.signature: mode=block with no identities or key trusts no publisher; every update stays REVIEW until a human approves (pins) its digest")
	}
	if vm, _ := c.vulnAxis(); vm != verify.ModeBlock {
		w = append(w, "verify.vuln: no blocking vulnerability scan configured, so NOTHING will auto-apply (approved or not) and --apply only notifies; set verify.vuln.block_threshold and security.cve_source to scan every update")
	} else if !c.cveReportDirConfigured() {
		w = append(w, "verify.vuln: block_threshold is set but no CVE source is configured (security.enabled: true and security.cve_source.<type>.report_dir), so every update is blocked as unscanned")
	}
	if c.provenanceMode() == verify.ModeBlock && strings.TrimSpace(c.Verify.Provenance.BuilderID) == "" {
		w = append(w, "verify.provenance: mode=block with an empty builder_id cannot pass and was degraded to warn; populate builder_id to enforce (an internal note)")
	}
	return w
}

// ApplyVerifyDefaults turns the trust gate on for an --apply run unless the
// config explicitly opted out with `verify.enabled: false` (maintainer
// decision C: scan every update before it can auto-apply). It then validates
// the now-active verify block, so a malformed block that was inert while
// verify was off fails startup instead of silently passing.
//
// It returns a non-empty warning when --apply runs with verify explicitly off:
// nothing is scanned, so nothing auto-applies (approved or not).
// Without --apply it changes nothing.
func (c *Config) ApplyVerifyDefaults(apply bool) (warning string, err error) {
	if !apply {
		return "", nil
	}
	if !c.Verify.Enabled {
		if c.Verify.enabledWritten {
			return "verify.enabled is false while --apply is set: no update is scanned, so NOTHING will auto-apply (approved or not); --apply only notifies. Remove `verify.enabled: false` and configure a blocking vulnerability scan to auto-apply.", nil
		}
		c.Verify.Enabled = true
	}
	if err := c.validateVerify(); err != nil {
		return "", fmt.Errorf("verify (on by default with --apply; set verify.enabled: false to opt out): %w", err)
	}
	return "", nil
}

// markVerifyEnabledWritten records whether the parsed YAML document wrote an
// explicit boolean `verify.enabled: false` (or true). Only a real boolean
// counts: a blank value, `null`, or an env token that expanded to nothing is
// read as unset, which turns verification ON under --apply (fail closed). A
// merge key that hides the write is read as unset too, for the same reason.
func (c *Config) markVerifyEnabledWritten(doc *yaml.Node) {
	n := mappingValue(doc, "verify", "enabled")
	c.Verify.enabledWritten = n != nil && n.Kind == yaml.ScalarNode && n.ShortTag() == "!!bool"
}

// mappingValue returns the YAML node at the nested mapping keys in path, e.g.
// ("verify", "enabled"), or nil when any key is missing.
func mappingValue(n *yaml.Node, path ...string) *yaml.Node {
	if n != nil && n.Kind == yaml.DocumentNode {
		if len(n.Content) == 0 {
			return nil
		}
		n = n.Content[0]
	}
	for _, key := range path {
		if n == nil || n.Kind != yaml.MappingNode {
			return nil
		}
		var next *yaml.Node
		for i := 0; i+1 < len(n.Content); i += 2 {
			if n.Content[i].Value == key {
				next = n.Content[i+1]
				break
			}
		}
		n = next
	}
	return n
}
