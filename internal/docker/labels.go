package docker

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/maethrillian-mysterium/bulwark/pkg/types"
)

// Bulwark labels follow the convention "bulwark.<key>". Only labels that have
// a consumer are accepted. Anything else under the bulwark.* prefix (a typo, or
// a label for a feature that is not implemented yet) is reported in Problems so
// the scanner can fail closed for that container: nothing advertised is ever
// silently ignored.
//
// Accepted labels and their consumers:
//
//	bulwark.enable            scanner (opt-out; required =true in opt-in mode)
//	bulwark.monitor-only      scanner + apply gate (scan and notify, never apply)
//	bulwark.depends-on        apply ordering (scanner.SortByDependencies)
//	bulwark.risk              scanner (ratchets risk up only)
//	bulwark.hook.pre-update   apply pipeline (cmd/bulwark/apply.go)
//	bulwark.hook.post-update  apply pipeline
//	bulwark.hook.rollback     apply pipeline
//	bulwark.health.timeout    updater (per-container health wait)
//	bulwark.snapshot.dataset  apply pipeline (configstore.ComputeEffectiveSnapshot)
//	bulwark.snapshot.auto     apply pipeline
//	bulwark.verify.break-glass          verify gate (internal/verify/breakglass.go)
//	bulwark.verify.break-glass-expires  verify gate (required with break-glass)
//
// Trust boundary: a bulwark.* label is an operator instruction, so only the
// operator may set it. Docker merges an image's own LABELs into each container
// created from it, so a publisher could otherwise bake in a break-glass, a hook
// path, a snapshot target or an opt-in. The scanner therefore runs
// OperatorLabels before ParseLabels or any other consumer sees a container's
// labels. The only image-baked label honoured is bulwark.risk, which can only
// ratchet risk up. A trust label (IsTrustLabel) must then also match the
// operator's record in the config store (RecordedLabels), because a label an
// older tool copied from an earlier image no longer matches the current image
// and would otherwise pass as operator-set.
const labelPrefix = "bulwark."

// imageMayAsk reports whether an image is allowed to set bulwark.* label k for
// itself. Only bulwark.risk qualifies: it only ever ratchets risk UP, never
// down. Everything else (hooks, snapshot targets, break-glass, health
// timeouts, opt-in and opt-out) is the operator's alone.
func imageMayAsk(k string) bool {
	return k == labelPrefix+"risk"
}

// holdWhenImageBaked reports whether dropping image-baked label k=v would
// silently skip a step the operator may be relying on: a hook (for example a
// pre-update backup), a snapshot, an opt-out, or monitor-only. Such a container is held from
// auto-apply instead of being updated without the step, but it is still
// scanned and notified about, so a publisher cannot hide its image from
// bulwark's alerts either.
func holdWhenImageBaked(k, v string) bool {
	switch {
	case strings.HasPrefix(k, labelPrefix+"hook."), strings.HasPrefix(k, labelPrefix+"snapshot."):
		return true
	case k == labelPrefix+"enable":
		b, ok := parseBoolStrict(v)
		return ok && !b
	case k == labelPrefix+"monitor-only":
		// The operator may have set the same value the image bakes in; dropping
		// it would let the container be applied after all. Hold instead.
		b, ok := parseBoolStrict(v)
		return !ok || b
	}
	return false
}

// LabelSource is the result of OperatorLabels.
type LabelSource struct {
	// Labels is a copy of the container's labels without the image-baked
	// bulwark.* labels. Non-bulwark labels pass through untouched.
	Labels map[string]string
	// Removed lists the image-baked bulwark.* keys that were dropped, sorted.
	Removed []string
	// Problems holds one message per dropped label whose absence would skip
	// a safety step (see holdWhenImageBaked). Non-empty means hold.
	Problems []string
}

// OperatorLabels separates the operator's bulwark.* labels from the ones the
// container's running image baked in.
//
// A bulwark.* label is treated as image-baked, and removed, when imageLabels
// carries the same key with the same value: the container cannot be shown to
// have set it. When the values differ, the container's value can only have
// been supplied when the container was created (compose labels or docker run
// --label), so it is the operator's and is kept. An operator who wants no
// hook where the image names one sets the label to "" on the container.
//
// imageLabels must be the labels of the image the container actually runs
// (its ImageID), not of the update candidate. The updater removes Removed from
// the recreated container (ApplyOptions.DropLabels) so a label one image baked
// in is never carried forward as an explicit label onto the next image.
func OperatorLabels(containerLabels, imageLabels map[string]string) LabelSource {
	out := LabelSource{Labels: make(map[string]string, len(containerLabels))}
	for k, v := range containerLabels {
		if strings.HasPrefix(k, labelPrefix) && !imageMayAsk(k) {
			if iv, ok := imageLabels[k]; ok && iv == v {
				out.Removed = append(out.Removed, k)
				continue
			}
		}
		out.Labels[k] = v
	}
	sort.Strings(out.Removed)
	for _, k := range out.Removed {
		if k == labelPrefix+"monitor-only" && holdWhenImageBaked(k, containerLabels[k]) {
			out.Problems = append(out.Problems, fmt.Sprintf(
				"%s is baked into the image and ignored (only the operator may set it); to monitor this container set it on the container with a different spelling of the same value (for example \"yes\" for a baked \"true\")",
				k))
		} else if holdWhenImageBaked(k, containerLabels[k]) {
			out.Problems = append(out.Problems, fmt.Sprintf(
				"%s is baked into the image and ignored (only the operator may set it); set it on the container to a different value, or \"\" for none (a matching overrides.containers hook still applies)",
				k))
		}
	}
	return out
}

// IsTrustLabel reports whether k is a trust label: one that grants something
// (a break-glass past the verify gate, a hook that runs as bulwark, a snapshot
// target, an opt-in or opt-out) and is therefore honoured only when the
// operator recorded it through bulwark's own channel (see RecordedLabels).
// bulwark.risk (it can only raise risk) and bulwark.health.timeout (a wait
// bound, not a grant) are not trust labels.
func IsTrustLabel(k string) bool {
	switch {
	case k == labelPrefix+"enable",
		k == labelPrefix+"verify.break-glass",
		k == labelPrefix+"verify.break-glass-expires",
		strings.HasPrefix(k, labelPrefix+"hook."),
		strings.HasPrefix(k, labelPrefix+"snapshot."):
		return true
	}
	return false
}

// knownTrustLabel reports whether k is one of the trust labels bulwark
// consumes (as opposed to an unknown key under a trust prefix).
func knownTrustLabel(k string) bool {
	switch strings.TrimPrefix(k, labelPrefix) {
	case "enable", "verify.break-glass", "verify.break-glass-expires",
		"hook.pre-update", "hook.post-update", "hook.rollback",
		"snapshot.dataset", "snapshot.auto":
		return true
	}
	return false
}

// RecordedLabels drops every non-empty trust label (IsTrustLabel) whose value
// the operator has not recorded for this container, and reports the ones
// whose absence must hold the container.
//
// Why a record and not just OperatorLabels: OperatorLabels can only compare a
// container label with the image the container runs NOW. A label copied from
// an EARLIER image (by an older bulwark, Watchtower or a Portainer recreate)
// differs from the current image and so looks operator-set. Nothing on the
// container can prove who set it, so the proof lives outside it: the operator
// records each trust label in bulwark's config store ("bulwark labels trust"),
// and a label is honoured only while its value matches that record exactly.
// An image cannot write the record.
//
// recorded is the record for this container (key to value). nil or empty
// means nothing is recorded, so every non-empty trust label is dropped: an
// upgrade from a release without records never silently trusts what is
// already on the container. An empty label value grants nothing (it is how
// an operator blanks a value) and passes without a record.
//
// Every dropped label holds the container except bulwark.enable=true, which
// grants nothing in opt-out mode: a dropped hook or snapshot would skip a
// step, a dropped opt-out would update a container the operator may have
// excluded, and a dropped break-glass would leave the operator wondering why
// the gate still blocks.
func RecordedLabels(labels, recorded map[string]string) LabelSource {
	out := LabelSource{Labels: make(map[string]string, len(labels))}
	for k, v := range labels {
		if IsTrustLabel(k) && v != "" {
			if rv, ok := recorded[k]; !ok || rv != v {
				out.Removed = append(out.Removed, k)
				continue
			}
		}
		out.Labels[k] = v
	}
	sort.Strings(out.Removed)
	for _, k := range out.Removed {
		if k == labelPrefix+"enable" {
			if b, ok := parseBoolStrict(labels[k]); ok && b {
				continue
			}
		}
		// The value is deliberately left out: it may come from an image
		// and must not be echoed into a notification or a command line.
		// An unknown key under a trust prefix may come from an image too, so
		// it gets no suggested command and is only shown %q-quoted (escaped,
		// never pasted into a command line) so the operator can find it.
		if knownTrustLabel(k) {
			out.Problems = append(out.Problems, fmt.Sprintf(
				"%s is not recorded as operator-set and is ignored; check its value (docker inspect) and record it with \"bulwark labels trust --data-dir <dir> <container> %s=<value>\", or remove it",
				k, k))
		} else {
			out.Problems = append(out.Problems, fmt.Sprintf(
				"%q is not a recognized bulwark label and is not recorded as operator-set; remove it", k))
		}
	}
	return out
}

// GatedLabels returns the sorted bulwark.* keys on labels that only the
// operator may set (everything under the prefix that imageMayAsk refuses).
// The scanner uses it to hold a container whose label source cannot be
// established because its image could not be inspected.
func GatedLabels(labels map[string]string) []string {
	var out []string
	for k := range labels {
		if strings.HasPrefix(k, labelPrefix) && !imageMayAsk(k) {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// LabelOverrides is the parsed view of a container's bulwark.* labels.
type LabelOverrides struct {
	// Enabled is true unless an explicit "bulwark.enable=false" label exists.
	// Bulwark's default policy is opt-out: containers participate by default.
	Enabled bool

	// OptedIn is true only when a valid "bulwark.enable=true" label exists.
	// Opt-in mode (config label_mode) manages a container only when this is
	// set; an absent or unparseable label never opts a container in.
	OptedIn bool

	// MonitorOnly is true when "bulwark.monitor-only" is truthy: the
	// container is scanned and notified about but never applied.
	MonitorOnly bool

	// DependsOn lists the names from "bulwark.depends-on" (comma separated):
	// containers or compose services that must be applied before this one.
	DependsOn []string

	// RiskOverride is the parsed value of "bulwark.risk", or RiskUnknown if
	// the label is absent or unparseable.
	RiskOverride types.RiskLevel

	// PreUpdateHook / PostUpdateHook / RollbackHook are command paths from
	// the bulwark.hook.* labels.
	PreUpdateHook  string
	PostUpdateHook string
	RollbackHook   string

	// HealthTimeout is the parsed value of "bulwark.health.timeout" (e.g.
	// "300s"), or 0 when the label is absent. An unparseable or non-positive
	// value, or one outside 1s..1h, is reported in Problems.
	HealthTimeout time.Duration

	// SnapshotDataset is the value of "bulwark.snapshot.dataset".
	SnapshotDataset string

	// SnapshotAuto is true when "bulwark.snapshot.auto" is set to a
	// truthy value. Tells the apply pipeline to infer the snapshot
	// target from the container's bind mounts + host mount table when
	// SnapshotDataset is empty. Explicit SnapshotDataset always wins.
	SnapshotAuto bool

	// Problems lists every bulwark.* label that cannot be honoured: unknown
	// or not-implemented keys, and known keys with an invalid value. Each
	// entry is a human-readable message naming the offending label. A
	// non-empty list means the container must not be acted on.
	Problems []string
}

// ParseLabels extracts bulwark.* overrides from a container's labels. The
// returned LabelOverrides is always populated; callers don't need a nil check.
func ParseLabels(labels map[string]string) LabelOverrides {
	out := LabelOverrides{Enabled: true}
	keys := make([]string, 0, len(labels))
	for k := range labels {
		if strings.HasPrefix(k, labelPrefix) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys) // deterministic Problems order
	for _, k := range keys {
		v := labels[k]
		key := strings.TrimPrefix(k, labelPrefix)
		switch key {
		case "enable":
			b, ok := parseBoolStrict(v)
			if !ok {
				out.problem("%s=%q is not a boolean (true/false)", k, v)
				break
			}
			out.Enabled = b
			out.OptedIn = b
		case "monitor-only":
			b, ok := parseBoolStrict(v)
			if !ok {
				out.problem("%s=%q is not a boolean (true/false)", k, v)
				break
			}
			out.MonitorOnly = b
		case "depends-on":
			names, err := parseDependsOn(v)
			if err != nil {
				out.problem("%s=%q: %v", k, v, err)
				break
			}
			out.DependsOn = names
		case "risk":
			lvl := types.ParseRiskLevel(v)
			if lvl == types.RiskUnknown {
				out.problem("%s=%q is not safe/review/breaking", k, v)
				break
			}
			out.RiskOverride = lvl
		case "hook.pre-update":
			out.PreUpdateHook = v
		case "hook.post-update":
			out.PostUpdateHook = v
		case "hook.rollback":
			out.RollbackHook = v
		case "health.timeout":
			d, err := time.ParseDuration(strings.TrimSpace(v))
			if err != nil || d < types.MinHealthTimeout || d > types.MaxHealthTimeout {
				out.problem("%s=%q is not a duration between %s and %s (e.g. 300s)", k, v, types.MinHealthTimeout, types.MaxHealthTimeout)
				break
			}
			out.HealthTimeout = d
		case "verify.break-glass":
			// Consumed by the verify gate (internal/verify/breakglass.go),
			// which reads the raw labels and re-checks validity at decision
			// time (fail-closed). Here a break-glass that could never be
			// honoured is reported (and the container held) so the operator
			// sees it at once: it must carry an RFC3339 expiry. An expiry that has
			// merely passed is a normal end of life, not a problem.
			// An empty value is "no break-glass" (an operator may set it to
			// blank out a value), not a problem.
			if strings.TrimSpace(v) == "" {
				break
			}
			if strings.TrimSpace(labels[labelPrefix+"verify.break-glass-expires"]) == "" {
				out.problem("%s is set without %sverify.break-glass-expires; break-glass must expire", k, labelPrefix)
			}
		case "verify.break-glass-expires":
			reason := strings.TrimSpace(labels[labelPrefix+"verify.break-glass"])
			if strings.TrimSpace(v) == "" && reason == "" {
				break // both blanked: no break-glass
			}
			exp, err := time.Parse(time.RFC3339, strings.TrimSpace(v))
			if err != nil {
				out.problem("%s=%q is not an RFC3339 timestamp (e.g. 2026-01-02T15:04:05Z)", k, v)
				break
			}
			if exp.After(time.Now().Add(types.MaxBreakGlassWindow)) {
				out.problem("%s=%q is more than %d days ahead; break-glass is time-boxed", k, v, int(types.MaxBreakGlassWindow.Hours()/24))
				break
			}
			if reason == "" {
				out.problem("%s is set without %sverify.break-glass (the reason)", k, labelPrefix)
			}
		case "snapshot.dataset":
			if strings.TrimSpace(v) == "" {
				break // "" = no explicit dataset (also how an operator blanks an image's)
			}
			if err := types.ValidateSnapshotTarget(strings.TrimSpace(v)); err != nil {
				out.problem("%s: %v", k, err)
				break
			}
			out.SnapshotDataset = v
		case "snapshot.auto":
			b, ok := parseBoolStrict(v)
			if !ok {
				out.problem("%s=%q is not a boolean (true/false)", k, v)
				break
			}
			out.SnapshotAuto = b
		default:
			out.problem("%s is not a recognized label (unknown, or not implemented yet)", k)
		}
	}
	return out
}

func (o *LabelOverrides) problem(format string, args ...any) {
	o.Problems = append(o.Problems, fmt.Sprintf(format, args...))
}

// maxDependsOn bounds one bulwark.depends-on label so a hostile or mistaken
// value cannot make the apply ordering quadratic.
const maxDependsOn = 32

// parseDependsOn splits a bulwark.depends-on value: comma-separated container
// or compose service names, whitespace around each ignored, duplicates
// dropped. An empty value means none. A malformed name is an error so the
// container is held instead of silently losing its ordering.
func parseDependsOn(v string) ([]string, error) {
	if strings.TrimSpace(v) == "" {
		return nil, nil
	}
	var out []string
	seen := map[string]bool{}
	for _, part := range strings.Split(v, ",") {
		n := strings.TrimSpace(part)
		if !validDependsOnName(n) {
			return nil, fmt.Errorf("%q is not a container or service name (letters, digits, _ . -)", n)
		}
		if seen[n] {
			continue
		}
		seen[n] = true
		out = append(out, n)
	}
	if len(out) > maxDependsOn {
		return nil, fmt.Errorf("more than %d names", maxDependsOn)
	}
	return out, nil
}

func validDependsOnName(n string) bool {
	if n == "" || len(n) > 128 {
		return false
	}
	for i, r := range n {
		alnum := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9'
		if !alnum && (i == 0 || (r != '_' && r != '.' && r != '-')) {
			return false
		}
	}
	return true
}

// EnablesTrue reports whether v is one of the strict truthy spellings that
// bulwark.enable accepts ("1", "true", "yes", "on", any case).
func EnablesTrue(v string) bool {
	b, ok := parseBoolStrict(v)
	return ok && b
}

// parseBoolStrict parses the truthy/falsy spellings accepted for boolean
// labels. ok is false for anything else, so a typo is reported rather than
// silently falling back to a default.
func parseBoolStrict(v string) (val, ok bool) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true, true
	case "0", "false", "no", "off":
		return false, true
	default:
		return false, false
	}
}

// WithoutLabels returns cfg with the given keys removed from Config.Labels.
// The apply pipeline uses it to drop image-baked bulwark.* labels from a
// recreated container: Docker's inspect output merges the old image's labels
// into Config, and sending them back to /containers/create would turn them
// into explicit container labels that later look operator-set. A config with
// no Labels, or no keys to drop, is returned unchanged.
func WithoutLabels(cfg CreateContainerConfig, keys []string) (CreateContainerConfig, error) {
	if len(keys) == 0 || len(cfg.Config) == 0 {
		return cfg, nil
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(cfg.Config, &m); err != nil {
		return cfg, fmt.Errorf("docker: decode Config: %w", err)
	}
	raw, ok := m["Labels"]
	if !ok || string(raw) == "null" {
		return cfg, nil
	}
	var labels map[string]string
	if err := json.Unmarshal(raw, &labels); err != nil {
		return cfg, fmt.Errorf("docker: decode Config.Labels: %w", err)
	}
	for _, k := range keys {
		delete(labels, k)
	}
	b, err := json.Marshal(labels)
	if err != nil {
		return cfg, fmt.Errorf("docker: encode Config.Labels: %w", err)
	}
	m["Labels"] = b
	out, err := json.Marshal(m)
	if err != nil {
		return cfg, fmt.Errorf("docker: encode Config: %w", err)
	}
	cfg.Config = out
	return cfg, nil
}
