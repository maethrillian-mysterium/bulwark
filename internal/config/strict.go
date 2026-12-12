package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"reflect"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// Strict configuration: nothing advertised is ever silently ignored.
//
//   - Unknown keys are a startup error that names the full key path (and the
//     nearest valid key when it looks like a typo). See decodeStrict.
//   - Keys that exist in the schema but have no consumer yet are listed in
//     notImplemented. Setting one to a non-zero value is a startup error that
//     says so. A later unit that wires a key MUST remove it from the list in
//     the same change; TestNotImplementedKeysFailStartup and
//     TestExampleConfigKeysConsumedOrNotImplemented keep the list honest.

// notImplementedKey is one schema path that is accepted by the decoder but not
// acted on yet. Path segments are yaml keys; "*" matches every entry of a map.
type notImplementedKey struct {
	Path string
	Note string
}

// notImplemented is THE list of keys that parse but have no consumer yet.
var notImplemented = []notImplementedKey{
	// Docker TLS: the client only speaks unix sockets and plain tcp today.
	{"docker.tls", "TLS to the Docker API"},

	// Per-container overrides: risk_override and the three hooks are consumed
	// (scanner and cmd/bulwark/apply.go); these are not yet.
	{"overrides.containers.*.schedule", "per-container schedule"},
	{"overrides.containers.*.health_timeout", "per-container health timeout (use the bulwark.health.timeout label)"},
	{"overrides.containers.*.snapshot_dataset", "per-container snapshot dataset (use the bulwark.snapshot.dataset label or the dashboard)"},
	{"overrides.containers.*.classification_policy", "per-container classification policy"},
	// Stack overrides: only risk_override is consumed (scanner.stackRiskOverride).
	{"overrides.stacks.*.schedule", "per-stack schedule"},
	{"overrides.stacks.*.pre_update_hook", "per-stack pre-update hook"},
	{"overrides.stacks.*.post_update_hook", "per-stack post-update hook"},
	{"overrides.stacks.*.rollback_hook", "per-stack rollback hook"},
	{"overrides.stacks.*.health_timeout", "per-stack health timeout"},
	{"overrides.stacks.*.snapshot_dataset", "per-stack snapshot dataset"},
	{"overrides.stacks.*.classification_policy", "per-stack classification policy"},
	{"overrides.stacks.*.cooldown", "per-stack cooldown (use cooldown.min_age or overrides.containers.*.cooldown)"},

	// Shoutrrr notification URLs.
	{"notifications.shoutrrr", "shoutrrr notification channel"},

	// CVE server mode: only report_dir backends exist.
	{"security.cve_source.trivy.server_url", "CVE server mode"},
	{"security.cve_source.grype.server_url", "CVE server mode"},
	{"security.cve_source.docker_scout.server_url", "CVE server mode"},
	{"security.cve_source.registry.server_url", "CVE server mode"},
}

// removedKeys are schema paths that older example configs or docs advertised
// but that never had a consumer and were deleted. They are reported with a
// migration hint instead of a bare "unknown key".
var removedKeys = map[string]string{
	"snapshots.zfs":             "snapshots.zfs was removed: pick the dataset per container with the bulwark.snapshot.dataset label (or the dashboard override); delete it",
	"snapshots.btrfs":           "snapshots.btrfs was removed: pick the subvolume per container with the bulwark.snapshot.dataset label (or the dashboard override); delete it",
	"snapshots.retention":       "snapshots.retention was removed: it never had an effect; delete it",
	"capture.require_index":     "capture.require_index was removed: use the --require-index flag (default true) on capture/reconcile",
	"capture.lockfile":          "capture.lockfile was removed: the pin file is always pins.json under --data-dir; delete it",
	"capture.apply":             "capture.apply was removed: capture is a dry run unless you pass --apply on that run",
	"api.rate_limit_per_minute": "api.rate_limit_per_minute was removed: the API rate limit is built in and not configurable; delete it",
}

// NotImplementedPaths returns the schema paths currently on the
// not-implemented list (for docs and tests).
func NotImplementedPaths() []string {
	out := make([]string, len(notImplemented))
	for i, k := range notImplemented {
		out[i] = k.Path
	}
	return out
}

// validateNotImplemented fails when any key on the not-implemented list holds
// a non-zero value. It works on the decoded struct so it also guards configs
// built in code, not just parsed files.
func (c *Config) validateNotImplemented() error {
	var msgs []string
	for _, k := range notImplemented {
		for _, set := range setPaths(reflect.ValueOf(c).Elem(), strings.Split(k.Path, "."), "") {
			msgs = append(msgs, fmt.Sprintf("%s is not implemented yet (%s); remove it from the config", set, k.Note))
		}
	}
	if len(msgs) == 0 {
		return nil
	}
	sort.Strings(msgs)
	return errors.New(strings.Join(msgs, "; "))
}

// setPaths walks v along segs and returns the concrete paths (with map "*"
// expanded to real keys) whose value is non-zero.
func setPaths(v reflect.Value, segs []string, prefix string) []string {
	if len(segs) == 0 {
		if isSet(v) {
			return []string{strings.TrimSuffix(prefix, ".")}
		}
		return nil
	}
	seg, rest := segs[0], segs[1:]
	if seg == "*" {
		if v.Kind() != reflect.Map {
			return nil
		}
		keys := v.MapKeys()
		sort.Slice(keys, func(i, j int) bool { return keys[i].String() < keys[j].String() })
		var out []string
		for _, mk := range keys {
			// Map values are not addressable; copy into a settable value.
			ev := reflect.New(v.Type().Elem()).Elem()
			ev.Set(v.MapIndex(mk))
			out = append(out, setPaths(ev, rest, prefix+mk.String()+".")...)
		}
		return out
	}
	if v.Kind() != reflect.Struct {
		return nil
	}
	for i := 0; i < v.NumField(); i++ {
		if yamlName(v.Type().Field(i)) == seg {
			return setPaths(v.Field(i), rest, prefix+seg+".")
		}
	}
	return nil
}

// isSet reports whether a decoded value is non-zero. Empty maps/slices count
// as unset; a struct is set when any field is.
func isSet(v reflect.Value) bool {
	switch v.Kind() {
	case reflect.Map, reflect.Slice:
		return v.Len() > 0
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			if isSet(v.Field(i)) {
				return true
			}
		}
		return false
	default:
		return !v.IsZero()
	}
}

func yamlName(f reflect.StructField) string {
	name := strings.Split(f.Tag.Get("yaml"), ",")[0]
	if name == "-" {
		return ""
	}
	return name
}

// decodeStrict parses expanded YAML into cfg, rejecting unknown keys with the
// full key path. An empty document leaves cfg untouched.
func decodeStrict(src []byte, cfg *Config) error {
	var doc yaml.Node
	if err := yaml.Unmarshal(src, &doc); err != nil {
		return err
	}
	if doc.Kind == 0 { // empty document
		return nil
	}
	if bad := unknownKeys(&doc, reflect.TypeOf(*cfg), ""); len(bad) > 0 {
		return errors.New(strings.Join(bad, "; "))
	}
	dec := yaml.NewDecoder(bytes.NewReader(src))
	dec.KnownFields(true) // backstop for anything the walker does not model
	if err := dec.Decode(cfg); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	cfg.markVerifyEnabledWritten(&doc)
	// Only one document is supported: anything after the first would be
	// silently ignored.
	// A trailing empty/null document (a stray closing '---') is harmless and
	// allowed; a non-empty one is refused.
	for {
		var extra yaml.Node
		err := dec.Decode(&extra)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		if !emptyDocument(&extra) {
			return errors.New("multiple YAML documents not supported: remove everything after the first '---'")
		}
	}
	return nil
}

// unknownKeys walks a YAML node tree against the Go schema type and returns a
// message for every mapping key that is not a schema field.
func unknownKeys(n *yaml.Node, t reflect.Type, path string) []string {
	for t.Kind() == reflect.Ptr {
		t = t.Elem()
	}
	switch n.Kind {
	case yaml.DocumentNode:
		var out []string
		for _, c := range n.Content {
			out = append(out, unknownKeys(c, t, path)...)
		}
		return out
	case yaml.SequenceNode:
		if t.Kind() != reflect.Slice {
			return nil
		}
		var out []string
		for i, c := range n.Content {
			out = append(out, unknownKeys(c, t.Elem(), fmt.Sprintf("%s[%d]", path, i))...)
		}
		return out
	case yaml.MappingNode:
		switch t.Kind() {
		case reflect.Map:
			var out []string
			for i := 0; i+1 < len(n.Content); i += 2 {
				out = append(out, unknownKeys(n.Content[i+1], t.Elem(), join(path, n.Content[i].Value))...)
			}
			return out
		case reflect.Struct:
			fields := map[string]reflect.Type{}
			for i := 0; i < t.NumField(); i++ {
				if name := yamlName(t.Field(i)); name != "" {
					fields[name] = t.Field(i).Type
				}
			}
			var out []string
			for i := 0; i+1 < len(n.Content); i += 2 {
				k := n.Content[i]
				if k.Value == "<<" {
					continue // merge key: left to the decoder
				}
				ft, ok := fields[k.Value]
				if !ok {
					if hint, gone := removedKeys[join(path, k.Value)]; gone {
						out = append(out, fmt.Sprintf("%s (line %d)", hint, k.Line))
						continue
					}
					msg := fmt.Sprintf("unknown config key %q (line %d)", join(path, k.Value), k.Line)
					if s := nearest(k.Value, fields); s != "" {
						msg += fmt.Sprintf("; did you mean %q?", join(path, s))
					}
					out = append(out, msg)
					continue
				}
				out = append(out, unknownKeys(n.Content[i+1], ft, join(path, k.Value))...)
			}
			return out
		}
	}
	return nil
}

func join(path, key string) string {
	if path == "" {
		return key
	}
	return path + "." + key
}

// nearest returns the schema key closest to k when it is within a small edit
// distance (a likely typo), else "".
func nearest(k string, fields map[string]reflect.Type) string {
	best, bestD := "", 3
	names := make([]string, 0, len(fields))
	for f := range fields {
		names = append(names, f)
	}
	sort.Strings(names)
	for _, f := range names {
		if d := editDistance(k, f); d < bestD {
			best, bestD = f, d
		}
	}
	return best
}

func editDistance(a, b string) int {
	prev := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur := make([]int, len(b)+1)
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev = cur
	}
	return prev[len(b)]
}

// emptyDocument reports whether n is an empty or null YAML document.
func emptyDocument(n *yaml.Node) bool {
	if n.Kind == 0 {
		return true
	}
	if n.Kind == yaml.DocumentNode {
		if len(n.Content) == 0 {
			return true
		}
		c := n.Content[0]
		return c.Kind == yaml.ScalarNode && c.Tag == "!!null"
	}
	return false
}
