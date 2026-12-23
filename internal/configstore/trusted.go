package configstore

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/maethrillian-mysterium/bulwark/internal/docker"
	"github.com/maethrillian-mysterium/bulwark/pkg/types"
)

// TrustedLabel is one trust label (docker.IsTrustLabel) the operator recorded
// for a container through bulwark's own channel ("bulwark labels trust").
//
// The record is the proof of provenance that a container label cannot carry
// itself: the scanner honours a trust label only while the container's value
// equals the recorded Value (docker.RecordedLabels). An image, or a tool that
// copied an old image's labels onto a recreated container, cannot write it.
// The record is an allow-list entry, never a source: a recorded key that is
// absent from the container grants nothing.
type TrustedLabel struct {
	Value      string    `json:"value"`
	RecordedAt time.Time `json:"recorded_at"`
}

// TrustedLabels returns the recorded trust labels for container name as
// key -> value, or nil when none are recorded. Safe on a nil Store (nothing
// is recorded, so nothing is trusted).
func (s *Store) TrustedLabels(name string) map[string]string {
	if s == nil || name == "" {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec := s.data.TrustedLabels[name]
	if len(rec) == 0 {
		return nil
	}
	out := make(map[string]string, len(rec))
	for k, v := range rec {
		out[k] = v.Value
	}
	return out
}

// AllTrustedLabels returns a deep copy of every record, keyed by container
// name then label key.
func (s *Store) AllTrustedLabels() map[string]map[string]TrustedLabel {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return cloneTrusted(s.data.TrustedLabels)
}

// TrustLabels records labels (key -> value) as operator-set for container
// name, replacing any earlier value for the same keys. Every key must be a
// trust label and every value non-empty (an empty label grants nothing and
// needs no record).
//
// The container's resulting record is validated as a label set
// (docker.ParseLabels), so a record that could never be honoured is refused
// here rather than held at the next scan: a break-glass must be recorded with
// its expiry, which must be in the future and no more than
// types.MaxBreakGlassWindow ahead; a snapshot target must be usable.
func (s *Store) TrustLabels(name string, labels map[string]string, now time.Time) error {
	if s == nil {
		return errors.New("configstore: nil store")
	}
	name = strings.TrimSpace(name)
	if err := validateContainerName(name); err != nil {
		return err
	}
	if len(labels) == 0 {
		return errors.New("configstore: no labels to record")
	}
	for k, v := range labels {
		if !docker.IsTrustLabel(k) {
			return fmt.Errorf("configstore: %s is not a trust label (bulwark.enable, bulwark.hook.*, bulwark.snapshot.*, bulwark.verify.break-glass, bulwark.verify.break-glass-expires)", k)
		}
		if v == "" {
			return fmt.Errorf("configstore: %s has an empty value; an empty label grants nothing and needs no record", k)
		}
		if len(v) > maxTrustedValueLen {
			return fmt.Errorf("configstore: %s value is unreasonably long (%d chars)", k, len(v))
		}
		if strings.IndexFunc(v, unicode.IsControl) >= 0 {
			return fmt.Errorf("configstore: %s value contains a control character", k)
		}
	}
	now = now.UTC()
	_, err := s.Mutate(func(d *Data) error {
		if d.TrustedLabels == nil {
			d.TrustedLabels = map[string]map[string]TrustedLabel{}
		}
		rec := make(map[string]TrustedLabel, len(d.TrustedLabels[name])+len(labels))
		for k, v := range d.TrustedLabels[name] {
			rec[k] = v
		}
		for k, v := range labels {
			rec[k] = TrustedLabel{Value: v, RecordedAt: now}
		}
		if err := validateTrustedSet(rec, labels, now); err != nil {
			return err
		}
		d.TrustedLabels[name] = rec
		return nil
	})
	return err
}

// RevokeLabels removes recorded trust labels for container name: the given
// keys, or every record for the container when keys is empty. Revoking
// something that is not recorded is not an error.
func (s *Store) RevokeLabels(name string, keys []string) error {
	if s == nil {
		return errors.New("configstore: nil store")
	}
	name = strings.TrimSpace(name)
	if err := validateContainerName(name); err != nil {
		return err
	}
	_, err := s.Mutate(func(d *Data) error {
		if len(keys) == 0 {
			delete(d.TrustedLabels, name)
			return nil
		}
		rec := d.TrustedLabels[name]
		for _, k := range keys {
			delete(rec, k)
			// The break-glass reason and its expiry only work as a pair;
			// a half left behind would make every later record for the
			// container fail validation.
			switch k {
			case "bulwark.verify.break-glass":
				delete(rec, "bulwark.verify.break-glass-expires")
			case "bulwark.verify.break-glass-expires":
				delete(rec, "bulwark.verify.break-glass")
			}
		}
		if len(rec) == 0 {
			delete(d.TrustedLabels, name)
		}
		return nil
	})
	return err
}

// maxTrustedValueLen bounds a recorded value. Hook paths, snapshot targets
// and break-glass reasons are short; anything longer is a mistake.
const maxTrustedValueLen = 1024

func validateContainerName(name string) error {
	if name == "" {
		return errors.New("configstore: container name is required")
	}
	if strings.HasPrefix(name, "/") {
		return fmt.Errorf("configstore: container name %q starts with \"/\"; use the name without it (as docker ps shows it)", name)
	}
	if strings.IndexFunc(name, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
		return fmt.Errorf("configstore: container name %q contains whitespace or a control character", name)
	}
	return nil
}

// validateTrustedSet checks that a container's whole record could be
// honoured, using the same parser the scanner uses for live labels.
//
// The expiry bounds apply only when this call records the expiry: a break-glass
// recorded earlier that has since expired is a normal end of life and must not
// stop the operator recording an unrelated label for the container.
func validateTrustedSet(rec map[string]TrustedLabel, given map[string]string, now time.Time) error {
	kv := make(map[string]string, len(rec))
	for k, v := range rec {
		kv[k] = v.Value
	}
	if p := docker.ParseLabels(kv).Problems; len(p) > 0 {
		return fmt.Errorf("configstore: %s", strings.Join(p, "; "))
	}
	// ParseLabels treats a past expiry as a normal end of life. Recording one
	// is a mistake: it could never be honoured.
	// Both bounds are checked against the caller's clock too (ParseLabels
	// reads the wall clock).
	raw, ok := given["bulwark.verify.break-glass-expires"]
	if _, reason := given["bulwark.verify.break-glass"]; reason && !ok {
		// A new reason pairs with the expiry already on record, which
		// must still be usable.
		raw, ok = kv["bulwark.verify.break-glass-expires"]
	}
	if ok {
		exp, err := time.Parse(time.RFC3339, strings.TrimSpace(raw))
		if err == nil && !now.Before(exp) {
			return fmt.Errorf("configstore: bulwark.verify.break-glass-expires=%q is already in the past", raw)
		}
		if err == nil && exp.After(now.Add(types.MaxBreakGlassWindow)) {
			return fmt.Errorf("configstore: bulwark.verify.break-glass-expires=%q is more than %d days ahead", raw, int(types.MaxBreakGlassWindow.Hours()/24))
		}
	}
	return nil
}

func cloneTrusted(in map[string]map[string]TrustedLabel) map[string]map[string]TrustedLabel {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]map[string]TrustedLabel, len(in))
	for name, rec := range in {
		r := make(map[string]TrustedLabel, len(rec))
		for k, v := range rec {
			r[k] = v
		}
		out[name] = r
	}
	return out
}

// SortedTrustedNames returns the container names in a record map, sorted.
func SortedTrustedNames(m map[string]map[string]TrustedLabel) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
