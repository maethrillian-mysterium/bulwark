package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/maethrillian-mysterium/bulwark/internal/config"
	"github.com/maethrillian-mysterium/bulwark/internal/configstore"
	"github.com/maethrillian-mysterium/bulwark/internal/store"
)

// settingsResponse is the wire shape of GET /api/v1/config/settings and
// the post-patch echo. Sections lists every section the API accepts on
// PATCH (including the restart-required metadata) so the dashboard
// renders the right tab set without re-keying the enumeration.
type settingsResponse struct {
	Settings configstore.SettingsOverride  `json:"settings"`
	Sections []configstore.SettingsSection `json:"sections"`
	// Pinned lists settings an explicit CLI flag overrides; dashboard edits to
	// them are stored but have no effect until the flag is removed.
	Pinned []PinnedSetting `json:"pinned"`
	// Warnings is set on PATCH responses when the patch touched a pinned field.
	Warnings []string `json:"warnings,omitempty"`
}

// PinnedSetting names a "section.field" setting pinned by a CLI flag.
type PinnedSetting struct {
	Field string `json:"field"`
	Flag  string `json:"flag"`
}

// patchWarnings returns one warning per pinned field present in the raw PATCH
// body for section. The patch is still accepted and stored (it is valid, and
// takes effect once the flag is removed); rejecting with 409 would block
// preparing the dashboard value, so the operator is told instead.
func (h *StateHandler) patchWarnings(section string, raw []byte) []string {
	if len(h.PinnedSettings) == 0 {
		return nil
	}
	var keys map[string]json.RawMessage
	if json.Unmarshal(raw, &keys) != nil {
		return nil
	}
	var out []string
	for _, p := range h.PinnedSettings {
		if sec, field, ok := strings.Cut(p.Field, "."); ok && sec == section {
			if _, hit := keys[field]; hit {
				out = append(out, fmt.Sprintf("%s is pinned by the %s command-line flag: the value was saved but has no effect until the flag is removed", p.Field, p.Flag))
			}
		}
	}
	return out
}

// effectiveConfigResponse is the wire shape of GET /api/v1/config/effective.
// It returns the post-merge yaml-style tree (secrets redacted) and a
// compact summary of which sections currently carry an override (so
// the dashboard can render "modified from yaml" badges).
type effectiveConfigResponse struct {
	Config             any      `json:"config"`
	OverriddenSections []string `json:"overridden_sections"`
}

func (h *StateHandler) getSettings(w http.ResponseWriter, _ *http.Request) {
	if h.ConfigStore == nil {
		writeJSON(w, http.StatusServiceUnavailable, errEnvelope(errors.New("config store not configured")))
		return
	}
	writeJSON(w, http.StatusOK, settingsResponse{
		Settings: redactSettings(h.ConfigStore.Settings()),
		Sections: configstore.SettingsSections,
		Pinned:   h.pinned(),
	})
}

func (h *StateHandler) pinned() []PinnedSetting {
	if h.PinnedSettings == nil {
		return []PinnedSetting{}
	}
	return h.PinnedSettings
}

// redactSettings returns a copy of o with secret fields replaced by
// the redactedMarker so the dashboard never sees the raw value. The
// PATCH path treats any field whose incoming value equals redactedMarker
// as "leave the persisted value untouched" — that lets the edit form
// pre-fill non-secret fields without forcing the operator to re-enter
// the token on every save.
func redactSettings(o configstore.SettingsOverride) configstore.SettingsOverride {
	if o.Snapshots != nil && o.Snapshots.Proxmox != nil && o.Snapshots.Proxmox.Token != nil && *o.Snapshots.Proxmox.Token != "" {
		// Deep-copy the affected branch so we don't mutate the
		// configstore's internal state.
		proxmoxCopy := *o.Snapshots.Proxmox
		redacted := redactedMarker
		proxmoxCopy.Token = &redacted
		snapsCopy := *o.Snapshots
		snapsCopy.Proxmox = &proxmoxCopy
		o.Snapshots = &snapsCopy
	}
	return o
}

const redactedMarker = "***"

// stripRedactedProxmoxToken removes the proxmox.token field from a
// snapshots-section PATCH payload when its value is the redactedMarker.
// This is the "leave token alone on edit" convention paired with
// redactSettings(). Returns the original bytes when there's nothing to
// strip; returns an error only on malformed JSON.
func stripRedactedProxmoxToken(raw []byte) ([]byte, error) {
	var generic map[string]any
	if err := json.Unmarshal(raw, &generic); err != nil {
		// Let the regular decode path produce the friendlier error
		// message; here just pass through.
		return raw, nil
	}
	proxmoxAny, ok := generic["proxmox"].(map[string]any)
	if !ok {
		return raw, nil
	}
	tok, ok := proxmoxAny["token"].(string)
	if !ok || tok != redactedMarker {
		return raw, nil
	}
	delete(proxmoxAny, "token")
	out, err := json.Marshal(generic)
	if err != nil {
		return nil, err
	}
	return out, nil
}

// effectiveConfig is what the daemon runs with: the config file (or the
// built-in defaults without one) with the dashboard overrides applied.
// nil when there is neither a config file nor a configstore.
func (h *StateHandler) effectiveConfig() *config.Config {
	if h.ConfigStore == nil {
		return h.LoadedConfig
	}
	base := h.LoadedConfig
	if base == nil {
		base = config.Defaults()
	}
	return base.WithUISettings(h.ConfigStore.Settings().ToUISettings())
}

func (h *StateHandler) getEffectiveConfig(w http.ResponseWriter, _ *http.Request) {
	merged := h.effectiveConfig()
	if h.ConfigStore == nil || merged == nil {
		writeJSON(w, http.StatusServiceUnavailable, errEnvelope(errors.New("config not exposed")))
		return
	}
	settings := h.ConfigStore.Settings()

	// Round-trip through yaml + redact secrets so the dashboard renders
	// snake_case keys (matching the operator's yaml) and never sees a
	// literal token even when it has been overridden by env-var
	// substitution.
	raw, err := yaml.Marshal(merged)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, errEnvelope(err))
		return
	}
	var tree any
	if err := yaml.Unmarshal(raw, &tree); err != nil {
		writeJSON(w, http.StatusInternalServerError, errEnvelope(err))
		return
	}
	redactSecrets(tree)

	writeJSON(w, http.StatusOK, effectiveConfigResponse{
		Config:             tree,
		OverriddenSections: overriddenSections(settings),
	})
}

func (h *StateHandler) patchSettingsSection(w http.ResponseWriter, r *http.Request) {
	if h.ConfigStore == nil {
		writeJSON(w, http.StatusServiceUnavailable, errEnvelope(errors.New("config store not configured")))
		return
	}
	section := r.PathValue("section")
	if section == "" {
		writeJSON(w, http.StatusBadRequest, errEnvelope(errors.New("section path parameter is required")))
		return
	}
	defer r.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(r.Body, 64*1024))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errEnvelope(fmt.Errorf("read body: %w", err)))
		return
	}
	if section == "snapshots" {
		// Honour the "leave token unchanged" convention: when the
		// dashboard echoes back the redacted placeholder we drop the
		// token from the incoming patch so the persisted secret
		// survives. Operators who want to clear the token send an
		// explicit empty string.
		var err error
		raw, err = stripRedactedProxmoxToken(raw)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, errEnvelope(err))
			return
		}
	}
	// Strict: unknown fields are rejected, and the merged effective config
	// must pass the same validators as config.Load before it is persisted.
	base := h.LoadedConfig
	if base == nil {
		base = config.Defaults()
	}
	out, err := h.ConfigStore.PatchSectionValidated(section, raw, decodeStrictJSON,
		func(o configstore.SettingsOverride) error {
			if base.Schedule.ScanInterval != "" && o.Schedule != nil && o.Schedule.CheckCron != nil && *o.Schedule.CheckCron != "" {
				return errors.New("schedule.check cannot be set from the dashboard: the schedule comes from scan_interval in the config file; remove scan_interval there to use a cron expression from the dashboard")
			}
			merged := base.WithUISettings(o.ToUISettings())
			if err := merged.Validate(); err != nil {
				return err
			}
			// Only a health patch is checked against the CLI flags: a
			// patch to another section leaves the health values the
			// daemon already runs with unchanged.
			if h.CheckEffective != nil && section == "health" {
				return h.CheckEffective(merged)
			}
			return nil
		})
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errEnvelope(err))
		return
	}
	if h.ReloadConfig != nil {
		h.ReloadConfig()
	}
	if h.Store != nil {
		h.Store.Audit(store.AuditEvent{
			Action: store.ActionConfigUpdated,
			Detail: fmt.Sprintf("section=%s", section),
		})
	}
	if h.Events != nil {
		h.Events.Publish(Event{
			Type:   EventConfigUpdated,
			Detail: "section=" + section,
		})
	}
	writeJSON(w, http.StatusOK, settingsResponse{
		Settings: redactSettings(out),
		Sections: configstore.SettingsSections,
		Pinned:   h.pinned(),
		Warnings: h.patchWarnings(section, raw),
	})
}

// overriddenSections returns the names of sections that currently carry
// at least one non-nil override field. The dashboard uses this to badge
// "modified from yaml" on tab headers.
func overriddenSections(s configstore.SettingsOverride) []string {
	out := make([]string, 0, 2)
	if s.Schedule != nil && (s.Schedule.CheckCron != nil) {
		out = append(out, "schedule")
	}
	if s.Classification != nil {
		c := s.Classification
		if c.DefaultRisk != nil || c.ChangelogMaxChars != nil ||
			(c.Policies != nil && hasAnyPolicy(c.Policies)) {
			out = append(out, "classification")
		}
	}
	return out
}

func hasAnyPolicy(p *configstore.PolicyOverride) bool {
	return p.Patch != nil || p.Minor != nil || p.Major != nil ||
		p.Digest != nil || p.Latest != nil ||
		p.LSIORebuild != nil || p.Prerelease != nil
}

// decodeStrictJSON is json.Unmarshal that rejects unknown fields and trailing
// data, so a typo in a dashboard PATCH is a 400 instead of a silent no-op.
func decodeStrictJSON(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	// Anything but whitespace after the value is refused. dec.More()
	// alone misses a stray closing ']' or '}', so read one more token
	// and require the end of input.
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("unexpected data after JSON body")
	}
	return nil
}
