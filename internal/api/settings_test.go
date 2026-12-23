package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/maethrillian-mysterium/bulwark/internal/config"
	"github.com/maethrillian-mysterium/bulwark/internal/configstore"
)

func newStateHandlerWithConfigStore(t *testing.T) (*StateHandler, *configstore.Store) {
	t.Helper()
	cs, err := configstore.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	reloadCalled := 0
	return &StateHandler{
		Store:        stateFixture(t),
		Auth:         AnonymousAuth{},
		LoadedConfig: config.Defaults(),
		ConfigStore:  cs,
		ReloadConfig: func() { reloadCalled++ },
	}, cs
}

func TestStateAPI_GetSettings(t *testing.T) {
	h, _ := newStateHandlerWithConfigStore(t)
	srv := newStateServer(t, h)
	resp, err := srv.Client().Get(srv.URL + "/api/v1/config/settings")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	var body struct {
		Settings configstore.SettingsOverride  `json:"settings"`
		Sections []configstore.SettingsSection `json:"sections"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if len(body.Sections) == 0 {
		t.Error("sections list is empty")
	}
	// Sanity: every section in the enumeration is present.
	seen := map[string]bool{}
	for _, s := range body.Sections {
		seen[s.Name] = true
	}
	for _, want := range []string{"schedule", "classification"} {
		if !seen[want] {
			t.Errorf("missing section %q in response", want)
		}
	}
}

func TestStateAPI_PatchClassification(t *testing.T) {
	h, cs := newStateHandlerWithConfigStore(t)
	srv := newStateServer(t, h)

	body := strings.NewReader(`{"default_risk":"breaking","policies":{"major":"safe"}}`)
	req, _ := http.NewRequest("PATCH", srv.URL+"/api/v1/config/classification", body)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", srv.URL)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d, body = %s", resp.StatusCode, raw)
	}

	// Verify persisted in the store.
	got := cs.Settings()
	if got.Classification == nil || got.Classification.DefaultRisk == nil ||
		*got.Classification.DefaultRisk != "breaking" {
		t.Errorf("classification override not persisted: %+v", got)
	}
}

func TestStateAPI_PatchClassification_RejectsBadRisk(t *testing.T) {
	h, _ := newStateHandlerWithConfigStore(t)
	srv := newStateServer(t, h)

	body := strings.NewReader(`{"default_risk":"chaos"}`)
	req, _ := http.NewRequest("PATCH", srv.URL+"/api/v1/config/classification", body)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", srv.URL)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", resp.StatusCode)
	}
}

// Without a config file the daemon runs on the built-in defaults plus the
// dashboard overrides; /effective shows that instead of a 503.
func TestStateAPI_GetEffectiveConfigWithoutLoadedConfig(t *testing.T) {
	h, cs := newStateHandlerWithConfigStore(t)
	h.LoadedConfig = nil
	srv := newStateServer(t, h)
	if _, err := cs.PatchSection("classification", []byte(`{"policies":{"major":"safe"}}`), json.Unmarshal); err != nil {
		t.Fatal(err)
	}
	resp, err := srv.Client().Get(srv.URL + "/api/v1/config/effective")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	var body struct {
		Config map[string]any `json:"config"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	cls, _ := body.Config["classification"].(map[string]any)
	policies, _ := cls["policies"].(map[string]any)
	if policies["major"] != "safe" || policies["patch"] == nil {
		t.Fatalf("policies = %v, want defaults with major overridden to safe", policies)
	}
}

func TestStateAPI_GetEffectiveConfigAppliesOverride(t *testing.T) {
	h, cs := newStateHandlerWithConfigStore(t)
	srv := newStateServer(t, h)

	// Override policies.major → safe.
	if _, err := cs.PatchSection("classification", []byte(`{"policies":{"major":"safe"}}`), json.Unmarshal); err != nil {
		t.Fatal(err)
	}

	resp, err := srv.Client().Get(srv.URL + "/api/v1/config/effective")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	var body struct {
		Config             any      `json:"config"`
		OverriddenSections []string `json:"overridden_sections"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	// Walk the parsed tree to find classification.policies.major.
	root, ok := body.Config.(map[string]any)
	if !ok {
		t.Fatalf("config root is not a map: %T", body.Config)
	}
	cls, ok := root["classification"].(map[string]any)
	if !ok {
		t.Fatalf("classification not a map: %v", root["classification"])
	}
	policies, ok := cls["policies"].(map[string]any)
	if !ok {
		t.Fatalf("policies not a map: %v", cls["policies"])
	}
	if policies["major"] != "safe" {
		t.Errorf("effective config policies.major = %v, want 'safe'", policies["major"])
	}
	if len(body.OverriddenSections) != 1 || body.OverriddenSections[0] != "classification" {
		t.Errorf("overridden_sections = %v, want ['classification']", body.OverriddenSections)
	}
}

func TestStateAPI_PatchSettings_UnknownSection(t *testing.T) {
	h, _ := newStateHandlerWithConfigStore(t)
	srv := newStateServer(t, h)
	req, _ := http.NewRequest("PATCH", srv.URL+"/api/v1/config/registries", strings.NewReader(`{}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", srv.URL)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", resp.StatusCode)
	}
}

func TestStateAPI_PatchSettingsTriggersReload(t *testing.T) {
	cs, err := configstore.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	called := 0
	h := &StateHandler{
		Store:        stateFixture(t),
		Auth:         AnonymousAuth{},
		LoadedConfig: config.Defaults(),
		ConfigStore:  cs,
		ReloadConfig: func() { called++ },
	}
	srv := newStateServer(t, h)
	req, _ := http.NewRequest("PATCH", srv.URL+"/api/v1/config/classification", strings.NewReader(`{"default_risk":"safe"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", srv.URL)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if called != 1 {
		t.Errorf("ReloadConfig called %d times, want 1", called)
	}
}

func patchSection(t *testing.T, h *StateHandler, section, body string) (int, string) {
	t.Helper()
	srv := newStateServer(t, h)
	req, _ := http.NewRequest("PATCH", srv.URL+"/api/v1/config/"+section, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", srv.URL)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(raw)
}

// Strict PATCH: an unknown field is a 400 (not silently dropped) and nothing
// is persisted.
func TestStateAPI_PatchSettings_UnknownField400(t *testing.T) {
	h, cs := newStateHandlerWithConfigStore(t)
	code, body := patchSection(t, h, "health", `{"timeoutt":"90s"}`)
	if code != http.StatusBadRequest || !strings.Contains(body, "timeoutt") {
		t.Fatalf("status=%d body=%s, want 400 naming the field", code, body)
	}
	if cs.Settings().Health != nil {
		t.Errorf("rejected patch was persisted: %+v", cs.Settings().Health)
	}
}

// Values are validated against the merged effective config with the same
// validators as config.Load; a failure persists nothing.
func TestStateAPI_PatchSettings_InvalidValueNotPersisted(t *testing.T) {
	for _, c := range []struct{ section, body string }{
		{"health", `{"timeout":"soon"}`},
		{"health", `{"timeout":"500h"}`},
		{"health", `{"threshold":100}`}, // 100 * 2s >= 60s timeout
		{"schedule", `{"check":"not a cron"}`},
	} {
		h, cs := newStateHandlerWithConfigStore(t)
		code, body := patchSection(t, h, c.section, c.body)
		if code != http.StatusBadRequest {
			t.Errorf("%s %s: status=%d body=%s, want 400", c.section, c.body, code, body)
		}
		s := cs.Settings()
		if s.Health != nil || s.Schedule != nil {
			t.Errorf("%s %s: invalid patch persisted: %+v", c.section, c.body, s)
		}
	}
}

// A file scan_interval owns the schedule; a dashboard cron is refused with a
// message that says where the interval comes from.
func TestStateAPI_PatchSchedule_FileScanIntervalExplained(t *testing.T) {
	h, cs := newStateHandlerWithConfigStore(t)
	c := config.Defaults()
	c.Schedule.ScanInterval = "1h"
	h.LoadedConfig = c
	code, body := patchSection(t, h, "schedule", `{"check":"0 3 * * *"}`)
	if code != http.StatusBadRequest || !strings.Contains(body, "scan_interval in the config file") {
		t.Fatalf("status=%d body=%s, want 400 naming the config-file scan_interval", code, body)
	}
	if cs.Settings().Schedule != nil {
		t.Errorf("rejected patch persisted: %+v", cs.Settings().Schedule)
	}
}

func TestStateAPI_PinnedSettings(t *testing.T) {
	h, _ := newStateHandlerWithConfigStore(t)
	h.PinnedSettings = []PinnedSetting{{Field: "health.timeout", Flag: "--health-timeout"}}
	srv := newStateServer(t, h)

	resp, err := srv.Client().Get(srv.URL + "/api/v1/config/settings")
	if err != nil {
		t.Fatal(err)
	}
	var got settingsResponse
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if len(got.Pinned) != 1 || got.Pinned[0].Flag != "--health-timeout" {
		t.Fatalf("pinned = %+v", got.Pinned)
	}

	patch := func(section, body string) settingsResponse {
		req, _ := http.NewRequest(http.MethodPatch, srv.URL+"/api/v1/config/"+section, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		r, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		if r.StatusCode != http.StatusOK {
			t.Fatalf("PATCH %s status = %d", section, r.StatusCode)
		}
		var out settingsResponse
		if err := json.NewDecoder(r.Body).Decode(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	out := patch("health", `{"timeout":"90s"}`)
	if len(out.Warnings) != 1 || !strings.Contains(out.Warnings[0], "--health-timeout") {
		t.Errorf("warnings = %v, want one naming --health-timeout", out.Warnings)
	}
	if out.Settings.Health == nil || out.Settings.Health.Timeout == nil || *out.Settings.Health.Timeout != "90s" {
		t.Errorf("pinned patch not stored: %+v", out.Settings.Health)
	}
	if out := patch("health", `{"interval":"5s"}`); len(out.Warnings) != 0 {
		t.Errorf("unpinned field warned: %v", out.Warnings)
	}
}

// A patch the daemon could not run with its CLI flags (CheckEffective) is
// refused with 400 and the reason, and nothing is persisted.
func TestStateAPI_PatchSettings_CheckEffectiveRejects(t *testing.T) {
	h, cs := newStateHandlerWithConfigStore(t)
	h.CheckEffective = func(c *config.Config) error {
		if c.Health.Threshold > 2 {
			return errors.New("does not fit the pinned --health-timeout")
		}
		return nil
	}
	code, body := patchSection(t, h, "health", `{"threshold":3}`)
	if code != http.StatusBadRequest || !strings.Contains(body, "pinned --health-timeout") {
		t.Fatalf("status=%d body=%s, want 400 with the reason", code, body)
	}
	if cs.Settings().Health != nil {
		t.Fatalf("rejected patch persisted: %+v", cs.Settings().Health)
	}
	if code, body := patchSection(t, h, "health", `{"threshold":2}`); code != http.StatusOK {
		t.Fatalf("an accepted patch: status=%d body=%s", code, body)
	}
	// Only health patches are checked against the flags.
	h.CheckEffective = func(*config.Config) error { return errors.New("health does not fit") }
	if code, body := patchSection(t, h, "classification", `{}`); code != http.StatusOK {
		t.Fatalf("a non-health patch must not fail the health check: status=%d body=%s", code, body)
	}
}

// Only one JSON value, then end of input: trailing data of any kind,
// including a stray closing brace or bracket, is refused.
func TestDecodeStrictJSON_TrailingData(t *testing.T) {
	type v struct {
		A int `json:"a"`
	}
	for _, ok := range []string{`{"a":1}`, "{\"a\":1}\n", ` {"a":1}  `} {
		var out v
		if err := decodeStrictJSON([]byte(ok), &out); err != nil || out.A != 1 {
			t.Errorf("%q: err=%v out=%+v, want accepted", ok, err, out)
		}
	}
	for _, bad := range []string{`{"a":1}}`, `{"a":1}]`, `{"a":1}{}`, `{"a":1} x`, `{"a":1},`} {
		var out v
		if err := decodeStrictJSON([]byte(bad), &out); err == nil {
			t.Errorf("%q: accepted, want refused", bad)
		}
	}
}
