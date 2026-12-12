package config

import (
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const exampleConfigPath = "../../configs/bulwark.example.yaml"

func writeTemp(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "bulwark.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// schemaLeaves returns every leaf key path of the config schema. Map entries
// are written "*" (e.g. overrides.stacks.*.risk_override); list entries add no
// segment.
func schemaLeaves() []string {
	var out []string
	var walk func(t reflect.Type, p string)
	walk = func(t reflect.Type, p string) {
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			name := yamlName(f)
			if name == "" {
				continue
			}
			q := p + name
			ft := f.Type
			for ft.Kind() == reflect.Slice || ft.Kind() == reflect.Ptr {
				ft = ft.Elem()
			}
			if ft.Kind() == reflect.Map {
				ft = ft.Elem()
				q += ".*"
				if ft.Kind() != reflect.Struct {
					out = append(out, q)
					continue
				}
			}
			if ft.Kind() == reflect.Struct {
				walk(ft, q+".")
				continue
			}
			out = append(out, q)
		}
	}
	walk(reflect.TypeOf(Config{}), "")
	sort.Strings(out)
	return out
}

// disposition says what happens to a schema key: it is consumed (the named
// source file references needle) or it is on the not-implemented list.
type disposition struct {
	prefix string // schema path prefix; the longest matching prefix wins
	file   string // consumer file relative to the repo root ("" => not implemented)
	needle string // text that must appear in file
}

var dispositions = []disposition{
	{"docker.host", "cmd/bulwark/run.go", "Docker.Host"},
	{"docker.include_restarting", "internal/scanner/scanner.go", "Docker.IncludeRestarting"},
	{"docker.tls", "cmd/bulwark/dockerconn.go", "Docker.TLS"},
	{"schedule.check", "cmd/bulwark/run.go", "Schedule.Check"},
	{"schedule.scan_interval", "cmd/bulwark/run.go", "Schedule.ScanInterval"},
	{"schedule.jitter", "cmd/bulwark/run.go", "JitterDuration"},
	{"schedule.maintenance_windows", "cmd/bulwark/auth.go", "MaintenanceWindows"},
	{"classification", "internal/config/config.go", "func (c *Config) ClassifierConfig"},
	{"snapshots.backend", "cmd/bulwark/scan.go", "Snapshots.Backend"},
	{"snapshots.allow_apply_without_backend", "cmd/bulwark/auth.go", "AllowApplyWithoutBackend"},
	{"snapshots.restic", "cmd/bulwark/scan.go", "Snapshots.Restic"},
	{"snapshots.proxmox", "cmd/bulwark/scan.go", "Snapshots.Proxmox"},
	{"snapshots.retention", "cmd/bulwark/retention.go", "SnapshotRetention"},
	{"health", "cmd/bulwark/run.go", "resolveHealth"},
	{"hooks.hooks_root", "cmd/bulwark/auth.go", "Hooks.HooksRoot"},
	{"notifications.homeassistant", "internal/notifier/fromconfig.go", "Notifications.HomeAssistant"},
	{"notifications.slack", "internal/notifier/fromconfig.go", "Notifications.Slack"},
	{"notifications.discord", "internal/notifier/fromconfig.go", "Notifications.Discord"},
	{"notifications.smtp", "internal/notifier/fromconfig.go", "Notifications.SMTP"},
	{"notifications.ntfy", "internal/notifier/fromconfig.go", "Notifications.Ntfy"},
	{"notifications.generic", "internal/notifier/fromconfig.go", "Notifications.Generic"},
	{"notifications.deadman", "cmd/bulwark/run.go", "Notifications.Deadman"},
	{"notifications.digest", "cmd/bulwark/run.go", "Notifications.Digest"},
	{"notifications.shoutrrr", "internal/notifier/shoutrrr.go", "Notifications.Shoutrrr"},
	{"overrides.stacks.*.risk_override", "internal/scanner/scanner.go", "Overrides.Stacks"},
	{"overrides.stacks.*", "", ""},
	{"overrides.containers.*.risk_override", "internal/scanner/scanner.go", "Overrides.ForContainer"},
	{"overrides.containers.*.pre_update_hook", "cmd/bulwark/apply.go", "r.Override.PreUpdateHook"},
	{"overrides.containers.*.post_update_hook", "cmd/bulwark/apply.go", "r.Override.PostUpdateHook"},
	{"overrides.containers.*.rollback_hook", "cmd/bulwark/apply.go", "r.Override.RollbackHook"},
	{"overrides.containers.*.cooldown", "internal/scanner/cooldown.go", "Override.CooldownSet"},
	{"overrides.containers.*", "", ""},
	{"cleanup.images", "cmd/bulwark/image_cleanup.go", "Cleanup.Images"},
	{"cooldown.min_age", "internal/scanner/cooldown.go", "Cooldown.MinAge"},
	{"exclude", "internal/scanner/scanner.go", "Exclude."},
	{"label_mode", "internal/scanner/scanner.go", "OptIn"},
	{"api.enabled", "cmd/bulwark/run.go", "API.Enabled"},
	{"api.listen", "cmd/bulwark/run.go", "API.Listen"},
	{"api.auth", "cmd/bulwark/auth.go", "API.Auth"},
	{"api.diun.token", "cmd/bulwark/run.go", "API.DIUN.Token"},
	{"api.diun.hmac_secret", "cmd/bulwark/auth.go", "API.DIUN.HMACSecret"},
	{"api.diun.dedup_ttl", "cmd/bulwark/run.go", "API.DIUN.DedupTTL"},
	{"registries", "cmd/bulwark/auth.go", "Registries"},
	{"logging", "cmd/bulwark/run.go", "cfg.Logging"},
	{"security.enabled", "cmd/bulwark/cve.go", "Security.Enabled"},
	{"security.severity_threshold", "cmd/bulwark/cve.go", "Security.SeverityThreshold"},
	{"security.auto_apply_urgent_safe", "cmd/bulwark/cycle.go", "AutoApplyUrgentSafe"},
	{"security.cve_source.type", "cmd/bulwark/cve.go", "Security.CVESource"},
	{"security.cve_source.trivy.report_dir", "cmd/bulwark/cve.go", "Security.CVESource"},
	{"security.cve_source.grype.report_dir", "cmd/bulwark/cve.go", "Security.CVESource"},
	{"security.cve_source.docker_scout.report_dir", "cmd/bulwark/cve.go", "Security.CVESource"},
	{"security.cve_source.registry.report_dir", "cmd/bulwark/cve.go", "Security.CVESource"},
	{"security.cve_source", "", ""}, // *.server_url
	{"verify", "internal/config/verify.go", "c.Verify."},
	{"capture.backup_dir", "cmd/bulwark/capture.go", "Capture.BackupDir"},
	{"capture.compose_pin_style", "internal/config/capture.go", "ComposePinStyle"},
	{"sources", "cmd/bulwark/capture.go", "cfg.Sources"},
}

func dispositionFor(path string) (disposition, bool) {
	best, found := disposition{}, false
	for _, d := range dispositions {
		if path == d.prefix || strings.HasPrefix(path, d.prefix+".") {
			if !found || len(d.prefix) > len(best.prefix) {
				best, found = d, true
			}
		}
	}
	return best, found
}

func onNotImplementedList(path string) bool {
	for _, p := range NotImplementedPaths() {
		if path == p || strings.HasPrefix(path, p+".") {
			return true
		}
	}
	return false
}

// Every schema key must be classified, and the classification must agree with
// the not-implemented list in both directions; consumed keys must still be
// referenced by their consumer. Adding a key without deciding its fate (or
// wiring a key without removing it from the list) fails here.
func TestEveryKeyIsConsumedOrNotImplemented(t *testing.T) {
	for _, leaf := range schemaLeaves() {
		d, ok := dispositionFor(leaf)
		if !ok {
			t.Errorf("%s: no disposition; wire it or add it to notImplemented", leaf)
			continue
		}
		listed := onNotImplementedList(leaf)
		if d.file == "" && !listed {
			t.Errorf("%s: marked not implemented but missing from notImplemented", leaf)
		}
		if d.file != "" && listed {
			t.Errorf("%s: has a consumer (%s) but is still on notImplemented", leaf, d.file)
		}
		if d.file != "" {
			src, err := os.ReadFile(filepath.Join("../..", d.file))
			if err != nil {
				t.Errorf("%s: consumer file: %v", leaf, err)
			} else if !strings.Contains(string(src), d.needle) {
				t.Errorf("%s: consumer %s no longer references %q", leaf, d.file, d.needle)
			}
		}
	}
}

// setLeaf sets the value at the schema path to a non-zero value.
func setLeaf(t *testing.T, v reflect.Value, segs []string) {
	t.Helper()
	if len(segs) == 0 {
		switch v.Kind() {
		case reflect.String:
			v.SetString("x")
		case reflect.Bool:
			v.SetBool(true)
		case reflect.Int:
			v.SetInt(1)
		case reflect.Slice:
			v.Set(reflect.MakeSlice(v.Type(), 1, 1))
			if v.Type().Elem().Kind() == reflect.String {
				v.Index(0).SetString("x")
			}
		case reflect.Map:
			v.Set(reflect.MakeMap(v.Type()))
			v.SetMapIndex(reflect.ValueOf("x"), reflect.New(v.Type().Elem()).Elem())
		case reflect.Struct:
			// set the first settable scalar field
			for i := 0; i < v.NumField(); i++ {
				f := v.Field(i)
				if f.Kind() == reflect.String || f.Kind() == reflect.Bool {
					setLeaf(t, f, nil)
					return
				}
			}
			t.Fatalf("cannot set struct %s", v.Type())
		default:
			t.Fatalf("cannot set kind %s", v.Kind())
		}
		return
	}
	if segs[0] == "*" {
		if v.IsNil() {
			v.Set(reflect.MakeMap(v.Type()))
		}
		elem := reflect.New(v.Type().Elem()).Elem()
		setLeaf(t, elem, segs[1:])
		v.SetMapIndex(reflect.ValueOf("x"), elem)
		return
	}
	for i := 0; i < v.NumField(); i++ {
		if yamlName(v.Type().Field(i)) == segs[0] {
			setLeaf(t, v.Field(i), segs[1:])
			return
		}
	}
	t.Fatalf("path segment %q not found in %s", segs[0], v.Type())
}

// Every not-implemented key set to a non-zero value must fail startup (Load of
// the serialised config), naming the key and saying it is not implemented yet.
func TestNotImplementedKeysFailStartup(t *testing.T) {
	if err := Defaults().Validate(); err != nil {
		t.Fatalf("Defaults must validate (no not-implemented key set by default): %v", err)
	}
	for _, p := range NotImplementedPaths() {
		t.Run(p, func(t *testing.T) {
			cfg := Defaults()
			setLeaf(t, reflect.ValueOf(cfg).Elem(), strings.Split(p, "."))
			if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "not implemented yet") {
				t.Fatalf("Validate: want 'not implemented yet' error, got %v", err)
			}
			raw, err := yaml.Marshal(cfg)
			if err != nil {
				t.Fatal(err)
			}
			_, err = Load(writeTemp(t, string(raw)))
			if err == nil {
				t.Fatalf("Load accepted not-implemented key %s", p)
			}
			want := strings.ReplaceAll(p, "*", "x")
			if !strings.Contains(err.Error(), "not implemented yet") || !strings.Contains(err.Error(), want) {
				t.Fatalf("error %q must name %q and say not implemented yet", err, want)
			}
		})
	}
}

// A not-implemented key left at its zero value is fine (the example config
// ships them commented out, but an explicit empty must not brick startup).
func TestNotImplementedZeroValueAccepted(t *testing.T) {
	p := writeTemp(t, "docker:\n  tls:\n    enabled: false\nsecurity:\n  cve_source:\n    trivy:\n      server_url: \"\"\noverrides:\n  containers:\n    x: {}\n")
	if _, err := Load(p); err != nil {
		t.Fatalf("zero-valued not-implemented keys must be accepted: %v", err)
	}
	for _, body := range []string{"overrides:\n  containers: {}\n", "overrides:\n  containers:\n    x:\n      schedule: \"\"\n"} {
		if _, err := Load(writeTemp(t, body)); err != nil {
			t.Fatalf("zero-valued container override %q must be accepted: %v", body, err)
		}
	}
}

func TestLoad_UnknownKeyFailsWithPath(t *testing.T) {
	cases := []struct{ yaml, want string }{
		{"bogus: 1\n", `"bogus"`},
		{"docker:\n  hots: x\n", `"docker.hots"`},
		{"docker:\n  hots: x\n", `did you mean "docker.host"`},
		{"api:\n  auth:\n    tokn: x\n", `"api.auth.tokn"`},
		{"overrides:\n  stacks:\n    s:\n      risk_overide: review\n", `"overrides.stacks.s.risk_overide"`},
		{"sources:\n  - name: a\n    type: compose\n    autodiscover: true\n    pths: [x]\n", `"sources[0].pths"`},
		{"snapshots:\n  retention:\n    keep_last: 5\n", `snapshots.retention must be a duration string`},
		{"api:\n  rate_limit_per_minute: 60\n", `api.rate_limit_per_minute was removed`},
		{"capture:\n  require_index: true\n", `use the --require-index flag`},
		{"capture:\n  apply: true\n", `capture.apply was removed`},
		{"snapshots:\n  zfs:\n    datasets: [a]\n", `snapshots.zfs was removed`},
	}
	for _, c := range cases {
		_, err := Load(writeTemp(t, c.yaml))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("Load(%q): err = %v, want it to contain %s", c.yaml, err, c.want)
		}
	}
}

// ${VAR} expansion and _FILE secrets keep working under strict decoding.
func TestLoad_StrictKeepsEnvExpansion(t *testing.T) {
	t.Setenv("BULWARK_STRICT_TOK", "tok-123")
	c, err := Load(writeTemp(t, "api:\n  auth:\n    type: bearer\n    token: ${BULWARK_STRICT_TOK}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.API.Auth.Token != "tok-123" {
		t.Fatalf("token = %q", c.API.Auth.Token)
	}
	f := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(f, []byte("from-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BULWARK_STRICT_FTOK_FILE", f)
	c, err = Load(writeTemp(t, "api:\n  auth:\n    type: bearer\n    token: ${BULWARK_STRICT_FTOK}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.API.Auth.Token != "from-file" {
		t.Fatalf("token from _FILE = %q", c.API.Auth.Token)
	}
}

func TestLoad_EmptyFileIsDefaults(t *testing.T) {
	c, err := Load(writeTemp(t, "# nothing\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Classification.DefaultRisk != "review" {
		t.Fatal("empty file must yield defaults")
	}
}

// The shipped example config must load, and every key it sets must be a real
// schema key (an unknown key would fail Load) that is consumed.
func TestExampleConfigLoads(t *testing.T) {
	c, err := Load(exampleConfigPath)
	if err != nil {
		t.Fatalf("example config must load under strict validation: %v", err)
	}
	raw, err := os.ReadFile(exampleConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if c.Schedule.ScanInterval != "6h" || c.Schedule.Check != "" {
		t.Errorf("example schedule = %+v", c.Schedule)
	}
	// Every uncommented key in the example must resolve to a consumed key.
	var paths []string
	var walk func(n *yaml.Node, p string)
	walk = func(n *yaml.Node, p string) {
		switch n.Kind {
		case yaml.DocumentNode:
			walk(n.Content[0], p)
		case yaml.MappingNode:
			for i := 0; i+1 < len(n.Content); i += 2 {
				walk(n.Content[i+1], join(p, n.Content[i].Value))
			}
		default:
			paths = append(paths, p)
		}
	}
	walk(&doc, "")
	for _, p := range paths {
		if onNotImplementedList(p) {
			t.Errorf("example config sets not-implemented key %s uncommented", p)
		}
	}
}

func TestScheduleJitterValidation(t *testing.T) {
	bad := []string{
		"schedule:\n  jitter: -5s\n",
		"schedule:\n  jitter: soon\n",
		"schedule:\n  jitter: 61m\n",
		"schedule:\n  scan_interval: 10m\n  jitter: 10m\n",
		"schedule:\n  scan_interval: 10m\n  jitter: 11m\n",
	}
	for _, y := range bad {
		if _, err := Load(writeTemp(t, y)); err == nil {
			t.Errorf("Load(%q) must fail", y)
		}
	}
	good := []string{
		"schedule:\n  jitter: 5m\n",
		"schedule:\n  jitter: 1h\n",
		"schedule:\n  scan_interval: 10m\n  jitter: 9m\n",
		"schedule:\n  check: '0 3 * * *'\n  jitter: 30s\n",
	}
	for _, y := range good {
		if _, err := Load(writeTemp(t, y)); err != nil {
			t.Errorf("Load(%q): %v", y, err)
		}
	}
	d, _ := Defaults().JitterDuration()
	if d != 0 {
		t.Fatalf("default jitter = %s, want 0", d)
	}
	var nilCfg *Config
	if d, err := nilCfg.JitterDuration(); d != 0 || err != nil {
		t.Fatalf("nil config jitter = %s, %v", d, err)
	}
}

func TestScheduleValidation(t *testing.T) {
	bad := []string{
		"schedule:\n  check: '0 3 * * *'\n  scan_interval: 6h\n", // both set
		"schedule:\n  check: 'nonsense'\n",
		"schedule:\n  scan_interval: soon\n",
		"schedule:\n  maintenance_windows:\n    - start: '25:00'\n      end: '06:00'\n      days: [monday]\n",
		"api:\n  diun:\n    dedup_ttl: forever\n",
	}
	for _, y := range bad {
		if _, err := Load(writeTemp(t, y)); err == nil {
			t.Errorf("Load(%q) must fail", y)
		}
	}
	// Setting only one is fine, and the config default no longer shadows an
	// explicit scan_interval.
	c, err := Load(writeTemp(t, "schedule:\n  scan_interval: 30m\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Schedule.Check != "" || c.Schedule.ScanInterval != "30m" {
		t.Errorf("schedule = %+v", c.Schedule)
	}
	if Defaults().Schedule.Check != "" {
		t.Error("Defaults must not set schedule.check (it shadows scan_interval)")
	}
}

func TestHealthAndLoggingValidation(t *testing.T) {
	bad := []string{
		"health:\n  timeout: soon\n",
		"health:\n  timeout: -5s\n",
		"health:\n  interval: 0s\n",
		"health:\n  grace_period: x\n",
		"health:\n  threshold: -1\n",
		"logging:\n  level: loud\n",
		"logging:\n  format: xml\n",
	}
	for _, y := range bad {
		if _, err := Load(writeTemp(t, y)); err == nil {
			t.Errorf("Load(%q) must fail", y)
		}
	}
	c, err := Load(writeTemp(t, "health:\n  timeout: 3m\n  threshold: 2\nlogging:\n  level: debug\n  format: json\n"))
	if err != nil {
		t.Fatal(err)
	}
	hs, err := c.HealthSettings()
	if err != nil || hs.Timeout.Minutes() != 3 || hs.Threshold != 2 {
		t.Errorf("HealthSettings = %+v, %v", hs, err)
	}
	if hs.Interval.Seconds() != 2 || hs.GracePeriod.Seconds() != 5 {
		t.Errorf("unset health keys must keep defaults: %+v", hs)
	}
}

func TestCaptureLockfileOnlyNotImplemented(t *testing.T) {
	_, err := Load(writeTemp(t, "capture:\n  compose_pin_style: lockfile-only\n"))
	if err == nil || !strings.Contains(err.Error(), "not implemented yet") {
		t.Fatalf("lockfile-only must be rejected as not implemented: %v", err)
	}
}

// U10c: hooks_root must be absolute and must not be "/" (which would allow
// any executable), so a bad value fails at startup, not at the first hook.
func TestLoad_HooksRootValidated(t *testing.T) {
	for _, bad := range []string{"hooks", "./hooks", "/", "//"} {
		if _, err := Load(writeTemp(t, "hooks:\n  hooks_root: \""+bad+"\"\n")); err == nil {
			t.Errorf("hooks_root %q must be refused", bad)
		}
	}
	for _, good := range []string{"", "/hooks", "/etc/bulwark/hooks"} {
		if _, err := Load(writeTemp(t, "hooks:\n  hooks_root: \""+good+"\"\n")); err != nil {
			t.Errorf("hooks_root %q: unexpected error %v", good, err)
		}
	}
}

func TestDeadmanConfigValidation(t *testing.T) {
	tok := "tok" + "en-abc123"
	bad := []string{
		"notifications:\n  deadman:\n    fail_url: https://hc.example.com/" + tok + "/fail\n",
		"notifications:\n  deadman:\n    url: ftp://hc.example.com/" + tok + "\n",
		"notifications:\n  deadman:\n    url: hc.example.com/" + tok + "\n",
		"notifications:\n  deadman:\n    url: https://hc.example.com/" + tok + "\n    fail_url: file:///" + tok + "\n",
	}
	for _, y := range bad {
		_, err := Load(writeTemp(t, y))
		if err == nil {
			t.Errorf("Load(%q) must fail", y)
			continue
		}
		if strings.Contains(err.Error(), tok) {
			t.Errorf("validation error leaks the URL token: %v", err)
		}
	}
	good := "notifications:\n  deadman:\n    url: https://hc.example.com/" + tok + "\n    fail_url: https://hc.example.com/" + tok + "/fail\n"
	c, err := Load(writeTemp(t, good))
	if err != nil {
		t.Fatal(err)
	}
	if c.Notifications.Deadman.URL == "" || c.Notifications.Deadman.FailURL == "" {
		t.Fatalf("deadman not parsed: %+v", c.Notifications.Deadman)
	}
}

func TestDeadmanURLSupportsEnvAndFile(t *testing.T) {
	t.Setenv("HC_PING_URL", "https://hc.example.com/ping/abc")
	c, err := Load(writeTemp(t, "notifications:\n  deadman:\n    url: ${HC_PING_URL}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Notifications.Deadman.URL != "https://hc.example.com/ping/abc" {
		t.Fatalf("env not expanded: %q", c.Notifications.Deadman.URL)
	}
	t.Setenv("HC_PING_URL", "")
	f := filepath.Join(t.TempDir(), "url")
	if err := os.WriteFile(f, []byte("https://hc.example.com/ping/xyz\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HC_PING_URL_FILE", f)
	os.Unsetenv("HC_PING_URL")
	c, err = Load(writeTemp(t, "notifications:\n  deadman:\n    url: ${HC_PING_URL}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Notifications.Deadman.URL != "https://hc.example.com/ping/xyz" {
		t.Fatalf("_FILE not honoured: %q", c.Notifications.Deadman.URL)
	}
}

func TestInsecureRegistryConfig(t *testing.T) {
	bad := []string{
		"registries:\n  plain_http: ['*']\n",
		"registries:\n  plain_http: ['*.example.com']\n",
		"registries:\n  plain_http: ['http://registry.example.com']\n",
		"registries:\n  insecure_tls: ['registry.example.com/v2']\n",
		"registries:\n  insecure_tls: ['']\n",
		"registries:\n  plain_http: ['registry.example.com']\n  insecure_tls: ['registry.example.com']\n",
		"registries:\n  plain_http: ['docker.io']\n",
		"registries:\n  insecure_tls: ['registry-1.docker.io']\n",
	}
	for _, y := range bad {
		if _, err := Load(writeTemp(t, y)); err == nil {
			t.Errorf("Load(%q) must fail", y)
		}
	}
	c, err := Load(writeTemp(t, "registries:\n  plain_http: ['registry.example.com:5000']\n  insecure_tls: ['192.0.2.7']\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Registries.PlainHTTP) != 1 || len(c.Registries.InsecureTLS) != 1 {
		t.Fatalf("not parsed: %+v", c.Registries)
	}
	d := Defaults()
	if len(d.Registries.PlainHTTP) != 0 || len(d.Registries.InsecureTLS) != 0 {
		t.Fatal("insecure registry lists must default to empty")
	}
}

// Review M3: jitter delays the cycle start and the maintenance window is
// checked after the delay, so jitter must be shorter than every window.
func TestScheduleJitterVersusMaintenanceWindows(t *testing.T) {
	win := func(start, end string) string {
		return "  maintenance_windows:\n    - start: \"" + start + "\"\n      end: \"" + end + "\"\n"
	}
	bad := []string{
		"schedule:\n  jitter: 30m\n" + win("03:00", "03:30"),
		"schedule:\n  jitter: 1h\n" + win("03:00", "04:00"),
		"schedule:\n  jitter: 45m\n" + win("23:30", "00:15"), // wraps midnight: 45m long
	}
	for _, y := range bad {
		if _, err := Load(writeTemp(t, y)); err == nil || !strings.Contains(err.Error(), "maintenance_windows") {
			t.Errorf("Load(%q) must fail naming the window, got %v", y, err)
		}
	}
	good := []string{
		"schedule:\n  jitter: 5m\n" + win("03:00", "03:30"),
		"schedule:\n  jitter: 44m\n" + win("23:30", "00:15"),
		"schedule:\n" + win("03:00", "03:30"), // no jitter
	}
	for _, y := range good {
		if _, err := Load(writeTemp(t, y)); err != nil {
			t.Errorf("Load(%q): %v", y, err)
		}
	}
}

// cleanup.images is a consumed key: strict decode accepts it, it defaults to
// off, and an unknown sibling is rejected.
func TestLoad_CleanupImages(t *testing.T) {
	c, err := Load(writeTemp(t, "cleanup:\n  images: true\n"))
	if err != nil {
		t.Fatalf("cleanup.images rejected: %v", err)
	}
	if !c.Cleanup.Images {
		t.Error("cleanup.images not decoded")
	}
	if Defaults().Cleanup.Images {
		t.Error("cleanup.images must default to false")
	}
	if _, err := Load(writeTemp(t, "cleanup:\n  imagez: true\n")); err == nil {
		t.Error("unknown cleanup key accepted")
	}
}
