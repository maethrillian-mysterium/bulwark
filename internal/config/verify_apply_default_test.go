package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/maethrillian-mysterium/bulwark/internal/verify"
)

func loadYAML(t *testing.T, y string) *Config {
	t.Helper()
	p := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(p, []byte(y), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return c
}

// loadYAMLMaybe is loadYAML that tolerates a config Load rejects (nil).
func loadYAMLMaybe(t *testing.T, y string) *Config {
	t.Helper()
	p := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(p, []byte(y), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(p)
	if err != nil {
		return nil
	}
	return c
}

// H9: with --apply, an unset verify.enabled turns the gate on with the
// signature axis in block mode.
func TestApplyVerifyDefaults_UnsetTurnsOnWithApply(t *testing.T) {
	for name, c := range map[string]*Config{
		"defaults":               Defaults(),
		"no verify":              loadYAML(t, "logging:\n  level: info\n"),
		"verify, no enabled key": loadYAML(t, "verify:\n  vuln:\n    block_threshold: critical\n"),
	} {
		t.Run(name, func(t *testing.T) {
			w, err := c.ApplyVerifyDefaults(true)
			if err != nil || w != "" {
				t.Fatalf("ApplyVerifyDefaults: %q, %v", w, err)
			}
			pol := c.VerifyPolicy()
			if !pol.Enabled || pol.Signature.Mode != verify.ModeBlock {
				t.Fatalf("verify must default on with signature=block under --apply, got %+v", pol)
			}
		})
	}
}

func TestApplyVerifyDefaults_NoApplyChangesNothing(t *testing.T) {
	c := Defaults()
	if w, err := c.ApplyVerifyDefaults(false); err != nil || w != "" {
		t.Fatalf("got %q, %v", w, err)
	}
	if c.Verify.Enabled {
		t.Fatal("without --apply verify stays as configured")
	}
}

// Acceptance: --apply with verify explicitly off keeps it off and returns a
// loud warning for the caller to log.
func TestApplyVerifyDefaults_ExplicitOffWarns(t *testing.T) {
	c := loadYAML(t, "verify:\n  enabled: false\n")
	w, err := c.ApplyVerifyDefaults(true)
	if err != nil {
		t.Fatal(err)
	}
	if c.Verify.Enabled {
		t.Fatal("an explicit verify.enabled: false must be honoured")
	}
	if !strings.Contains(w, "NOTHING will auto-apply") {
		t.Fatalf("want a loud warning naming the consequence, got %q", w)
	}
}

// A verify block that was inert while off is validated once --apply turns it
// on, so a typo'd mode fails startup instead of silently passing.
func TestApplyVerifyDefaults_ValidatesTheDefaultedBlock(t *testing.T) {
	c := loadYAML(t, "verify:\n  signature:\n    mode: blok\n")
	if _, err := c.ApplyVerifyDefaults(true); err == nil || !strings.Contains(err.Error(), "--apply") {
		t.Fatalf("want a startup error mentioning --apply, got %v", err)
	}
}

func TestMappingHasPath(t *testing.T) {
	if !loadYAML(t, "verify:\n  enabled: true\n").Verify.enabledWritten {
		t.Fatal("enabled: true is written")
	}
	if loadYAML(t, "verify:\n  signature:\n    mode: warn\n").Verify.enabledWritten {
		t.Fatal("no enabled key is unset")
	}
	if loadYAML(t, "verify:\n").Verify.enabledWritten {
		t.Fatal("a null verify block is unset")
	}
	if mappingValue(nil, "verify") != nil {
		t.Fatal("nil node")
	}
	for _, y := range []string{"verify:\n  enabled:\n", "verify:\n  enabled: null\n", "verify:\n  enabled: ${BULWARK_TEST_UNSET_VAR_U10E}\n"} {
		if c := loadYAMLMaybe(t, y); c != nil && c.Verify.enabledWritten {
			t.Fatalf("a non-boolean enabled value must read as unset (verify on): %q", y)
		}
	}
}

// The shipped example config must start under --apply: verify defaults on,
// and the signature axis trusts no publisher until identities are filled in.
func TestApplyVerifyDefaults_ExampleConfigStarts(t *testing.T) {
	c, err := Load(exampleConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.ApplyVerifyDefaults(true); err != nil {
		t.Fatalf("example config must start with --apply: %v", err)
	}
	if pol := c.VerifyPolicy(); !pol.Enabled || pol.Signature.Mode != verify.ModeBlock {
		t.Fatalf("example under --apply: want verify on, signature block; got %+v", pol)
	}
}

func TestVerifyWarnings_VulnBlockWithoutSource(t *testing.T) {
	c := Defaults()
	c.Verify.Enabled = true
	c.Verify.Signature.Mode = "off"
	c.Verify.Vuln.BlockThreshold = "high"
	w := c.VerifyWarnings()
	if len(w) != 1 || !strings.Contains(w[0], "blocked as unscanned") {
		t.Fatalf("want the no-source advisory, got %v", w)
	}
	for _, typ := range []string{"", "grype", "docker-scout", "registry"} {
		c.Security.Enabled = true
		c.Security.CVESource = CVESourceConfig{Type: typ}
		dir := "/var/lib/bulwark/reports"
		switch typ {
		case "grype":
			c.Security.CVESource.Grype.ReportDir = dir
		case "docker-scout":
			c.Security.CVESource.DockerScout.ReportDir = dir
		case "registry":
			c.Security.CVESource.Registry.ReportDir = dir
		default:
			c.Security.CVESource.Trivy.ReportDir = dir
		}
		if got := c.VerifyWarnings(); len(got) != 0 {
			t.Fatalf("%q with a report_dir: want no advisory, got %v", typ, got)
		}
	}
}
