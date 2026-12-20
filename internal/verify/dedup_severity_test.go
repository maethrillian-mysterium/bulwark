package verify

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/maethrillian-mysterium/bulwark/internal/cve"
)

func TestGate_TrivyDuplicateIDKeepsHighestSeverity(t *testing.T) {
	dir := t.TempDir()
	d := "sha256:" + "ab" + string(make([]byte, 0))
	for len(d) < 71 {
		d += "c"
	}
	rep := `{"ArtifactName":"app:1@` + d + `","Metadata":{"RepoDigests":["app@` + d + `"]},
"Results":[
 {"Target":"debian","Class":"os-pkgs","Vulnerabilities":[{"VulnerabilityID":"CVE-2024-0001","PkgName":"golang-1.19","Severity":"LOW"}]},
 {"Target":"usr/bin/app","Class":"lang-pkgs","Vulnerabilities":[{"VulnerabilityID":"CVE-2024-0001","PkgName":"stdlib","Severity":"CRITICAL"}]}
]}`
	if err := os.WriteFile(filepath.Join(dir, "app.json"), []byte(rep), 0o644); err != nil {
		t.Fatal(err)
	}
	g := Gate{Policy: Policy{Enabled: true, Vuln: VulnPolicy{Mode: ModeBlock, BlockThreshold: cve.SeverityHigh}}, Vulns: cve.NewTrivyReportDir(dir)}
	v := g.Evaluate(context.Background(), Input{PinnedRef: "app:1@" + d})
	t.Logf("decision=%s reasons=%v", v.Decision, v.Reasons)
	if v.Decision != DecisionBlock {
		t.Errorf("CRITICAL finding dropped by first-wins dedup: gate %s", v.Decision)
	}
}
