package cve

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// trivyReport is the subset of `trivy image --format json` output we consume.
type trivyReport struct {
	ArtifactName string `json:"ArtifactName"`
	Metadata     struct {
		RepoDigests []string `json:"RepoDigests"`
		RepoTags    []string `json:"RepoTags"`
	} `json:"Metadata"`
	Results []struct {
		Target          string `json:"Target"`
		Class           string `json:"Class"`
		Type            string `json:"Type"`
		Vulnerabilities []struct {
			VulnerabilityID string `json:"VulnerabilityID"`
			PkgName         string `json:"PkgName"`
			Severity        string `json:"Severity"`
			Title           string `json:"Title"`
		} `json:"Vulnerabilities"`
	} `json:"Results"`
}

func vulnsFromReport(rep trivyReport) []Vuln {
	var out []Vuln
	idx := make(map[string]int) // ID -> index in out (dedup keeping the worst severity)
	for _, res := range rep.Results {
		for _, v := range res.Vulnerabilities {
			if v.VulnerabilityID == "" {
				continue
			}
			if i, ok := idx[v.VulnerabilityID]; ok {
				out[i].Severity = mergeSeverity(out[i].Severity, ParseSeverity(v.Severity))
				continue
			}
			idx[v.VulnerabilityID] = len(out)
			out = append(out, Vuln{
				ID:       v.VulnerabilityID,
				Severity: ParseSeverity(v.Severity),
				PkgName:  v.PkgName,
				Title:    v.Title,
			})
		}
	}
	return out
}

// hasVulnTarget reports whether a Trivy report analysed packages for
// vulnerabilities. Trivy lists one Result per scanned package target (Class
// "os-pkgs" for the OS, "lang-pkgs" for each language lockfile or binary)
// even when it has no vulnerabilities. A report without one analysed no
// packages: Trivy found no OS or packages, the file is truncated, or it was
// a secret or misconfiguration scan (Class "secret", "config", ...). A Result
// carrying vulnerabilities counts whatever its Class. Reports
// from Trivy versions before Class existed count when a Result names a
// package Type.
func hasVulnTarget(rep trivyReport) bool {
	for _, res := range rep.Results {
		if len(res.Vulnerabilities) > 0 {
			return true // findings prove packages were analysed
		}
		switch res.Class {
		case "os-pkgs", "lang-pkgs":
			return true
		case "":
			if res.Type != "" {
				return true
			}
		}
	}
	return false
}

// errTrivyNoResults: the report analysed no packages (see hasVulnTarget), so
// the image is unknown, not clean.
func errTrivyNoResults(name string) error {
	return fmt.Errorf("cve: trivy report for %q has no package Results (nothing was scanned for vulnerabilities, or the file is truncated) - unknown, not clean", name)
}

// ParseTrivyReport parses one Trivy JSON report, returning the artifact name
// it describes and the de-duplicated vulnerabilities it contains. A report
// with no Results is an error (fail closed), never an empty clean list.
func ParseTrivyReport(data []byte) (artifact string, vulns []Vuln, err error) {
	var rep trivyReport
	if err := json.Unmarshal(data, &rep); err != nil {
		return "", nil, fmt.Errorf("cve: parse trivy report: %w", err)
	}
	if !hasVulnTarget(rep) {
		return rep.ArtifactName, nil, errTrivyNoResults(rep.ArtifactName)
	}
	return rep.ArtifactName, vulnsFromReport(rep), nil
}

// TrivyDirSource is a Source backed by a directory of Trivy JSON reports (as
// written by `trivy image --format json -o <dir>/<name>.json`). A requested
// image ref is matched against each report's ArtifactName / RepoDigests /
// RepoTags. Read-only and safe for concurrent use.
type TrivyDirSource struct {
	Dir string
}

// Vulns scans the report directory for a report describing ref and returns its
// vulnerabilities. No matching report yields ErrNoReport: the image was not
// scanned. A matching report with no Results yields an error too: nothing was
// analysed, so the image is unknown, not clean.
func (t TrivyDirSource) Vulns(ctx context.Context, ref string) ([]Vuln, error) {
	if t.Dir == "" {
		return nil, fmt.Errorf("cve: trivy report_dir is empty")
	}
	entries, err := os.ReadDir(t.Dir)
	if err != nil {
		return nil, fmt.Errorf("cve: read trivy report_dir: %w", err)
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".json") {
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		data, rerr := os.ReadFile(filepath.Join(t.Dir, e.Name()))
		if rerr != nil {
			continue
		}
		var rep trivyReport
		if json.Unmarshal(data, &rep) != nil {
			continue
		}
		if matchArtifact(ref, rep.ArtifactName, rep.Metadata.RepoDigests, rep.Metadata.RepoTags) {
			if !hasVulnTarget(rep) {
				return nil, errTrivyNoResults(ref)
			}
			return vulnsFromReport(rep), nil
		}
	}
	return nil, noReport(ref)
}

// matchArtifact reports whether ref refers to the same image a report
// describes. When ref is digest-pinned, matching is STRICT on digest — this is
// what keeps "current" and "candidate" (same tag, different digest) from
// collapsing onto a single report and reporting zero closed CVEs. Without a
// digest, it falls back to repo:tag / exact matching.
func matchArtifact(ref, artifact string, digests, tags []string) bool {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return false
	}
	if rd := digestOf(ref); rd != "" {
		if digestOf(artifact) == rd {
			return true
		}
		for _, d := range digests {
			if digestOf(d) == rd {
				return true
			}
		}
		return artifact == ref
	}
	if eqImageRef(ref, artifact) {
		return true
	}
	for _, tg := range tags {
		if eqImageRef(ref, tg) {
			return true
		}
	}
	return false
}

func eqImageRef(a, b string) bool {
	return a != "" && b != "" && (a == b || trimDigest(a) == trimDigest(b))
}

func trimDigest(s string) string {
	if i := strings.Index(s, "@"); i >= 0 {
		return s[:i]
	}
	return s
}

func digestOf(s string) string {
	if i := strings.Index(s, "@"); i >= 0 {
		return s[i+1:]
	}
	return ""
}
