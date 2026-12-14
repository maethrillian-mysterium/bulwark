package cve

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// grypeReport is the subset of `grype <image> -o json` output we consume.
type grypeReport struct {
	// Matches is a pointer so an absent or null "matches" (a truncated or
	// foreign file) can be told apart from grype's "matches": [] for an
	// image it scanned and found clean.
	Matches *[]struct {
		Vulnerability struct {
			ID       string `json:"id"`
			Severity string `json:"severity"`
		} `json:"vulnerability"`
		Artifact struct {
			Name string `json:"name"`
		} `json:"artifact"`
	} `json:"matches"`
	Source struct {
		Target struct {
			UserInput   string   `json:"userInput"`
			ImageID     string   `json:"imageID"`
			RepoTags    []string `json:"tags"`
			RepoDigests []string `json:"repoDigests"`
		} `json:"target"`
	} `json:"source"`
}

func grypeVulns(rep grypeReport) []Vuln {
	var out []Vuln
	idx := make(map[string]int) // ID -> index in out (dedup keeping the worst severity)
	if rep.Matches == nil {
		return nil
	}
	for _, m := range *rep.Matches {
		id := m.Vulnerability.ID
		if id == "" {
			continue
		}
		if i, ok := idx[id]; ok {
			out[i].Severity = mergeSeverity(out[i].Severity, ParseSeverity(m.Vulnerability.Severity))
			continue
		}
		idx[id] = len(out)
		out = append(out, Vuln{
			ID:       id,
			Severity: ParseSeverity(m.Vulnerability.Severity),
			PkgName:  m.Artifact.Name,
		})
	}
	return out
}

// errGrypeNoMatches: grype always writes "matches" (an empty array for a
// clean image), so a report without it is truncated or not a grype report.
// The image is unknown, not clean.
func errGrypeNoMatches(name string) error {
	return fmt.Errorf("cve: grype report for %q has no matches field (truncated, or not a grype report) - unknown, not clean", name)
}

// ParseGrypeReport parses one `grype -o json` report, returning the scanned
// image reference (source.target.userInput) and its de-duplicated vulns. A
// report with no "matches" field is an error (fail closed).
func ParseGrypeReport(data []byte) (artifact string, vulns []Vuln, err error) {
	var rep grypeReport
	if err := json.Unmarshal(data, &rep); err != nil {
		return "", nil, fmt.Errorf("cve: parse grype report: %w", err)
	}
	if rep.Matches == nil {
		return rep.Source.Target.UserInput, nil, errGrypeNoMatches(rep.Source.Target.UserInput)
	}
	return rep.Source.Target.UserInput, grypeVulns(rep), nil
}

// GrypeDirSource is a Source backed by a directory of `grype -o json` reports.
// It implements the same pluggable cve.Source seam as TrivyDirSource and
// reuses the shared digest-strict matching, so current vs candidate images
// (same tag, different digest) don't collapse onto one report.
type GrypeDirSource struct {
	Dir string
}

// Vulns scans the report directory for a report describing ref. No matching
// report yields ErrNoReport; a matching report with no "matches" field yields
// an error. Both are unknown, never clean.
func (g GrypeDirSource) Vulns(ctx context.Context, ref string) ([]Vuln, error) {
	if g.Dir == "" {
		return nil, fmt.Errorf("cve: grype report_dir is empty")
	}
	entries, err := os.ReadDir(g.Dir)
	if err != nil {
		return nil, fmt.Errorf("cve: read grype report_dir: %w", err)
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".json") {
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		data, rerr := os.ReadFile(filepath.Join(g.Dir, e.Name()))
		if rerr != nil {
			continue
		}
		var rep grypeReport
		if json.Unmarshal(data, &rep) != nil {
			continue
		}
		t := rep.Source.Target
		if matchArtifact(ref, t.UserInput, t.RepoDigests, t.RepoTags) {
			if rep.Matches == nil {
				return nil, errGrypeNoMatches(ref)
			}
			return grypeVulns(rep), nil
		}
	}
	return nil, noReport(ref)
}
