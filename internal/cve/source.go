package cve

import (
	"context"
	"errors"
	"fmt"
)

// ErrNoReport means the source has no scan report for the requested image:
// it was not scanned (yet). It is "unknown", not "clean".
var ErrNoReport = errors.New("cve: no scan report for this image")

func noReport(ref string) error { return fmt.Errorf("%w (%s)", ErrNoReport, ref) }

// Vuln is a single known vulnerability present in an image.
type Vuln struct {
	ID       string // e.g. "CVE-2024-1234" or a GHSA id
	Severity Severity
	PkgName  string
	Title    string
}

// Source returns the vulnerabilities known for a given image reference. It is
// the pluggable seam: Trivy (filesystem reports) is the first implementation,
// with room for a Trivy server, Grype, OSV, or Docker Scout behind the same
// interface.
type Source interface {
	// Vulns returns the vulnerabilities present in the image identified by
	// ref ("repo:tag", "repo:tag@digest", or "repo@digest"). A nil error with
	// an empty slice means "scanned, none found". A non-nil error means
	// "unknown": callers skip urgency for that pair, and the verify gate's
	// vuln axis fails closed. An image with no scan report at all returns an
	// error wrapping ErrNoReport, never (nil, nil): an unscanned image must
	// not read as clean.
	Vulns(ctx context.Context, ref string) ([]Vuln, error)
}
