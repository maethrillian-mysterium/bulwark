package cve

import (
	"strconv"
	"strings"
)

// isJSONReport reports whether name is a JSON/SARIF report file the report-dir
// sources should attempt to parse.
func isJSONReport(name string) bool {
	n := strings.ToLower(name)
	return strings.HasSuffix(n, ".json") || strings.HasSuffix(n, ".sarif")
}

// cveIDFrom picks the first value that looks like a vulnerability id (CVE-*,
// GHSA-*, or any non-empty id), preferring a CVE form.
func cveIDFrom(candidates ...string) string {
	var fallback string
	for _, c := range candidates {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		if strings.HasPrefix(strings.ToUpper(c), "CVE-") {
			return c
		}
		if fallback == "" {
			fallback = c
		}
	}
	return fallback
}

// severityFromScore buckets a CVSS base score (as a string, e.g. "9.8") into a
// severity band per the CVSS v3 qualitative ranges. A non-numeric score (e.g. a
// bare CVSS vector) yields SeverityUnknown.
func severityFromScore(score string) Severity {
	f, err := strconv.ParseFloat(strings.TrimSpace(score), 64)
	if err != nil {
		return SeverityUnknown
	}
	switch {
	case f >= 9.0:
		return SeverityCritical
	case f >= 7.0:
		return SeverityHigh
	case f >= 4.0:
		return SeverityMedium
	case f > 0.0:
		return SeverityLow
	default:
		return SeverityUnknown
	}
}

// refMatchesFilename is a fallback for reports that do not declare their image
// in content: it matches ref against the report's base filename (minus a
// .json/.sarif[.json] suffix) under the common convention of sanitizing "/" and
// ":" to "_". It never matches an empty ref, and never a digest-pinned ref: a
// filename cannot prove which digest was scanned, so a report written for an
// older digest of the same tag must not vouch for a new one.
func refMatchesFilename(ref, filename string) bool {
	ref = strings.TrimSpace(ref)
	if ref == "" || digestOf(ref) != "" {
		return false
	}
	base := filename
	for _, suf := range []string{".sarif.json", ".sarif", ".json"} {
		if strings.HasSuffix(strings.ToLower(base), suf) {
			base = base[:len(base)-len(suf)]
			break
		}
	}
	san := func(s string) string {
		s = trimDigest(s) // filename convention drops the digest
		r := strings.NewReplacer("/", "_", ":", "_", "@", "_")
		return strings.ToLower(r.Replace(s))
	}
	return san(ref) == strings.ToLower(base)
}

// mergeSeverity picks the severity to keep when one vulnerability ID is
// reported more than once (OS and language results, repeated matches). It
// keeps the most severe. SeverityUnknown sorts lowest but the gate treats it
// as blocking, so it must outrank every known severity except Critical:
// otherwise a later Unknown could be dropped in favour of a Low, or an
// earlier Low could hide a later Unknown.
func mergeSeverity(a, b Severity) Severity {
	if a == SeverityCritical || b == SeverityCritical {
		return SeverityCritical
	}
	if a == SeverityUnknown || b == SeverityUnknown {
		return SeverityUnknown
	}
	if b > a {
		return b
	}
	return a
}
