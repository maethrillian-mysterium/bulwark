package classifier

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/maethrillian-mysterium/bulwark/pkg/types"
)

// OCIVersionLabel is the image-config label the classifier reads to learn
// which upstream version a digest actually contains when the tag alone does
// not say (floating tags such as "16", "stable" or "lts").
const OCIVersionLabel = "org.opencontainers.image.version"

// VersionEvidence carries the version each side of a digest change claims to
// be, read from the image config (OCIVersionLabel). An empty field means the
// version could not be read; the classifier then cannot show the change is a
// patch bump and fails closed to REVIEW.
type VersionEvidence struct {
	Current   string
	Available string
}

// IsFloatingTag reports whether tag is NOT patch-precise: the same tag can
// legitimately move to a different upstream version. A tag is precise only
// when it parses as a full major.minor.patch version whose suffix, if any,
// is made solely of recognised pre-release tokens (numbers, and rc, alpha,
// beta, pre carrying a number) or a LinuxServer.io -lsN marker.
// Everything else floats: "16", "16.3", "stable", "lts", "3.19-alpine",
// "1.2.3-stable", "1.2.3-alpine", "1.2.3-foo". An unrecognised suffix word
// is not proof of a fixed version, so it fails closed. "latest" has its own
// policy row and never reaches the floating-tag check, but it is still
// reported as floating here so callers that gather evidence do not have to
// special-case it.
func IsFloatingTag(tag string) bool {
	if tag == "" {
		return false // digest-pinned: nothing can float
	}
	return !preciseTagRE.MatchString(tag)
}

// preciseTagRE is the whole grammar of a patch-precise tag: an optional
// "v" or "version-" prefix, major.minor.patch, then optionally pre-release
// identifiers that are each a number or a pre-release word carrying a number
// ("rc1", "beta.2"), numeric build metadata, and a final -lsN marker. One
// separator between parts, nothing else. A bare "rc" or "beta" floats:
// publishers move such tags along rc1, rc2.
var preciseTagRE = regexp.MustCompile(`(?i)^(v|version-)?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)` +
	`(-` + preIdent + `(\.` + preIdent + `)*)?` +
	`(\+[0-9]+(\.[0-9]+)*)?` +
	`(-ls[0-9]+)?$`)

const preIdent = `([0-9]+|(rc|alpha|beta|pre)([0-9]+|\.[0-9]+))`

// labelVersion is a loosely parsed version label: one or more dot-separated
// numeric components and whatever follows them.
type labelVersion struct {
	parts  []int
	suffix string // "" or the text after the numeric core, leading '-' kept
	lsio   bool   // suffix is exactly a LinuxServer.io "-ls<n>" rebuild marker
}

// parseLabelVersion parses an OCI version label such as "16.4", "v1.2.3",
// "29.0.1-ls45" or "1.2.3-rc1". It returns ok=false when the label has no
// leading numeric component.
func parseLabelVersion(s string) (labelVersion, bool) {
	s = strings.TrimSpace(s)
	if len(s) > 1 && (s[0] == 'v' || s[0] == 'V') && s[1] >= '0' && s[1] <= '9' {
		s = s[1:]
	}
	s = strings.TrimPrefix(s, "version-")
	var lv labelVersion
	for {
		i := 0
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
		if i == 0 || i > 9 {
			return labelVersion{}, false // no digits where a component must be, or absurdly long
		}
		n, err := strconv.Atoi(s[:i])
		if err != nil {
			return labelVersion{}, false
		}
		lv.parts = append(lv.parts, n)
		s = s[i:]
		// Another component only if a '.' is followed by a digit.
		if len(s) >= 2 && s[0] == '.' && s[1] >= '0' && s[1] <= '9' {
			s = s[1:]
			continue
		}
		break
	}
	lv.suffix = s
	lv.lsio = s != "" && lsioSuffixRE.MatchString(s) && lsioSuffixRE.FindString(s) == s
	return lv, true
}

// sameCore reports whether a and b have identical numeric components.
func sameCore(a, b labelVersion) bool {
	if len(a.parts) != len(b.parts) {
		return false
	}
	for i := range a.parts {
		if a.parts[i] != b.parts[i] {
			return false
		}
	}
	return true
}

// tagPrefix returns the leading numeric components a floating tag pins, for
// example [16] for "16", [3 19] for "3.19-alpine" and nil for "stable".
func tagPrefix(tag string) []int {
	lv, ok := parseLabelVersion(tag)
	if !ok {
		return nil
	}
	return lv.parts
}

// floatingOutcome is the verdict of the floating-tag check.
type floatingOutcome int

const (
	// floatingUnproven: the change cannot be shown to be a patch bump. REVIEW.
	floatingUnproven floatingOutcome = iota
	// floatingRebuild: both digests claim the same upstream version.
	floatingRebuild
	// floatingPatch: only the last version component increased.
	floatingPatch
)

// EvidenceCanMatter reports whether the version of a candidate image can show
// that a digest change on a floating tag is safe, given the version label of
// the running image. When it is false judgeFloating says "unproven" whatever
// the candidate's label is, so callers can leave it unread.
func EvidenceCanMatter(tag, current string) bool {
	pre := tagPrefix(tag)
	cur, ok := parseLabelVersion(current)
	return pre != nil && ok && hasPrefix(cur, pre)
}

func hasPrefix(v labelVersion, pre []int) bool {
	return len(v.parts) >= len(pre) && slices.Equal(v.parts[:len(pre)], pre)
}

// judgeFloating decides what a digest change on floating tag actually is,
// from the version labels of the two digests. It returns the outcome and a
// sentence for the rationale. It fails closed: every case it does not
// positively recognise as a rebuild or a patch bump is floatingUnproven.
//
// The tag must pin a version number ("16", "3.19-alpine"); both labels must
// start with it. A tag with no number ("stable") is never proven, because a
// label inherited from a base image would look identical on both digests.
//
// A patch bump is: the same number of numeric components (at least two), all
// equal except the last, the last strictly greater, and no suffix on either
// side other than a LinuxServer.io -lsN marker. A two-component bump counts
// only under a tag that pins exactly the first component, so PostgreSQL's
// 16.3 -> 16.4 under "16" is a patch bump; a project that uses two components
// as major.minor under a major tag gets the same answer, which is why the
// trade-off is recorded in the rationale note and why operators can ratchet
// a container up with an override.
func judgeFloating(tag string, ev *VersionEvidence) (floatingOutcome, string) {
	if ev != nil && !EvidenceCanMatter(tag, ev.Current) && strings.TrimSpace(ev.Available) == "" {
		return floatingUnproven, whyEvidenceCannotMatter(tag, ev.Current)
	}
	if ev == nil || strings.TrimSpace(ev.Current) == "" || strings.TrimSpace(ev.Available) == "" {
		return floatingUnproven, fmt.Sprintf("Floating tag %q moved to a new digest and the image version (%s) could not be read from both digests, so a patch-only change cannot be shown.", tag, OCIVersionLabel)
	}
	cur, cOK := parseLabelVersion(ev.Current)
	avl, aOK := parseLabelVersion(ev.Available)
	if !cOK || !aOK {
		return floatingUnproven, fmt.Sprintf("Floating tag %q moved from version %q to %q; at least one is not a numeric version, so a patch-only change cannot be shown.", tag, ev.Current, ev.Available)
	}
	// A tag that pins no version number ("stable", "lts", "edge") gives the
	// labels nothing to be checked against. Docker copies LABELs from the
	// base image, so an app that sets no label of its own reports its base's
	// version ("24.04") on both digests while the app itself jumps a major.
	// Such tags are never proven.
	pre := tagPrefix(tag)
	if pre == nil {
		return floatingUnproven, fmt.Sprintf("Floating tag %q pins no version number, so its image version labels (%q → %q) cannot be checked against it; a version label can be inherited from a base image.", tag, ev.Current, ev.Available)
	}
	// The tag's own numeric prefix must agree with both labels; a mismatch
	// means the labels describe something other than what the tag pins.
	{
		for _, v := range []labelVersion{cur, avl} {
			if !hasPrefix(v, pre) {
				return floatingUnproven, fmt.Sprintf("Floating tag %q does not match image versions %q and %q.", tag, ev.Current, ev.Available)
			}
		}
	}
	// A rebuild verdict ("same release, new digest") needs BOTH labels to be
	// precise releases (major.minor.patch, after the optional v and -lsN the
	// grammar allows; see labelPrecise). A label as vague as the tag ("2" on tag "2", "16.4" on
	// tag "16") stays the same while the release moves 2.1 -> 2.5, and two
	// vague labels that merely differ in text ("2-ls5" -> "2-ls6", "v2" -> "2",
	// "16.4" -> "v16.4", "16.4-ls1" -> "16.4-ls2") prove nothing either. Only
	// the forward patch bump below accepts imprecise labels.
	// "Precise" for a label that goes through sameCore is at least three
	// numeric components with at most an -lsN marker (LinuxServer.io's sonarr
	// labels 4.0.10.2544-ls45); a label equal on both digests that carries a
	// pre-release or variant suffix must match the strict tag grammar.
	labelPrecise := func(lv labelVersion) bool { return len(lv.parts) >= 3 && (lv.suffix == "" || lv.lsio) }
	rebuild := func(ok bool, msg string) (floatingOutcome, string) {
		if !ok {
			return floatingUnproven, fmt.Sprintf("Floating tag %q: image version labels (%q → %q) are not both a precise release (major.minor.patch), so a rebuild of the same release cannot be shown.", tag, ev.Current, ev.Available)
		}
		return floatingRebuild, msg
	}
	suffixOK := func(v labelVersion) bool { return v.suffix == "" || v.lsio }
	if !suffixOK(cur) || !suffixOK(avl) {
		if strings.TrimSpace(ev.Current) == strings.TrimSpace(ev.Available) {
			return rebuild(preciseTagRE.MatchString(strings.TrimSpace(ev.Current)), fmt.Sprintf("Floating tag %q: image version unchanged (%s); rebuild of the same release.", tag, ev.Available))
		}
		return floatingUnproven, fmt.Sprintf("Floating tag %q moved from version %q to %q; pre-release or variant suffixes cannot be shown to be a patch-only change.", tag, ev.Current, ev.Available)
	}
	if sameCore(cur, avl) {
		return rebuild(labelPrecise(cur) && labelPrecise(avl), fmt.Sprintf("Floating tag %q: image version unchanged (%s → %s); rebuild of the same release.", tag, ev.Current, ev.Available))
	}
	n := len(cur.parts)
	if n < 2 || len(avl.parts) != n {
		return floatingUnproven, fmt.Sprintf("Floating tag %q moved from version %q to %q, which is not a patch-only change.", tag, ev.Current, ev.Available)
	}
	for i := 0; i < n-1; i++ {
		if cur.parts[i] != avl.parts[i] {
			return floatingUnproven, fmt.Sprintf("Floating tag %q moved from version %q to %q, which is not a patch-only change.", tag, ev.Current, ev.Available)
		}
	}
	// A two-component bump only gets here under a tag that pins exactly the
	// first component (postgres:16, 16.3 → 16.4): a tag with no number was
	// rejected above, and a tag pinning both components fails the prefix
	// check on any move.
	if avl.parts[n-1] <= cur.parts[n-1] {
		return floatingUnproven, fmt.Sprintf("Floating tag %q moved from version %q to %q, which is not a forward patch bump.", tag, ev.Current, ev.Available)
	}
	return floatingPatch, fmt.Sprintf("Floating tag %q: image version moved %s → %s, a patch-only change.", tag, ev.Current, ev.Available)
}

// whyEvidenceCannotMatter explains a change whose candidate was not read
// because the tag or the running image already rules out a proof.
func whyEvidenceCannotMatter(tag, current string) string {
	switch {
	case tagPrefix(tag) == nil:
		return fmt.Sprintf("Floating tag %q moved to a new digest. It pins no version number, so a patch-only change cannot be shown.", tag)
	case strings.TrimSpace(current) == "":
		return fmt.Sprintf("Floating tag %q moved to a new digest and the running image has no version label (%s), so a patch-only change cannot be shown.", tag, OCIVersionLabel)
	default:
		return fmt.Sprintf("Floating tag %q moved to a new digest and does not match the running image's version label %q, so a patch-only change cannot be shown.", tag, current)
	}
}

// applyFloating rewrites a digest-kind delta on a floating tag according to
// judgeFloating. It never lowers risk below what the digest policy would have
// given: a proven patch bump gets the stricter of the Patch and Digest policy
// rows, a rebuild keeps the Digest row, and anything unproven is at least
// REVIEW.
func (c *Classifier) applyFloating(delta *types.VersionDelta, tag, repo string, ev *VersionEvidence) (types.RiskLevel, types.Confidence, string) {
	outcome, why := judgeFloating(tag, ev)
	p := c.cfg.Policy
	switch outcome {
	case floatingRebuild:
		if isTrustedRebuilder(repo, c.cfg.TrustedRebuilders) {
			delta.Kind = types.ChangeLSIORebuild
			return maxRisk(p.LSIORebuild, p.Digest), types.ConfidenceMedium, why
		}
		return p.Digest, types.ConfidenceMedium, why
	case floatingPatch:
		delta.Kind = types.ChangePatch
		return maxRisk(p.Patch, p.Digest), types.ConfidenceMedium, why
	default:
		return maxRisk(p.Digest, types.RiskReview), types.ConfidenceLow, why
	}
}

func maxRisk(a, b types.RiskLevel) types.RiskLevel {
	if a > b {
		return a
	}
	return b
}
