package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/ranklancer/bulwark/internal/registry"
)

// MaxScanImages caps how many image selectors one POST /api/v1/scans may carry.
const MaxScanImages = 32

// ScanSelector selects the containers whose image is a repository, and
// optionally one tag of it.
type ScanSelector struct {
	Repository string // normalized registry/repository (registry.Reference.FullName)
	Tag        string // empty: any tag
}

func (s ScanSelector) String() string {
	if s.Tag == "" {
		return s.Repository
	}
	return s.Repository + ":" + s.Tag
}

// ScanFilter limits the APPLY phase of a triggered cycle to containers whose
// image matches one of its selectors. The cycle still scans everything, so
// history stays correct. Unselected peers (same compose project or
// bulwark.depends-on set) are not evaluated or applied, but those that are
// held, restarting or apply-eligible stack-skip the selected container (fail
// closed: their gate, label and snapshot outcome is unknown). The zero value (no
// selectors) matches nothing; "no filter" is represented by not passing one.
type ScanFilter struct {
	Selectors []ScanSelector
}

// ParseScanFilter parses the `image` query values of POST /api/v1/scans. Each
// value may itself be a comma-separated list. It fails (so the handler answers
// 400) on an empty list or item, more than MaxScanImages, an unparseable
// reference, or a digest reference (a filter matches repository and tag only).
func ParseScanFilter(values []string) (ScanFilter, error) {
	var f ScanFilter
	for _, v := range values {
		for _, item := range strings.Split(v, ",") {
			if len(f.Selectors) >= MaxScanImages {
				return ScanFilter{}, fmt.Errorf("too many images: at most %d per request", MaxScanImages)
			}
			item = strings.TrimSpace(item)
			if item == "" {
				return ScanFilter{}, errors.New("empty image item")
			}
			ref, err := registry.Parse(item)
			if err != nil {
				return ScanFilter{}, fmt.Errorf("invalid image reference %q: %w", item, err)
			}
			if ref.Digest != "" {
				return ScanFilter{}, fmt.Errorf("image %q: digest references are not supported; give repository or repository:tag", item)
			}
			sel := ScanSelector{Repository: strings.ToLower(ref.FullName())}
			// registry.Parse defaults a missing tag to "latest"; only a tag the
			// caller actually wrote narrows the match (the last colon after the
			// last slash, so a registry port is not a tag).
			if strings.LastIndex(item, ":") > strings.LastIndex(item, "/") {
				sel.Tag = ref.Tag
			}
			f.Selectors = append(f.Selectors, sel)
		}
	}
	if len(f.Selectors) == 0 {
		return ScanFilter{}, errors.New("image must name at least one reference")
	}
	return f, nil
}

// Matches reports whether a container running image is selected. An
// unparseable image never matches (fail closed: it is not applied).
func (f ScanFilter) Matches(image string) bool {
	ref, err := registry.Parse(image)
	if err != nil {
		return false
	}
	repo := strings.ToLower(ref.FullName())
	for _, s := range f.Selectors {
		if s.Repository == repo && (s.Tag == "" || s.Tag == ref.Tag) {
			return true
		}
	}
	return false
}

// Images returns the accepted selectors as strings, for echoing in responses.
func (f ScanFilter) Images() []string {
	out := make([]string, len(f.Selectors))
	for i, s := range f.Selectors {
		out[i] = s.String()
	}
	return out
}

// postScanFiltered handles POST /api/v1/scans?image=<ref>[,<ref>...]. Auth and
// CSRF are applied by the route. The cycle scans everything; only APPLY is
// limited to matching containers. When the daemon has no filtered trigger the
// request is refused (501): it must never fall back to applying everything.
func (h *StateHandler) postScanFiltered(w http.ResponseWriter, r *http.Request) {
	filter, err := ParseScanFilter(r.URL.Query()["image"])
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errEnvelope(err))
		return
	}
	if h.TriggerScanFiltered == nil {
		writeJSON(w, http.StatusNotImplemented, errEnvelope(errors.New("per-image scan trigger not configured")))
		return
	}
	if h.ScanRunning != nil && h.ScanRunning() {
		// The shared cycle lock is held: the trigger would be skipped, so say
		// so instead of promising a scan that will not happen.
		writeJSON(w, http.StatusConflict, errEnvelope(errors.New("scan already running")))
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		if err := h.TriggerScanFiltered(ctx, filter); err != nil && h.Logger != nil {
			h.Logger.Warn("api: triggered scan failed", "images", strings.Join(filter.Images(), ","), "err", err)
		}
	}()
	writeJSON(w, http.StatusAccepted, map[string]any{"scheduled": true, "images": filter.Images()})
}
