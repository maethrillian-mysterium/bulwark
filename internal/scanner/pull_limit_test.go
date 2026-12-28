package scanner

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/maethrillian-mysterium/bulwark/internal/docker"
	"github.com/maethrillian-mysterium/bulwark/internal/registry"
	"github.com/maethrillian-mysterium/bulwark/internal/store"
	"github.com/maethrillian-mysterium/bulwark/pkg/types"
)

// limitedHub is a registry that counts pulls as Docker Hub documents it: a GET
// of a manifest counts, a HEAD does not, both report what is left, and with
// nothing left both are refused with 429.
type limitedHub struct {
	mu          sync.Mutex
	limit, left int
	tags        map[string]string // "repo:tag" -> digest
	bodies      map[string]string // digest -> manifest, index or config
	gets, heads int
	silent      bool // send no limit headers, like a pull-through cache
}

func hubDigest(body string) string {
	sum := sha256.Sum256([]byte(body))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// push stores a multi-arch image and points repo:tag at it.
func (h *limitedHub) push(repo, tag, version string) string {
	cfg := fmt.Sprintf(`{"repo":%q,"config":{"Labels":{"org.opencontainers.image.version":%q}}}`, repo, version)
	man := fmt.Sprintf(`{"schemaVersion":2,"config":{"digest":%q}}`, hubDigest(cfg))
	idx := fmt.Sprintf(`{"schemaVersion":2,"manifests":[{"digest":%q,"platform":{"os":"linux","architecture":"amd64"}}]}`, hubDigest(man))
	for _, b := range []string{cfg, man, idx} {
		h.bodies[hubDigest(b)] = b
	}
	h.tags[repo+":"+tag] = hubDigest(idx)
	return hubDigest(idx)
}

func (h *limitedHub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	defer h.mu.Unlock()
	path := strings.TrimPrefix(r.URL.Path, "/v2/")
	if i := strings.Index(path, "/blobs/"); i >= 0 {
		_, _ = w.Write([]byte(h.bodies[path[i+len("/blobs/"):]]))
		return
	}
	repo, ref, _ := strings.Cut(path, "/manifests/")
	refused := h.left == 0
	if r.Method == http.MethodGet {
		h.gets++
		h.left = max(h.left-1, 0)
	} else {
		h.heads++
	}
	if !h.silent {
		w.Header().Set("ratelimit-limit", fmt.Sprintf("%d;w=21600", h.limit))
		w.Header().Set("ratelimit-remaining", fmt.Sprintf("%d;w=21600", h.left))
	}
	if refused {
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	digest := ref
	if d, ok := h.tags[repo+":"+ref]; ok {
		digest = d
	}
	body, ok := h.bodies[digest]
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Docker-Content-Digest", digest)
	_, _ = w.Write([]byte(body))
}

// hubHost is a host with n containers from as many Docker Hub repositories on
// the tag "16". The first updated ones run 16.3 while the tag is at 16.4.
func hubHost(t *testing.T, n, updated, limit int) (*limitedHub, *fakeDocker, *Scanner) {
	t.Helper()
	hub := &limitedHub{limit: limit, left: limit, tags: map[string]string{}, bodies: map[string]string{}}
	d := &fakeDocker{images: map[string]*docker.ImageInspect{}}
	for i := 0; i < n; i++ {
		repo := fmt.Sprintf("user/app%03d", i)
		running := hub.push(repo, "16", "16.3")
		if i < updated {
			hub.push(repo, "16", "16.4")
		}
		id := fmt.Sprintf("sha256:local%03d", i)
		d.containers = append(d.containers, docker.Container{ID: repo, Name: fmt.Sprintf("c%03d", i), Image: repo + ":16", ImageID: id, Labels: map[string]string{}})
		d.images[id] = &docker.ImageInspect{
			RepoDigests: []string{repo + "@" + running},
			Labels:      map[string]string{"org.opencontainers.image.version": "16.3"},
		}
	}
	srv := httptest.NewServer(hub)
	t.Cleanup(srv.Close)
	s := newScanner(t, d, nil, nil)
	c := registry.New()
	c.BaseURL = srv.URL
	s.Registry = c
	return hub, d, s
}

// tally scans once and counts updates, SAFE verdicts and failed checks.
func tally(t *testing.T, s *Scanner) (updates, safe, failed int, results []Result) {
	t.Helper()
	results, err := s.Scan(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range results {
		switch {
		case r.Err != nil:
			failed++
		case r.HasUpdate():
			updates++
			if r.Assessment.Level == types.RiskSafe {
				safe++
			}
		}
	}
	return updates, safe, failed, results
}

// rc.4 used up Docker Hub's anonymous limit in one scan, was refused, and
// missed an update.
func TestScan_LargeHostStaysInsidePullLimit(t *testing.T) {
	hub, _, s := hubHost(t, 300, 60, 100)
	updates, safe, failed, _ := tally(t, s)
	if updates != 60 || failed != 0 {
		t.Errorf("updates = %d, failed checks = %d; want 60, 0", updates, failed)
	}
	if hub.gets > 50 {
		t.Errorf("the scan used %d of 100 pulls, want at most half", hub.gets)
	}
	if safe != 25 {
		t.Errorf("SAFE = %d, want 25 (two pulls each, up to half the limit)", safe)
	}
}

// Later scans read what the first left, then nothing. The tag itself is still
// checked every time.
func TestScan_VersionsAreReadOnceAcrossScans(t *testing.T) {
	hub, d, s := hubHost(t, 30, 30, 100)
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s.Versions = st
	// Five more containers on an image already listed add no reads.
	for i := 0; i < 5; i++ {
		c := d.containers[0]
		c.Name = fmt.Sprintf("twin%d", i)
		d.containers = append(d.containers, c)
	}
	if updates, _, failed, results := tally(t, s); updates != 35 || failed != 0 || hub.gets != 50 {
		t.Fatalf("first scan: updates %d, failed %d, pulls %d; want 35, 0, 50", updates, failed, hub.gets)
	} else {
		unread := map[string]bool{} // by image: which ones are read is random
		for _, r := range results {
			if strings.Contains(r.Assessment.Rationale, "half of the request limit") {
				unread[r.RegistryDigest] = true
				if r.Assessment.Level != types.RiskReview {
					t.Errorf("%s: unread version rated %v, want REVIEW", r.Container.Name, r.Assessment.Level)
				}
			}
		}
		if len(unread) != 5 {
			t.Errorf("%d images say their version was not read, want 5", len(unread))
		}
	}
	hub.left, hub.gets = 100, 0 // the window has passed
	if _, safe, _, _ := tally(t, s); safe != 35 || hub.gets != 10 {
		t.Fatalf("second scan: SAFE %d, pulls %d; want 35, 10", safe, hub.gets)
	}
	hub.gets, hub.heads = 0, 0
	if _, safe, _, _ := tally(t, s); safe != 35 || hub.gets != 0 || hub.heads < 35 {
		t.Fatalf("third scan: SAFE %d, pulls %d, checks %d; want 35, 0, at least 35", safe, hub.gets, hub.heads)
	}
	// A tag that moves again is noticed: only versions are remembered.
	moved := hub.push("user/app000", "16", "17.0")
	_, _, _, results := tally(t, s)
	for _, r := range results {
		if r.Container.Name == "c000" && (r.RegistryDigest != moved || r.Assessment.Level != types.RiskReview) {
			t.Errorf("moved tag: digest %s level %v, want %s REVIEW", r.RegistryDigest, r.Assessment.Level, moved)
		}
	}
}

// With the limit used up, for example by the host's own pulls, every check
// says it could not be made.
func TestScan_RefusedCheckIsNotNoUpdate(t *testing.T) {
	hub, _, s := hubHost(t, 10, 5, 100)
	hub.left = 0
	_, _, failed, results := tally(t, s)
	if failed != 10 {
		t.Errorf("failed checks = %d, want 10", failed)
	}
	for _, r := range results {
		if r.Err == nil || !strings.Contains(r.Err.Error(), "cannot tell whether an update exists") {
			t.Errorf("%s: err = %v", r.Container.Name, r.Err)
		}
	}
	if hub.gets != 0 {
		t.Errorf("%d pulls sent to a registry that refuses", hub.gets)
	}
}

// A cache in front of Docker Hub does not say what is left.
func TestScan_UnreportedLimitIsRespected(t *testing.T) {
	hub, _, s := hubHost(t, 300, 150, 100)
	hub.silent = true
	for scan := 1; scan <= 3; scan++ {
		updates, _, failed, _ := tally(t, s)
		if updates != 150 || failed != 0 || hub.gets != 50 {
			t.Fatalf("scan %d: updates %d, failed %d, pulls %d; want 150, 0, 50", scan, updates, failed, hub.gets)
		}
	}
}

// Without a data folder, and with images that can never be read, every other
// update still gets its turn.
func TestScan_NoVersionWaitsForever(t *testing.T) {
	hub, _, s := hubHost(t, 85, 85, 100)
	for i := 0; i < 25; i++ {
		repo := fmt.Sprintf("user/app%03d", i)
		idx := `{"schemaVersion":2,"manifests":[],"mediaType":"application/vnd.oci.image.index.v1+json","n":"` + repo + `"}`
		hub.bodies[hubDigest(idx)] = idx
		hub.tags[repo+":16"] = hubDigest(idx)
	}
	safe := 0
	for scan := 0; scan < 60 && safe < 60; scan++ {
		hub.left = hub.limit // a new window
		_, safe, _, _ = tally(t, s)
	}
	if safe != 60 {
		t.Errorf("SAFE = %d after 60 windows, want all 60 readable updates", safe)
	}
}

// Versions already read keep their verdicts while the limit is used up, also
// without a data folder.
func TestScan_VerdictsStaySteadyWithinAWindow(t *testing.T) {
	hub, _, s := hubHost(t, 60, 60, 100)
	for scan := 1; scan <= 5; scan++ {
		if _, safe, failed, _ := tally(t, s); safe != 25 || failed != 0 || hub.gets != 50 {
			t.Fatalf("scan %d: SAFE %d, failed %d, pulls %d; want 25, 0, 50", scan, safe, failed, hub.gets)
		}
	}
}

// Short runs that share a data folder share the assumed limit too.
func TestScan_RunsShareAnUnreportedLimit(t *testing.T) {
	hub, _, s := hubHost(t, 100, 100, 100)
	hub.silent = true
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s.Versions = st
	base := s.Registry.(*registry.Client).BaseURL
	for run := 1; run <= 4; run++ {
		c := registry.New()
		c.BaseURL = base
		s.Registry = c
		if updates, safe, failed, _ := tally(t, s); updates != 100 || safe != 25 || failed != 0 || hub.gets != 50 {
			t.Fatalf("run %d: updates %d, SAFE %d, failed %d, pulls %d; want 100, 25, 0, 50", run, updates, safe, failed, hub.gets)
		}
	}
}
