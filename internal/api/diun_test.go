package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/classifier"
	"github.com/maethrillian-mysterium/bulwark/internal/docker"
	"github.com/maethrillian-mysterium/bulwark/internal/notifier"
	"github.com/maethrillian-mysterium/bulwark/internal/reconcile"
	"github.com/maethrillian-mysterium/bulwark/internal/registry"
	"github.com/maethrillian-mysterium/bulwark/internal/store"
	"github.com/maethrillian-mysterium/bulwark/internal/verify"
	"github.com/maethrillian-mysterium/bulwark/pkg/types"
)

// --- test doubles -----------------------------------------------------------

type fakeRegistry struct {
	digests map[string]string
}

func (f *fakeRegistry) Resolve(_ context.Context, ref registry.Reference) (string, error) {
	if d, ok := f.digests[ref.String()]; ok {
		return d, nil
	}
	return "", errors.New("digest not stubbed: " + ref.String())
}

type fakeDocker struct {
	containers []docker.Container
	images     map[string]*docker.ImageInspect
}

func (f *fakeDocker) ListContainers(_ context.Context, _ bool) ([]docker.Container, error) {
	return f.containers, nil
}
func (f *fakeDocker) InspectImage(_ context.Context, id string) (*docker.ImageInspect, error) {
	return f.images[id], nil
}

type recordingNotifier struct {
	name  string
	min   types.RiskLevel
	calls int32
	got   []notifier.Event
}

func (r *recordingNotifier) Name() string              { return r.name }
func (r *recordingNotifier) MinLevel() types.RiskLevel { return r.min }
func (r *recordingNotifier) Notify(_ context.Context, e []notifier.Event) error {
	atomic.AddInt32(&r.calls, 1)
	r.got = append(r.got, e...)
	return nil
}

// minimalHandler builds a DIUNHandler with sane defaults for these tests.
func minimalHandler(t *testing.T, opts ...func(*DIUNHandler)) *DIUNHandler {
	t.Helper()
	h := &DIUNHandler{
		Classifier: classifier.New(classifier.DefaultConfig()),
	}
	for _, o := range opts {
		o(h)
	}
	return h
}

func postJSON(handler http.Handler, body any) *httptest.ResponseRecorder {
	buf, _ := json.Marshal(body)
	req := httptest.NewRequest("POST", "/api/v1/webhooks/diun", bytes.NewReader(buf))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

// --- happy path -------------------------------------------------------------

func TestDIUN_HappyPath_LSIO_RebuildClassifiesAsSafe(t *testing.T) {
	fd := &fakeDocker{
		containers: []docker.Container{{
			ID: "c1", Name: "sonarr",
			Image: "lscr.io/linuxserver/sonarr:4.0.10-ls45", ImageID: "sha256:l1",
			Labels: map[string]string{"com.docker.compose.project": "media"},
		}},
		images: map[string]*docker.ImageInspect{
			"sha256:l1": {RepoDigests: []string{"lscr.io/linuxserver/sonarr@sha256:olddigest"}},
		},
	}
	rec := &recordingNotifier{name: "test", min: types.RiskSafe}
	h := minimalHandler(t, func(h *DIUNHandler) {
		h.Docker = fd
		h.Registry = &fakeRegistry{}
		h.Notifier = notifier.NewDispatcher([]notifier.Notifier{rec}, nil, time.Second)
	})

	resp := postJSON(h, map[string]any{
		"status": "new",
		"image":  "lscr.io/linuxserver/sonarr:4.0.10-ls45",
		"digest": "sha256:newdigest",
	})

	if resp.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body: %s", resp.Code, resp.Body.String())
	}
	var body diunResponse
	if err := json.Unmarshal(resp.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if !body.Received || !body.ContainerMatched || body.ContainerName != "sonarr" {
		t.Errorf("response = %+v, want matched sonarr", body)
	}
	if !body.ClassificationPerformed || body.Level != "safe" {
		t.Errorf("classification: level=%q kind=%q (LSIO rebuild should be safe)", body.Level, body.Kind)
	}
	if body.Notifications != 1 {
		t.Errorf("notifications = %d, want 1", body.Notifications)
	}
	if atomic.LoadInt32(&rec.calls) != 1 {
		t.Errorf("notifier calls = %d, want 1", rec.calls)
	}
	// Compose project propagated.
	if rec.got[0].ComposeProject != "media" {
		t.Errorf("ComposeProject = %q", rec.got[0].ComposeProject)
	}
}

// --- malformed input --------------------------------------------------------

func TestDIUN_RejectsNonPOST(t *testing.T) {
	h := minimalHandler(t)
	req := httptest.NewRequest("GET", "/api/v1/webhooks/diun", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("status = %d, want 405", rec.Code)
	}
}

func TestDIUN_RejectsMalformedJSON(t *testing.T) {
	h := minimalHandler(t)
	req := httptest.NewRequest("POST", "/api/v1/webhooks/diun", strings.NewReader("not json"))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", rec.Code)
	}
}

func TestDIUN_RejectsMissingImage(t *testing.T) {
	h := minimalHandler(t)
	resp := postJSON(h, map[string]any{"status": "new"})
	if resp.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", resp.Code)
	}
	if !strings.Contains(resp.Body.String(), "image") {
		t.Errorf("expected 'image' in error body, got %s", resp.Body.String())
	}
}

// --- auth -------------------------------------------------------------------

func TestDIUN_AuthRequired_Missing(t *testing.T) {
	h := minimalHandler(t, func(h *DIUNHandler) { h.Token = "secret-xyz" })
	resp := postJSON(h, map[string]any{"image": "x:1"})
	if resp.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", resp.Code)
	}
}

func TestDIUN_AuthRequired_Wrong(t *testing.T) {
	h := minimalHandler(t, func(h *DIUNHandler) { h.Token = "secret-xyz" })
	req := httptest.NewRequest("POST", "/api/v1/webhooks/diun",
		strings.NewReader(`{"image":"ghcr.io/owner/app:1.0"}`))
	req.Header.Set("Authorization", "Bearer wrong-token")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", rec.Code)
	}
}

func TestDIUN_AuthAcceptsBearer(t *testing.T) {
	h := minimalHandler(t, func(h *DIUNHandler) { h.Token = "secret-xyz" })
	req := httptest.NewRequest("POST", "/api/v1/webhooks/diun",
		strings.NewReader(`{"image":"ghcr.io/owner/app:1.0"}`))
	req.Header.Set("Authorization", "Bearer secret-xyz")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want 200; body: %s", rec.Code, rec.Body.String())
	}
}

func TestDIUN_AuthAcceptsCustomHeader(t *testing.T) {
	h := minimalHandler(t, func(h *DIUNHandler) { h.Token = "secret-xyz" })
	req := httptest.NewRequest("POST", "/api/v1/webhooks/diun",
		strings.NewReader(`{"image":"ghcr.io/owner/app:1.0"}`))
	req.Header.Set("X-Bulwark-Token", "secret-xyz")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", rec.Code)
	}
}

// --- container matching -----------------------------------------------------

func TestDIUN_NoMatchingContainer_StillReturns200(t *testing.T) {
	fd := &fakeDocker{containers: []docker.Container{{
		ID: "x1", Name: "other", Image: "ghcr.io/different/app:2",
	}}}
	h := minimalHandler(t, func(h *DIUNHandler) {
		h.Docker = fd
		h.Registry = &fakeRegistry{digests: map[string]string{
			"ghcr.io/owner/app:1.0": "sha256:fromregistry",
		}}
	})
	resp := postJSON(h, map[string]any{"image": "ghcr.io/owner/app:1.0"})
	if resp.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", resp.Code)
	}
	var body diunResponse
	_ = json.Unmarshal(resp.Body.Bytes(), &body)
	if body.ContainerMatched {
		t.Errorf("ContainerMatched should be false")
	}
}

func TestDIUN_NoDocker_NoNotifier_OnlyClassifies(t *testing.T) {
	h := minimalHandler(t, func(h *DIUNHandler) {
		h.Registry = &fakeRegistry{digests: map[string]string{
			"ghcr.io/owner/app:1.0": "sha256:reg",
		}}
	})
	resp := postJSON(h, map[string]any{
		"image":  "ghcr.io/owner/app:1.0",
		"digest": "sha256:reg",
	})
	if resp.Code != http.StatusOK {
		t.Fatalf("status = %d", resp.Code)
	}
	var body diunResponse
	_ = json.Unmarshal(resp.Body.Bytes(), &body)
	if !body.ClassificationPerformed {
		t.Error("classification should still happen without Docker/Notifier")
	}
}

// --- dedup behaviour --------------------------------------------------------

func TestDIUN_DedupSilencesRepeatNotifications(t *testing.T) {
	st, _ := store.Open(t.TempDir())
	now := time.Date(2026, 5, 1, 9, 0, 0, 0, time.UTC)
	rec := &recordingNotifier{name: "test", min: types.RiskSafe}
	fd := &fakeDocker{
		containers: []docker.Container{{
			ID: "c1", Name: "sonarr",
			Image: "lscr.io/linuxserver/sonarr:4.0.10-ls45", ImageID: "sha256:l1",
			Labels: map[string]string{},
		}},
		images: map[string]*docker.ImageInspect{
			"sha256:l1": {RepoDigests: []string{"lscr.io/linuxserver/sonarr@sha256:old"}},
		},
	}
	h := minimalHandler(t, func(h *DIUNHandler) {
		h.Docker = fd
		h.Registry = &fakeRegistry{}
		h.Notifier = notifier.NewDispatcher([]notifier.Notifier{rec}, nil, time.Second)
		h.Store = st
		h.DedupTTL = 24 * time.Hour
		h.Now = func() time.Time { return now }
	})

	body := map[string]any{
		"image":  "lscr.io/linuxserver/sonarr:4.0.10-ls45",
		"digest": "sha256:new",
	}

	resp := postJSON(h, body)
	if resp.Code != http.StatusOK {
		t.Fatalf("first call: status %d body %s", resp.Code, resp.Body.String())
	}
	if atomic.LoadInt32(&rec.calls) != 1 {
		t.Fatalf("first call calls = %d, want 1", rec.calls)
	}

	// Second call within TTL → silenced.
	h.Now = func() time.Time { return now.Add(time.Hour) }
	resp2 := postJSON(h, body)
	var body2 diunResponse
	_ = json.Unmarshal(resp2.Body.Bytes(), &body2)
	if body2.Silenced != 1 {
		t.Errorf("Silenced = %d, want 1", body2.Silenced)
	}
	if got := atomic.LoadInt32(&rec.calls); got != 1 {
		t.Errorf("notifier called again despite dedup: calls=%d", got)
	}

	// Third call past TTL → notify again.
	h.Now = func() time.Time { return now.Add(25 * time.Hour) }
	postJSON(h, body)
	if got := atomic.LoadInt32(&rec.calls); got != 2 {
		t.Errorf("after-TTL notifier calls = %d, want 2", got)
	}
}

// --- body size limit --------------------------------------------------------

func TestDIUN_HMAC_AcceptsSignedRequest(t *testing.T) {
	when := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	scheme := &HMACScheme{Secret: []byte("topsecret"), MaxSkew: time.Minute, Now: func() time.Time { return when }}
	h := minimalHandler(t, func(h *DIUNHandler) {
		h.HMAC = scheme
	})

	body := []byte(`{"image":"ghcr.io/owner/app:1.0"}`)
	ts, sig := scheme.Sign(body, when)
	req := httptest.NewRequest("POST", "/api/v1/webhooks/diun", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Bulwark-Timestamp", ts)
	req.Header.Set("X-Bulwark-Signature", sig)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want 200; body: %s", rec.Code, rec.Body.String())
	}
}

func TestDIUN_HMAC_RejectsReplayWithStaleTimestamp(t *testing.T) {
	signedAt := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	verifyAt := signedAt.Add(10 * time.Minute) // past 5-min skew
	scheme := &HMACScheme{Secret: []byte("topsecret"), MaxSkew: 5 * time.Minute,
		Now: func() time.Time { return verifyAt }}
	h := minimalHandler(t, func(h *DIUNHandler) {
		h.HMAC = scheme
	})

	body := []byte(`{"image":"x:1"}`)
	ts, sig := scheme.Sign(body, signedAt)
	req := httptest.NewRequest("POST", "/api/v1/webhooks/diun", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Bulwark-Timestamp", ts)
	req.Header.Set("X-Bulwark-Signature", sig)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401 (stale timestamp)", rec.Code)
	}
}

func TestDIUN_HMAC_RejectsTamperedBody(t *testing.T) {
	when := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	scheme := &HMACScheme{Secret: []byte("topsecret"), MaxSkew: time.Minute, Now: func() time.Time { return when }}
	h := minimalHandler(t, func(h *DIUNHandler) {
		h.HMAC = scheme
	})

	original := []byte(`{"image":"x:1"}`)
	ts, sig := scheme.Sign(original, when)
	tampered := []byte(`{"image":"y:2"}`)

	req := httptest.NewRequest("POST", "/api/v1/webhooks/diun", bytes.NewReader(tampered))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Bulwark-Timestamp", ts)
	req.Header.Set("X-Bulwark-Signature", sig)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401 (tampered body)", rec.Code)
	}
}

func TestDIUN_HMAC_DisabledByDefault(t *testing.T) {
	// No HMAC configured → signature headers ignored, request succeeds
	// based on bearer (or anonymous when no token is set either).
	h := minimalHandler(t)
	resp := postJSON(h, map[string]any{"image": "x:1"})
	if resp.Code != http.StatusOK {
		t.Errorf("status = %d, want 200 (HMAC disabled)", resp.Code)
	}
}

func TestDIUN_RejectsOversizedBody(t *testing.T) {
	h := minimalHandler(t)
	huge := strings.Repeat("x", maxDIUNBodyBytes+1024)
	req := httptest.NewRequest("POST", "/api/v1/webhooks/diun",
		strings.NewReader(`{"image":"ghcr.io/x/y:1","note":"`+huge+`"}`))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400 (oversized body)", rec.Code)
	}
}

// --- the trust engine reconcile hook -------------------------------------------------------

type fakeReconciler struct {
	got []reconcile.Update
	out reconcile.Outcome
}

func (f *fakeReconciler) Reconcile(_ context.Context, u reconcile.Update) (reconcile.Outcome, error) {
	f.got = append(f.got, u)
	return f.out, nil
}

func TestDIUN_ReconcileHookInvokedOnMatch(t *testing.T) {
	fd := &fakeDocker{
		containers: []docker.Container{{
			ID: "c1", Name: "sonarr",
			Image: "lscr.io/linuxserver/sonarr:4.0.10-ls45", ImageID: "sha256:l1",
			Labels: map[string]string{"com.docker.compose.project": "media"},
		}},
		images: map[string]*docker.ImageInspect{
			"sha256:l1": {RepoDigests: []string{"lscr.io/linuxserver/sonarr@sha256:olddigest"}},
		},
	}
	fr := &fakeReconciler{out: reconcile.Outcome{Queued: true, Decision: verify.DecisionAllow}}
	h := minimalHandler(t, func(h *DIUNHandler) {
		h.Docker = fd
		h.Registry = &fakeRegistry{}
		h.Reconciler = fr
	})

	resp := postJSON(h, map[string]any{
		"status": "new",
		"image":  "lscr.io/linuxserver/sonarr:4.0.10-ls45",
		"digest": "sha256:newdigest",
	})
	if resp.Code != http.StatusOK {
		t.Fatalf("status = %d; body: %s", resp.Code, resp.Body.String())
	}
	if len(fr.got) != 1 {
		t.Fatalf("reconciler invoked %d times, want 1", len(fr.got))
	}
	u := fr.got[0]
	if u.Service != "sonarr" || u.Stack != "media" {
		t.Errorf("update = %+v, want service=sonarr stack=media", u)
	}
	if u.Ref == "" || u.Source != "diun" {
		t.Errorf("update ref/source = %q/%q, want non-empty ref + source=diun", u.Ref, u.Source)
	}
}

func TestDIUN_ReconcileHookSkippedWithoutMatch(t *testing.T) {
	fr := &fakeReconciler{}
	h := minimalHandler(t, func(h *DIUNHandler) {
		h.Registry = &fakeRegistry{}
		h.Reconciler = fr
	})
	resp := postJSON(h, map[string]any{"status": "new", "image": "ghcr.io/acme/app:1.0", "digest": "sha256:x"})
	if resp.Code != http.StatusOK {
		t.Fatalf("status = %d", resp.Code)
	}
	if len(fr.got) != 0 {
		t.Fatalf("reconciler must not run without a matched container, got %d calls", len(fr.got))
	}
}

// item 2: a reconcile-enabled webhook must refuse to start unauthenticated.
func TestDIUN_ValidateReconcileAuth(t *testing.T) {
	if err := (&DIUNHandler{}).ValidateReconcileAuth(); err != nil {
		t.Fatalf("no reconciler must be ok, got %v", err)
	}
	if err := (&DIUNHandler{Reconciler: &fakeReconciler{}}).ValidateReconcileAuth(); err == nil {
		t.Fatal("expected an error: reconcile enabled but unauthenticated")
	}
	if err := (&DIUNHandler{Reconciler: &fakeReconciler{}, Token: "secret"}).ValidateReconcileAuth(); err != nil {
		t.Fatalf("token should satisfy reconcile auth, got %v", err)
	}
	// A non-nil but DISABLED HMAC (empty secret) enforces nothing -> still fail-closed.
	if err := (&DIUNHandler{Reconciler: &fakeReconciler{}, HMAC: &HMACScheme{}}).ValidateReconcileAuth(); err == nil {
		t.Error("a disabled (empty-secret) HMAC must not satisfy reconcile auth")
	}
	// An enabled HMAC satisfies it.
	if err := (&DIUNHandler{Reconciler: &fakeReconciler{}, HMAC: NewHMACScheme([]byte("shhh"))}).ValidateReconcileAuth(); err != nil {
		t.Errorf("enabled HMAC should satisfy reconcile auth: %v", err)
	}
}

// --- new tag of a running image --------------------------------------------

func newTagContainers(images ...string) *fakeDocker {
	fd := &fakeDocker{images: map[string]*docker.ImageInspect{}}
	for i, img := range images {
		name := "app" + string(rune('a'+i))
		fd.containers = append(fd.containers, docker.Container{
			ID: "c" + name, Name: name, Image: img, ImageID: "sha256:l" + name,
			Labels: map[string]string{"com.docker.compose.project": "media"},
		})
	}
	return fd
}

func TestDIUN_NewTagOfRunningImageReconcilesTheOnlyContainer(t *testing.T) {
	fr := &fakeReconciler{out: reconcile.Outcome{Queued: true, Decision: verify.DecisionAllow}}
	h := minimalHandler(t, func(h *DIUNHandler) {
		h.Docker = newTagContainers("registry.example.com/acme/app:1.2.3", "registry.example.com/acme/other:9")
		h.Registry = &fakeRegistry{}
		h.Reconciler = fr
	})
	resp := postJSON(h, map[string]any{"status": "new", "image": "registry.example.com/acme/app:1.2.4", "digest": "sha256:newdigest"})
	if resp.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", resp.Code, resp.Body.String())
	}
	var body diunResponse
	_ = json.Unmarshal(resp.Body.Bytes(), &body)
	if !body.ContainerMatched || body.ContainerName != "appa" {
		t.Fatalf("expected the single same-repository container to match, got %+v", body)
	}
	if len(fr.got) != 1 || fr.got[0].Ref != "registry.example.com/acme/app:1.2.4" || fr.got[0].Service != "appa" || fr.got[0].Stack != "media" {
		t.Fatalf("reconcile calls = %+v", fr.got)
	}
	if body.Kind != "patch" {
		t.Fatalf("classifier should compare the running tag 1.2.3 with 1.2.4 (patch), got kind %q", body.Kind)
	}
	// Review M1: a patch bump of an unpinned new tag is never SAFE.
	if body.Level != "review" || !strings.Contains(body.Rationale, "new tag: review until pinned") {
		t.Fatalf("new tag must be capped at REVIEW with a rationale line, got level=%q rationale=%q", body.Level, body.Rationale)
	}
	if !fr.got[0].NewTag {
		t.Fatal("the fallback match must set Update.NewTag")
	}
}

func TestDIUN_NewTagAmbiguousRepositoryDoesNotReconcile(t *testing.T) {
	fr := &fakeReconciler{}
	h := minimalHandler(t, func(h *DIUNHandler) {
		h.Docker = newTagContainers("registry.example.com/acme/app:1.2.3", "registry.example.com/acme/app:1.1.0")
		h.Registry = &fakeRegistry{}
		h.Reconciler = fr
	})
	resp := postJSON(h, map[string]any{"status": "new", "image": "registry.example.com/acme/app:1.2.4", "digest": "sha256:newdigest"})
	var body diunResponse
	_ = json.Unmarshal(resp.Body.Bytes(), &body)
	if body.ContainerMatched || len(fr.got) != 0 {
		t.Fatalf("ambiguous repository must not match or reconcile: matched=%v calls=%d", body.ContainerMatched, len(fr.got))
	}
}

func TestDIUN_ExactTagStillWinsOverRepositoryMatch(t *testing.T) {
	fr := &fakeReconciler{}
	h := minimalHandler(t, func(h *DIUNHandler) {
		h.Docker = newTagContainers("registry.example.com/acme/app:1.2.3", "registry.example.com/acme/app:1.2.4")
		h.Registry = &fakeRegistry{}
		h.Reconciler = fr
	})
	postJSON(h, map[string]any{"status": "new", "image": "registry.example.com/acme/app:1.2.4", "digest": "sha256:newdigest"})
	if len(fr.got) != 1 || fr.got[0].Service != "appb" {
		t.Fatalf("exact tag match must win, got %+v", fr.got)
	}
	if fr.got[0].NewTag {
		t.Fatal("an exact tag match is not a new tag")
	}
}

// A digest-only running reference (no tag) matched via the repository fallback
// is still a new tag: never SAFE, and Reconcile must see NewTag.
func TestDIUN_DigestOnlyRunningRefIsNewTag(t *testing.T) {
	fr := &fakeReconciler{out: reconcile.Outcome{Queued: true, Decision: verify.DecisionAllow}}
	h := minimalHandler(t, func(h *DIUNHandler) {
		h.Docker = newTagContainers("registry.example.com/acme/app@sha256:" + strings.Repeat("a", 64))
		h.Registry = &fakeRegistry{}
		h.Reconciler = fr
	})
	resp := postJSON(h, map[string]any{"status": "new", "image": "registry.example.com/acme/app:1.2.4", "digest": "sha256:newdigest"})
	var body diunResponse
	_ = json.Unmarshal(resp.Body.Bytes(), &body)
	if !body.ContainerMatched {
		t.Fatalf("digest-only container should match via repository fallback: %+v", body)
	}
	if body.Level == "safe" {
		t.Fatalf("digest-only fallback match must be capped at REVIEW, got %q", body.Level)
	}
	if len(fr.got) != 1 || !fr.got[0].NewTag {
		t.Fatalf("reconcile must see NewTag=true, got %+v", fr.got)
	}
}

// Docker records Docker Hub images without the host and "library/" prefix, and
// may record several digests of one repository.
func TestDIUN_DockerHubRunningDigestFound(t *testing.T) {
	for _, tc := range []struct{ announced, wantLocal, wantKind string }{
		{"sha256:new", "sha256:aaa", "digest"},
		{"sha256:bbb", "sha256:bbb", "none"},
	} {
		rec := &recordingNotifier{name: "test", min: types.RiskSafe}
		h := minimalHandler(t, func(h *DIUNHandler) {
			h.Docker = &fakeDocker{
				containers: []docker.Container{{ID: "c1", Name: "web", Image: "nginx:1.27.0", ImageID: "sha256:l1"}},
				images: map[string]*docker.ImageInspect{
					"sha256:l1": {RepoDigests: []string{"nginx@sha256:aaa", "nginx@sha256:bbb"}},
				},
			}
			h.Notifier = notifier.NewDispatcher([]notifier.Notifier{rec}, nil, time.Second)
		})
		resp := postJSON(h, map[string]any{"image": "docker.io/library/nginx:1.27.0", "digest": tc.announced})
		var body diunResponse
		if err := json.Unmarshal(resp.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if body.Kind != tc.wantKind || len(rec.got) != 1 || rec.got[0].LocalDigest != tc.wantLocal {
			t.Errorf("announced %s: kind=%q events=%+v, want kind %q local %s", tc.announced, body.Kind, rec.got, tc.wantKind, tc.wantLocal)
		}
	}
}

type inspectingDocker struct {
	fakeDocker
	refs map[string]string // container ID -> configured reference; absent = inspect fails
}

func (f *inspectingDocker) InspectContainer(_ context.Context, id string) (*docker.ContainerInspect, error) {
	ref, ok := f.refs[id]
	if !ok {
		return nil, errors.New("inspect refused")
	}
	return &docker.ContainerInspect{ImageRef: ref}, nil
}

// A container whose tag moved is listed by bare image ID; the webhook must
// still match it by the reference it was created from.
func TestDIUN_MatchesContainerListedByImageID(t *testing.T) {
	id := "sha256:" + strings.Repeat("ab", 32)
	h := minimalHandler(t, func(h *DIUNHandler) {
		h.Docker = &inspectingDocker{refs: map[string]string{"c2": "python:3.12-alpine", "c3": id}, fakeDocker: fakeDocker{
			containers: []docker.Container{
				{ID: "c1", Name: "unreadable", Image: id, ImageID: id},
				{ID: "c3", Name: "from-id", Image: id, ImageID: id},
				{ID: "c2", Name: "monitor", Image: id, ImageID: id},
			},
			images: map[string]*docker.ImageInspect{id: {RepoDigests: []string{"python@sha256:old"}}},
		}}
	})
	resp := postJSON(h, map[string]any{"image": "docker.io/library/python:3.12-alpine", "digest": "sha256:new"})
	var body diunResponse
	if err := json.Unmarshal(resp.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.ContainerName != "monitor" || body.Kind != "digest" {
		t.Errorf("matched %q kind %q, want monitor with a digest change", body.ContainerName, body.Kind)
	}
}

// "Already current" needs both digests.
func TestDIUN_UnknownDigestIsNotCurrent(t *testing.T) {
	for name, insp := range map[string]*docker.ImageInspect{"no digest": {}, "not inspectable": nil} {
		rec := &recordingNotifier{name: "test", min: types.RiskSafe}
		h := minimalHandler(t, func(h *DIUNHandler) {
			h.Docker = &fakeDocker{
				containers: []docker.Container{{ID: "c1", Name: "web", Image: "nginx:1.27.0", ImageID: "sha256:l1"}},
				images:     map[string]*docker.ImageInspect{"sha256:l1": insp},
			}
			h.Notifier = notifier.NewDispatcher([]notifier.Notifier{rec}, nil, time.Second)
		})
		resp := postJSON(h, map[string]any{"image": "nginx:1.27.0", "digest": "sha256:new"})
		var body diunResponse
		if err := json.Unmarshal(resp.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if body.Level != "review" || body.Confidence != "low" || !strings.Contains(body.Rationale, "unknown") {
			t.Errorf("%s: level=%q confidence=%q rationale=%q", name, body.Level, body.Confidence, body.Rationale)
		}
	}
}

// A container that cannot be read may run the announced repository too, so a
// new tag has no unambiguous match. An exact tag match still counts.
func TestDIUN_UnreadableContainerMakesNewTagAmbiguous(t *testing.T) {
	id := "sha256:" + strings.Repeat("cd", 32)
	h := minimalHandler(t, func(h *DIUNHandler) {
		h.Docker = &inspectingDocker{fakeDocker: fakeDocker{containers: []docker.Container{
			{ID: "x", Name: "unreadable", Image: id, ImageID: id},
			{ID: "y", Name: "app", Image: "ghcr.io/acme/app:1.2.3"},
		}}}
	})
	for tag, want := range map[string]bool{"1.2.4": false, "1.2.3": true} {
		resp := postJSON(h, map[string]any{"image": "ghcr.io/acme/app:" + tag, "digest": "sha256:new"})
		var body diunResponse
		if err := json.Unmarshal(resp.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if body.ContainerMatched != want {
			t.Errorf("tag %s: matched=%v, want %v", tag, body.ContainerMatched, want)
		}
	}
}

type originRegistry struct {
	fakeRegistry
	known bool
}

func (r *originRegistry) HasManifest(context.Context, registry.Reference, string) (bool, error) {
	return r.known, nil
}

// A running digest that the registry does not have (a local build) is not
// proof that the announced image is a rebuild of it.
func TestDIUN_UnprovenOriginIsNotSafe(t *testing.T) {
	for known, want := range map[bool]string{true: "safe", false: "review"} {
		h := minimalHandler(t, func(h *DIUNHandler) {
			h.Docker = &fakeDocker{
				containers: []docker.Container{{ID: "c1", Name: "cache", Image: "redis:7.2.1", ImageID: "sha256:l1"}},
				images:     map[string]*docker.ImageInspect{"sha256:l1": {RepoDigests: []string{"redis@sha256:running"}}},
			}
			h.Registry = &originRegistry{known: known}
		})
		resp := postJSON(h, map[string]any{"image": "redis:7.2.1", "digest": "sha256:new"})
		var body diunResponse
		if err := json.Unmarshal(resp.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if body.Level != want {
			t.Errorf("known=%v: level=%q rationale=%q, want %s", known, body.Level, body.Rationale, want)
		}
	}
}

// An image that no container here runs is not worth an alert at review level.
func TestDIUN_ImageNobodyRunsIsNotRaisedToReview(t *testing.T) {
	rec := &recordingNotifier{name: "test", min: types.RiskReview}
	h := minimalHandler(t, func(h *DIUNHandler) {
		h.Docker = &fakeDocker{}
		h.Notifier = notifier.NewDispatcher([]notifier.Notifier{rec}, nil, time.Second)
	})
	resp := postJSON(h, map[string]any{"image": "nginx:1.27.0", "digest": "sha256:new"})
	if len(rec.got) != 0 || !strings.Contains(resp.Body.String(), "No container on this host runs") {
		t.Errorf("sent %+v, response %s", rec.got, resp.Body.String())
	}
}

type failingNotifier struct{ recordingNotifier }

func (f *failingNotifier) Notify(context.Context, []notifier.Event) error { return errors.New("down") }

func TestDIUN_RecordsTheChannelThatMissedTheAlert(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h := minimalHandler(t, func(h *DIUNHandler) {
		h.Docker = &fakeDocker{containers: []docker.Container{{ID: "c1", Name: "web", Image: "nginx:1.27.0"}}}
		h.Store = st
		h.Notifier = notifier.NewDispatcher([]notifier.Notifier{
			&recordingNotifier{name: "push"}, &failingNotifier{recordingNotifier{name: "email"}},
		}, nil, time.Second)
	})
	postJSON(h, map[string]any{"image": "nginx:1.27.0", "digest": "sha256:new"})
	missed, err := st.UndeliveredChannels(store.NotificationKey{ContainerID: "web", RegistryDigest: "sha256:new"})
	if err != nil || len(missed) != 1 || missed[0] != "email" {
		t.Errorf("missed = %v (%v), want email", missed, err)
	}
}

type brokenDocker struct{ fakeDocker }

func (b *brokenDocker) ListContainers(context.Context, bool) ([]docker.Container, error) {
	return nil, errors.New("timeout")
}

// A new tag is announced once and no scan finds it later, so when bulwark
// cannot tell which container it concerns, the alert must still go out.
func TestDIUN_UnsureMatchStillAlerts(t *testing.T) {
	id := "sha256:" + strings.Repeat("cd", 32)
	app := docker.Container{ID: "a", Name: "app", Image: "ghcr.io/acme/app:1.2.3"}
	other := docker.Container{ID: "b", Name: "app-two", Image: "ghcr.io/acme/app:1.2.3"}
	unreadable := docker.Container{ID: "x", Name: "gone", Image: id, ImageID: id}
	for name, tc := range map[string]struct {
		docker DockerInspector
		names  []string
	}{
		"another container unreadable": {&inspectingDocker{fakeDocker: fakeDocker{containers: []docker.Container{app, unreadable}}}, []string{"app", "gone"}},
		"only an unreadable container": {&inspectingDocker{fakeDocker: fakeDocker{containers: []docker.Container{unreadable}}}, []string{"gone"}},
		"two containers":               {&fakeDocker{containers: []docker.Container{app, other}}, []string{"app", "app-two"}},
		"list fails":                   {&brokenDocker{}, []string{"could not be listed"}},
	} {
		rec := &recordingNotifier{name: "test", min: types.RiskReview}
		h := minimalHandler(t, func(h *DIUNHandler) {
			h.Docker = tc.docker
			h.Notifier = notifier.NewDispatcher([]notifier.Notifier{rec}, nil, time.Second)
		})
		postJSON(h, map[string]any{"status": "new", "image": "ghcr.io/acme/app:2.0.0", "digest": "sha256:new"})
		if len(rec.got) != 1 {
			t.Errorf("%s: %d alerts, want 1", name, len(rec.got))
			continue
		}
		for _, want := range tc.names {
			if !strings.Contains(rec.got[0].Rationale, want) {
				t.Errorf("%s: rationale %q lacks %q", name, rec.got[0].Rationale, want)
			}
		}
	}
}

// A new tag is REVIEW anyway, so it must not wait for the registry's proof.
func TestDIUN_NewTagSkipsTheOriginCheck(t *testing.T) {
	h := minimalHandler(t, func(h *DIUNHandler) {
		h.Docker = &fakeDocker{
			containers: []docker.Container{{ID: "c1", Name: "app", Image: "ghcr.io/acme/app:1.2.3", ImageID: "sha256:l1"}},
			images:     map[string]*docker.ImageInspect{"sha256:l1": {RepoDigests: []string{"ghcr.io/acme/app@sha256:running"}}},
		}
		h.Registry = &originRegistry{known: false}
	})
	resp := postJSON(h, map[string]any{"status": "new", "image": "ghcr.io/acme/app:1.2.4", "digest": "sha256:new"})
	if body := resp.Body.String(); !strings.Contains(body, "review until pinned") {
		t.Errorf("response %s", body)
	}
}
