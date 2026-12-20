package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/store"
)

func TestParseScanFilter(t *testing.T) {
	f, err := ParseScanFilter([]string{"nginx, registry.example.com:5000/acme/app:1.2", "ghcr.io/Acme/Tool"})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"registry-1.docker.io/library/nginx", "registry.example.com:5000/acme/app:1.2", "ghcr.io/acme/tool"}
	if got := f.Images(); !reflect.DeepEqual(got, want) {
		t.Fatalf("Images() = %v, want %v", got, want)
	}
}

func TestParseScanFilterRejects(t *testing.T) {
	many := make([]string, MaxScanImages+1)
	for i := range many {
		many[i] = "registry.example.com/acme/app"
	}
	for name, vals := range map[string][]string{
		"nil":         nil,
		"empty value": {""},
		"empty item":  {"a.example.com/x,,b.example.com/y"},
		"trailing":    {"a.example.com/x,"},
		"blank item":  {"a.example.com/x, "},
		"digest":      {"registry.example.com/acme/app@sha256:" + strings.Repeat("a", 64)},
		"too many":    {strings.Join(many, ",")},
		"bad ref":     {"registry.example.com/:tag"},
	} {
		if _, err := ParseScanFilter(vals); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
	ok := many[:MaxScanImages]
	if _, err := ParseScanFilter([]string{strings.Join(ok, ",")}); err != nil {
		t.Errorf("exactly %d images must be accepted: %v", MaxScanImages, err)
	}
}

func TestScanFilterMatches(t *testing.T) {
	repoOnly, _ := ParseScanFilter([]string{"registry.example.com/acme/app"})
	withTag, _ := ParseScanFilter([]string{"registry.example.com/acme/app:1.2"})
	hub, _ := ParseScanFilter([]string{"nginx"})
	hubLatest, _ := ParseScanFilter([]string{"nginx:latest"})
	for _, tc := range []struct {
		f     ScanFilter
		image string
		want  bool
	}{
		{repoOnly, "registry.example.com/acme/app:1.2", true},
		{repoOnly, "registry.example.com/acme/app:9", true}, // no tag given: any tag
		{repoOnly, "registry.example.com/acme/app", true},   // runs :latest
		{repoOnly, "registry.example.com/acme/other:1.2", false},
		{repoOnly, "registry.example.com/acme/application:1.2", false},
		{repoOnly, "evil.example.com/acme/app:1.2", false},
		{withTag, "registry.example.com/acme/app:1.2", true},
		{withTag, "registry.example.com/acme/app:1.3", false},
		{withTag, "registry.example.com/acme/app", false},
		{hub, "nginx:1.27", true},
		{hub, "docker.io/library/nginx:1.27", true},
		{hub, "library/nginx", true},
		{hub, "other/nginx", false},
		{hubLatest, "nginx", true},
		{hubLatest, "nginx:1.27", false},
		{repoOnly, "", false},
		{ScanFilter{}, "registry.example.com/acme/app", false},
	} {
		if got := tc.f.Matches(tc.image); got != tc.want {
			t.Errorf("filter %v Matches(%q) = %v, want %v", tc.f.Images(), tc.image, got, tc.want)
		}
	}
}

func scanTriggerServer(t *testing.T, h *StateHandler) *httptest.Server {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h.Store = st
	return newStateServer(t, h)
}

func TestPostScanFilteredTriggersWithFilterAndEchoesIt(t *testing.T) {
	var mu sync.Mutex
	var got []ScanFilter
	done := make(chan struct{}, 1)
	var plain int
	srv := scanTriggerServer(t, &StateHandler{
		TriggerScan: func(context.Context) error { mu.Lock(); plain++; mu.Unlock(); return nil },
		TriggerScanFiltered: func(_ context.Context, f ScanFilter) error {
			mu.Lock()
			got = append(got, f)
			mu.Unlock()
			done <- struct{}{}
			return nil
		},
	})
	resp, err := http.Post(srv.URL+"/api/v1/scans?image=registry.example.com/acme/app:1.2,ghcr.io/acme/tool&image=nginx", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	var body struct {
		Scheduled bool     `json:"scheduled"`
		Images    []string `json:"images"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	want := []string{"registry.example.com/acme/app:1.2", "ghcr.io/acme/tool", "registry-1.docker.io/library/nginx"}
	if !body.Scheduled || !reflect.DeepEqual(body.Images, want) {
		t.Fatalf("response = %+v, want images %v", body, want)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("filtered trigger not invoked")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 || !reflect.DeepEqual(got[0].Images(), want) || plain != 0 {
		t.Fatalf("filtered calls = %v, plain = %d", got, plain)
	}
}

func TestPostScanWithoutImageKeepsTodaysBehaviour(t *testing.T) {
	done := make(chan struct{}, 1)
	srv := scanTriggerServer(t, &StateHandler{
		TriggerScan: func(context.Context) error { done <- struct{}{}; return nil },
		TriggerScanFiltered: func(context.Context, ScanFilter) error {
			t.Error("filtered trigger must not run without ?image=")
			return nil
		},
	})
	resp, err := http.Post(srv.URL+"/api/v1/scans", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("plain trigger not invoked")
	}
}

func TestPostScanFilteredBadInputIs400AndRunsNothing(t *testing.T) {
	srv := scanTriggerServer(t, &StateHandler{
		TriggerScan: func(context.Context) error { t.Error("must not run"); return nil },
		TriggerScanFiltered: func(context.Context, ScanFilter) error {
			t.Error("must not run")
			return nil
		},
	})
	for _, q := range []string{"image=", "image=a.example.com/x,,b.example.com/y", "image=registry.example.com/:x", "image=x@sha256:" + strings.Repeat("a", 64)} {
		resp, err := http.Post(srv.URL+"/api/v1/scans?"+q, "application/json", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("?%s: status = %d, want 400", q, resp.StatusCode)
		}
	}
}

func TestPostScanFilteredWithoutHandlerNeverAppliesEverything(t *testing.T) {
	srv := scanTriggerServer(t, &StateHandler{
		TriggerScan: func(context.Context) error {
			t.Error("an ?image= request must never fall back to a full scan")
			return nil
		},
	})
	resp, err := http.Post(srv.URL+"/api/v1/scans?image=nginx", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotImplemented {
		t.Fatalf("status = %d, want 501", resp.StatusCode)
	}
}

// Review L1: a per-image trigger while a cycle runs is refused with 409, not
// promised with 202.
func TestPostScanFilteredWhileRunningIs409(t *testing.T) {
	srv := scanTriggerServer(t, &StateHandler{
		TriggerScan: func(context.Context) error { return nil },
		TriggerScanFiltered: func(context.Context, ScanFilter) error {
			t.Error("must not start while a cycle is running")
			return nil
		},
		ScanRunning: func() bool { return true },
	})
	resp, err := http.Post(srv.URL+"/api/v1/scans?image=nginx", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("status = %d, want 409", resp.StatusCode)
	}
	var body map[string]string
	_ = json.NewDecoder(resp.Body).Decode(&body)
	if body["error"] != "scan already running" {
		t.Fatalf("body = %v", body)
	}
}

// A misspelled query parameter must be rejected, never silently run a full cycle.
func TestPostScanRejectsUnknownQueryParams(t *testing.T) {
	srv := scanTriggerServer(t, &StateHandler{
		TriggerScan:         func(context.Context) error { t.Error("full scan must not run"); return nil },
		TriggerScanFiltered: func(context.Context, ScanFilter) error { t.Error("filtered scan must not run"); return nil },
	})
	for _, q := range []string{"?images=nginx", "?Image=nginx", "?image=nginx&force=1", "?x", "?image=nginx;redis", "?image=my%zzreg/app"} {
		resp, err := http.Post(srv.URL+"/api/v1/scans"+q, "application/json", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: status = %d, want 400", q, resp.StatusCode)
		}
	}
	time.Sleep(50 * time.Millisecond) // let a wrongly started goroutine trip t.Error
}

func TestPostScanRejectsBodyAndEmptyImage(t *testing.T) {
	srv := scanTriggerServer(t, &StateHandler{
		TriggerScan:         func(context.Context) error { t.Error("full scan must not run"); return nil },
		TriggerScanFiltered: func(context.Context, ScanFilter) error { t.Error("filtered scan must not run"); return nil },
	})
	resp, err := http.Post(srv.URL+"/api/v1/scans", "application/x-www-form-urlencoded", strings.NewReader("image=nginx"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("form body: status = %d, want 400", resp.StatusCode)
	}
	for _, q := range []string{"?image", "?image=", "?=x"} {
		resp, err := http.Post(srv.URL+"/api/v1/scans"+q, "application/json", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: status = %d, want 400", q, resp.StatusCode)
		}
	}
	time.Sleep(50 * time.Millisecond)
}

func TestPostScanAcceptsDashboardEmptyJSONBody(t *testing.T) {
	ran := make(chan struct{}, 1)
	srv := scanTriggerServer(t, &StateHandler{
		TriggerScan: func(context.Context) error { ran <- struct{}{}; return nil },
	})
	resp, err := http.Post(srv.URL+"/api/v1/scans", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("dashboard {} body: status = %d, want 202", resp.StatusCode)
	}
	select {
	case <-ran:
	case <-time.After(2 * time.Second):
		t.Fatal("full scan did not run")
	}
}

// Bodies that start like an empty object but carry more must not pass,
// including past the read limit and with an unknown (chunked) length.
func TestPostScanRejectsPaddedAndChunkedBodies(t *testing.T) {
	srv := scanTriggerServer(t, &StateHandler{
		TriggerScan:         func(context.Context) error { t.Error("full scan must not run"); return nil },
		TriggerScanFiltered: func(context.Context, ScanFilter) error { t.Error("filtered scan must not run"); return nil },
	})
	pad := strings.Repeat(" ", 62)
	bodies := map[string]string{
		"padded json":   "{}" + pad + `{"image":"nginx"}`,
		"padded form":   "{}" + pad + "&image=nginx",
		"two objects":   `{} {"image":"x"}`,
		"trailing text": "{}" + strings.Repeat(" ", 30) + "x",
	}
	for name, body := range bodies {
		for _, chunked := range []bool{false, true} {
			var rd io.Reader = strings.NewReader(body)
			if chunked {
				rd = io.MultiReader(rd) // hides the length: sent chunked
			}
			req, err := http.NewRequest(http.MethodPost, srv.URL+"/api/v1/scans", rd)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/json")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusBadRequest {
				t.Errorf("%s (chunked=%v): status = %d, want 400", name, chunked, resp.StatusCode)
			}
		}
	}
	time.Sleep(50 * time.Millisecond)
}
