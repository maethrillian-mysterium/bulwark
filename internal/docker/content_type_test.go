package docker

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// engine29Fake emulates Docker Engine 29.x: any request carrying a body must
// declare Content-Type: application/json, otherwise the daemon answers 400
// "malformed Content-Type header (): mime: no media type".
func engine29Fake(t *testing.T, seen *[]seenReq) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		*seen = append(*seen, seenReq{method: r.Method, path: r.URL.Path, ct: r.Header.Get("Content-Type"), bodyLen: len(b)})
		if len(b) > 0 && r.Header.Get("Content-Type") != "application/json" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"message":"malformed Content-Type header (): mime: no media type"}`))
			return
		}
		switch {
		case r.URL.Path == "/containers/create":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"Id":"abc123","Warnings":[]}`))
		case r.URL.Path == "/images/create":
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/json"):
			w.WriteHeader(http.StatusNotFound)
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

type seenReq struct {
	method, path, ct string
	bodyLen          int
}

func TestBodyCarryingCallsSendJSONContentType(t *testing.T) {
	cfg := CreateContainerConfig{Config: []byte(`{"Image":"example.com/app:1"}`)}
	cases := []struct {
		name string
		call func(c *Client) error
	}{
		{"CreateContainer", func(c *Client) error {
			id, err := c.CreateContainer(context.Background(), "web", cfg)
			if err == nil && id != "abc123" {
				t.Errorf("id = %q", id)
			}
			return err
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var seen []seenReq
			srv := engine29Fake(t, &seen)
			c := New("")
			c.HTTPClient = srv.Client()
			c.BaseURL = srv.URL
			if err := tc.call(c); err != nil {
				t.Fatalf("call failed against Engine-29-style daemon: %v", err)
			}
			withBody := 0
			for _, s := range seen {
				if s.bodyLen > 0 {
					withBody++
					if s.ct != "application/json" {
						t.Errorf("%s %s: Content-Type = %q, want application/json", s.method, s.path, s.ct)
					}
				}
			}
			if withBody == 0 {
				t.Fatal("no body-carrying request observed")
			}
		})
	}
}

func TestBodylessCallsSendNoContentType(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name string
		call func(c *Client) error
	}{
		{"PullImage", func(c *Client) error { return c.PullImage(ctx, "example.com/app:1") }},
		{"StartContainer", func(c *Client) error { return c.StartContainer(ctx, "abc") }},
		{"StopContainer", func(c *Client) error { return c.StopContainer(ctx, "abc", 10) }},
		{"RemoveContainer", func(c *Client) error { return c.RemoveContainer(ctx, "abc", true) }},
		{"RenameContainer", func(c *Client) error { return c.RenameContainer(ctx, "abc", "new") }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var seen []seenReq
			srv := engine29Fake(t, &seen)
			c := New("")
			c.HTTPClient = srv.Client()
			c.BaseURL = srv.URL
			if err := tc.call(c); err != nil {
				t.Fatalf("bodyless call failed: %v", err)
			}
			if len(seen) == 0 {
				t.Fatal("no request observed")
			}
			for _, s := range seen {
				if s.ct != "" {
					t.Errorf("%s %s: unexpected Content-Type %q on bodyless request", s.method, s.path, s.ct)
				}
			}
		})
	}
}

func TestDoContentTypeOnlyWithBody(t *testing.T) {
	var seen []seenReq
	srv := engine29Fake(t, &seen)
	c := New("")
	c.HTTPClient = srv.Client()
	c.BaseURL = srv.URL
	for _, body := range []io.Reader{nil, http.NoBody, strings.NewReader("")} {
		resp, err := c.do(context.Background(), "POST", "/x", body)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	resp, err := c.do(context.Background(), "POST", "/x", strings.NewReader(`{"a":1}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	for i, s := range seen[:3] {
		if s.ct != "" {
			t.Errorf("empty-body request %d got Content-Type %q", i, s.ct)
		}
	}
	if seen[3].ct != "application/json" {
		t.Errorf("body request Content-Type = %q", seen[3].ct)
	}
}
