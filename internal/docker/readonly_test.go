package docker

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestReadOnly_RefusesEveryChange(t *testing.T) {
	var writes, reads atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			reads.Add(1)
			_, _ = io.WriteString(w, "[]")
			return
		}
		writes.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	c := New(srv.URL)
	ro, ctx := c.ReadOnly(), context.Background()

	if _, err := ro.ListContainers(ctx, true); err != nil || reads.Load() == 0 {
		t.Errorf("list: %v after %d reads", err, reads.Load())
	}
	for name, call := range map[string]func() error{
		"stop":   func() error { return ro.StopContainer(ctx, "x", 1) },
		"start":  func() error { return ro.StartContainer(ctx, "x") },
		"remove": func() error { return ro.RemoveContainer(ctx, "x", true) },
		"rename": func() error { return ro.RenameContainer(ctx, "x", "y") },
	} {
		if err := call(); !errors.Is(err, ErrReadOnly) {
			t.Errorf("%s: %v, want ErrReadOnly", name, err)
		}
	}
	for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		req, err := http.NewRequest(m, srv.URL, strings.NewReader("x"))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := ro.HTTPClient.Do(req)
		if err == nil {
			_ = resp.Body.Close()
		}
		if !errors.Is(err, ErrReadOnly) {
			t.Errorf("%s: %v, want ErrReadOnly", m, err)
		}
	}
	if n := writes.Load(); n != 0 {
		t.Errorf("%d changing requests reached the daemon", n)
	}
	if err := c.StartContainer(ctx, "x"); err != nil || writes.Load() != 1 {
		t.Errorf("the original client lost its ability to write: %v", err)
	}
}
