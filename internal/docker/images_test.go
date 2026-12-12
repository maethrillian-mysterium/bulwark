package docker

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func removeImageClient(t *testing.T, status int, body string) (*Client, *http.Request) {
	t.Helper()
	var got http.Request
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = *r.Clone(context.Background())
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	c := &Client{BaseURL: srv.URL, HTTPClient: srv.Client()}
	return c, &got
}

func TestRemoveImage_Request(t *testing.T) {
	id := "sha256:" + strings.Repeat("a", 64)
	c, got := removeImageClient(t, 200, `[{"Deleted":"`+id+`"}]`)
	if err := c.RemoveImage(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	if got.Method != "DELETE" || got.URL.Path != "/images/"+id {
		t.Errorf("request = %s %s", got.Method, got.URL.Path)
	}
	q := got.URL.Query()
	if q.Get("force") != "false" || q.Get("noprune") != "false" {
		t.Errorf("query = %v, want force=false noprune=false", q)
	}
}

func TestRemoveImage_StatusMapping(t *testing.T) {
	id := "sha256:" + strings.Repeat("b", 64)
	c, _ := removeImageClient(t, 404, `{"message":"no such image"}`)
	if err := c.RemoveImage(context.Background(), id); !errors.Is(err, ErrImageNotFound) {
		t.Errorf("404: %v", err)
	}
	c, _ = removeImageClient(t, 409, `{"message":"conflict: image is being used"}`)
	err := c.RemoveImage(context.Background(), id)
	if !errors.Is(err, ErrImageConflict) {
		t.Errorf("409: %v", err)
	}
	c, _ = removeImageClient(t, 500, `boom`)
	err = c.RemoveImage(context.Background(), id)
	if err == nil || errors.Is(err, ErrImageNotFound) || errors.Is(err, ErrImageConflict) {
		t.Errorf("500: %v", err)
	}
	if err := c.RemoveImage(context.Background(), ""); err == nil {
		t.Error("empty id accepted")
	}
}

// A 200 that only untagged the image did not remove it.
func TestRemoveImage_OnlyUntaggedIsNotARemoval(t *testing.T) {
	id := "sha256:" + strings.Repeat("c", 64)
	for name, body := range map[string]string{
		"untagged only": `[{"Untagged":"repo:tag"}]`,
		"empty list":    `[]`,
		"null":          `null`,
		"not json":      `ok`,
	} {
		c, _ := removeImageClient(t, 200, body)
		if err := c.RemoveImage(context.Background(), id); !errors.Is(err, ErrImageNotDeleted) {
			t.Errorf("%s: err = %v, want ErrImageNotDeleted", name, err)
		}
	}
	c, _ := removeImageClient(t, 200, `[{"Untagged":"repo:tag"},{"Deleted":"`+id+`"}]`)
	if err := c.RemoveImage(context.Background(), id); err != nil {
		t.Errorf("untagged+deleted: %v", err)
	}
}
