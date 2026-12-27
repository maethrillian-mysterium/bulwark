package store

import (
	"os"
	"testing"
	"time"
)

func TestImageVersions(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := s.ImageVersions(); err != nil || len(got) != 0 {
		t.Fatalf("no file: %v, %v", got, err)
	}
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	if err := s.SaveImageVersions(map[string]string{"r/a@sha256:1": "1.0"}, now.Add(-181*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveImageVersions(map[string]string{"r/a@sha256:2": "1.1", "r/b@sha256:3": ""}, now); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	got, err := s2.ImageVersions()
	if err != nil || len(got) != 2 || got["r/a@sha256:2"].Version != "1.1" || !got["r/a@sha256:2"].At.Equal(now) {
		t.Fatalf("got %v, %v; want the two recent entries", got, err)
	}
	if v, ok := got["r/b@sha256:3"]; !ok || v.Version != "" {
		t.Error("an image without a label must be remembered too")
	}
}

// The file is only a cache: damage is reported, then replaced.
func TestImageVersions_DamagedFileIsReplaced(t *testing.T) {
	for _, body := range []string{"", "{not json", `{"version":99}`} {
		s, err := Open(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(s.imageVersionsPath(), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if got, err := s.ImageVersions(); err == nil || len(got) != 0 {
			t.Errorf("%q: got %v, %v; want an error and nothing", body, got, err)
		}
		if err := s.SaveImageVersions(map[string]string{"r/a@sha256:1": "1.0"}, time.Now()); err != nil {
			t.Fatal(err)
		}
		if got, err := s.ImageVersions(); err != nil || got["r/a@sha256:1"].Version != "1.0" {
			t.Errorf("%q: after save: %v, %v", body, got, err)
		}
	}
}
