package scanner

import (
	"context"
	"strings"
	"testing"

	"github.com/maethrillian-mysterium/bulwark/internal/config"
	"github.com/maethrillian-mysterium/bulwark/internal/docker"
)

func restartingFixture() (*fakeDocker, *fakeRegistry) {
	fd := &fakeDocker{
		containers: []docker.Container{
			{ID: "c1", Name: "crashy", Image: "registry.example.com/app:1.0.0", ImageID: "sha256:local", State: "restarting", Labels: map[string]string{}},
			{ID: "c2", Name: "steady", Image: "registry.example.com/app:1.0.0", ImageID: "sha256:local", State: "running", Labels: map[string]string{}},
		},
		images: map[string]*docker.ImageInspect{
			"sha256:local": {RepoDigests: []string{"registry.example.com/app@sha256:aaa"}},
		},
	}
	fr := &fakeRegistry{digests: map[string]string{"registry.example.com/app:1.0.0": "sha256:aaa"}}
	return fd, fr
}

func resultByName(t *testing.T, rs []Result, name string) Result {
	t.Helper()
	for _, r := range rs {
		if r.Container.Name == name {
			return r
		}
	}
	t.Fatalf("no result for %s", name)
	return Result{}
}

func TestScan_RestartingSkippedByDefault(t *testing.T) {
	fd, fr := restartingFixture()
	for name, cfg := range map[string]*config.Config{"nil config": nil, "default": config.Defaults()} {
		s := newScanner(t, fd, fr, nil)
		s.Config = cfg
		before := fr.calls
		rs, err := s.Scan(context.Background(), false)
		if err != nil {
			t.Fatal(err)
		}
		crashy := resultByName(t, rs, "crashy")
		if !crashy.Skipped || !strings.Contains(crashy.SkipReason, "restarting") || !strings.Contains(crashy.SkipReason, "include_restarting") {
			t.Errorf("%s: crashy = skipped=%v reason=%q", name, crashy.Skipped, crashy.SkipReason)
		}
		if resultByName(t, rs, "steady").Skipped {
			t.Errorf("%s: running container must not be skipped", name)
		}
		if got := fr.calls - before; got != 1 {
			t.Errorf("%s: registry calls = %d, want 1 (restarting container must not touch the network)", name, got)
		}
	}
}

func TestScan_RestartingManagedWhenIncluded(t *testing.T) {
	fd, fr := restartingFixture()
	s := newScanner(t, fd, fr, nil)
	cfg := config.Defaults()
	cfg.Docker.IncludeRestarting = true
	s.Config = cfg
	rs, err := s.Scan(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	crashy := resultByName(t, rs, "crashy")
	if crashy.Skipped || crashy.Assessment == nil {
		t.Fatalf("include_restarting=true: crashy skipped=%v reason=%q assessment=%v", crashy.Skipped, crashy.SkipReason, crashy.Assessment)
	}
}

// An excluded restarting container is skipped for THAT reason
// (and so does not count as a restarting hold).
func TestScan_RestartingExcludedKeepsItsOwnSkipReason(t *testing.T) {
	fd, fr := restartingFixture()
	s := newScanner(t, fd, fr, nil)
	s.Config = config.Defaults()
	s.Config.Exclude.Containers = []string{"crashy"}
	rs, err := s.Scan(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	crashy := resultByName(t, rs, "crashy")
	if !crashy.Skipped || !strings.Contains(crashy.SkipReason, "excluded by config") || crashy.SkippedRestarting() {
		t.Fatalf("crashy = skipped=%v reason=%q restarting=%v", crashy.Skipped, crashy.SkipReason, crashy.SkippedRestarting())
	}
	// A plain restarting container is still the restarting hold.
	fd2, fr2 := restartingFixture()
	s2 := newScanner(t, fd2, fr2, nil)
	s2.Config = config.Defaults()
	rs2, _ := s2.Scan(context.Background(), false)
	if !resultByName(t, rs2, "crashy").SkippedRestarting() {
		t.Fatal("a plain restarting container must report SkippedRestarting")
	}
}
