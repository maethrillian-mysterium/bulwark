package scanner

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/maethrillian-mysterium/bulwark/internal/docker"
	"github.com/maethrillian-mysterium/bulwark/internal/registry"
	"github.com/maethrillian-mysterium/bulwark/pkg/types"
)

// versionRegistry is a fakeRegistry that also implements VersionReader.
type versionRegistry struct {
	fakeRegistry
	versions map[string]string // digest -> version label; missing = read error
	reads    int
}

func (v *versionRegistry) ImageVersion(_ context.Context, _ registry.Reference, digest string) (string, error) {
	v.reads++
	ver, ok := v.versions[digest]
	if !ok {
		return "", errors.New("simulated read failure")
	}
	return ver, nil
}

func floatingFixture(tag string) *fakeDocker {
	return &fakeDocker{
		containers: []docker.Container{{
			ID: "c1", Name: "db", Image: "registry.example.com/postgres:" + tag, ImageID: "sha256:local",
			Labels: map[string]string{},
		}},
		images: map[string]*docker.ImageInspect{
			"sha256:local": {
				RepoDigests: []string{"registry.example.com/postgres@sha256:old"},
				Labels:      map[string]string{"org.opencontainers.image.version": "16.3"},
			},
		},
	}
}

func scanFloating(t *testing.T, tag string, reg DigestResolver) Result {
	t.Helper()
	s := newScanner(t, floatingFixture(tag), nil, nil)
	s.Registry = reg
	results, err := s.Scan(context.Background(), false)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if results[0].Err != nil {
		t.Fatalf("result error: %v", results[0].Err)
	}
	return results[0]
}

func TestScan_FloatingTag_PatchBumpFromLabelsIsSafe(t *testing.T) {
	reg := &versionRegistry{
		fakeRegistry: fakeRegistry{digests: map[string]string{"registry.example.com/postgres:16": "sha256:new"}},
		versions:     map[string]string{"sha256:new": "16.4"},
	}
	r := scanFloating(t, "16", reg)
	if r.Assessment.Level != types.RiskSafe || r.Assessment.Delta.Kind != types.ChangePatch {
		t.Fatalf("got %v/%v, want SAFE patch (%s)", r.Assessment.Level, r.Assessment.Delta.Kind, r.Assessment.Rationale)
	}
	if reg.reads != 1 {
		t.Errorf("version reads = %d, want 1 (the candidate; the running image is local)", reg.reads)
	}
}

func TestScan_FloatingTag_ReadFailureIsReview(t *testing.T) {
	reg := &versionRegistry{
		fakeRegistry: fakeRegistry{digests: map[string]string{"registry.example.com/postgres:16": "sha256:new"}},
		versions:     map[string]string{}, // candidate unreadable
	}
	r := scanFloating(t, "16", reg)
	if r.Assessment.Level != types.RiskReview || !strings.Contains(r.Assessment.Rationale, "simulated read failure") {
		t.Fatalf("got %v (%s), want REVIEW with the reason", r.Assessment.Level, r.Assessment.Rationale)
	}
}

// The running version comes from the image. A container label of the same name
// is no evidence, and without a usable one the candidate is not read at all.
func TestScan_FloatingTag_NoReadWhenRunningVersionProvesNothing(t *testing.T) {
	for name, label := range map[string]string{"none": "", "other version": "15.2", "not a version": "stable"} {
		t.Run(name, func(t *testing.T) {
			d := floatingFixture("16")
			d.containers[0].Labels["org.opencontainers.image.version"] = "16.3"
			d.images["sha256:local"].Labels = map[string]string{"org.opencontainers.image.version": label}
			reg := &versionRegistry{
				fakeRegistry: fakeRegistry{digests: map[string]string{"registry.example.com/postgres:16": "sha256:new"}},
				versions:     map[string]string{"sha256:new": "16.4"},
			}
			s := newScanner(t, d, nil, nil)
			s.Registry = reg
			res, err := s.Scan(context.Background(), false)
			if err != nil || res[0].Err != nil {
				t.Fatal(err, res[0].Err)
			}
			if res[0].Assessment.Level != types.RiskReview || reg.reads != 0 {
				t.Errorf("Level = %v, reads = %d; want REVIEW, 0", res[0].Assessment.Level, reg.reads)
			}
		})
	}
}

func TestScan_FloatingTag_ResolverWithoutVersionReaderIsReview(t *testing.T) {
	reg := &fakeRegistry{digests: map[string]string{"registry.example.com/postgres:16": "sha256:new"}}
	r := scanFloating(t, "16", reg)
	if r.Assessment.Level != types.RiskReview {
		t.Fatalf("Level = %v, want REVIEW", r.Assessment.Level)
	}
}

// No version reads when the tag is precise or nothing changed.
func TestScan_FloatingTag_NoReadsWhenNotNeeded(t *testing.T) {
	reg := &versionRegistry{
		fakeRegistry: fakeRegistry{digests: map[string]string{
			"registry.example.com/postgres:16.4.0": "sha256:new",
			"registry.example.com/postgres:16":     "sha256:old",
		}},
		versions: map[string]string{},
	}
	r := scanFloating(t, "16.4.0", reg)
	if r.Assessment.Level != types.RiskSafe {
		t.Errorf("precise tag rebuild: Level = %v, want SAFE", r.Assessment.Level)
	}
	_ = scanFloating(t, "16", reg) // digest unchanged
	if reg.reads != 0 {
		t.Errorf("version reads = %d, want 0", reg.reads)
	}
}
