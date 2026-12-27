package scanner

import (
	"context"
	"errors"
	"testing"

	"github.com/maethrillian-mysterium/bulwark/internal/config"
	"github.com/maethrillian-mysterium/bulwark/internal/docker"
)

const bareID = "sha256:95f45f955052d6485b34fb167a1b938e3dd684b4fc43115a77faf23593d4c513"

type inspectingDocker struct {
	fakeDocker
	configImage string
	err         error
}

func (d *inspectingDocker) InspectContainer(context.Context, string) (*docker.ContainerInspect, error) {
	if d.err != nil {
		return nil, d.err
	}
	return &docker.ContainerInspect{ImageRef: d.configImage}, nil
}

func scanBareID(t *testing.T, configImage string, inspectErr error, cfg *config.Config) (Result, *fakeRegistry) {
	t.Helper()
	d := &inspectingDocker{configImage: configImage, err: inspectErr, fakeDocker: fakeDocker{
		containers: []docker.Container{{ID: "c1", Name: "app", Image: bareID, ImageID: bareID, Labels: map[string]string{}}},
		images:     map[string]*docker.ImageInspect{bareID: {RepoDigests: []string{"python@sha256:old"}}},
	}}
	fr := &fakeRegistry{digests: map[string]string{"registry-1.docker.io/library/python:3.12-alpine": "sha256:new"}}
	s := newScanner(t, &d.fakeDocker, fr, nil)
	s.Docker = d
	s.Config = cfg
	res, err := s.Scan(context.Background(), false)
	if err != nil || len(res) != 1 {
		t.Fatalf("scan: %v, %d results", err, len(res))
	}
	return res[0], fr
}

func TestScan_BareImageID(t *testing.T) {
	r, _ := scanBareID(t, "python:3.12-alpine", nil, nil)
	if !r.HasUpdate() || r.Container.Image != "python:3.12-alpine" {
		t.Errorf("moved tag: update=%v image=%q err=%v", r.HasUpdate(), r.Container.Image, r.Err)
	}

	r, fr := scanBareID(t, bareID, nil, nil)
	if r.Err == nil || r.Skipped || fr.calls != 0 {
		t.Errorf("created from an ID: err=%v skipped=%v registry calls=%d, want an error without a lookup", r.Err, r.Skipped, fr.calls)
	}

	// A failed inspect is an error (held from memory), not a skip: a skipped
	// container would release its compose stack.
	r, fr = scanBareID(t, "", errors.New("403 Forbidden"), nil)
	if r.Err == nil || r.Skipped || fr.calls != 0 {
		t.Errorf("inspect failed: err=%v skipped=%v registry calls=%d", r.Err, r.Skipped, fr.calls)
	}
}

// exclude.images must keep working after the tag moves: the listed ID matches
// no pattern, the configured reference does.
func TestScan_BareImageID_ExclusionStillApplies(t *testing.T) {
	cfg := config.Defaults()
	cfg.Exclude.Images = []string{"python:*"}
	if r, _ := scanBareID(t, "python:3.12-alpine", nil, cfg); !r.Skipped || r.SkipReason != "image excluded by config" {
		t.Errorf("skipped=%v reason=%q, want excluded", r.Skipped, r.SkipReason)
	}
}
