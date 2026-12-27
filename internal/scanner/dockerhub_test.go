package scanner

import (
	"context"
	"strings"
	"testing"

	"github.com/maethrillian-mysterium/bulwark/internal/docker"
	"github.com/maethrillian-mysterium/bulwark/pkg/types"
)

func scanImage(t *testing.T, image string, insp *docker.ImageInspect, digests map[string]string) Result {
	t.Helper()
	fd := &fakeDocker{
		containers: []docker.Container{{ID: "c1", Name: "app", Image: image, ImageID: "sha256:local", Labels: map[string]string{}}},
		images:     map[string]*docker.ImageInspect{"sha256:local": insp},
	}
	res, err := newScanner(t, fd, &fakeRegistry{digests: digests}, nil).Scan(context.Background(), false)
	if err != nil || len(res) != 1 {
		t.Fatalf("scan: %v, %d results", err, len(res))
	}
	return res[0]
}

func TestScan_DockerHubUpdateDetected(t *testing.T) {
	const old = "sha256:98ad9d1a2be345201bb0709b0d38655eb1b370145c7d94ca1fe9c421f76e245a"
	for image, recorded := range map[string]string{
		"busybox:1.36":                              "busybox",
		"library/busybox:1.36":                      "busybox",
		"docker.io/library/busybox:1.36":            "busybox",
		"index.docker.io/library/busybox:1.36":      "busybox",
		"registry-1.docker.io/library/busybox:1.36": "registry-1.docker.io/library/busybox",
		"busybox:1.36@" + old:                       "busybox",
		"docker.io/library/busybox:1.36@" + old:     "busybox",
		"linuxserver/radarr:5.3.6":                  "linuxserver/radarr",
		"docker.io/linuxserver/radarr:5.3.6":        "linuxserver/radarr",
	} {
		t.Run(image, func(t *testing.T) {
			insp := &docker.ImageInspect{RepoDigests: []string{recorded + "@" + old}}
			key := "registry-1.docker.io/library/busybox:1.36"
			if strings.Contains(image, "radarr") {
				key = "registry-1.docker.io/linuxserver/radarr:5.3.6"
			}
			reg := map[string]string{key: "sha256:new", key + "@" + old: "sha256:new"}
			if r := scanImage(t, image, insp, reg); !r.HasUpdate() || r.LocalDigest != old {
				t.Errorf("update missed: local=%q registry=%q err=%v", r.LocalDigest, r.RegistryDigest, r.Err)
			}
			reg = map[string]string{key: old, key + "@" + old: old}
			if r := scanImage(t, image, insp, reg); r.HasUpdate() || r.DigestUnknown() || r.Err != nil {
				t.Errorf("current image: update=%v unknown=%v err=%v", r.HasUpdate(), r.DigestUnknown(), r.Err)
			}
		})
	}
}

func TestScan_AnyRecordedDigestIsCurrent(t *testing.T) {
	insp := &docker.ImageInspect{RepoDigests: []string{"nginx@sha256:aaa", "nginx@sha256:bbb"}}
	for _, current := range []string{"sha256:aaa", "sha256:bbb"} {
		r := scanImage(t, "nginx:1.27.0", insp, map[string]string{"registry-1.docker.io/library/nginx:1.27.0": current})
		if r.HasUpdate() || r.LocalDigest != current {
			t.Errorf("registry %s is recorded on the running image but reported as an update (local %s)", current, r.LocalDigest)
		}
	}
	r := scanImage(t, "nginx:1.27.0", insp, map[string]string{"registry-1.docker.io/library/nginx:1.27.0": "sha256:ccc"})
	if !r.HasUpdate() {
		t.Error("a digest the image does not record is an update")
	}
}

func TestScan_MissingRunningDigestIsUnknown(t *testing.T) {
	reg := map[string]string{"registry-1.docker.io/library/nginx:1.27.0": "sha256:new"}
	for name, insp := range map[string]*docker.ImageInspect{
		"image not inspectable":           nil,
		"no digest recorded":              {},
		"recorded for another repository": {RepoDigests: []string{"quay.io/acme/nginx@sha256:q"}},
	} {
		r := scanImage(t, "nginx:1.27.0", insp, reg)
		if !r.DigestUnknown() || r.HasUpdate() {
			t.Errorf("%s: unknown=%v update=%v, want unknown", name, r.DigestUnknown(), r.HasUpdate())
		}
		if r.Assessment == nil || r.Assessment.Level < types.RiskReview || !strings.Contains(r.Assessment.Rationale, "digest") {
			t.Errorf("%s: assessment = %+v, want at least REVIEW with the reason", name, r.Assessment)
		}
	}
	// Errors and skips have their own state.
	if r := scanImage(t, "nginx:1.27.0", nil, nil); r.Err == nil || r.DigestUnknown() {
		t.Errorf("registry error: err=%v unknown=%v", r.Err, r.DigestUnknown())
	}
	if r := scanImage(t, "nginx@sha256:x", nil, nil); !r.Skipped || r.DigestUnknown() {
		t.Errorf("digest pin: skipped=%v unknown=%v", r.Skipped, r.DigestUnknown())
	}
}
