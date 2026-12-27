package docker

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

// Docker records the same repository under different names depending on how it
// was pulled, and strips Docker Hub's host and "library/" prefix altogether.
// The digest must be found whichever spelling either side uses.
func TestDigestFor_DockerHubSpellings(t *testing.T) {
	official := []string{"busybox", "library/busybox", "docker.io/busybox", "docker.io/library/busybox",
		"index.docker.io/library/busybox", "registry-1.docker.io/library/busybox"}
	user := []string{"linuxserver/radarr", "docker.io/linuxserver/radarr",
		"index.docker.io/linuxserver/radarr", "registry-1.docker.io/linuxserver/radarr"}
	for _, names := range [][]string{official, user} {
		for _, recorded := range names {
			for _, asked := range names {
				i := &ImageInspect{RepoDigests: []string{recorded + "@sha256:run"}}
				if got := i.DigestFor(asked); got != "sha256:run" {
					t.Errorf("recorded %q, asked %q: got %q, want sha256:run", recorded, asked, got)
				}
			}
		}
	}
}

func TestDigestFor_OtherRepositoriesNeverMatch(t *testing.T) {
	i := &ImageInspect{RepoDigests: []string{
		"quay.io/library/busybox@sha256:quay", "acme/busybox@sha256:acme",
		"localhost:5000/busybox@sha256:port", "busybox2@sha256:two", "<none>@<none>", "busybox", "",
	}}
	if got := i.DigestFor("registry-1.docker.io/library/busybox", "sha256:quay", "sha256:acme"); got != "" {
		t.Errorf("DigestFor = %q, want empty: no entry is Docker Hub's busybox", got)
	}
	if got := i.DigestFor("localhost:5000/busybox"); got != "sha256:port" {
		t.Errorf("registry with a port: got %q", got)
	}
	var none *ImageInspect
	if got := none.DigestFor("busybox"); got != "" {
		t.Errorf("nil inspect: got %q", got)
	}
}

// One image can carry several digests of one repository: the index was
// republished (another architecture rebuilt) while this platform's image
// stayed the same. Docker lists them sorted, not by age, so position says
// nothing about which is current.
func TestDigestFor_SeveralDigests(t *testing.T) {
	i := &ImageInspect{RepoDigests: []string{"nginx@sha256:aaa", "ghcr.io/x/nginx@sha256:other", "nginx@sha256:bbb"}}
	const repo = "registry-1.docker.io/library/nginx"
	for _, tc := range []struct {
		name   string
		prefer []string
		want   string
	}{
		{"no preference", nil, "sha256:aaa"},
		{"preferred is second", []string{"sha256:bbb"}, "sha256:bbb"},
		{"preference order wins", []string{"sha256:bbb", "sha256:aaa"}, "sha256:bbb"},
		{"unrecorded preference is not invented", []string{"sha256:new", ""}, "sha256:aaa"},
		{"another repository's digest is not used", []string{"sha256:other"}, "sha256:aaa"},
	} {
		if got := i.DigestFor(repo, tc.prefer...); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}

// With the containerd image store an image whose tag moved to a newer pull
// loses its RepoDigests, but the descriptor still names the digest it runs.
func TestDigestFor_DescriptorFallback(t *testing.T) {
	i := &ImageInspect{DescriptorDigest: "sha256:desc"}
	if got := i.DigestFor("busybox", "sha256:new"); got != "sha256:desc" {
		t.Errorf("got %q, want the descriptor digest", got)
	}
	i.RepoDigests = []string{"quay.io/other/app@sha256:q"}
	if got := i.DigestFor("busybox"); got != "" {
		t.Errorf("got %q, want empty: the image is recorded under another repository", got)
	}
}

// The wire shape of a containerd-store inspect after the tag moved on
// (Docker 29.10): no RepoDigests, the digest only in Descriptor.
func TestInspectImage_DecodesDescriptor(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"Id":"sha256:de0e","RepoTags":[],"RepoDigests":[],
			"Descriptor":{"mediaType":"application/vnd.oci.image.index.v1+json","digest":"sha256:de0e","size":8084}}`))
	}))
	defer srv.Close()
	c := &Client{BaseURL: srv.URL, HTTPClient: srv.Client()}
	got, err := c.InspectImage(context.Background(), "sha256:de0e")
	if err != nil {
		t.Fatal(err)
	}
	if d := got.DigestFor("alpine"); d != "sha256:de0e" {
		t.Errorf("DigestFor = %q, want the descriptor digest", d)
	}
}
