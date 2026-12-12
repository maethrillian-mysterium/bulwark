package registry

import (
	"context"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
)

// blobServer serves every body in objs at both /manifests/<digest> and
// /blobs/<digest>; tamper maps a digest to a body served in its place.
func blobServer(t *testing.T, objs []string, tamper map[string]string) *httptest.Server {
	t.Helper()
	byDigest := map[string]string{}
	for _, o := range objs {
		byDigest[digestOf(o)] = o
	}
	for d, b := range tamper {
		byDigest[d] = b
	}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i := strings.LastIndex(r.URL.Path, "/")
		body, ok := byDigest[r.URL.Path[i+1:]]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
}

func configJSON(version string) string {
	return `{"architecture":"amd64","config":{"Labels":{"org.opencontainers.image.version":"` + version + `"}}}`
}

func manifestJSON(cfg string) string {
	return `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"digest":"` + digestOf(cfg) + `"}}`
}

func newTestClient(srv *httptest.Server) *Client {
	c := New()
	c.BaseURL = srv.URL
	return c
}

var demoRef = Reference{Registry: "registry.example.com", Repository: "library/demo", Tag: "16"}

func TestImageVersion_SingleArch(t *testing.T) {
	cfg := configJSON("16.4")
	man := manifestJSON(cfg)
	srv := blobServer(t, []string{cfg, man}, nil)
	defer srv.Close()
	got, err := newTestClient(srv).ImageVersion(context.Background(), demoRef, digestOf(man))
	if err != nil || got != "16.4" {
		t.Fatalf("got %q, %v; want 16.4", got, err)
	}
}

func TestImageVersion_IndexPicksThisArch(t *testing.T) {
	other := "arm64"
	if runtime.GOARCH == "arm64" {
		other = "amd64"
	}
	cfgHere, cfgOther := configJSON("16.4"), configJSON("0.0.0-wrong")
	manHere, manOther := manifestJSON(cfgHere), manifestJSON(cfgOther)
	idx := `{"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[` +
		`{"digest":"sha256:` + strings.Repeat("0", 64) + `","platform":{"os":"unknown","architecture":"unknown"}},` +
		`{"digest":"` + digestOf(manOther) + `","platform":{"os":"linux","architecture":"` + other + `"}},` +
		`{"digest":"` + digestOf(manHere) + `","platform":{"os":"linux","architecture":"` + runtime.GOARCH + `"}}]}`
	srv := blobServer(t, []string{cfgHere, cfgOther, manHere, manOther, idx}, nil)
	defer srv.Close()
	got, err := newTestClient(srv).ImageVersion(context.Background(), demoRef, digestOf(idx))
	if err != nil || got != "16.4" {
		t.Fatalf("got %q, %v; want 16.4", got, err)
	}
}

func TestImageVersion_NoLabelIsEmpty(t *testing.T) {
	cfg := `{"config":{"Labels":null}}`
	man := manifestJSON(cfg)
	srv := blobServer(t, []string{cfg, man}, nil)
	defer srv.Close()
	got, err := newTestClient(srv).ImageVersion(context.Background(), demoRef, digestOf(man))
	if err != nil || got != "" {
		t.Fatalf("got %q, %v; want empty, nil", got, err)
	}
}

// A registry that answers a digest with other bytes is refused, for the
// manifest and for the config blob.
func TestImageVersion_TamperedBodiesRefused(t *testing.T) {
	cfg := configJSON("16.4")
	man := manifestJSON(cfg)
	evilCfg := configJSON("16.5")
	for name, tamper := range map[string]map[string]string{
		"manifest": {digestOf(man): manifestJSON(evilCfg)},
		"config":   {digestOf(cfg): evilCfg},
	} {
		t.Run(name, func(t *testing.T) {
			srv := blobServer(t, []string{cfg, man, evilCfg}, tamper)
			defer srv.Close()
			if _, err := newTestClient(srv).ImageVersion(context.Background(), demoRef, digestOf(man)); err == nil || !strings.Contains(err.Error(), "digest mismatch") {
				t.Fatalf("err = %v, want digest mismatch", err)
			}
		})
	}
}

func TestImageVersion_Errors(t *testing.T) {
	cfg := configJSON("16.4")
	man := manifestJSON(cfg)
	noCfg := `{"schemaVersion":2}`
	emptyIdx := `{"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]}`
	attIdx := `{"manifests":[{"digest":"sha256:` + strings.Repeat("1", 64) + `","platform":{"os":"unknown","architecture":"unknown"}}]}`
	innerIdx := `{"manifests":[{"digest":"` + digestOf(man) + `","platform":{"os":"linux","architecture":"` + runtime.GOARCH + `"}}]}`
	nested := `{"manifests":[{"digest":"` + digestOf(innerIdx) + `","platform":{"os":"linux","architecture":"` + runtime.GOARCH + `"}}]}`
	srv := blobServer(t, []string{man, noCfg, emptyIdx, attIdx, innerIdx, nested, "not json", manifestJSON("not json")}, nil)
	defer srv.Close()
	c := newTestClient(srv)
	for name, d := range map[string]string{
		"malformed digest":  "sha256:xyz",
		"missing manifest":  "sha256:" + strings.Repeat("2", 64),
		"missing config":    digestOf(man), // cfg not served
		"no config digest":  digestOf(noCfg),
		"empty index":       digestOf(emptyIdx),
		"attestation only":  digestOf(attIdx),
		"nested index":      digestOf(nested),
		"manifest not json": digestOf("not json"),
		"config not json":   digestOf(manifestJSON("not json")),
	} {
		if _, err := c.ImageVersion(context.Background(), demoRef, d); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
}

func TestImageVersion_OversizeRefused(t *testing.T) {
	big := `{"config":{"Labels":{"x":"` + strings.Repeat("a", configBlobReadCap) + `"}}}`
	man := manifestJSON(big)
	srv := blobServer(t, []string{big, man}, nil)
	defer srv.Close()
	if _, err := newTestClient(srv).ImageVersion(context.Background(), demoRef, digestOf(man)); err == nil || !strings.Contains(err.Error(), "read cap") {
		t.Fatalf("err = %v, want read cap error", err)
	}
}
