package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/docker"
	"github.com/maethrillian-mysterium/bulwark/internal/registry"
	"github.com/maethrillian-mysterium/bulwark/internal/scanner"
	"github.com/maethrillian-mysterium/bulwark/internal/store"
)

// A scan whose checks failed must not read as all clear.
func TestScanCompletionDetail_NamesFailedChecks(t *testing.T) {
	refused := scanner.Result{Err: errors.New("429")}
	got := scanCompletionDetail(scanCycleResult{Results: []scanner.Result{refused, refused}})
	if got != "no pending updates found, 2 could not be checked" {
		t.Errorf("detail = %q", got)
	}
}

func TestQueueList_NamesUncheckedContainers(t *testing.T) {
	st := openStore(t)
	if _, err := st.RecordScan(store.ScanRecord{
		StartedAt: time.Now(),
		Summary:   store.ScanSummary{Total: 3, Errored: 2, Unknown: 1},
	}); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if err := cmdQueueWith([]string{"list"}, &stdout, &stderr, queueDeps{Store: st}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stderr.String(), "could not check 3 container(s)") {
		t.Errorf("stderr = %q", stderr.String())
	}
}

type versionStub struct{ *fakeRegistry }

func (versionStub) ImageVersion(context.Context, registry.Reference, string) (string, error) {
	return "16.4", nil
}

func versionFixture() (*fakeDocker, versionStub) {
	fd := &fakeDocker{
		containers: []docker.Container{{ID: "c1", Name: "db", Image: "registry.example.com/db:16", ImageID: "sha256:local", Labels: map[string]string{}}},
		images: map[string]*docker.ImageInspect{"sha256:local": {
			RepoDigests: []string{"registry.example.com/db@sha256:old"},
			Labels:      map[string]string{"org.opencontainers.image.version": "16.3"},
		}},
	}
	return fd, versionStub{&fakeRegistry{digests: map[string]string{"registry.example.com/db:16": "sha256:new"}}}
}

func wantRememberedVersion(t *testing.T, st *store.Store) {
	t.Helper()
	if got, err := st.ImageVersions(); err != nil || got["registry.example.com/db@sha256:new"].Version != "16.4" {
		t.Errorf("remembered versions = %v, %v", got, err)
	}
}

// Both commands remember the versions they read.
func TestScan_RemembersImageVersions(t *testing.T) {
	st := openStore(t)
	fd, fr := versionFixture()
	var stdout, stderr bytes.Buffer
	if err := cmdScanWith([]string{"--no-fetch-notes"}, &stdout, &stderr, scanDeps{Docker: fd, Registry: fr, Store: st}); err != nil {
		t.Fatalf("%v\n%s", err, stderr.String())
	}
	wantRememberedVersion(t, st)
}

func TestRun_RemembersImageVersions(t *testing.T) {
	st := openStore(t)
	fd, fr := versionFixture()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		var stdout, stderr bytes.Buffer
		done <- cmdRunWith([]string{"--listen", freePort(t), "--scan-interval", "30ms", "--no-fetch-notes"},
			&stdout, &stderr, runDeps{Docker: fd, Registry: fr, Store: st, Ctx: ctx})
	}()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if got, _ := st.ImageVersions(); len(got) > 0 {
			break
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	wantRememberedVersion(t, st)
}

func TestQueueApprove_SaysTheCheckFailed(t *testing.T) {
	st := openStore(t)
	if _, err := st.RecordScan(store.ScanRecord{
		StartedAt: time.Now(),
		Results:   []store.ScanResultRecord{{ContainerName: "db", Error: "429"}},
	}); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	err := cmdQueueWith([]string{"approve", "--digest", "sha256:x", "db"}, &stdout, &stderr, queueDeps{Store: st})
	if err == nil || !strings.Contains(err.Error(), "could not check") {
		t.Errorf("err = %v", err)
	}
}
