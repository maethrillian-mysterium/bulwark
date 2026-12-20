package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/docker"
	"github.com/maethrillian-mysterium/bulwark/internal/notifier"
	"github.com/maethrillian-mysterium/bulwark/internal/store"
	"github.com/maethrillian-mysterium/bulwark/internal/updater"
	"github.com/maethrillian-mysterium/bulwark/pkg/types"
)

// U10i wiring: self-detection, the own-container hold, and startup
// recovery reported through the audit log and the notifiers.

const selfID = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// withProc points self-detection at a fixture /proc.
func withProc(t *testing.T, mountinfo, cgroup string) {
	t.Helper()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "self"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "self", "mountinfo"), []byte(mountinfo), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "self", "cgroup"), []byte(cgroup), 0o600); err != nil {
		t.Fatal(err)
	}
	old := procRoot
	procRoot = root
	t.Cleanup(func() { procRoot = old })
}

func mountinfoFor(id string) string {
	return "650 640 0:45 /var/lib/docker/containers/" + id + "/hostname /etc/hostname rw,relatime - ext4 /dev/sda1 rw\n" +
		"651 640 0:45 /var/lib/docker/containers/" + id + "/hosts /etc/hosts rw,relatime - ext4 /dev/sda1 rw\n" +
		"652 640 0:52 / /var/lib/docker/containers/" + strings.Repeat("e", 64) + "/mounts/shm rw - tmpfs shm rw\n"
}

func TestSelfContainerID_FromMountinfo(t *testing.T) {
	withProc(t, mountinfoFor(selfID), "0::/\n")
	fd := &fakeDocker{containers: []docker.Container{{ID: "other"}, {ID: selfID, Name: "bulwark"}}}
	if got, _ := selfContainerID(context.Background(), fd, inspectorOf(nil)); got != selfID {
		t.Fatalf("got %q, want %q", got, selfID)
	}
}

func TestSelfContainerID_FromCgroupV1AndSystemd(t *testing.T) {
	for _, cg := range []string{
		"12:memory:/docker/" + selfID + "\n",
		"0::/system.slice/docker-" + selfID + ".scope\n",
	} {
		withProc(t, "", cg)
		fd := &fakeDocker{containers: []docker.Container{{ID: selfID}}}
		if got, _ := selfContainerID(context.Background(), fd, inspectorOf(nil)); got != selfID {
			t.Errorf("cgroup %q: got %q", cg, got)
		}
	}
}

// A match the daemon does not list (another runtime, another host behind a
// socket proxy) is not us.
func TestSelfContainerID_UnlistedCandidateIgnored(t *testing.T) {
	withProc(t, mountinfoFor(selfID), "")
	fd := &fakeDocker{containers: []docker.Container{{ID: "someone-else"}}}
	if got, _ := selfContainerID(context.Background(), fd, inspectorOf(nil)); got != "" {
		t.Fatalf("got %q, want none", got)
	}
}

// bulwark's own container is held, with no bulwark.enable=false label, and
// the updater is never called for it.
func TestScanApply_OwnContainerHeldWithoutLabel(t *testing.T) {
	withProc(t, mountinfoFor(selfID), "")
	st, _ := store.Open(t.TempDir())
	rec := &recordingNotifier{name: "test", min: types.RiskSafe}
	fd := &fakeDocker{
		containers: []docker.Container{{
			ID: selfID, Name: "bulwark", Image: "ghcr.io/maethrillian-mysterium/bulwark:0.9.0", ImageID: "sha256:l1",
			Labels: map[string]string{},
		}},
		images: map[string]*docker.ImageInspect{"sha256:l1": {RepoDigests: []string{"ghcr.io/maethrillian-mysterium/bulwark@sha256:old"}}},
	}
	fr := &fakeRegistry{digests: map[string]string{"ghcr.io/maethrillian-mysterium/bulwark:0.9.0": "sha256:new"}}
	stub := &stubUpdaterDocker{startupHealth: docker.HealthHealthy, containers: map[string]*docker.ContainerInspect{
		selfID: {ID: selfID, Name: "/bulwark", Running: true, Config: json.RawMessage(`{"Image":"x"}`)},
	}}
	stub.running = []docker.Container{{ID: selfID, Name: "bulwark", State: "running"}}
	upd := &updater.Updater{Docker: stub, HealthTimeout: 100 * time.Millisecond, HealthInterval: time.Millisecond, StartupGrace: time.Millisecond}
	deps := scanDeps{Docker: fd, Registry: fr, Notifiers: []notifier.Notifier{rec}, Store: st, Updater: upd}
	var stdout, stderr bytes.Buffer
	if err := cmdScanWith(withNoSnapshotBackendConfig(t, "--no-fetch-notes", "--no-color", "--notify", "--apply"), &stdout, &stderr, deps); err != nil {
		t.Fatalf("scan: %v\n%s", err, stderr.String())
	}
	if n := atomic.LoadInt32(&stub.inspects) + atomic.LoadInt32(&stub.pulls) + atomic.LoadInt32(&stub.stops); n != 0 {
		t.Fatalf("the updater touched bulwark's own container (%d calls: inspects %d pulls %d stops %d)\n%s", n, stub.inspects, stub.pulls, stub.stops, stderr.String())
	}
	if len(rec.got) != 1 || rec.got[0].Action != types.ActionBlocked || !strings.Contains(rec.got[0].Rationale, "own container") {
		t.Fatalf("want one held event naming the own container, got %+v", rec.got)
	}
}

// listingStub adds a container listing to stubUpdaterDocker.
type listingStub struct{ *stubUpdaterDocker }

func (l listingStub) ListContainers(_ context.Context, _ bool) ([]docker.Container, error) {
	var out []docker.Container
	for id, c := range l.containers {
		state := "exited"
		if c.Running {
			state = "running"
		}
		out = append(out, docker.Container{ID: id, Name: c.NameWithoutSlash(), Image: c.ImageRef, State: state})
	}
	return out, nil
}

// An update interrupted part way (journaled in the data directory) is
// undone before the scan runs, and the operator hears about it.
func TestScanApply_StartupRecoveryRestoresLeftoverAndNotifies(t *testing.T) {
	withProc(t, "", "")
	dataDir := t.TempDir()
	st, _ := store.Open(dataDir)
	rec := &recordingNotifier{name: "test", min: types.RiskBreaking}
	stub := &stubUpdaterDocker{containers: map[string]*docker.ContainerInspect{
		"old-id": {ID: "old-id", Name: "/app" + updater.PreservedSuffix, ImageRef: "ghcr.io/owner/app:1.0", Running: false, Config: json.RawMessage(`{"Image":"x"}`)},
	}}
	ls := listingStub{stub}
	if err := updater.NewFileJournal(dataDir).Put(updater.JournalEntry{
		Container: "app", OldID: "old-id", OldImage: "ghcr.io/owner/app:1.0", NewImage: "ghcr.io/owner/app:2.0",
		Phase: updater.PhaseRecreating, RestartPolicy: docker.RestartPolicy{Name: "no"},
	}); err != nil {
		t.Fatal(err)
	}
	upd := &updater.Updater{Docker: ls}
	deps := scanDeps{Docker: &fakeDocker{}, Registry: &fakeRegistry{}, Notifiers: []notifier.Notifier{rec}, Store: st, Updater: upd}
	var stdout, stderr bytes.Buffer
	args := withNoSnapshotBackendConfig(t, "--no-fetch-notes", "--no-color", "--notify", "--apply", "--data-dir", dataDir)
	if err := cmdScanWith(args, &stdout, &stderr, deps); err != nil {
		t.Fatalf("scan: %v\n%s", err, stderr.String())
	}
	old := stub.containers["old-id"]
	if old.NameWithoutSlash() != "app" || !old.Running {
		t.Fatalf("leftover not restored: name %s running %v", old.Name, old.Running)
	}
	if len(rec.got) != 1 || rec.got[0].Action != types.ActionRolledBack || !strings.Contains(rec.got[0].Rationale, "Startup recovery") {
		t.Fatalf("want one startup-recovery rollback event past a breaking-only channel, got %+v", rec.got)
	}
	if upd.Journal == nil || upd.LockPath != filepath.Join(dataDir, updater.LockFileName) {
		t.Errorf("crash safety not wired: journal %v lock %q", upd.Journal, upd.LockPath)
	}
	audit, err := st.ReadAudit(0)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, a := range audit {
		if a.Action == store.ActionRolledBack && a.Container == "app" && strings.Contains(a.Detail, "Startup recovery") {
			found = true
		}
	}
	if !found {
		t.Errorf("no startup-recovery audit entry: %+v", audit)
	}
}

func TestRecoveryLine_NeedsHumanNamesSnapshotAndScrubs(t *testing.T) {
	line := recoveryLine(updater.Recovery{
		Action:     updater.RecoveryNeedsHuman,
		SnapshotID: "tank/app@bulwark-1",
		Err:        errString("pull https://user:hunter2@example.com/v2 failed"),
	})
	if !strings.Contains(line, "needs a human") || !strings.Contains(line, "tank/app@bulwark-1") {
		t.Errorf("line: %s", line)
	}
	if strings.Contains(line, "hunter2") {
		t.Errorf("secret leaked: %s", line)
	}
}

type errString string

func (e errString) Error() string { return string(e) }

// On a host install the mount table lists every running container's
// /var/lib/docker/containers/<id>/mounts/shm; none of them is us.
func TestSelfContainerID_HostMountTableIsNotSelf(t *testing.T) {
	withProc(t,
		"120 29 0:52 / /var/lib/docker/containers/"+selfID+"/mounts/shm rw,nosuid - tmpfs shm rw,size=65536k\n",
		"0::/user.slice/user-1000.slice/session-3.scope\n")
	fd := &fakeDocker{containers: []docker.Container{{ID: selfID, Name: "postgres"}}}
	if got, _ := selfContainerID(context.Background(), fd, inspectorOf(nil)); got != "" {
		t.Fatalf("host install took container %q for itself", got)
	}
}

// bulwark sharing a sidecar's network namespace sees the sidecar's ID in
// its mounts (network_mode container:X / service:X); its own cgroup names
// bulwark, and that wins: the sidecar is never taken for bulwark.
func TestSelfContainerID_CgroupWinsOverSharedNamespaceMounts(t *testing.T) {
	bulwarkID := strings.Repeat("f", 64)
	for _, cg := range []string{
		"0::/system.slice/docker-" + bulwarkID + ".scope\n",
		"12:memory:/docker/" + bulwarkID + "\n",
	} {
		withProc(t, mountinfoFor(selfID), cg)
		fd := &fakeDocker{containers: []docker.Container{{ID: selfID, Name: "vpn"}, {ID: bulwarkID, Name: "bulwark"}}}
		got, why := selfContainerID(context.Background(), fd, inspectorOf{bulwarkID: "container:" + selfID})
		if got != bulwarkID || why != "" {
			t.Fatalf("cgroup %q: got %q (%q), want bulwark's own ID", cg, got, why)
		}
	}
}

// bulwark owning a network namespace another container joins is still
// itself when its cgroup says so.
func TestSelfContainerID_CgroupOwnerOfSharedNamespace(t *testing.T) {
	withProc(t, mountinfoFor(selfID), "12:memory:/docker/"+selfID+"\n")
	sidecar := strings.Repeat("c", 64)
	fd := &fakeDocker{containers: []docker.Container{{ID: selfID, Name: "bulwark"}, {ID: sidecar, Name: "sidecar"}}}
	if got, why := selfContainerID(context.Background(), fd, inspectorOf{sidecar: "container:bulwark"}); got != selfID {
		t.Fatalf("got %q (%q)", got, why)
	}
}

// A cgroup that names two containers, or one the daemon does not list,
// proves nothing: two IDs detect nothing; an unlisted one falls back to
// the file-based sources and their shared-namespace check.
func TestSelfContainerID_CgroupAmbiguousOrUnlisted(t *testing.T) {
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	withProc(t, mountinfoFor(selfID), "12:memory:/docker/"+a+"/docker/"+b+"\n")
	fd := &fakeDocker{containers: []docker.Container{{ID: selfID}, {ID: a}, {ID: b}}}
	if got, why := selfContainerID(context.Background(), fd, inspectorOf(nil)); got != "" || why == "" {
		t.Fatalf("two cgroup IDs: got %q (%q)", got, why)
	}
	// --cgroup-parent=/docker/<a> puts bulwark at /docker/<a>/<b>: never a.
	withProc(t, mountinfoFor(selfID), "4:memory:/docker/"+a+"/"+b+"\n")
	if got, why := selfContainerID(context.Background(), fd, inspectorOf(nil)); got != "" || why == "" {
		t.Fatalf("cgroup parent: got %q (%q)", got, why)
	}
	withProc(t, mountinfoFor(selfID), "12:memory:/docker/"+a+"\n")
	fd = &fakeDocker{containers: []docker.Container{{ID: selfID, Name: "vpn"}, {ID: b, Name: "bulwark"}}}
	if got, why := selfContainerID(context.Background(), fd, inspectorOf{b: "container:vpn"}); got != "" || why == "" {
		t.Fatalf("unlisted cgroup ID, shared namespace: got %q (%q)", got, why)
	}
}

// Holding bulwark's own container does not hold its compose project: a
// peer such as the socket proxy keeps updating.
func TestScanApply_OwnContainerHoldDoesNotHoldItsStack(t *testing.T) {
	withProc(t, mountinfoFor(selfID), "")
	st, _ := store.Open(t.TempDir())
	compose := func(svc string) map[string]string {
		return map[string]string{"com.docker.compose.project": "bulwark", "com.docker.compose.service": svc}
	}
	fd := &fakeDocker{
		containers: []docker.Container{
			{ID: selfID, Name: "bulwark", Image: "ghcr.io/maethrillian-mysterium/bulwark:0.9.0", ImageID: "sha256:l1", Labels: compose("bulwark")},
			{ID: "proxy-id", Name: "socket-proxy", Image: "example.com/proxy:1.0.0", ImageID: "sha256:l2", Labels: compose("socket-proxy")},
		},
		images: map[string]*docker.ImageInspect{
			"sha256:l1": {RepoDigests: []string{"ghcr.io/maethrillian-mysterium/bulwark@sha256:old"}},
			"sha256:l2": {RepoDigests: []string{"example.com/proxy@sha256:old"}},
		},
	}
	fr := &fakeRegistry{digests: map[string]string{"ghcr.io/maethrillian-mysterium/bulwark:0.9.0": "sha256:new", "example.com/proxy:1.0.0": "sha256:new"}}
	stub := &stubUpdaterDocker{startupHealth: docker.HealthHealthy, containers: map[string]*docker.ContainerInspect{
		selfID:     {ID: selfID, Name: "/bulwark", Running: true, Config: json.RawMessage(`{"Image":"x"}`)},
		"proxy-id": {ID: "proxy-id", Name: "/socket-proxy", Image: "sha256:l2", Running: true, Config: json.RawMessage(`{"Image":"x"}`)},
	}}
	stub.running = []docker.Container{{ID: selfID, Name: "bulwark", State: "running"}, {ID: "proxy-id", Name: "socket-proxy", State: "running"}}
	upd := &updater.Updater{Docker: stub, HealthTimeout: 100 * time.Millisecond, HealthInterval: time.Millisecond, StartupGrace: time.Millisecond}
	pinAll(t, st, fd, fr) // both pinned: only the self rule may hold bulwark
	deps := scanDeps{Docker: fd, Registry: fr, Store: st, Updater: upd, Gate: scanGate()}
	var stdout, stderr bytes.Buffer
	if err := cmdScanWith(withNoSnapshotBackendConfig(t, "--no-fetch-notes", "--no-color", "--apply"), &stdout, &stderr, deps); err != nil {
		t.Fatalf("scan: %v\n%s", err, stderr.String())
	}
	if got := atomic.LoadInt32(&stub.pulls); got != 1 {
		t.Fatalf("pulls = %d, want 1 (the proxy only)\n%s", got, stderr.String())
	}
	if !strings.Contains(stub.pullOrder[0], "proxy") {
		t.Fatalf("pulled %v, want the proxy", stub.pullOrder)
	}
}

// inspectorOf serves HostConfig network modes by container ID.
type inspectorOf map[string]string

func (m inspectorOf) InspectContainer(_ context.Context, id string) (*docker.ContainerInspect, error) {
	mode, ok := m[id]
	if !ok {
		return &docker.ContainerInspect{ID: id}, nil
	}
	return &docker.ContainerInspect{ID: id, HostConfig: json.RawMessage(`{"NetworkMode":"` + mode + `"}`)}, nil
}

// bulwark with network_mode service:vpn sees the sidecar's hostname files
// and short ID: it must not take the sidecar for itself.
func TestSelfContainerID_SharedNetworkNamespaceIsAmbiguous(t *testing.T) {
	withProc(t, mountinfoFor(selfID), "0::/\n")
	bulwarkID := strings.Repeat("b", 64)
	fd := &fakeDocker{containers: []docker.Container{{ID: selfID, Name: "vpn"}, {ID: bulwarkID, Name: "bulwark"}}}
	for _, mode := range []string{"container:" + selfID, "container:vpn", "container:" + selfID[:12]} {
		got, why := selfContainerID(context.Background(), fd, inspectorOf{bulwarkID: mode})
		if got != "" || why == "" {
			t.Errorf("mode %s: got %q (reason %q), want none with a reason", mode, got, why)
		}
	}
	// A bridge-networked peer does not make it ambiguous.
	if got, _ := selfContainerID(context.Background(), fd, inspectorOf{bulwarkID: "bridge"}); got != selfID {
		t.Errorf("bridge peer: got %q", got)
	}
}

func TestRecoveryLine_NoteIsScrubbedAndLeftoverWorded(t *testing.T) {
	line := recoveryLine(updater.Recovery{
		Action: updater.RecoveryRolledBack,
		Note:   "snapshot destroy failed: GET https://root:hunter2@example.com/api",
	})
	if strings.Contains(line, "hunter2") {
		t.Errorf("note leaked a secret: %s", line)
	}
	if !strings.Contains(line, "no record of that update") {
		t.Errorf("a leftover with no journal entry must not claim bulwark stopped part way: %s", line)
	}
}
