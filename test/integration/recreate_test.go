//go:build integration

package integration

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/updater"
)

// The U04 sweep's C2/C3 reproducer against a real engine: v1 -> v2 where
// ENV, CMD, a label, STOPSIGNAL and the HEALTHCHECK change. After the update
// the container must run v2's config while keeping what the user set, and
// the file written to the anonymous VOLUME under v1 must still be there.

// Base images the integration lane pulls, pinned by multi-arch index digest
// so a moved tag cannot change what the lane tests, and fetched through
// Google's Docker Hub mirror to stay clear of Docker Hub's anonymous pull
// limit. The digests are the Docker Hub index digests of busybox:1.36 and
// registry:2 as of 2026-12-12; bump them deliberately.
const (
	busyboxImage  = "mirror.gcr.io/library/busybox:1.36@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662"
	registryImage = "mirror.gcr.io/library/registry:2@sha256:a3d8aaa63ed8681a604f1dea0aa03f100d5895b6a58ace528858a7b332415373"
)

const recreateV1 = "FROM " + busyboxImage + `
ENV APP_VERSION=1
LABEL version=1.0.0
VOLUME /data
STOPSIGNAL SIGQUIT
HEALTHCHECK --interval=1s --retries=3 CMD true
CMD ["sh","-c","echo started v$APP_VERSION; [ -f /data/marker ] || echo written-by-v1 > /data/marker; exec sleep 3600"]
`

const recreateV2 = "FROM " + busyboxImage + `
ENV APP_VERSION=2
LABEL version=2.0.0
VOLUME /data
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=2s --retries=3 CMD test -f /data/marker
CMD ["sh","-c","echo started v$APP_VERSION; cat /data/marker; exec sleep 3600"]
`

func dockerCLI(t *testing.T, args ...string) string {
	t.Helper()
	cmd := exec.Command("docker", args...)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("docker %s: %v\n%s%s", strings.Join(args, " "), err, out, stderr.String())
	}
	return strings.TrimSpace(string(out))
}

func buildImage(t *testing.T, tag, dockerfile string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte(dockerfile), 0o600); err != nil {
		t.Fatal(err)
	}
	dockerCLI(t, "build", "-q", "-t", tag, dir)
	t.Cleanup(func() { _, _ = exec.Command("docker", "rmi", "-f", tag).CombinedOutput() })
}

// localRegistry starts the pinned registry image on a loopback port (the engine trusts
// 127.0.0.0/8 registries over plain HTTP) and returns its host:port. The
// updater always pulls, so the target image must come from a registry.
func localRegistry(t *testing.T) string {
	t.Helper()
	id := dockerCLI(t, "run", "-d", "-p", "127.0.0.1::5000", registryImage)
	t.Cleanup(func() { _, _ = exec.Command("docker", "rm", "-f", "-v", id).CombinedOutput() })
	hostPort := dockerCLI(t, "port", id, "5000/tcp")
	hostPort = strings.SplitN(hostPort, "\n", 2)[0]
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if out, err := exec.Command("docker", "logs", id).CombinedOutput(); err == nil && strings.Contains(string(out), "listening on") {
			return hostPort
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("registry %s never became ready", id)
	return ""
}

func buildAndPush(t *testing.T, tag, dockerfile string) {
	t.Helper()
	buildImage(t, tag, dockerfile)
	dockerCLI(t, "push", "-q", tag)
}

func TestRecreate_NewImageConfigAndAnonymousVolume(t *testing.T) {
	const name = "bulwark-it-recreate"
	reg := localRegistry(t)
	v1 := reg + "/bulwark-it/recreate:v1"
	v2 := reg + "/bulwark-it/recreate:v2"
	buildAndPush(t, v1, recreateV1)
	buildAndPush(t, v2, recreateV2)
	_, _ = exec.Command("docker", "rm", "-f", name).CombinedOutput()

	id := dockerCLI(t, "run", "-d", "--name", name,
		"-e", "USER_SET=kept", "-l", "user.label=kept", v1)
	t.Cleanup(func() {
		_, _ = exec.Command("docker", "rm", "-f", "-v", name).CombinedOutput()
		_, _ = exec.Command("docker", "rm", "-f", "-v", id).CombinedOutput()
	})
	waitForLog(t, id, "started v1")
	oldVolume := dockerCLI(t, "inspect", "-f", `{{range .Mounts}}{{.Name}}{{end}}`, id)
	// Reattached by name, the volume is no longer removed by `rm -v`.
	t.Cleanup(func() { _, _ = exec.Command("docker", "volume", "rm", "-f", oldVolume).CombinedOutput() })
	if got := dockerCLI(t, "exec", id, "cat", "/data/marker"); got != "written-by-v1" {
		t.Fatalf("v1 marker = %q", got)
	}

	u := &updater.Updater{
		Docker:         realDocker(t),
		StartupGrace:   time.Second,
		HealthInterval: 500 * time.Millisecond,
		HealthTimeout:  30 * time.Second,
		StopTimeoutSec: 2,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	res := u.ApplyWithOptions(ctx, id, v2, updater.ApplyOptions{})
	if res.Err != nil || res.RolledBack {
		t.Fatalf("apply: err=%v rolledBack=%v", res.Err, res.RolledBack)
	}
	newID := res.NewContainerID

	logs := waitForLogSoft(t, newID, "written-by-v1")
	if !strings.Contains(logs, "started v2") || !strings.Contains(logs, "written-by-v1") {
		t.Errorf("new container did not run v2's CMD/ENV; logs:\n%s", logs)
	}

	var insp struct {
		Config struct {
			Env         []string
			Labels      map[string]string
			StopSignal  string
			Healthcheck struct {
				Test []string
			}
		}
		Mounts []struct {
			Type        string
			Name        string
			Destination string
		}
	}
	if err := json.Unmarshal([]byte(dockerCLI(t, "inspect", "-f", "{{json .}}", newID)), &insp); err != nil {
		t.Fatal(err)
	}
	env := strings.Join(insp.Config.Env, " ")
	if !strings.Contains(env, "APP_VERSION=2") || strings.Contains(env, "APP_VERSION=1") {
		t.Errorf("Env = %v, want v2's APP_VERSION", insp.Config.Env)
	}
	if !strings.Contains(env, "USER_SET=kept") {
		t.Errorf("Env = %v, user-set variable lost", insp.Config.Env)
	}
	if got := insp.Config.Labels["version"]; got != "2.0.0" {
		t.Errorf("label version = %q, want 2.0.0", got)
	}
	if got := insp.Config.Labels["user.label"]; got != "kept" {
		t.Errorf("label user.label = %q, want kept", got)
	}
	if insp.Config.StopSignal != "SIGTERM" {
		t.Errorf("StopSignal = %q, want v2's SIGTERM", insp.Config.StopSignal)
	}
	if got := strings.Join(insp.Config.Healthcheck.Test, " "); !strings.Contains(got, "/data/marker") {
		t.Errorf("Healthcheck.Test = %q, want v2's", got)
	}
	if len(insp.Mounts) != 1 || insp.Mounts[0].Name != oldVolume || insp.Mounts[0].Destination != "/data" {
		t.Errorf("Mounts = %+v, want the v1 anonymous volume %s at /data", insp.Mounts, oldVolume)
	}
	if got := dockerCLI(t, "exec", newID, "cat", "/data/marker"); got != "written-by-v1" {
		t.Errorf("marker after update = %q, want written-by-v1", got)
	}
	if dangling := dockerCLI(t, "volume", "ls", "-q", "-f", "dangling=true"); strings.Contains(dangling, oldVolume) {
		t.Errorf("v1 volume %s left dangling", oldVolume)
	}
}

// waitForLogSoft waits like waitForLog but returns whatever was logged on
// timeout, so the caller's assertions report every mismatch at once.
func waitForLogSoft(t *testing.T, id, want string) string {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	var logs string
	for time.Now().Before(deadline) {
		logs = dockerCLI(t, "logs", id)
		if strings.Contains(logs, want) {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	return logs
}

func waitForLog(t *testing.T, id, want string) string {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	var logs string
	for time.Now().Before(deadline) {
		logs = dockerCLI(t, "logs", id)
		if strings.Contains(logs, want) {
			return logs
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("container %s never logged %q; logs:\n%s", id, want, logs)
	return ""
}

// User-declared mounts, a published port and a user entrypoint must survive
// the recreate unchanged, and the carried anonymous volume must not collide
// with a declared mount.
func TestRecreate_KeepsUserDeclaredConfig(t *testing.T) {
	const name = "bulwark-it-recreate-user"
	reg := localRegistry(t)
	v1 := reg + "/bulwark-it/recreate-user:v1"
	v2 := reg + "/bulwark-it/recreate-user:v2"
	buildAndPush(t, v1, recreateV1)
	buildAndPush(t, v2, recreateV2)
	_, _ = exec.Command("docker", "rm", "-f", name).CombinedOutput()
	named := "bulwark-it-named"
	_, _ = exec.Command("docker", "volume", "rm", "-f", named).CombinedOutput()
	bindDir := t.TempDir()

	id := dockerCLI(t, "run", "-d", "--name", name,
		"-v", named+":/data", "-v", bindDir+":/bind:ro", "-v", "/cache",
		"-p", "127.0.0.1::8080",
		"--entrypoint", "sh", v1,
		"-c", "echo user-entrypoint v$APP_VERSION; [ -f /cache/marker ] || date > /cache/marker; touch /data/marker; exec sleep 3600")
	t.Cleanup(func() {
		_, _ = exec.Command("docker", "rm", "-f", "-v", name).CombinedOutput()
		_, _ = exec.Command("docker", "rm", "-f", "-v", id).CombinedOutput()
		_, _ = exec.Command("docker", "volume", "rm", "-f", named).CombinedOutput()
	})
	waitForLog(t, id, "user-entrypoint v1")
	cacheVolume := dockerCLI(t, "inspect", "-f", `{{range .Mounts}}{{if eq .Destination "/cache"}}{{.Name}}{{end}}{{end}}`, id)
	cacheMarker := dockerCLI(t, "exec", id, "cat", "/cache/marker")
	t.Cleanup(func() { _, _ = exec.Command("docker", "volume", "rm", "-f", cacheVolume).CombinedOutput() })

	u := &updater.Updater{
		Docker:         realDocker(t),
		StartupGrace:   time.Second,
		HealthInterval: 500 * time.Millisecond,
		HealthTimeout:  30 * time.Second,
		StopTimeoutSec: 2,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	res := u.ApplyWithOptions(ctx, id, v2, updater.ApplyOptions{})
	if res.Err != nil || res.RolledBack {
		t.Fatalf("apply: err=%v rolledBack=%v", res.Err, res.RolledBack)
	}
	newID := res.NewContainerID

	// The user's entrypoint and args are kept; the env comes from v2.
	waitForLog(t, newID, "user-entrypoint v2")

	mounts := map[string]string{}
	for _, line := range strings.Split(dockerCLI(t, "inspect", "-f",
		`{{range .Mounts}}{{.Destination}}={{.Type}}:{{.Name}}{{.Source}}:{{.RW}}{{"\n"}}{{end}}`, newID), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			mounts[k] = v
		}
	}
	if len(mounts) != 3 {
		t.Errorf("mounts = %v, want exactly /data, /bind and /cache", mounts)
	}
	if got := mounts["/data"]; !strings.HasPrefix(got, "volume:"+named) {
		t.Errorf("/data = %q, want named volume %s", got, named)
	}
	if got := mounts["/bind"]; got != "bind:"+bindDir+":false" {
		t.Errorf("/bind = %q, want read-only bind of %s", got, bindDir)
	}
	if got := mounts["/cache"]; !strings.HasPrefix(got, "volume:"+cacheVolume) {
		t.Errorf("/cache = %q, want the old anonymous volume %s", got, cacheVolume)
	}
	if got := dockerCLI(t, "exec", newID, "cat", "/cache/marker"); got != cacheMarker {
		t.Errorf("/cache/marker = %q, want %q", got, cacheMarker)
	}
	if got := dockerCLI(t, "port", newID, "8080/tcp"); !strings.HasPrefix(got, "127.0.0.1:") {
		t.Errorf("port 8080 binding = %q, want published on 127.0.0.1", got)
	}
}

// `--mount type=volume,dst=/data` and Compose's `volumes: [/data]` both
// declare a HostConfig.Mounts volume with no Source. Recreating that as-is
// makes the daemon create a fresh volume; the old one must be reattached.
func TestRecreate_SourcelessDeclaredVolume(t *testing.T) {
	const name = "bulwark-it-recreate-mount"
	reg := localRegistry(t)
	v1 := reg + "/bulwark-it/recreate-mount:v1"
	v2 := reg + "/bulwark-it/recreate-mount:v2"
	buildAndPush(t, v1, recreateV1)
	buildAndPush(t, v2, recreateV2)
	_, _ = exec.Command("docker", "rm", "-f", name).CombinedOutput()

	id := dockerCLI(t, "run", "-d", "--name", name, "--mount", "type=volume,dst=/data", v1)
	t.Cleanup(func() {
		_, _ = exec.Command("docker", "rm", "-f", "-v", name).CombinedOutput()
		_, _ = exec.Command("docker", "rm", "-f", "-v", id).CombinedOutput()
	})
	waitForLog(t, id, "started v1")
	if got := dockerCLI(t, "inspect", "-f", `{{json .HostConfig.Mounts}}`, id); !strings.Contains(got, `"Target":"/data"`) || strings.Contains(got, `"Source":"`) {
		t.Fatalf("precondition: HostConfig.Mounts = %s, want a source-less volume at /data", got)
	}
	oldVolume := dockerCLI(t, "inspect", "-f", `{{range .Mounts}}{{.Name}}{{end}}`, id)
	// Reattached by name, the volume is no longer removed by `rm -v`.
	t.Cleanup(func() { _, _ = exec.Command("docker", "volume", "rm", "-f", oldVolume).CombinedOutput() })

	u := &updater.Updater{
		Docker:         realDocker(t),
		StartupGrace:   time.Second,
		HealthInterval: 500 * time.Millisecond,
		HealthTimeout:  30 * time.Second,
		StopTimeoutSec: 2,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	res := u.ApplyWithOptions(ctx, id, v2, updater.ApplyOptions{})
	if res.Err != nil || res.RolledBack {
		t.Fatalf("apply: err=%v rolledBack=%v", res.Err, res.RolledBack)
	}
	if got := dockerCLI(t, "inspect", "-f", `{{range .Mounts}}{{.Name}}{{end}}`, res.NewContainerID); got != oldVolume {
		t.Errorf("new container volume = %q, want the old %q", got, oldVolume)
	}
	if got := dockerCLI(t, "exec", res.NewContainerID, "cat", "/data/marker"); got != "written-by-v1" {
		t.Errorf("marker after update = %q, want written-by-v1", got)
	}
}

// `--entrypoint ""` on an image with an ENTRYPOINT is reported by inspect as
// Entrypoint null. The recreate must clear it again, or the new container
// runs the image's entrypoint with the user's command and exits.
func TestRecreate_ClearedEntrypointStaysCleared(t *testing.T) {
	const name = "bulwark-it-recreate-entrypoint"
	const dockerfile = "FROM " + busyboxImage + "\nENTRYPOINT [\"false\"]\nLABEL rev=%s\n"
	reg := localRegistry(t)
	v1 := reg + "/bulwark-it/recreate-entrypoint:v1"
	v2 := reg + "/bulwark-it/recreate-entrypoint:v2"
	buildAndPush(t, v1, fmt.Sprintf(dockerfile, "1"))
	buildAndPush(t, v2, fmt.Sprintf(dockerfile, "2"))
	_, _ = exec.Command("docker", "rm", "-f", name).CombinedOutput()

	id := dockerCLI(t, "run", "-d", "--name", name, "--entrypoint", "", v1, "sh", "-c", "echo cleared; exec sleep 3600")
	t.Cleanup(func() {
		_, _ = exec.Command("docker", "rm", "-f", name).CombinedOutput()
		_, _ = exec.Command("docker", "rm", "-f", id).CombinedOutput()
	})
	waitForLog(t, id, "cleared")

	u := &updater.Updater{
		Docker:         realDocker(t),
		StartupGrace:   2 * time.Second,
		HealthInterval: 500 * time.Millisecond,
		HealthTimeout:  10 * time.Second,
		StopTimeoutSec: 2,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	res := u.ApplyWithOptions(ctx, id, v2, updater.ApplyOptions{})
	if res.Err != nil || res.RolledBack {
		t.Fatalf("apply: err=%v rolledBack=%v", res.Err, res.RolledBack)
	}
	waitForLog(t, res.NewContainerID, "cleared")
	if got := dockerCLI(t, "inspect", "-f", "{{.State.Running}} {{.Config.Labels.rev}}", res.NewContainerID); got != "true 2" {
		t.Errorf("new container state/rev = %q, want running on v2", got)
	}
}
