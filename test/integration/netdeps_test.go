//go:build integration

package integration

import (
	"context"
	"errors"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/docker"
	"github.com/maethrillian-mysterium/bulwark/internal/updater"
)

// Containers that share another's network (network_mode: container:X) lose
// their network when the parent is recreated, and the engine cannot restart
// them against a removed parent. The updater must recreate them onto the new
// parent, and undo everything when they do not come up healthy there.

func netParent(version string, serve bool) string {
	cmd := `exec sleep 3600`
	if serve {
		cmd = `mkdir -p /www && echo ` + version + ` > /www/index.html && exec httpd -f -p 8080 -h /www`
	}
	return "FROM " + busyboxImage + "\nCMD [\"sh\",\"-c\",\"" + strings.ReplaceAll(cmd, `"`, `\"`) + "\"]\n"
}

func netDependent(extra string) string {
	return "FROM " + busyboxImage + "\n" + extra +
		"HEALTHCHECK --interval=1s --timeout=2s --retries=1 CMD wget -q -T 2 -O /dev/null http://127.0.0.1:8080/\n" +
		"CMD [\"sh\",\"-c\",\"exec sleep 3600\"]\n"
}

func netUpdater() *updater.Updater {
	return &updater.Updater{
		Docker:         docker.New(""),
		StartupGrace:   time.Second,
		HealthInterval: 500 * time.Millisecond,
		HealthTimeout:  30 * time.Second,
		StopTimeoutSec: 2,
		// short, so tests need not wait a minute for a fresh dependent to
		// count as settled (see settle)
		StabilityWindow: netWindow,
	}
}

const netWindow = 4 * time.Second

// settle waits out the stability window: a dependent started less than a
// window ago holds its parent's update.
func settle() { time.Sleep(netWindow + 500*time.Millisecond) }

func rmAll(t *testing.T, names ...string) {
	t.Helper()
	for _, n := range names {
		_, _ = exec.Command("docker", "rm", "-f", "-v", n).CombinedOutput()
	}
	t.Cleanup(func() {
		for _, n := range names {
			_, _ = exec.Command("docker", "rm", "-f", "-v", n).CombinedOutput()
			_, _ = exec.Command("docker", "rm", "-f", "-v", n+"-bulwark-old").CombinedOutput()
		}
	})
}

// netState asserts the dependent runs, joins parentID's namespace, and has a
// non-loopback route and a working view of the parent's port.
func netState(t *testing.T, dep, parentID, wantBody string) {
	t.Helper()
	if got := dockerCLI(t, "inspect", "-f", "{{.State.Running}}", dep); got != "true" {
		t.Fatalf("dependent %s running = %s", dep, got)
	}
	if got := dockerCLI(t, "inspect", "-f", "{{.HostConfig.NetworkMode}}", dep); got != "container:"+parentID {
		t.Fatalf("dependent NetworkMode = %s, want container:%s", got, parentID)
	}
	route := dockerCLI(t, "exec", dep, "cat", "/proc/net/route")
	if len(strings.Split(strings.TrimSpace(route), "\n")) < 2 {
		t.Fatalf("dependent has no non-loopback route:\n%s", route)
	}
	if wantBody != "" {
		if got := dockerCLI(t, "exec", dep, "wget", "-q", "-T", "2", "-O", "-", "http://127.0.0.1:8080/"); got != wantBody {
			t.Fatalf("dependent sees %q from the parent, want %q", got, wantBody)
		}
	}
}

func TestNetDeps_DependentRecreatedOnNewParent(t *testing.T) {
	const parent, dep = "bulwark-it-nd-parent", "bulwark-it-nd-dep"
	reg := localRegistry(t)
	p1, p2 := reg+"/bulwark-it/ndp:v1", reg+"/bulwark-it/ndp:v2"
	depImg := "bulwark-it/nd-dep:v1"
	buildAndPush(t, p1, netParent("v1", true))
	buildAndPush(t, p2, netParent("v2", true))
	buildImage(t, depImg, netDependent("EXPOSE 9000\n"))
	rmAll(t, dep, parent)

	pid := dockerCLI(t, "run", "-d", "--name", parent, p1)
	dockerCLI(t, "run", "-d", "--name", dep, "--network", "container:"+parent, depImg)
	time.Sleep(2 * time.Second)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	settle()
	res := netUpdater().ApplyWithOptions(ctx, pid, p2, updater.ApplyOptions{})
	if res.Err != nil || res.Outcome != updater.OutcomeApplied {
		t.Fatalf("apply: outcome=%s err=%v", res.Outcome, res.Err)
	}
	if len(res.Dependents) != 1 || res.Dependents[0].Name != dep {
		t.Fatalf("Dependents = %+v", res.Dependents)
	}
	netState(t, dep, res.NewContainerID, "v2")
	if got := dockerCLI(t, "inspect", "-f", "{{.Id}}", dep); got != res.Dependents[0].NewID {
		t.Errorf("dependent id %s, result says %s", got, res.Dependents[0].NewID)
	}
	if out, _ := exec.Command("docker", "inspect", dep+"-bulwark-old").CombinedOutput(); strings.Contains(string(out), `"Running"`) {
		t.Errorf("preserved old dependent was not removed")
	}
}

func TestNetDeps_DependentUnhealthyRollsEverythingBack(t *testing.T) {
	const parent, dep = "bulwark-it-ndr-parent", "bulwark-it-ndr-dep"
	reg := localRegistry(t)
	p1, p2 := reg+"/bulwark-it/ndrp:v1", reg+"/bulwark-it/ndrp:v2"
	depImg := "bulwark-it/ndr-dep:v1"
	buildAndPush(t, p1, netParent("v1", true))
	buildAndPush(t, p2, netParent("v2", false)) // v2 serves nothing: the dependent's health check fails
	buildImage(t, depImg, netDependent(""))
	rmAll(t, dep, parent)

	pid := dockerCLI(t, "run", "-d", "--name", parent, p1)
	did := dockerCLI(t, "run", "-d", "--name", dep, "--network", "container:"+parent, depImg)
	time.Sleep(2 * time.Second)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	settle()
	res := netUpdater().ApplyWithOptions(ctx, pid, p2, updater.ApplyOptions{})
	if res.Outcome != updater.OutcomeRolledBack || !res.RolledBack {
		t.Fatalf("outcome=%s rolledBack=%v err=%v", res.Outcome, res.RolledBack, res.Err)
	}
	if got := dockerCLI(t, "inspect", "-f", "{{.Id}}", parent); got != pid {
		t.Errorf("parent is %s, want the original %s", got, pid)
	}
	if got := dockerCLI(t, "inspect", "-f", "{{.Id}}", dep); got != did {
		t.Errorf("dependent is %s, want the original %s", got, did)
	}
	netState(t, dep, pid, "v1")
}

// Updating the dependent itself: its inspect carries the parent's short id
// as Hostname and the image's ExposedPorts, both of which the engine refuses
// on a create in container network mode.
func TestNetDeps_UpdatingTheDependentItself(t *testing.T) {
	const parent, dep = "bulwark-it-ndu-parent", "bulwark-it-ndu-dep"
	reg := localRegistry(t)
	pimg := reg + "/bulwark-it/ndup:v1"
	d1, d2 := reg+"/bulwark-it/ndud:v1", reg+"/bulwark-it/ndud:v2"
	buildAndPush(t, pimg, netParent("v1", true))
	buildAndPush(t, d1, netDependent("EXPOSE 9000\n"))
	buildAndPush(t, d2, netDependent("EXPOSE 9000\nLABEL v=2\n"))
	rmAll(t, dep, parent)

	pid := dockerCLI(t, "run", "-d", "--name", parent, pimg)
	did := dockerCLI(t, "run", "-d", "--name", dep, "--network", "container:"+parent, d1)
	time.Sleep(2 * time.Second)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	res := netUpdater().ApplyWithOptions(ctx, did, d2, updater.ApplyOptions{})
	if res.Err != nil || res.Outcome != updater.OutcomeApplied {
		t.Fatalf("apply: outcome=%s err=%v", res.Outcome, res.Err)
	}
	netState(t, dep, pid, "v1")
	if got := dockerCLI(t, "inspect", "-f", "{{.Config.Image}}", dep); got != d2 {
		t.Errorf("dependent image = %s, want %s", got, d2)
	}
}

// The parent's pull moves a tag the dependent shares (an unpinned target):
// recreating the dependent would silently put it on the new image. The
// update must roll back and leave the sidecar on the image it ran.
func TestNetDeps_SharedMovingTagNeverMovesTheDependent(t *testing.T) {
	const parent, dep = "bulwark-it-ndm-parent", "bulwark-it-ndm-dep"
	reg := localRegistry(t)
	ref := reg + "/bulwark-it/ndm:latest"
	img := func(v string) string {
		return "FROM " + busyboxImage + "\nLABEL bulwark.it.version=" + v + "\nCMD [\"sh\",\"-c\",\"exec sleep 3600\"]\n"
	}
	buildAndPush(t, ref, img("v1"))
	v1 := dockerCLI(t, "image", "inspect", "-f", "{{.Id}}", ref)
	keep := reg + "/bulwark-it/ndm:keep-v1" // holds v1 once the tag moves
	dockerCLI(t, "tag", ref, keep)
	rmAll(t, dep, parent)

	pid := dockerCLI(t, "run", "-d", "--name", parent, ref)
	did := dockerCLI(t, "run", "-d", "--name", dep, "--network", "container:"+parent, ref)
	buildAndPush(t, ref, img("v2")) // the registry now serves v2 under the tag
	dockerCLI(t, "tag", keep, ref)  // the local tag still names v1 until the pull

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	settle()
	res := netUpdater().ApplyWithOptions(ctx, pid, ref, updater.ApplyOptions{})
	if res.Outcome == updater.OutcomeApplied {
		t.Fatalf("applied with the dependent on a different image: %+v", res)
	}
	if res.Outcome != updater.OutcomeRolledBack || !res.RolledBack {
		t.Fatalf("outcome=%s rolledBack=%v err=%v", res.Outcome, res.RolledBack, res.Err)
	}
	if got := dockerCLI(t, "inspect", "-f", "{{.Id}}", parent); got != pid {
		t.Errorf("parent is %s, want the original %s", got, pid)
	}
	if got := dockerCLI(t, "inspect", "-f", "{{.Id}}", dep); got != did {
		t.Errorf("dependent is %s, want the original %s", got, did)
	}
	if got := dockerCLI(t, "inspect", "-f", "{{.Image}}", dep); got != v1 {
		t.Errorf("dependent image %s, want the original %s", got, v1)
	}
	netState(t, dep, pid, "")
}

// A dependent whose process exits when its network disappears (the parent's
// stop removes eth0) is stopped by the time the parent is back; with
// restart: unless-stopped the engine's own restart of it fails against the
// dead network namespace. It was running before the update, so the updater
// must leave it running on the new parent.
func TestNetDeps_DependentExitingOnNetworkLossIsRunningAfterUpdate(t *testing.T) {
	const parent, dep = "bulwark-it-ndx-parent", "bulwark-it-ndx-dep"
	reg := localRegistry(t)
	p1, p2 := reg+"/bulwark-it/ndxp:v1", reg+"/bulwark-it/ndxp:v2"
	depImg := "bulwark-it/ndx-dep:v1"
	buildAndPush(t, p1, netParent("v1", true))
	buildAndPush(t, p2, netParent("v2", true))
	buildImage(t, depImg, "FROM "+busyboxImage+"\n"+
		"HEALTHCHECK --interval=1s --timeout=2s --retries=1 CMD wget -q -T 2 -O /dev/null http://127.0.0.1:8080/\n"+
		"CMD [\"sh\",\"-c\",\"while [ -e /sys/class/net/eth0 ]; do sleep 0.2; done; exit 1\"]\n")
	rmAll(t, dep, parent)

	pid := dockerCLI(t, "run", "-d", "--name", parent, p1)
	dockerCLI(t, "run", "-d", "--name", dep, "--restart", "unless-stopped", "--network", "container:"+parent, depImg)
	time.Sleep(2 * time.Second)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	settle()
	res := netUpdater().ApplyWithOptions(ctx, pid, p2, updater.ApplyOptions{})
	if res.Err != nil || res.Outcome != updater.OutcomeApplied {
		t.Fatalf("apply: outcome=%s err=%v", res.Outcome, res.Err)
	}
	netState(t, dep, res.NewContainerID, "v2")
}

// A dependent already crash-looping under its restart policy reads "running"
// between restarts; updating its parent would fail the restart watch on both
// the recreate and the restore. The update is held with the parent untouched.
func TestNetDeps_CrashLoopingDependentHoldsTheParent(t *testing.T) {
	const parent, dep = "bulwark-it-nd-cl-parent", "bulwark-it-nd-cl-dep"
	reg := localRegistry(t)
	p1, p2 := reg+"/bulwark-it/ndclp:v1", reg+"/bulwark-it/ndclp:v2"
	depImg := "bulwark-it/nd-cl-dep:v1"
	buildAndPush(t, p1, netParent("v1", true))
	buildAndPush(t, p2, netParent("v2", true))
	buildImage(t, depImg, netDependent(""))
	rmAll(t, dep, parent)

	pid := dockerCLI(t, "run", "-d", "--name", parent, p1)
	dockerCLI(t, "run", "-d", "--name", dep, "--restart", "always", "--network", "container:"+parent,
		"--entrypoint", "sh", depImg, "-c", "sleep 1; exit 1")
	// let the restart policy restart it at least once
	deadline := time.Now().Add(30 * time.Second)
	for dockerCLI(t, "inspect", "-f", "{{.RestartCount}}", dep) == "0" {
		if time.Now().After(deadline) {
			t.Fatal("dependent never restarted")
		}
		time.Sleep(500 * time.Millisecond)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	res := netUpdater().ApplyWithOptions(ctx, pid, p2, updater.ApplyOptions{})
	if !res.DependentsBlocked || !errors.Is(res.Err, updater.ErrDependentsUnverifiable) || !strings.Contains(res.Err.Error(), "crash loop") {
		t.Fatalf("want a crash-loop hold, got outcome=%s blocked=%v err=%v", res.Outcome, res.DependentsBlocked, res.Err)
	}
	if got := dockerCLI(t, "inspect", "-f", "{{.Id}} {{.State.Running}}", parent); got != pid+" true" {
		t.Errorf("parent touched: %s", got)
	}
}

// A dependent bulwark has just updated and verified does not hold its
// parent's update in the same cycle, with the engine's real StartedAt; a
// manual restart in between does (RestartCount stays 0, the start changes).
func TestNetDeps_JustVerifiedDependentDoesNotHoldItsParent(t *testing.T) {
	for _, restart := range []bool{false, true} {
		name := map[bool]string{false: "verified", true: "restarted"}[restart]
		t.Run(name, func(t *testing.T) {
			parent, dep := "bulwark-it-ndv-parent-"+name, "bulwark-it-ndv-dep-"+name
			reg := localRegistry(t)
			p1, p2 := reg+"/bulwark-it/ndvp:v1", reg+"/bulwark-it/ndvp:v2"
			d1, d2 := reg+"/bulwark-it/ndvd:v1", reg+"/bulwark-it/ndvd:v2"
			buildAndPush(t, p1, netParent("v1", true))
			buildAndPush(t, p2, netParent("v2", true))
			buildAndPush(t, d1, netDependent(""))
			buildAndPush(t, d2, netDependent("LABEL v=2\n"))
			rmAll(t, dep, parent)

			pid := dockerCLI(t, "run", "-d", "--name", parent, p1)
			did := dockerCLI(t, "run", "-d", "--name", dep, "--network", "container:"+parent, d1)
			// The dependent's HEALTHCHECK passes within seconds, so its own
			// update ends well inside the pre-flight's 15s window: only the
			// verified record lets the parent through.
			u := netUpdater()
			u.StabilityWindow, u.HealthTimeout = 15*time.Second, 4*time.Second
			time.Sleep(u.StabilityWindow + 500*time.Millisecond)

			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
			defer cancel()
			res := u.ApplyWithOptions(ctx, did, d2, updater.ApplyOptions{})
			if res.Outcome != updater.OutcomeApplied {
				t.Fatalf("dependent apply: outcome=%s err=%v", res.Outcome, res.Err)
			}
			if restart {
				dockerCLI(t, "restart", "-t", "1", dep)
			}
			res = u.ApplyWithOptions(ctx, pid, p2, updater.ApplyOptions{})
			if restart {
				if !res.DependentsBlocked || !strings.Contains(res.Err.Error(), "started less than") {
					t.Fatalf("want a hold after the manual restart, got outcome=%s blocked=%v err=%v", res.Outcome, res.DependentsBlocked, res.Err)
				}
				return
			}
			if res.Outcome != updater.OutcomeApplied {
				t.Fatalf("parent apply: outcome=%s blocked=%v err=%v", res.Outcome, res.DependentsBlocked, res.Err)
			}
		})
	}
}
