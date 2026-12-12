package main

import (
	"bufio"
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/ranklancer/bulwark/internal/docker"
)

// procRoot is where the self-detection reads /proc from. Tests point it at
// a fixture directory; they must not use t.Parallel.
var procRoot = "/proc"

var (
	// Docker bind-mounts /etc/hostname, /etc/hosts and /etc/resolv.conf
	// from <data-root>/containers/<id>/ into every container, whatever the
	// cgroup version and wherever the data root lives.
	mountinfoID = regexp.MustCompile(`/containers/([0-9a-f]{64})/`)
	// cgroup v1 ("/docker/<id>") and the systemd driver ("docker-<id>.scope").
	cgroupID = regexp.MustCompile(`(?:/docker/|docker-)([0-9a-f]{64})(?:\.scope)?(?:/|$)`)
	shortID  = regexp.MustCompile(`^[0-9a-f]{12}$`)
)

// selfContainerID finds the container bulwark itself runs in, so the
// updater never stops it mid-update (U04 M1). Candidates come from
// /proc/self/mountinfo, /proc/self/cgroup and, failing those, a hostname
// that is a short container ID (Docker's default). A candidate counts only
// if the daemon lists a container with that ID, so a match from another
// runtime or host is never mistaken for one of ours. Empty when bulwark
// does not run in a container on this daemon.
func selfContainerID(ctx context.Context, lister interface {
	ListContainers(ctx context.Context, all bool) ([]docker.Container, error)
}) string {
	if lister == nil {
		return ""
	}
	var candidates []string
	candidates = append(candidates, matchFile(filepath.Join(procRoot, "self", "mountinfo"), mountinfoID)...)
	candidates = append(candidates, matchFile(filepath.Join(procRoot, "self", "cgroup"), cgroupID)...)
	if host, err := os.Hostname(); err == nil && shortID.MatchString(host) {
		candidates = append(candidates, host)
	}
	if len(candidates) == 0 {
		return ""
	}
	containers, err := lister.ListContainers(ctx, true)
	if err != nil {
		return ""
	}
	for _, cand := range candidates {
		for _, c := range containers {
			if c.ID == cand || (len(cand) == 12 && strings.HasPrefix(c.ID, cand)) {
				return c.ID
			}
		}
	}
	return ""
}

func matchFile(path string, re *regexp.Regexp) []string {
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return nil
	}
	defer f.Close()
	seen := map[string]bool{}
	var out []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 4096), 1<<20)
	for sc.Scan() {
		for _, m := range re.FindAllStringSubmatch(sc.Text(), -1) {
			if !seen[m[1]] {
				seen[m[1]] = true
				out = append(out, m[1])
			}
		}
	}
	return out
}
