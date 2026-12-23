package main

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/maethrillian-mysterium/bulwark/internal/docker"
)

// procRoot is where the self-detection reads /proc from. Tests point it at
// a fixture directory; they must not use t.Parallel.
var procRoot = "/proc"

var (
	// Docker bind-mounts /etc/hostname, /etc/hosts and /etc/resolv.conf
	// from <data-root>/containers/<id>/ into every container, whatever the
	// cgroup version and wherever the data root lives. Only those mounts
	// count: the host's own mount table also lists
	// <data-root>/containers/<id>/mounts/shm for every running container,
	// and a bulwark installed on the host must not take one of them for
	// itself.
	mountinfoRoot = regexp.MustCompile(`/containers/([0-9a-f]{64})/(?:hostname|hosts|resolv\.conf)$`)
	fullID        = regexp.MustCompile(`^[0-9a-f]{64}$`)
	shortID       = regexp.MustCompile(`^[0-9a-f]{12}$`)
)

// selfContainerID finds the container bulwark itself runs in, so the
// updater never stops it mid-update (U04 M1). Candidates come from
// /proc/self/cgroup, then /proc/self/mountinfo and, failing those, a
// hostname that is a short container ID (Docker's default). A candidate counts only
// if the daemon lists a container with that ID, so a match from another
// runtime or host is never mistaken for one of ours. Empty when bulwark
// does not run in a container on this daemon.
//
// A container that shares another's network namespace (network_mode
// container:X or service:X) gets X's hostname, hosts and resolv.conf, and
// X's short ID as hostname, so every file-based source names X; only the
// cgroup, where it shows an ID, names bulwark itself. When the answer comes
// from a file-based source and any listed container runs in the candidate's
// network namespace, the answer is ambiguous: nothing is detected and the reason is returned for a warning
// (the bulwark.enable=false label still protects bulwark then).
func selfContainerID(ctx context.Context, lister interface {
	ListContainers(ctx context.Context, all bool) ([]docker.Container, error)
}, inspector interface {
	InspectContainer(ctx context.Context, id string) (*docker.ContainerInspect, error)
}) (id, ambiguous string) {
	if lister == nil {
		return "", ""
	}
	containers, err := lister.ListContainers(ctx, true)
	if err != nil {
		return "", ""
	}
	listed := func(cand string) *docker.Container {
		for i, c := range containers {
			if c.ID == cand || (len(cand) == 12 && strings.HasPrefix(c.ID, cand)) {
				return &containers[i]
			}
		}
		return nil
	}
	// The cgroup is bulwark's own, whatever namespace it shares (cgroup v1,
	// the systemd driver, or a host cgroup namespace): one listed ID there
	// is the answer, and the file-based sources below may name another
	// container (the owner of a shared network namespace).
	cg := cgroupIDs(filepath.Join(procRoot, "self", "cgroup"))
	if len(cg) > 1 {
		return "", "the container cgroup in /proc names more than one container"
	}
	if len(cg) == 1 {
		if m := listed(cg[0]); m != nil {
			return m.ID, ""
		}
	}
	// Otherwise (cgroup v2 with a private cgroup namespace, Docker's
	// default) only the files Docker mounts and the hostname are left, and
	// both name the network namespace's owner: see the shared-namespace
	// check below.
	var cand string
	if ids := mountinfoIDs(filepath.Join(procRoot, "self", "mountinfo")); len(ids) > 1 {
		return "", "the container ID mounts in /proc name more than one container"
	} else if len(ids) == 1 {
		cand = ids[0]
	} else if host, err := os.Hostname(); err == nil && shortID.MatchString(host) {
		cand = host
	}
	if cand == "" {
		return "", ""
	}
	match := listed(cand)
	if match == nil {
		return "", ""
	}
	if inspector == nil {
		return "", "cannot check whether another container shares its network namespace"
	}
	for _, c := range containers {
		if c.ID == match.ID {
			continue
		}
		insp, err := inspector.InspectContainer(ctx, c.ID)
		if err != nil {
			return "", "cannot check whether another container shares its network namespace"
		}
		if insp == nil {
			continue // removed since the listing
		}
		if mode := networkMode(insp); mode != "" && sharesNetworkOf(mode, *match) {
			return "", "container " + c.Name + " shares the network namespace of " + match.Name
		}
	}
	return match.ID, ""
}

// networkMode reads HostConfig.NetworkMode.
func networkMode(c *docker.ContainerInspect) string {
	var hc struct {
		NetworkMode string `json:"NetworkMode"`
	}
	if len(c.HostConfig) == 0 || json.Unmarshal(c.HostConfig, &hc) != nil {
		return ""
	}
	return hc.NetworkMode
}

// sharesNetworkOf reports whether a "container:<ref>" network mode points
// at c, by full ID, ID prefix or name.
func sharesNetworkOf(mode string, c docker.Container) bool {
	ref, ok := strings.CutPrefix(mode, "container:")
	if !ok || ref == "" {
		return false
	}
	ref = strings.TrimPrefix(ref, "/")
	return ref == c.Name || strings.HasPrefix(c.ID, ref)
}

// mountinfoIDs returns the container IDs whose hostname, hosts or
// resolv.conf file is mounted at the matching path under /etc in this
// mount namespace (mountinfo field 4 is the root, field 5 the mount point).
func mountinfoIDs(path string) []string {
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
		fields := strings.Fields(sc.Text())
		if len(fields) < 5 {
			continue
		}
		switch fields[4] {
		case "/etc/hostname", "/etc/hosts", "/etc/resolv.conf":
		default:
			continue
		}
		if m := mountinfoRoot.FindStringSubmatch(fields[3]); m != nil && !seen[m[1]] {
			seen[m[1]] = true
			out = append(out, m[1])
		}
	}
	return out
}

// cgroupIDs returns every container ID in the cgroup paths, path segment by
// segment: any 64-hex segment (cgroup v1 "/docker/<id>", and a container
// placed under another with --cgroup-parent=/docker/<x>, which gives
// "/docker/<x>/<id>") and the systemd driver's "docker-<id>.scope". A
// nested path yields every ID it holds, which the caller treats as
// ambiguous rather than picking the outer one.
func cgroupIDs(path string) []string {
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
		// hierarchy-ID:controllers:path; the path may itself hold ':'.
		parts := strings.SplitN(sc.Text(), ":", 3)
		if len(parts) != 3 {
			continue
		}
		segs := strings.Split(parts[2], "/")
		for _, seg := range segs {
			id := ""
			if fullID.MatchString(seg) {
				id = seg
			} else if rest, ok := strings.CutPrefix(seg, "docker-"); ok {
				if rest = strings.TrimSuffix(rest, ".scope"); fullID.MatchString(rest) {
					id = rest
				}
			}
			if id != "" && !seen[id] {
				seen[id] = true
				out = append(out, id)
			}
		}
	}
	return out
}
