package main

import (
	"strings"

	"github.com/maethrillian-mysterium/bulwark/internal/scanner"
	"github.com/maethrillian-mysterium/bulwark/internal/updater"
)

// netParentRef returns the ID or name a container's network mode joins
// ("container:<ref>"), or "" when it does not share another's network.
func netParentRef(r scanner.Result) string {
	ref, _ := strings.CutPrefix(r.Container.NetworkMode, "container:")
	if ref == r.Container.NetworkMode {
		return ""
	}
	return ref
}

// netParentIndex finds the result in rs whose ID or name is ref, other than
// self; -1 when none.
func netParentIndex(rs []scanner.Result, self int, ref string) int {
	if ref == "" {
		return -1
	}
	for i, p := range rs {
		if i != self && (p.Container.ID == ref || p.Container.Name == ref) {
			return i
		}
	}
	return -1
}

// netParentSkip reports the name of the parent whose failed or held update
// this cycle means r (a container sharing its network) must not be updated:
// after a parent that failed or rolled back, the dependent's update would be
// built on a network that was just put back.
func netParentSkip(r scanner.Result, results []scanner.Result, out map[string]applyOutcome) (string, bool) {
	self := -1
	for i, x := range results {
		if x.Container.ID == r.Container.ID {
			self = i
			break
		}
	}
	p := netParentIndex(results, self, netParentRef(r))
	if p < 0 {
		return "", false
	}
	name := results[p].Container.Name
	// A Blocked parent was held with nothing touched: its dependents' own
	// updates are independent of it (skipping them would deadlock the hold).
	if oc, ok := out[name]; ok && !oc.Success && !oc.Blocked {
		return name, true
	}
	return "", false
}

// netIDs maps a container's ID before an update to its ID after it, as
// recreated dependents were given new IDs by their parent's update.
type netIDs struct {
	ids    map[string]string // old dependent ID -> new dependent ID
	parent map[string]string // old parent ID -> new parent ID
}

func newNetIDs() *netIDs {
	return &netIDs{ids: map[string]string{}, parent: map[string]string{}}
}

// learn records the IDs a parent's update reported.
func (n *netIDs) learn(oldParentID string, oc applyOutcome) {
	if oc.NewContainerID != "" {
		n.parent[oldParentID] = oc.NewContainerID
	}
	for _, d := range oc.Dependents {
		n.ids[d.OldID] = d.NewID
	}
}

// substitute returns r pointed at the container that now exists: the ID the
// dependent was recreated with, and the new parent in its network mode.
func (n *netIDs) substitute(r scanner.Result) scanner.Result {
	if id, ok := n.ids[r.Container.ID]; ok {
		r.Container.ID = id
	}
	if ref := netParentRef(r); ref != "" {
		if id, ok := n.parent[ref]; ok {
			r.Container.NetworkMode = "container:" + id
		}
	}
	return r
}

// dependentNames lists the recreated dependents for the audit detail.
func dependentNames(deps []updater.DependentResult) string {
	names := make([]string, len(deps))
	for i, d := range deps {
		names[i] = d.Name
	}
	return strings.Join(names, ", ")
}
