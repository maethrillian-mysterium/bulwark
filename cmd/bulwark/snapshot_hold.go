package main

import (
	"context"
	"fmt"
	"strings"

	"github.com/maethrillian-mysterium/bulwark/internal/configstore"
	"github.com/maethrillian-mysterium/bulwark/internal/updater"
)

// snapshotAdvice is appended to every hold reason so the operator knows how
// to unblock the container. It is built from the plan reason so it points at
// the setting that actually requested the snapshot (a label, or a dashboard
// override); labels cannot change what a dashboard override decided.
func snapshotAdvice(reason string) string {
	switch {
	case reason == "label-dataset":
		return "remove or fix the bulwark.snapshot.dataset label"
	case reason == "label-auto":
		return "set bulwark.snapshot.dataset explicitly or bulwark.snapshot.auto=false"
	case strings.HasPrefix(reason, "override-"):
		return "change the container's snapshot setting in the dashboard"
	}
	return "set bulwark.snapshot.dataset to an explicit target or disable the snapshot request (bulwark.snapshot.auto=false)"
}

// resolveSnapshotTarget turns the effective snapshot plan for one container
// into either an explicit snapshot target or a hold reason. A container that
// asks for a snapshot must never be applied without one: when the request
// cannot be honoured the update is held for operator review (hold != "").
//
//   - plan none            -> no snapshot, proceed (target "", hold "")
//   - snapshot wanted, no backend active -> hold
//   - plan dataset         -> target = dataset
//   - plan auto            -> updater.InferSnapshotTarget; any refusal (no
//     mount table, no or more than one matching bind, a dataset shared
//     with another running container, an inspect failure) is a hold.
//
// requestedBy describes what asked for the snapshot (the plan reason, e.g.
// "label-auto" or "override-dataset").
func resolveSnapshotTarget(ctx context.Context, plan configstore.EffectiveSnapshotPlan, u *updater.Updater, containerID string) (target, hold string) {
	if plan.Dataset == "" && !plan.Auto {
		return "", ""
	}
	requestedBy := plan.Reason
	if requestedBy == "" {
		requestedBy = "snapshot configuration"
	}
	advice := snapshotAdvice(plan.Reason)
	if u == nil || u.Snapshots == nil {
		return "", fmt.Sprintf("snapshot requested by %s but no snapshot backend is active; %s (a backend configured after startup takes effect on restart)", requestedBy, advice)
	}
	if plan.Dataset != "" {
		return plan.Dataset, ""
	}
	// Auto-infer, in exactly one place: the updater's inference, which
	// also refuses a target another running container shares and a
	// backend that cannot take an inferred target. The apply re-runs it
	// before the snapshot (ApplyOptions.SnapshotInferred).
	if u.MountTable == nil {
		return "", fmt.Sprintf("snapshot auto-infer requested by %s but the host mount table is unavailable; %s", requestedBy, advice)
	}
	t, err := u.InferSnapshotTarget(ctx, containerID)
	if err != nil {
		return "", fmt.Sprintf("snapshot auto-infer requested by %s was refused: %v; %s", requestedBy, err, advice)
	}
	return t, ""
}
