package updater

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// scripts/soak-ledger.sh finds a failed rollback in the audit log by matching
// this text in an apply.failed event's detail ("rollback failed"). Changing
// the message silently blinds the soak ledger, so it is pinned here: update
// the script (and its tests) together with this.
func TestErrRollbackFailedText_PinnedForSoakLedger(t *testing.T) {
	if got := ErrRollbackFailed.Error(); got != "rollback failed" {
		t.Fatalf("ErrRollbackFailed = %q, want %q (scripts/soak-ledger.sh matches this text)", got, "rollback failed")
	}
}

// scripts/soak-ledger.sh cross-checks the audit log against bulwark's logs and
// counts one "updater: startup recovery" record per recovery, by its action
// attribute (rolled_back, failed, needs_human), because startup recovery does
// not log "apply: rolled back" / "apply: failed". The record and the action
// values are pinned here: update the script (and its tests) together.
func TestStartupRecoveryLogRecord_PinnedForSoakLedger(t *testing.T) {
	src, err := os.ReadFile("recover.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), `logger.Warn("updater: startup recovery", "container", r.Container, "action", string(r.Action)`) {
		t.Error(`recover.go no longer logs "updater: startup recovery" with container then action attributes (scripts/soak-ledger.sh counts it)`)
	}
	for action, want := range map[RecoveryAction]string{RecoveryRolledBack: "rolled_back", RecoveryFailed: "failed", RecoveryNeedsHuman: "needs_human", RecoveryCompleted: "completed"} {
		if string(action) != want {
			t.Errorf("RecoveryAction %q = %q, want %q (scripts/soak-ledger.sh matches it)", want, action, want)
		}
	}
	script, err := os.ReadFile(filepath.Join("..", "..", "scripts", "soak-ledger.sh"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"updater: startup recovery", "rolled_back", "failed|needs_human"} {
		if !strings.Contains(string(script), want) {
			t.Errorf("scripts/soak-ledger.sh no longer contains %q", want)
		}
	}
}
