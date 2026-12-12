package updater

import "testing"

// scripts/soak-ledger.sh finds a failed rollback in the audit log by matching
// this text in an apply.failed event's detail ("rollback failed"). Changing
// the message silently blinds the soak ledger, so it is pinned here: update
// the script (and its tests) together with this.
func TestErrRollbackFailedText_PinnedForSoakLedger(t *testing.T) {
	if got := ErrRollbackFailed.Error(); got != "rollback failed" {
		t.Fatalf("ErrRollbackFailed = %q, want %q (scripts/soak-ledger.sh matches this text)", got, "rollback failed")
	}
}
