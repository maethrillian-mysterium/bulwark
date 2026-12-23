package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/maethrillian-mysterium/bulwark/internal/updater"
)

// scripts/soak-ledger.sh classifies a startup recovery that may have left the
// service down as a bad rollback by matching these texts in the audited
// apply.failed detail. Changing recoveryLine silently blinds the soak ledger,
// so the texts are pinned here: update the script (and its tests) together.
func TestRecoveryLine_PinnedForSoakLedger(t *testing.T) {
	script, err := os.ReadFile(filepath.Join("..", "..", "scripts", "soak-ledger.sh"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		r    updater.Recovery
		want string
	}{
		{"failed", updater.Recovery{Container: "x", Journaled: true, Action: updater.RecoveryFailed, Err: errors.New("boom")}, "Undoing the update failed"},
		{"needs human", updater.Recovery{Container: "x", Action: updater.RecoveryNeedsHuman}, "it needs a human"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			line := recoveryLine(tc.r)
			if !strings.Contains(line, tc.want) {
				t.Errorf("recoveryLine = %q, want it to contain %q (scripts/soak-ledger.sh matches this text)", line, tc.want)
			}
			if !strings.HasPrefix(line, "Startup recovery:") {
				t.Errorf("recoveryLine = %q, want the prefix %q (the ledger recognises recovery events by it)", line, "Startup recovery:")
			}
			if !strings.Contains(string(script), `"`+tc.want+`"`) {
				t.Errorf("scripts/soak-ledger.sh no longer matches %q", tc.want)
			}
		})
	}
	// Recoveries that left the service running must not read as bad.
	for _, r := range []updater.Recovery{
		{Container: "x", Journaled: true, Action: updater.RecoveryRolledBack},
		{Container: "x", Action: updater.RecoveryRolledBack},
		{Container: "x", Journaled: true, Action: updater.RecoveryCompleted},
	} {
		line := recoveryLine(r)
		if strings.Contains(line, "Undoing the update failed") || strings.Contains(line, "it needs a human") || !strings.HasPrefix(line, "Startup recovery:") {
			t.Errorf("recoveryLine(%s) = %q", r.Action, line)
		}
	}
	if !strings.Contains(string(script), "Startup recovery:") {
		t.Error(`scripts/soak-ledger.sh no longer recognises the "Startup recovery:" prefix`)
	}
}
