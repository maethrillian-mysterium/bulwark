//go:build integration

// Package integration is bulwark's acceptance lane: tests against a real
// Docker Engine and the real bulwark binary. It is excluded from
// `go test ./...`, `make gate` and `make gate-full` by the integration build
// tag; run it with `make integration`. CI runs it against several pinned
// engine versions (.github/workflows/integration.yml).
package integration

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// runLedger runs scripts/soak-ledger.sh and returns its stdout and exit code.
func runLedger(t *testing.T, script string, args ...string) (string, int) {
	t.Helper()
	if _, err := exec.LookPath("jq"); err != nil {
		t.Fatalf("jq is required by the soak ledger and is not installed: %v", err)
	}
	cmd := exec.Command("bash", append([]string{script}, args...)...) //nolint:gosec // repo script, test-built args
	out, err := cmd.Output()
	if err == nil {
		return string(out), 0
	}
	if ee, ok := err.(*exec.ExitError); ok { //nolint:errorlint // ExitError is returned unwrapped by Output
		return string(out), ee.ExitCode()
	}
	t.Fatalf("soak-ledger.sh: %v", err)
	return "", -1
}

func writeAudit(t *testing.T, lines ...string) string {
	t.Helper()
	dir := t.TempDir()
	body := strings.Join(lines, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(dir, "audit.jsonl"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// The ledger needs no Docker: these run against hand-written audit logs.
func TestSoakLedger_Verdicts(t *testing.T) {
	script := filepath.Join(repoRoot(t), "scripts", "soak-ledger.sh")
	applied := `{"time":"2026-12-10T10:00:00.123456789Z","action":"apply.success","container":"a","detail":"img:1 → img:2"}`
	dry := `{"time":"2026-12-10T10:01:00Z","action":"apply.success","container":"a","detail":"dry-run"}`
	rolled := `{"time":"2026-12-10T11:00:00Z","action":"apply.rolled_back","container":"b","detail":"health check failed"}`
	failed := `{"time":"2026-12-10T12:00:00Z","action":"apply.failed","container":"c","detail":"pull failed"}`
	badRollback := `{"time":"2026-12-10T13:00:00Z","action":"apply.failed","container":"d","detail":"unhealthy; rollback failed: old container d may be down"}`

	cases := []struct {
		name    string
		lines   []string
		args    []string
		code    int
		verdict string
		want    []string
	}{
		{"none", []string{applied}, nil, 0, "VERDICT: no rollback exercised yet", []string{"Updates applied: 1"}},
		{"dry run is not an update", []string{dry}, nil, 0, "VERDICT: no rollback exercised yet", []string{"Updates applied: 0"}},
		{"good rollback", []string{applied, rolled}, nil, 0, "VERDICT: rollback exercised, good", []string{"Rollbacks, good: 1", "Rollbacks, bad: 0"}},
		{"other failure is not a bad rollback", []string{rolled, failed}, nil, 0, "VERDICT: rollback exercised, good", []string{"Other failures: 1"}},
		{"bad rollback fails", []string{rolled, badRollback}, nil, 2, "VERDICT: FAIL - bad rollback", []string{"Rollbacks, bad: 1"}},
		{"since excludes older events", []string{rolled, badRollback}, []string{"--since", "2026-12-11T00:00:00Z"}, 0, "VERDICT: no rollback exercised yet", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{"--data-dir", writeAudit(t, tc.lines...)}, tc.args...)
			out, code := runLedger(t, script, args...)
			if code != tc.code {
				t.Fatalf("exit %d, want %d\n%s", code, tc.code, out)
			}
			if !strings.Contains(out, "\n"+tc.verdict+"\n") {
				t.Errorf("verdict %q missing:\n%s", tc.verdict, out)
			}
			for _, w := range tc.want {
				if !strings.Contains(out, w) {
					t.Errorf("%q missing:\n%s", w, out)
				}
			}
		})
	}

	t.Run("ledger file and json", func(t *testing.T) {
		dir := writeAudit(t, applied, rolled)
		ledger := filepath.Join(t.TempDir(), "sub", "ledger.jsonl")
		out, code := runLedger(t, script, "--data-dir", dir, "--ledger", ledger, "--format", "json")
		if code != 0 || strings.TrimSpace(out) != "VERDICT: rollback exercised, good" {
			t.Fatalf("exit %d, stdout %q", code, out)
		}
		runLedger(t, script, "--data-dir", dir, "--ledger", ledger, "--format", "json")
		data, err := os.ReadFile(ledger) //nolint:gosec // test-owned path
		if err != nil {
			t.Fatal(err)
		}
		if n := strings.Count(string(data), "\n"); n != 2 {
			t.Errorf("ledger has %d entries after two runs, want 2:\n%s", n, data)
		}
	})

	t.Run("usage errors exit 1", func(t *testing.T) {
		for _, args := range [][]string{{}, {"--data-dir", "/nonexistent-bulwark-data"}, {"--data-dir", t.TempDir(), "--format", "xml"}, {"--data-dir", t.TempDir(), "--since", "yesterday-ish"}} {
			if _, code := runLedger(t, script, args...); code != 1 {
				t.Errorf("args %v: exit %d, want 1", args, code)
			}
		}
	})
}
