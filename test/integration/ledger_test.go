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

	const unv = " (unverified: docker not used or not reachable)"
	const torn = `{"time":"2026-12-10T13:30:00Z","action":"apply.failed","container":"e","detail":"unhealthy; rollback fai`
	pretty := []string{
		"{",
		`  "time": "2026-12-10T13:40:00Z",`,
		`  "action": "apply.failed",`,
		`  "container": "f",`,
		`  "detail": "unhealthy; rollback failed"`,
		"}",
	}
	// 13:00 at +02:00 is 11:00Z; 06:00 at -05:00 is 11:00Z too.
	plus2Bad := `{"time":"2026-12-10T13:00:00+02:00","action":"apply.failed","container":"g","detail":"rollback failed: old container g may be down"}`
	minus5Bad := `{"time":"2026-12-10T06:00:00-05:00","action":"apply.failed","container":"g","detail":"rollback failed: old container g may be down"}`
	fracBad := `{"time":"2026-12-10T13:00:00.123456789Z","action":"apply.failed","container":"h","detail":"rollback failed: old container h may be down"}`
	badTimeRolled := `{"time":"not-a-time","action":"apply.rolled_back","container":"i","detail":"health check failed"}`
	badTimeBad := `{"time":"2026-13-45T99:00:00Z","action":"apply.failed","container":"j","detail":"rollback failed: x"}`
	cleared := `{"time":"2026-12-10T09:00:00Z","action":"audit.cleared","actor":"op"}`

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
		{"good rollback is unverified without docker", []string{applied, rolled}, nil, 0, "VERDICT: rollback exercised, good" + unv, []string{"Rollbacks, good: 1", "Rollbacks, bad: 0", "[unverified (docker not used or not reachable)]"}},
		{"other failure is not a bad rollback", []string{rolled, failed}, nil, 0, "VERDICT: rollback exercised, good" + unv, []string{"Other failures: 1"}},
		{"bad rollback fails", []string{rolled, badRollback}, nil, 2, "VERDICT: FAIL - bad rollback", []string{"Rollbacks, bad: 1"}},
		{"since excludes older events", []string{rolled, badRollback}, []string{"--since", "2026-12-11T00:00:00Z"}, 0, "VERDICT: no rollback exercised yet", nil},

		// Fail closed: evidence that cannot be read is never "good".
		{"torn line is incomplete, not good", []string{rolled, torn}, nil, 3, "VERDICT: INCOMPLETE - 1 audit line(s) unreadable (not one JSON object per line)", []string{"Evidence gaps: 1"}},
		{"pretty-printed event is incomplete", append([]string{rolled}, pretty...), nil, 3, "VERDICT: INCOMPLETE - 6 audit line(s) unreadable (not one JSON object per line)", nil},
		{"bad rollback outranks incomplete", []string{torn, badRollback}, nil, 2, "VERDICT: FAIL - bad rollback", []string{"Evidence gaps: 1"}},
		{"incomplete outranks no rollback", []string{applied, torn}, nil, 3, "VERDICT: INCOMPLETE - 1 audit line(s) unreadable (not one JSON object per line)", nil},
		{"audit.cleared in the window", []string{cleared, rolled}, nil, 3, "VERDICT: INCOMPLETE - audit log cleared in the window (audit.cleared)", nil},
		{"audit.cleared before the window", []string{cleared, rolled}, []string{"--since", "2026-12-10T10:00:00Z"}, 0, "VERDICT: rollback exercised, good" + unv, nil},

		// Times: offsets and fractional seconds are real instants.
		{"+02:00 event before the window is excluded", []string{plus2Bad}, []string{"--since", "2026-12-10T11:30:00Z"}, 0, "VERDICT: no rollback exercised yet", nil},
		{"+02:00 event inside the window counts", []string{plus2Bad}, []string{"--since", "2026-12-10T10:30:00Z"}, 2, "VERDICT: FAIL - bad rollback", nil},
		{"-05:00 event before the window is excluded", []string{minus5Bad}, []string{"--since", "2026-12-10T11:30:00Z"}, 0, "VERDICT: no rollback exercised yet", nil},
		{"-05:00 event inside the window counts", []string{minus5Bad}, []string{"--since", "2026-12-10T10:30:00Z"}, 2, "VERDICT: FAIL - bad rollback", nil},
		{"fractional seconds stay inside the window", []string{fracBad}, []string{"--since", "2026-12-10T12:59:59Z"}, 2, "VERDICT: FAIL - bad rollback", nil},
		{"fractional seconds before the window are excluded", []string{fracBad}, []string{"--since", "2026-12-10T13:00:01Z"}, 0, "VERDICT: no rollback exercised yet", nil},
		{"unparseable time is inside the window and incomplete", []string{badTimeRolled}, []string{"--since", "2026-12-11T00:00:00Z"}, 3, "VERDICT: INCOMPLETE - 1 audit event(s) with an unparseable time (counted as inside the window)", nil},
		{"unparseable time on a bad rollback fails", []string{badTimeBad}, []string{"--since", "2026-12-11T00:00:00Z"}, 2, "VERDICT: FAIL - bad rollback", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{"--no-docker", "--data-dir", writeAudit(t, tc.lines...)}, tc.args...)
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

	t.Run("missing audit log is incomplete", func(t *testing.T) {
		out, code := runLedger(t, script, "--no-docker", "--data-dir", t.TempDir())
		if code != 3 || !strings.Contains(out, "\nVERDICT: INCOMPLETE - audit.jsonl is missing from the data dir\n") {
			t.Errorf("exit %d, want 3 and the INCOMPLETE verdict\n%s", code, out)
		}
	})

	t.Run("detail is scrubbed of secrets", func(t *testing.T) {
		leaky := `{"time":"2026-12-10T11:00:00Z","action":"apply.rolled_back","container":"k","detail":"pull failed: Get \"https://user:hunter2@reg.example.com/v2/?token=qs-secret&x=1\": Bearer eyJtok.en-value password=pw-secret key=key-secret secret=s3 TOKEN=t0k"}`
		out, code := runLedger(t, script, "--no-docker", "--data-dir", writeAudit(t, leaky))
		if code != 0 {
			t.Fatalf("exit %d\n%s", code, out)
		}
		for _, secret := range []string{"hunter2", "qs-secret", "eyJtok", "pw-secret", "key-secret", "s3 ", "t0k"} {
			if strings.Contains(out, secret) {
				t.Errorf("secret %q leaked into the ledger:\n%s", secret, out)
			}
		}
		for _, kept := range []string{"https://REDACTED@reg.example.com/v2/?REDACTED", "Bearer REDACTED", "password=REDACTED"} {
			if !strings.Contains(out, kept) {
				t.Errorf("%q missing from the scrubbed detail:\n%s", kept, out)
			}
		}
	})

	t.Run("unexpected script error exits 1", func(t *testing.T) {
		blocker := filepath.Join(t.TempDir(), "file")
		if err := os.WriteFile(blocker, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		// mkdir of the ledger's parent fails: neither a verdict nor 2 or 3.
		_, code := runLedger(t, script, "--no-docker", "--data-dir", writeAudit(t, rolled), "--ledger", filepath.Join(blocker, "sub", "ledger.md"))
		if code != 1 {
			t.Errorf("exit %d, want 1", code)
		}
	})

	t.Run("ledger file and json", func(t *testing.T) {
		dir := writeAudit(t, applied, rolled)
		ledger := filepath.Join(t.TempDir(), "sub", "ledger.jsonl")
		out, code := runLedger(t, script, "--no-docker", "--data-dir", dir, "--ledger", ledger, "--format", "json")
		if code != 0 || strings.TrimSpace(out) != "VERDICT: rollback exercised, good"+unv {
			t.Fatalf("exit %d, stdout %q", code, out)
		}
		runLedger(t, script, "--no-docker", "--data-dir", dir, "--ledger", ledger, "--format", "json")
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
