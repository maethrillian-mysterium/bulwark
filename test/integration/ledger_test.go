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
	"time"
)

// runLedger runs scripts/soak-ledger.sh and returns its stdout and exit code.
func runLedger(t *testing.T, script string, args ...string) (string, int) {
	t.Helper()
	return runLedgerEnv(t, script, nil, args...)
}

// runLedgerEnv is runLedger with extra environment entries (for a fake docker
// on PATH).
func runLedgerEnv(t *testing.T, script string, env []string, args ...string) (string, int) {
	t.Helper()
	if _, err := exec.LookPath("jq"); err != nil {
		t.Fatalf("jq is required by the soak ledger and is not installed: %v", err)
	}
	cmd := exec.Command("bash", append([]string{script}, args...)...) //nolint:gosec // repo script, test-built args
	cmd.Env = append(os.Environ(), env...)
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
	canary := `{"time":"2026-12-10T09:30:00Z","action":"canary.rolled_back","container":"l","detail":"rolled back; compose restored from backup"}`
	supersedingSuccess := `{"time":"2026-12-10T12:00:00Z","action":"apply.success","container":"b","detail":"img:1 → img:2"}`
	cleared := `{"time":"2026-12-10T09:00:00Z","action":"audit.cleared","actor":"op"}`

	cases := []struct {
		name    string
		lines   []string
		args    []string
		code    int
		verdict string
		want    []string
	}{
		{"canary rollback is reported on its own", []string{canary}, nil, 0, "VERDICT: no rollback exercised yet", []string{"Canary rollbacks (informational, not counted above): 1", "Rollbacks, good: 0"}},
		{"later update supersedes a rollback", []string{rolled, supersedingSuccess}, nil, 0, "VERDICT: rollback exercised, good (unverified: superseded by later update at 2026-12-10T12:00:00Z)", []string{"[unverified (superseded by later update at 2026-12-10T12:00:00Z)]"}},
		{"none", []string{applied}, nil, 0, "VERDICT: no rollback exercised yet", []string{"Updates applied: 1"}},
		{"dry run is not an update", []string{dry}, nil, 0, "VERDICT: no rollback exercised yet", []string{"Updates applied: 0"}},
		{"good rollback is unverified without docker", []string{applied, rolled}, nil, 0, "VERDICT: rollback exercised, good" + unv, []string{"Rollbacks, good: 1", "Rollbacks, bad: 0", "[unverified (docker not used or not reachable)]"}},
		{"other failure is not a bad rollback", []string{rolled, failed}, nil, 0, "VERDICT: rollback exercised, good" + unv, []string{"Other failures (includes stop_failed_restored): 1"}},
		{"bad rollback fails", []string{rolled, badRollback}, nil, 2, "VERDICT: FAIL - bad rollback", []string{"Rollbacks, bad: 1"}},
		{"since excludes older events", []string{rolled, badRollback}, []string{"--since", "2026-12-11T00:00:00Z"}, 0, "VERDICT: no rollback exercised yet", nil},

		// Fail closed: evidence that cannot be read is never "good".
		{"torn line is incomplete, not good", []string{rolled, torn}, nil, 3, "VERDICT: INCOMPLETE - 1 audit line(s) unreadable (not one JSON object per line)", []string{"Evidence gaps: 1"}},
		{"pretty-printed event is incomplete", append([]string{rolled}, pretty...), nil, 3, "VERDICT: INCOMPLETE - 6 audit line(s) unreadable (not one JSON object per line)", nil},
		{"bad rollback outranks incomplete", []string{torn, badRollback}, nil, 2, "VERDICT: FAIL - bad rollback", []string{"Evidence gaps: 1"}},
		{"incomplete outranks no rollback", []string{applied, torn}, nil, 3, "VERDICT: INCOMPLETE - 1 audit line(s) unreadable (not one JSON object per line)", nil},
		{"rotated audit file is incomplete", []string{rolled}, []string{"--rotated-fixture"}, 3, "VERDICT: INCOMPLETE - rotated audit files not read: audit.jsonl.1", nil},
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
			dir := writeAudit(t, tc.lines...)
			if len(tc.args) == 1 && tc.args[0] == "--rotated-fixture" {
				tc.args = nil
				if err := os.WriteFile(filepath.Join(dir, "audit.jsonl.1"), []byte("{}\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			args := append([]string{"--no-docker", "--data-dir", dir}, tc.args...)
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
		leaky := `{"time":"2026-12-10T11:00:00Z","action":"apply.rolled_back","container":"k","detail":"pull failed: Get \"https://user:hunter2@example.com/v2/?token=qs-secret&x=1\": Bearer eyJtok.en-value password=pw-secret key=key-secret secret=s3 TOKEN=t0k Authorization: Basic dXNlcjpiYXNpYw== body {\"password\":\"json-pw\",\"client_secret\": \"json-cs\"} api_key: colon-key x-token: colon-tok ctl\u001b[31mred\u0000nul\u007fdel"}`
		out, code := runLedger(t, script, "--no-docker", "--data-dir", writeAudit(t, leaky))
		if code != 0 {
			t.Fatalf("exit %d\n%s", code, out)
		}
		for _, secret := range []string{"hunter2", "qs-secret", "eyJtok", "pw-secret", "key-secret", "s3 ", "t0k", "dXNlcjpiYXNpYw", "json-pw", "json-cs", "colon-key", "colon-tok"} {
			if strings.Contains(out, secret) {
				t.Errorf("secret %q leaked into the ledger:\n%s", secret, out)
			}
		}
		for _, kept := range []string{"https://REDACTED@example.com/v2/?REDACTED", "Bearer REDACTED", "password=REDACTED", "Authorization: Basic REDACTED", `"password":"REDACTED"`, "api_key: REDACTED"} {
			if !strings.Contains(out, kept) {
				t.Errorf("%q missing from the scrubbed detail:\n%s", kept, out)
			}
		}
		for _, c := range []string{"\x1b", "\x00", "\x7f"} {
			if strings.Contains(out, c) {
				t.Errorf("control character %q survived into the ledger:\n%s", c, out)
			}
		}
		if !strings.Contains(out, "ctl [31mred nul del") {
			t.Errorf("control characters not replaced by spaces:\n%s", out)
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
		for _, args := range [][]string{{}, {"--data-dir", "/nonexistent-bulwark-data"}, {"--data-dir", t.TempDir(), "--format", "xml"}, {"--data-dir", t.TempDir(), "--since", "yesterday-ish"},
			{"--data-dir", t.TempDir(), "--since", "2026-12-10"}, {"--data-dir", t.TempDir(), "--since", "2026-12-10 10:00:00"}, {"--data-dir", t.TempDir(), "--since", "@1700000000"}, {"--data-dir", t.TempDir(), "--since", "2026-12-10T10:00:00"}} {
			if _, code := runLedger(t, script, args...); code != 1 {
				t.Errorf("args %v: exit %d, want 1", args, code)
			}
		}
	})
}

// fakeDocker writes a docker stand-in on a temp PATH dir. It answers `info`,
// `inspect` (by file per container name), `image inspect`, `ps`, `logs` and
// `system df` from the files in its dir, and returns the env to run with.
func fakeDocker(t *testing.T, inspect map[string]string, logs string) []string {
	t.Helper()
	dir := t.TempDir()
	script := `#!/usr/bin/env bash
d="$FAKE_DOCKER_DIR"
case "$1" in
  info) exit 0 ;;
  inspect)
    fmt="$3"
    name="${*: -1}"
    [ -f "$d/inspect-$name" ] || exit 1
    case "$fmt" in
      *Restarting*) cat "$d/inspect-$name" ;;
      *StartedAt*) echo "2026-12-10T00:00:00Z 0 true" ;;
    esac ;;
  image) echo "registry.example/app@sha256:aaaa " ;;
  ps) exit 0 ;;
  logs) [ -f "$d/logs" ] && cat "$d/logs" ;;
  system) echo "TYPE TOTAL" ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "docker"), []byte(script), 0o700); err != nil { //nolint:gosec // test-owned executable
		t.Fatal(err)
	}
	for name, line := range inspect {
		if err := os.WriteFile(filepath.Join(dir, "inspect-"+name), []byte(line+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if logs != "" {
		if err := os.WriteFile(filepath.Join(dir, "logs"), []byte(logs), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return []string{"FAKE_DOCKER_DIR=" + dir, "PATH=" + dir + string(os.PathListSeparator) + os.Getenv("PATH")}
}

// Engine and log cross-checks, against a fake docker on PATH.
func TestSoakLedger_EngineAndLogs(t *testing.T) {
	script := filepath.Join(repoRoot(t), "scripts", "soak-ledger.sh")
	rolled := `{"time":"2026-12-10T11:00:00Z","action":"apply.rolled_back","container":"b","digest":"sha256:bbbb","detail":"health check failed"}`
	failed := `{"time":"2026-12-10T12:00:00Z","action":"apply.failed","container":"c","detail":"pull failed"}`
	later := `{"time":"2026-12-10T12:30:00Z","action":"apply.success","container":"b","digest":"sha256:bbbb","detail":"img:1 → img:2"}`
	logRolled := `time=2026-12-10T11:00:00.100Z level=WARN msg="apply: rolled back" container=b err="health check failed"`
	logRolledJSON := `{"time":"2026-12-10T11:00:00.100Z","level":"WARN","msg":"apply: rolled back","container":"b","err":"x"}`
	logFailed := `time=2026-12-10T12:00:00.100Z level=ERROR msg="apply: failed" container=c err="pull failed"`
	logRestored := `time=2026-12-10T10:59:50.000Z level=INFO msg="updater: filesystem snapshot restored" id=tank/x@snap`
	logRestoredJSON := `{"time":"2026-12-10T10:59:50.000Z","level":"INFO","msg":"updater: filesystem snapshot restored","id":"tank/x@snap"}`
	logRBFailed := `time=2026-12-10T13:00:00.100Z level=ERROR msg="updater: ROLLBACK FAILED" old_id=a new_id=b snapshot="" errors=x`

	const healthy = "true false healthy sha256:img"
	cases := []struct {
		name    string
		audit   []string
		inspect string
		logs    []string
		code    int
		verdict string
		want    []string
	}{
		{"healthy rollback is verified, data restore not evidenced", []string{rolled}, healthy, []string{logRolled}, 0,
			"VERDICT: rollback exercised, good", []string{"[verified] [data restore: not evidenced]"}},
		{"no health check is verified too", []string{rolled}, "true false none sha256:img", []string{logRolled}, 0,
			"VERDICT: rollback exercised, good", []string{"[verified]"}},
		{"snapshot restore record is logged evidence (text)", []string{rolled}, healthy, []string{logRestored, logRolled}, 0,
			"VERDICT: rollback exercised, good", []string{"[verified] [data restore: logged]"}},
		{"snapshot restore record is logged evidence (json)", []string{rolled}, healthy, []string{logRestoredJSON, logRolledJSON}, 0,
			"VERDICT: rollback exercised, good", []string{"[data restore: logged]"}},
		{"unhealthy rollback fails", []string{rolled}, "true false unhealthy sha256:img", []string{logRolled}, 2,
			"VERDICT: FAIL - bad rollback", []string{"container b is unhealthy"}},
		{"restarting rollback fails", []string{rolled}, "true true none sha256:img", []string{logRolled}, 2,
			"VERDICT: FAIL - bad rollback", []string{"container b is restarting (crash-looping)"}},
		{"restarting between starts fails", []string{rolled}, "false true none sha256:img", []string{logRolled}, 2,
			"VERDICT: FAIL - bad rollback", []string{"container b is restarting (crash-looping)"}},
		{"stopped rollback fails", []string{rolled}, "false false none sha256:img", []string{logRolled}, 2,
			"VERDICT: FAIL - bad rollback", []string{"container b is not running"}},
		{"health still starting is unverified", []string{rolled}, "true false starting sha256:img", []string{logRolled}, 0,
			"VERDICT: rollback exercised, good (unverified: health check of b still starting)", nil},
		{"target digest re-applied later is superseded, not failed", []string{rolled, later}, "true false healthy sha256:img", []string{logRolled}, 0,
			"VERDICT: rollback exercised, good (unverified: superseded by later update at 2026-12-10T12:30:00Z)", nil},
		{"ROLLBACK FAILED in the logs with no audit event fails", []string{failed}, healthy, []string{logFailed, logRBFailed}, 2,
			"VERDICT: FAIL - bad rollback", []string{"(from logs)", "1 ROLLBACK FAILED record(s), the audit log has 0"}},
		{"rolled-back record missing from the audit log is incomplete", []string{failed}, healthy, []string{logRolled, logFailed}, 3,
			`VERDICT: INCOMPLETE - container logs have 1 "apply: rolled back" record(s), the audit log has 0 in the window`, nil},
		{"audit rollback missing from the logs is incomplete", []string{rolled}, healthy, nil, 3,
			`VERDICT: INCOMPLETE - container logs have 0 "apply: rolled back" record(s), the audit log has 1 in the window`, nil},
		{"failed count mismatch is incomplete", []string{rolled, failed}, healthy, []string{logRolled}, 3,
			`VERDICT: INCOMPLETE - container logs have 0 "apply: failed" record(s), the audit log has 1 in the window`, nil},
		{"matching counts are good", []string{rolled, failed}, healthy, []string{logRolled, logFailed}, 0,
			"VERDICT: rollback exercised, good", []string{"Other failures (includes stop_failed_restored): 1"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := fakeDocker(t, map[string]string{"b": tc.inspect, "bulwark": tc.inspect}, strings.Join(tc.logs, "\n")+"\n")
			out, code := runLedgerEnv(t, script, env, "--data-dir", writeAudit(t, tc.audit...), "--container", "bulwark", "--since", "2026-12-01T00:00:00Z")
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
}

// A rollback the audit log calls good, naming a container that the real
// engine shows crash-looping or unhealthy, must fail the ledger; a healthy
// one must verify.
func TestSoakLedger_RealEngineBadRollbacks(t *testing.T) {
	script := filepath.Join(repoRoot(t), "scripts", "soak-ledger.sh")
	dockerCLI(t, "pull", "-q", busyboxImage)

	run := func(prefix string, args ...string) string {
		name := uniqueName(t, prefix)
		t.Cleanup(func() { _, _ = exec.Command("docker", "rm", "-f", "-v", name).CombinedOutput() })
		full := append([]string{"run", "-d", "--name", name}, args...)
		dockerCLI(t, full...)
		return name
	}
	waitFor := func(name, format, want string, timeout time.Duration) {
		t.Helper()
		deadline := time.Now().Add(timeout)
		for time.Now().Before(deadline) {
			if got, err := exec.Command("docker", "inspect", "-f", format, name).Output(); err == nil && strings.TrimSpace(string(got)) == want {
				return
			}
			time.Sleep(300 * time.Millisecond)
		}
		t.Fatalf("container %s never reached %s = %s", name, format, want)
	}
	ledger := func(name string) (string, int) {
		line := `{"time":"2026-12-10T11:00:00Z","action":"apply.rolled_back","container":"` + name +
			`","digest":"sha256:0000000000000000000000000000000000000000000000000000000000000000","detail":"health check failed"}`
		return runLedger(t, script, "--data-dir", writeAudit(t, line))
	}

	t.Run("healthy container verifies", func(t *testing.T) {
		name := run("ledger-ok", "--health-cmd", "true", "--health-interval", "1s", busyboxImage, "sleep", "3600")
		waitFor(name, "{{.State.Health.Status}}", "healthy", 30*time.Second)
		out, code := ledger(name)
		if code != 0 || !strings.Contains(out, "[verified]") {
			t.Errorf("exit %d, want 0 and [verified]\n%s", code, out)
		}
	})

	t.Run("running but unhealthy fails", func(t *testing.T) {
		name := run("ledger-unhealthy", "--health-cmd", "false", "--health-interval", "1s", "--health-timeout", "1s", "--health-retries", "1", busyboxImage, "sleep", "3600")
		waitFor(name, "{{.State.Health.Status}}", "unhealthy", 30*time.Second)
		out, code := ledger(name)
		if code != 2 || !strings.Contains(out, "is unhealthy") {
			t.Errorf("exit %d, want 2 and the unhealthy reason\n%s", code, out)
		}
	})

	t.Run("restart-looping fails", func(t *testing.T) {
		name := run("ledger-loop", "--restart", "always", busyboxImage, "sh", "-c", "exit 1")
		// Once the restart back-off has grown past a few seconds the container
		// is almost always between starts; the loop below only rides out the
		// few milliseconds of each start.
		waitFor(name, "{{.RestartCount}}", "6", 60*time.Second)
		var out string
		code := 0
		for i := 0; i < 5; i++ {
			out, code = ledger(name)
			if code == 2 {
				break
			}
		}
		if code != 2 || !(strings.Contains(out, "is restarting (crash-looping)") || strings.Contains(out, "is not running")) {
			t.Errorf("exit %d, want 2 and a restarting/not running reason\n%s", code, out)
		}
	})
}
