package main

import (
	"bytes"
	"flag"
	"io"
	"strings"
	"testing"
)

// The DIUN / GitHub tokens come from the environment; they must never be a
// flag default, or --help and usage errors would print them into logs.
func TestHelpAndBadFlagNeverPrintEnvTokens(t *testing.T) {
	const gh, diun = "zzmark-gh-env-value", "zzmark-diun-env-value"
	t.Setenv("BULWARK_GITHUB_TOKEN", gh)
	t.Setenv("BULWARK_DIUN_TOKEN", diun)
	for _, cmd := range []string{"run", "serve", "scan", "check"} {
		for _, flagArg := range []string{"--help", "--bogus-flag"} {
			var out, errb bytes.Buffer
			args := []string{cmd, flagArg}
			_ = run(args, &out, &errb)
			all := out.String() + errb.String()
			if strings.Contains(all, gh) || strings.Contains(all, diun) {
				t.Errorf("%s %s printed an env token:\n%s", cmd, flagArg, all)
			}
			if !strings.Contains(all, "-github-token") && !strings.Contains(all, "-diun-token") {
				t.Errorf("%s %s did not print usage:\n%s", cmd, flagArg, all)
			}
		}
	}
}

func TestSecretFlagFallbackPrecedence(t *testing.T) {
	t.Setenv("BULWARK_GITHUB_TOKEN", "env-val")
	mk := func(args ...string) (string, error) {
		fs := newTestFlagSet()
		v := fs.String("github-token", "", "")
		if err := fs.Parse(args); err != nil {
			return "", err
		}
		return secretFlagFallback(fs, "github-token", *v, "BULWARK_GITHUB_TOKEN")
	}
	if got, _ := mk(); got != "env-val" {
		t.Errorf("unset flag: got %q, want env", got)
	}
	if got, _ := mk("--github-token", "flag-val"); got != "flag-val" {
		t.Errorf("flag must win, got %q", got)
	}
	if got, _ := mk("--github-token", ""); got != "" {
		t.Errorf("explicit empty flag must win, got %q", got)
	}
}

func newTestFlagSet() *flag.FlagSet {
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}
