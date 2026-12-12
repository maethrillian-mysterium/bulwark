package snapshot

import (
	"errors"
	"fmt"
	"net/url"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// redacted replaces every secret that ExecRunner removes from error text.
const redacted = "***"

// urlUserinfo matches the userinfo part of any scheme://userinfo@ URL inside
// a whitespace-delimited token of free text (stderr). The match is greedy up
// to the LAST '@' of the token so an unencoded '@' or '/' inside a password
// cannot end the match early and leave the tail visible. A path that happens
// to contain '@' is over-redacted, which is the safe direction.
var urlUserinfo = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.\-]*://)[^\s]*@`)

// argUserinfo is urlUserinfo for a single argv element. One element is one
// token, so the userinfo may contain whitespace (restic rejects such a URL,
// which is exactly when the error is logged).
var argUserinfo = regexp.MustCompile(`(?s)([A-Za-z][A-Za-z0-9+.\-]*://)(.*)@`)

// wholeAssign matches an argument that is entirely NAME=value or
// --name=value; the whole value is taken, whatever it contains.
var wholeAssign = regexp.MustCompile(`(?s)^(-{0,2}[A-Za-z_][A-Za-z0-9_.\-]*)=(.*)$`)

// innerAssign matches key=value pairs embedded in a larger argument, as in a
// -o option or a URL query string. A quoted value runs to its closing quote;
// an unquoted one ends at ',', ':', '&', ';' or whitespace.
var innerAssign = regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_.\-]*)=("[^"]*"|'[^']*'|[^,:&;\s]*)`)

// rcloneParams matches the start of a restic rclone repository whose remote
// carries parameters: an on-the-fly remote (rclone::backend,key=value,...:path)
// or a named remote with overrides (rclone:remote,key=value,...:path).
var rcloneParams = regexp.MustCompile(`rclone:(?::[A-Za-z0-9_\-]+|[^:,\s]+),`)

// redactRclone replaces the whole parameter list of an rclone remote, up to the unquoted ':' that ends it, because rclone parameters carry
// credentials under backend-specific names (secret_access_key, pass, sas_url)
// and values may be quoted and contain ',' or ':'. It returns the redacted
// argument and the removed parameter text, or ok=false if there is none.
func redactRclone(a string) (string, string, bool) {
	loc := rcloneParams.FindStringIndex(a)
	if loc == nil {
		return a, "", false
	}
	start := loc[1]
	end := len(a)
	var quote byte
	for i := start; i < len(a); i++ {
		c := a[i]
		switch {
		case quote != 0 && c == quote:
			quote = 0 // a doubled quote reopens on the next byte, which is equivalent
		case quote != 0:
		case c == '"' || c == '\'':
			quote = c
		case c == ':':
			end = i
		}
		if end != len(a) {
			break
		}
	}
	return a[:start] + redacted + a[end:], a[start:end], true
}

// sensitiveName reports whether a flag or variable name names a secret value.
// Names ending in "file" (--password-file, RESTIC_PASSWORD_FILE) name a path,
// not a secret, and stay visible so operators can debug the configuration.
func sensitiveName(name string) bool {
	n := strings.ToLower(strings.TrimLeft(name, "-"))
	if strings.HasSuffix(n, "file") {
		return false
	}
	for _, w := range []string{"pass", "secret", "token", "key", "auth", "credential", "sas", "sig"} {
		if strings.Contains(n, w) {
			return true
		}
	}
	return false
}

// takesSecretValue reports whether a bare flag (no '=') is followed by a
// secret value. Negated or "insecure" switches (--insecure-no-password,
// --no-auth) are booleans and must not swallow the next argument.
func takesSecretValue(flag string) bool {
	n := strings.ToLower(strings.TrimLeft(flag, "-"))
	if strings.HasPrefix(n, "no-") || strings.Contains(n, "-no-") || strings.Contains(n, "insecure") {
		return false
	}
	return sensitiveName(flag)
}

// redactArgs returns a copy of args safe to put in an error message, plus the
// secret values it removed so the caller can scrub them from other text (a
// child process's stderr may echo them back). It redacts:
//   - URL userinfo (restic's rest:https://user:pass@host/ repositories),
//   - the value of a sensitive flag, as "--flag value" or "--flag=value",
//   - the value of a sensitive NAME=value assignment, whole or embedded
//     (rclone on-the-fly remotes, -o key=value options).
func redactArgs(args []string) ([]string, []string) {
	out := make([]string, len(args))
	var secrets []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if m := wholeAssign.FindStringSubmatch(a); m != nil && sensitiveName(m[1]) {
			secrets = append(secrets, m[2])
			out[i] = m[1] + "=" + redacted
			continue
		}
		if strings.HasPrefix(a, "-") && !strings.Contains(a, "=") && takesSecretValue(a) && i+1 < len(args) {
			out[i] = a
			i++
			secrets = append(secrets, args[i])
			out[i] = redacted
			continue
		}
		if r, params, ok := redactRclone(a); ok {
			secrets = append(secrets, params)
			for _, m := range innerAssign.FindAllStringSubmatch(params, -1) {
				if sensitiveName(m[1]) {
					secrets = append(secrets, m[2], strings.Trim(m[2], `"'`))
				}
			}
			a = r
		}
		secrets = append(secrets, userinfoSecrets(a)...)
		a = argUserinfo.ReplaceAllString(a, "${1}"+redacted+"@")
		a = innerAssign.ReplaceAllStringFunc(a, func(kv string) string {
			m := innerAssign.FindStringSubmatch(kv)
			if !sensitiveName(m[1]) {
				return kv
			}
			secrets = append(secrets, m[2], strings.Trim(m[2], `"'`))
			return m[1] + "=" + redacted
		})
		out[i] = a
	}
	return out, secrets
}

// minBareUser is the shortest user-only userinfo (no password) scrubbed as a
// bare word from free text. A short user name like "backup" is not a secret
// and would mangle the message; a long one is likely a token used as the user.
const minBareUser = 16

// userinfoSecrets returns the userinfo of a URL in arg, and its password half,
// in raw, percent-decoded and percent-encoded forms, so a child process that
// prints any of those is scrubbed too.
func userinfoSecrets(arg string) []string {
	m := argUserinfo.FindStringSubmatch(arg)
	if m == nil {
		return nil
	}
	ui := m[2]
	var cands []string
	if _, pw, ok := strings.Cut(ui, ":"); ok {
		cands = append(cands, ui, pw)
	} else if len(ui) >= minBareUser {
		cands = append(cands, ui)
	}
	var out []string
	for _, c := range cands {
		q := strconv.Quote(c)
		out = append(out, c, url.PathEscape(c), url.QueryEscape(c), q[1:len(q)-1])
		if dec, err := url.PathUnescape(c); err == nil {
			out = append(out, dec)
		}
	}
	return out
}

// minBareSecret is the shortest secret scrubbed as a bare substring of free
// text. Replacing every "e" for a one-letter password would mangle the message
// and its pattern would reveal the password; URL-form occurrences of a short
// password are still removed by urlUserinfo.
const minBareSecret = 4

// scrub removes URL userinfo and every known secret from s. Secrets are
// replaced longest first so a secret that contains another is removed whole.
func scrub(s string, secrets []string) string {
	s = urlUserinfo.ReplaceAllString(s, "${1}"+redacted+"@")
	sorted := make([]string, 0, len(secrets))
	for _, v := range secrets {
		if len(v) < minBareSecret {
			continue
		}
		// Tools often echo values Go-quoted (rclone prints the remote with
		// %q), which escapes '\' and '"'; scrub that form too.
		q := strconv.Quote(v)
		sorted = append(sorted, v, q[1:len(q)-1])
	}
	sort.Slice(sorted, func(i, j int) bool { return len(sorted[i]) > len(sorted[j]) })
	for _, v := range sorted {
		s = strings.ReplaceAll(s, v, redacted)
	}
	return s
}

// redactedRunError builds the error for a failed command. The command line
// can carry credentials (a restic repository URL with user:password, a
// --password value) and these errors are logged, so it redacts them
// (redactArgs), and scrubs the same secrets from stderr in case the child
// process echoed them back.
//
// It is the one place a command line reaches an error, and returns a single
// value on purpose: CodeQL's go/clear-text-logging treats a call whose name
// contains "redact" as a barrier (HeuristicNames.notSensitive), which only
// stops flow when the call's result is the value used. That query has no
// models-as-data barrier hook, so this is how the redaction is made visible
// to it.
func redactedRunError(name string, args []string, err error) error {
	shownArgs, secrets := redactArgs(args)
	// A secret can also appear inside another argument (an inline
	// script, a second URL); scrub the joined line with all of them.
	shown := scrub(strings.Join(shownArgs, " "), secrets)
	var stderr string
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		stderr = scrub(strings.TrimSpace(string(ee.Stderr)), secrets)
		// The wrapped ExitError would still hold the raw stderr for
		// anyone who unwraps it; drop that copy.
		ee.Stderr = nil
	}
	if stderr != "" {
		return fmt.Errorf("%s %s: %w — %s", name, shown, err, stderr)
	}
	return fmt.Errorf("%s %s: %w", name, shown, err)
}
