package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/maethrillian-mysterium/bulwark/internal/capture"
	"github.com/maethrillian-mysterium/bulwark/internal/store"
	"github.com/maethrillian-mysterium/bulwark/internal/verify"
)

// admitFakeGate implements admit.TrustGate: allow everything (so the test isolates
// the pin-state axis + exit-code behavior without real verifiers).
type admitFakeGate struct{}

func (admitFakeGate) Evaluate(_ context.Context, _ verify.Input) verify.Verdict {
	return verify.Verdict{Decision: verify.DecisionAllow}
}

func writeComposeFile(t *testing.T, dir string) string {
	t.Helper()
	body := "services:\n" +
		"  web:\n" +
		"    image: nginx@sha256:" + strings.Repeat("a", 64) + "\n" +
		"  cache:\n" +
		"    image: redis:7\n"
	p := filepath.Join(dir, "compose.yaml")
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCmdAdmit_PinBlockRefusesUnpinned(t *testing.T) {
	f := writeComposeFile(t, t.TempDir())
	var out, errb bytes.Buffer
	err := cmdAdmitWith([]string{"--pin-mode", "block", f}, &out, &errb, admitFakeGate{})
	if err == nil {
		t.Fatalf("unpinned image under --pin-mode block must return a (non-zero) error; out=%s", out.String())
	}
	if !strings.Contains(out.String(), "BLOCK") || !strings.Contains(out.String(), "UNPINNED") {
		t.Fatalf("report should flag the UNPINNED/BLOCK image:\n%s", out.String())
	}
}

func TestCmdAdmit_PinWarnProceeds(t *testing.T) {
	f := writeComposeFile(t, t.TempDir())
	var out, errb bytes.Buffer
	err := cmdAdmitWith([]string{"--pin-mode", "warn", f}, &out, &errb, admitFakeGate{})
	if err != nil {
		t.Fatalf("warn-mode must proceed (exit 0): %v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "admission: WARN") {
		t.Fatalf("aggregate should be WARN (one unpinned image):\n%s", out.String())
	}
}

func TestCmdAdmit_JSONFormat(t *testing.T) {
	f := writeComposeFile(t, t.TempDir())
	var out, errb bytes.Buffer
	if err := cmdAdmitWith([]string{"--pin-mode", "off", "--format", "json", f}, &out, &errb, admitFakeGate{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "\"decision\": \"allow\"") {
		t.Fatalf("json report missing allow decision:\n%s", out.String())
	}
}

func TestCmdAdmit_NoFile(t *testing.T) {
	var out, errb bytes.Buffer
	if err := cmdAdmitWith(nil, &out, &errb, admitFakeGate{}); err == nil {
		t.Fatal("missing compose file must be an error")
	}
}

func TestCmdAdmit_VarExpandedDigestPinned(t *testing.T) {
	dir := t.TempDir()
	digest := "sha256:" + strings.Repeat("a", 64)
	if err := os.WriteFile(filepath.Join(dir, "compose.yaml"), []byte("services:\n  app:\n    image: nginx@${DIGEST}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("DIGEST="+digest+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	// the admission-gate design Phase 2: the digest arrives via ${VAR}/.env expansion; the compose
	// parser resolves it into r.Ref, so admit reads it as PINNED (source "var") and
	// the allowing trust gate lets the deploy proceed even under block mode.
	err := cmdAdmitWith([]string{"--pin-mode", "block", filepath.Join(dir, "compose.yaml")}, &out, &errb, admitFakeGate{})
	if err != nil {
		t.Fatalf("var-expanded digest must read as PINNED in Phase 2 (no block): %v\n%s", err, out.String())
	}
	if strings.Contains(out.String(), "UNPINNED") || !strings.Contains(out.String(), "pinned(var)") {
		t.Fatalf("expected pinned(var), not UNPINNED:\n%s", out.String())
	}
}

func TestCmdAdmit_PinStoreKeyMatchesCapture(t *testing.T) {
	dir := t.TempDir()
	cpath := filepath.Join(dir, "compose.yaml")
	if err := os.WriteFile(cpath, []byte("services:\n  cache:\n    image: redis:7\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Record a pin the way `bulwark capture` does: key = StackName(path)/service.
	data := t.TempDir()
	ps := store.OpenPinStore(data)
	if err := ps.Set(capture.StackName(cpath)+"/cache", store.PinRecord{Ref: "redis:7", IndexDigest: "sha256:" + strings.Repeat("b", 64)}); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	// With the correct (stackName) key derivation the tag-only image resolves as
	// PINNED from the store, so block mode does not refuse it.
	if err := cmdAdmitWith([]string{"--pin-mode", "block", "--data-dir", data, cpath}, &out, &errb, admitFakeGate{}); err != nil {
		t.Fatalf("pin-store hit should make the image pinned (no block): %v\n%s", err, out.String())
	}
	if strings.Contains(out.String(), "UNPINNED") {
		t.Fatalf("pin-store keyed image must not read as UNPINNED:\n%s", out.String())
	}
}

func TestCmdAdmit_VarExpandedTagStaysUnpinned(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "compose.yaml"), []byte("services:\n  app:\n    image: nginx:${TAG}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("TAG=1.27\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	// A var that expands to a TAG (not a digest) has no @sha256: — still UNPINNED.
	err := cmdAdmitWith([]string{"--pin-mode", "block", filepath.Join(dir, "compose.yaml")}, &out, &errb, admitFakeGate{})
	if err == nil || !strings.Contains(out.String(), "UNPINNED") {
		t.Fatalf("var-expanded TAG (no digest) must stay UNPINNED:\nerr=%v\n%s", err, out.String())
	}
}

func TestCmdAdmit_UnresolvedVarUnpinned(t *testing.T) {
	dir := t.TempDir()
	// no .env -> ${DIGEST} unresolved -> no digest -> UNPINNED (safe direction).
	if err := os.WriteFile(filepath.Join(dir, "compose.yaml"), []byte("services:\n  app:\n    image: nginx@${DIGEST}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	err := cmdAdmitWith([]string{"--pin-mode", "block", filepath.Join(dir, "compose.yaml")}, &out, &errb, admitFakeGate{})
	if err == nil || !strings.Contains(out.String(), "UNPINNED") {
		t.Fatalf("unresolved ${VAR} must read as UNPINNED:\nerr=%v\n%s", err, out.String())
	}
}

func TestCmdAdmit_PinStoreUnresolvedVarBaseRejected(t *testing.T) {
	// #64: the pin store holds a digest but has no captured Ref, and the written
	// ref is an unresolved ${VAR}. The store branch must NOT splice the digest onto
	// the placeholder base (which would yield a malformed "nginx@${DIGEST}@sha256:..."
	// with a doubled @); it rejects, so the image reads UNPINNED (fail-closed under
	// block mode) rather than emitting a confusing pinned reference.
	dir := t.TempDir()
	cpath := filepath.Join(dir, "compose.yaml")
	if err := os.WriteFile(cpath, []byte("services:\n  app:\n    image: nginx@${DIGEST}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	data := t.TempDir()
	ps := store.OpenPinStore(data)
	// Degenerate record: digest present, Ref empty.
	if err := ps.Set(capture.StackName(cpath)+"/app", store.PinRecord{IndexDigest: "sha256:" + strings.Repeat("c", 64)}); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	err := cmdAdmitWith([]string{"--pin-mode", "block", "--data-dir", data, cpath}, &out, &errb, admitFakeGate{})
	if err == nil || !strings.Contains(out.String(), "UNPINNED") {
		t.Fatalf("unresolved-var base with store digest must reject to UNPINNED:\nerr=%v\n%s", err, out.String())
	}
	if strings.Contains(out.String(), "${DIGEST}@sha256") || strings.Contains(out.String(), "@sha256:cccc") {
		t.Fatalf("must not emit a malformed doubled-@ pinned reference:\n%s", out.String())
	}
}

func TestComposeStorePin_FailsClosed(t *testing.T) {
	good := "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	cases := []struct {
		name    string
		base    string
		digest  string
		wantOK  bool
		wantRef string
	}{
		{"clean tag ref", "redis:7", good, true, "redis:7@" + good},
		{"clean repo ref", "docker.io/library/nginx:1.27", good, true, "docker.io/library/nginx:1.27@" + good},
		{"bare $VAR base", "nginx@$DIGEST", good, false, ""},
		{"braced ${VAR} base", "nginx@${DIGEST}", good, false, ""},
		{"bare $VAR in tag", "nginx:$TAG", good, false, ""},
		{"base already has @ (doubled)", "nginx@sha256:short", good, false, ""},
		{"base already digest-pinned", "nginx@" + good, good, false, ""},
		{"malformed stored digest", "redis:7", "sha256:short", false, ""},
		{"empty stored digest", "redis:7", "", false, ""},
		{"unparseable base", "not a ref!!", good, false, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ref, ok := composeStorePin(tc.base, tc.digest)
			if ok != tc.wantOK {
				t.Fatalf("composeStorePin(%q,%q) ok=%v, want %v (ref=%q)", tc.base, tc.digest, ok, tc.wantOK, ref)
			}
			if ok && ref != tc.wantRef {
				t.Fatalf("ref=%q, want %q", ref, tc.wantRef)
			}
			if !ok && ref != "" {
				t.Fatalf("fail-closed must return empty ref, got %q", ref)
			}
		})
	}
}

func TestAdmitPinState_BareVarBaseFailsClosed(t *testing.T) {
	// #67: a bare $VAR in the written ref (no braces) with a store digest and
	// no captured Ref must NOT compose a doubled-@ ref reported as pinned.
	ps := store.OpenPinStore(t.TempDir())
	if err := ps.Set("stack/app", store.PinRecord{IndexDigest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}); err != nil {
		t.Fatal(err)
	}
	pinned, ref, src, err := admitPinState(
		capture.ImageRef{Service: "app", Raw: "nginx@$DIGEST", Ref: "nginx@$DIGEST"}, "stack", ps)
	if err != nil {
		t.Fatalf("unexpected pin-store error: %v", err)
	}
	if pinned {
		t.Fatalf("bare-$VAR base must fail closed (unpinned), got pinned=true ref=%q src=%q", ref, src)
	}
	if strings.Contains(ref, "@sha256:") && strings.Contains(ref, "$") {
		t.Fatalf("must not emit a doubled-@/placeholder ref: %q", ref)
	}
}

// Review H3c: a reconcile candidate is a proposal, not a pin.
func TestCmdAdmit_CandidatePinCountsAsUnpinned(t *testing.T) {
	dir := t.TempDir()
	cpath := filepath.Join(dir, "compose.yaml")
	if err := os.WriteFile(cpath, []byte("services:\n  cache:\n    image: redis:7\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	data := t.TempDir()
	ps := store.OpenPinStore(data)
	rec := store.PinRecord{Ref: "redis:7", IndexDigest: "sha256:" + strings.Repeat("b", 64), CanaryState: store.CanaryCandidate, Proposed: true}
	if err := ps.Set(capture.StackName(cpath)+"/cache", rec); err != nil {
		t.Fatal(err)
	}
	pinned, _, _, err := admitPinState(capture.ImageRef{Raw: "redis:7", Ref: "redis:7", Service: "cache"}, capture.StackName(cpath), ps)
	if err != nil || pinned {
		t.Fatalf("a proposed candidate must read as unpinned, got pinned=%v err=%v", pinned, err)
	}
	// A captured pin (capture --apply: candidate, not proposed) IS pinned, as
	// is a legacy record that predates the proposed field.
	rec.Proposed = false
	if err := ps.Set(capture.StackName(cpath)+"/cache", rec); err != nil {
		t.Fatal(err)
	}
	if pinned, _, src, _ := admitPinState(capture.ImageRef{Raw: "redis:7", Ref: "redis:7", Service: "cache"}, capture.StackName(cpath), ps); !pinned || src != "store" {
		t.Fatalf("a captured candidate is pinned, got pinned=%v src=%q", pinned, src)
	}
	rec.Proposed = true
	rec.CanaryState = store.CanaryPromoted
	if err := ps.Set(capture.StackName(cpath)+"/cache", rec); err != nil {
		t.Fatal(err)
	}
	if pinned, _, src, _ := admitPinState(capture.ImageRef{Raw: "redis:7", Ref: "redis:7", Service: "cache"}, capture.StackName(cpath), ps); !pinned || src != "store" {
		t.Fatalf("a promoted pin still counts, got pinned=%v src=%q", pinned, src)
	}
}

// A non-sha256 or malformed "@" digest in compose is not a pin bulwark can
// attest; a store record for the service must not stand in for it.
func TestAdmitPinState_NonCanonicalAtDigestReadsUnpinned(t *testing.T) {
	ps := store.OpenPinStore(t.TempDir())
	if err := ps.Set("stack/web", store.PinRecord{Ref: "redis:7", IndexDigest: "sha256:" + strings.Repeat("a", 64)}); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{
		"redis:7@sha512:" + strings.Repeat("a", 128),
		"redis:7@sha256:abc",
		"redis:7@",
	} {
		pinned, _, src, err := admitPinState(capture.ImageRef{Service: "web", Raw: raw, Ref: raw}, "stack", ps)
		if err != nil {
			t.Fatal(err)
		}
		if pinned {
			t.Errorf("%q must read unpinned, got pinned (src %q)", raw, src)
		}
	}
}

// A legacy record with no Ref cannot be matched to compose, so evil/miner:latest
// with a stored digest must not read as pinned.
func TestAdmitPinState_EmptyRecordRefReadsUnpinned(t *testing.T) {
	ps := store.OpenPinStore(t.TempDir())
	if err := ps.Set("stack/web", store.PinRecord{IndexDigest: "sha256:" + strings.Repeat("a", 64)}); err != nil {
		t.Fatal(err)
	}
	pinned, _, src, err := admitPinState(capture.ImageRef{Service: "web", Raw: "evil/miner:latest", Ref: "evil/miner:latest"}, "stack", ps)
	if err != nil {
		t.Fatal(err)
	}
	if pinned {
		t.Fatalf("a record without a ref must read unpinned, got pinned (src %q)", src)
	}
}
