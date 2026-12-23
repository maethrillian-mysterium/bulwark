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

type recGate struct{ refs []string }

func (g *recGate) Evaluate(_ context.Context, in verify.Input) verify.Verdict {
	g.refs = append(g.refs, in.PinnedRef)
	if strings.HasPrefix(in.PinnedRef, "nginx") {
		return verify.Verdict{Decision: verify.DecisionAllow}
	}
	return verify.Verdict{Decision: verify.DecisionBlock}
}

func TestAdmit_StorePinForDifferentImageFailsClosed(t *testing.T) {
	dir := t.TempDir()
	cpath := filepath.Join(dir, "compose.yaml")
	// compose now deploys an attacker image (unpinned tag)
	if err := os.WriteFile(cpath, []byte("services:\n  web:\n    image: evil/miner:latest\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	data := t.TempDir()
	ps := store.OpenPinStore(data)
	if err := ps.Set(capture.StackName(cpath)+"/web", store.PinRecord{Ref: "nginx:1.27", IndexDigest: "sha256:" + strings.Repeat("b", 64)}); err != nil {
		t.Fatal(err)
	}
	g := &recGate{}
	var out, errb bytes.Buffer
	err := cmdAdmitWith([]string{"--pin-mode", "block", "--data-dir", data, cpath}, &out, &errb, g)
	t.Logf("err=%v gate saw=%v\n%s", err, g.refs, out.String())
	if err == nil {
		t.Errorf("BYPASS: admit allowed compose image evil/miner:latest; gate verified %v instead", g.refs)
	}
}

func TestAdmitPinState_StoreRequiresSameImage(t *testing.T) {
	data := t.TempDir()
	ps := store.OpenPinStore(data)
	if err := ps.Set("stk/web", store.PinRecord{Ref: "nginx:1.27", IndexDigest: "sha256:" + strings.Repeat("b", 64)}); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		raw        string
		wantPinned bool
	}{
		{"nginx:1.27", true},
		{"docker.io/library/nginx:1.27", true},
		{"nginx:1.28", false},
		{"evil/miner:latest", false},
		{"${IMG}", false},
	}
	for _, c := range cases {
		pinned, _, src, err := admitPinState(capture.ImageRef{Service: "web", Raw: c.raw, Ref: c.raw}, "stk", ps)
		if err != nil {
			t.Fatal(err)
		}
		if pinned != c.wantPinned || (pinned && src != "store") {
			t.Errorf("%s: pinned=%v src=%q, want pinned=%v", c.raw, pinned, src, c.wantPinned)
		}
	}
}
