package verify

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/maethrillian-mysterium/bulwark/pkg/types"
)

func TestParseBreakGlass(t *testing.T) {
	now := time.Date(2026, 7, 6, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name    string
		labels  map[string]string
		wantOK  bool
		wantExp bool
		wantNoE bool
	}{
		{"none", nil, false, false, false},
		{"empty reason", map[string]string{LabelBreakGlass: "  "}, false, false, false},
		// U10c: break-glass must expire; a reason alone is not honoured.
		{"reason only", map[string]string{LabelBreakGlass: "vendor not signed"}, false, false, true},
		{"blank expiry", map[string]string{LabelBreakGlass: "r", LabelBreakGlassExpires: "  "}, false, false, true},
		{"expiry only", map[string]string{LabelBreakGlassExpires: "2026-07-06T18:00:00Z"}, false, false, false},
		{"future expiry", map[string]string{LabelBreakGlass: "r", LabelBreakGlassExpires: "2026-07-06T18:00:00Z"}, true, false, false},
		{"expiry is now", map[string]string{LabelBreakGlass: "r", LabelBreakGlassExpires: "2026-07-06T12:00:00Z"}, false, true, false},
		{"past expiry", map[string]string{LabelBreakGlass: "r", LabelBreakGlassExpires: "2026-07-06T06:00:00Z"}, false, true, false},
		{"bad expiry", map[string]string{LabelBreakGlass: "r", LabelBreakGlassExpires: "not-a-time"}, false, true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bg, ok := parseBreakGlass(tc.labels, now)
			if ok != tc.wantOK {
				t.Fatalf("ok=%v want %v", ok, tc.wantOK)
			}
			if bg.Expired != tc.wantExp {
				t.Fatalf("expired=%v want %v", bg.Expired, tc.wantExp)
			}
			if bg.NoExpiry != tc.wantNoE {
				t.Fatalf("noExpiry=%v want %v", bg.NoExpiry, tc.wantNoE)
			}
		})
	}
}

// U10c: "must expire" is not satisfied nominally by a far-future date.
func TestParseBreakGlass_ExpiryBeyondWindowRefused(t *testing.T) {
	now := time.Date(2026, 7, 6, 12, 0, 0, 0, time.UTC)
	within := now.Add(types.MaxBreakGlassWindow - time.Minute).Format(time.RFC3339)
	beyond := now.Add(types.MaxBreakGlassWindow + time.Minute).Format(time.RFC3339)
	if _, ok := parseBreakGlass(map[string]string{LabelBreakGlass: "r", LabelBreakGlassExpires: within}, now); !ok {
		t.Fatal("an expiry inside the window must be honoured")
	}
	bg, ok := parseBreakGlass(map[string]string{LabelBreakGlass: "r", LabelBreakGlassExpires: beyond}, now)
	if ok || !bg.TooFar {
		t.Fatalf("an expiry beyond the window must be refused: ok=%v %+v", ok, bg)
	}
	g := Gate{Policy: Policy{Enabled: true, Signature: sigBlockPolicy()}, Signature: untrustedVerifier(), Now: func() time.Time { return now }}
	v := g.Evaluate(context.Background(), Input{PinnedRef: "repo@sha256:abc", Labels: map[string]string{LabelBreakGlass: "r", LabelBreakGlassExpires: "2999-01-01T00:00:00Z"}})
	if v.Decision != DecisionBlock || !strings.Contains(strings.Join(v.Reasons, ";"), "days ahead") {
		t.Fatalf("far-future break-glass must block with a reason: %s %v", v.Decision, v.Reasons)
	}
}
