package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func diunPost(h http.Handler, hdr map[string]string) int {
	req := httptest.NewRequest(http.MethodPost, "/api/v1/webhooks/diun", strings.NewReader("{}"))
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code
}

// A token-less, HMAC-less DIUN webhook on an authenticated API must sit
// behind the API authenticator (fail closed). "{}" has no image, so a request
// that passes auth is answered 400, never 401.
func TestDIUN_TokenlessFallsBackToAPIAuth(t *testing.T) {
	h := &DIUNHandler{Auth: BearerAuth{Token: "api-bearer-marker"}}
	if got := diunPost(h, nil); got != http.StatusUnauthorized {
		t.Fatalf("unauthenticated POST = %d, want 401", got)
	}
	if got := diunPost(h, map[string]string{"Authorization": "Bearer wrong-marker"}); got != http.StatusUnauthorized {
		t.Fatalf("wrong bearer = %d, want 401", got)
	}
	if got := diunPost(h, map[string]string{"Authorization": "Bearer api-bearer-marker"}); got != http.StatusBadRequest {
		t.Fatalf("bearer POST = %d, want 400 (past auth)", got)
	}
}

// An anonymous API keeps the webhook reachable (the listener-level
// enforceAnonymousBinding rule is what restricts it).
func TestDIUN_TokenlessAnonymousAPIStaysOpen(t *testing.T) {
	h := &DIUNHandler{Auth: AnonymousAuth{}}
	if got := diunPost(h, nil); got != http.StatusBadRequest {
		t.Fatalf("anonymous POST = %d, want 400 (past auth)", got)
	}
}

// With its own token the webhook keeps using it, independent of the API auth.
func TestDIUN_OwnTokenStillWorksUnderBearerAPI(t *testing.T) {
	h := &DIUNHandler{Token: "diun-token-marker", Auth: BearerAuth{Token: "api-bearer-marker"}}
	if got := diunPost(h, map[string]string{"Authorization": "Bearer api-bearer-marker"}); got != http.StatusUnauthorized {
		t.Fatalf("API bearer must not open a token-protected DIUN: %d", got)
	}
	if got := diunPost(h, map[string]string{"X-Bulwark-Token": "diun-token-marker"}); got != http.StatusBadRequest {
		t.Fatalf("diun token POST = %d, want 400 (past auth)", got)
	}
}
