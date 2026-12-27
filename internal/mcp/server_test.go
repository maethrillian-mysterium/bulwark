package mcp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/goleak"
)

func TestMain(m *testing.M) { goleak.VerifyTestMain(m) }

var testToken = strings.Repeat("t0", 20)

// fakeSource serves canned data; nil errors mean success.
type fakeSource struct {
	scan      *Scan
	scans     []Scan
	decisions []Decision
	holds     []Hold
	failure   *Failure
	audit     AuditLog

	scanErr, decisionErr, holdErr, failureErr error
}

func (f *fakeSource) Latest(context.Context) (*Scan, error) {
	if f.scanErr != nil {
		return nil, f.scanErr
	}
	if f.scan == nil {
		return nil, ErrNotFound
	}
	return f.scan, nil
}

func (f *fakeSource) Scan(_ context.Context, id string) (*Scan, error) {
	if f.scan == nil || f.scan.ID != id {
		return nil, ErrNotFound
	}
	return f.scan, nil
}
func (f *fakeSource) Scans(_ context.Context, offset, limit int) ([]Scan, int, error) {
	start := min(offset, len(f.scans))
	return f.scans[start:min(start+limit, len(f.scans))], len(f.scans), nil
}
func (f *fakeSource) Decisions(context.Context) ([]Decision, error) {
	return f.decisions, f.decisionErr
}
func (f *fakeSource) Holds(context.Context, Entry) ([]Hold, error) { return f.holds, f.holdErr }
func (f *fakeSource) Failure(context.Context, string) (*Failure, error) {
	return f.failure, f.failureErr
}
func (f *fakeSource) Audit(context.Context) (AuditLog, error) { return f.audit, nil }

type fakeDrySource struct {
	fakeSource
	run *DryRun
}

func (f *fakeDrySource) DryRun(context.Context) (*DryRun, error) { return f.run, nil }

func newHandler(t *testing.T, src Source) http.Handler {
	t.Helper()
	h, err := New(src, Options{Token: testToken, Version: "v-test", Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// post sends body with the default legacy headers, changed by edit.
func post(h http.Handler, body string, edit func(*http.Request)) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, Path, strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+testToken)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "application/json, text/event-stream")
	if edit != nil {
		edit(r)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

type rpcReply struct {
	ID     json.RawMessage `json:"id"`
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Code    int             `json:"code"`
		Message string          `json:"message"`
		Data    json.RawMessage `json:"data"`
	} `json:"error"`
}

func reply(t *testing.T, w *httptest.ResponseRecorder) rpcReply {
	t.Helper()
	var r rpcReply
	if err := json.Unmarshal(w.Body.Bytes(), &r); err != nil {
		t.Fatalf("HTTP %d, not JSON-RPC: %q", w.Code, w.Body.String())
	}
	return r
}

// callTool calls a tool over HTTP and returns its text and isError.
func callTool(t *testing.T, h http.Handler, name, args string) (string, bool) {
	t.Helper()
	r := reply(t, post(h, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"`+name+`","arguments":`+args+`}}`, nil))
	if r.Error != nil {
		t.Fatalf("%s: rpc error %+v", name, r.Error)
	}
	var res struct {
		Content []struct{ Type, Text string }
		IsError bool
	}
	if err := json.Unmarshal(r.Result, &res); err != nil || len(res.Content) != 1 || res.Content[0].Type != "text" {
		t.Fatalf("%s: bad result %s (%v)", name, r.Result, err)
	}
	return res.Content[0].Text, res.IsError
}

func modernBody(method, extra string) string {
	return `{"jsonrpc":"2.0","id":7,"method":"` + method + `","params":{` + extra +
		`"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`
}

func modernHeaders(method, name string) func(*http.Request) {
	return func(r *http.Request) {
		r.Header.Set("MCP-Protocol-Version", "2026-07-28")
		r.Header.Set("Mcp-Method", method)
		if name != "" {
			r.Header.Set("Mcp-Name", name)
		}
	}
}

func TestNew_RefusesWeakSetup(t *testing.T) {
	if _, err := New(nil, Options{Token: testToken}); err == nil {
		t.Error("nil source accepted")
	}
	for _, tok := range []string{"", strings.Repeat("x", MinTokenLen-1)} {
		if _, err := New(&fakeSource{}, Options{Token: tok}); err == nil {
			t.Errorf("token of %d characters accepted", len(tok))
		}
	}
	if _, err := New(&fakeSource{}, Options{Token: testToken}); err != nil {
		t.Errorf("valid setup refused: %v", err)
	}
}

func TestHTTP_Refusals(t *testing.T) {
	h := newHandler(t, &fakeSource{})
	const ping = `{"jsonrpc":"2.0","id":1,"method":"ping"}`
	set := func(k, v string) func(*http.Request) { return func(r *http.Request) { r.Header.Set(k, v) } }
	cases := []struct {
		name string
		body string
		edit func(*http.Request)
		want int
	}{
		{"ok", ping, nil, 200},
		{"scheme is case-insensitive", ping, set("Authorization", "bearer "+testToken), 200},
		{"no token", ping, func(r *http.Request) { r.Header.Del("Authorization") }, 401},
		{"wrong token", ping, set("Authorization", "Bearer "+strings.Repeat("x", 40)), 401},
		{"token prefix", ping, set("Authorization", "Bearer "+testToken[:39]), 401},
		{"basic scheme", ping, set("Authorization", "Basic "+testToken), 401},
		{"bare token", ping, set("Authorization", testToken), 401},
		{"two authorization headers", ping, func(r *http.Request) { r.Header.Add("Authorization", "Bearer "+testToken) }, 401},
		{"token in the query only", ping, func(r *http.Request) {
			r.Header.Del("Authorization")
			r.URL.RawQuery = "access_token=" + testToken
		}, 401},
		{"browser origin", ping, set("Origin", "http://localhost:8090"), 403},
		{"null origin", ping, set("Origin", "null"), 403},
		{"empty origin", ping, set("Origin", ""), 403},
		{"form post", ping, set("Content-Type", "text/plain"), 415},
		{"no content type", ping, func(r *http.Request) { r.Header.Del("Content-Type") }, 415},
		{"charset is fine", ping, set("Content-Type", "application/json; charset=utf-8"), 200},
		{"GET stream", ping, func(r *http.Request) { r.Method = http.MethodGet }, 405},
		{"DELETE session", ping, func(r *http.Request) { r.Method = http.MethodDelete }, 405},
		{"body too large", `{"pad":"` + strings.Repeat("x", maxBody) + `"}`, nil, 413},
	}
	for _, c := range cases {
		if w := post(h, c.body, c.edit); w.Code != c.want {
			t.Errorf("%s: HTTP %d, want %d (%s)", c.name, w.Code, c.want, w.Body.String())
		}
	}

	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if w.Code != 200 || strings.TrimSpace(w.Body.String()) != `{"status":"ok"}` {
		t.Errorf("healthz: %d %q", w.Code, w.Body.String())
	}
}

func TestProtocol_MalformedMessages(t *testing.T) {
	h := newHandler(t, &fakeSource{})
	cases := []struct {
		name, body string
		status     int
		code       int
	}{
		{"not JSON", `{`, 400, codeParse},
		{"batch", ` [{"jsonrpc":"2.0","id":1,"method":"ping"}]`, 400, codeInvalidRequest},
		{"scalar", `7`, 400, codeInvalidRequest},
		{"wrong version", `{"jsonrpc":"1.0","id":1,"method":"ping"}`, 400, codeInvalidRequest},
		{"no method", `{"jsonrpc":"2.0","id":1}`, 400, codeInvalidRequest},
		{"null id", `{"jsonrpc":"2.0","id":null,"method":"ping"}`, 400, codeInvalidRequest},
		{"fractional id", `{"jsonrpc":"2.0","id":1.5,"method":"ping"}`, 400, codeInvalidRequest},
		{"object id", `{"jsonrpc":"2.0","id":{},"method":"ping"}`, 400, codeInvalidRequest},
		{"array params", `{"jsonrpc":"2.0","id":1,"method":"ping","params":[1]}`, 400, codeInvalidParams},
		{"unknown method", `{"jsonrpc":"2.0","id":1,"method":"resources/list"}`, 200, codeMethodNotFound},
		{"unknown tool", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"bulwark_approve"}}`, 200, codeInvalidParams},
	}
	for _, c := range cases {
		w := post(h, c.body, nil)
		r := reply(t, w)
		if w.Code != c.status || r.Error == nil || r.Error.Code != c.code {
			t.Errorf("%s: HTTP %d, %+v; want %d, code %d", c.name, w.Code, r.Error, c.status, c.code)
		}
	}
}

func TestProtocol_LegacyHandshake(t *testing.T) {
	h := newHandler(t, &fakeSource{})
	for asked, want := range map[string]string{
		"2025-11-25": "2025-11-25", "2025-06-18": "2025-06-18",
		"2025-03-26": latestLegacy, "2024-11-05": latestLegacy, "2099-01-01": latestLegacy, "": latestLegacy,
	} {
		w := post(h, `{"jsonrpc":"2.0","id":"a","method":"initialize","params":{"protocolVersion":"`+asked+`","capabilities":{},"clientInfo":{"name":"c","version":"1"}}}`, nil)
		var res struct {
			ProtocolVersion string
			Capabilities    map[string]any
			ServerInfo      struct{ Name, Version string }
		}
		r := reply(t, w)
		if err := json.Unmarshal(r.Result, &res); err != nil {
			t.Fatal(err)
		}
		if w.Code != 200 || string(r.ID) != `"a"` || res.ProtocolVersion != want || res.ServerInfo.Name != "bulwark" || res.ServerInfo.Version != "v-test" {
			t.Errorf("asked %q: %d %s", asked, w.Code, w.Body.String())
		}
		if _, ok := res.Capabilities["tools"]; !ok || len(res.Capabilities) != 1 {
			t.Errorf("capabilities = %v, want tools only", res.Capabilities)
		}
	}
	if w := post(h, `{"jsonrpc":"2.0","method":"notifications/initialized"}`, nil); w.Code != http.StatusAccepted || w.Body.Len() != 0 {
		t.Errorf("notification: %d %q, want an empty 202", w.Code, w.Body.String())
	}
	// Later requests carry the negotiated version in a header.
	w := post(h, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`, func(r *http.Request) { r.Header.Set("MCP-Protocol-Version", "2025-06-18") })
	if r := reply(t, w); r.Error != nil || strings.Contains(string(r.Result), "resultType") {
		t.Errorf("legacy tools/list: %s", w.Body.String())
	}
	w = post(h, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`, func(r *http.Request) { r.Header.Set("MCP-Protocol-Version", "1999-01-01") })
	if r := reply(t, w); w.Code != 400 || r.Error == nil || r.Error.Code != codeBadVersion {
		t.Errorf("unknown version header: %d %s", w.Code, w.Body.String())
	}
}

func TestProtocol_Modern(t *testing.T) {
	h := newHandler(t, &fakeSource{scan: &Scan{ID: "s1"}})

	w := post(h, modernBody("server/discover", ""), modernHeaders("server/discover", ""))
	var d struct {
		SupportedVersions []string
		Capabilities      map[string]any
		ResultType        string
		TTLMs             *int
		CacheScope        string
		Meta              map[string]any `json:"_meta"`
	}
	if err := json.Unmarshal(reply(t, w).Result, &d); err != nil {
		t.Fatal(err)
	}
	if w.Code != 200 || d.ResultType != "complete" || d.TTLMs == nil || d.CacheScope != "private" || d.SupportedVersions[0] != modernVersion || len(d.Capabilities) != 1 || d.Meta[metaServerInfo] == nil {
		t.Errorf("discover: %d %s", w.Code, w.Body.String())
	}

	w = post(h, modernBody("tools/list", ""), modernHeaders("tools/list", ""))
	if s := w.Body.String(); w.Code != 200 || !strings.Contains(s, `"ttlMs"`) || !strings.Contains(s, `"resultType":"complete"`) {
		t.Errorf("tools/list: %d %s", w.Code, s)
	}

	call := modernBody("tools/call", `"name":"bulwark_list_containers",`)
	if w = post(h, call, modernHeaders("tools/call", ToolListContainers)); w.Code != 200 || reply(t, w).Error != nil {
		t.Errorf("tools/call: %d %s", w.Code, w.Body.String())
	}
	b64 := "=?base64?" + base64.StdEncoding.EncodeToString([]byte(ToolListContainers)) + "?="
	if w = post(h, call, modernHeaders("tools/call", b64)); w.Code != 200 || reply(t, w).Error != nil {
		t.Errorf("base64 Mcp-Name: %d %s", w.Code, w.Body.String())
	}

	list := modernBody("tools/list", "")
	drop := func(k string) func(*http.Request) {
		return func(r *http.Request) { modernHeaders("tools/list", "")(r); r.Header.Del(k) }
	}
	bad := []struct {
		name, body string
		edit       func(*http.Request)
		status     int
		code       int
	}{
		{"no version header", list, drop("MCP-Protocol-Version"), 400, codeHeaderMismatch},
		{"version header differs", list, func(r *http.Request) {
			modernHeaders("tools/list", "")(r)
			r.Header.Set("MCP-Protocol-Version", "2025-11-25")
		}, 400, codeHeaderMismatch},
		{"no method header", list, drop("Mcp-Method"), 400, codeHeaderMismatch},
		{"method header differs", list, modernHeaders("server/discover", ""), 400, codeHeaderMismatch},
		{"no name header", call, modernHeaders("tools/call", ""), 400, codeHeaderMismatch},
		{"name header differs", call, modernHeaders("tools/call", ToolListScans), 400, codeHeaderMismatch},
		{"broken base64 name", call, modernHeaders("tools/call", "=?base64?!!?="), 400, codeHeaderMismatch},
		{"unterminated base64 name", call, modernHeaders("tools/call", "=?base64?YQ=="), 400, codeHeaderMismatch},
		{"no meta", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, modernHeaders("tools/list", ""), 400, codeInvalidParams},
		{"no capabilities", strings.Replace(list, `"io.modelcontextprotocol/clientCapabilities":{}`, `"x":1`, 1), modernHeaders("tools/list", ""), 400, codeInvalidParams},
		{"version not a string", strings.Replace(list, `"2026-07-28"`, `7`, 1), modernHeaders("tools/list", ""), 400, codeInvalidParams},
		{"initialize", modernBody("initialize", ""), modernHeaders("initialize", ""), 404, codeMethodNotFound},
		{"ping", modernBody("ping", ""), modernHeaders("ping", ""), 404, codeMethodNotFound},
		{"unsupported version", strings.Replace(list, "2026-07-28", "2099-01-01", 1), func(r *http.Request) {
			modernHeaders("tools/list", "")(r)
			r.Header.Set("MCP-Protocol-Version", "2099-01-01")
		}, 400, codeBadVersion},
	}
	for _, c := range bad {
		w := post(h, c.body, c.edit)
		r := reply(t, w)
		if w.Code != c.status || r.Error == nil || r.Error.Code != c.code {
			t.Errorf("%s: HTTP %d %s; want %d, code %d", c.name, w.Code, w.Body.String(), c.status, c.code)
		}
		if c.code == codeBadVersion && !strings.Contains(string(r.Error.Data), modernVersion) {
			t.Errorf("%s: error does not list supported versions: %s", c.name, r.Error.Data)
		}
	}
}

// The internal cause of a failure names paths and hosts: it is for the log.
func TestCall_InternalErrorsStayInTheLog(t *testing.T) {
	var log strings.Builder
	h, err := New(&fakeSource{scanErr: errors.New("open /srv/private/history: denied")},
		Options{Token: testToken, Logger: slog.New(slog.NewTextHandler(&log, nil))})
	if err != nil {
		t.Fatal(err)
	}
	text, isErr := callTool(t, h, ToolListContainers, `{}`)
	if !isErr || strings.Contains(text, "/srv/private") {
		t.Errorf("answer = %q, isError %v", text, isErr)
	}
	if !strings.Contains(log.String(), "/srv/private/history") {
		t.Errorf("cause not logged: %s", log.String())
	}
	if strings.Contains(log.String(), testToken) {
		t.Error("the token reached the log")
	}
}

func TestCall_CleansWhatPublishersWrote(t *testing.T) {
	// Split so secret scanners do not take the literals for keys.
	cred := "hunter" + "2hunter2"
	src := &fakeSource{scan: &Scan{ID: "s1", FinishedAt: time.Unix(0, 0), Entries: []Entry{{
		Container: "web", Image: "example.com/web:1", CurrentDigest: "a", CandidateDigest: "b", UpdateAvailable: true, Risk: "review",
		Rationale: "zero\u200bwidth \u202ebidi \x1b[31mred\x1b[0m https://bob:" + cred + "@example.com/x Authorization: Bearer " + cred + " pass" + "word=" + cred + " " + strings.Repeat("é", 5000),
	}}}}
	text, isErr := callTool(t, newHandler(t, src), ToolExplain, `{"container":"web"}`)
	if isErr {
		t.Fatal(text)
	}
	for _, banned := range []string{cred, "\u200b", "\u202e", "\x1b", `\u001b`} {
		if strings.Contains(text, banned) {
			t.Errorf("answer contains %q", banned)
		}
	}
	if !strings.Contains(text, "zerowidth bidi") || !strings.Contains(text, "[truncated]") || strings.Count(text, "é") > maxText {
		t.Errorf("answer not cleaned as expected: %.300s", text)
	}
	if !strings.Contains(src.scan.Entries[0].Rationale, "\u200b") {
		t.Error("cleaning changed the source's own data, which other requests share")
	}
}

func TestCleanText(t *testing.T) {
	x := strings.Repeat("a1B2", 10) // built up, so secret scanners stay quiet
	for in, want := range map[string]string{
		// Masked.
		"gh" + "p_" + x: "***",
		"https://hooks.slack.com/services/T0/B0/x":                  "https://hooks.slack.com/***",
		"Authorization: token " + x + " end":                        "Authorization: *** end",
		"Basic " + x:                                                "Basic ***",
		"api_" + "key=" + x + "&b=1":                                "api_key=***&b=1",
		`{"pass` + `word":"` + x + `"}`:                             `{"password":"***"}`,
		"tok" + "en: " + x:                                          "token: ***",
		"https://e.example/x?X-Amz-Signature=" + x:                  "https://e.example/x?X-Amz-Signature=***",
		"open /srv/private/data/first-seen.json: permission denied": "open [path]: permission denied",
		`{\"pass` + `word\":\"` + x + `\"}`:                         `{\"password\":\"***"}`,
		"X-Registry-Auth: " + x:                                     "X-Registry-Auth: ***",
		"dckr_" + "pat_" + x:                                        "***",
		"`/hooks/x.sh` [/a/b]":                                      "`[path]` [[path]]",
		"example.com/authorization:1.2.3":                           "example.com/authorization:1.2.3",
		"hook /hooks/x.sh failed":                                   "hook [path] failed",
		"unix:///var/run/docker.sock":                               "unix:///var/run/docker.sock",
		// Left alone: the trust gate's reasons, images, URLs, names.
		"signature: untrusted or unsigned":           "signature: untrusted or unsigned",
		"signature: trusted":                         "signature: trusted",
		"signature: unable to verify (no tool)":      "signature: unable to verify (no tool)",
		"ghcr.io/me/secret:v2":                       "ghcr.io/me/secret:v2",
		"example.com/x/token:1.2.3@sha256:abc":       "example.com/x/token:1.2.3@sha256:abc",
		"https://github.com/o/r/releases/tag/v1.2.3": "https://github.com/o/r/releases/tag/v1.2.3",
		"/web":        "/web",
		"linux/amd64": "linux/amd64",
	} {
		if got := cleanText(in); got != want {
			t.Errorf("cleanText(%.60q) = %q, want %q", in, got, want)
		}
	}
}

// Agents call tools in parallel; the recorded data is decoded for one at a
// time, so that memory stays bounded.
func TestCall_ReadsOneAtATime(t *testing.T) {
	src := &slowSource{}
	h := newHandler(t, src)
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() {
			post(h, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"bulwark_list_audit_events"}}`, nil)
		})
	}
	wg.Wait()
	if src.calls != 10 || src.most != 1 {
		t.Errorf("%d calls, %d at once; want 10, 1", src.calls, src.most)
	}

	// A caller that gives up does not wait for its turn.
	s := &Server{reading: make(chan struct{}, 1), tools: buildTools(src), logger: slog.Default()}
	s.reading <- struct{}{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if res, rerr := s.call(ctx, params{Name: ToolListAudit}); rerr != nil || res["isError"] != true {
		t.Errorf("cancelled caller: %v, %v", res, rerr)
	}
}

type slowSource struct {
	fakeSource
	mu               sync.Mutex
	calls, now, most int
}

func (s *slowSource) Audit(context.Context) (AuditLog, error) {
	s.mu.Lock()
	s.calls++
	s.now++
	s.most = max(s.most, s.now)
	s.mu.Unlock()
	time.Sleep(2 * time.Millisecond)
	s.mu.Lock()
	s.now--
	s.mu.Unlock()
	return AuditLog{}, nil
}
