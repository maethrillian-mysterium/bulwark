package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/config"
	"github.com/maethrillian-mysterium/bulwark/internal/configstore"
	"github.com/maethrillian-mysterium/bulwark/internal/mcp"
	"github.com/maethrillian-mysterium/bulwark/internal/mcpsource"
	"github.com/maethrillian-mysterium/bulwark/internal/scanner"
	"github.com/maethrillian-mysterium/bulwark/internal/store"
	"github.com/maethrillian-mysterium/bulwark/pkg/types"
)

const (
	mcpOldDigest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	mcpNewDigest = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

func mcpTestToken() string { return strings.Repeat("m1", 20) }

// clearMCPEnv makes the tests independent of the developer's environment.
func clearMCPEnv(t *testing.T) {
	t.Helper()
	for _, n := range []string{mcpTokenEnv, "BULWARK_API_TOKEN", "BULWARK_DIUN_TOKEN", "BULWARK_GITHUB_TOKEN", "BULWARK_DATA_DIR"} {
		for _, name := range []string{n, n + "_FILE"} {
			t.Setenv(name, "") // restores the old value afterwards
			if err := os.Unsetenv(name); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// fakeEngine is a Docker API that serves one container and records the method
// of every request.
func fakeEngine(t *testing.T) (*httptest.Server, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Method+" "+r.URL.Path)
		mu.Unlock()
		switch p := r.URL.Path; {
		case strings.HasSuffix(p, "/version"):
			_, _ = io.WriteString(w, `{"Components":[{"Name":"Engine","Version":"29.0.4"}],"Version":"29.0.4","ApiVersion":"1.52","MinAPIVersion":"1.44"}`)
		case strings.HasSuffix(p, "/containers/json"):
			_, _ = io.WriteString(w, `[{"Id":"c1","Names":["/web"],"Image":"example.com/app:1.2.3","ImageID":"sha256:img","State":"running","Labels":{"com.docker.compose.project":"shop"}}]`)
		case strings.Contains(p, "/images/"):
			_, _ = io.WriteString(w, `{"Id":"sha256:img","RepoDigests":["example.com/app@`+mcpOldDigest+`"],"Config":{"Labels":{}}}`)
		default:
			_, _ = io.WriteString(w, `{}`)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(seen)
	}
}

// fillDataDir writes one of each record the MCP tools read.
func fillDataDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	_, err = st.RecordScan(store.ScanRecord{StartedAt: now, FinishedAt: now, Summary: store.ScanSummary{Total: 1, Pending: 1, Review: 1},
		Results: []store.ScanResultRecord{{ContainerID: "c1", ContainerName: "web", Image: "example.com/app:1.2.3", ComposeProject: "shop",
			UpdateAvailable: true, LocalDigest: mcpOldDigest, RegistryDigest: mcpNewDigest, Level: types.RiskReview, Rationale: "why"}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.RecordDecision(store.ApprovalRecord{ApprovalKey: store.ApprovalKey{ContainerID: "web", RegistryDigest: mcpNewDigest}, Decision: store.DecisionApproved, DecidedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateStackHolds([]store.StackHoldRecord{{ContainerName: "web", ComposeProject: "shop", Reason: "held", HeldAt: now}}, nil, now); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordFailedApply(store.FailedApplyRecord{ContainerName: "web", RegistryDigest: mcpNewDigest, FailedAt: now}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.FirstSeen("example.com/app", mcpNewDigest, now); err != nil {
		t.Fatal(err)
	}
	st.Audit(store.AuditEvent{Time: now, Action: store.ActionApplied, Container: "web"})
	cs, err := configstore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := cs.TrustLabels("web", map[string]string{"bulwark.enable": "true"}, now); err != nil {
		t.Fatal(err)
	}
	return dir
}

// fingerprint maps every path under dir to its mode, mtime and content.
func fingerprint(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		var sum [sha256.Size]byte
		if fi.Mode().IsRegular() {
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			sum = sha256.Sum256(b)
		}
		out[p] = fmt.Sprintf("%v %v %x", fi.Mode(), fi.ModTime(), sum)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// startMCP runs the command until the test ends and returns its base URL.
func startMCP(t *testing.T, stderr io.Writer, args ...string) string {
	t.Helper()
	addr := freePort(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- cmdMCPWith(append([]string{"--listen", addr}, args...), stderr, mcpDeps{
			Registry: &serveTestRegistry{digests: map[string]string{"example.com/app:1.2.3": mcpNewDigest}}, Ctx: ctx,
		})
	}()
	var once sync.Once
	stop := func() {
		once.Do(func() {
			http.DefaultClient.CloseIdleConnections()
			cancel()
			if err := <-done; err != nil {
				t.Errorf("mcp exited with %v", err)
			}
		})
	}
	t.Cleanup(stop)
	base := "http://" + addr
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if resp, err := http.Get(base + "/healthz"); err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			return base
		}
		select {
		case err := <-done:
			done <- err
			t.Fatalf("mcp did not start: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("mcp did not start in time")
		}
	}
}

func mcpRPC(t *testing.T, base, method, params string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, base+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"`+method+`","params":`+params+`}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+mcpTestToken())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(b)
}

// lockedBuffer is a bytes.Buffer safe to read while the server logs.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// The acceptance test for the boundary: every tool the server lists is called
// against a full data directory and a Docker daemon, and neither changes.
func TestMCP_EveryToolLeavesNoTrace(t *testing.T) {
	clearMCPEnv(t)
	t.Setenv(mcpTokenEnv, mcpTestToken())
	dir := fillDataDir(t)
	engine, requests := fakeEngine(t)
	before := fingerprint(t, dir)
	var log lockedBuffer
	base := startMCP(t, &log, "--data-dir", dir, "--docker-host", engine.URL)

	_, body := mcpRPC(t, base, "tools/list", `{}`)
	var list struct {
		Result struct {
			Tools []struct{ Name string }
		}
	}
	if err := json.Unmarshal([]byte(body), &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Result.Tools) != 6 {
		t.Fatalf("tools = %+v, want 6", list.Result.Tools)
	}
	for _, tl := range list.Result.Tools {
		args := `{}`
		if tl.Name == "bulwark_explain_verdict" {
			args = `{"container":"web"}`
		}
		code, body := mcpRPC(t, base, "tools/call", `{"name":"`+tl.Name+`","arguments":`+args+`}`)
		if code != 200 || !strings.Contains(body, `"isError":false`) {
			t.Errorf("%s: %d %s", tl.Name, code, body)
		}
		if tl.Name == "bulwark_dry_run_scan" && !strings.Contains(body, `\"status\":\"update_available\"`) {
			t.Errorf("the dry run did not scan: %s", body)
		}
	}
	if after := fingerprint(t, dir); !reflect.DeepEqual(before, after) {
		t.Errorf("the data directory changed:\n%v\n%v", before, after)
	}
	reqs := requests()
	if !slices.ContainsFunc(reqs, func(r string) bool { return strings.HasSuffix(r, "/containers/json") }) {
		t.Errorf("the dry run never reached Docker: %v", reqs)
	}
	for _, r := range reqs {
		if !strings.HasPrefix(r, "GET ") && !strings.HasPrefix(r, "HEAD ") {
			t.Errorf("Docker saw a changing request: %s", r)
		}
	}
	if strings.Contains(log.String(), mcpTestToken()) {
		t.Error("the token reached the log")
	}
}

// A dry run must not spend the pull limit the daemon scans with: it may ask a
// registry for digests (HEAD), and takes version labels only from what the
// daemon has read.
func TestMCP_DryRunSpendsNoPulls(t *testing.T) {
	var mu sync.Mutex
	var gets, heads int
	reg := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Method != http.MethodHead {
			gets++
			http.Error(w, "no", http.StatusNotFound)
			return
		}
		heads++
		w.Header().Set("Docker-Content-Digest", mcpNewDigest)
	}))
	t.Cleanup(reg.Close)
	host := strings.TrimPrefix(reg.URL, "http://")
	engine := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch p := r.URL.Path; {
		case strings.HasSuffix(p, "/version"):
			_, _ = io.WriteString(w, `{"Components":[{"Name":"Engine","Version":"29.0.4"}],"Version":"29.0.4","ApiVersion":"1.52","MinAPIVersion":"1.44"}`)
		case strings.HasSuffix(p, "/containers/json"):
			_, _ = io.WriteString(w, `[{"Id":"c1","Names":["/web"],"Image":"`+host+`/app:1","ImageID":"sha256:img","State":"running","Labels":{}}]`)
		case strings.Contains(p, "/images/"):
			_, _ = io.WriteString(w, `{"Id":"sha256:img","RepoDigests":["`+host+`/app@`+mcpOldDigest+`"],"Config":{"Labels":{"org.opencontainers.image.version":"1.2.3"}}}`)
		default:
			_, _ = io.WriteString(w, `{}`)
		}
	}))
	t.Cleanup(engine.Close)

	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	ro, err := store.OpenReadOnly(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Defaults()
	cfg.Registries.PlainHTTP = []string{host}
	run, err := mcpScan(mcpScanConfig{dataDir: dir, dockerHost: engine.URL, loaded: cfg, store: ro, logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	scan := func() scanner.Result {
		t.Helper()
		before := fingerprint(t, dir)
		res, err := run(t.Context())
		if err != nil || len(res) != 1 || res[0].Err != nil || res[0].Assessment == nil {
			t.Fatalf("scan = %+v, %v", res, err)
		}
		if after := fingerprint(t, dir); !reflect.DeepEqual(before, after) {
			t.Errorf("the data directory changed:\n%v\n%v", before, after)
		}
		return res[0]
	}

	if r := scan(); r.Assessment.Level != types.RiskReview || !strings.Contains(r.Assessment.Rationale, "leaves that to the daemon") {
		t.Errorf("version not read yet: %s, %s", r.Assessment.Level, r.Assessment.Rationale)
	}
	if err := st.SaveImageVersions(map[string]string{host + "/app@" + mcpNewDigest: "1.2.4"}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if r := scan(); r.Assessment.Level != types.RiskSafe {
		t.Errorf("version read by the daemon: %s, %s", r.Assessment.Level, r.Assessment.Rationale)
	}
	mu.Lock()
	defer mu.Unlock()
	// Per scan: the tag, and in the second the origin check of the running digest.
	if gets != 0 || heads != 3 {
		t.Errorf("the registry saw %d GET and %d HEAD, want 0 and 3", gets, heads)
	}
}

func TestMCP_NoDockerOffersNoDryRun(t *testing.T) {
	clearMCPEnv(t)
	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte(mcpTestToken()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(mcpTokenEnv+"_FILE", path)
	base := startMCP(t, io.Discard, "--data-dir", t.TempDir(), "--no-docker")
	if _, body := mcpRPC(t, base, "tools/list", `{}`); strings.Contains(body, "dry_run") || !strings.Contains(body, "bulwark_explain_verdict") {
		t.Errorf("tools/list = %s", body)
	}
	if _, body := mcpRPC(t, base, "tools/call", `{"name":"bulwark_dry_run_scan"}`); !strings.Contains(body, "Unknown tool") {
		t.Errorf("dry run without Docker = %s", body)
	}
}

func TestMCP_RefusesToStart(t *testing.T) {
	dir := t.TempDir()
	apiConfig := filepath.Join(t.TempDir(), "bulwark.yaml")
	if err := os.WriteFile(apiConfig, []byte("api:\n  auth:\n    type: bearer\n    token: ${BULWARK_API_TOKEN}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tok := mcpTestToken()
	for _, c := range []struct {
		name string
		env  map[string]string
		args []string
		want string
	}{
		{"no token", nil, []string{"--data-dir", dir, "--no-docker"}, "set BULWARK_MCP_TOKEN"},
		{"short token", map[string]string{mcpTokenEnv: tok[:31]}, []string{"--data-dir", dir, "--no-docker"}, "shorter than 32"},
		{"API token", map[string]string{mcpTokenEnv: tok, "BULWARK_API_TOKEN": tok}, []string{"--data-dir", dir, "--no-docker"}, "must not be the API"},
		{"DIUN token", map[string]string{mcpTokenEnv: tok, "BULWARK_DIUN_TOKEN": tok}, []string{"--data-dir", dir, "--no-docker"}, "must not be the API"},
		{"API token from the config", map[string]string{mcpTokenEnv: tok, "BULWARK_API_TOKEN": tok}, []string{"--data-dir", dir, "--no-docker", "--config", apiConfig}, "must not be the API"},
		{"no data dir", map[string]string{mcpTokenEnv: tok}, []string{"--no-docker"}, "--data-dir"},
		{"missing data dir", map[string]string{mcpTokenEnv: tok}, []string{"--data-dir", filepath.Join(dir, "nope"), "--no-docker"}, "data dir"},
		{"interval too short", map[string]string{mcpTokenEnv: tok}, []string{"--data-dir", dir, "--dry-run-interval", "1s"}, "at least 5m"},
		{"Docker unreachable", map[string]string{mcpTokenEnv: tok}, []string{"--data-dir", dir, "--docker-host", "unix:///nonexistent.sock"}, "--no-docker"},
		{"stray argument", map[string]string{mcpTokenEnv: tok}, []string{"--data-dir", dir, "approve"}, "positional"},
	} {
		t.Run(c.name, func(t *testing.T) {
			clearMCPEnv(t)
			for k, v := range c.env {
				t.Setenv(k, v)
			}
			ctx, cancel := context.WithCancel(context.Background())
			cancel() // a server that does start stops at once
			var stderr bytes.Buffer
			err := cmdMCPWith(append([]string{"--listen", "127.0.0.1:0"}, c.args...), &stderr, mcpDeps{Ctx: ctx})
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want %q", err, c.want)
			}
			if strings.Contains(err.Error()+stderr.String(), tok[:31]) {
				t.Error("the token was printed")
			}
		})
	}
}

// The command is in package main, next to the code that approves and applies.
// This pins every function of that package, and every name of the packages
// that can write, that mcp.go refers to.
func TestMCP_WiringUsesNoWritePath(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	declared := map[string]bool{} // functions of package main outside mcp.go
	var mcpFile *ast.File
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, e.Name(), nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		if e.Name() == "mcp.go" {
			mcpFile = f
			continue
		}
		for _, d := range f.Decls {
			if fn, ok := d.(*ast.FuncDecl); ok && fn.Recv == nil {
				declared[fn.Name.Name] = true
			}
		}
	}

	const prefix = "github.com/maethrillian-mysterium/bulwark/internal/"
	allowedNames := map[string][]string{
		"api":          {"RateLimiter", "Server"},
		"classifier":   nil,
		"config":       nil,
		"configstore":  {"ErrNoStore", "OpenReadOnly"},
		"mcp":          nil,
		"mcpsource":    nil,
		"registry":     nil,
		"releasenotes": nil,
		"scanner":      nil,
		"store":        {"OpenReadOnly", "ReadOnly"},
	}
	for _, imp := range mcpFile.Imports {
		path, _ := strconv.Unquote(imp.Path.Value)
		if name, ok := strings.CutPrefix(path, prefix); ok {
			if _, allowed := allowedNames[name]; !allowed || imp.Name != nil {
				t.Errorf("mcp.go imports %s", path)
			}
		}
	}
	allowedFuncs := []string{"buildCVESource", "configureRegistryClient", "connectDocker", "flagPassed", "isLoopbackListen", "levelFor", "newLogger"}
	var dcAllowed *ast.Ident
	dcUses, connects := 0, 0
	ast.Inspect(mcpFile, func(n ast.Node) bool {
		if n == mcpFile.Name {
			return true // the package clause
		}
		switch n := n.(type) {
		case *ast.SelectorExpr:
			if x, ok := n.X.(*ast.Ident); ok {
				if names := allowedNames[x.Name]; names != nil && !slices.Contains(names, n.Sel.Name) {
					t.Errorf("mcp.go uses %s.%s", x.Name, n.Sel.Name)
				}
				if x.Name == "dc" && n.Sel.Name == "ReadOnly" {
					dcAllowed = x
				}
			}
		case *ast.Ident:
			// "dc" is the writable client: declared once, then dc.ReadOnly().
			if n.Name == "connectDocker" {
				connects++
			}
			if n.Name == "dc" && n != dcAllowed {
				dcUses++
			}
			if declared[n.Name] && !slices.Contains(allowedFuncs, n.Name) {
				t.Errorf("mcp.go refers to %s", n.Name)
			}
		}
		return true
	})
	if dcAllowed == nil || dcUses != 1 || connects != 1 {
		t.Errorf("mcp.go must connect to Docker once, as dc, and use dc only for dc.ReadOnly(): %d other uses, %d connects", dcUses-1, connects)
	}
}

// The advice agents get is written apart from the code that decides. For every
// combination of risk, decision and earlier failure the two must agree.
func TestMCP_AdviceMatchesEligibility(t *testing.T) {
	t0 := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)
	for _, level := range []types.RiskLevel{types.RiskSafe, types.RiskReview, types.RiskBreaking, types.RiskUnknown} {
		for _, dec := range []store.ApprovalDecision{store.DecisionUnknown, store.DecisionApproved, store.DecisionRejected} {
			for _, failed := range []string{"never", "before", "after"} { // relative to the decision
				name := fmt.Sprintf("%s/%s/failed %s", level, dec, failed)
				st, err := store.Open(t.TempDir())
				if err != nil {
					t.Fatal(err)
				}
				r := u10eResult(level)
				if dec != store.DecisionUnknown {
					err := st.RecordDecision(store.ApprovalRecord{ApprovalKey: store.ApprovalKey{ContainerID: r.Container.Name, RegistryDigest: r.RegistryDigest}, Decision: dec, DecidedAt: t0})
					if err != nil {
						t.Fatal(err)
					}
				}
				if failed != "never" {
					at := t0.Add(-time.Hour)
					if failed == "after" {
						at = t0.Add(time.Hour)
					}
					if err := st.RecordFailedApply(store.FailedApplyRecord{ContainerName: r.Container.Name, RegistryDigest: r.RegistryDigest, FailedAt: at}); err != nil {
						t.Fatal(err)
					}
				}
				if _, err := st.RecordScan(buildScanRecord([]scanner.Result{r}, nil, t0.Add(2*time.Hour), t0.Add(2*time.Hour))); err != nil {
					t.Fatal(err)
				}
				tier, _ := applyEligibility(r, st, signingGate(true))
				want := map[applyTier]string{tierPinned: "A person approved this exact image", tierSigned: "applies this on its own only if"}[tier]

				ro, err := store.OpenReadOnly(st.DataDir)
				if err != nil {
					t.Fatal(err)
				}
				h, err := mcp.New(mcpsource.Records{Store: ro}, mcp.Options{Token: mcpTestToken()})
				if err != nil {
					t.Fatal(err)
				}
				req := httptest.NewRequest(http.MethodPost, mcp.Path, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"bulwark_explain_verdict","arguments":{"container":"sonarr"}}}`))
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Authorization", "Bearer "+mcpTestToken())
				w := httptest.NewRecorder()
				h.ServeHTTP(w, req)
				body := w.Body.String()
				if !strings.Contains(body, "next_step") {
					t.Fatalf("%s: %s", name, body)
				}
				eligible := strings.Contains(body, "A person approved this exact image") || strings.Contains(body, "applies this on its own only if")
				if eligible != (want != "") || !strings.Contains(body, want) {
					t.Errorf("%s: applyEligibility says %v, the advice does not: %s", name, tier, body)
				}
			}
		}
	}
}
