//go:build integration

package integration

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/configstore"
)

// The CLI-level rollback drill (U20). It drives the real bulwark binary, a
// one-shot `bulwark scan --apply --notify`, against the real engine, with the
// production gate: opt-in label recorded through `bulwark labels trust`, a
// human approval through `bulwark queue approve`, and a blocking vulnerability
// scan backed by a trivy-shaped report for each target digest. Two services
// move to a new image behind a floating tag: the "good" one to a healthy image
// (applied) and the "bad" one to one whose HEALTHCHECK always fails (rolled
// back). The audit log it leaves is what scripts/soak-ledger.sh reads.
//
// What this proves, and what it does not. It proves CONTAINER rollback: after
// the failed update the original container (same ID) runs again on the
// original image, healthy, with no leftover, and the anonymous volume is
// re-attached with its contents. It does NOT prove DATA restore: the drill
// runs with snapshots.backend none and allow_apply_without_backend, and the
// v2 image never writes to /data, so nothing is there to restore. Data
// restore from a filesystem snapshot is proven only by the soak drill on ZFS
// (docs/soak.md).

const drillGoodV1 = "FROM " + busyboxImage + `
LABEL org.opencontainers.image.version=1.0.0
HEALTHCHECK --interval=1s --timeout=1s --retries=1 CMD true
CMD ["sh","-c","echo started 1.0.0; exec sleep 3600"]
`

const drillGoodV2 = "FROM " + busyboxImage + `
LABEL org.opencontainers.image.version=1.0.1
HEALTHCHECK --interval=1s --timeout=1s --retries=1 CMD true
CMD ["sh","-c","echo started 1.0.1; exec sleep 3600"]
`

const drillBadV1 = "FROM " + busyboxImage + `
LABEL org.opencontainers.image.version=1.0.0
VOLUME /data
HEALTHCHECK --interval=1s --timeout=1s --retries=1 CMD true
CMD ["sh","-c","[ -f /data/marker ] || echo precious > /data/marker; echo started 1.0.0; exec sleep 3600"]
`

const drillBadV2 = "FROM " + busyboxImage + `
LABEL org.opencontainers.image.version=1.0.1
VOLUME /data
HEALTHCHECK --interval=1s --timeout=1s --retries=1 CMD false
CMD ["sh","-c","echo started 1.0.1; exec sleep 3600"]
`

// selfSignedRegistry runs the pinned registry image behind TLS on a loopback port with a
// throwaway certificate and returns host:port plus the CA file bulwark must
// trust. bulwark's registry client only speaks HTTPS, and the engine treats
// 127.0.0.0/8 registries as insecure, so both sides work without touching
// the host's trust store.
func selfSignedRegistry(t *testing.T) (hostPort, caFile string, client *http.Client) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "bulwark-drill-registry"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	// The registry container reads these through a bind mount as another
	// user, so the dir and files are world-readable; the key is throwaway.
	if err := os.Chmod(dir, 0o755); err != nil { //nolint:gosec // throwaway test CA
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	write := func(name string, data []byte) {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil { //nolint:gosec // throwaway test CA
			t.Fatal(err)
		}
	}
	write("cert.pem", certPEM)
	write("key.pem", pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
	caFile = filepath.Join(dir, "cert.pem")

	id := dockerCLI(t, "run", "-d", "-p", "127.0.0.1::5000", "-v", dir+":/certs:ro",
		"-e", "REGISTRY_HTTP_TLS_CERTIFICATE=/certs/cert.pem",
		"-e", "REGISTRY_HTTP_TLS_KEY=/certs/key.pem", registryImage)
	t.Cleanup(func() { _, _ = exec.Command("docker", "rm", "-f", "-v", id).CombinedOutput() })
	hostPort = strings.SplitN(dockerCLI(t, "port", id, "5000/tcp"), "\n", 2)[0]

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)
	client = &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := client.Get("https://" + hostPort + "/v2/")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return hostPort, caFile, client
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("registry %s never became ready; logs:\n%s", id, dockerCLI(t, "logs", id))
	return "", "", nil
}

// retagManifest points repo:to at the manifest repo:from names, the way a
// publisher moves a floating tag, without touching the local engine.
func retagManifest(t *testing.T, client *http.Client, hostPort, repo, from, to string) {
	t.Helper()
	base := "https://" + hostPort + "/v2/" + repo + "/manifests/"
	req, err := http.NewRequest(http.MethodGet, base+from, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Accept", strings.Join([]string{
		"application/vnd.oci.image.index.v1+json",
		"application/vnd.docker.distribution.manifest.list.v2+json",
		"application/vnd.oci.image.manifest.v1+json",
		"application/vnd.docker.distribution.manifest.v2+json",
	}, ", "))
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("get manifest %s:%s: %s %s", repo, from, resp.Status, body)
	}
	put, err := http.NewRequest(http.MethodPut, base+to, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	put.Header.Set("Content-Type", resp.Header.Get("Content-Type"))
	pr, err := client.Do(put)
	if err != nil {
		t.Fatal(err)
	}
	msg, _ := io.ReadAll(pr.Body)
	_ = pr.Body.Close()
	if pr.StatusCode/100 != 2 {
		t.Fatalf("put manifest %s:%s: %s %s", repo, to, pr.Status, msg)
	}
}

// publish builds v1 and v2 of a service, pushes v1 as both :1.0.0 and the
// floating :1, and pushes v2 as :1.0.1. The caller moves :1 to
// 1.0.1 later with retagManifest. It returns the floating reference.
func publish(t *testing.T, client *http.Client, hostPort, repo, v1, v2 string) string {
	t.Helper()
	ref := hostPort + "/" + repo
	buildAndPush(t, ref+":1.0.0", v1)
	buildAndPush(t, ref+":1.0.1", v2)
	retagManifest(t, client, hostPort, repo, "1.0.0", "1")
	return ref + ":1"
}

// runService pulls the floating tag fresh (so the engine records the
// registry digest it ran) and starts the service.
func runService(t *testing.T, name, ref string) string {
	t.Helper()
	// name is unique per run (see uniqueName), so nothing pre-existing is
	// removed or reused here.
	dockerCLI(t, "pull", "-q", ref)
	id := dockerCLI(t, "run", "-d", "--name", name, "--stop-timeout", "1", "-l", "bulwark.enable=true", ref)
	// The update reattaches the anonymous volume by name, so `rm -v` no
	// longer removes it; do that explicitly.
	volumes := strings.Fields(dockerCLI(t, "inspect", "-f", `{{range .Mounts}}{{.Name}} {{end}}`, id))
	t.Cleanup(func() {
		_, _ = exec.Command("docker", "rm", "-f", "-v", name).CombinedOutput()
		_, _ = exec.Command("docker", "rm", "-f", "-v", name+"-bulwark-old").CombinedOutput()
		_, _ = exec.Command("docker", "rm", "-f", "-v", id).CombinedOutput()
		for _, v := range volumes {
			_, _ = exec.Command("docker", "volume", "rm", "-f", v).CombinedOutput()
		}
	})
	return id
}

// uniqueName suffixes a fixed prefix with a random id, so a run never touches
// a container of the same name that it did not create.
func uniqueName(t *testing.T, prefix string) string {
	t.Helper()
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%s-%x", prefix, b)
}

// removeRegistryImages removes every image the engine holds under the drill
// registry's name: the built tags, the pulled floating tag and the
// digest-pinned images bulwark pulled. It is registered before the services,
// so it runs after their containers are gone.
func removeRegistryImages(t *testing.T, hostPort string) {
	t.Helper()
	t.Cleanup(func() {
		out, err := exec.Command("docker", "images", "--no-trunc", "--filter", "reference="+hostPort+"/bulwark-drill/*", "--format", "{{.ID}}").Output()
		if err != nil {
			return
		}
		for _, id := range strings.Fields(string(out)) {
			_, _ = exec.Command("docker", "rmi", "-f", id).CombinedOutput()
		}
	})
}

type drillResult struct {
	Container       string `json:"container"`
	UpdateAvailable bool   `json:"update_available"`
	RegistryDigest  string `json:"registry_digest"`
	Level           string `json:"level"`
	Kind            string `json:"kind"`
	Rationale       string `json:"rationale"`
	Skipped         bool   `json:"skipped"`
	SkipReason      string `json:"skip_reason"`
	Error           string `json:"error"`
}

// bulwarkCmd runs the built binary and returns stdout, failing the test on a
// non-zero exit.
func bulwarkCmd(t *testing.T, bin string, env []string, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...) //nolint:gosec // test binary built by this test
	cmd.Env = append(os.Environ(), env...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("bulwark %s: %v\nstdout:\n%s\nstderr:\n%s", strings.Join(args, " "), err, stdout.String(), stderr.String())
	}
	t.Logf("bulwark %s\nstderr:\n%s", strings.Join(args, " "), stderr.String())
	return stdout.String()
}

// writeTrivyReport writes the shape `trivy image --format json` emits for a
// clean image: an OS-package Result with no vulnerabilities (trivy omits the
// key). A report without a Results entry fails closed in the gate.
func writeTrivyReport(t *testing.T, dir, ref, digest string) {
	t.Helper()
	rep := map[string]any{
		"SchemaVersion": 2,
		"ArtifactName":  ref + "@" + digest,
		"ArtifactType":  "container_image",
		"Metadata": map[string]any{
			"RepoDigests": []string{ref + "@" + digest},
			"OS":          map[string]any{"Family": "debian", "Name": "12"},
		},
		"Results": []map[string]any{{
			"Target": ref + " (debian 12)",
			"Class":  "os-pkgs",
			"Type":   "debian",
		}},
	}
	data, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	name := strings.NewReplacer("/", "_", ":", "_", "@", "_").Replace(ref+"@"+digest) + ".json"
	if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func repoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "scripts", "soak-ledger.sh")); err != nil {
		t.Fatalf("repo root %s: %v", root, err)
	}
	return root
}

// drillDataDir is the bulwark data dir of the drill. CI sets
// BULWARK_DRILL_OUT to a file that receives its path, so the workflow can run
// the ledger on it after the test; the dir then outlives the test.
func drillDataDir(t *testing.T) string {
	t.Helper()
	out := os.Getenv("BULWARK_DRILL_OUT")
	if out == "" {
		return t.TempDir()
	}
	dir := filepath.Join(filepath.Dir(out), "drill-data")
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(out, []byte(dir+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

type webhookSink struct {
	mu     sync.Mutex
	events []map[string]any
}

func (w *webhookSink) handler(t *testing.T) http.HandlerFunc {
	return func(rw http.ResponseWriter, r *http.Request) {
		var body struct {
			Source string           `json:"source"`
			Events []map[string]any `json:"events"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("webhook body: %v", err)
			rw.WriteHeader(http.StatusBadRequest)
			return
		}
		w.mu.Lock()
		w.events = append(w.events, body.Events...)
		w.mu.Unlock()
		rw.WriteHeader(http.StatusOK)
	}
}

func (w *webhookSink) find(container, action string) (map[string]any, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, e := range w.events {
		if e["container"] == container && e["action"] == action {
			return e, true
		}
	}
	return nil, false
}

type auditLine struct {
	Action    string `json:"action"`
	Container string `json:"container"`
	Detail    string `json:"detail"`
	Digest    string `json:"digest"`
}

func readAudit(t *testing.T, dataDir string) []auditLine {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dataDir, "audit.jsonl")) //nolint:gosec // test-owned path
	if err != nil {
		t.Fatalf("audit log: %v", err)
	}
	var out []auditLine
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var a auditLine
		if err := json.Unmarshal([]byte(line), &a); err != nil {
			t.Fatalf("audit line %q: %v", line, err)
		}
		out = append(out, a)
	}
	return out
}

func auditFor(lines []auditLine, container, action string) *auditLine {
	for i := range lines {
		if lines[i].Container == container && lines[i].Action == action {
			return &lines[i]
		}
	}
	return nil
}

func TestDrill_RollbackThroughRealCLI(t *testing.T) {
	root := repoRoot(t)
	bin := filepath.Join(t.TempDir(), "bulwark")
	build := exec.Command("go", "build", "-o", bin, "./cmd/bulwark") //nolint:gosec // fixed arguments
	build.Dir = root
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}

	hostPort, caFile, regClient := selfSignedRegistry(t)
	removeRegistryImages(t, hostPort)
	goodRef := publish(t, regClient, hostPort, "bulwark-drill/good", drillGoodV1, drillGoodV2)
	badRef := publish(t, regClient, hostPort, "bulwark-drill/bad", drillBadV1, drillBadV2)
	good, bad := uniqueName(t, "drill-good"), uniqueName(t, "drill-bad")
	goodID := runService(t, good, goodRef)
	badID := runService(t, bad, badRef)
	waitHealthy(t, goodID)
	waitHealthy(t, badID)
	if got := dockerCLI(t, "exec", badID, "cat", "/data/marker"); got != "precious" {
		t.Fatalf("bad service marker = %q before the update", got)
	}
	badFullID := dockerCLI(t, "inspect", "-f", "{{.Id}}", badID)
	badImageID := dockerCLI(t, "inspect", "-f", "{{.Image}}", badID)

	// The publisher moves the floating tag to the new patch release.
	retagManifest(t, regClient, hostPort, "bulwark-drill/good", "1.0.1", "1")
	retagManifest(t, regClient, hostPort, "bulwark-drill/bad", "1.0.1", "1")

	sink := &webhookSink{}
	srv := httptest.NewServer(sink.handler(t))
	t.Cleanup(srv.Close)

	dataDir := drillDataDir(t)
	reportDir := t.TempDir()
	cfg := filepath.Join(t.TempDir(), "bulwark.yaml")
	yaml := fmt.Sprintf(`label_mode: opt-in
logging:
  level: info
  format: json
snapshots:
  backend: none
  allow_apply_without_backend: true
health:
  timeout: 20s
  interval: 1s
  threshold: 1
  grace_period: 2s
security:
  enabled: true
  severity_threshold: high
  cve_source:
    type: trivy
    trivy:
      report_dir: %q
verify:
  vuln:
    mode: block
    block_threshold: high
notifications:
  generic:
    - enabled: true
      name: drill-webhook
      url: %q
      min_level: safe
`, reportDir, srv.URL)
	if err := os.WriteFile(cfg, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	env := []string{"SSL_CERT_FILE=" + caFile}

	// The daemon creates the config store key on first start; a one-shot run
	// has none, so make it the way the daemon does.
	if _, err := configstore.Open(dataDir); err != nil {
		t.Fatalf("config store: %v", err)
	}
	// Record the opt-in labels through the operator channel.
	for _, name := range []string{good, bad} {
		bulwarkCmd(t, bin, env, "labels", "trust", "--data-dir", dataDir, name, "bulwark.enable=true")
	}

	// 1. Plain scan: finds both updates and the digests to scan and approve.
	scanArgs := []string{"scan", "--config", cfg, "--data-dir", dataDir, "--no-fetch-notes", "--json"}
	var results []drillResult
	if err := json.Unmarshal([]byte(bulwarkCmd(t, bin, env, scanArgs...)), &results); err != nil {
		t.Fatalf("scan json: %v", err)
	}
	digests := map[string]string{}
	for _, r := range results {
		if r.Container != good && r.Container != bad {
			continue
		}
		if r.Skipped || r.Error != "" || !r.UpdateAvailable {
			t.Fatalf("%s: skipped=%v (%s) err=%q update=%v", r.Container, r.Skipped, r.SkipReason, r.Error, r.UpdateAvailable)
		}
		if !strings.EqualFold(r.Level, "safe") {
			t.Fatalf("%s classified %s (%s kind), want SAFE for a 1.0.0 to 1.0.1 label change: %s", r.Container, r.Level, r.Kind, r.Rationale)
		}
		digests[r.Container] = r.RegistryDigest
	}
	if len(digests) != 2 {
		t.Fatalf("scan saw %d drill containers, want 2: %+v", len(digests), results)
	}

	// 2. The vulnerability scan: a clean report for the target digest of each.
	writeTrivyReport(t, reportDir, strings.TrimSuffix(goodRef, ":1"), digests[good])
	writeTrivyReport(t, reportDir, strings.TrimSuffix(badRef, ":1"), digests[bad])

	// 3. The human approval, bound to the reviewed digest.
	for _, name := range []string{good, bad} {
		bulwarkCmd(t, bin, env, "queue", "approve", "--data-dir", dataDir, "--by", "drill", "--digest", digests[name], name)
	}

	// 4. The apply cycle: the real pipeline, real rollback, real notification.
	applyArgs := []string{"scan", "--apply", "--notify", "--config", cfg, "--data-dir", dataDir, "--no-fetch-notes"}
	bulwarkCmd(t, bin, env, applyArgs...)

	// drill-good is applied: 1.0.1 runs, audited as apply.success.
	if got := dockerCLI(t, "inspect", "-f", "{{index .Config.Labels \"org.opencontainers.image.version\"}}", good); got != "1.0.1" {
		t.Errorf("good service runs version %q, want 1.0.1", got)
	}
	// The bad service is rolled back: rollback renames the original container
	// back and restarts it, so it is the same container (same ID) on the same
	// image (same image ID), running, and healthy once its check passes again.
	if got := dockerCLI(t, "inspect", "-f", "{{.State.Running}} {{index .Config.Labels \"org.opencontainers.image.version\"}}", bad); got != "true 1.0.0" {
		t.Errorf("bad service state/version = %q, want a running 1.0.0", got)
	}
	if got := dockerCLI(t, "inspect", "-f", "{{.Id}}", bad); got != badFullID {
		t.Errorf("bad service container ID = %s after rollback, want the original %s", got, badFullID)
	}
	if got := dockerCLI(t, "inspect", "-f", "{{.Image}}", bad); got != badImageID {
		t.Errorf("bad service image ID = %s after rollback, want the original %s", got, badImageID)
	}
	waitHealthy(t, bad)
	// The anonymous volume came back with the container, contents intact.
	// This is the volume re-attach, not a data restore (see the header).
	if got := dockerCLI(t, "exec", bad, "cat", "/data/marker"); got != "precious" {
		t.Errorf("bad service volume marker after rollback = %q, want precious (anonymous volume not re-attached?)", got)
	}
	names := dockerCLI(t, "ps", "-a", "--format", "{{.Names}}")
	for _, n := range strings.Fields(names) {
		if strings.Contains(n, "bulwark-old") {
			t.Errorf("leftover container %q after the cycle", n)
		}
	}

	audit := readAudit(t, dataDir)
	if a := auditFor(audit, good, "apply.success"); a == nil {
		t.Errorf("no apply.success for %s in %+v", good, audit)
	} else if a.Digest != digests[good] {
		t.Errorf("apply.success digest = %s, want %s", a.Digest, digests[good])
	}
	// The updated good service must carry the audited target digest in its
	// image's RepoDigests: that is what the ledger's wrong-image check looks
	// for, so this proves the check can fire on every engine in the matrix.
	goodImageID := dockerCLI(t, "container", "inspect", "-f", "{{.Image}}", good)
	goodRepoDigests := dockerCLI(t, "image", "inspect", "-f", "{{range .RepoDigests}}{{.}} {{end}}", goodImageID)
	if !strings.Contains(goodRepoDigests, "@"+digests[good]) {
		t.Errorf("good service image RepoDigests %q lack @%s: the ledger's wrong-image check could not fire here", goodRepoDigests, digests[good])
	}
	if auditFor(audit, bad, "apply.rolled_back") == nil {
		t.Errorf("no apply.rolled_back for %s in %+v", bad, audit)
	}
	if auditFor(audit, bad, "apply.success") != nil || auditFor(audit, bad, "apply.failed") != nil {
		t.Errorf("bad service has success or failed audit entries: %+v", audit)
	}

	// The webhook saw the outcome of both, over the real notifier.
	if _, ok := sink.find(bad, "rolled-back"); !ok {
		t.Errorf("webhook never got a rolled-back event for %s; got %+v", bad, sink.events)
	}
	if _, ok := sink.find(good, "auto-updated"); !ok {
		t.Errorf("webhook never got an auto-updated event for %s; got %+v", good, sink.events)
	}

	// The soak ledger reads the same audit log. Docker is reachable here, so
	// it also checks the rollback against the engine: the bad service must be
	// running and not on the digest the audit says it was rolled back from.
	script := filepath.Join(root, "scripts", "soak-ledger.sh")
	out, code := runLedger(t, script, "--verify-horizon", "0", "--data-dir", dataDir)
	if code != 0 || !strings.Contains(out, "\nVERDICT: rollback exercised, good\n") {
		t.Errorf("ledger on the drill: exit %d\n%s", code, out)
	}
	if !strings.Contains(out, bad+": ") || !strings.Contains(out, "[verified]") || strings.Contains(out, "unverified") {
		t.Errorf("ledger did not verify the rollback against the engine:\n%s", out)
	}
	if !strings.Contains(out, "[data restore: not evidenced]") {
		t.Errorf("ledger line does not say data restore is not evidenced:\n%s", out)
	}
	// CI keeps the docker-verified ledger: the post-test run has no engine.
	if outFile := os.Getenv("BULWARK_DRILL_OUT"); outFile != "" {
		if err := os.WriteFile(filepath.Join(filepath.Dir(outFile), "ledger-verified.md"), []byte(out), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	orig, err := os.ReadFile(filepath.Join(dataDir, "audit.jsonl")) //nolint:gosec // test-owned path
	if err != nil {
		t.Fatal(err)
	}
	doctor := func(content []byte) string {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "audit.jsonl"), content, 0o600); err != nil {
			t.Fatal(err)
		}
		return dir
	}

	// A doctored copy with a failed rollback must fail the soak.
	extra := `{"time":"2026-01-01T00:00:00Z","action":"apply.failed","container":"` + bad + `","detail":"health check failed; rollback failed: old container ` + bad + ` may be down"}` + "\n"
	out, code = runLedger(t, script, "--verify-horizon", "0", "--data-dir", doctor(append(append([]byte{}, orig...), extra...)))
	if code != 2 || !strings.Contains(out, "\nVERDICT: FAIL - bad rollback\n") {
		t.Errorf("ledger on a doctored log: exit %d, want 2 and the FAIL verdict\n%s", code, out)
	}

	// A rollback the audit claims but the engine contradicts must fail too:
	// claim the bad service was rolled back FROM the digest it is running.
	runDigests := dockerCLI(t, "image", "inspect", "-f", "{{range .RepoDigests}}{{.}} {{end}}", badImageID)
	runDigest := ""
	if i := strings.Index(runDigests, "@"); i >= 0 {
		runDigest = strings.Fields(runDigests[i+1:])[0]
	}
	if runDigest == "" {
		t.Fatalf("image %s has no repo digest: %q", badImageID, runDigests)
	}
	var lied []byte
	for _, line := range strings.Split(strings.TrimSpace(string(orig)), "\n") {
		var ev map[string]any
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatal(err)
		}
		if ev["action"] == "apply.rolled_back" {
			ev["digest"] = runDigest
		}
		enc, err := json.Marshal(ev)
		if err != nil {
			t.Fatal(err)
		}
		lied = append(append(lied, enc...), '\n')
	}
	out, code = runLedger(t, script, "--verify-horizon", "0", "--data-dir", doctor(lied))
	if code != 2 || !strings.Contains(out, "runs the audited target digest") {
		t.Errorf("ledger on a rollback the engine contradicts: exit %d, want 2 and the digest reason\n%s", code, out)
	}
}

func waitHealthy(t *testing.T, id string) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if dockerCLI(t, "inspect", "-f", "{{.State.Health.Status}}", id) == "healthy" {
			return
		}
		time.Sleep(500 * time.Millisecond)
	}
	t.Fatalf("container %s never became healthy", id)
}
