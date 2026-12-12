package docker

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// env returns a Getenv backed by m (everything else unset), so tests never
// see the runner's own DOCKER_* variables or ~/.docker.
func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

// --- discovery -------------------------------------------------------------

// writeContext creates a docker CLI context named name in cfgDir, the way
// `docker context create` lays it out.
func writeContext(t *testing.T, cfgDir, name, host string, skipVerify bool) string {
	t.Helper()
	sum := sha256.Sum256([]byte(name))
	id := hex.EncodeToString(sum[:])
	metaDir := filepath.Join(cfgDir, "contexts", "meta", id)
	if err := os.MkdirAll(metaDir, 0o700); err != nil {
		t.Fatal(err)
	}
	meta := map[string]any{
		"Name":     name,
		"Metadata": map[string]any{},
		"Endpoints": map[string]any{
			"docker": map[string]any{"Host": host, "SkipTLSVerify": skipVerify},
		},
	}
	b, _ := json.Marshal(meta)
	if err := os.WriteFile(filepath.Join(metaDir, "meta.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(cfgDir, "contexts", "tls", id, "docker")
}

func writeCurrentContext(t *testing.T, cfgDir, name string) {
	t.Helper()
	b, _ := json.Marshal(map[string]any{"currentContext": name, "auths": map[string]any{}})
	if err := os.WriteFile(filepath.Join(cfgDir, "config.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestResolve_Precedence(t *testing.T) {
	cfg := t.TempDir()
	writeContext(t, cfg, "remote", "unix:///run/ctx.sock", false)
	writeCurrentContext(t, cfg, "remote")
	writeContext(t, cfg, "other", "unix:///run/other.sock", false)

	cases := []struct {
		name       string
		host       string
		env        map[string]string
		wantHost   string
		wantSource string
	}{
		{"explicit beats everything", "unix:///run/flag.sock",
			map[string]string{"DOCKER_CONFIG": cfg, "DOCKER_HOST": "unix:///run/env.sock", "DOCKER_CONTEXT": "other"},
			"unix:///run/flag.sock", SourceExplicit},
		{"DOCKER_HOST beats DOCKER_CONTEXT", "",
			map[string]string{"DOCKER_CONFIG": cfg, "DOCKER_HOST": "unix:///run/env.sock", "DOCKER_CONTEXT": "other"},
			"unix:///run/env.sock", SourceEnv},
		{"DOCKER_CONTEXT beats current context", "",
			map[string]string{"DOCKER_CONFIG": cfg, "DOCKER_CONTEXT": "other"},
			"unix:///run/other.sock", `docker context "other"`},
		{"current context", "",
			map[string]string{"DOCKER_CONFIG": cfg},
			"unix:///run/ctx.sock", `docker context "remote"`},
		{"DOCKER_CONTEXT=default means the default socket", "",
			map[string]string{"DOCKER_CONFIG": cfg, "DOCKER_CONTEXT": "default"},
			"unix:///var/run/docker.sock", SourceDefault},
		{"no config dir means the default socket", "",
			map[string]string{"DOCKER_CONFIG": filepath.Join(cfg, "absent")},
			"unix:///var/run/docker.sock", SourceDefault},
		{"HOME/.docker is the default config dir", "",
			map[string]string{"HOME": filepath.Dir(cfg) + "/nohome"},
			"unix:///var/run/docker.sock", SourceDefault},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ep, err := ResolveEndpoint(ConnectOptions{Host: tc.host, Getenv: env(tc.env)})
			if err != nil {
				t.Fatal(err)
			}
			if ep.Host != tc.wantHost || !strings.HasPrefix(ep.Source, tc.wantSource) {
				t.Errorf("got %q from %q, want %q from %q", ep.Host, ep.Source, tc.wantHost, tc.wantSource)
			}
		})
	}
}

func TestResolve_HomeDotDocker(t *testing.T) {
	home := t.TempDir()
	cfg := filepath.Join(home, ".docker")
	writeContext(t, cfg, "desk", "unix:///run/desk.sock", false)
	writeCurrentContext(t, cfg, "desk")
	ep, err := ResolveEndpoint(ConnectOptions{Getenv: env(map[string]string{"HOME": home})})
	if err != nil || ep.Host != "unix:///run/desk.sock" {
		t.Fatalf("ep = %+v, err = %v", ep, err)
	}
}

func TestResolve_Refusals(t *testing.T) {
	cfg := t.TempDir()
	writeContext(t, cfg, "insecure", "tcp://192.0.2.10:2376", true)
	writeContext(t, cfg, "sshctx", "ssh://user@192.0.2.10", false)
	cases := []struct {
		name string
		opts ConnectOptions
		want string
	}{
		{"missing context", ConnectOptions{Getenv: env(map[string]string{"DOCKER_CONFIG": cfg, "DOCKER_CONTEXT": "nope"})}, "does not exist"},
		{"SkipTLSVerify context", ConnectOptions{Getenv: env(map[string]string{"DOCKER_CONFIG": cfg, "DOCKER_CONTEXT": "insecure"})}, "SkipTLSVerify"},
		{"ssh context", ConnectOptions{Getenv: env(map[string]string{"DOCKER_CONFIG": cfg, "DOCKER_CONTEXT": "sshctx"})}, "ssh:// is not supported"},
		{"npipe", ConnectOptions{Host: "npipe:////./pipe/docker_engine", Getenv: env(nil)}, "named pipes"},
		{"unknown scheme", ConnectOptions{Host: "fd://", Getenv: env(nil)}, "unsupported scheme"},
		{"DOCKER_TLS without verify", ConnectOptions{Getenv: env(map[string]string{"DOCKER_HOST": "tcp://192.0.2.10:2376", "DOCKER_TLS": "1"})}, "DOCKER_TLS_VERIFY"},
		{"TLS on a unix socket", ConnectOptions{Host: "unix:///var/run/docker.sock", TLS: &TLSFiles{}, Getenv: env(nil)}, "Unix socket"},
		{"TLS on plain http", ConnectOptions{Host: "http://192.0.2.10:2375", TLS: &TLSFiles{}, Getenv: env(nil)}, "plain http"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ResolveEndpoint(tc.opts)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

func TestResolve_MalformedConfigJSONFails(t *testing.T) {
	cfg := t.TempDir()
	if err := os.WriteFile(filepath.Join(cfg, "config.json"), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveEndpoint(ConnectOptions{Getenv: env(map[string]string{"DOCKER_CONFIG": cfg})}); err == nil {
		t.Fatal("malformed config.json should fail, not silently fall back")
	}
}

func TestResolve_EnvTLS(t *testing.T) {
	dir := t.TempDir()
	for _, f := range []string{"ca.pem", "cert.pem", "key.pem"} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ep, err := ResolveEndpoint(ConnectOptions{Getenv: env(map[string]string{
		"DOCKER_HOST": "tcp://192.0.2.10:2376", "DOCKER_TLS_VERIFY": "1", "DOCKER_CERT_PATH": dir,
	})})
	if err != nil {
		t.Fatal(err)
	}
	want := TLSFiles{CA: filepath.Join(dir, "ca.pem"), Cert: filepath.Join(dir, "cert.pem"), Key: filepath.Join(dir, "key.pem")}
	if ep.TLS == nil || *ep.TLS != want {
		t.Fatalf("TLS = %+v, want %+v", ep.TLS, want)
	}

	// docker.tls wins over the environment, and a stray DOCKER_TLS does
	// not block it.
	cfgTLS := &TLSFiles{CA: "/certs/ca.pem"}
	ep, err = ResolveEndpoint(ConnectOptions{Host: "tcp://192.0.2.10:2376", TLS: cfgTLS, Getenv: env(map[string]string{
		"DOCKER_TLS_VERIFY": "1", "DOCKER_CERT_PATH": dir, "DOCKER_TLS": "1",
	})})
	if err != nil || ep.TLS == nil || *ep.TLS != *cfgTLS {
		t.Fatalf("TLS = %+v, err = %v; want docker.tls", ep.TLS, err)
	}
}

// --- a context selecting a non-default socket, end to end ------------------

// serveUnix runs h on a fresh Unix socket and returns its path.
func serveUnix(t *testing.T, h http.Handler) string {
	t.Helper()
	// Unix socket paths are limited to ~108 bytes; t.TempDir can exceed it.
	dir, err := os.MkdirTemp("", "bwsock")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return serveUnixAt(t, filepath.Join(dir, "d.sock"), h)
}

func serveUnixAt(t *testing.T, sock string, h http.Handler) string {
	t.Helper()
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return sock
}

func TestConnect_ContextSelectsNonDefaultSocket(t *testing.T) {
	fd := &fakeDaemon{version: dockerVersion("1.47", "1.24")}
	sock := serveUnix(t, fd)
	cfg := t.TempDir()
	writeContext(t, cfg, "elsewhere", "unix://"+sock, false)
	writeCurrentContext(t, cfg, "elsewhere")

	c, ep, sv, err := Connect(context.Background(), ConnectOptions{Getenv: env(map[string]string{"DOCKER_CONFIG": cfg})})
	if err != nil {
		t.Fatal(err)
	}
	if ep.Host != "unix://"+sock || !strings.Contains(ep.Source, `"elsewhere"`) {
		t.Errorf("endpoint = %+v", ep)
	}
	if sv.APIVersion != "1.47" || c.APIVersion != "1.47" {
		t.Errorf("negotiated %q (daemon %q)", c.APIVersion, sv.APIVersion)
	}
	if _, err := c.ListContainers(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	if got := fd.lastPath(); got != "/v1.47/containers/json" {
		t.Errorf("path = %q", got)
	}
}

func TestConnect_RefusedRuntimeWrapsSentinel(t *testing.T) {
	sock := serveUnix(t, &fakeDaemon{version: podmanVersion()})
	_, ep, _, err := Connect(context.Background(), ConnectOptions{Host: "unix://" + sock, Getenv: env(nil)})
	if !errors.Is(err, ErrUnsupportedRuntime) {
		t.Fatalf("err = %v", err)
	}
	if !strings.Contains(err.Error(), ep.Source) {
		t.Errorf("error should say where the endpoint came from: %v", err)
	}
}

// --- TLS daemon --------------------------------------------------------------

type testPKI struct {
	dir           string
	ca, cert, key string // client material and CA as PEM files
	serverCert    tls.Certificate
	caPool        *x509.CertPool
}

// newTestPKI generates a throwaway CA, a server certificate for 127.0.0.1
// and a client certificate, at test time. Nothing key-shaped is committed.
func newTestPKI(t *testing.T) *testPKI {
	t.Helper()
	dir := t.TempDir()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "bulwark test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	issue := func(serial int64, usage x509.ExtKeyUsage, ip bool) (certPEM, keyPEM []byte) {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: "bulwark test"},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{usage},
		}
		if ip {
			tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &k.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		kb, _ := x509.MarshalECPrivateKey(k)
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
			pem.EncodeToMemory(&pem.Block{Type: "EC " + "PRIVATE KEY", Bytes: kb})
	}
	srvCertPEM, srvKeyPEM := issue(2, x509.ExtKeyUsageServerAuth, true)
	cliCertPEM, cliKeyPEM := issue(3, x509.ExtKeyUsageClientAuth, false)
	p := &testPKI{dir: dir, caPool: x509.NewCertPool()}
	p.caPool.AddCert(caCert)
	p.serverCert, err = tls.X509KeyPair(srvCertPEM, srvKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	write := func(name string, b []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	p.ca = write("ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
	p.cert = write("cert.pem", cliCertPEM)
	p.key = write("key.pem", cliKeyPEM)
	return p
}

// tlsDaemon starts a fake daemon that, like dockerd --tlsverify, requires a
// client certificate signed by the CA. It returns a tcp:// host.
func tlsDaemon(t *testing.T, p *testPKI) string {
	t.Helper()
	srv := httptest.NewUnstartedServer(&fakeDaemon{version: dockerVersion("1.52", "1.44")})
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{p.serverCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    p.caPool,
		MinVersion:   tls.VersionTLS12,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return "tcp://" + strings.TrimPrefix(srv.URL, "https://")
}

func TestConnect_TLSDaemonWithCerts(t *testing.T) {
	p := newTestPKI(t)
	host := tlsDaemon(t, p)
	c, ep, _, err := Connect(context.Background(), ConnectOptions{
		Host: host, TLS: &TLSFiles{CA: p.ca, Cert: p.cert, Key: p.key}, Getenv: env(nil),
	})
	if err != nil {
		t.Fatal(err)
	}
	if ep.TLS == nil || !strings.HasPrefix(c.BaseURL, "https://") || c.APIVersion != "1.52" {
		t.Fatalf("client = %+v, endpoint = %+v", c, ep)
	}
}

func TestConnect_TLSDaemonViaDockerCertPath(t *testing.T) {
	p := newTestPKI(t)
	host := tlsDaemon(t, p)
	_, ep, _, err := Connect(context.Background(), ConnectOptions{Getenv: env(map[string]string{
		"DOCKER_HOST": host, "DOCKER_TLS_VERIFY": "1", "DOCKER_CERT_PATH": p.dir,
	})})
	if err != nil {
		t.Fatal(err)
	}
	if ep.Source != SourceEnv || ep.TLS == nil {
		t.Errorf("endpoint = %+v", ep)
	}
}

func TestConnect_TLSDaemonViaContextTLSDir(t *testing.T) {
	p := newTestPKI(t)
	host := tlsDaemon(t, p)
	cfg := t.TempDir()
	tlsDir := writeContext(t, cfg, "secure", host, false)
	if err := os.MkdirAll(tlsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"ca.pem", "cert.pem", "key.pem"} {
		b, _ := os.ReadFile(filepath.Join(p.dir, f))
		if err := os.WriteFile(filepath.Join(tlsDir, f), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	_, ep, _, err := Connect(context.Background(), ConnectOptions{Getenv: env(map[string]string{
		"DOCKER_CONFIG": cfg, "DOCKER_CONTEXT": "secure",
	})})
	if err != nil {
		t.Fatal(err)
	}
	if ep.TLS == nil {
		t.Error("context TLS material not used")
	}
}

func TestConnect_TLSDaemonWithoutClientCertFails(t *testing.T) {
	p := newTestPKI(t)
	host := tlsDaemon(t, p)
	_, _, _, err := Connect(context.Background(), ConnectOptions{
		Host: host, TLS: &TLSFiles{CA: p.ca}, Getenv: env(nil),
	})
	if !errors.Is(err, ErrEndpointConfig) {
		t.Fatal("a daemon that requires a client certificate must refuse a client without one")
	}
}

func TestConnect_TLSDaemonWithoutCAFailsVerification(t *testing.T) {
	p := newTestPKI(t)
	host := tlsDaemon(t, p)
	_, _, _, err := Connect(context.Background(), ConnectOptions{
		Host: host, TLS: &TLSFiles{Cert: p.cert, Key: p.key}, Getenv: env(nil),
	})
	if err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("err = %v, want a certificate verification failure (system roots do not trust the test CA)", err)
	}
}

func TestConnect_PlainClientAgainstTLSDaemonFails(t *testing.T) {
	p := newTestPKI(t)
	host := tlsDaemon(t, p)
	if _, _, _, err := Connect(context.Background(), ConnectOptions{Host: host, Getenv: env(nil)}); !errors.Is(err, ErrEndpointConfig) {
		t.Fatalf("plain tcp:// against a TLS daemon: err = %v, want ErrEndpointConfig", err)
	}
}

func TestLoadTLSConfig_Errors(t *testing.T) {
	p := newTestPKI(t)
	cases := []struct {
		name string
		tf   TLSFiles
		want string
	}{
		{"cert without key", TLSFiles{Cert: p.cert}, "together"},
		{"key without cert", TLSFiles{Key: p.key}, "together"},
		{"missing CA file", TLSFiles{CA: filepath.Join(p.dir, "nope.pem")}, "read TLS CA"},
		{"CA file unreadable", TLSFiles{CA: p.key + ".txt"}, "read TLS CA"},
		{"key is not the cert's", TLSFiles{Cert: p.cert, Key: p.ca}, "load TLS client certificate"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := LoadTLSConfig(&tc.tf)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
	// A file that exists but holds no certificate.
	junk := filepath.Join(p.dir, "junk.pem")
	if err := os.WriteFile(junk, []byte("not a cert"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadTLSConfig(&TLSFiles{CA: junk}); err == nil || !strings.Contains(err.Error(), "no PEM certificate") {
		t.Fatalf("err = %v", err)
	}
	cfg, err := LoadTLSConfig(&TLSFiles{CA: p.ca, Cert: p.cert, Key: p.key})
	if err != nil || cfg.InsecureSkipVerify || cfg.MinVersion < tls.VersionTLS12 || len(cfg.Certificates) != 1 {
		t.Fatalf("cfg = %+v, err = %v", cfg, err)
	}
}

func TestResolve_DockerTLSVerifyNeedsCA(t *testing.T) {
	dir := t.TempDir() // empty: no ca.pem
	_, err := ResolveEndpoint(ConnectOptions{Getenv: env(map[string]string{
		"DOCKER_HOST": "tcp://192.0.2.10:2376", "DOCKER_TLS_VERIFY": "1", "DOCKER_CERT_PATH": dir,
	})})
	if err == nil || !strings.Contains(err.Error(), "ca.pem") {
		t.Fatalf("err = %v, want a missing ca.pem error", err)
	}
}

func TestResolve_LeftoverTLSVerifyOnUnixNamesTheVariable(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ca.pem"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := ResolveEndpoint(ConnectOptions{Host: "unix:///var/run/docker.sock", Getenv: env(map[string]string{
		"DOCKER_TLS_VERIFY": "1", "DOCKER_CERT_PATH": dir,
	})})
	if err == nil || !strings.Contains(err.Error(), "DOCKER_TLS_VERIFY") {
		t.Fatalf("err = %v, want it to name DOCKER_TLS_VERIFY", err)
	}
}

func TestConnect_ErrorsRedactUserinfoPassword(t *testing.T) {
	pw := "pw-" + "notreal"
	host := "https://ops:" + pw + "@127.0.0.1:1"
	_, ep, _, err := Connect(context.Background(), ConnectOptions{Host: host, Getenv: env(nil)})
	if err == nil {
		t.Fatal("expected a dial error")
	}
	if strings.Contains(err.Error(), pw) || strings.Contains(ep.Redacted(), pw) {
		t.Fatalf("password leaked: %v / %s", err, ep.Redacted())
	}
	if ep.Redacted() != "https://xxxxx@127.0.0.1:1" {
		t.Errorf("Redacted = %q", ep.Redacted())
	}
	_, err = ResolveEndpoint(ConnectOptions{Host: "ssh://ops:" + pw + "@192.0.2.10", Getenv: env(nil)})
	if err == nil || strings.Contains(err.Error(), pw) {
		t.Fatalf("refusal leaked the password: %v", err)
	}
}

func TestConnect_ConfigErrorsWrapSentinel(t *testing.T) {
	_, _, _, err := Connect(context.Background(), ConnectOptions{Host: "npipe:////./pipe/x", Getenv: env(nil)})
	if !errors.Is(err, ErrEndpointConfig) {
		t.Errorf("scheme refusal: err = %v", err)
	}
	_, _, _, err = Connect(context.Background(), ConnectOptions{
		Host: "tcp://192.0.2.10:2376", TLS: &TLSFiles{CA: "/nonexistent/ca.pem"}, Getenv: env(nil),
	})
	if !errors.Is(err, ErrEndpointConfig) {
		t.Errorf("unreadable CA: err = %v", err)
	}
	p := newTestPKI(t)
	host := tlsDaemon(t, p)
	_, _, _, err = Connect(context.Background(), ConnectOptions{
		Host: host, TLS: &TLSFiles{Cert: p.cert, Key: p.key}, Getenv: env(nil),
	})
	if !errors.Is(err, ErrEndpointConfig) {
		t.Errorf("untrusted daemon certificate: err = %v", err)
	}
	// Unreachable is not a configuration error.
	_, _, _, err = Connect(context.Background(), ConnectOptions{Host: "tcp://127.0.0.1:1", Getenv: env(nil)})
	if err == nil || errors.Is(err, ErrEndpointConfig) {
		t.Errorf("unreachable: err = %v, want a plain dial error", err)
	}
}

func TestConnect_ClassifiesTransientVersusConfig(t *testing.T) {
	plain := httptest.NewServer(&fakeDaemon{version: dockerVersion("1.47", "1.24")})
	defer plain.Close()
	p := newTestPKI(t)
	unavailable := httptest.NewServer(&fakeDaemon{status: http.StatusServiceUnavailable})
	defer unavailable.Close()
	forbidden := httptest.NewServer(&fakeDaemon{status: http.StatusForbidden})
	defer forbidden.Close()
	notDocker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("<html>login</html>"))
	}))
	defer notDocker.Close()

	// A socket the process may not open.
	lockedDir, err := os.MkdirTemp("", "bwlock")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(lockedDir)
	locked := serveUnixAt(t, filepath.Join(lockedDir, "d.sock"), &fakeDaemon{version: dockerVersion("1.47", "1.24")})
	if err := os.Chmod(locked, 0o000); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name       string
		opts       ConnectOptions
		wantConfig bool
	}{
		{"TLS client against plain HTTP", ConnectOptions{Host: "tcp://" + strings.TrimPrefix(plain.URL, "http://"), TLS: &TLSFiles{CA: p.ca}}, true},
		{"socket proxy 403", ConnectOptions{Host: forbidden.URL}, true},
		{"not a Docker API", ConnectOptions{Host: notDocker.URL}, true},
		{"proxy 503", ConnectOptions{Host: unavailable.URL}, false},
		{"connection refused", ConnectOptions{Host: "tcp://127.0.0.1:1"}, false},
		{"socket missing", ConnectOptions{Host: "unix:///nonexistent/bw.sock"}, false},
	}
	if os.Geteuid() != 0 { // root ignores the mode bits
		cases = append(cases, struct {
			name       string
			opts       ConnectOptions
			wantConfig bool
		}{"socket permission denied", ConnectOptions{Host: "unix://" + locked}, true})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tc.opts.Getenv = env(nil)
			_, _, _, err := Connect(context.Background(), tc.opts)
			if err == nil {
				t.Fatal("expected an error")
			}
			if got := errors.Is(err, ErrEndpointConfig); got != tc.wantConfig {
				t.Fatalf("config = %v, want %v (err: %v)", got, tc.wantConfig, err)
			}
		})
	}
}

func TestRedactHost(t *testing.T) {
	cases := map[string]string{
		"https://tok@192.0.2.10:2376":       "https://xxxxx@192.0.2.10:2376",
		"https://u:p@192.0.2.10/x@y":        "https://xxxxx@y", // over-masks; checkHost refuses such a host
		"tcp://192.0.2.10:2375":             "tcp://192.0.2.10:2375",
		"unix:///run/user@1000/docker.sock": "unix:///run/user@1000/docker.sock",
		"/var/run/docker.sock":              "/var/run/docker.sock",
	}
	for in, want := range cases {
		if got := RedactHost(in); got != want {
			t.Errorf("RedactHost(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestResolve_RefusesCredentialsOverPlaintext(t *testing.T) {
	for _, h := range []string{"tcp://tok@192.0.2.10:2375", "http://u:p@192.0.2.10:2375"} {
		_, err := ResolveEndpoint(ConnectOptions{Host: h, Getenv: env(nil)})
		if err == nil || !strings.Contains(err.Error(), "credentials") || strings.Contains(err.Error(), "tok@") {
			t.Errorf("%s: err = %v", h, err)
		}
	}
	if _, err := ResolveEndpoint(ConnectOptions{Host: "tcp://tok@192.0.2.10:2376", TLS: &TLSFiles{}, Getenv: env(nil)}); err != nil {
		t.Errorf("credentials over TLS should be allowed: %v", err)
	}
}

func TestConnect_UserinfoNeverInURLAndSentAsBasicAuth(t *testing.T) {
	tok := "tok-" + "notreal"
	// Unreachable: the transport error must not carry the token.
	_, _, _, err := Connect(context.Background(), ConnectOptions{Host: "https://" + tok + "@127.0.0.1:1", Getenv: env(nil)})
	if err == nil || strings.Contains(err.Error(), tok) {
		t.Fatalf("token leaked or no error: %v", err)
	}
	// Reachable: the userinfo arrives as an Authorization header.
	var gotUser, gotPass string
	var gotOK bool
	fd := &fakeDaemon{version: dockerVersion("1.47", "1.24")}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUser, gotPass, gotOK = r.BasicAuth()
		fd.ServeHTTP(w, r)
	}))
	defer srv.Close()
	c := New("http://ops:" + tok + "@" + strings.TrimPrefix(srv.URL, "http://"))
	if strings.Contains(c.BaseURL, tok) {
		t.Fatalf("BaseURL kept the credentials: %s", c.BaseURL)
	}
	if _, err := c.Negotiate(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !gotOK || gotUser != "ops" || gotPass != tok {
		t.Errorf("basic auth = %v %q", gotOK, gotUser)
	}
}

func TestResolve_MalformedHostRefusedRedacted(t *testing.T) {
	tok := "tok-" + "notreal"
	for _, h := range []string{"https://" + tok + "@192.0.2.1%zz", "tcp://" + tok + "@192.0.2.1%zz"} {
		_, _, _, err := Connect(context.Background(), ConnectOptions{Host: h, TLS: &TLSFiles{}, Getenv: env(nil)})
		if !errors.Is(err, ErrEndpointConfig) || strings.Contains(err.Error(), tok) {
			t.Errorf("%s: err = %v", h, err)
		}
	}
}

func TestClient_DoesNotFollowRedirects(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		http.Redirect(w, r, "/elsewhere", http.StatusFound)
	}))
	defer srv.Close()
	_, err := New(srv.URL).Negotiate(context.Background())
	if err == nil || hits != 1 {
		t.Fatalf("hits = %d, err = %v; want one request and a refusal", hits, err)
	}
}

func TestResolve_CredentialsWithReservedCharactersNeverLeak(t *testing.T) {
	sec := "s3cr" + "notreal"
	for _, h := range []string{
		"https://user:" + sec + "#x@192.0.2.10:2376",
		"https://user:" + sec + "/x@192.0.2.10:2376",
		"https://" + sec + "?x@192.0.2.10:2376",
		"tcp://" + sec + "#x@192.0.2.10:2376",
	} {
		ep, err := ResolveEndpoint(ConnectOptions{Host: h, TLS: &TLSFiles{}, Getenv: env(nil)})
		if err == nil {
			t.Errorf("%s: accepted as %+v", RedactHost(h), ep)
			continue
		}
		if strings.Contains(err.Error(), sec) {
			t.Errorf("secret leaked: %v", err)
		}
		if strings.Contains(RedactHost(h), sec) {
			t.Errorf("RedactHost leaked: %s", RedactHost(h))
		}
	}
	// Percent-encoded credentials work.
	if _, err := ResolveEndpoint(ConnectOptions{Host: "https://user:a%2Fb%23c@192.0.2.10:2376", Getenv: env(nil)}); err != nil {
		t.Errorf("encoded credentials refused: %v", err)
	}
	if _, err := ResolveEndpoint(ConnectOptions{Host: "https://192.0.2.10:2376/?x=1", Getenv: env(nil)}); err == nil {
		t.Error("query accepted")
	}
}

func TestResolve_OddHostsRefusedWithoutEcho(t *testing.T) {
	sec := "s3cr" + "notreal"
	for _, h := range []string{
		"unix://" + sec + "@localhost/var/run/docker.sock",
		"u:" + sec + "@127.0.0.1:1",
		sec + "@https://192.0.2.10",
		"HTTPS://" + sec + "@192.0.2.10",
		"docker.sock",
	} {
		_, err := ResolveEndpoint(ConnectOptions{Host: h, Getenv: env(nil)})
		if err == nil {
			t.Errorf("accepted %q", RedactHost(h))
			continue
		}
		if strings.Contains(err.Error(), sec) {
			t.Errorf("secret leaked: %v", err)
		}
	}
	// Ordinary hosts still resolve.
	for _, h := range []string{"unix:///var/run/docker.sock", "/var/run/docker.sock", "unix:///run/user@1000/docker.sock",
		"tcp://socket-proxy:2375", "https://192.0.2.10:2376", "https://[2001:db8::1]:2376"} {
		if _, err := ResolveEndpoint(ConnectOptions{Host: h, Getenv: env(nil)}); err != nil {
			t.Errorf("%s refused: %v", h, err)
		}
	}
}

func TestResolve_LeftoverTLSEnvOnDefaultSocketRefused(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ca.pem"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(t.TempDir(), "nohome")
	for _, e := range []map[string]string{
		{"HOME": home, "DOCKER_TLS_VERIFY": "1", "DOCKER_CERT_PATH": dir},
		{"HOME": home, "DOCKER_TLS": "1"},
	} {
		if _, err := ResolveEndpoint(ConnectOptions{Getenv: env(e)}); err == nil {
			t.Errorf("env %v on the default socket accepted", e)
		}
	}
}
