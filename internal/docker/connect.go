package docker

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// Connection discovery, the way the docker CLI does it.
//
// Order (first match wins):
//
//  1. an explicit host: --docker-host, else docker.host in the config file
//  2. DOCKER_HOST
//  3. the context named by DOCKER_CONTEXT, else the CLI's current context
//     (currentContext in $DOCKER_CONFIG/config.json, default ~/.docker)
//  4. the default socket, unix:///var/run/docker.sock
//
// bulwark's own settings rank above the environment, matching its general
// precedence (flag > config > discovered default). As in the CLI,
// DOCKER_HOST beats DOCKER_CONTEXT, and the context named "default" means
// "no context".
//
// TLS: docker.tls in the config, when enabled, applies to whichever endpoint
// was chosen. Otherwise an explicit host or DOCKER_HOST takes TLS from
// DOCKER_TLS_VERIFY and DOCKER_CERT_PATH, and a context from its own TLS
// directory. TLS is always verified: a context with SkipTLSVerify and
// DOCKER_TLS without DOCKER_TLS_VERIFY (the CLI's "encrypt but don't verify")
// are refused, not honoured.

// TLSFiles names the PEM files for a TLS connection to the daemon. CA empty
// means the system roots; Cert and Key are the client pair (both or
// neither).
type TLSFiles struct {
	CA   string
	Cert string
	Key  string
}

// ConnectOptions are the inputs to discovery.
type ConnectOptions struct {
	// Host is the explicit endpoint (--docker-host or docker.host); empty
	// means discover.
	Host string
	// TLS is docker.tls when enabled; nil otherwise.
	TLS *TLSFiles

	// Getenv reads the environment; nil means os.Getenv. Tests inject it.
	Getenv func(string) string
}

// Endpoint is the outcome of discovery.
type Endpoint struct {
	// Host is the endpoint as written by its source.
	Host string
	// Source says where Host came from, for the startup log line.
	Source string
	// TLS is the TLS material in use, nil for a plain connection.
	TLS *TLSFiles

	// tlsFrom names where TLS came from, for error messages.
	tlsFrom string
}

// Redacted is Host with its whole userinfo masked, for logs and errors (an
// https://user:token@proxy host sends the userinfo as basic auth, and a
// token can sit in the user part alone).
func (ep Endpoint) Redacted() string { return RedactHost(ep.Host) }

// RedactHost masks the userinfo of a Docker host URL ("https://tok@h" ->
// "https://xxxxx@h"). An "@" in the path (unix:///run/user@1000/...) is
// left alone.
func RedactHost(h string) string {
	scheme, rest, ok := strings.Cut(h, "://")
	if !ok {
		return h
	}
	var at int
	switch scheme {
	case "unix", "npipe":
		// A path: userinfo would end at the first "/", and an "@" later
		// in the path (/run/user@1000/...) is not a credential.
		authority := rest
		if i := strings.IndexAny(rest, "/?#"); i >= 0 {
			authority = rest[:i]
		}
		at = strings.LastIndex(authority, "@")
	default:
		// A network host: mask up to the LAST "@" anywhere, so a
		// credential holding "/", "?" or "#" is still covered. checkHost
		// refuses a host whose "@" is not userinfo.
		at = strings.LastIndex(rest, "@")
	}
	if at < 0 {
		return h
	}
	return scheme + "://xxxxx@" + rest[at+1:]
}

// hasUserinfo reports whether h carries credentials in its authority.
func hasUserinfo(h string) bool { return RedactHost(h) != h }

// ErrEndpointConfig is returned (wrapped) when the endpoint or its TLS
// settings are wrong: an unreadable CA, an unsupported scheme, a context
// that does not exist, an unverified-TLS request. Unlike an unreachable
// daemon, waiting does not fix it, so every command fails on it.
var ErrEndpointConfig = errors.New("docker: endpoint configuration")

const (
	SourceExplicit = "--docker-host / docker.host"
	SourceEnv      = "DOCKER_HOST"
	SourceDefault  = "default socket"
)

// ResolveEndpoint runs discovery. It reads the environment and the CLI's
// config directory but makes no network call.
func ResolveEndpoint(opts ConnectOptions) (Endpoint, error) {
	getenv := opts.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	// envTLS applies to the CLI's "default context" (an explicit host or
	// DOCKER_HOST) unless docker.tls is set, which always wins.
	defaultCtxTLS := func() (*TLSFiles, error) {
		if opts.TLS != nil {
			return nil, nil
		}
		return envTLS(getenv)
	}
	var ep Endpoint
	switch {
	case opts.Host != "":
		ep = Endpoint{Host: opts.Host, Source: SourceExplicit}
		tf, err := defaultCtxTLS()
		if err != nil {
			return Endpoint{}, err
		}
		ep.TLS = tf
		ep.tlsFrom = "DOCKER_TLS_VERIFY"
	case getenv("DOCKER_HOST") != "":
		ep = Endpoint{Host: getenv("DOCKER_HOST"), Source: SourceEnv}
		tf, err := defaultCtxTLS()
		if err != nil {
			return Endpoint{}, err
		}
		ep.TLS = tf
		ep.tlsFrom = "DOCKER_TLS_VERIFY"
	default:
		cep, ok, err := contextEndpoint(getenv)
		if err != nil {
			return Endpoint{}, err
		}
		if ok {
			ep = cep
		} else {
			// The CLI's default context: env TLS applies here too, so a
			// leftover DOCKER_TLS_VERIFY is refused by checkHost rather
			// than silently ignored.
			ep = Endpoint{Host: "unix://" + DefaultSocketPath, Source: SourceDefault}
			tf, err := defaultCtxTLS()
			if err != nil {
				return Endpoint{}, err
			}
			ep.TLS = tf
			ep.tlsFrom = "DOCKER_TLS_VERIFY"
		}
	}
	if opts.TLS != nil {
		tf := *opts.TLS
		ep.TLS = &tf
		ep.tlsFrom = "docker.tls"
	}
	if err := checkHost(ep); err != nil {
		return Endpoint{}, err
	}
	return ep, nil
}

// checkHost refuses schemes the client cannot speak and TLS on a transport
// that cannot carry it.
func checkHost(ep Endpoint) error {
	h := ep.Redacted()
	tlsFrom := ep.tlsFrom
	if tlsFrom == "" {
		tlsFrom = "the context's TLS directory"
	}
	scheme, _, hasScheme := strings.Cut(h, "://")
	if !hasScheme {
		// A bare value is a socket path, and only an absolute one: the
		// CLI would read "host:port" as tcp, so refuse rather than guess,
		// and don't echo it (it could be "user:token@host").
		if !strings.HasPrefix(ep.Host, "/") {
			return fmt.Errorf("docker: endpoint from %s is neither an absolute socket path nor a URL; use unix:///path, tcp://host:port or https://host:port", ep.Source)
		}
		scheme = "unix"
	}
	if strings.TrimLeft(scheme, "abcdefghijklmnopqrstuvwxyz") != "" {
		// Not a plain lower-case scheme (could be "token@https"): refuse
		// without echoing it.
		return fmt.Errorf("docker: endpoint from %s has an unsupported scheme (want unix://, tcp://, http:// or https://, lower case)", ep.Source)
	}
	switch scheme {
	case "tcp", "http", "https":
		// Parse now, so a malformed host is refused here with the
		// redacted form instead of later in a url.Error that quotes it raw.
		u, err := url.Parse("http://" + strings.SplitN(ep.Host, "://", 2)[1])
		if err != nil {
			return fmt.Errorf("docker: endpoint %q (from %s) is not a valid URL", h, ep.Source)
		}
		// An "@" that url.Parse does not read as userinfo (a credential
		// holding "/", "?" or "#" unescaped) would be dialled as a host
		// name and sent nowhere as auth. Refuse; percent-encode instead.
		if strings.Contains(ep.Host, "@") && (u.User == nil || strings.Contains(u.Host+u.Path+u.RawQuery+u.Fragment, "@")) {
			return fmt.Errorf("docker: endpoint %q (from %s) has an \"@\" outside its userinfo; percent-encode \"/\", \"?\" and \"#\" in credentials", h, ep.Source)
		}
		if u.RawQuery != "" || u.Fragment != "" {
			return fmt.Errorf("docker: endpoint %q (from %s) must not carry a query or fragment", h, ep.Source)
		}
	}
	switch scheme {
	case "unix":
		if hasUserinfo(ep.Host) {
			return fmt.Errorf("docker: endpoint %q (from %s): a Unix socket takes no credentials", h, ep.Source)
		}
		if ep.TLS != nil {
			return fmt.Errorf("docker: TLS is set (by %s) but the endpoint %q (from %s) is a Unix socket; TLS needs tcp:// or https://", tlsFrom, h, ep.Source)
		}
	case "http":
		if hasUserinfo(ep.Host) {
			return fmt.Errorf("docker: endpoint %q (from %s) carries credentials over plain http://; use https://", h, ep.Source)
		}
		if ep.TLS != nil {
			return fmt.Errorf("docker: TLS is set (by %s) but the endpoint %q (from %s) is plain http://; use tcp:// or https://", tlsFrom, h, ep.Source)
		}
	case "tcp":
		if ep.TLS == nil && hasUserinfo(ep.Host) {
			return fmt.Errorf("docker: endpoint %q (from %s) carries credentials over plain TCP; enable docker.tls or use https://", h, ep.Source)
		}
	case "https":
	case "ssh":
		return fmt.Errorf("docker: endpoint %q (from %s): ssh:// is not supported; expose the daemon through a socket proxy over tcp:// (with TLS) instead", h, ep.Source)
	case "npipe":
		return fmt.Errorf("docker: endpoint %q (from %s): Windows named pipes are not supported", h, ep.Source)
	default:
		return fmt.Errorf("docker: endpoint %q (from %s): unsupported scheme %q (want unix://, tcp://, http:// or https://)", h, ep.Source, scheme)
	}
	return nil
}

// envTLS reads DOCKER_TLS_VERIFY / DOCKER_CERT_PATH as the CLI does: any
// non-empty DOCKER_TLS_VERIFY turns verified TLS on, with ca.pem, cert.pem
// and key.pem from DOCKER_CERT_PATH (default ~/.docker).
func envTLS(getenv func(string) string) (*TLSFiles, error) {
	if getenv("DOCKER_TLS_VERIFY") == "" {
		if getenv("DOCKER_TLS") != "" {
			return nil, errors.New("docker: DOCKER_TLS is set without DOCKER_TLS_VERIFY, which means TLS without checking the daemon's certificate; bulwark refuses that. Set DOCKER_TLS_VERIFY=1 (and DOCKER_CERT_PATH) or configure docker.tls")
		}
		return nil, nil
	}
	dir := getenv("DOCKER_CERT_PATH")
	if dir == "" {
		cd, err := cliConfigDir(getenv)
		if err != nil {
			return nil, fmt.Errorf("docker: DOCKER_TLS_VERIFY is set: %w", err)
		}
		dir = cd
	}
	tf := pemDirFiles(dir)
	// The CLI always reads $DOCKER_CERT_PATH/ca.pem and fails without it;
	// do the same rather than fall back to the system roots and surface a
	// mistyped path later as a puzzling x509 error.
	if tf.CA == "" {
		return nil, fmt.Errorf("docker: DOCKER_TLS_VERIFY is set but %s does not exist; set DOCKER_CERT_PATH to the directory holding ca.pem (and cert.pem, key.pem)", filepath.Join(dir, "ca.pem"))
	}
	return tf, nil
}

// pemDirFiles names the CLI's standard file names in dir, keeping only the
// ones that exist (a CA-only directory verifies the server without a client
// certificate).
func pemDirFiles(dir string) *TLSFiles {
	tf := &TLSFiles{}
	if fileExists(filepath.Join(dir, "ca.pem")) {
		tf.CA = filepath.Join(dir, "ca.pem")
	}
	if fileExists(filepath.Join(dir, "cert.pem")) {
		tf.Cert = filepath.Join(dir, "cert.pem")
	}
	if fileExists(filepath.Join(dir, "key.pem")) {
		tf.Key = filepath.Join(dir, "key.pem")
	}
	return tf
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

// cliConfigDir is $DOCKER_CONFIG, else $HOME/.docker.
func cliConfigDir(getenv func(string) string) (string, error) {
	if d := getenv("DOCKER_CONFIG"); d != "" {
		return d, nil
	}
	home := getenv("HOME")
	if home == "" {
		h, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("cannot find the docker CLI config directory: %w", err)
		}
		home = h
	}
	return filepath.Join(home, ".docker"), nil
}

// contextMeta mirrors contexts/meta/<id>/meta.json.
type contextMeta struct {
	Name      string `json:"Name"`
	Endpoints map[string]struct {
		Host          string `json:"Host"`
		SkipTLSVerify bool   `json:"SkipTLSVerify"`
	} `json:"Endpoints"`
}

// contextEndpoint resolves DOCKER_CONTEXT or the CLI's current context.
// ok is false when neither names a context other than "default".
func contextEndpoint(getenv func(string) string) (Endpoint, bool, error) {
	name := getenv("DOCKER_CONTEXT")
	from := "DOCKER_CONTEXT"
	dir, dirErr := cliConfigDir(getenv)
	if name == "" {
		if dirErr != nil {
			// No home directory (common in a container): no CLI config,
			// so no current context.
			return Endpoint{}, false, nil
		}
		cur, err := currentContext(dir)
		if err != nil {
			return Endpoint{}, false, err
		}
		name, from = cur, "currentContext in "+filepath.Join(dir, "config.json")
	}
	if name == "" || name == "default" {
		return Endpoint{}, false, nil
	}
	if dirErr != nil {
		return Endpoint{}, false, fmt.Errorf("docker: context %q (from %s): %w", name, from, dirErr)
	}
	sum := sha256.Sum256([]byte(name))
	id := hex.EncodeToString(sum[:])
	metaPath := filepath.Join(dir, "contexts", "meta", id, "meta.json")
	b, err := os.ReadFile(metaPath) // #nosec G304 -- path built from the CLI config dir and a hash
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return Endpoint{}, false, fmt.Errorf("docker: context %q (from %s) does not exist (no %s)", name, from, metaPath)
		}
		return Endpoint{}, false, fmt.Errorf("docker: context %q (from %s): %w", name, from, err)
	}
	var meta contextMeta
	if err := json.Unmarshal(b, &meta); err != nil {
		return Endpoint{}, false, fmt.Errorf("docker: context %q: parse %s: %w", name, metaPath, err)
	}
	dep, ok := meta.Endpoints["docker"]
	if !ok || dep.Host == "" {
		return Endpoint{}, false, fmt.Errorf("docker: context %q has no docker endpoint host", name)
	}
	source := fmt.Sprintf("docker context %q (from %s)", name, from)
	if dep.SkipTLSVerify {
		return Endpoint{}, false, fmt.Errorf("docker: %s sets SkipTLSVerify; bulwark always verifies the daemon's certificate. Recreate the context with a CA (docker context create --docker ca=...)", source)
	}
	ep := Endpoint{Host: dep.Host, Source: source}
	tlsDir := filepath.Join(dir, "contexts", "tls", id, "docker")
	// A context without TLS material is a plain connection, as in the CLI.
	if tf := pemDirFiles(tlsDir); *tf != (TLSFiles{}) {
		ep.TLS = tf
	}
	return ep, true, nil
}

// transient reports whether err is one a later retry can cure: the daemon
// or proxy is not listening (yet), the call timed out, the connection was
// dropped, or a proxy answered 5xx.
func transient(err error) bool {
	if errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) {
		// Socket permissions: the group or mount is wrong; waiting does
		// not change it.
		return false
	}
	if errors.Is(err, errDaemonUnavailable) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Op == "dial" {
		return true
	}
	var nerr net.Error
	if errors.As(err, &nerr) && nerr.Timeout() {
		return true
	}
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, syscall.ENOENT)
}

// currentContext reads currentContext from config.json; a missing file means
// no current context.
func currentContext(dir string) (string, error) {
	p := filepath.Join(dir, "config.json")
	b, err := os.ReadFile(p) // #nosec G304 -- the CLI's own config file
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, fs.ErrPermission) {
			return "", nil
		}
		return "", fmt.Errorf("docker: read %s: %w", p, err)
	}
	var cfg struct {
		CurrentContext string `json:"currentContext"`
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		return "", fmt.Errorf("docker: parse %s: %w", p, err)
	}
	return cfg.CurrentContext, nil
}

// LoadTLSConfig builds a verifying client tls.Config from tf. The daemon's
// certificate is always checked: against CA when set, else the system
// roots. Errors name files, never their contents.
func LoadTLSConfig(tf *TLSFiles) (*tls.Config, error) {
	if tf == nil {
		return nil, nil
	}
	if (tf.Cert == "") != (tf.Key == "") {
		return nil, errors.New("docker: TLS client certificate and key must be set together (docker.tls.cert and docker.tls.key, or cert.pem and key.pem)")
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if tf.CA != "" {
		pem, err := os.ReadFile(tf.CA) // #nosec G304 -- operator-configured CA path
		if err != nil {
			return nil, fmt.Errorf("docker: read TLS CA %s: %w", tf.CA, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("docker: TLS CA %s holds no PEM certificate", tf.CA)
		}
		cfg.RootCAs = pool
	}
	if tf.Cert != "" {
		pair, err := tls.LoadX509KeyPair(tf.Cert, tf.Key)
		if err != nil {
			// The tls error can quote PEM block types but not key bytes.
			return nil, fmt.Errorf("docker: load TLS client certificate %s / key %s: %w", tf.Cert, tf.Key, err)
		}
		cfg.Certificates = []tls.Certificate{pair}
	}
	return cfg, nil
}

// NewForEndpoint builds a Client for a resolved endpoint, with TLS when the
// endpoint carries it. It makes no network call; see Connect.
func NewForEndpoint(ep Endpoint) (*Client, error) {
	if err := checkHost(ep); err != nil {
		return nil, err
	}
	tc, err := LoadTLSConfig(ep.TLS)
	if err != nil {
		return nil, err
	}
	return newClient(ep.Host, tc), nil
}

// Connect resolves the endpoint, builds the client and negotiates the API
// version. The returned client is pinned to the negotiated version. On a
// refused runtime or version the error wraps ErrUnsupportedRuntime.
func Connect(ctx context.Context, opts ConnectOptions) (*Client, Endpoint, *ServerVersion, error) {
	ep, err := ResolveEndpoint(opts)
	if err != nil {
		return nil, Endpoint{}, nil, fmt.Errorf("%w: %w", ErrEndpointConfig, err)
	}
	c, err := NewForEndpoint(ep)
	if err != nil {
		return nil, ep, nil, fmt.Errorf("%w: %w", ErrEndpointConfig, err)
	}
	sv, err := c.Negotiate(ctx)
	if err != nil {
		// Fail closed: only an error that waiting can fix (nothing
		// listening yet, a timeout, a dropped connection, a 5xx from a
		// proxy whose daemon is restarting) stays unclassified. Anything
		// else that reached a listener (a TLS alert or verification
		// failure, TLS against plain HTTP or the reverse, a 4xx, a body
		// that is not /version) is the endpoint's configuration.
		if !errors.Is(err, ErrUnsupportedRuntime) && !errors.Is(err, ErrEndpointConfig) && !transient(err) {
			err = fmt.Errorf("%w: %w", ErrEndpointConfig, err)
		}
		return nil, ep, sv, fmt.Errorf("%w (endpoint %s from %s)", err, ep.Redacted(), ep.Source)
	}
	return c, ep, sv, nil
}
