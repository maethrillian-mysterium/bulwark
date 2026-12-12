package notifier

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"net/smtp"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// parseSMTPURL: smtp://[user[:pass]@]host[:port]/?from=ADDR&to=A,B[&auth=&encryption=&subject=&fromname=]
// Doc: https://shoutrrr.nickfedor.com/v0.26.0/services/email/smtp/
// auth: Unknown (default; Plain when credentials are given) | None | Plain |
// Login | CRAMMD5. encryption: Auto (default; implicit TLS on port 465, else
// STARTTLS when offered) | None | ExplicitTLS | ImplicitTLS. Credentials are
// only ever sent over TLS (net/smtp refuses plain auth on a clear channel).
// Not supported (error): OAuth2, skiptlsverify, usehtml, clienthost, timeout.
func parseSMTPURL(u *url.URL) (*ShoutrrrChannel, error) {
	host := u.Hostname()
	if host == "" {
		return nil, errors.New("a host is required")
	}
	q, err := queryParams(u)
	if err != nil {
		return nil, err
	}
	if err := checkParams(q, "from", "fromaddress", "to", "toaddresses", "auth", "encryption", "subject", "fromname"); err != nil {
		return nil, err
	}
	port := 25
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return nil, errors.New("invalid port")
		}
		port = n
	}
	from := q.Get("fromaddress")
	if from == "" {
		from = q.Get("from")
	}
	toRaw := q.Get("toaddresses")
	if toRaw == "" {
		toRaw = q.Get("to")
	}
	fa, err := mail.ParseAddress(from)
	if err != nil {
		return nil, errors.New("parameter \"from\" must be a valid address")
	}
	if n := q.Get("fromname"); n != "" {
		fa.Name = n
	}
	var to []string
	for _, t := range splitList(toRaw) {
		a, err := mail.ParseAddress(t)
		if err != nil {
			return nil, errors.New("parameter \"to\" has an invalid address")
		}
		to = append(to, a.Address)
	}
	if len(to) == 0 {
		return nil, errors.New("parameter \"to\" is required")
	}
	var user, pass string
	if u.User != nil {
		user = u.User.Username()
		pass, _ = u.User.Password()
	}
	authMode := strings.ToLower(q.Get("auth"))
	switch authMode {
	case "", "unknown":
		authMode = "plain"
		if user == "" {
			authMode = "none"
		}
	case "none", "plain", "login", "crammd5":
	default:
		return nil, errors.New("parameter \"auth\" must be Unknown, None, Plain, Login or CRAMMD5")
	}
	if authMode != "none" && user == "" {
		return nil, errors.New("parameter \"auth\" needs a username in the URL")
	}
	enc := strings.ToLower(q.Get("encryption"))
	switch enc {
	case "", "auto":
		enc = "auto"
		if port == 465 {
			enc = "implicit"
		}
	case "none":
	case "explicittls":
		enc = "explicit"
	case "implicittls":
		enc = "implicit"
	default:
		return nil, errors.New("parameter \"encryption\" must be Auto, None, ExplicitTLS or ImplicitTLS")
	}
	if authMode != "none" && enc == "none" && !isLocalName(host) {
		return nil, errors.New("credentials need TLS: encryption=None is only allowed for localhost")
	}
	subj := strings.NewReplacer("\r", " ", "\n", " ").Replace(q.Get("subject"))

	ch := &ShoutrrrChannel{limits: shoutrrrLimits{Title: 200, Body: 20000}}
	ch.secrets = []string{pass, user}
	if user != "" {
		ch.basicAuth = []string{user + ":" + pass}
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	ch.send = func(ctx context.Context, c *ShoutrrrChannel, m shoutrrrOut) error {
		title := m.Title
		if subj != "" && !m.Urgent && !c.tmpl.hasTitle() {
			title = subj
		}
		now := time.Now()
		if c.now != nil {
			now = c.now()
		}
		msg := buildPlainMessage(fa.String(), to, oneLine(title), m.Body, now, m.Urgent)
		var auth smtp.Auth
		switch authMode {
		case "plain":
			auth = smtp.PlainAuth("", user, pass, host)
		case "login":
			auth = &loginAuth{user, pass, host}
		case "crammd5":
			auth = &tlsOnlyAuth{smtp.CRAMMD5Auth(user, pass)}
		}
		var err error
		if c.mailSend != nil {
			err = c.mailSend(fa.Address, to, msg)
		} else {
			err = smtpDeliver(ctx, addr, host, enc, auth, fa.Address, to, msg)
		}
		if err != nil {
			return c.fail("send failed: %v", err)
		}
		return nil
	}
	return ch, nil
}

func (t *shoutrrrTemplates) hasTitle() bool { return t != nil && t.title != nil }

func buildPlainMessage(from string, to []string, subject, body string, now time.Time, urgent bool) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "From: %s\r\n", from)
	fmt.Fprintf(&b, "To: %s\r\n", strings.Join(to, ", "))
	fmt.Fprintf(&b, "Date: %s\r\n", now.Format(time.RFC1123Z))
	fmt.Fprintf(&b, "Subject: %s\r\n", encodeHeader(subject))
	if urgent {
		b.WriteString("Importance: high\r\nX-Priority: 1\r\n")
	}
	b.WriteString("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n")
	b.WriteString(strings.ReplaceAll(strings.ReplaceAll(body, "\r\n", "\n"), "\n", "\r\n"))
	b.WriteString("\r\n")
	return b.Bytes()
}

func smtpDeliver(ctx context.Context, addr, host, enc string, auth smtp.Auth, from string, to []string, msg []byte) error {
	d := &net.Dialer{Timeout: 15 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	tlsCfg := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
	if enc == "implicit" {
		conn = tls.Client(conn, tlsCfg)
	}
	// The whole exchange is bounded by the earlier of ctx and 30s, and a ctx
	// cancel closes the connection so a blocked read returns at once.
	deadline := time.Now().Add(30 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	cl, err := smtp.NewClient(conn, host)
	if err != nil {
		_ = conn.Close()
		return err
	}
	defer func() { _ = cl.Close() }()
	if enc == "auto" || enc == "explicit" {
		if ok, _ := cl.Extension("STARTTLS"); ok {
			if err := cl.StartTLS(tlsCfg); err != nil {
				return err
			}
		} else if enc == "explicit" {
			return errors.New("server does not offer STARTTLS")
		}
	}
	if auth != nil {
		if err := cl.Auth(auth); err != nil {
			return err
		}
	}
	if err := cl.Mail(from); err != nil {
		return err
	}
	for _, r := range to {
		if err := cl.Rcpt(r); err != nil {
			return err
		}
	}
	w, err := cl.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(msg); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return cl.Quit()
}

// loginAuth implements the LOGIN SASL mechanism over TLS only.
type loginAuth struct{ user, pass, host string }

func (a *loginAuth) Start(si *smtp.ServerInfo) (string, []byte, error) {
	if !si.TLS && !isLocalName(si.Name) {
		return "", nil, errors.New("refusing LOGIN auth on an unencrypted connection")
	}
	return "LOGIN", nil, nil
}

func isLocalName(n string) bool { return n == "localhost" || n == "127.0.0.1" || n == "::1" }

// tlsOnlyAuth refuses to start the wrapped mechanism on a clear channel
// (CRAM-MD5 does not send the password but the exchange is still offline-
// attackable and the message follows in the clear).
type tlsOnlyAuth struct{ smtp.Auth }

func (a *tlsOnlyAuth) Start(si *smtp.ServerInfo) (string, []byte, error) {
	if !si.TLS && !isLocalName(si.Name) {
		return "", nil, errors.New("refusing CRAM-MD5 auth on an unencrypted connection")
	}
	return a.Auth.Start(si)
}

func (a *loginAuth) Next(from []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	switch strings.ToLower(strings.TrimSuffix(string(from), ":")) {
	case "username":
		return []byte(a.user), nil
	case "password":
		return []byte(a.pass), nil
	}
	return nil, errors.New("unexpected LOGIN challenge")
}
