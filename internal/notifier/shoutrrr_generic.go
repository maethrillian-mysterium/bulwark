package notifier

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

var headerNameRe = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)

// parseGenericURL: generic://host[:port]/path[?method=&contenttype=&template=json&titlekey=&messagekey=&disabletls=][&@Header=value][&$extra=value]
// and generic+https:// / generic+http:// (target scheme taken from the URL).
// Doc: https://shoutrrr.nickfedor.com/v0.26.0/services/specialized/generic/
// Without template=json the body is plain text ("title\n\nbody"); with it a JSON
// object {titlekey: title, messagekey: message, $extras...}. Not supported
// (error): other templates, skiptlsverify, title, __reserved forwarding and
// forwarding of arbitrary query params to the target.
func parseGenericURL(u *url.URL, scheme string) (*ShoutrrrChannel, error) {
	if u.Host == "" {
		return nil, errors.New("a host is required")
	}
	raw, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return nil, errMalformedQuery
	}
	headers := map[string]string{}
	extras := map[string]string{}
	rest := url.Values{}
	for k, v := range raw {
		if len(v) == 0 {
			continue
		}
		if len(v) > 1 {
			return nil, errors.New("a duplicate parameter is present")
		}
		switch {
		case strings.HasPrefix(k, "@"):
			name := k[1:]
			if !headerNameRe.MatchString(name) || strings.ContainsAny(v[0], "\r\n") {
				return nil, errors.New("invalid @header entry")
			}
			name = http.CanonicalHeaderKey(name)
			if _, dup := headers[name]; dup {
				return nil, fmt.Errorf("duplicate @header %s", name)
			}
			headers[name] = v[0]
		case strings.HasPrefix(k, "$"):
			if k == "$" {
				return nil, errors.New("invalid $extra entry")
			}
			extras[k[1:]] = v[0]
		default:
			rest[k] = v
		}
	}
	q, err := lowerQuery(rest)
	if err != nil {
		return nil, err
	}
	if err := checkParams(q, "method", "contenttype", "template", "titlekey", "messagekey", "disabletls"); err != nil {
		return nil, err
	}
	target := "https"
	switch scheme {
	case "generic":
		dis, err := parseYesNo("disabletls", q.Get("disabletls"), false)
		if err != nil {
			return nil, err
		}
		target = schemeFor(dis)
	case "generic+https":
	case "generic+http":
		target = "http"
	default:
		return nil, errors.New("scheme must be generic, generic+http or generic+https")
	}
	if scheme != "generic" && q.Get("disabletls") != "" {
		return nil, errors.New("parameter \"disabletls\" has no effect for generic+ URLs")
	}
	method := strings.ToUpper(q.Get("method"))
	switch method {
	case "":
		method = "POST"
	case "POST", "PUT", "PATCH":
	default:
		return nil, errors.New("parameter \"method\" must be POST, PUT or PATCH")
	}
	jsonBody := false
	switch strings.ToLower(q.Get("template")) {
	case "":
	case "json":
		jsonBody = true
	default:
		return nil, errors.New("parameter \"template\" only supports json")
	}
	if len(extras) > 0 && !jsonBody {
		return nil, errors.New("$extra fields need template=json")
	}
	ctype := q.Get("contenttype")
	if strings.ContainsAny(ctype, "\r\n") {
		return nil, errors.New("invalid contenttype")
	}
	if ctype == "" {
		ctype = "text/plain; charset=utf-8"
		if jsonBody {
			ctype = "application/json"
		}
	}
	titleKey, msgKey := q.Get("titlekey"), q.Get("messagekey")
	if titleKey == "" {
		titleKey = "title"
	}
	if msgKey == "" {
		msgKey = "message"
	}
	var user, pass string
	if u.User != nil {
		user = u.User.Username()
		pass, _ = u.User.Password()
	}
	path := u.EscapedPath()
	host := u.Host

	ch := &ShoutrrrChannel{limits: shoutrrrLimits{Title: 1000, Body: 8000}}
	ch.secrets = []string{user, pass, path, strings.Trim(path, "/")}
	for _, seg := range strings.Split(strings.Trim(u.Path, "/"), "/") {
		if len(seg) >= 6 {
			ch.secrets = append(ch.secrets, seg)
		}
	}
	for _, v := range headers {
		ch.secrets = append(ch.secrets, v)
	}
	for _, v := range extras {
		ch.secrets = append(ch.secrets, v)
	}
	if user != "" {
		ch.basicAuth = []string{user + ":" + pass}
	}
	ch.send = func(ctx context.Context, c *ShoutrrrChannel, m shoutrrrOut) error {
		var body []byte
		if jsonBody {
			obj := map[string]string{}
			for k, v := range extras {
				obj[k] = v
			}
			obj[titleKey], obj[msgKey] = m.Title, m.Body
			b, err := json.Marshal(obj)
			if err != nil {
				return c.fail("marshal: %v", err)
			}
			body = b
		} else {
			body = []byte(m.Title + "\n\n" + m.Body)
		}
		req, err := c.newReq(ctx, method, target+"://"+host+path, ctype, body)
		if err != nil {
			return err
		}
		if user != "" {
			req.SetBasicAuth(user, pass)
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		return c.expect2xx(req)
	}
	return ch, nil
}
