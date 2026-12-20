package notifier

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/maethrillian-mysterium/bulwark/pkg/types"
)

// parseGotify: gotify://host[:port][/path]/TOKEN[?priority=&disabletls=]
// Doc: https://shoutrrr.nickfedor.com/v0.26.0/services/push/gotify/
// The token is always sent in the X-Gotify-Key header, never in the URL, so
// useheader=no is rejected. skiptlsverify and title are rejected too.
func parseGotify(u *url.URL) (*ShoutrrrChannel, error) {
	if u.Host == "" {
		return nil, fmt.Errorf("a host is required")
	}
	q, err := queryParams(u)
	if err != nil {
		return nil, err
	}
	if err := checkParams(q, "priority", "disabletls"); err != nil {
		return nil, err
	}
	// Split the escaped path so an encoded "?" or "/" in the prefix stays
	// encoded in the request URL; only the token is decoded.
	segs := strings.Split(strings.Trim(u.EscapedPath(), "/"), "/")
	token, err := url.PathUnescape(segs[len(segs)-1])
	if err != nil {
		return nil, fmt.Errorf("the application token is not valid path text")
	}
	if token == "" {
		return nil, fmt.Errorf("the application token is the last path segment")
	}
	prefix := strings.Join(segs[:len(segs)-1], "/")
	if prefix != "" {
		prefix = "/" + prefix
	}
	prio := -1
	if p := q.Get("priority"); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || n > 10 {
			return nil, fmt.Errorf("parameter \"priority\" must be 0-10")
		}
		prio = n
	}
	dis, err := parseYesNo("disabletls", q.Get("disabletls"), false)
	if err != nil {
		return nil, err
	}
	scheme, host := schemeFor(dis), u.Host
	ch := &ShoutrrrChannel{limits: shoutrrrLimits{Title: 200, Body: 4000}, secrets: []string{token}}
	ch.send = func(ctx context.Context, c *ShoutrrrChannel, m shoutrrrOut) error {
		p := prio
		if p < 0 {
			switch m.Event.Risk {
			case types.RiskBreaking:
				p = 8
			case types.RiskReview:
				p = 5
			default:
				p = 3
			}
		}
		if m.Urgent {
			// Failures: always the maximum (10) whatever the URL says.
			p = 10
		}
		body, err := json.Marshal(map[string]any{"title": m.Title, "message": m.Body, "priority": p})
		if err != nil {
			return c.fail("marshal: %v", err)
		}
		req, err := c.newReq(ctx, "POST", scheme+"://"+host+prefix+"/message", "application/json", body)
		if err != nil {
			return err
		}
		req.Header.Set("X-Gotify-Key", token)
		return c.expect2xx(req)
	}
	return ch, nil
}
