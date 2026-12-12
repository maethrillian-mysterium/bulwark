package notifier

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

var ntfyTopicRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// parseNtfy: ntfy://[user:pass@][host[:port]]/topic (empty host = ntfy.sh)[?priority=&tags=&scheme=&disabletls=&token=&click=&icon=&markdown=]
// Doc: https://shoutrrr.nickfedor.com/v0.26.0/services/push/ntfy/
// Not supported (error): title (titles come from templates), base paths,
// skiptlsverify (weakens TLS), delay/attach/actions/email/cache/firebase.
func parseNtfy(u *url.URL) (*ShoutrrrChannel, error) {
	host := u.Host
	if host == "" {
		host = "ntfy.sh" // documented default for ntfy:///TOPIC
	}
	q, err := queryParams(u)
	if err != nil {
		return nil, err
	}
	if err := checkParams(q, "priority", "tags", "scheme", "disabletls", "token", "click", "icon", "markdown"); err != nil {
		return nil, err
	}
	topic := strings.Trim(u.Path, "/")
	if !ntfyTopicRe.MatchString(topic) {
		return nil, fmt.Errorf("topic must be 1-64 letters, digits, '_' or '-' (base paths are not supported)")
	}
	prio := 0
	switch p := strings.ToLower(q.Get("priority")); p {
	case "":
	case "min":
		prio = 1
	case "low":
		prio = 2
	case "default":
		prio = 3
	case "high":
		prio = 4
	case "max":
		prio = 5
	default:
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 5 {
			return nil, fmt.Errorf("parameter \"priority\" must be 1-5 or min/low/default/high/max")
		}
		prio = n
	}
	scheme := "https"
	switch s := strings.ToLower(q.Get("scheme")); s {
	case "", "https":
	case "http":
		scheme = "http"
	default:
		return nil, fmt.Errorf("parameter \"scheme\" must be http or https")
	}
	dis, err := parseYesNo("disabletls", q.Get("disabletls"), false)
	if err != nil {
		return nil, err
	}
	if dis {
		scheme = "http"
	}
	md, err := parseYesNo("markdown", q.Get("markdown"), false)
	if err != nil {
		return nil, err
	}
	tags := splitList(q.Get("tags"))
	token := q.Get("token")
	var user, pass string
	if u.User != nil {
		user = u.User.Username()
		pass, _ = u.User.Password()
	}
	click, icon := q.Get("click"), q.Get("icon")

	ch := &ShoutrrrChannel{limits: shoutrrrLimits{Title: 250, Body: 3900}}
	ch.secrets = []string{token, pass}
	ch.secrets = append(ch.secrets, topic) // scrub() ignores anything under 3 chars
	if user != "" {
		ch.basicAuth = []string{user + ":" + pass}
	}
	ch.send = func(ctx context.Context, c *ShoutrrrChannel, m shoutrrrOut) error {
		e := m.Event
		p := prio
		if p == 0 {
			p = ntfyPriorityFor(e)
		}
		t := tags
		if len(t) == 0 {
			t = ntfyTagsFor(e)
		}
		if m.Urgent {
			// Failures are alarms: max priority whatever the URL says.
			p = 5
			if len(t) == 0 || t[0] != "rotating_light" {
				t = append([]string{"rotating_light"}, t...)
			}
		}
		clk := click
		if clk == "" {
			clk = e.ReleaseURL
		}
		payload := map[string]any{"topic": topic, "title": m.Title, "message": m.Body, "priority": p}
		if len(t) > 0 {
			payload["tags"] = t
		}
		if clk != "" {
			payload["click"] = clk
		}
		if icon != "" {
			payload["icon"] = icon
		}
		if md {
			payload["markdown"] = true
		}
		body, err := json.Marshal(payload)
		if err != nil {
			return c.fail("marshal: %v", err)
		}
		req, err := c.newReq(ctx, "POST", scheme+"://"+host+"/", "application/json", body)
		if err != nil {
			return err
		}
		switch {
		case token != "":
			req.Header.Set("Authorization", "Bearer "+token)
		case user != "":
			req.SetBasicAuth(user, pass)
		}
		return c.expect2xx(req)
	}
	return ch, nil
}
