package notifier

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/maethrillian-mysterium/bulwark/pkg/types"
)

var pushoverKeyRe = regexp.MustCompile(`^[A-Za-z0-9]{1,64}$`)

// parsePushover: pushover://shoutrrr:API_TOKEN@USER_KEY/[?devices=a,b&priority=-2..1]
// Doc: https://shoutrrr.nickfedor.com/v0.26.0/services/push/pushover/
// priority 2 (emergency) is rejected: it needs retry/expire handling, and
// failures use priority 1 (high, bypasses quiet hours) instead.
// Not supported (error): retry, expire, timestamp, encryptionkey, title.
func parsePushover(u *url.URL) (*ShoutrrrChannel, error) {
	token := ""
	if u.User != nil {
		token, _ = u.User.Password()
	}
	user := u.Host
	if !pushoverKeyRe.MatchString(token) || !pushoverKeyRe.MatchString(user) {
		return nil, fmt.Errorf("expected pushover://shoutrrr:API_TOKEN@USER_KEY/")
	}
	q, err := queryParams(u)
	if err != nil {
		return nil, err
	}
	if err := checkParams(q, "devices", "priority"); err != nil {
		return nil, err
	}
	devices := splitList(q.Get("devices"))
	prio, prioSet := 0, false
	if p := q.Get("priority"); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < -2 || n > 1 {
			return nil, fmt.Errorf("parameter \"priority\" must be -2 to 1 (2 is not supported)")
		}
		prio, prioSet = n, true
	}
	ch := &ShoutrrrChannel{limits: shoutrrrLimits{Title: 250, Body: 1024}, secrets: []string{token, user}}
	ch.send = func(ctx context.Context, c *ShoutrrrChannel, m shoutrrrOut) error {
		p := prio
		if !prioSet {
			if m.Event.Risk == types.RiskBreaking {
				p = 1
			} else {
				p = 0
			}
		}
		if m.Urgent {
			p = 1
		}
		form := url.Values{}
		form.Set("token", token)
		form.Set("user", user)
		form.Set("title", m.Title)
		form.Set("message", m.Body)
		form.Set("priority", strconv.Itoa(p))
		if len(devices) > 0 {
			form.Set("device", strings.Join(devices, ","))
		}
		if strings.HasPrefix(m.Event.ReleaseURL, "https://") || strings.HasPrefix(m.Event.ReleaseURL, "http://") {
			form.Set("url", m.Event.ReleaseURL)
		}
		req, err := c.newReq(ctx, "POST", "https://api.pushover.net/1/messages.json", "application/x-www-form-urlencoded", []byte(form.Encode()))
		if err != nil {
			return err
		}
		return c.expect2xx(req)
	}
	return ch, nil
}
