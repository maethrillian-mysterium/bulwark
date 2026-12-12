package notifier

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

var slackPartRe = regexp.MustCompile(`^[A-Za-z0-9]{1,64}$`)

// parseSlack: slack://hook:T...-B...-SECRET@webhook   (incoming webhook)
//
//	slack://xoxb:BOT-TOKEN@CHANNEL          (bot token, chat.postMessage)
//
// params: botname|username, icon, thread_ts (thread_ts only with a bot token).
// Doc: https://shoutrrr.nickfedor.com/v0.26.0/services/chat/slack/
// Not supported (error): the legacy slack://T/B/TOKEN form, color, title.
func parseSlack(u *url.URL) (*ShoutrrrChannel, error) {
	if u.User == nil {
		return nil, fmt.Errorf("expected slack://hook:TOKEN@webhook or slack://xoxb:TOKEN@CHANNEL")
	}
	q, err := queryParams(u)
	if err != nil {
		return nil, err
	}
	if err := checkParams(q, "botname", "username", "icon", "thread_ts"); err != nil {
		return nil, err
	}
	name := q.Get("botname")
	if name == "" {
		name = q.Get("username")
	}
	icon, thread := q.Get("icon"), q.Get("thread_ts")
	kind := strings.ToLower(u.User.Username())
	pw, _ := u.User.Password()
	ch := &ShoutrrrChannel{limits: shoutrrrLimits{Title: 200, Body: 3000}}
	ch.secrets = []string{pw}

	post := func(m shoutrrrOut, payload map[string]any) map[string]any {
		payload["text"] = "*" + m.Title + "*\n" + m.Body
		if name != "" {
			payload["username"] = name
		}
		if icon != "" {
			if strings.HasPrefix(icon, "http") {
				payload["icon_url"] = icon
			} else {
				payload["icon_emoji"] = icon
			}
		}
		return payload
	}

	switch {
	case kind == "hook":
		if u.Host != "webhook" {
			return nil, fmt.Errorf("the host of the hook form must be \"webhook\"")
		}
		parts := strings.Split(pw, "-")
		if len(parts) != 3 || !slackPartRe.MatchString(parts[0]) || !slackPartRe.MatchString(parts[1]) || !slackPartRe.MatchString(parts[2]) {
			return nil, fmt.Errorf("hook token must look like T...-B...-SECRET")
		}
		if thread != "" {
			return nil, fmt.Errorf("parameter \"thread_ts\" needs a bot token")
		}
		ch.secrets = append(ch.secrets, parts[2])
		ch.send = func(ctx context.Context, c *ShoutrrrChannel, m shoutrrrOut) error {
			body, err := json.Marshal(post(m, map[string]any{}))
			if err != nil {
				return c.fail("marshal: %v", err)
			}
			req, err := c.newReq(ctx, "POST", "https://hooks.slack.com/services/"+parts[0]+"/"+parts[1]+"/"+parts[2], "application/json", body)
			if err != nil {
				return err
			}
			return c.expect2xx(req)
		}
	case strings.HasPrefix(kind, "xox"):
		if pw == "" || u.Host == "" {
			return nil, fmt.Errorf("expected slack://xoxb:TOKEN@CHANNEL")
		}
		token := u.User.Username() + "-" + pw
		channel := u.Host
		ch.secrets = append(ch.secrets, token)
		ch.send = func(ctx context.Context, c *ShoutrrrChannel, m shoutrrrOut) error {
			p := post(m, map[string]any{"channel": channel})
			if thread != "" {
				p["thread_ts"] = thread
				if m.Urgent {
					// A thread reply does not notify the channel; broadcast
					// so a failure alarm is not buried in the thread.
					p["reply_broadcast"] = true
				}
			}
			body, err := json.Marshal(p)
			if err != nil {
				return c.fail("marshal: %v", err)
			}
			req, err := c.newReq(ctx, "POST", "https://slack.com/api/chat.postMessage", "application/json; charset=utf-8", body)
			if err != nil {
				return err
			}
			req.Header.Set("Authorization", "Bearer "+token)
			code, full, err := c.doBody(req, maxScrubbedBody)
			if err != nil {
				return err
			}
			if code/100 != 2 {
				return c.fail("server returned HTTP %d: %s", code, truncRunes(full, 256))
			}
			// chat.postMessage answers 200 with {"ok":false,"error":"..."}; the
			// verdict is read from the whole (scrubbed) body, and a body that is
			// not JSON is an error, not a success.
			var r struct {
				OK    bool   `json:"ok"`
				Error string `json:"error"`
			}
			if err := json.Unmarshal([]byte(full), &r); err != nil {
				return c.fail("slack API returned an unreadable response: %s", truncRunes(full, 256))
			}
			if !r.OK {
				return c.fail("slack API error: %s", truncRunes(r.Error, 256))
			}
			return nil
		}
	default:
		return nil, fmt.Errorf("expected slack://hook:TOKEN@webhook or slack://xoxb:TOKEN@CHANNEL")
	}
	return ch, nil
}
