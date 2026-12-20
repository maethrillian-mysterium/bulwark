package notifier

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/maethrillian-mysterium/bulwark/pkg/types"
)

var discordIDRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,200}$`)

var discordWebhookIDRe = regexp.MustCompile(`^[0-9]{1,30}$`)

// parseDiscord: discord://TOKEN@WEBHOOK_ID[?thread_id=&username=&avatar=&color=]
// Doc: https://shoutrrr.nickfedor.com/v0.26.0/services/chat/discord/
// Not supported (error): json, splitlines, mentions, thread_name, title,
// colordebug/info/warn/error.
func parseDiscord(u *url.URL) (*ShoutrrrChannel, error) {
	token := ""
	if u.User != nil {
		token = u.User.Username()
	}
	id := u.Host
	if !discordIDRe.MatchString(token) || !discordWebhookIDRe.MatchString(id) {
		return nil, fmt.Errorf("expected discord://TOKEN@WEBHOOK_ID")
	}
	q, err := queryParams(u)
	if err != nil {
		return nil, err
	}
	if err := checkParams(q, "thread_id", "username", "avatar", "avatarurl", "color"); err != nil {
		return nil, err
	}
	thread, username := q.Get("thread_id"), q.Get("username")
	avatar := q.Get("avatar")
	if avatar == "" {
		avatar = q.Get("avatarurl")
	}
	// Discord refuses webhook usernames containing "discord" or "clyde", or
	// longer than 80 characters, with HTTP 400 on every post.
	if lu := strings.ToLower(username); strings.Contains(lu, "discord") || strings.Contains(lu, "clyde") || utf8.RuneCountInString(username) > 80 {
		return nil, fmt.Errorf("parameter \"username\" is refused by Discord (must not contain \"discord\" or \"clyde\", at most 80 characters)")
	}
	if thread != "" {
		if _, err := strconv.ParseUint(thread, 10, 64); err != nil {
			return nil, fmt.Errorf("parameter \"thread_id\" must be numeric")
		}
	}
	color := -1
	if cs := q.Get("color"); cs != "" {
		n, err := strconv.ParseInt(cs, 0, 32)
		if err != nil || n < 0 || n > 0xFFFFFF {
			return nil, fmt.Errorf("parameter \"color\" must be a number like 0x50D9ff")
		}
		color = int(n)
	}
	ch := &ShoutrrrChannel{limits: shoutrrrLimits{Title: 256, Body: 2000}}
	ch.secrets = []string{token}
	ch.send = func(ctx context.Context, c *ShoutrrrChannel, m shoutrrrOut) error {
		col := color
		switch {
		case m.Urgent:
			col = 0xd60510
		case col < 0:
			switch m.Event.Risk {
			case types.RiskBreaking:
				col = 0xd60510
			case types.RiskReview:
				col = 0xffc441
			default:
				col = 0x2488ff
			}
		}
		post := func(thread, username, avatar string) (int, string, error) {
			payload := map[string]any{"embeds": []map[string]any{{"title": m.Title, "description": m.Body, "color": col}}}
			if username != "" {
				payload["username"] = username
			}
			if avatar != "" {
				payload["avatar_url"] = avatar
			}
			body, err := json.Marshal(payload)
			if err != nil {
				return 0, "", c.fail("marshal: %v", err)
			}
			target := "https://discord.com/api/webhooks/" + url.PathEscape(id) + "/" + url.PathEscape(token)
			// thread_id is kept for every event, failures included: a webhook
			// on a forum or media channel rejects a post without it (HTTP 400,
			// code 220001).
			if thread != "" {
				target += "?thread_id=" + url.QueryEscape(thread)
			}
			req, err := c.newReq(ctx, "POST", target, "application/json", body)
			if err != nil {
				return 0, "", err
			}
			return c.do(req)
		}
		code, snippet, err := post(thread, username, avatar)
		if err != nil {
			return err
		}
		// An alarm refused with a 4xx (locked or deleted thread, refused
		// username or avatar) is retried once as a plain post to the channel
		// root, so a URL option cannot drop it.
		// A 429 is not retried: the same webhook bucket would refuse it again.
		if m.Urgent && code/100 == 4 && code != 429 && (thread != "" || username != "" || avatar != "") {
			firstCode, firstSnippet := code, snippet
			code, snippet, err = post("", "", "")
			if err != nil {
				return c.fail("server returned HTTP %d: %s (plain retry failed: %v)", firstCode, firstSnippet, err)
			}
			if code/100 != 2 {
				return c.fail("server returned HTTP %d: %s (plain retry after HTTP %d: %s)", firstCode, firstSnippet, code, snippet)
			}
		}
		if code/100 != 2 {
			return c.fail("server returned HTTP %d: %s", code, snippet)
		}
		return nil
	}
	return ch, nil
}
