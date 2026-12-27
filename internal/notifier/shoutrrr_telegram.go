package notifier

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

var telegramChatRe = regexp.MustCompile(`^(@[A-Za-z0-9_]{3,}|-?[0-9]{1,20})$`)

// parseTelegram: telegram://BOT_ID:BOT_SECRET@telegram?chats=ID[,ID...][&parsemode=&notification=&preview=]
// Doc: https://shoutrrr.nickfedor.com/v0.26.0/services/chat/telegram/
// Not supported (error): apiurl, skiptlsverify, title.
func parseTelegram(u *url.URL) (*ShoutrrrChannel, error) {
	if u.User == nil || u.Host != "telegram" {
		return nil, fmt.Errorf("expected telegram://TOKEN@telegram?chats=...")
	}
	id := u.User.Username()
	sec, _ := u.User.Password()
	if id == "" || sec == "" {
		return nil, fmt.Errorf("the bot token must look like 123456:SECRET")
	}
	token := id + ":" + sec
	q, err := queryParams(u)
	if err != nil {
		return nil, err
	}
	if err := checkParams(q, "chats", "channels", "parsemode", "notification", "preview"); err != nil {
		return nil, err
	}
	chats := splitList(q.Get("chats") + "," + q.Get("channels"))
	if len(chats) == 0 {
		return nil, fmt.Errorf("parameter \"chats\" is required")
	}
	for _, c := range chats {
		if !telegramChatRe.MatchString(c) {
			return nil, fmt.Errorf("parameter \"chats\" has an invalid entry (use numeric ids or @channel)")
		}
	}
	mode := ""
	switch strings.ToLower(q.Get("parsemode")) {
	case "", "none":
	case "markdown":
		mode = "Markdown"
	case "markdownv2":
		mode = "MarkdownV2"
	case "html":
		mode = "HTML"
	default:
		return nil, fmt.Errorf("parameter \"parsemode\" must be None, Markdown, MarkdownV2 or HTML")
	}
	notif, err := parseYesNo("notification", q.Get("notification"), true)
	if err != nil {
		return nil, err
	}
	prev, err := parseYesNo("preview", q.Get("preview"), true)
	if err != nil {
		return nil, err
	}
	ch := &ShoutrrrChannel{limits: shoutrrrLimits{Title: 256, Body: 3800, UTF16: true}}
	ch.secrets = []string{token, sec, "bot" + token}
	ch.send = func(ctx context.Context, c *ShoutrrrChannel, m shoutrrrOut) error {
		text := m.Title + "\n\n" + m.Body
		var errs []error
		for _, chat := range chats {
			payload := map[string]any{
				"chat_id": chat, "text": text,
				// Failures are never silent, whatever notification= says.
				"disable_notification":     !notif && !m.Urgent,
				"disable_web_page_preview": !prev,
			}
			if mode != "" {
				payload["parse_mode"] = mode
			}
			code, snip, err := c.postTelegram(ctx, token, payload)
			if err == nil && code == 400 && mode != "" {
				// Markup the parser rejects must not drop an alert: retry plain.
				delete(payload, "parse_mode")
				code, snip, err = c.postTelegram(ctx, token, payload)
			}
			switch {
			case err != nil:
				errs = append(errs, err)
			case code/100 != 2:
				errs = append(errs, c.fail("server returned HTTP %d: %s", code, snip))
			}
		}
		if len(errs) > 0 && len(errs) < len(chats) {
			return partlyDelivered(joinErrs(errs))
		}
		return joinErrs(errs)
	}
	return ch, nil
}

func (c *ShoutrrrChannel) postTelegram(ctx context.Context, token string, payload map[string]any) (int, string, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return 0, "", c.fail("marshal: %v", err)
	}
	req, err := c.newReq(ctx, "POST", "https://api.telegram.org/bot"+token+"/sendMessage", "application/json", body)
	if err != nil {
		return 0, "", err
	}
	return c.do(req)
}
