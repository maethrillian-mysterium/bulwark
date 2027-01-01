package notifier

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/maethrillian-mysterium/bulwark/pkg/types"
)

// Discord embed colour values (decimal RGB).
const (
	colorBreaking = 0xE74C3C // red
	colorReview   = 0xF1C40F // yellow
	colorSafe     = 0x2ECC71 // green
	colorUnknown  = 0x95A5A6 // grey
)

// DiscordNotifier delivers events to a Discord channel webhook using rich
// embeds. Discord allows up to 10 embeds per message, so we batch up to 10
// events per HTTP call.
type DiscordNotifier struct {
	HTTPClient  *http.Client
	WebhookURL  string
	Min         types.RiskLevel
	channelName string
}

// NewDiscord constructs a DiscordNotifier. webhookURL is required.
func NewDiscord(webhookURL string, min types.RiskLevel, name string) (*DiscordNotifier, error) {
	if webhookURL == "" {
		return nil, fmt.Errorf("discord: %w", ErrEmptyURL)
	}
	if name == "" {
		name = "discord"
	}
	if min == types.RiskUnknown {
		min = types.RiskReview
	}
	return &DiscordNotifier{
		HTTPClient:  &http.Client{Timeout: 15 * time.Second},
		WebhookURL:  webhookURL,
		Min:         min,
		channelName: name,
	}, nil
}

func (d *DiscordNotifier) Name() string              { return d.channelName }
func (d *DiscordNotifier) MinLevel() types.RiskLevel { return d.Min }

// Discord allows 10 embeds in a message, 6000 characters over all of them and
// 4096 in one description.
const (
	discordMaxEmbeds = 10
	discordMaxTotal  = 5500
	discordMaxText   = 3900
)

// Notify sends events as Discord embeds, up to discordMaxEmbeds per message.
// Many waiting updates are sent as a list instead (see planMessages).
func (d *DiscordNotifier) Notify(ctx context.Context, events []Event) error {
	return sendCards(events, cardLimits{Cards: discordMaxEmbeds, Text: discordMaxText, Total: discordMaxTotal, Size: embedSize},
		func(batch []Event) error {
			embeds := make([]map[string]any, 0, len(batch))
			for _, e := range batch {
				embeds = append(embeds, embedFor(e))
			}
			return d.send(ctx, embeds)
		},
		func(m message) error {
			return d.send(ctx, []map[string]any{{
				"title":       m.Title,
				"description": m.Body,
				"color":       colorFor(m.Event.Risk),
			}})
		})
}

func (d *DiscordNotifier) send(ctx context.Context, embeds []map[string]any) error {
	payload := map[string]any{"embeds": embeds}
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("discord: marshal payload: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, "POST", d.WebhookURL, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("discord: build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := d.HTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("discord: webhook POST failed: %w", scrubURL(err, d.WebhookURL))
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		snippet := readSnippet(resp.Body, 256)
		return fmt.Errorf("discord: webhook returned %s: %s", resp.Status, snippet)
	}
	return nil
}

// embedSize is the text Discord counts towards the total, in bytes (never less
// than its characters).
func embedSize(e Event) int {
	embed := embedFor(e)
	n := len(embed["title"].(string))
	if d, ok := embed["description"].(string); ok {
		n += len(d)
	}
	for _, f := range embed["fields"].([]map[string]any) {
		n += len(f["name"].(string)) + len(f["value"].(string))
	}
	return n
}

func embedFor(e Event) map[string]any {
	embed := map[string]any{
		"title": titleFor(e),
		"color": colorFor(e.alertRisk()),
	}
	if e.ReleaseURL != "" {
		embed["url"] = e.ReleaseURL
	}
	if e.Rationale != "" {
		embed["description"] = cardRationale(e)
	}
	fields := []map[string]any{
		{"name": "Image", "value": "`" + nonempty(e.Image, "(unknown)") + "`", "inline": true},
	}
	if e.From != "" || e.To != "" {
		fields = append(fields, map[string]any{
			"name":   "Version",
			"value":  fmt.Sprintf("`%s → %s`", nonempty(e.From, "?"), nonempty(e.To, "?")),
			"inline": true,
		})
	}
	fields = append(fields, map[string]any{
		"name":   "Risk",
		"value":  fmt.Sprintf("**%s** (%s)", e.Risk, e.Kind),
		"inline": true,
	})
	if e.ComposeProject != "" {
		fields = append(fields, map[string]any{"name": "Stack", "value": e.ComposeProject, "inline": true})
	}
	if e.NotesSource != "" {
		fields = append(fields, map[string]any{"name": "Notes", "value": e.NotesSource, "inline": false})
	}
	embed["fields"] = fields
	if !e.Timestamp.IsZero() {
		embed["timestamp"] = e.Timestamp.UTC().Format(time.RFC3339)
	}
	return embed
}

func colorFor(r types.RiskLevel) int {
	switch r {
	case types.RiskBreaking:
		return colorBreaking
	case types.RiskReview:
		return colorReview
	case types.RiskSafe:
		return colorSafe
	default:
		return colorUnknown
	}
}
