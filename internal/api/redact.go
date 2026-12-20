package api

import (
	"strings"

	"github.com/maethrillian-mysterium/bulwark/internal/docker"
)

// Sensitive YAML/JSON keys whose values are wholesale redacted before
// the dashboard sees them. Match is exact + case-sensitive — these
// are the literal yaml-tag forms used in internal/config.
var sensitiveKeys = map[string]struct{}{
	"token":          {},
	"password":       {},
	"hmac_secret":    {},
	"webhook_url":    {},
	"identity_token": {},
	// Notifier URL lists (shoutrrr) carry service credentials in the URL.
	"urls": {},
}

// redactSecrets walks an unmarshalled JSON tree (map[string]any /
// []any of strings, numbers, bools) and masks secrets with "***":
//   - values of sensitiveKeys (a "urls" list is masked element-wise);
//   - every value under a "headers" map (generic webhook auth headers);
//   - notifications.generic[].url and notifications.deadman url/fail_url
//     (the path or query carries the token);
//   - the userinfo of any URL-shaped string (docker.host, restic
//     repository, ...), via docker.RedactHost.
//
// Empty strings are left as-is so the dashboard can distinguish
// "field exists but no secret configured" from "field is a redacted
// secret".
func redactSecrets(v any) { redactWalk(v, "") }

func mask(s string) string {
	if s == "" {
		return s
	}
	return "***"
}

func redactWalk(v any, parent string) {
	switch x := v.(type) {
	case map[string]any:
		for k, vv := range x {
			switch {
			case k == "headers":
				if hm, ok := vv.(map[string]any); ok {
					for hk, hv := range hm {
						if s, ok := hv.(string); ok {
							hm[hk] = mask(s)
						}
					}
				}
				continue
			case parent == "deadman" && (k == "url" || k == "fail_url"),
				parent == "generic" && k == "url":
				if s, ok := vv.(string); ok {
					x[k] = mask(s)
					continue
				}
			}
			if _, ok := sensitiveKeys[k]; ok {
				switch t := vv.(type) {
				case string:
					x[k] = mask(t)
					continue
				case []any:
					for i, e := range t {
						if s, ok := e.(string); ok {
							t[i] = mask(s)
						}
					}
					continue
				}
			}
			if s, ok := vv.(string); ok {
				if strings.Contains(s, "://") {
					x[k] = docker.RedactHost(s)
				}
				continue
			}
			redactWalk(vv, k)
		}
	case []any:
		for _, item := range x {
			redactWalk(item, parent)
		}
	}
}
