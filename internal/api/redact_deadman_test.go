package api

import "testing"

func TestRedactSecretsMasksDeadmanURLs(t *testing.T) {
	tree := map[string]any{"notifications": map[string]any{
		"deadman": map[string]any{"url": "https://hc.example.com/ping/abc", "fail_url": "https://hc.example.com/fail/abc"},
		"ntfy":    map[string]any{"server_url": "https://ntfy.example.com"},
	}}
	redactSecrets(tree)
	n := tree["notifications"].(map[string]any)
	dm := n["deadman"].(map[string]any)
	if dm["url"] != "***" || dm["fail_url"] != "***" {
		t.Fatalf("deadman urls not redacted: %v", dm)
	}
	if n["ntfy"].(map[string]any)["server_url"] != "https://ntfy.example.com" {
		t.Fatal("unrelated url was redacted")
	}
	empty := map[string]any{"deadman": map[string]any{"url": ""}}
	redactSecrets(empty)
	if empty["deadman"].(map[string]any)["url"] != "" {
		t.Fatal("empty url must stay empty")
	}
}
