package snapshot

import (
	"strings"
	"testing"
)

func TestResticIdentityScrubsCredentials(t *testing.T) {
	cases := map[string]string{
		"/srv/restic-repo":                      "/srv/restic-repo",
		"rest:https://bob:hunter2@host:8000/r/": "rest:https://host:8000/r/",
		"rest:https://host:8000/r/":             "rest:https://host:8000/r/",
		"sftp:backup@example.net:/srv/r":        "sftp:example.net:/srv/r",
		"s3:s3.example.com/bucket":              "s3:s3.example.com/bucket",
		// A raw '/' in the password must not defeat the scrub.
		"rest:https://u:pa/ss@example.com/repo": "rest:https://example.com/repo",
		"sftp:user@example.com:/srv/repo":       "sftp:example.com:/srv/repo",
	}
	for repo, want := range cases {
		b := NewRestic(repo, "/etc/pw", nil)
		if got := b.Identity(); got != want {
			t.Errorf("Identity(%q) = %q, want %q", repo, got, want)
		}
		if strings.Contains(b.Identity(), "hunter2") || strings.Contains(b.Identity(), "pa/ss") || strings.Contains(b.Identity(), "user@") || strings.Contains(b.Identity(), "/etc/pw") {
			t.Errorf("identity leaks a credential: %q", b.Identity())
		}
	}
}

func TestProxmoxIdentityHasNoURLOrToken(t *testing.T) {
	b, err := NewProxmox(ProxmoxConfig{URL: "https://pve.example:8006", Token: "u@pam!t=sekrit-value", Node: "pve1", VMID: 101, Kind: ProxmoxKindLXC})
	if err != nil {
		t.Fatal(err)
	}
	if got := b.Identity(); got != "pve1/lxc/101" {
		t.Errorf("Identity = %q", got)
	}
	var _ Identifier = b
	var _ Identifier = NewRestic("r", "p", nil)
}
