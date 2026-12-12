package snapshot

import (
	"strings"
	"testing"
	"time"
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

func TestProxmoxSnapshotName_KeepsTimestampAndFits(t *testing.T) {
	label := "a-very-long-container-name-for-proxmox-x" // 40 chars
	t0 := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	a := proxmoxSnapshotName(label, t0)
	b := proxmoxSnapshotName(label, t0.Add(time.Second))
	if a == b {
		t.Fatalf("names one second apart must differ, both %q", a)
	}
	for _, n := range []string{a, b} {
		if len(n) > 40 {
			t.Errorf("%q is %d chars, max 40", n, len(n))
		}
	}
	if !strings.HasSuffix(a, "-20260102T030405Z") || !strings.HasSuffix(b, "-20260102T030406Z") {
		t.Errorf("full timestamp not kept: %q %q", a, b)
	}
	if got := proxmoxSnapshotName("web.app", t0); got != "bulwark-web_app-20260102T030405Z" {
		t.Errorf("dots must become underscores, got %q", got)
	}
	if got := proxmoxSnapshotName("!!!", t0); got != "bulwark-20260102T030405Z" {
		t.Errorf("empty label: got %q", got)
	}
}
