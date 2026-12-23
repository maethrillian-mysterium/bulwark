package api

import (
	"fmt"
	"io"
	"net/http"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/maethrillian-mysterium/bulwark/internal/config"
	"github.com/maethrillian-mysterium/bulwark/internal/configstore"
)

// secretLeafPaths are the config leaves that carry (or may carry) a
// credential, as Go field paths. Each is filled with a distinct marker and
// must never appear in /config or /config/effective.
var secretLeafPaths = map[string]bool{
	"Docker.Host":                       true,
	"Snapshots.Restic.Repository":       true,
	"Snapshots.Proxmox.Token":           true,
	"Notifications.HomeAssistant.Token": true,
	"Notifications.Slack.WebhookURL":    true,
	"Notifications.Discord.WebhookURL":  true,
	"Notifications.SMTP.Password":       true,
	"Notifications.Ntfy.Token":          true,
	"Notifications.Shoutrrr.URLs":       true,
	"Notifications.Generic.URL":         true,
	"Notifications.Generic.Headers":     true,
	"Notifications.Deadman.URL":         true,
	"Notifications.Deadman.FailURL":     true,
	"API.Auth.Token":                    true,
	"API.DIUN.Token":                    true,
	"API.DIUN.HMACSecret":               true,
	"Registries.Hosts.Password":         true,
	"Registries.Hosts.IdentityToken":    true,
}

// secretName flags leaf names that look credential-bearing; every one must
// be listed in secretLeafPaths, so a new secret field fails this test until
// it is covered.
var secretName = regexp.MustCompile(`(?i)token|secret|password|hmac|url|header|host$|repository`)

// publicLeafPaths are name-matching leaves that are deliberately visible.
var publicLeafPaths = map[string]bool{
	"Notifications.HomeAssistant.URL":          true,
	"Notifications.Ntfy.ServerURL":             true,
	"Snapshots.Restic.PasswordFile":            true, // a path, not the secret
	"Notifications.SMTP.Host":                  true,
	"API.Auth.UserHeader":                      true,
	"API.Auth.GroupsHeader":                    true,
	"Security.CVESource.Trivy.ServerURL":       true,
	"Security.CVESource.Grype.ServerURL":       true,
	"Security.CVESource.DockerScout.ServerURL": true,
	"Security.CVESource.Registry.ServerURL":    true,
	"Snapshots.Proxmox.URL":                    true,
	"Snapshots.Proxmox.TLS.CAFile":             true,
}

type leaf struct {
	path string
	set  func(marker string)
}

// collectLeaves walks the config and returns string / []string / map leaves,
// creating one element for slices and maps so they can be filled.
func collectLeaves(t *testing.T, v reflect.Value, path string, out *[]leaf) {
	switch v.Kind() {
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			f := v.Type().Field(i)
			if !f.IsExported() {
				continue
			}
			p := f.Name
			if path != "" {
				p = path + "." + f.Name
			}
			collectLeaves(t, v.Field(i), p, out)
		}
	case reflect.String:
		*out = append(*out, leaf{path, func(m string) { v.SetString(m) }})
	case reflect.Slice:
		switch v.Type().Elem().Kind() {
		case reflect.String:
			*out = append(*out, leaf{path, func(m string) { v.Set(reflect.ValueOf([]string{m})) }})
		case reflect.Struct:
			v.Set(reflect.MakeSlice(v.Type(), 1, 1))
			collectLeaves(t, v.Index(0), path, out)
		}
	case reflect.Map:
		switch {
		case v.Type().Elem().Kind() == reflect.String:
			*out = append(*out, leaf{path, func(m string) {
				v.Set(reflect.MakeMapWithSize(v.Type(), 1))
				v.SetMapIndex(reflect.ValueOf("X-Auth"), reflect.ValueOf(m))
			}})
		case v.Type().Elem().Kind() == reflect.Struct:
			// Map of structs (registries.hosts): fill one entry.
			elem := reflect.New(v.Type().Elem()).Elem()
			var sub []leaf
			collectLeaves(t, elem, path, &sub)
			v.Set(reflect.MakeMapWithSize(v.Type(), 1))
			v.SetMapIndex(reflect.ValueOf("reg.example"), elem)
			// elem is a copy; re-fill through a settable holder below.
			for _, l := range sub {
				l := l
				*out = append(*out, leaf{l.path, func(m string) {
					e := reflect.New(v.Type().Elem()).Elem()
					var s2 []leaf
					collectLeaves(t, e, path, &s2)
					for _, x := range s2 {
						x.set("fill")
						if x.path == l.path {
							x.set(m)
						}
					}
					v.SetMapIndex(reflect.ValueOf("reg.example"), e)
				}})
			}
		}
	}
}

func TestConfigEndpointsRedactEverySecret(t *testing.T) {
	cfg := config.Defaults()
	var leaves []leaf
	collectLeaves(t, reflect.ValueOf(cfg).Elem(), "", &leaves)

	markers := map[string]string{}
	for i, l := range leaves {
		base := l.path
		isSecret := secretLeafPaths[base]
		if secretName.MatchString(base[strings.LastIndex(base, ".")+1:]) && !isSecret && !publicLeafPaths[base] {
			t.Errorf("config field %s looks credential-bearing but is neither in secretLeafPaths nor publicLeafPaths", base)
		}
		if !isSecret {
			continue
		}
		m := fmt.Sprintf("zzmark%02d-%s", i, strings.ReplaceAll(strings.ToLower(base), ".", "-"))
		// URL-shaped values get userinfo-free tokens in the path as well.
		switch base {
		case "Docker.Host":
			l.set("tcp://user:" + m + "@docker.example:2376")
		case "Snapshots.Restic.Repository":
			l.set("rest:https://user:" + m + "@restic.example/repo")
		case "Notifications.Shoutrrr.URLs":
			l.set("telegram://" + m + "@telegram?chats=1")
		case "Notifications.Generic.URL", "Notifications.Deadman.URL", "Notifications.Deadman.FailURL":
			l.set("https://hook.example/" + m)
		case "Notifications.Slack.WebhookURL", "Notifications.Discord.WebhookURL":
			l.set("https://hook.example/" + m)
		default:
			l.set(m)
		}
		markers[base] = m
	}
	for p := range secretLeafPaths {
		if _, ok := markers[p]; !ok {
			t.Errorf("secretLeafPaths lists %s but no such config leaf exists", p)
		}
	}

	cs, err := configstore.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h := &StateHandler{
		Store: stateFixture(t), Auth: AnonymousAuth{},
		LoadedConfig: cfg, ConfigStore: cs, ReloadConfig: func() {},
	}
	srv := newStateServer(t, h)
	for _, path := range []string{"/api/v1/config", "/api/v1/config/effective"} {
		resp, err := srv.Client().Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s status = %d", path, resp.StatusCode)
		}
		for p, m := range markers {
			if strings.Contains(string(b), m) {
				t.Errorf("%s leaked %s (marker %s)", path, p, m)
			}
		}
	}
}
