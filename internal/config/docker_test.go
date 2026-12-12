package config

import (
	"strings"
	"testing"
)

func TestValidateDocker(t *testing.T) {
	cases := []struct {
		name string
		yaml string
		want string // "" = valid
	}{
		{"tls off, nothing set", "docker:\n  host: unix:///var/run/docker.sock\n", ""},
		{"tls on, tcp, CA only", "docker:\n  host: tcp://192.0.2.10:2376\n  tls:\n    enabled: true\n    ca: /certs/ca.pem\n", ""},
		{"tls on, https, full pair", "docker:\n  host: https://192.0.2.10:2376\n  tls:\n    enabled: true\n    ca: /c/ca.pem\n    cert: /c/cert.pem\n    key: /c/key.pem\n", ""},
		{"tls on, host discovered", "docker:\n  tls:\n    enabled: true\n    ca: /certs/ca.pem\n", ""},
		{"cert set but tls off", "docker:\n  tls:\n    cert: /c/cert.pem\n", "docker.tls.cert is set but docker.tls.enabled is false"},
		{"ca set but tls off", "docker:\n  tls:\n    ca: /c/ca.pem\n", "docker.tls.ca is set"},
		{"cert without key", "docker:\n  host: tcp://192.0.2.10:2376\n  tls:\n    enabled: true\n    cert: /c/cert.pem\n", "set together"},
		{"tls on a unix socket", "docker:\n  host: unix:///var/run/docker.sock\n  tls:\n    enabled: true\n", "tcp:// or https://"},
		{"tls on a bare path", "docker:\n  host: /var/run/docker.sock\n  tls:\n    enabled: true\n", "tcp:// or https://"},
		{"tls on plain http", "docker:\n  host: http://192.0.2.10:2375\n  tls:\n    enabled: true\n", "tcp:// or https://"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(writeTemp(t, tc.yaml))
			switch {
			case tc.want == "" && err != nil:
				t.Fatalf("unexpected error: %v", err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Fatalf("err = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

func TestValidateDocker_RedactsHost(t *testing.T) {
	_, err := Load(writeTemp(t, "docker:\n  host: http://tok-notreal@192.0.2.10:2375\n  tls:\n    enabled: true\n"))
	if err == nil || strings.Contains(err.Error(), "tok-notreal") {
		t.Fatalf("err = %v", err)
	}
	_, err = Load(writeTemp(t, "docker:\n  host: unix:///run/user@1000/docker.sock\n  tls:\n    enabled: true\n"))
	if err == nil || !strings.Contains(err.Error(), "unix:///run/user@1000/docker.sock") {
		t.Fatalf("a path @ should not be masked: %v", err)
	}
}
