package docker

import (
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

// v1Image is the old image's config as /images/<id>/json reports it.
const v1Image = `{
	"Env":["PATH=/usr/bin","APP_VERSION=1"],
	"Cmd":["run","v1"],
	"Entrypoint":["/entry.sh"],
	"WorkingDir":"/app",
	"User":"app",
	"StopSignal":"SIGQUIT",
	"Labels":{"version":"1.0.0","org.opencontainers.image.version":"1.0.0","shared":"image"},
	"Volumes":{"/data":{}},
	"ExposedPorts":{"80/tcp":{}},
	"Healthcheck":{"Test":["CMD","true"],"Interval":5000000000,"Retries":3}
}`

// inheritedContainer is a container created from v1 with no user overrides
// except USER_SET, a label, and a published port: inspect has merged every
// image default into Config.
const inheritedContainer = `{
	"Hostname":"abc123",
	"Image":"app:v1",
	"Env":["USER_SET=x","PATH=/usr/bin","APP_VERSION=1"],
	"Cmd":["run","v1"],
	"Entrypoint":["/entry.sh"],
	"WorkingDir":"/app",
	"User":"app",
	"StopSignal":"SIGQUIT",
	"Labels":{"version":"1.0.0","org.opencontainers.image.version":"1.0.0","shared":"user-override","com.docker.compose.project":"media"},
	"Volumes":{"/data":{}},
	"ExposedPorts":{"80/tcp":{},"9000/tcp":{}},
	"Healthcheck":{"Test":["CMD","true"],"Interval":5000000000,"Retries":3},
	"AttachStdout":false,
	"Tty":true
}`

func buildCfg(t *testing.T, insp *ContainerInspect, img string) (map[string]json.RawMessage, map[string]json.RawMessage) {
	t.Helper()
	cfg, err := NewCreateConfigFromInspect(insp, &ImageInspect{ID: "sha256:v1", Config: json.RawMessage(img)}, "app:v2")
	if err != nil {
		t.Fatalf("NewCreateConfigFromInspect: %v", err)
	}
	var c, h map[string]json.RawMessage
	if err := json.Unmarshal(cfg.Config, &c); err != nil {
		t.Fatal(err)
	}
	if len(cfg.HostConfig) > 0 {
		if err := json.Unmarshal(cfg.HostConfig, &h); err != nil {
			t.Fatal(err)
		}
	}
	return c, h
}

func decode[T any](t *testing.T, raw json.RawMessage) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("decode %s: %v", raw, err)
	}
	return v
}

func TestNewCreateConfig_DropsInheritedImageDefaults(t *testing.T) {
	insp := &ContainerInspect{
		Config:     json.RawMessage(inheritedContainer),
		HostConfig: json.RawMessage(`{"PortBindings":{"9000/tcp":[{"HostIp":"127.0.0.1","HostPort":"9000"}]}}`),
	}
	c, _ := buildCfg(t, insp, v1Image)

	for _, k := range []string{"Cmd", "Entrypoint", "WorkingDir", "User", "StopSignal", "Volumes", "Healthcheck"} {
		if v, ok := c[k]; ok {
			t.Errorf("%s = %s, want dropped so the new image's default applies", k, v)
		}
	}
	if got := decode[string](t, c["Image"]); got != "app:v2" {
		t.Errorf("Image = %q", got)
	}
	if got := decode[[]string](t, c["Env"]); !reflect.DeepEqual(got, []string{"USER_SET=x"}) {
		t.Errorf("Env = %v, want only the user-set variable", got)
	}
	labels := decode[map[string]string](t, c["Labels"])
	want := map[string]string{"shared": "user-override", "com.docker.compose.project": "media"}
	if !reflect.DeepEqual(labels, want) {
		t.Errorf("Labels = %v, want %v", labels, want)
	}
	ports := decode[map[string]any](t, c["ExposedPorts"])
	if _, ok := ports["80/tcp"]; ok || len(ports) != 1 {
		t.Errorf("ExposedPorts = %v, want only the published 9000/tcp", ports)
	}
	// Fields the image never sets are passed through untouched.
	if got := decode[bool](t, c["Tty"]); !got {
		t.Error("Tty lost")
	}
	if got := decode[string](t, c["Hostname"]); got != "abc123" {
		t.Errorf("Hostname = %q", got)
	}
}

func TestNewCreateConfig_KeepsUserOverrides(t *testing.T) {
	insp := &ContainerInspect{Config: json.RawMessage(`{
		"Image":"app:v1",
		"Env":["PATH=/usr/bin","APP_VERSION=override"],
		"Entrypoint":["/custom.sh"],
		"Cmd":["run","v1"],
		"WorkingDir":"/srv",
		"User":"1000:1000",
		"StopSignal":"SIGINT",
		"Healthcheck":{"Test":["CMD","true"],"Interval":5000000000,"Retries":10}
	}`)}
	c, _ := buildCfg(t, insp, v1Image)

	if got := decode[[]string](t, c["Env"]); !reflect.DeepEqual(got, []string{"APP_VERSION=override"}) {
		t.Errorf("Env = %v", got)
	}
	// A user Entrypoint means Cmd was not inherited: keep both.
	if got := decode[[]string](t, c["Entrypoint"]); !reflect.DeepEqual(got, []string{"/custom.sh"}) {
		t.Errorf("Entrypoint = %v", got)
	}
	if got := decode[[]string](t, c["Cmd"]); !reflect.DeepEqual(got, []string{"run", "v1"}) {
		t.Errorf("Cmd = %v, want kept alongside a user Entrypoint", got)
	}
	for k, want := range map[string]string{"WorkingDir": "/srv", "User": "1000:1000", "StopSignal": "SIGINT"} {
		if got := decode[string](t, c[k]); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
	// Only the overridden Healthcheck field survives; the daemon merges
	// the rest from the new image.
	hc := decode[map[string]any](t, c["Healthcheck"])
	if len(hc) != 1 || hc["Retries"] != float64(10) {
		t.Errorf("Healthcheck = %v, want only Retries=10", hc)
	}
}

func TestNewCreateConfig_EntrypointInheritedCmdUserSet(t *testing.T) {
	insp := &ContainerInspect{Config: json.RawMessage(`{"Entrypoint":["/entry.sh"],"Cmd":["serve","--flag"]}`)}
	c, _ := buildCfg(t, insp, v1Image)
	if _, ok := c["Entrypoint"]; ok {
		t.Errorf("Entrypoint = %s, want dropped", c["Entrypoint"])
	}
	if got := decode[[]string](t, c["Cmd"]); !reflect.DeepEqual(got, []string{"serve", "--flag"}) {
		t.Errorf("Cmd = %v", got)
	}
}

func TestNewCreateConfig_ImageWithoutConfig(t *testing.T) {
	insp := &ContainerInspect{Config: json.RawMessage(`{"Env":["A=1"],"Cmd":["x"]}`)}
	for _, img := range []string{"", "null", "{}"} {
		c, _ := buildCfg(t, insp, img)
		if got := decode[[]string](t, c["Env"]); !reflect.DeepEqual(got, []string{"A=1"}) {
			t.Errorf("img %q: Env = %v", img, got)
		}
		if got := decode[[]string](t, c["Cmd"]); !reflect.DeepEqual(got, []string{"x"}) {
			t.Errorf("img %q: Cmd = %v", img, got)
		}
	}
}

func TestNewCreateConfig_CarriesAnonymousVolumes(t *testing.T) {
	insp := &ContainerInspect{
		Config: json.RawMessage(`{"Image":"app:v1"}`),
		HostConfig: json.RawMessage(`{
			"Binds":["/srv/media:/media:ro","named:/named","/srv/x:/trailing/"],
			"Mounts":[{"Type":"volume","Source":"declared","Target":"/declared"}],
			"RestartPolicy":{"Name":"unless-stopped"}
		}`),
		Mounts: json.RawMessage(`[
			{"Type":"bind","Source":"/srv/media","Destination":"/media","RW":false},
			{"Type":"volume","Name":"named","Destination":"/named","RW":true},
			{"Type":"bind","Source":"/srv/x","Destination":"/trailing","RW":true},
			{"Type":"volume","Name":"declared","Destination":"/declared","RW":true},
			{"Type":"volume","Name":"anon-data","Destination":"/data","RW":true},
			{"Type":"volume","Name":"anon-ro","Destination":"/ro/","RW":false},
			{"Type":"tmpfs","Destination":"/run"}
		]`),
	}
	_, h := buildCfg(t, insp, v1Image)

	type mnt struct {
		Type, Source, Target string
		ReadOnly             bool
	}
	got := decode[[]mnt](t, h["Mounts"])
	want := []mnt{
		{Type: "volume", Source: "declared", Target: "/declared"},
		{Type: "volume", Source: "anon-data", Target: "/data"},
		{Type: "volume", Source: "anon-ro", Target: "/ro", ReadOnly: true},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("HostConfig.Mounts = %+v\nwant %+v", got, want)
	}
	if got := decode[[]string](t, h["Binds"]); len(got) != 3 {
		t.Errorf("Binds changed: %v", got)
	}
	if _, ok := h["RestartPolicy"]; !ok {
		t.Error("RestartPolicy lost")
	}
}

func TestNewCreateConfig_NoAnonymousVolumesLeavesHostConfigVerbatim(t *testing.T) {
	hc := `{"Binds":["/srv:/srv"],"NetworkMode":"bridge"}`
	insp := &ContainerInspect{
		Config:     json.RawMessage(`{}`),
		HostConfig: json.RawMessage(hc),
		Mounts:     json.RawMessage(`[{"Type":"bind","Source":"/srv","Destination":"/srv","RW":true}]`),
	}
	cfg, err := NewCreateConfigFromInspect(insp, &ImageInspect{}, "x:2")
	if err != nil {
		t.Fatal(err)
	}
	if string(cfg.HostConfig) != hc {
		t.Errorf("HostConfig = %s, want verbatim %s", cfg.HostConfig, hc)
	}
}

func TestNewCreateConfig_AnonymousVolumeWithNullHostConfig(t *testing.T) {
	insp := &ContainerInspect{
		Config: json.RawMessage(`{}`),
		Mounts: json.RawMessage(`[{"Type":"volume","Name":"anon","Destination":"/data","RW":true}]`),
	}
	_, h := buildCfg(t, insp, `{}`)
	if !strings.Contains(string(h["Mounts"]), `"Source":"anon"`) {
		t.Errorf("Mounts = %s", h["Mounts"])
	}
}

func TestNewCreateConfig_FailsClosed(t *testing.T) {
	good := json.RawMessage(`{"Image":"a:1"}`)
	img := &ImageInspect{Config: json.RawMessage(`{}`)}
	cases := []struct {
		name string
		insp *ContainerInspect
		img  *ImageInspect
		want string
	}{
		{"nil inspect", nil, img, "requires an inspect result"},
		{"nil old image", &ContainerInspect{Config: good}, nil, "old image"},
		{"bad Config", &ContainerInspect{Config: json.RawMessage(`[`)}, img, "decode Config"},
		{"null Config", &ContainerInspect{Config: json.RawMessage(`null`)}, img, "Config is empty"},
		{"bad image Config", &ContainerInspect{Config: good}, &ImageInspect{Config: json.RawMessage(`"x"`)}, "old image Config"},
		{"bad HostConfig", &ContainerInspect{Config: good, HostConfig: json.RawMessage(`[]`)}, img, "decode HostConfig"},
		{"bad Env", &ContainerInspect{Config: json.RawMessage(`{"Env":"x"}`)}, img, "Config.Env"},
		{"bad image Env", &ContainerInspect{Config: json.RawMessage(`{"Env":["A=1"]}`)}, &ImageInspect{Config: json.RawMessage(`{"Env":1}`)}, "image Config.Env"},
		{"bad Labels", &ContainerInspect{Config: json.RawMessage(`{"Labels":[]}`)}, img, "Config.Labels"},
		{"bad image Labels", &ContainerInspect{Config: json.RawMessage(`{"Labels":{"a":"b"}}`)}, &ImageInspect{Config: json.RawMessage(`{"Labels":1}`)}, "image Config.Labels"},
		{"bad Healthcheck", &ContainerInspect{Config: json.RawMessage(`{"Healthcheck":1}`)}, img, "Config.Healthcheck"},
		{"bad image Healthcheck", &ContainerInspect{Config: json.RawMessage(`{"Healthcheck":{"Retries":1}}`)}, &ImageInspect{Config: json.RawMessage(`{"Healthcheck":1}`)}, "image Config.Healthcheck"},
		{"bad PortBindings", &ContainerInspect{Config: good, HostConfig: json.RawMessage(`{"PortBindings":1}`)}, img, "PortBindings"},
		{"bad ExposedPorts", &ContainerInspect{Config: json.RawMessage(`{"ExposedPorts":1}`), HostConfig: json.RawMessage(`{"PortBindings":{"1/tcp":[]}}`)}, img, "ExposedPorts"},
		{"bad Mounts", &ContainerInspect{Config: good, Mounts: json.RawMessage(`{}`)}, img, "decode Mounts"},
		{"bad Binds", &ContainerInspect{Config: good, HostConfig: json.RawMessage(`{"Binds":1}`), Mounts: json.RawMessage(`[{"Type":"volume","Name":"v","Destination":"/v","RW":true}]`)}, img, "Binds"},
		{"bad HostConfig.Mounts", &ContainerInspect{Config: good, HostConfig: json.RawMessage(`{"Mounts":1}`), Mounts: json.RawMessage(`[{"Type":"volume","Name":"v","Destination":"/v","RW":true}]`)}, img, "HostConfig.Mounts"},
		{"bad HostConfig.Mounts field", &ContainerInspect{Config: good, HostConfig: json.RawMessage(`{"Mounts":[{"Type":1}]}`), Mounts: json.RawMessage(`[{"Type":"volume","Name":"v","Destination":"/v","RW":true}]`)}, img, "HostConfig.Mounts Type"},
		{"source-less bind with no volume", &ContainerInspect{Config: good, HostConfig: json.RawMessage(`{"Binds":["/data"]}`), Mounts: json.RawMessage(`[{"Type":"volume","Name":"v","Destination":"/v","RW":true}]`)}, img, "bind at /data has no source"},
		{"source-less mount with no volume", &ContainerInspect{Config: good, HostConfig: json.RawMessage(`{"Mounts":[{"Type":"volume","Target":"/data"}]}`), Mounts: json.RawMessage(`[{"Type":"volume","Name":"v","Destination":"/v","RW":true}]`)}, img, "volume mount at /data has no source"},
		{"source-less bind, no mounts at all", &ContainerInspect{Config: good, HostConfig: json.RawMessage(`{"Binds":["/data"]}`)}, img, "bind at /data has no source"},
		{"unnamed volume", &ContainerInspect{Config: good, Mounts: json.RawMessage(`[{"Type":"volume","Destination":"/data"}]`)}, img, "has no name"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewCreateConfigFromInspect(tc.insp, tc.img, "a:2")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want containing %q", err, tc.want)
			}
		})
	}
}

func TestJSONEqual(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"", "", true},
		{"null", "", true},
		{`""`, "", true},
		{"[]", "null", true},
		{"{}", "", true},
		{"0", "", true},
		{"false", "", true},
		{`["a"]`, `["a"]`, true},
		{`["a"]`, `["b"]`, false},
		{`{"a":1}`, `{"a":1}`, true},
		{`"x"`, "", false},
		{`[`, `[`, false},
		{`1`, `[`, false},
	}
	for _, tc := range cases {
		if got := jsonEqual(json.RawMessage(tc.a), json.RawMessage(tc.b)); got != tc.want {
			t.Errorf("jsonEqual(%q, %q) = %v, want %v", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestInspectImage_CarriesConfig(t *testing.T) {
	c, srv := newTestClient(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"Id":"sha256:x","Config":{"Env":["A=1"],"Labels":{"k":"v"}}}`))
	}))
	defer srv.Close()
	got, err := c.InspectImage(context.Background(), "sha256:x")
	if err != nil {
		t.Fatal(err)
	}
	if string(got.Config) != `{"Env":["A=1"],"Labels":{"k":"v"}}` {
		t.Errorf("Config = %s", got.Config)
	}
	if got.Labels["k"] != "v" {
		t.Errorf("Labels = %v", got.Labels)
	}
}

// Compose writes `volumes: [/data]` as a HostConfig.Mounts entry with no
// Source, `--mount type=volume,dst=/data` does the same, and the API accepts
// a one-part Bind. Each must be pinned to the old container's volume, or the
// daemon creates a fresh one and the data is stranded (review of U10b).
func TestNewCreateConfig_FillsSourcelessDeclaredVolumes(t *testing.T) {
	insp := &ContainerInspect{
		Config: json.RawMessage(`{}`),
		HostConfig: json.RawMessage(`{
			"Binds":["/bare","named:/named:ro"],
			"Mounts":[
				{"Type":"volume","Target":"/compose/","VolumeOptions":{}},
				{"Type":"volume","Source":"","Target":"/explicit-empty","ReadOnly":true},
				{"Type":"volume","Source":"keep","Target":"/keep"},
				{"Type":"bind","Source":"/srv","Target":"/srv"},
				{"Type":"tmpfs","Target":"/run"}
			]
		}`),
		Mounts: json.RawMessage(`[
			{"Type":"volume","Name":"anon-bare","Destination":"/bare","RW":true},
			{"Type":"volume","Name":"named","Destination":"/named","RW":false},
			{"Type":"volume","Name":"anon-compose","Destination":"/compose","RW":true},
			{"Type":"volume","Name":"anon-explicit","Destination":"/explicit-empty","RW":false},
			{"Type":"volume","Name":"keep","Destination":"/keep","RW":true},
			{"Type":"bind","Source":"/srv","Destination":"/srv","RW":true},
			{"Type":"tmpfs","Destination":"/run"}
		]`),
	}
	_, h := buildCfg(t, insp, `{}`)
	if got := decode[[]string](t, h["Binds"]); !reflect.DeepEqual(got, []string{"anon-bare:/bare", "named:/named:ro"}) {
		t.Errorf("Binds = %v", got)
	}
	got := decode[[]map[string]any](t, h["Mounts"])
	if len(got) != 5 {
		t.Fatalf("Mounts = %v, want the 5 declared entries and nothing appended", got)
	}
	wantSrc := []string{"anon-compose", "anon-explicit", "keep", "/srv", ""}
	for i, m := range got {
		src, _ := m["Source"].(string)
		if src != wantSrc[i] {
			t.Errorf("Mounts[%d].Source = %q, want %q (%v)", i, src, wantSrc[i], m)
		}
	}
	if _, ok := got[0]["VolumeOptions"]; !ok {
		t.Error("unknown mount fields must be preserved")
	}
	if got[1]["ReadOnly"] != true {
		t.Error("ReadOnly on a declared mount must be preserved")
	}
}

// `docker run --entrypoint ""` on an image with an ENTRYPOINT is reported by
// inspect as Entrypoint null. Recreating with null would inherit the image's
// entrypoint again, so the clear must be re-sent as [""].
func TestNewCreateConfig_ClearedEntrypointStaysCleared(t *testing.T) {
	for _, ep := range []string{``, `"Entrypoint":null,`, `"Entrypoint":[],`} {
		insp := &ContainerInspect{Config: json.RawMessage(`{` + ep + `"Cmd":["sleep","3600"]}`)}
		c, _ := buildCfg(t, insp, `{"Entrypoint":["sh","-c"],"Cmd":["x"]}`)
		if string(c["Entrypoint"]) != `[""]` {
			t.Errorf("%s Entrypoint = %s, want [\"\"]", ep, c["Entrypoint"])
		}
		if got := decode[[]string](t, c["Cmd"]); !reflect.DeepEqual(got, []string{"sleep", "3600"}) {
			t.Errorf("%s Cmd = %v", ep, got)
		}
	}
	// Neither side has an entrypoint: nothing to clear.
	c, _ := buildCfg(t, &ContainerInspect{Config: json.RawMessage(`{"Entrypoint":null,"Cmd":["x"]}`)}, `{"Cmd":["x"]}`)
	if _, ok := c["Entrypoint"]; ok {
		t.Errorf("Entrypoint = %s, want absent", c["Entrypoint"])
	}
}

func TestNewCreateConfig_ArgsEscapedFollowsCmd(t *testing.T) {
	img := `{"Cmd":["x"],"ArgsEscaped":true}`
	c, _ := buildCfg(t, &ContainerInspect{Config: json.RawMessage(`{"Cmd":["x"],"ArgsEscaped":true}`)}, img)
	if _, ok := c["ArgsEscaped"]; ok {
		t.Error("ArgsEscaped kept although Cmd was inherited")
	}
	c, _ = buildCfg(t, &ContainerInspect{Config: json.RawMessage(`{"Cmd":["y"],"ArgsEscaped":true}`)}, img)
	if _, ok := c["ArgsEscaped"]; !ok {
		t.Error("ArgsEscaped dropped although Cmd is user-set")
	}
}

// bulwark.risk only ratchets risk up. An operator value equal to the old
// image's must survive the recreate even if the new image drops it.
func TestNewCreateConfig_KeepsRiskLabel(t *testing.T) {
	insp := &ContainerInspect{Config: json.RawMessage(`{"Labels":{"bulwark.risk":"breaking","bulwark.hook.pre-update":"/x","version":"1"}}`)}
	c, _ := buildCfg(t, insp, `{"Labels":{"bulwark.risk":"breaking","bulwark.hook.pre-update":"/x","version":"1"}}`)
	labels := decode[map[string]string](t, c["Labels"])
	if !reflect.DeepEqual(labels, map[string]string{"bulwark.risk": "breaking"}) {
		t.Errorf("Labels = %v, want only bulwark.risk kept", labels)
	}
}
