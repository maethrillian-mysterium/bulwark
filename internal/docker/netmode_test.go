package docker

import (
	"encoding/json"
	"testing"
)

func TestContainerListItem_NormalizeNetworkMode(t *testing.T) {
	var item containerListItem
	if err := json.Unmarshal([]byte(`{"Id":"abc","Names":["/side"],"HostConfig":{"NetworkMode":"container:0123"}}`), &item); err != nil {
		t.Fatal(err)
	}
	if got := item.normalize().NetworkMode; got != "container:0123" {
		t.Errorf("NetworkMode = %q", got)
	}
	var none containerListItem
	if got := none.normalize().NetworkMode; got != "" {
		t.Errorf("NetworkMode = %q, want empty", got)
	}
}

func TestNewCreateConfigFromInspect_ContainerNetworkModeDropsConflicts(t *testing.T) {
	cfgJSON := `{"Image":"x:1","Hostname":"0123abcd","Domainname":"example.com","MacAddress":"02:42:ac:11:00:02","ExposedPorts":{"80/tcp":{}}}`
	mk := func(mode string) *ContainerInspect {
		return &ContainerInspect{
			Config:     json.RawMessage(cfgJSON),
			HostConfig: json.RawMessage(`{"NetworkMode":"` + mode + `"}`),
		}
	}
	decode := func(c CreateContainerConfig) map[string]json.RawMessage {
		var m map[string]json.RawMessage
		if err := json.Unmarshal(c.Config, &m); err != nil {
			t.Fatal(err)
		}
		return m
	}

	cfg, err := NewCreateConfigFromInspect(mk("container:0123"), &ImageInspect{}, "x:2")
	if err != nil {
		t.Fatal(err)
	}
	m := decode(cfg)
	for _, k := range []string{"Hostname", "Domainname", "MacAddress", "ExposedPorts"} {
		if _, ok := m[k]; ok {
			t.Errorf("%s kept in container network mode: %s", k, cfg.Config)
		}
	}

	cfg, err = NewCreateConfigFromInspect(mk("bridge"), &ImageInspect{}, "x:2")
	if err != nil {
		t.Fatal(err)
	}
	m = decode(cfg)
	for _, k := range []string{"Hostname", "Domainname", "MacAddress", "ExposedPorts"} {
		if _, ok := m[k]; !ok {
			t.Errorf("%s dropped outside container network mode", k)
		}
	}
}
