package updater

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/docker"
)

// slowProbeCfg is a Config with a HEALTHCHECK whose first probe lands at
// start_period + interval + timeout = 300ms, later than the 40ms health
// timeout the tests configure.
func slowProbeCfg(img string) json.RawMessage {
	return json.RawMessage(`{"Image":"` + img + `","Healthcheck":{"Test":["CMD","true"],"Interval":200000000,"Timeout":100000000}}`)
}

// ndSlowFirstProbe makes the dependent and its replacement report "starting"
// for 150ms after they are (re)started, as a container does until its first
// probe completes.
func ndSlowFirstProbe(u *Updater, fd *fakeDocker) {
	u.HealthTimeout = 40 * time.Millisecond
	fd.containers["d-id"].Config = slowProbeCfg(ndDepImg)
	fd.healthUntil = map[string]time.Time{"new-sidecar": time.Now().Add(150 * time.Millisecond)}
	var oldStart time.Time
	fd.inspectMutate = func(id string, _ int, c *docker.ContainerInspect) {
		if id != "d-id" || !contains(fd.ops, "start:d-id") {
			return
		}
		if oldStart.IsZero() {
			oldStart = time.Now().Add(150 * time.Millisecond)
		}
		if time.Now().Before(oldStart) {
			c.Health = docker.HealthStarting
		}
	}
}

func TestNetDeps_FirstProbeLaterThanTimeoutIsApplied(t *testing.T) {
	u, fd := ndFixture(true)
	ndSlowFirstProbe(u, fd)
	res := ndApply(u)
	if res.Outcome != OutcomeApplied {
		t.Fatalf("outcome %s err %v\nops %v", res.Outcome, res.Err, fd.ops)
	}
}

func TestNetDeps_RollbackWaitCoversFirstProbe(t *testing.T) {
	u, fd := ndFixture(true)
	ndSlowFirstProbe(u, fd)
	// the parent fails its own health wait, so the dependent is restarted
	// onto the old parent and its (slow) first probe must be waited out
	fd.healthByID = map[string]docker.HealthStatus{"new-app": docker.HealthUnhealthy}
	res := ndApply(u)
	if res.Outcome != OutcomeRolledBack {
		t.Fatalf("outcome %s err %v\nops %v", res.Outcome, res.Err, fd.ops)
	}
}

func TestNetDeps_UnhealthyDependentWithHealthcheckStillRollsBack(t *testing.T) {
	u, fd := ndFixture(true)
	u.HealthTimeout = 40 * time.Millisecond
	fd.containers["d-id"].Config = slowProbeCfg(ndDepImg)
	fd.healthByID = map[string]docker.HealthStatus{"new-sidecar": docker.HealthUnhealthy}
	res := ndApply(u)
	if res.Outcome != OutcomeRolledBack {
		t.Fatalf("outcome %s err %v\nops %v", res.Outcome, res.Err, fd.ops)
	}
	if res.Err == nil || !strings.Contains(res.Err.Error(), "shared-network dependent sidecar") {
		t.Errorf("err = %v", res.Err)
	}
}

func TestPrimary_FirstProbeLaterThanTimeoutIsApplied(t *testing.T) {
	u, fd := ndFixture(true)
	u.HealthTimeout = 40 * time.Millisecond
	fd.containers["p-id"].Config = slowProbeCfg(ndParentImg)
	fd.healthUntil = map[string]time.Time{"new-app": time.Now().Add(150 * time.Millisecond)}
	if res := ndApply(u); res.Outcome != OutcomeApplied {
		t.Fatalf("outcome %s err %v\nops %v", res.Outcome, res.Err, fd.ops)
	}
}

func TestCoverFirstProbe(t *testing.T) {
	mk := func(hc string) *docker.ContainerInspect {
		return &docker.ContainerInspect{Config: json.RawMessage(`{"Healthcheck":` + hc + `}`)}
	}
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	u := &Updater{HealthTimeout: 20 * time.Second, HealthInterval: 2 * time.Second}

	// Docker defaults: 30s interval + 30s timeout + 2s poll
	if got := u.coverFirstProbe("web", mk(`{"Test":["CMD","true"]}`), 0, logger); got != 62*time.Second {
		t.Errorf("defaults: got %s", got)
	}
	if !strings.Contains(buf.String(), "web") || !strings.Contains(buf.String(), "WARN") {
		t.Errorf("no WARN naming the container: %q", buf.String())
	}
	// start_period counts
	buf.Reset()
	if got := u.coverFirstProbe("web", mk(`{"Test":["CMD","true"],"StartPeriod":60000000000,"Interval":5000000000,"Timeout":3000000000}`), 0, logger); got != 70*time.Second {
		t.Errorf("start period: got %s", got)
	}
	// already long enough: unchanged, quiet
	buf.Reset()
	if got := u.coverFirstProbe("web", mk(`{"Test":["CMD","true"],"Interval":5000000000,"Timeout":3000000000}`), 0, logger); got != 0 || buf.Len() != 0 {
		t.Errorf("long enough: got %s log %q", got, buf.String())
	}
	// an override that is too short is replaced
	if got := u.coverFirstProbe("web", mk(`{"Test":["CMD","true"],"Interval":5000000000,"Timeout":3000000000}`), 4*time.Second, logger); got != 10*time.Second {
		t.Errorf("override: got %s", got)
	}
	// no HEALTHCHECK / disabled: unchanged
	for _, hc := range []string{`null`, `{"Test":["NONE"]}`, `{}`} {
		if got := u.coverFirstProbe("web", mk(hc), 5*time.Second, logger); got != 5*time.Second {
			t.Errorf("%s: got %s", hc, got)
		}
	}
	if got := u.coverFirstProbe("web", nil, 5*time.Second, logger); got != 5*time.Second {
		t.Errorf("nil inspect: got %s", got)
	}
	// hostile interval above the cap: today's behaviour, with a WARN
	buf.Reset()
	if got := u.coverFirstProbe("web", mk(`{"Test":["CMD","true"],"Interval":86400000000000}`), 0, logger); got != 0 {
		t.Errorf("above cap: got %s", got)
	}
	if !strings.Contains(buf.String(), "not extending") {
		t.Errorf("no cap WARN: %q", buf.String())
	}
	// just under the cap is extended
	if got := u.coverFirstProbe("web", mk(`{"Test":["CMD","true"],"Interval":500000000000,"Timeout":90000000000}`), 0, logger); got != 592*time.Second {
		t.Errorf("under cap: got %s", got)
	}
}
