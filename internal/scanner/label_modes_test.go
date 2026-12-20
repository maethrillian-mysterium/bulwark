package scanner

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/maethrillian-mysterium/bulwark/internal/classifier"
	"github.com/maethrillian-mysterium/bulwark/internal/config"
	"github.com/maethrillian-mysterium/bulwark/internal/docker"
)

const lmImage = "lscr.io/linuxserver/sonarr:4.0.10-ls45"

func lmScan(t *testing.T, mode string, labels, imageLabels map[string]string, inspectable bool) (Result, *fakeRegistry) {
	t.Helper()
	images := map[string]*docker.ImageInspect{}
	if inspectable {
		images["sha256:img"] = &docker.ImageInspect{Labels: imageLabels}
	}
	fd := &fakeDocker{
		containers: []docker.Container{{ID: "c1", Name: "sonarr", Image: lmImage, ImageID: "sha256:img", Labels: labels}},
		images:     images,
	}
	fr := &fakeRegistry{digests: map[string]string{lmImage: "sha256:new"}}
	cfg := config.Defaults()
	cfg.LabelMode = mode
	// The operator recorded every trust label on the container (U10l);
	// these cases are about label modes, not provenance.
	recorded := map[string]string{}
	for k, v := range labels {
		if docker.IsTrustLabel(k) && v != "" {
			recorded[k] = v
		}
	}
	s := &Scanner{
		Docker: fd, Registry: fr, Classifier: classifier.New(classifier.DefaultConfig()), Config: cfg,
		TrustedLabels: func(string) map[string]string { return recorded },
	}
	res, err := s.Scan(context.Background(), false)
	if err != nil || len(res) != 1 {
		t.Fatalf("scan: %v %d", err, len(res))
	}
	return res[0], fr
}

func TestOptIn_UnlabelledContainerIgnored(t *testing.T) {
	r, fr := lmScan(t, config.LabelModeOptIn, nil, nil, true)
	if !r.Skipped || !contains(r.SkipReason, "opt-in") {
		t.Fatalf("unlabelled container must be ignored in opt-in mode: %+v", r)
	}
	if atomic.LoadInt32(&fr.calls) != 0 {
		t.Errorf("ignored container must not hit the registry")
	}
}

func TestOptIn_OperatorEnableTrueManaged(t *testing.T) {
	r, _ := lmScan(t, config.LabelModeOptIn, map[string]string{"bulwark.enable": "true"}, nil, true)
	if r.Skipped {
		t.Fatalf("operator-set enable=true must be managed: %+v", r)
	}
}

func TestOptIn_DefaultModeUnchanged(t *testing.T) {
	for _, mode := range []string{"", config.LabelModeOptOut} {
		r, _ := lmScan(t, mode, nil, nil, true)
		if r.Skipped {
			t.Fatalf("mode %q: unlabelled container must stay managed: %+v", mode, r)
		}
	}
}

func TestOptIn_NilConfigIsOptOut(t *testing.T) {
	fd := &fakeDocker{containers: []docker.Container{{ID: "c1", Name: "sonarr", Image: lmImage}}}
	s := newScanner(t, fd, &fakeRegistry{}, nil)
	res, _ := s.Scan(context.Background(), false)
	if res[0].Skipped {
		t.Fatalf("nil config must behave as opt-out: %+v", res[0])
	}
}

func TestOptIn_ImageBakedEnableDoesNotOptIn(t *testing.T) {
	baked := map[string]string{"bulwark.enable": "true"}
	r, _ := lmScan(t, config.LabelModeOptIn, baked, baked, true)
	if !r.Skipped || !contains(r.SkipReason, "opt-in") {
		t.Fatalf("a publisher-baked enable=true must not opt the container in: %+v", r)
	}
}

func TestOptIn_UnverifiableLabelHeldNotHidden(t *testing.T) {
	// Image cannot be inspected: the label's source is unknown. It cannot opt
	// in, but the container is scanned, reported and held rather than hidden.
	r, _ := lmScan(t, config.LabelModeOptIn, map[string]string{"bulwark.enable": "true"}, nil, false)
	if r.Skipped || len(r.LabelProblems) == 0 {
		t.Fatalf("unverifiable enable=true must be held and reported: %+v", r)
	}
}

func TestOptIn_BadEnableValueHeldNotHidden(t *testing.T) {
	r, _ := lmScan(t, config.LabelModeOptIn, map[string]string{"bulwark.enable": "ture"}, nil, true)
	if r.Skipped || len(r.LabelProblems) == 0 {
		t.Fatalf("typo'd enable must be held and reported: %+v", r)
	}
}

func TestOptIn_BakedSkipReasonExplainsWorkaround(t *testing.T) {
	baked := map[string]string{"bulwark.enable": "true"}
	r, _ := lmScan(t, config.LabelModeOptIn, baked, baked, true)
	if !r.Skipped || !contains(r.SkipReason, "yes") {
		t.Fatalf("skip reason should explain the baked label: %q", r.SkipReason)
	}
	// Operator spells it differently: opted in.
	r, _ = lmScan(t, config.LabelModeOptIn, map[string]string{"bulwark.enable": "yes"}, baked, true)
	if r.Skipped {
		t.Fatalf("operator's different spelling must opt in: %+v", r)
	}
}

func TestOptIn_WithMonitorOnly(t *testing.T) {
	r, _ := lmScan(t, config.LabelModeOptIn, map[string]string{"bulwark.enable": "true", "bulwark.monitor-only": "true"}, nil, true)
	if r.Skipped || !r.MonitorOnly {
		t.Fatalf("opt-in + monitor-only: %+v", r)
	}
}

func TestDependsOn_UnverifiableNotUsedForOrdering(t *testing.T) {
	r, _ := lmScan(t, "", map[string]string{"bulwark.depends-on": "db"}, nil, false)
	if len(r.Dependencies) != 0 {
		t.Fatalf("unverifiable depends-on must not reorder peers: %v", r.Dependencies)
	}
}

func TestOptIn_EnableFalseStillIgnored(t *testing.T) {
	r, _ := lmScan(t, config.LabelModeOptIn, map[string]string{"bulwark.enable": "false"}, nil, true)
	if !r.Skipped {
		t.Fatalf("enable=false must be ignored: %+v", r)
	}
}

func TestMonitorOnly_ScannedAndFlagged(t *testing.T) {
	r, _ := lmScan(t, "", map[string]string{"bulwark.monitor-only": "true"}, nil, true)
	if r.Skipped || !r.MonitorOnly || r.Assessment == nil {
		t.Fatalf("monitor-only must still be scanned and flagged: %+v", r)
	}
	if len(r.LabelProblems) != 0 {
		t.Errorf("unexpected problems: %v", r.LabelProblems)
	}
	if !contains(r.Assessment.Rationale, "MONITOR-ONLY") {
		t.Errorf("rationale should say monitor-only: %q", r.Assessment.Rationale)
	}
}

func TestMonitorOnly_BakedIntoImageHolds(t *testing.T) {
	baked := map[string]string{"bulwark.monitor-only": "true"}
	r, _ := lmScan(t, "", baked, baked, true)
	if r.MonitorOnly {
		t.Fatal("baked label must not be honoured as the operator's")
	}
	if len(r.LabelProblems) == 0 {
		t.Fatal("dropping a baked monitor-only must hold the container, not apply it")
	}
}

func TestMonitorOnly_InvalidValueHolds(t *testing.T) {
	r, _ := lmScan(t, "", map[string]string{"bulwark.monitor-only": "sometimes"}, nil, true)
	if len(r.LabelProblems) == 0 {
		t.Fatal("invalid monitor-only value must hold the container")
	}
}

func TestMonitorOnly_UnverifiableHolds(t *testing.T) {
	r, _ := lmScan(t, "", map[string]string{"bulwark.monitor-only": "true"}, nil, false)
	if len(r.LabelProblems) == 0 {
		t.Fatal("monitor-only on an uninspectable image must hold")
	}
}

func TestDependsOnLabel_RecordedOnResult(t *testing.T) {
	r, _ := lmScan(t, "", map[string]string{"bulwark.depends-on": "db, cache"}, nil, true)
	if len(r.Dependencies) != 2 || r.Dependencies[0] != "db" || r.Dependencies[1] != "cache" {
		t.Fatalf("dependencies = %v", r.Dependencies)
	}
}

func lmResult(project, service, name string, deps ...string) Result {
	labels := map[string]string{}
	if project != "" {
		labels["com.docker.compose.project"] = project
		labels["com.docker.compose.service"] = service
	}
	return Result{Container: docker.Container{Name: name, Labels: labels}, Dependencies: deps}
}

func TestSortByDependencies_ExplicitLabelOrdersCompose(t *testing.T) {
	in := []Result{
		lmResult("demo", "web", "demo-web-1", "api"),
		lmResult("demo", "api", "demo-api-1", "demo-db-1"), // by container name
		lmResult("demo", "db", "demo-db-1"),
	}
	got := SortByDependencies(in, nil)
	if !equalNames(got, []string{"demo-db-1", "demo-api-1", "demo-web-1"}) {
		t.Fatalf("order = %v", names(got))
	}
}

func TestSortByDependencies_ExplicitLabelOrdersStandalone(t *testing.T) {
	in := []Result{
		lmResult("", "", "app", "db"),
		lmResult("", "", "db"),
		lmResult("", "", "other"),
	}
	got := SortByDependencies(in, nil)
	if !equalNames(got, []string{"db", "app", "other"}) {
		t.Fatalf("order = %v", names(got))
	}
}

func TestSortByDependencies_StandalonePassthroughWithoutLabels(t *testing.T) {
	in := []Result{lmResult("", "", "b"), lmResult("", "", "a")}
	if got := SortByDependencies(in, nil); !equalNames(got, []string{"b", "a"}) {
		t.Fatalf("order = %v", names(got))
	}
}

func TestSortByDependencies_ExplicitUnknownAndCycleTolerated(t *testing.T) {
	in := []Result{
		lmResult("", "", "a", "ghost", "b"),
		lmResult("", "", "b", "a"),
	}
	var buf bytes.Buffer
	got := SortByDependencies(in, slog.New(slog.NewTextHandler(&buf, nil)))
	if !equalNames(got, []string{"a", "b"}) {
		t.Fatalf("cycle members must keep input order: %v", names(got))
	}
	if !strings.Contains(buf.String(), "ghost") || !strings.Contains(buf.String(), "cycle") {
		t.Fatalf("unknown name and cycle must be logged: %s", buf.String())
	}
}

func TestSortByDependencies_StandaloneGroupAmongStacks(t *testing.T) {
	in := []Result{
		lmResult("demo", "web", "demo-web-1"),
		lmResult("", "", "app", "db"),
		lmResult("demo", "api", "demo-api-1"),
		lmResult("", "", "db"),
	}
	got := SortByDependencies(in, nil)
	// a stack emits as one block at first sight; the standalone group at its first member
	if !equalNames(got, []string{"demo-web-1", "demo-api-1", "db", "app"}) {
		t.Fatalf("order = %v", names(got))
	}
}

func TestSortByDependencies_ServiceNameBeatsContainerName(t *testing.T) {
	a := lmResult("demo", "web", "web-container", "db")
	svc := lmResult("demo", "db", "x-db-1")
	other := lmResult("demo", "cache", "db") // container named "db", service "cache"
	got := SortByDependencies([]Result{a, other, svc}, nil)
	// the label resolves to service "db" (x-db-1), never the container named db
	if indexOf(names(got), "x-db-1") > indexOf(names(got), "web-container") {
		t.Fatalf("web must come after service db: %v", names(got))
	}
}

func indexOf(s []string, v string) int {
	for i, x := range s {
		if x == v {
			return i
		}
	}
	return -1
}

func TestSortByDependencies_ComposeLabelIgnoresContainerNames(t *testing.T) {
	// compose depends_on names services only: "db" must not match a container
	// that merely happens to be called db.
	web := stackResult("demo", "web", "db:service_started:true")
	other := stackResult("demo", "database", "")
	other.Container.Name = "db"
	got := SortByDependencies([]Result{web, other}, nil)
	if !equalNames(got, []string{"web", "db"}) {
		t.Fatalf("order = %v", names(got))
	}
}

// U10l: in opt-in mode an enable=true that the operator has not recorded
// (it may have been copied from an earlier image) does not opt in, and the
// skip reason says how to record it.
func TestOptIn_UnrecordedEnableDoesNotOptIn(t *testing.T) {
	fd := &fakeDocker{
		containers: []docker.Container{{ID: "c1", Name: "sonarr", Image: lmImage, ImageID: "sha256:img",
			Labels: map[string]string{"bulwark.enable": "true"}}},
		images: map[string]*docker.ImageInspect{"sha256:img": {}},
	}
	cfg := config.Defaults()
	cfg.LabelMode = config.LabelModeOptIn
	s := &Scanner{Docker: fd, Registry: &fakeRegistry{}, Classifier: classifier.New(classifier.DefaultConfig()), Config: cfg}
	res, err := s.Scan(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	if !res[0].Skipped || !contains(res[0].SkipReason, "labels trust") {
		t.Fatalf("unrecorded opt-in must not manage the container: %+v", res[0])
	}
}

// U10l x U13 with NOTHING recorded: an unrecorded enable never manages a
// container in opt-in mode and never applies; only a plain opt-in is
// skipped quietly, everything else is held (scanned and reported).
func TestLabelModes_UnrecordedEnableMatrix(t *testing.T) {
	type want struct{ skipped, held bool }
	cases := []struct {
		mode, value string
		want        want
	}{
		{config.LabelModeOptIn, "true", want{skipped: true}},
		{config.LabelModeOptIn, "yes", want{skipped: true}},
		{config.LabelModeOptIn, "false", want{held: true}},
		{config.LabelModeOptIn, "ture", want{held: true}},
		{config.LabelModeOptIn, "", want{held: true}},
		{config.LabelModeOptOut, "true", want{}},
		{config.LabelModeOptOut, "yes", want{}},
		{config.LabelModeOptOut, "false", want{held: true}},
		{config.LabelModeOptOut, "ture", want{held: true}},
		{config.LabelModeOptOut, "", want{held: true}},
	}
	for _, tc := range cases {
		t.Run(tc.mode+"/"+tc.value, func(t *testing.T) {
			fd := &fakeDocker{
				containers: []docker.Container{{ID: "c1", Name: "sonarr", Image: lmImage, ImageID: "sha256:img",
					Labels: map[string]string{"bulwark.enable": tc.value}}},
				images: map[string]*docker.ImageInspect{"sha256:img": {}},
			}
			cfg := config.Defaults()
			cfg.LabelMode = tc.mode
			s := &Scanner{Docker: fd, Registry: &fakeRegistry{digests: map[string]string{lmImage: "sha256:new"}},
				Classifier: classifier.New(classifier.DefaultConfig()), Config: cfg}
			res, err := s.Scan(context.Background(), false)
			if err != nil {
				t.Fatal(err)
			}
			r := res[0]
			if tc.value != "" && strings.Contains(r.SkipReason, tc.value+"\"") {
				t.Fatalf("skip reason must not echo the label value: %q", r.SkipReason)
			}
			held := !r.Skipped && len(r.LabelProblems) > 0
			if r.Skipped != tc.want.skipped || held != tc.want.held {
				t.Fatalf("skipped=%v held=%v (reason %q, problems %v), want %+v", r.Skipped, held, r.SkipReason, r.LabelProblems, tc.want)
			}
		})
	}
}

// A recorded value that differs from the label is not a record of it: in
// opt-in mode the container is not opted in.
func TestOptIn_RecordMismatchDoesNotOptIn(t *testing.T) {
	fd := &fakeDocker{
		containers: []docker.Container{{ID: "c1", Name: "sonarr", Image: lmImage, ImageID: "sha256:img",
			Labels: map[string]string{"bulwark.enable": "yes"}}},
		images: map[string]*docker.ImageInspect{"sha256:img": {}},
	}
	cfg := config.Defaults()
	cfg.LabelMode = config.LabelModeOptIn
	s := &Scanner{Docker: fd, Registry: &fakeRegistry{}, Classifier: classifier.New(classifier.DefaultConfig()), Config: cfg,
		TrustedLabels: func(string) map[string]string { return map[string]string{"bulwark.enable": "true"} }}
	res, err := s.Scan(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	if !res[0].Skipped {
		t.Fatalf("a mismatched record must not opt in: %+v", res[0])
	}
}
