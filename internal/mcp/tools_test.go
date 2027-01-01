package mcp

import (
	"encoding/json"
	"errors"
	"go/parser"
	"go/token"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The tool list is the boundary: agents read, explain and dry-run. A failure
// here means somebody changed what agents can do. That is the maintainer's
// decision; see docs/design/decision-mcp-read-only.md before editing the list.
func TestTools_ExactSet(t *testing.T) {
	base := []string{ToolListContainers, ToolListPending, ToolExplain, ToolListScans, ToolListAudit}
	literal := []string{"bulwark_list_containers", "bulwark_list_pending_updates", "bulwark_explain_verdict", "bulwark_list_scans", "bulwark_list_audit_events"}
	if !slices.Equal(base, literal) {
		t.Fatalf("tool names changed: %v", base)
	}
	for _, c := range []struct {
		src  Source
		want []string
	}{
		{&fakeSource{}, literal},
		{&fakeDrySource{}, append(slices.Clone(literal), "bulwark_dry_run_scan")},
	} {
		r := reply(t, post(newHandler(t, c.src), `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, nil))
		var res struct {
			Tools []struct {
				Name, Title, Description string
				InputSchema              struct {
					Type                 string
					AdditionalProperties *bool
					Properties           map[string]any
				}
				Annotations map[string]bool
			}
		}
		if err := json.Unmarshal(r.Result, &res); err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, tl := range res.Tools {
			got = append(got, tl.Name)
			if !tl.Annotations["readOnlyHint"] || tl.Annotations["destructiveHint"] || !tl.Annotations["idempotentHint"] {
				t.Errorf("%s: annotations %v are not read-only", tl.Name, tl.Annotations)
			}
			if tl.InputSchema.Type != "object" || tl.InputSchema.AdditionalProperties == nil || *tl.InputSchema.AdditionalProperties {
				t.Errorf("%s: schema must be a closed object", tl.Name)
			}
			if tl.Title == "" || tl.Description == "" {
				t.Errorf("%s: no title or description", tl.Name)
			}
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("tools = %v, want %v", got, c.want)
		}
	}
}

// The package sees bulwark only through Source, so it must import nothing but
// the standard library, and Source must have no method that writes.
func TestBoundary_ImportsAndSource(t *testing.T) {
	files, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if !strings.HasSuffix(f.Name(), ".go") || strings.HasSuffix(f.Name(), "_test.go") {
			continue
		}
		parsed, err := parser.ParseFile(token.NewFileSet(), f.Name(), nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range parsed.Imports {
			path, _ := strconv.Unquote(imp.Path.Value)
			if first, _, _ := strings.Cut(path, "/"); strings.Contains(first, ".") || path == "os" || path == "os/exec" || path == "syscall" || path == "unsafe" {
				t.Errorf("%s imports %s", f.Name(), path)
			}
		}
	}
	for _, c := range []struct {
		typ  reflect.Type
		want []string
	}{
		{reflect.TypeFor[Source](), []string{"Audit", "Decisions", "Failure", "Holds", "Latest", "Scan", "Scans"}},
		{reflect.TypeFor[DryRunner](), []string{"DryRun"}},
	} {
		var got []string
		for i := range c.typ.NumMethod() {
			got = append(got, c.typ.Method(i).Name)
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s methods = %v, want %v", c.typ, got, c.want)
		}
	}
}

var t0 = time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)

func sampleScan() *Scan {
	return &Scan{ID: "s1", StartedAt: t0.Add(-time.Minute), FinishedAt: t0, Entries: []Entry{
		{ID: "id-web", Container: "web", Image: "example.com/web:1", Project: "shop", CurrentDigest: "a", CandidateDigest: "b", UpdateAvailable: true, Risk: "review", Change: "minor", From: "1.0", To: "1.1", Rationale: "why",
			Security: &Security{Urgency: "recommended", Closed: 2, IDs: []string{"CVE-2026-0001"}}},
		{ID: "id-db", Container: "db", Image: "example.com/db:1", Project: "shop", CurrentDigest: "c", CandidateDigest: "d", UpdateAvailable: true, Risk: "breaking"},
		{ID: "id-ok", Container: "ok", Image: "example.com/ok:1", CurrentDigest: "e", CandidateDigest: "e"},
		{ID: "id-skip", Container: "skip", SkipReason: "disabled by label"},
		{ID: "id-err", Container: "err", Error: "registry said no"},
		{ID: "id-unk", Container: "unk", CandidateDigest: "f"},
	}}
}

func decode(t *testing.T, text string, into any) {
	t.Helper()
	if err := json.Unmarshal([]byte(text), into); err != nil {
		t.Fatalf("%v: %s", err, text)
	}
}

type listing struct {
	Scan       struct{ ID string }
	Containers []containerRow
	Updates    []pendingRow
	Events     []AuditEvent
	Scans      []scanRow
	Total      int
	NextOffset int `json:"next_offset"`
	UpToDate   int `json:"up_to_date"`
}

func TestListContainers(t *testing.T) {
	h := newHandler(t, &fakeSource{scan: sampleScan()})
	get := func(args string) listing {
		t.Helper()
		text, isErr := callTool(t, h, ToolListContainers, args)
		if isErr {
			t.Fatalf("%s: %s", args, text)
		}
		var l listing
		decode(t, text, &l)
		return l
	}
	l := get(`{}`)
	status := map[string]string{}
	for _, c := range l.Containers {
		status[c.Container] = c.Status
	}
	want := map[string]string{"web": "update_available", "db": "update_available", "ok": "up_to_date", "skip": "skipped", "err": "error", "unk": "unknown"}
	if !reflect.DeepEqual(status, want) || l.Total != 6 || l.Scan.ID != "s1" {
		t.Errorf("got %v total %d scan %q", status, l.Total, l.Scan.ID)
	}
	if l := get(`{"project":"shop"}`); l.Total != 2 {
		t.Errorf("project filter: %+v", l)
	}
	if l := get(`{"status":"error","scan_id":"s1"}`); l.Total != 1 || l.Containers[0].Reason != "registry said no" {
		t.Errorf("status filter: %+v", l)
	}
	if l := get(`{"limit":4}`); len(l.Containers) != 4 || l.NextOffset != 4 || l.Total != 6 {
		t.Errorf("first page: %+v", l)
	}
	if l := get(`{"limit":4,"offset":4}`); len(l.Containers) != 2 || l.NextOffset != 0 {
		t.Errorf("last page: %+v", l)
	}
	if text, _ := callTool(t, h, ToolListContainers, `{"offset":99}`); !strings.Contains(text, `"containers":[]`) {
		t.Errorf("past the end: %s", text)
	}
}

func TestArguments_Refused(t *testing.T) {
	h := newHandler(t, &fakeDrySource{fakeSource: fakeSource{scan: sampleScan()}, run: &DryRun{}})
	for _, c := range []struct{ tool, args, want string }{
		{ToolListContainers, `{"limit":201}`, "limit"},
		{ToolListContainers, `{"limit":-1}`, "limit"},
		{ToolListContainers, `{"limit":0}`, "limit"},
		{ToolListContainers, `{"offset":-1}`, "offset"},
		{ToolListContainers, `{"status":"fine","limit":999}`, "status must be one of"},
		{ToolListContainers, `{"nope":1}`, "unknown field"},
		{ToolListContainers, `[]`, "invalid arguments"},
		{ToolListContainers, `{"scan_id":"../../config.key"}`, "no scan with that id"},
		{ToolListPending, `{"risk":"SAFE"}`, "risk must be one of"},
		{ToolListPending, `{"decision":"approve"}`, "decision must be one of"},
		{ToolListPending, `{"approve":true}`, "unknown field"},
		{ToolExplain, `{}`, "container is required"},
		{ToolExplain, `{"container":"gone"}`, "no container with that name"},
		{ToolListScans, `{"limit":201}`, "limit"},
		{ToolListScans, `{"x":1}`, "unknown field"},
		{ToolListAudit, `{"offset":-5}`, "offset"},
		{ToolListAudit, `{"x":1}`, "unknown field"},
		{ToolDryRun, `{"apply":true}`, "unknown field"},
		{ToolDryRun, `{"container":"gone"}`, "no container with that name"},
	} {
		if text, isErr := callTool(t, h, c.tool, c.args); !isErr || !strings.Contains(text, c.want) {
			t.Errorf("%s %s: %q (error %v), want %q", c.tool, c.args, text, isErr, c.want)
		}
	}
	for _, tl := range []string{ToolListContainers, ToolListPending, ToolExplain} {
		if text, isErr := callTool(t, newHandler(t, &fakeSource{}), tl, `{"container":"x"}`); !isErr || (tl == ToolExplain && !strings.Contains(text, "not recorded a scan")) {
			t.Errorf("%s without scans: %q", tl, text)
		}
	}
}

func TestListPending(t *testing.T) {
	h := newHandler(t, &fakeSource{scan: sampleScan(), decisions: []Decision{
		{Container: "web", Digest: "b", Approved: true, DecidedAt: t0.Add(-time.Hour)},
		{Container: "id-web", Digest: "b", Approved: false, DecidedAt: t0}, // newer, recorded by ID
		{Container: "db", Digest: "OLD", Approved: true, DecidedAt: t0},    // another digest
	}})
	var l listing
	text, _ := callTool(t, h, ToolListPending, `{}`)
	decode(t, text, &l)
	if l.Total != 2 || l.Updates[0].Decision != "rejected" || l.Updates[1].Decision != "pending" {
		t.Errorf("updates = %+v", l.Updates)
	}
	if s := l.Updates[0].Security; s == nil || s.Closed != 2 || s.IDs != nil {
		t.Errorf("security = %+v, want counts without ids", s)
	}
	// Containers that could not be checked must not read as "all clear".
	for args, want := range map[string]int{`{}`: 2, `{"risk":"safe"}`: 2, `{"project":"shop"}`: 0} {
		var l struct {
			Unchecked int
			Note      string
		}
		text, _ := callTool(t, h, ToolListPending, args)
		decode(t, text, &l)
		if l.Unchecked != want || (l.Note != "") != (want > 0) {
			t.Errorf("%s: unchecked = %d, note %q, want %d", args, l.Unchecked, l.Note, want)
		}
	}
	for args, want := range map[string]int{`{"risk":"breaking"}`: 1, `{"decision":"rejected"}`: 1, `{"decision":"approved"}`: 0, `{"project":"other"}`: 0} {
		var l listing
		text, _ := callTool(t, h, ToolListPending, args)
		decode(t, text, &l)
		if l.Total != want {
			t.Errorf("%s: %d rows, want %d", args, l.Total, want)
		}
	}
}

func TestExplain(t *testing.T) {
	src := &fakeSource{scan: sampleScan(),
		decisions: []Decision{{Container: "web", Digest: "b", Approved: true, DecidedAt: t0}},
		holds:     []Hold{{Kind: "gate", Reason: "unsigned", HeldAt: t0}},
		failure:   &Failure{Container: "web", RolledBack: true, FailedAt: t0.Add(-time.Hour), Attempts: 1}}
	h := newHandler(t, src)
	var v verdict
	text, isErr := callTool(t, h, ToolExplain, `{"container":"/web"}`)
	decode(t, text, &v)
	if isErr || v.Risk != "review" || v.Decision != "approved" || len(v.Holds) != 1 || v.EarlierFailure == nil || v.Security.IDs[0] != "CVE-2026-0001" || len(v.Unknown) != 0 {
		t.Errorf("verdict = %s", text)
	}

	// Records that cannot be read are named, never shown as absent.
	src.decisionErr, src.holdErr, src.failureErr = errors.New("d"), errors.New("h"), errors.New("f")
	v = verdict{}
	text, isErr = callTool(t, h, ToolExplain, `{"container":"web"}`)
	decode(t, text, &v)
	if isErr || !slices.Equal(v.Unknown, []string{"holds", "decision", "earlier_failure"}) || v.Decision != "" || !strings.Contains(v.NextStep, "could not be read") {
		t.Errorf("unreadable records: %s", text)
	}
}

func TestNextStep(t *testing.T) {
	up := func(edit func(*verdict)) verdict {
		v := verdict{Status: statusUpdate, Risk: "safe", Decision: decisionPending}
		edit(&v)
		return v
	}
	failed := &Failure{FailedAt: t0}
	for _, c := range []struct {
		name string
		v    verdict
		want string
	}{
		{"current", verdict{Status: statusCurrent}, "Nothing to do"},
		{"skipped", verdict{Status: statusSkipped}, "does not manage"},
		{"error", verdict{Status: statusError}, "could not be checked"},
		{"unknown", verdict{Status: statusUnknown}, "cannot tell"},
		{"monitor-only beats approval", up(func(v *verdict) { v.MonitorOnly, v.Decision = true, decisionApproved }), "monitor-only"},
		{"breaking beats approval", up(func(v *verdict) { v.Risk, v.Decision = "breaking", decisionApproved }), "never applied"},
		{"unrated risk is not safe", up(func(v *verdict) { v.Risk = "unknown" }), "could not rate"},
		{"applied since the scan", up(func(v *verdict) { v.AppliedAt, v.Decision = t0, decisionApproved }), "applied this update"},
		{"rejected", up(func(v *verdict) { v.Decision = decisionRejected }), "rejected"},
		{"failed before", up(func(v *verdict) { v.EarlierFailure = failed }), "approves it again"},
		{"approved before the failure", up(func(v *verdict) {
			v.EarlierFailure, v.Decision, v.DecidedAt = failed, decisionApproved, t0.Add(-time.Hour)
		}), "approves it again"},
		{"approved after the failure", up(func(v *verdict) {
			v.EarlierFailure, v.Decision, v.DecidedAt = failed, decisionApproved, t0.Add(time.Hour)
		}), "A person approved"},
		{"labels", up(func(v *verdict) { v.LabelProblems = []string{"x"} }), "labels or overrides"},
		{"holds", up(func(v *verdict) { v.Holds = []Hold{{HeldAt: t0}} }), "Held for the recorded"},
		{"held after approval", up(func(v *verdict) {
			v.Holds, v.Decision, v.DecidedAt = []Hold{{HeldAt: t0}}, decisionApproved, t0.Add(-time.Hour)
		}), "Held for the recorded"},
		{"approved after the hold", up(func(v *verdict) {
			v.Holds, v.Decision, v.DecidedAt = []Hold{{HeldAt: t0}}, decisionApproved, t0.Add(time.Hour)
		}), "A person approved"},
		{"approval beats cooldown", up(func(v *verdict) { v.Deferred, v.Decision = "x", decisionApproved }), "A person approved"},
		{"cooldown on review", up(func(v *verdict) { v.Deferred, v.Risk = "x", "review" }), "does not replace the approval"},
		{"cooldown", up(func(v *verdict) { v.Deferred = "x" }), "cooldown"},
		{"safe", up(func(*verdict) {}), "only if automatic apply"},
		{"review", up(func(v *verdict) { v.Risk = "review" }), "Waiting for a person"},
	} {
		if got := nextStep(c.v); !strings.Contains(got, c.want) {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

func TestListScansAndAudit(t *testing.T) {
	h := newHandler(t, &fakeSource{
		scans: []Scan{{ID: "s2", StartedAt: t0, FinishedAt: t0.Add(1500 * time.Millisecond), Counts: Counts{Total: 3, Safe: 1}}, {ID: "s1"}},
		audit: AuditLog{Damaged: 2, Partial: true, Events: []AuditEvent{
			{Time: t0, Action: "apply.rolled_back", Container: "web"},
			{Time: t0, Action: "apply.success", Container: "db"},
			{Time: t0, Action: "scan.recorded"},
		}}})
	var l listing
	text, _ := callTool(t, h, ToolListScans, `{"limit":1}`)
	decode(t, text, &l)
	if l.Total != 2 || l.NextOffset != 1 || l.Scans[0].ID != "s2" || l.Scans[0].Seconds != 1.5 || l.Scans[0].Total != 3 {
		// scanRow embeds Counts, whose total must not be lost next to the page's.
		t.Errorf("scans: %s", text)
	}
	if text, isErr := callTool(t, h, ToolListScans, `{"offset":9223372036854775807}`); isErr || !strings.Contains(text, `"scans":[]`) || strings.Contains(text, "next_offset") {
		t.Errorf("huge offset: %s", text)
	}
	if text, _ := callTool(t, h, ToolListAudit, `{}`); !strings.Contains(text, `"damaged_lines":2`) || !strings.Contains(text, "newest part") {
		t.Errorf("damage and the cut are not reported: %s", text)
	}
	for args, want := range map[string]int{`{}`: 3, `{"container":"web"}`: 1, `{"action":"apply."}`: 2, `{"action":"apply"}`: 0, `{"action":"scan.recorded"}`: 1} {
		var l listing
		text, _ := callTool(t, h, ToolListAudit, args)
		decode(t, text, &l)
		if l.Total != want || len(l.Events) != want {
			t.Errorf("%s: %s, want %d", args, text, want)
		}
	}
}

func TestDryRun(t *testing.T) {
	src := &fakeDrySource{run: &DryRun{FinishedAt: t0, NextAllowed: t0.Add(time.Hour), Limits: []string{"gate"}, Entries: sampleScan().Entries}}
	h := newHandler(t, src)
	text, isErr := callTool(t, h, ToolDryRun, `{}`)
	var l struct {
		listing
		NextAllowed time.Time `json:"next_allowed"`
		NotChecked  []string  `json:"not_checked"`
	}
	decode(t, text, &l)
	if isErr || l.UpToDate != 1 || len(l.Containers) != 5 || !l.NextAllowed.Equal(t0.Add(time.Hour)) || !slices.Equal(l.NotChecked, []string{"gate"}) {
		t.Errorf("dry run: %s", text)
	}
	text, isErr = callTool(t, h, ToolDryRun, `{"container":"web"}`)
	if isErr || !strings.Contains(text, `"next_step"`) || !strings.Contains(text, `"not_checked"`) {
		t.Errorf("dry run of one container: %s", text)
	}
}

// The daemon records a scan as it was before it applied anything.
func TestAppliedSinceScan(t *testing.T) {
	ev := AuditEvent{Time: t0, Action: ActionApplied, Container: "web", Digest: "b", Detail: "1.0 to 1.1"}
	for _, c := range []struct {
		name string
		edit func(*AuditEvent)
		want bool
	}{
		{"applied", func(*AuditEvent) {}, true},
		{"before the scan", func(e *AuditEvent) { e.Time = t0.Add(-time.Hour) }, false},
		{"another digest", func(e *AuditEvent) { e.Digest = "z" }, false},
		{"another container", func(e *AuditEvent) { e.Container = "db" }, false},
		{"rolled back", func(e *AuditEvent) { e.Action = "apply.rolled_back" }, false},
		{"dry run of the daemon", func(e *AuditEvent) { e.Detail = "dry-run" }, false},
	} {
		e := ev
		c.edit(&e)
		h := newHandler(t, &fakeSource{scan: sampleScan(), audit: AuditLog{Events: []AuditEvent{e}}})
		explain, _ := callTool(t, h, ToolExplain, `{"container":"web"}`)
		pending, _ := callTool(t, h, ToolListPending, `{"risk":"review"}`)
		if strings.Contains(explain, "applied_at") != c.want || strings.Contains(explain, "Nothing to do") != c.want || strings.Contains(pending, "applied_at") != c.want {
			t.Errorf("%s: want applied %v\n%s\n%s", c.name, c.want, explain, pending)
		}
	}
}
