package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
)

// Tool names. TestTools_ExactSet pins the list: adding a tool is a decision
// about what agents can do, not a refactor.
const (
	ToolListContainers = "bulwark_list_containers"
	ToolListPending    = "bulwark_list_pending_updates"
	ToolExplain        = "bulwark_explain_verdict"
	ToolListScans      = "bulwark_list_scans"
	ToolListAudit      = "bulwark_list_audit_events"
	ToolDryRun         = "bulwark_dry_run_scan"
)

const (
	defaultLimit = 50
	maxLimit     = 200
	// maxVulnIDs caps the vulnerability IDs listed per update.
	maxVulnIDs = 20
)

// VulnIDLimit is how many vulnerability IDs a Source should put in
// Security.IDs.
const VulnIDLimit = maxVulnIDs

// tool is one MCP tool.
type tool struct {
	name        string
	title       string
	description string
	schema      string // JSON Schema of the arguments
	openWorld   bool   // reaches beyond bulwark's own records
	call        func(ctx context.Context, args json.RawMessage) (any, error)
}

// buildTools returns the tools src supports, in a fixed order.
func buildTools(src Source) []tool {
	t := &toolset{src: src}
	tools := []tool{
		{
			name:        ToolListContainers,
			title:       "List containers",
			description: "List the containers in bulwark's latest recorded scan with each one's update status and risk. Give scan_id for an older scan.",
			schema: `{"type":"object","additionalProperties":false,"properties":{
"project":{"type":"string","description":"Only this Compose project."},
"status":{"type":"string","enum":["up_to_date","update_available","skipped","error","unknown"],"description":"Only containers with this status."},
"scan_id":{"type":"string","description":"A scan ID from bulwark_list_scans. Default: the latest scan."},` + pageSchema + `}}`,
			call: t.listContainers,
		},
		{
			name:        ToolListPending,
			title:       "List pending updates",
			description: "List updates found by the latest recorded scan, with risk, version change, and whether a person has approved or rejected each one. Containers that could not be checked are counted in unchecked. Approving is not possible here: a person does that in bulwark's dashboard or CLI.",
			schema: `{"type":"object","additionalProperties":false,"properties":{
"project":{"type":"string","description":"Only this Compose project."},
"risk":{"type":"string","enum":["safe","review","breaking"],"description":"Only updates with this risk."},
"decision":{"type":"string","enum":["pending","approved","rejected"],"description":"Only updates with this decision."},` + pageSchema + `}}`,
			call: t.listPending,
		},
		{
			name:        ToolExplain,
			title:       "Explain a verdict",
			description: "Explain bulwark's verdict on one container from the latest recorded scan: the risk and why, digests, vulnerabilities the update closes, the human decision, recorded holds and earlier failures, and what has to happen next.",
			schema: `{"type":"object","additionalProperties":false,"required":["container"],"properties":{
"container":{"type":"string","description":"Container name, as listed by bulwark_list_containers."}}}`,
			call: t.explain,
		},
		{
			name:        ToolListScans,
			title:       "List scan history",
			description: "List recorded scans, newest first, with their counts. Use a scan's id with bulwark_list_containers.",
			schema:      `{"type":"object","additionalProperties":false,"properties":{` + pageSchema + `}}`,
			call:        t.listScans,
		},
		{
			name:        ToolListAudit,
			title:       "List audit events",
			description: "List what bulwark did and what people decided, newest first: applies, failures, rollbacks, holds, decisions, canary steps and scans. Who decided, and their notes, are not shown.",
			schema: `{"type":"object","additionalProperties":false,"properties":{
"container":{"type":"string","description":"Only events for this container."},
"action":{"type":"string","description":"Only this action, or every action starting with a prefix that ends in a dot, e.g. \"apply.rolled_back\" or \"apply.\"."},` + pageSchema + `}}`,
			call: t.listAudit,
		},
	}
	if dr, ok := src.(DryRunner); ok {
		t.dry = dr
		tools = append(tools, tool{
			name:        ToolDryRun,
			title:       "Dry-run a scan",
			description: "Scan the running containers against their registries now and return the verdicts, without recording, notifying or changing anything. It does not run the signature and vulnerability gate, so it never says an update would be applied. Rate-limited: within the limit the previous result is returned again, with its time.",
			schema: `{"type":"object","additionalProperties":false,"properties":{
"container":{"type":"string","description":"Only report this container, in full."}}}`,
			openWorld: true,
			call:      t.dryRun,
		})
	}
	return tools
}

const pageSchema = `
"limit":{"type":"integer","minimum":1,"maximum":200,"description":"Rows to return. Default 50."},
"offset":{"type":"integer","minimum":0,"description":"Rows to skip. Use next_offset from the previous answer."}`

type toolset struct {
	src Source
	dry DryRunner
}

// page is the shared paging input.
type page struct {
	Limit  int `json:"limit"`
	Offset int `json:"offset"`
}

// firstPage holds the defaults; decode the arguments over it.
func firstPage() page { return page{Limit: defaultLimit} }

func (p page) check() error {
	if p.Limit < 1 || p.Limit > maxLimit {
		return userErrorf("limit must be between 1 and %d", maxLimit)
	}
	if p.Offset < 0 {
		return userErrorf("offset must not be negative")
	}
	return nil
}

// pageInfo is the shared paging output.
type pageInfo struct {
	Total      int `json:"total"`
	NextOffset int `json:"next_offset,omitempty"`
}

func paginate[T any](rows []T, p page) ([]T, pageInfo) {
	info := pageInfo{Total: len(rows)}
	start := min(p.Offset, len(rows))
	end := min(start+p.Limit, len(rows))
	if end < len(rows) {
		info.NextOffset = end
	}
	out := rows[start:end]
	if out == nil {
		out = []T{}
	}
	return out, info
}

func userErrorf(format string, a ...any) error { return &UserError{Msg: fmt.Sprintf(format, a...)} }

// decodeArgs decodes tool arguments strictly: an unknown or misspelled
// argument is an error the agent can correct, never silently ignored.
func decodeArgs(raw json.RawMessage, into any) error {
	if len(raw) == 0 || string(raw) == "null" {
		raw = json.RawMessage("{}")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		return userErrorf("invalid arguments: %s", strings.TrimPrefix(err.Error(), "json: "))
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return userErrorf("invalid arguments: trailing data")
	}
	return nil
}

func oneOf(field, v string, allowed ...string) error {
	if v == "" || slices.Contains(allowed, v) {
		return nil
	}
	return userErrorf("%s must be one of %s", field, strings.Join(allowed, ", "))
}

// scanRef says which scan an answer came from, so stale data shows.
type scanRef struct {
	ID         string    `json:"id"`
	FinishedAt time.Time `json:"finished_at"`
}

func refOf(s *Scan) scanRef { return scanRef{ID: s.ID, FinishedAt: s.FinishedAt.UTC()} }

func (t *toolset) latest(ctx context.Context) (*Scan, error) {
	s, err := t.src.Latest(ctx)
	if errors.Is(err, ErrNotFound) {
		return nil, userErrorf("bulwark has not recorded a scan yet; the daemon records one at the end of each scan cycle")
	}
	return s, err
}

// Entry statuses.
const (
	statusCurrent = "up_to_date"
	statusUpdate  = "update_available"
	statusSkipped = "skipped"
	statusError   = "error"
	statusUnknown = "unknown"
)

func (e Entry) status() string {
	switch {
	case e.Error != "":
		return statusError
	case e.SkipReason != "":
		return statusSkipped
	case e.UpdateAvailable:
		return statusUpdate
	case e.CurrentDigest == "" || e.CandidateDigest == "":
		return statusUnknown // one side was never learned: not "up to date"
	}
	return statusCurrent
}

type containerRow struct {
	Container string `json:"container"`
	Image     string `json:"image"`
	Project   string `json:"project,omitempty"`
	Status    string `json:"status"`
	Risk      string `json:"risk,omitempty"`
	From      string `json:"from,omitempty"`
	To        string `json:"to,omitempty"`
	Reason    string `json:"reason,omitempty"`
}

func rowOf(e Entry) containerRow {
	r := containerRow{Container: e.Container, Image: e.Image, Project: e.Project, Status: e.status()}
	switch r.Status {
	case statusUpdate:
		r.Risk, r.From, r.To = e.Risk, e.From, e.To
	case statusSkipped:
		r.Reason = e.SkipReason
	case statusError:
		r.Reason = e.Error
	}
	return r
}

func (t *toolset) listContainers(ctx context.Context, raw json.RawMessage) (any, error) {
	var in struct {
		Project string `json:"project"`
		Status  string `json:"status"`
		ScanID  string `json:"scan_id"`
		page
	}
	in.page = firstPage()
	if err := decodeArgs(raw, &in); err != nil {
		return nil, err
	}
	if err := errors.Join(in.check(), oneOf("status", in.Status, statusCurrent, statusUpdate, statusSkipped, statusError, statusUnknown)); err != nil {
		return nil, asUserError(err)
	}
	var scan *Scan
	var err error
	if in.ScanID == "" {
		scan, err = t.latest(ctx)
	} else if scan, err = t.src.Scan(ctx, in.ScanID); errors.Is(err, ErrNotFound) {
		err = userErrorf("no scan with that id; list them with %s", ToolListScans)
	}
	if err != nil {
		return nil, err
	}
	var rows []containerRow
	for _, e := range scan.Entries {
		if r := rowOf(e); (in.Project == "" || r.Project == in.Project) && (in.Status == "" || r.Status == in.Status) {
			rows = append(rows, r)
		}
	}
	out := &struct {
		Scan       scanRef        `json:"scan"`
		Containers []containerRow `json:"containers"`
		pageInfo
	}{Scan: refOf(scan)}
	out.Containers, out.pageInfo = paginate(rows, in.page)
	return out, nil
}

// decision states.
const (
	decisionPending  = "pending"
	decisionApproved = "approved"
	decisionRejected = "rejected"
)

// decisionFor finds the newest decision on e's candidate digest. Decisions are
// recorded under the container's name, or its ID in some records.
func decisionFor(e Entry, all []Decision) (string, time.Time) {
	var newest *Decision
	for i, d := range all {
		if d.Digest != e.CandidateDigest || d.Digest == "" || (d.Container != e.Container && (e.ID == "" || d.Container != e.ID)) {
			continue
		}
		if newest == nil || d.DecidedAt.After(newest.DecidedAt) {
			newest = &all[i]
		}
	}
	switch {
	case newest == nil:
		return decisionPending, time.Time{}
	case newest.Approved:
		return decisionApproved, newest.DecidedAt.UTC()
	}
	return decisionRejected, newest.DecidedAt.UTC()
}

// appliedAt returns when bulwark applied e's update after scan looked at it,
// or zero. The daemon records a scan as it was before its own apply phase, so
// until the next scan an applied update still reads as available.
func appliedAt(e Entry, scan *Scan, audit AuditLog) time.Time {
	for _, ev := range audit.Events {
		if ev.Action == ActionApplied && ev.Container == e.Container && ev.Digest == e.CandidateDigest && e.CandidateDigest != "" &&
			!ev.Time.Before(scan.StartedAt) && !strings.HasPrefix(ev.Detail, "dry-run") {
			return ev.Time.UTC()
		}
	}
	return time.Time{}
}

type pendingRow struct {
	Container string    `json:"container"`
	Image     string    `json:"image"`
	Project   string    `json:"project,omitempty"`
	Risk      string    `json:"risk"`
	Change    string    `json:"change,omitempty"`
	From      string    `json:"from,omitempty"`
	To        string    `json:"to,omitempty"`
	Decision  string    `json:"decision"`
	AppliedAt time.Time `json:"applied_at,omitzero"`
	Security  *Security `json:"security,omitempty"`
}

func (t *toolset) listPending(ctx context.Context, raw json.RawMessage) (any, error) {
	var in struct {
		Project  string `json:"project"`
		Risk     string `json:"risk"`
		Decision string `json:"decision"`
		page
	}
	in.page = firstPage()
	if err := decodeArgs(raw, &in); err != nil {
		return nil, err
	}
	if err := errors.Join(in.check(),
		oneOf("risk", in.Risk, "safe", "review", "breaking"),
		oneOf("decision", in.Decision, decisionPending, decisionApproved, decisionRejected)); err != nil {
		return nil, asUserError(err)
	}
	scan, err := t.latest(ctx)
	if err != nil {
		return nil, err
	}
	decisions, err := t.src.Decisions(ctx)
	if err != nil {
		return nil, err
	}
	audit, err := t.src.Audit(ctx)
	if err != nil {
		return nil, err
	}
	var rows []pendingRow
	unchecked := 0
	for _, e := range scan.Entries {
		if s := e.status(); s != statusUpdate {
			if (s == statusError || s == statusUnknown) && (in.Project == "" || e.Project == in.Project) {
				unchecked++
			}
			continue
		}
		state, _ := decisionFor(e, decisions)
		if (in.Project != "" && e.Project != in.Project) || (in.Risk != "" && e.Risk != in.Risk) || (in.Decision != "" && state != in.Decision) {
			continue
		}
		r := pendingRow{Container: e.Container, Image: e.Image, Project: e.Project, Risk: e.Risk, Change: e.Change, From: e.From, To: e.To, Decision: state,
			AppliedAt: appliedAt(e, scan, audit)}
		if e.Security != nil {
			s := *e.Security
			s.IDs = nil // in full from the explain tool
			r.Security = &s
		}
		rows = append(rows, r)
	}
	out := &struct {
		Scan    scanRef      `json:"scan"`
		Updates []pendingRow `json:"updates"`
		pageInfo
		Unchecked int    `json:"unchecked,omitempty"`
		Note      string `json:"note,omitempty"`
	}{Scan: refOf(scan), Unchecked: unchecked}
	if unchecked > 0 {
		out.Note = fmt.Sprintf("%d container(s) could not be checked and may have updates that are not listed here. See %s with status error or unknown.", unchecked, ToolListContainers)
	}
	out.Updates, out.pageInfo = paginate(rows, in.page)
	return out, nil
}

// verdict is the full view of one container.
type verdict struct {
	Container       string    `json:"container"`
	Image           string    `json:"image"`
	Project         string    `json:"project,omitempty"`
	Status          string    `json:"status"`
	Reason          string    `json:"reason,omitempty"`
	Risk            string    `json:"risk,omitempty"`
	Change          string    `json:"change,omitempty"`
	From            string    `json:"from,omitempty"`
	To              string    `json:"to,omitempty"`
	Confidence      string    `json:"confidence,omitempty"`
	Rationale       string    `json:"rationale,omitempty"`
	ReleaseURL      string    `json:"release_url,omitempty"`
	NotesSource     string    `json:"notes_source,omitempty"`
	CurrentDigest   string    `json:"current_digest,omitempty"`
	CandidateDigest string    `json:"candidate_digest,omitempty"`
	Security        *Security `json:"security,omitempty"`
	LabelProblems   []string  `json:"label_problems,omitempty"`
	MonitorOnly     bool      `json:"monitor_only,omitempty"`
	Deferred        string    `json:"deferred,omitempty"`
	Decision        string    `json:"decision,omitempty"`
	DecidedAt       time.Time `json:"decided_at,omitzero"`
	AppliedAt       time.Time `json:"applied_at,omitzero"`
	Holds           []Hold    `json:"holds,omitempty"`
	EarlierFailure  *Failure  `json:"earlier_failure,omitempty"`
	// Unknown lists records that could not be read, so that the agent does
	// not read silence as clear.
	Unknown  []string `json:"unknown,omitempty"`
	NextStep string   `json:"next_step"`
}

// explainEntry builds the verdict of e, with the human decision, holds and
// failures that bear on it. scan is the recorded scan e is from, or nil for a
// dry run. The error joins the causes behind Unknown.
func (t *toolset) explainEntry(ctx context.Context, e Entry, scan *Scan) (verdict, error) {
	row := rowOf(e)
	v := verdict{
		Container: e.Container, Image: e.Image, Project: e.Project, Status: row.Status, Reason: row.Reason,
		CurrentDigest: e.CurrentDigest, CandidateDigest: e.CandidateDigest,
		LabelProblems: e.LabelProblems, MonitorOnly: e.MonitorOnly, Deferred: e.Deferred,
	}
	var readErrs []error
	if holds, err := t.src.Holds(ctx, e); err != nil {
		readErrs = append(readErrs, err)
		v.Unknown = append(v.Unknown, "holds")
	} else {
		v.Holds = holds
	}
	if v.Status == statusUpdate {
		v.Risk, v.Change, v.From, v.To = e.Risk, e.Change, e.From, e.To
		v.Confidence, v.Rationale, v.ReleaseURL, v.NotesSource = e.Confidence, e.Rationale, e.ReleaseURL, e.NotesSource
		v.Security = e.Security
		if ds, err := t.src.Decisions(ctx); err != nil {
			readErrs = append(readErrs, err)
			v.Unknown = append(v.Unknown, "decision")
		} else {
			v.Decision, v.DecidedAt = decisionFor(e, ds)
		}
		if f, err := t.src.Failure(ctx, e.CandidateDigest); err != nil {
			readErrs = append(readErrs, err)
			v.Unknown = append(v.Unknown, "earlier_failure")
		} else {
			v.EarlierFailure = f
		}
		if scan != nil {
			if audit, err := t.src.Audit(ctx); err != nil {
				readErrs = append(readErrs, err)
				v.Unknown = append(v.Unknown, "applied_at")
			} else {
				v.AppliedAt = appliedAt(e, scan, audit)
			}
		}
	}
	v.NextStep = nextStep(v)
	return v, errors.Join(readErrs...)
}

// nextStep says in plain words what has to happen next. It mirrors
// applyEligibility in cmd/bulwark/apply.go (TestMCP_AdviceMatchesEligibility
// compares the two) and never promises an apply: the server does not know the
// daemon's flags, and the trust gate still decides at apply time.
func nextStep(v verdict) string {
	switch v.Status {
	case statusCurrent:
		return "Nothing to do: the running image matches the registry."
	case statusSkipped:
		return "Bulwark does not manage this container, for the reason given."
	case statusError:
		return "The image could not be checked, so nothing is applied. Bulwark tries again at the next scan; if the reason names something to fix, a person has to do that first."
	case statusUnknown:
		return "The running or the registry digest is not known, so bulwark cannot tell whether there is an update and applies nothing. This is usual for an image that was built locally or loaded from a file; a person can pull the image and recreate the container."
	}
	approved := v.Decision == decisionApproved
	// The apply phase judges a container again after a newer approval.
	held := slices.ContainsFunc(v.Holds, func(h Hold) bool { return !approved || !v.DecidedAt.After(h.HeldAt) })
	failedSince := v.EarlierFailure != nil && (!approved || !v.DecidedAt.After(v.EarlierFailure.FailedAt))
	switch {
	case !v.AppliedAt.IsZero():
		return "Nothing to do: bulwark applied this update after the scan. The next scan shows the new state."
	case len(v.Unknown) > 0:
		return "Some of bulwark's records could not be read (see unknown). Do not assume the update is held or clear; a person should check the daemon."
	case v.MonitorOnly:
		return "This container is monitor-only: bulwark reports updates and never applies them."
	case v.Risk != "safe" && v.Risk != "review" && v.Risk != "breaking":
		return "Bulwark could not rate the risk of this update and never applies it."
	case v.Risk == "breaking":
		return "Breaking updates are never applied by bulwark, even when approved. A person has to do this one by hand."
	case v.Decision == decisionRejected:
		return "A person rejected this exact image, so it is not applied."
	case failedSince:
		return "This exact image failed or was rolled back before. It is held until a person approves it again."
	case len(v.LabelProblems) > 0:
		return "Held until a person fixes the container's bulwark labels or overrides."
	case held:
		return "Held for the recorded reasons. A person has to resolve them."
	case approved:
		return "A person approved this exact image. Unless it is bulwark's own container, bulwark applies it at a coming cycle if automatic apply is on, a blocking vulnerability scan is configured, and the image passes the trust gate."
	case v.Deferred != "" && v.Risk == "safe":
		return "Deferred by the image cooldown unless a person approves it."
	case v.Deferred != "":
		return "Waiting for a person to approve or reject it. The image cooldown is still running; it does not replace the approval."
	case v.Risk == "safe":
		return "Bulwark applies this on its own only if automatic apply is on and the image passes the vulnerability scan and carries a trusted signature. Otherwise a person has to approve it."
	}
	return "Waiting for a person to approve or reject it in bulwark's dashboard or CLI."
}

func findEntry(entries []Entry, name string) (Entry, error) {
	if name == "" {
		return Entry{}, userErrorf("container is required")
	}
	name = strings.TrimPrefix(name, "/")
	for _, e := range entries {
		if e.Container == name {
			return e, nil
		}
	}
	return Entry{}, userErrorf("no container with that name in this scan; list them with %s", ToolListContainers)
}

func (t *toolset) explain(ctx context.Context, raw json.RawMessage) (any, error) {
	var in struct {
		Container string `json:"container"`
	}
	if err := decodeArgs(raw, &in); err != nil {
		return nil, err
	}
	scan, err := t.latest(ctx)
	if err != nil {
		return nil, err
	}
	e, err := findEntry(scan.Entries, in.Container)
	if err != nil {
		return nil, err
	}
	v, readErr := t.explainEntry(ctx, e, scan)
	return &struct {
		Scan scanRef `json:"scan"`
		verdict
	}{refOf(scan), v}, partial(readErr)
}

type scanRow struct {
	ID         string    `json:"id"`
	Unreadable bool      `json:"unreadable,omitempty"` // damaged record
	FinishedAt time.Time `json:"finished_at,omitzero"`
	Seconds    float64   `json:"seconds"`
	Counts
}

func (t *toolset) listScans(ctx context.Context, raw json.RawMessage) (any, error) {
	in := struct{ page }{firstPage()}
	if err := decodeArgs(raw, &in); err != nil {
		return nil, err
	}
	if err := in.check(); err != nil {
		return nil, err
	}
	scans, total, err := t.src.Scans(ctx, in.Offset, in.Limit)
	if err != nil {
		return nil, err
	}
	rows := make([]scanRow, len(scans))
	for i, s := range scans {
		rows[i] = scanRow{ID: s.ID, Unreadable: s.Unreadable, FinishedAt: s.FinishedAt.UTC(), Seconds: s.FinishedAt.Sub(s.StartedAt).Round(time.Second / 10).Seconds(), Counts: s.Counts}
	}
	out := &struct {
		Scans []scanRow `json:"scans"`
		pageInfo
	}{Scans: rows, pageInfo: pageInfo{Total: total}}
	if in.Offset < total-in.Limit {
		out.NextOffset = in.Offset + in.Limit
	}
	return out, nil
}

func (t *toolset) listAudit(ctx context.Context, raw json.RawMessage) (any, error) {
	var in struct {
		Container string `json:"container"`
		Action    string `json:"action"`
		page
	}
	in.page = firstPage()
	if err := decodeArgs(raw, &in); err != nil {
		return nil, err
	}
	if err := in.check(); err != nil {
		return nil, err
	}
	log, err := t.src.Audit(ctx)
	if err != nil {
		return nil, err
	}
	var rows []AuditEvent
	for _, e := range log.Events {
		if in.Container != "" && e.Container != in.Container {
			continue
		}
		if in.Action != "" && e.Action != in.Action && (!strings.HasSuffix(in.Action, ".") || !strings.HasPrefix(e.Action, in.Action)) {
			continue
		}
		rows = append(rows, e)
	}
	out := &struct {
		Events []AuditEvent `json:"events"`
		pageInfo
		Damaged int    `json:"damaged_lines,omitempty"`
		Note    string `json:"note,omitempty"`
	}{Damaged: log.Damaged}
	if log.Partial {
		out.Note = "The log is long: only its newest part was read, and total counts that part. A person can read all of it with the bulwark CLI."
	}
	out.Events, out.pageInfo = paginate(rows, in.page)
	return out, nil
}

func (t *toolset) dryRun(ctx context.Context, raw json.RawMessage) (any, error) {
	var in struct {
		Container string `json:"container"`
	}
	if err := decodeArgs(raw, &in); err != nil {
		return nil, err
	}
	res, err := t.dry.DryRun(ctx)
	if err != nil {
		return nil, err
	}
	type header struct {
		RanAt       time.Time `json:"ran_at"`
		NextAllowed time.Time `json:"next_allowed"`
		Limits      []string  `json:"not_checked"`
	}
	h := header{RanAt: res.FinishedAt.UTC(), NextAllowed: res.NextAllowed.UTC(), Limits: slices.Clone(res.Limits)}
	if in.Container != "" {
		e, err := findEntry(res.Entries, in.Container)
		if err != nil {
			return nil, err
		}
		v, readErr := t.explainEntry(ctx, e, nil)
		return &struct {
			header
			verdict
		}{h, v}, partial(readErr)
	}
	out := &struct {
		header
		UpToDate   int            `json:"up_to_date"`
		Containers []containerRow `json:"containers"`
	}{header: h, Containers: []containerRow{}}
	for _, e := range res.Entries {
		if r := rowOf(e); r.Status == statusCurrent {
			out.UpToDate++
		} else {
			out.Containers = append(out.Containers, r)
		}
	}
	return out, nil
}

// partialError marks an answer that is complete except for records it could
// not read; the server logs the cause and still returns the answer.
type partialError struct{ err error }

func (e *partialError) Error() string { return e.err.Error() }

func partial(err error) error {
	if err == nil {
		return nil
	}
	return &partialError{err: err}
}

// asUserError flattens joined validation errors into one message.
func asUserError(err error) error {
	return &UserError{Msg: strings.ReplaceAll(err.Error(), "\n", "; ")}
}
