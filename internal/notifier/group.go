package notifier

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/maethrillian-mysterium/bulwark/pkg/types"
)

// groupThreshold is how many waiting updates a channel still announces one by
// one. More than that in one batch are listed together.
const groupThreshold = 5

// DeliveryError is returned by a Notifier that delivered only part of a
// batch. Failed holds the indexes, into the events passed to Notify, of those
// that did not arrive. It is empty when every event arrived somewhere but a
// channel with several destinations (Telegram chats, Home Assistant services)
// missed one of them: sending again would repeat the alert on the others. Any
// other error means none of the events arrived.
type DeliveryError struct {
	Failed []int
	Err    error
}

func (e *DeliveryError) Error() string { return e.Err.Error() }
func (e *DeliveryError) Unwrap() error { return e.Err }

// partlyDelivered is the error of a message that reached some of a channel's
// destinations.
func partlyDelivered(err error) error { return &DeliveryError{Err: err} }

// deliveryErrors collects per-message failures into one DeliveryError.
type deliveryErrors struct {
	failed []int
	errs   []error
}

func (d *deliveryErrors) add(idx []int, err error) {
	var partial *DeliveryError
	if !errors.As(err, &partial) || len(partial.Failed) > 0 {
		d.failed = append(d.failed, idx...)
	}
	d.errs = append(d.errs, err)
}

func (d *deliveryErrors) err() error {
	if len(d.errs) == 0 {
		return nil
	}
	return &DeliveryError{Failed: d.failed, Err: errors.Join(d.errs...)}
}

// waiting reports whether e only says that an update exists and waits for the
// operator. Outcomes (updated, rolled back, failed, held, stack-skipped) and
// test events are not waiting.
func (e Event) waiting() bool {
	if e.Synthetic || e.IsFailure() {
		return false
	}
	return e.Action == types.ActionNeedsReview || e.Action == types.ActionBlocked
}

// message is one notification to send: a single event the channel renders
// itself, or (Title set) a rendered list of waiting updates. Events indexes
// into the batch it was planned from.
type message struct {
	Events      []int
	Event       Event
	Title, Body string
}

func (m message) grouped() bool { return m.Title != "" }

// planMessages turns a batch into the messages of a channel that sends one
// notification per event: failures first, then other outcomes, each on its
// own, then the waiting updates. More than groupThreshold of those are listed
// in as few messages as maxBody (bytes) allows; every container is named, so
// a long list is split, never cut. With maxBody 0 nothing is grouped.
func planMessages(events []Event, maxBody int) []message {
	var failures, outcomes, waiting []int
	for i, e := range events {
		switch {
		case e.IsFailure():
			failures = append(failures, i)
		case e.waiting():
			waiting = append(waiting, i)
		default:
			outcomes = append(outcomes, i)
		}
	}
	single := append(failures, outcomes...)
	if len(waiting) <= groupThreshold || maxBody <= 0 {
		single = append(single, waiting...)
		waiting = nil
	}
	out := make([]message, 0, len(single)+1)
	for _, i := range single {
		out = append(out, message{Events: []int{i}, Event: events[i]})
	}
	return append(out, groupWaiting(events, waiting, maxBody)...)
}

// maxCardRationale (bytes) keeps one long rationale from making the service
// refuse the whole request.
const maxCardRationale = 1500

// cardRationale is e's rationale, cut to maxCardRationale.
func cardRationale(e Event) string {
	if len(e.Rationale) <= maxCardRationale {
		return e.Rationale
	}
	return cutBytes(e.Rationale, maxCardRationale) + "…"
}

// cardLimits are what a service accepts in one request. It refuses a request
// over a limit whole.
type cardLimits struct {
	Cards int // event cards in one request
	Text  int // bytes in the text of a grouped message
	// Total, when set, caps the summed Size (bytes) of the cards.
	Total int
	Size  func(Event) int
}

// sendCards delivers a batch on a channel that can put several event cards in
// one request. Grouped updates go out through group. One failed request does
// not stop the others.
func sendCards(events []Event, lim cardLimits, cards func([]Event) error, group func(message) error) error {
	var failed deliveryErrors
	var idx []int
	var batch []Event
	total := 0
	flush := func() {
		if len(batch) == 0 {
			return
		}
		if err := cards(batch); err != nil {
			failed.add(idx, err)
		}
		idx, batch, total = nil, nil, 0
	}
	for _, m := range planMessages(events, lim.Text) {
		if m.grouped() {
			flush()
			if err := group(m); err != nil {
				failed.add(m.Events, err)
			}
			continue
		}
		size := 0
		if lim.Total > 0 {
			size = lim.Size(m.Event)
		}
		if len(batch) == lim.Cards || (lim.Total > 0 && total+size > lim.Total) {
			flush()
		}
		idx, batch, total = append(idx, m.Events...), append(batch, m.Event), total+size
	}
	flush()
	return failed.err()
}

const groupFooter = "\nReview them on the dashboard, or run: bulwark queue list"

func groupWaiting(events []Event, idx []int, maxBody int) []message {
	if len(idx) == 0 {
		return nil
	}
	sort.SliceStable(idx, func(a, b int) bool {
		x, y := events[idx[a]], events[idx[b]]
		if ux, uy := x.securityUrgent(), y.securityUrgent(); ux != uy {
			return ux
		}
		if x.Risk != y.Risk {
			return x.Risk > y.Risk
		}
		return x.Container < y.Container
	})
	counts := map[types.RiskLevel]int{}
	top := Event{Action: types.ActionNeedsReview, Timestamp: events[idx[0]].Timestamp}
	urgent := false
	for _, i := range idx {
		counts[events[i].Risk]++
		top.Risk = max(top.Risk, events[i].Risk)
		urgent = urgent || events[i].securityUrgent()
	}
	if top.Risk == types.RiskBreaking {
		top.Action = types.ActionBlocked // styled like a single BREAKING alert
	}
	var parts []string
	for _, r := range []types.RiskLevel{types.RiskBreaking, types.RiskReview, types.RiskSafe} {
		if counts[r] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", counts[r], r))
		}
	}
	title := fmt.Sprintf("%d updates waiting: %s", len(idx), strings.Join(parts, ", "))
	if urgent {
		title = "[SECURITY] " + title
	}

	room := max(maxBody-len(groupFooter), 1)
	var msgs []message
	var body strings.Builder
	var members []int
	flush := func() {
		msgs = append(msgs, message{Events: members, Event: top, Title: title, Body: body.String() + groupFooter})
		body.Reset()
		members = nil
	}
	for _, i := range idx {
		line := cutBytes(groupLine(events[i]), min(room-1, 200)) + "\n"
		if len(members) > 0 && body.Len()+len(line) > room {
			flush()
		}
		body.WriteString(line)
		members = append(members, i)
	}
	flush()
	if len(msgs) > 1 {
		for i := range msgs {
			msgs[i].Title = fmt.Sprintf("%s (%d/%d)", title, i+1, len(msgs))
		}
	}
	return msgs
}

// groupLine is one waiting update in a grouped message.
func groupLine(e Event) string {
	change := nonempty(e.From, "?") + " → " + nonempty(e.To, "?")
	if e.From == e.To {
		change = nonempty(e.To, "same tag") + ", new build"
	}
	line := fmt.Sprintf("%s: %s: %s", strings.ToUpper(e.Risk.String()), e.Container, change)
	if e.securityUrgent() {
		line = "[SECURITY] " + line
	}
	return strings.Join(strings.Fields(line), " ")
}

func (e Event) securityUrgent() bool {
	return e.Security != nil && e.Security.Urgency == types.UrgencyUrgent
}

// cutBytes shortens s to at most n bytes without splitting a rune.
func cutBytes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
