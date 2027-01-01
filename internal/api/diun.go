package api

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/classifier"
	"github.com/maethrillian-mysterium/bulwark/internal/docker"
	"github.com/maethrillian-mysterium/bulwark/internal/notifier"
	"github.com/maethrillian-mysterium/bulwark/internal/reconcile"
	"github.com/maethrillian-mysterium/bulwark/internal/registry"
	"github.com/maethrillian-mysterium/bulwark/internal/scanner"
	"github.com/maethrillian-mysterium/bulwark/internal/store"
	"github.com/maethrillian-mysterium/bulwark/pkg/types"
)

// DigestResolver mirrors registry.Client minus everything we don't need —
// kept local to the api package so tests can inject stubs without dragging
// in the registry HTTP client's transport configuration.
type DigestResolver interface {
	Resolve(ctx context.Context, ref registry.Reference) (string, error)
}

// DockerInspector lets the handler look up the locally-running container
// matching the webhook's image reference. Optional — when absent we still
// honour the webhook but can't compare against a "current" digest.
type DockerInspector interface {
	ListContainers(ctx context.Context, all bool) ([]docker.Container, error)
	InspectImage(ctx context.Context, idOrRef string) (*docker.ImageInspect, error)
}

// DIUNHandler implements the http.Handler at POST /api/v1/webhooks/diun.
//
// All dependencies are exported so callers can wire production or test
// implementations transparently. Classifier is required; Registry and
// Docker are optional but strongly recommended (without Registry the
// classifier sees only the DIUN-supplied digest; without Docker we can't
// resolve the locally-running version to compare against).
type DIUNHandler struct {
	Classifier *classifier.Classifier
	Registry   DigestResolver
	Docker     DockerInspector
	Notifier   *notifier.Dispatcher
	Store      *store.Store
	Logger     *slog.Logger

	// Reconciler, when set, runs the trust engine reconcile (capture -> gate -> queue a
	// candidate for manual promotion) for a detected update whose local
	// container was matched. nil disables it (no behaviour change).
	Reconciler ReconcileTrigger

	// Token is an optional shared secret. When non-empty, requests must
	// supply it via either an `Authorization: Bearer <token>` header or a
	// custom `X-Bulwark-Token` header. Empty means anonymous access.
	Token string

	// HMAC, when configured with a non-empty secret, additionally requires
	// every request to carry an X-Bulwark-Timestamp + X-Bulwark-Signature
	// pair that authenticates the request body and a freshness window.
	// DIUN can't natively sign, but the bulwark-diun-relay sidecar
	// (cmd/bulwark-diun-relay) does — point DIUN at the relay and the
	// relay at this endpoint.
	HMAC *HMACScheme

	// Auth, when set, gates the webhook behind the API authenticator
	// whenever the webhook has neither Token nor an HMAC secret of its own
	// (fail closed: a token-less DIUN endpoint must not be the one open door
	// on an authenticated API). With Token or HMAC configured those remain
	// the webhook's credential and Auth is not consulted. nil keeps the
	// legacy behaviour (library users and tests).
	Auth Authenticator

	// DedupTTL is the silencing window applied when Store is populated.
	// Zero disables dedup; negative is treated as zero.
	DedupTTL time.Duration

	// Now is overrideable for deterministic tests; falls back to time.Now.
	Now func() time.Time
}

// ReconcileTrigger runs the trust engine reconcile for a detected update. *reconcile.Reconciler satisfies it.
type ReconcileTrigger interface {
	Reconcile(ctx context.Context, u reconcile.Update) (reconcile.Outcome, error)
}

// ValidateReconcileAuth fails closed when a Reconciler is wired but the webhook
// has no authentication (neither a shared token nor HMAC). The reconcile path
// mutates pins + the audit log and shells out to the registry/cosign, so it
// must never be reachable anonymously. The daemon calls this at startup.
func (h *DIUNHandler) ValidateReconcileAuth() error {
	if h == nil || h.Reconciler == nil {
		return nil
	}
	// Fail-closed on a *disabled* HMAC too, not just a nil one: a non-nil
	// HMACScheme with an empty secret enforces nothing, so treat it as "no
	// auth". HMACScheme.Enabled() is nil-safe.
	if strings.TrimSpace(h.Token) == "" && !h.HMAC.Enabled() {
		return errors.New("api: DIUN reconcile is enabled but the webhook is unauthenticated; set diun.token or an HMAC secret")
	}
	return nil
}

// diunPayload is the subset of DIUN's webhook body Bulwark consumes. We
// ignore unknown fields by default (json.Decoder is permissive), so DIUN
// version drift doesn't break us.
type diunPayload struct {
	Status   string `json:"status"`
	Image    string `json:"image"`
	Digest   string `json:"digest"`
	Provider string `json:"provider"`
	HubLink  string `json:"hub_link"`
}

// diunResponse is the JSON envelope we return so DIUN logs and Bulwark
// debugging show useful context. We never echo the request's auth token
// or the configured shared secret.
type diunResponse struct {
	Received                bool   `json:"received"`
	Image                   string `json:"image,omitempty"`
	ContainerMatched        bool   `json:"container_matched"`
	ContainerName           string `json:"container_name,omitempty"`
	ClassificationPerformed bool   `json:"classification_performed"`
	Level                   string `json:"level,omitempty"`
	Kind                    string `json:"kind,omitempty"`
	Confidence              string `json:"confidence,omitempty"`
	Rationale               string `json:"rationale,omitempty"`
	Notifications           int    `json:"notifications_dispatched,omitempty"`
	Silenced                int    `json:"notifications_silenced,omitempty"`
	Note                    string `json:"note,omitempty"`
}

const maxDIUNBodyBytes = 1 << 16 // 64 KiB — webhooks should be well under this

// ServeHTTP implements http.Handler.
//
// Response codes:
//   - 200 OK on successful receipt (whether or not a notification was sent).
//   - 400 on malformed JSON or unparseable image reference.
//   - 401 when the shared secret is required but missing / wrong.
//   - 405 on non-POST methods (the ServeMux pattern guarantees POST in
//     production, but defending against direct dispatch keeps the contract
//     explicit).
//
// We deliberately return 200 even when the downstream notifier dispatch
// fails: DIUN retries on non-2xx, and one failing webhook shouldn't trigger
// a retry storm. The failure is recorded in the response body and stderr log.
func (h *DIUNHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	logger := h.Logger
	if logger == nil {
		logger = slog.Default()
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if h.Token != "" && !h.authOK(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if h.Token == "" && !h.HMAC.Enabled() && h.Auth != nil {
		if _, err := h.Auth.Authenticate(r); err != nil {
			status := http.StatusUnauthorized
			var ae *AuthError
			if errors.As(err, &ae) && ae.Status != 0 {
				status = ae.Status
			}
			http.Error(w, err.Error(), status)
			return
		}
	}

	// Read the body in full BEFORE JSON-decode so HMAC verification (which
	// signs the raw bytes) can run on the same buffer the decoder will see.
	limited := http.MaxBytesReader(w, r.Body, maxDIUNBodyBytes)
	defer limited.Close()
	rawBody, err := io.ReadAll(limited)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, diunResponse{
			Received: false,
			Note:     "could not read request body: " + err.Error(),
		})
		return
	}

	if h.HMAC.Enabled() {
		ts := r.Header.Get("X-Bulwark-Timestamp")
		sig := r.Header.Get("X-Bulwark-Signature")
		if err := h.HMAC.Verify(ts, sig, rawBody); err != nil {
			// Don't echo the parse-error detail in the response — that
			// just helps an attacker probe which check failed. The
			// daemon log gets the full reason via the middleware.
			logger.Warn("diun: hmac verification failed", "err", err)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
	}

	var payload diunPayload
	if err := json.Unmarshal(rawBody, &payload); err != nil {
		writeJSON(w, http.StatusBadRequest, diunResponse{
			Received: false,
			Note:     "could not decode JSON body: " + err.Error(),
		})
		return
	}
	if payload.Image == "" {
		writeJSON(w, http.StatusBadRequest, diunResponse{
			Received: false,
			Note:     "image field is required",
		})
		return
	}

	ref, err := registry.Parse(payload.Image)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, diunResponse{
			Received: false,
			Image:    payload.Image,
			Note:     "could not parse image reference: " + err.Error(),
		})
		return
	}
	if payload.Digest != "" {
		ref.Digest = payload.Digest
	}

	resp := diunResponse{Received: true, Image: ref.String()}
	now := time.Now
	if h.Now != nil {
		now = h.Now
	}

	// --- Resolve the locally-running container's digest, if we can. -----
	current := types.ImageInfo{Repository: ref.FullName(), Tag: ref.Tag}
	available := types.ImageInfo{Repository: ref.FullName(), Tag: ref.Tag, Digest: payload.Digest}

	var running *docker.ImageInspect
	matched, newTag, unsure := h.findLocalContainer(r.Context(), ref)
	// newTag: matched through the repository-level fallback (no container runs
	// the announced tag), including a digest-only running reference.
	if matched != nil {
		resp.ContainerMatched = true
		resp.ContainerName = matched.Name
		// New tag of a running image: compare against the tag it runs, so the
		// classifier sees the version change (1.2.3 -> 1.2.4), not a same-tag
		// digest check.
		if got, perr := registry.Parse(matched.Image); perr == nil && got.Tag != "" {
			current.Tag = got.Tag
		}
		if h.Docker != nil && matched.ImageID != "" {
			if insp, err := h.Docker.InspectImage(r.Context(), matched.ImageID); err == nil {
				running = insp
			}
		}
	}

	// If we couldn't determine the local digest (no Docker access, or the
	// image reference doesn't appear among local containers), classification
	// will still run but with low confidence. The classifier's existing
	// digest-only path handles this gracefully.
	if available.Digest == "" {
		// Fall back to the registry's current view so we have at least one
		// concrete digest to feed the classifier.
		if h.Registry != nil {
			ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
			if d, err := h.Registry.Resolve(ctx, ref); err == nil {
				available.Digest = d
			}
			cancel()
		}
	}

	// The running image may record several digests of this repository; if the
	// announced one is among them, that is what runs.
	current.Digest = running.DigestFor(ref.FullName(), available.Digest)

	if h.Classifier == nil {
		writeJSON(w, http.StatusOK, resp)
		return
	}
	assessment, err := h.Classifier.Classify(r.Context(), current, available, nil)
	if err != nil {
		resp.Note = "classification error: " + err.Error()
		writeJSON(w, http.StatusOK, resp)
		return
	}
	if matched != nil && !newTag && assessment.Level == types.RiskSafe && current.Digest != "" && current.Digest != available.Digest {
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		if why := scanner.UnprovenOrigin(ctx, h.Registry, ref, current.Digest); why != "" {
			assessment.Level = types.RiskReview
			assessment.Confidence = types.ConfidenceLow
			assessment.Rationale = why
		}
		cancel()
	}
	switch {
	case matched == nil && unsure != "":
		// A new tag is announced once, and the scan only follows the running
		// tag, so an alert dropped here would not come back.
		assessment.Level = max(assessment.Level, types.RiskReview)
		assessment.Confidence = types.ConfidenceLow
		assessment.Rationale = "Cannot tell which container this image is an update for: " + unsure + "."
	case matched == nil && assessment.Delta.Kind == types.ChangeNone:
		assessment.Confidence = types.ConfidenceLow
		assessment.Rationale = "No container on this host runs this image."
	case assessment.Delta.Kind == types.ChangeNone && (current.Digest == "" || available.Digest == ""):
		// Same tag and a digest missing on one side: the classifier compared
		// tags only. "Already current" would be a guess.
		assessment.Level = max(assessment.Level, types.RiskReview)
		assessment.Confidence = types.ConfidenceLow
		assessment.Rationale = "The running or the announced image digest is unknown, so bulwark cannot tell whether this is an update."
	}
	if newTag && assessment.Level == types.RiskSafe {
		// A tag nobody pinned yet is never SAFE: review until pinned.
		assessment.Level = types.RiskReview
		assessment.Rationale = strings.TrimSpace(assessment.Rationale + " new tag: review until pinned")
	}
	resp.ClassificationPerformed = true
	resp.Level = assessment.Level.String()
	resp.Kind = assessment.Delta.Kind.String()
	resp.Confidence = assessment.Confidence.String()
	resp.Rationale = assessment.Rationale

	// --- Build a notifier event, dedup-filter, dispatch, mark sent. ------
	if h.Notifier != nil && len(h.Notifier.Notifiers()) > 0 {
		evt := notifier.Event{
			Container:      resp.ContainerName,
			Image:          payload.Image,
			Risk:           assessment.Level,
			From:           assessment.Delta.From,
			To:             assessment.Delta.To,
			Kind:           assessment.Delta.Kind,
			Confidence:     assessment.Confidence,
			Rationale:      assessment.Rationale,
			ReleaseURL:     assessment.ReleaseURL,
			LocalDigest:    current.Digest,
			RegistryDigest: available.Digest,
			Timestamp:      now().UTC(),
		}
		if matched != nil {
			evt.ComposeProject = matched.ComposeProject()
		}
		dedupKey := store.NotificationKey{
			ContainerID:    evt.Container,
			RegistryDigest: evt.RegistryDigest,
		}
		if h.Store != nil && h.DedupTTL > 0 {
			ok, err := h.Store.ShouldNotify(dedupKey, evt.Risk, now(), h.DedupTTL)
			if err != nil {
				logger.Warn("api: dedup check failed", "err", err)
			}
			if !ok {
				resp.Silenced = 1
				writeJSON(w, http.StatusOK, resp)
				return
			}
		}
		results := h.Notifier.Dispatch(r.Context(), []notifier.Event{evt})
		anyOK := false
		// Channels that missed the alert. The next scan retries them if it finds
		// the same update (not for a new tag or an image no container runs).
		var missed []string
		for _, r := range results {
			if len(r.Undelivered) > 0 {
				missed = append(missed, r.Notifier)
			}
			if len(r.Delivered) > 0 {
				anyOK = true
				resp.Notifications += len(r.Delivered)
			}
		}
		if anyOK && h.Store != nil {
			meta := store.NotificationRecord{
				ContainerName: evt.Container,
				Image:         evt.Image,
				Level:         evt.Risk,
				Undelivered:   missed,
			}
			if err := h.Store.MarkNotified(dedupKey, meta, now()); err != nil {
				logger.Warn("api: could not mark notification as sent", "err", err)
			}
		}
		if !anyOK && len(results) > 0 {
			resp.Note = "all notification channels failed; not marking as delivered"
		}
	}

	// --- the trust engine reconcile hook (optional). When a Reconciler is wired and a local
	// container was matched (so stack + service are known), resolve the pinned
	// index digest for the detected update, run the trust gate, and queue a
	// verified update as a canary candidate for MANUAL promotion (an internal note).
	// Best-effort: a reconcile error is logged but never fails the webhook.
	if h.Reconciler != nil && matched != nil {
		out, rerr := h.Reconciler.Reconcile(r.Context(), reconcile.Update{
			Ref:     payload.Image,
			Stack:   matched.ComposeProject(),
			Service: resp.ContainerName,
			Source:  "diun",
			NewTag:  newTag,
			// Pre-fill the candidate's review with the changelog the
			// classifier found; the gate's verdict fills the rest.
			ReleaseURL: assessment.ReleaseURL,
			Changelog:  assessment.Changelog,
		})
		if rerr != nil {
			logger.Warn("api: reconcile failed", "err", rerr)
		} else {
			logger.Info("api: reconcile", "key", out.Key, "decision", string(out.Decision), "queued", out.Queued, "held", out.Held)
		}
	}

	writeJSON(w, http.StatusOK, resp)
}

// findLocalContainer looks for a running container whose image reference
// matches the webhook's. Returns nil if Docker is unavailable or no match
// is found. newTag is true when the match came from the repository-level
// fallback (no container runs the announced tag). unsure, set only without a
// match, says why a container here may run the image all the same.
func (h *DIUNHandler) findLocalContainer(ctx context.Context, want registry.Reference) (match *docker.Container, newTag bool, unsure string) {
	if h.Docker == nil {
		return nil, false, "bulwark has no access to Docker"
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	containers, err := h.Docker.ListContainers(ctx, false)
	if err != nil {
		return nil, false, "the containers on this host could not be listed"
	}
	wantFull := want.FullName()
	wantTag := want.Tag
	var sameRepo []docker.Container
	var unreadable []string
	for _, c := range containers {
		if c.Image == "" {
			continue
		}
		c, err := docker.ResolveImageRef(ctx, h.Docker, c)
		if err != nil {
			unreadable = append(unreadable, c.Name) // could be running anything
			continue
		}
		if docker.IsBareImageID(c.Image, c.ImageID) {
			continue // created from an ID: no reference to match
		}
		got, err := registry.Parse(c.Image)
		if err != nil {
			continue
		}
		if got.FullName() != wantFull {
			continue
		}
		if got.Tag == wantTag {
			c := c
			return &c, false, ""
		}
		sameRepo = append(sameRepo, c)
	}
	// A NEW tag of an image a container runs (running app:1.2.3, DIUN sends
	// app:1.2.4): no container runs the announced tag, so fall back to the
	// repository, but only when exactly one container runs it. Two or more is
	// ambiguous (which one is the update for?) and fails closed to "no match":
	// no reconcile, logged.
	switch len(sameRepo) {
	case 0:
		if len(unreadable) > 0 {
			return nil, false, "the image of these containers could not be read: " + strings.Join(unreadable, ", ")
		}
		return nil, false, ""
	case 1:
		if len(unreadable) > 0 {
			logger := h.Logger
			if logger == nil {
				logger = slog.Default()
			}
			logger.Warn("diun: new tag not reconciled: the image of another container could not be read, so the match may be ambiguous",
				"image", want.String(), "container", sameRepo[0].Name, "unreadable", strings.Join(unreadable, ","))
			return nil, false, fmt.Sprintf("%s runs this repository, and the image of these containers could not be read: %s", sameRepo[0].Name, strings.Join(unreadable, ", "))
		}
		c := sameRepo[0]
		return &c, true, ""
	default:
		names := make([]string, 0, len(sameRepo))
		for _, c := range sameRepo {
			names = append(names, c.Name)
		}
		logger := h.Logger
		if logger == nil {
			logger = slog.Default()
		}
		logger.Warn("diun: new tag matches several containers running the same repository; not reconciling (ambiguous)",
			"image", want.String(), "containers", strings.Join(names, ","))
		return nil, false, "several containers run this repository: " + strings.Join(names, ", ")
	}
}

// authOK validates the shared-secret header(s) using a constant-time compare
// so authorized vs. unauthorized requests can't be distinguished by timing.
func (h *DIUNHandler) authOK(r *http.Request) bool {
	tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if tok == "" {
		tok = r.Header.Get("X-Bulwark-Token")
	}
	if tok == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(tok), []byte(h.Token)) == 1
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(body); err != nil {
		// We've already written the status; the best we can do is silently
		// truncate. The middleware logs the duration, so a partial write
		// is still observable.
		_ = err
	}
}
