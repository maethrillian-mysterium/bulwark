package scanner

import (
	"context"
	"errors"
	"math/rand/v2"
	"sync"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/classifier"
	"github.com/maethrillian-mysterium/bulwark/internal/registry"
)

// Version evidence for floating tags.
//
// Reading an image's version label from a registry takes up to two manifest
// GETs. Docker Hub counts each as a pull, against 100 per 6 hours for an
// address without a login, and once they are gone it refuses the HEAD requests
// that find updates too
// (https://docs.docker.com/docker-hub/usage/pulls/). So a scan reads as little
// as it can: the running image's label comes from the local engine, a
// candidate is read only when its version can change the verdict, once per
// digest, and never again after that.

// VersionStore keeps version labels between scans, keyed by versionKey. A
// digest names fixed content, so an entry never goes stale. It holds no answer
// to "which digest does this tag point to": every scan asks the registry that.
type VersionStore interface {
	ImageVersions() (map[string]string, error)
	SaveImageVersions(versions map[string]string, now time.Time) error
}

func versionKey(ref registry.Reference, digest string) string {
	return ref.FullName() + "@" + digest
}

// versionReads holds the candidate versions of one scan.
type versionReads struct {
	enabled  bool
	versions map[string]string
	errs     map[string]error // why a wanted version is missing
}

// wantsVersion reports whether the candidate's version can change the verdict.
func wantsVersion(c check) bool {
	return !c.done && c.HasUpdate() && classifier.IsFloatingTag(c.Reference.Tag) &&
		classifier.EvidenceCanMatter(c.Reference.Tag, c.runningVersion)
}

// evidence returns the version evidence for c, nil when none is needed or the
// resolver cannot read versions, and the reason a wanted version is missing.
// A missing version fails closed to REVIEW in the classifier.
func (v versionReads) evidence(c check) (*classifier.VersionEvidence, error) {
	if !v.enabled || !c.HasUpdate() || !classifier.IsFloatingTag(c.Reference.Tag) {
		return nil, nil
	}
	key := versionKey(c.Reference, c.RegistryDigest)
	return &classifier.VersionEvidence{Current: c.runningVersion, Available: v.versions[key]}, v.errs[key]
}

// readVersions reads the version label of every candidate that needs one. It
// stops asking a registry that refuses for its request limit.
func (s *Scanner) readVersions(ctx context.Context, checks []check) versionReads {
	vr, ok := s.Registry.(VersionReader)
	out := versionReads{enabled: ok, versions: map[string]string{}, errs: map[string]error{}}
	if !ok {
		return out
	}
	limited := map[string]error{} // registry host -> its refusal
	wanted := map[string]registry.Reference{}
	digests := map[string]string{}
	for _, c := range checks {
		var refused *registry.RateLimitError
		if errors.As(c.Err, &refused) {
			limited[refused.Registry] = refused
		}
		if wantsVersion(c) {
			key := versionKey(c.Reference, c.RegistryDigest)
			wanted[key], digests[key] = c.Reference, c.RegistryDigest
		}
	}
	if len(wanted) == 0 {
		return out
	}
	var known map[string]string
	if s.Versions != nil {
		var err error
		if known, err = s.Versions.ImageVersions(); err != nil {
			s.logger().Warn("scan: remembered image versions are unreadable; reading them again", "err", err)
		}
	}
	var missing []string
	for key := range wanted {
		if v, ok := known[key]; ok {
			out.versions[key] = v
		} else {
			missing = append(missing, key)
		}
	}
	// Not every version may fit the limit. A fixed order would try the same ones
	// first in every scan, and ones that cannot be read would keep others out.
	rand.Shuffle(len(missing), func(i, j int) { missing[i], missing[j] = missing[j], missing[i] })

	var mu sync.Mutex
	fresh := map[string]string{}
	s.each(len(missing), func(i int) {
		key := missing[i]
		ref := wanted[key]
		mu.Lock()
		err := limited[ref.Registry]
		mu.Unlock()
		var v string
		if err == nil {
			v, err = vr.ImageVersion(ctx, ref, digests[key])
		}
		mu.Lock()
		defer mu.Unlock()
		if err != nil {
			out.errs[key] = err
			var refused *registry.RateLimitError
			if errors.As(err, &refused) {
				limited[ref.Registry] = refused
			}
			return
		}
		out.versions[key], fresh[key] = v, v
	})
	if len(out.errs) > 0 {
		for _, key := range missing {
			if err := out.errs[key]; err != nil {
				s.logger().Warn("scan: some image versions were not read; those updates stay REVIEW until a later scan reads them",
					"not_read", len(out.errs), "read", len(fresh), "first_reason", err)
				break
			}
		}
	}
	if s.Versions != nil && len(fresh) > 0 {
		now := time.Now
		if s.Now != nil {
			now = s.Now
		}
		if err := s.Versions.SaveImageVersions(fresh, now()); err != nil {
			s.logger().Warn("scan: could not remember image versions; the next scan reads them again", "err", err)
		}
	}
	return out
}
