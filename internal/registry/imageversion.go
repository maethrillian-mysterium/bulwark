package registry

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"strings"
)

// ociVersionLabel mirrors classifier.OCIVersionLabel; duplicated so the
// registry package does not import the classifier.
const ociVersionLabel = "org.opencontainers.image.version"

// configBlobReadCap bounds an image config read. Configs are a few KiB; the
// cap only stops a hostile registry from streaming without end.
const configBlobReadCap = 4 << 20

const maxVersionLabel = 256

// ImageVersion returns the org.opencontainers.image.version label of the
// image that digest names in ref's repository, or "" when the image carries
// no such label. digest may name a single-arch manifest or a multi-arch
// index; for an index the linux/<this arch> entry is read, else the first
// real platform. Every body read is checked against the digest that named it,
// so a registry cannot answer with a different image's version.
//
// Used by the scanner to decide whether a digest change on a floating tag
// ("16", "stable") is a patch bump (H4). Errors are the caller's to treat as
// "version unknown", which the classifier turns into REVIEW.
//
// A digest names fixed content, so an answer is remembered for the life of the
// client and read only once.
func (c *Client) ImageVersion(ctx context.Context, ref Reference, digest string) (string, error) {
	digest = strings.ToLower(strings.TrimSpace(digest))
	if !IsSHA256Digest(digest) {
		return "", fmt.Errorf("registry: ImageVersion needs a sha256 digest, got %q", digest)
	}
	key := ref.FullName() + "@" + digest
	c.tokensMu.Lock()
	version, known := c.versions[key]
	c.tokensMu.Unlock()
	if known {
		return version, nil
	}
	version, err := c.readImageVersion(ctx, ref, digest)
	if err != nil {
		return "", err
	}
	c.tokensMu.Lock()
	defer c.tokensMu.Unlock()
	if c.versions == nil {
		c.versions = map[string]string{}
	}
	c.versions[key] = version
	return version, nil
}

func (c *Client) readImageVersion(ctx context.Context, ref Reference, digest string) (string, error) {
	if err := c.reservePulls(ref.Registry, pullsPerVersion); err != nil {
		return "", err
	}
	body, err := c.getVerified(ctx, ref, "manifests", digest, manifestBodyReadCap)
	if err != nil {
		return "", err
	}
	var doc versionManifest
	if err := json.Unmarshal(body, &doc); err != nil {
		return "", fmt.Errorf("registry: parse manifest %s: %w", digest, err)
	}
	if isIndexMediaType(doc.MediaType) || len(doc.Manifests) > 0 {
		child := ""
		for _, m := range doc.Manifests {
			if m.Platform.OS == attestationUnknownOS || m.Platform.Arch == attestationUnknownOS || m.Platform.OS == "" {
				continue
			}
			if child == "" {
				child = m.Digest
			}
			if m.Platform.OS == "linux" && m.Platform.Arch == runtime.GOARCH {
				child = m.Digest
				break
			}
		}
		child = strings.ToLower(strings.TrimSpace(child))
		if !IsSHA256Digest(child) {
			return "", fmt.Errorf("registry: index %s has no usable platform manifest", digest)
		}
		body, err = c.getVerified(ctx, ref, "manifests", child, manifestBodyReadCap)
		if err != nil {
			return "", err
		}
		doc = versionManifest{} // decode the child fresh; never inherit index fields
		if err := json.Unmarshal(body, &doc); err != nil {
			return "", fmt.Errorf("registry: parse manifest %s: %w", child, err)
		}
		if isIndexMediaType(doc.MediaType) || len(doc.Manifests) > 0 {
			return "", fmt.Errorf("registry: nested index under %s", digest)
		}
	}
	cfgDigest := strings.ToLower(strings.TrimSpace(doc.Config.Digest))
	if !IsSHA256Digest(cfgDigest) {
		return "", fmt.Errorf("registry: manifest %s has no usable config digest", digest)
	}
	cfgBody, err := c.getVerified(ctx, ref, "blobs", cfgDigest, configBlobReadCap)
	if err != nil {
		return "", err
	}
	var cfg struct {
		Config struct {
			Labels map[string]string `json:"Labels"`
		} `json:"config"`
	}
	if err := json.Unmarshal(cfgBody, &cfg); err != nil {
		return "", fmt.Errorf("registry: parse image config %s: %w", cfgDigest, err)
	}
	version := strings.TrimSpace(cfg.Config.Labels[ociVersionLabel])
	if len(version) > maxVersionLabel {
		return "", nil // not a version, and it would be stored and shown
	}
	return version, nil
}

// versionManifest is the subset of an image manifest or index ImageVersion
// reads.
type versionManifest struct {
	MediaType string `json:"mediaType"`
	Config    struct {
		Digest string `json:"digest"`
	} `json:"config"`
	Manifests []struct {
		Digest   string `json:"digest"`
		Platform struct {
			OS   string `json:"os"`
			Arch string `json:"architecture"`
		} `json:"platform"`
	} `json:"manifests"`
}

// getVerified GETs /v2/<repo>/<kind>/<digest> and fails closed unless the
// sha256 of the bytes read equals digest. kind is "manifests" or "blobs".
func (c *Client) getVerified(ctx context.Context, ref Reference, kind, digest string, limit int64) ([]byte, error) {
	endpoint := c.endpoint(ref.Registry, "/v2/"+ref.Repository+"/"+kind+"/"+digest)
	resp, err := c.doManifest(ctx, "GET", endpoint, ref.Registry, ref.Repository)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("registry: GET %s: %s", endpoint, resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("registry: read %s: %w", endpoint, err)
	}
	if int64(len(body)) > limit {
		return nil, errors.New("registry: " + kind + " body exceeds read cap at " + endpoint)
	}
	sum := sha256.Sum256(body)
	got := "sha256:" + hex.EncodeToString(sum[:])
	if subtle.ConstantTimeCompare([]byte(got), []byte(digest)) != 1 {
		return nil, fmt.Errorf("registry: content digest mismatch at %s — refusing to trust it", endpoint)
	}
	return body, nil
}
