package store

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/registry"
)

// Image version labels read from registries, so that a scan does not spend a
// registry's request limit on the same digest twice. The key is
// "<repository>@<digest>"; a digest names fixed content, so an entry stays
// true. Only successful reads are stored ("" = the image has no label).
//
// The file is a cache at <DataDir>/image-versions.json: a damaged one is
// reported and replaced, and losing it only costs new reads.

const (
	imageVersionsSchemaVersion = 1
	imageVersionsRetention     = 180 * 24 * time.Hour
)

type imageVersionRecord struct {
	Version string    `json:"version"`
	ReadAt  time.Time `json:"read_at"`
}

type imageVersionsFile struct {
	Version int                           `json:"version"`
	Images  map[string]imageVersionRecord `json:"images"`
}

var imageVersionsMu sync.Mutex

func (s *Store) imageVersionsPath() string {
	return filepath.Join(s.DataDir, "image-versions.json")
}

func (s *Store) loadImageVersions() (map[string]imageVersionRecord, error) {
	data, err := os.ReadFile(s.imageVersionsPath())
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("store: read image versions: %w", err)
	}
	var f imageVersionsFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("store: decode image versions: %w", err)
	}
	if f.Version != imageVersionsSchemaVersion {
		return nil, fmt.Errorf("store: image versions have schema version %d, want %d", f.Version, imageVersionsSchemaVersion)
	}
	return f.Images, nil
}

// ImageVersions returns every remembered version label, and when it was read, by
// "<repository>@<digest>".
func (s *Store) ImageVersions() (map[string]registry.VersionRead, error) {
	if s == nil {
		return nil, nil
	}
	imageVersionsMu.Lock()
	defer imageVersionsMu.Unlock()
	images, err := s.loadImageVersions()
	out := make(map[string]registry.VersionRead, len(images))
	for k, r := range images {
		out[k] = registry.VersionRead{Version: r.Version, At: r.ReadAt}
	}
	return out, err
}

// SaveImageVersions adds versions and drops entries read more than 180 days
// ago.
func (s *Store) SaveImageVersions(versions map[string]string, now time.Time) error {
	if s == nil {
		return nil
	}
	imageVersionsMu.Lock()
	defer imageVersionsMu.Unlock()
	images, err := s.loadImageVersions()
	if err != nil || images == nil {
		images = map[string]imageVersionRecord{} // damaged: start again
	}
	now = now.UTC()
	maps.DeleteFunc(images, func(_ string, r imageVersionRecord) bool { return now.Sub(r.ReadAt) > imageVersionsRetention })
	for k, v := range versions {
		images[k] = imageVersionRecord{Version: v, ReadAt: now}
	}
	data, err := json.MarshalIndent(imageVersionsFile{Version: imageVersionsSchemaVersion, Images: images}, "", "  ")
	if err != nil {
		return fmt.Errorf("store: encode image versions: %w", err)
	}
	return writeAtomic(s.imageVersionsPath(), data, 0o600)
}
