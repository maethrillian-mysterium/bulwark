package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// First-seen memory for the image cooldown. It records when bulwark first saw
// each (repository, digest) pair as a registry candidate, so the cooldown can
// measure how long a digest has been known. The image's own created timestamp
// is deliberately not used: the publisher controls it.
//
// The file lives at <DataDir>/first-seen.json. Reads fail closed: a file that
// exists but cannot be read or parsed is an error and is never overwritten;
// the caller defers the update.
//
// scan --apply and the daemon can share a data dir. A concurrent write by
// another process can at worst drop a record; the digest is then re-recorded
// later as "now", which only lengthens the delay (fail safe).

const (
	firstSeenSchemaVersion = 1
	firstSeenRetention     = 180 * 24 * time.Hour
)

// FirstSeenRecord is the persisted form of one first sighting.
type FirstSeenRecord struct {
	Repository string    `json:"repository"`
	Digest     string    `json:"digest"`
	FirstSeen  time.Time `json:"first_seen"`
}

type firstSeenFile struct {
	Version int               `json:"version"`
	Entries []FirstSeenRecord `json:"entries"`
}

// firstSeenMu serialises the load-modify-write of the first-seen file.
var firstSeenMu sync.Mutex

func (s *Store) firstSeenPath() string {
	return filepath.Join(s.DataDir, "first-seen.json")
}

func (s *Store) loadFirstSeen() ([]FirstSeenRecord, error) {
	data, err := os.ReadFile(s.firstSeenPath())
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("store: read first-seen: %w", err)
	}
	if len(data) == 0 {
		return nil, nil
	}
	var f firstSeenFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("store: decode first-seen: %w", err)
	}
	return f.Entries, nil
}

// FirstSeen returns when digest was first seen for repository, recording now
// when it has not been seen before. Entries older than 180 days are pruned on
// write. An unreadable or corrupt file is an error and is left untouched.
func (s *Store) FirstSeen(repository, digest string, now time.Time) (time.Time, error) {
	if s == nil {
		return time.Time{}, errors.New("store: no data store")
	}
	if repository == "" || digest == "" {
		return time.Time{}, errors.New("store: FirstSeen requires a repository and a digest")
	}
	firstSeenMu.Lock()
	defer firstSeenMu.Unlock()
	entries, err := s.loadFirstSeen()
	if err != nil {
		return time.Time{}, err
	}
	now = now.UTC()
	kept := entries[:0:0]
	found := false
	for _, e := range entries {
		if e.Repository == repository && e.Digest == digest {
			if !e.FirstSeen.After(now) {
				return e.FirstSeen, nil
			}
			// Recorded in the future (the clock moved back): rewrite to now
			// so the entry cannot hold the digest back forever.
			found = true
			e.FirstSeen = now
			kept = append(kept, e)
			continue
		}
		if e.FirstSeen.After(now) {
			// Future entry for another digest: same treatment, never kept
			// forever by the retention check below.
			e.FirstSeen = now
		}
		if now.Sub(e.FirstSeen) <= firstSeenRetention {
			kept = append(kept, e)
		}
	}
	if !found {
		kept = append(kept, FirstSeenRecord{Repository: repository, Digest: digest, FirstSeen: now})
	}
	sort.SliceStable(kept, func(i, j int) bool { return kept[i].FirstSeen.After(kept[j].FirstSeen) })
	data, err := json.MarshalIndent(firstSeenFile{Version: firstSeenSchemaVersion, Entries: kept}, "", "  ")
	if err != nil {
		return time.Time{}, fmt.Errorf("store: encode first-seen: %w", err)
	}
	if err := writeAtomic(s.firstSeenPath(), data, 0o600); err != nil {
		return time.Time{}, err
	}
	return now, nil
}
