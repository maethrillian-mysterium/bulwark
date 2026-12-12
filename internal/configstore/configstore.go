package configstore

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
)

// FileName is the basename of the on-disk encrypted blob.
const FileName = "config.enc"

// LockFileName is the basename of the lock file that serialises writers
// across processes: the daemon (dashboard edits) and the CLI ("bulwark
// labels trust") both write the same store.
const LockFileName = "config.lock"

// dataVersion is the schema version of the stored JSON. Bumped when a
// migration is required; readers tolerant of older versions migrate on
// load, then re-persist at the current version.
const dataVersion = 1

// Data is the in-memory representation of the encrypted store. New
// UI-managed sections get added here as their phases land.
type Data struct {
	Version    int                          `json:"version"`
	Notifiers  []NotifierEntry              `json:"notifiers,omitempty"`
	Settings   SettingsOverride             `json:"settings,omitempty"`
	Containers map[string]ContainerOverride `json:"containers,omitempty"`
	// TrustedLabels is the operator's record of trust labels, by container
	// name then label key (see TrustedLabel). A store written before this
	// field existed has none, so no trust label is honoured until the
	// operator records it.
	TrustedLabels map[string]map[string]TrustedLabel `json:"trusted_labels,omitempty"`
}

// Store is a thread-safe, AES-GCM-encrypted JSON file store.
type Store struct {
	path     string
	lockPath string
	aead     cipher.AEAD

	mu   sync.RWMutex
	data Data
}

// Open reads the encrypted store from <dataDir>/config.enc, decrypting it
// with the key at <dataDir>/config.key (generated on first use). When the
// .enc file does not exist yet, an empty store is returned and persisted
// on the next Mutate() — this lets callers treat Open() as a constructor
// that always returns a usable Store.
func Open(dataDir string) (*Store, error) {
	if dataDir == "" {
		return nil, errors.New("configstore: data directory is required")
	}
	if err := os.MkdirAll(dataDir, 0o750); err != nil {
		return nil, fmt.Errorf("configstore: mkdir %s: %w", dataDir, err)
	}
	key, err := LoadOrGenerateKey(dataDir)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("configstore: build cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("configstore: build gcm: %w", err)
	}
	s := &Store{
		path:     filepath.Join(dataDir, FileName),
		lockPath: filepath.Join(dataDir, LockFileName),
		aead:     aead,
		data:     Data{Version: dataVersion},
	}
	d, found, err := s.readDisk()
	if err != nil {
		return nil, err
	}
	if found {
		s.data = d
	}
	return s, nil
}

// Snapshot returns a deep copy of the current store data, safe for the
// caller to mutate without affecting the live store.
func (s *Store) Snapshot() Data {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.data.clone()
}

// Notifiers returns a copy of the current notifier list.
func (s *Store) Notifiers() []NotifierEntry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]NotifierEntry, len(s.data.Notifiers))
	copy(out, s.data.Notifiers)
	return out
}

// FindNotifier returns the notifier with the given ID. The second return
// value reports whether a match was found.
func (s *Store) FindNotifier(id string) (NotifierEntry, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, n := range s.data.Notifiers {
		if n.ID == id {
			return n, true
		}
	}
	return NotifierEntry{}, false
}

// readDisk reads and decrypts the on-disk blob. found is false (with no
// error) when the file does not exist yet. Any decrypt failure is surfaced
// unchanged: the operator likely lost the key file and needs to recover
// from backup.
func (s *Store) readDisk() (d Data, found bool, err error) {
	raw, err := os.ReadFile(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Data{}, false, nil
		}
		return Data{}, false, fmt.Errorf("configstore: read %s: %w", s.path, err)
	}
	if len(raw) < s.aead.NonceSize() {
		return Data{}, false, fmt.Errorf("configstore: %s is shorter than the GCM nonce — file is truncated or corrupt", s.path)
	}
	nonce := raw[:s.aead.NonceSize()]
	ciphertext := raw[s.aead.NonceSize():]
	plain, err := s.aead.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return Data{}, false, fmt.Errorf("configstore: decrypt %s (wrong key, or file corrupted): %w", s.path, err)
	}
	if err := json.Unmarshal(plain, &d); err != nil {
		return Data{}, false, fmt.Errorf("configstore: decode %s: %w", s.path, err)
	}
	if d.Version == 0 {
		d.Version = dataVersion
	}
	return d, true, nil
}

// Reload re-reads the store from disk, picking up writes made by another
// process (the "bulwark labels" CLI writes trust-label records while the
// daemon runs). When the file does not exist the other sections are kept
// but the trust-label record is cleared (see adoptDisk).
// On error the in-memory state is left unchanged and the error returned;
// callers that make trust decisions must then treat the record as
// unavailable (fail closed), not keep using a possibly revoked one.
func (s *Store) Reload() error {
	if s == nil {
		return errors.New("configstore: nil store")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d, found, err := s.readDisk()
	if err != nil {
		return err
	}
	s.adoptDisk(d, found)
	return nil
}

// adoptDisk replaces the in-memory data with what readDisk returned. When the
// file is missing, the other sections are kept (this process may simply not
// have written yet) but the trust-label record is cleared: deleting
// config.enc must withdraw every record, not leave the daemon honouring, and
// then writing back, records it still holds in memory.
func (s *Store) adoptDisk(d Data, found bool) {
	if found {
		s.data = d
		return
	}
	s.data.TrustedLabels = nil
}

// Mutate runs fn under the write lock, passing a pointer to the live Data
// so callers can append/edit/remove entries. If fn returns an error,
// nothing is persisted and the in-memory state is left as it was on disk.
// On success the new state is encrypted and saved atomically, then a fresh
// snapshot is returned.
//
// Mutate holds an exclusive lock on <dataDir>/config.lock and re-reads the
// file before calling fn, so a write another process made in between (a
// trust-label record or revocation from the CLI) is kept, not overwritten
// by this process's older in-memory copy.
func (s *Store) Mutate(fn func(*Data) error) (Data, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	unlock, err := lockFile(s.lockPath)
	if err != nil {
		return Data{}, err
	}
	defer unlock()
	d, found, err := s.readDisk()
	if err != nil {
		return Data{}, err
	}
	s.adoptDisk(d, found)

	working := s.data.clone()
	if err := fn(&working); err != nil {
		return Data{}, err
	}
	prev := s.data
	s.data = working

	plain, err := json.Marshal(s.data)
	if err != nil {
		s.data = prev
		return Data{}, fmt.Errorf("configstore: encode: %w", err)
	}
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		s.data = prev
		return Data{}, fmt.Errorf("configstore: nonce: %w", err)
	}
	ciphertext := s.aead.Seal(nonce, nonce, plain, nil)
	if err := writeAtomic(s.path, ciphertext, 0o600); err != nil {
		s.data = prev
		return Data{}, err
	}
	return s.data.clone(), nil
}

func (d Data) clone() Data {
	out := Data{Version: d.Version, Settings: d.Settings.clone()}
	if len(d.Notifiers) > 0 {
		out.Notifiers = make([]NotifierEntry, len(d.Notifiers))
		copy(out.Notifiers, d.Notifiers)
	}
	if len(d.Containers) > 0 {
		out.Containers = make(map[string]ContainerOverride, len(d.Containers))
		for k, v := range d.Containers {
			out.Containers[k] = v
		}
	}
	out.TrustedLabels = cloneTrusted(d.TrustedLabels)
	return out
}

// writeAtomic writes data to path via a tmp-file-and-rename so a partial
// write never replaces a valid existing file in place.
func writeAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".*.tmp")
	if err != nil {
		return fmt.Errorf("configstore: create tmp: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpName) }
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("configstore: write tmp: %w", err)
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("configstore: chmod tmp: %w", err)
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return fmt.Errorf("configstore: close tmp: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		cleanup()
		return fmt.Errorf("configstore: rename tmp: %w", err)
	}
	return nil
}
