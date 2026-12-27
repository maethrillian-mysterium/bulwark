package configstore

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// ErrNoStore is returned by OpenReadOnly when the data directory holds no
// config store (no key file): the daemon has never run on it.
var ErrNoStore = errors.New("configstore: no config store in this data directory")

// ReadOnly exposes the two parts of the config store a scan needs: the
// dashboard's settings and the operator's trust-label record. It has no method
// that changes the store and none that returns notifier credentials.
type ReadOnly struct {
	s *Store
}

// OpenReadOnly reads the store in dataDir as it is now. Unlike Open it never
// generates a key or creates a file. Open it again to see later changes.
func OpenReadOnly(dataDir string) (*ReadOnly, error) {
	if dataDir == "" {
		return nil, errors.New("configstore: data directory is required")
	}
	path := filepath.Join(dataDir, KeyFileName)
	key, err := os.ReadFile(path) // #nosec G304 -- bulwark's own keystore under the data dir
	if errors.Is(err, fs.ErrNotExist) {
		if _, serr := os.Lstat(filepath.Join(dataDir, FileName)); serr == nil {
			// Encrypted settings without their key: damage, not a fresh dir.
			return nil, fmt.Errorf("configstore: %s exists but %s does not", FileName, KeyFileName)
		}
		return nil, ErrNoStore
	}
	if err != nil {
		return nil, fmt.Errorf("configstore: read key file: %w", err)
	}
	if len(key) != KeyLen {
		return nil, fmt.Errorf("configstore: key file %s has wrong size (%d bytes; expected %d)", path, len(key), KeyLen)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("configstore: build cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("configstore: build gcm: %w", err)
	}
	s := &Store{path: filepath.Join(dataDir, FileName), aead: aead, data: Data{Version: dataVersion}}
	d, found, err := s.readDisk()
	if err != nil {
		return nil, err
	}
	if found {
		s.data = d
	}
	return &ReadOnly{s: s}, nil
}

// TrustedLabels is Store.TrustedLabels.
func (r *ReadOnly) TrustedLabels(name string) map[string]string { return r.s.TrustedLabels(name) }

// Settings is Store.Settings.
func (r *ReadOnly) Settings() SettingsOverride { return r.s.Settings() }
