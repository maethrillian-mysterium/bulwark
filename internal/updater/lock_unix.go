//go:build unix

package updater

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

// tryFileLock takes a non-blocking exclusive flock on path. held is false
// when another process holds it. The lock dies with the process, so a
// crash never leaves it stuck.
func tryFileLock(path string) (release func(), held bool, err error) {
	f, err := os.OpenFile(filepath.Clean(path), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, false, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, false, nil
		}
		return nil, false, err
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, true, nil
}
