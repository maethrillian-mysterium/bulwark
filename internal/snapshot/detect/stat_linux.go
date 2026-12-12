//go:build linux

package detect

import (
	"fmt"
	"os"
	"syscall"
)

// statDevIno returns the device and inode numbers of path.
func statDevIno(path string) (dev, ino uint64, err error) {
	fi, err := os.Stat(path)
	if err != nil {
		return 0, 0, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, fmt.Errorf("stat %s: no device information", path)
	}
	return uint64(st.Dev), st.Ino, nil //nolint:unconvert // Dev is uint64 on amd64 but not on every Linux arch
}
