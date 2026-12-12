//go:build !linux

package detect

import "errors"

// statDevIno is Linux-only: Btrfs subvolume inference needs st_dev, and
// Btrfs is a Linux filesystem. Elsewhere it always misses.
func statDevIno(string) (dev, ino uint64, err error) {
	return 0, 0, errors.New("btrfs subvolume detection is Linux-only")
}
