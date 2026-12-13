//go:build !unix

package updater

// tryFileLock has no cross-process lock off Unix; the process-wide lock
// still applies. bulwark ships for Linux only.
func tryFileLock(string) (func(), bool, error) {
	return func() {}, true, nil
}
