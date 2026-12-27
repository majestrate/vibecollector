//go:build darwin

package utils

import "golang.org/x/sys/unix"

// FreeBytes reports free bytes on the volume that holds path.
// Darwin has no fragment size; free space is Bavail times Bsize.
// A non-nil error means the volume could not be measured.
func FreeBytes(path string) (uint64, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return 0, err
	}
	return st.Bavail * uint64(st.Bsize), nil
}
