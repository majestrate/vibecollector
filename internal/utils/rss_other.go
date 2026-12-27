//go:build !linux

package utils

import "fmt"

// ProcessRSS returns the current resident set size of this process, in bytes.
// On this host RSS is unavailable, so the result is 0 and a non-nil error.
// Vacuum progress still uses database and WAL sizes.
func ProcessRSS() (uint64, error) {
	return 0, fmt.Errorf("rss: unavailable")
}
