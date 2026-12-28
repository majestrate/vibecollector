package iptoasn

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// CacheAppDir is the directory created under the XDG cache base.
const CacheAppDir = "vibecollector"

// CacheDir is where Fetch writes FileName when the caller does not choose a directory.
// explicit, when non-empty, is returned unchanged and the environment is not read.
// Otherwise the directory is $XDG_CACHE_HOME/vibecollector when XDG_CACHE_HOME
// is a non-empty absolute path. An unset, empty, or relative XDG_CACHE_HOME
// is ignored and the directory is $HOME/.cache/vibecollector.
// CacheDir returns an error when explicit is empty and neither an absolute
// XDG_CACHE_HOME nor an absolute HOME is available.
func CacheDir(explicit string) (string, error) {
	if explicit != "" {
		return explicit, nil
	}
	base, err := cacheBase()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, CacheAppDir), nil
}

// DatabaseFile is the MMDB path the daemon opens when enrich.asn_database is empty.
// It is CacheDir("") joined with FileName. The error is CacheDir's error.
func DatabaseFile() (string, error) {
	dir, err := CacheDir("")
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, FileName), nil
}

func cacheBase() (string, error) {
	if dir := strings.TrimSpace(os.Getenv("XDG_CACHE_HOME")); filepath.IsAbs(dir) {
		return dir, nil
	}
	home, err := os.UserHomeDir()
	home = strings.TrimSpace(home)
	if err != nil || !filepath.IsAbs(home) {
		return "", fmt.Errorf("XDG_CACHE_HOME is unset and HOME is unavailable")
	}
	return filepath.Join(home, ".cache"), nil
}
