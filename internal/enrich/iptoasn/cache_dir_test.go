package iptoasn

import (
	"path/filepath"
	"testing"
)

func TestCacheDir(t *testing.T) {
	t.Setenv("XDG_CACHE_HOME", "/tmp/xdg-cache")
	t.Setenv("HOME", "/tmp/home")
	dir, err := CacheDir("")
	if err != nil || dir != filepath.Join("/tmp/xdg-cache", CacheAppDir) {
		t.Fatalf("%s %v", dir, err)
	}
	file, err := DatabaseFile()
	if err != nil || file != filepath.Join(dir, FileName) {
		t.Fatalf("%s %v", file, err)
	}
	got, err := CacheDir("/var/lib/elsewhere")
	if err != nil || got != "/var/lib/elsewhere" {
		t.Fatalf("explicit %s %v", got, err)
	}

	t.Setenv("XDG_CACHE_HOME", "relative/cache")
	dir, err = CacheDir("")
	if err != nil || dir != filepath.Join("/tmp/home", ".cache", CacheAppDir) {
		t.Fatalf("relative xdg %s %v", dir, err)
	}
	t.Setenv("XDG_CACHE_HOME", "")
	dir, err = CacheDir("")
	if err != nil || dir != filepath.Join("/tmp/home", ".cache", CacheAppDir) {
		t.Fatalf("empty xdg %s %v", dir, err)
	}
	t.Setenv("HOME", "")
	if _, err := CacheDir(""); err == nil {
		t.Fatal("expected missing home")
	}
	if got, err := CacheDir("/still/explicit"); err != nil || got != "/still/explicit" {
		t.Fatalf("explicit without home %s %v", got, err)
	}
}
