package store

import (
	"bytes"
	"path/filepath"
	"testing"
	"time"

	"github.com/majestrate/vibecollector/internal/config"
)

func TestAPISecretPersists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secret.db")
	cfg := config.DB{Path: path, BusyTimeout: 5 * time.Second}
	db, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	first, err := db.APISecret()
	if err != nil {
		t.Fatal(err)
	}
	if len(first) != 32 {
		t.Fatalf("key length %d", len(first))
	}
	first[0] ^= 0xff
	again, err := db.APISecret()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(first, again) {
		t.Fatal("APISecret returned the stored slice")
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	db, err = Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	second, err := db.APISecret()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(again, second) {
		t.Fatal("api secret changed across reopen")
	}
}
