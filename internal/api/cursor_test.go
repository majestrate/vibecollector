package api

import (
	"encoding/base64"
	"testing"
)

func TestSealCursorRoundTrip(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	token, err := sealCursor(key, cursorAADFlows, "1794182400000,42")
	if err != nil {
		t.Fatal(err)
	}
	if token == "" || token == base64.RawURLEncoding.EncodeToString([]byte("1794182400000,42")) {
		t.Fatalf("cursor was not sealed: %q", token)
	}
	plain, err := openCursor(key, cursorAADFlows, token)
	if err != nil {
		t.Fatal(err)
	}
	if plain != "1794182400000,42" {
		t.Fatalf("plain %q", plain)
	}
	if _, err := openCursor(key, cursorAADMessages, token); err == nil {
		t.Fatal("flows cursor opened as a DNS cursor")
	}
	if _, err := openCursor(key, cursorAADGeoIPBackfill, token); err == nil {
		t.Fatal("flows cursor opened as a GeoIP backfill cursor")
	}
	if _, err := openCursor(key, cursorAADFlows, token+"x"); err == nil {
		t.Fatal("tampered cursor opened")
	}
	empty, err := sealCursor(key, cursorAADFlows, "")
	if err != nil || empty != "" {
		t.Fatalf("empty %q %v", empty, err)
	}
}
