package api

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	cursorAADFlows         = "flows"
	cursorAADMessages      = "dns.messages"
	cursorAADAddrs         = "dns.addrs"
	cursorAADFailures      = "dns.failures"
	cursorAADGeoIPBackfill = "geoip.backfill"
	apiSecretSize          = chacha20poly1305.KeySize
)

// sealCursor encrypts a keyset cursor with ChaCha20-Poly1305.
// plain is the ASCII keyset, or empty when there is no next page.
// aad names the list the cursor belongs to. The result is
// base64.RawURLEncoding of nonce || ciphertext || tag.
// An empty plain returns an empty string. A key that is not 32 bytes,
// or a random nonce failure, returns an error.
func sealCursor(key []byte, aad, plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := aead.Seal(nonce, nonce, []byte(plain), []byte(aad))
	return base64.RawURLEncoding.EncodeToString(sealed), nil
}

// openCursor decrypts a cursor produced by sealCursor.
// An empty cursor returns an empty string. A cursor that is not the
// encoding for this key and aad returns errBadRange.
func openCursor(key []byte, aad, cursor string) (string, error) {
	if cursor == "" {
		return "", nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		return "", errBadRange
	}
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return "", err
	}
	if len(raw) < aead.NonceSize()+aead.Overhead() {
		return "", errBadRange
	}
	nonce, sealed := raw[:aead.NonceSize()], raw[aead.NonceSize():]
	plain, err := aead.Open(nil, nonce, sealed, []byte(aad))
	if err != nil {
		return "", errBadRange
	}
	if len(plain) == 0 {
		return "", errBadRange
	}
	return string(plain), nil
}

func cursorKeyOK(key []byte) error {
	if len(key) != apiSecretSize {
		return fmt.Errorf("api: cursor key length %d", len(key))
	}
	return nil
}
