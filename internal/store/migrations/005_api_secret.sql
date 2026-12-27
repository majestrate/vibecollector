-- +goose Up
-- One ChaCha20-Poly1305 key for REST list cursors. The daemon creates the
-- row on first open and reuses it after restart.
CREATE TABLE api_secret (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  key BLOB NOT NULL
);

-- +goose Down
-- Forward-only. Restore a backup taken before this version.
