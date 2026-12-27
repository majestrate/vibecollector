package store

import (
	"crypto/rand"
	"database/sql"
	"fmt"
)

const apiSecretSize = 32

// APISecret returns a copy of the persisted cursor key.
// The key is 32 bytes. Open creates it when the database has none.
// A nil db, or a db that was closed, returns an error.
// The returned slice is not the copy stored on db.
func (db *DB) APISecret() ([]byte, error) {
	if db == nil || db.pool == nil || len(db.apiSecret) != apiSecretSize {
		return nil, fmt.Errorf("%w: db", ErrNilDep)
	}
	out := make([]byte, apiSecretSize)
	copy(out, db.apiSecret)
	return out, nil
}

// ensureAPISecret loads the cursor key, or creates one when the row is absent.
// INSERT OR IGNORE keeps the first key if two opens race.
func (db *DB) ensureAPISecret() error {
	key, err := db.readAPISecret()
	if err != nil {
		return err
	}
	if key == nil {
		fresh := make([]byte, apiSecretSize)
		if _, err := rand.Read(fresh); err != nil {
			return fmt.Errorf("store: api secret: %w", err)
		}
		if _, err := db.stmts.insertAPISecret.Exec(fresh); err != nil {
			return fmt.Errorf("store: api secret: %w", err)
		}
		key, err = db.readAPISecret()
		if err != nil {
			return err
		}
	}
	if len(key) != apiSecretSize {
		return fmt.Errorf("store: api secret length %d", len(key))
	}
	db.apiSecret = key
	return nil
}

func (db *DB) readAPISecret() ([]byte, error) {
	var key []byte
	err := db.stmts.getAPISecret.QueryRow().Scan(&key)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("store: api secret: %w", err)
	}
	return key, nil
}
