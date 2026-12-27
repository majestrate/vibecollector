INSERT INTO oauth_client (client_id, secret_hash, created_at)
VALUES (?, ?, ?)
ON CONFLICT(client_id) DO UPDATE SET secret_hash = excluded.secret_hash
