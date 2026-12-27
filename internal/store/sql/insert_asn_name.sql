INSERT INTO asn_names (asn, name, updated_ms) VALUES (?, ?, ?)
ON CONFLICT (asn) DO UPDATE SET
  name = excluded.name,
  updated_ms = excluded.updated_ms
WHERE excluded.updated_ms >= asn_names.updated_ms
