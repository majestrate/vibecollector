-- +goose Up
-- Normalize variable-width RFC3339Nano timestamps to fixed 9-digit fractional UTC
-- so SQLite lexicographical range comparisons match chronological order.
UPDATE dns_message
SET ts = CASE
  WHEN instr(ts, '.') = 0 AND substr(ts, -1) = 'Z' THEN substr(ts, 1, length(ts) - 1) || '.000000000Z'
  WHEN instr(ts, '.') > 0 AND substr(ts, -1) = 'Z' AND length(ts) < 30 THEN substr(ts, 1, length(ts) - 1) || substr('000000000', 1, 30 - length(ts)) || 'Z'
  ELSE ts
END
WHERE length(ts) < 30;

UPDATE parse_failure
SET ts = CASE
  WHEN instr(ts, '.') = 0 AND substr(ts, -1) = 'Z' THEN substr(ts, 1, length(ts) - 1) || '.000000000Z'
  WHEN instr(ts, '.') > 0 AND substr(ts, -1) = 'Z' AND length(ts) < 30 THEN substr(ts, 1, length(ts) - 1) || substr('000000000', 1, 30 - length(ts)) || 'Z'
  ELSE ts
END
WHERE length(ts) < 30;

-- +goose Down
-- Forward-only. Restore a backup taken before this version.
