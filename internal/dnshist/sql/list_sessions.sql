SELECT id, started_at, ended_at, filter, packets_captured, packets_dropped, parse_failures
FROM capture_session
ORDER BY id DESC
LIMIT ?
