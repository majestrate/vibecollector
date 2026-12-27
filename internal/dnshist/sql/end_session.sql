UPDATE capture_session
SET ended_at = ?, packets_captured = ?, packets_dropped = ?, parse_failures = ?
WHERE id = ?
