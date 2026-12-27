SELECT id, ts, iface, reason, COALESCE(src_addr, ''), COALESCE(dst_addr, '')
FROM parse_failure
WHERE ts >= ? AND ts < ?
  AND (? = 0 OR id < ?)
  AND (? = '' OR iface = ?)
ORDER BY id DESC
LIMIT ?
