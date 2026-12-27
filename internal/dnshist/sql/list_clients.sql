SELECT src_addr, COUNT(*), MAX(ts)
FROM dns_message
WHERE qr = 0 AND ts >= ? AND ts < ?
  AND (? = '' OR iface = ?)
GROUP BY src_addr
ORDER BY COUNT(*) DESC, src_addr
LIMIT ?
