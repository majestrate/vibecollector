SELECT src_addr, COUNT(*), MAX(ts)
FROM dns_message
WHERE qr = 0 AND iface = ? AND ts >= ? AND ts < ?
GROUP BY src_addr
ORDER BY COUNT(*) DESC, src_addr
LIMIT ?
