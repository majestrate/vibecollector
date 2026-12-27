SELECT q.name, q.qtype_name, COUNT(*), SUM(CASE WHEN resp.rcode = 3 THEN 1 ELSE 0 END), MAX(m.ts)
FROM dns_message m
JOIN dns_question q ON q.message_id = m.id
LEFT JOIN dns_message resp ON resp.query_message_id = m.id
WHERE m.qr = 0 AND m.ts >= ? AND m.ts < ?
  AND (? = '' OR m.iface = ?)
  AND (? < 0 OR q.qtype = ?)
GROUP BY q.name, q.qtype_name
ORDER BY COUNT(*) DESC, q.name
LIMIT ?
