SELECT a.id, m.ts, m.iface, a.message_id, m.query_message_id,
  COALESCE((SELECT name FROM dns_question WHERE message_id = m.id ORDER BY id LIMIT 1), ''),
  a.name, a.rtype, a.ttl, a.addr, m.rcode
FROM dns_addr a
JOIN dns_message m ON m.id = a.message_id
WHERE m.ts >= ? AND m.ts < ?
  AND a.family = ?
  AND a.addr_blob >= ? AND a.addr_blob <= ?
  AND (? = 0 OR a.id < ?)
  AND (? = '' OR ? = 'any' OR a.section = ?)
  AND (? = '' OR a.name = ?)
  AND (? = '' OR m.iface = ?)
  AND (? < 0 OR a.rtype = ?)
ORDER BY a.id DESC
LIMIT ?
