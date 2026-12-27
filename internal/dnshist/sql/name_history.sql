SELECT m.id, m.ts, m.iface, m.qr, m.rcode, m.src_addr, m.query_message_id,
  COALESCE((SELECT qtype_name FROM dns_question WHERE message_id = m.id ORDER BY id LIMIT 1), '')
FROM dns_message m
WHERE m.ts >= ? AND m.ts < ?
  AND (
    EXISTS (SELECT 1 FROM dns_question q WHERE q.message_id = m.id AND q.name = ?)
    OR EXISTS (SELECT 1 FROM dns_record r WHERE r.message_id = m.id AND r.name = ?)
  )
ORDER BY m.id DESC
LIMIT ?
