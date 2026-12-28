WITH page AS (
  SELECT m.id, m.ts, m.iface, m.proto, m.src_addr, m.src_port, m.dst_addr, m.dst_port, m.dns_id, m.qr, m.rcode, m.query_message_id
  FROM dns_message m
  WHERE m.ts >= ? AND m.ts < ?
    AND (? = 0 OR m.id < ?)
    AND (? = '' OR m.iface = ?)
    AND (? = '' OR m.proto = ?)
    AND (? = '' OR m.src_addr = ?)
    AND (? = '' OR m.dst_addr = ?)
    AND (? < 0 OR m.dns_id = ?)
    AND (? < 0 OR m.qr = ?)
    AND (? < 0 OR m.rcode = ?)
    AND (
      ? < 0
      OR (? = 1 AND m.query_message_id IS NOT NULL)
      OR (? = 0 AND m.qr = 1 AND m.query_message_id IS NULL)
    )
    AND (
      ? = ''
      OR (? = 1 AND (
        EXISTS (SELECT 1 FROM dns_question q WHERE q.message_id = m.id AND q.name LIKE ? ESCAPE '\')
        OR EXISTS (SELECT 1 FROM dns_record r WHERE r.message_id = m.id AND r.name LIKE ? ESCAPE '\')
      ))
      OR (? = 0 AND (
        EXISTS (SELECT 1 FROM dns_question q WHERE q.message_id = m.id AND q.name = ?)
        OR EXISTS (SELECT 1 FROM dns_record r WHERE r.message_id = m.id AND r.name = ?)
      ))
    )
    AND (? < 0 OR EXISTS (SELECT 1 FROM dns_question q WHERE q.message_id = m.id AND q.qtype = ?))
  ORDER BY m.id DESC
  LIMIT ?
)
SELECT p.id, p.ts, p.iface, p.proto, p.src_addr, p.src_port, p.dst_addr, p.dst_port, p.dns_id, p.qr, p.rcode, p.query_message_id,
  COALESCE(q.name, ''),
  q.qtype
FROM page p
LEFT JOIN dns_question q ON q.id = (SELECT id FROM dns_question WHERE message_id = p.id ORDER BY id LIMIT 1)
ORDER BY p.id DESC
