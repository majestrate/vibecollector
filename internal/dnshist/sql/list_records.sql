SELECT name, rtype, ttl, rdata
FROM dns_record
WHERE message_id = ? AND section = ?
ORDER BY id
