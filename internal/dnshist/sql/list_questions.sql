SELECT name, qtype, qclass
FROM dns_question
WHERE message_id = ?
ORDER BY id
