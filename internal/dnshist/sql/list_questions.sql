SELECT name, qtype_name, qclass
FROM dns_question
WHERE message_id = ?
ORDER BY id
