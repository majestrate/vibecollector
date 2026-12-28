UPDATE dns_message
SET query_message_id = NULL
WHERE ts >= ? AND query_message_id IN (SELECT id FROM dns_message WHERE ts < ?)
