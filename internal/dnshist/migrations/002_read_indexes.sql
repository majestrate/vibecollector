-- +goose Up
-- Lookups by message, paired response, client address, and failure time.
CREATE INDEX dns_question_message ON dns_question(message_id, id);
CREATE INDEX dns_record_message ON dns_record(message_id, section, id);
CREATE INDEX dns_message_query ON dns_message(query_message_id);
CREATE INDEX dns_message_src_ts ON dns_message(src_addr, ts);
CREATE INDEX dns_message_dst_ts ON dns_message(dst_addr, ts);
CREATE INDEX parse_failure_ts ON parse_failure(ts, id);

-- +goose Down
-- Forward-only. Restore a backup taken before this version.
