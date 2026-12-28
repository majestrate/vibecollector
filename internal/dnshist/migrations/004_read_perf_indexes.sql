-- +goose Up
-- Covering indexes for DNS message listings, client/name aggregates, and question lookups.
CREATE INDEX dns_message_ts_id ON dns_message(ts, id);
CREATE INDEX dns_message_qr_ts_iface_src ON dns_message(qr, ts, iface, src_addr);
CREATE INDEX dns_question_msg_name_type ON dns_question(message_id, name, qtype, id);

-- +goose Down
-- Forward-only. Restore a backup taken before this version.
