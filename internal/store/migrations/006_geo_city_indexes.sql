-- +goose Up
-- City equality on either flow end. Time-range scans stay on idx_flows_start.
CREATE INDEX idx_flows_src_city ON flows(src_city, flow_start_ms);
CREATE INDEX idx_flows_dst_city ON flows(dst_city, flow_start_ms);

-- +goose Down
-- Forward-only. Restore a backup taken before this version.
