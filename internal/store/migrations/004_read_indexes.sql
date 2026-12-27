-- +goose Up
-- Equality filters on the flow table. Time-range scans stay on idx_flows_start.
CREATE INDEX idx_flows_proto ON flows(ip_proto, flow_start_ms);
CREATE INDEX idx_flows_src_port ON flows(src_port, flow_start_ms);
CREATE INDEX idx_flows_dst_port ON flows(dst_port, flow_start_ms);
CREATE INDEX idx_flows_src_country ON flows(src_country, flow_start_ms);
CREATE INDEX idx_flows_dst_country ON flows(dst_country, flow_start_ms);
CREATE INDEX idx_flows_src_asn ON flows(src_asn, flow_start_ms);
CREATE INDEX idx_flows_dst_asn ON flows(dst_asn, flow_start_ms);
CREATE INDEX idx_flows_bgp_src_as ON flows(bgp_src_as, flow_start_ms);
CREATE INDEX idx_flows_bgp_dst_as ON flows(bgp_dst_as, flow_start_ms);

-- +goose Down
-- Forward-only. Restore a backup taken before this version.
