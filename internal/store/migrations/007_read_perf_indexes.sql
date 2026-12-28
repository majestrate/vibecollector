-- +goose Up
-- Keyset-aligned equality indexes (col, flow_start_ms, id) and partial indexes
-- for sparse reputation, region, and sampled filters.
CREATE INDEX idx_flows_src_keyset ON flows(src, flow_start_ms, id);
CREATE INDEX idx_flows_dst_keyset ON flows(dst, flow_start_ms, id);
CREATE INDEX idx_flows_exporter_keyset ON flows(exporter, flow_start_ms, id);
CREATE INDEX idx_flows_proto_keyset ON flows(ip_proto, flow_start_ms, id);
CREATE INDEX idx_flows_src_port_keyset ON flows(src_port, flow_start_ms, id);
CREATE INDEX idx_flows_dst_port_keyset ON flows(dst_port, flow_start_ms, id);
CREATE INDEX idx_flows_src_country_keyset ON flows(src_country, flow_start_ms, id);
CREATE INDEX idx_flows_dst_country_keyset ON flows(dst_country, flow_start_ms, id);
CREATE INDEX idx_flows_src_city_keyset ON flows(src_city, flow_start_ms, id);
CREATE INDEX idx_flows_dst_city_keyset ON flows(dst_city, flow_start_ms, id);
CREATE INDEX idx_flows_src_asn_keyset ON flows(src_asn, flow_start_ms, id);
CREATE INDEX idx_flows_dst_asn_keyset ON flows(dst_asn, flow_start_ms, id);
CREATE INDEX idx_flows_bgp_src_as_keyset ON flows(bgp_src_as, flow_start_ms, id);
CREATE INDEX idx_flows_bgp_dst_as_keyset ON flows(bgp_dst_as, flow_start_ms, id);
CREATE INDEX idx_flows_src_rep ON flows(src_rep_category, flow_start_ms, id) WHERE src_rep_outcome = 'value';
CREATE INDEX idx_flows_dst_rep ON flows(dst_rep_category, flow_start_ms, id) WHERE dst_rep_outcome = 'value';
CREATE INDEX idx_flows_src_region ON flows(src_region, flow_start_ms, id) WHERE src_region IS NOT NULL;
CREATE INDEX idx_flows_dst_region ON flows(dst_region, flow_start_ms, id) WHERE dst_region IS NOT NULL;
CREATE INDEX idx_flows_sampled ON flows(sampled, flow_start_ms, id) WHERE sampled = 1;

-- +goose Down
-- Forward-only. Restore a backup taken before this version.
