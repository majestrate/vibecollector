-- +goose Up
-- Drop the 14 older (col, flow_start_ms) indexes superseded by the
-- keyset-aligned (col, flow_start_ms, id) indexes added in 007.
DROP INDEX IF EXISTS idx_flows_src;
DROP INDEX IF EXISTS idx_flows_dst;
DROP INDEX IF EXISTS idx_flows_exporter;
DROP INDEX IF EXISTS idx_flows_proto;
DROP INDEX IF EXISTS idx_flows_src_port;
DROP INDEX IF EXISTS idx_flows_dst_port;
DROP INDEX IF EXISTS idx_flows_src_country;
DROP INDEX IF EXISTS idx_flows_dst_country;
DROP INDEX IF EXISTS idx_flows_src_city;
DROP INDEX IF EXISTS idx_flows_dst_city;
DROP INDEX IF EXISTS idx_flows_src_asn;
DROP INDEX IF EXISTS idx_flows_dst_asn;
DROP INDEX IF EXISTS idx_flows_bgp_src_as;
DROP INDEX IF EXISTS idx_flows_bgp_dst_as;

-- +goose Down
-- Forward-only. Restore a backup taken before this version.
