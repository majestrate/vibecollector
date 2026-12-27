INSERT INTO flows (
  flow_start_ms, flow_end_ms, received_ms, export_time_s, time_source, clock_clamped,
  exporter, domain, version, src, dst,
  src_port, dst_port, ip_proto, tcp_flags, tos, flow_direction,
  packets, octets, counter_semantics, octet_semantics,
  out_packets, out_octets,
  input_if, output_if, nexthop,
  bgp_src_as, bgp_dst_as, src_mask, dst_mask,
  sampled, sampling_interval, sampling_algorithm,
  src_scope, dst_scope,
  src_geo_outcome, dst_geo_outcome, src_asn_outcome, dst_asn_outcome, src_rep_outcome, dst_rep_outcome,
  src_country, src_region, src_city, src_lat, src_lon,
  dst_country, dst_region, dst_city, dst_lat, dst_lon,
  src_asn, src_asn_name, dst_asn, dst_asn_name,
  src_rep_category, src_rep_score, dst_rep_category, dst_rep_score
) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
