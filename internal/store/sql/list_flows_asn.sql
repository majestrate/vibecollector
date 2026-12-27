SELECT id, flow_start_ms, flow_end_ms, exporter, domain, version, src, dst,
  src_port, dst_port, ip_proto, packets, octets, counter_semantics, octet_semantics,
  flow_direction, sampled, sampling_interval, sampling_algorithm, clock_clamped,
  bgp_src_as, bgp_dst_as, src_scope, dst_scope,
  src_geo_outcome, dst_geo_outcome, src_asn_outcome, dst_asn_outcome, src_rep_outcome, dst_rep_outcome,
  src_asn, src_asn_name, dst_asn, dst_asn_name
FROM (
SELECT id, flow_start_ms, flow_end_ms, exporter, domain, version, src, dst,
  src_port, dst_port, ip_proto, packets, octets, counter_semantics, octet_semantics,
  flow_direction, sampled, sampling_interval, sampling_algorithm, clock_clamped,
  bgp_src_as, bgp_dst_as, src_scope, dst_scope,
  src_geo_outcome, dst_geo_outcome, src_asn_outcome, dst_asn_outcome, src_rep_outcome, dst_rep_outcome,
  src_asn, src_asn_name, dst_asn, dst_asn_name
FROM flows
WHERE flow_start_ms >= ? AND flow_start_ms < ?
  AND (? = '' OR src = ?)
  AND (? = '' OR dst = ?)
  AND (? < 0 OR src_port = ? OR dst_port = ?)
  AND (? < 0 OR src_port = ?)
  AND (? < 0 OR dst_port = ?)
  AND (? = 0 OR (? = 1 AND ip_proto IS NULL) OR (? = 2 AND ip_proto = ?))
  AND (? = '' OR exporter = ?)
  AND (? = '' OR src_country = ? OR dst_country = ?)
  AND src_asn_outcome = 'value' AND src_asn = ?
  AND (? = ''
    OR (? = 1 AND (instr(IFNULL(src_rep_category, ''), ?) > 0 OR instr(IFNULL(dst_rep_category, ''), ?) > 0))
    OR (? = 0 AND ((src_rep_outcome = 'value' AND src_rep_category = ?) OR (dst_rep_outcome = 'value' AND dst_rep_category = ?))))
  AND (? < 0 OR sampled = ?)
  AND (? = 0 OR flow_start_ms > ? OR (flow_start_ms = ? AND id > ?))
UNION
SELECT id, flow_start_ms, flow_end_ms, exporter, domain, version, src, dst,
  src_port, dst_port, ip_proto, packets, octets, counter_semantics, octet_semantics,
  flow_direction, sampled, sampling_interval, sampling_algorithm, clock_clamped,
  bgp_src_as, bgp_dst_as, src_scope, dst_scope,
  src_geo_outcome, dst_geo_outcome, src_asn_outcome, dst_asn_outcome, src_rep_outcome, dst_rep_outcome,
  src_asn, src_asn_name, dst_asn, dst_asn_name
FROM flows
WHERE flow_start_ms >= ? AND flow_start_ms < ?
  AND (? = '' OR src = ?)
  AND (? = '' OR dst = ?)
  AND (? < 0 OR src_port = ? OR dst_port = ?)
  AND (? < 0 OR src_port = ?)
  AND (? < 0 OR dst_port = ?)
  AND (? = 0 OR (? = 1 AND ip_proto IS NULL) OR (? = 2 AND ip_proto = ?))
  AND (? = '' OR exporter = ?)
  AND (? = '' OR src_country = ? OR dst_country = ?)
  AND src_asn_outcome != 'value' AND bgp_src_as = ?
  AND (? = ''
    OR (? = 1 AND (instr(IFNULL(src_rep_category, ''), ?) > 0 OR instr(IFNULL(dst_rep_category, ''), ?) > 0))
    OR (? = 0 AND ((src_rep_outcome = 'value' AND src_rep_category = ?) OR (dst_rep_outcome = 'value' AND dst_rep_category = ?))))
  AND (? < 0 OR sampled = ?)
  AND (? = 0 OR flow_start_ms > ? OR (flow_start_ms = ? AND id > ?))
UNION
SELECT id, flow_start_ms, flow_end_ms, exporter, domain, version, src, dst,
  src_port, dst_port, ip_proto, packets, octets, counter_semantics, octet_semantics,
  flow_direction, sampled, sampling_interval, sampling_algorithm, clock_clamped,
  bgp_src_as, bgp_dst_as, src_scope, dst_scope,
  src_geo_outcome, dst_geo_outcome, src_asn_outcome, dst_asn_outcome, src_rep_outcome, dst_rep_outcome,
  src_asn, src_asn_name, dst_asn, dst_asn_name
FROM flows
WHERE flow_start_ms >= ? AND flow_start_ms < ?
  AND (? = '' OR src = ?)
  AND (? = '' OR dst = ?)
  AND (? < 0 OR src_port = ? OR dst_port = ?)
  AND (? < 0 OR src_port = ?)
  AND (? < 0 OR dst_port = ?)
  AND (? = 0 OR (? = 1 AND ip_proto IS NULL) OR (? = 2 AND ip_proto = ?))
  AND (? = '' OR exporter = ?)
  AND (? = '' OR src_country = ? OR dst_country = ?)
  AND dst_asn_outcome = 'value' AND dst_asn = ?
  AND (? = ''
    OR (? = 1 AND (instr(IFNULL(src_rep_category, ''), ?) > 0 OR instr(IFNULL(dst_rep_category, ''), ?) > 0))
    OR (? = 0 AND ((src_rep_outcome = 'value' AND src_rep_category = ?) OR (dst_rep_outcome = 'value' AND dst_rep_category = ?))))
  AND (? < 0 OR sampled = ?)
  AND (? = 0 OR flow_start_ms > ? OR (flow_start_ms = ? AND id > ?))
UNION
SELECT id, flow_start_ms, flow_end_ms, exporter, domain, version, src, dst,
  src_port, dst_port, ip_proto, packets, octets, counter_semantics, octet_semantics,
  flow_direction, sampled, sampling_interval, sampling_algorithm, clock_clamped,
  bgp_src_as, bgp_dst_as, src_scope, dst_scope,
  src_geo_outcome, dst_geo_outcome, src_asn_outcome, dst_asn_outcome, src_rep_outcome, dst_rep_outcome,
  src_asn, src_asn_name, dst_asn, dst_asn_name
FROM flows
WHERE flow_start_ms >= ? AND flow_start_ms < ?
  AND (? = '' OR src = ?)
  AND (? = '' OR dst = ?)
  AND (? < 0 OR src_port = ? OR dst_port = ?)
  AND (? < 0 OR src_port = ?)
  AND (? < 0 OR dst_port = ?)
  AND (? = 0 OR (? = 1 AND ip_proto IS NULL) OR (? = 2 AND ip_proto = ?))
  AND (? = '' OR exporter = ?)
  AND (? = '' OR src_country = ? OR dst_country = ?)
  AND dst_asn_outcome != 'value' AND bgp_dst_as = ?
  AND (? = ''
    OR (? = 1 AND (instr(IFNULL(src_rep_category, ''), ?) > 0 OR instr(IFNULL(dst_rep_category, ''), ?) > 0))
    OR (? = 0 AND ((src_rep_outcome = 'value' AND src_rep_category = ?) OR (dst_rep_outcome = 'value' AND dst_rep_category = ?))))
  AND (? < 0 OR sampled = ?)
  AND (? = 0 OR flow_start_ms > ? OR (flow_start_ms = ? AND id > ?))
) ORDER BY flow_start_ms, id
LIMIT ?
