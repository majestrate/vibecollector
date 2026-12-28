SELECT asn, MAX(name), direction, from_export, SUM(packets), SUM(octets), SUM(flows) FROM (
  SELECT CASE WHEN src_asn_outcome = 'value' THEN src_asn ELSE bgp_src_as END AS asn,
    CASE WHEN src_asn_outcome = 'value' THEN IFNULL(src_asn_name, '') ELSE '' END AS name,
    'src' AS direction,
    CASE WHEN src_asn_outcome = 'value' THEN 0 ELSE 1 END AS from_export,
    packets, octets, 1 AS flows
  FROM flows
  WHERE flow_start_ms >= ? AND flow_start_ms < ? AND counter_semantics = 'delta' AND octet_semantics = 'ip'
  AND (? = '' OR src = ?)
  AND (? = '' OR dst = ?)
  AND (? < 0 OR src_port = ? OR dst_port = ?)
  AND (? < 0 OR src_port = ?)
  AND (? < 0 OR dst_port = ?)
  AND (? = 0 OR (? = 1 AND ip_proto IS NULL) OR (? = 2 AND ip_proto = ?))
  AND (? = '' OR exporter = ?)
  AND (? = '' OR src_country = ? OR dst_country = ?)
  AND id IN (
    SELECT id FROM flows WHERE src_asn_outcome = 'value' AND src_asn = ? AND flow_start_ms >= ? AND flow_start_ms < ?
    UNION
    SELECT id FROM flows WHERE src_asn_outcome != 'value' AND bgp_src_as = ? AND flow_start_ms >= ? AND flow_start_ms < ?
    UNION
    SELECT id FROM flows WHERE dst_asn_outcome = 'value' AND dst_asn = ? AND flow_start_ms >= ? AND flow_start_ms < ?
    UNION
    SELECT id FROM flows WHERE dst_asn_outcome != 'value' AND bgp_dst_as = ? AND flow_start_ms >= ? AND flow_start_ms < ?
  )
  AND (? = ''
    OR (? = 1 AND (instr(IFNULL(src_rep_category, ''), ?) > 0 OR instr(IFNULL(dst_rep_category, ''), ?) > 0))
    OR (? = 0 AND ((src_rep_outcome = 'value' AND src_rep_category = ?) OR (dst_rep_outcome = 'value' AND dst_rep_category = ?))))
  AND (? = '' OR src_city = ? OR dst_city = ?)
  AND (? = '' OR src_region = ? OR dst_region = ?)
  AND (? = 0
    OR (src_lat IS NOT NULL AND src_lon IS NOT NULL AND (? = 0 OR src_lat >= ?) AND (? = 0 OR src_lat <= ?) AND (? = 0 OR src_lon >= ?) AND (? = 0 OR src_lon <= ?))
    OR (dst_lat IS NOT NULL AND dst_lon IS NOT NULL AND (? = 0 OR dst_lat >= ?) AND (? = 0 OR dst_lat <= ?) AND (? = 0 OR dst_lon >= ?) AND (? = 0 OR dst_lon <= ?)))
  AND (? < 0 OR sampled = ?)
    AND ((src_asn_outcome = 'value' AND src_asn IS NOT NULL) OR (src_asn_outcome != 'value' AND bgp_src_as IS NOT NULL))
  UNION ALL
  SELECT CASE WHEN dst_asn_outcome = 'value' THEN dst_asn ELSE bgp_dst_as END,
    CASE WHEN dst_asn_outcome = 'value' THEN IFNULL(dst_asn_name, '') ELSE '' END,
    'dst',
    CASE WHEN dst_asn_outcome = 'value' THEN 0 ELSE 1 END,
    packets, octets, 1
  FROM flows
  WHERE flow_start_ms >= ? AND flow_start_ms < ? AND counter_semantics = 'delta' AND octet_semantics = 'ip'
  AND (? = '' OR src = ?)
  AND (? = '' OR dst = ?)
  AND (? < 0 OR src_port = ? OR dst_port = ?)
  AND (? < 0 OR src_port = ?)
  AND (? < 0 OR dst_port = ?)
  AND (? = 0 OR (? = 1 AND ip_proto IS NULL) OR (? = 2 AND ip_proto = ?))
  AND (? = '' OR exporter = ?)
  AND (? = '' OR src_country = ? OR dst_country = ?)
  AND id IN (
    SELECT id FROM flows WHERE src_asn_outcome = 'value' AND src_asn = ? AND flow_start_ms >= ? AND flow_start_ms < ?
    UNION
    SELECT id FROM flows WHERE src_asn_outcome != 'value' AND bgp_src_as = ? AND flow_start_ms >= ? AND flow_start_ms < ?
    UNION
    SELECT id FROM flows WHERE dst_asn_outcome = 'value' AND dst_asn = ? AND flow_start_ms >= ? AND flow_start_ms < ?
    UNION
    SELECT id FROM flows WHERE dst_asn_outcome != 'value' AND bgp_dst_as = ? AND flow_start_ms >= ? AND flow_start_ms < ?
  )
  AND (? = ''
    OR (? = 1 AND (instr(IFNULL(src_rep_category, ''), ?) > 0 OR instr(IFNULL(dst_rep_category, ''), ?) > 0))
    OR (? = 0 AND ((src_rep_outcome = 'value' AND src_rep_category = ?) OR (dst_rep_outcome = 'value' AND dst_rep_category = ?))))
  AND (? = '' OR src_city = ? OR dst_city = ?)
  AND (? = '' OR src_region = ? OR dst_region = ?)
  AND (? = 0
    OR (src_lat IS NOT NULL AND src_lon IS NOT NULL AND (? = 0 OR src_lat >= ?) AND (? = 0 OR src_lat <= ?) AND (? = 0 OR src_lon >= ?) AND (? = 0 OR src_lon <= ?))
    OR (dst_lat IS NOT NULL AND dst_lon IS NOT NULL AND (? = 0 OR dst_lat >= ?) AND (? = 0 OR dst_lat <= ?) AND (? = 0 OR dst_lon >= ?) AND (? = 0 OR dst_lon <= ?)))
  AND (? < 0 OR sampled = ?)
    AND ((dst_asn_outcome = 'value' AND dst_asn IS NOT NULL) OR (dst_asn_outcome != 'value' AND bgp_dst_as IS NOT NULL))
) WHERE (? < 0 OR asn = ?)
GROUP BY asn, direction, from_export
ORDER BY SUM(octets) DESC, asn, direction, from_export
LIMIT ?
