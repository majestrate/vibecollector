WITH top AS (
  SELECT id, flow_start_ms FROM (
    SELECT id, flow_start_ms FROM (
      SELECT id, flow_start_ms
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
        AND (? = '' OR src_city = ? OR dst_city = ?)
        AND (? = '' OR src_region = ? OR dst_region = ?)
        AND (? = 0
          OR (src_lat IS NOT NULL AND src_lon IS NOT NULL AND (? = 0 OR src_lat >= ?) AND (? = 0 OR src_lat <= ?) AND (? = 0 OR src_lon >= ?) AND (? = 0 OR src_lon <= ?))
          OR (dst_lat IS NOT NULL AND dst_lon IS NOT NULL AND (? = 0 OR dst_lat >= ?) AND (? = 0 OR dst_lat <= ?) AND (? = 0 OR dst_lon >= ?) AND (? = 0 OR dst_lon <= ?)))
        AND (? < 0 OR sampled = ?)
        AND (? = 0 OR flow_start_ms > ? OR (flow_start_ms = ? AND id > ?))
      ORDER BY flow_start_ms, id
      LIMIT ?
    )
    UNION
    SELECT id, flow_start_ms FROM (
      SELECT id, flow_start_ms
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
        AND (? = '' OR src_city = ? OR dst_city = ?)
        AND (? = '' OR src_region = ? OR dst_region = ?)
        AND (? = 0
          OR (src_lat IS NOT NULL AND src_lon IS NOT NULL AND (? = 0 OR src_lat >= ?) AND (? = 0 OR src_lat <= ?) AND (? = 0 OR src_lon >= ?) AND (? = 0 OR src_lon <= ?))
          OR (dst_lat IS NOT NULL AND dst_lon IS NOT NULL AND (? = 0 OR dst_lat >= ?) AND (? = 0 OR dst_lat <= ?) AND (? = 0 OR dst_lon >= ?) AND (? = 0 OR dst_lon <= ?)))
        AND (? < 0 OR sampled = ?)
        AND (? = 0 OR flow_start_ms > ? OR (flow_start_ms = ? AND id > ?))
      ORDER BY flow_start_ms, id
      LIMIT ?
    )
    UNION
    SELECT id, flow_start_ms FROM (
      SELECT id, flow_start_ms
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
        AND (? = '' OR src_city = ? OR dst_city = ?)
        AND (? = '' OR src_region = ? OR dst_region = ?)
        AND (? = 0
          OR (src_lat IS NOT NULL AND src_lon IS NOT NULL AND (? = 0 OR src_lat >= ?) AND (? = 0 OR src_lat <= ?) AND (? = 0 OR src_lon >= ?) AND (? = 0 OR src_lon <= ?))
          OR (dst_lat IS NOT NULL AND dst_lon IS NOT NULL AND (? = 0 OR dst_lat >= ?) AND (? = 0 OR dst_lat <= ?) AND (? = 0 OR dst_lon >= ?) AND (? = 0 OR dst_lon <= ?)))
        AND (? < 0 OR sampled = ?)
        AND (? = 0 OR flow_start_ms > ? OR (flow_start_ms = ? AND id > ?))
      ORDER BY flow_start_ms, id
      LIMIT ?
    )
    UNION
    SELECT id, flow_start_ms FROM (
      SELECT id, flow_start_ms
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
        AND (? = '' OR src_city = ? OR dst_city = ?)
        AND (? = '' OR src_region = ? OR dst_region = ?)
        AND (? = 0
          OR (src_lat IS NOT NULL AND src_lon IS NOT NULL AND (? = 0 OR src_lat >= ?) AND (? = 0 OR src_lat <= ?) AND (? = 0 OR src_lon >= ?) AND (? = 0 OR src_lon <= ?))
          OR (dst_lat IS NOT NULL AND dst_lon IS NOT NULL AND (? = 0 OR dst_lat >= ?) AND (? = 0 OR dst_lat <= ?) AND (? = 0 OR dst_lon >= ?) AND (? = 0 OR dst_lon <= ?)))
        AND (? < 0 OR sampled = ?)
        AND (? = 0 OR flow_start_ms > ? OR (flow_start_ms = ? AND id > ?))
      ORDER BY flow_start_ms, id
      LIMIT ?
    )
  )
  ORDER BY flow_start_ms, id
  LIMIT ?
)
SELECT f.id, f.flow_start_ms, f.flow_end_ms, f.exporter, f.domain, f.version, f.src, f.dst,
  f.src_port, f.dst_port, f.ip_proto, f.packets, f.octets, f.counter_semantics, f.octet_semantics,
  f.flow_direction, f.sampled, f.sampling_interval, f.sampling_algorithm, f.clock_clamped,
  f.bgp_src_as, f.bgp_dst_as, f.src_scope, f.dst_scope,
  f.src_geo_outcome, f.dst_geo_outcome, f.src_asn_outcome, f.dst_asn_outcome, f.src_rep_outcome, f.dst_rep_outcome,
  f.src_asn, f.src_asn_name, f.dst_asn, f.dst_asn_name,
  f.src_country, f.src_region, f.src_city, f.src_lat, f.src_lon,
  f.dst_country, f.dst_region, f.dst_city, f.dst_lat, f.dst_lon
FROM top
JOIN flows f ON f.id = top.id
ORDER BY top.flow_start_ms, top.id
