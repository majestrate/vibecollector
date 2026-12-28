SELECT src_kind, dst_kind, src_country, dst_country, src_region, dst_region, src_city, dst_city,
  src_lat, src_lon, dst_lat, dst_lon, SUM(packets), SUM(octets), COUNT(*)
FROM (
  SELECT CASE
    WHEN src_scope != 'global' OR src_geo_outcome != 'value' OR ((src_lat IS NULL OR src_lon IS NULL) AND IFNULL(src_country, '') = '') THEN NULL
    WHEN src_lat IS NOT NULL AND src_lon IS NOT NULL AND IFNULL(src_city, '') != '' THEN 'city'
    WHEN src_lat IS NOT NULL AND src_lon IS NOT NULL THEN 'coord'
    ELSE 'country' END AS src_kind, CASE
    WHEN dst_scope != 'global' OR dst_geo_outcome != 'value' OR ((dst_lat IS NULL OR dst_lon IS NULL) AND IFNULL(dst_country, '') = '') THEN NULL
    WHEN dst_lat IS NOT NULL AND dst_lon IS NOT NULL AND IFNULL(dst_city, '') != '' THEN 'city'
    WHEN dst_lat IS NOT NULL AND dst_lon IS NOT NULL THEN 'coord'
    ELSE 'country' END AS dst_kind,
    IFNULL(src_country, '') AS src_country, IFNULL(dst_country, '') AS dst_country,
    CASE WHEN src_lat IS NOT NULL AND src_lon IS NOT NULL AND IFNULL(src_city, '') != '' THEN IFNULL(src_region, '') ELSE '' END AS src_region,
    CASE WHEN dst_lat IS NOT NULL AND dst_lon IS NOT NULL AND IFNULL(dst_city, '') != '' THEN IFNULL(dst_region, '') ELSE '' END AS dst_region,
    CASE WHEN src_lat IS NOT NULL AND src_lon IS NOT NULL AND IFNULL(src_city, '') != '' THEN src_city ELSE '' END AS src_city,
    CASE WHEN dst_lat IS NOT NULL AND dst_lon IS NOT NULL AND IFNULL(dst_city, '') != '' THEN dst_city ELSE '' END AS dst_city,
    ROUND(src_lat * 10) / 10 AS src_lat, ROUND(src_lon * 10) / 10 AS src_lon,
    ROUND(dst_lat * 10) / 10 AS dst_lat, ROUND(dst_lon * 10) / 10 AS dst_lon, packets, octets,
    CASE
    WHEN src_scope != 'global' OR src_geo_outcome != 'value' OR ((src_lat IS NULL OR src_lon IS NULL) AND IFNULL(src_country, '') = '') THEN NULL
    WHEN src_lat IS NOT NULL AND src_lon IS NOT NULL AND IFNULL(src_city, '') != '' AND IFNULL(src_region, '') != '' THEN 'city:' || IFNULL(src_country, '') || ':' || src_region || ':' || src_city
    WHEN src_lat IS NOT NULL AND src_lon IS NOT NULL AND IFNULL(src_city, '') != '' THEN 'city:' || IFNULL(src_country, '') || ':-:' || src_city
    WHEN src_lat IS NOT NULL AND src_lon IS NOT NULL THEN 'coord:' || IFNULL(src_country, '') || ':' || printf('%.1f', ROUND(src_lat * 10) / 10) || ':' || printf('%.1f', ROUND(src_lon * 10) / 10)
    ELSE 'cc:' || IFNULL(src_country, '') END AS src_key, CASE
    WHEN dst_scope != 'global' OR dst_geo_outcome != 'value' OR ((dst_lat IS NULL OR dst_lon IS NULL) AND IFNULL(dst_country, '') = '') THEN NULL
    WHEN dst_lat IS NOT NULL AND dst_lon IS NOT NULL AND IFNULL(dst_city, '') != '' AND IFNULL(dst_region, '') != '' THEN 'city:' || IFNULL(dst_country, '') || ':' || dst_region || ':' || dst_city
    WHEN dst_lat IS NOT NULL AND dst_lon IS NOT NULL AND IFNULL(dst_city, '') != '' THEN 'city:' || IFNULL(dst_country, '') || ':-:' || dst_city
    WHEN dst_lat IS NOT NULL AND dst_lon IS NOT NULL THEN 'coord:' || IFNULL(dst_country, '') || ':' || printf('%.1f', ROUND(dst_lat * 10) / 10) || ':' || printf('%.1f', ROUND(dst_lon * 10) / 10)
    ELSE 'cc:' || IFNULL(dst_country, '') END AS dst_key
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
) WHERE src_key IS NOT NULL AND dst_key IS NOT NULL
  AND (? = '' OR src_country = ? OR dst_country = ?)
GROUP BY src_key, dst_key
ORDER BY SUM(octets) DESC, src_key, dst_key
