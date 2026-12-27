SELECT src_kind, dst_kind,
  IFNULL(src_country, ''), IFNULL(dst_country, ''),
  IFNULL(src_region, ''), IFNULL(dst_region, ''),
  IFNULL(src_city, ''), IFNULL(dst_city, ''),
  src_lat, src_lon, dst_lat, dst_lon,
  SUM(packets), SUM(octets), SUM(flows)
FROM geo_path_5m
WHERE bucket_ms >= ? AND bucket_ms < ? AND (? = '' OR src_country = ? OR dst_country = ?)
GROUP BY src_key, dst_key
ORDER BY SUM(octets) DESC, src_key, dst_key
