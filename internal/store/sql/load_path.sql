SELECT src_key, dst_key, src_kind, dst_kind,
  src_country, dst_country, src_region, dst_region, src_city, dst_city,
  src_lat, src_lon, dst_lat, dst_lon, packets, octets, flows
FROM geo_path_5m WHERE bucket_ms = ?
