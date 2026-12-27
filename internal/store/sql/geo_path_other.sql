SELECT COALESCE(SUM(octets), 0), COALESCE(SUM(pairs_omitted), 0)
FROM geo_path_other_5m WHERE bucket_ms >= ? AND bucket_ms < ?
