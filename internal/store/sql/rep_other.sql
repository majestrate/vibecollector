SELECT COALESCE(SUM(octets), 0) FROM rep_1m
WHERE bucket_ms >= ? AND bucket_ms < ? AND addr = '*'
