SELECT COALESCE(SUM(octets), 0) FROM talker_1m
WHERE bucket_ms >= ? AND bucket_ms < ? AND direction = ? AND addr = '*'
