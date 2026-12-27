SELECT (bucket_ms / 3600000) * 3600000 AS b, sampled, SUM(packets), SUM(octets)
FROM traffic_1m
WHERE bucket_ms >= ? AND bucket_ms < ?
  AND (? = '' OR exporter = ?)
  AND (? = 0 OR (? = 1 AND ip_proto = -1) OR (? = 2 AND ip_proto = ?))
  AND (? < 0 OR sampled = ?)
GROUP BY b, sampled
ORDER BY b, sampled
