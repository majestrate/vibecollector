SELECT direction, addr, category, SUM(packets), SUM(octets), SUM(flows)
FROM rep_1m
WHERE bucket_ms >= ? AND bucket_ms < ? AND addr != '*'
  AND (? = '' OR category = ?)
GROUP BY direction, addr, category
ORDER BY SUM(octets) DESC, direction, addr, category
LIMIT ?
