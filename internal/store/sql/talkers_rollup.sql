SELECT addr, SUM(packets), SUM(octets), SUM(flows)
FROM talker_1m
WHERE bucket_ms >= ? AND bucket_ms < ? AND direction = ? AND addr != '*'
  AND (? = '' OR addr = ?)
GROUP BY addr
ORDER BY SUM(octets) DESC, addr
LIMIT ?
