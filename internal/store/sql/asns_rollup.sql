SELECT a.asn, CASE WHEN a.asn = -1 THEN '' ELSE COALESCE(MAX(n.name), '') END,
  a.direction, a.from_export, SUM(a.packets), SUM(a.octets), SUM(a.flows)
FROM asn_1m a LEFT JOIN asn_names n ON n.asn = a.asn
WHERE a.bucket_ms >= ? AND a.bucket_ms < ?
  AND (? < 0 OR a.asn = ?)
GROUP BY a.asn, a.direction, a.from_export
ORDER BY SUM(a.octets) DESC, a.asn, a.direction, a.from_export
LIMIT ?
