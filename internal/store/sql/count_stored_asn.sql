SELECT COUNT(DISTINCT asn) FROM asn_1m
WHERE bucket_ms = ? AND asn != -1
  AND asn IN (SELECT CAST(value AS INTEGER) FROM json_each(?))
