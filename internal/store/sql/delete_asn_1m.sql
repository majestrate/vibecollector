DELETE FROM asn_1m WHERE rowid IN (
  SELECT rowid FROM asn_1m WHERE bucket_ms < ? LIMIT 5000
)
