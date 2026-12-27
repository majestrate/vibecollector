DELETE FROM rep_1m WHERE rowid IN (
  SELECT rowid FROM rep_1m WHERE bucket_ms < ? LIMIT 5000
)
