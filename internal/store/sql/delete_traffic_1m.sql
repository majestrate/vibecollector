DELETE FROM traffic_1m WHERE rowid IN (
  SELECT rowid FROM traffic_1m WHERE bucket_ms < ? LIMIT 5000
)
