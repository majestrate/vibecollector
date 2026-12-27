DELETE FROM talker_1m WHERE rowid IN (
  SELECT rowid FROM talker_1m WHERE bucket_ms < ? LIMIT 5000
)
