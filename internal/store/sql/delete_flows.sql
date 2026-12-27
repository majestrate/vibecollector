DELETE FROM flows WHERE rowid IN (
  SELECT rowid FROM flows WHERE flow_start_ms < ? LIMIT 5000
)
