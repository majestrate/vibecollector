DELETE FROM geo_path_other_5m WHERE rowid IN (
  SELECT rowid FROM geo_path_other_5m WHERE bucket_ms < ? LIMIT 5000
)
