UPDATE flows SET
  dst_geo_outcome = (SELECT outcome FROM geoip_fill WHERE addr = flows.dst),
  dst_country = (SELECT country FROM geoip_fill WHERE addr = flows.dst),
  dst_region = (SELECT region FROM geoip_fill WHERE addr = flows.dst),
  dst_city = (SELECT city FROM geoip_fill WHERE addr = flows.dst),
  dst_lat = (SELECT lat FROM geoip_fill WHERE addr = flows.dst),
  dst_lon = (SELECT lon FROM geoip_fill WHERE addr = flows.dst)
WHERE dst_geo_outcome IN ('not_configured','no_data','error')
  AND dst IN (SELECT addr FROM geoip_fill)
  AND flow_start_ms >= ? AND flow_start_ms < ?
  AND (dst_geo_outcome IS NOT (SELECT outcome FROM geoip_fill WHERE addr = flows.dst)
    OR dst_country IS NOT (SELECT country FROM geoip_fill WHERE addr = flows.dst)
    OR dst_region IS NOT (SELECT region FROM geoip_fill WHERE addr = flows.dst)
    OR dst_city IS NOT (SELECT city FROM geoip_fill WHERE addr = flows.dst)
    OR dst_lat IS NOT (SELECT lat FROM geoip_fill WHERE addr = flows.dst)
    OR dst_lon IS NOT (SELECT lon FROM geoip_fill WHERE addr = flows.dst))
