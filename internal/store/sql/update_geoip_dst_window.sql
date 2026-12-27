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
