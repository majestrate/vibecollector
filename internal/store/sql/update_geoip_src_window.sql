UPDATE flows SET
  src_geo_outcome = (SELECT outcome FROM geoip_fill WHERE addr = flows.src),
  src_country = (SELECT country FROM geoip_fill WHERE addr = flows.src),
  src_region = (SELECT region FROM geoip_fill WHERE addr = flows.src),
  src_city = (SELECT city FROM geoip_fill WHERE addr = flows.src),
  src_lat = (SELECT lat FROM geoip_fill WHERE addr = flows.src),
  src_lon = (SELECT lon FROM geoip_fill WHERE addr = flows.src)
WHERE src_geo_outcome IN ('not_configured','no_data','error')
  AND src IN (SELECT addr FROM geoip_fill)
  AND flow_start_ms >= ? AND flow_start_ms < ?
