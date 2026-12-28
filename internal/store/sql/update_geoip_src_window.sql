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
  AND (src_geo_outcome IS NOT (SELECT outcome FROM geoip_fill WHERE addr = flows.src)
    OR src_country IS NOT (SELECT country FROM geoip_fill WHERE addr = flows.src)
    OR src_region IS NOT (SELECT region FROM geoip_fill WHERE addr = flows.src)
    OR src_city IS NOT (SELECT city FROM geoip_fill WHERE addr = flows.src)
    OR src_lat IS NOT (SELECT lat FROM geoip_fill WHERE addr = flows.src)
    OR src_lon IS NOT (SELECT lon FROM geoip_fill WHERE addr = flows.src))
