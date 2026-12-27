UPDATE flows SET dst_asn_outcome = (SELECT outcome FROM asn_fill WHERE addr = flows.dst),
  dst_asn = (SELECT asn FROM asn_fill WHERE addr = flows.dst),
  dst_asn_name = (SELECT name FROM asn_fill WHERE addr = flows.dst)
WHERE dst_asn_outcome IN ('not_configured','no_data','error')
  AND dst IN (SELECT addr FROM asn_fill)
  AND (dst_asn_outcome IS NOT (SELECT outcome FROM asn_fill WHERE addr = flows.dst)
    OR dst_asn IS NOT (SELECT asn FROM asn_fill WHERE addr = flows.dst)
    OR dst_asn_name IS NOT (SELECT name FROM asn_fill WHERE addr = flows.dst))
  AND flow_start_ms >= ? AND flow_start_ms < ?
