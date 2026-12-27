UPDATE flows SET src_asn_outcome = (SELECT outcome FROM asn_fill WHERE addr = flows.src),
  src_asn = (SELECT asn FROM asn_fill WHERE addr = flows.src),
  src_asn_name = (SELECT name FROM asn_fill WHERE addr = flows.src)
WHERE src_asn_outcome IN ('not_configured','no_data','error')
  AND src IN (SELECT addr FROM asn_fill)
  AND (src_asn_outcome IS NOT (SELECT outcome FROM asn_fill WHERE addr = flows.src)
    OR src_asn IS NOT (SELECT asn FROM asn_fill WHERE addr = flows.src)
    OR src_asn_name IS NOT (SELECT name FROM asn_fill WHERE addr = flows.src))
  AND flow_start_ms >= ? AND flow_start_ms < ?
