SELECT addr FROM (
  SELECT src AS addr FROM flows WHERE src_asn_outcome IN ('not_configured','no_data','error') AND flow_start_ms >= ? AND flow_start_ms < ?
  UNION
  SELECT dst AS addr FROM flows WHERE dst_asn_outcome IN ('not_configured','no_data','error') AND flow_start_ms >= ? AND flow_start_ms < ?
) ORDER BY addr
