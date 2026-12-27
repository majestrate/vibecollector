SELECT addr FROM (
  SELECT src AS addr FROM flows WHERE src_asn_outcome IN ('not_configured','no_data','error')
  UNION
  SELECT dst AS addr FROM flows WHERE dst_asn_outcome IN ('not_configured','no_data','error')
) ORDER BY addr
