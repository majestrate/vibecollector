SELECT exporter, domain, version, last_seen_ms,
  packets, flows, malformed, missing_template, gap_flows, gap_packets, gap_records
FROM exporters ORDER BY last_seen_ms DESC, exporter, domain, version
