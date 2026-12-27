INSERT INTO exporters (
  exporter, domain, version, last_seen_ms,
  packets, flows, malformed, missing_template,
  gap_flows, gap_packets, gap_records
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (exporter, domain, version) DO UPDATE SET
  packets = packets + excluded.packets,
  flows = flows + excluded.flows,
  malformed = malformed + excluded.malformed,
  missing_template = missing_template + excluded.missing_template,
  gap_flows = gap_flows + excluded.gap_flows,
  gap_packets = gap_packets + excluded.gap_packets,
  gap_records = gap_records + excluded.gap_records,
  last_seen_ms = max(last_seen_ms, excluded.last_seen_ms)
