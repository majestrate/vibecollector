INSERT INTO asn_1m (
  bucket_ms, asn, direction, from_export, packets, octets, flows
) VALUES (?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (bucket_ms, asn, direction, from_export) DO UPDATE SET
  packets = packets + excluded.packets,
  octets = octets + excluded.octets,
  flows = flows + excluded.flows
