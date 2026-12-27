INSERT INTO traffic_1m (
  bucket_ms, exporter, ip_proto, sampled, packets, octets, flows
) VALUES (?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (bucket_ms, exporter, ip_proto, sampled) DO UPDATE SET
  packets = packets + excluded.packets,
  octets = octets + excluded.octets,
  flows = flows + excluded.flows
