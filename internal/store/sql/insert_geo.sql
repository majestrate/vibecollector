INSERT INTO geo_country_5m (
  bucket_ms, country, packets, octets, flows
) VALUES (?, ?, ?, ?, ?)
ON CONFLICT (bucket_ms, country) DO UPDATE SET
  packets = packets + excluded.packets,
  octets = octets + excluded.octets,
  flows = flows + excluded.flows
