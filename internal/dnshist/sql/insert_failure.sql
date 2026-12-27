INSERT INTO parse_failure (
  session_id, ts, iface, proto, src_addr, src_port, dst_addr, dst_port, reason, payload
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
