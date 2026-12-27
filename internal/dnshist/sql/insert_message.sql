INSERT INTO dns_message (
  session_id, ts, iface, ip_version, proto, src_addr, src_port, dst_addr, dst_port,
  dns_id, qr, opcode, rcode, aa, tc, rd, ra, ad, cd, qdcount, ancount, nscount, arcount,
  edns_udp_size, dnssec_ok, query_message_id, payload
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
