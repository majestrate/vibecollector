SELECT id, ts, iface, proto, src_addr, src_port, dst_addr, dst_port, dns_id, qr, opcode, rcode, aa, tc, rd, ra, ad, cd, query_message_id, payload
FROM dns_message
WHERE id = ?
