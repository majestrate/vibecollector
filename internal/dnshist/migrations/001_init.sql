-- +goose Up
CREATE TABLE capture_session (
  id INTEGER PRIMARY KEY,
  started_at TEXT NOT NULL,
  ended_at TEXT,
  filter TEXT NOT NULL DEFAULT 'port 53',
  snaplen INTEGER NOT NULL DEFAULT 0,
  packets_captured INTEGER NOT NULL DEFAULT 0,
  packets_dropped INTEGER NOT NULL DEFAULT 0,
  parse_failures INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE dns_message (
  id INTEGER PRIMARY KEY,
  session_id INTEGER NOT NULL REFERENCES capture_session(id),
  ts TEXT NOT NULL,
  iface TEXT NOT NULL,
  ip_version INTEGER NOT NULL,
  proto TEXT NOT NULL,
  src_addr TEXT NOT NULL,
  src_port INTEGER NOT NULL,
  dst_addr TEXT NOT NULL,
  dst_port INTEGER NOT NULL,
  dns_id INTEGER NOT NULL,
  qr INTEGER NOT NULL,
  opcode INTEGER NOT NULL,
  rcode INTEGER,
  aa INTEGER NOT NULL DEFAULT 0,
  tc INTEGER NOT NULL DEFAULT 0,
  rd INTEGER NOT NULL DEFAULT 0,
  ra INTEGER NOT NULL DEFAULT 0,
  ad INTEGER NOT NULL DEFAULT 0,
  cd INTEGER NOT NULL DEFAULT 0,
  qdcount INTEGER NOT NULL,
  ancount INTEGER NOT NULL,
  nscount INTEGER NOT NULL,
  arcount INTEGER NOT NULL,
  edns_udp_size INTEGER,
  dnssec_ok INTEGER,
  query_message_id INTEGER REFERENCES dns_message(id),
  payload BLOB
);
CREATE TABLE dns_question (
  id INTEGER PRIMARY KEY,
  message_id INTEGER NOT NULL REFERENCES dns_message(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  qtype INTEGER NOT NULL,
  qtype_name TEXT NOT NULL,
  qclass INTEGER NOT NULL
);
CREATE TABLE dns_record (
  id INTEGER PRIMARY KEY,
  message_id INTEGER NOT NULL REFERENCES dns_message(id) ON DELETE CASCADE,
  section TEXT NOT NULL,
  name TEXT NOT NULL,
  rtype INTEGER NOT NULL,
  rtype_name TEXT NOT NULL,
  rclass INTEGER NOT NULL,
  ttl INTEGER NOT NULL,
  rdata TEXT NOT NULL
);
CREATE TABLE dns_addr (
  id INTEGER PRIMARY KEY,
  record_id INTEGER NOT NULL UNIQUE REFERENCES dns_record(id) ON DELETE CASCADE,
  message_id INTEGER NOT NULL REFERENCES dns_message(id) ON DELETE CASCADE,
  section TEXT NOT NULL,
  name TEXT NOT NULL,
  rtype INTEGER NOT NULL,
  family INTEGER NOT NULL,
  addr TEXT NOT NULL,
  addr_blob BLOB NOT NULL,
  ttl INTEGER NOT NULL
);
CREATE TABLE parse_failure (
  id INTEGER PRIMARY KEY,
  session_id INTEGER NOT NULL REFERENCES capture_session(id),
  ts TEXT NOT NULL,
  iface TEXT NOT NULL,
  proto TEXT,
  src_addr TEXT,
  src_port INTEGER,
  dst_addr TEXT,
  dst_port INTEGER,
  reason TEXT NOT NULL,
  payload BLOB
);
CREATE INDEX dns_message_ts ON dns_message(ts);
CREATE INDEX dns_message_dns_id ON dns_message(dns_id, qr);
CREATE INDEX dns_message_tuple ON dns_message(src_addr, src_port, dst_addr, dst_port);
CREATE INDEX dns_message_iface_ts ON dns_message(iface, ts);
CREATE INDEX dns_message_qr_ts ON dns_message(qr, ts);
CREATE INDEX dns_question_name ON dns_question(name);
CREATE INDEX dns_record_name ON dns_record(name);
CREATE INDEX dns_addr_family_blob ON dns_addr(family, addr_blob);
CREATE INDEX dns_addr_message ON dns_addr(message_id);
CREATE INDEX dns_addr_name ON dns_addr(name);

-- +goose Down
-- Forward-only. Restore a backup taken before this version.
