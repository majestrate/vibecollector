import { useEffect, useState, type FormEvent, type ReactElement } from "react";
import { formatInZone, useFilters } from "../filters";
import { getJSON } from "../geo/fetch";
import { geoText } from "../geoip";
import { asText, QueryBody, useGET, useRefresh } from "../query";

type Tab = "messages" | "names" | "clients" | "addrs" | "failures" | "sessions";

interface MessageRow {
  id: number | string;
  ts: string;
  iface: string;
  proto: string;
  src: string;
  sport: number | string;
  dst: string;
  dport: number | string;
  dns_id: number | string;
  qr: string;
  rcode?: string | null;
  qname: string;
  qtype: string;
  query_message_id?: number | string | null;
  src_geo?: string;
  src_country?: string;
  src_region?: string;
  src_city?: string;
  src_lat?: number;
  src_lon?: number;
  dst_geo?: string;
  dst_country?: string;
  dst_region?: string;
  dst_city?: string;
  dst_lat?: number;
  dst_lon?: number;
}

interface MessagePage {
  messages: MessageRow[];
  next_cursor?: string;
}

interface NameCount {
  name: string;
  qtype: string;
  queries: number | string;
  nxdomain: number | string;
  last_seen: string;
}

interface NameEvent {
  ts: string;
  iface: string;
  qr: string;
  qtype?: string;
  rcode?: string | null;
  src: string;
  answers?: string[];
  message_id: number | string;
  src_geo?: string;
  src_country?: string;
  src_region?: string;
  src_city?: string;
  src_lat?: number;
  src_lon?: number;
}

interface ClientCount {
  addr: string;
  queries: number | string;
  last_seen: string;
  geo?: string;
  country?: string;
  region?: string;
  city?: string;
  lat?: number;
  lon?: number;
}

interface FailureRow {
  id: number | string;
  ts: string;
  iface: string;
  reason: string;
  src: string;
  dst: string;
  src_geo?: string;
  src_country?: string;
  src_region?: string;
  src_city?: string;
  src_lat?: number;
  src_lon?: number;
  dst_geo?: string;
  dst_country?: string;
  dst_region?: string;
  dst_city?: string;
  dst_lat?: number;
  dst_lon?: number;
}

interface AddrRow {
  id: number | string;
  ts: string;
  iface: string;
  message_id: number | string;
  qname: string;
  name: string;
  rtype: string;
  ttl: number | string;
  addr: string;
  rcode?: string | null;
  geo?: string;
  country?: string;
  region?: string;
  city?: string;
  lat?: number;
  lon?: number;
}

interface SessionRow {
  id: number | string;
  started_at: string;
  ended_at?: string | null;
  filter: string;
  packets_captured: number | string;
  packets_dropped: number | string;
  parse_failures: number | string;
}

interface QuestionJSON {
  name: string;
  qtype: string;
  qclass: number | string;
}

interface RecordJSON {
  name: string;
  rtype: string;
  ttl: number | string;
  rdata: string;
  geo?: string;
  country?: string;
  region?: string;
  city?: string;
  lat?: number;
  lon?: number;
}

interface MessageDetail {
  id: number | string;
  ts: string;
  iface: string;
  proto: string;
  src: string;
  sport: number | string;
  dst: string;
  dport: number | string;
  dns_id: number | string;
  qr: string;
  rcode?: string | null;
  query_message_id?: number | string | null;
  questions: QuestionJSON[];
  answers: RecordJSON[];
  authority: RecordJSON[];
  additional: RecordJSON[];
  src_geo?: string;
  src_country?: string;
  src_region?: string;
  src_city?: string;
  src_lat?: number;
  src_lon?: number;
  dst_geo?: string;
  dst_country?: string;
  dst_region?: string;
  dst_city?: string;
  dst_lat?: number;
  dst_lon?: number;
}

interface Draft {
  name: string;
  qtype: string;
  qr: string;
  proto: string;
  iface: string;
  rcode: string;
  src: string;
  dst: string;
  cidr: string;
  section: string;
}

const EMPTY_DRAFT: Draft = {
  name: "",
  qtype: "",
  qr: "",
  proto: "",
  iface: "",
  rcode: "",
  src: "",
  dst: "",
  cidr: "",
  section: "answer",
};

/**
 * DNSView shows captured DNS history for the shared time range.
 * Flow filters on the shell are not sent. DNS filters stay on this page.
 * A missing dns.database is shown as not configured.
 */
export function DNSView(): ReactElement {
  const { filters } = useFilters();
  const [tab, setTab] = useState<Tab>("messages");
  const [draft, setDraft] = useState<Draft>(EMPTY_DRAFT);
  const [applied, setApplied] = useState<Draft>(EMPTY_DRAFT);
  const rangeKey = `${filters.start}|${filters.end}|${filters.tz}`;
  const cursorScope = `${rangeKey}|${tab}`;
  const [cursorState, setCursorState] = useState<{ scope: string; value: string }>({ scope: cursorScope, value: "" });
  const cursor = cursorState.scope === cursorScope ? cursorState.value : "";
  const setCursor = (value: string): void => setCursorState({ scope: cursorScope, value });
  const [selectedID, setSelectedID] = useState("");
  const [selectedName, setSelectedName] = useState("");

  function apply(event: FormEvent): void {
    event.preventDefault();
    setApplied({
      name: draft.name.trim(),
      qtype: draft.qtype.trim(),
      qr: draft.qr,
      proto: draft.proto,
      iface: draft.iface.trim(),
      rcode: draft.rcode.trim(),
      src: draft.src.trim(),
      dst: draft.dst.trim(),
      cidr: draft.cidr.trim(),
      section: draft.section,
    });
    setCursor("");
    setSelectedID("");
  }

  function clear(): void {
    setDraft(EMPTY_DRAFT);
    setApplied(EMPTY_DRAFT);
    setCursor("");
    setSelectedID("");
    setSelectedName("");
  }

  return (
    <section>
      <h1>DNS</h1>
      <p className="note">Captured queries and responses for the shared time range. Flow filters are not applied here.</p>
      <div className="row">
        {(
          [
            ["messages", "Messages"],
            ["names", "Names"],
            ["clients", "Clients"],
            ["addrs", "Addresses"],
            ["failures", "Failures"],
            ["sessions", "Sessions"],
          ] as const
        ).map(([id, label]) => (
          <button
            key={id}
            type="button"
            className={tab === id ? "on" : ""}
            onClick={() => {
              setTab(id);
              setCursor("");
            }}
          >
            {label}
          </button>
        ))}
      </div>
      {tab !== "sessions" ? (
        <form className="row" onSubmit={apply}>
          {tab === "messages" || tab === "names" || tab === "addrs" ? (
            <label>
              Name
              <input value={draft.name} onChange={(e) => setDraft({ ...draft, name: e.target.value })} />
            </label>
          ) : null}
          {tab === "messages" || tab === "names" ? (
            <label>
              Type
              <input value={draft.qtype} onChange={(e) => setDraft({ ...draft, qtype: e.target.value })} placeholder="A" />
            </label>
          ) : null}
          {tab === "messages" ? (
            <>
              <label>
                Query or response
                <select value={draft.qr} onChange={(e) => setDraft({ ...draft, qr: e.target.value })}>
                  <option value="">any</option>
                  <option value="query">query</option>
                  <option value="response">response</option>
                </select>
              </label>
              <label>
                Protocol
                <select value={draft.proto} onChange={(e) => setDraft({ ...draft, proto: e.target.value })}>
                  <option value="">any</option>
                  <option value="udp">udp</option>
                  <option value="tcp">tcp</option>
                </select>
              </label>
              <label>
                RCODE
                <input value={draft.rcode} onChange={(e) => setDraft({ ...draft, rcode: e.target.value })} placeholder="NXDOMAIN" />
              </label>
              <label>
                Source
                <input value={draft.src} onChange={(e) => setDraft({ ...draft, src: e.target.value })} />
              </label>
              <label>
                Destination
                <input value={draft.dst} onChange={(e) => setDraft({ ...draft, dst: e.target.value })} />
              </label>
            </>
          ) : null}
          {tab === "addrs" ? (
            <>
              <label>
                CIDR
                <input value={draft.cidr} onChange={(e) => setDraft({ ...draft, cidr: e.target.value })} placeholder="192.0.2.0/24" />
              </label>
              <label>
                Section
                <select value={draft.section} onChange={(e) => setDraft({ ...draft, section: e.target.value })}>
                  <option value="answer">answer</option>
                  <option value="authority">authority</option>
                  <option value="additional">additional</option>
                  <option value="any">any</option>
                </select>
              </label>
            </>
          ) : null}
          <label>
            Interface
            <input value={draft.iface} onChange={(e) => setDraft({ ...draft, iface: e.target.value })} />
          </label>
          <button type="submit">Apply</button>
          <button type="button" onClick={clear}>
            Clear
          </button>
        </form>
      ) : null}
      {tab === "messages" ? (
        <MessagesTab
          applied={applied}
          cursor={cursor}
          tz={filters.tz}
          selectedID={selectedID}
          onSelect={setSelectedID}
          onCursor={setCursor}
        />
      ) : null}
      {tab === "names" ? (
        <NamesTab applied={applied} tz={filters.tz} selectedName={selectedName} onSelect={setSelectedName} />
      ) : null}
      {tab === "clients" ? <ClientsTab applied={applied} tz={filters.tz} /> : null}
      {tab === "addrs" ? (
        <AddrsTab applied={applied} cursor={cursor} tz={filters.tz} onSelect={setSelectedID} onCursor={setCursor} />
      ) : null}
      {tab === "failures" ? <FailuresTab applied={applied} cursor={cursor} tz={filters.tz} onCursor={setCursor} /> : null}
      {tab === "sessions" ? <SessionsTab tz={filters.tz} /> : null}
      {selectedID && tab === "addrs" ? <MessageDetailPanel id={selectedID} tz={filters.tz} /> : null}
    </section>
  );
}

function MessagesTab({
  applied,
  cursor,
  tz,
  selectedID,
  onSelect,
  onCursor,
}: {
  applied: Draft;
  cursor: string;
  tz: string;
  selectedID: string;
  onSelect: (id: string) => void;
  onCursor: (cursor: string) => void;
}): ReactElement {
  const query = useGET<MessagePage>(
    "/dns/messages",
    {
      name: applied.name || undefined,
      qtype: applied.qtype || undefined,
      qr: applied.qr || undefined,
      proto: applied.proto || undefined,
      iface: applied.iface || undefined,
      rcode: applied.rcode || undefined,
      src: applied.src || undefined,
      dst: applied.dst || undefined,
      limit: "100",
      cursor: cursor || undefined,
    },
    { rangeOnly: true },
  );
  const rows = query.data?.messages ?? [];
  return (
    <>
      <QueryBody loading={query.loading} error={query.error}>
        {rows.length === 0 ? <p>No DNS messages in this range.</p> : null}
        {rows.length > 0 ? (
          <table>
            <thead>
              <tr>
                <th>Time</th>
                <th>Iface</th>
                <th>Proto</th>
                <th>Source</th>
                <th>Source GeoIP</th>
                <th>Destination</th>
                <th>Destination GeoIP</th>
                <th>QR</th>
                <th>Name</th>
                <th>Type</th>
                <th>RCODE</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((row) => (
                <tr key={asText(row.id)}>
                  <td>
                    <button type="button" onClick={() => onSelect(asText(row.id))}>
                      {wall(row.ts, tz)}
                    </button>
                  </td>
                  <td>{row.iface}</td>
                  <td>{row.proto}</td>
                  <td>
                    {row.src}:{asText(row.sport)}
                  </td>
                  <td>{geoText(row.src_geo, row.src_country, row.src_region, row.src_city, row.src_lat, row.src_lon)}</td>
                  <td>
                    {row.dst}:{asText(row.dport)}
                  </td>
                  <td>{geoText(row.dst_geo, row.dst_country, row.dst_region, row.dst_city, row.dst_lat, row.dst_lon)}</td>
                  <td>{row.qr}</td>
                  <td>{row.qname}</td>
                  <td>{row.qtype}</td>
                  <td>{row.rcode ?? ""}</td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : null}
        <div className="row">
          <button type="button" onClick={() => onCursor("")} disabled={!cursor}>
            First page
          </button>
          <button
            type="button"
            onClick={() => onCursor(query.data?.next_cursor ?? "")}
            disabled={!query.data?.next_cursor}
          >
            Next
          </button>
        </div>
      </QueryBody>
      {selectedID ? <MessageDetailPanel id={selectedID} tz={tz} /> : null}
    </>
  );
}

function NamesTab({
  applied,
  tz,
  selectedName,
  onSelect,
}: {
  applied: Draft;
  tz: string;
  selectedName: string;
  onSelect: (name: string) => void;
}): ReactElement {
  const query = useGET<{ names: NameCount[] }>(
    "/dns/names",
    { qtype: applied.qtype || undefined, iface: applied.iface || undefined, limit: "100" },
    { rangeOnly: true },
  );
  const needle = applied.name.toLowerCase();
  const rows = (query.data?.names ?? []).filter((row) => !needle || row.name.includes(needle));
  return (
    <>
      <QueryBody loading={query.loading} error={query.error}>
        {rows.length === 0 ? <p>No DNS names in this range.</p> : null}
        {rows.length > 0 ? (
          <table>
            <thead>
              <tr>
                <th>Name</th>
                <th>Type</th>
                <th>Queries</th>
                <th>NXDOMAIN</th>
                <th>Last seen</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((row) => (
                <tr key={`${row.name}-${row.qtype}`}>
                  <td>
                    <button type="button" onClick={() => onSelect(row.name)}>
                      {row.name}
                    </button>
                  </td>
                  <td>{row.qtype}</td>
                  <td>{asText(row.queries)}</td>
                  <td>{asText(row.nxdomain)}</td>
                  <td>{wall(row.last_seen, tz)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : null}
      </QueryBody>
      {selectedName ? <NameHistory name={selectedName} tz={tz} /> : null}
    </>
  );
}

function NameHistory({ name, tz }: { name: string; tz: string }): ReactElement {
  const query = useGET<{ name: string; events: NameEvent[] }>(
    "/dns/names",
    { name, limit: "100" },
    { rangeOnly: true },
  );
  const rows = query.data?.events ?? [];
  return (
    <>
      <h2>{name}</h2>
      <QueryBody loading={query.loading} error={query.error}>
        {rows.length === 0 ? <p>No events for this name.</p> : null}
        {rows.length > 0 ? (
          <table>
            <thead>
              <tr>
                <th>Time</th>
                <th>Iface</th>
                <th>QR</th>
                <th>Type</th>
                <th>RCODE</th>
                <th>Source</th>
                <th>Source GeoIP</th>
                <th>Answers</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((row) => (
                <tr key={asText(row.message_id)}>
                  <td>{wall(row.ts, tz)}</td>
                  <td>{row.iface}</td>
                  <td>{row.qr}</td>
                  <td>{row.qtype ?? ""}</td>
                  <td>{row.rcode ?? ""}</td>
                  <td>{row.src}</td>
                  <td>{geoText(row.src_geo, row.src_country, row.src_region, row.src_city, row.src_lat, row.src_lon)}</td>
                  <td>{(row.answers ?? []).join(", ")}</td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : null}
      </QueryBody>
    </>
  );
}

function ClientsTab({ applied, tz }: { applied: Draft; tz: string }): ReactElement {
  const query = useGET<{ clients: ClientCount[] }>(
    "/dns/clients",
    { iface: applied.iface || undefined, limit: "100" },
    { rangeOnly: true },
  );
  const rows = query.data?.clients ?? [];
  return (
    <QueryBody loading={query.loading} error={query.error}>
      {rows.length === 0 ? <p>No DNS clients in this range.</p> : null}
      {rows.length > 0 ? (
        <table>
          <thead>
            <tr>
              <th>Client</th>
              <th>GeoIP</th>
              <th>Queries</th>
              <th>Last seen</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => (
              <tr key={row.addr}>
                <td>{row.addr}</td>
                <td>{geoText(row.geo, row.country, row.region, row.city, row.lat, row.lon)}</td>
                <td>{asText(row.queries)}</td>
                <td>{wall(row.last_seen, tz)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : null}
    </QueryBody>
  );
}

function AddrsTab({
  applied,
  cursor,
  tz,
  onSelect,
  onCursor,
}: {
  applied: Draft;
  cursor: string;
  tz: string;
  onSelect: (id: string) => void;
  onCursor: (cursor: string) => void;
}): ReactElement {
  const query = useGET<{ addrs: AddrRow[]; next_cursor?: string; cidr?: string; qtype?: string }>(
    "/dns/addrs",
    {
      cidr: applied.cidr || undefined,
      name: applied.name || undefined,
      iface: applied.iface || undefined,
      section: applied.section || undefined,
      limit: "100",
      cursor: cursor || undefined,
    },
    { rangeOnly: true, enabled: applied.cidr !== "" },
  );
  if (!applied.cidr) {
    return <p className="note">Enter a CIDR or host address, then Apply. An IPv4 prefix returns A records. An IPv6 prefix returns AAAA records.</p>;
  }
  const rows = query.data?.addrs ?? [];
  return (
    <QueryBody loading={query.loading} error={query.error}>
      {query.data?.cidr ? (
        <p className="note">
          {query.data.cidr} {query.data.qtype ?? ""}
        </p>
      ) : null}
      {rows.length === 0 ? <p>No addresses in this prefix.</p> : null}
      {rows.length > 0 ? (
        <table>
          <thead>
            <tr>
              <th>Time</th>
              <th>Iface</th>
              <th>Query</th>
              <th>Name</th>
              <th>Type</th>
              <th>Address</th>
              <th>GeoIP</th>
              <th>TTL</th>
              <th>RCODE</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => (
              <tr key={asText(row.id)}>
                <td>
                  <button type="button" onClick={() => onSelect(asText(row.message_id))}>
                    {wall(row.ts, tz)}
                  </button>
                </td>
                <td>{row.iface}</td>
                <td>{row.qname}</td>
                <td>{row.name}</td>
                <td>{row.rtype}</td>
                <td>{row.addr}</td>
                <td>{geoText(row.geo, row.country, row.region, row.city, row.lat, row.lon)}</td>
                <td>{asText(row.ttl)}</td>
                <td>{row.rcode ?? ""}</td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : null}
      <div className="row">
        <button type="button" onClick={() => onCursor("")} disabled={!cursor}>
          First page
        </button>
        <button type="button" onClick={() => onCursor(query.data?.next_cursor ?? "")} disabled={!query.data?.next_cursor}>
          Next
        </button>
      </div>
    </QueryBody>
  );
}

function FailuresTab({
  applied,
  cursor,
  tz,
  onCursor,
}: {
  applied: Draft;
  cursor: string;
  tz: string;
  onCursor: (cursor: string) => void;
}): ReactElement {
  const query = useGET<{ failures: FailureRow[]; next_cursor?: string }>(
    "/dns/failures",
    { iface: applied.iface || undefined, limit: "100", cursor: cursor || undefined },
    { rangeOnly: true },
  );
  const rows = query.data?.failures ?? [];
  return (
    <QueryBody loading={query.loading} error={query.error}>
      {rows.length === 0 ? <p>No parse failures in this range.</p> : null}
      {rows.length > 0 ? (
        <table>
          <thead>
            <tr>
              <th>Time</th>
              <th>Iface</th>
              <th>Source</th>
              <th>Source GeoIP</th>
              <th>Destination</th>
              <th>Destination GeoIP</th>
              <th>Reason</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => (
              <tr key={asText(row.id)}>
                <td>{wall(row.ts, tz)}</td>
                <td>{row.iface}</td>
                <td>{row.src}</td>
                <td>{geoText(row.src_geo, row.src_country, row.src_region, row.src_city, row.src_lat, row.src_lon)}</td>
                <td>{row.dst}</td>
                <td>{geoText(row.dst_geo, row.dst_country, row.dst_region, row.dst_city, row.dst_lat, row.dst_lon)}</td>
                <td>{row.reason}</td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : null}
      <div className="row">
        <button type="button" onClick={() => onCursor("")} disabled={!cursor}>
          First page
        </button>
        <button type="button" onClick={() => onCursor(query.data?.next_cursor ?? "")} disabled={!query.data?.next_cursor}>
          Next
        </button>
      </div>
    </QueryBody>
  );
}

function SessionsTab({ tz }: { tz: string }): ReactElement {
  const query = useGET<{ sessions: SessionRow[] }>("/dns/sessions", { limit: "50" }, { rangeOnly: true });
  const rows = query.data?.sessions ?? [];
  return (
    <QueryBody loading={query.loading} error={query.error}>
      {rows.length === 0 ? <p>No capture sessions yet.</p> : null}
      {rows.length > 0 ? (
        <table>
          <thead>
            <tr>
              <th>Started</th>
              <th>Ended</th>
              <th>Filter</th>
              <th>Captured</th>
              <th>Dropped</th>
              <th>Parse failures</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => (
              <tr key={asText(row.id)}>
                <td>{wall(row.started_at, tz)}</td>
                <td>{row.ended_at ? wall(row.ended_at, tz) : ""}</td>
                <td>{row.filter}</td>
                <td>{asText(row.packets_captured)}</td>
                <td>{asText(row.packets_dropped)}</td>
                <td>{asText(row.parse_failures)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : null}
    </QueryBody>
  );
}

function MessageDetailPanel({ id, tz }: { id: string; tz: string }): ReactElement {
  const { filters } = useFilters();
  const rev = useRefresh();
  const [detail, setDetail] = useState<MessageDetail | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [loading, setLoading] = useState(true);
  useEffect(() => {
    let cancel = false;
    setLoading(true);
    setDetail(null);
    setError(null);
    getJSON<MessageDetail>(`/dns/messages/${encodeURIComponent(id)}`)
      .then((body) => {
        if (cancel) return;
        setDetail(body);
        setLoading(false);
      })
      .catch((err: unknown) => {
        if (cancel) return;
        setError(err);
        setLoading(false);
      });
    return () => {
      cancel = true;
    };
  }, [id, rev, filters.start, filters.end]);
  return (
    <>
      <h2>Message {id}</h2>
      <QueryBody loading={loading} error={error}>
        {detail ? (
          <>
            <p className="note">
              {wall(detail.ts, tz)} {detail.iface} {detail.proto} {detail.src}:{asText(detail.sport)}
              {geoSuffix(detail.src_geo, detail.src_country, detail.src_region, detail.src_city, detail.src_lat, detail.src_lon)} → {detail.dst}:
              {asText(detail.dport)}
              {geoSuffix(detail.dst_geo, detail.dst_country, detail.dst_region, detail.dst_city, detail.dst_lat, detail.dst_lon)} {detail.qr} id {asText(detail.dns_id)}
              {detail.rcode ? ` ${detail.rcode}` : ""}
              {detail.query_message_id ? ` query ${asText(detail.query_message_id)}` : ""}
            </p>
            <RecordTable title="Questions" rows={detail.questions.map((q) => ({ name: q.name, rtype: q.qtype, ttl: "", rdata: asText(q.qclass), geo: "" }))} />
            <RecordTable title="Answers" rows={detail.answers.map(recordRow)} />
            <RecordTable title="Authority" rows={detail.authority.map(recordRow)} />
            <RecordTable title="Additional" rows={detail.additional.map(recordRow)} />
          </>
        ) : null}
      </QueryBody>
    </>
  );
}

function RecordTable({
  title,
  rows,
}: {
  title: string;
  rows: { name: string; rtype: string; ttl: number | string; rdata: string; geo: string }[];
}): ReactElement | null {
  if (rows.length === 0) return null;
  return (
    <>
      <h3>{title}</h3>
      <table>
        <thead>
          <tr>
            <th>Name</th>
            <th>Type</th>
            <th>TTL</th>
            <th>Data</th>
            <th>GeoIP</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((row, i) => (
            <tr key={`${row.name}-${row.rtype}-${i}`}>
              <td>{row.name}</td>
              <td>{row.rtype}</td>
              <td>{asText(row.ttl)}</td>
              <td>{row.rdata}</td>
              <td>{row.geo}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </>
  );
}

function recordRow(row: RecordJSON): { name: string; rtype: string; ttl: number | string; rdata: string; geo: string } {
  return {
    name: row.name,
    rtype: row.rtype,
    ttl: row.ttl,
    rdata: row.rdata,
    geo: geoText(row.geo, row.country, row.region, row.city, row.lat, row.lon),
  };
}

function geoSuffix(
  outcome: string | undefined,
  country: string | undefined,
  region: string | undefined,
  city: string | undefined,
  lat: number | undefined,
  lon: number | undefined,
): string {
  const text = geoText(outcome, country, region, city, lat, lon);
  return text ? ` ${text}` : "";
}

function wall(utc: string, tz: string): string {
  try {
    return formatInZone(utc, tz);
  } catch {
    return utc;
  }
}
