import { useState, type ReactElement } from "react";
import { storeASNBackfill, storedASNText, useASNBackfill, type ASNHit } from "../asn";
import { geoText, storeGeoIPBackfill } from "../geoip";
import { useFilters } from "../filters";
import { formatInZone } from "../filters";
import { protocolText, serviceLabel, useFlowLabels } from "../netdb";
import { portText } from "../ports";
import { addressScope } from "../scope";
import { asText, bumpQueries, QueryBody, useGET } from "../query";

const EMPTY_FLOWS: FlowRow[] = [];

interface FlowRow {
  id: number | string;
  start: string;
  src: string;
  dst: string;
  src_scope?: string;
  dst_scope?: string;
  src_asn?: string;
  dst_asn?: string;
  src_geo?: string;
  dst_geo?: string;
  src_country?: string;
  src_region?: string;
  src_city?: string;
  src_lat?: number;
  src_lon?: number;
  dst_country?: string;
  dst_region?: string;
  dst_city?: string;
  dst_lat?: number;
  dst_lon?: number;
  src_asn_number?: number;
  src_asn_name?: string;
  dst_asn_number?: number;
  dst_asn_name?: string;
  src_port?: number | null;
  dst_port?: number | null;
  proto?: number | null;
  packets: string;
  octets: string;
  counter_semantics: string;
  octet_semantics: string;
  flow_direction?: number | null;
  sampled: boolean;
  sampling_interval?: number | string | null;
  clock_clamped: boolean;
  exporter: string;
}

interface FlowPage {
  raw_available_from: string;
  truncated: boolean;
  flows: FlowRow[];
  next_cursor?: string;
}

/**
 * FlowsView is the keyset flow table for the shared filter set.
 * It pages 100 rows at a time. It does not keep a second copy of the range.
 * Protocol and service names come from the signed-in client's lookup API.
 * An endpoint whose ASN outcome is still missing is labeled from GET /asn.
 * Store missing ASN writes those outcomes onto the flows in the current range.
 */
export function FlowsView(): ReactElement {
  const { filters } = useFilters();
  const filterKey = JSON.stringify(filters);
  const [stack, setStack] = useState({ key: filterKey, cursors: [""], page: 0 });
  const pageState = stack.key === filterKey ? stack : { key: filterKey, cursors: [""], page: 0 };
  const cursor = pageState.cursors[pageState.page] ?? "";
  const [showEstimate, setShowEstimate] = useState(false);
  const query = useGET<FlowPage>("/flows", { limit: "100", cursor: cursor || undefined });
  const flows = query.data?.flows ?? EMPTY_FLOWS;
  const labels = useFlowLabels(flows);
  const asnLabels = useASNBackfill(flows);
  const [backfillNote, setBackfillNote] = useState("");
  const [backfillBusy, setBackfillBusy] = useState(false);
  const [geoNote, setGeoNote] = useState("");
  const [geoBusy, setGeoBusy] = useState(false);

  async function storeMissingGeo(): Promise<void> {
    setGeoBusy(true);
    try {
      const result = await storeGeoIPBackfill(filters.start, filters.end);
      setGeoNote(result.message);
      if (result.ok) bumpQueries();
    } catch {
      setGeoNote("GeoIP backfill failed.");
    } finally {
      setGeoBusy(false);
    }
  }

  async function storeMissing(): Promise<void> {
    setBackfillBusy(true);
    try {
      const result = await storeASNBackfill(filters.start, filters.end);
      setBackfillNote(result.message);
      if (result.ok) bumpQueries();
    } catch {
      setBackfillNote("ASN backfill failed.");
    } finally {
      setBackfillBusy(false);
    }
  }

  function goNext(): void {
    const next = query.data?.next_cursor;
    if (!next) return;
    const cursors = pageState.cursors.slice(0, pageState.page + 1);
    cursors.push(next);
    setStack({ key: filterKey, cursors, page: pageState.page + 1 });
  }

  function goPrev(): void {
    if (pageState.page === 0) return;
    setStack({ key: filterKey, cursors: pageState.cursors, page: pageState.page - 1 });
  }

  return (
    <section>
      <h1>Flows</h1>
      <div className="row">
        <label>
          <input type="checkbox" checked={showEstimate} onChange={(e) => setShowEstimate(e.target.checked)} /> Show estimate
        </label>
        <button type="button" onClick={() => void storeMissing()} disabled={backfillBusy}>
          Store missing ASN
        </button>
        <button type="button" onClick={() => void storeMissingGeo()} disabled={geoBusy}>
          Store missing GeoIP
        </button>
      </div>
      {backfillNote ? <p className="note">{backfillNote}</p> : null}
      {geoNote ? <p className="note">{geoNote}</p> : null}
      <QueryBody loading={query.loading} error={query.error}>
        {query.data?.truncated ? <p>raw_available_from {query.data.raw_available_from}</p> : null}
        <table>
          <thead>
            <tr>
              <th>Start</th>
              <th>Source</th>
              <th>Destination</th>
              <th>Ports</th>
              <th>Proto</th>
              <th>Packets</th>
              <th>Octets</th>
              {showEstimate ? <th>estimated, not stored</th> : null}
              <th>Exporter</th>
              <th>Badges</th>
            </tr>
          </thead>
          <tbody>
            {flows.map((flow) => {
              const protoName = flow.proto == null ? undefined : labels.protocols.get(flow.proto);
              return (
                <tr key={String(flow.id)}>
                  <td>{wall(flow.start, filters.tz)}</td>
                  <td>
                    <Address addr={flow.src} scope={flow.src_scope} asn={endpointASN(flow.src_asn, flow.src_asn_number, flow.src_asn_name, asnLabels.get(flow.src))} geo={geoText(flow.src_geo, flow.src_country, flow.src_region, flow.src_city, flow.src_lat, flow.src_lon)} />
                  </td>
                  <td>
                    <Address addr={flow.dst} scope={flow.dst_scope} asn={endpointASN(flow.dst_asn, flow.dst_asn_number, flow.dst_asn_name, asnLabels.get(flow.dst))} geo={geoText(flow.dst_geo, flow.dst_country, flow.dst_region, flow.dst_city, flow.dst_lat, flow.dst_lon)} />
                  </td>
                  <td>
                    {portText(
                      flow.proto,
                      flow.src_port,
                      flow.dst_port,
                      serviceLabel(labels, flow.src_port, protoName),
                      serviceLabel(labels, flow.dst_port, protoName),
                    )}
                  </td>
                  <td>{protocolText(flow.proto, protoName)}</td>
                  <td>{asText(flow.packets)}</td>
                  <td>{asText(flow.octets)}</td>
                  {showEstimate ? <td>{estimate(flow)}</td> : null}
                  <td>{flow.exporter}</td>
                  <td>
                    <Badges flow={flow} />
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {query.data && query.data.flows.length === 0 ? <p>No flows in this range.</p> : null}
        <div className="row">
          <button type="button" onClick={goPrev} disabled={pageState.page === 0}>
            Previous
          </button>
          <span>Page {pageState.page + 1}</span>
          <button type="button" onClick={goNext} disabled={!query.data?.next_cursor}>
            Next
          </button>
        </div>
      </QueryBody>
    </section>
  );
}

/**
 * Address shows one endpoint, its scope when it is not global, and its ASN when known.
 * addr is the IP. scope is src_scope or dst_scope from the flow.
 * asn is the stored number or the number from GET /asn.
 * An address inside 200::/7 is labeled yggdrasil even when the stored scope
 * is still global.
 */
function Address({ addr, scope, asn, geo }: { addr: string; scope?: string; asn: string; geo: string }): ReactElement {
  const label = addressScope(addr, scope);
  return (
    <>
      {addr}
      {label ? (
        <>
          {" "}
          <span className="badge">{label}</span>
        </>
      ) : null}
      {asn ? (
        <>
          {" "}
          <span className="badge">{asn}</span>
        </>
      ) : null}
      {geo ? (
        <>
          {" "}
          <span className="badge">{geo}</span>
        </>
      ) : null}
    </>
  );
}

/**
 * endpointASN is the label shown beside one address.
 * outcome value uses the stored number and name.
 * Any other outcome uses looked, which is the GET /asn result for that address.
 * The result is empty when neither source has a number.
 */
function endpointASN(
  outcome: string | undefined,
  number: number | undefined,
  name: string | undefined,
  looked: ASNHit | undefined,
): string {
  if (outcome === "value") return storedASNText(number, name);
  if (!looked) return "";
  return storedASNText(looked.asn, looked.name);
}

function Badges({ flow }: { flow: FlowRow }): ReactElement {
  const items: string[] = [];
  if (flow.sampled) {
    const n = flow.sampling_interval;
    items.push(n === undefined || n === null || n === "" ? "sampled" : `sampled 1:${n}`);
  }
  if (flow.counter_semantics === "total") items.push("total counter");
  if (flow.octet_semantics === "l4_payload") items.push("L4 payload");
  if (flow.clock_clamped) items.push("clock clamped");
  if (flow.flow_direction === 0) items.push("ingress");
  if (flow.flow_direction === 1) items.push("egress");
  return (
    <>
      {items.map((item) => (
        <span key={item} className="badge">
          {item}
        </span>
      ))}
    </>
  );
}

function estimate(flow: FlowRow): string {
  const interval = flow.sampling_interval;
  if (!flow.sampled || interval === undefined || interval === null || interval === "") return "";
  try {
    return (BigInt(flow.octets) * BigInt(interval)).toString();
  } catch {
    return "";
  }
}

function wall(utc: string, tz: string): string {
  try {
    return formatInZone(utc, tz);
  } catch {
    return utc;
  }
}
