import { useEffect, useRef, useState } from "react";
import { apiSend } from "./api";
import { useRefresh } from "./query";
import { addressScope } from "./scope";

/**
 * ASNHit is one autonomous system returned by GET /asn.
 * asn is the number. name is the organization, or empty when the file has none.
 */
export interface ASNHit {
  asn: number;
  name: string;
}

/**
 * FlowASN is the endpoint fields the flow table uses to decide an ASN lookup.
 * src and dst are the addresses. src_asn and dst_asn are stored outcome kinds.
 */
export interface FlowASN {
  src: string;
  dst: string;
  src_scope?: string;
  dst_scope?: string;
  src_asn?: string;
  dst_asn?: string;
}

/**
 * storedASNText is the label for an enriched ASN.
 * number is the autonomous system number. name is the organization.
 * The result is empty when number is absent.
 */
export function storedASNText(number: number | undefined, name: string | undefined): string {
  if (typeof number !== "number" || !Number.isInteger(number) || number < 0) return "";
  if (name) return `AS${number} ${name}`;
  return `AS${number}`;
}

/**
 * backfillIP reports whether the flow table should ask GET /asn for addr.
 * outcome is src_asn or dst_asn. scope is the stored scope.
 * A non-global address, including 200::/7, is false.
 * value and skipped are false. not_configured, no_data, and error are true.
 */
export function backfillIP(outcome: string | undefined, addr: string, scope?: string): boolean {
  if (!addr || addressScope(addr, scope)) return false;
  return outcome === "not_configured" || outcome === "no_data" || outcome === "error";
}

let epoch = 0;
const done = new Map<string, ASNHit | null>();
const flight = new Map<string, Promise<ASNHit | null>>();

/**
 * resetASNCache drops cached address lookups.
 * The next lookup reads the API again. In-flight results from before the reset are not stored.
 */
export function resetASNCache(): void {
  epoch += 1;
  done.clear();
  flight.clear();
}

/**
 * lookupASN reads GET /asn?ip=.
 * ip is the endpoint text. The result is the ASN, or null when the database has no record.
 * A failed request, a database that is not configured, and a lookup error are not cached.
 */
export function lookupASN(ip: string): Promise<ASNHit | null> {
  const hit = done.get(ip);
  if (hit !== undefined) return Promise.resolve(hit);
  const pending = flight.get(ip);
  if (pending) return pending;
  const started = epoch;
  const query = new URLSearchParams({ ip });
  const request = apiSend("/asn", { query }).then(
    ({ status, body }) => {
      if (flight.get(ip) === request) flight.delete(ip);
      if (started !== epoch) return null;
      const parsed = parseASN(status, body);
      if (parsed !== undefined) done.set(ip, parsed);
      return parsed ?? null;
    },
    () => {
      if (flight.get(ip) === request) flight.delete(ip);
      return null;
    },
  );
  flight.set(ip, request);
  return request;
}

/**
 * resolveASN looks up each global endpoint on the page whose ASN outcome is still missing.
 * flows is one flow page. The result maps an address to the ASN from GET /asn.
 * An address with no record is omitted. Distinct addresses are requested once.
 */
export async function resolveASN(flows: readonly FlowASN[]): Promise<Map<string, ASNHit>> {
  const ips = new Set<string>();
  for (const flow of flows) {
    if (backfillIP(flow.src_asn, flow.src, flow.src_scope)) ips.add(flow.src);
    if (backfillIP(flow.dst_asn, flow.dst, flow.dst_scope)) ips.add(flow.dst);
  }
  const out = new Map<string, ASNHit>();
  await Promise.all(
    [...ips].map(async (ip) => {
      const hit = await lookupASN(ip);
      if (hit) out.set(ip, hit);
    }),
  );
  return out;
}

/**
 * useASNBackfill resolves missing ASN labels for the current flow page.
 * flows is the page returned by GET /flows. A refresh clears the cache and reads the API again.
 * The result updates when those reads finish.
 */
export function useASNBackfill(flows: readonly FlowASN[]): ReadonlyMap<string, ASNHit> {
  const rev = useRefresh();
  const revRef = useRef<number | null>(null);
  const [labels, setLabels] = useState<ReadonlyMap<string, ASNHit>>(new Map());
  useEffect(() => {
    if (revRef.current !== null && revRef.current !== rev) resetASNCache();
    revRef.current = rev;
    let cancel = false;
    void resolveASN(flows).then((next) => {
      if (!cancel) setLabels(next);
    });
    return () => {
      cancel = true;
    };
  }, [rev, flows]);
  return labels;
}

/**
 * BackfillResult is the operator-facing outcome of POST /asn-backfill.
 * ok is false when the database is not configured or the write fails.
 * message is the sentence shown on the flow table.
 */
export interface BackfillResult {
  ok: boolean;
  message: string;
}

/**
 * storeASNBackfill writes missing ASN outcomes for the flows in [start, end).
 * start and end are RFC 3339. The write does not rebuild ASN traffic totals.
 * The result message says how many source and destination rows changed.
 */
export async function storeASNBackfill(start: string, end: string): Promise<BackfillResult> {
  const query = new URLSearchParams({ start, end });
  const { status, body } = await apiSend("/asn-backfill", { method: "POST", query });
  if (status === 503) {
    const err = typeof body === "object" && body !== null ? (body as { error?: unknown }).error : "";
    if (err === "query_timeout") return { ok: false, message: "ASN backfill timed out." };
    return { ok: false, message: "ASN database is not configured." };
  }
  if (status !== 200 || typeof body !== "object" || body === null) {
    return { ok: false, message: "ASN backfill failed." };
  }
  const rec = body as { src_rows?: unknown; dst_rows?: unknown };
  const src = typeof rec.src_rows === "number" ? rec.src_rows : 0;
  const dst = typeof rec.dst_rows === "number" ? rec.dst_rows : 0;
  return {
    ok: true,
    message: `Stored ASN on ${src} source rows and ${dst} destination rows. ASN traffic totals are unchanged.`,
  };
}

function parseASN(status: number, body: unknown): ASNHit | null | undefined {
  if (status !== 200 || typeof body !== "object" || body === null) return undefined;
  const rec = body as { kind?: unknown; asn?: unknown; name?: unknown };
  if (rec.kind === "no_data") return null;
  if (rec.kind !== "value" || typeof rec.asn !== "number" || !Number.isInteger(rec.asn) || rec.asn < 0) return undefined;
  return { asn: rec.asn, name: typeof rec.name === "string" ? rec.name : "" };
}
