import { afterEach, expect, test, vi } from "vitest";
import { backfillIP, lookupASN, resetASNCache, resolveASN, storedASNText, storeASNBackfill } from "./asn";
import { setAccessToken, setAPIPrefix } from "./session";

afterEach(() => {
  resetASNCache();
  setAccessToken(null);
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

test("stored ASN text keeps the number and organization", () => {
  expect(storedASNText(15169, "GOOGLE")).toBe("AS15169 GOOGLE");
  expect(storedASNText(15169, "")).toBe("AS15169");
  expect(storedASNText(undefined, "GOOGLE")).toBe("");
});

test("only a missing global outcome is looked up", () => {
  expect(backfillIP("not_configured", "8.8.8.8", "global")).toBe(true);
  expect(backfillIP("no_data", "1.1.1.1", "global")).toBe(true);
  expect(backfillIP("error", "8.8.8.8", undefined)).toBe(true);
  expect(backfillIP("value", "8.8.8.8", "global")).toBe(false);
  expect(backfillIP("skipped", "8.8.8.8", "global")).toBe(false);
  expect(backfillIP("not_configured", "192.168.0.1", "private")).toBe(false);
  expect(backfillIP("not_configured", "200::1", "global")).toBe(false);
  expect(backfillIP("not_configured", "2000::1", "global")).toBe(true);
});

test("address lookup is once per IP and does not send the time window", async () => {
  setAccessToken("mem-token");
  setAPIPrefix("/api/v1");
  const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
    const u = new URL(url, "http://collector.example");
    expect(init?.method ?? "GET").toBe("GET");
    expect(u.searchParams.has("start")).toBe(false);
    if (u.searchParams.get("ip") === "8.8.8.8") {
      return json({ kind: "value", asn: 15169, name: "GOOGLE", prefix: "8.8.8.0/24" });
    }
    if (u.searchParams.get("ip") === "1.1.1.1") return json({ kind: "no_data" });
    if (u.searchParams.get("ip") === "9.9.9.9") return json({ kind: "error", code: "lookup" });
    return json({ error: "not_configured" }, 503);
  });
  vi.stubGlobal("fetch", fetchMock);

  const labels = await resolveASN([
    { src: "8.8.8.8", dst: "1.1.1.1", src_asn: "not_configured", dst_asn: "no_data", src_scope: "global", dst_scope: "global" },
    { src: "8.8.8.8", dst: "192.168.0.1", src_asn: "not_configured", dst_asn: "not_configured", src_scope: "global", dst_scope: "private" },
    { src: "9.9.9.9", dst: "4.4.4.4", src_asn: "error", dst_asn: "value", src_scope: "global", dst_scope: "global" },
  ]);
  expect(labels.get("8.8.8.8")).toEqual({ asn: 15169, name: "GOOGLE" });
  expect(labels.has("1.1.1.1")).toBe(false);
  expect(labels.has("9.9.9.9")).toBe(false);
  expect(labels.has("192.168.0.1")).toBe(false);
  expect(labels.has("4.4.4.4")).toBe(false);

  const again = await lookupASN("8.8.8.8");
  expect(again).toEqual({ asn: 15169, name: "GOOGLE" });
  const urls = fetchMock.mock.calls.map((call) => String(call[0]));
  expect(urls.filter((url) => url.includes("ip=8.8.8.8"))).toHaveLength(1);
  expect(urls.some((url) => url.includes("ip=4.4.4.4"))).toBe(false);
  expect(urls.some((url) => url.includes("ip=192.168.0.1"))).toBe(false);
  for (const call of fetchMock.mock.calls) {
    expect(new Headers(call[1]?.headers).get("Authorization")).toBe("Bearer mem-token");
  }

  resetASNCache();
  expect(await lookupASN("4.4.4.4")).toBeNull();
  expect(fetchMock.mock.calls.length).toBe(urls.length + 1);
  expect(await lookupASN("4.4.4.4")).toBeNull();
  expect(fetchMock.mock.calls.length).toBe(urls.length + 2);
});

test("store backfill posts the range and reports the row counts", async () => {
  setAccessToken("mem-token");
  setAPIPrefix("/api/v1");
  const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
    const u = new URL(url, "http://collector.example");
    expect(init?.method).toBe("POST");
    expect(u.pathname).toBe("/api/v1/asn-backfill");
    expect(u.searchParams.get("start")).toBe("2026-12-10T00:00:00Z");
    expect(u.searchParams.get("end")).toBe("2026-12-10T01:00:00Z");
    return json({ addresses: 1, src_rows: 2, dst_rows: 3, values: 1, no_data: 0, skipped: 0, lookup_errors: 0 });
  });
  vi.stubGlobal("fetch", fetchMock);
  const result = await storeASNBackfill("2026-12-10T00:00:00Z", "2026-12-10T01:00:00Z");
  expect(result.ok).toBe(true);
  expect(result.message).toContain("2 source");
  expect(result.message).toContain("3 destination");

  fetchMock.mockImplementation(async () => json({ error: "query_timeout" }, 503));
  const timedOut = await storeASNBackfill("2026-12-10T00:00:00Z", "2026-12-10T01:00:00Z");
  expect(timedOut.ok).toBe(false);
  expect(timedOut.message).toBe("ASN backfill timed out.");

  fetchMock.mockImplementation(async () => json({ error: "not_configured" }, 503));
  const missing = await storeASNBackfill("2026-12-10T00:00:00Z", "2026-12-10T01:00:00Z");
  expect(missing.ok).toBe(false);
  expect(missing.message).toBe("ASN database is not configured.");
});

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}
