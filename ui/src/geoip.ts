import { apiSend } from "./api";

/**
 * geoText is the label for one stored or looked-up GeoIP annotation.
 * outcome is the GeoIP kind. country, region, and city are the stored place.
 * lat and lon are shown when both are numbers.
 * The result is empty when there is no place and the outcome is value or absent.
 */
export function geoText(
  outcome: string | undefined,
  country: string | undefined,
  region: string | undefined,
  city: string | undefined,
  lat: number | undefined,
  lon: number | undefined,
): string {
  const place = [city, region, country].filter((part) => part !== undefined && part !== "").join(", ");
  const coord = typeof lat === "number" && typeof lon === "number" ? `${lat.toFixed(1)}, ${lon.toFixed(1)}` : "";
  if (place && coord) return `${place} (${coord})`;
  if (place) return place;
  if (coord) return coord;
  if (outcome && outcome !== "value") return outcome;
  return "";
}

/**
 * storeGeoIPBackfill writes missing GeoIP outcomes for the flows in [start, end).
 * start and end are RFC 3339. Each POST fills one address page. The call follows
 * next_cursor until that field is empty. The write does not rebuild geographic rollups.
 * The result message says how many source and destination rows changed.
 */
export async function storeGeoIPBackfill(start: string, end: string): Promise<{ ok: boolean; message: string }> {
  let cursor = "";
  let src = 0;
  let dst = 0;
  for (;;) {
    const query = new URLSearchParams({ start, end, limit: "100" });
    if (cursor) query.set("cursor", cursor);
    const { status, body } = await apiSend("/geoip-backfill", { method: "POST", query });
    if (status === 503) {
      const err = typeof body === "object" && body !== null ? (body as { error?: unknown }).error : "";
      if (err === "query_timeout") return { ok: false, message: "GeoIP backfill timed out." };
      return { ok: false, message: "GeoIP database is not configured." };
    }
    if (status !== 200 || typeof body !== "object" || body === null) {
      return { ok: false, message: "GeoIP backfill failed." };
    }
    const rec = body as { src_rows?: unknown; dst_rows?: unknown; next_cursor?: unknown };
    src += typeof rec.src_rows === "number" ? rec.src_rows : 0;
    dst += typeof rec.dst_rows === "number" ? rec.dst_rows : 0;
    const next = typeof rec.next_cursor === "string" ? rec.next_cursor : "";
    if (next === "") break;
    if (next === cursor) return { ok: false, message: "GeoIP backfill failed." };
    cursor = next;
  }
  return {
    ok: true,
    message: `Stored GeoIP on ${src} source rows and ${dst} destination rows. Geographic rollups are unchanged.`,
  };
}
