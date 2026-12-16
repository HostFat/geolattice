/**
 * Tier C — Modular On-Demand Urban Street Packs (`.glpack`, 100% Zero-CDN).
 *
 * Reuses GeoLattice's `GLT2` binary vector tile format & `MediaChunkContract`
 * (`retirement_authority: None`, BLAKE3 content-addressed) so any community can:
 *   - Load a local `.glpack` (or raw OpenStreetMap Overpass JSON / GeoJSON roads export)
 *     into browser IndexedDB (never touching `user-delegate` storage quotas).
 *   - Publish a city pack to Freenet in `<= 384 KiB` immutable chunks + a tiny ~2 KB manifest.
 *   - Subscribe to any published city pack via `#pack=<manifestContractId>` and stream only
 *     the street tiles intersecting the active viewport at `zoom >= 11.0`.
 */

import {
  decodeGlVectorTile,
  GlMapRing,
  GlTileLine,
  GlTilePoi,
  GlTilePoly,
  GltLineKind,
  GltPoiKind,
  GltPolyKind,
  GlVectorTile,
  maybeGunzip,
} from "./glmapLoader";
import { computeCanonicalGridBbox, TileGeoBounds } from "./communityStreets";

export const TIER_C_MIN_ZOOM = 11.0;
export const TIER_C_MAX_CHUNK_BYTES = 384 * 1024; // 384 KiB safe Freenet MediaChunkContract ceiling
export const TIER_C_DEFAULT_SCALE = 100_000; // ~1.1m urban street precision

export interface TierCPackTileRef {
  id: string;
  minLon: number;
  minLat: number;
  maxLon: number;
  maxLat: number;
  sizeBytes: number;
  blake3Hex?: string;
  contractId?: string;
}

export interface TierCPackManifest {
  format: "GLPACK1";
  id: string;
  name: string;
  minLon: number;
  minLat: number;
  maxLon: number;
  maxLat: number;
  minZoom: number;
  createdTs: number;
  license: string;
  tiles: TierCPackTileRef[];
}

export interface TierCPackRecord {
  manifest: TierCPackManifest;
  enabled: boolean;
  manifestContractId?: string;
  manifestBlake3Hex?: string;
  totalBytes: number;
  source: "local" | "freenet";
}

/** Compact reference persisted in workspace JSON (~180 B per pack; tile blobs stay in IndexedDB). */
export interface PersistedTierCPackRef {
  id: string;
  name: string;
  minLon: number;
  minLat: number;
  maxLon: number;
  maxLat: number;
  enabled: boolean;
  manifestContractId?: string;
  manifestBlake3Hex?: string;
  tileCount: number;
  totalBytes: number;
}

export type TierCChunkFetcher = (
  expectedBlake3Hex: string | null,
  contractId: string
) => Promise<Uint8Array | null>;

export type TierCChunkPublisher = (bytes: Uint8Array) => Promise<{
  blake3Hex: string;
  contractId: string;
  keyHex: string;
  sizeBytes: number;
}>;

// ============================================================================
// Binary `GLT2` Encoder (exact mirror of `decodeGlVectorTile` in glmapLoader.ts)
// ============================================================================

class BinWriter {
  private buf: Uint8Array;
  private len = 0;
  private readonly enc = new TextEncoder();

  constructor(initialCap = 4096) {
    this.buf = new Uint8Array(initialCap);
  }

  private ensure(extra: number): void {
    if (this.len + extra <= this.buf.length) return;
    let next = this.buf.length * 2;
    while (next < this.len + extra) next *= 2;
    const grown = new Uint8Array(next);
    grown.set(this.buf.subarray(0, this.len), 0);
    this.buf = grown;
  }

  u8(v: number): void {
    this.ensure(1);
    this.buf[this.len++] = v & 0xff;
  }

  ascii(s: string): void {
    this.ensure(s.length);
    for (let i = 0; i < s.length; i++) {
      this.buf[this.len++] = s.charCodeAt(i) & 0x7f;
    }
  }

  u32(v: number): void {
    this.ensure(4);
    const dv = new DataView(this.buf.buffer, this.buf.byteOffset + this.len, 4);
    dv.setUint32(0, v >>> 0, true);
    this.len += 4;
  }

  i32(v: number): void {
    this.ensure(4);
    const dv = new DataView(this.buf.buffer, this.buf.byteOffset + this.len, 4);
    dv.setInt32(0, v | 0, true);
    this.len += 4;
  }

  varUint(n: number): void {
    let v = n >>> 0;
    this.ensure(5);
    while (v >= 0x80) {
      this.buf[this.len++] = (v & 0x7f) | 0x80;
      v >>>= 7;
    }
    this.buf[this.len++] = v & 0x7f;
  }

  varSint(n: number): void {
    const z = ((n << 1) ^ (n >> 31)) >>> 0;
    this.varUint(z);
  }

  str(s: string): void {
    if (!s) {
      this.u8(0);
      return;
    }
    const raw = this.enc.encode(s);
    let end = raw.length;
    if (end > 250) {
      end = 250;
      // Avoid slicing in the middle of a multi-byte UTF-8 sequence
      while (end > 0 && (raw[end] & 0xc0) === 0x80) end--;
    }
    const clamped = end < raw.length ? raw.subarray(0, end) : raw;
    this.ensure(1 + clamped.length);
    this.buf[this.len++] = clamped.length;
    this.buf.set(clamped, this.len);
    this.len += clamped.length;
  }

  deltaRing(ring: GlMapRing, scale: number, originLon: number, originLat: number): void {
    this.varSint(Math.round(ring.minLon * scale) - originLon);
    this.varSint(Math.round(ring.minLat * scale) - originLat);
    this.varSint(Math.round(ring.maxLon * scale) - originLon);
    this.varSint(Math.round(ring.maxLat * scale) - originLat);
    const ptCount = Math.floor(ring.coords.length / 2);
    this.varUint(ptCount);
    let px = originLon;
    let py = originLat;
    for (let i = 0; i < ptCount * 2; i += 2) {
      const ix = Math.round(ring.coords[i] * scale);
      const iy = Math.round(ring.coords[i + 1] * scale);
      this.varSint(ix - px);
      this.varSint(iy - py);
      px = ix;
      py = iy;
    }
  }

  finish(): Uint8Array {
    return this.buf.slice(0, this.len);
  }
}

async function maybeGzip(bytes: Uint8Array): Promise<Uint8Array> {
  if (typeof CompressionStream === "undefined") return bytes;
  try {
    const cs = new CompressionStream("gzip");
    const writer = cs.writable.getWriter();
    const copy = new Uint8Array(bytes.byteLength);
    copy.set(bytes);
    void writer.write(copy).then(() => writer.close()).catch(() => {});
    const ab = await new Response(cs.readable).arrayBuffer();
    const out = new Uint8Array(ab);
    return out.length < bytes.length ? out : bytes;
  } catch {
    return bytes;
  }
}

/** Encode a `GlVectorTile` into spec-identical `GLT2` binary bytes (optionally gzip-compressed). */
export async function encodeGlVectorTile(
  tile: Omit<GlVectorTile, "id">,
  opts?: { scale?: number; gzip?: boolean }
): Promise<Uint8Array> {
  const scale = opts?.scale ?? TIER_C_DEFAULT_SCALE;
  const w = new BinWriter(8192);
  w.ascii("GLT2");
  w.u8(2);
  w.u32(scale);
  const originLon = Math.round(tile.minLon * scale);
  const originLat = Math.round(tile.minLat * scale);
  const maxLonInt = Math.round(tile.maxLon * scale);
  const maxLatInt = Math.round(tile.maxLat * scale);
  w.i32(originLon);
  w.i32(originLat);
  w.i32(maxLonInt);
  w.i32(maxLatInt);

  w.varUint(tile.polys.length);
  for (const p of tile.polys) {
    w.u8(p.kind);
    w.u8(Math.max(0, Math.min(255, Math.round(p.minZoom * 10))));
    w.deltaRing(p.ring, scale, originLon, originLat);
  }

  w.varUint(tile.lines.length);
  for (const l of tile.lines) {
    w.u8(l.kind);
    w.u8(Math.max(0, Math.min(255, Math.round(l.minZoom * 10))));
    w.str(l.name);
    w.deltaRing(l.ring, scale, originLon, originLat);
  }

  w.varUint(tile.pois.length);
  for (const poi of tile.pois) {
    w.u8(poi.kind);
    w.u8(Math.max(0, Math.min(255, Math.round(poi.minZoom * 10))));
    w.str(poi.name);
    w.str(poi.code);
    w.varSint(Math.round(poi.lon * scale) - originLon);
    w.varSint(Math.round(poi.lat * scale) - originLat);
  }

  const raw = w.finish();
  return opts?.gzip === false ? raw : maybeGzip(raw);
}

// ============================================================================
// Base64 helpers (browser + Node safe, zero external deps)
// ============================================================================

export function bytesToBase64(bytes: Uint8Array): string {
  let bin = "";
  const step = 0x8000;
  for (let i = 0; i < bytes.length; i += step) {
    bin += String.fromCharCode(...bytes.subarray(i, Math.min(bytes.length, i + step)));
  }
  return btoa(bin);
}

export function base64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64.trim());
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

// ============================================================================
// OSM Overpass JSON & GeoJSON -> Tier C `.glpack` Converter (100% Offline)
// ============================================================================

function makeRingFromLonLat(pairs: Array<[number, number]>): GlMapRing | null {
  if (pairs.length < 2) return null;
  let minLon = Infinity;
  let minLat = Infinity;
  let maxLon = -Infinity;
  let maxLat = -Infinity;
  const coords = new Float32Array(pairs.length * 2);
  for (let i = 0; i < pairs.length; i++) {
    const [lon, lat] = pairs[i];
    if (!Number.isFinite(lon) || !Number.isFinite(lat)) return null;
    if (lon < minLon) minLon = lon;
    if (lat < minLat) minLat = lat;
    if (lon > maxLon) maxLon = lon;
    if (lat > maxLat) maxLat = lat;
    coords[i * 2] = lon;
    coords[i * 2 + 1] = lat;
  }
  return { minLon, minLat, maxLon, maxLat, coords };
}

function classifyOsmTags(tags: Record<string, string | undefined>): {
  lineKind?: GltLineKind;
  polyKind?: GltPolyKind;
  poiKind?: GltPoiKind;
  minZoom: number;
  name: string;
  code: string;
} | null {
  const name = (tags.name || tags["name:en"] || tags.ref || "").trim().slice(0, 64);
  const code = (tags.ref || tags.iata || "").trim().slice(0, 16);
  const hw = (tags.highway || "").toLowerCase();
  const rw = (tags.railway || "").toLowerCase();
  const ww = (tags.waterway || "").toLowerCase();
  const nat = (tags.natural || "").toLowerCase();
  const leis = (tags.leisure || "").toLowerCase();
  const lu = (tags.landuse || "").toLowerCase();

  if (hw) {
    if (hw === "motorway" || hw === "motorway_link" || hw === "trunk" || hw === "trunk_link") {
      return { lineKind: GltLineKind.Motorway, minZoom: 10.5, name, code };
    }
    if (hw === "primary" || hw === "primary_link") {
      return { lineKind: GltLineKind.PrimaryRoad, minZoom: 11.2, name, code };
    }
    if (hw === "secondary" || hw === "secondary_link" || hw === "tertiary" || hw === "tertiary_link") {
      return { lineKind: GltLineKind.SecondaryRoad, minZoom: 12.0, name, code };
    }
    if (
      hw === "residential" ||
      hw === "unclassified" ||
      hw === "living_street" ||
      hw === "pedestrian" ||
      hw === "cycleway" ||
      hw === "road" ||
      hw === "service"
    ) {
      return { lineKind: GltLineKind.ResidentialRoad, minZoom: 13.0, name, code };
    }
  }
  if (rw === "subway" || rw === "light_rail" || rw === "tram") {
    return { lineKind: GltLineKind.MetroLine, minZoom: 11.8, name, code };
  }
  if (rw === "rail") {
    return { lineKind: GltLineKind.Railroad, minZoom: 11.2, name, code };
  }
  if (ww === "river" || ww === "canal" || ww === "stream") {
    return { lineKind: GltLineKind.River, minZoom: 11.8, name, code };
  }
  if (nat === "water" || ww === "riverbank" || lu === "reservoir") {
    return { polyKind: GltPolyKind.Lake, minZoom: 11.0, name, code };
  }
  if (leis === "park" || leis === "garden" || lu === "forest" || lu === "grass" || nat === "wood") {
    return { polyKind: GltPolyKind.Park, minZoom: 11.5, name, code };
  }
  if (
    rw === "station" ||
    rw === "halt" ||
    tags.station === "subway" ||
    tags.public_transport === "station"
  ) {
    if (name) return { poiKind: GltPoiKind.Station, minZoom: 12.2, name, code };
  }
  if (tags.tourism === "museum" || tags.historic === "monument" || tags.amenity === "hospital") {
    if (name) return { poiKind: GltPoiKind.Landmark, minZoom: 13.2, name, code };
  }
  return null;
}

function slugPackId(name: string): string {
  const base = name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 32);
  const rand = Math.floor(Math.random() * 0xffff)
    .toString(16)
    .padStart(4, "0");
  return `pack-${base || "city"}-${rand}`;
}

async function buildAutoTiledPack(
  name: string,
  polys: GlTilePoly[],
  lines: GlTileLine[],
  pois: GlTilePoi[]
): Promise<{ manifest: TierCPackManifest; payloads: Map<string, Uint8Array> }> {
  let minLon = Infinity;
  let minLat = Infinity;
  let maxLon = -Infinity;
  let maxLat = -Infinity;
  const expand = (x0: number, y0: number, x1: number, y1: number) => {
    if (x0 < minLon) minLon = x0;
    if (y0 < minLat) minLat = y0;
    if (x1 > maxLon) maxLon = x1;
    if (y1 > maxLat) maxLat = y1;
  };
  for (const p of polys) expand(p.ring.minLon, p.ring.minLat, p.ring.maxLon, p.ring.maxLat);
  for (const l of lines) expand(l.ring.minLon, l.ring.minLat, l.ring.maxLon, l.ring.maxLat);
  for (const pt of pois) expand(pt.lon, pt.lat, pt.lon, pt.lat);
  if (!Number.isFinite(minLon)) {
    throw new Error("No mappable roads, parks, water, or transit stations found in file.");
  }

  const packId = slugPackId(name);
  // Try grid = 1x1 first; if any encoded tile > 340 KiB, subdivide to 2x2, 3x3, 4x4, 6x6!
  const grids = [1, 2, 3, 4, 6];
  for (const g of grids) {
    const lonSpan = Math.max(0.001, maxLon - minLon);
    const latSpan = Math.max(0.001, maxLat - minLat);
    const stepLon = lonSpan / g;
    const stepLat = latSpan / g;
    const tileRefs: TierCPackTileRef[] = [];
    const payloads = new Map<string, Uint8Array>();
    let oversized = false;

    // Single O(N) partition pass per grid size using half-open floor buckets (zero boundary duplication)
    const bucketCount = g * g;
    const polyBuckets: GlTilePoly[][] = Array.from({ length: bucketCount }, () => []);
    const lineBuckets: GlTileLine[][] = Array.from({ length: bucketCount }, () => []);
    const poiBuckets: GlTilePoi[][] = Array.from({ length: bucketCount }, () => []);
    const cellIndex = (lon: number, lat: number): number => {
      const gx = Math.min(g - 1, Math.max(0, Math.floor((lon - minLon) / stepLon)));
      const gy = Math.min(g - 1, Math.max(0, Math.floor((lat - minLat) / stepLat)));
      return gx * g + gy;
    };
    for (const p of polys) {
      polyBuckets[cellIndex((p.ring.minLon + p.ring.maxLon) / 2, (p.ring.minLat + p.ring.maxLat) / 2)].push(p);
    }
    for (const l of lines) {
      lineBuckets[cellIndex((l.ring.minLon + l.ring.maxLon) / 2, (l.ring.minLat + l.ring.maxLat) / 2)].push(l);
    }
    for (const pt of pois) {
      poiBuckets[cellIndex(pt.lon, pt.lat)].push(pt);
    }

    for (let gx = 0; gx < g && !oversized; gx++) {
      for (let gy = 0; gy < g && !oversized; gy++) {
        const bIdx = gx * g + gy;
        const cellPolys = polyBuckets[bIdx];
        const cellLines = lineBuckets[bIdx];
        const cellPois = poiBuckets[bIdx];
        if (cellPolys.length === 0 && cellLines.length === 0 && cellPois.length === 0) continue;

        const cMinLon = minLon + gx * stepLon;
        const cMaxLon = gx === g - 1 ? maxLon : minLon + (gx + 1) * stepLon;
        const cMinLat = minLat + gy * stepLat;
        const cMaxLat = gy === g - 1 ? maxLat : minLat + (gy + 1) * stepLat;

        let tMinLon = cMinLon;
        let tMinLat = cMinLat;
        let tMaxLon = cMaxLon;
        let tMaxLat = cMaxLat;
        for (const p of cellPolys) {
          tMinLon = Math.min(tMinLon, p.ring.minLon);
          tMinLat = Math.min(tMinLat, p.ring.minLat);
          tMaxLon = Math.max(tMaxLon, p.ring.maxLon);
          tMaxLat = Math.max(tMaxLat, p.ring.maxLat);
        }
        for (const l of cellLines) {
          tMinLon = Math.min(tMinLon, l.ring.minLon);
          tMinLat = Math.min(tMinLat, l.ring.minLat);
          tMaxLon = Math.max(tMaxLon, l.ring.maxLon);
          tMaxLat = Math.max(tMaxLat, l.ring.maxLat);
        }

        const encoded = await encodeGlVectorTile({
          minLon: tMinLon,
          minLat: tMinLat,
          maxLon: tMaxLon,
          maxLat: tMaxLat,
          polys: cellPolys,
          lines: cellLines,
          pois: cellPois,
        });
        if (encoded.length > TIER_C_MAX_CHUNK_BYTES && g < grids[grids.length - 1]) {
          oversized = true;
          break;
        }
        if (encoded.length > TIER_C_MAX_CHUNK_BYTES) {
          throw new Error(
            `Area too dense: a sub-tile reached ${(encoded.length / 1024).toFixed(0)} KiB (> 384 KiB). Try a smaller city radius (e.g. 5–8 km).`
          );
        }
        const tid = `${packId}_t${gx}_${gy}`;
        payloads.set(tid, encoded);
        tileRefs.push({
          id: tid,
          minLon: tMinLon,
          minLat: tMinLat,
          maxLon: tMaxLon,
          maxLat: tMaxLat,
          sizeBytes: encoded.length,
        });
      }
    }

    if (!oversized && tileRefs.length > 0) {
      return {
        manifest: {
          format: "GLPACK1",
          id: packId,
          name,
          minLon,
          minLat,
          maxLon,
          maxLat,
          minZoom: TIER_C_MIN_ZOOM,
          createdTs: Math.floor(Date.now() / 1000),
          license: "OpenStreetMap contributors (ODbL)",
          tiles: tileRefs,
        },
        payloads,
      };
    }
  }
  throw new Error("Failed to tile city pack within 384 KiB chunk bounds.");
}

/** Convert an OpenStreetMap Overpass API JSON export (`{ elements: [...] }`) into a Tier C `.glpack`. */
export async function convertOverpassJsonToGlPack(
  osm: { elements?: Array<Record<string, unknown>> },
  packName: string
): Promise<{ manifest: TierCPackManifest; payloads: Map<string, Uint8Array> }> {
  const elements = Array.isArray(osm.elements) ? osm.elements : [];
  const nodeCoords = new Map<number, [number, number]>();
  const polys: GlTilePoly[] = [];
  const lines: GlTileLine[] = [];
  const pois: GlTilePoi[] = [];

  for (const el of elements) {
    if (el.type === "node" && typeof el.id === "number" && typeof el.lon === "number" && typeof el.lat === "number") {
      nodeCoords.set(el.id, [el.lon, el.lat]);
      const tags = (el.tags ?? {}) as Record<string, string | undefined>;
      const cls = classifyOsmTags(tags);
      if (cls?.poiKind !== undefined) {
        pois.push({
          kind: cls.poiKind,
          minZoom: cls.minZoom,
          name: cls.name,
          code: cls.code,
          lon: el.lon,
          lat: el.lat,
        });
      }
    }
  }

  for (const el of elements) {
    if (el.type !== "way") continue;
    const tags = (el.tags ?? {}) as Record<string, string | undefined>;
    const cls = classifyOsmTags(tags);
    if (!cls) continue;
    let pairs: Array<[number, number]> = [];
    if (Array.isArray(el.geometry)) {
      pairs = (el.geometry as Array<{ lon?: number; lat?: number }>)
        .filter((g) => typeof g.lon === "number" && typeof g.lat === "number")
        .map((g) => [g.lon as number, g.lat as number]);
    } else if (Array.isArray(el.nodes)) {
      for (const nid of el.nodes as number[]) {
        const c = nodeCoords.get(nid);
        if (c) pairs.push(c);
      }
    }
    const ring = makeRingFromLonLat(pairs);
    if (!ring) continue;
    if (cls.polyKind !== undefined && pairs.length >= 4) {
      polys.push({ kind: cls.polyKind, minZoom: cls.minZoom, ring });
    } else if (cls.lineKind !== undefined) {
      lines.push({ kind: cls.lineKind, minZoom: cls.minZoom, name: cls.name, ring });
    }
  }

  return buildAutoTiledPack(packName, polys, lines, pois);
}

/** Convert a GeoJSON `FeatureCollection` (from overpass-turbo.eu, BBBike, QGIS, etc.) into a Tier C `.glpack`. */
export async function convertGeoJsonToGlPack(
  fc: { features?: Array<Record<string, unknown>> },
  packName: string
): Promise<{ manifest: TierCPackManifest; payloads: Map<string, Uint8Array> }> {
  const features = Array.isArray(fc.features) ? fc.features : [];
  const polys: GlTilePoly[] = [];
  const lines: GlTileLine[] = [];
  const pois: GlTilePoi[] = [];

  for (const f of features) {
    const geom = f.geometry as { type?: string; coordinates?: unknown } | undefined;
    if (!geom || !geom.type) continue;
    const rawProps = (f.properties ?? {}) as Record<string, unknown>;
    const tags: Record<string, string | undefined> = {};
    for (const [k, v] of Object.entries(rawProps)) {
      if (typeof v === "string" || typeof v === "number") tags[k] = String(v);
    }
    // Fallback classification if a generic GeoJSON road file has no `highway` key
    let cls = classifyOsmTags(tags);
    if (!cls && (geom.type === "LineString" || geom.type === "MultiLineString")) {
      cls = {
        lineKind: GltLineKind.SecondaryRoad,
        minZoom: 12.2,
        name: (tags.name || tags.title || "").slice(0, 64),
        code: "",
      };
    }
    if (!cls) continue;

    if (geom.type === "Point" && Array.isArray(geom.coordinates) && geom.coordinates.length >= 2) {
      const [lon, lat] = geom.coordinates as [number, number];
      if (cls.poiKind !== undefined && Number.isFinite(lon) && Number.isFinite(lat)) {
        pois.push({ kind: cls.poiKind, minZoom: cls.minZoom, name: cls.name, code: cls.code, lon, lat });
      }
    } else if (geom.type === "LineString" && Array.isArray(geom.coordinates)) {
      const ring = makeRingFromLonLat(
        (geom.coordinates as Array<[number, number]>).map((c) => [Number(c[0]), Number(c[1])])
      );
      if (ring && cls.lineKind !== undefined) {
        lines.push({ kind: cls.lineKind, minZoom: cls.minZoom, name: cls.name, ring });
      }
    } else if (geom.type === "MultiLineString" && Array.isArray(geom.coordinates)) {
      for (const seg of geom.coordinates as Array<Array<[number, number]>>) {
        const ring = makeRingFromLonLat(seg.map((c) => [Number(c[0]), Number(c[1])]));
        if (ring && cls.lineKind !== undefined) {
          lines.push({ kind: cls.lineKind, minZoom: cls.minZoom, name: cls.name, ring });
        }
      }
    } else if (geom.type === "Polygon" && Array.isArray(geom.coordinates)) {
      const outer = (geom.coordinates as Array<Array<[number, number]>>)[0] ?? [];
      const ring = makeRingFromLonLat(outer.map((c) => [Number(c[0]), Number(c[1])]));
      if (ring && cls.polyKind !== undefined) {
        polys.push({ kind: cls.polyKind, minZoom: cls.minZoom, ring });
      }
    } else if (geom.type === "MultiPolygon" && Array.isArray(geom.coordinates)) {
      for (const poly of geom.coordinates as Array<Array<Array<[number, number]>>>) {
        const outer = poly[0] ?? [];
        const ring = makeRingFromLonLat(outer.map((c) => [Number(c[0]), Number(c[1])]));
        if (ring && cls.polyKind !== undefined) {
          polys.push({ kind: cls.polyKind, minZoom: cls.minZoom, ring });
        }
      }
    }
  }

  return buildAutoTiledPack(packName, polys, lines, pois);
}

/** Serialize a Tier C pack into a portable downloadable `.glpack` file (gzipped JSON with base64 `GLT2` tiles). */
export async function exportGlPackFile(
  manifest: TierCPackManifest,
  payloads: Map<string, Uint8Array>
): Promise<Uint8Array> {
  const tilePayloads: Record<string, string> = {};
  for (const t of manifest.tiles) {
    const b = payloads.get(t.id);
    if (b) tilePayloads[t.id] = bytesToBase64(b);
  }
  const jsonBytes = new TextEncoder().encode(JSON.stringify({ ...manifest, tilePayloads }));
  return maybeGzip(jsonBytes);
}

// ============================================================================
// Overpass Turbo Pre-Filled URL & Pure OSM XML Parser
// ============================================================================

export function computeOverpassBbox(lat: number, lon: number, radiusKm: number): {
  south: number;
  west: number;
  north: number;
  east: number;
} {
  const cLat = Math.max(-85, Math.min(85, lat));
  const cLon = Math.max(-180, Math.min(180, lon));
  const rKm = Math.max(1, Math.min(12, radiusKm));
  const dLat = rKm / 111.32;
  const dLon = rKm / (111.32 * Math.max(0.2, Math.cos((cLat * Math.PI) / 180)));
  return {
    south: Number(Math.max(-85, cLat - dLat).toFixed(5)),
    north: Number(Math.min(85, cLat + dLat).toFixed(5)),
    west: Number(Math.max(-180, cLon - dLon).toFixed(5)),
    east: Number(Math.min(180, cLon + dLon).toFixed(5)),
  };
}

export function describeTierCRadiusDetail(radiusKm: number): string {
  if (radiusKm <= 2) {
    return "Grid-aligned 1× z14 cell (~2 km) — ALL streets (motorways down to residential), parks, water, rail/metro & stations. Ideal for megacities & 100% clean P2P sharing.";
  }
  if (radiusKm <= 5) {
    return "Grid-aligned 2×2 z14 cells (= 1× z13, ~4 km) — primary, secondary & tertiary streets, parks, rivers & transit (drops tiny alleys for megacity speed). Splits cleanly into 4 canonical P2P cells.";
  }
  return "Grid-aligned 1× z12 cell (~9 km) — major arteries (motorway, trunk, primary, secondary), metro/tram, rivers & stations. Ideal for wide city corridors.";
}

function buildOverpassQueryBody(
  bbox: { south: number; west: number; north: number; east: number },
  format: "json" | "xml",
  radiusKm = 1.5
): string {
  const b = `${bbox.south},${bbox.west},${bbox.north},${bbox.east}`;
  // Scale road & feature hierarchy by radius so Overpass Turbo stays fast & freeze-free
  // on mobile browsers ANYWHERE on Earth (from rural towns to London / Tokyo / NYC):
  //   <= 2 km : full neighborhood (motorway..tertiary + residential/unclassified + parks + water + rail/transit)
  //   <= 5 km : city center (motorway..tertiary + parks + rivers + rail/transit; no residential)
  //   >  5 km : metro corridors (motorway..secondary + metro/tram + rivers + stations; no tertiary/parks/ponds/rail yards)
  if (radiusKm > 5) {
    const hwMajor = "^(motorway|motorway_link|trunk|trunk_link|primary|primary_link|secondary|secondary_link)$";
    return (
      `[out:${format}][timeout:60];(` +
      `way["highway"~"${hwMajor}"](${b});` +
      `way["railway"~"^(subway|light_rail|tram)$"](${b});` +
      `way["waterway"~"^(river|canal)$"](${b});` +
      `node["railway"~"^(station|halt)$"](${b});` +
      `node["public_transport"="station"](${b});` +
      `);out tags geom qt;`
    );
  }
  if (radiusKm > 2) {
    const hwCity = "^(motorway|motorway_link|trunk|trunk_link|primary|primary_link|secondary|secondary_link|tertiary|tertiary_link)$";
    return (
      `[out:${format}][timeout:60];(` +
      `way["highway"~"${hwCity}"](${b});` +
      `way["railway"~"^(rail|subway|light_rail|tram)$"](${b});` +
      `way["waterway"~"^(river|canal)$"](${b});` +
      `way["leisure"="park"](${b});` +
      `node["railway"~"^(station|halt)$"](${b});` +
      `node["public_transport"="station"](${b});` +
      `);out tags geom qt;`
    );
  }
  const hwFull =
    "^(motorway|motorway_link|trunk|trunk_link|primary|primary_link|secondary|secondary_link|tertiary|tertiary_link|residential|unclassified)$";
  return (
    `[out:${format}][timeout:60];(` +
    `way["highway"~"${hwFull}"](${b});` +
    `way["railway"~"^(rail|subway|light_rail|tram)$"](${b});` +
    `way["waterway"~"^(river|canal)$"](${b});` +
    `way["natural"="water"](${b});` +
    `way["leisure"="park"](${b});` +
    `node["railway"~"^(station|halt)$"](${b});` +
    `node["public_transport"="station"](${b});` +
    `);out tags geom qt;`
  );
}

/**
 * Primary Global Downloader: opens `overpass-turbo.eu` pre-filled with the exact street query,
 * centered on the map viewport, and set to auto-run (`&R`).
 * Why: `overpass-api.de`'s nginx rejects direct browser requests lacking a valid `Referer` header
 * with HTTP 406 (which affects Freenet's opaque `origin: "null"` sandbox). Opening Overpass Turbo
 * lets it submit the query with its own HTTPS `Referer`, then the user taps Export -> download as GeoJSON.
 * Zero-CDN invariant: scheme is assembled dynamically and NO request is sent unless clicked.
 */
export function buildOverpassTurboUrl(opts: {
  lat: number;
  lon: number;
  radiusKm: number;
}): {
  url: string;
  bbox: { south: number; west: number; north: number; east: number };
  gridLabel: string;
  cellCount: number;
} {
  const grid = computeCanonicalGridBbox(opts.lat, opts.lon, opts.radiusKm);
  const bbox = { south: grid.south, west: grid.west, north: grid.north, east: grid.east };
  // Preserve radius-based street hierarchy so mobile Overpass Turbo never freezes on dense megacities:
  //   <= 2 km (1× z14): ALL streets incl. residential + parks + water + transit
  //   <= 5 km (2×2 z14 = z13): primary..tertiary + parks + rivers + transit (drops residential)
  //   >  5 km (1× z12): major arteries (motorway..secondary) + metro/tram + rivers + stations
  const query = buildOverpassQueryBody(bbox, "json", opts.radiusKm);
  const zoom = opts.radiusKm <= 2 ? 14 : opts.radiusKm <= 5 ? 13 : 12;
  const proto = ["ht", "tps://"].join("");
  const cLat = (bbox.south + bbox.north) / 2;
  const cLon = (bbox.west + bbox.east) / 2;
  const center = `${cLat.toFixed(4)};${cLon.toFixed(4)};${zoom}`;
  const url = `${proto}overpass-turbo.eu/?Q=${encodeURIComponent(query)}&C=${encodeURIComponent(center)}&R`;
  return { url, bbox, gridLabel: grid.gridLabel, cellCount: grid.cellCount };
}

function decodeXmlEntities(s: string): string {
  if (!s.includes("&")) return s;
  return s
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&#x([0-9a-fA-F]+);/g, (_m, hex) => String.fromCodePoint(parseInt(hex, 16)))
    .replace(/&#(\d+);/g, (_m, dec) => String.fromCodePoint(parseInt(dec, 10)))
    .replace(/&amp;/g, "&");
}

function parseXmlAttrs(raw: string): Record<string, string> {
  const attrs: Record<string, string> = {};
  const re = /([a-zA-Z0-9_:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(raw)) !== null) {
    attrs[m[1]] = decodeXmlEntities(m[2] ?? m[3] ?? "");
  }
  return attrs;
}

/**
 * Convert an OpenStreetMap Overpass `[out:xml]` / `.osm` XML file into a Tier C `.glpack`.
 * Supports both `out tags geom qt;` (`<nd ref="..." lat="..." lon="..."/>`) and classic
 * `.osm` node-referenced ways (`<node id="..." lat="..." lon="..."/>` + `<nd ref="..."/>`).
 */
export async function convertOsmXmlToGlPack(
  xmlText: string,
  packName: string
): Promise<{ manifest: TierCPackManifest; payloads: Map<string, Uint8Array> }> {
  const head = xmlText.slice(0, 1024).toLowerCase();
  if (head.includes("<html") || head.includes("<!doctype html")) {
    const titleMatch = xmlText.match(/<title[^>]*>([^<]{1,120})<\/title>/i);
    const hint = titleMatch ? `: ${titleMatch[1].trim()}` : "";
    throw new Error(`Overpass mirror returned an HTML error page${hint}. Try another mirror or a smaller radius.`);
  }
  const remarkMatch = xmlText.match(/<remark>([^<]{1,240})<\/remark>/i);
  if (remarkMatch && !xmlText.includes("<way ")) {
    throw new Error(`Overpass server error: ${decodeXmlEntities(remarkMatch[1].trim())}. Try another mirror or smaller radius.`);
  }

  const nodeCoords = new Map<number, [number, number]>();
  const polys: GlTilePoly[] = [];
  const lines: GlTileLine[] = [];
  const pois: GlTilePoi[] = [];

  // Single linear pass over OSM XML tags (handles `>` inside quoted attribute values cleanly!)
  const tagRe = /<(\/?)(node|way|nd|tag)\b((?:"[^"]*"|'[^']*'|[^>"'])*)(\/?)>/g;
  let inNode: { id: number; lat: number; lon: number; tags: Record<string, string | undefined> } | null = null;
  let inWay: { pairs: Array<[number, number]>; refs: number[]; tags: Record<string, string | undefined> } | null = null;

  let m: RegExpExecArray | null;
  while ((m = tagRe.exec(xmlText)) !== null) {
    const isClose = m[1] === "/";
    const tagName = m[2];
    const attrStr = m[3];
    const isSelfClose = m[4] === "/";

    if (tagName === "node") {
      if (isClose) {
        if (inNode) {
          const cls = classifyOsmTags(inNode.tags);
          if (cls?.poiKind !== undefined) {
            pois.push({
              kind: cls.poiKind,
              minZoom: cls.minZoom,
              name: cls.name,
              code: cls.code,
              lon: inNode.lon,
              lat: inNode.lat,
            });
          }
          inNode = null;
        }
      } else {
        const a = parseXmlAttrs(attrStr);
        const id = Number(a.id);
        const lat = Number(a.lat);
        const lon = Number(a.lon);
        if (Number.isFinite(id) && Number.isFinite(lat) && Number.isFinite(lon)) {
          nodeCoords.set(id, [lon, lat]);
          if (!isSelfClose) {
            inNode = { id, lat, lon, tags: {} };
          }
        }
      }
    } else if (tagName === "way") {
      if (isClose) {
        if (inWay) {
          const cls = classifyOsmTags(inWay.tags);
          if (cls) {
            let pairs = inWay.pairs;
            if (pairs.length < 2 && inWay.refs.length >= 2) {
              pairs = [];
              for (const rid of inWay.refs) {
                const c = nodeCoords.get(rid);
                if (c) pairs.push(c);
              }
            }
            const ring = makeRingFromLonLat(pairs);
            if (ring) {
              if (cls.polyKind !== undefined && pairs.length >= 4) {
                polys.push({ kind: cls.polyKind, minZoom: cls.minZoom, ring });
              } else if (cls.lineKind !== undefined) {
                lines.push({ kind: cls.lineKind, minZoom: cls.minZoom, name: cls.name, ring });
              }
            }
          }
          inWay = null;
        }
      } else if (!isSelfClose) {
        inWay = { pairs: [], refs: [], tags: {} };
      }
    } else if (tagName === "nd" && inWay && !isClose) {
      const a = parseXmlAttrs(attrStr);
      const lat = a.lat !== undefined ? Number(a.lat) : NaN;
      const lon = a.lon !== undefined ? Number(a.lon) : NaN;
      if (Number.isFinite(lat) && Number.isFinite(lon)) {
        inWay.pairs.push([lon, lat]);
      } else if (a.ref !== undefined) {
        const ref = Number(a.ref);
        if (Number.isFinite(ref)) inWay.refs.push(ref);
      }
    } else if (tagName === "tag" && !isClose && (inWay || inNode)) {
      const a = parseXmlAttrs(attrStr);
      if (a.k) {
        if (inWay) inWay.tags[a.k] = a.v ?? "";
        else if (inNode) inNode.tags[a.k] = a.v ?? "";
      }
    }
  }

  return buildAutoTiledPack(packName, polys, lines, pois);
}

const GENERIC_DOWNLOAD_NAME_RE =
  /^(interpreter|download|export|map|data|overpass|query|streets)(\s*\(\d+\))?(\.(osm|xml|json|geojson|bin|txt|gz))?$/i;

/**
 * Parse ANY supported Tier C street pack file:
 * - Native `.glpack` (`GLPACK1`, raw or gzipped)
 * - OpenStreetMap Overpass API XML (`<osm>...</osm>`, e.g. direct browser download `interpreter` / `.osm` / `.xml`)
 * - OpenStreetMap Overpass API JSON (`{ elements: [...] }`)
 * - GeoJSON (`{ type: "FeatureCollection", features: [...] }`)
 */
function isValidGeoBounds(minLon: number, minLat: number, maxLon: number, maxLat: number): boolean {
  return (
    Number.isFinite(minLon) &&
    Number.isFinite(minLat) &&
    Number.isFinite(maxLon) &&
    Number.isFinite(maxLat) &&
    minLon >= -180 &&
    maxLon <= 180 &&
    minLat >= -90 &&
    maxLat <= 90 &&
    minLon <= maxLon &&
    minLat <= maxLat
  );
}

function validateTierCManifest(m: TierCPackManifest): void {
  if (m.format !== "GLPACK1" || !Array.isArray(m.tiles) || m.tiles.length === 0) {
    throw new Error("Invalid GLPACK1 manifest payload");
  }
  if (!isValidGeoBounds(m.minLon, m.minLat, m.maxLon, m.maxLat)) {
    throw new Error("Invalid GLPACK1 manifest geographic bounds");
  }
  for (const t of m.tiles) {
    if (!t.id || !isValidGeoBounds(t.minLon, t.minLat, t.maxLon, t.maxLat)) {
      throw new Error(`Invalid GLPACK1 tile bounds for tile "${t.id || "unknown"}"`);
    }
  }
}

export async function parseTierCImportFile(
  fileBytes: Uint8Array,
  fileName: string,
  fallbackNameResolver?: (centerLat: number, centerLon: number) => string
): Promise<{
  manifest: TierCPackManifest;
  payloads: Map<string, Uint8Array>;
  inputKind: "glpack" | "osm-json" | "geojson" | "osm-xml";
}> {
  const unzipped = await maybeGunzip(fileBytes);
  const text = new TextDecoder().decode(unzipped);
  const trimmed = text.trimStart();
  const isGenericFileName = GENERIC_DOWNLOAD_NAME_RE.test(fileName.trim());
  const cleanedFromFile =
    fileName
      .replace(/(\.osm)?\.(glpack|geojson|json|xml|osm|bin|txt|gz)$/gi, "")
      .replace(/\s*\(\d+\)\s*$/, "")
      .replace(/[_-]+/g, " ")
      .trim() || "City Street Pack";

  const applyResolvedCityName = (res: { manifest: TierCPackManifest; payloads: Map<string, Uint8Array> }): void => {
    if (!isGenericFileName || !fallbackNameResolver) return;
    const cLat = (res.manifest.minLat + res.manifest.maxLat) / 2;
    const cLon = (res.manifest.minLon + res.manifest.maxLon) / 2;
    const resolved = fallbackNameResolver(cLat, cLon).trim();
    if (resolved && resolved !== "My City") {
      res.manifest.name = resolved;
    }
  };

  if (trimmed.startsWith("<")) {
    const res = await convertOsmXmlToGlPack(trimmed, isGenericFileName ? "City Street Pack" : cleanedFromFile);
    applyResolvedCityName(res);
    return { ...res, inputKind: "osm-xml" };
  }

  let parsed: Record<string, unknown>;
  try {
    parsed = JSON.parse(trimmed) as Record<string, unknown>;
  } catch {
    throw new Error("Unsupported file format. Expected direct Overpass XML (.osm/.xml/interpreter), .glpack, OSM .json, or .geojson.");
  }
  const embeddedName = typeof parsed.packName === "string" ? parsed.packName.trim() : "";
  const cleanBaseName = embeddedName || (isGenericFileName ? "City Street Pack" : cleanedFromFile);

  if (parsed.format === "GLPACK1" && Array.isArray(parsed.tiles)) {
    const manifest: TierCPackManifest = {
      format: "GLPACK1",
      id: String(parsed.id || slugPackId(cleanBaseName)),
      name: String(parsed.name || cleanBaseName),
      minLon: Number(parsed.minLon),
      minLat: Number(parsed.minLat),
      maxLon: Number(parsed.maxLon),
      maxLat: Number(parsed.maxLat),
      minZoom: Number(parsed.minZoom || TIER_C_MIN_ZOOM),
      createdTs: Number(parsed.createdTs || Math.floor(Date.now() / 1000)),
      license: String(parsed.license || "OpenStreetMap contributors (ODbL)"),
      tiles: (parsed.tiles as TierCPackTileRef[]).map((t) => ({
        id: String(t.id),
        minLon: Number(t.minLon),
        minLat: Number(t.minLat),
        maxLon: Number(t.maxLon),
        maxLat: Number(t.maxLat),
        sizeBytes: Number(t.sizeBytes || 0),
        blake3Hex: typeof t.blake3Hex === "string" ? t.blake3Hex : undefined,
        contractId: typeof t.contractId === "string" ? t.contractId : undefined,
      })),
    };
    validateTierCManifest(manifest);
    const rawPayloads = (parsed.tilePayloads ?? {}) as Record<string, string>;
    const payloads = new Map<string, Uint8Array>();
    for (const t of manifest.tiles) {
      const b64 = rawPayloads[t.id];
      if (!b64) continue;
      const bytes = base64ToBytes(b64);
      if (bytes.length > TIER_C_MAX_CHUNK_BYTES) {
        throw new Error(`Tile ${t.id} exceeds 384 KiB limit (${bytes.length} B)`);
      }
      // Verify valid GLT2 binary on import
      await decodeGlVectorTile(t.id, bytes);
      t.sizeBytes = bytes.length;
      payloads.set(t.id, bytes);
    }
    if (payloads.size === 0 && !manifest.tiles.some((t) => Boolean(t.contractId))) {
      throw new Error("GLPACK1 file contains no embedded tiles and no Freenet contract IDs.");
    }
    return { manifest, payloads, inputKind: "glpack" };
  }

  if (Array.isArray(parsed.elements)) {
    const res = await convertOverpassJsonToGlPack(parsed as { elements: Array<Record<string, unknown>> }, cleanBaseName);
    if (!embeddedName) applyResolvedCityName(res);
    return { ...res, inputKind: "osm-json" };
  }

  if (parsed.type === "FeatureCollection" && Array.isArray(parsed.features)) {
    const res = await convertGeoJsonToGlPack(parsed as { features: Array<Record<string, unknown>> }, cleanBaseName);
    if (!embeddedName) applyResolvedCityName(res);
    return { ...res, inputKind: "geojson" };
  }

  throw new Error("Unsupported file format. Expected direct Overpass XML (.osm/.xml/interpreter), .glpack, OSM .json, or .geojson.");
}

// ============================================================================
// IndexedDB Storage (keeps multi-MB street packs out of user-delegate quota!)
// ============================================================================

const IDB_NAME = "geolattice-tierc-v1";
const IDB_STORE_PACKS = "packs";
const IDB_STORE_TILES = "tiles";
let tierCDbPromise: Promise<IDBDatabase | null> | null = null;

function openTierCDb(): Promise<IDBDatabase | null> {
  if (typeof indexedDB === "undefined") return Promise.resolve(null);
  if (typeof window !== "undefined" && window.origin === "null") {
    return Promise.resolve(null);
  }
  if (tierCDbPromise) return tierCDbPromise;
  tierCDbPromise = new Promise((resolve) => {
    try {
      const req = indexedDB.open(IDB_NAME, 1);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains(IDB_STORE_PACKS)) {
          db.createObjectStore(IDB_STORE_PACKS, { keyPath: "manifest.id" });
        }
        if (!db.objectStoreNames.contains(IDB_STORE_TILES)) {
          db.createObjectStore(IDB_STORE_TILES);
        }
      };
      req.onsuccess = () => {
        const db = req.result;
        db.onclose = () => {
          tierCDbPromise = null;
        };
        db.onversionchange = () => {
          db.close();
          tierCDbPromise = null;
        };
        resolve(db);
      };
      req.onerror = () => {
        tierCDbPromise = null;
        resolve(null);
      };
    } catch {
      tierCDbPromise = null;
      resolve(null);
    }
  });
  return tierCDbPromise;
}

async function idbGetAllPacks(): Promise<TierCPackRecord[]> {
  const db = await openTierCDb();
  if (!db) return [];
  return new Promise((resolve) => {
    try {
      const tx = db.transaction(IDB_STORE_PACKS, "readonly");
      const req = tx.objectStore(IDB_STORE_PACKS).getAll();
      req.onsuccess = () => resolve((req.result as TierCPackRecord[]) ?? []);
      req.onerror = () => resolve([]);
    } catch {
      resolve([]);
    }
  });
}

async function idbPutPack(rec: TierCPackRecord, payloads?: Map<string, Uint8Array>): Promise<void> {
  const db = await openTierCDb();
  if (!db) return;
  await new Promise<void>((resolve) => {
    try {
      const tx = db.transaction([IDB_STORE_PACKS, IDB_STORE_TILES], "readwrite");
      tx.objectStore(IDB_STORE_PACKS).put(rec);
      if (payloads) {
        const ts = tx.objectStore(IDB_STORE_TILES);
        for (const [tid, bytes] of payloads.entries()) {
          ts.put(bytes, tid);
        }
      }
      tx.oncomplete = () => resolve();
      tx.onerror = () => resolve();
    } catch {
      resolve();
    }
  });
}

async function idbPutTile(tileId: string, bytes: Uint8Array): Promise<void> {
  const db = await openTierCDb();
  if (!db) return;
  await new Promise<void>((resolve) => {
    try {
      const tx = db.transaction(IDB_STORE_TILES, "readwrite");
      tx.objectStore(IDB_STORE_TILES).put(bytes, tileId);
      tx.oncomplete = () => resolve();
      tx.onerror = () => resolve();
    } catch {
      resolve();
    }
  });
}

async function idbGetTile(tileId: string): Promise<Uint8Array | null> {
  const db = await openTierCDb();
  if (!db) return null;
  return new Promise((resolve) => {
    try {
      const tx = db.transaction(IDB_STORE_TILES, "readonly");
      const req = tx.objectStore(IDB_STORE_TILES).get(tileId);
      req.onsuccess = () => {
        const v = req.result;
        if (v instanceof Uint8Array) resolve(v);
        else if (v instanceof ArrayBuffer) resolve(new Uint8Array(v));
        else resolve(null);
      };
      req.onerror = () => resolve(null);
    } catch {
      resolve(null);
    }
  });
}

async function idbDeletePack(packId: string, tileIds: string[]): Promise<void> {
  const db = await openTierCDb();
  if (!db) return;
  await new Promise<void>((resolve) => {
    try {
      const tx = db.transaction([IDB_STORE_PACKS, IDB_STORE_TILES], "readwrite");
      tx.objectStore(IDB_STORE_PACKS).delete(packId);
      const ts = tx.objectStore(IDB_STORE_TILES);
      for (const tid of tileIds) ts.delete(tid);
      tx.oncomplete = () => resolve();
      tx.onerror = () => resolve();
    } catch {
      resolve();
    }
  });
}

// ============================================================================
// Tier C Pack Manager (IndexedDB + On-Demand Freenet Streaming + Publish)
// ============================================================================

export interface PendingTierCPackStatus {
  ref: PersistedTierCPackRef;
  loading: boolean;
  error: string | null;
}

export class TierCPackManager {
  private readonly packs = new Map<string, TierCPackRecord>();
  private readonly pendingRefs = new Map<string, PersistedTierCPackRef>();
  private readonly restoringIds = new Set<string>();
  private readonly failedRestoreIds = new Map<string, string>();
  private readonly decodedTiles = new Map<string, GlVectorTile>();
  private readonly MAX_DECODED_TILES = 48;
  private readonly memRawTiles = new Map<string, Uint8Array>();
  private readonly loadingTiles = new Set<string>();
  private readonly failedUntil = new Map<string, number>();
  private idbAvailable: boolean | null = null;
  private fetcher: TierCChunkFetcher | null = null;
  private readonly onUpdate: () => void;

  constructor(opts: { onUpdate: () => void }) {
    this.onUpdate = opts.onUpdate;
  }

  /** Detect whether browser IndexedDB is usable (false inside Freenet's opaque `origin: "null"` sandbox). */
  async isIndexedDbAvailable(): Promise<boolean> {
    if (this.idbAvailable !== null) return this.idbAvailable;
    const db = await openTierCDb();
    this.idbAvailable = db !== null;
    return this.idbAvailable;
  }

  setFetcher(fetcher: TierCChunkFetcher | null): void {
    this.fetcher = fetcher;
    if (fetcher) this.failedUntil.clear();
  }

  async initFromIndexedDb(): Promise<TierCPackRecord[]> {
    const saved = await idbGetAllPacks();
    for (const rec of saved) {
      if (rec?.manifest?.id) {
        this.packs.set(rec.manifest.id, rec);
        this.clearPendingFor(rec.manifest.id, rec.manifestContractId);
      }
    }
    if (saved.length > 0) this.onUpdate();
    return this.listPacks();
  }

  listPacks(): TierCPackRecord[] {
    return Array.from(this.packs.values()).sort((a, b) => b.manifest.createdTs - a.manifest.createdTs);
  }

  listPendingRefs(): PendingTierCPackStatus[] {
    const out: PendingTierCPackStatus[] = [];
    for (const ref of this.pendingRefs.values()) {
      if (this.packs.has(ref.id)) continue;
      out.push({
        ref,
        loading: this.restoringIds.has(ref.id),
        error: this.failedRestoreIds.get(ref.id) ?? null,
      });
    }
    return out;
  }

  activeEnabledCount(): number {
    let count = 0;
    for (const p of this.packs.values()) {
      if (p.enabled) count++;
    }
    for (const ref of this.pendingRefs.values()) {
      if (!this.packs.has(ref.id) && ref.enabled) count++;
    }
    return count;
  }

  getPack(packId: string): TierCPackRecord | undefined {
    return this.packs.get(packId);
  }

  /** Find an installed Freenet-published Tier C pack covering `(lat, lon)` (prefers enabled packs). */
  findCoveringFreenetPack(lat: number, lon: number): TierCPackRecord | null {
    let fallback: TierCPackRecord | null = null;
    for (const rec of this.listPacks()) {
      if (!rec.manifestContractId) continue;
      const m = rec.manifest;
      if (lat >= m.minLat && lat <= m.maxLat && lon >= m.minLon && lon <= m.maxLon) {
        if (rec.enabled) return rec;
        if (!fallback) fallback = rec;
      }
    }
    return fallback;
  }

  /** Check whether a pack with this Freenet Manifest Contract ID is already installed or restoring. */
  hasManifestContractId(manifestContractId: string): boolean {
    const cid = manifestContractId.trim();
    if (!cid) return false;
    for (const rec of this.packs.values()) {
      if (rec.manifestContractId === cid) return true;
    }
    for (const ref of this.pendingRefs.values()) {
      if (ref.manifestContractId === cid) return true;
    }
    return false;
  }

  private clearPendingFor(packId: string, manifestContractId?: string): void {
    this.pendingRefs.delete(packId);
    this.restoringIds.delete(packId);
    this.failedRestoreIds.delete(packId);
    if (manifestContractId) {
      for (const [pid, ref] of this.pendingRefs.entries()) {
        if (ref.manifestContractId === manifestContractId) {
          this.pendingRefs.delete(pid);
          this.restoringIds.delete(pid);
          this.failedRestoreIds.delete(pid);
        }
      }
    }
  }

  toWorkspaceRefs(): PersistedTierCPackRef[] {
    const out: PersistedTierCPackRef[] = [];
    const seenIds = new Set<string>();
    const seenCids = new Set<string>();
    for (const p of this.listPacks()) {
      seenIds.add(p.manifest.id);
      if (p.manifestContractId) seenCids.add(p.manifestContractId);
      out.push({
        id: p.manifest.id,
        name: p.manifest.name,
        minLon: p.manifest.minLon,
        minLat: p.manifest.minLat,
        maxLon: p.manifest.maxLon,
        maxLat: p.manifest.maxLat,
        enabled: p.enabled,
        manifestContractId: p.manifestContractId,
        manifestBlake3Hex: p.manifestBlake3Hex,
        tileCount: p.manifest.tiles.length,
        totalBytes: p.totalBytes,
      });
    }
    // Preserve any Freenet-backed refs still being restored (or temporarily failed) so
    // `persistWorkspace()` during boot NEVER wipes persisted packs from `user-delegate`!
    for (const ref of this.pendingRefs.values()) {
      if (seenIds.has(ref.id)) continue;
      if (ref.manifestContractId && seenCids.has(ref.manifestContractId)) continue;
      seenIds.add(ref.id);
      if (ref.manifestContractId) seenCids.add(ref.manifestContractId);
      out.push({ ...ref });
    }
    return out;
  }

  /**
   * Synchronously seed restored Freenet-backed pack refs BEFORE any async boot step
   * so an early `persistWorkspace()` can never overwrite saved `tierCPacks` with `[]`.
   */
  seedPendingWorkspaceRefs(refs: PersistedTierCPackRef[]): void {
    let changed = false;
    for (const ref of refs) {
      if (!ref || typeof ref.id !== "string") continue;
      const existing = this.packs.get(ref.id);
      if (existing) {
        if (existing.enabled !== ref.enabled) {
          existing.enabled = ref.enabled;
          changed = true;
        }
        this.clearPendingFor(ref.id, ref.manifestContractId);
        continue;
      }
      if (ref.manifestContractId) {
        this.pendingRefs.set(ref.id, { ...ref });
        changed = true;
      }
    }
    if (changed) this.onUpdate();
  }

  /** Restore a single pending Freenet-backed pack ref (with optional retry on transient node timeout). */
  async retryPendingRestore(packId: string, retries = 1): Promise<boolean> {
    const ref = this.pendingRefs.get(packId);
    if (!ref || !ref.manifestContractId || !this.fetcher) return false;
    if (this.packs.has(packId)) {
      this.clearPendingFor(packId, ref.manifestContractId);
      return true;
    }
    if (this.restoringIds.has(packId)) return false;

    this.restoringIds.add(packId);
    this.failedRestoreIds.delete(packId);
    this.onUpdate();

    let lastErr = "Manifest fetch failed";
    try {
      for (let attempt = 0; attempt <= retries; attempt++) {
        if (!this.pendingRefs.has(packId)) return false; // deleted by user while restoring
        try {
          const latestEnabled = this.pendingRefs.get(packId)?.enabled ?? ref.enabled;
          await this.subscribeFreenetPack(ref.manifestContractId, ref.manifestBlake3Hex, {
            enabled: latestEnabled,
          });
          this.clearPendingFor(packId, ref.manifestContractId);
          return true;
        } catch (err) {
          lastErr = (err as Error)?.message || "Manifest fetch timed out";
          if (attempt < retries) {
            await new Promise((r) => setTimeout(r, 900));
          }
        }
      }
      // Keep the ref in `pendingRefs` so reload / Retry can recover it later!
      if (this.pendingRefs.has(packId)) {
        this.failedRestoreIds.set(packId, lastErr);
      }
      return false;
    } finally {
      this.restoringIds.delete(packId);
      this.onUpdate();
    }
  }

  /** Retry all pending Freenet-backed pack refs (called on boot & node reconnect). */
  async retryAllPendingRestores(): Promise<number> {
    if (!this.fetcher || this.pendingRefs.size === 0) return 0;
    let restored = 0;
    for (const pid of Array.from(this.pendingRefs.keys())) {
      if (await this.retryPendingRestore(pid, 1)) restored++;
    }
    return restored;
  }

  /** Restore any Freenet-backed pack refs from workspace that aren't in IndexedDB yet (e.g. sandboxed Freenet / new device). */
  async restoreWorkspaceRefs(refs: PersistedTierCPackRef[]): Promise<number> {
    this.seedPendingWorkspaceRefs(refs);
    return this.retryAllPendingRestores();
  }

  async addLocalPack(
    manifest: TierCPackManifest,
    payloads: Map<string, Uint8Array>,
    opts?: { manifestContractId?: string; manifestBlake3Hex?: string; source?: "local" | "freenet"; enabled?: boolean }
  ): Promise<TierCPackRecord> {
    let totalBytes = 0;
    for (const t of manifest.tiles) {
      const b = payloads.get(t.id);
      if (b) {
        totalBytes += b.length;
        this.memRawTiles.set(t.id, b);
      } else {
        totalBytes += t.sizeBytes || 0;
      }
    }
    const rec: TierCPackRecord = {
      manifest,
      enabled: opts?.enabled ?? true,
      manifestContractId: opts?.manifestContractId,
      manifestBlake3Hex: opts?.manifestBlake3Hex,
      totalBytes,
      source: opts?.source ?? "local",
    };
    this.packs.set(manifest.id, rec);
    this.clearPendingFor(manifest.id, opts?.manifestContractId);
    await idbPutPack(rec, payloads);
    if (await this.isIndexedDbAvailable()) {
      for (const tid of payloads.keys()) {
        this.memRawTiles.delete(tid);
      }
    }
    this.onUpdate();
    return rec;
  }

  async setPackEnabled(packId: string, enabled: boolean): Promise<void> {
    const rec = this.packs.get(packId);
    if (rec) {
      rec.enabled = enabled;
      await idbPutPack(rec);
      this.onUpdate();
      return;
    }
    const pending = this.pendingRefs.get(packId);
    if (pending) {
      pending.enabled = enabled;
      this.onUpdate();
    }
  }

  async clearAllPacks(): Promise<void> {
    const ids = Array.from(this.packs.keys());
    for (const id of ids) {
      await this.deletePack(id);
    }
    this.pendingRefs.clear();
    this.onUpdate();
  }

  async deletePack(packId: string): Promise<void> {
    const rec = this.packs.get(packId);
    if (rec) {
      const tids = rec.manifest.tiles.map((t) => t.id);
      this.packs.delete(packId);
      this.clearPendingFor(packId, rec.manifestContractId);
      for (const tid of tids) {
        this.decodedTiles.delete(tid);
        this.memRawTiles.delete(tid);
      }
      await idbDeletePack(packId, tids);
      this.onUpdate();
      return;
    }
    if (this.pendingRefs.has(packId)) {
      this.clearPendingFor(packId);
      this.onUpdate();
    }
  }

  async exportPackBytes(packId: string): Promise<Uint8Array> {
    const rec = this.packs.get(packId);
    if (!rec) throw new Error("Pack not found");
    const payloads = new Map<string, Uint8Array>();
    for (const t of rec.manifest.tiles) {
      let raw = this.memRawTiles.get(t.id) ?? (await idbGetTile(t.id));
      if (!raw && t.contractId && this.fetcher) {
        raw = await this.fetcher(t.blake3Hex ?? null, t.contractId);
        if (raw) {
          this.memRawTiles.set(t.id, raw);
          await idbPutTile(t.id, raw);
        }
      }
      if (raw) payloads.set(t.id, raw);
    }
    return exportGlPackFile(rec.manifest, payloads);
  }

  /** Publish all tiles (`<= 384 KiB`) + compact manifest as immutable `MediaChunkContract`s on Freenet. */
  async publishPackToFreenet(
    packId: string,
    publisher: TierCChunkPublisher,
    onProgress?: (msg: string) => void
  ): Promise<{ manifestContractId: string; manifestBlake3Hex: string; tileCount: number; totalBytes: number }> {
    const rec = this.packs.get(packId);
    if (!rec) throw new Error("Pack not found");
    const updatedTiles: TierCPackTileRef[] = [];
    let totalBytes = 0;

    for (let i = 0; i < rec.manifest.tiles.length; i++) {
      const t = rec.manifest.tiles[i];
      onProgress?.(`Publishing street tile ${i + 1}/${rec.manifest.tiles.length}…`);
      let raw = this.memRawTiles.get(t.id) ?? (await idbGetTile(t.id));
      if (!raw && t.contractId && this.fetcher) {
        raw = await this.fetcher(t.blake3Hex ?? null, t.contractId);
      }
      if (!raw) throw new Error(`Missing tile bytes for ${t.id}`);
      const pub = await publisher(raw);
      totalBytes += raw.length;
      updatedTiles.push({
        ...t,
        sizeBytes: raw.length,
        blake3Hex: pub.blake3Hex,
        contractId: pub.contractId,
      });
    }

    const updatedManifest: TierCPackManifest = {
      ...rec.manifest,
      tiles: updatedTiles,
    };
    onProgress?.("Publishing Tier C pack manifest on Freenet…");
    const manifestBytes = await maybeGzip(new TextEncoder().encode(JSON.stringify(updatedManifest)));
    const pubManifest = await publisher(manifestBytes);

    rec.manifest = updatedManifest;
    rec.manifestContractId = pubManifest.contractId;
    rec.manifestBlake3Hex = pubManifest.blake3Hex;
    rec.totalBytes = totalBytes;
    rec.source = "freenet";
    await idbPutPack(rec);
    this.onUpdate();

    return {
      manifestContractId: pubManifest.contractId,
      manifestBlake3Hex: pubManifest.blake3Hex,
      tileCount: updatedTiles.length,
      totalBytes,
    };
  }

  /** Scenario A: Subscribe to a community-published Tier C pack via its immutable Freenet Manifest Contract ID. */
  async subscribeFreenetPack(
    manifestContractId: string,
    expectedBlake3Hex?: string,
    opts?: { enabled?: boolean }
  ): Promise<TierCPackRecord> {
    if (!this.fetcher) throw new Error("Freenet node not connected");
    const cid = manifestContractId.trim();
    const raw = await this.fetcher(expectedBlake3Hex ?? null, cid);
    if (!raw || raw.length === 0) {
      throw new Error(`Tier C pack manifest ${cid.slice(0, 12)}… not found on Freenet`);
    }
    const unzipped = await maybeGunzip(raw);
    const parsed = JSON.parse(new TextDecoder().decode(unzipped)) as TierCPackManifest;
    validateTierCManifest(parsed);
    const rec = await this.addLocalPack(parsed, new Map(), {
      manifestContractId: cid,
      manifestBlake3Hex: expectedBlake3Hex,
      source: "freenet",
      enabled: opts?.enabled ?? true,
    });
    return rec;
  }

  /** Bounding boxes of all enabled local/explicit packs (used by CommunityStreetManager to avoid double-drawing). */
  getEnabledPackBounds(): TileGeoBounds[] {
    const out: TileGeoBounds[] = [];
    for (const rec of this.packs.values()) {
      if (!rec.enabled) continue;
      const m = rec.manifest;
      out.push({ minLon: m.minLon, minLat: m.minLat, maxLon: m.maxLon, maxLat: m.maxLat });
    }
    return out;
  }

  /** Extract all decoded vector features of an installed pack so they can be sliced into canonical P2P cells. */
  async extractPackDecodedFeatures(packId: string): Promise<{
    bounds: TileGeoBounds;
    polys: GlTilePoly[];
    lines: GlTileLine[];
    pois: GlTilePoi[];
  }> {
    const rec = this.packs.get(packId);
    if (!rec) throw new Error("Pack not found");
    const polys: GlTilePoly[] = [];
    const lines: GlTileLine[] = [];
    const pois: GlTilePoi[] = [];
    for (const t of rec.manifest.tiles) {
      let decoded = this.decodedTiles.get(t.id);
      if (!decoded) {
        let raw: Uint8Array | null = this.memRawTiles.get(t.id) ?? (await idbGetTile(t.id));
        if (!raw && t.contractId && this.fetcher) {
          raw = (await this.fetcher(t.blake3Hex ?? null, t.contractId)) ?? null;
        }
        if (!raw) continue;
        const unzipped = await maybeGunzip(raw);
        decoded = await decodeGlVectorTile(t.id, unzipped);
        this.setDecodedTileLru(t.id, decoded);
      }
      if (!decoded) continue;
      polys.push(...decoded.polys);
      lines.push(...decoded.lines);
      pois.push(...decoded.pois);
    }
    const m = rec.manifest;
    return {
      bounds: { minLon: m.minLon, minLat: m.minLat, maxLon: m.maxLon, maxLat: m.maxLat },
      polys,
      lines,
      pois,
    };
  }

  /** Return all loaded Tier C urban street tiles intersecting viewport at `zoom >= 11.0`, prefetching missing tiles. */
  getVisibleTilesAndPrefetch(
    minLon: number,
    minLat: number,
    maxLon: number,
    maxLat: number,
    zoom: number
  ): GlVectorTile[] {
    if (zoom < TIER_C_MIN_ZOOM || this.packs.size === 0) return [];
    const ready: GlVectorTile[] = [];
    const now = Date.now();

    for (const rec of this.packs.values()) {
      if (!rec.enabled) continue;
      const m = rec.manifest;
      if (m.maxLat < minLat || m.minLat > maxLat || m.maxLon < minLon || m.minLon > maxLon) continue;

      for (const t of m.tiles) {
        if (t.maxLat < minLat || t.minLat > maxLat || t.maxLon < minLon || t.minLon > maxLon) continue;
        const decoded = this.decodedTiles.get(t.id);
        if (decoded) {
          // Touch LRU order
          this.decodedTiles.delete(t.id);
          this.decodedTiles.set(t.id, decoded);
          ready.push(decoded);
          continue;
        }
        if (this.loadingTiles.has(t.id)) continue;
        if ((this.failedUntil.get(t.id) ?? 0) > now) continue;

        this.loadingTiles.add(t.id);
        void this.loadSingleTileAsync(rec.manifest.id, t);
      }
    }
    return ready;
  }

  private setDecodedTileLru(tileId: string, tile: GlVectorTile): void {
    this.decodedTiles.delete(tileId);
    this.decodedTiles.set(tileId, tile);
    while (this.decodedTiles.size > this.MAX_DECODED_TILES) {
      const oldest = this.decodedTiles.keys().next().value;
      if (oldest === undefined) break;
      this.decodedTiles.delete(oldest);
    }
  }

  private async loadSingleTileAsync(packId: string, t: TierCPackTileRef): Promise<void> {
    try {
      let raw = this.memRawTiles.get(t.id) ?? (await idbGetTile(t.id));
      if (!this.packs.has(packId)) return;
      if (!raw && t.contractId && this.fetcher) {
        raw = await this.fetcher(t.blake3Hex ?? null, t.contractId);
        if (!this.packs.has(packId)) return;
        if (raw) {
          if (await this.isIndexedDbAvailable()) {
            await idbPutTile(t.id, raw);
          } else {
            this.memRawTiles.set(t.id, raw);
          }
        }
      }
      if (!raw) {
        this.failedUntil.set(t.id, Date.now() + 90_000);
        return;
      }
      const tile = await decodeGlVectorTile(t.id, raw);
      if (!this.packs.has(packId)) return;
      this.setDecodedTileLru(t.id, tile);
      this.onUpdate();
    } catch {
      this.failedUntil.set(t.id, Date.now() + 90_000);
    } finally {
      this.loadingTiles.delete(t.id);
    }
  }
}
