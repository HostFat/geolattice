#!/usr/bin/env node
/**
 * Packs Natural Earth 10m (Public Domain / CC0) + GeoNames cities5000 (CC-BY 4.0)
 * into GeoLattice's 2-tier Zero-CDN vector basemap:
 *
 * - Tier A (`ui/public/world-ne50m.glmap`, format `GLM2`, gzipped ~330-420 KB):
 *   Bundled directly inside the WebContainer for instant offline boot:
 *   crisp countries/coastlines, major Admin-1 borders, major urban footprints,
 *   lakes, rivers, and ~4,500 global cities.
 *
 * - Tier B (`.verify-tmp/basemap-b/tiles/*.glt`, format `GLT2`, gzipped <= 360 KiB/tile):
 *   Adaptive quadtree regional tiles stored on Freenet as immutable `MediaChunkContract`
 *   chunks (`retirement_authority: None`, verified via BLAKE3):
 *   10m high-precision coastlines, Admin-1 borders, urban areas, highways/roads,
 *   railroads, rivers/lakes, airports, ports, and all ~55-60k GeoNames cities5000 towns.
 *
 * - Global Search Index (`.verify-tmp/basemap-b/search/*.gls`, format `GLS2`, gzipped <= 360 KiB/chunk):
 *   2-3 immutable Freenet chunks covering all ~60k GeoNames municipalities + airports/ports,
 *   lazy-loaded on first search query.
 *
 * - Generates `ui/src/map/basemapCatalog.generated.ts` with exact Rust BLAKE3 hashes and
 *   deterministic `MediaChunkContract` IDs computed via `ui/public/geolattice_common.wasm`.
 */

import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";

const repoRoot = path.resolve(import.meta.dirname, "..");
const srcDir = path.join(repoRoot, ".verify-tmp", "ne10m");
const outDirB = path.join(repoRoot, ".verify-tmp", "basemap-b");
const outTilesDir = path.join(outDirB, "tiles");
const outSearchDir = path.join(outDirB, "search");
const tierAOutPath = path.join(repoRoot, "ui", "public", "world-ne50m.glmap");
const catalogTsPath = path.join(repoRoot, "ui", "src", "map", "basemapCatalog.generated.ts");
const wasmPath = path.join(repoRoot, "ui", "public", "geolattice_common.wasm");
const mediaChunkWasmPath = path.join(repoRoot, "ui", "public", "contracts", "media-chunk.wasm");

const MAX_TILE_BYTES = 350 * 1024; // Safe headroom under 512 KiB MediaChunkContract cap
const MAX_SEARCH_CHUNK_BYTES = 340 * 1024;
const TILE_COORD_SCALE = 100_000; // 1e-5 deg (~1.1 m precision, forward-compatible with Tier C)
const TIER_A_RING_SCALE = 200; // 0.005 deg (~550 m)
const TIER_A_CITY_SCALE = 1000; // 0.001 deg (~110 m)
const TILE_CLIP_MARGIN = 0.04; // deg overlap for clean edges

fs.mkdirSync(outTilesDir, { recursive: true });
fs.mkdirSync(outSearchDir, { recursive: true });

// ---- ByteWriter with zigzag varints ----
class ByteWriter {
  constructor(initialCap = 65536) {
    this.buf = Buffer.allocUnsafe(initialCap);
    this.pos = 0;
  }
  ensure(n) {
    if (this.pos + n <= this.buf.length) return;
    let next = this.buf.length * 2;
    while (next < this.pos + n) next *= 2;
    const grown = Buffer.allocUnsafe(next);
    this.buf.copy(grown, 0, 0, this.pos);
    this.buf = grown;
  }
  u8(v) {
    this.ensure(1);
    this.buf[this.pos++] = v & 0xff;
  }
  u32(v) {
    this.ensure(4);
    this.buf.writeUInt32LE(v >>> 0, this.pos);
    this.pos += 4;
  }
  i32(v) {
    this.ensure(4);
    this.buf.writeInt32LE(v | 0, this.pos);
    this.pos += 4;
  }
  ascii(s) {
    this.ensure(s.length);
    for (let i = 0; i < s.length; i++) this.buf[this.pos++] = s.charCodeAt(i) & 0xff;
  }
  varUint(v) {
    let n = v >>> 0;
    this.ensure(5);
    while (n >= 0x80) {
      this.buf[this.pos++] = (n & 0x7f) | 0x80;
      n >>>= 7;
    }
    this.buf[this.pos++] = n;
  }
  varSint(v) {
    const iv = v | 0;
    const zz = ((iv << 1) ^ (iv >> 31)) >>> 0;
    this.varUint(zz);
  }
  str(s) {
    const raw = Buffer.from(s || "", "utf8");
    const len = Math.min(255, raw.length);
    this.u8(len);
    this.ensure(len);
    raw.copy(this.buf, this.pos, 0, len);
    this.pos += len;
  }
  fixedAscii2(s) {
    const a = s && s.length > 0 ? s.charCodeAt(0) & 0x7f : 0x20;
    const b = s && s.length > 1 ? s.charCodeAt(1) & 0x7f : 0x20;
    this.u8(a);
    this.u8(b);
  }
  writeDeltaRing(pts, originLon = 0, originLat = 0) {
    // pts is flat Int32 array [lon0, lat0, lon1, lat1, ...]
    const count = pts.length / 2;
    let minLon = 2147483647, minLat = 2147483647, maxLon = -2147483648, maxLat = -2147483648;
    for (let i = 0; i < pts.length; i += 2) {
      const x = pts[i], y = pts[i + 1];
      if (x < minLon) minLon = x;
      if (x > maxLon) maxLon = x;
      if (y < minLat) minLat = y;
      if (y > maxLat) maxLat = y;
    }
    this.varSint(minLon - originLon);
    this.varSint(minLat - originLat);
    this.varSint(maxLon - originLon);
    this.varSint(maxLat - originLat);
    this.varUint(count);
    let px = originLon, py = originLat;
    for (let i = 0; i < pts.length; i += 2) {
      const x = pts[i], y = pts[i + 1];
      this.varSint(x - px);
      this.varSint(y - py);
      px = x;
      py = y;
    }
  }
  finish() {
    return this.buf.subarray(0, this.pos);
  }
}

// ---- Geometry helpers (Douglas-Peucker, Sutherland-Hodgman, Cohen-Sutherland) ----
function sqDistToSeg(p, a, b) {
  let x = a[0], y = a[1];
  let dx = b[0] - x, dy = b[1] - y;
  if (dx !== 0 || dy !== 0) {
    const t = ((p[0] - x) * dx + (p[1] - y) * dy) / (dx * dx + dy * dy);
    if (t > 1) { x = b[0]; y = b[1]; }
    else if (t > 0) { x += dx * t; y += dy * t; }
  }
  dx = p[0] - x;
  dy = p[1] - y;
  return dx * dx + dy * dy;
}

function simplifyDP(pts, eps) {
  if (pts.length <= 3 || eps <= 0) return pts;
  const epsSq = eps * eps;
  const keep = new Uint8Array(pts.length);
  keep[0] = 1;
  keep[pts.length - 1] = 1;
  const stack = [[0, pts.length - 1]];
  while (stack.length > 0) {
    const [s, e] = stack.pop();
    let maxD = 0;
    let idx = -1;
    for (let i = s + 1; i < e; i++) {
      const d = sqDistToSeg(pts[i], pts[s], pts[e]);
      if (d > maxD) { maxD = d; idx = i; }
    }
    if (maxD > epsSq && idx !== -1) {
      keep[idx] = 1;
      stack.push([s, idx], [idx, e]);
    }
  }
  const out = [];
  for (let i = 0; i < pts.length; i++) if (keep[i]) out.push(pts[i]);
  return out;
}

function ringBBox(ring) {
  let minLon = Infinity, minLat = Infinity, maxLon = -Infinity, maxLat = -Infinity;
  for (let i = 0; i < ring.length; i++) {
    const lon = ring[i][0], lat = ring[i][1];
    if (lon < minLon) minLon = lon;
    if (lon > maxLon) maxLon = lon;
    if (lat < minLat) minLat = lat;
    if (lat > maxLat) maxLat = lat;
  }
  return [minLon, minLat, maxLon, maxLat];
}

function bboxIntersects(a, b) {
  return !(a[2] < b[0] || a[0] > b[2] || a[3] < b[1] || a[1] > b[3]);
}

function clipPolygonToBBox(ring, minLon, minLat, maxLon, maxLat) {
  let poly = ring;
  if (poly.length < 3) return [];
  // Remove closing duplicate if present
  if (poly[0][0] === poly[poly.length - 1][0] && poly[0][1] === poly[poly.length - 1][1]) {
    poly = poly.slice(0, -1);
  }
  const clipEdge = (input, inside, intersect) => {
    if (input.length === 0) return [];
    const output = [];
    let s = input[input.length - 1];
    let sIn = inside(s);
    for (let i = 0; i < input.length; i++) {
      const e = input[i];
      const eIn = inside(e);
      if (eIn) {
        if (!sIn) output.push(intersect(s, e));
        output.push(e);
      } else if (sIn) {
        output.push(intersect(s, e));
      }
      s = e;
      sIn = eIn;
    }
    return output;
  };
  poly = clipEdge(poly, (p) => p[0] >= minLon, (a, b) => {
    const t = (minLon - a[0]) / (b[0] - a[0] || 1e-12);
    return [minLon, a[1] + t * (b[1] - a[1])];
  });
  poly = clipEdge(poly, (p) => p[0] <= maxLon, (a, b) => {
    const t = (maxLon - a[0]) / (b[0] - a[0] || 1e-12);
    return [maxLon, a[1] + t * (b[1] - a[1])];
  });
  poly = clipEdge(poly, (p) => p[1] >= minLat, (a, b) => {
    const t = (minLat - a[1]) / (b[1] - a[1] || 1e-12);
    return [a[0] + t * (b[0] - a[0]), minLat];
  });
  poly = clipEdge(poly, (p) => p[1] <= maxLat, (a, b) => {
    const t = (maxLat - a[1]) / (b[1] - a[1] || 1e-12);
    return [a[0] + t * (b[0] - a[0]), maxLat];
  });
  return poly.length >= 3 ? poly : [];
}

function clipSegment(x0, y0, x1, y1, minX, minY, maxX, maxY) {
  let t0 = 0, t1 = 1;
  const dx = x1 - x0, dy = y1 - y0;
  const checks = [
    [-dx, x0 - minX],
    [dx, maxX - x0],
    [-dy, y0 - minY],
    [dy, maxY - y0],
  ];
  for (const [p, q] of checks) {
    if (p === 0) {
      if (q < 0) return null;
    } else {
      const r = q / p;
      if (p < 0) {
        if (r > t1) return null;
        if (r > t0) t0 = r;
      } else {
        if (r < t0) return null;
        if (r < t1) t1 = r;
      }
    }
  }
  return [x0 + t0 * dx, y0 + t0 * dy, x0 + t1 * dx, y0 + t1 * dy];
}

function clipPolylineToBBox(line, minLon, minLat, maxLon, maxLat) {
  const parts = [];
  let cur = null;
  for (let i = 0; i < line.length - 1; i++) {
    const a = line[i], b = line[i + 1];
    const clipped = clipSegment(a[0], a[1], b[0], b[1], minLon, minLat, maxLon, maxLat);
    if (!clipped) {
      if (cur && cur.length >= 2) parts.push(cur);
      cur = null;
      continue;
    }
    const [cx0, cy0, cx1, cy1] = clipped;
    if (!cur) {
      cur = [[cx0, cy0], [cx1, cy1]];
    } else {
      const last = cur[cur.length - 1];
      if (Math.abs(last[0] - cx0) < 1e-7 && Math.abs(last[1] - cy0) < 1e-7) {
        cur.push([cx1, cy1]);
      } else {
        if (cur.length >= 2) parts.push(cur);
        cur = [[cx0, cy0], [cx1, cy1]];
      }
    }
  }
  if (cur && cur.length >= 2) parts.push(cur);
  return parts;
}

function quantizeCoords(pts, scale, closed, minSpan = 0) {
  const out = [];
  let minX = 2147483647, minY = 2147483647, maxX = -2147483648, maxY = -2147483648;
  for (let i = 0; i < pts.length; i++) {
    const x = Math.max(-180 * scale, Math.min(180 * scale, Math.round(pts[i][0] * scale)));
    const y = Math.max(-85 * scale, Math.min(85 * scale, Math.round(pts[i][1] * scale)));
    if (out.length >= 2 && out[out.length - 2] === x && out[out.length - 1] === y) continue;
    out.push(x, y);
    if (x < minX) minX = x;
    if (x > maxX) maxX = x;
    if (y < minY) minY = y;
    if (y > maxY) maxY = y;
  }
  const n = out.length / 2;
  if (closed && n < 3) return null;
  if (!closed && n < 2) return null;
  if (minSpan > 0 && (maxX - minX) < minSpan && (maxY - minY) < minSpan) return null;
  return out;
}

function extractRawGeomRings(geom) {
  if (!geom) return [];
  if (geom.type === "Polygon") return geom.coordinates[0] ? [geom.coordinates[0]] : [];
  if (geom.type === "MultiPolygon") return geom.coordinates.map((p) => p[0]).filter(Boolean);
  if (geom.type === "LineString") return [geom.coordinates];
  if (geom.type === "MultiLineString") return geom.coordinates.filter(Boolean);
  return [];
}

// ---- Load Rust WASM helper for exact BLAKE3 + MediaChunkContract ID derivation ----
async function loadWasmRpc() {
  const bytes = fs.readFileSync(wasmPath);
  const { instance } = await WebAssembly.instantiate(bytes, {});
  const exports = instance.exports;
  const enc = new TextEncoder();
  const dec = new TextDecoder();
  function rpc(req) {
    const payload = enc.encode(JSON.stringify(req));
    const ptr = exports.gl_alloc(payload.length);
    new Uint8Array(exports.memory.buffer, ptr, payload.length).set(payload);
    const packed = exports.gl_rpc(ptr, payload.length);
    exports.gl_dealloc(ptr, payload.length);
    const resPtr = Number(packed >> 32n);
    const resLen = Number(packed & 0xffffffffn);
    const outBytes = new Uint8Array(exports.memory.buffer, resPtr, resLen).slice();
    exports.gl_dealloc(resPtr, resLen);
    const parsed = JSON.parse(dec.decode(outBytes));
    if (parsed.status === "err") throw new Error(parsed.message || "WASM RPC failed");
    return parsed.result;
  }
  const mediaChunkWasmHex = fs.readFileSync(mediaChunkWasmPath).toString("hex");
  return {
    hashAndDeriveImmutableChunk(dataBuf) {
      const built = rpc({
        op: "build_media_chunk_contract",
        data_hex: dataBuf.toString("hex"),
        layer_id_hex: "",
        layer_owner_pk_hex: "",
      });
      const derived = rpc({
        op: "derive_media_chunk_contract",
        media_chunk_wasm_hex: mediaChunkWasmHex,
        blob_hash_hex: built.blob_hash_hex,
        layer_id_hex: "",
        layer_owner_pk_hex: "",
      });
      return {
        blake3Hex: built.blob_hash_hex,
        contractId: derived.contract_id,
      };
    },
  };
}

// ---- Parse datasets ----
console.log("[pack-glm2] Loading Natural Earth 10m + GeoNames cities5000...");
const countriesGeo = JSON.parse(fs.readFileSync(path.join(srcDir, "ne_10m_admin_0_countries.geojson"), "utf8"));
const admin1Geo = JSON.parse(fs.readFileSync(path.join(srcDir, "ne_10m_admin_1_states_provinces_lines.geojson"), "utf8"));
const urbanGeo = JSON.parse(fs.readFileSync(path.join(srcDir, "ne_10m_urban_areas.geojson"), "utf8"));
const lakesGeo = JSON.parse(fs.readFileSync(path.join(srcDir, "ne_10m_lakes.geojson"), "utf8"));
const riversGeo = JSON.parse(fs.readFileSync(path.join(srcDir, "ne_10m_rivers_lake_centerlines.geojson"), "utf8"));
const roadsGeo = JSON.parse(fs.readFileSync(path.join(srcDir, "ne_10m_roads.geojson"), "utf8"));
const railsGeo = JSON.parse(fs.readFileSync(path.join(srcDir, "ne_10m_railroads.geojson"), "utf8"));
const airportsGeo = JSON.parse(fs.readFileSync(path.join(srcDir, "ne_10m_airports.geojson"), "utf8"));
const portsGeo = JSON.parse(fs.readFileSync(path.join(srcDir, "ne_10m_ports.geojson"), "utf8"));
const nePlacesGeo = JSON.parse(fs.readFileSync(path.join(srcDir, "ne_10m_populated_places_simple.geojson"), "utf8"));

// Parse GeoNames cities5000.txt (TSV: 0:id, 1:name, 2:asciiname, 4:lat, 5:lon, 7:fcode, 8:cc, 14:pop)
const gnLines = fs.readFileSync(path.join(srcDir, "cities5000.txt"), "utf8").split(/\r?\n/);
const allCities = [];
const seenCoordKeys = new Set();

// First inject Natural Earth capitals & world cities so capitals always have exact capital flag & English name
for (const feat of nePlacesGeo.features) {
  const p = feat.properties || {};
  const name = String(p.name || p.nameascii || "").trim();
  const coords = feat.geometry?.coordinates;
  if (!name || !coords) continue;
  const lon = Number(coords[0]), lat = Number(coords[1]);
  if (!Number.isFinite(lon) || !Number.isFinite(lat) || lat < -84 || lat > 84) continue;
  const isCap = Number(p.adm0cap) === 1;
  const pop = Number(p.pop_max ?? p.pop_min ?? 0);
  if (!isCap && pop < 80_000 && Number(p.scalerank ?? 10) > 6) continue;
  const cc = String(p.iso_a2 || p.sov_a3 || "").slice(0, 2).toUpperCase();
  const key = `${Math.round(lat * 20)}:${Math.round(lon * 20)}:${name.toLowerCase().slice(0, 6)}`;
  seenCoordKeys.add(key);
  allCities.push({
    name,
    code: cc,
    lon,
    lat,
    pop: isCap ? Math.max(pop, 250_000) : pop,
    isCapital: isCap,
    kind: isCap ? 0 : pop >= 100_000 ? 1 : 2,
  });
}

// Then merge GeoNames cities5000 (~60k municipalities)
for (const line of gnLines) {
  if (!line) continue;
  const cols = line.split("\t");
  if (cols.length < 15) continue;
  const name = (cols[1] || cols[2] || "").trim();
  const lat = Number(cols[4]);
  const lon = Number(cols[5]);
  const fcode = cols[7] || "";
  const cc = (cols[8] || "").slice(0, 2).toUpperCase();
  const pop = Number(cols[14]) || 0;
  if (!name || !Number.isFinite(lat) || !Number.isFinite(lon) || lat < -84 || lat > 84) continue;
  const isCap = fcode === "PPLC";
  const key = `${Math.round(lat * 20)}:${Math.round(lon * 20)}:${name.toLowerCase().slice(0, 6)}`;
  if (seenCoordKeys.has(key)) continue;
  seenCoordKeys.add(key);
  allCities.push({
    name,
    code: cc,
    lon,
    lat,
    pop,
    isCapital: isCap,
    kind: isCap ? 0 : pop >= 100_000 ? 1 : 2,
  });
}

allCities.sort((a, b) => (b.isCapital ? 1 : 0) - (a.isCapital ? 1 : 0) || b.pop - a.pop);
console.log(`[pack-glm2] Merged ${allCities.length} cities/towns worldwide.`);

// Parse Airports & Ports
const airports = [];
for (const feat of airportsGeo.features) {
  const p = feat.properties || {};
  const coords = feat.geometry?.coordinates;
  if (!coords) continue;
  const lon = Number(coords[0]), lat = Number(coords[1]);
  const name = String(p.name_en || p.name || "").trim();
  const iata = String(p.iata_code || p.abbrev || "").trim().toUpperCase().slice(0, 4);
  if (!name || !Number.isFinite(lon) || !Number.isFinite(lat)) continue;
  const sr = Number(p.scalerank ?? 8);
  airports.push({
    name: iata ? `${name} (${iata})` : name,
    shortName: name,
    code: iata,
    lon,
    lat,
    minZoom10: sr <= 3 ? 72 : sr <= 5 ? 82 : 95,
    kind: 3,
  });
}

const ports = [];
for (const feat of portsGeo.features) {
  const p = feat.properties || {};
  const coords = feat.geometry?.coordinates;
  if (!coords) continue;
  const lon = Number(coords[0]), lat = Number(coords[1]);
  const name = String(p.name || "").trim();
  if (!name || !Number.isFinite(lon) || !Number.isFinite(lat)) continue;
  const sr = Number(p.scalerank ?? 8);
  ports.push({
    name,
    code: "",
    lon,
    lat,
    minZoom10: sr <= 3 ? 76 : sr <= 5 ? 88 : 98,
    kind: 4,
  });
}
console.log(`[pack-glm2] Loaded ${airports.length} airports and ${ports.length} ports.`);

function cityMinZoom10(c) {
  if (c.isCapital) return 32;
  if (c.pop >= 2_500_000) return 34;
  if (c.pop >= 1_000_000) return 42;
  if (c.pop >= 400_000) return 52;
  if (c.pop >= 150_000) return 62;
  if (c.pop >= 60_000) return 72;
  if (c.pop >= 25_000) return 82;
  if (c.pop >= 12_000) return 92;
  return 102;
}

// =========================================================================
// PART 1: BUILD TIER A (`ui/public/world-ne50m.glmap` — GLM2 gzipped)
// =========================================================================
console.log("[pack-glm2] Building Tier A (GLM2 gzipped)...");
const tierACountries = [];
for (const feat of countriesGeo.features) {
  const p = feat.properties || {};
  const name = String(p.NAME || p.ADMIN || "").trim();
  if (!name || name === "Antarctica") continue;
  const rings = [];
  let bestArea = -1, bestBbox = [0, 0, 0, 0];
  for (const raw of extractRawGeomRings(feat.geometry)) {
    const simp = simplifyDP(raw, 0.045);
    const q = quantizeCoords(simp, TIER_A_RING_SCALE, true, 10);
    if (!q) continue;
    rings.push(q);
    let minX = 1e9, minY = 1e9, maxX = -1e9, maxY = -1e9;
    for (let i = 0; i < q.length; i += 2) {
      if (q[i] < minX) minX = q[i];
      if (q[i] > maxX) maxX = q[i];
      if (q[i + 1] < minY) minY = q[i + 1];
      if (q[i + 1] > maxY) maxY = q[i + 1];
    }
    const area = (maxX - minX) * (maxY - minY);
    if (area > bestArea) { bestArea = area; bestBbox = [minX, minY, maxX, maxY]; }
  }
  if (rings.length === 0) continue;
  const labelLon = typeof p.LABEL_X === "number" ? Math.round(p.LABEL_X * TIER_A_RING_SCALE) : Math.round((bestBbox[0] + bestBbox[2]) / 2);
  const labelLat = typeof p.LABEL_Y === "number" ? Math.round(p.LABEL_Y * TIER_A_RING_SCALE) : Math.round((bestBbox[1] + bestBbox[3]) / 2);
  const minZoom10 = bestArea > 16_000_000 ? 18 : bestArea > 2_800_000 ? 28 : bestArea > 480_000 ? 40 : 54;
  tierACountries.push({ name, labelLon, labelLat, minZoom10, rings });
}

const tierAAdmin1 = [];
for (const feat of admin1Geo.features) {
  const mz = Number(feat.properties?.MIN_ZOOM ?? 9);
  if (mz > 5.5) continue;
  for (const raw of extractRawGeomRings(feat.geometry)) {
    const simp = simplifyDP(raw, 0.07);
    const q = quantizeCoords(simp, TIER_A_RING_SCALE, false, 8);
    if (q) tierAAdmin1.push({ minZoom10: Math.max(38, Math.round(mz * 10)), pts: q });
  }
}

const tierAUrban = [];
for (const feat of urbanGeo.features) {
  const area = Number(feat.properties?.area_sqkm ?? 0);
  if (area < 180) continue; // Major metropolitan footprints globally
  for (const raw of extractRawGeomRings(feat.geometry)) {
    const simp = simplifyDP(raw, 0.03);
    const q = quantizeCoords(simp, TIER_A_RING_SCALE, true, 5);
    if (q) tierAUrban.push({ minZoom10: area > 800 ? 45 : 58, pts: q });
  }
}

const tierALakes = [];
for (const feat of lakesGeo.features) {
  if (Number(feat.properties?.scalerank ?? 99) > 5) continue;
  for (const raw of extractRawGeomRings(feat.geometry)) {
    const simp = simplifyDP(raw, 0.035);
    const q = quantizeCoords(simp, TIER_A_RING_SCALE, true, 6);
    if (q) tierALakes.push(q);
  }
}

const tierARivers = [];
for (const feat of riversGeo.features) {
  if (Number(feat.properties?.scalerank ?? 99) > 5) continue;
  for (const raw of extractRawGeomRings(feat.geometry)) {
    const simp = simplifyDP(raw, 0.045);
    const q = quantizeCoords(simp, TIER_A_RING_SCALE, false, 6);
    if (q) tierARivers.push(q);
  }
}

// Top ~4,500 global cities in Tier A (capitals + biggest cities worldwide)
const tierACities = allCities.slice(0, 4500);

const wA = new ByteWriter(1024 * 1024);
wA.ascii("GLM2");
wA.u32(tierACountries.length);
wA.u32(tierAAdmin1.length);
wA.u32(tierAUrban.length);
wA.u32(tierALakes.length);
wA.u32(tierARivers.length);
wA.u32(tierACities.length);

for (const c of tierACountries) {
  wA.str(c.name);
  wA.varSint(c.labelLon);
  wA.varSint(c.labelLat);
  wA.u8(c.minZoom10);
  wA.varUint(c.rings.length);
  for (const r of c.rings) wA.writeDeltaRing(r, 0, 0);
}
for (const a1 of tierAAdmin1) {
  wA.u8(a1.minZoom10);
  wA.writeDeltaRing(a1.pts, 0, 0);
}
for (const u of tierAUrban) {
  wA.u8(u.minZoom10);
  wA.writeDeltaRing(u.pts, 0, 0);
}
for (const lk of tierALakes) wA.writeDeltaRing(lk, 0, 0);
for (const rv of tierARivers) wA.writeDeltaRing(rv, 0, 0);
for (const ct of tierACities) {
  wA.str(ct.name);
  wA.fixedAscii2(ct.code);
  wA.varSint(Math.round(ct.lon * TIER_A_CITY_SCALE));
  wA.varSint(Math.round(ct.lat * TIER_A_CITY_SCALE));
  wA.u8(cityMinZoom10(ct));
  wA.u8((ct.isCapital ? 1 : 0) | (ct.pop >= 250_000 ? 2 : 0));
}

const tierARaw = wA.finish();
const tierAGz = zlib.gzipSync(tierARaw, { level: 9 });
fs.writeFileSync(tierAOutPath, tierAGz);
console.log(
  `[pack-glm2] Tier A written: ${tierAOutPath} (${(tierAGz.length / 1024).toFixed(1)} KB gz, raw ${(tierARaw.length / 1024).toFixed(1)} KB)`
);
console.log(
  `            countries=${tierACountries.length}, admin1=${tierAAdmin1.length}, urban=${tierAUrban.length}, lakes=${tierALakes.length}, rivers=${tierARivers.length}, cities=${tierACities.length}`
);

// =========================================================================
// PART 2: PRE-INDEX ALL 10m FEATURES FOR TIER B ADAPTIVE QUADTREE TILES
// =========================================================================
console.log("[pack-glm2] Pre-indexing Natural Earth 10m + GeoNames features for Tier B...");

/** @type {Array<{ kind: number, minZoom10: number, bbox: number[], ring: number[][] }>} */
const bPolys = [];
/** @type {Array<{ kind: number, minZoom10: number, name: string, bbox: number[], line: number[][] }>} */
const bLines = [];
/** @type {Array<{ kind: number, minZoom10: number, name: string, code: string, lon: number, lat: number }>} */
const bPois = [];

// 2.1 High-res 10m land/country polygons (kind=0)
for (const feat of countriesGeo.features) {
  const name = String(feat.properties?.NAME || feat.properties?.ADMIN || "");
  if (name === "Antarctica") continue;
  for (const raw of extractRawGeomRings(feat.geometry)) {
    const simp = simplifyDP(raw, 0.004); // ~400 m coastline fidelity
    if (simp.length < 3) continue;
    bPolys.push({ kind: 0, minZoom10: 60, bbox: ringBBox(simp), ring: simp });
  }
}

// 2.2 High-res 10m lakes (kind=1)
for (const feat of lakesGeo.features) {
  const sr = Number(feat.properties?.scalerank ?? 10);
  if (sr > 8) continue;
  for (const raw of extractRawGeomRings(feat.geometry)) {
    const simp = simplifyDP(raw, 0.004);
    if (simp.length < 3) continue;
    bPolys.push({ kind: 1, minZoom10: sr <= 4 ? 60 : 75, bbox: ringBBox(simp), ring: simp });
  }
}

// 2.3 High-res 10m urban areas (kind=2)
for (const feat of urbanGeo.features) {
  const area = Number(feat.properties?.area_sqkm ?? 0);
  if (area < 8) continue;
  for (const raw of extractRawGeomRings(feat.geometry)) {
    const simp = simplifyDP(raw, 0.003);
    if (simp.length < 3) continue;
    bPolys.push({ kind: 2, minZoom10: area >= 120 ? 60 : area >= 35 ? 72 : 82, bbox: ringBBox(simp), ring: simp });
  }
}

// 2.4 Admin-1 borders (kind=0)
for (const feat of admin1Geo.features) {
  const mz = Number(feat.properties?.MIN_ZOOM ?? 7);
  for (const raw of extractRawGeomRings(feat.geometry)) {
    const simp = simplifyDP(raw, 0.008);
    if (simp.length < 2) continue;
    bLines.push({
      kind: 0,
      minZoom10: Math.max(60, Math.min(95, Math.round(mz * 10))),
      name: "",
      bbox: ringBBox(simp),
      line: simp,
    });
  }
}

// 2.5 10m Rivers (kind=1)
for (const feat of riversGeo.features) {
  const sr = Number(feat.properties?.scalerank ?? 10);
  if (sr > 9) continue;
  const rname = sr <= 5 ? String(feat.properties?.name_en || feat.properties?.name || "").trim().slice(0, 28) : "";
  for (const raw of extractRawGeomRings(feat.geometry)) {
    const simp = simplifyDP(raw, 0.006);
    if (simp.length < 2) continue;
    bLines.push({
      kind: 1,
      minZoom10: sr <= 5 ? 60 : sr <= 7 ? 74 : 84,
      name: rname,
      bbox: ringBBox(simp),
      line: simp,
    });
  }
}

// 2.6 10m Roads (kind: 2=Motorway/Major, 3=Primary/Secondary Hwy, 4=Road)
for (const feat of roadsGeo.features) {
  const p = feat.properties || {};
  const fcla = String(p.featurecla || "");
  if (fcla === "Ferry") continue;
  const sr = Number(p.scalerank ?? 10);
  const rtype = String(p.type || "");
  let kind = 4;
  let minZoom10 = 86;
  if (rtype === "Major Highway" || rtype === "Beltway") {
    kind = 2;
    minZoom10 = sr <= 4 ? 64 : 72;
  } else if (rtype === "Secondary Highway") {
    kind = 3;
    minZoom10 = sr <= 6 ? 74 : 82;
  } else {
    if (sr > 7) continue; // Keep important regional connectors, keep tile sizes tight
    kind = 4;
    minZoom10 = 86;
  }
  const ref = String(p.name || p.label || "").trim().slice(0, 14);
  for (const raw of extractRawGeomRings(feat.geometry)) {
    const simp = simplifyDP(raw, kind === 2 ? 0.004 : 0.006);
    if (simp.length < 2) continue;
    bLines.push({ kind, minZoom10, name: ref, bbox: ringBBox(simp), line: simp });
  }
}

// 2.7 10m Railroads (kind=6)
for (const feat of railsGeo.features) {
  const sr = Number(feat.properties?.scalerank ?? 10);
  if (sr > 7) continue; // Main intercity rail lines
  for (const raw of extractRawGeomRings(feat.geometry)) {
    const simp = simplifyDP(raw, 0.006);
    if (simp.length < 2) continue;
    bLines.push({
      kind: 6,
      minZoom10: sr <= 4 ? 72 : 84,
      name: "",
      bbox: ringBBox(simp),
      line: simp,
    });
  }
}

// 2.8 POIs: all ~60k GeoNames cities5000 + airports + ports
for (const c of allCities) {
  bPois.push({
    kind: c.kind,
    minZoom10: cityMinZoom10(c),
    name: c.name,
    code: c.code,
    lon: c.lon,
    lat: c.lat,
  });
}
for (const a of airports) {
  bPois.push({ kind: 3, minZoom10: a.minZoom10, name: a.shortName, code: a.code, lon: a.lon, lat: a.lat });
}
for (const pt of ports) {
  bPois.push({ kind: 4, minZoom10: pt.minZoom10, name: pt.name, code: "", lon: pt.lon, lat: pt.lat });
}

console.log(
  `[pack-glm2] Tier B pool ready: ${bPolys.length} polys, ${bLines.length} lines, ${bPois.length} POIs.`
);

function encodeTileGlt2(minLon, minLat, maxLon, maxLat, polys, lines, pois) {
  const cMinLon = minLon - TILE_CLIP_MARGIN;
  const cMinLat = minLat - TILE_CLIP_MARGIN;
  const cMaxLon = maxLon + TILE_CLIP_MARGIN;
  const cMaxLat = maxLat + TILE_CLIP_MARGIN;
  const originLon = Math.round(minLon * TILE_COORD_SCALE);
  const originLat = Math.round(minLat * TILE_COORD_SCALE);

  const encPolys = [];
  for (const poly of polys) {
    const clipped = clipPolygonToBBox(poly.ring, cMinLon, cMinLat, cMaxLon, cMaxLat);
    if (clipped.length < 3) continue;
    const q = quantizeCoords(clipped, TILE_COORD_SCALE, true, 120);
    if (q) encPolys.push({ kind: poly.kind, minZoom10: poly.minZoom10, pts: q });
  }

  const encLines = [];
  for (const ln of lines) {
    const parts = clipPolylineToBBox(ln.line, cMinLon, cMinLat, cMaxLon, cMaxLat);
    for (const part of parts) {
      const q = quantizeCoords(part, TILE_COORD_SCALE, false, 120);
      if (q) encLines.push({ kind: ln.kind, minZoom10: ln.minZoom10, name: ln.name, pts: q });
    }
  }

  const encPois = [];
  for (const poi of pois) {
    if (poi.lon >= minLon && poi.lon < maxLon && poi.lat >= minLat && poi.lat < maxLat) {
      encPois.push(poi);
    }
  }

  if (encPolys.length === 0 && encLines.length === 0 && encPois.length === 0) {
    return null;
  }

  const w = new ByteWriter(128 * 1024);
  w.ascii("GLT2");
  w.u8(2);
  w.u32(TILE_COORD_SCALE);
  w.i32(Math.round(minLon * TILE_COORD_SCALE));
  w.i32(Math.round(minLat * TILE_COORD_SCALE));
  w.i32(Math.round(maxLon * TILE_COORD_SCALE));
  w.i32(Math.round(maxLat * TILE_COORD_SCALE));

  w.varUint(encPolys.length);
  for (const p of encPolys) {
    w.u8(p.kind);
    w.u8(p.minZoom10);
    w.writeDeltaRing(p.pts, originLon, originLat);
  }

  w.varUint(encLines.length);
  for (const l of encLines) {
    w.u8(l.kind);
    w.u8(l.minZoom10);
    w.str(l.name);
    w.writeDeltaRing(l.pts, originLon, originLat);
  }

  w.varUint(encPois.length);
  for (const poi of encPois) {
    w.u8(poi.kind);
    w.u8(poi.minZoom10);
    w.str(poi.name);
    w.str(poi.code);
    w.varSint(Math.round(poi.lon * TILE_COORD_SCALE) - originLon);
    w.varSint(Math.round(poi.lat * TILE_COORD_SCALE) - originLat);
  }

  const raw = w.finish();
  const gz = zlib.gzipSync(raw, { level: 9 });
  return {
    gz,
    counts: { polys: encPolys.length, lines: encLines.length, pois: encPois.length },
  };
}

// Adaptive quadtree starting from 8x4 global grid (45° x 42.5° tiles covering [-180,180] x [-85,85])
const finalTiles = [];
function buildQuadCell(id, minLon, minLat, maxLon, maxLat, depth, candPolys, candLines, candPois) {
  const cellBox = [minLon - TILE_CLIP_MARGIN, minLat - TILE_CLIP_MARGIN, maxLon + TILE_CLIP_MARGIN, maxLat + TILE_CLIP_MARGIN];
  const subPolys = candPolys.filter((p) => bboxIntersects(p.bbox, cellBox));
  const subLines = candLines.filter((l) => bboxIntersects(l.bbox, cellBox));
  const subPois = candPois.filter((p) => p.lon >= minLon && p.lon < maxLon && p.lat >= minLat && p.lat < maxLat);
  if (subPolys.length === 0 && subLines.length === 0 && subPois.length === 0) return;

  const encoded = encodeTileGlt2(minLon, minLat, maxLon, maxLat, subPolys, subLines, subPois);
  if (!encoded) return;

  if (encoded.gz.length > MAX_TILE_BYTES && depth < 3) {
    const midLon = (minLon + maxLon) / 2;
    const midLat = (minLat + maxLat) / 2;
    buildQuadCell(`${id}_0`, minLon, minLat, midLon, midLat, depth + 1, subPolys, subLines, subPois);
    buildQuadCell(`${id}_1`, midLon, minLat, maxLon, midLat, depth + 1, subPolys, subLines, subPois);
    buildQuadCell(`${id}_2`, minLon, midLat, midLon, maxLat, depth + 1, subPolys, subLines, subPois);
    buildQuadCell(`${id}_3`, midLon, midLat, maxLon, maxLat, depth + 1, subPolys, subLines, subPois);
    return;
  }

  if (encoded.gz.length > 500 * 1024) {
    throw new Error(`Tile ${id} exceeded 500 KiB (${encoded.gz.length} B) even at depth ${depth}!`);
  }

  finalTiles.push({
    id,
    minLon: Number(minLon.toFixed(4)),
    minLat: Number(minLat.toFixed(4)),
    maxLon: Number(maxLon.toFixed(4)),
    maxLat: Number(maxLat.toFixed(4)),
    gz: encoded.gz,
    counts: encoded.counts,
  });
}

// Clear stale tile files first
for (const f of fs.readdirSync(outTilesDir)) fs.unlinkSync(path.join(outTilesDir, f));
for (const f of fs.readdirSync(outSearchDir)) fs.unlinkSync(path.join(outSearchDir, f));

console.log("[pack-glm2] Running adaptive quadtree sharding (<= 350 KiB/tile)...");
const cols = 8;
const rows = 4;
const dLon = 360 / cols; // 45°
const dLat = 170 / rows; // 42.5°
for (let r = 0; r < rows; r++) {
  const minLat = -85 + r * dLat;
  const maxLat = minLat + dLat;
  for (let c = 0; c < cols; c++) {
    const minLon = -180 + c * dLon;
    const maxLon = minLon + dLon;
    buildQuadCell(`b_${c}_${r}`, minLon, minLat, maxLon, maxLat, 0, bPolys, bLines, bPois);
  }
}

// =========================================================================
// PART 3: BUILD GLOBAL SEARCH INDEX CHUNKS (`GLS2`, <= 340 KiB/chunk)
// =========================================================================
console.log("[pack-glm2] Building global search index chunks (GLS2)...");
const searchEntries = [];
for (const c of allCities) {
  const popTier = c.isCapital
    ? 10
    : c.pop >= 2_000_000 ? 9
    : c.pop >= 500_000 ? 8
    : c.pop >= 150_000 ? 7
    : c.pop >= 50_000 ? 6
    : c.pop >= 20_000 ? 5
    : c.pop >= 10_000 ? 4
    : 3;
  searchEntries.push({ kind: c.kind, popTier, name: c.name, code: c.code, lon: c.lon, lat: c.lat });
}
for (const a of airports) {
  searchEntries.push({ kind: 3, popTier: 6, name: a.shortName, code: a.code, lon: a.lon, lat: a.lat });
}
for (const pt of ports) {
  searchEntries.push({ kind: 4, popTier: 4, name: pt.name, code: "", lon: pt.lon, lat: pt.lat });
}

function encodeSearchChunk(entries) {
  const w = new ByteWriter(512 * 1024);
  w.ascii("GLS2");
  w.varUint(entries.length);
  for (const e of entries) {
    w.u8(e.kind);
    w.u8(e.popTier);
    w.str(e.name);
    w.str(e.code);
    w.varSint(Math.round(e.lon * 10_000));
    w.varSint(Math.round(e.lat * 10_000));
  }
  return zlib.gzipSync(w.finish(), { level: 9 });
}

// Partition into <= 340 KiB chunks
const searchChunks = [];
const batchSize = 20_000;
let cursor = 0;
let chunkIdx = 0;
while (cursor < searchEntries.length) {
  let take = Math.min(batchSize, searchEntries.length - cursor);
  let gz = encodeSearchChunk(searchEntries.slice(cursor, cursor + take));
  while (gz.length > MAX_SEARCH_CHUNK_BYTES && take > 1000) {
    take = Math.floor(take * 0.8);
    gz = encodeSearchChunk(searchEntries.slice(cursor, cursor + take));
  }
  searchChunks.push({
    id: `search_${chunkIdx++}`,
    entryCount: take,
    gz,
  });
  cursor += take;
}

// =========================================================================
// PART 4: COMPUTE EXACT RUST BLAKE3 HASHES & CONTRACT IDS + WRITE ARTIFACTS
// =========================================================================
console.log("[pack-glm2] Computing Rust BLAKE3 hashes & MediaChunkContract IDs via geolattice_common.wasm...");
const wasmRpc = await loadWasmRpc();

let totalTileBytes = 0;
let maxTileBytes = 0;
const manifestTiles = [];
for (const t of finalTiles) {
  const { blake3Hex, contractId } = wasmRpc.hashAndDeriveImmutableChunk(t.gz);
  const filePath = path.join(outTilesDir, `${t.id}.glt`);
  fs.writeFileSync(filePath, t.gz);
  totalTileBytes += t.gz.length;
  if (t.gz.length > maxTileBytes) maxTileBytes = t.gz.length;
  manifestTiles.push({
    id: t.id,
    minLon: t.minLon,
    minLat: t.minLat,
    maxLon: t.maxLon,
    maxLat: t.maxLat,
    blake3Hex,
    contractId,
    bytes: t.gz.length,
    file: path.relative(outDirB, filePath).replace(/\\/g, "/"),
    counts: t.counts,
  });
}

let totalSearchBytes = 0;
const manifestSearch = [];
for (const s of searchChunks) {
  const { blake3Hex, contractId } = wasmRpc.hashAndDeriveImmutableChunk(s.gz);
  const filePath = path.join(outSearchDir, `${s.id}.gls`);
  fs.writeFileSync(filePath, s.gz);
  totalSearchBytes += s.gz.length;
  manifestSearch.push({
    id: s.id,
    blake3Hex,
    contractId,
    bytes: s.gz.length,
    entryCount: s.entryCount,
    file: path.relative(outDirB, filePath).replace(/\\/g, "/"),
  });
}

const manifest = {
  version: 2,
  generatedAt: new Date().toISOString(),
  tierABytes: tierAGz.length,
  tileCount: manifestTiles.length,
  totalTileBytes,
  maxTileBytes,
  searchChunkCount: manifestSearch.length,
  totalSearchBytes,
  totalSearchEntries: searchEntries.length,
  tiles: manifestTiles,
  searchChunks: manifestSearch,
};
fs.writeFileSync(path.join(outDirB, "manifest.json"), JSON.stringify(manifest, null, 2));

// Emit compact TypeScript catalog for the UI bundle (Zero-CDN)
const tsOut = `// AUTO-GENERATED by scripts/pack-basemap-glm2.mjs — DO NOT EDIT MANUALLY.
// Immutable Freenet MediaChunkContract catalog for GeoLattice Tier B HD Basemap & Global Search Index.
// Source data: Natural Earth 10m (Public Domain / CC0) & GeoNames cities5000 (CC-BY 4.0).

export interface BasemapTileCatalogEntry {
  id: string;
  minLon: number;
  minLat: number;
  maxLon: number;
  maxLat: number;
  blake3Hex: string;
  contractId: string;
  bytes: number;
}

export interface BasemapSearchChunkEntry {
  id: string;
  blake3Hex: string;
  contractId: string;
  bytes: number;
  entryCount: number;
}

export const BASEMAP_B_VERSION = 2;
export const BASEMAP_B_MIN_ZOOM = 6.5;

// Compact tuple storage: [id, minLon, minLat, maxLon, maxLat, blake3Hex, contractId, bytes]
const RAW_TILES: ReadonlyArray<readonly [string, number, number, number, number, string, string, number]> = [
${manifestTiles
  .map(
    (t) =>
      `  [${JSON.stringify(t.id)}, ${t.minLon}, ${t.minLat}, ${t.maxLon}, ${t.maxLat}, ${JSON.stringify(
        t.blake3Hex
      )}, ${JSON.stringify(t.contractId)}, ${t.bytes}],`
  )
  .join("\n")}
];

export const BASEMAP_B_TILES: readonly BasemapTileCatalogEntry[] = RAW_TILES.map(
  ([id, minLon, minLat, maxLon, maxLat, blake3Hex, contractId, bytes]) => ({
    id,
    minLon,
    minLat,
    maxLon,
    maxLat,
    blake3Hex,
    contractId,
    bytes,
  })
);

export const BASEMAP_SEARCH_CHUNKS: readonly BasemapSearchChunkEntry[] = [
${manifestSearch
  .map(
    (s) =>
      `  { id: ${JSON.stringify(s.id)}, blake3Hex: ${JSON.stringify(s.blake3Hex)}, contractId: ${JSON.stringify(
        s.contractId
      )}, bytes: ${s.bytes}, entryCount: ${s.entryCount} },`
  )
  .join("\n")}
];
`;
fs.writeFileSync(catalogTsPath, tsOut);

console.log("==============================================================");
console.log(`[pack-glm2] DONE!`);
console.log(`  Tier A (WebContainer): ${(tierAGz.length / 1024).toFixed(1)} KB gz (${tierACities.length} cities)`);
console.log(
  `  Tier B (Freenet):      ${manifestTiles.length} tiles, ${(totalTileBytes / 1024 / 1024).toFixed(2)} MB total (max tile ${(maxTileBytes / 1024).toFixed(1)} KB <= 512 KiB)`
);
console.log(
  `  Global Search Index:   ${manifestSearch.length} chunks, ${(totalSearchBytes / 1024).toFixed(1)} KB total (${searchEntries.length} places)`
);
console.log(`  Catalog generated:     ${catalogTsPath}`);
console.log("==============================================================");
