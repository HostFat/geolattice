#!/usr/bin/env node
/**
 * Packs Natural Earth 50m Public Domain GeoJSONs into a compact, zero-dependency
 * offline binary basemap (`ui/public/world-ne50m.glmap`) for GeoLattice.
 *
 * Source data (Public Domain / CC0):
 *   https://github.com/nvkelso/natural-earth-vector (50m cultural & physical)
 */
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";

const repoRoot = path.resolve(import.meta.dirname, "..");
const srcDir = path.join(repoRoot, ".verify-tmp", "ne50m");
const outPath = path.join(repoRoot, "ui", "public", "world-ne50m.glmap");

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
  if (pts.length <= 3) return pts;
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

function quantizeRing(ring, eps, closed) {
  if (!ring || ring.length < (closed ? 4 : 2)) return null;
  const simp = simplifyDP(ring, eps);
  const q = [];
  let minLon = 18000, minLat = 9000, maxLon = -18000, maxLat = -9000;
  for (const [lon, lat] of simp) {
    const qlon = Math.max(-18000, Math.min(18000, Math.round(lon * 100)));
    const qlat = Math.max(-8500, Math.min(8500, Math.round(lat * 100)));
    if (q.length >= 2 && q[q.length - 2] === qlon && q[q.length - 1] === qlat) continue;
    q.push(qlon, qlat);
    if (qlon < minLon) minLon = qlon;
    if (qlon > maxLon) maxLon = qlon;
    if (qlat < minLat) minLat = qlat;
    if (qlat > maxLat) maxLat = qlat;
  }
  const nPts = q.length / 2;
  if (closed && nPts < 3) return null;
  if (!closed && nPts < 2) return null;
  // Drop microscopic specks (< 0.05 deg both ways)
  if (closed && (maxLon - minLon) < 5 && (maxLat - minLat) < 5) return null;
  return { bbox: [minLon, minLat, maxLon, maxLat], pts: q };
}

function extractRings(geom, eps, closed) {
  if (!geom) return [];
  const raw = [];
  if (geom.type === "Polygon") {
    if (geom.coordinates[0]) raw.push(geom.coordinates[0]);
  } else if (geom.type === "MultiPolygon") {
    for (const poly of geom.coordinates) if (poly[0]) raw.push(poly[0]);
  } else if (geom.type === "LineString") {
    raw.push(geom.coordinates);
  } else if (geom.type === "MultiLineString") {
    for (const line of geom.coordinates) raw.push(line);
  }
  const out = [];
  for (const r of raw) {
    const q = quantizeRing(r, eps, closed);
    if (q) out.push(q);
  }
  return out;
}

function largestRingCentroid(rings) {
  let best = rings[0];
  let bestArea = -1;
  for (const r of rings) {
    const area = (r.bbox[2] - r.bbox[0]) * (r.bbox[3] - r.bbox[1]);
    if (area > bestArea) { bestArea = area; best = r; }
  }
  return [
    Math.round((best.bbox[0] + best.bbox[2]) / 2),
    Math.round((best.bbox[1] + best.bbox[3]) / 2),
    bestArea,
  ];
}

// 1. Countries (Natural Earth 50m)
const countriesRaw = JSON.parse(fs.readFileSync(path.join(srcDir, "ne_50m_admin_0_countries.geojson"), "utf8"));
const countries = [];
for (const feat of countriesRaw.features) {
  const props = feat.properties || {};
  const name = String(props.NAME || props.ADMIN || "").trim();
  if (!name || name === "Antarctica") continue;
  const rings = extractRings(feat.geometry, 0.035, true);
  if (rings.length === 0) continue;
  const [cLon, cLat, area] = largestRingCentroid(rings);
  const labelLon = typeof props.LABEL_X === "number" ? Math.round(props.LABEL_X * 100) : cLon;
  const labelLat = typeof props.LABEL_Y === "number" ? Math.round(props.LABEL_Y * 100) : cLat;
  const minZoom10 = area > 4_000_000 ? 18 : area > 700_000 ? 28 : area > 120_000 ? 40 : 54;
  countries.push({ name, labelLon, labelLat, minZoom10, rings });
}

// 2. Major Lakes (50m, scalerank <= 5)
const lakesRaw = JSON.parse(fs.readFileSync(path.join(srcDir, "ne_50m_lakes.geojson"), "utf8"));
const lakes = [];
for (const feat of lakesRaw.features) {
  const sr = Number(feat.properties?.scalerank ?? 99);
  if (sr > 5) continue;
  const rings = extractRings(feat.geometry, 0.03, true);
  if (rings.length > 0) lakes.push({ rings });
}

// 3. Major Rivers (50m, scalerank <= 5)
const riversRaw = JSON.parse(fs.readFileSync(path.join(srcDir, "ne_50m_rivers_lake_centerlines.geojson"), "utf8"));
const rivers = [];
for (const feat of riversRaw.features) {
  const sr = Number(feat.properties?.scalerank ?? 99);
  if (sr > 5) continue;
  const lines = extractRings(feat.geometry, 0.04, false);
  if (lines.length > 0) rivers.push({ lines });
}

// 4. Populated Places (50m, top ~550 cities globally)
const placesRaw = JSON.parse(fs.readFileSync(path.join(srcDir, "ne_50m_populated_places_simple.geojson"), "utf8"));
const cities = [];
for (const feat of placesRaw.features) {
  const p = feat.properties || {};
  const coords = feat.geometry?.coordinates;
  if (!coords || coords.length < 2) continue;
  const name = String(p.nameascii || p.name || "").trim();
  if (!name) continue;
  const sr = Number(p.scalerank ?? 10);
  const pop = Number(p.pop_max ?? 0);
  const isCap = Number(p.adm0cap ?? 0) === 1 ? 1 : 0;
  if (!isCap && sr > 6 && pop < 450_000) continue;
  const minZoom10 =
    sr <= 1 || pop >= 6_000_000 ? 22 :
    sr <= 3 || (isCap && pop >= 1_000_000) ? 34 :
    sr <= 5 || isCap ? 48 : 62;
  cities.push({
    name,
    lonQ: Math.max(-18000, Math.min(18000, Math.round(coords[0] * 100))),
    latQ: Math.max(-8500, Math.min(8500, Math.round(coords[1] * 100))),
    minZoom10,
    isCap,
    pop,
  });
}
// Sort cities by priority (important first for collision avoidance!)
cities.sort((a, b) => a.minZoom10 - b.minZoom10 || b.isCap - a.isCap || b.pop - a.pop);
const keptCities = cities.slice(0, 650);

// Encode binary GLMAP1
const chunks = [];
const pushU8 = (v) => { const b = Buffer.allocUnsafe(1); b.writeUInt8(v, 0); chunks.push(b); };
const pushU16 = (v) => { const b = Buffer.allocUnsafe(2); b.writeUInt16LE(v, 0); chunks.push(b); };
const pushU32 = (v) => { const b = Buffer.allocUnsafe(4); b.writeUInt32LE(v, 0); chunks.push(b); };
const pushI16 = (v) => { const b = Buffer.allocUnsafe(2); b.writeInt16LE(v, 0); chunks.push(b); };
const pushStr = (s) => {
  const bytes = Buffer.from(s, "utf8").subarray(0, 250);
  pushU8(bytes.length);
  chunks.push(bytes);
};
const pushRing = (r) => {
  for (const b of r.bbox) pushI16(b);
  pushU16(r.pts.length / 2);
  const buf = Buffer.allocUnsafe(r.pts.length * 2);
  for (let i = 0; i < r.pts.length; i++) buf.writeInt16LE(r.pts[i], i * 2);
  chunks.push(buf);
};

chunks.push(Buffer.from("GLM1", "ascii"));
pushU32(countries.length);
pushU32(lakes.length);
pushU32(rivers.length);
pushU32(keptCities.length);

for (const c of countries) {
  pushStr(c.name);
  pushI16(c.labelLon);
  pushI16(c.labelLat);
  pushU8(c.minZoom10);
  pushU16(c.rings.length);
  for (const r of c.rings) pushRing(r);
}
for (const l of lakes) {
  pushU16(l.rings.length);
  for (const r of l.rings) pushRing(r);
}
for (const rv of rivers) {
  pushU16(rv.lines.length);
  for (const ln of rv.lines) pushRing(ln);
}
for (const ct of keptCities) {
  pushStr(ct.name);
  pushI16(ct.lonQ);
  pushI16(ct.latQ);
  pushU8(ct.minZoom10);
  pushU8(ct.isCap);
}

const outBuf = Buffer.concat(chunks);
fs.mkdirSync(path.dirname(outPath), { recursive: true });
fs.writeFileSync(outPath, outBuf);
const gz = zlib.gzipSync(outBuf, { level: 9 });
console.log(
  `Packed Natural Earth 50m -> ${outPath}\n` +
  `  countries=${countries.length}, lakes=${lakes.length}, rivers=${rivers.length}, cities=${keptCities.length}\n` +
  `  raw=${outBuf.length} bytes (${(outBuf.length / 1024).toFixed(1)} KB), gzip=${gz.length} bytes (${(gz.length / 1024).toFixed(1)} KB)`
);
