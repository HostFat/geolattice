/**
 * Zero-dependency binary decoders for GeoLattice's 2-tier Zero-CDN vector basemap:
 * - `GLM2` (gzipped Tier A offline world basemap in `world-ne50m.glmap`, backward-compatible with `GLM1`)
 * - `GLT2` (gzipped Tier B / future Tier C regional & urban HD vector tiles from Freenet)
 * - `GLS2` (gzipped Global Search Index chunks for ~73k GeoNames municipalities, airports & ports)
 *
 * Uses native browser `DecompressionStream("gzip")` (0 bytes of external deps).
 */

export interface GlMapRing {
  minLon: number;
  minLat: number;
  maxLon: number;
  maxLat: number;
  /** Flat interleaved Float32Array `[lon0, lat0, lon1, lat1, ...]` in WGS84 degrees. */
  coords: Float32Array;
}

export interface GlMapTypedFeature {
  minZoom: number;
  ring: GlMapRing;
}

export interface GlMapCountry {
  name: string;
  labelLon: number;
  labelLat: number;
  minZoom: number;
  rings: GlMapRing[];
}

export interface GlMapCity {
  name: string;
  countryCode: string;
  lon: number;
  lat: number;
  minZoom: number;
  isCapital: boolean;
  isMajor: boolean;
}

export interface GlWorldMap {
  version: 1 | 2;
  countries: GlMapCountry[];
  admin1Borders: GlMapTypedFeature[];
  urbanAreas: GlMapTypedFeature[];
  lakes: GlMapRing[];
  rivers: GlMapRing[];
  cities: GlMapCity[];
}

/** Polygon kinds in `GLT2` tiles (forward-compatible with Tier C). */
export const enum GltPolyKind {
  Land10m = 0,
  Lake = 1,
  UrbanArea = 2,
  Park = 3,
  Building = 4,
}

/** Line kinds in `GLT2` tiles (forward-compatible with Tier C). */
export const enum GltLineKind {
  Admin1Border = 0,
  River = 1,
  Motorway = 2,
  PrimaryRoad = 3,
  SecondaryRoad = 4,
  ResidentialRoad = 5,
  Railroad = 6,
  MetroLine = 7,
}

/** POI kinds in `GLT2` / `GLS2` (forward-compatible with Tier C). */
export const enum GltPoiKind {
  Capital = 0,
  City = 1,
  Town = 2,
  Airport = 3,
  Port = 4,
  Station = 5,
  Landmark = 6,
}

export interface GlTilePoly {
  kind: GltPolyKind;
  minZoom: number;
  ring: GlMapRing;
}

export interface GlTileLine {
  kind: GltLineKind;
  minZoom: number;
  name: string;
  ring: GlMapRing;
}

export interface GlTilePoi {
  kind: GltPoiKind;
  minZoom: number;
  name: string;
  code: string;
  lon: number;
  lat: number;
}

export interface GlVectorTile {
  id: string;
  minLon: number;
  minLat: number;
  maxLon: number;
  maxLat: number;
  polys: GlTilePoly[];
  lines: GlTileLine[];
  pois: GlTilePoi[];
}

export interface GlSearchIndexEntry {
  kind: GltPoiKind;
  popTier: number;
  name: string;
  normName: string;
  code: string;
  lon: number;
  lat: number;
}

const TIER_A_RING_SCALE = 200;
const TIER_A_CITY_SCALE = 1000;

/** Decompress gzip bytes using native `DecompressionStream("gzip")` (or passthrough if uncompressed). */
export async function maybeGunzip(raw: Uint8Array): Promise<Uint8Array> {
  if (raw.length >= 2 && raw[0] === 0x1f && raw[1] === 0x8b) {
    if (typeof DecompressionStream !== "undefined") {
      const ds = new DecompressionStream("gzip");
      const writer = ds.writable.getWriter();
      const copy = new Uint8Array(raw.byteLength);
      copy.set(raw);
      void writer.write(copy).then(() => writer.close()).catch(() => {});
      const reader = ds.readable.getReader();
      const chunks: Uint8Array[] = [];
      let total = 0;
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value) {
          chunks.push(value);
          total += value.byteLength;
        }
      }
      const out = new Uint8Array(total);
      let pos = 0;
      for (const c of chunks) {
        out.set(c, pos);
        pos += c.byteLength;
      }
      return out;
    }
    throw new Error("DecompressionStream('gzip') unavailable in this runtime");
  }
  return raw;
}

class BinReader {
  private readonly view: DataView;
  private readonly bytes: Uint8Array;
  private readonly dec = new TextDecoder("utf-8");
  off = 0;

  constructor(bytes: Uint8Array) {
    this.bytes = bytes;
    this.view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  }

  ascii(len: number): string {
    let s = "";
    for (let i = 0; i < len; i++) s += String.fromCharCode(this.bytes[this.off++]);
    return s;
  }

  u8(): number {
    return this.bytes[this.off++];
  }

  u16(): number {
    const v = this.view.getUint16(this.off, true);
    this.off += 2;
    return v;
  }

  u32(): number {
    const v = this.view.getUint32(this.off, true);
    this.off += 4;
    return v;
  }

  i16(): number {
    const v = this.view.getInt16(this.off, true);
    this.off += 2;
    return v;
  }

  i32(): number {
    const v = this.view.getInt32(this.off, true);
    this.off += 4;
    return v;
  }

  varUint(): number {
    let result = 0;
    let shift = 0;
    while (true) {
      const b = this.bytes[this.off++];
      result |= (b & 0x7f) << shift;
      if ((b & 0x80) === 0) break;
      shift += 7;
    }
    return result >>> 0;
  }

  varSint(): number {
    const n = this.varUint();
    return (n >>> 1) ^ -(n & 1);
  }

  str(): string {
    const len = this.u8();
    if (len === 0) return "";
    const s = this.dec.decode(this.bytes.subarray(this.off, this.off + len));
    this.off += len;
    return s;
  }

  fixedAscii2(): string {
    const a = this.u8();
    const b = this.u8();
    const s = String.fromCharCode(a, b).trim();
    return s;
  }

  deltaRing(scale: number, originLon = 0, originLat = 0): GlMapRing {
    const inv = 1 / scale;
    const minLon = (originLon + this.varSint()) * inv;
    const minLat = (originLat + this.varSint()) * inv;
    const maxLon = (originLon + this.varSint()) * inv;
    const maxLat = (originLat + this.varSint()) * inv;
    const ptCount = this.varUint();
    const coords = new Float32Array(ptCount * 2);
    let px = originLon;
    let py = originLat;
    for (let i = 0; i < ptCount * 2; i += 2) {
      px += this.varSint();
      py += this.varSint();
      coords[i] = px * inv;
      coords[i + 1] = py * inv;
    }
    return { minLon, minLat, maxLon, maxLat, coords };
  }
}

function decodeGlMapV1(r: BinReader): GlWorldMap {
  const readRing = (): GlMapRing => {
    const minLon = r.i16() / 100;
    const minLat = r.i16() / 100;
    const maxLon = r.i16() / 100;
    const maxLat = r.i16() / 100;
    const ptCount = r.u16();
    const coords = new Float32Array(ptCount * 2);
    for (let i = 0; i < ptCount * 2; i++) coords[i] = r.i16() / 100;
    return { minLon, minLat, maxLon, maxLat, coords };
  };
  const countryCount = r.u32();
  const lakeCount = r.u32();
  const riverCount = r.u32();
  const cityCount = r.u32();
  const countries: GlMapCountry[] = [];
  for (let i = 0; i < countryCount; i++) {
    const name = r.str();
    const labelLon = r.i16() / 100;
    const labelLat = r.i16() / 100;
    const minZoom = r.u8() / 10;
    const ringCount = r.u16();
    const rings: GlMapRing[] = [];
    for (let j = 0; j < ringCount; j++) rings.push(readRing());
    countries.push({ name, labelLon, labelLat, minZoom, rings });
  }
  const lakes: GlMapRing[] = [];
  for (let i = 0; i < lakeCount; i++) {
    const rc = r.u16();
    for (let j = 0; j < rc; j++) lakes.push(readRing());
  }
  const rivers: GlMapRing[] = [];
  for (let i = 0; i < riverCount; i++) {
    const rc = r.u16();
    for (let j = 0; j < rc; j++) rivers.push(readRing());
  }
  const cities: GlMapCity[] = [];
  for (let i = 0; i < cityCount; i++) {
    const name = r.str();
    const lon = r.i16() / 100;
    const lat = r.i16() / 100;
    const minZoom = r.u8() / 10;
    const isCapital = r.u8() === 1;
    cities.push({ name, countryCode: "", lon, lat, minZoom, isCapital, isMajor: isCapital });
  }
  return { version: 1, countries, admin1Borders: [], urbanAreas: [], lakes, rivers, cities };
}

function decodeGlMapV2(r: BinReader): GlWorldMap {
  const countryCount = r.u32();
  const admin1Count = r.u32();
  const urbanCount = r.u32();
  const lakeCount = r.u32();
  const riverCount = r.u32();
  const cityCount = r.u32();

  const countries: GlMapCountry[] = new Array(countryCount);
  for (let i = 0; i < countryCount; i++) {
    const name = r.str();
    const labelLon = r.varSint() / TIER_A_RING_SCALE;
    const labelLat = r.varSint() / TIER_A_RING_SCALE;
    const minZoom = r.u8() / 10;
    const ringCount = r.varUint();
    const rings: GlMapRing[] = new Array(ringCount);
    for (let j = 0; j < ringCount; j++) rings[j] = r.deltaRing(TIER_A_RING_SCALE);
    countries[i] = { name, labelLon, labelLat, minZoom, rings };
  }

  const admin1Borders: GlMapTypedFeature[] = new Array(admin1Count);
  for (let i = 0; i < admin1Count; i++) {
    const minZoom = r.u8() / 10;
    admin1Borders[i] = { minZoom, ring: r.deltaRing(TIER_A_RING_SCALE) };
  }

  const urbanAreas: GlMapTypedFeature[] = new Array(urbanCount);
  for (let i = 0; i < urbanCount; i++) {
    const minZoom = r.u8() / 10;
    urbanAreas[i] = { minZoom, ring: r.deltaRing(TIER_A_RING_SCALE) };
  }

  const lakes: GlMapRing[] = new Array(lakeCount);
  for (let i = 0; i < lakeCount; i++) lakes[i] = r.deltaRing(TIER_A_RING_SCALE);

  const rivers: GlMapRing[] = new Array(riverCount);
  for (let i = 0; i < riverCount; i++) rivers[i] = r.deltaRing(TIER_A_RING_SCALE);

  const cities: GlMapCity[] = new Array(cityCount);
  for (let i = 0; i < cityCount; i++) {
    const name = r.str();
    const countryCode = r.fixedAscii2();
    const lon = r.varSint() / TIER_A_CITY_SCALE;
    const lat = r.varSint() / TIER_A_CITY_SCALE;
    const minZoom = r.u8() / 10;
    const flags = r.u8();
    cities[i] = {
      name,
      countryCode,
      lon,
      lat,
      minZoom,
      isCapital: (flags & 1) !== 0,
      isMajor: (flags & 2) !== 0,
    };
  }

  return { version: 2, countries, admin1Borders, urbanAreas, lakes, rivers, cities };
}

/** Decode uncompressed `GLM1` or `GLM2` bytes. */
export function decodeGlMapBytes(rawBytes: Uint8Array): GlWorldMap {
  const r = new BinReader(rawBytes);
  const magic = r.ascii(4);
  if (magic === "GLM2") return decodeGlMapV2(r);
  if (magic === "GLM1") return decodeGlMapV1(r);
  throw new Error(`Invalid GLMAP magic: ${magic}`);
}

/** Async decode supporting both gzipped and uncompressed `GLM1`/`GLM2` buffers. */
export async function decodeGlMap(buffer: ArrayBuffer): Promise<GlWorldMap> {
  const unzipped = await maybeGunzip(new Uint8Array(buffer));
  return decodeGlMapBytes(unzipped);
}

/** Decode a Tier B (or future Tier C) `GLT2` binary vector tile (gzipped or raw). */
export async function decodeGlVectorTile(id: string, bytes: Uint8Array): Promise<GlVectorTile> {
  const raw = await maybeGunzip(bytes);
  const r = new BinReader(raw);
  const magic = r.ascii(4);
  if (magic !== "GLT2") throw new Error(`Invalid GLT2 magic: ${magic}`);
  r.u8(); // format version
  const scale = r.u32();
  const inv = 1 / scale;
  const originLon = r.i32();
  const originLat = r.i32();
  const maxLonInt = r.i32();
  const maxLatInt = r.i32();

  const polyCount = r.varUint();
  const polys: GlTilePoly[] = new Array(polyCount);
  for (let i = 0; i < polyCount; i++) {
    const kind = r.u8() as GltPolyKind;
    const minZoom = r.u8() / 10;
    const ring = r.deltaRing(scale, originLon, originLat);
    polys[i] = { kind, minZoom, ring };
  }

  const lineCount = r.varUint();
  const lines: GlTileLine[] = new Array(lineCount);
  for (let i = 0; i < lineCount; i++) {
    const kind = r.u8() as GltLineKind;
    const minZoom = r.u8() / 10;
    const name = r.str();
    const ring = r.deltaRing(scale, originLon, originLat);
    lines[i] = { kind, minZoom, name, ring };
  }

  const poiCount = r.varUint();
  const pois: GlTilePoi[] = new Array(poiCount);
  for (let i = 0; i < poiCount; i++) {
    const kind = r.u8() as GltPoiKind;
    const minZoom = r.u8() / 10;
    const name = r.str();
    const code = r.str();
    const lon = (originLon + r.varSint()) * inv;
    const lat = (originLat + r.varSint()) * inv;
    pois[i] = { kind, minZoom, name, code, lon, lat };
  }

  return {
    id,
    minLon: originLon * inv,
    minLat: originLat * inv,
    maxLon: maxLonInt * inv,
    maxLat: maxLatInt * inv,
    polys,
    lines,
    pois,
  };
}

function normSearchStr(s: string): string {
  return s
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase()
    .trim();
}

/** Decode a `GLS2` global place search index chunk (gzipped or raw). */
export async function decodeGlSearchChunk(bytes: Uint8Array): Promise<GlSearchIndexEntry[]> {
  const raw = await maybeGunzip(bytes);
  const r = new BinReader(raw);
  const magic = r.ascii(4);
  if (magic !== "GLS2") throw new Error(`Invalid GLS2 magic: ${magic}`);
  const count = r.varUint();
  const entries: GlSearchIndexEntry[] = new Array(count);
  for (let i = 0; i < count; i++) {
    const kind = r.u8() as GltPoiKind;
    const popTier = r.u8();
    const name = r.str();
    const code = r.str();
    const lon = r.varSint() / 10_000;
    const lat = r.varSint() / 10_000;
    entries[i] = {
      kind,
      popTier,
      name,
      normName: normSearchStr(name),
      code,
      lon,
      lat,
    };
  }
  return entries;
}

let cachedWorldPromise: Promise<GlWorldMap | null> | null = null;

export function loadOfflineWorldMap(): Promise<GlWorldMap | null> {
  if (cachedWorldPromise) return cachedWorldPromise;
  cachedWorldPromise = (async () => {
    try {
      const resp = await fetch("./world-ne50m.glmap");
      if (!resp.ok) return null;
      const buf = await resp.arrayBuffer();
      return await decodeGlMap(buf);
    } catch {
      return null;
    }
  })();
  return cachedWorldPromise;
}
