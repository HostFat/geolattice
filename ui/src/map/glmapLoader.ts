/**
 * Zero-dependency binary decoder for `world-ne50m.glmap` (Natural Earth 50m, Public Domain).
 * 100% offline, Zero-CDN, with precomputed per-ring bounding boxes for 60 FPS culling.
 */

export interface GlMapRing {
  minLon: number;
  minLat: number;
  maxLon: number;
  maxLat: number;
  /** Flat interleaved Float32Array `[lon0, lat0, lon1, lat1, ...]` in WGS84 degrees. */
  coords: Float32Array;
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
  lon: number;
  lat: number;
  minZoom: number;
  isCapital: boolean;
}

export interface GlWorldMap {
  countries: GlMapCountry[];
  lakes: GlMapRing[];
  rivers: GlMapRing[];
  cities: GlMapCity[];
}

export function decodeGlMap(buffer: ArrayBuffer): GlWorldMap {
  const view = new DataView(buffer);
  const bytes = new Uint8Array(buffer);
  const decoder = new TextDecoder("utf-8");
  let off = 0;

  const magic = String.fromCharCode(bytes[0], bytes[1], bytes[2], bytes[3]);
  if (magic !== "GLM1") {
    throw new Error(`Invalid GLMAP magic: ${magic}`);
  }
  off = 4;

  const readU8 = (): number => view.getUint8(off++);
  const readU16 = (): number => {
    const v = view.getUint16(off, true);
    off += 2;
    return v;
  };
  const readU32 = (): number => {
    const v = view.getUint32(off, true);
    off += 4;
    return v;
  };
  const readI16 = (): number => {
    const v = view.getInt16(off, true);
    off += 2;
    return v;
  };
  const readStr = (): string => {
    const len = readU8();
    const s = decoder.decode(bytes.subarray(off, off + len));
    off += len;
    return s;
  };
  const readRing = (): GlMapRing => {
    const minLon = readI16() / 100;
    const minLat = readI16() / 100;
    const maxLon = readI16() / 100;
    const maxLat = readI16() / 100;
    const ptCount = readU16();
    const coords = new Float32Array(ptCount * 2);
    for (let i = 0; i < ptCount * 2; i++) {
      coords[i] = readI16() / 100;
    }
    return { minLon, minLat, maxLon, maxLat, coords };
  };

  const countryCount = readU32();
  const lakeCount = readU32();
  const riverCount = readU32();
  const cityCount = readU32();

  const countries: GlMapCountry[] = [];
  for (let i = 0; i < countryCount; i++) {
    const name = readStr();
    const labelLon = readI16() / 100;
    const labelLat = readI16() / 100;
    const minZoom = readU8() / 10;
    const ringCount = readU16();
    const rings: GlMapRing[] = [];
    for (let r = 0; r < ringCount; r++) rings.push(readRing());
    countries.push({ name, labelLon, labelLat, minZoom, rings });
  }

  const lakes: GlMapRing[] = [];
  for (let i = 0; i < lakeCount; i++) {
    const ringCount = readU16();
    for (let r = 0; r < ringCount; r++) lakes.push(readRing());
  }

  const rivers: GlMapRing[] = [];
  for (let i = 0; i < riverCount; i++) {
    const lineCount = readU16();
    for (let r = 0; r < lineCount; r++) rivers.push(readRing());
  }

  const cities: GlMapCity[] = [];
  for (let i = 0; i < cityCount; i++) {
    const name = readStr();
    const lon = readI16() / 100;
    const lat = readI16() / 100;
    const minZoom = readU8() / 10;
    const isCapital = readU8() === 1;
    cities.push({ name, lon, lat, minZoom, isCapital });
  }

  return { countries, lakes, rivers, cities };
}

export async function loadOfflineWorldMap(url = "./world-ne50m.glmap"): Promise<GlWorldMap | null> {
  try {
    const resp = await fetch(url);
    if (!resp.ok) return null;
    const buf = await resp.arrayBuffer();
    return decodeGlMap(buf);
  } catch {
    return null;
  }
}
