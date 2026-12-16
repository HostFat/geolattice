/**
 * Pure geodesic distance & area measurement helpers (Zero-CDN, client-side).
 * Used for both interactive multi-point Map Ruler mode and automatic geometry
 * length/area metrics on LineStrings & Polygons in the Feature Inspector.
 */

import { Coord } from "../types/model";

const EARTH_RADIUS_M = 6_371_008.8;
const DEG2RAD = Math.PI / 180;

/** Great-circle Haversine distance in meters between two WGS84 coordinates. */
export function haversineMeters(a: Coord, b: Coord): number {
  const dLat = (b.lat - a.lat) * DEG2RAD;
  const dLon = (b.lon - a.lon) * DEG2RAD;
  const lat1 = a.lat * DEG2RAD;
  const lat2 = b.lat * DEG2RAD;
  const sinLat = Math.sin(dLat / 2);
  const sinLon = Math.sin(dLon / 2);
  const h = sinLat * sinLat + Math.cos(lat1) * Math.cos(lat2) * sinLon * sinLon;
  return 2 * EARTH_RADIUS_M * Math.asin(Math.min(1, Math.sqrt(h)));
}

/** Total polyline length in meters across an ordered sequence of coordinates. */
export function polylineLengthMeters(coords: readonly Coord[]): number {
  if (coords.length < 2) return 0;
  let total = 0;
  for (let i = 1; i < coords.length; i++) {
    total += haversineMeters(coords[i - 1], coords[i]);
  }
  return total;
}

/** Closed polygon perimeter in meters (auto-closes if last != first). */
export function polygonPerimeterMeters(ring: readonly Coord[]): number {
  if (ring.length < 2) return 0;
  let total = polylineLengthMeters(ring);
  const first = ring[0];
  const last = ring[ring.length - 1];
  if (first.lat !== last.lat || first.lon !== last.lon) {
    total += haversineMeters(last, first);
  }
  return total;
}

/**
 * Spherical-excess polygon area in square meters (Girard/Chamberlain-Duquette formula,
 * accurate for both tiny 10 m² city plots and multi-hundred-km regions).
 */
export function polygonAreaSqMeters(ring: readonly Coord[]): number {
  if (ring.length < 3) return 0;
  const pts: Coord[] = [...ring];
  const first = pts[0];
  const last = pts[pts.length - 1];
  if (first.lat !== last.lat || first.lon !== last.lon) {
    pts.push(first);
  }
  if (pts.length < 4) return 0;

  let sum = 0;
  for (let i = 0; i < pts.length - 1; i++) {
    const p1 = pts[i];
    const p2 = pts[i + 1];
    sum += (p2.lon - p1.lon) * DEG2RAD * (2 + Math.sin(p1.lat * DEG2RAD) + Math.sin(p2.lat * DEG2RAD));
  }
  return Math.abs((sum * EARTH_RADIUS_M * EARTH_RADIUS_M) / 2);
}

/** Human-friendly metric distance formatter (`42 m`, `850 m`, `2.34 km`, `148 km`). */
export function formatDistance(meters: number): string {
  if (!Number.isFinite(meters) || meters < 0) return "0 m";
  if (meters < 1000) return `${Math.round(meters)} m`;
  const km = meters / 1000;
  if (km < 10) return `${km.toFixed(2)} km`;
  if (km < 100) return `${km.toFixed(1)} km`;
  return `${Math.round(km).toLocaleString("en-US")} km`;
}

/** Human-friendly metric area formatter (`640 m²`, `4.82 ha`, `12.4 km²`). */
export function formatArea(sqMeters: number): string {
  if (!Number.isFinite(sqMeters) || sqMeters < 0) return "0 m²";
  if (sqMeters < 10_000) return `${Math.round(sqMeters).toLocaleString("en-US")} m²`;
  const ha = sqMeters / 10_000;
  if (ha < 100) return `${ha.toFixed(2)} ha`;
  const km2 = sqMeters / 1_000_000;
  if (km2 < 100) return `${km2.toFixed(2)} km²`;
  return `${Math.round(km2).toLocaleString("en-US")} km²`;
}
