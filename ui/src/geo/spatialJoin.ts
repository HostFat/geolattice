/**
 * 2-Click Cross-Layer Spatial Join Engine (100% offline, Zero-CDN).
 * Computes geometric proximity & containment between Layer A (active) and Layer B (crossed overlay)
 * across Points, LineStrings, and Polygons so users can spot real spatial correlations in 2 clicks.
 */

import { CivicLayer, CivicPoint, Coord, PointGeometry } from "../types/model";

export interface CrossLayerMatch {
  pointA: CivicPoint;
  pointB: CivicPoint;
  distanceMeters: number;
  relation: "inside" | "nearby";
  anchorCoord: Coord;
}

export interface CrossLayerJoinResult {
  layerAId: string;
  layerBId: string;
  radiusMeters: number;
  matches: CrossLayerMatch[];
  matchedAIds: Set<string>;
  matchedBIds: Set<string>;
}

const EARTH_RADIUS_M = 6_371_000;

export function haversineMeters(a: Coord, b: Coord): number {
  const toRad = Math.PI / 180;
  const dLat = (b.lat - a.lat) * toRad;
  const dLon = (b.lon - a.lon) * toRad;
  const lat1 = a.lat * toRad;
  const lat2 = b.lat * toRad;
  const sinDLat = Math.sin(dLat / 2);
  const sinDLon = Math.sin(dLon / 2);
  const h = sinDLat * sinDLat + Math.cos(lat1) * Math.cos(lat2) * sinDLon * sinDLon;
  return 2 * EARTH_RADIUS_M * Math.asin(Math.min(1, Math.sqrt(h)));
}

export function pointInPolygon(pt: Coord, ring: Coord[]): boolean {
  if (ring.length < 3) return false;
  let inside = false;
  for (let i = 0, j = ring.length - 1; i < ring.length; j = i++) {
    const xi = ring[i].lon;
    const yi = ring[i].lat;
    const xj = ring[j].lon;
    const yj = ring[j].lat;
    const intersect =
      yi > pt.lat !== yj > pt.lat &&
      pt.lon < ((xj - xi) * (pt.lat - yi)) / (yj - yi + 1e-12) + xi;
    if (intersect) inside = !inside;
  }
  return inside;
}

function pointToSegmentMeters(pt: Coord, a: Coord, b: Coord): number {
  const cosLat = Math.cos(((a.lat + b.lat) * 0.5 * Math.PI) / 180);
  const ax = a.lon * cosLat;
  const ay = a.lat;
  const bx = b.lon * cosLat;
  const by = b.lat;
  const px = pt.lon * cosLat;
  const py = pt.lat;
  const dx = bx - ax;
  const dy = by - ay;
  const lenSq = dx * dx + dy * dy;
  const t = lenSq > 1e-15 ? Math.max(0, Math.min(1, ((px - ax) * dx + (py - ay) * dy) / lenSq)) : 0;
  const proj: Coord = { lat: a.lat + t * (b.lat - a.lat), lon: a.lon + t * (b.lon - a.lon) };
  return haversineMeters(pt, proj);
}

function geometrySampleCoords(g: PointGeometry): Coord[] {
  if (g.kind === "Point") return [g.coord];
  if (g.kind === "LineString") return g.vertices;
  return g.outer;
}

function geometryAnchor(g: PointGeometry): Coord {
  const pts = geometrySampleCoords(g);
  if (pts.length === 0) return { lat: 0, lon: 0 };
  if (pts.length === 1) return pts[0];
  let lat = 0;
  let lon = 0;
  for (const p of pts) {
    lat += p.lat;
    lon += p.lon;
  }
  return { lat: lat / pts.length, lon: lon / pts.length };
}

export function geometryDistanceMeters(
  gA: PointGeometry,
  gB: PointGeometry
): { distanceMeters: number; inside: boolean } {
  const ptsA = geometrySampleCoords(gA);
  const ptsB = geometrySampleCoords(gB);
  if (ptsA.length === 0 || ptsB.length === 0) return { distanceMeters: Infinity, inside: false };

  // Containment check: any vertex of A inside polygon B, or any vertex of B inside polygon A
  if (gB.kind === "Polygon") {
    for (const p of ptsA) {
      if (pointInPolygon(p, gB.outer)) return { distanceMeters: 0, inside: true };
    }
  }
  if (gA.kind === "Polygon") {
    for (const p of ptsB) {
      if (pointInPolygon(p, gA.outer)) return { distanceMeters: 0, inside: true };
    }
  }

  let best = Infinity;
  // Point-to-segment distance for lines & polygon edges
  const edgesOf = (g: PointGeometry): Array<[Coord, Coord]> => {
    if (g.kind === "LineString") {
      const e: Array<[Coord, Coord]> = [];
      for (let i = 0; i + 1 < g.vertices.length; i++) e.push([g.vertices[i], g.vertices[i + 1]]);
      return e;
    }
    if (g.kind === "Polygon" && g.outer.length >= 2) {
      const e: Array<[Coord, Coord]> = [];
      for (let i = 0; i < g.outer.length; i++) {
        e.push([g.outer[i], g.outer[(i + 1) % g.outer.length]]);
      }
      return e;
    }
    return [];
  };

  const edgesB = edgesOf(gB);
  if (edgesB.length > 0) {
    for (const p of ptsA) {
      for (const [e1, e2] of edgesB) {
        const d = pointToSegmentMeters(p, e1, e2);
        if (d < best) best = d;
      }
    }
  }
  const edgesA = edgesOf(gA);
  if (edgesA.length > 0) {
    for (const p of ptsB) {
      for (const [e1, e2] of edgesA) {
        const d = pointToSegmentMeters(p, e1, e2);
        if (d < best) best = d;
      }
    }
  }
  if (edgesA.length === 0 && edgesB.length === 0) {
    for (const a of ptsA) {
      for (const b of ptsB) {
        const d = haversineMeters(a, b);
        if (d < best) best = d;
      }
    }
  }
  return { distanceMeters: best, inside: false };
}

function geometryBbox(g: PointGeometry): { minLat: number; maxLat: number; minLon: number; maxLon: number } {
  const pts = geometrySampleCoords(g);
  let minLat = Infinity;
  let maxLat = -Infinity;
  let minLon = Infinity;
  let maxLon = -Infinity;
  for (let i = 0; i < pts.length; i++) {
    const p = pts[i];
    if (p.lat < minLat) minLat = p.lat;
    if (p.lat > maxLat) maxLat = p.lat;
    if (p.lon < minLon) minLon = p.lon;
    if (p.lon > maxLon) maxLon = p.lon;
  }
  return { minLat, maxLat, minLon, maxLon };
}

/**
 * Cross two layers spatially within `radiusMeters` (default 500 m, including 0 m polygon containment).
 */
export function computeCrossLayerJoin(
  layerA: CivicLayer,
  layerB: CivicLayer,
  ptsA: CivicPoint[],
  ptsB: CivicPoint[],
  radiusMeters = 500,
  maxMatches = 200
): CrossLayerJoinResult {
  const matches: CrossLayerMatch[] = [];
  const matchedAIds = new Set<string>();
  const matchedBIds = new Set<string>();

  // Bounding-box prefilter in degrees (~111 km per degree) for ALL geometry types (Point, LineString, Polygon)
  const padLat = Math.max(0.01, (radiusMeters / 111_000) * 1.5);
  const preB = ptsB.map((pb) => {
    const c = geometryAnchor(pb.geometry);
    const box = geometryBbox(pb.geometry);
    const padLon = padLat / Math.max(0.15, Math.cos((c.lat * Math.PI) / 180));
    return { pb, c, box, padLon };
  });

  for (const pa of ptsA) {
    const ca = geometryAnchor(pa.geometry);
    const boxA = geometryBbox(pa.geometry);
    for (const { pb, c: cb, box: boxB, padLon } of preB) {
      if (
        boxA.maxLat + padLat < boxB.minLat ||
        boxB.maxLat + padLat < boxA.minLat ||
        boxA.maxLon + padLon < boxB.minLon ||
        boxB.maxLon + padLon < boxA.minLon
      ) {
        continue;
      }
      const { distanceMeters, inside } = geometryDistanceMeters(pa.geometry, pb.geometry);
      if (inside || distanceMeters <= radiusMeters) {
        matchedAIds.add(pa.pointId);
        matchedBIds.add(pb.pointId);
        matches.push({
          pointA: pa,
          pointB: pb,
          distanceMeters: Math.round(distanceMeters),
          relation: inside ? "inside" : "nearby",
          anchorCoord: {
            lat: (ca.lat + cb.lat) / 2,
            lon: (ca.lon + cb.lon) / 2,
          },
        });
      }
    }
  }

  matches.sort((x, y) => x.distanceMeters - y.distanceMeters);
  return {
    layerAId: layerA.layerId,
    layerBId: layerB.layerId,
    radiusMeters,
    matches: matches.slice(0, maxMatches),
    matchedAIds,
    matchedBIds,
  };
}
