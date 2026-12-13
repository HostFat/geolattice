/**
 * Deterministic zoom-adaptive spatial aggregation.
 * - At zoom `z < CLUSTER_ZOOM_THRESHOLD` (z0..z8): groups points into stable
 *   screen-scale spatial cells so thousands of observations render smoothly
 *   on low-end mobile devices without visual clutter.
 * - At zoom `z >= CLUSTER_ZOOM_THRESHOLD` (z9..z16): renders individual
 *   `Point`, `LineString`, and `Polygon` geometries.
 */

import { CivicPoint, Coord, geometryCentroid, ProvenanceTier } from "../types/model";

export const CLUSTER_ZOOM_THRESHOLD = 9;

export interface PointCluster {
  kind: "cluster";
  id: string;
  centroid: Coord;
  count: number;
  maxProvenance: ProvenanceTier;
  points: CivicPoint[];
}

export interface SingleFeature {
  kind: "feature";
  point: CivicPoint;
  centroid: Coord;
}

export type MapRenderItem = PointCluster | SingleFeature;

export function aggregateForZoom(points: CivicPoint[], zoom: number): MapRenderItem[] {
  if (zoom >= CLUSTER_ZOOM_THRESHOLD) {
    return points.map((point) => ({
      kind: "feature",
      point,
      centroid: geometryCentroid(point.geometry),
    }));
  }

  // Grid cell size in degrees scales smoothly as 40 / 2^zoom
  const cellDeg = Math.max(0.08, 40 / Math.pow(2, Math.max(0, zoom)));
  const buckets = new Map<string, CivicPoint[]>();

  // Deterministic ordering by pointId so cluster IDs never flicker.
  const sorted = [...points].sort((a, b) => a.pointId.localeCompare(b.pointId));
  for (const pt of sorted) {
    const c = geometryCentroid(pt.geometry);
    const gx = Math.floor((c.lon + 180) / cellDeg);
    const gy = Math.floor((c.lat + 90) / cellDeg);
    const key = `${gx}:${gy}`;
    const list = buckets.get(key);
    if (list) list.push(pt);
    else buckets.set(key, [pt]);
  }

  const out: MapRenderItem[] = [];
  for (const [key, group] of buckets) {
    if (group.length === 1) {
      out.push({
        kind: "feature",
        point: group[0],
        centroid: geometryCentroid(group[0].geometry),
      });
      continue;
    }
    let latSum = 0;
    let lonSum = 0;
    let maxProv: ProvenanceTier = 0;
    for (const p of group) {
      const c = geometryCentroid(p.geometry);
      latSum += c.lat;
      lonSum += c.lon;
      if (p.provenance > maxProv) maxProv = p.provenance;
    }
    out.push({
      kind: "cluster",
      id: `cl:${Math.floor(zoom)}:${key}`,
      centroid: { lat: latSum / group.length, lon: lonSum / group.length },
      count: group.length,
      maxProvenance: maxProv,
      points: group,
    });
  }
  return out;
}
