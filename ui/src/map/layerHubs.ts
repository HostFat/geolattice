/**
 * Spatial Layer Hub Pins clustering helper (GeoLattice #31).
 *
 * Groups visible layers whose projected map centers fall within `clusterRadiusPx`
 * so zoomed-out views display clean geographic hubs (`London · 4 layers`, `Paris`, etc.)
 * instead of overlapping badges.
 */

import { Coord } from "../types/model";

export interface LayerHubInput {
  layerId: string;
  name: string;
  center: Coord;
  areaKm2: number;
  weightClass: "Light" | "Heavy";
  pointCount?: number;
  isActive: boolean;
  isSample: boolean;
}

export interface LayerHubCluster {
  screenX: number;
  screenY: number;
  center: Coord;
  layers: LayerHubInput[];
  totalPoints: number;
  hasActive: boolean;
  hasHeavy: boolean;
  maxAreaKm2: number;
  /** Pill hit-box populated by MapCanvas during render for crisp click/tap detection. */
  hitBox?: { x1: number; y1: number; x2: number; y2: number };
}

export const LAYER_HUB_AUTO_ZOOM_MAX = 7.0;

export function clusterLayerHubs(
  hubs: LayerHubInput[],
  project: (lon: number, lat: number) => [number, number],
  viewportW: number,
  viewportH: number,
  clusterRadiusPx = 48
): LayerHubCluster[] {
  const clusters: LayerHubCluster[] = [];
  const margin = 48;

  for (const hub of hubs) {
    const [sx, sy] = project(hub.center.lon, hub.center.lat);
    if (sx < -margin || sx > viewportW + margin || sy < -margin || sy > viewportH + margin) {
      continue;
    }

    let matched: LayerHubCluster | null = null;
    for (const c of clusters) {
      if (Math.hypot(sx - c.screenX, sy - c.screenY) <= clusterRadiusPx) {
        matched = c;
        break;
      }
    }

    if (!matched) {
      clusters.push({
        screenX: sx,
        screenY: sy,
        center: { ...hub.center },
        layers: [hub],
        totalPoints: Math.max(0, hub.pointCount ?? 0),
        hasActive: hub.isActive,
        hasHeavy: hub.weightClass === "Heavy",
        maxAreaKm2: hub.areaKm2,
      });
    } else {
      const n = matched.layers.length;
      matched.screenX = (matched.screenX * n + sx) / (n + 1);
      matched.screenY = (matched.screenY * n + sy) / (n + 1);
      matched.center = {
        lat: (matched.center.lat * n + hub.center.lat) / (n + 1),
        lon: (matched.center.lon * n + hub.center.lon) / (n + 1),
      };
      matched.layers.push(hub);
      matched.totalPoints += Math.max(0, hub.pointCount ?? 0);
      matched.hasActive = matched.hasActive || hub.isActive;
      matched.hasHeavy = matched.hasHeavy || hub.weightClass === "Heavy";
      matched.maxAreaKm2 = Math.max(matched.maxAreaKm2, hub.areaKm2);
    }
  }

  return clusters;
}

export function formatHubLabel(cluster: LayerHubCluster): string {
  const ptsSuffix = ` · ${cluster.totalPoints} pts`;
  if (cluster.layers.length === 1) {
    const only = cluster.layers[0];
    const base = only.name.split("—")[0]?.trim() || only.name;
    const clipped = base.length > 16 ? `${base.slice(0, 15)}…` : base;
    const hTag = only.weightClass === "Heavy" ? " [H]" : "";
    return `${clipped}${hTag}${ptsSuffix}`;
  }
  const firstCity = cluster.layers[0].name.split("—")[0]?.split(",")[0]?.trim();
  const shortCity = firstCity && firstCity.length <= 12 ? `${firstCity} · ` : "";
  return `${shortCity}${cluster.layers.length} layers${ptsSuffix}`;
}
