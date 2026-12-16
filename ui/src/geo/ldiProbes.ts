/**
 * Multi-cell viewport LDI probe planner (Discovery B).
 *
 * Matches the deterministic `derive_geo_cell` grid steps in `ui-wasm/src/lib.rs`:
 * - Tier 0 (Global): single worldwide cell (0)
 * - Tier 1 (Res0):   10.0 deg (~1,100 km) cells
 * - Tier 2 (Res1):    2.0 deg (~220 km) cells
 * - Tier 3 (Res2):    0.5 deg (~55 km) cells
 */

import { Coord } from "../types/model";

export interface LdiProbe {
  tier: 0 | 1 | 2 | 3;
  lat: number;
  lon: number;
}

export interface ViewportBounds {
  minLat: number;
  maxLat: number;
  minLon: number;
  maxLon: number;
}

const TIER_STEP_DEG: Record<1 | 2 | 3, number> = {
  1: 10.0,
  2: 2.0,
  3: 0.5,
};

function clampLat(lat: number): number {
  return Math.max(-85, Math.min(85, lat));
}

function clampLon(lon: number): number {
  return Math.max(-179.9, Math.min(179.9, lon));
}

function probeDedupKey(p: LdiProbe): string {
  if (p.tier === 0) return "0:0:0";
  const step = TIER_STEP_DEG[p.tier];
  const latBin = Math.floor((clampLat(p.lat) + 90) / step);
  const lonBin = Math.floor((clampLon(p.lon) + 180) / step);
  return `${p.tier}:${latBin}:${lonBin}`;
}

function sampleGridCells(
  tier: 1 | 2 | 3,
  bounds: ViewportBounds,
  maxCells: number,
  out: LdiProbe[],
  seen: Set<string>
): void {
  const step = TIER_STEP_DEG[tier];
  const minLat = clampLat(bounds.minLat);
  const maxLat = clampLat(bounds.maxLat);
  const minLon = clampLon(bounds.minLon);
  const maxLon = clampLon(bounds.maxLon);

  const spanLat = Math.max(0.01, maxLat - minLat);
  const spanLon = Math.max(0.01, maxLon - minLon);
  const cols = Math.min(3, Math.max(1, Math.ceil(spanLon / step)));
  const rows = Math.min(3, Math.max(1, Math.ceil(spanLat / step)));

  let added = 0;
  for (let r = 0; r < rows && added < maxCells; r++) {
    const lat = rows === 1 ? (minLat + maxLat) / 2 : minLat + ((r + 0.5) / rows) * spanLat;
    for (let c = 0; c < cols && added < maxCells; c++) {
      const lon = cols === 1 ? (minLon + maxLon) / 2 : minLon + ((c + 0.5) / cols) * spanLon;
      const probe: LdiProbe = { tier, lat: Number(lat.toFixed(4)), lon: Number(lon.toFixed(4)) };
      const key = probeDedupKey(probe);
      if (seen.has(key)) continue;
      seen.add(key);
      out.push(probe);
      added += 1;
    }
  }
}

export function buildViewportLdiProbes(opts: {
  activeCenter: Coord;
  viewportCenter: Coord;
  zoom: number;
  bounds: ViewportBounds;
  explicitAreaSearch: boolean;
}): LdiProbe[] {
  const out: LdiProbe[] = [];
  const seen = new Set<string>();
  const pushUnique = (p: LdiProbe) => {
    const k = probeDedupKey(p);
    if (seen.has(k)) return;
    seen.add(k);
    out.push(p);
  };

  // Always check active layer center + viewport center + Global tier
  pushUnique({ tier: 3, lat: opts.activeCenter.lat, lon: opts.activeCenter.lon });
  pushUnique({ tier: 3, lat: opts.viewportCenter.lat, lon: opts.viewportCenter.lon });
  pushUnique({ tier: 2, lat: opts.viewportCenter.lat, lon: opts.viewportCenter.lon });
  pushUnique({ tier: 2, lat: opts.activeCenter.lat, lon: opts.activeCenter.lon });
  pushUnique({ tier: 1, lat: opts.viewportCenter.lat, lon: opts.viewportCenter.lon });
  pushUnique({ tier: 1, lat: opts.activeCenter.lat, lon: opts.activeCenter.lon });
  pushUnique({ tier: 0, lat: 0, lon: 0 });

  if (!opts.explicitAreaSearch) {
    return out;
  }

  // Explicit "Search this area" / "Discover Here (LDI)": sweep distinct cells across the visible viewport!
  if (opts.zoom <= 6.5) {
    // Continental / world zoom: sweep up to 9 distinct Res0 (~1,100 km) cells across the visible screen
    sampleGridCells(1, opts.bounds, 9, out, seen);
  } else if (opts.zoom <= 10.5) {
    // Country / regional zoom: sweep Res1 (~220 km) + surrounding Res0 (~1,100 km)
    sampleGridCells(2, opts.bounds, 9, out, seen);
    sampleGridCells(1, opts.bounds, 4, out, seen);
  } else {
    // Metro / neighborhood zoom: sweep nearby Res2 (~55 km) + Res1 (~220 km)
    sampleGridCells(3, opts.bounds, 6, out, seen);
    sampleGridCells(2, opts.bounds, 4, out, seen);
  }

  return out;
}
