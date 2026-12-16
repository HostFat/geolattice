/**
 * Community Street Lattice — Canonical Slippy Grid (`z14` full streets, `z12` arteries)
 * + Ownerless P2P `StreetIndexContract` Auto-Loader (sharded per `z10` macro-cell).
 *
 * Guarantees:
 * - Zero-CDN: fetches ONLY from the local Freenet node via `StreetIndexContract` + immutable `MediaChunkContract`.
 * - Zero double-drawing: skips community cells already covered by an enabled local/explicit Tier C pack.
 * - Anti-spam & anti-vandalism: client-side GLT2 + bbox validation, 72h anonymous Endorse/Contest ranking,
 *   1-click Switch Version, and local Block Publisher list.
 */

import {
  decodeGlVectorTile,
  GlTileLine,
  GlTilePoi,
  GlTilePoly,
  GltLineKind,
  GlVectorTile,
  maybeGunzip,
} from "./glmapLoader";
import { encodeGlVectorTile, TIER_C_MAX_CHUNK_BYTES, TIER_C_MIN_ZOOM } from "./tierCPacks";

export interface SlippyTileCoord {
  zoom: number;
  x: number;
  y: number;
}

export interface TileGeoBounds {
  minLon: number;
  minLat: number;
  maxLon: number;
  maxLat: number;
}

export interface CommunityStreetEntry {
  zoom: number; // 12 or 14
  x: number;
  y: number;
  chunk_blake3_hex: string;
  chunk_contract_id: string;
  publisher_pk_hex: string;
  created_day: number;
  road_count: number;
  size_bytes: number;
  detail_level: number; // 1 = Arteries (z12), 2 = Full Streets (z14)
  pow_bits: number;
  is_protected: boolean;
  endorse_count: number;
  contest_count: number;
  weighted_votes: number;
}

export interface DecodedStreetIndex {
  z10_x: number;
  z10_y: number;
  tiles: Array<{
    zoom: number;
    x: number;
    y: number;
    entries: CommunityStreetEntry[];
  }>;
  vote_count: number;
}

export interface CanonicalStreetTileCandidate {
  z10_x: number;
  z10_y: number;
  zoom: 12 | 14;
  x: number;
  y: number;
  detailLevel: 1 | 2;
  roadCount: number;
  sizeBytes: number;
  coverageRatio: number;
  bounds: TileGeoBounds;
  payload: Uint8Array;
}

export interface CommunityTileViewInfo {
  tileKey: string;
  z10_x: number;
  z10_y: number;
  zoom: number;
  x: number;
  y: number;
  activeEntry: CommunityStreetEntry | null;
  allEntries: CommunityStreetEntry[];
  loaded: boolean;
  coveredByLocalPack: boolean;
}

export type StreetIndexFetcher = (z10_x: number, z10_y: number) => Promise<DecodedStreetIndex | null>;
export type StreetChunkFetcher = (expectedBlake3Hex: string, contractId: string) => Promise<Uint8Array | null>;

const MAX_MERC_LAT = 85.05112878;

export function lonLatToSlippyTile(lon: number, lat: number, zoom: number): SlippyTileCoord {
  const n = Math.pow(2, zoom);
  const clampedLat = Math.max(-MAX_MERC_LAT, Math.min(MAX_MERC_LAT, lat));
  const clampedLon = Math.max(-180, Math.min(179.999999, lon));
  const x = Math.max(0, Math.min(n - 1, Math.floor(((clampedLon + 180) / 360) * n)));
  const latRad = (clampedLat * Math.PI) / 180;
  const y = Math.max(
    0,
    Math.min(
      n - 1,
      Math.floor(((1 - Math.log(Math.tan(latRad) + 1 / Math.cos(latRad)) / Math.PI) / 2) * n)
    )
  );
  return { zoom, x, y };
}

export function slippyTileBounds(zoom: number, x: number, y: number): TileGeoBounds {
  const n = Math.pow(2, zoom);
  const minLon = (x / n) * 360 - 180;
  const maxLon = ((x + 1) / n) * 360 - 180;
  const nLat = (yy: number) => (Math.atan(Math.sinh(Math.PI * (1 - (2 * yy) / n))) * 180) / Math.PI;
  const maxLat = nLat(y);
  const minLat = nLat(y + 1);
  return { minLon, minLat, maxLon, maxLat };
}

export function z10ParentOf(zoom: number, x: number, y: number): { z10_x: number; z10_y: number } {
  const shift = zoom - 10;
  if (shift < 0) {
    throw new Error(`Expected zoom >= 10, got ${zoom}`);
  }
  return { z10_x: x >>> shift, z10_y: y >>> shift };
}

export function streetTileKeyString(zoom: number, x: number, y: number): string {
  return `z${zoom}_${x}_${y}`;
}

export function slippyTilesInBounds(
  minLon: number,
  minLat: number,
  maxLon: number,
  maxLat: number,
  zoom: number,
  maxTiles = 32
): SlippyTileCoord[] {
  const eps = 1e-9;
  const adjMaxLon = maxLon > minLon + eps * 2 ? maxLon - eps : maxLon;
  const adjMinLat = maxLat > minLat + eps * 2 ? minLat + eps : minLat;
  const clampedMinLon = Math.max(-180, Math.min(179.9999, minLon));
  const clampedMaxLon = Math.max(-180, Math.min(179.9999, adjMaxLon));
  const clampedMinLat = Math.max(-MAX_MERC_LAT, Math.min(MAX_MERC_LAT, adjMinLat));
  const clampedMaxLat = Math.max(-MAX_MERC_LAT, Math.min(MAX_MERC_LAT, maxLat));
  const tl = lonLatToSlippyTile(clampedMinLon, clampedMaxLat, zoom);
  const br = lonLatToSlippyTile(clampedMaxLon, clampedMinLat, zoom);
  const centerLon = (clampedMinLon + clampedMaxLon) / 2;
  const centerLat = (clampedMinLat + clampedMaxLat) / 2;
  const centerTile = lonLatToSlippyTile(centerLon, centerLat, zoom);
  const all: SlippyTileCoord[] = [];
  // Guard huge spans (e.g. world zoom) by clamping iteration window around centerTile before sorting
  const maxSpan = Math.max(4, Math.ceil(Math.sqrt(maxTiles)) + 2);
  const xMin = Math.max(tl.x, centerTile.x - maxSpan);
  const xMax = Math.min(br.x, centerTile.x + maxSpan);
  const yMin = Math.max(tl.y, centerTile.y - maxSpan);
  const yMax = Math.min(br.y, centerTile.y + maxSpan);
  for (let x = xMin; x <= xMax; x++) {
    for (let y = yMin; y <= yMax; y++) {
      all.push({ zoom, x, y });
    }
  }
  // Sort by distance from viewport center so center tiles are ALWAYS fetched first!
  all.sort((a, b) => {
    const da = (a.x - centerTile.x) ** 2 + (a.y - centerTile.y) ** 2;
    const db = (b.x - centerTile.x) ** 2 + (b.y - centerTile.y) ** 2;
    return da - db || a.x - b.x || a.y - b.y;
  });
  return all.slice(0, maxTiles);
}

/**
 * Compute exact canonical Slippy Grid bbox for Overpass Turbo so every download
 * covers 100.0% of canonical community street cells (zero half-cut edge tiles!).
 *   - radiusKm <= 2  : 1 canonical z14 cell (~1.8–2.4 km, ALL streets)
 *   - radiusKm <= 5  : 1 canonical z13 cell = 2×2 z14 cells (~3.6–4.8 km, ALL streets)
 *   - radiusKm > 5   : 1 canonical z12 cell (~7.2–9.6 km, Major arteries)
 */
export function computeCanonicalGridBbox(
  lat: number,
  lon: number,
  radiusKm: number
): {
  south: number;
  west: number;
  north: number;
  east: number;
  gridLabel: string;
  targetZoom: 12 | 14;
  cellCount: number;
} {
  const gridZoom = radiusKm <= 2 ? 14 : radiusKm <= 5 ? 13 : 12;
  const tile = lonLatToSlippyTile(lon, lat, gridZoom);
  const b = slippyTileBounds(gridZoom, tile.x, tile.y);
  // Pad by a tiny 0.0002 deg (~20 m) margin so boundary ways aren't clipped by Overpass
  const pad = 0.0002;
  return {
    south: Number(Math.max(-MAX_MERC_LAT, b.minLat - pad).toFixed(5)),
    west: Number(Math.max(-180, b.minLon - pad).toFixed(5)),
    north: Number(Math.min(MAX_MERC_LAT, b.maxLat + pad).toFixed(5)),
    east: Number(Math.min(180, b.maxLon + pad).toFixed(5)),
    gridLabel:
      gridZoom === 14
        ? `1× z14 cell (${tile.x},${tile.y})`
        : gridZoom === 13
          ? `2×2 z14 cells (z13 ${tile.x},${tile.y})`
          : `1× z12 arteries cell (${tile.x},${tile.y})`,
    targetZoom: gridZoom === 12 ? 12 : 14,
    cellCount: gridZoom === 13 ? 4 : 1,
  };
}

function bboxOverlapAreaRatio(cell: TileGeoBounds, source: TileGeoBounds): number {
  const iw = Math.max(0, Math.min(cell.maxLon, source.maxLon) - Math.max(cell.minLon, source.minLon));
  const ih = Math.max(0, Math.min(cell.maxLat, source.maxLat) - Math.max(cell.minLat, source.minLat));
  const cellArea = Math.max(1e-12, (cell.maxLon - cell.minLon) * (cell.maxLat - cell.minLat));
  return (iw * ih) / cellArea;
}

/**
 * Slice decoded Tier C features into canonical `z14` (full streets) or `z12` (major arteries)
 * Slippy Grid tiles ready to contribute to `StreetIndexContract` on Freenet P2P.
 * Only cells with >= `minCoverageRatio` (default 0.85) coverage and `roadCount > 0` are emitted,
 * preventing half-empty border cells from polluting the public index!
 */
export async function sliceFeaturesToCanonicalStreetTiles(opts: {
  sourceBounds: TileGeoBounds;
  polys: GlTilePoly[];
  lines: GlTileLine[];
  pois: GlTilePoi[];
  detailLevel?: 1 | 2;
  minCoverageRatio?: number;
}): Promise<{
  candidates: CanonicalStreetTileCandidate[];
  skippedBorderCells: number;
  skippedEmptyCells: number;
}> {
  const { sourceBounds, polys, lines, pois } = opts;
  const spanLon = Math.abs(sourceBounds.maxLon - sourceBounds.minLon);
  const spanLat = Math.abs(sourceBounds.maxLat - sourceBounds.minLat);
  // Auto-infer detail level: wide > 0.075 deg (~7+ km) with few residential lines -> z12 arteries, else z14 full
  const residentialCount = lines.filter((l) => l.kind === GltLineKind.ResidentialRoad).length;
  const inferredDetail: 1 | 2 =
    opts.detailLevel ?? (spanLon > 0.075 && spanLat > 0.06 && residentialCount < 30 ? 1 : 2);
  const targetZoom: 12 | 14 = inferredDetail === 1 ? 12 : 14;
  const minCov = opts.minCoverageRatio ?? 0.85;

  const intersecting = slippyTilesInBounds(
    sourceBounds.minLon,
    sourceBounds.minLat,
    sourceBounds.maxLon,
    sourceBounds.maxLat,
    targetZoom,
    64
  );

  // If the user imported a single grid-aligned cell whose features don't span the outermost 5% margin
  // (e.g. a river or park sits along the edge), allow a small tolerance when only 1-4 cells intersect.
  const effectiveMinCov = intersecting.length <= 4 ? Math.min(minCov, 0.72) : minCov;

  const candidates: CanonicalStreetTileCandidate[] = [];
  let skippedBorderCells = 0;
  let skippedEmptyCells = 0;

  for (const tc of intersecting) {
    const cellBounds = slippyTileBounds(targetZoom, tc.x, tc.y);
    const cov = bboxOverlapAreaRatio(cellBounds, sourceBounds);
    if (cov < effectiveMinCov) {
      skippedBorderCells++;
      continue;
    }

    const cellPolys = polys.filter(
      (p) =>
        p.ring.maxLon >= cellBounds.minLon &&
        p.ring.minLon <= cellBounds.maxLon &&
        p.ring.maxLat >= cellBounds.minLat &&
        p.ring.minLat <= cellBounds.maxLat
    );
    const cellLines = lines.filter(
      (l) =>
        l.ring.maxLon >= cellBounds.minLon &&
        l.ring.minLon <= cellBounds.maxLon &&
        l.ring.maxLat >= cellBounds.minLat &&
        l.ring.minLat <= cellBounds.maxLat
    );
    const cellPois = pois.filter(
      (pt) =>
        pt.lon >= cellBounds.minLon &&
        pt.lon <= cellBounds.maxLon &&
        pt.lat >= cellBounds.minLat &&
        pt.lat <= cellBounds.maxLat
    );

    if (cellLines.length === 0) {
      skippedEmptyCells++;
      continue;
    }

    // Deterministic sort for natural BLAKE3 deduplication across contributors!
    const sortedLines = [...cellLines].sort(
      (a, b) =>
        a.kind - b.kind ||
        (a.name || "").localeCompare(b.name || "") ||
        a.ring.minLon - b.ring.minLon ||
        a.ring.minLat - b.ring.minLat
    );
    const sortedPolys = [...cellPolys].sort(
      (a, b) => a.kind - b.kind || a.ring.minLon - b.ring.minLon || a.ring.minLat - b.ring.minLat
    );
    const sortedPois = [...cellPois].sort(
      (a, b) => a.kind - b.kind || a.name.localeCompare(b.name) || a.lon - b.lon || a.lat - b.lat
    );

    let encoded = await encodeGlVectorTile({
      minLon: cellBounds.minLon,
      minLat: cellBounds.minLat,
      maxLon: cellBounds.maxLon,
      maxLat: cellBounds.maxLat,
      polys: sortedPolys,
      lines: sortedLines,
      pois: sortedPois,
    });

    // If an ultra-dense megacity tile exceeds 384 KiB, drop unnamed residential/minor lines first
    if (encoded.length > TIER_C_MAX_CHUNK_BYTES) {
      const trimmedLines = sortedLines.filter(
        (l) => l.kind !== GltLineKind.ResidentialRoad || Boolean(l.name)
      );
      encoded = await encodeGlVectorTile({
        minLon: cellBounds.minLon,
        minLat: cellBounds.minLat,
        maxLon: cellBounds.maxLon,
        maxLat: cellBounds.maxLat,
        polys: sortedPolys,
        lines: trimmedLines,
        pois: sortedPois,
      });
    }
    if (encoded.length > TIER_C_MAX_CHUNK_BYTES) {
      continue;
    }

    const parent = z10ParentOf(targetZoom, tc.x, tc.y);
    candidates.push({
      z10_x: parent.z10_x,
      z10_y: parent.z10_y,
      zoom: targetZoom,
      x: tc.x,
      y: tc.y,
      detailLevel: inferredDetail,
      roadCount: sortedLines.length,
      sizeBytes: encoded.length,
      coverageRatio: cov,
      bounds: cellBounds,
      payload: encoded,
    });
  }

  return { candidates, skippedBorderCells, skippedEmptyCells };
}

/** Validate that a decoded GLT2 chunk actually belongs inside the claimed Slippy cell bounds. */
export function isDecodedTileValidForCell(tile: GlVectorTile, cell: TileGeoBounds): boolean {
  const padLon = Math.max(0.01, (cell.maxLon - cell.minLon) * 0.65);
  const padLat = Math.max(0.01, (cell.maxLat - cell.minLat) * 0.65);
  if (
    tile.maxLon < cell.minLon - padLon ||
    tile.minLon > cell.maxLon + padLon ||
    tile.maxLat < cell.minLat - padLat ||
    tile.minLat > cell.maxLat + padLat
  ) {
    return false;
  }
  return tile.lines.length > 0 || tile.polys.length > 0 || tile.pois.length > 0;
}

/** Rank competing publisher entries for a single canonical tile (client-side sovereignty). */
export function selectBestStreetEntry(
  entries: CommunityStreetEntry[],
  blockedPublishers: Set<string>,
  preferredBlake3?: string | null
): CommunityStreetEntry | null {
  const allowed = entries.filter((e) => !blockedPublishers.has(e.publisher_pk_hex.toLowerCase()));
  if (allowed.length === 0) return null;
  if (preferredBlake3) {
    const picked = allowed.find((e) => e.chunk_blake3_hex.toLowerCase() === preferredBlake3.toLowerCase());
    if (picked) return picked;
  }
  const sorted = [...allowed].sort((a, b) => {
    // Heavily contested tiles sink below healthy tiles
    const aBad = a.contest_count >= 2 && a.weighted_votes <= -1.5 ? 1 : 0;
    const bBad = b.contest_count >= 2 && b.weighted_votes <= -1.5 ? 1 : 0;
    if (aBad !== bBad) return aBad - bBad;
    // Higher net weighted votes wins
    if (Math.abs(b.weighted_votes - a.weighted_votes) > 0.05) {
      return b.weighted_votes - a.weighted_votes;
    }
    // Prefer fresher OSM snapshot
    if (b.created_day !== a.created_day) return b.created_day - a.created_day;
    // Tie-break by protected 22-bit PoW, then road count
    if (b.is_protected !== a.is_protected) return Number(b.is_protected) - Number(a.is_protected);
    if (b.road_count !== a.road_count) return b.road_count - a.road_count;
    return a.publisher_pk_hex.localeCompare(b.publisher_pk_hex);
  });
  return sorted[0] ?? null;
}

export class CommunityStreetManager {
  private enabled = true;
  private hdMasterEnabled = true;
  private indexFetcher: StreetIndexFetcher | null = null;
  private chunkFetcher: StreetChunkFetcher | null = null;
  private onUpdate: () => void;

  // Cached z10 indices (`"x_y"` -> DecodedStreetIndex | null)
  private indices = new Map<string, DecodedStreetIndex>();
  private indexNotFoundUntil = new Map<string, number>();
  private indexInFlight = new Set<string>();

  // Cached decoded GLT2 tiles keyed by `chunk_blake3_hex`
  private loadedChunks = new Map<string, GlVectorTile>();
  private chunkInFlight = new Set<string>();
  private chunkFailedUntil = new Map<string, number>();

  // Local user sovereignty controls
  private blockedPublishers = new Set<string>();
  private preferredOverrides = new Map<string, string>(); // tileKey -> chunk_blake3_hex

  // Debounce timer so fast map panning never spams Freenet GETs
  private prefetchTimer: ReturnType<typeof setTimeout> | null = null;
  private pendingViewport: {
    minLon: number;
    minLat: number;
    maxLon: number;
    maxLat: number;
    zoom: number;
    localBounds: TileGeoBounds[];
  } | null = null;

  constructor(onUpdate: () => void) {
    this.onUpdate = onUpdate;
  }

  setFetchers(indexFetcher: StreetIndexFetcher, chunkFetcher: StreetChunkFetcher): void {
    this.indexFetcher = indexFetcher;
    this.chunkFetcher = chunkFetcher;
    this.indexNotFoundUntil.clear();
    this.chunkFailedUntil.clear();
  }

  setEnabled(enabled: boolean): void {
    this.enabled = enabled;
    if (enabled) {
      this.indexNotFoundUntil.clear();
      this.chunkFailedUntil.clear();
    }
    this.onUpdate();
  }

  isEnabled(): boolean {
    return this.enabled;
  }

  setHdMasterEnabled(hdOn: boolean): void {
    this.hdMasterEnabled = hdOn;
    if (hdOn) {
      this.indexNotFoundUntil.clear();
      this.chunkFailedUntil.clear();
    }
    this.onUpdate();
  }

  setBlockedPublishers(pks: string[]): void {
    this.blockedPublishers.clear();
    for (const pk of pks) {
      if (pk && pk.trim()) this.blockedPublishers.add(pk.trim().toLowerCase());
    }
    this.onUpdate();
  }

  getBlockedPublishers(): string[] {
    return Array.from(this.blockedPublishers);
  }

  blockPublisher(pkHex: string): void {
    this.blockedPublishers.add(pkHex.toLowerCase());
    this.onUpdate();
  }

  unblockPublisher(pkHex: string): void {
    this.blockedPublishers.delete(pkHex.toLowerCase());
    this.onUpdate();
  }

  setPreferredVersion(tileKey: string, chunkBlake3Hex: string): void {
    this.preferredOverrides.set(tileKey, chunkBlake3Hex.toLowerCase());
    this.onUpdate();
  }

  /** Directly inject/refresh a z10 index (e.g. immediately after publishing or voting). */
  ingestIndex(index: DecodedStreetIndex): void {
    const k = `${index.z10_x}_${index.z10_y}`;
    this.indices.set(k, index);
    this.indexNotFoundUntil.delete(k);
    this.onUpdate();
  }

  /**
   * Optimistically merge a newly Freenet-acknowledged tile entry into our local z10 index cache
   * so the publisher immediately sees their contributed cell in the list even if a remote DHT GET lags.
   */
  ingestPublishedEntry(z10_x: number, z10_y: number, entry: CommunityStreetEntry): void {
    const k = `${z10_x}_${z10_y}`;
    const existing = this.indices.get(k) ?? { z10_x, z10_y, tiles: [], vote_count: 0 };
    const tiles = existing.tiles.map((t) => ({ ...t, entries: [...t.entries] }));
    let tileRec = tiles.find((t) => t.zoom === entry.zoom && t.x === entry.x && t.y === entry.y);
    if (!tileRec) {
      tileRec = { zoom: entry.zoom, x: entry.x, y: entry.y, entries: [] };
      tiles.push(tileRec);
    }
    const pubLower = entry.publisher_pk_hex.toLowerCase();
    const idx = tileRec.entries.findIndex((e) => e.publisher_pk_hex.toLowerCase() === pubLower);
    if (idx >= 0) tileRec.entries[idx] = entry;
    else tileRec.entries.push(entry);
    this.indices.set(k, { ...existing, tiles });
    this.indexNotFoundUntil.delete(k);
    this.onUpdate();
  }

  /** Clear negative caches so next viewport pass retries immediately. */
  clearNegativeCaches(): void {
    this.indexNotFoundUntil.clear();
    this.chunkFailedUntil.clear();
  }

  /** Clear all local preferences on Full Wipe. */
  resetPreferences(): void {
    this.blockedPublishers.clear();
    this.preferredOverrides.clear();
    this.enabled = true;
    this.onUpdate();
  }

  loadedTileCount(): number {
    return this.loadedChunks.size;
  }

  private isCoveredByLocal(cell: TileGeoBounds, localBounds: TileGeoBounds[]): boolean {
    for (const lb of localBounds) {
      if (bboxOverlapAreaRatio(cell, lb) >= 0.7) return true;
    }
    return false;
  }

  /**
   * Synchronously return already-loaded Community Street tiles for the active viewport
   * and schedule a debounced (320 ms) P2P fetch for any missing `z10` index or `z14`/`z12` chunks.
   */
  getVisibleTilesAndPrefetch(
    minLon: number,
    minLat: number,
    maxLon: number,
    maxLat: number,
    zoom: number,
    localPackBounds: TileGeoBounds[] = []
  ): GlVectorTile[] {
    if (!this.enabled || !this.hdMasterEnabled || zoom < TIER_C_MIN_ZOOM) return [];

    const out: GlVectorTile[] = [];
    const seenChunk = new Set<string>();
    const z10Cells = slippyTilesInBounds(minLon, minLat, maxLon, maxLat, 10, 4);
    let needsFetch = false;
    const now = Date.now();

    for (const z10 of z10Cells) {
      const z10Key = `${z10.x}_${z10.y}`;
      const idx = this.indices.get(z10Key);
      if (!idx) {
        if (!this.indexInFlight.has(z10Key) && (this.indexNotFoundUntil.get(z10Key) ?? 0) <= now) {
          needsFetch = true;
        }
        continue;
      }

      // Render z12 arteries first, then z14 full streets at z >= 12.5
      for (const tileRec of idx.tiles) {
        if (tileRec.zoom === 14 && zoom < 12.5) continue;
        const bounds = slippyTileBounds(tileRec.zoom, tileRec.x, tileRec.y);
        if (
          bounds.maxLon < minLon ||
          bounds.minLon > maxLon ||
          bounds.maxLat < minLat ||
          bounds.minLat > maxLat
        ) {
          continue;
        }
        if (this.isCoveredByLocal(bounds, localPackBounds)) continue;

        const tk = streetTileKeyString(tileRec.zoom, tileRec.x, tileRec.y);
        const best = selectBestStreetEntry(
          tileRec.entries,
          this.blockedPublishers,
          this.preferredOverrides.get(tk)
        );
        if (!best) continue;
        const hash = best.chunk_blake3_hex.toLowerCase();
        const loaded = this.loadedChunks.get(hash);
        if (loaded) {
          if (!seenChunk.has(hash)) {
            seenChunk.add(hash);
            out.push(loaded);
          }
        } else if (!this.chunkInFlight.has(hash) && (this.chunkFailedUntil.get(hash) ?? 0) <= now) {
          needsFetch = true;
        }
      }
    }

    if (needsFetch && this.indexFetcher && this.chunkFetcher) {
      this.pendingViewport = { minLon, minLat, maxLon, maxLat, zoom, localBounds: localPackBounds };
      if (!this.prefetchTimer) {
        this.prefetchTimer = setTimeout(() => {
          this.prefetchTimer = null;
          const vp = this.pendingViewport;
          this.pendingViewport = null;
          if (vp) void this.runViewportPrefetch(vp);
        }, 320);
      }
    }

    return out;
  }

  /** Immediately trigger viewport prefetch (used by UI / tests without waiting for debounce). */
  async refreshViewportNow(
    minLon: number,
    minLat: number,
    maxLon: number,
    maxLat: number,
    zoom: number,
    localPackBounds: TileGeoBounds[] = []
  ): Promise<void> {
    if (this.prefetchTimer) {
      clearTimeout(this.prefetchTimer);
      this.prefetchTimer = null;
    }
    await this.runViewportPrefetch({ minLon, minLat, maxLon, maxLat, zoom, localBounds: localPackBounds });
  }

  private async runViewportPrefetch(vp: {
    minLon: number;
    minLat: number;
    maxLon: number;
    maxLat: number;
    zoom: number;
    localBounds: TileGeoBounds[];
  }): Promise<void> {
    if (!this.enabled || !this.hdMasterEnabled || !this.indexFetcher || !this.chunkFetcher) return;
    if (vp.zoom < TIER_C_MIN_ZOOM) return;

    const now = Date.now();
    const z10Cells = slippyTilesInBounds(vp.minLon, vp.minLat, vp.maxLon, vp.maxLat, 10, 4);

    await Promise.all(
      z10Cells.map(async (z10) => {
        const z10Key = `${z10.x}_${z10.y}`;
        if (this.indices.has(z10Key) || this.indexInFlight.has(z10Key)) return;
        if ((this.indexNotFoundUntil.get(z10Key) ?? 0) > now) return;
        this.indexInFlight.add(z10Key);
        try {
          const decoded = await this.indexFetcher!(z10.x, z10.y);
          if (decoded) {
            this.indices.set(z10Key, decoded);
            this.indexNotFoundUntil.delete(z10Key);
          } else {
            this.indexNotFoundUntil.set(z10Key, Date.now() + 90_000);
          }
        } catch {
          this.indexNotFoundUntil.set(z10Key, Date.now() + 20_000);
        } finally {
          this.indexInFlight.delete(z10Key);
        }
      })
    );

    const chunkJobs: Array<{ entry: CommunityStreetEntry; bounds: TileGeoBounds }> = [];
    for (const z10 of z10Cells) {
      const idx = this.indices.get(`${z10.x}_${z10.y}`);
      if (!idx) continue;
      for (const tileRec of idx.tiles) {
        if (tileRec.zoom === 14 && vp.zoom < 12.5) continue;
        const bounds = slippyTileBounds(tileRec.zoom, tileRec.x, tileRec.y);
        if (
          bounds.maxLon < vp.minLon ||
          bounds.minLon > vp.maxLon ||
          bounds.maxLat < vp.minLat ||
          bounds.minLat > vp.maxLat
        ) {
          continue;
        }
        if (this.isCoveredByLocal(bounds, vp.localBounds)) continue;
        const tk = streetTileKeyString(tileRec.zoom, tileRec.x, tileRec.y);
        const best = selectBestStreetEntry(
          tileRec.entries,
          this.blockedPublishers,
          this.preferredOverrides.get(tk)
        );
        if (!best) continue;
        const hash = best.chunk_blake3_hex.toLowerCase();
        if (this.loadedChunks.has(hash) || this.chunkInFlight.has(hash)) continue;
        if ((this.chunkFailedUntil.get(hash) ?? 0) > Date.now()) continue;
        chunkJobs.push({ entry: best, bounds });
        if (chunkJobs.length >= 6) break;
      }
      if (chunkJobs.length >= 6) break;
    }

    if (chunkJobs.length === 0) {
      this.onUpdate();
      return;
    }

    let anyLoaded = false;
    await Promise.all(
      chunkJobs.map(async ({ entry, bounds }) => {
        const hash = entry.chunk_blake3_hex.toLowerCase();
        this.chunkInFlight.add(hash);
        try {
          const raw = await this.chunkFetcher!(hash, entry.chunk_contract_id);
          if (!raw || raw.length === 0) {
            this.chunkFailedUntil.set(hash, Date.now() + 20_000);
            return;
          }
          const unzipped = await maybeGunzip(raw);
          const decoded = await decodeGlVectorTile(`comm_${entry.zoom}_${entry.x}_${entry.y}`, unzipped);
          if (!isDecodedTileValidForCell(decoded, bounds)) {
            this.chunkFailedUntil.set(hash, Date.now() + 300_000);
            return;
          }
          this.loadedChunks.set(hash, decoded);
          anyLoaded = true;
        } catch {
          this.chunkFailedUntil.set(hash, Date.now() + 20_000);
        } finally {
          this.chunkInFlight.delete(hash);
        }
      })
    );

    if (anyLoaded) {
      this.onUpdate();
    }
  }

  /** Summary of community tiles intersecting the active viewport for the `🏙` inspection UI. */
  getTilesInViewportSummary(
    minLon: number,
    minLat: number,
    maxLon: number,
    maxLat: number,
    localPackBounds: TileGeoBounds[] = []
  ): CommunityTileViewInfo[] {
    const out: CommunityTileViewInfo[] = [];
    const z10Cells = slippyTilesInBounds(minLon, minLat, maxLon, maxLat, 10, 4);
    for (const z10 of z10Cells) {
      const idx = this.indices.get(`${z10.x}_${z10.y}`);
      if (!idx) continue;
      for (const tileRec of idx.tiles) {
        const bounds = slippyTileBounds(tileRec.zoom, tileRec.x, tileRec.y);
        if (
          bounds.maxLon < minLon ||
          bounds.minLon > maxLon ||
          bounds.maxLat < minLat ||
          bounds.minLat > maxLat
        ) {
          continue;
        }
        const tk = streetTileKeyString(tileRec.zoom, tileRec.x, tileRec.y);
        const activeEntry = selectBestStreetEntry(
          tileRec.entries,
          this.blockedPublishers,
          this.preferredOverrides.get(tk)
        );
        out.push({
          tileKey: tk,
          z10_x: idx.z10_x,
          z10_y: idx.z10_y,
          zoom: tileRec.zoom,
          x: tileRec.x,
          y: tileRec.y,
          activeEntry,
          allEntries: tileRec.entries,
          loaded: Boolean(activeEntry && this.loadedChunks.has(activeEntry.chunk_blake3_hex.toLowerCase())),
          coveredByLocalPack: this.isCoveredByLocal(bounds, localPackBounds),
        });
      }
    }
    return out.sort((a, b) => b.zoom - a.zoom || a.x - b.x || a.y - b.y);
  }
}
