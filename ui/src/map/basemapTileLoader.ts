/**
 * On-demand Freenet Tier B HD Basemap Tile & Global Search Index Loader (Zero-CDN).
 *
 * Fetches immutable `MediaChunkContract` tiles (`retirement_authority: None`, verified via BLAKE3)
 * only for the active viewport when `zoom >= BASEMAP_B_MIN_ZOOM` (6.5), and lazily loads the
 * 4 global GeoNames `cities5000` + airports/ports search index chunks on first search input.
 */

import {
  BASEMAP_B_MIN_ZOOM,
  BASEMAP_B_TILES,
  BASEMAP_SEARCH_CHUNKS,
  BasemapTileCatalogEntry,
} from "./basemapCatalog.generated";
import {
  decodeGlSearchChunk,
  decodeGlVectorTile,
  GlSearchIndexEntry,
  GlVectorTile,
} from "./glmapLoader";

export type ImmutableChunkFetcher = (
  blake3Hex: string,
  contractId: string
) => Promise<Uint8Array | null>;

export interface HdBasemapStatus {
  enabled: boolean;
  loadedCount: number;
  loadingCount: number;
  visibleTotal: number;
  visibleLoaded: number;
}

export type GlobalSearchLoadState = "idle" | "loading" | "ready" | "partial" | "unavailable";

const MAX_CACHED_TILES = 16;
const FAILED_TILE_RETRY_MS = 120_000;
const MAX_CONCURRENT_TILE_FETCHES = 2;

export class BasemapTileManager {
  private fetcher: ImmutableChunkFetcher | null = null;
  private enabled = true;
  private readonly loaded = new Map<string, GlVectorTile>();
  private readonly lruOrder: string[] = [];
  private readonly inFlight = new Set<string>();
  private readonly failedUntil = new Map<string, number>();
  private readonly pendingQueue: BasemapTileCatalogEntry[] = [];
  private activeFetches = 0;

  private lastVisibleTotal = 0;
  private lastVisibleLoaded = 0;

  private searchEntries: GlSearchIndexEntry[] = [];
  private readonly loadedSearchChunkIds = new Set<string>();
  private searchState: GlobalSearchLoadState = "idle";
  private searchPromise: Promise<GlSearchIndexEntry[]> | null = null;

  private readonly onUpdate: () => void;
  private readonly onSearchReady?: () => void;

  constructor(opts: { onUpdate: () => void; onSearchReady?: () => void }) {
    this.onUpdate = opts.onUpdate;
    this.onSearchReady = opts.onSearchReady;
  }

  setFetcher(fetcher: ImmutableChunkFetcher | null): void {
    this.fetcher = fetcher;
    if (fetcher) {
      // Clear cooldowns when a live Freenet transport becomes available
      this.failedUntil.clear();
      if (this.searchState === "unavailable") {
        this.searchState = "idle";
        this.searchPromise = null;
      }
    }
  }

  isEnabled(): boolean {
    return this.enabled;
  }

  setEnabled(enabled: boolean): void {
    if (this.enabled === enabled) return;
    this.enabled = enabled;
    if (!enabled) {
      this.pendingQueue.length = 0;
    } else {
      // Clear previous fetch cooldowns so toggling HD OFF -> ON immediately retries missing P2P tiles
      this.failedUntil.clear();
    }
    this.onUpdate();
  }

  getStatus(): HdBasemapStatus {
    return {
      enabled: this.enabled,
      loadedCount: this.loaded.size,
      loadingCount: this.inFlight.size,
      visibleTotal: this.lastVisibleTotal,
      visibleLoaded: this.lastVisibleLoaded,
    };
  }

  /** Return all currently loaded HD tiles overlapping the viewport, and schedule fetches for missing ones. */
  getVisibleTilesAndPrefetch(
    minLon: number,
    minLat: number,
    maxLon: number,
    maxLat: number,
    zoom: number
  ): GlVectorTile[] {
    if (!this.enabled || zoom < BASEMAP_B_MIN_ZOOM) {
      this.lastVisibleTotal = 0;
      this.lastVisibleLoaded = 0;
      return [];
    }

    const hits: BasemapTileCatalogEntry[] = [];
    for (let i = 0; i < BASEMAP_B_TILES.length; i++) {
      const t = BASEMAP_B_TILES[i];
      if (t.maxLat < minLat || t.minLat > maxLat) continue;
      if (t.maxLon < minLon || t.minLon > maxLon) continue;
      hits.push(t);
    }

    const ready: GlVectorTile[] = [];
    const nextPending: BasemapTileCatalogEntry[] = [];
    const now = Date.now();
    for (const entry of hits) {
      const tile = this.loaded.get(entry.id);
      if (tile) {
        this.touchLru(entry.id);
        ready.push(tile);
        continue;
      }
      if (!this.fetcher) continue;
      if (this.inFlight.has(entry.id)) continue;
      const retryAt = this.failedUntil.get(entry.id) ?? 0;
      if (retryAt > now) continue;
      nextPending.push(entry);
    }
    // Always prioritize the current viewport's missing tiles instead of draining stale pan history
    this.pendingQueue.length = 0;
    for (const e of nextPending) this.pendingQueue.push(e);

    this.lastVisibleTotal = hits.length;
    this.lastVisibleLoaded = ready.length;
    this.pumpQueue();
    return ready;
  }

  /** Return all currently cached HD tiles (used to enrich local search immediately). */
  getLoadedTiles(): GlVectorTile[] {
    return Array.from(this.loaded.values());
  }

  getGlobalSearchState(): GlobalSearchLoadState {
    return this.searchState;
  }

  getGlobalSearchEntries(): readonly GlSearchIndexEntry[] {
    return this.searchEntries;
  }

  /** Lazily fetch all 4 global GeoNames cities5000 + airports/ports search chunks from Freenet. */
  ensureGlobalSearchIndexLoaded(): Promise<GlSearchIndexEntry[]> {
    if (this.searchState === "ready") return Promise.resolve(this.searchEntries);
    if (this.searchPromise) return this.searchPromise;
    if (!this.fetcher || BASEMAP_SEARCH_CHUNKS.length === 0) {
      this.searchState = "unavailable";
      return Promise.resolve(this.searchEntries);
    }

    this.searchState = "loading";
    const fetcher = this.fetcher;
    this.searchPromise = (async () => {
      for (const chunk of BASEMAP_SEARCH_CHUNKS) {
        if (this.loadedSearchChunkIds.has(chunk.id)) continue;
        try {
          const bytes = await fetcher(chunk.blake3Hex, chunk.contractId);
          if (!bytes || bytes.length === 0) continue;
          const entries = await decodeGlSearchChunk(bytes);
          for (let i = 0; i < entries.length; i++) this.searchEntries.push(entries[i]);
          this.loadedSearchChunkIds.add(chunk.id);
        } catch {
          // Non-fatal: continue with remaining chunks
        }
      }
      if (this.loadedSearchChunkIds.size === BASEMAP_SEARCH_CHUNKS.length) {
        this.searchState = "ready";
      } else if (this.loadedSearchChunkIds.size > 0) {
        this.searchState = "partial";
        this.searchPromise = null;
      } else {
        this.searchState = "unavailable";
        this.searchPromise = null;
      }
      this.onSearchReady?.();
      return this.searchEntries;
    })();

    return this.searchPromise;
  }

  private touchLru(id: string): void {
    const idx = this.lruOrder.indexOf(id);
    if (idx !== -1) this.lruOrder.splice(idx, 1);
    this.lruOrder.push(id);
  }

  private evictIfNeeded(): void {
    while (this.lruOrder.length > MAX_CACHED_TILES) {
      const oldest = this.lruOrder.shift();
      if (oldest) this.loaded.delete(oldest);
    }
  }

  private pumpQueue(): void {
    if (!this.enabled || !this.fetcher) return;
    while (this.activeFetches < MAX_CONCURRENT_TILE_FETCHES && this.pendingQueue.length > 0) {
      const next = this.pendingQueue.shift()!;
      if (this.loaded.has(next.id) || this.inFlight.has(next.id)) continue;
      this.inFlight.add(next.id);
      this.activeFetches++;
      void this.fetchOneTile(next);
    }
  }

  private async fetchOneTile(entry: BasemapTileCatalogEntry): Promise<void> {
    try {
      if (!this.fetcher) return;
      const bytes = await this.fetcher(entry.blake3Hex, entry.contractId);
      if (!bytes || bytes.length === 0) {
        this.failedUntil.set(entry.id, Date.now() + FAILED_TILE_RETRY_MS);
        return;
      }
      const decoded = await decodeGlVectorTile(entry.id, bytes);
      this.loaded.set(entry.id, decoded);
      this.touchLru(entry.id);
      this.evictIfNeeded();
      this.failedUntil.delete(entry.id);
    } catch {
      this.failedUntil.set(entry.id, Date.now() + FAILED_TILE_RETRY_MS);
    } finally {
      this.inFlight.delete(entry.id);
      this.activeFetches = Math.max(0, this.activeFetches - 1);
      this.onUpdate();
      this.pumpQueue();
    }
  }
}
