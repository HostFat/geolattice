import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  BASEMAP_B_TILES,
  BASEMAP_SEARCH_CHUNKS,
} from "../src/map/basemapCatalog.generated";
import { BasemapTileManager } from "../src/map/basemapTileLoader";
import {
  decodeGlMap,
  decodeGlSearchChunk,
  decodeGlVectorTile,
  GltLineKind,
  GltPoiKind,
  GltPolyKind,
} from "../src/map/glmapLoader";
import { searchOfflinePlaces } from "../src/geo/placeSearch";

const repoRoot = path.resolve(__dirname, "..", "..");
const tierAPath = path.join(repoRoot, "ui", "public", "world-ne50m.glmap");
const tierBDir = path.join(repoRoot, ".verify-tmp", "basemap-b");

describe("GeoLattice GLM2 / GLT2 / GLS2 2-tier Zero-CDN basemap", () => {
  it("decodes Tier A bundled world-ne50m.glmap (GLM2 gzipped) with 4500+ cities, Admin-1 & urban footprints", async () => {
    const buf = fs.readFileSync(tierAPath);
    expect(buf.length).toBeLessThan(450 * 1024); // Lean WebContainer budget
    expect(buf[0]).toBe(0x1f); // gzip magic
    expect(buf[1]).toBe(0x8b);

    const world = await decodeGlMap(buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength));
    expect(world.version).toBe(2);
    expect(world.countries.length).toBeGreaterThanOrEqual(230);
    expect(world.admin1Borders.length).toBeGreaterThan(1000);
    expect(world.urbanAreas.length).toBeGreaterThan(200);
    expect(world.cities.length).toBeGreaterThanOrEqual(4500);

    // Tier A offline search works immediately for major cities & bilingual aliases
    const rome = searchOfflinePlaces("Roma", world, 5);
    expect(rome.length).toBeGreaterThan(0);
    expect(rome[0].label).toContain("Rome");
  });

  it("validates Tier B catalog stays strictly under 512 KiB per immutable MediaChunkContract", () => {
    expect(BASEMAP_B_TILES.length).toBeGreaterThanOrEqual(30);
    expect(BASEMAP_SEARCH_CHUNKS.length).toBeGreaterThanOrEqual(2);
    for (const tile of BASEMAP_B_TILES) {
      expect(tile.bytes).toBeLessThan(450 * 1024);
      expect(tile.blake3Hex).toMatch(/^[0-9a-f]{64}$/);
      expect(tile.contractId.length).toBeGreaterThan(20);
    }
    for (const chunk of BASEMAP_SEARCH_CHUNKS) {
      expect(chunk.bytes).toBeLessThan(450 * 1024);
      expect(chunk.blake3Hex).toMatch(/^[0-9a-f]{64}$/);
      expect(chunk.entryCount).toBeGreaterThan(1000);
    }
  });

  it("decodes Tier B London HD tile (10m land, urban, highways, rail, airports, GeoNames towns) & Global Search Index", async () => {
    const londonTileMeta = BASEMAP_B_TILES.find(
      (t) => t.minLon <= -0.1278 && t.maxLon >= -0.1278 && t.minLat <= 51.5074 && t.maxLat >= 51.5074
    );
    expect(londonTileMeta).toBeDefined();
    const tileFile = path.join(tierBDir, "tiles", `${londonTileMeta!.id}.glt`);
    if (!fs.existsSync(tileFile)) return; // Skip disk-only check in clean CI without .verify-tmp

    const rawTile = new Uint8Array(fs.readFileSync(tileFile));
    const tile = await decodeGlVectorTile(londonTileMeta!.id, rawTile);
    expect(tile.polys.some((p) => p.kind === GltPolyKind.Land10m)).toBe(true);
    expect(tile.polys.some((p) => p.kind === GltPolyKind.UrbanArea)).toBe(true);
    expect(tile.lines.some((l) => l.kind === GltLineKind.Motorway)).toBe(true);
    expect(tile.lines.some((l) => l.kind === GltLineKind.Railroad)).toBe(true);
    expect(tile.pois.some((p) => p.kind === GltPoiKind.Airport)).toBe(true);
    expect(tile.pois.some((p) => p.kind === GltPoiKind.Town)).toBe(true);

    // Decode all GLS2 search chunks and verify small town + airport IATA search
    const allEntries = [];
    for (const sc of BASEMAP_SEARCH_CHUNKS) {
      const f = path.join(tierBDir, "search", `${sc.id}.gls`);
      const entries = await decodeGlSearchChunk(new Uint8Array(fs.readFileSync(f)));
      allEntries.push(...entries);
    }
    expect(allEntries.length).toBeGreaterThan(60_000);

    const orvieto = searchOfflinePlaces("Orvieto", null, 5, allEntries);
    expect(orvieto.some((r) => r.label.includes("Orvieto"))).toBe(true);

    const lhr = searchOfflinePlaces("LHR", null, 5, allEntries);
    expect(lhr.some((r) => r.kind === "airport" && r.label.includes("LHR"))).toBe(true);
  });

  it("BasemapTileManager prefetches viewport HD tiles, respects ON/OFF toggle, and lazy-loads global search", async () => {
    const londonTileMeta = BASEMAP_B_TILES.find(
      (t) => t.minLon <= -0.1278 && t.maxLon >= -0.1278 && t.minLat <= 51.5074 && t.maxLat >= 51.5074
    )!;
    const tileFile = path.join(tierBDir, "tiles", `${londonTileMeta.id}.glt`);
    if (!fs.existsSync(tileFile)) return;

    const tileBytes = new Uint8Array(fs.readFileSync(tileFile));
    const searchMap = new Map<string, Uint8Array>();
    for (const sc of BASEMAP_SEARCH_CHUNKS) {
      searchMap.set(sc.contractId, new Uint8Array(fs.readFileSync(path.join(tierBDir, "search", `${sc.id}.gls`))));
    }

    let updates = 0;
    let searchReadyCalled = 0;
    const mgr = new BasemapTileManager({
      onUpdate: () => {
        updates++;
      },
      onSearchReady: () => {
        searchReadyCalled++;
      },
    });
    mgr.setFetcher(async (_hash, cid) => {
      if (cid === londonTileMeta.contractId) return tileBytes;
      return searchMap.get(cid) ?? null;
    });

    // Zoom < 6.5 -> returns empty, no fetches
    expect(mgr.getVisibleTilesAndPrefetch(-1, 51, 1, 52, 5.0)).toHaveLength(0);

    // Zoom >= 6.5 -> triggers prefetch for London tile
    mgr.getVisibleTilesAndPrefetch(-0.5, 51.3, 0.2, 51.7, 10.0);
    await new Promise((r) => setTimeout(r, 80));
    const loaded = mgr.getVisibleTilesAndPrefetch(-0.5, 51.3, 0.2, 51.7, 10.0);
    expect(loaded.length).toBeGreaterThanOrEqual(1);
    expect(loaded.some((t) => t.id === londonTileMeta.id)).toBe(true);
    expect(updates).toBeGreaterThan(0);

    // Toggle OFF suppresses HD tiles cleanly
    mgr.setEnabled(false);
    expect(mgr.getVisibleTilesAndPrefetch(-0.5, 51.3, 0.2, 51.7, 10.0)).toHaveLength(0);
    mgr.setEnabled(true);

    // Lazy global search index load
    const entries = await mgr.ensureGlobalSearchIndexLoaded();
    expect(entries.length).toBeGreaterThan(60_000);
    expect(mgr.getGlobalSearchState()).toBe("ready");
    expect(searchReadyCalled).toBe(1);
  });
});
