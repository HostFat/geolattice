import { describe, expect, it } from "vitest";
import {
  CommunityStreetEntry,
  CommunityStreetManager,
  computeCanonicalGridBbox,
  isDecodedTileValidForCell,
  lonLatToSlippyTile,
  selectBestStreetEntry,
  sliceFeaturesToCanonicalStreetTiles,
  slippyTileBounds,
  slippyTilesInBounds,
  streetTileKeyString,
  z10ParentOf,
} from "../src/map/communityStreets";
import { GltLineKind, GlTileLine, GlVectorTile } from "../src/map/glmapLoader";
import { encodeGlVectorTile } from "../src/map/tierCPacks";

function makeLine(name: string, lon1: number, lat1: number, lon2: number, lat2: number, kind = GltLineKind.PrimaryRoad): GlTileLine {
  const minLon = Math.min(lon1, lon2);
  const maxLon = Math.max(lon1, lon2);
  const minLat = Math.min(lat1, lat2);
  const maxLat = Math.max(lat1, lat2);
  return {
    kind,
    minZoom: 11,
    name,
    ring: {
      coords: new Float32Array([lon1, lat1, lon2, lat2]),
      minLon,
      minLat,
      maxLon,
      maxLat,
    },
  };
}

describe("Build #91 — Community Street Lattice (Canonical z14/z12 Grid & P2P Auto-Discovery)", () => {
  it("maps coordinates deterministically to z14/z13/z12 Slippy cells and z10 macro-shards", () => {
    const asuncion = { lat: -25.2867, lon: -57.647 };
    const z14 = lonLatToSlippyTile(asuncion.lon, asuncion.lat, 14);
    const bounds = slippyTileBounds(14, z14.x, z14.y);
    expect(asuncion.lon).toBeGreaterThanOrEqual(bounds.minLon);
    expect(asuncion.lon).toBeLessThanOrEqual(bounds.maxLon);
    expect(asuncion.lat).toBeGreaterThanOrEqual(bounds.minLat);
    expect(asuncion.lat).toBeLessThanOrEqual(bounds.maxLat);

    const parent = z10ParentOf(14, z14.x, z14.y);
    const directZ10 = lonLatToSlippyTile(asuncion.lon, asuncion.lat, 10);
    expect(parent.z10_x).toBe(directZ10.x);
    expect(parent.z10_y).toBe(directZ10.y);

    const grid1 = computeCanonicalGridBbox(asuncion.lat, asuncion.lon, 1.5);
    expect(grid1.targetZoom).toBe(14);
    expect(grid1.cellCount).toBe(1);
    const grid4 = computeCanonicalGridBbox(asuncion.lat, asuncion.lon, 4);
    expect(grid4.targetZoom).toBe(14);
    expect(grid4.cellCount).toBe(4);
    const grid9 = computeCanonicalGridBbox(asuncion.lat, asuncion.lon, 8);
    expect(grid9.targetZoom).toBe(12);
    expect(grid9.cellCount).toBe(1);
  });

  it("slices imported features onto canonical z14 cells, skips half-cut borders & empty cells, and encodes deterministically", async () => {
    const cell = lonLatToSlippyTile(-0.1278, 51.5074, 14);
    const b = slippyTileBounds(14, cell.x, cell.y);
    const neighborRight = slippyTileBounds(14, cell.x + 1, cell.y);
    const midLon = (b.minLon + b.maxLon) / 2;
    const midLat = (b.minLat + b.maxLat) / 2;

    // Source bbox covers 100% of `cell`, plus only 25% of `neighborRight` (half-cut border!)
    const sourceBounds = {
      minLon: b.minLon,
      minLat: b.minLat,
      maxLon: b.maxLon + (neighborRight.maxLon - neighborRight.minLon) * 0.25,
      maxLat: b.maxLat,
    };
    const roadA = makeLine("Strand", b.minLon + 0.001, midLat, b.maxLon - 0.001, midLat);
    const roadB = makeLine("Whitehall", midLon, b.minLat + 0.001, midLon, b.maxLat - 0.001);
    const borderRoad = makeLine(
      "Border Road",
      neighborRight.minLon + 0.0005,
      midLat,
      neighborRight.minLon + 0.002,
      midLat
    );

    const res1 = await sliceFeaturesToCanonicalStreetTiles({
      sourceBounds,
      polys: [],
      lines: [roadA, roadB, borderRoad],
      pois: [],
      detailLevel: 2,
    });
    const res2 = await sliceFeaturesToCanonicalStreetTiles({
      sourceBounds,
      polys: [],
      lines: [borderRoad, roadB, roadA], // shuffled input order!
      pois: [],
      detailLevel: 2,
    });

    expect(res1.candidates).toHaveLength(1);
    expect(res1.skippedBorderCells).toBe(1);
    expect(res1.candidates[0].x).toBe(cell.x);
    expect(res1.candidates[0].y).toBe(cell.y);
    expect(res1.candidates[0].roadCount).toBe(2);
    // Natural BLAKE3 deduplication: identical bytes regardless of input feature ordering!
    expect(Array.from(res1.candidates[0].payload)).toEqual(Array.from(res2.candidates[0].payload));
  });

  it("ranks competing publishers by votes, freshness, protected PoW, local override, and blocklist", () => {
    const mk = (overrides: Partial<CommunityStreetEntry>): CommunityStreetEntry => ({
      zoom: 14,
      x: 8186,
      y: 5448,
      chunk_blake3_hex: "aa".repeat(32),
      chunk_contract_id: "C1",
      publisher_pk_hex: "11".repeat(32),
      created_day: 20500,
      road_count: 100,
      size_bytes: 12000,
      detail_level: 2,
      pow_bits: 18,
      is_protected: false,
      endorse_count: 0,
      contest_count: 0,
      weighted_votes: 0,
      ...overrides,
    });

    const spam = mk({
      chunk_blake3_hex: "bb".repeat(32),
      publisher_pk_hex: "22".repeat(32),
      created_day: 20600,
      contest_count: 3,
      weighted_votes: -3,
    });
    const good = mk({
      chunk_blake3_hex: "aa".repeat(32),
      publisher_pk_hex: "11".repeat(32),
      created_day: 20500,
      endorse_count: 2,
      weighted_votes: 2,
    });
    const alt = mk({
      chunk_blake3_hex: "cc".repeat(32),
      publisher_pk_hex: "33".repeat(32),
      created_day: 20550,
      is_protected: true,
      pow_bits: 22,
    });

    expect(selectBestStreetEntry([spam, good, alt], new Set())?.chunk_blake3_hex).toBe(good.chunk_blake3_hex);
    // Local blocklist hides `good` -> falls back cleanly to `alt` (NOT `spam`!)
    expect(
      selectBestStreetEntry([spam, good, alt], new Set([good.publisher_pk_hex]))?.chunk_blake3_hex
    ).toBe(alt.chunk_blake3_hex);
    // Explicit user Switch Version override wins unless blocked
    expect(
      selectBestStreetEntry([spam, good, alt], new Set(), alt.chunk_blake3_hex)?.chunk_blake3_hex
    ).toBe(alt.chunk_blake3_hex);
  });

  it("rejects mismatched chunk coordinates and skips community tiles already covered by a local pack", async () => {
    const cell = lonLatToSlippyTile(-57.647, -25.2867, 14);
    const bounds = slippyTileBounds(14, cell.x, cell.y);
    const parent = z10ParentOf(14, cell.x, cell.y);
    const goodLine = makeLine(
      "Av. España",
      bounds.minLon + 0.001,
      (bounds.minLat + bounds.maxLat) / 2,
      bounds.maxLon - 0.001,
      (bounds.minLat + bounds.maxLat) / 2
    );
    const payload = await encodeGlVectorTile({
      minLon: bounds.minLon,
      minLat: bounds.minLat,
      maxLon: bounds.maxLon,
      maxLat: bounds.maxLat,
      polys: [],
      lines: [goodLine],
      pois: [],
    });

    // Sanity validator rejects tiles from the wrong continent
    const fakeTile: GlVectorTile = {
      id: "wrong",
      minLon: 139.6,
      minLat: 35.6,
      maxLon: 139.8,
      maxLat: 35.8,
      polys: [],
      lines: [makeLine("Shibuya", 139.7, 35.65, 139.71, 35.66)],
      pois: [],
    };
    expect(isDecodedTileValidForCell(fakeTile, bounds)).toBe(false);

    let updates = 0;
    const mgr = new CommunityStreetManager(() => {
      updates++;
    });
    const chunkHash = "12".repeat(32);
    mgr.setFetchers(
      async (zx, zy) =>
        zx === parent.z10_x && zy === parent.z10_y
          ? {
              z10_x: zx,
              z10_y: zy,
              vote_count: 0,
              tiles: [
                {
                  zoom: 14,
                  x: cell.x,
                  y: cell.y,
                  entries: [
                    {
                      zoom: 14,
                      x: cell.x,
                      y: cell.y,
                      chunk_blake3_hex: chunkHash,
                      chunk_contract_id: "ChunkContract1",
                      publisher_pk_hex: "aa".repeat(32),
                      created_day: 20500,
                      road_count: 1,
                      size_bytes: payload.length,
                      detail_level: 2,
                      pow_bits: 18,
                      is_protected: false,
                      endorse_count: 1,
                      contest_count: 0,
                      weighted_votes: 1,
                    },
                  ],
                },
              ],
            }
          : null,
      async (h) => (h === chunkHash ? payload : null)
    );

    await mgr.refreshViewportNow(bounds.minLon, bounds.minLat, bounds.maxLon, bounds.maxLat, 14, []);
    expect(updates).toBeGreaterThan(0);
    expect(mgr.loadedTileCount()).toBe(1);

    // Without local pack -> renders the community tile
    const visibleNoLocal = mgr.getVisibleTilesAndPrefetch(
      bounds.minLon,
      bounds.minLat,
      bounds.maxLon,
      bounds.maxLat,
      14,
      []
    );
    expect(visibleNoLocal).toHaveLength(1);
    expect(visibleNoLocal[0].lines[0].name).toBe("Av. España");

    // With overlapping local pack -> zero double-drawing!
    const visibleWithLocal = mgr.getVisibleTilesAndPrefetch(
      bounds.minLon,
      bounds.minLat,
      bounds.maxLon,
      bounds.maxLat,
      14,
      [bounds]
    );
    expect(visibleWithLocal).toHaveLength(0);

    // Inspection summary still reports tile with coveredByLocalPack=true
    const summary = mgr.getTilesInViewportSummary(
      bounds.minLon,
      bounds.minLat,
      bounds.maxLon,
      bounds.maxLat,
      [bounds]
    );
    expect(summary).toHaveLength(1);
    expect(summary[0].tileKey).toBe(streetTileKeyString(14, cell.x, cell.y));
    expect(summary[0].coveredByLocalPack).toBe(true);
    expect(slippyTilesInBounds(bounds.minLon, bounds.minLat, bounds.maxLon, bounds.maxLat, 10, 4).length).toBeGreaterThan(0);

    // Wide viewport spanning ~10 deg must STILL put the center z10 tile first when capped at maxTiles=4!
    const centerZ10 = lonLatToSlippyTile(-57.647, -25.2867, 10);
    const wideZ10 = slippyTilesInBounds(-62.647, -30.2867, -52.647, -20.2867, 10, 4);
    expect(wideZ10).toHaveLength(4);
    expect(wideZ10[0].x).toBe(centerZ10.x);
    expect(wideZ10[0].y).toBe(centerZ10.y);

    // Optimistic ingestPublishedEntry surfaces newly published entry immediately
    const freshMgr = new CommunityStreetManager(() => {});
    freshMgr.ingestPublishedEntry(centerZ10.x, centerZ10.y, {
      zoom: 14,
      x: cell.x,
      y: cell.y,
      chunk_blake3_hex: "ef".repeat(32),
      chunk_contract_id: "ChunkContract2",
      publisher_pk_hex: "cc".repeat(32),
      created_day: 20501,
      road_count: 12,
      size_bytes: 2048,
      detail_level: 2,
      pow_bits: 19,
      is_protected: false,
      endorse_count: 0,
      contest_count: 0,
      weighted_votes: 0,
    });
    const optSummary = freshMgr.getTilesInViewportSummary(
      bounds.minLon,
      bounds.minLat,
      bounds.maxLon,
      bounds.maxLat,
      []
    );
    expect(optSummary).toHaveLength(1);
    expect(optSummary[0].activeEntry?.road_count).toBe(12);
  });
});
