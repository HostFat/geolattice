import { describe, expect, it } from "vitest";
import { createInitialLayers, DEMO_NOW_TS } from "../src/state/sampleData";
import { buildCompactWorkspacePayload, isLayerFavorite, shouldPersistLayerInDelegate } from "../src/state/workspaceHelper";
import { GPS_ROUNDING_SPECS } from "../src/geo/gps";
import { haversineKm, queryExplorerLayers } from "../src/ui/layerExplorer";
import { clusterLayerHubs, formatHubLabel } from "../src/map/layerHubs";
import { CivicLayer } from "../src/types/model";

function makeSyntheticLdiLayer(idx: number, opts?: Partial<CivicLayer>): CivicLayer {
  const hex = idx.toString(16).padStart(64, "0");
  return {
    layerId: hex,
    name: `Network Layer #${idx}`,
    description: `Synthetic discovered LDI layer ${idx}`,
    weightClass: idx % 4 === 0 ? "Heavy" : "Light",
    ldiTier: idx % 20 === 0 ? 0 : 3,
    areaKm2: 25,
    pointPowFloorQ8: 17 * 256,
    ownerPk: "99".repeat(32),
    ownerCanaryTs: DEMO_NOW_TS - idx * 3600,
    ownerCanaryCadenceDays: 14,
    parentSnapshotTips: [],
    recentArrivals: idx % 10,
    center: {
      lat: 51.5074 + ((idx % 25) - 12) * 0.04,
      lon: -0.1278 + (Math.floor(idx / 25) - 5) * 0.06,
    },
    points: [],
    modEvents: [],
    freenetLayerContractId: `cid-${idx}`,
    discoveredFromLdi: true,
    ...opts,
  };
}

describe("Scalable Layer Explorer & Delegate Split (#30)", () => {
  it("excludes ephemeral unsubscribed LDI layers from the 128 KiB delegate payload", () => {
    const demos = createInitialLayers();
    const demoIds = new Set(demos.map((d) => d.layerId));
    const myPk = "aa".repeat(32);

    const layers: CivicLayer[] = [...demos];
    for (let i = 1; i <= 250; i++) {
      layers.push(makeSyntheticLdiLayer(i));
    }
    // Star 2 remote layers explicitly and own 1 layer (without starring it!)
    layers[demos.length + 3].favorite = true;
    layers[demos.length + 7].favorite = true;
    layers[demos.length + 12].ownerPk = myPk;

    const payload = buildCompactWorkspacePayload({
      layers,
      activeLayerIdx: 0,
      lastSelectedPointId: null,
      hiddenLayerIds: new Set(),
      defaultDemoIds: demoIds,
      identityPk: myPk,
      compactForDelegate: true,
    });

    // Out of 257 total layers in RAM, only the 2 Favorites + 1 owned layer are persisted in delegate!
    expect(payload.layers.length).toBe(3);
    expect(JSON.stringify(payload).length).toBeLessThan(8_000);
    expect(shouldPersistLayerInDelegate(layers[demos.length], myPk, demoIds, true)).toBe(false);
    expect(shouldPersistLayerInDelegate(layers[demos.length + 3], myPk, demoIds, true)).toBe(true);
    expect(shouldPersistLayerInDelegate(layers[demos.length + 12], myPk, demoIds, true)).toBe(true);
    // Owned layer MUST NOT become a Favorite ★ automatically!
    expect(isLayerFavorite(layers[demos.length + 12])).toBe(false);

    // Explicitly unstarring a "Mine" (owned) layer keeps it non-favorite AND drops it from delegate!
    layers[demos.length + 12].favorite = false;
    expect(shouldPersistLayerInDelegate(layers[demos.length + 12], myPk, demoIds, true)).toBe(false);
    const afterUnstar = buildCompactWorkspacePayload({
      layers,
      activeLayerIdx: 0,
      lastSelectedPointId: null,
      hiddenLayerIds: new Set(),
      defaultDemoIds: demoIds,
      identityPk: myPk,
      compactForDelegate: true,
    });
    expect(afterUnstar.layers.length).toBe(2);
  });

  it("filters, sorts, and paginates 250+ layers cleanly across tabs", () => {
    const demos = createInitialLayers();
    const demoIds = new Set(demos.map((d) => d.layerId));
    const myPk = "aa".repeat(32);

    const layers: CivicLayer[] = [...demos];
    for (let i = 1; i <= 250; i++) {
      layers.push(makeSyntheticLdiLayer(i));
    }
    layers[demos.length + 1].favorite = true;
    layers[demos.length + 2].ownerPk = myPk;
    const hidden = new Set<string>([demos[demos.length - 1].layerId]);

    const londonCenter = { lat: 51.5074, lon: -0.1278 };
    const londonBounds = { minLat: 51.2, maxLat: 51.8, minLon: -0.5, maxLon: 0.2 };

    const networkPage = queryExplorerLayers({
      layers,
      hiddenLayerIds: hidden,
      defaultDemoIds: demoIds,
      identityPk: myPk,
      mapCenter: londonCenter,
      bounds: londonBounds,
      cutoffTs: DEMO_NOW_TS,
      tab: "network",
      filter: "all",
      sort: "score",
      searchQuery: "",
      limit: 25,
    });
    expect(networkPage.totalMatching).toBe(250);
    expect(networkPage.pageItems.length).toBe(25);
    expect(networkPage.remaining).toBe(225);
    expect(networkPage.tabCounts.samples).toBe(demos.length - 1);
    expect(networkPage.tabCounts.hidden).toBe(1);
    // Only the 1 explicitly starred layer appears in Favorites ★ (owned layer does NOT auto-star!)
    expect(networkPage.tabCounts.subscribed).toBe(1);

    // Precision-scaled GPS zoom sanity check
    expect(GPS_ROUNDING_SPECS.district_11km.recommendedZoom).toBe(10.0);
    expect(GPS_ROUNDING_SPECS.neighborhood_1km.recommendedZoom).toBe(12.5);
    expect(GPS_ROUNDING_SPECS.block_100m.recommendedZoom).toBe(14.5);
    expect(GPS_ROUNDING_SPECS.exact.recommendedZoom).toBe(15.5);

    const heavySearch = queryExplorerLayers({
      layers,
      hiddenLayerIds: hidden,
      defaultDemoIds: demoIds,
      identityPk: myPk,
      mapCenter: londonCenter,
      bounds: londonBounds,
      cutoffTs: DEMO_NOW_TS,
      tab: "network",
      filter: "Heavy",
      sort: "nearest",
      searchQuery: "#40",
      limit: 25,
    });
    expect(heavySearch.totalMatching).toBe(1);
    expect(heavySearch.pageItems[0].layer.name).toBe("Network Layer #40");

    // Distance sanity check: London to Paris is ~344 km
    const londonToParis = haversineKm({ lat: 51.5074, lon: -0.1278 }, { lat: 48.8566, lon: 2.3522 });
    expect(londonToParis).toBeGreaterThan(330);
    expect(londonToParis).toBeLessThan(360);
  });

  it("clusters nearby spatial Layer Hub Pins while keeping distant cities distinct (#31)", () => {
    const hubs = [
      { layerId: "a", name: "London — Cycleways", center: { lat: 51.5074, lon: -0.1278 }, areaKm2: 50, weightClass: "Light" as const, isActive: true, isSample: false },
      { layerId: "b", name: "London — Parks", center: { lat: 51.515, lon: -0.11 }, areaKm2: 30, weightClass: "Heavy" as const, isActive: false, isSample: false },
      { layerId: "c", name: "Paris — Seine", center: { lat: 48.8566, lon: 2.3522 }, areaKm2: 40, weightClass: "Light" as const, isActive: false, isSample: false },
    ];
    // Simple equirectangular projection at ~Europe scale
    const project = (lon: number, lat: number): [number, number] => [400 + lon * 30, 300 - (lat - 50) * 30];
    const clusters = clusterLayerHubs(hubs, project, 800, 600, 48);
    expect(clusters.length).toBe(2);
    const londonCluster = clusters.find((c) => c.layers.length === 2);
    const parisCluster = clusters.find((c) => c.layers.length === 1);
    expect(londonCluster?.hasActive).toBe(true);
    expect(londonCluster?.hasHeavy).toBe(true);
    expect(formatHubLabel(londonCluster!)).toBe("London · 2 layers · 0 pts");
    expect(formatHubLabel(parisCluster!)).toBe("Paris · 0 pts");
  });
});
