import { describe, expect, it } from "vitest";

import { buildViewportLdiProbes } from "../src/geo/ldiProbes";
import {
  formatArea,
  formatDistance,
  haversineMeters,
  polygonAreaSqMeters,
  polygonPerimeterMeters,
  polylineLengthMeters,
} from "../src/geo/measure";
import { searchLayersByQuery } from "../src/geo/placeSearch";
import { convertOverpassJsonToGlPack, TierCPackManager } from "../src/map/tierCPacks";
import { createInitialLayers } from "../src/state/sampleData";
import { buildCompactWorkspacePayload } from "../src/state/workspaceHelper";
import { encodeShareParams, parseShareTargetFromLocation } from "../src/ui/shareLink";
import { renderAppShellHtml } from "../src/ui/shellTemplate";

describe("Build #73 — Blocco 1 (Measure, Unified Layer+Pack Share, Layer Search, Pack Coverage)", () => {
  it("computes accurate geodesic distance, perimeter, and spherical polygon area", () => {
    // 1 degree of latitude along a meridian ≈ 111.195 km
    const dLatDeg = haversineMeters({ lat: 0, lon: 0 }, { lat: 1, lon: 0 });
    expect(dLatDeg).toBeGreaterThan(111_000);
    expect(dLatDeg).toBeLessThan(111_400);

    // 3-point polyline length
    const polyLen = polylineLengthMeters([
      { lat: -25.2867, lon: -57.647 },
      { lat: -25.2867, lon: -57.637 },
      { lat: -25.2767, lon: -57.637 },
    ]);
    expect(polyLen).toBeGreaterThan(2_000);
    expect(polyLen).toBeLessThan(2_200);

    // ~1 km x 1 km square at equator (0.008993 deg ≈ 1,000 m) -> ~1,000,000 m² = 100 ha
    const d = 0.0089932;
    const sq = [
      { lat: 0, lon: 0 },
      { lat: 0, lon: d },
      { lat: d, lon: d },
      { lat: d, lon: 0 },
    ];
    const area = polygonAreaSqMeters(sq);
    expect(area).toBeGreaterThan(990_000);
    expect(area).toBeLessThan(1_010_000);
    const perim = polygonPerimeterMeters(sq);
    expect(perim).toBeGreaterThan(3_980);
    expect(perim).toBeLessThan(4_020);

    expect(formatDistance(420)).toBe("420 m");
    expect(formatDistance(2340)).toBe("2.34 km");
    expect(formatArea(850)).toBe("850 m²");
    expect(formatArea(48_200)).toBe("4.82 ha");
    expect(formatArea(2_500_000)).toBe("2.50 km²");
  });

  it("round-trips unified Layer + Point + City Street Pack share links (#l=...&p=...&pack=...)", () => {
    const encoded = encodeShareParams({
      layerId: "layer-asuncion-01",
      pointId: "pt-abc123",
      at: { lat: -25.2867, lon: -57.647 },
      zoom: 14.2,
      packContractId: "8ov7uDK7YvuT9zExamplePackManifestCid",
    });
    expect(encoded).toContain("l=layer-asuncion-01");
    expect(encoded).toContain("p=pt-abc123");
    expect(encoded).toContain("pack=8ov7uDK7YvuT9zExamplePackManifestCid");

    const parsed = parseShareTargetFromLocation("", `#${encoded}`);
    expect(parsed?.layerId).toBe("layer-asuncion-01");
    expect(parsed?.pointId).toBe("pt-abc123");
    expect(parsed?.packContractId).toBe("8ov7uDK7YvuT9zExamplePackManifestCid");
    expect(parsed?.zoom).toBe(14.2);
  });

  it("finds Freenet-published covering Tier C pack for auto-bundling in Share modal", async () => {
    const built = await convertOverpassJsonToGlPack(
      {
        elements: [
          {
            type: "way",
            id: 1,
            tags: { highway: "primary", name: "Av. España" },
            geometry: [
              { lat: -25.295, lon: -57.655 },
              { lat: -25.275, lon: -57.635 },
            ],
          },
        ],
      },
      "Asunción"
    );
    const mgr = new TierCPackManager({ onUpdate: () => {} });
    const rec = await mgr.addLocalPack(built.manifest, built.payloads);
    // Unpublished local pack should NOT be bundled into Freenet share links
    expect(mgr.findCoveringFreenetPack(-25.285, -57.645)).toBeNull();

    let seq = 0;
    const pub = await mgr.publishPackToFreenet(rec.manifest.id, async (bytes) => ({
      blake3Hex: `h_${++seq}`,
      contractId: `cid_asuncion_${seq}`,
      keyHex: `k_${seq}`,
      sizeBytes: bytes.length,
    }));
    const cov = mgr.findCoveringFreenetPack(-25.285, -57.645);
    expect(cov?.manifestContractId).toBe(pub.manifestContractId);
    expect(mgr.hasManifestContractId(pub.manifestContractId)).toBe(true);
    // Point outside Asunción bbox returns null
    expect(mgr.findCoveringFreenetPack(51.5074, -0.1278)).toBeNull();
  });

  it("searches visible layers in unified search while respecting hiddenLayerIds", () => {
    const demoLayers = createInitialLayers();
    const londonLayer = demoLayers.find((l) => l.name.toLowerCase().includes("london"))!;
    const hits = searchLayersByQuery("london", demoLayers, new Set());
    expect(hits.length).toBeGreaterThan(0);
    expect(hits[0].kind).toBe("layer");
    expect(hits[0].layerId).toBe(londonLayer.layerId);

    const hidden = new Set([londonLayer.layerId]);
    const afterHide = searchLayersByQuery("london", demoLayers, hidden);
    expect(afterHide.some((h) => h.layerId === londonLayer.layerId)).toBe(false);
  });

  it("persists seenMapContextHint in delegate payload and renders map-action tips in shell", () => {
    const demoLayers = createInitialLayers();
    const defaultIds = new Set(demoLayers.map((l) => l.layerId));
    const unseen = buildCompactWorkspacePayload({
      layers: demoLayers,
      activeLayerIdx: 0,
      lastSelectedPointId: null,
      hiddenLayerIds: new Set(),
      defaultDemoIds: defaultIds,
      identityPk: null,
      seenMapContextHint: false,
    });
    expect(unseen.seenMapContextHint).toBeUndefined();

    const seen = buildCompactWorkspacePayload({
      layers: demoLayers,
      activeLayerIdx: 0,
      lastSelectedPointId: null,
      hiddenLayerIds: new Set(),
      defaultDemoIds: defaultIds,
      identityPk: null,
      seenMapContextHint: true,
    });
    expect(seen.seenMapContextHint).toBe(true);

    const html = renderAppShellHtml(1700000000, 1700000000);
    expect(html).toContain('id="map-context-hint-wrap"');
    expect(html).toContain('id="btn-map-context-hint-close"');
    expect(html).toContain('id="map-action-toast-wrap"');
    expect(html).toContain('id="qp-target-select"');
    expect(html).toContain('id="qp-new-layer-name"');
    expect(html).toContain('id="qp-publish-mode-bar"');
    expect(html).toContain('id="nl-publish-mode-bar"');
    expect(html).toContain('id="local-draft-banner"');
    expect(html).toContain('id="btn-local-draft-publish"');
    expect(html).toContain('id="btn-local-draft-rename"');
    expect(html).toContain('id="btn-local-draft-delete"');
    expect(html).toContain('id="btn-delete-active-draft"');
    expect(html).toContain('class="map-hud-stack"');
    expect(html).toContain('id="qp-geom-bar"');
    expect(html).toContain('id="draw-geom-bar"');
    expect(html).toContain('id="composer-target-banner"');
    expect(html).toContain("Quick Map Actions:");
    expect(html).toContain("press &amp; hold (mobile) or right-click (desktop)");
  });

  it("sweeps multiple Res0/Res1/Res2 viewport cells on explicit Search this area while keeping boot probes compact", () => {
    const bootProbes = buildViewportLdiProbes({
      activeCenter: { lat: 48.8566, lon: 2.3522 },
      viewportCenter: { lat: 48.8566, lon: 2.3522 },
      zoom: 4.5,
      bounds: { minLat: 35, maxLat: 60, minLon: -10, maxLon: 30 },
      explicitAreaSearch: false,
    });
    expect(bootProbes.length).toBeLessThanOrEqual(5);
    expect(bootProbes.some((p) => p.tier === 0)).toBe(true);

    const europeSearchProbes = buildViewportLdiProbes({
      activeCenter: { lat: 48.8566, lon: 2.3522 },
      viewportCenter: { lat: 48.8566, lon: 10.0 },
      zoom: 4.5,
      bounds: { minLat: 35, maxLat: 60, minLon: -10, maxLon: 30 },
      explicitAreaSearch: true,
    });
    const res0Probes = europeSearchProbes.filter((p) => p.tier === 1);
    expect(res0Probes.length).toBeGreaterThanOrEqual(5);
    expect(europeSearchProbes.some((p) => p.tier === 0)).toBe(true);

    const regionalProbes = buildViewportLdiProbes({
      activeCenter: { lat: 48.8566, lon: 2.3522 },
      viewportCenter: { lat: 48.8566, lon: 2.3522 },
      zoom: 8.2,
      bounds: { minLat: 46.5, maxLat: 51.0, minLon: -1.5, maxLon: 6.5 },
      explicitAreaSearch: true,
    });
    const res1Probes = regionalProbes.filter((p) => p.tier === 2);
    expect(res1Probes.length).toBeGreaterThanOrEqual(3);
  });
});
