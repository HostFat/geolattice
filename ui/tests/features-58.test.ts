import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";

import { FreenetWsClient } from "../src/freenet/freenetWs";
import { parseGeoJsonToFeatures, parseGpxToFeatures, parseKmlToFeatures } from "../src/geo/geoExchange";
import { searchPointsAcrossLayers } from "../src/geo/placeSearch";
import { createInitialLayers } from "../src/state/sampleData";
import { buildCompactWorkspacePayload } from "../src/state/workspaceHelper";
import { inferLayerTopic } from "../src/types/model";
import { queryExplorerLayers } from "../src/ui/layerExplorer";
import { encodeShareParams, parseShareTargetFromLocation } from "../src/ui/shareLink";
import { GeoLatticeWasm } from "../src/wasm/bridge";

describe("Build #58 Features (#1 Simple/Advanced, #3 Batch Import, #4 Multi-Layer & Cross Share, #5 Full-Text & Topics, #6 Chunked Delegate & Unsubscribe)", () => {
  it("classifies layer topics and filters Layer Explorer by topic (#5b)", () => {
    const layers = createInitialLayers();
    const london = layers.find((l) => l.name.includes("London"))!;
    const beijing = layers.find((l) => l.name.includes("Beijing"))!;
    const moscow = layers.find((l) => l.name.includes("Moscow"))!;
    const telAviv = layers.find((l) => l.name.includes("Tel Aviv"))!;

    expect(inferLayerTopic(london)).toBe("Transit");
    expect(inferLayerTopic(beijing)).toBe("Environment");
    expect(inferLayerTopic(moscow)).toBe("History");
    expect(inferLayerTopic(telAviv)).toBe("Emergency");

    // Explicit topic overrides inference
    const explicit = { ...london, topic: "Civic" as const };
    expect(inferLayerTopic(explicit)).toBe("Civic");

    const transitRes = queryExplorerLayers({
      layers,
      hiddenLayerIds: new Set(),
      defaultDemoIds: new Set(),
      identityPk: null,
      mapCenter: { lat: 51.5, lon: -0.1 },
      bounds: { minLat: -90, maxLat: 90, minLon: -180, maxLon: 180 },
      cutoffTs: Date.now(),
      tab: "network",
      filter: "all",
      sort: "score",
      topicFilter: "Transit",
      searchQuery: "",
      limit: 50,
    });
    expect(transitRes.pageItems.length).toBeGreaterThan(0);
    expect(transitRes.pageItems.every((item) => inferLayerTopic(item.layer) === "Transit")).toBe(true);
  });

  it("performs full-text and #tag point search across non-hidden layers with active-layer boost (#5a)", () => {
    const layers = createInitialLayers();
    const london = layers.find((l) => l.name.includes("London"))!;
    const vatican = layers.find((l) => l.name.includes("Vatican"))!;

    const hits = searchPointsAcrossLayers("fountain", layers, new Set(), london.layerId, 10);
    expect(hits.length).toBeGreaterThan(0);
    expect(hits.every((h) => h.kind === "point" && Boolean(h.layerId) && Boolean(h.pointId))).toBe(true);

    // Excluding a hidden layer suppresses its points
    const hidden = new Set<string>([vatican.layerId]);
    const filtered = searchPointsAcrossLayers("fountain", layers, hidden, london.layerId, 10);
    expect(filtered.some((h) => h.layerId === vatican.layerId)).toBe(false);

    // Active layer match ranks ahead of other layers
    const tagSearch = searchPointsAcrossLayers("#cycleway", layers, new Set(), london.layerId, 10);
    expect(tagSearch.length).toBeGreaterThan(0);
    expect(tagSearch[0].layerId).toBe(london.layerId);
  });

  it("round-trips Cross-Join share URLs (&x=...&xr=...) (#4)", () => {
    const encoded = encodeShareParams({
      layerId: "layer-aaa-111",
      crossLayerId: "layer-bbb-222",
      crossRadiusMeters: 2500,
      at: { lat: 51.5074, lon: -0.1278 },
      zoom: 12.5,
    });
    expect(encoded).toContain("x=layer-bbb-222");
    expect(encoded).toContain("xr=2500");

    const parsed = parseShareTargetFromLocation("", `#${encoded}`);
    expect(parsed).not.toBeNull();
    expect(parsed!.layerId).toBe("layer-aaa-111");
    expect(parsed!.crossLayerId).toBe("layer-bbb-222");
    expect(parsed!.crossRadiusMeters).toBe(2500);
    expect(parsed!.zoom).toBeCloseTo(12.5, 1);
  });

  it("persists advancedMode and overlayLayerIds in compact workspace payload (#1, #4)", () => {
    const layers = createInitialLayers();
    const payload = buildCompactWorkspacePayload({
      layers,
      activeLayerIdx: 0,
      lastSelectedPointId: null,
      hiddenLayerIds: new Set(),
      defaultDemoIds: new Set(),
      identityPk: null,
      advancedMode: true,
      overlayLayerIds: [layers[1].layerId, layers[2].layerId],
    });
    expect(payload.advancedMode).toBe(true);
    expect(payload.overlayLayerIds).toEqual([layers[1].layerId, layers[2].layerId]);
  });

  it("parses multi-feature GeoJSON, KML, and GPX for Batch Import Wizard (#3)", () => {
    const geojson = JSON.stringify({
      type: "FeatureCollection",
      features: [
        {
          type: "Feature",
          properties: { name: "Fountain Alpha", description: "Cold water", tags: ["water"] },
          geometry: { type: "Point", coordinates: [-0.1276, 51.5072] },
        },
        {
          type: "Feature",
          properties: { name: "Cycle Route 1", description: "Protected lane" },
          geometry: {
            type: "LineString",
            coordinates: [
              [-0.13, 51.51],
              [-0.12, 51.515],
            ],
          },
        },
      ],
    });
    const parsedGj = parseGeoJsonToFeatures(geojson);
    expect(parsedGj.length).toBe(2);
    expect(parsedGj[0].geometry.kind).toBe("Point");
    expect(parsedGj[1].geometry.kind).toBe("LineString");

    const kml = `<?xml version="1.0" encoding="UTF-8"?>
<kml xmlns="http://www.opengis.net/kml/2.2"><Document>
  <Placemark><name>KML Pin 1</name><Point><coordinates>-0.12,51.50,0</coordinates></Point></Placemark>
  <Placemark><name>KML Pin 2</name><Point><coordinates>-0.13,51.51,0</coordinates></Point></Placemark>
</Document></kml>`;
    expect(parseKmlToFeatures(kml).length).toBe(2);

    const gpx = `<?xml version="1.0" encoding="UTF-8"?>
<gpx version="1.1">
  <wpt lat="48.8566" lon="2.3522"><name>Paris Point</name><desc>Observed</desc></wpt>
  <wpt lat="48.8606" lon="2.3376"><name>Louvre Point</name><desc>Observed 2</desc></wpt>
</gpx>`;
    const parsedGpx = parseGpxToFeatures(gpx);
    expect(parsedGpx.length).toBe(2);
  });

  it("transparently chunks >96 KiB workspaces across delegate slots and preserves <=96 KiB fast path (#6a)", async () => {
    const wasmBytes = await readFile(resolve(process.cwd(), "public/geolattice_common.wasm"));
    const wasm = await GeoLatticeWasm.fromBytes(wasmBytes);
    const store = new Map<string, string>();
    const client = new FreenetWsClient(wasm);

    (client as unknown as {
      sendDelegateCommand: (req: { cmdOp: string; slot?: string; dataHex?: string }) => Promise<Record<string, unknown>>;
    }).sendDelegateCommand = async (req) => {
      if (req.cmdOp === "put_app_state" && req.slot && req.dataHex !== undefined) {
        store.set(req.slot, req.dataHex);
        return { bytes: req.dataHex.length / 2 };
      }
      if (req.cmdOp === "get_app_state" && req.slot) {
        const hex = store.get(req.slot);
        return hex ? { found: true, data_hex: hex } : { found: false };
      }
      throw new Error(`Unexpected cmdOp: ${req.cmdOp}`);
    };

    const smallObj = { version: 3, note: "small-workspace", layers: [1, 2, 3] };
    await client.saveWorkspaceToDelegate(smallObj, "ws_small");
    expect(store.has("ws_small")).toBe(true);
    expect(store.has("ws_small__c0")).toBe(false);
    const loadedSmall = await client.loadWorkspaceFromDelegate("ws_small");
    expect(loadedSmall).toEqual(smallObj);

    const bigArray = Array.from({ length: 1800 }, (_, i) => ({
      id: `layer-${i}`,
      name: `Decentralized Civic Layer Number ${i} — Persistent Audit Data`,
      hash: "a".repeat(64),
    }));
    const bigObj = { version: 3, layers: bigArray };
    const savedBytes = await client.saveWorkspaceToDelegate(bigObj, "ws_big");
    expect(savedBytes).toBeGreaterThan(96 * 1024);
    expect(store.has("ws_big")).toBe(true);
    expect(store.has("ws_big__c0")).toBe(true);
    expect(store.has("ws_big__c1")).toBe(true);
    expect(store.has("ws_big__c2")).toBe(true);

    const loadedBig = (await client.loadWorkspaceFromDelegate("ws_big")) as typeof bigObj;
    expect(loadedBig).toEqual(bigObj);
  });

  it("encodes real ContractRequest::Unsubscribe via geolattice_common.wasm (freenet-stdlib 0.12.4) (#6b)", async () => {
    const wasmBytes = await readFile(resolve(process.cwd(), "public/geolattice_common.wasm"));
    const wasm = await GeoLatticeWasm.fromBytes(wasmBytes);
    const sampleContractId = "757fEs3yQBnuP6bceyair8KWigV7dvyKMh4u2ceuYnBN";
    const encoded = wasm.freenetEncodeUnsubscribeContract(sampleContractId);
    expect(encoded.contract_id).toBe(sampleContractId);
    expect(encoded.frame_hex).toMatch(/^[0-9a-f]+$/i);
    expect(encoded.frame_hex.length).toBeGreaterThan(64);
  });
});
