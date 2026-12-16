import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";

import { FreenetWsClient } from "../src/freenet/freenetWs";
import { findNearestPlaceName } from "../src/geo/placeSearch";
import { decodeGlVectorTile, GltLineKind, GltPoiKind, GltPolyKind } from "../src/map/glmapLoader";
import { buildStandalonePackBuilderHtml } from "../src/map/tierCBuilderHtml";
import {
  buildDirectOverpassXmlUrl,
  buildOverpassTurboUrl,
  convertGeoJsonToGlPack,
  convertOsmXmlToGlPack,
  convertOverpassJsonToGlPack,
  describeTierCRadiusDetail,
  encodeGlVectorTile,
  exportGlPackFile,
  parseTierCImportFile,
  TierCPackManager,
} from "../src/map/tierCPacks";
import { encodeShareParams, parseShareTargetFromLocation } from "../src/ui/shareLink";
import { GeoLatticeWasm } from "../src/wasm/bridge";

describe("Build #60 — Tier C City Street Packs (Scenario A + B) & Freenet v0.2.176-178 Hardening", () => {
  it("round-trips GLT2 urban vector tiles through encodeGlVectorTile -> decodeGlVectorTile", async () => {
    const encoded = await encodeGlVectorTile({
      minLon: -58.42,
      minLat: -34.62,
      maxLon: -58.36,
      maxLat: -34.58,
      polys: [
        {
          kind: GltPolyKind.Park,
          minZoom: 11.5,
          ring: {
            minLon: -58.40,
            minLat: -34.61,
            maxLon: -58.39,
            maxLat: -34.60,
            coords: new Float32Array([-58.40, -34.61, -58.39, -34.61, -58.39, -34.60, -58.40, -34.60, -58.40, -34.61]),
          },
        },
      ],
      lines: [
        {
          kind: GltLineKind.PrimaryRoad,
          minZoom: 11.2,
          name: "Avenida 9 de Julio",
          ring: {
            minLon: -58.382,
            minLat: -34.615,
            maxLon: -58.381,
            maxLat: -34.595,
            coords: new Float32Array([-58.3816, -34.615, -58.3816, -34.6037, -58.3816, -34.595]),
          },
        },
        {
          kind: GltLineKind.MetroLine,
          minZoom: 11.8,
          name: "Subte Línea B",
          ring: {
            minLon: -58.39,
            minLat: -34.604,
            maxLon: -58.37,
            maxLat: -34.603,
            coords: new Float32Array([-58.39, -34.6038, -58.3816, -34.6037, -58.37, -34.6035]),
          },
        },
      ],
      pois: [
        {
          kind: GltPoiKind.Station,
          minZoom: 12.2,
          name: "Carlos Pellegrini",
          code: "B",
          lon: -58.3812,
          lat: -34.6036,
        },
      ],
    });

    const decoded = await decodeGlVectorTile("ba_tile_0", encoded);
    expect(decoded.polys.length).toBe(1);
    expect(decoded.polys[0].kind).toBe(GltPolyKind.Park);
    expect(decoded.lines.length).toBe(2);
    expect(decoded.lines[0].name).toBe("Avenida 9 de Julio");
    expect(decoded.lines[1].kind).toBe(GltLineKind.MetroLine);
    expect(decoded.pois.length).toBe(1);
    expect(decoded.pois[0].name).toBe("Carlos Pellegrini");
    expect(decoded.pois[0].lon).toBeCloseTo(-58.3812, 4);
    expect(decoded.pois[0].lat).toBeCloseTo(-34.6036, 4);
  });

  it("converts Overpass OSM JSON & GeoJSON roads into .glpack and round-trips export/import", async () => {
    const sampleOsm = {
      elements: [
        {
          type: "node",
          id: 1,
          lat: -34.6037,
          lon: -58.3816,
          tags: { railway: "station", name: "Obelisco" },
        },
        {
          type: "way",
          id: 10,
          tags: { highway: "primary", name: "Av. Corrientes" },
          geometry: [
            { lat: -34.604, lon: -58.395 },
            { lat: -34.6037, lon: -58.3816 },
            { lat: -34.6033, lon: -58.37 },
          ],
        },
        {
          type: "way",
          id: 11,
          tags: { leisure: "park", name: "Plaza de Mayo" },
          geometry: [
            { lat: -34.609, lon: -58.374 },
            { lat: -34.609, lon: -58.371 },
            { lat: -34.607, lon: -58.371 },
            { lat: -34.607, lon: -58.374 },
            { lat: -34.609, lon: -58.374 },
          ],
        },
      ],
    };

    const built = await convertOverpassJsonToGlPack(sampleOsm, "Buenos Aires Centro");
    expect(built.manifest.format).toBe("GLPACK1");
    expect(built.manifest.tiles.length).toBeGreaterThan(0);
    expect(built.payloads.size).toBe(built.manifest.tiles.length);

    // Export as portable .glpack and re-import through parseTierCImportFile
    const glpackBytes = await exportGlPackFile(built.manifest, built.payloads);
    const reimported = await parseTierCImportFile(glpackBytes, "buenos-aires.glpack");
    expect(reimported.inputKind).toBe("glpack");
    expect(reimported.manifest.name).toBe("Buenos Aires Centro");
    expect(reimported.payloads.size).toBe(built.payloads.size);

    // Also test direct GeoJSON roads import
    const sampleGeoJson = {
      type: "FeatureCollection",
      features: [
        {
          type: "Feature",
          properties: { highway: "residential", name: "Via Roma" },
          geometry: {
            type: "LineString",
            coordinates: [
              [12.48, 41.89],
              [12.49, 41.895],
            ],
          },
        },
      ],
    };
    const gjPack = await convertGeoJsonToGlPack(sampleGeoJson, "Roma Centro");
    expect(gjPack.manifest.tiles.length).toBe(1);
  });

  it("publishes (Scenario B) and subscribes on-demand (Scenario A) via TierCPackManager", async () => {
    const chunkStore = new Map<string, Uint8Array>();
    let seq = 0;

    const sampleOsm = {
      elements: [
        {
          type: "way",
          id: 1,
          tags: { highway: "secondary", name: "Av. Santa Fe" },
          geometry: [
            { lat: -34.595, lon: -58.39 },
            { lat: -34.594, lon: -58.38 },
          ],
        },
      ],
    };
    const built = await convertOverpassJsonToGlPack(sampleOsm, "Recoleta");

    const mgrA = new TierCPackManager({ onUpdate: () => {} });
    const recA = await mgrA.addLocalPack(built.manifest, built.payloads);
    const pub = await mgrA.publishPackToFreenet(recA.manifest.id, async (bytes) => {
      const cid = `cid_mock_${++seq}`;
      chunkStore.set(cid, bytes);
      return { blake3Hex: `hash_${seq}`, contractId: cid, keyHex: `key_${seq}`, sizeBytes: bytes.length };
    });
    expect(pub.manifestContractId).toBeTruthy();
    expect(pub.tileCount).toBe(1);

    // Clean second user subscribes by Manifest Contract ID only (Scenario A)
    let updateCount = 0;
    const mgrB = new TierCPackManager({ onUpdate: () => { updateCount++; } });
    mgrB.setFetcher(async (_h, cid) => chunkStore.get(cid) ?? null);
    const recB = await mgrB.subscribeFreenetPack(pub.manifestContractId);
    expect(recB.manifest.name).toBe("Recoleta");
    expect(recB.source).toBe("freenet");

    // Trigger lazy prefetch at urban zoom z=13.5
    mgrB.getVisibleTilesAndPrefetch(-58.40, -34.60, -58.37, -34.58, 13.5);
    await new Promise((r) => setTimeout(r, 40));
    const visible = mgrB.getVisibleTilesAndPrefetch(-58.40, -34.60, -58.37, -34.58, 13.5);
    expect(visible.length).toBe(1);
    expect(visible[0].lines[0].name).toBe("Av. Santa Fe");
    expect(updateCount).toBeGreaterThan(0);
  });

  it("round-trips #pack=<manifestContractId> share links and generates Zero-CDN standalone builder HTML", () => {
    const encoded = encodeShareParams({
      layerId: "",
      packContractId: "757fEs3yQBnuP6bceyair8KWigV7dvyKMh4u2ceuYnBN",
    });
    expect(encoded).toBe("pack=757fEs3yQBnuP6bceyair8KWigV7dvyKMh4u2ceuYnBN");
    const parsed = parseShareTargetFromLocation("", `#${encoded}`);
    expect(parsed?.packContractId).toBe("757fEs3yQBnuP6bceyair8KWigV7dvyKMh4u2ceuYnBN");

    const html = buildStandalonePackBuilderHtml({ lat: -34.6037, lon: -58.3816, cityName: "Buenos Aires" });
    expect(html).toContain("<noscript>");
    expect(html).toContain("Content-Security-Policy");
    expect(html).toContain("Open with Chrome");
    expect(html).toContain("out tags geom qt;");
    expect(html).toContain("maps.mail.ru/osm/tools/overpass/api/interpreter");
    expect(html).toContain("maps.vk.com/osm/tools/overpass/api/interpreter");
    expect(html).toContain("overpass.private.coffee");
    expect(html).toContain("ovp.dresel.systems");
    expect(html).toContain("65000");
    expect(html).toContain("btn-refresh-wiki-mirrors");
    expect(html).not.toContain("kumi.systems");
    expect(html).not.toContain("overpass.osm.jp/api");
    expect(html).not.toContain("overpass.openstreetmap.ru/api");
    expect(html).toContain("custom-mirror");
    expect(html).toContain("btn-paste-geolattice");
    expect(html).toContain("prog-bar");
    expect(html).toContain("getReader");
    expect(html).toContain("-34.6037");
    expect(html).toContain("-58.3816");
    // Must contain ZERO literal https:// URLs so ui/dist passes Zero-CDN gate cleanly
    expect(html).not.toMatch(/https?:\/\//i);

    // High urban zoom up to z18.5 supported in share links
    const highZoom = parseShareTargetFromLocation("", "#l=abc&z=18.5");
    expect(highZoom?.zoom).toBe(18.5);

    // Nearest-city lookup should return Buenos Aires for South America coordinates (never London!)
    const nearBa = findNearestPlaceName(-34.6037, -58.3816, null);
    expect(nearBa.toLowerCase()).toContain("buenos aires");
  });

  it("clears orphan delegate chunk slots when workspace shrinks back below 96 KiB (Freenet #6819)", async () => {
    const wasmBytes = await readFile(resolve(process.cwd(), "public/geolattice_common.wasm"));
    const wasm = await GeoLatticeWasm.fromBytes(wasmBytes);
    const store = new Map<string, string>();
    const client = new FreenetWsClient("ws://127.0.0.1:7509", wasm, "test-webapp");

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

    const bigObj = {
      version: 2,
      layers: Array.from({ length: 1800 }, (_, i) => ({ id: `l-${i}`, pad: "x".repeat(80) })),
    };
    await client.saveWorkspaceToDelegate(bigObj, "ws_shrink");
    expect((store.get("ws_shrink__c0") ?? "").length).toBeGreaterThan(0);
    expect((store.get("ws_shrink__c1") ?? "").length).toBeGreaterThan(0);

    // Shrink workspace below 96 KiB -> orphan chunk slots must be cleared to ""
    await client.saveWorkspaceToDelegate({ version: 2, layers: [] }, "ws_shrink");
    expect(store.get("ws_shrink__c0")).toBe("");
    expect(store.get("ws_shrink__c1")).toBe("");
  });

  it("builds pre-filled Overpass Turbo auto-run URLs, direct XML URLs, and parses both geom-inline and node-ref OSM XML files", async () => {
    const turbo = buildOverpassTurboUrl({
      lat: -25.2867,
      lon: -57.647,
      radiusKm: 1.5,
    });
    expect(turbo.url).toContain("overpass-turbo.eu/?Q=");
    expect(turbo.url).toContain("&R");
    const decodedTurbo = decodeURIComponent(turbo.url);
    expect(decodedTurbo).toContain("[out:json][timeout:60];");
    expect(decodedTurbo).toContain("-25.2867;-57.6470;14");
    expect(decodedTurbo).toContain('["leisure"="park"]');
    expect(decodedTurbo).not.toContain("garden");
    expect(decodedTurbo).toContain("residential");

    // Medium radius (4 km) drops residential while keeping tertiary & parks
    const turboMid = decodeURIComponent(buildOverpassTurboUrl({ lat: 51.5074, lon: -0.1278, radiusKm: 4 }).url);
    expect(turboMid).toContain("tertiary");
    expect(turboMid).not.toContain("residential");

    // Large radius (8 km) switches to major arteries only (no tertiary/residential/parks/ponds) for megacity safety
    const turboLarge = decodeURIComponent(buildOverpassTurboUrl({ lat: 51.5074, lon: -0.1278, radiusKm: 8 }).url);
    expect(turboLarge).toContain("primary");
    expect(turboLarge).toContain("secondary");
    expect(turboLarge).not.toContain("tertiary");
    expect(turboLarge).not.toContain("residential");
    expect(turboLarge).not.toContain('["leisure"="park"]');
    expect(describeTierCRadiusDetail(1.5)).toContain("ALL streets");
    expect(describeTierCRadiusDetail(4)).toContain("tertiary");
    expect(describeTierCRadiusDetail(8)).toContain("major arteries");

    const built = buildDirectOverpassXmlUrl({
      lat: -25.2867,
      lon: -57.647,
      radiusKm: 4,
      mirrorId: "private-coffee",
    });
    expect(built.url).toContain("overpass.private.coffee/api/interpreter?data=");
    expect(decodeURIComponent(built.url)).toContain("[out:xml][timeout:60];");
    expect(decodeURIComponent(built.url)).toContain("out tags geom qt;");
    expect(built.bbox.north).toBeGreaterThan(-25.2867);
    expect(built.bbox.south).toBeLessThan(-25.2867);

    // 1. Direct Overpass `out tags geom qt;` XML saved as extensionless "interpreter"
    const geomXml = `<?xml version="1.0" encoding="UTF-8"?>
<osm version="0.6" generator="Overpass API">
  <node id="101" lat="-25.2867" lon="-57.6470">
    <tag k="railway" v="station"/>
    <tag k="name" v="Estaci&#243;n Central &amp; Museo"/>
  </node>
  <way id="201">
    <nd ref="1" lat="-25.2900" lon="-57.6500"/>
    <nd ref="2" lat="-25.2867" lon="-57.6470"/>
    <nd ref="3" lat="-25.2820" lon="-57.6420"/>
    <tag k="highway" v="primary"/>
    <tag k="name" v="Av. Mariscal L&#243;pez"/>
  </way>
</osm>`;
    const parsedXml = await parseTierCImportFile(
      new TextEncoder().encode(geomXml),
      "interpreter",
      () => "Asunción"
    );
    expect(parsedXml.inputKind).toBe("osm-xml");
    expect(parsedXml.manifest.name).toBe("Asunción");
    expect(parsedXml.manifest.tiles.length).toBe(1);
    const decodedTile = await decodeGlVectorTile(
      parsedXml.manifest.tiles[0].id,
      parsedXml.payloads.get(parsedXml.manifest.tiles[0].id)!
    );
    expect(decodedTile.lines[0].name).toBe("Av. Mariscal López");
    expect(decodedTile.pois[0].name).toBe("Estación Central & Museo");

    // 2. Classic `.osm` XML where ways reference `<node>` coordinates by `ref`
    const classicXml = `<osm version="0.6">
  <node id="1" lat="51.5074" lon="-0.1278"/>
  <node id="2" lat="51.5090" lon="-0.1250"/>
  <way id="10">
    <nd ref="1"/><nd ref="2"/>
    <tag k="highway" v="secondary"/>
    <tag k="name" v="Strand"/>
  </way>
</osm>`;
    const classicPack = await convertOsmXmlToGlPack(classicXml, "London Strand");
    expect(classicPack.manifest.tiles.length).toBe(1);

    // 3. Overpass HTML error response surfaces a clear error message
    await expect(
      convertOsmXmlToGlPack("<html><head><title>504 Gateway Time-out</title></head><body>Busy</body></html>", "Err")
    ).rejects.toThrow(/504 Gateway Time-out/);
  });

  it("preserves multiple Freenet-backed packs across boot races, transient failures, and On/Off toggles", async () => {
    const chunkStore = new Map<string, Uint8Array>();
    let seq = 0;

    const makePack = async (name: string, lat: number, lon: number) => {
      const built = await convertOverpassJsonToGlPack(
        {
          elements: [
            {
              type: "way",
              id: 1,
              tags: { highway: "primary", name: `${name} Ave` },
              geometry: [
                { lat, lon },
                { lat: lat + 0.004, lon: lon + 0.004 },
              ],
            },
          ],
        },
        name
      );
      const mgr = new TierCPackManager({ onUpdate: () => {} });
      const rec = await mgr.addLocalPack(built.manifest, built.payloads);
      const pub = await mgr.publishPackToFreenet(rec.manifest.id, async (bytes) => {
        const cid = `cid_persist_${++seq}`;
        chunkStore.set(cid, bytes);
        return { blake3Hex: `h_${seq}`, contractId: cid, keyHex: `k_${seq}`, sizeBytes: bytes.length };
      });
      return { rec: mgr.getPack(rec.manifest.id)!, pub };
    };

    const p1 = await makePack("Asunción", -25.2867, -57.647);
    const p2 = await makePack("Buenos Aires", -34.6037, -58.3816);

    const savedRefs = [
      {
        id: p1.rec.manifest.id,
        name: p1.rec.manifest.name,
        minLon: p1.rec.manifest.minLon,
        minLat: p1.rec.manifest.minLat,
        maxLon: p1.rec.manifest.maxLon,
        maxLat: p1.rec.manifest.maxLat,
        enabled: false, // toggled OFF before reload!
        manifestContractId: p1.pub.manifestContractId,
        manifestBlake3Hex: p1.pub.manifestBlake3Hex,
        tileCount: 1,
        totalBytes: p1.pub.totalBytes,
      },
      {
        id: p2.rec.manifest.id,
        name: p2.rec.manifest.name,
        minLon: p2.rec.manifest.minLon,
        minLat: p2.rec.manifest.minLat,
        maxLon: p2.rec.manifest.maxLon,
        maxLat: p2.rec.manifest.maxLat,
        enabled: true,
        manifestContractId: p2.pub.manifestContractId,
        manifestBlake3Hex: p2.pub.manifestBlake3Hex,
        tileCount: 1,
        totalBytes: p2.pub.totalBytes,
      },
    ];

    // Simulate reload: seed pending refs synchronously BEFORE fetcher is ready
    const reloaded = new TierCPackManager({ onUpdate: () => {} });
    reloaded.seedPendingWorkspaceRefs(savedRefs);

    // An immediate `persistWorkspace()` during boot MUST NOT wipe the 2 pending packs!
    expect(reloaded.toWorkspaceRefs().length).toBe(2);
    expect(reloaded.activeEnabledCount()).toBe(1);

    // Simulate transient failure on first fetch for pack 1 -> pack 1 MUST stay in pendingRefs & workspace!
    let failP1 = true;
    reloaded.setFetcher(async (_h, cid) => {
      if (cid === p1.pub.manifestContractId && failP1) return null;
      return chunkStore.get(cid) ?? null;
    });
    const restoredFirst = await reloaded.restoreWorkspaceRefs(savedRefs);
    expect(restoredFirst).toBe(1);
    expect(reloaded.listPacks().length).toBe(1);
    expect(reloaded.listPendingRefs().length).toBe(1);
    expect(reloaded.toWorkspaceRefs().length).toBe(2); // still 2!

    // Now node recovers -> retryPendingRestore restores pack 1 with `enabled: false` preserved!
    failP1 = false;
    const recovered = await reloaded.retryPendingRestore(p1.rec.manifest.id, 0);
    expect(recovered).toBe(true);
    expect(reloaded.listPacks().length).toBe(2);
    expect(reloaded.listPendingRefs().length).toBe(0);
    expect(reloaded.getPack(p1.rec.manifest.id)?.enabled).toBe(false);
    expect(reloaded.getPack(p2.rec.manifest.id)?.enabled).toBe(true);
  });
});
