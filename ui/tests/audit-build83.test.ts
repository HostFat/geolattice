import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";

import { createOneClickFork } from "../src/governance/fork";
import { chooseScaleBarMeters } from "../src/map/MapCanvas";
import { decodeGlVectorTile, GltLineKind } from "../src/map/glmapLoader";
import { encodeGlVectorTile, parseTierCImportFile } from "../src/map/tierCPacks";
import { deduplicateLayersInPlace, reconcileBucketPointsOnLayer } from "../src/state/workspaceHelper";
import { CivicLayer, CivicPoint } from "../src/types/model";
import { GeoLatticeWasm } from "../src/wasm/bridge";

function makeSampleLayer(id: string): CivicLayer {
  const pt: CivicPoint = {
    pointId: "aa".repeat(32),
    layerId: id,
    authorPk: "11".repeat(32),
    authorLabel: "pk:11111111",
    createdTs: 1_750_000_000,
    vocabCode: 1,
    categoryLabel: "Water",
    provenance: 2,
    isEvent: false,
    geometry: { kind: "Point", coord: { lat: 51.5074, lon: -0.1278 } },
    bodyText: "Fountain",
    tags: ["freenet-p2p", "water"],
    dagParents: [],
    countersigns: 0,
    disputes: 0,
    media: [],
    freenetBucketContractId: "bucket-parent-cid",
    headerCborHex: "deadbeef",
  };
  return {
    layerId: id,
    name: "Parent Layer",
    description: "Desc",
    topic: "Civic",
    ownerPk: "11".repeat(32),
    genesisOwnerPk: "11".repeat(32),
    weightClass: "Light",
    ldiTier: 2,
    areaKm2: 25,
    center: { lat: 51.5074, lon: -0.1278 },
    creationPowBits: 18,
    pointPowFloorQ8: 12 * 256,
    ownerCanaryTs: 1_750_000_000,
    parentSnapshotTips: [],
    points: [pt],
    modEvents: [],
    discoveredFromLdi: true,
    freenetLayerContractId: "layer-parent-cid",
    freenetLayerKeyHex: "22".repeat(32),
    freenetBuckets: {
      "0:123": { contractId: "bucket-parent-cid", keyHex: "33".repeat(32) },
    },
    freenetTileIndices: {
      "0:123": { contractId: "tile-parent-cid", keyHex: "44".repeat(32) },
    },
    freenetMediaContracts: {
      ["bb".repeat(32)]: { contractId: "media-cid", keyHex: "55".repeat(32), mimeType: "image/jpeg" },
    },
  };
}

describe("Build #83 — Audit Regression Suite", () => {
  it("preserves Soft Fork through deduplicateLayersInPlace and strips parent bindings on Hard Fork", async () => {
    const wasmBytes = await readFile(resolve(process.cwd(), "public/geolattice_common.wasm"));
    const wasm = await GeoLatticeWasm.fromBytes(wasmBytes);
    const parent = makeSampleLayer("cc".repeat(32));

    // Soft fork keeps same layerId but gets a unique softForkOverlayId so dedup never deletes it
    const soft = createOneClickFork(parent, "soft", "My Soft Overlay", 1_750_000_100, wasm);
    expect(soft.forkLayer.layerId).toBe(parent.layerId);
    expect(soft.forkLayer.softForkOverlayId).toBeTruthy();
    expect(soft.forkLayer.discoveredFromLdi).toBe(false);

    const arr = [parent, soft.forkLayer];
    const nextIdx = deduplicateLayersInPlace(arr, 1);
    expect(arr.length).toBe(2);
    expect(nextIdx).toBe(1);

    // Hard fork gets a fresh layerId and strips ALL parent Freenet bindings & point contract pointers
    const hard = createOneClickFork(parent, "hard", "My Hard Fork", 1_750_000_200, wasm);
    expect(hard.forkLayer.layerId).not.toBe(parent.layerId);
    expect(hard.forkLayer.freenetLayerContractId).toBeUndefined();
    expect(hard.forkLayer.freenetTileIndices).toBeUndefined();
    expect(hard.forkLayer.freenetMediaContracts).toBeUndefined();
    expect(hard.forkLayer.genesisOwnerPk).toBeUndefined();
    expect(hard.forkLayer.discoveredFromLdi).toBe(false);
    expect(hard.forkLayer.points[0].freenetBucketContractId).toBeUndefined();
    expect(hard.forkLayer.points[0].headerCborHex).toBeUndefined();
    expect(hard.forkLayer.points[0].tags).not.toContain("freenet-p2p");
  });

  it("backfills headerCborHex and media during reconcileBucketPointsOnLayer", () => {
    const layer = makeSampleLayer("dd".repeat(32));
    layer.points[0].headerCborHex = undefined;
    layer.points[0].media = [];

    const remotePt: CivicPoint = {
      ...layer.points[0],
      headerCborHex: "cafebabe",
      media: [
        {
          blobHash: "ee".repeat(32),
          kind: "Image",
          sizeBytes: 1234,
          mimeType: "image/jpeg",
        },
      ],
    };
    reconcileBucketPointsOnLayer(layer, "bucket-parent-cid", [remotePt]);
    expect(layer.points[0].headerCborHex).toBe("cafebabe");
    expect(layer.points[0].media.length).toBe(1);
  });

  it("fails closed on BTC-only PowSignal decoding when verified BTC anchor set is empty", async () => {
    const wasmBytes = await readFile(resolve(process.cwd(), "public/geolattice_common.wasm"));
    const wasm = await GeoLatticeWasm.fromBytes(wasmBytes);
    const epoch72h = 8_000;
    const targetHex = "aa".repeat(32);
    const ballotSalt = 83_001;
    const btcHeight = 900_000;
    const btcPrefixHex = "00000000abcdef12";

    const prep = wasm.buildPowSignalBallot({
      epoch72h,
      targetLayerIdHex: targetHex,
      direction: 1,
      ballotSalt,
      btcAnchorHeight: btcHeight,
      btcAnchorHashPrefixHex: btcPrefixHex,
    });
    const solved = wasm.powSolveStep(prep.pow_challenge_hex!, prep.min_pow_q8!, 0, 2_000_000);
    expect(solved.found).toBe(true);

    const fin = wasm.buildPowSignalBallot({
      epoch72h,
      targetLayerIdHex: targetHex,
      direction: 1,
      ballotSalt,
      powNonce: solved.nonce!,
      btcAnchorHeight: btcHeight,
      btcAnchorHashPrefixHex: btcPrefixHex,
    });

    // With empty verified anchors (oracle offline), ballot MUST NOT count as BTC-anchored
    const decodedOffline = wasm.decodePowSignalState(fin.state_delta_hex!, epoch72h, []);
    expect(decodedOffline.targets[0].deboost_units).toBeGreaterThanOrEqual(1);
    expect(decodedOffline.targets[0].btc_anchored_deboost_units).toBe(0);

    // With matching verified anchor, ballot counts as BTC-anchored
    const decodedVerified = wasm.decodePowSignalState(fin.state_delta_hex!, epoch72h, [
      { height: btcHeight, hash_prefix_hex: btcPrefixHex },
    ]);
    expect(decodedVerified.targets[0].btc_anchored_deboost_units).toBeGreaterThanOrEqual(1);
  });

  it("chooses accurate metric scale bar steps at z18.5 street level and z1.5 global view", () => {
    // At z=18.5 near London (lat 51.5), metersPerPx ≈ 0.26 m/px
    const mppStreet = (156543.03392 * Math.cos((51.5 * Math.PI) / 180)) / Math.pow(2, 18.5);
    const streetScale = chooseScaleBarMeters(mppStreet, 55, 128);
    expect(streetScale).toBeLessThanOrEqual(50);
    expect(streetScale).toBeGreaterThanOrEqual(5);

    // At z=1.5 near equator, metersPerPx ≈ 55,346 m/px
    const mppGlobal = 156543.03392 / Math.pow(2, 1.5);
    const globalScale = chooseScaleBarMeters(mppGlobal, 55, 128);
    expect(globalScale).toBeGreaterThanOrEqual(2_000_000);
  });

  it("validates GLPACK1 bounds, parses '>' inside OSM XML attrs, and preserves valid UTF-8 on long names", async () => {
    // 1. Reject invalid / NaN GLPACK1 bounds
    const badPack = JSON.stringify({
      format: "GLPACK1",
      id: "bad-pack",
      name: "Bad",
      minLon: Number.NaN,
      minLat: 0,
      maxLon: 1,
      maxLat: 1,
      minZoom: 11,
      createdTs: 1,
      license: "ODbL",
      tiles: [{ id: "t0", minLon: 2, minLat: 0, maxLon: 1, maxLat: 1, sizeBytes: 10 }],
    });
    await expect(
      parseTierCImportFile(new TextEncoder().encode(badPack), "bad.glpack")
    ).rejects.toThrow(/Invalid GLPACK1/i);

    // 2. Parse OSM XML containing '>' inside quoted attribute value
    const arrowXml = `<?xml version="1.0"?>
<osm version="0.6">
  <way id="1">
    <nd ref="1" lat="45.000" lon="9.000"/>
    <nd ref="2" lat="45.005" lon="9.005"/>
    <tag k="highway" v="primary"/>
    <tag k="name" v="Route A -> B"/>
  </way>
</osm>`;
    const parsed = await parseTierCImportFile(new TextEncoder().encode(arrowXml), "milan.osm");
    const decoded = await decodeGlVectorTile(
      parsed.manifest.tiles[0].id,
      parsed.payloads.get(parsed.manifest.tiles[0].id)!
    );
    expect(decoded.lines[0].name).toBe("Route A -> B");

    // 3. Long multi-byte UTF-8 street name (>250 bytes) never truncates mid-codepoint (no U+FFFD)
    const longUtf8 = "Straße 日本語 é ".repeat(25);
    const tileBytes = await encodeGlVectorTile({
      minLon: 9.0,
      minLat: 45.0,
      maxLon: 9.01,
      maxLat: 45.01,
      polys: [],
      lines: [
        {
          kind: GltLineKind.PrimaryRoad,
          minZoom: 11.2,
          name: longUtf8,
          ring: {
            minLon: 9.0,
            minLat: 45.0,
            maxLon: 9.01,
            maxLat: 45.01,
            coords: new Float32Array([9.0, 45.0, 9.01, 45.01]),
          },
        },
      ],
      pois: [],
    });
    const decodedUtf8 = await decodeGlVectorTile("utf8_t", tileBytes);
    expect(decodedUtf8.lines[0].name.includes("\uFFFD")).toBe(false);
    expect(decodedUtf8.lines[0].name.length).toBeGreaterThan(50);
  });
});
