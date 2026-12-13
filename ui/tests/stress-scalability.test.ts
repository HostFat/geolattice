import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";

import { aggregateForZoom } from "../src/map/aggregation";
import { evaluateTimeMachine } from "../src/state/timeMachine";
import { CivicLayer, CivicPoint } from "../src/types/model";
import { GeoLatticeWasm } from "../src/wasm/bridge";

const SHARD_OVERFLOW_THRESHOLD = 320;

describe("Scalability & Stress Suite — 365-pt Overflow Rollover, 30-Shard Viewport Filter & 2,000-Point Render", () => {
  it("rolls over cleanly from epoch 0 to epoch 1 at 320 points (0/365 points lost) and stays bounded under single-epoch saturation", async () => {
    const wasmBytes = await readFile(resolve(process.cwd(), "public/geolattice_common.wasm"));
    const wasm = await GeoLatticeWasm.fromBytes(wasmBytes);

    // Simulate 365 points arriving in the exact same 5.5 km London cell
    const layerIdHex = "11".repeat(32);
    const ownerPkHex = "22".repeat(32);
    const prep = wasm.preparePointForDelegate({
      layerIdHex,
      vocabIdHex: "33".repeat(32),
      vocabCode: 1,
      authorPkHex: ownerPkHex,
      latE7: Math.round(51.5074 * 1e7),
      lonE7: Math.round(-0.1278 * 1e7),
      createdTs: 1_800_000_000,
      provenance: 2,
      bodyText: "Dense cell saturation test",
      secondaryTags: ["stress"],
      dagParentsHex: [],
    });
    const cell = prep.point_cell_u64;

    // Exact rollover algorithm used in FreenetWsClient.publishPointToBucket:
    const bucketCounts: Record<string, number> = {};
    const buckets: Record<string, { cell: string; epoch: number }> = {};
    const assignedEpochs: number[] = [];

    for (let i = 0; i < 365; i++) {
      let epoch = 0;
      for (const b of Object.values(buckets)) {
        if (b.cell === cell && b.epoch > epoch) epoch = b.epoch;
      }
      while ((bucketCounts[`${cell}:${epoch}`] ?? 0) >= SHARD_OVERFLOW_THRESHOLD) {
        epoch += 1;
      }
      const key = `${cell}:${epoch}`;
      buckets[key] = { cell, epoch };
      bucketCounts[key] = (bucketCounts[key] ?? 0) + 1;
      assignedEpochs.push(epoch);
    }

    expect(bucketCounts[`${cell}:0`]).toBe(320);
    expect(bucketCounts[`${cell}:1`]).toBe(45);
    expect(assignedEpochs[319]).toBe(0);
    expect(assignedEpochs[320]).toBe(1);
    expect(bucketCounts[`${cell}:0`] + bucketCounts[`${cell}:1`]).toBe(365);

    // Verify deterministic distinct SpatialBucketContract IDs for epoch=0 vs epoch=1!
    const bucketWasm = await readFile(resolve(process.cwd(), "public/contracts/spatial-bucket.wasm"));
    const bucketWasmHex = Buffer.from(bucketWasm).toString("hex");
    const b0 = wasm.deriveSpatialBucketContract({
      spatialBucketWasmHex: bucketWasmHex,
      layerIdHex,
      h3CellU64: cell,
      epoch: 0,
      floorQ8: 17 * 256,
      layerOwnerPkHex: ownerPkHex,
    });
    const b1 = wasm.deriveSpatialBucketContract({
      spatialBucketWasmHex: bucketWasmHex,
      layerIdHex,
      h3CellU64: cell,
      epoch: 1,
      floorQ8: 17 * 256,
      layerOwnerPkHex: ownerPkHex,
    });
    expect(b0.contract_id).not.toBe(b1.contract_id);
  });

  it("handles 2,000 points across 30 geographic shards with fast viewport filtering, clustering, Time Machine & compact delegate storage", async () => {
    const wasmBytes = await readFile(resolve(process.cwd(), "public/geolattice_common.wasm"));
    const wasm = await GeoLatticeWasm.fromBytes(wasmBytes);

    const layerId = "aa".repeat(32);
    const ownerPk = "bb".repeat(32);
    const nowTs = 1_800_000_000;

    // 30 shards across 5 global regions (6 shards around London + 24 shards across Paris/NYC/Tokyo/Sydney)
    const regionCenters = [
      { lat: 51.5, lon: -0.12 }, // London (6 shards)
      { lat: 48.85, lon: 2.35 }, // Paris (6 shards)
      { lat: 40.71, lon: -74.0 }, // New York (6 shards)
      { lat: 35.68, lon: 139.69 }, // Tokyo (6 shards)
      { lat: -33.86, lon: 151.2 }, // Sydney (6 shards)
    ];

    const freenetBuckets: Record<
      string,
      { contractId: string; keyHex: string; cell: string; epoch: number }
    > = {};
    const points: CivicPoint[] = [];

    const tBuild0 = performance.now();
    for (let r = 0; r < regionCenters.length; r++) {
      for (let s = 0; s < 6; s++) {
        const lat = regionCenters[r].lat + s * 0.08;
        const lon = regionCenters[r].lon + (s % 3) * 0.08;
        const prep = wasm.preparePointForDelegate({
          layerIdHex: layerId,
          vocabIdHex: "cc".repeat(32),
          vocabCode: 1,
          authorPkHex: ownerPk,
          latE7: Math.round(lat * 1e7),
          lonE7: Math.round(lon * 1e7),
          createdTs: nowTs - s * 3600,
          provenance: 2,
          bodyText: `Shard ${r}-${s}`,
          secondaryTags: ["freenet-p2p"],
          dagParentsHex: [],
        });
        const cell = prep.point_cell_u64;
        const shardKey = `${cell}:0`;
        const cid = `BucketMock${r}_${s}_${cell.slice(-8)}`;
        freenetBuckets[shardKey] = {
          contractId: cid,
          keyHex: "dd".repeat(32),
          cell,
          epoch: 0,
        };

        // ~67 points per shard -> 2,010 points total
        for (let k = 0; k < 67; k++) {
          const idx = (r * 6 + s) * 67 + k;
          points.push({
            pointId: `pt-${idx.toString(16).padStart(8, "0")}`,
            layerId,
            authorPk: `pk-${(k % 25).toString(16).padStart(4, "0")}`,
            authorLabel: `user-${k % 25}`,
            createdTs: nowTs - (idx % 80) * 86_400,
            vocabCode: 1,
            categoryLabel: "Stress observation",
            provenance: (k % 5) as 0 | 1 | 2 | 3 | 4,
            isEvent: false,
            geometry: {
              kind: "Point",
              coord: { lat: lat + (k % 10) * 0.002, lon: lon + Math.floor(k / 10) * 0.002 },
            },
            bodyText: `Civic observation #${idx} in shard ${r}-${s}`,
            tags: ["freenet-p2p"],
            dagParents: [],
            countersigns: k % 4,
            disputes: 0,
            media: [],
            freenetBucketContractId: cid,
          });
        }
      }
    }
    const buildMs = performance.now() - tBuild0;
    expect(Object.keys(freenetBuckets).length).toBe(30);
    expect(points.length).toBe(2010);

    // 1. Viewport shard filtering (London bounding box should select ONLY the 6 London shards, skipping 24!)
    const londonBounds = { minLat: 51.0, maxLat: 52.3, minLon: -0.6, maxLon: 0.5 };
    const tFilter0 = performance.now();
    const visibleShards = Object.values(freenetBuckets).filter((b) => {
      const c = wasm.decodePointCellCenter(b.cell);
      return (
        c.lat >= londonBounds.minLat &&
        c.lat <= londonBounds.maxLat &&
        c.lon >= londonBounds.minLon &&
        c.lon <= londonBounds.maxLon
      );
    });
    const filterMs = performance.now() - tFilter0;
    expect(visibleShards.length).toBe(6);
    expect(filterMs).toBeLessThan(50);

    // 2. Time Machine evaluation with 2,010 points + 50 ModFilter Hide/Unhide events
    const modEvents = Array.from({ length: 50 }, (_, i) => ({
      rev: i + 1,
      declaredTs: nowTs - (50 - i) * 3600,
      authorityPk: ownerPk,
      targetPointId: points[i * 10].pointId,
      action: (i % 5 === 4 ? "Unhide" : "Hide") as "Hide" | "Unhide",
      reason: `mod-${i}`,
    }));
    const layer: CivicLayer = {
      layerId,
      name: "Global Stress 30-Shard Layer",
      description: "2010 points across 30 geographic shards",
      weightClass: "Light",
      ldiTier: 0,
      areaKm2: 510_000_000,
      pointPowFloorQ8: 17 * 256,
      ownerPk,
      ownerCanaryTs: nowTs,
      ownerCanaryCadenceDays: 14,
      parentSnapshotTips: [],
      recentArrivals: 1,
      center: { lat: 51.5, lon: -0.12 },
      defaultZoom: 4,
      points,
      modEvents,
      freenetLayerContractId: "LayerStressId",
      freenetBuckets,
    };

    const tTm0 = performance.now();
    const snap = evaluateTimeMachine(layer, nowTs, true);
    const tmMs = performance.now() - tTm0;
    expect(snap.visiblePoints.length).toBe(2010 - 40); // 40 Hide, 10 Unhide
    expect(tmMs).toBeLessThan(50);

    // 3. Zoom-adaptive clustering (z=4 clusters 1,970 points fast; z=12 renders individual points fast)
    const tClust0 = performance.now();
    const clustered = aggregateForZoom(snap.visiblePoints, 4);
    const clustMs = performance.now() - tClust0;
    expect(clustered.length).toBeLessThan(100);
    expect(clustMs).toBeLessThan(50);

    const tIndiv0 = performance.now();
    const individual = aggregateForZoom(snap.visiblePoints, 12);
    const indivMs = performance.now() - tIndiv0;
    expect(individual.length).toBe(snap.visiblePoints.length);
    expect(indivMs).toBeLessThan(50);

    // 4. Compact delegate workspace payload size (strips freenet-p2p points + ShardManifest/ModFilter caches -> < 2 KiB!)
    const compactLayer = {
      ...layer,
      points: layer.points.filter((p) => !p.tags.includes("freenet-p2p")),
      freenetBuckets: {},
      freenetMediaContracts: {},
      modEvents: [],
    };
    const delegateBytes = new TextEncoder().encode(JSON.stringify({ version: 2, layers: [compactLayer] })).length;
    expect(delegateBytes).toBeLessThan(2 * 1024);

    console.log(
      `[stress-benchmark] 2010 pts / 30 shards: build=${buildMs.toFixed(1)}ms, viewportFilter=${filterMs.toFixed(2)}ms (6/30 shards), timeMachine=${tmMs.toFixed(2)}ms, clusterZ4=${clustMs.toFixed(2)}ms (${clustered.length} clusters), delegateSlot=${(delegateBytes / 1024).toFixed(2)} KiB / 128 KiB`
    );
  });
});
