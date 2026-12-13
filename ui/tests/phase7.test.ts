import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";

import { createInitialGpsState, roundCoordinate } from "../src/geo/gps";
import { aggregateForZoom, CLUSTER_ZOOM_THRESHOLD } from "../src/map/aggregation";
import { OFFLINE_LANDMASSES, REFERENCE_CITIES } from "../src/map/basemapData";
import { createInitialLayers, DEMO_NOW_TS } from "../src/state/sampleData";
import { evaluateTimeMachine } from "../src/state/timeMachine";
import { GeoLatticeWasm } from "../src/wasm/bridge";

const DAY = 86_400;

describe("Phase 7 — Real Rust WASM bridge (geolattice-common)", () => {
  it("runs BLAKE3 target_q8 PoW, ranking S, EXIF sanitizer, signed CBOR point, and ML-KEM-768 PQ EXIF in WASM", async () => {
    const wasmPath = resolve(process.cwd(), "public/geolattice_common.wasm");
    const wasmBytes = await readFile(wasmPath);
    const wasm = await GeoLatticeWasm.fromBytes(wasmBytes);

    // 1. Frozen v1.0 Global tier target_q8 == 23.0 bits (5888 Q8)
    const globalTarget = wasm.layerTargetQ8(51_000_000_000, 0);
    expect(globalTarget.target_q8).toBe(23 * 256);
    expect(globalTarget.bits).toBe(23);

    // 2. Resumable BLAKE3 PoW solve + verify
    const ch = "3c".repeat(32);
    const solved = wasm.powSolveStep(ch, 8 * 256, 0, 50_000);
    expect(solved.found).toBe(true);
    expect(wasm.powVerify(ch, solved.nonce!, 8 * 256)).toBe(true);
    expect(wasm.powVerify(ch, solved.nonce! + 1, 16 * 256)).toBe(false);

    // 3. Unified ranking formula S + Stage-1 arrival penalty
    const score = wasm.rankingScore({
      effectivePointsTotal: 500,
      effectivePointsViewport: 450,
      distinctContributors: 180,
      effectiveAreaKm2: 100,
      lastActivityTs: DEMO_NOW_TS - DAY,
      nowLocalTs: DEMO_NOW_TS,
      recentArrivals: 2,
    });
    expect(score.score).toBeGreaterThan(500);
    expect(score.delta_days).toBe(1);
    expect(score.stage1_arrival_multiplier).toBe(1);

    // 4. Public EXIF sanitization strips exact GPS & camera metadata
    const exif = wasm.sanitizeExif({
      captureTsUtc: 1_800_050_123,
      latE7: 419_027_835,
      lonE7: 124_963_655,
      orientation: 6,
      cameraMake: "Fairphone",
      cameraModel: "FP5",
      coarseCell: 123456,
    });
    expect(exif.capture_day_utc).toBe(Math.floor(1_800_050_123 / 86_400));
    expect(exif.orientation).toBe(6);
    expect(exif.coarse_cell).toBe(123456);

    // 5. Hybrid PQ EXIF (ML-KEM-768 + X25519 + XChaCha20-Poly1305) roundtrip inside browser WASM
    const pq = wasm.pqSelfTest("EXIF:41.9028,12.4964", "11".repeat(32), "22".repeat(32));
    expect(pq.roundtrip_ok).toBe(true);
    expect(pq.mlkem768_ek_bytes).toBe(1184);
    expect(pq.mlkem768_ct_bytes).toBe(1088);

    // 6. Canonical signed CBOR PointImmutable creation
    const pt = wasm.createSignedPointCbor({
      layerIdHex: "1a".repeat(32),
      vocabIdHex: "aa".repeat(32),
      vocabCode: 1,
      authorSeedHex: "11".repeat(32),
      latE7: 419_027_835,
      lonE7: 124_963_655,
      createdTs: DEMO_NOW_TS,
      provenance: 2,
      bodyText: "Vitest WASM point",
      secondaryTags: ["civic"],
      dagParentsHex: [],
      targetQ8: 8 * 256,
    });
    expect(pt.point_id_hex.length).toBe(64);
    expect(pt.cbor_bytes).toBeGreaterThan(200);
  });
});

describe("Phase 7 — Offline Basemap, Opt-In GPS Rounding, Zoom Aggregation & Time Machine", () => {
  it("vendors offline vector basemap landmasses and reference cities with zero network", () => {
    expect(OFFLINE_LANDMASSES.length).toBeGreaterThanOrEqual(6);
    expect(REFERENCE_CITIES.some((c) => c.name === "Rome")).toBe(true);
  });

  it("keeps GPS strictly disabled by default and enforces configurable coordinate rounding", () => {
    const init = createInitialGpsState();
    expect(init.enabled).toBe(false);
    expect(init.reading).toBeNull();

    const raw = { lat: 41.9027835, lon: 12.4963655 };
    const district = roundCoordinate(raw, "district_11km");
    expect(district.rounded).toEqual({ lat: 41.9, lon: 12.5 });
    expect(district.lat_e7).toBe(419_000_000);

    const hood = roundCoordinate(raw, "neighborhood_1km");
    expect(hood.rounded).toEqual({ lat: 41.9, lon: 12.5 });

    const block = roundCoordinate(raw, "block_100m");
    expect(block.rounded).toEqual({ lat: 41.903, lon: 12.496 });
  });

  it("aggregates points into clusters below z9 and renders individual geometries at z9+", () => {
    const roma = createInitialLayers()[0];
    const clustered = aggregateForZoom(roma.points, 4);
    expect(clustered.length).toBeLessThan(roma.points.length);
    expect(clustered.some((i) => i.kind === "cluster")).toBe(true);

    const detailed = aggregateForZoom(roma.points, CLUSTER_ZOOM_THRESHOLD);
    expect(detailed.length).toBe(roma.points.length);
    expect(detailed.every((i) => i.kind === "feature")).toBe(true);
  });

  it("replays ModFilter Hide/Unhide chronologically while keeping PermanentIllegalMedia ALWAYS blocked", () => {
    const allLayers = createInitialLayers();
    const vatican = allLayers.find((l) => l.name.startsWith("Vatican"))!;
    expect(allLayers[allLayers.length - 1].layerId).toBe(vatican.layerId);
    const badMediaHash = "deadbeef".repeat(8);

    // At t = NOW - 29d (after pt-vatican-04 created, BEFORE Hide at -28d):
    // pt-vatican-04 is visible, BUT its PermanentIllegalMedia attachment MUST already be stripped!
    const beforeHide = evaluateTimeMachine(vatican, DEMO_NOW_TS - 29 * DAY, true);
    const ptBefore = beforeHide.visiblePoints.find((p) => p.pointId === "pt-vatican-04");
    expect(ptBefore).toBeDefined();
    expect(ptBefore!.media.some((m) => m.blobHash === badMediaHash)).toBe(false);

    // At t = NOW - 20d (after Hide at -28d, before Unhide at -10d): pt-vatican-04 hidden!
    const whileHidden = evaluateTimeMachine(vatican, DEMO_NOW_TS - 20 * DAY, true);
    expect(whileHidden.visiblePoints.some((p) => p.pointId === "pt-vatican-04")).toBe(false);
    expect(whileHidden.hiddenPointIds.has("pt-vatican-04")).toBe(true);

    // Disabling user ModFilter reveals pt-vatican-04 text, STILL stripping PermanentIllegalMedia!
    const noModFilter = evaluateTimeMachine(vatican, DEMO_NOW_TS - 20 * DAY, false);
    const ptNoMod = noModFilter.visiblePoints.find((p) => p.pointId === "pt-vatican-04");
    expect(ptNoMod).toBeDefined();
    expect(ptNoMod!.media.some((m) => m.blobHash === badMediaHash)).toBe(false);

    // At t = NOW (after Unhide at -10d): pt-vatican-04 visible again, illegal media STILL stripped!
    const atNow = evaluateTimeMachine(vatican, DEMO_NOW_TS, true);
    const ptNow = atNow.visiblePoints.find((p) => p.pointId === "pt-vatican-04");
    expect(ptNow).toBeDefined();
    expect(ptNow!.media.some((m) => m.blobHash === badMediaHash)).toBe(false);
  });
});
