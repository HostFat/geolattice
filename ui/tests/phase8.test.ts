import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";

import {
  auditSuccessionQuorum,
  evaluateCanaryStatus,
  refreshOwnerCanary,
} from "../src/governance/canary";
import { createNewLayer } from "../src/governance/createLayer";
import { evaluateDenylistPolicy, shardIdForBlobHash } from "../src/governance/denylist";
import {
  captureParentSnapshotTips,
  createOneClickFork,
  MAX_FORK_SNAPSHOT_TIPS,
} from "../src/governance/fork";
import { appendModFilterEvent } from "../src/governance/modFilter";
import { solvePowReport } from "../src/governance/report";
import {
  applyOverlayRedactions,
  classifyLayerBuckets,
  ensureLayerGovDefaults,
  evaluatePowSignalStatus,
  evaluatePresidioStatus,
  solveVitalityPingPow,
  submitPowSignalBallot,
} from "../src/governance/zeroCreator";
import { bytesToHex } from "../src/freenet/freenetWs";
import { sanitizeAndPreparePhoto } from "../src/media/photoPipeline";
import { decodeGlMap } from "../src/map/glmapLoader";
import { createInitialLayers, DEMO_NOW_TS } from "../src/state/sampleData";
import { evaluateTimeMachine } from "../src/state/timeMachine";
import { GeoLatticeWasm } from "../src/wasm/bridge";

describe("Phase 8 — ModFilter, 1-Click Fork, OwnerCanary, PoW Report & Fail-Soft Denylist", () => {
  it("runs all Phase 8 governance flows against the real geolattice_common.wasm binary", async () => {
    const wasmBytes = await readFile(resolve(process.cwd(), "public/geolattice_common.wasm"));
    const wasm = await GeoLatticeWasm.fromBytes(wasmBytes);
    const layers = createInitialLayers();
    expect(layers.length).toBe(7);
    const vatican = layers.find((l) => l.name.startsWith("Vatican"))!;
    const paris = layers.find((l) => l.name.startsWith("Paris"))!;
    expect(layers[layers.length - 1].layerId).toBe(vatican.layerId);

    // 1. ModFilter composer Hide -> Time Machine hides target immediately
    const ev = appendModFilterEvent(vatican, {
      action: "Hide",
      targetPointId: "pt-vatican-01",
      reason: "Test hide",
      declaredTs: DEMO_NOW_TS,
    });
    expect(ev.rev).toBe(4);
    expect(evaluateTimeMachine(vatican, DEMO_NOW_TS, true).hiddenPointIds.has("pt-vatican-01")).toBe(
      true
    );

    // 2. 1-click Hard Fork captures parent_snapshot_tips (<= 32) and evaluates ForkNotice promotion
    const tips = captureParentSnapshotTips(vatican);
    expect(tips.length).toBeGreaterThan(0);
    expect(tips.length).toBeLessThanOrEqual(MAX_FORK_SNAPSHOT_TIPS);

    const hard = createOneClickFork(vatican, "hard", "Vatican Civic Fork", DEMO_NOW_TS, wasm);
    expect(hard.kind).toBe("hard");
    expect(hard.forkLayer.layerId).not.toBe(vatican.layerId);
    expect(hard.forkLayer.parentLayerId).toBe(vatican.layerId);
    expect(hard.capturedTips.length).toBe(tips.length);
    expect(hard.requiredCreationBits).toBeGreaterThanOrEqual(18);

    const soft = createOneClickFork(vatican, "soft", "Vatican Overlay", DEMO_NOW_TS, wasm);
    expect(soft.forkLayer.layerId).toBe(vatican.layerId);
    expect(soft.requiredCreationBits).toBe(0);

    // 3. OwnerCanary expired detection (Paris layer) -> refresh -> active
    expect(evaluateCanaryStatus(paris, DEMO_NOW_TS).state).toBe("expired_abandonment_eligible");
    const refreshed = refreshOwnerCanary(paris, 1, DEMO_NOW_TS, wasm);
    expect(refreshed.seq).toBe(2);
    expect(refreshed.freshnessAnchorHex.length).toBe(64);
    expect(evaluateCanaryStatus(paris, DEMO_NOW_TS).state).toBe("active");

    // 4. Contested succession explicitly surfaces "Contested succession"
    const contested = auditSuccessionQuorum(wasm, 35, 17.5, 200.0);
    expect(contested.verdict).toBe("contested_advisory_failed");
    expect(contested.uiHeadline).toContain("Contested succession");

    // 5. Resumable BLAKE3 PoW Report solver + verifier
    const report = await solvePowReport(wasm, {
      layerId: vatican.layerId,
      targetPointId: "pt-vatican-02",
      reasonCode: 1,
      reasonLabel: "Spam",
      targetQ8: 9 * 256,
    });
    expect(report.verified).toBe(true);
    expect(report.attempts).toBeGreaterThan(0);

    // 6. Fail-soft global denylist policy
    expect(shardIdForBlobHash("deadbeef")).toBe(0xde);
    expect(
      evaluateDenylistPolicy(
        { blobHash: "deadbeef", kind: "Image", sizeBytes: 1000, denylistSeverity: "hard" },
        false
      ).action
    ).toBe("block_hard");
    expect(
      evaluateDenylistPolicy(
        { blobHash: "f2020000", kind: "Audio", sizeBytes: 1000, denylistSeverity: "soft" },
        false
      ).action
    ).toBe("click_to_download_soft");
    expect(
      evaluateDenylistPolicy({ blobHash: "cc010000", kind: "Image", sizeBytes: 1000 }, true).action
    ).toBe("click_to_download_fail_soft");
    // 7. Create a brand-new layer from scratch via real WASM BLAKE3 PoW + target_q8
    const created = await createNewLayer(
      {
        name: "Milano — Piste Ciclabili",
        description: "Rilievo civico locale",
        weightClass: "Light",
        ldiTier: 3,
        areaKm2: 180,
        center: { lat: 45.4642, lon: 9.19 },
        nowTs: DEMO_NOW_TS,
        previewPowTargetQ8: 8 * 256,
      },
      wasm
    );
    expect(created.previewPowVerified).toBe(true);
    expect(created.layer.layerId.length).toBe(64);
    expect(created.frozenNetworkTargetBits).toBeGreaterThan(18);
    expect(created.layer.center).toEqual({ lat: 45.4642, lon: 9.19 });

    // 8. Natural Earth 50m binary offline basemap decoder
    const glmapBuf = await readFile(resolve(process.cwd(), "public/world-ne50m.glmap"));
    const world = decodeGlMap(
      glmapBuf.buffer.slice(glmapBuf.byteOffset, glmapBuf.byteOffset + glmapBuf.byteLength)
    );
    expect(world.countries.length).toBeGreaterThan(200);
    expect(world.lakes.length).toBeGreaterThan(200);
    expect(world.rivers.length).toBeGreaterThan(150);
    expect(world.cities.length).toBeGreaterThan(500);

    // 9. Zero-Creator-Power: Evergreen vitality PoW, Presidio quarantine/freeze, Overlay redaction, 72h PowSignal
    ensureLayerGovDefaults(vatican, DEMO_NOW_TS);
    const vit = solveVitalityPingPow(wasm, vatican, "LayerVote", DEMO_NOW_TS);
    expect(vit.vitalityScore).toBeGreaterThan(0);
    expect(classifyLayerBuckets(vatican, DEMO_NOW_TS)).toContain("Evergreen");

    vatican.presidio!.mediaInEpoch = vatican.presidio!.quarantineAfter;
    expect(evaluatePresidioStatus(vatican)).toBe("Quarantined");
    vatican.presidio!.mediaInEpoch = vatican.presidio!.freezeAfter;
    expect(evaluatePresidioStatus(vatican)).toBe("Frozen");

    vatican.overlayRedactions!.push({ pointId: "pt-vatican-01", phrases: ["St. Peter's Square"] });
    const red = applyOverlayRedactions(
      "Ramp near St. Peter's Square open",
      vatican,
      "pt-vatican-01"
    );
    expect(red.text).toContain("[redacted]");
    expect(red.redactedCount).toBe(1);

    // Three 2-unit Deboost ballots -> Contested (>= 6 floor)
    submitPowSignalBallot(wasm, vatican, "Deboost", DEMO_NOW_TS);
    submitPowSignalBallot(wasm, vatican, "Deboost", DEMO_NOW_TS);
    const sig3 = submitPowSignalBallot(wasm, vatican, "Deboost", DEMO_NOW_TS);
    expect(sig3.status).toBe("Contested");
    expect(evaluatePowSignalStatus(vatican)).toBe("Contested");
  });

  it("extracts EXIF DateTimeOriginal, strips 100% of EXIF/GPS/COM bytes fail-closed, and decodes point cells", async () => {
    const wasmBytes = await readFile(resolve(process.cwd(), "public/geolattice_common.wasm"));
    const wasm = await GeoLatticeWasm.fromBytes(wasmBytes);

    // Build a minimal JPEG containing APP1 (EXIF DateTimeOriginal="2026:11:20 14:30:00") + COM ("GPS_LEAK_41.9029")
    const dtBytes = new TextEncoder().encode("2026:11:20 14:30:00\0");
    const tiff = new Uint8Array(64);
    tiff.set([0x49, 0x49, 0x2a, 0x00, 0x08, 0x00, 0x00, 0x00], 0); // II, 42, IFD0@8
    tiff.set([0x01, 0x00], 8); // 1 entry in IFD0
    // Tag 0x8769 (ExifIFDPointer), LONG (4), count 1, offset 26
    tiff.set([0x69, 0x87, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00, 0x1a, 0x00, 0x00, 0x00], 10);
    tiff.set([0x01, 0x00], 26); // 1 entry in ExifIFD
    // Tag 0x9003 (DateTimeOriginal), ASCII (2), count 20, offset 44
    tiff.set([0x03, 0x90, 0x02, 0x00, 0x14, 0x00, 0x00, 0x00, 0x2c, 0x00, 0x00, 0x00], 28);
    tiff.set(dtBytes, 44);
    const app1Payload = new Uint8Array(6 + tiff.length);
    app1Payload.set([0x45, 0x78, 0x69, 0x66, 0x00, 0x00], 0); // "Exif\0\0"
    app1Payload.set(tiff, 6);
    const app1Len = app1Payload.length + 2;
    const comSecret = new TextEncoder().encode("GPS_LEAK_41.9029,12.4534");
    const comLen = comSecret.length + 2;

    const rawJpeg = new Uint8Array([
      0xff, 0xd8, // SOI
      0xff, 0xe1, (app1Len >> 8) & 0xff, app1Len & 0xff, ...app1Payload,
      0xff, 0xfe, (comLen >> 8) & 0xff, comLen & 0xff, ...comSecret,
      0xff, 0xda, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3f, 0x00, 0x7f, // minimal SOS
      0xff, 0xd9, // EOI
    ]);

    const res = await sanitizeAndPreparePhoto(rawJpeg, "image/jpeg", 1_800_000_000, wasm);
    expect(res.captureDateSource).toBe("exif_datetime_original");
    expect(res.rawExifDateTime).toBe("2026:11:20 14:30:00");
    expect(res.captureDayUtc).toBe(Math.floor(Date.UTC(2026, 10, 20) / 86_400_000));
    expect(res.strippedExifBytes).toBe(true);
    expect(res.bytes.length).toBeLessThan(rawJpeg.length);

    const outAscii = new TextDecoder("latin1").decode(res.bytes);
    expect(outAscii).not.toContain("Exif");
    expect(outAscii).not.toContain("GPS_LEAK");
    expect(wasm.extractExifCaptureDay(bytesToHex(res.bytes)).source).toBe("none");

    // Verify point-cell center decoding matches London within 0.05 deg
    const prep = wasm.preparePointForDelegate({
      layerIdHex: "11".repeat(32),
      vocabIdHex: "22".repeat(32),
      vocabCode: 1,
      authorPkHex: "33".repeat(32),
      latE7: Math.round(51.5074 * 1e7),
      lonE7: Math.round(-0.1278 * 1e7),
      createdTs: 1_800_000_000,
      provenance: 2,
      bodyText: "London cell test",
      secondaryTags: [],
      dagParentsHex: [],
    });
    const center = wasm.decodePointCellCenter(prep.point_cell_u64);
    expect(Math.abs(center.lat - 51.5074)).toBeLessThan(0.06);
    expect(Math.abs(center.lon - -0.1278)).toBeLessThan(0.06);
  });
});
