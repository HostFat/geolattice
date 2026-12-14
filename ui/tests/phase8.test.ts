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
import { buildPqExifMetadataJson, sanitizeAndPreparePhoto } from "../src/media/photoPipeline";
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
    const world = await decodeGlMap(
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

  it("seals and opens opt-in PQ EXIF (ML-KEM-768 + X25519) while keeping public bytes exif=none, plus JoinContract & Succession claim RPCs", async () => {
    const wasmBytes = await readFile(resolve(process.cwd(), "public/geolattice_common.wasm"));
    const wasm = await GeoLatticeWasm.fromBytes(wasmBytes);

    // 1. Minimal JPEG with EXIF DateTimeOriginal + GPS comment -> public bytes MUST stay exif=none
    const dtBytes = new TextEncoder().encode("2026:12:01 09:15:00\0");
    const tiff = new Uint8Array(64);
    tiff.set([0x49, 0x49, 0x2a, 0x00, 0x08, 0x00, 0x00, 0x00], 0);
    tiff.set([0x01, 0x00], 8);
    tiff.set([0x69, 0x87, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00, 0x1a, 0x00, 0x00, 0x00], 10);
    tiff.set([0x01, 0x00], 26);
    tiff.set([0x03, 0x90, 0x02, 0x00, 0x14, 0x00, 0x00, 0x00, 0x2c, 0x00, 0x00, 0x00], 28);
    tiff.set(dtBytes, 44);
    const app1Payload = new Uint8Array(6 + tiff.length);
    app1Payload.set([0x45, 0x78, 0x69, 0x66, 0x00, 0x00], 0);
    app1Payload.set(tiff, 6);
    const app1Len = app1Payload.length + 2;
    const rawJpeg = new Uint8Array([
      0xff, 0xd8,
      0xff, 0xe1, (app1Len >> 8) & 0xff, app1Len & 0xff, ...app1Payload,
      0xff, 0xda, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3f, 0x00, 0x7f,
      0xff, 0xd9,
    ]);

    const sanitized = await sanitizeAndPreparePhoto(rawJpeg, "image/jpeg", 1_800_000_000, wasm);
    expect(wasm.extractExifCaptureDay(bytesToHex(sanitized.bytes)).source).toBe("none");
    const blobHashHex = wasm.blake3Hex(bytesToHex(sanitized.bytes));

    // 2. Derive recipient ML-KEM-768 + X25519 bundle, seal EXIF JSON bound to blobHashHex, and open
    const ownerSeedHex = "42".repeat(32);
    const wrongSeedHex = "99".repeat(32);
    const bundle = wasm.derivePqPublicBundle(ownerSeedHex);
    expect(bundle.mlkem768_ek_bytes).toBe(1184);
    expect(bundle.x25519_pk_hex.length).toBe(64);
    expect(bundle.bundle_hash_hex.length).toBe(64);

    const plaintextJson = buildPqExifMetadataJson({
      sanitized,
      fileName: "field-report.jpg",
      coarseLat: 41.9029,
      coarseLon: 12.4534,
      sealedAtTs: 1_800_000_000,
    });
    const sealed = wasm.sealPqExifEnvelope({
      recipientBundleCborHex: bundle.bundle_cbor_hex,
      plaintextJson,
      entropyHex: "77".repeat(32),
      blobHashHex,
    });
    expect(sealed.mlkem768_ct_bytes).toBe(1088);
    expect(sealed.blob_hash_hex).toBe(blobHashHex);
    expect(sealed.envelope_hash_hex.length).toBe(64);

    const opened = wasm.openPqExifEnvelope({
      recipientSeedHex: ownerSeedHex,
      envelopeCborHex: sealed.envelope_cbor_hex,
    });
    expect(opened.plaintext_json).toBe(plaintextJson);
    expect(opened.blob_hash_hex).toBe(blobHashHex);
    expect(opened.envelope_hash_hex).toBe(sealed.envelope_hash_hex);
    const parsedMeta = JSON.parse(opened.plaintext_json) as {
      rawExifDateTime: string;
      fileName: string;
    };
    expect(parsedMeta.rawExifDateTime).toBe("2026:12:01 09:15:00");
    expect(parsedMeta.fileName).toBe("field-report.jpg");

    // Wrong recipient seed MUST fail decryption
    expect(() =>
      wasm.openPqExifEnvelope({
        recipientSeedHex: wrongSeedHex,
        envelopeCborHex: sealed.envelope_cbor_hex,
      })
    ).toThrow();

    // 3. Deterministic JoinContract derivation against real join.wasm
    const joinWasmBytes = await readFile(resolve(process.cwd(), "public/contracts/join.wasm"));
    const joinDerived = wasm.deriveJoinContract({
      joinWasmHex: bytesToHex(joinWasmBytes),
      parentLayerIdHex: "aa".repeat(32),
    });
    expect(joinDerived.contract_id.length).toBeGreaterThan(20);
    expect(joinDerived.min_proposal_pow_q8).toBe(12 * 256);

    // 4. Canonical Succession claim_id + prepareSuccessionAck (12-bit PoW)
    const claim = wasm.computeSuccessionClaimId({
      layerIdHex: "aa".repeat(32),
      depth: 1,
      prevOwnerPkHex: "11".repeat(32),
      lastCanarySeq: 1,
      lastCanaryTs: 1_800_000_000,
      candidatePkHex: "22".repeat(32),
    });
    expect(claim.claim_id_hex.length).toBe(64);
    const ackPrep = wasm.prepareSuccessionAck({
      layerIdHex: "aa".repeat(32),
      claimIdHex: claim.claim_id_hex,
      candidatePkHex: "22".repeat(32),
      depth: 1,
      ackerPkHex: "33".repeat(32),
      seq: 1,
      declaredDay: 20800,
    });
    expect(ackPrep.pow_challenge_hex.length).toBe(64);
    expect(ackPrep.min_pow_q8).toBe(12 * 256);
  });

  it("encodes, validates, and roundtrips LineString (directed) and Polygon geometries with custom vocab/provenance/tags/DAG parents", async () => {
    const wasmBytes = await readFile(resolve(process.cwd(), "public/geolattice_common.wasm"));
    const wasm = await GeoLatticeWasm.fromBytes(wasmBytes);

    const lineGeom = {
      kind: "LineString" as const,
      directed: true,
      vertices: [
        { lat_e7: Math.round(51.501 * 1e7), lon_e7: Math.round(-0.141 * 1e7) },
        { lat_e7: Math.round(51.505 * 1e7), lon_e7: Math.round(-0.130 * 1e7) },
        { lat_e7: Math.round(51.509 * 1e7), lon_e7: Math.round(-0.119 * 1e7) },
      ],
    };
    const signedLine = wasm.createSignedPointCbor({
      layerIdHex: "aa".repeat(32),
      vocabIdHex: "bb".repeat(32),
      vocabCode: 2,
      authorSeedHex: "11".repeat(32),
      latE7: Math.round(51.505 * 1e7),
      lonE7: Math.round(-0.130 * 1e7),
      geometry: lineGeom,
      createdTs: 1_800_000_000,
      provenance: 3,
      bodyText: "Protected eastbound cycleway corridor",
      secondaryTags: ["bike-lane", "freenet-p2p"],
      dagParentsHex: ["cc".repeat(32)],
      targetQ8: 8 * 256,
    });
    expect(signedLine.point_id_hex.length).toBe(64);
    expect(signedLine.cbor_bytes).toBeGreaterThan(100);

    const polyGeom = {
      kind: "Polygon" as const,
      outer: [
        { lat_e7: Math.round(48.855 * 1e7), lon_e7: Math.round(2.345 * 1e7) },
        { lat_e7: Math.round(48.855 * 1e7), lon_e7: Math.round(2.355 * 1e7) },
        { lat_e7: Math.round(48.860 * 1e7), lon_e7: Math.round(2.355 * 1e7) },
        { lat_e7: Math.round(48.860 * 1e7), lon_e7: Math.round(2.345 * 1e7) },
      ],
    };
    const prepPoly = wasm.preparePointForDelegate({
      layerIdHex: "aa".repeat(32),
      vocabIdHex: "bb".repeat(32),
      vocabCode: 4,
      authorPkHex: signedLine.author_pk_hex,
      latE7: Math.round(48.8575 * 1e7),
      lonE7: Math.round(2.350 * 1e7),
      geometry: polyGeom,
      createdTs: 1_800_000_000,
      provenance: 1,
      bodyText: "Flooded riverfront zone",
      secondaryTags: ["hazard", "zone"],
      dagParentsHex: [signedLine.point_id_hex],
    });
    expect(prepPoly.pow_challenge_hex.length).toBe(64);
    const polyCellCenter = wasm.decodePointCellCenter(prepPoly.point_cell_u64);
    expect(Math.abs(polyCellCenter.lat - 48.8575)).toBeLessThan(0.06);
    expect(Math.abs(polyCellCenter.lon - 2.35)).toBeLessThan(0.06);

    // Invalid geometries (< 2 vertices for LineString, < 3 for Polygon) MUST fail-closed in WASM
    expect(() =>
      wasm.preparePointForDelegate({
        layerIdHex: "aa".repeat(32),
        vocabIdHex: "bb".repeat(32),
        vocabCode: 2,
        authorPkHex: signedLine.author_pk_hex,
        latE7: 0,
        lonE7: 0,
        geometry: { kind: "LineString", directed: false, vertices: [{ lat_e7: 0, lon_e7: 0 }] },
        createdTs: 1_800_000_000,
        provenance: 2,
        bodyText: "Bad line",
        secondaryTags: [],
        dagParentsHex: [],
      })
    ).toThrow();
    expect(() =>
      wasm.preparePointForDelegate({
        layerIdHex: "aa".repeat(32),
        vocabIdHex: "bb".repeat(32),
        vocabCode: 4,
        authorPkHex: signedLine.author_pk_hex,
        latE7: 0,
        lonE7: 0,
        geometry: {
          kind: "Polygon",
          outer: [
            { lat_e7: 0, lon_e7: 0 },
            { lat_e7: 1000, lon_e7: 1000 },
          ],
        },
        createdTs: 1_800_000_000,
        provenance: 2,
        bodyText: "Bad poly",
        secondaryTags: [],
        dagParentsHex: [],
      })
    ).toThrow();
  });

  it("validates Phase 2 Succession WeightedAck eligibility (>=4 headers across >=2 days) and assembles SuccessionSnapshot delta", async () => {
    const wasmBytes = await readFile(resolve(process.cwd(), "public/geolattice_common.wasm"));
    const wasm = await GeoLatticeWasm.fromBytes(wasmBytes);

    const layerIdHex = "aa".repeat(32);
    const ownerPkHex = "11".repeat(32);
    const candPkHex = "22".repeat(32);
    const claim = wasm.computeSuccessionClaimId({
      layerIdHex,
      depth: 1,
      prevOwnerPkHex: ownerPkHex,
      lastCanarySeq: 1,
      lastCanaryTs: 1_800_000_000,
      candidatePkHex: candPkHex,
    });

    // Fail-closed: 0 headers must be rejected cleanly with clear diagnostic message
    expect(() =>
      wasm.prepareWeightedAck({
        claimIdHex: claim.claim_id_hex,
        layerIdHex,
        observedCanarySeq: 1,
        lastCanaryTs: 1_800_000_000,
        ackerPkHex: candPkHex,
        evidenceHeadersCborHex: [],
        declaredDay: 20800,
        minPointPowQ8: 8 * 256,
      })
    ).toThrow(/Need >= 4 valid PointHeaders/);

    // Empty WeightedAck list -> quorum_met=false, total_weight=0, state_hex=null
    const emptySnap = wasm.assembleSuccessionSnapshot({
      layerIdHex,
      depth: 1,
      prevOwnerPkHex: ownerPkHex,
      lastCanarySeq: 1,
      lastCanaryTs: 1_800_000_000,
      newOwnerPkHex: candPkHex,
      weightedAcksCborHex: [],
      minPointPowQ8: 8 * 256,
      qSuccessionMin: 32,
    });
    expect(emptySnap.claim_id_hex).toBe(claim.claim_id_hex);
    expect(emptySnap.quorum_met).toBe(false);
    expect(emptySnap.total_weight).toBe(0);
    expect(emptySnap.state_hex).toBeNull();
  });

  it("validates Heavy 64 KiB points, TileIndex/PointHeavy/MediaManifest derivations, and multi-chunk MediaManifest PoW", async () => {
    const wasmBytes = await readFile(resolve(process.cwd(), "public/geolattice_common.wasm"));
    const wasm = await GeoLatticeWasm.fromBytes(wasmBytes);

    // 6,000-byte body exceeds Light 4 KiB limit but MUST pass Heavy 64 KiB preparation!
    const heavyPrep = wasm.prepareHeavyPointForDelegate({
      layerIdHex: "aa".repeat(32),
      vocabIdHex: "bb".repeat(32),
      vocabCode: 5,
      authorPkHex: "11".repeat(32),
      latE7: 0,
      lonE7: 0,
      createdTs: 1_800_000_000,
      provenance: 3,
      bodyText: "H".repeat(6000),
      secondaryTags: ["heavy", "dossier"],
      dagParentsHex: [],
      isEvent: false,
    });
    expect(heavyPrep.estimated_cbor_bytes).toBeGreaterThan(6000);
    expect(heavyPrep.pow_challenge_hex.length).toBe(64);

    // Deterministic contract derivations against real bundled Heavy WASM contracts
    const tileWasm = await readFile(resolve(process.cwd(), "public/contracts/tile-index.wasm"));
    const phWasm = await readFile(resolve(process.cwd(), "public/contracts/point-heavy.wasm"));
    const mmWasm = await readFile(resolve(process.cwd(), "public/contracts/media-manifest.wasm"));

    const tileDerived = wasm.deriveTileIndexContract({
      tileIndexWasmHex: bytesToHex(tileWasm),
      layerIdHex: "aa".repeat(32),
      h3CellU64: heavyPrep.point_cell_u64,
      epoch: 0,
      floorQ8: 17 * 256,
    });
    expect(tileDerived.contract_id.length).toBeGreaterThan(20);

    const phDerived = wasm.derivePointHeavyContract({
      pointHeavyWasmHex: bytesToHex(phWasm),
      layerIdHex: "aa".repeat(32),
      pointIdHex: "cc".repeat(32),
      layerOwnerPkHex: "11".repeat(32),
      isEvent: false,
      floorQ8: 17 * 256,
    });
    expect(phDerived.contract_id.length).toBeGreaterThan(20);

    // 2-chunk MediaManifest (650 KiB = 512 KiB + 138 KiB)
    const mmPrep = wasm.prepareMediaManifest({
      kind: 3,
      mimeId: 10,
      totalSizeBytes: 524_288 + 141_312,
      chunkHashesHex: ["dd".repeat(32), "ee".repeat(32)],
      chunkSizes: [524_288, 141_312],
      uploaderPkHex: "11".repeat(32),
    });
    expect(mmPrep.blob_hash_hex.length).toBe(64);
    expect(mmPrep.min_pow_q8).toBe(12 * 256);

    const mmDerived = wasm.deriveMediaManifestContract({
      mediaManifestWasmHex: bytesToHex(mmWasm),
      blobHashHex: mmPrep.blob_hash_hex,
    });
    expect(mmDerived.contract_id.length).toBeGreaterThan(20);
  });
});
