import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  computeNetworkMedianDeboost,
  computeTargetActivityMass,
  DEFAULT_EXPLORER_GOV_PREFS,
  ensureLayerGovDefaults,
  evaluatePowSignalDetailed,
  evaluatePowSignalStatus,
  signalWorkUnitsForBits,
} from "../src/governance/zeroCreator";
import { computeFastRankScore, queryExplorerLayers } from "../src/ui/layerExplorer";
import { CivicLayer } from "../src/types/model";
import { GeoLatticeWasm } from "../src/wasm/bridge";

const NOW_TS = 1_800_000_000;

function makeLayer(id: string, ownerPk: string, overrides: Partial<CivicLayer> = {}): CivicLayer {
  const layer: CivicLayer = {
    layerId: id,
    name: `Layer ${id}`,
    description: "Test layer",
    weightClass: "Light",
    ldiTier: 0,
    areaKm2: 50,
    pointPowFloorQ8: 12 * 256,
    ownerPk,
    ownerCanaryTs: NOW_TS - 2 * 86_400,
    ownerCanaryCadenceDays: 30,
    parentSnapshotTips: [],
    recentArrivals: 0,
    center: { lat: 48.85, lon: 2.35 },
    points: [
      {
        pointId: `${id}-p1`,
        geometry: { kind: "Point", coord: { lat: 48.85, lon: 2.35 } },
        vocabCode: 1,
        provenance: 2,
        text: "Point 1",
        tags: [],
        createdTs: NOW_TS - 3600,
        authorPk: ownerPk,
        countersigns: 0,
        disputes: 0,
        media: [],
      },
    ],
    modEvents: [],
    freenetLayerContractId: `cid-${id}`,
    ...overrides,
  };
  ensureLayerGovDefaults(layer, NOW_TS);
  return layer;
}

describe("Fora-aligned 4-epoch PowSignal & Anti-Spam Layer Explorer (Step 1)", () => {
  it("enforces 3-epoch anti-ambush limbo, 2:1 defense asymmetry, and adaptive thresholds", () => {
    const spam = makeLayer("spam", "owner-spam", {
      vitality: { layerVotes: 0, pointConfirmations: 0, favoritePings: 0, lastPingTs: NOW_TS },
      powSignal: {
        deboostUnits: 8,
        defendUnits: 0,
        prevDeboostUnits: 8,
        prevDefendUnits: 0,
        epochSeries: [
          { epoch72h: 100, deboostUnits: 8, defendUnits: 0 },
          { epoch72h: 99, deboostUnits: 8, defendUnits: 0 },
          { epoch72h: 98, deboostUnits: 0, defendUnits: 0 }, // only 2 consecutive epochs!
          { epoch72h: 97, deboostUnits: 0, defendUnits: 0 },
        ],
      },
    });
    // Still in 72h limbo (2/3 consecutive epochs) -> Contested, NOT Deboosted yet!
    const eval2 = evaluatePowSignalDetailed(spam);
    expect(eval2.status).toBe("Contested");
    expect(eval2.consecutiveContestedEpochs).toBe(2);

    // 3rd consecutive contested epoch -> Deboosted!
    spam.powSignal!.epochSeries![2].deboostUnits = 8;
    const eval3 = evaluatePowSignalDetailed(spam);
    expect(eval3.status).toBe("Deboosted");
    expect(eval3.consecutiveContestedEpochs).toBe(3);

    // Asymmetric defense: 4u of Defend neutralizes 8u of Deboost (since deboost > 2 * defend is false!)
    spam.powSignal!.epochSeries![0].defendUnits = 4;
    expect(evaluatePowSignalStatus(spam)).toBe("Contested");
    spam.powSignal!.epochSeries![1].defendUnits = 4;
    spam.powSignal!.epochSeries![2].defendUnits = 4;
    expect(evaluatePowSignalStatus(spam)).toBe("Normal");

    // Adaptive threshold: a community-endorsed layer raises its floor, while point-stuffing alone does NOT!
    const endorsed = makeLayer("endorsed", "owner-good", {
      vitality: { layerVotes: 15, pointConfirmations: 10, favoritePings: 5, lastPingTs: NOW_TS },
    });
    expect(computeTargetActivityMass(endorsed)).toBeGreaterThan(10);
    const pointStuffedSpam = makeLayer("stuffed", "owner-bad", {
      vitality: { layerVotes: 0, pointConfirmations: 0, favoritePings: 0, lastPingTs: NOW_TS },
      points: Array.from({ length: 120 }, (_, i) => ({
        pointId: `p-${i}`,
        geometry: { kind: "Point" as const, coord: { lat: 48.85, lon: 2.35 } },
        vocabCode: 1 as const,
        provenance: 0 as const,
        text: `Spam ${i}`,
        tags: [],
        createdTs: NOW_TS,
        authorPk: "owner-bad",
        countersigns: 0,
        disputes: 0,
        media: [],
      })),
    });
    expect(computeTargetActivityMass(pointStuffedSpam)).toBe(0);
    expect(signalWorkUnitsForBits(18)).toBe(1);
    expect(signalWorkUnitsForBits(20)).toBe(4);
    expect(signalWorkUnitsForBits(22)).toBe(16);
  });

  it("ranks community-endorsed layers above point-stuffed spam and applies Deboosted/NSFW/Creator-cap gating", () => {
    const curated = makeLayer("curated", "owner-curated", {
      vitality: { layerVotes: 12, pointConfirmations: 6, favoritePings: 4, lastPingTs: NOW_TS },
    });
    const stuffed = makeLayer("stuffed", "owner-spammer", {
      vitality: { layerVotes: 0, pointConfirmations: 0, favoritePings: 0, lastPingTs: NOW_TS },
      points: Array.from({ length: 150 }, (_, i) => ({
        pointId: `sp-${i}`,
        geometry: { kind: "Point" as const, coord: { lat: 48.85, lon: 2.35 } },
        vocabCode: 1 as const,
        provenance: 0 as const,
        text: `Spam ${i}`,
        tags: [],
        createdTs: NOW_TS,
        authorPk: "owner-spammer",
        countersigns: 0,
        disputes: 0,
        media: [],
      })),
    });
    expect(computeFastRankScore(curated, NOW_TS)).toBeGreaterThan(computeFastRankScore(stuffed, NOW_TS));

    const deboosted = makeLayer("deboosted", "owner-deb", {
      vitality: { layerVotes: 0, pointConfirmations: 0, favoritePings: 0, lastPingTs: NOW_TS },
      powSignal: {
        deboostUnits: 10,
        defendUnits: 0,
        prevDeboostUnits: 10,
        prevDefendUnits: 0,
        epochSeries: [
          { epoch72h: 100, deboostUnits: 10, defendUnits: 0 },
          { epoch72h: 99, deboostUnits: 10, defendUnits: 0 },
          { epoch72h: 98, deboostUnits: 10, defendUnits: 0 },
          { epoch72h: 97, deboostUnits: 0, defendUnits: 0 },
        ],
      },
    });
    const nsfw = makeLayer("nsfw", "owner-nsfw", { contentRating: "NSFW" });
    const flood1 = makeLayer("f1", "owner-flood");
    const flood2 = makeLayer("f2", "owner-flood");
    const flood3 = makeLayer("f3", "owner-flood");
    const flood4 = makeLayer("f4", "owner-flood");

    const all = [curated, stuffed, deboosted, nsfw, flood1, flood2, flood3, flood4];
    expect(computeNetworkMedianDeboost(all)).toBeGreaterThan(0);

    const pubDefault = queryExplorerLayers({
      layers: all,
      hiddenLayerIds: new Set(),
      defaultDemoIds: new Set(),
      identityPk: "viewer-pk",
      mapCenter: { lat: 48.85, lon: 2.35 },
      bounds: { minLat: 48, maxLat: 49, minLon: 2, maxLon: 3 },
      cutoffTs: NOW_TS,
      tab: "global",
      filter: "all",
      sort: "score",
      searchQuery: "",
      limit: 25,
      govPrefs: DEFAULT_EXPLORER_GOV_PREFS,
    });
    const ids = pubDefault.pageItems.map((r) => r.layer.layerId);
    expect(ids[0]).toBe("curated");
    expect(ids).not.toContain("deboosted");
    expect(ids).not.toContain("nsfw");
    expect(pubDefault.hiddenDeboostedCount).toBe(1);
    expect(pubDefault.hiddenNsfwCount).toBe(1);
    expect(pubDefault.cappedCreatorCount).toBe(2); // 4 flood layers capped to 2!

    // Enabling local toggles shows everything (zero censorship!)
    const pubAll = queryExplorerLayers({
      layers: all,
      hiddenLayerIds: new Set(),
      defaultDemoIds: new Set(),
      identityPk: "viewer-pk",
      mapCenter: { lat: 48.85, lon: 2.35 },
      bounds: { minLat: 48, maxLat: 49, minLon: 2, maxLon: 3 },
      cutoffTs: NOW_TS,
      tab: "global",
      filter: "all",
      sort: "score",
      searchQuery: "",
      limit: 25,
      govPrefs: {
        ...DEFAULT_EXPLORER_GOV_PREFS,
        showDeboosted: true,
        showNsfw: true,
        creatorCapEnabled: false,
      },
    });
    expect(pubAll.totalMatching).toBe(all.length);
  });

  it("supports Bitcoin-anchored-only vote filtering", () => {
    const premined = makeLayer("premined", "owner-p", {
      vitality: { layerVotes: 0, pointConfirmations: 0, favoritePings: 0, lastPingTs: NOW_TS },
      powSignal: {
        deboostUnits: 12,
        defendUnits: 0,
        prevDeboostUnits: 12,
        prevDefendUnits: 0,
        epochSeries: [
          { epoch72h: 100, deboostUnits: 12, defendUnits: 0, btcAnchoredDeboostUnits: 0, btcAnchoredDefendUnits: 0 },
          { epoch72h: 99, deboostUnits: 12, defendUnits: 0, btcAnchoredDeboostUnits: 0, btcAnchoredDefendUnits: 0 },
          { epoch72h: 98, deboostUnits: 12, defendUnits: 0, btcAnchoredDeboostUnits: 0, btcAnchoredDefendUnits: 0 },
        ],
      },
    });
    expect(evaluatePowSignalStatus(premined, { btcAnchoredOnly: false })).toBe("Deboosted");
    // Under BTC-anchored-only mode, unanchored pre-mined ballots are ignored!
    expect(evaluatePowSignalStatus(premined, { btcAnchoredOnly: true })).toBe("Normal");
  });

  it("verifies real WASM freenet-bitcoin pointer, btc_anchor PowSignal ballot, and LDI gen-3 dual-read derivation", async () => {
    const wasmBytes = await readFile(resolve(process.cwd(), "public/geolattice_common.wasm"));
    const wasm = await GeoLatticeWasm.fromBytes(wasmBytes);

    // 1. Official Freenet.org mainnet bridge pointer derivation (zero hardcoded tip contract ID!)
    const ptr = wasm.deriveFreenetBitcoinPointer("4MZnDAQWccEWXBUb1wt4iTEkDi6Z2MCcZ9WQN1umRsVL");
    expect(ptr.pointer_contract_id.length).toBeGreaterThan(30);
    expect(ptr.bridge_vk_hex).toMatch(/^[0-9a-f]{64}$/);

    // 2. Build and decode a Bitcoin-anchored PowSignalBallot in real WASM
    const targetLayerId = "aa".repeat(32);
    const epoch72h = 7010;
    const anchorHeight = 912345;
    const anchorPrefix = "0000abcd12345678";
    const prep = wasm.buildPowSignalBallot({
      epoch72h,
      targetLayerIdHex: targetLayerId,
      direction: 1,
      ballotSalt: 42,
      btcAnchorHeight: anchorHeight,
      btcAnchorHashPrefixHex: anchorPrefix,
    });
    expect(prep.pow_challenge_hex).toMatch(/^[0-9a-f]{64}$/);
    const solved = wasm.powSolveStep(prep.pow_challenge_hex!, prep.min_pow_q8!, 0, 5_000_000);
    expect(solved.found).toBe(true);
    const fin = wasm.buildPowSignalBallot({
      epoch72h,
      targetLayerIdHex: targetLayerId,
      direction: 1,
      ballotSalt: 42,
      powNonce: solved.nonce!,
      btcAnchorHeight: anchorHeight,
      btcAnchorHashPrefixHex: anchorPrefix,
    });
    expect(fin.work_units).toBeGreaterThanOrEqual(1);

    // Verified against matching Bitcoin block -> counted in btc_anchored_deboost_units
    const decMatch = wasm.decodePowSignalState(fin.state_delta_hex!, epoch72h, [
      { height: anchorHeight, hash_prefix_hex: anchorPrefix },
    ]);
    expect(decMatch.targets[0].deboost_units).toBe(fin.work_units);
    expect(decMatch.targets[0].btc_anchored_deboost_units).toBe(fin.work_units);

    // Verified against a different Bitcoin block -> rejected from btc_anchored_deboost_units!
    const decMismatch = wasm.decodePowSignalState(fin.state_delta_hex!, epoch72h, [
      { height: anchorHeight, hash_prefix_hex: "ffffffffffffffff" },
    ]);
    expect(decMismatch.targets[0].deboost_units).toBe(fin.work_units);
    expect(decMismatch.targets[0].btc_anchored_deboost_units).toBe(0);

    // 3. Zero-bloat LDI gen-3 legacy dual-read derivation from code_hash_hex
    const legacy = wasm.deriveLdiAnnounceContract({
      codeHashHex: "c73195c619e2c79a9f3e30f0f9223b082c002a83e362f9dbe8bc7691ce6c4aab",
      tier: 0,
      centerLatE7: 0,
      centerLonE7: 0,
      epoch: 0,
    });
    const current = wasm.deriveLdiAnnounceContract({
      codeHashHex: "55a7d6e46f8aa25511391e795fea6a0136971fcf1924c0cb4e25a2a08d796f36",
      tier: 0,
      centerLatE7: 0,
      centerLonE7: 0,
      epoch: 0,
    });
    expect(legacy.contract_id).not.toBe(current.contract_id);
    expect(legacy.contract_id.length).toBeGreaterThan(30);
  });
});
