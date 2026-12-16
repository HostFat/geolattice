/**
 * 1-Click Soft / Hard Fork Composer with deterministic `parent_snapshot_tips`
 * capture (capped at MAX_FORK_SNAPSHOT_TIPS = 32 per SPEC-v1.0 §2.7).
 */

import { CivicLayer } from "../types/model";
import { GeoLatticeWasm } from "../wasm/bridge";

export const MAX_FORK_SNAPSHOT_TIPS = 32;

export type ForkKind = "soft" | "hard";

export interface ForkResult {
  kind: ForkKind;
  forkLayer: CivicLayer;
  capturedTips: string[];
  requiredCreationBits: number;
  promotionDecision: { decision: string; reason: string };
}

/**
 * Capture up to 32 deterministic parent snapshot tips from existing layer
 * tips and recent point IDs (oldest/canonical order, deduplicated).
 */
export function captureParentSnapshotTips(parent: CivicLayer): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const t of parent.parentSnapshotTips) {
    if (!seen.has(t) && out.length < MAX_FORK_SNAPSHOT_TIPS) {
      seen.add(t);
      out.push(t);
    }
  }
  const sortedPts = [...parent.points].sort((a, b) => b.createdTs - a.createdTs);
  for (const p of sortedPts) {
    if (!seen.has(p.pointId) && out.length < MAX_FORK_SNAPSHOT_TIPS) {
      seen.add(p.pointId);
      out.push(p.pointId);
    }
  }
  return out;
}

export function createOneClickFork(
  parent: CivicLayer,
  kind: ForkKind,
  newName: string,
  nowTs: number,
  wasm: GeoLatticeWasm
): ForkResult {
  const capturedTips = captureParentSnapshotTips(parent);
  const label = newName.trim() || `${parent.name} (${kind === "hard" ? "Hard Fork" : "Soft Fork"})`;

  if (kind === "soft") {
    // Soft Fork: shares `parent.layerId` data, starts with clean user-chosen ModFilter overlay (zero creation PoW)
    const softLayer: CivicLayer = {
      ...parent,
      name: label,
      description: `Soft Fork (custom ModFilter overlay) of ${parent.name}`,
      points: parent.points.map((p) => ({ ...p, media: [...p.media] })),
      modEvents: parent.modEvents.filter((e) => e.action === "PermanentIllegalMedia"),
      parentLayerId: parent.layerId,
      parentSnapshotTips: capturedTips,
      discoveredFromLdi: false,
      softForkOverlayId: `soft:${parent.layerId}:${nowTs}:${Math.floor(Math.random() * 1e6)}`,
    };
    return {
      kind: "soft",
      forkLayer: softLayer,
      capturedTips,
      requiredCreationBits: 0,
      promotionDecision: { decision: "soft_fork_local_overlay", reason: "" },
    };
  }

  // Hard Fork: derives new layer_id, computes frozen v1.0 target_q8, and evaluates ForkNotice promotion!
  const encoder = new TextEncoder();
  const seedHex = Array.from(encoder.encode(`${parent.layerId}:${label}:${nowTs}`))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
  const newLayerId = wasm.blake3Hex(seedHex);
  const target = wasm.layerTargetQ8(parent.areaKm2 * 100, parent.ldiTier);

  const emptyDagCount = parent.points.filter((p) => p.dagParents.length === 0).length;
  const emptyDagRatio = parent.points.length > 0 ? emptyDagCount / parent.points.length : 0;
  const promotionDecision = wasm.evaluateForkPromotion({
    sPostFork: 32.0,
    sParent: 40.0,
    activeShards: Math.max(1, capturedTips.length),
    emptyDagParentsRatio: emptyDagRatio,
  });

  const hardLayer: CivicLayer = {
    ...parent,
    layerId: newLayerId,
    name: label,
    description: `Independent Hard Fork from ${parent.layerId.slice(0, 12)}… with ${capturedTips.length} captured snapshot tips.`,
    ownerCanaryTs: nowTs,
    ownerCanarySeq: 1,
    genesisOwnerPk: undefined,
    successionSnapshotCborHex: undefined,
    weightedAckBundles: undefined,
    retiredMediaHashes: undefined,
    safetyMods: undefined,
    forkNotices: undefined,
    successions: undefined,
    softForkOverlayId: undefined,
    discoveredFromLdi: false,
    parentLayerId: parent.layerId,
    parentFreenetContractId: parent.freenetLayerContractId,
    parentSnapshotTips: capturedTips,
    freenetLayerContractId: undefined,
    freenetLayerKeyHex: undefined,
    freenetBucketContractId: undefined,
    freenetBucketKeyHex: undefined,
    freenetBuckets: undefined,
    freenetBucketPointCounts: undefined,
    freenetTileIndices: undefined,
    freenetMediaContracts: undefined,
    freenetShardManifestContractId: undefined,
    freenetShardManifestKeyHex: undefined,
    freenetSignalContractId: undefined,
    freenetSignalKeyHex: undefined,
    freenetLdiContractId: undefined,
    freenetLdiKeyHex: undefined,
    freenetLdiRecordCborHex: undefined,
    freenetGenesisCborHex: undefined,
    freenetModFilterContractId: undefined,
    freenetModFilterKeyHex: undefined,
    points: parent.points.map((p) => ({
      ...p,
      layerId: newLayerId,
      tags: p.tags.filter((t) => t !== "freenet-p2p" && t !== "heavy-tile"),
      media: [...p.media],
      freenetBucketContractId: undefined,
      freenetPointHeavyContractId: undefined,
      freenetPointHeavyKeyHex: undefined,
      headerCborHex: undefined,
    })),
    modEvents: parent.modEvents.filter((e) => e.action === "PermanentIllegalMedia"),
  };

  return {
    kind: "hard",
    forkLayer: hardLayer,
    capturedTips,
    requiredCreationBits: target.bits,
    promotionDecision,
  };
}
