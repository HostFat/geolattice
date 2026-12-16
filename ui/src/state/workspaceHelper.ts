/**
 * Workspace serialization, delegate/ephemeral split, validation, deduplication,
 * and shard reconciliation helpers (extracted from main.ts for clarity & testability).
 *
 * Delegate persistence rule (protects the 128 KiB `user-delegate` slot at 100s–1000s of LDI layers):
 * - Ephemeral LDI layers stay in RAM while browsing until the user explicitly stars/subscribes,
 *   creates/forks, or publishes a point to them.
 * - Unmodified built-in sample layers are re-hydrated from `createInitialLayers()` on boot.
 */

import { PersistedGpsPrefs } from "../geo/gps";
import { PersistedTierCPackRef } from "../map/tierCPacks";
import { CivicLayer, CivicPoint, ExplorerGovernancePrefs, SuccessionProposalItem } from "../types/model";
import { GeoLatticeWasm } from "../wasm/bridge";

export interface LayerShardEntry {
  shardKey: string;
  contractId: string;
  cell?: string;
  epoch?: number;
  floorQ8?: number;
  ownerPk?: string;
}

export function isValidCivicLayer(x: unknown): x is CivicLayer {
  if (!x || typeof x !== "object") return false;
  const o = x as Record<string, unknown>;
  return (
    typeof o.layerId === "string" &&
    typeof o.name === "string" &&
    (o.weightClass === "Light" || o.weightClass === "Heavy") &&
    typeof o.ldiTier === "number" &&
    typeof o.areaKm2 === "number" &&
    typeof o.pointPowFloorQ8 === "number" &&
    typeof o.ownerPk === "string" &&
    Array.isArray(o.points) &&
    Array.isArray(o.modEvents)
  );
}

/** Strictly explicit user favorite (`★`): NEVER auto-enabled by ownership, LDI, or publishing. */
export function isLayerFavorite(layer: CivicLayer): boolean {
  return layer.favorite === true;
}

export function shouldPersistLayerInDelegate(
  layer: CivicLayer,
  identityPk: string | null,
  defaultDemoIds: Set<string>,
  compactForDelegate = true
): boolean {
  const isDefaultDemo = defaultDemoIds.has(layer.layerId);
  if (isDefaultDemo) {
    const isUnmodifiedDemo =
      compactForDelegate &&
      !layer.freenetLayerContractId &&
      layer.favorite !== true &&
      !layer.raidPowEpoch &&
      (layer.modEvents?.length ?? 0) <= 3 &&
      (layer.overlayNotes?.length ?? 0) === 0 &&
      (layer.overlayRedactions?.length ?? 0) === 0 &&
      !layer.points.some((p) => p.tags.includes("offline-preview") || p.tags.includes("freenet-p2p"));
    return !isUnmodifiedDemo;
  }
  if (!compactForDelegate) return true;
  // Explicitly starred Favorites ★ are always persisted
  if (layer.favorite === true) return true;
  // Unpublished local layers / forks are always persisted so drafts are never lost
  if (!layer.freenetLayerContractId && !layer.discoveredFromLdi) return true;
  // Owned published layers stay in workspace cache unless explicitly unstarred (`favorite === false`),
  // WITHOUT ever turning on the `★` favorite flag!
  if (layer.favorite === false && layer.freenetLayerContractId) {
    return false;
  }
  if (identityPk && layer.ownerPk === identityPk) {
    return true;
  }
  // Ephemeral LDI layers stay in RAM unless explicitly starred!
  return false;
}

export function buildCompactWorkspacePayload(opts: {
  layers: CivicLayer[];
  activeLayerIdx: number;
  lastSelectedPointId: string | null;
  hiddenLayerIds: Set<string>;
  defaultDemoIds: Set<string>;
  identityPk: string | null;
  compactForDelegate?: boolean;
  gpsPrefs?: PersistedGpsPrefs;
  advancedMode?: boolean;
  overlayLayerIds?: string[];
  tierCPacks?: PersistedTierCPackRef[];
  seenMapContextHint?: boolean;
  explorerGovPrefs?: ExplorerGovernancePrefs;
}): {
  version: 2;
  activeLayerIdx: number;
  activeLayerId: string | null;
  lastSelectedPointId: string | null;
  hiddenLayerIds: string[];
  gpsPrefs?: PersistedGpsPrefs;
  advancedMode?: boolean;
  overlayLayerIds?: string[];
  tierCPacks?: PersistedTierCPackRef[];
  seenMapContextHint?: boolean;
  explorerGovPrefs?: ExplorerGovernancePrefs;
  layers: CivicLayer[];
} {
  const compactForDelegate = opts.compactForDelegate ?? true;
  const compactLayers: CivicLayer[] = [];

  for (const l of opts.layers) {
    if (!shouldPersistLayerInDelegate(l, opts.identityPk, opts.defaultDemoIds, compactForDelegate)) {
      continue;
    }
    const hasLiveBuckets =
      Boolean(l.freenetBucketContractId) ||
      (l.freenetBuckets && Object.keys(l.freenetBuckets).length > 0) ||
      (l.freenetTileIndices && Object.keys(l.freenetTileIndices).length > 0);
    const { freenetBucketPointCounts: _omitCounts, ...rest } = l;
    const stripHeaders = (pts: CivicPoint[]): CivicPoint[] =>
      pts.map(({ headerCborHex: _h, ...p }) => p);

    if (compactForDelegate && l.freenetLayerContractId) {
      compactLayers.push({
        ...rest,
        points: stripHeaders(
          hasLiveBuckets ? rest.points.filter((p) => !p.tags.includes("freenet-p2p")) : rest.points
        ),
        freenetBuckets: rest.freenetShardManifestContractId ? {} : rest.freenetBuckets,
        freenetTileIndices: rest.freenetShardManifestContractId ? {} : rest.freenetTileIndices,
        freenetMediaContracts: {},
        safetyMods: [],
        forkNotices: [],
        successions: [],
        weightedAckBundles: undefined,
        // PQ-EXIF ciphertexts live permanently on-chain on MediaChunkContract (content-addressed by exif_encrypted_hash);
        // never bloat the 128 KiB delegate slot or cap users at 6 photos!
        pqExifEnvelopes: undefined,
        modEvents: rest.freenetModFilterContractId ? [] : rest.modEvents,
        overlayNotes: rest.freenetModFilterContractId ? [] : rest.overlayNotes,
        overlayRedactions: rest.freenetModFilterContractId ? [] : rest.overlayRedactions,
      });
    } else {
      compactLayers.push(
        hasLiveBuckets
          ? { ...rest, points: stripHeaders(rest.points.filter((p) => !p.tags.includes("freenet-p2p"))) }
          : { ...rest, points: stripHeaders(rest.points) }
      );
    }
  }

  return {
    version: 2,
    activeLayerIdx: Math.max(-1, Math.min(opts.layers.length - 1, opts.activeLayerIdx)),
    activeLayerId: opts.layers[opts.activeLayerIdx]?.layerId ?? null,
    lastSelectedPointId: opts.lastSelectedPointId,
    hiddenLayerIds: Array.from(opts.hiddenLayerIds),
    ...(opts.gpsPrefs ? { gpsPrefs: opts.gpsPrefs } : {}),
    ...(opts.advancedMode !== undefined ? { advancedMode: opts.advancedMode } : {}),
    ...(opts.overlayLayerIds && opts.overlayLayerIds.length > 0
      ? { overlayLayerIds: opts.overlayLayerIds.slice(0, 3) }
      : {}),
    ...(opts.tierCPacks && opts.tierCPacks.length > 0 ? { tierCPacks: opts.tierCPacks } : {}),
    ...(opts.seenMapContextHint ? { seenMapContextHint: true } : {}),
    ...(opts.explorerGovPrefs ? { explorerGovPrefs: opts.explorerGovPrefs } : {}),
    layers: compactLayers,
  };
}

export function deduplicateLayersInPlace(layers: CivicLayer[], activeLayerIdx: number): number {
  const dedupKey = (l: CivicLayer): string => (l.softForkOverlayId ? `soft:${l.softForkOverlayId}` : l.layerId);
  const activeKey = layers[activeLayerIdx] ? dedupKey(layers[activeLayerIdx]) : null;
  const seen = new Set<string>();
  const unique: CivicLayer[] = [];
  for (const l of layers) {
    const k = dedupKey(l);
    if (seen.has(k)) continue;
    seen.add(k);
    unique.push(l);
  }
  if (unique.length !== layers.length) {
    layers.splice(0, layers.length, ...unique);
    if (activeKey) {
      const idx = layers.findIndex((l) => dedupKey(l) === activeKey);
      return idx >= 0 ? idx : Math.max(0, Math.min(layers.length - 1, activeLayerIdx));
    }
    return Math.max(0, Math.min(layers.length - 1, activeLayerIdx));
  }
  return activeLayerIdx;
}

export function reconcileBucketPointsOnLayer(
  layer: CivicLayer,
  bucketContractId: string,
  authoritativePoints: CivicPoint[]
): { total: number; added: number; pruned: number } {
  const incomingById = new Map(authoritativePoints.map((p) => [p.pointId, p]));
  const existingIds = new Set<string>();
  let pruned = 0;
  layer.points = layer.points.filter((p) => {
    const ownedByThisBucket =
      p.freenetBucketContractId === bucketContractId ||
      (!p.freenetBucketContractId &&
        p.tags.includes("freenet-p2p") &&
        layer.freenetBucketContractId === bucketContractId);
    if (ownedByThisBucket && !incomingById.has(p.pointId)) {
      pruned += 1;
      return false;
    }
    const auth = incomingById.get(p.pointId);
    if (auth) {
      existingIds.add(p.pointId);
      // Backfill authoritative on-chain fields (e.g. headerCborHex for WeightedAck, bucket binding, media)
      // while preserving local countersigns/disputes/UI labels.
      if (auth.headerCborHex && !p.headerCborHex) p.headerCborHex = auth.headerCborHex;
      if (auth.freenetBucketContractId) p.freenetBucketContractId = auth.freenetBucketContractId;
      if (auth.media.length > 0 && p.media.length === 0) p.media = auth.media;
    }
    return true;
  });

  let added = 0;
  for (const pt of authoritativePoints) {
    if (!existingIds.has(pt.pointId)) {
      layer.points.push(pt);
      added += 1;
    }
  }
  return { total: authoritativePoints.length, added, pruned };
}

export function mergePointsIntoLayer(layer: CivicLayer, incoming: CivicPoint[]): number {
  const existingIds = new Set(layer.points.map((p) => p.pointId));
  let added = 0;
  for (const pt of incoming) {
    if (!existingIds.has(pt.pointId)) {
      layer.points.push(pt);
      existingIds.add(pt.pointId);
      added += 1;
    }
  }
  return added;
}

export function mergeLayerSuccessions(
  layer: CivicLayer,
  incoming: SuccessionProposalItem[]
): void {
  const byClaim = new Map<string, SuccessionProposalItem>();
  for (const ex of layer.successions ?? []) {
    byClaim.set(ex.claimId, { ...ex, ackPks: [...ex.ackPks] });
  }
  for (const s of incoming) {
    const prev = byClaim.get(s.claimId);
    if (!prev) {
      byClaim.set(s.claimId, { ...s, ackPks: [...s.ackPks] });
    } else {
      const mergedAcks = Array.from(new Set([...prev.ackPks, ...s.ackPks]));
      byClaim.set(s.claimId, {
        ...prev,
        ...s,
        source: prev.source === "layer" || s.source === "layer" ? "layer" : "signal",
        ackPks: mergedAcks,
        ackCount: Math.max(prev.ackCount, s.ackCount, mergedAcks.length),
        totalWeight: s.totalWeight ?? prev.totalWeight,
        prevOwnerPk: s.prevOwnerPk ?? prev.prevOwnerPk,
        snapshotCborHex: s.snapshotCborHex ?? prev.snapshotCborHex,
      });
    }
  }
  layer.successions = Array.from(byClaim.values());
}

export function getLayerShardEntries(
  layer: CivicLayer,
  viewportOnly: boolean,
  wasm: GeoLatticeWasm | null,
  getVisibleBounds: () => { minLat: number; maxLat: number; minLon: number; maxLon: number }
): LayerShardEntry[] {
  const out: LayerShardEntry[] = [];
  const seenIds = new Set<string>();
  const combinedMap: Record<
    string,
    { contractId: string; keyHex: string; cell: string; epoch: number; floorQ8?: number; ownerPk?: string }
  > = {
    ...(layer.freenetBuckets ?? {}),
    ...(layer.weightClass === "Heavy" ? layer.freenetTileIndices ?? {} : {}),
  };
  const entries = Object.entries(combinedMap);
  const useViewportFilter = viewportOnly && Boolean(wasm) && entries.length > 8;
  const bounds = useViewportFilter ? getVisibleBounds() : null;

  for (const [shardKey, b] of entries) {
    if (!b?.contractId || seenIds.has(b.contractId)) continue;
    if (useViewportFilter && bounds && wasm && b.cell) {
      try {
        const c = wasm.decodePointCellCenter(b.cell);
        if (
          c.lat < bounds.minLat ||
          c.lat > bounds.maxLat ||
          c.lon < bounds.minLon ||
          c.lon > bounds.maxLon
        ) {
          continue;
        }
      } catch {
        // keep shard if cell decode fails
      }
    }
    seenIds.add(b.contractId);
    out.push({
      shardKey,
      contractId: b.contractId,
      cell: b.cell,
      epoch: b.epoch,
      floorQ8: b.floorQ8,
      ownerPk: b.ownerPk,
    });
  }
  if (out.length === 0 && entries.length > 0) {
    const [shardKey, b] = entries[0];
    if (b?.contractId) {
      seenIds.add(b.contractId);
      out.push({
        shardKey,
        contractId: b.contractId,
        cell: b.cell,
        epoch: b.epoch,
        floorQ8: b.floorQ8,
        ownerPk: b.ownerPk,
      });
    }
  }
  if (layer.freenetBucketContractId && !seenIds.has(layer.freenetBucketContractId)) {
    out.push({ shardKey: "primary", contractId: layer.freenetBucketContractId });
  }
  return out;
}
