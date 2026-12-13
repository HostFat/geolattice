/**
 * Workspace serialization, delegate/ephemeral split, validation, deduplication,
 * and shard reconciliation helpers (extracted from main.ts for clarity & testability).
 *
 * Delegate persistence rule (protects the 128 KiB `user-delegate` slot at 100s–1000s of LDI layers):
 * - Ephemeral LDI layers stay in RAM while browsing until the user explicitly stars/subscribes,
 *   creates/forks, or publishes a point to them.
 * - Unmodified built-in sample layers are re-hydrated from `createInitialLayers()` on boot.
 */

import { CivicLayer, CivicPoint, SuccessionProposalItem } from "../types/model";
import { GeoLatticeWasm } from "../wasm/bridge";

export interface LayerShardEntry {
  shardKey: string;
  contractId: string;
  cell?: string;
  epoch?: number;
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

export function isLayerSubscribedOrOwned(
  layer: CivicLayer,
  identityPk: string | null,
  defaultDemoIds: Set<string>
): boolean {
  if (layer.subscribed === false && !layer.favorite) return false;
  if (layer.subscribed === true || layer.favorite === true) return true;
  if (identityPk && layer.ownerPk === identityPk) return true;
  if (defaultDemoIds.has(layer.layerId)) return false;
  if (layer.discoveredFromLdi) return false;
  // User-created local/forked/published layers default to subscribed unless explicitly unstarred
  return true;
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
      !layer.favorite &&
      !layer.subscribed &&
      !layer.raidPowEpoch &&
      (layer.modEvents?.length ?? 0) <= 3 &&
      (layer.overlayNotes?.length ?? 0) === 0 &&
      (layer.overlayRedactions?.length ?? 0) === 0 &&
      !layer.points.some((p) => p.tags.includes("offline-preview") || p.tags.includes("freenet-p2p"));
    return !isUnmodifiedDemo;
  }
  if (!compactForDelegate) return true;
  // Explicitly unsubscribed on-chain layers don't need to occupy the 128 KiB delegate slot (still discoverable via LDI)
  if (layer.subscribed === false && !layer.favorite && layer.freenetLayerContractId) {
    return false;
  }
  // Ephemeral LDI layers never bloat the 128 KiB delegate slot unless subscribed/owned!
  if (
    layer.discoveredFromLdi &&
    !layer.subscribed &&
    !layer.favorite &&
    (!identityPk || layer.ownerPk !== identityPk)
  ) {
    return false;
  }
  return true;
}

export function buildCompactWorkspacePayload(opts: {
  layers: CivicLayer[];
  activeLayerIdx: number;
  lastSelectedPointId: string | null;
  hiddenLayerIds: Set<string>;
  defaultDemoIds: Set<string>;
  identityPk: string | null;
  compactForDelegate?: boolean;
}): {
  version: 2;
  activeLayerIdx: number;
  activeLayerId: string | null;
  lastSelectedPointId: string | null;
  hiddenLayerIds: string[];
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
      const pqEntries = rest.pqExifEnvelopes ? Object.entries(rest.pqExifEnvelopes) : [];
      const compactPqEnvelopes =
        pqEntries.length > 6 ? Object.fromEntries(pqEntries.slice(-6)) : rest.pqExifEnvelopes;
      compactLayers.push({
        ...rest,
        subscribed: rest.subscribed ?? true,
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
        pqExifEnvelopes: compactPqEnvelopes,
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
    layers: compactLayers,
  };
}

export function deduplicateLayersInPlace(layers: CivicLayer[], activeLayerIdx: number): number {
  const activeId = layers[activeLayerIdx]?.layerId ?? null;
  const seen = new Set<string>();
  const unique: CivicLayer[] = [];
  for (const l of layers) {
    if (seen.has(l.layerId)) continue;
    seen.add(l.layerId);
    unique.push(l);
  }
  if (unique.length !== layers.length) {
    layers.splice(0, layers.length, ...unique);
    if (activeId) {
      const idx = layers.findIndex((l) => l.layerId === activeId);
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
    if (incomingById.has(p.pointId)) {
      existingIds.add(p.pointId);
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
  const combinedMap: Record<string, { contractId: string; keyHex: string; cell: string; epoch: number }> = {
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
    out.push({ shardKey, contractId: b.contractId, cell: b.cell, epoch: b.epoch });
  }
  if (out.length === 0 && entries.length > 0) {
    const [shardKey, b] = entries[0];
    if (b?.contractId) {
      seenIds.add(b.contractId);
      out.push({ shardKey, contractId: b.contractId, cell: b.cell, epoch: b.epoch });
    }
  }
  if (layer.freenetBucketContractId && !seenIds.has(layer.freenetBucketContractId)) {
    out.push({ shardKey: "primary", contractId: layer.freenetBucketContractId });
  }
  return out;
}
