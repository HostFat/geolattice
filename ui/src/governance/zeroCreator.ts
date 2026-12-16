/**
 * Zero-Creator-Power Governance & Evergreen LDI Discovery Helpers (Fora-inspired).
 *
 * Replaces any global platform-creator moderation authority with:
 * - LDI Multi-Bucket classification (`Active` / `Evergreen` / `New`) + PoW Vitality Pings
 * - Per-layer Presidio Epochs (auto-quarantine + hard upload freeze) & Physical Media Retirement
 * - Per-layer Raid Mode PoW elevation
 * - Community Soft Moderation Overlays (partial text redaction + ModNote + opt-in media blocklist)
 * - 72-hour epoch PowSignal (`Deboost` / `Defend`) 2-epoch limbo evaluation
 * - Portable Layer Snapshot export/import (`.geolattice.json`)
 */

import { CivicLayer, ContentRating, ExplorerGovernancePrefs, PowSignalEpochEntry } from "../types/model";
import { GeoLatticeWasm } from "../wasm/bridge";

export type LdiBucket = "Active" | "Evergreen" | "New";
export type PresidioStatus = "Normal" | "Quarantined" | "Frozen";
export type PowSignalStatus = "Normal" | "Contested" | "Deboosted";
export type VitalityKind = "LayerVote" | "PointStillValid" | "FavoritePing";

export const BASE_CONTEST_FLOOR_UNITS = 6;
/** 4-epoch exponential decay weights `[E, E-1, E-2, E-3]` divided by 8 (Fora `pow-signal-core`). */
export const EPOCH_DECAY_WEIGHTS = [8, 4, 2, 1] as const;
export const EPOCH_DECAY_DENOM = 8;

export const DEFAULT_EXPLORER_GOV_PREFS: ExplorerGovernancePrefs = {
  showDeboosted: false,
  creatorCapEnabled: true,
  creatorCapMax: 2,
  showNsfw: false,
  autoFavoritePing: true,
  btcAnchoredOnly: false,
};

export function sanitizeContentRating(raw: unknown): ContentRating {
  if (raw === "Spicy" || raw === "NSFW") return raw;
  return "General";
}

export function sanitizeExplorerGovPrefs(raw: unknown): ExplorerGovernancePrefs {
  if (!raw || typeof raw !== "object") return { ...DEFAULT_EXPLORER_GOV_PREFS };
  const o = raw as Record<string, unknown>;
  const cap = typeof o.creatorCapMax === "number" && Number.isFinite(o.creatorCapMax)
    ? Math.max(1, Math.min(10, Math.round(o.creatorCapMax)))
    : DEFAULT_EXPLORER_GOV_PREFS.creatorCapMax;
  return {
    showDeboosted: o.showDeboosted === true,
    creatorCapEnabled: o.creatorCapEnabled !== false,
    creatorCapMax: cap,
    showNsfw: o.showNsfw === true,
    autoFavoritePing: o.autoFavoritePing !== false,
    btcAnchoredOnly: o.btcAnchoredOnly === true,
  };
}

export function signalWorkUnitsForBits(powBits: number): number {
  const clamped = Math.max(18, Math.min(30, Math.floor(powBits)));
  return 1 << (clamped - 18);
}

export interface PowSignalEvaluation {
  status: PowSignalStatus;
  threshold: number;
  weightedDeboost: number;
  weightedDefend: number;
  consecutiveContestedEpochs: number;
  epochCount: number;
  epochs: Array<{ epoch72h: number; deboost: number; defend: number; contested: boolean }>;
}

export function ensureLayerGovDefaults(layer: CivicLayer, nowTs: number): void {
  if (!layer.vitality) {
    const baseConfirmations = layer.points.reduce((acc, p) => acc + (p.stillValidCount ?? p.countersigns), 0);
    layer.vitality = {
      layerVotes: Math.max(2, Math.floor(layer.points.length / 2)),
      pointConfirmations: baseConfirmations,
      favoritePings: layer.favorite ? 1 : 0,
      lastPingTs: nowTs,
    };
  }
  if (!layer.presidio) {
    const mediaCount = layer.points.reduce((acc, p) => acc + p.media.length, 0);
    layer.presidio = {
      epoch: 1,
      mediaInEpoch: mediaCount,
      quarantineAfter: layer.weightClass === "Heavy" ? 2 : 5,
      freezeAfter: layer.weightClass === "Heavy" ? 4 : 10,
      safetyModQuorum: 1,
    };
  }
  if (!layer.retiredMediaHashes) layer.retiredMediaHashes = [];
  if (!layer.overlayRedactions) layer.overlayRedactions = [];
  if (!layer.overlayNotes) layer.overlayNotes = [];
  if (!layer.powSignal) {
    layer.powSignal = {
      deboostUnits: 0,
      defendUnits: 0,
      prevDeboostUnits: 0,
      prevDefendUnits: 0,
    };
  }
}

export function computeEvergreenVitality(layer: CivicLayer): number {
  const v = layer.vitality;
  if (!v) return 0;
  return v.layerVotes * 2 + v.pointConfirmations * 3 + v.favoritePings;
}

export function classifyLayerBuckets(layer: CivicLayer, nowTs: number): LdiBucket[] {
  const DAY = 86_400;
  const buckets: LdiBucket[] = [];
  const latestEdit = layer.points.reduce((mx, p) => Math.max(mx, p.createdTs), 0);
  const oldestEdit = layer.points.reduce((mn, p) => Math.min(mn, p.createdTs), Number.MAX_SAFE_INTEGER);
  const vitality = computeEvergreenVitality(layer);

  if (latestEdit > 0 && nowTs - latestEdit <= 30 * DAY) {
    buckets.push("Active");
  }
  if (vitality >= 6 || layer.favorite) {
    buckets.push("Evergreen");
  }
  if (layer.points.length <= 2 || (oldestEdit !== Number.MAX_SAFE_INTEGER && nowTs - oldestEdit <= 14 * DAY)) {
    buckets.push("New");
  }
  if (buckets.length === 0) buckets.push("Evergreen");
  return buckets;
}

export function evaluatePresidioStatus(layer: CivicLayer): PresidioStatus {
  const p = layer.presidio;
  if (!p) return "Normal";
  if (p.mediaInEpoch >= p.freezeAfter) return "Frozen";
  if (p.mediaInEpoch >= p.quarantineAfter) return "Quarantined";
  return "Normal";
}

function readEpochUnits(
  e: PowSignalEpochEntry,
  btcAnchoredOnly: boolean
): { deboost: number; defend: number } {
  if (btcAnchoredOnly) {
    return {
      deboost: Math.max(0, e.btcAnchoredDeboostUnits ?? 0),
      defend: Math.max(0, e.btcAnchoredDefendUnits ?? 0),
    };
  }
  return {
    deboost: Math.max(0, e.deboostUnits),
    defend: Math.max(0, e.defendUnits),
  };
}

/**
 * Target activity mass (Fora adaptive contest floor): derived ONLY from community
 * endorsements (`layerVotes` + `favoritePings`), NEVER from raw point count (so a spammer
 * cannot inflate their own defense threshold by stuffing spam pins!).
 */
export function computeTargetActivityMass(layer: CivicLayer): number {
  const v = layer.vitality;
  if (!v) return 0;
  const communitySignals = Math.max(0, v.layerVotes + v.favoritePings - 3);
  return Math.min(24, Math.floor(communitySignals * 1.5));
}

/**
 * Computes the network-wide median of positive weighted deboost scores across layers
 * so Moore's-law hardware inflation or blanket network spam raises the contest bar.
 */
export function computeNetworkMedianDeboost(
  layers: CivicLayer[],
  btcAnchoredOnly = false
): number {
  const positives: number[] = [];
  for (const l of layers) {
    const s = l.powSignal;
    if (!s) continue;
    let wDeb = 0;
    if (s.epochSeries && s.epochSeries.length > 0) {
      for (let i = 0; i < Math.min(4, s.epochSeries.length); i++) {
        const { deboost } = readEpochUnits(s.epochSeries[i], btcAnchoredOnly);
        wDeb += (deboost * EPOCH_DECAY_WEIGHTS[i]) / EPOCH_DECAY_DENOM;
      }
    } else if (!btcAnchoredOnly) {
      wDeb = s.deboostUnits + s.prevDeboostUnits * 0.5;
    }
    if (wDeb > 0) positives.push(wDeb);
  }
  if (positives.length === 0) return 0;
  positives.sort((a, b) => a - b);
  const mid = Math.floor(positives.length / 2);
  return positives.length % 2 === 1
    ? positives[mid]
    : (positives[mid - 1] + positives[mid]) / 2;
}

/**
 * Full Fora-pattern 4-epoch PowSignal evaluation:
 * - Adaptive threshold: `max(6, networkMedianDeboost / 2, targetActivityMass)`
 * - Asymmetric defense: contested only when `deboost >= threshold && deboost > 2 * defend`
 * - Anti-ambush limbo: `Deboosted` requires 3 consecutive contested 72h epochs (`E-2, E-1, E`)
 *   when 4-epoch series data is available (or 2 consecutive legacy epochs when offline/simulated).
 */
export function evaluatePowSignalDetailed(
  layer: CivicLayer,
  opts?: { networkMedianDeboost?: number; btcAnchoredOnly?: boolean }
): PowSignalEvaluation {
  const s = layer.powSignal;
  const btcAnchoredOnly = opts?.btcAnchoredOnly === true;
  const medianHalf = Math.floor((opts?.networkMedianDeboost ?? 0) / 2);
  const activityMass = computeTargetActivityMass(layer);
  const threshold = Math.max(BASE_CONTEST_FLOOR_UNITS, medianHalf, activityMass);

  if (!s) {
    return {
      status: "Normal",
      threshold,
      weightedDeboost: 0,
      weightedDefend: 0,
      consecutiveContestedEpochs: 0,
      epochCount: 0,
      epochs: [],
    };
  }

  if (s.epochSeries && s.epochSeries.length > 0) {
    const slice = s.epochSeries.slice(0, 4);
    let weightedDeboost = 0;
    let weightedDefend = 0;
    const epochs = slice.map((ep, idx) => {
      const { deboost, defend } = readEpochUnits(ep, btcAnchoredOnly);
      weightedDeboost += (deboost * EPOCH_DECAY_WEIGHTS[idx]) / EPOCH_DECAY_DENOM;
      weightedDefend += (defend * EPOCH_DECAY_WEIGHTS[idx]) / EPOCH_DECAY_DENOM;
      const contested = deboost >= threshold && deboost > defend * 2;
      return { epoch72h: ep.epoch72h, deboost, defend, contested };
    });

    let consecutive = 0;
    for (let i = 0; i < Math.min(3, epochs.length); i++) {
      if (epochs[i].contested) consecutive++;
      else break;
    }

    const weightedContested =
      weightedDeboost >= threshold && weightedDeboost > weightedDefend * 2;
    let status: PowSignalStatus = "Normal";
    if (epochs.length >= 3 && epochs[0].contested && epochs[1].contested && epochs[2].contested) {
      status = "Deboosted";
    } else if (epochs[0].contested || weightedContested || epochs.some((e) => e.contested)) {
      status = "Contested";
    }

    return {
      status,
      threshold,
      weightedDeboost: Math.round(weightedDeboost * 10) / 10,
      weightedDefend: Math.round(weightedDefend * 10) / 10,
      consecutiveContestedEpochs: consecutive,
      epochCount: epochs.length,
      epochs,
    };
  }

  // Legacy / offline fallback (2 fields: current + prev)
  if (btcAnchoredOnly) {
    return {
      status: "Normal",
      threshold,
      weightedDeboost: 0,
      weightedDefend: 0,
      consecutiveContestedEpochs: 0,
      epochCount: 0,
      epochs: [],
    };
  }
  const curExceeds = s.deboostUnits >= threshold && s.deboostUnits > s.defendUnits * 2;
  const prevExceeds = s.prevDeboostUnits >= threshold && s.prevDeboostUnits > s.prevDefendUnits * 2;
  const status: PowSignalStatus =
    curExceeds && prevExceeds ? "Deboosted" : curExceeds || prevExceeds ? "Contested" : "Normal";
  return {
    status,
    threshold,
    weightedDeboost: Math.round((s.deboostUnits + s.prevDeboostUnits * 0.5) * 10) / 10,
    weightedDefend: Math.round((s.defendUnits + s.prevDefendUnits * 0.5) * 10) / 10,
    consecutiveContestedEpochs: curExceeds ? (prevExceeds ? 2 : 1) : 0,
    epochCount: 2,
    epochs: [
      { epoch72h: 0, deboost: s.deboostUnits, defend: s.defendUnits, contested: curExceeds },
      { epoch72h: 0, deboost: s.prevDeboostUnits, defend: s.prevDefendUnits, contested: prevExceeds },
    ],
  };
}

export function evaluatePowSignalStatus(
  layer: CivicLayer,
  opts?: { networkMedianDeboost?: number; btcAnchoredOnly?: boolean }
): PowSignalStatus {
  return evaluatePowSignalDetailed(layer, opts).status;
}

export function applyOverlayRedactions(
  text: string,
  layer: CivicLayer,
  pointId: string
): { text: string; redactedCount: number } {
  const rules = (layer.overlayRedactions ?? []).filter((r) => r.pointId === pointId);
  if (rules.length === 0) return { text, redactedCount: 0 };
  let out = text;
  let count = 0;
  for (const r of rules) {
    for (const phrase of r.phrases) {
      if (!phrase) continue;
      if (out.includes(phrase)) {
        out = out.split(phrase).join("[redacted]");
        count++;
      }
    }
  }
  return { text: out, redactedCount: count };
}

function utf8ToHex(text: string): string {
  const bytes = new TextEncoder().encode(text);
  let out = "";
  for (let i = 0; i < bytes.length; i++) out += bytes[i].toString(16).padStart(2, "0");
  return out;
}

export function solveVitalityPingPow(
  wasm: GeoLatticeWasm,
  layer: CivicLayer,
  kind: VitalityKind,
  nowTs: number,
  pointId?: string
): { nonce: number; targetQ8: number; elapsedMs: number; vitalityScore: number } {
  ensureLayerGovDefaults(layer, nowTs);
  // Keep browser interactive PoW snappy (12 bits demo-scaled; on-chain contract floor 16-17 bits)
  const targetQ8 = kind === "FavoritePing" ? 10 * 256 : 12 * 256;
  const epoch72h = Math.floor(nowTs / (72 * 3600));
  const payload = `geolattice:vitality-ping:v1:${layer.layerId}:${epoch72h}:${kind}:${pointId ?? ""}:${nowTs}`;
  const challengeHex = wasm.blake3Hex(utf8ToHex(payload));
  const t0 = performance.now();
  const res = wasm.powSolveStep(challengeHex, targetQ8, 0, 250_000);
  const elapsedMs = performance.now() - t0;

  if (kind === "LayerVote") layer.vitality!.layerVotes += 1;
  else if (kind === "PointStillValid") {
    layer.vitality!.pointConfirmations += 1;
    if (pointId) {
      const pt = layer.points.find((p) => p.pointId === pointId);
      if (pt) pt.stillValidCount = (pt.stillValidCount ?? pt.countersigns) + 1;
    }
  } else if (kind === "FavoritePing") {
    layer.vitality!.favoritePings += 1;
  }
  layer.vitality!.lastPingTs = nowTs;

  return {
    nonce: res.nonce ?? 0,
    targetQ8,
    elapsedMs,
    vitalityScore: computeEvergreenVitality(layer),
  };
}

export function submitPowSignalBallot(
  wasm: GeoLatticeWasm,
  layer: CivicLayer,
  direction: "Deboost" | "Defend",
  nowTs: number,
  powBits = 19
): { nonce: number; workUnits: number; status: PowSignalStatus; elapsedMs: number } {
  ensureLayerGovDefaults(layer, nowTs);
  const clampedBits = Math.max(18, Math.min(24, Math.floor(powBits)));
  const epoch72h = Math.floor(nowTs / (72 * 3600));
  const payload = `geolattice:pow-signal:v1:${layer.layerId}:${epoch72h}:${direction}:${clampedBits}:${nowTs}`;
  const challengeHex = wasm.blake3Hex(utf8ToHex(payload));
  const t0 = performance.now();
  // Offline preview scales demo work gently (12..14 bits) while crediting exact selected work units
  const demoBits = Math.min(14, 12 + Math.floor((clampedBits - 18) / 2));
  const res = wasm.powSolveStep(challengeHex, demoBits * 256, 0, 500_000);
  const elapsedMs = performance.now() - t0;
  const workUnits = signalWorkUnitsForBits(clampedBits);

  if (direction === "Deboost") layer.powSignal!.deboostUnits += workUnits;
  else layer.powSignal!.defendUnits += workUnits;
  if (layer.powSignal!.epochSeries && layer.powSignal!.epochSeries.length > 0) {
    if (layer.powSignal!.epochSeries[0].epoch72h !== epoch72h) {
      layer.powSignal!.epochSeries.unshift({
        epoch72h,
        deboostUnits: 0,
        defendUnits: 0,
      });
      if (layer.powSignal!.epochSeries.length > 4) {
        layer.powSignal!.epochSeries.length = 4;
      }
    }
    if (direction === "Deboost") layer.powSignal!.epochSeries[0].deboostUnits += workUnits;
    else layer.powSignal!.epochSeries[0].defendUnits += workUnits;
  }

  return {
    nonce: res.nonce ?? 0,
    workUnits,
    status: evaluatePowSignalStatus(layer),
    elapsedMs,
  };
}

export function exportLayerSnapshotJson(layer: CivicLayer): string {
  return JSON.stringify(
    {
      format: "geolattice-layer-snapshot-v1",
      exportedAt: new Date().toISOString(),
      layer,
    },
    null,
    2
  );
}
