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

import { CivicLayer } from "../types/model";
import { GeoLatticeWasm } from "../wasm/bridge";

export type LdiBucket = "Active" | "Evergreen" | "New";
export type PresidioStatus = "Normal" | "Quarantined" | "Frozen";
export type PowSignalStatus = "Normal" | "Contested" | "Deboosted";
export type VitalityKind = "LayerVote" | "PointStillValid" | "FavoritePing";

export const BASE_CONTEST_FLOOR_UNITS = 6;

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

export function evaluatePowSignalStatus(layer: CivicLayer): PowSignalStatus {
  const s = layer.powSignal;
  if (!s) return "Normal";
  const curExceeds = s.deboostUnits >= BASE_CONTEST_FLOOR_UNITS && s.deboostUnits >= s.defendUnits * 2;
  const prevExceeds = s.prevDeboostUnits >= BASE_CONTEST_FLOOR_UNITS && s.prevDeboostUnits >= s.prevDefendUnits * 2;
  if (curExceeds && prevExceeds) return "Deboosted";
  if (curExceeds || prevExceeds) return "Contested";
  return "Normal";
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
  nowTs: number
): { nonce: number; workUnits: number; status: PowSignalStatus; elapsedMs: number } {
  ensureLayerGovDefaults(layer, nowTs);
  const epoch72h = Math.floor(nowTs / (72 * 3600));
  const payload = `geolattice:pow-signal:v1:${layer.layerId}:${epoch72h}:${direction}:${nowTs}`;
  const challengeHex = wasm.blake3Hex(utf8ToHex(payload));
  const t0 = performance.now();
  const res = wasm.powSolveStep(challengeHex, 12 * 256, 0, 250_000);
  const elapsedMs = performance.now() - t0;
  const workUnits = 2; // equivalent to 19-bit click (2 work units)

  if (direction === "Deboost") layer.powSignal!.deboostUnits += workUnits;
  else layer.powSignal!.defendUnits += workUnits;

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
