/**
 * Create a brand-new GeoLattice layer from scratch using the real Rust WASM
 * `layerTargetQ8` curve (`max(curve(area), floor(tier))`) and BLAKE3 PoW solver.
 */

import { CivicLayer, Coord, LayerTopic } from "../types/model";
import { GeoLatticeWasm } from "../wasm/bridge";

export interface CreateLayerInput {
  name: string;
  description: string;
  topic?: LayerTopic;
  weightClass: "Light" | "Heavy";
  ldiTier: 0 | 1 | 2 | 3; // 0=Global, 1=Res0, 2=Res1, 3=Res2
  areaKm2: number;
  center: Coord;
  nowTs: number;
  previewPowTargetQ8?: number;
}

export interface CreatedLayerResult {
  layer: CivicLayer;
  frozenNetworkTargetBits: number;
  frozenNetworkTargetQ8: number;
  previewPowNonce: number;
  previewPowVerified: boolean;
  elapsedMs: number;
}

export function defaultZoomForTier(tier: 0 | 1 | 2 | 3, areaKm2: number): number {
  if (tier === 0) return 2.6;
  if (tier === 1) return 4.2;
  if (tier === 2) return 6.4;
  return areaKm2 <= 25 ? 12.2 : 10.6;
}

export async function createNewLayer(
  input: CreateLayerInput,
  wasm: GeoLatticeWasm,
  onProgress?: (checked: number) => void
): Promise<CreatedLayerResult> {
  const name = input.name.trim();
  if (!name) {
    throw new Error("Layer name is required");
  }
  const areaKm2 = Math.max(1, Math.min(510_000_000, Math.round(input.areaKm2 || 10)));
  const t0 = performance.now();

  const target = wasm.layerTargetQ8(areaKm2 * 100, input.ldiTier);

  const seedPayload = `geolattice:layer-genesis:v1:${name}:${input.weightClass}:${input.ldiTier}:${areaKm2}:${input.center.lat.toFixed(5)}:${input.center.lon.toFixed(5)}:${input.nowTs}`;
  const seedHex = Array.from(new TextEncoder().encode(seedPayload))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
  const layerId = wasm.blake3Hex(seedHex);

  // Solve a responsive BLAKE3 proof in-browser (11 bits default in offline preview;
  // frozen v1.0 network target is recorded and shown to the user).
  const previewQ8 = input.previewPowTargetQ8 ?? 11 * 256;
  let startNonce = 0;
  let totalChecked = 0;
  let nonce = 0;
  let found = false;

  while (totalChecked < 1_000_000) {
    const step = wasm.powSolveStep(layerId, previewQ8, startNonce, 8_192);
    totalChecked += step.checked;
    onProgress?.(totalChecked);
    if (step.found && step.nonce !== undefined) {
      nonce = step.nonce;
      found = true;
      break;
    }
    startNonce = step.next_nonce ?? startNonce + 8_192;
    await new Promise((r) => setTimeout(r, 0));
  }
  if (!found) {
    throw new Error("Layer creation PoW did not finish within local iteration budget");
  }
  const verified = wasm.powVerify(layerId, nonce, previewQ8);

  const layer: CivicLayer = {
    layerId,
    name,
    description:
      input.description.trim() ||
      `${input.weightClass} layer created locally (${areaKm2.toLocaleString("en-US")} km²).`,
    ...(input.topic ? { topic: input.topic } : {}),
    weightClass: input.weightClass,
    ldiTier: input.ldiTier,
    areaKm2,
    pointPowFloorQ8: 17 * 256,
    ownerPk: "dd11223344556677889900aabbccddeeff0011223344556677889900aabbccdd",
    ownerCanaryTs: input.nowTs,
    ownerCanaryCadenceDays: 14,
    parentSnapshotTips: [],
    recentArrivals: 1,
    center: { ...input.center },
    defaultZoom: defaultZoomForTier(input.ldiTier, areaKm2),
    points: [],
    modEvents: [],
  };

  return {
    layer,
    frozenNetworkTargetBits: target.bits,
    frozenNetworkTargetQ8: target.target_q8,
    previewPowNonce: nonce,
    previewPowVerified: verified,
    elapsedMs: Math.round((performance.now() - t0) * 10) / 10,
  };
}
