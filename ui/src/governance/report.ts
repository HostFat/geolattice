/**
 * Resumable BLAKE3 PoW Report composer (`SignalRecord(Report)`).
 * Solves PoW in non-blocking chunks via `wasm.powSolveStep` so mobile UIs
 * always display live progress and never freeze the main thread.
 */

import { GeoLatticeWasm } from "../wasm/bridge";

export interface PowReportRecord {
  targetPointId: string;
  reasonCode: number;
  reasonLabel: string;
  challengeHex: string;
  targetQ8: number;
  nonce: number;
  verified: boolean;
  attempts: number;
  elapsedMs: number;
}

export async function solvePowReport(
  wasm: GeoLatticeWasm,
  input: {
    layerId: string;
    targetPointId: string;
    reasonCode: number;
    reasonLabel: string;
    targetQ8: number;
    chunkIters?: number;
    onProgress?: (checked: number) => void;
  }
): Promise<PowReportRecord> {
  const t0 = performance.now();
  const payloadHex = Array.from(
    new TextEncoder().encode(
      `geolattice:report:${input.layerId}:${input.targetPointId}:${input.reasonCode}:${input.reasonLabel}`
    )
  )
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
  const challengeHex = wasm.blake3Hex(payloadHex);

  const chunk = input.chunkIters ?? 8_192;
  let startNonce = 0;
  let totalChecked = 0;

  while (totalChecked < 2_000_000) {
    const step = wasm.powSolveStep(challengeHex, input.targetQ8, startNonce, chunk);
    totalChecked += step.checked;
    input.onProgress?.(totalChecked);
    if (step.found && step.nonce !== undefined) {
      const verified = wasm.powVerify(challengeHex, step.nonce, input.targetQ8);
      return {
        targetPointId: input.targetPointId,
        reasonCode: input.reasonCode,
        reasonLabel: input.reasonLabel,
        challengeHex,
        targetQ8: input.targetQ8,
        nonce: step.nonce,
        verified,
        attempts: totalChecked,
        elapsedMs: Math.round((performance.now() - t0) * 10) / 10,
      };
    }
    startNonce = step.next_nonce ?? startNonce + chunk;
    // Yield to browser paint loop between chunks
    await new Promise((r) => setTimeout(r, 0));
  }
  throw new Error("PoW Report did not finish within iteration budget");
}
