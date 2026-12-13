/**
 * OwnerCanary freshness evaluator + refresh helper + Contested Succession status
 * (explicitly surfaces "Successione contestata" when normative passes but
 * client advisory fails — never makes a silent choice).
 */

import { CivicLayer } from "../types/model";
import { GeoLatticeWasm } from "../wasm/bridge";

const DAY = 86_400;

export interface CanaryStatus {
  ageDays: number;
  cadenceDays: number;
  graceDays: number;
  state: "active" | "due_soon" | "expired_abandonment_eligible";
  label: string;
}

export interface RefreshedCanary {
  seq: number;
  declaredTs: number;
  freshnessAnchorHex: string;
}

export function evaluateCanaryStatus(
  layer: CivicLayer,
  nowTs: number,
  graceDays = 30
): CanaryStatus {
  const ageDays = Math.max(0, Math.floor((nowTs - layer.ownerCanaryTs) / DAY));
  if (ageDays > layer.ownerCanaryCadenceDays + graceDays) {
    return {
      ageDays,
      cadenceDays: layer.ownerCanaryCadenceDays,
      graceDays,
      state: "expired_abandonment_eligible",
      label: `Expired (${ageDays}d > ${layer.ownerCanaryCadenceDays}+${graceDays}d) — eligible for succession`,
    };
  }
  if (ageDays >= layer.ownerCanaryCadenceDays) {
    return {
      ageDays,
      cadenceDays: layer.ownerCanaryCadenceDays,
      graceDays,
      state: "due_soon",
      label: `In grace period (${ageDays}d / ${layer.ownerCanaryCadenceDays + graceDays}d window)`,
    };
  }
  return {
    ageDays,
    cadenceDays: layer.ownerCanaryCadenceDays,
    graceDays,
    state: "active",
    label: `Active (${ageDays}d / ${layer.ownerCanaryCadenceDays}d cadence)`,
  };
}

export function refreshOwnerCanary(
  layer: CivicLayer,
  prevSeq: number,
  nowTs: number,
  wasm: GeoLatticeWasm
): RefreshedCanary {
  const nextSeq = prevSeq + 1;
  const anchorInput = Array.from(
    new TextEncoder().encode(`${layer.layerId}:canary:${nextSeq}:${nowTs}:${layer.points.length}`)
  )
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
  const freshnessAnchorHex = wasm.blake3Hex(anchorInput);
  layer.ownerCanaryTs = nowTs;
  return {
    seq: nextSeq,
    declaredTs: nowTs,
    freshnessAnchorHex,
  };
}

export interface SuccessionAuditResult {
  verdict: "passed" | "rejected_normative" | "contested_advisory_failed";
  uiHeadline: string;
  qMin: number;
  alpha: number;
}

export function auditSuccessionQuorum(
  wasm: GeoLatticeWasm,
  normativeWeight: number,
  clientEffectiveWeight: number,
  wActive: number
): SuccessionAuditResult {
  const res = wasm.evaluateQuorum({
    normativeWeight,
    clientEffectiveWeight,
    wActive,
    kind: "succession",
  });
  if (res.verdict === "contested_advisory_failed") {
    return {
      verdict: "contested_advisory_failed",
      uiHeadline: "Contested succession — normative quorum passed but advisory threshold not met",
      qMin: res.q_min,
      alpha: res.alpha,
    };
  }
  if (res.verdict === "passed") {
    return {
      verdict: "passed",
      uiHeadline: "Valid succession (normative + advisory thresholds met)",
      qMin: res.q_min,
      alpha: res.alpha,
    };
  }
  return {
    verdict: "rejected_normative",
    uiHeadline: `Insufficient normative quorum (< Q_succession_min=${res.q_min})`,
    qMin: res.q_min,
    alpha: res.alpha,
  };
}
