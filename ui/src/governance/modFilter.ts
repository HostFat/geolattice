/**
 * ModFilter Composer — appends deterministic signed `Hide`, `Unhide`, and
 * `PermanentIllegalMedia` events to a layer's `ModFilterContract` log.
 */

import { CivicLayer, ModAction, ModFilterEventItem } from "../types/model";

export interface ComposeModEventInput {
  action: ModAction;
  targetPointId: string;
  targetMediaHash?: string;
  reason: string;
  declaredTs: number;
}

export function appendModFilterEvent(
  layer: CivicLayer,
  input: ComposeModEventInput
): ModFilterEventItem {
  if (!input.targetPointId.trim()) {
    throw new Error("targetPointId is required");
  }
  if (input.action === "PermanentIllegalMedia" && !input.targetMediaHash?.trim()) {
    throw new Error("PermanentIllegalMedia requires an explicit targetMediaHash");
  }
  const maxRev = layer.modEvents.reduce((m, e) => Math.max(m, e.rev), 0);
  const ev: ModFilterEventItem = {
    rev: maxRev + 1,
    declaredTs: input.declaredTs,
    authorityPk: layer.ownerPk,
    targetPointId: input.targetPointId.trim(),
    targetMediaHash: input.targetMediaHash?.trim() || undefined,
    action: input.action,
    reason: input.reason.trim() || "ModFilter action",
  };
  layer.modEvents.push(ev);
  return ev;
}
