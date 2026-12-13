/**
 * Deterministic Time Machine + ModFilter replay engine.
 *
 * Rules (SPEC-v1.0 §2.6):
 * 1. Points with `createdTs > cutoffTs` do not exist yet at `cutoffTs`.
 * 2. When `applyModFilter` is enabled, `Hide` and `Unhide` events with
 *    `declaredTs <= cutoffTs` are replayed in `(declaredTs, rev)` order.
 * 3. `PermanentIllegalMedia` entries are NEVER rewound or bypassed by the
 *    Time Machine or user ModFilter toggle: any matching media hash is
 *    permanently stripped/blocked across ALL timestamps.
 */

import { CivicLayer, CivicPoint, ModFilterEventItem } from "../types/model";

export interface TimeMachineSnapshot {
  cutoffTs: number;
  visiblePoints: CivicPoint[];
  hiddenPointIds: Set<string>;
  permanentBlockedMedia: Set<string>;
  totalExistingAtCutoff: number;
  appliedModEvents: number;
}

export function evaluateTimeMachine(
  layer: CivicLayer,
  cutoffTs: number,
  applyModFilter: boolean
): TimeMachineSnapshot {
  // Permanent illegal media denylist is ALWAYS active across all timestamps!
  const permanentBlockedMedia = new Set<string>();
  for (const ev of layer.modEvents) {
    if (ev.action === "PermanentIllegalMedia" && ev.targetMediaHash) {
      permanentBlockedMedia.add(ev.targetMediaHash);
    }
  }

  // Replay Hide/Unhide chronologically up to cutoffTs.
  const hiddenPointIds = new Set<string>();
  let appliedModEvents = 0;
  if (applyModFilter) {
    const ordered: ModFilterEventItem[] = [...layer.modEvents]
      .filter((e) => e.action !== "PermanentIllegalMedia" && e.declaredTs <= cutoffTs)
      .sort((a, b) => (a.declaredTs !== b.declaredTs ? a.declaredTs - b.declaredTs : a.rev - b.rev));
    for (const ev of ordered) {
      appliedModEvents++;
      if (ev.action === "Hide") {
        hiddenPointIds.add(ev.targetPointId);
      } else if (ev.action === "Unhide") {
        hiddenPointIds.delete(ev.targetPointId);
      }
    }
  }

  const existing = layer.points.filter((p) => p.createdTs <= cutoffTs);
  const visiblePoints: CivicPoint[] = [];
  for (const pt of existing) {
    if (hiddenPointIds.has(pt.pointId)) continue;
    // Strip any permanently illegal media attachment even if point itself remains visible.
    const cleanMedia = pt.media.filter((m) => !permanentBlockedMedia.has(m.blobHash));
    visiblePoints.push(cleanMedia.length === pt.media.length ? pt : { ...pt, media: cleanMedia });
  }

  return {
    cutoffTs,
    visiblePoints,
    hiddenPointIds,
    permanentBlockedMedia,
    totalExistingAtCutoff: existing.length,
    appliedModEvents,
  };
}
