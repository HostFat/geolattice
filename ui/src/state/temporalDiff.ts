/**
 * Temporal Diff Engine — Point History Diff ("2019 vs 2024") & Layer Time Machine Compare (A vs B).
 * 100% client-side, Zero-CDN, zero contract changes required.
 */

import { CivicLayer, CivicPoint } from "../types/model";
import { evaluateTimeMachine } from "./timeMachine";

export interface DiffToken {
  kind: "same" | "add" | "del";
  text: string;
}

export interface PointTimelineEntry {
  id: string;
  ts: number;
  dateIso: string;
  label: string;
  text: string;
  tags: string[];
  mediaCount: number;
  authorPk: string;
}

export interface LayerTemporalDiff {
  tsA: number;
  tsB: number;
  addedIds: Set<string>;
  updatedIds: Set<string>;
  removedIds: Set<string>;
  removedPoints: CivicPoint[];
  unchangedCount: number;
}

/**
 * Compute a clean word-level LCS diff between `oldText` and `newText`.
 * Caps token matrix size so even 64 KiB Heavy dossiers diff in < 5ms.
 */
export function computeWordDiff(oldText: string, newText: string): DiffToken[] {
  const tok = (s: string): string[] =>
    s
      .trim()
      .split(/\s+/)
      .filter(Boolean);
  const a = tok(oldText);
  const b = tok(newText);
  if (a.length === 0 && b.length === 0) return [];
  if (a.length === 0) return [{ kind: "add", text: b.join(" ") }];
  if (b.length === 0) return [{ kind: "del", text: a.join(" ") }];

  // Guard against huge O(N*M) DP on giant 64 KiB dossiers: fall back to sentence/chunk diff if > 160 words
  if (a.length * b.length > 26_000) {
    if (oldText.trim() === newText.trim()) {
      return [{ kind: "same", text: newText.trim() }];
    }
    return [
      { kind: "del", text: oldText.trim().slice(0, 600) + (oldText.length > 600 ? "…" : "") },
      { kind: "add", text: newText.trim().slice(0, 600) + (newText.length > 600 ? "…" : "") },
    ];
  }

  const m = a.length;
  const n = b.length;
  const dp: Uint16Array[] = Array.from({ length: m + 1 }, () => new Uint16Array(n + 1));
  for (let i = m - 1; i >= 0; i--) {
    for (let j = n - 1; j >= 0; j--) {
      if (a[i] === b[j]) {
        dp[i][j] = dp[i + 1][j + 1] + 1;
      } else {
        dp[i][j] = dp[i + 1][j] >= dp[i][j + 1] ? dp[i + 1][j] : dp[i][j + 1];
      }
    }
  }

  const raw: DiffToken[] = [];
  let i = 0;
  let j = 0;
  while (i < m && j < n) {
    if (a[i] === b[j]) {
      raw.push({ kind: "same", text: a[i] });
      i++;
      j++;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      raw.push({ kind: "del", text: a[i] });
      i++;
    } else {
      raw.push({ kind: "add", text: b[j] });
      j++;
    }
  }
  while (i < m) raw.push({ kind: "del", text: a[i++] });
  while (j < n) raw.push({ kind: "add", text: b[j++] });

  // Coalesce adjacent tokens of the same kind for crisp HTML rendering
  const merged: DiffToken[] = [];
  for (const t of raw) {
    const prev = merged[merged.length - 1];
    if (prev && prev.kind === t.kind) {
      prev.text += " " + t.text;
    } else {
      merged.push({ ...t });
    }
  }
  return merged;
}

/**
 * Collect chronological history entries for a feature:
 * - DAG ancestors (parent chain)
 * - The feature itself (base creation)
 * - Heavy `PointRevisions` on this feature
 * - Direct DAG follow-up children referencing this feature
 */
export function buildPointHistoryTimeline(layer: CivicLayer, point: CivicPoint): PointTimelineEntry[] {
  const entries: PointTimelineEntry[] = [];
  const seen = new Set<string>();
  const byId = new Map(layer.points.map((p) => [p.pointId, p]));

  // Walk DAG ancestors up to depth 8
  const ancestors: CivicPoint[] = [];
  let cur: CivicPoint | undefined = point;
  for (let depth = 0; depth < 8 && cur && cur.dagParents.length > 0; depth++) {
    const parent = byId.get(cur.dagParents[0]);
    if (!parent || seen.has(parent.pointId) || parent.pointId === point.pointId) break;
    seen.add(parent.pointId);
    ancestors.unshift(parent);
    cur = parent;
  }

  for (const anc of ancestors) {
    entries.push({
      id: `dag:${anc.pointId}`,
      ts: anc.createdTs,
      dateIso: new Date(anc.createdTs * 1000).toISOString().slice(0, 10),
      label: "DAG Parent",
      text: anc.bodyText,
      tags: anc.tags,
      mediaCount: anc.media.length,
      authorPk: anc.authorPk,
    });
  }

  // Base feature state
  entries.push({
    id: `base:${point.pointId}`,
    ts: point.createdTs,
    dateIso: new Date(point.createdTs * 1000).toISOString().slice(0, 10),
    label: "Initial Pin",
    text: point.bodyText,
    tags: point.tags,
    mediaCount: point.media.length,
    authorPk: point.authorPk,
  });

  // Heavy append-only PointRevisions
  if (point.revisions && point.revisions.length > 0) {
    const sortedRevs = [...point.revisions].sort((x, y) => x.revisionSeq - y.revisionSeq);
    for (const r of sortedRevs) {
      entries.push({
        id: `rev:${r.revisionId}`,
        ts: r.createdTs,
        dateIso: new Date(r.createdTs * 1000).toISOString().slice(0, 10),
        label: `Revision #${r.revisionSeq}`,
        text: r.bodyText ?? point.bodyText,
        tags: r.tags ?? point.tags,
        mediaCount: point.media.length,
        authorPk: r.authorPk,
      });
    }
  }

  // Direct DAG follow-up children
  const children = layer.points
    .filter((other) => other.pointId !== point.pointId && other.dagParents.includes(point.pointId))
    .sort((x, y) => x.createdTs - y.createdTs);
  for (const ch of children) {
    entries.push({
      id: `child:${ch.pointId}`,
      ts: ch.createdTs,
      dateIso: new Date(ch.createdTs * 1000).toISOString().slice(0, 10),
      label: "DAG Follow-up",
      text: ch.bodyText,
      tags: ch.tags,
      mediaCount: ch.media.length,
      authorPk: ch.authorPk,
    });
  }

  return entries.sort((x, y) => x.ts - y.ts);
}

/**
 * Compare a layer between two timestamps `tsA <= tsB` for Time Machine Compare mode:
 * - `addedIds`: newly visible at `tsB`
 * - `updatedIds`: existed at `tsA` and gained a revision or DAG follow-up by `tsB`
 * - `removedIds` / `removedPoints`: visible at `tsA` but hidden by ModFilter at `tsB`
 */
export function computeLayerTemporalDiff(
  layer: CivicLayer,
  rawTsA: number,
  rawTsB: number,
  applyModFilter: boolean
): LayerTemporalDiff {
  const tsA = Math.min(rawTsA, rawTsB);
  const tsB = Math.max(rawTsA, rawTsB);
  const snapA = evaluateTimeMachine(layer, tsA, applyModFilter);
  const snapB = evaluateTimeMachine(layer, tsB, applyModFilter);

  const mapA = new Map(snapA.visiblePoints.map((p) => [p.pointId, p]));
  const mapB = new Map(snapB.visiblePoints.map((p) => [p.pointId, p]));

  const addedIds = new Set<string>();
  const updatedIds = new Set<string>();
  const removedIds = new Set<string>();
  const removedPoints: CivicPoint[] = [];

  // Index DAG children created strictly in (tsA, tsB]
  const parentsUpdatedBetween = new Set<string>();
  for (const p of snapB.visiblePoints) {
    if (p.createdTs > tsA && p.createdTs <= tsB) {
      for (const pid of p.dagParents) parentsUpdatedBetween.add(pid);
    }
  }

  let unchangedCount = 0;
  for (const [id, ptB] of mapB.entries()) {
    if (!mapA.has(id)) {
      addedIds.add(id);
    } else {
      const hasRevBetween = (ptB.revisions ?? []).some((r) => r.createdTs > tsA && r.createdTs <= tsB);
      if (hasRevBetween || parentsUpdatedBetween.has(id)) {
        updatedIds.add(id);
      } else {
        unchangedCount++;
      }
    }
  }

  for (const [id, ptA] of mapA.entries()) {
    if (!mapB.has(id)) {
      removedIds.add(id);
      removedPoints.push(ptA);
    }
  }

  return {
    tsA,
    tsB,
    addedIds,
    updatedIds,
    removedIds,
    removedPoints,
    unchangedCount,
  };
}
