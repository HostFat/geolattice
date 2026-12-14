/**
 * Fast client-side Map Filter engine for filtering rendered CivicPoints by
 * category (`vocabCode`), provenance tier, hashtag (`#tag`), or media presence.
 */

import { CivicPoint } from "../types/model";

export interface MapFilterState {
  vocabCode: number | "all";
  provenance: number | "all";
  tagQuery: string;
  mediaOnly: boolean;
}

export function createDefaultMapFilter(): MapFilterState {
  return {
    vocabCode: "all",
    provenance: "all",
    tagQuery: "",
    mediaOnly: false,
  };
}

export function isMapFilterActive(f: MapFilterState): boolean {
  return (
    f.vocabCode !== "all" ||
    f.provenance !== "all" ||
    f.tagQuery.trim().length > 0 ||
    f.mediaOnly
  );
}

export function filterVisiblePoints(points: CivicPoint[], f: MapFilterState): CivicPoint[] {
  if (!isMapFilterActive(f)) return points;
  const tagTerm = f.tagQuery.trim().replace(/^#/, "").toLowerCase();
  return points.filter((p) => {
    if (f.vocabCode !== "all" && p.vocabCode !== f.vocabCode) return false;
    if (f.provenance !== "all" && p.provenance !== f.provenance) return false;
    if (f.mediaOnly && (!p.media || p.media.length === 0)) return false;
    if (tagTerm) {
      const inTags = p.tags.some((t) => t.toLowerCase().includes(tagTerm));
      const inBody = p.bodyText.toLowerCase().includes(tagTerm);
      if (!inTags && !inBody) return false;
    }
    return true;
  });
}
