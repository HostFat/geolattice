/**
 * Local browser persistence for GeoLattice layers, points, ModFilter logs,
 * forks, and OwnerCanary refreshes so edits survive page reloads offline.
 */

import { PersistedGpsPrefs, sanitizePersistedGpsPrefs } from "../geo/gps";
import { sanitizeExplorerGovPrefs } from "../governance/zeroCreator";
import { PersistedTierCPackRef } from "../map/tierCPacks";
import { CivicLayer, ExplorerGovernancePrefs } from "../types/model";

const STORAGE_KEY = "geolattice:v2:workspace";

interface PersistedWorkspace {
  version: 1;
  activeLayerIdx: number;
  hiddenLayerIds?: string[];
  gpsPrefs?: PersistedGpsPrefs;
  advancedMode?: boolean;
  overlayLayerIds?: string[];
  tierCPacks?: PersistedTierCPackRef[];
  seenMapContextHint?: boolean;
  explorerGovPrefs?: ExplorerGovernancePrefs;
  layers: CivicLayer[];
}

export function loadPersistedWorkspace(
  fallbackLayers: () => CivicLayer[]
): {
  layers: CivicLayer[];
  activeLayerIdx: number;
  hiddenLayerIds: string[];
  gpsPrefs: PersistedGpsPrefs | null;
  advancedMode: boolean;
  overlayLayerIds: string[];
  tierCPacks: PersistedTierCPackRef[];
  seenMapContextHint: boolean;
  explorerGovPrefs: ExplorerGovernancePrefs | null;
  fromStorage: boolean;
} {
  try {
    if (typeof window === "undefined" || !window.localStorage) {
      return {
        layers: fallbackLayers(),
        activeLayerIdx: 0,
        hiddenLayerIds: [],
        gpsPrefs: null,
        advancedMode: false,
        overlayLayerIds: [],
        tierCPacks: [],
        seenMapContextHint: false,
        explorerGovPrefs: null,
        fromStorage: false,
      };
    }
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) {
      return {
        layers: fallbackLayers(),
        activeLayerIdx: 0,
        hiddenLayerIds: [],
        gpsPrefs: null,
        advancedMode: false,
        overlayLayerIds: [],
        tierCPacks: [],
        seenMapContextHint: false,
        explorerGovPrefs: null,
        fromStorage: false,
      };
    }
    const parsed = JSON.parse(raw) as Partial<PersistedWorkspace>;
    if (parsed.version !== 1 || !Array.isArray(parsed.layers) || parsed.layers.length === 0) {
      return {
        layers: fallbackLayers(),
        activeLayerIdx: 0,
        hiddenLayerIds: [],
        gpsPrefs: null,
        advancedMode: false,
        overlayLayerIds: [],
        tierCPacks: [],
        seenMapContextHint: false,
        explorerGovPrefs: null,
        fromStorage: false,
      };
    }
    const idx =
      typeof parsed.activeLayerIdx === "number" &&
      parsed.activeLayerIdx >= 0 &&
      parsed.activeLayerIdx < parsed.layers.length
        ? parsed.activeLayerIdx
        : 0;
    const hiddenLayerIds = Array.isArray(parsed.hiddenLayerIds)
      ? parsed.hiddenLayerIds.filter((x): x is string => typeof x === "string" && x.length > 0)
      : [];
    const gpsPrefs = sanitizePersistedGpsPrefs(parsed.gpsPrefs);
    const advancedMode = parsed.advancedMode === true;
    const seenMapContextHint = parsed.seenMapContextHint === true;
    const overlayLayerIds = Array.isArray(parsed.overlayLayerIds)
      ? parsed.overlayLayerIds.filter((x): x is string => typeof x === "string" && x.length > 0).slice(0, 3)
      : [];
    const tierCPacks = Array.isArray(parsed.tierCPacks)
      ? parsed.tierCPacks.filter((x): x is PersistedTierCPackRef => Boolean(x && typeof x.id === "string"))
      : [];
    const explorerGovPrefs = parsed.explorerGovPrefs ? sanitizeExplorerGovPrefs(parsed.explorerGovPrefs) : null;
    return {
      layers: parsed.layers,
      activeLayerIdx: idx,
      hiddenLayerIds,
      gpsPrefs,
      advancedMode,
      overlayLayerIds,
      tierCPacks,
      seenMapContextHint,
      explorerGovPrefs,
      fromStorage: true,
    };
  } catch {
    return {
      layers: fallbackLayers(),
      activeLayerIdx: 0,
      hiddenLayerIds: [],
      gpsPrefs: null,
      advancedMode: false,
      overlayLayerIds: [],
      tierCPacks: [],
      seenMapContextHint: false,
      explorerGovPrefs: null,
      fromStorage: false,
    };
  }
}

export function savePersistedWorkspace(
  layers: CivicLayer[],
  activeLayerIdx: number,
  hiddenLayerIds: string[] = [],
  gpsPrefs?: PersistedGpsPrefs,
  advancedMode?: boolean,
  overlayLayerIds?: string[],
  tierCPacks?: PersistedTierCPackRef[],
  seenMapContextHint?: boolean,
  explorerGovPrefs?: ExplorerGovernancePrefs
): boolean {
  try {
    if (typeof window === "undefined" || !window.localStorage) return false;
    const payload: PersistedWorkspace = {
      version: 1,
      activeLayerIdx: Math.max(-1, Math.min(layers.length - 1, activeLayerIdx)),
      hiddenLayerIds,
      ...(gpsPrefs ? { gpsPrefs } : {}),
      ...(advancedMode !== undefined ? { advancedMode } : {}),
      ...(overlayLayerIds && overlayLayerIds.length > 0 ? { overlayLayerIds: overlayLayerIds.slice(0, 3) } : {}),
      ...(tierCPacks && tierCPacks.length > 0 ? { tierCPacks } : {}),
      ...(seenMapContextHint ? { seenMapContextHint: true } : {}),
      ...(explorerGovPrefs ? { explorerGovPrefs } : {}),
      layers,
    };
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(payload));
    return true;
  } catch {
    return false;
  }
}

export function clearPersistedWorkspace(): void {
  try {
    if (typeof window !== "undefined" && window.localStorage) {
      window.localStorage.removeItem(STORAGE_KEY);
    }
  } catch {
    // Ignore storage errors in restricted contexts
  }
}
