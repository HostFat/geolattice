/**
 * Local browser persistence for GeoLattice layers, points, ModFilter logs,
 * forks, and OwnerCanary refreshes so edits survive page reloads offline.
 */

import { CivicLayer } from "../types/model";

const STORAGE_KEY = "geolattice:v2:workspace";

interface PersistedWorkspace {
  version: 1;
  activeLayerIdx: number;
  layers: CivicLayer[];
}

export function loadPersistedWorkspace(
  fallbackLayers: () => CivicLayer[]
): { layers: CivicLayer[]; activeLayerIdx: number; fromStorage: boolean } {
  try {
    if (typeof window === "undefined" || !window.localStorage) {
      return { layers: fallbackLayers(), activeLayerIdx: 0, fromStorage: false };
    }
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) {
      return { layers: fallbackLayers(), activeLayerIdx: 0, fromStorage: false };
    }
    const parsed = JSON.parse(raw) as Partial<PersistedWorkspace>;
    if (parsed.version !== 1 || !Array.isArray(parsed.layers) || parsed.layers.length === 0) {
      return { layers: fallbackLayers(), activeLayerIdx: 0, fromStorage: false };
    }
    const idx =
      typeof parsed.activeLayerIdx === "number" &&
      parsed.activeLayerIdx >= 0 &&
      parsed.activeLayerIdx < parsed.layers.length
        ? parsed.activeLayerIdx
        : 0;
    return { layers: parsed.layers, activeLayerIdx: idx, fromStorage: true };
  } catch {
    return { layers: fallbackLayers(), activeLayerIdx: 0, fromStorage: false };
  }
}

export function savePersistedWorkspace(layers: CivicLayer[], activeLayerIdx: number): boolean {
  try {
    if (typeof window === "undefined" || !window.localStorage) return false;
    const payload: PersistedWorkspace = {
      version: 1,
      activeLayerIdx: Math.max(0, Math.min(layers.length - 1, activeLayerIdx)),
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
