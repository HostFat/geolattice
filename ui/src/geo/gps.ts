/**
 * Strictly opt-in browser Geolocation with configurable privacy rounding.
 * Never invokes `navigator.geolocation` automatically on load; rounds raw
 * coordinates BEFORE publishing or storing them in UI state.
 */

import { Coord, toCoordE7 } from "../types/model";

export type GpsRoundingMode = "exact" | "block_100m" | "neighborhood_1km" | "district_11km";

export interface GpsRoundingSpec {
  mode: GpsRoundingMode;
  label: string;
  decimals: number;
  radiusMeters: number;
  coarseTag: string;
  recommendedZoom: number;
}

export const GPS_ROUNDING_SPECS: Record<GpsRoundingMode, GpsRoundingSpec> = {
  exact: {
    mode: "exact",
    label: "Exact (~1 m, 5 dec · z15.5)",
    decimals: 5,
    radiusMeters: 2,
    coarseTag: "H3-r10",
    recommendedZoom: 15.5,
  },
  block_100m: {
    mode: "block_100m",
    label: "Block (~110 m, 3 dec · z14.5)",
    decimals: 3,
    radiusMeters: 110,
    coarseTag: "H3-r8",
    recommendedZoom: 14.5,
  },
  neighborhood_1km: {
    mode: "neighborhood_1km",
    label: "Neighborhood (~1.1 km, 2 dec · z12.5)",
    decimals: 2,
    radiusMeters: 1110,
    coarseTag: "H3-r6",
    recommendedZoom: 12.5,
  },
  district_11km: {
    mode: "district_11km",
    label: "District (~11 km, 1 dec · z10)",
    decimals: 1,
    radiusMeters: 11100,
    coarseTag: "H3-r4",
    recommendedZoom: 10.0,
  },
};

export interface RoundedGpsReading {
  rounded: Coord;
  lat_e7: number;
  lon_e7: number;
  mode: GpsRoundingMode;
  radiusMeters: number;
  coarseCellLabel: string;
  acquiredAtTs: number;
}

export function roundCoordinate(raw: Coord, mode: GpsRoundingMode): RoundedGpsReading {
  const spec = GPS_ROUNDING_SPECS[mode];
  const factor = Math.pow(10, spec.decimals);
  const lat = Math.max(-85, Math.min(85, Math.round(raw.lat * factor) / factor));
  const lon = Math.max(-180, Math.min(180, Math.round(raw.lon * factor) / factor));
  const rounded = { lat, lon };
  const e7 = toCoordE7(rounded);
  // Deterministic coarse grid label (never leaks raw precision)
  const cellLat = Math.floor((lat + 90) * factor);
  const cellLon = Math.floor((lon + 180) * factor);
  return {
    rounded,
    lat_e7: e7.lat_e7,
    lon_e7: e7.lon_e7,
    mode,
    radiusMeters: spec.radiusMeters,
    coarseCellLabel: `${spec.coarseTag}:${cellLat.toString(16)}_${cellLon.toString(16)}`,
    acquiredAtTs: Math.floor(Date.now() / 1000),
  };
}

export interface GpsControllerState {
  enabled: boolean;
  mode: GpsRoundingMode;
  reading: RoundedGpsReading | null;
  error: string | null;
}

export function createInitialGpsState(): GpsControllerState {
  // Privacy invariant: ALWAYS disabled on startup until explicit user opt-in.
  return {
    enabled: false,
    mode: "neighborhood_1km",
    reading: null,
    error: null,
  };
}

export function requestOptInBrowserGps(
  mode: GpsRoundingMode
): Promise<RoundedGpsReading> {
  return new Promise((resolve, reject) => {
    if (typeof navigator === "undefined" || !("geolocation" in navigator)) {
      reject(new Error("Geolocation API is not available in this browser"));
      return;
    }
    navigator.geolocation.getCurrentPosition(
      (pos) => {
        resolve(
          roundCoordinate(
            { lat: pos.coords.latitude, lon: pos.coords.longitude },
            mode
          )
        );
      },
      (err) => {
        reject(new Error(err.message || "GPS permission denied by user"));
      },
      {
        enableHighAccuracy: mode === "exact",
        timeout: 10_000,
        maximumAge: 30_000,
      }
    );
  });
}
