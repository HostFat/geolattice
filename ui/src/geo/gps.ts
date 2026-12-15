/**
 * Strictly opt-in browser & Freenet Shell Geolocation with local privacy rounding.
 *
 * Compatible with Freenet v0.2.178+ `geolocation_shim.js` + `makeGeoBroker` (PR #6830):
 * - Never invokes `navigator.geolocation` or `navigator.permissions` on startup.
 * - Rounds raw coordinates locally BEFORE storing them in UI state or rendering on map.
 * - Supports both one-shot `getCurrentPosition` and opt-in continuous `watchPosition` + `clearWatch`.
 * - Handles Freenet's per-app shell consent bar, `/permission/apps` live revocation (`code === 1`),
 *   transient watch `TIMEOUT`/`POSITION_UNAVAILABLE` without dropping the watch, and older
 *   pre-v0.2.178 opaque sandbox rejections with clear user guidance.
 */

import { Coord, toCoordE7 } from "../types/model";

export type GpsRoundingMode = "exact" | "block_100m" | "neighborhood_1km" | "district_11km";

export type GpsPermissionState = "prompt" | "granted" | "denied" | "unknown";

export type GpsErrorReason =
  | "denied"
  | "revoked"
  | "sandbox_unsupported"
  | "throttled"
  | "unavailable"
  | "timeout"
  | "unsupported";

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
  /** Optional sensor accuracy reported by the browser (rounded to nearest integer meter). */
  sensorAccuracyMeters?: number;
  coarseCellLabel: string;
  acquiredAtTs: number;
}

export class GpsRequestError extends Error {
  readonly code: number;
  readonly reason: GpsErrorReason;

  constructor(message: string, code: number, reason: GpsErrorReason) {
    super(message);
    this.name = "GpsRequestError";
    this.code = code;
    this.reason = reason;
  }
}

export function roundCoordinate(
  raw: Coord,
  mode: GpsRoundingMode,
  sensorAccuracyMeters?: number | null
): RoundedGpsReading {
  const spec = GPS_ROUNDING_SPECS[mode];
  const factor = Math.pow(10, spec.decimals);
  const lat = Math.max(-85, Math.min(85, Math.round(raw.lat * factor) / factor));
  const lon = Math.max(-180, Math.min(180, Math.round(raw.lon * factor) / factor));
  const rounded = { lat, lon };
  const e7 = toCoordE7(rounded);
  // Deterministic coarse grid label (never leaks raw precision)
  const cellLat = Math.floor((lat + 90) * factor);
  const cellLon = Math.floor((lon + 180) * factor);
  const acc =
    typeof sensorAccuracyMeters === "number" && Number.isFinite(sensorAccuracyMeters) && sensorAccuracyMeters > 0
      ? Math.round(sensorAccuracyMeters)
      : undefined;
  return {
    rounded,
    lat_e7: e7.lat_e7,
    lon_e7: e7.lon_e7,
    mode,
    radiusMeters: spec.radiusMeters,
    sensorAccuracyMeters: acc,
    coarseCellLabel: `${spec.coarseTag}:${cellLat.toString(16)}_${cellLon.toString(16)}`,
    acquiredAtTs: Math.floor(Date.now() / 1000),
  };
}

export interface GpsControllerState {
  enabled: boolean;
  watching: boolean;
  mode: GpsRoundingMode;
  reading: RoundedGpsReading | null;
  permission: GpsPermissionState;
  error: string | null;
}

export interface PersistedGpsPrefs {
  enabled: boolean;
  mode: GpsRoundingMode;
  watching: boolean;
}

export function sanitizePersistedGpsPrefs(raw: unknown): PersistedGpsPrefs | null {
  if (!raw || typeof raw !== "object") return null;
  const obj = raw as Record<string, unknown>;
  const mode = obj.mode;
  const validMode: GpsRoundingMode =
    mode === "exact" || mode === "block_100m" || mode === "neighborhood_1km" || mode === "district_11km"
      ? mode
      : "neighborhood_1km";
  return {
    enabled: obj.enabled === true,
    mode: validMode,
    watching: obj.watching === true,
  };
}

export function createInitialGpsState(): GpsControllerState {
  // Privacy invariant: ALWAYS disabled on startup until explicit user opt-in.
  return {
    enabled: false,
    watching: false,
    mode: "neighborhood_1km",
    reading: null,
    permission: "unknown",
    error: null,
  };
}

export function classifyGeolocationError(err: { code?: number; message?: string } | null | undefined): GpsRequestError {
  const code = typeof err?.code === "number" ? err.code : 2;
  const rawMsg = String(err?.message ?? "").trim();
  const lower = rawMsg.toLowerCase();

  if (lower.includes("withdrawn too often")) {
    return new GpsRequestError(
      "Freenet paused location prompts after repeated cancellations. Reload the page (or wait 10 minutes) to ask again.",
      code,
      "throttled"
    );
  }
  if (lower.includes("revoked")) {
    return new GpsRequestError(
      "Location access was revoked in Freenet (/permission/apps). Re-enable it when you want to use GPS again.",
      1,
      "revoked"
    );
  }
  const isOpaqueSandbox = typeof window !== "undefined" && window.origin === "null";
  if (
    code === 1 &&
    (lower.includes("permissions policy") ||
      lower.includes("secure origin") ||
      lower.includes("origin does not have permission") ||
      (isOpaqueSandbox && lower.includes("disabled in this document")))
  ) {
    return new GpsRequestError(
      "This Freenet node sandbox does not expose geolocation yet (requires Freenet v0.2.178+ with the shell geolocation bridge).",
      1,
      "sandbox_unsupported"
    );
  }
  if (code === 1) {
    return new GpsRequestError(
      "Location permission denied. If you denied it in Freenet's consent bar, clear it in Freenet's /permission/apps page (or browser settings) and try again.",
      1,
      "denied"
    );
  }
  if (code === 3) {
    return new GpsRequestError(
      "GPS fix timed out — make sure device location services are enabled and try again.",
      3,
      "timeout"
    );
  }
  return new GpsRequestError(
    rawMsg || "Location is currently unavailable from your device/browser.",
    code,
    "unavailable"
  );
}

/**
 * Query geolocation permission state (`prompt` / `granted` / `denied` / `unknown`).
 * On Freenet v0.2.178+, `geolocation_shim.js` answers this directly from the shell's per-app decision.
 * Never triggers a user prompt.
 */
export async function queryGpsPermissionState(timeoutMs = 1500): Promise<GpsPermissionState> {
  if (
    typeof navigator === "undefined" ||
    !navigator.permissions ||
    typeof navigator.permissions.query !== "function"
  ) {
    return "unknown";
  }
  try {
    const status = await Promise.race([
      navigator.permissions.query({ name: "geolocation" as PermissionName }),
      new Promise<null>((resolve) => setTimeout(() => resolve(null), timeoutMs)),
    ]);
    if (!status) return "unknown";
    if (status.state === "granted" || status.state === "denied" || status.state === "prompt") {
      return status.state;
    }
    return "unknown";
  } catch {
    return "unknown";
  }
}

export function requestOptInBrowserGps(
  mode: GpsRoundingMode,
  opts?: { timeoutMs?: number; maximumAgeMs?: number }
): Promise<RoundedGpsReading> {
  return new Promise((resolve, reject) => {
    if (typeof navigator === "undefined" || !("geolocation" in navigator)) {
      reject(new GpsRequestError("Geolocation API is not available in this browser.", 2, "unsupported"));
      return;
    }
    navigator.geolocation.getCurrentPosition(
      (pos) => {
        resolve(
          roundCoordinate(
            { lat: pos.coords.latitude, lon: pos.coords.longitude },
            mode,
            pos.coords.accuracy
          )
        );
      },
      (err) => {
        reject(classifyGeolocationError(err));
      },
      {
        enableHighAccuracy: mode === "exact" || mode === "block_100m",
        timeout: opts?.timeoutMs ?? 25_000,
        maximumAge: opts?.maximumAgeMs ?? 30_000,
      }
    );
  });
}

export interface GpsWatchHandle {
  stop: () => void;
}

/**
 * Opt-in continuous GPS watch (`navigator.geolocation.watchPosition`), fully compatible with
 * Freenet's `geolocation_shim.js` + `makeGeoBroker`:
 * - Reads `getMode()` dynamically so changing privacy precision never restarts or withdraws the watch.
 * - Ends automatically on `PERMISSION_DENIED` (`code === 1`, e.g. user revokes on `/permission/apps`).
 * - Stays alive on transient `TIMEOUT` / `POSITION_UNAVAILABLE` errors (`fatal === false`).
 */
export function watchOptInBrowserGps(
  getMode: () => GpsRoundingMode,
  callbacks: {
    onReading: (reading: RoundedGpsReading) => void;
    onError: (err: GpsRequestError, fatal: boolean) => void;
  },
  opts?: { timeoutMs?: number; maximumAgeMs?: number }
): GpsWatchHandle {
  if (typeof navigator === "undefined" || !("geolocation" in navigator)) {
    callbacks.onError(
      new GpsRequestError("Geolocation API is not available in this browser.", 2, "unsupported"),
      true
    );
    return { stop: () => {} };
  }
  let stopped = false;
  const initialMode = getMode();
  const watchId = navigator.geolocation.watchPosition(
    (pos) => {
      if (stopped) return;
      const reading = roundCoordinate(
        { lat: pos.coords.latitude, lon: pos.coords.longitude },
        getMode(),
        pos.coords.accuracy
      );
      callbacks.onReading(reading);
    },
    (err) => {
      if (stopped) return;
      const classified = classifyGeolocationError(err);
      const fatal = classified.code === 1 || classified.reason === "throttled";
      if (fatal) {
        stopped = true;
        try {
          navigator.geolocation.clearWatch(watchId);
        } catch {
          // ignore
        }
      }
      callbacks.onError(classified, fatal);
    },
    {
      enableHighAccuracy: initialMode === "exact" || initialMode === "block_100m",
      timeout: opts?.timeoutMs ?? 25_000,
      maximumAge: opts?.maximumAgeMs ?? 10_000,
    }
  );

  return {
    stop: () => {
      if (stopped) return;
      stopped = true;
      try {
        navigator.geolocation.clearWatch(watchId);
      } catch {
        // ignore
      }
    },
  };
}
