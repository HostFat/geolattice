import { afterEach, describe, expect, it, vi } from "vitest";
import {
  classifyGeolocationError,
  createInitialGpsState,
  GpsRoundingMode,
  queryGpsPermissionState,
  requestOptInBrowserGps,
  roundCoordinate,
  sanitizePersistedGpsPrefs,
  watchOptInBrowserGps,
} from "../src/geo/gps";

describe("Freenet PR #6830 Geolocation & Privacy Rounding", () => {
  const origNav = globalThis.navigator;

  afterEach(() => {
    Object.defineProperty(globalThis, "navigator", {
      value: origNav,
      configurable: true,
      writable: true,
    });
    vi.restoreAllMocks();
  });

  it("starts strictly disabled on boot and rounds coordinates locally per precision tier", () => {
    const init = createInitialGpsState();
    expect(init.enabled).toBe(false);
    expect(init.watching).toBe(false);
    expect(init.reading).toBeNull();

    const r1km = roundCoordinate({ lat: 41.9027835, lon: 12.4963655 }, "neighborhood_1km", 14.6);
    expect(r1km.rounded).toEqual({ lat: 41.9, lon: 12.5 });
    expect(r1km.sensorAccuracyMeters).toBe(15);
    expect(r1km.radiusMeters).toBe(1110);

    const rBlock = roundCoordinate({ lat: 41.9027835, lon: 12.4963655 }, "block_100m");
    expect(rBlock.rounded).toEqual({ lat: 41.903, lon: 12.496 });

    const rExact = roundCoordinate({ lat: 41.9027835, lon: 12.4963655 }, "exact");
    expect(rExact.rounded).toEqual({ lat: 41.90278, lon: 12.49637 });
  });

  it("classifies Freenet shell errors cleanly (denied, revoked, throttled, pre-0.2.178 sandbox, timeout)", () => {
    const denied = classifyGeolocationError({ code: 1, message: "User denied Geolocation" });
    expect(denied.reason).toBe("denied");
    expect(denied.message).toContain("/permission/apps");

    const revoked = classifyGeolocationError({ code: 1, message: "Location access was revoked." });
    expect(revoked.reason).toBe("revoked");
    expect(revoked.code).toBe(1);

    const throttled = classifyGeolocationError({
      code: 2,
      message: "Location requests were withdrawn too often; reload, or wait ten minutes, to ask again.",
    });
    expect(throttled.reason).toBe("throttled");

    const oldSandbox = classifyGeolocationError({
      code: 1,
      message: "Geolocation has been disabled in this document by permissions policy.",
    });
    expect(oldSandbox.reason).toBe("sandbox_unsupported");
    expect(oldSandbox.message).toContain("v0.2.178+");

    const timeout = classifyGeolocationError({ code: 3, message: "Timeout expired" });
    expect(timeout.reason).toBe("timeout");
  });

  it("queries Freenet-shimmed navigator.permissions.query({name: 'geolocation'}) safely", async () => {
    Object.defineProperty(globalThis, "navigator", {
      configurable: true,
      value: {
        permissions: {
          query: vi.fn(async (d: { name: string }) => {
            expect(d.name).toBe("geolocation");
            return { state: "prompt" };
          }),
        },
      },
    });
    expect(await queryGpsPermissionState()).toBe("prompt");
  });

  it("handles one-shot getCurrentPosition and continuous watchPosition with dynamic mode & revocation", async () => {
    let watchSuccessCb: ((pos: unknown) => void) | null = null;
    let watchErrorCb: ((err: unknown) => void) | null = null;
    const clearWatchSpy = vi.fn();

    Object.defineProperty(globalThis, "navigator", {
      configurable: true,
      value: {
        geolocation: {
          getCurrentPosition: vi.fn((ok: (p: unknown) => void) => {
            ok({ coords: { latitude: 51.507412, longitude: -0.127811, accuracy: 8.2 }, timestamp: Date.now() });
          }),
          watchPosition: vi.fn((ok: (p: unknown) => void, err: (e: unknown) => void) => {
            watchSuccessCb = ok;
            watchErrorCb = err;
            return 42;
          }),
          clearWatch: clearWatchSpy,
        },
      },
    });

    // 1. One-shot getCurrentPosition
    const oneShot = await requestOptInBrowserGps("block_100m");
    expect(oneShot.rounded).toEqual({ lat: 51.507, lon: -0.128 });
    expect(oneShot.sensorAccuracyMeters).toBe(8);

    // 2. Continuous watchPosition: dynamic rounding + non-fatal timeout + fatal /permission/apps revocation
    let mode: GpsRoundingMode = "neighborhood_1km";
    const readings: Array<{ lat: number; lon: number }> = [];
    const errors: Array<{ reason: string; fatal: boolean }> = [];

    const handle = watchOptInBrowserGps(() => mode, {
      onReading: (r) => readings.push(r.rounded),
      onError: (e, fatal) => errors.push({ reason: e.reason, fatal }),
    });

    watchSuccessCb!({ coords: { latitude: 48.856614, longitude: 2.352222, accuracy: 12 } });
    mode = "exact";
    watchSuccessCb!({ coords: { latitude: 48.856614, longitude: 2.352222, accuracy: 5 } });
    expect(readings).toEqual([
      { lat: 48.86, lon: 2.35 },
      { lat: 48.85661, lon: 2.35222 },
    ]);

    // Transient timeout must NOT stop the watch
    watchErrorCb!({ code: 3, message: "Timeout expired" });
    expect(errors).toEqual([{ reason: "timeout", fatal: false }]);
    expect(clearWatchSpy).not.toHaveBeenCalled();

    // Revocation from /permission/apps (code=1) MUST stop the watch and call clearWatch(42)
    watchErrorCb!({ code: 1, message: "Location access was revoked." });
    expect(errors[1]).toEqual({ reason: "revoked", fatal: true });
    expect(clearWatchSpy).toHaveBeenCalledWith(42);

    // Subsequent stop() is a safe no-op
    handle.stop();
    expect(clearWatchSpy).toHaveBeenCalledTimes(1);
  });

  it("sanitizes persisted GPS preferences safely for reload restore", () => {
    expect(sanitizePersistedGpsPrefs(null)).toBeNull();
    expect(
      sanitizePersistedGpsPrefs({ enabled: true, mode: "block_100m", watching: true })
    ).toEqual({ enabled: true, mode: "block_100m", watching: true });
    expect(
      sanitizePersistedGpsPrefs({ enabled: false, mode: "invalid_mode", watching: "yes" })
    ).toEqual({ enabled: false, mode: "neighborhood_1km", watching: false });
  });
});
