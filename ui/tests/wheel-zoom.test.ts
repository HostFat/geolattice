import { describe, expect, it } from "vitest";
import { computeWheelZoomDelta } from "../src/map/MapCanvas";

describe("computeWheelZoomDelta (touchpad & mouse wheel normalization)", () => {
  it("keeps high-frequency notebook touchpad two-finger scroll smooth and gentle", () => {
    const step = computeWheelZoomDelta(-4, 0, false);
    expect(step).toBeCloseTo(0.01, 4);
    // 30 micro-events of a normal two-finger swipe should zoom ~0.3 levels, NOT 18 levels!
    expect(step * 30).toBeCloseTo(0.3, 2);
  });

  it("handles touchpad pinch-to-zoom (ctrlKey=true) with dedicated smooth scaling and clamp", () => {
    const gentlePinch = computeWheelZoomDelta(-5, 0, true);
    expect(gentlePinch).toBeCloseTo(0.05, 4);
    const extremePinch = computeWheelZoomDelta(-500, 0, true);
    expect(extremePinch).toBe(0.35);
    expect(computeWheelZoomDelta(500, 0, true)).toBe(-0.35);
  });

  it("keeps discrete mouse wheel notches crisp and clamped", () => {
    const chromeNotch = computeWheelZoomDelta(-100, 0, false);
    expect(chromeNotch).toBeCloseTo(0.25, 4);
    const firefoxLineNotch = computeWheelZoomDelta(-3, 1, false);
    expect(firefoxLineNotch).toBeCloseTo(0.2475, 4);
    const hugeSpike = computeWheelZoomDelta(-2000, 0, false);
    expect(hugeSpike).toBe(0.38);
  });

  it("ignores zero or non-finite deltaY (e.g. horizontal two-finger scroll)", () => {
    expect(computeWheelZoomDelta(0, 0, false)).toBe(0);
    expect(computeWheelZoomDelta(NaN, 0, false)).toBe(0);
    expect(computeWheelZoomDelta(Infinity, 0, false)).toBe(0);
  });
});
