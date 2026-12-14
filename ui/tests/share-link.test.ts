import { describe, expect, it } from "vitest";
import { generateQrMatrix } from "../src/ui/qrCode";
import { buildShareUrls, parseShareTargetFromLocation } from "../src/ui/shareLink";

describe("Share Deep-Links & Offline QR Code (#37)", () => {
  it("encodes and parses both Freenet single-hash query URLs and local hash URLs round-trip", () => {
    const webappId = "757fEs3yQBnuP6bceyair8KWigV7dvyKMh4u2ceuYnBN";
    const layerId = "a7".repeat(32);
    const pointId = "b8".repeat(32);

    const urls = buildShareUrls({
      webappId,
      target: {
        layerId,
        tier: 3,
        center: { lat: 51.50741, lon: -0.12776 },
        pointId,
        at: { lat: 51.50812, lon: -0.12463 },
        zoom: 14.5,
        ts: 1_797_100_000,
      },
    });

    // Public Freenet URL must contain ONLY ONE `#` so Telegram/WhatsApp never truncate it!
    expect(urls.freenetUrl).toBeTruthy();
    expect(urls.freenetUrl!.split("#").length - 1).toBe(1);
    expect(urls.freenetUrl).toContain(`/#${webappId}/?`);
    expect(urls.localUrl).toContain(`/v1/contract/web/${webappId}/#`);

    // Parse from local `#...` hash
    const parsedFromHash = parseShareTargetFromLocation("?__sandbox=1", urls.hashFragment);
    expect(parsedFromHash?.layerId).toBe(layerId);
    expect(parsedFromHash?.pointId).toBe(pointId);
    expect(parsedFromHash?.tier).toBe(3);
    expect(parsedFromHash?.center?.lat).toBeCloseTo(51.50741, 4);
    expect(parsedFromHash?.at?.lon).toBeCloseTo(-0.12463, 4);
    expect(parsedFromHash?.zoom).toBe(14.5);
    expect(parsedFromHash?.ts).toBe(1_797_100_000);

    // Parse from Freenet-forwarded `?__sandbox=1&l=...` query string (no hash)
    const parsedFromQuery = parseShareTargetFromLocation(`?__sandbox=1&${urls.params}`, "");
    expect(parsedFromQuery?.layerId).toBe(layerId);
    expect(parsedFromQuery?.pointId).toBe(pointId);
    expect(parsedFromQuery?.ts).toBe(1_797_100_000);
  });

  it("generates valid offline ISO QR matrices for long Freenet share URLs", () => {
    const sampleUrl =
      "https://freenet.org/open/#757fEs3yQBnuP6bceyair8KWigV7dvyKMh4u2ceuYnBN/?l=" +
      "ab".repeat(32) +
      "&t=3&c=51.50740,-0.12780&p=" +
      "cd".repeat(32) +
      "&at=51.50810,-0.12460&z=14.5";

    const qr = generateQrMatrix(sampleUrl);
    expect(qr.version).toBeGreaterThanOrEqual(8);
    expect(qr.version).toBeLessThanOrEqual(12);
    expect(qr.size).toBe(qr.version * 4 + 17);
    expect(qr.modules.length).toBe(qr.size * qr.size);
    // Verify top-left finder pattern center (3,3) is dark and separator (0,7) is light
    expect(qr.modules[3 * qr.size + 3]).toBe(1);
    expect(qr.modules[0 * qr.size + 7]).toBe(0);
    // Verify top-right finder pattern center (3, size-4) is dark
    expect(qr.modules[3 * qr.size + (qr.size - 4)]).toBe(1);
    // Verify bottom-left finder pattern center (size-4, 3) is dark
    expect(qr.modules[(qr.size - 4) * qr.size + 3]).toBe(1);
  });
});
