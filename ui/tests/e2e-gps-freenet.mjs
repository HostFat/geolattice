/**
 * Live Freenet v0.2.178+ E2E test for GeoLattice Opt-In GPS via Freenet Shell Geolocation Bridge (PR #6830).
 *
 * Verifies:
 * 1. Startup makes ZERO automatic geolocation requests (no shell consent bar on boot).
 * 2. Opening GeoLattice's `#btn-gps-open` modal reports `Permission: will prompt (Freenet shell)`.
 * 3. Confirming `Enable GPS & Center Map` raises Freenet's per-app shell consent bar (`[data-geo-choice="once"]`).
 * 4. After Freenet's 600ms arming wait and clicking Allow, GeoLattice rounds the coordinates locally
 *    (Neighborhood ~1.1 km -> 2 decimals), centers the map, marks `#btn-gps-open` as `.gps-active`,
 *    and closes the modal.
 * 5. Enabling `Live follow` (`watchPosition`) tracks movement updates and cleanly stops on `Turn Off GPS`.
 *
 * Run via: scripts/test-e2e-isolated.ps1 -Suite gps  (requires Freenet >= v0.2.178)
 */
import { pathToFileURL } from "node:url";

const PLAYWRIGHT_PATH =
  process.env.PLAYWRIGHT_PATH ||
  "C:/Users/hostf/code/freenet/FreeTalk-Plaza/ui/tests/node_modules/playwright/index.mjs";
const { chromium } = await import(pathToFileURL(PLAYWRIGHT_PATH).href);

const LIVE_URL = process.env.GEOLATTICE_LIVE_URL;
if (!LIVE_URL) {
  throw new Error("GEOLATTICE_LIVE_URL must be set (run via scripts/test-e2e-isolated.ps1)");
}

// Simulated real GPS fix (Rome Colosseum — rounded to 41.89, 12.49 at Neighborhood 1km!)
const FAKE_POS = { latitude: 41.89021, longitude: 12.49223, accuracy: 9 };

const browser = await chromium.launch({ headless: true });
const context = await browser.newContext({
  viewport: { width: 1280, height: 820 },
  permissions: ["geolocation"],
  geolocation: FAKE_POS,
});
const page = await context.newPage();

const errors = [];
const externalUrls = [];
page.on("pageerror", (e) => errors.push(`pageerror: ${e.message}`));
page.on("console", (msg) => {
  if (msg.type() === "error") errors.push(`console.error: ${msg.text()}`);
});
page.on("request", (req) => {
  const u = req.url();
  if (u.startsWith("http://") || u.startsWith("https://")) {
    if (!u.startsWith("http://127.0.0.1:") && !u.startsWith("http://localhost:")) {
      externalUrls.push(u);
    }
  }
});

try {
  console.log(`[e2e-gps] Navigating to ${LIVE_URL} ...`);
  await page.goto(LIVE_URL, { waitUntil: "domcontentloaded", timeout: 30_000 });

  let frame = page;
  let inShell = false;
  for (let i = 0; i < 40; i++) {
    const f = page.frames().find((fr) => fr.url().includes("__sandbox=1"));
    if (f) {
      frame = f;
      inShell = true;
      break;
    }
    if ((await page.locator("#btn-gps-open").count().catch(() => 0)) > 0) break;
    await page.waitForTimeout(250);
  }

  await frame.locator("#btn-gps-open").waitFor({ state: "visible", timeout: 20_000 });
  await frame.waitForFunction(
    () => (document.getElementById("freenet-sync-status")?.textContent || "").includes("BLAKE3 OK"),
    null,
    { timeout: 45_000 }
  );
  console.log("[e2e-gps] Node LIVE + Delegate + Boot LDI Ready.");

  // 1. Privacy invariant: NO Freenet geo consent bar on startup
  if (inShell) {
    const bootBars = await page.locator('[data-geo-choice="once"]').count();
    if (bootBars !== 0) {
      throw new Error(`Privacy violation: Freenet geo consent bar appeared before opt-in! count=${bootBars}`);
    }
    console.log("[e2e-gps] Privacy invariant OK: zero geolocation prompt on startup.");
  }

  // 2. Open GPS modal -> verify permission badge
  await frame.locator("#btn-gps-open").click();
  await frame.locator("#gps-modal").waitFor({ state: "visible", timeout: 5_000 });
  await frame.waitForFunction(
    () => {
      const txt = document.getElementById("gps-perm-status")?.textContent || "";
      return txt.includes("Permission:") && !txt.includes("checking");
    },
    null,
    { timeout: 5_000 }
  );
  const permBefore = await frame.locator("#gps-perm-status").textContent();
  console.log(`[e2e-gps] Modal permission status before opt-in: ${permBefore}`);

  // 3. Click Enable GPS & Center Map (Neighborhood 1km default -> 41.89, 12.49)
  // Choose "Always allow this app" so reload persistence can also be verified!
  await frame.locator("#btn-gps-confirm").click();

  if (inShell) {
    const dialog = page.getByRole("dialog", { name: "Location request" });
    await dialog.waitFor({ state: "visible", timeout: 10_000 });
    // Wait for Freenet's 600ms anti-clickjacking arming attribute (data-armed="1")
    await page.waitForFunction(
      () => document.querySelector('[role="dialog"][aria-label="Location request"]')?.getAttribute("data-armed") === "1",
      null,
      { timeout: 5_000 }
    );
    const alwaysBtn = page.locator('[data-geo-choice="always"]');
    // Real pointer movement inside the armed bar (>= 250ms before press, per Freenet PR #6830)
    await alwaysBtn.hover();
    await alwaysBtn.hover({ position: { x: 4, y: 4 } });
    await page.waitForTimeout(320);
    await alwaysBtn.click({ position: { x: 4, y: 4 } });
    console.log("[e2e-gps] Approved Freenet shell per-app geolocation bar ('Always allow this app').");
  }

  // 4. Verify modal closed, GPS active, and coordinates rounded locally to 41.89, 12.49
  await frame.locator("#gps-modal").waitFor({ state: "hidden", timeout: 15_000 });
  const isActive = await frame.locator("#btn-gps-open").evaluate((el) => el.classList.contains("gps-active"));
  if (!isActive) throw new Error("Expected #btn-gps-open to have .gps-active after GPS acquisition");

  const outText = (await frame.locator("#gps-output").textContent()) || "";
  if (!outText.includes("41.89, 12.49")) {
    throw new Error(`Expected privacy-rounded coords 41.89, 12.49 in #gps-output, got: ${outText}`);
  }
  console.log(`[e2e-gps] One-shot GPS acquired & locally rounded: ${outText}`);

  // 5. Enable Live Follow (watchPosition) with Block ~110m precision, zoom out manually, then move device position
  //    Verify user's manual zoom-out is preserved across subsequent GPS watch ticks (no zoom snap-back!).
  await frame.locator("#btn-gps-open").click();
  await frame.locator("#gps-mode").selectOption("block_100m");
  await frame.locator("#gps-live-watch").check();
  await frame.locator("#btn-gps-confirm").click();
  await frame.locator("#gps-modal").waitFor({ state: "hidden", timeout: 15_000 });

  // Zoom out 3 steps (from z14.5 -> ~z11.5) while Live follow is active
  await frame.locator("#zoom-out").click();
  await frame.locator("#zoom-out").click();
  await frame.locator("#zoom-out").click();
  await page.waitForTimeout(200);
  const hashBeforeTick = await frame.evaluate(() => window.location.hash || window.location.search);

  await context.setGeolocation({ latitude: 45.46421, longitude: 9.19002, accuracy: 6 });
  await frame.waitForFunction(
    () => (document.getElementById("gps-output")?.textContent || "").includes("45.464, 9.19"),
    null,
    { timeout: 15_000 }
  );
  // Confirm zoom did NOT snap back to z14.5 after the new GPS tick!
  const zoomAfterTick = await frame.evaluate(() => {
    const h = window.location.hash || "";
    const m = h.match(/[?&#]z=([\d.]+)/);
    return m ? Number(m[1]) : null;
  });
  if (zoomAfterTick !== null && zoomAfterTick >= 14.0) {
    throw new Error(`Zoom snapped back to z${zoomAfterTick} on GPS watch tick (before=${hashBeforeTick})!`);
  }
  console.log(`[e2e-gps] Live watchPosition update verified (zoom preserved: z=${zoomAfterTick}): ${await frame.locator("#gps-output").textContent()}`);

  // 6. Reload page -> verify persisted GPS preference automatically re-enables AND centers map on GPS (never stomped back to London!)
  await page.waitForTimeout(900);
  await page.reload({ waitUntil: "domcontentloaded", timeout: 30_000 });
  let frame2 = page;
  for (let i = 0; i < 40; i++) {
    const f = page.frames().find((fr) => fr.url().includes("__sandbox=1"));
    if (f) {
      frame2 = f;
      break;
    }
    if ((await page.locator("#btn-gps-open").count().catch(() => 0)) > 0) break;
    await page.waitForTimeout(250);
  }
  await frame2.locator("#btn-gps-open").waitFor({ state: "visible", timeout: 20_000 });
  try {
    await frame2.waitForFunction(
      () =>
        Boolean(document.getElementById("btn-gps-open")?.classList.contains("gps-active")) &&
        (document.getElementById("gps-output")?.textContent || "").includes("45.464, 9.19"),
      null,
      { timeout: 15_000 }
    );
    // Wait until full boot (including LDI discovery + end of bootstrap()) completes, then verify map viewport STAYED on Milan (~45.46°N, NOT London 51.5°N)!
    await frame2.waitForFunction(
      () => /LIVE \+ Delegate OK/i.test(document.getElementById("node-status")?.textContent || ""),
      null,
      { timeout: 25_000 }
    );
    await page.waitForTimeout(1000);
    const vpAfterBoot = await frame2.evaluate(() => {
      const c = document.getElementById("map-canvas");
      return {
        lat: Number(c?.dataset.vpLat ?? "NaN"),
        lon: Number(c?.dataset.vpLon ?? "NaN"),
        zoom: Number(c?.dataset.vpZoom ?? "NaN"),
      };
    });
    if (!Number.isFinite(vpAfterBoot.lat) || Math.abs(vpAfterBoot.lat - 45.464) > 0.2 || Math.abs(vpAfterBoot.lon - 9.19) > 0.2) {
      throw new Error(`Map viewport was stomped away from GPS after reload+boot! Expected ~45.464, 9.19, got ${JSON.stringify(vpAfterBoot)}`);
    }
    console.log(`[e2e-gps] Post-reload viewport stayed centered on GPS (${vpAfterBoot.lat}, ${vpAfterBoot.lon}, z${vpAfterBoot.zoom})!`);
  } catch (err) {
    const diag = await frame2.evaluate(() => ({
      nodeStatus: document.getElementById("node-status")?.textContent,
      syncStatus: document.getElementById("freenet-sync-status")?.textContent,
      gpsActive: document.getElementById("btn-gps-open")?.classList.contains("gps-active"),
      gpsPerm: document.getElementById("gps-perm-status")?.textContent,
      gpsOut: document.getElementById("gps-output")?.textContent,
      gpsMode: (document.getElementById("gps-mode"))?.value,
      gpsWatch: (document.getElementById("gps-live-watch"))?.checked,
    }));
    const shellBars = await page.locator('[role="dialog"][aria-label="Location request"]').count();
    console.error("[e2e-gps] Reload diagnostic:", JSON.stringify({ ...diag, shellBars }));
    throw err;
  }
  if (inShell && (await page.locator('[data-geo-choice="once"]').count()) !== 0) {
    throw new Error("Expected ZERO consent bar after reload when user chose Always allow");
  }
  console.log("[e2e-gps] Persisted GPS across page reload verified (auto-restored with 0 prompt)!");

  // 7. Turn Off GPS cleanly (and let user-delegate persist enabled: false)
  await frame2.locator("#btn-gps-open").click();
  await frame2.locator("#btn-gps-disable").click();
  const stillActive = await frame2.locator("#btn-gps-open").evaluate((el) => el.classList.contains("gps-active"));
  if (stillActive) throw new Error("Expected GPS to be disabled after Turn Off GPS");
  await page.waitForTimeout(800);
  console.log("[e2e-gps] Turn Off GPS & clearWatch verified.");

  if (externalUrls.length > 0) {
    throw new Error(`Zero-CDN violated! External URLs: ${externalUrls.join(", ")}`);
  }
  if (errors.length > 0) {
    throw new Error(`Console/page errors detected:\n${errors.join("\n")}`);
  }
  console.log("[e2e-gps] PASS (0 errors, 0 external requests).");
} finally {
  await browser.close();
}
