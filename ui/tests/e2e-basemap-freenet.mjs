/**
 * Live Freenet E2E test for GeoLattice Tier A + Tier B HD Basemap & Lazy 73k Global Search Index.
 * Runs against an isolated ephemeral Freenet node (via scripts/test-e2e-isolated.ps1).
 */
import { createRequire } from "node:module";
import { pathToFileURL } from "node:url";

const PLAYWRIGHT_PATH =
  process.env.PLAYWRIGHT_PATH ||
  "C:/Users/hostf/code/freenet/FreeTalk-Plaza/ui/tests/node_modules/playwright/index.mjs";
const { chromium } = await import(pathToFileURL(PLAYWRIGHT_PATH).href);

const LIVE_URL = process.env.GEOLATTICE_LIVE_URL;
if (!LIVE_URL) {
  throw new Error("GEOLATTICE_LIVE_URL must be set (run via scripts/test-e2e-isolated.ps1)");
}

const browser = await chromium.launch({ headless: true });
const context = await browser.newContext({ viewport: { width: 1280, height: 820 } });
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
  console.log(`[e2e-basemap] Navigating to ${LIVE_URL} ...`);
  await page.goto(LIVE_URL, { waitUntil: "domcontentloaded", timeout: 30_000 });

  // Wait for Freenet sandbox iframe or direct frame
  let frame = page;
  for (let i = 0; i < 40; i++) {
    const f = page.frames().find((fr) => fr.url().includes("__sandbox=1"));
    if (f) {
      frame = f;
      break;
    }
    const direct = await page.locator("#node-status").count().catch(() => 0);
    if (direct > 0) break;
    await page.waitForTimeout(250);
  }

  await frame.locator("#node-status").waitFor({ state: "visible", timeout: 20_000 });
  await frame.waitForFunction(
    () => (document.getElementById("node-status")?.textContent || "").includes("LIVE + Delegate OK"),
    null,
    { timeout: 45_000 }
  );
  console.log("[e2e-basemap] Node LIVE + Delegate OK.");

  // 1. Verify Tier B HD tile auto-fetched & BLAKE3-verified from Freenet for London startup viewport
  const hdBtn = frame.locator("#btn-toggle-hd-map");
  await hdBtn.waitFor({ state: "visible", timeout: 10_000 });
  await frame.waitForFunction(
    () => {
      const title = document.getElementById("btn-toggle-hd-map")?.getAttribute("title") || "";
      return /HD Basemap ON \([1-9]\d* Freenet tile\(s\) cached/.test(title);
    },
    null,
    { timeout: 25_000 }
  );
  const hdTitle = await hdBtn.getAttribute("title");
  console.log(`[e2e-basemap] Tier B HD tile verified live: ${hdTitle}`);

  // 2. Toggle HD OFF and back ON
  await hdBtn.click();
  await frame.waitForFunction(
    () => document.getElementById("btn-toggle-hd-map")?.getAttribute("aria-pressed") === "false",
    null,
    { timeout: 5_000 }
  );
  await hdBtn.click();
  await frame.waitForFunction(
    () => document.getElementById("btn-toggle-hd-map")?.getAttribute("aria-pressed") === "true",
    null,
    { timeout: 5_000 }
  );
  console.log("[e2e-basemap] HD Map toggle ON/OFF verified.");

  // 3. Lazy Global Search Index (73k GeoNames cities5000 + airports) from Freenet
  const searchInput = frame.locator("#place-search-input");
  await searchInput.fill("Orvieto");
  await frame.waitForFunction(
    () => (document.getElementById("place-search-results")?.textContent || "").includes("Orvieto"),
    null,
    { timeout: 25_000 }
  );
  const orvietoText = await frame.locator("#place-search-results").textContent();
  if (!orvietoText?.includes("Orvieto")) {
    throw new Error(`Expected Orvieto from lazy Freenet GLS2 search index, got: ${orvietoText}`);
  }
  console.log("[e2e-basemap] Lazy 73k Freenet search verified: Orvieto found.");

  // Also check IATA airport lookup (LHR)
  await searchInput.fill("LHR");
  await frame.waitForFunction(
    () => (document.getElementById("place-search-results")?.textContent || "").includes("LHR"),
    null,
    { timeout: 10_000 }
  );
  console.log("[e2e-basemap] Airport IATA search verified: LHR found.");

  // 4. Verify Natural Earth + GeoNames CC-BY 4.0 attribution in About modal
  await frame.locator("#brand-title").click();
  await frame.locator("#about-modal").waitFor({ state: "visible", timeout: 5_000 });
  const aboutText = (await frame.locator("#about-modal").textContent()) || "";
  if (!aboutText.includes("Natural Earth 10m") || !aboutText.includes("GeoNames cities5000 (CC-BY 4.0)")) {
    throw new Error(`Missing basemap attribution in About modal: ${aboutText.slice(0, 300)}`);
  }
  await frame.locator("#btn-about-close").click();
  console.log("[e2e-basemap] About modal attribution verified.");

  if (externalUrls.length > 0) {
    throw new Error(`Zero-CDN violated! External URLs: ${externalUrls.join(", ")}`);
  }
  if (errors.length > 0) {
    throw new Error(`Console/page errors detected:\n${errors.join("\n")}`);
  }
  console.log("[e2e-basemap] PASS (0 errors, 0 external requests).");
} finally {
  await browser.close();
}
