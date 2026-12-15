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

  // 5. Tier C City Street Packs LIVE E2E (Scenario B import + Freenet publish -> #pack= QR -> Scenario A subscribe back!)
  await frame.locator("#btn-tierc-open").click();
  await frame.locator("#tierc-modal").waitFor({ state: "visible", timeout: 5_000 });
  const tierCText = (await frame.locator("#tierc-modal").textContent()) || "";
  if (!tierCText.includes("Content-Security-Policy") || !tierCText.includes("Download Offline Street Pack Builder")) {
    throw new Error("Missing Freenet CSP explanation or Offline Builder download button in Tier C modal!");
  }
  const sampleOsmPayload = JSON.stringify({
    elements: [
      { type: "node", id: 1, lat: -34.6037, lon: -58.3816, tags: { railway: "station", name: "Obelisco" } },
      {
        type: "way",
        id: 2,
        tags: { highway: "primary", name: "Avenida 9 de Julio" },
        geometry: [
          { lat: -34.612, lon: -58.3816 },
          { lat: -34.6037, lon: -58.3816 },
          { lat: -34.596, lon: -58.3816 },
        ],
      },
      {
        type: "way",
        id: 3,
        tags: { leisure: "park", name: "Plaza de Mayo" },
        geometry: [
          { lat: -34.609, lon: -58.374 },
          { lat: -34.609, lon: -58.371 },
          { lat: -34.607, lon: -58.371 },
          { lat: -34.607, lon: -58.374 },
          { lat: -34.609, lon: -58.374 },
        ],
      },
    ],
  });
  await frame.locator("#tierc-file-input").setInputFiles({
    name: "buenos-aires-test.osm.json",
    mimeType: "application/json",
    buffer: Buffer.from(sampleOsmPayload, "utf8"),
  });
  await frame.locator("#tierc-packs-list .tierc-pack-card").first().waitFor({ timeout: 10_000 });
  console.log("[e2e-basemap] Tier C Scenario B (local OSM JSON -> GLT2 IndexedDB) verified!");

  // Publish to live Freenet node -> verifies Share #pack= modal opens with real Manifest Contract ID!
  await frame.locator("button[data-tierc-publish]").first().click();
  await frame.locator("#share-modal").waitFor({ state: "visible", timeout: 30_000 });
  const packShareLocal = await frame.locator("#share-url-local").inputValue();
  const packMatch = packShareLocal.match(/[?&#]pack=([A-Za-z0-9_-]+)/);
  if (!packMatch) {
    throw new Error(`Expected #pack=<manifestContractId> in Share modal, got: ${packShareLocal}`);
  }
  const manifestCid = packMatch[1];
  await frame.locator("#btn-share-close").click();
  console.log(`[e2e-basemap] Tier C Freenet publish & #pack=${manifestCid.slice(0, 12)}… share link verified!`);

  // Delete local copy, then subscribe back from Freenet by Manifest Contract ID (Scenario A!)
  await frame.locator("#btn-tierc-open").click();
  await frame.locator("button[data-tierc-delete]").first().click();
  await frame.waitForFunction(
    () => document.querySelectorAll("#tierc-packs-list .tierc-pack-card").length === 0,
    null,
    { timeout: 5_000 }
  );
  await frame.locator("#tierc-freenet-cid").fill(manifestCid);
  await frame.locator("#btn-tierc-subscribe").click();
  await frame.locator("#tierc-packs-list .tierc-pack-card").first().waitFor({ timeout: 20_000 });
  const subText = (await frame.locator("#tierc-packs-list").textContent()) || "";
  if (!subText.includes("Freenet P2P")) {
    throw new Error(`Expected subscribed Freenet P2P Tier C pack, got: ${subText}`);
  }
  await frame.locator("#btn-tierc-close").click();
  console.log("[e2e-basemap] Tier C Scenario A (subscribe by Freenet Manifest Contract ID) verified!");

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
