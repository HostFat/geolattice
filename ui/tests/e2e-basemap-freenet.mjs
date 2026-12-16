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

  // 5. Tier C City Street Packs LIVE E2E:
  //    - 1-click direct Overpass `[out:xml]` download link check (zero auto-requests!)
  //    - Import extensionless `interpreter` OSM XML + second OSM JSON pack -> AUTO-PERSIST on Freenet (Option A!)
  //    - Toggle 1 pack OFF + keep 1 ON -> FULL `page.reload()` -> prove BOTH survive reload with exact On/Off states!
  //    - Share `#pack=` QR + Delete + Scenario A subscribe back by Manifest Contract ID!
  await frame.locator("#btn-tierc-open").click();
  await frame.locator("#tierc-modal").waitFor({ state: "visible", timeout: 5_000 });
  const tierCText = (await frame.locator("#tierc-modal").textContent()) || "";
  if (!tierCText.includes("Content-Security-Policy") || !tierCText.includes("Download Builder (.html)")) {
    throw new Error("Missing Freenet CSP explanation or Offline Builder download button in Tier C modal!");
  }
  const turboHref = (await frame.locator("#btn-tierc-turbo-open").getAttribute("href")) || "";
  if (!turboHref.includes("overpass-turbo.eu/?Q=") || !turboHref.endsWith("&R")) {
    throw new Error(`Invalid Overpass Turbo auto-run href: ${turboHref}`);
  }
  console.log("[e2e-basemap] Tier C Overpass Turbo auto-run link verified (0 background requests).");

  // Import #1: Direct Overpass OSM XML saved as extensionless "interpreter" (auto-named + auto-persisted on Freenet!)
  const sampleOsmXml = `<?xml version="1.0" encoding="UTF-8"?>
<osm version="0.6" generator="Overpass API">
  <node id="101" lat="-25.2867" lon="-57.6470">
    <tag k="railway" v="station"/>
    <tag k="name" v="Estaci&#243;n Central"/>
  </node>
  <way id="201">
    <nd ref="1" lat="-25.291" lon="-57.651"/>
    <nd ref="2" lat="-25.2867" lon="-57.6470"/>
    <nd ref="3" lat="-25.282" lon="-57.642"/>
    <tag k="highway" v="primary"/>
    <tag k="name" v="Av. Mariscal L&#243;pez"/>
  </way>
</osm>`;
  await frame.locator("#tierc-file-input").setInputFiles({
    name: "interpreter",
    mimeType: "application/osm3s+xml",
    buffer: Buffer.from(sampleOsmXml, "utf8"),
  });
  await frame.waitForFunction(
    () => {
      const cards = document.querySelectorAll("#tierc-packs-list .tierc-pack-card");
      return cards.length === 1 && (cards[0].textContent || "").includes("Freenet P2P");
    },
    null,
    { timeout: 30_000 }
  );
  const firstCardTitle = (await frame.locator("#tierc-packs-list .tierc-pack-card strong").first().textContent()) || "";
  if (firstCardTitle.toLowerCase().includes("interpreter")) {
    throw new Error(`Expected nearest-city auto-name for generic 'interpreter' XML file, got: ${firstCardTitle}`);
  }
  console.log(`[e2e-basemap] Tier C OSM XML import ('interpreter' -> "${firstCardTitle}") auto-persisted on Freenet!`);

  // Import #2: Second pack (Buenos Aires OSM JSON) -> also auto-persists on Freenet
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
  await frame.waitForFunction(
    () => {
      const cards = Array.from(document.querySelectorAll("#tierc-packs-list .tierc-pack-card"));
      const st = document.getElementById("tierc-status")?.textContent || "";
      return (
        cards.length === 2 &&
        cards.every((c) => (c.textContent || "").includes("Freenet P2P")) &&
        st.includes("survives page reload")
      );
    },
    null,
    { timeout: 30_000 }
  );

  // Toggle the second card OFF (keep 1 ON, 1 OFF) and wait for delegate save before reload!
  const toggleBoxes = frame.locator("#tierc-packs-list input[data-tierc-toggle]");
  const secondPackId = await toggleBoxes.nth(1).getAttribute("data-tierc-toggle");
  await toggleBoxes.nth(1).click();
  await frame.waitForFunction(
    () => (document.getElementById("tierc-status")?.textContent || "").includes("Saved pack state (Off)"),
    null,
    { timeout: 15_000 }
  );

  // Open Share #pack= QR modal for the first pack to grab its Manifest Contract ID
  await frame.locator("button[data-tierc-share]").first().click();
  await frame.locator("#share-modal").waitFor({ state: "visible", timeout: 10_000 });
  const packShareLocal = await frame.locator("#share-url-local").inputValue();
  const packMatch = packShareLocal.match(/[?&#]pack=([A-Za-z0-9_-]+)/);
  if (!packMatch) {
    throw new Error(`Expected #pack=<manifestContractId> in Share modal, got: ${packShareLocal}`);
  }
  const manifestCid = packMatch[1];
  await frame.locator("#btn-share-close").click();
  console.log(`[e2e-basemap] Tier C #pack=${manifestCid.slice(0, 12)}… share link verified!`);

  // FULL PAGE RELOAD on live Freenet -> verify BOTH packs + exact On/Off state survive reload!
  await page.reload({ waitUntil: "domcontentloaded", timeout: 30_000 });
  frame = page;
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
  await frame.waitForFunction(
    () => (document.getElementById("node-status")?.textContent || "").includes("LIVE + Delegate OK"),
    null,
    { timeout: 45_000 }
  );
  await frame.locator("#btn-tierc-open").click();
  await frame.locator("#tierc-modal").waitFor({ state: "visible", timeout: 5_000 });
  try {
    await frame.waitForFunction(
      () => {
        const cards = Array.from(document.querySelectorAll("#tierc-packs-list .tierc-pack-card"));
        return cards.length === 2 && cards.every((c) => (c.textContent || "").includes("Freenet P2P"));
      },
      null,
      { timeout: 30_000 }
    );
  } catch (reloadErr) {
    const diag = await frame.evaluate(() => ({
      packsHtml: document.getElementById("tierc-packs-list")?.textContent?.trim(),
      tierCStatus: document.getElementById("tierc-status")?.textContent?.trim(),
      syncStatus: document.getElementById("freenet-sync-status")?.textContent?.trim(),
      nodeStatus: document.getElementById("node-status")?.textContent?.trim(),
      btnTitle: document.getElementById("btn-tierc-open")?.getAttribute("title"),
    }));
    throw new Error(`Reload persistence check failed: ${JSON.stringify(diag)} — ${(reloadErr).message}`);
  }
  const reloadedToggleOffChecked = await frame
    .locator(`input[data-tierc-toggle="${secondPackId}"]`)
    .isChecked();
  if (reloadedToggleOffChecked) {
    throw new Error(`Expected pack ${secondPackId} to remain unchecked (OFF) after reload!`);
  }
  const tierCBtnActive = await frame
    .locator("#btn-tierc-open")
    .evaluate((el) => el.classList.contains("hd-active"));
  if (!tierCBtnActive) {
    throw new Error("Expected #btn-tierc-open to stay highlighted (hd-active) after reload!");
  }
  console.log("[e2e-basemap] Tier C multi-pack persistence across full Freenet page reload (2/2 packs + On/Off state) verified!");

  // Delete both packs, then subscribe back from Freenet by Manifest Contract ID (Scenario A!)
  await frame.locator("button[data-tierc-delete]").first().click();
  await frame.waitForFunction(
    () => document.querySelectorAll("#tierc-packs-list .tierc-pack-card").length === 1,
    null,
    { timeout: 5_000 }
  );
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

  // Build #91: Community Street Lattice P2P Auto-Discovery (Contribute canonical z14 -> clear local packs & reload -> auto-load without #pack= -> Endorse vote!)
  await frame.locator("#btn-tierc-open").click();
  await frame.locator("#tierc-modal").waitFor({ state: "visible", timeout: 5_000 });
  // Remove previous subscribed pack first so we start with a clean canonical Asuncion z14 cell
  await frame.locator("button[data-tierc-delete]").first().click();
  await frame.waitForFunction(
    () => document.querySelectorAll("#tierc-packs-list .tierc-pack-card").length === 0,
    null,
    { timeout: 5_000 }
  );
  // Canonical z14 cell containing Asuncion (-25.2944, -57.6453): south=-25.3045, west=-57.65645, north=-25.28424, east=-57.63408
  const canonicalAsuncionOsm = JSON.stringify({
    elements: [
      {
        type: "way",
        id: 9101,
        tags: { highway: "primary", name: "Av. Espana Canonical" },
        geometry: [
          { lat: -25.3044, lon: -57.6563 },
          { lat: -25.2944, lon: -57.6453 },
          { lat: -25.2843, lon: -57.6342 },
        ],
      },
      {
        type: "way",
        id: 9102,
        tags: { highway: "residential", name: "Calle Palma Canonical" },
        geometry: [
          { lat: -25.3042, lon: -57.6343 },
          { lat: -25.2844, lon: -57.6562 },
        ],
      },
    ],
  });
  await frame.locator("#tierc-file-input").setInputFiles({
    name: "asuncion-z14-canonical.osm.json",
    mimeType: "application/json",
    buffer: Buffer.from(canonicalAsuncionOsm, "utf8"),
  });
  await frame.waitForFunction(
    () => document.querySelectorAll("#tierc-packs-list .tierc-pack-card").length === 1,
    null,
    { timeout: 30_000 }
  );
  // Click Contribute P2P -> confirm rich dialog -> wait for StreetIndexContract PUT + 18-bit PoW!
  await frame.locator("button[data-tierc-contribute]").first().click();
  await frame.locator("#app-dialog-modal").waitFor({ state: "visible", timeout: 10_000 });
  await frame.locator("#btn-app-dialog-ok").click();
  try {
    await frame.waitForFunction(
      () => (document.getElementById("tierc-status")?.textContent || "").includes("Contributed 1 canonical"),
      null,
      { timeout: 60_000 }
    );
  } catch (contribErr) {
    const diag = await frame.evaluate(() => ({
      tierCStatus: document.getElementById("tierc-status")?.textContent?.trim(),
      commList: document.getElementById("tierc-community-list")?.textContent?.trim(),
      dialogVisible: document.getElementById("app-dialog-modal")?.style.display,
      dialogTitle: document.getElementById("app-dialog-title")?.textContent?.trim(),
      syncStatus: document.getElementById("freenet-sync-status")?.textContent?.trim(),
    }));
    throw new Error(`Build #91 contribute check failed: ${JSON.stringify(diag)} — ${contribErr.message}`);
  }
  console.log("[e2e-basemap] Build #91: Contributed canonical z14 street cell to live Freenet StreetIndexContract!");

  // Delete the local pack so ZERO local Tier C packs remain, then reload with NO #pack= link!
  await frame.locator("button[data-tierc-delete]").first().click();
  await frame.waitForFunction(
    () => document.querySelectorAll("#tierc-packs-list .tierc-pack-card").length === 0,
    null,
    { timeout: 10_000 }
  );
  await page.reload({ waitUntil: "domcontentloaded", timeout: 30_000 });
  frame = page;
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
  await frame.waitForFunction(
    () => (document.getElementById("node-status")?.textContent || "").includes("LIVE + Delegate OK"),
    null,
    { timeout: 45_000 }
  );

  // Jump viewport directly into the Asuncion z14 cell (simulate Peer B zooming into that city!)
  await frame.locator("#place-search-input").fill("-25.2944, -57.6453");
  await frame.locator("#btn-place-search-go").click();
  await page.waitForTimeout(800);

  // Open Tier C modal -> verify ZERO local packs, yet the Community Street tile auto-loaded from Freenet!
  await frame.locator("#btn-tierc-open").click();
  await frame.locator("#tierc-modal").waitFor({ state: "visible", timeout: 5_000 });
  await frame.waitForFunction(
    () => {
      const localCount = document.querySelectorAll("#tierc-packs-list .tierc-pack-card").length;
      const commText = document.getElementById("tierc-community-list")?.textContent || "";
      return localCount === 0 && commText.includes("z14") && commText.includes("Loaded");
    },
    null,
    { timeout: 30_000 }
  );
  console.log("[e2e-basemap] Build #91: Community Street tile auto-discovered & loaded from Freenet with 0 local packs and NO #pack= link!");

  // Endorse the community tile (16-bit anonymous 72h PoW vote) -> verify ▲ 1 appears from live StreetIndexContract!
  await frame.locator("button[data-comm-endorse]").first().click();
  await frame.locator("#app-dialog-modal").waitFor({ state: "visible", timeout: 10_000 });
  await frame.locator("#btn-app-dialog-ok").click();
  await frame.waitForFunction(
    () => (document.getElementById("tierc-community-list")?.textContent || "").includes("▲ 1"),
    null,
    { timeout: 45_000 }
  );
  await frame.locator("#btn-tierc-close").click();
  console.log("[e2e-basemap] Build #91: Anonymous 72h PoW Endorse vote (▲ 1) merged on live Freenet StreetIndexContract!");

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
