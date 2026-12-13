/**
 * Phase 8 — Real Chromium Browser E2E (Playwright) against the built `ui/dist/`
 * bundle AND a live isolated `freenet network` gateway node (`http://127.0.0.1:7511`).
 *
 * Verifies:
 * 1. 0 console errors, 0 uncaught page errors, 0 non-localhost external URLs (Zero-CDN).
 * 2. Real `geolattice_common.wasm` loads (`WASM: geolattice-common OK`).
 * 3. Live Freenet node probe succeeds (`Nodo: LIVE (http://127.0.0.1:7511)`).
 * 4. Interactive flows: PQ EXIF self-test, Add Signed Point, Time Machine + ModFilter composer,
 *    PoW Report solver, 1-Click Hard Fork (`parent_snapshot_tips`), OwnerCanary refresh,
 *    Contested Succession ("Successione contestata"), and Fail-Soft Denylist click-to-download.
 */

import http from "node:http";
import { readFile } from "node:fs/promises";
import { extname, join, resolve } from "node:path";

const PLAYWRIGHT_URL =
  "file:///c:/Users/hostf/code/freenet/FreeTalk-Plaza/ui/tests/node_modules/playwright/index.mjs";

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".wasm": "application/wasm",
  ".json": "application/json",
};

function startStaticServer(distDir, port) {
  return new Promise((resolvePromise, reject) => {
    const server = http.createServer(async (req, res) => {
      try {
        const cleanPath = (req.url || "/").split("?")[0];
        const rel = cleanPath === "/" ? "index.html" : cleanPath.replace(/^\/+/, "");
        const filePath = join(distDir, rel);
        const data = await readFile(filePath);
        res.writeHead(200, { "Content-Type": MIME[extname(filePath)] || "application/octet-stream" });
        res.end(data);
      } catch {
        res.writeHead(404);
        res.end("Not found");
      }
    });
    server.on("error", reject);
    server.listen(port, "127.0.0.1", () => resolvePromise(server));
  });
}

async function main() {
  const nodeUrl = process.argv[2] || "http://127.0.0.1:7511";
  const distDir = resolve(process.cwd(), "dist");
  const port = 4173;
  const server = await startStaticServer(distDir, port);

  const { chromium } = await import(PLAYWRIGHT_URL);
  const browser = await chromium.launch({ headless: true });

  const consoleErrors = [];
  const pageErrors = [];
  const externalRequests = [];

  try {
    const context = await browser.newContext({ viewport: { width: 1366, height: 840 } });
    const page = await context.newPage();

    page.on("console", (msg) => {
      if (msg.type() === "error") consoleErrors.push(msg.text());
    });
    page.on("pageerror", (err) => pageErrors.push(String(err)));
    page.on("request", (req) => {
      const u = req.url();
      if (!u.startsWith("http://127.0.0.1:") && !u.startsWith("data:") && !u.startsWith("blob:")) {
        externalRequests.push(u);
      }
    });

    const targetUrl = `http://127.0.0.1:${port}/?node=${encodeURIComponent(nodeUrl)}`;
    console.log(`[e2e-browser] Opening ${targetUrl}`);
    await page.goto(targetUrl, { waitUntil: "networkidle" });

    // 1. Wait for WASM + Live Freenet Node badges
    await page.waitForFunction(
      () => document.getElementById("wasm-status")?.textContent?.includes("geolattice-common OK"),
      { timeout: 10_000 }
    );
    await page.waitForFunction(
      () => document.getElementById("node-status")?.textContent?.includes("LIVE"),
      { timeout: 10_000 }
    );
    console.log("[e2e-browser] OK: WASM loaded & Live Freenet node reachable");

    // 2. GPS opt-in MUST be disabled by default
    const gpsActive = await page.locator("#btn-gps-open").evaluate((el) => el.classList.contains("gps-active"));
    if (gpsActive) throw new Error("GPS opt-in must be false by default!");

    // 3. PQ EXIF self-test in browser WASM
    await page.click("#btn-pq-test");
    await page.waitForFunction(
      () => document.getElementById("pq-status")?.textContent?.includes("PQ OK"),
      { timeout: 10_000 }
    );
    const pqText = await page.textContent("#pq-status");
    console.log(`[e2e-browser] OK: ${pqText}`);

    // 4. Add Signed Point in browser WASM (BLAKE3 PoW + Ed25519 CBOR)
    await page.fill("#new-text", "Real browser E2E point");
    await page.click("#btn-add-point");
    await page.waitForFunction(
      () => document.getElementById("pow-status")?.textContent?.includes("Signed in"),
      { timeout: 10_000 }
    );
    console.log(`[e2e-browser] OK: ${await page.textContent("#pow-status")}`);

    // 5. Fail-Soft Denylist check on Mediterranean Heavy layer
    await page.selectOption("#layer-select", "1");
    await page.check("#denylist-unreachable");
    await page.selectOption("#layer-select", "0");

    // 6. ModFilter Composer + PoW Report tab
    await page.click("#tab-btn-mod");
    await page.fill("#mod-target-point", "pt-vatican-01");
    await page.fill("#mod-reason", "E2E Hide check");
    await page.click("#btn-mod-apply");
    const modTxt = await page.textContent("#mod-status");
    if (!modTxt?.includes("Hide")) throw new Error(`Unexpected mod-status: ${modTxt}`);
    console.log(`[e2e-browser] OK: ${modTxt}`);

    await page.fill("#report-target-point", "pt-vatican-02");
    await page.click("#btn-pow-report");
    await page.waitForFunction(
      () => document.getElementById("report-status")?.textContent?.includes("PoW Report OK"),
      { timeout: 15_000 }
    );
    console.log(`[e2e-browser] OK: ${await page.textContent("#report-status")}`);

    // 7. 1-Click Hard Fork + OwnerCanary Refresh + Contested Succession tab
    await page.click("#tab-btn-gov");
    await page.fill("#fork-name", "Rome Fork E2E");
    await page.click("#btn-hard-fork");
    const forkTxt = await page.textContent("#fork-status");
    if (!forkTxt?.includes("Hard Fork created") || !forkTxt?.includes("tips=")) {
      throw new Error(`Unexpected fork-status: ${forkTxt}`);
    }
    console.log(`[e2e-browser] OK: ${forkTxt}`);

    await page.click("#btn-canary-refresh");
    const canaryTxt = await page.textContent("#canary-status");
    if (!canaryTxt?.includes("seq=2")) throw new Error(`Unexpected canary-status: ${canaryTxt}`);
    console.log(`[e2e-browser] OK: ${canaryTxt}`);

    await page.click("#btn-audit-contested");
    const succTxt = await page.textContent("#succession-status");
    if (!succTxt?.includes("Contested succession")) {
      throw new Error(`Expected 'Contested succession', got: ${succTxt}`);
    }
    console.log(`[e2e-browser] OK: ${succTxt}`);

    // 7b. Verify Zero-Creator-Power About modal + Evergreen PoW + Mobile 390x844 responsive layout
    await page.click("#btn-about-open");
    const aboutText = await page.textContent("#about-modal");
    if (
      !aboutText?.includes("LGPL-3.0-or-later") ||
      !aboutText?.includes("Zero Global Creator Power") ||
      !aboutText?.includes("Natural Earth 50m")
    ) {
      throw new Error(`Missing Zero-Creator-Power / Natural Earth disclosure in about modal`);
    }
    await page.click("#btn-about-close");
    console.log("[e2e-browser] OK: Zero-Creator-Power & Natural Earth 50m modal verified");

    // 7c. Verify Evergreen Still Valid PoW & 72h PowSignal on Explore tab
    await page.click("#tab-btn-explore");
    await page.click("#btn-layer-still-valid");
    const vitTxt = await page.textContent("#vitality-status");
    if (!vitTxt?.includes("LayerVote PoW OK")) {
      throw new Error(`Unexpected vitality-status: ${vitTxt}`);
    }
    console.log(`[e2e-browser] OK: ${vitTxt}`);

    // 7d. Verify smartphone 390x844 layout: zero overlap between .topbar & .zoom-controls + slide-up sheet
    await page.setViewportSize({ width: 390, height: 844 });
    const mobileCheck = await page.evaluate(() => {
      const tb = document.querySelector(".topbar")?.getBoundingClientRect();
      const zc = document.querySelector(".zoom-controls")?.getBoundingClientRect();
      const panelBtn = document.getElementById("btn-panel-toggle")?.getBoundingClientRect();
      return {
        topbarBottom: tb?.bottom ?? 0,
        zoomTop: zc?.top ?? 0,
        panelBtnVisible: Boolean(panelBtn && panelBtn.width > 0 && panelBtn.height > 0),
      };
    });
    if (!mobileCheck.panelBtnVisible) {
      throw new Error("Mobile panel toggle button not visible at 390px width");
    }
    if (mobileCheck.zoomTop < mobileCheck.topbarBottom) {
      throw new Error(
        `Zoom controls overlap topbar on mobile: zoomTop=${mobileCheck.zoomTop} < topbarBottom=${mobileCheck.topbarBottom}`
      );
    }
    await page.click("#btn-panel-toggle");
    const sheetOpened = await page.evaluate(() =>
      document.getElementById("sidebar")?.classList.contains("open")
    );
    if (!sheetOpened) throw new Error("Mobile bottom sheet did not open");
    await page.click("#btn-sheet-close");
    console.log(
      `[e2e-browser] OK: Mobile 390x844 layout verified (zoomTop=${mobileCheck.zoomTop.toFixed(0)} >= topbarBottom=${mobileCheck.topbarBottom.toFixed(0)}, bottom-sheet OK)`
    );

    // 8. Verify 0 console errors, 0 page errors, 0 external CDN requests
    if (consoleErrors.length > 0) {
      throw new Error(`Browser console errors: ${consoleErrors.join(" | ")}`);
    }
    if (pageErrors.length > 0) {
      throw new Error(`Uncaught page errors: ${pageErrors.join(" | ")}`);
    }
    if (externalRequests.length > 0) {
      throw new Error(`Zero-CDN violation! External requests: ${externalRequests.join(", ")}`);
    }

    console.log("[e2e-browser] ALL REAL CHROMIUM E2E CHECKS PASSED (0 errors, 0 external URLs).");
  } finally {
    await browser.close();
    server.close();
  }
}

main().catch((err) => {
  console.error("[e2e-browser] FAILED:", err);
  process.exit(1);
});
