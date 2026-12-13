#!/usr/bin/env node
/**
 * Live Freenet WebContainer E2E verification inside Freenet's sandboxed iframe
 * (`http://127.0.0.1:7509/v1/contract/web/<CONTRACT_ID>/`).
 *
 * Verifies:
 * 1. Zero console errors, zero page errors, zero external CDN requests.
 * 2. `geolattice_common.wasm` + `world-ne50m.glmap` load cleanly inside Freenet iframe.
 * 3. Live native WebSocket connects and registers `user-delegate v0.3.0` (BLAKE3 verified).
 * 4. Real `Publish Layer (PUT)` publishes a live `LayerContract v0.2` to Freenet,
 *    and `GET` fetches + subscribes to it back from the live node!
 */
import { pathToFileURL } from "node:url";

const PLAYWRIGHT_MJS =
  process.env.PLAYWRIGHT_MJS ||
  "C:/Users/hostf/code/freenet/FreeTalk-Plaza/ui/tests/node_modules/playwright/index.mjs";

const CONTRACT_ID = process.argv[2] || "757fEs3yQBnuP6bceyair8KWigV7dvyKMh4u2ceuYnBN";
const LIVE_URL = `http://127.0.0.1:7509/v1/contract/web/${CONTRACT_ID}/`;

async function main() {
  const { chromium } = await import(pathToFileURL(PLAYWRIGHT_MJS).href);
  const browser = await chromium.launch({ headless: true });
  try {
    const page = await browser.newPage({ viewport: { width: 1280, height: 820 } });
    const consoleErrors = [];
    const pageErrors = [];
    const externalRequests = [];

    page.on("console", (msg) => {
      if (msg.type() === "error") consoleErrors.push(msg.text());
    });
    page.on("pageerror", (err) => pageErrors.push(err.message));
    page.on("request", (req) => {
      const url = req.url();
      if (
        !url.startsWith("http://127.0.0.1:") &&
        !url.startsWith("http://localhost:") &&
        !url.startsWith("ws://127.0.0.1:") &&
        !url.startsWith("ws://localhost:") &&
        !url.startsWith("data:") &&
        !url.startsWith("blob:")
      ) {
        externalRequests.push(url);
      }
    });

    console.log(`[live-freenet-e2e] Opening ${LIVE_URL}`);
    await page.goto(LIVE_URL, { waitUntil: "domcontentloaded", timeout: 30_000 });

    // Freenet serves web containers inside a sandboxed iframe; detect iframe vs direct DOM
    const hasIframe = (await page.locator("iframe").count()) > 0;
    const root = hasIframe ? page.frameLocator("iframe").first() : page;
    console.log(`[live-freenet-e2e] Sandboxed iframe mode: ${hasIframe}`);

    // 1. Wait for WASM + Live WS + user-delegate v0.3
    await root.locator("#wasm-status").waitFor({ timeout: 20_000 });
    await page.waitForTimeout(2500);
    const wasmTxt = await root.locator("#wasm-status").textContent();
    const nodeTxt = await root.locator("#node-status").textContent();
    const syncTxt = await root.locator("#freenet-sync-status").textContent();
    console.log(`[live-freenet-e2e] WASM: ${wasmTxt}`);
    console.log(`[live-freenet-e2e] Node: ${nodeTxt}`);
    console.log(`[live-freenet-e2e] Sync: ${syncTxt}`);

    if (!wasmTxt?.includes("geolattice-common OK")) {
      throw new Error(`WASM did not load cleanly: ${wasmTxt}`);
    }
    if (!syncTxt?.includes("user-delegate v0.3 registered")) {
      throw new Error(`Live Freenet WebSocket / user-delegate did not register: ${syncTxt}`);
    }

    // 2. Click Publish Layer (PUT) -> real LayerContract v0.2 on Freenet
    await root.locator("#btn-freenet-put-layer").click();
    await root
      .locator("#freenet-sync-status")
      .filter({ hasText: "Published LIVE on Freenet!" })
      .waitFor({ timeout: 25_000 });
    const putTxt = await root.locator("#freenet-sync-status").textContent();
    const publishedId = await root.locator("#freenet-contract-id").inputValue();
    console.log(`[live-freenet-e2e] OK: ${putTxt}`);
    if (!publishedId || publishedId.length < 20) {
      throw new Error(`Invalid published ContractInstanceId: ${publishedId}`);
    }

    // 3. Click GET -> fetches & subscribes back from Freenet
    await root.locator("#btn-freenet-get-contract").click();
    await root
      .locator("#freenet-sync-status")
      .filter({ hasText: "GET + SUBSCRIBE OK" })
      .waitFor({ timeout: 20_000 });
    const getTxt = await root.locator("#freenet-sync-status").textContent();
    console.log(`[live-freenet-e2e] OK: ${getTxt}`);

    if (consoleErrors.length > 0) {
      throw new Error(`Console errors: ${consoleErrors.join(" | ")}`);
    }
    if (pageErrors.length > 0) {
      throw new Error(`Page errors: ${pageErrors.join(" | ")}`);
    }
    if (externalRequests.length > 0) {
      throw new Error(`Zero-CDN violation: ${externalRequests.join(", ")}`);
    }

    console.log(
      `[live-freenet-e2e] ALL LIVE FREENET WEBCONTAINER CHECKS PASSED (0 errors, 0 external URLs).`
    );
  } finally {
    await browser.close();
  }
}

main().catch((err) => {
  console.error("[live-freenet-e2e] FAILED:", err);
  process.exit(1);
});
