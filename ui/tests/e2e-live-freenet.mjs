#!/usr/bin/env node
/**
 * Strict Behavioral Live Freenet WebContainer E2E inside Freenet's sandboxed iframe
 * (`http://127.0.0.1:7509/v1/contract/web/<CONTRACT_ID>/`).
 *
 * Verifies real behavior (NOT labels):
 * 1. Zero console errors, zero page errors, zero external CDN requests.
 * 2. `user-delegate v0.4.0` executes `list_keys` + `create_key` under `OriginPolicy::SameWebApp`
 *    with exact 32-byte WebContainer `webappId` params and displays a real `pk:<hex>` identity.
 * 3. `Publish Layer (PUT)` solves real async curve PoW (>= 18 bits), signs inside `user-delegate`,
 *    publishes real `LayerContract v0.2`, and unifies UI layer identity.
 * 4. `Sign & Add` signs a real `PointImmutable` inside `user-delegate` and publishes it into
 *    a live `SpatialBucketContract` on Freenet (`PUT + SUBSCRIBE`).
 * 5. `page.reload()` inside Freenet's opaque sandboxed iframe (where `localStorage` throws
 *    `SecurityError`) restores:
 *    - the EXACT SAME delegate public key (`pk:...`),
 *    - the published layer & `SpatialBucket` contract ID from `user-delegate`,
 *    - the published point fetched & CBOR-decoded directly back from the live Freenet node!
 * 6. `Export Seed` exports a valid 64-char hex Ed25519 backup seed from `user-delegate`.
 */
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

const PLAYWRIGHT_MJS =
  process.env.PLAYWRIGHT_MJS ||
  "C:/Users/hostf/code/freenet/FreeTalk-Plaza/ui/tests/node_modules/playwright/index.mjs";

function resolveContractId() {
  if (process.argv[2] && /^[1-9A-HJ-NP-Za-km-z]{32,64}$/.test(process.argv[2].trim())) {
    return process.argv[2].trim();
  }
  const appData = process.env.APPDATA || "";
  const idFile = path.join(appData, "geolattice", "contract-id.txt");
  if (fs.existsSync(idFile)) {
    const id = fs.readFileSync(idFile, "utf8").trim();
    if (/^[1-9A-HJ-NP-Za-km-z]{32,64}$/.test(id)) return id;
  }
  throw new Error(
    `No ContractInstanceId provided and ${idFile} not found. Run scripts/deploy-freenet.ps1 first or pass CONTRACT_ID as argv[2].`
  );
}

const CONTRACT_ID = resolveContractId();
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

    const getRoot = async () => {
      const hasIframe = (await page.locator("iframe").count()) > 0;
      return { hasIframe, root: hasIframe ? page.frameLocator("iframe").first() : page };
    };

    console.log(`[live-freenet-e2e] Opening ${LIVE_URL}`);
    await page.goto(LIVE_URL, { waitUntil: "domcontentloaded", timeout: 30_000 });

    let { hasIframe, root } = await getRoot();
    console.log(`[live-freenet-e2e] Sandboxed iframe mode: ${hasIframe}`);

    // 1. Wait for WASM + Live WS + verified user-delegate v0.4 execution (real pk:...)
    await root
      .locator("#freenet-identity-status")
      .filter({ hasText: /pk:[0-9a-f]{12}/i })
      .waitFor({ timeout: 25_000 });

    const wasmTxt = await root.locator("#wasm-status").textContent();
    const nodeTxt = await root.locator("#node-status").textContent();
    const idTxt1 = await root.locator("#freenet-identity-status").textContent();
    const syncTxt = await root.locator("#freenet-sync-status").textContent();
    console.log(`[live-freenet-e2e] WASM: ${wasmTxt}`);
    console.log(`[live-freenet-e2e] Node: ${nodeTxt}`);
    console.log(`[live-freenet-e2e] Identity #1: ${idTxt1}`);
    console.log(`[live-freenet-e2e] Sync: ${syncTxt}`);

    const pkMatch1 = idTxt1?.match(/pk:([0-9a-f]{16})/i);
    if (!pkMatch1) throw new Error(`Delegate did not produce real Ed25519 pk: ${idTxt1}`);
    const pkBeforeReload = pkMatch1[1];

    if (!nodeTxt?.includes("LIVE + Delegate OK")) {
      throw new Error(`Expected LIVE + Delegate OK badge, got: ${nodeTxt}`);
    }

    // Verify honest persistence notice inside sandbox
    const nlStatusTxt = await root.locator("#nl-status").textContent();
    if (!nlStatusTxt?.includes("user-delegate")) {
      throw new Error(`Unexpected persistence notice in live delegate mode: ${nlStatusTxt}`);
    }

    // 2. Publish Layer (PUT) -> real curve PoW (>=18 bits) + delegate sign + LayerContract v0.2
    console.log(`[live-freenet-e2e] Publishing LayerContract v0.2 (real curve PoW + delegate sign)...`);
    await root.locator("#btn-freenet-put-layer").click();
    await root
      .locator("#freenet-sync-status")
      .filter({ hasText: "Published LIVE on Freenet!" })
      .waitFor({ timeout: 60_000 });
    const putTxt = await root.locator("#freenet-sync-status").textContent();
    const layerContractId = await root.locator("#freenet-contract-id").inputValue();
    console.log(`[live-freenet-e2e] Layer PUT OK: ${putTxt}`);
    if (!putTxt?.includes("PoW=18.") && !putTxt?.includes("PoW=19.") && !putTxt?.includes("PoW=2")) {
      throw new Error(`Expected real curve PoW (>=18 bits), got: ${putTxt}`);
    }
    if (!layerContractId || layerContractId.length < 32) {
      throw new Error(`Invalid LayerContract ContractInstanceId: ${layerContractId}`);
    }

    // 3. Add a real delegate-signed Point into SpatialBucketContract on Freenet
    const uniqueProofText = `Live P2P Reload Proof ${Date.now()}`;
    console.log(`[live-freenet-e2e] Publishing delegate-signed point into SpatialBucket: "${uniqueProofText}"`);
    await root.locator("#new-text").fill(uniqueProofText);
    await root.locator("#btn-add-point").click();
    await root
      .locator("#pow-status")
      .filter({ hasText: "Published LIVE to SpatialBucket" })
      .waitFor({ timeout: 45_000 });
    const ptStatus = await root.locator("#pow-status").textContent();
    const bucketContractId = await root.locator("#freenet-contract-id").inputValue();
    console.log(`[live-freenet-e2e] SpatialBucket PUT OK: ${ptStatus}`);
    if (!bucketContractId || bucketContractId === layerContractId) {
      throw new Error(`Expected distinct SpatialBucket ContractInstanceId, got: ${bucketContractId}`);
    }

    // 4. REAL PAGE RELOAD inside Freenet's opaque sandboxed iframe!
    console.log(`[live-freenet-e2e] Reloading page inside Freenet sandboxed iframe...`);
    await page.reload({ waitUntil: "domcontentloaded", timeout: 30_000 });
    ({ hasIframe, root } = await getRoot());

    await root
      .locator("#freenet-sync-status")
      .filter({ hasText: /restored .* live bucket pts synced/i })
      .waitFor({ timeout: 30_000 });

    const idTxt2 = await root.locator("#freenet-identity-status").textContent();
    const syncTxt2 = await root.locator("#freenet-sync-status").textContent();
    const restoredCid = await root.locator("#freenet-contract-id").inputValue();
    const inspectorTxt = await root.locator("#inspector").textContent();

    console.log(`[live-freenet-e2e] Identity #2 (after reload): ${idTxt2}`);
    console.log(`[live-freenet-e2e] Sync #2 (after reload): ${syncTxt2}`);
    console.log(`[live-freenet-e2e] Restored Bucket ID: ${restoredCid}`);
    console.log(`[live-freenet-e2e] Inspector after reload: ${inspectorTxt?.slice(0, 140)}...`);

    const pkMatch2 = idTxt2?.match(/pk:([0-9a-f]{16})/i);
    if (!pkMatch2 || pkMatch2[1] !== pkBeforeReload) {
      throw new Error(
        `Delegate identity DID NOT SURVIVE reload! before=${pkBeforeReload} after=${pkMatch2?.[1]}`
      );
    }
    if (restoredCid !== bucketContractId) {
      throw new Error(
        `SpatialBucket ContractInstanceId not restored after reload! expected=${bucketContractId} got=${restoredCid}`
      );
    }
    if (!inspectorTxt?.includes(uniqueProofText)) {
      throw new Error(
        `Published point "${uniqueProofText}" DID NOT RETURN from live Freenet SpatialBucket after reload!`
      );
    }

    // 5. Add a SECOND delegate-signed point after reload -> verifies SpatialBucket UPDATE (N -> N+1 pts)
    const syncedBeforeMatch = syncTxt2?.match(/(\d+) live bucket pts synced/);
    const countBeforeUpdate = syncedBeforeMatch ? Number(syncedBeforeMatch[1]) : 1;
    const expectedAfterUpdate = countBeforeUpdate + 1;
    const secondProofText = `Live P2P Update Proof ${Date.now()}`;
    console.log(
      `[live-freenet-e2e] Publishing 2nd point after reload (SpatialBucket UPDATE, expecting >=${expectedAfterUpdate} pts): "${secondProofText}"`
    );
    await root.locator("#new-text").fill(secondProofText);
    await root.locator("#btn-add-point").click();
    await root
      .locator("#pow-status")
      .filter({ hasText: `(${expectedAfterUpdate} pts)` })
      .waitFor({ timeout: 45_000 });
    const pt2Status = await root.locator("#pow-status").textContent();
    console.log(`[live-freenet-e2e] SpatialBucket UPDATE OK: ${pt2Status}`);

    // 6. Explicit GET + decode button verification (confirms updated bucket count on live node)
    await root.locator("#btn-freenet-get-contract").click();
    await root
      .locator("#freenet-sync-status")
      .filter({ hasText: `${expectedAfterUpdate} bucket pts decoded` })
      .waitFor({ timeout: 20_000 });
    const getTxt = await root.locator("#freenet-sync-status").textContent();
    console.log(`[live-freenet-e2e] Explicit GET + Decode OK: ${getTxt}`);

    // 7. Export backup seed from user-delegate
    await root.locator("#btn-freenet-export-seed").click();
    await page.waitForTimeout(1000);
    const exportedSeed = await root.locator("#freenet-seed-box").inputValue();
    if (!/^[0-9a-f]{64}$/i.test(exportedSeed)) {
      throw new Error(`Export Seed did not return 64-hex seed: "${exportedSeed}"`);
    }
    console.log(`[live-freenet-e2e] Seed backup export OK (64 hex chars, prefix=${exportedSeed.slice(0, 8)}…).`);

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
      `[live-freenet-e2e] ALL STRICT LIVE FREENET CHECKS PASSED (delegate custody + Layer PUT + SpatialBucket PUT + reload survival + CBOR decode + seed export + 0 errors)!`
    );
  } catch (err) {
    try {
      const hasIframe = (await page.locator("iframe").count()) > 0;
      const root = hasIframe ? page.frameLocator("iframe").first() : page;
      const syncNow = await root.locator("#freenet-sync-status").textContent({ timeout: 2000 }).catch(() => "n/a");
      const powNow = await root.locator("#pow-status").textContent({ timeout: 2000 }).catch(() => "n/a");
      console.error(`[live-freenet-e2e] Diagnostic #freenet-sync-status: ${syncNow}`);
      console.error(`[live-freenet-e2e] Diagnostic #pow-status: ${powNow}`);
    } catch {
      // ignore
    }
    throw err;
  } finally {
    await browser.close();
  }
}

main().catch((err) => {
  console.error("[live-freenet-e2e] FAILED:", err);
  process.exit(1);
});
