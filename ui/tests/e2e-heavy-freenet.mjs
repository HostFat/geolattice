/**
 * Live Freenet Heavy Layer E2E Suite (`GeoLattice #26`):
 *
 * Verifies against the REAL Freenet node (isolated ocean cell `0.0, 0.0`):
 * 1. User A (`pk_A`) creates & publishes a `Heavy` layer (`LayerContract` + `LDI` + `LAYER_META`).
 * 2. User A publishes a Heavy point with a **6,000-byte body** (impossible in Light `<= 4 KiB`!)
 *    AND a **650 KiB multi-chunk PDF** (automatically split into **2 chunks** `512 KiB + 138 KiB`
 *    via `MediaChunkContract` + `MediaManifestContract`) -> `PointHeavyContract` + `TileIndexContract` + `ShardManifest`!
 * 3. User A appends a live **`PointRevision #1`** on `PointHeavyContract`!
 * 4. User B (`pk_B`, distinct 2nd Ed25519 identity with clean workspace) discovers the Heavy layer via LDI,
 *    fetches the lightweight `TileIndexContract` pin, lazy-loads the full 64 KiB `PointHeavyContract`
 *    (verifying 6,000-byte body + `PointRevision #1`), and reassembles the 2-chunk 650 KiB PDF from `MediaManifestContract`!
 * 5. Restores Owner `pk_A`, asserts 0 console errors, 0 page errors, 0 external URLs (Zero-CDN).
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

const PLAYWRIGHT_MJS =
  "C:/Users/hostf/code/freenet/FreeTalk-Plaza/ui/tests/node_modules/playwright/index.mjs";

function resolveContractId() {
  if (process.env.GEOLATTICE_CONTRACT_ID) return process.env.GEOLATTICE_CONTRACT_ID.trim();
  const idFile = path.join(process.env.APPDATA || "", "geolattice", "contract-id.txt");
  if (fs.existsSync(idFile)) return fs.readFileSync(idFile, "utf8").trim();
  throw new Error(`No ContractInstanceId found at ${idFile}`);
}

const CONTRACT_ID = resolveContractId();
const NODE_PORT = process.env.GEOLATTICE_NODE_PORT || "7509";
const LIVE_URL =
  process.env.GEOLATTICE_LIVE_URL || `http://127.0.0.1:${NODE_PORT}/v1/contract/web/${CONTRACT_ID}/`;

async function main() {
  const { chromium } = await import(pathToFileURL(PLAYWRIGHT_MJS).href);
  const browser = await chromium.launch({ headless: true });
  const page = await browser.newPage({ viewport: { width: 1280, height: 860 } });
  const consoleErrors = [];
  const pageErrors = [];
  const externalRequests = [];

  page.on("dialog", async (dialog) => {
    await dialog.accept();
  });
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

  try {
    console.log(`[heavy-e2e] Opening ${LIVE_URL}`);
    await page.goto(LIVE_URL, { waitUntil: "domcontentloaded", timeout: 30_000 });
    const { root } = await getRoot();

    await root
      .locator("#freenet-sync-status")
      .filter({ hasText: /user-delegate v0\.4 verified/i })
      .waitFor({ timeout: 35_000 });
    const brandTxt = await root.locator("#brand-title").textContent();
    console.log(`[heavy-e2e] Brand: "${brandTxt}"`);

    const advBtn = root.locator("#btn-toggle-advanced-ui");
    if ((await advBtn.count()) > 0 && (await advBtn.getAttribute("aria-pressed")) !== "true") {
      await advBtn.click();
    }

    // Backup Owner seedA so we leave the delegate clean at the end
    await root.locator("#btn-freenet-export-seed").click();
    await root
      .locator("#freenet-sync-status")
      .filter({ hasText: /Exported 32-byte Ed25519 seed/i })
      .waitFor({ timeout: 25_000 });
    const seedA = await root.locator("#freenet-seed-box").inputValue();
    if (!/^[0-9a-f]{64}$/i.test(seedA)) throw new Error(`Invalid seedA: ${seedA}`);
    await root.locator("#freenet-seed-box").fill("");

    // Reset to clean demos
    await root.locator("#btn-new-layer-open").click();
    await root.locator("#btn-reset-demo").click();
    await page.waitForTimeout(400);

    // 1. Create & publish a REAL Heavy layer in isolated ocean cell (0.0, 0.0)
    const heavyLayerName = `NullIsland Heavy v26 ${Date.now()}`;
    await root.locator("#btn-new-layer-open").click();
    await root.locator("#nl-name").fill(heavyLayerName);
    await root.locator("#nl-desc").fill("Live Heavy layer testing 64KiB PointHeavy + TileIndex + 2-chunk 650KiB MediaManifest");
    await root.locator("#nl-weight").selectOption("Heavy");
    await root.locator("#nl-area").fill("25");
    await root.locator("#nl-lat").fill("0.0000");
    await root.locator("#nl-lon").fill("0.0000");
    await root.locator("#btn-new-layer-create").click();
    await root.locator("#new-layer-modal").waitFor({ state: "hidden", timeout: 15_000 });

    await root.locator("#btn-freenet-put-layer").click();
    await root
      .locator("#freenet-sync-status")
      .filter({ hasText: /Published LIVE on Freenet!.*LDI=.*Meta=/ })
      .waitFor({ timeout: 60_000 });
    console.log(`[heavy-e2e] Heavy Layer published: ${await root.locator("#freenet-sync-status").textContent()}`);

    // 2. Publish a Heavy point with 6,000-byte body (> Light 4 KiB!) + 650 KiB multi-chunk PDF (2 chunks!)
    const longDossierMarker = `HEAVY_DOSSIER_MARKER_${Date.now()}`;
    const longBody = `${longDossierMarker} ` + "Civic engineering audit report section. ".repeat(150);
    const multiChunkPdf = Buffer.concat([
      Buffer.from("%PDF-1.4\n% GeoLattice Heavy 2-chunk PDF test\n"),
      crypto.randomBytes(650 * 1024),
      Buffer.from("\n%%EOF\n"),
    ]);

    await root.locator("#draft-lat").fill("0.0200");
    await root.locator("#draft-lat").dispatchEvent("change");
    await root.locator("#draft-lon").fill("0.0200");
    await root.locator("#draft-lon").dispatchEvent("change");
    await root.locator("#new-text").fill(longBody);
    await root.locator("#new-point-media").setInputFiles({
      name: "heavy-dossier-650kb.pdf",
      mimeType: "application/pdf",
      buffer: multiChunkPdf,
    });
    await root.locator("#btn-add-point").click();
    await root
      .locator("#pow-status")
      .filter({ hasText: /Published LIVE HEAVY Point.*MediaManifest=.*\(2 chunks\)/ })
      .waitFor({ timeout: 90_000 });
    console.log(`[heavy-e2e] Heavy 6KB Point + 650KB 2-chunk MediaManifest OK: ${await root.locator("#pow-status").textContent()}`);

    // Verify scrollable Inspector body box + Expand / Collapse toggle on long 6KB dossier!
    const toggleBtn = root.locator("[data-toggle-inspector-body]");
    await toggleBtn.waitFor({ timeout: 10_000 });
    await toggleBtn.click();
    await toggleBtn.filter({ hasText: "Collapse text" }).waitFor({ timeout: 5_000 });
    await toggleBtn.click();
    await toggleBtn.filter({ hasText: /Expand full text/ }).waitFor({ timeout: 5_000 });
    console.log(`[heavy-e2e] Scrollable Heavy Inspector box + Expand/Collapse toggle OK!`);

    // Verify reassembled multi-chunk PDF download link appears in Inspector
    await root.locator("a[data-live-media-doc]").waitFor({ timeout: 30_000 });
    console.log(`[heavy-e2e] Reassembled 2-chunk PDF rendered in User A Inspector!`);

    // 3. Append live PointRevision #1 on PointHeavyContract!
    const revMarker = `REVISION_UPDATE_1_${Date.now()}`;
    await root.locator("#heavy-rev-text").fill(revMarker);
    await root.locator("#btn-append-revision").click();
    await root
      .locator("#freenet-sync-status")
      .filter({ hasText: /PointRevision #1 LIVE on PointHeavyContract/ })
      .waitFor({ timeout: 45_000 });
    console.log(`[heavy-e2e] Live PointRevision #1 OK: ${await root.locator("#freenet-sync-status").textContent()}`);

    // 4. Switch to User B (pk_B) -> reset workspace -> discover Heavy layer -> lazy-load PointHeavy + Revision + 2-chunk PDF!
    const seedB = crypto.randomBytes(32).toString("hex");
    await root.locator("#freenet-seed-box").fill(seedB);
    await root.locator("#btn-freenet-import-seed").click();
    await root
      .locator("#freenet-sync-status")
      .filter({ hasText: /Imported Ed25519 identity pk:/ })
      .waitFor({ timeout: 15_000 });

    await root.locator("#btn-new-layer-open").click();
    await root.locator("#btn-reset-demo").click();
    await page.waitForTimeout(400);

    await root.locator("#draft-lat").fill("0.0000");
    await root.locator("#draft-lat").dispatchEvent("change");
    await root.locator("#draft-lon").fill("0.0000");
    await root.locator("#draft-lon").dispatchEvent("change");
    await root.locator("#btn-pan-to-draft").click();
    await root.locator("#btn-freenet-discover-ldi").click();
    await root
      .locator("#freenet-sync-status")
      .filter({ hasText: /LDI Discovery OK! \+[1-9]/ })
      .waitFor({ timeout: 35_000 });

    await root.locator("#btn-layer-explorer").click();
    await root.locator('#le-tabs button[data-le-tab="network"]').click();
    await root.locator("#le-search").fill(heavyLayerName);
    await page.waitForTimeout(250);
    const heavyMatchCount = await root.locator("#le-list .le-card").count();
    if (heavyMatchCount < 1) {
      throw new Error(`User B did not discover Heavy layer "${heavyLayerName}" in Layer Explorer!`);
    }
    await root.locator("#le-list .le-card button[data-le-open]").first().click();

    // User B fetches TileIndex summary -> auto-selects pin -> lazy-loads PointHeavyContract (6KB dossier + Revision #1) + 2-chunk PDF!
    await root
      .locator("#inspector")
      .filter({ hasText: longDossierMarker })
      .waitFor({ timeout: 35_000 });
    await root
      .locator("#inspector")
      .filter({ hasText: revMarker })
      .waitFor({ timeout: 15_000 });
    await root.locator("a[data-live-media-doc]").waitFor({ timeout: 30_000 });
    console.log(`[heavy-e2e] User B lazy-loaded full 6KB PointHeavyContract + PointRevision #1 + reassembled 2-chunk 650KB PDF from Freenet!`);

    // Restore Owner seedA -> physically retire the 2-chunk MediaManifest on-chain (Bug B verification!)
    await root.locator("#freenet-seed-box").fill(seedA);
    await root.locator("#btn-freenet-import-seed").click();
    await root
      .locator("#freenet-sync-status")
      .filter({ hasText: /Imported Ed25519 identity pk:/ })
      .waitFor({ timeout: 15_000 });

    const retireBtn = root.locator("button[data-retire-blob]").first();
    const retiredHash = await retireBtn.getAttribute("data-retire-blob");
    await retireBtn.click();
    await root
      .locator(`div[data-media-retired="${retiredHash}"]`)
      .waitFor({ timeout: 30_000 });
    const retireSyncText = (await root.locator("#freenet-sync-status").textContent()) ?? "";
    if (!retireSyncText.includes("2/2 chunks erased")) {
      throw new Error(`Expected live 2/2 chunks erased on MediaManifest retirement, got: ${retireSyncText}`);
    }
    console.log(`[heavy-e2e] Multi-chunk MediaManifest physical retirement LIVE OK: ${retireSyncText}`);

    if (consoleErrors.length > 0) throw new Error(`Console errors: ${consoleErrors.join(" | ")}`);
    if (pageErrors.length > 0) throw new Error(`Page errors: ${pageErrors.join(" | ")}`);
    if (externalRequests.length > 0) throw new Error(`Zero-CDN violation: ${externalRequests.join(", ")}`);

    console.log(
      `[heavy-e2e] ALL HEAVY LAYER CHECKS PASSED (TileIndex + 64KiB PointHeavy + 2-chunk MediaManifest + PointRevision + 2-User Lazy Load, 0 errors, 0 external URLs)!`
    );
  } catch (err) {
    try {
      const { root } = await getRoot();
      console.error(`[diag] #freenet-sync-status: ${await root.locator("#freenet-sync-status").textContent({ timeout: 1500 }).catch(() => "n/a")}`);
      console.error(`[diag] #pow-status: ${await root.locator("#pow-status").textContent({ timeout: 1500 }).catch(() => "n/a")}`);
      console.error(`[diag] #inspector: ${(await root.locator("#inspector").textContent({ timeout: 1500 }).catch(() => "n/a"))?.slice(-450)}`);
    } catch {
      // ignore
    }
    throw err;
  } finally {
    await browser.close();
  }
}

main().catch((err) => {
  console.error("[heavy-e2e] FAILED:", err);
  process.exit(1);
});
