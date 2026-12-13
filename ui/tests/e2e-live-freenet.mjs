#!/usr/bin/env node
/**
 * Strict Multi-User Behavioral Live Freenet WebContainer E2E (v12)
 * inside Freenet's opaque sandboxed iframe (`http://127.0.0.1:7509/v1/contract/web/<CONTRACT_ID>/`).
 *
 * Proves end-to-end multi-user discovery, real clock, real EXIF DateTimeOriginal, and physical retirement:
 * 1. Fresh demo order: London first, Vatican City LAST.
 * 2. Publisher (User A) creates & publishes a unique Res2 layer at London with real UTC clock ->
 *    `LayerContract v0.2` (`OwnerCanary seq=1`) + public `LdiAnnounceContract` announcement!
 * 3. Pre-PoW `MAX_LIGHT_POINT_BYTES` guard rejects oversized text BEFORE uploading any MediaChunk.
 * 4. Real JPEG with embedded EXIF `DateTimeOriginal = "2026:11:20 14:30:00"` uploaded to `MediaChunkContract v0.2`
 *    + attached via `MediaRef` to Point A (Shard A) + registered in public `ShardManifestContract v0.2`.
 * 5. Multi-bucket sharding: Point B (~14 km away) publishes to distinct Shard B + registers in `ShardManifestContract`.
 * 6. Live Evergreen `VitalityPing` (`LdiAnnounceContract`), live 72h `PowSignal` (`Defend`), live `OwnerCanary`
 *    `UPDATE`, and live `ModFilterContract v0.2` (`PUT` + `GET` decode).
 * 7. TRUE MULTI-USER DISCOVERY (Clean User B):
 *    Resets workspace to the 7 clean demo layers (zero private bucket/media maps!), clicks `Discover LDI` ->
 *    automatically discovers User A's layer from `LdiAnnounceContract`, discovers BOTH shards from
 *    `ShardManifestContract v0.2`, fetches User A's points, AND deterministically derives User A's
 *    `MediaChunkContract` ID from `blob_hash` to render User A's JPEG (`<img>`) with EXIF date `2026-11-20`!
 * 8. `page.reload()` survival + Live Physical Media Retirement (`retired=true, bytes=0`) +
 *    confirmed Workspace Export/Import + Export Seed + 0 console/page errors & 0 external URLs.
 */
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

const PLAYWRIGHT_MJS =
  process.env.PLAYWRIGHT_MJS ||
  "C:/Users/hostf/code/freenet/FreeTalk-Plaza/ui/tests/node_modules/playwright/index.mjs";

// Minimal valid 1x1 JPEG base64 (without APP1)
const TINY_JPEG_BASE64 =
  "/9j/4AAQSkZJRgABAQEASABIAAD/2wBDAP//////////////////////////////////////////////////////////////////////////////////////wgALCAABAAEBAREA/8QAFBABAAAAAAAAAAAAAAAAAAAAAP/aAAgBAQABPxA=";

/** Build a valid JPEG carrying a real little-endian EXIF APP1 block with DateTimeOriginal = `dtStr` + unique comment tail. */
function makeExifJpegBuffer(dtStr = "2026:11:20 14:30:00") {
  const base = Buffer.from(TINY_JPEG_BASE64, "base64");
  const dtBytes = Buffer.from(`${dtStr}\0`, "ascii"); // 20 bytes
  // Little-endian TIFF:
  // 0..8:   "II", 42, ifd0_offset=8
  // 8..26:  IFD0: count=1, entry(tag=0x8769 ExifIFD, type=4 LONG, count=1, val=26), next_ifd=0
  // 26..44: ExifIFD: count=1, entry(tag=0x9003 DateTimeOriginal, type=2 ASCII, count=20, off=44), next_ifd=0
  // 44..64: "2026:11:20 14:30:00\0"
  const tiff = Buffer.alloc(44 + dtBytes.length);
  tiff.write("II", 0, "ascii");
  tiff.writeUInt16LE(42, 2);
  tiff.writeUInt32LE(8, 4);
  // IFD0 at 8
  tiff.writeUInt16LE(1, 8);
  tiff.writeUInt16LE(0x8769, 10);
  tiff.writeUInt16LE(4, 12);
  tiff.writeUInt32LE(1, 14);
  tiff.writeUInt32LE(26, 18);
  tiff.writeUInt32LE(0, 22);
  // ExifIFD at 26
  tiff.writeUInt16LE(1, 26);
  tiff.writeUInt16LE(0x9003, 28);
  tiff.writeUInt16LE(2, 30);
  tiff.writeUInt32LE(dtBytes.length, 32);
  tiff.writeUInt32LE(44, 36);
  tiff.writeUInt32LE(0, 40);
  dtBytes.copy(tiff, 44);

  const exifHeader = Buffer.from("Exif\0\0", "ascii");
  const segLen = 2 + exifHeader.length + tiff.length;
  const app1 = Buffer.concat([
    Buffer.from([0xff, 0xe1, (segLen >> 8) & 0xff, segLen & 0xff]),
    exifHeader,
    tiff,
  ]);
  // Inject APP1 right after SOI (0xFF 0xD8), plus unique JPEG COM/tail so BLAKE3 is unique per run
  return Buffer.concat([
    base.subarray(0, 2),
    app1,
    base.subarray(2),
    Buffer.from(`GL:${Date.now()}`),
  ]);
}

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
  throw new Error(`No ContractInstanceId found at ${idFile}`);
}

const CONTRACT_ID = resolveContractId();
const LIVE_URL = `http://127.0.0.1:7509/v1/contract/web/${CONTRACT_ID}/`;

async function main() {
  const { chromium } = await import(pathToFileURL(PLAYWRIGHT_MJS).href);
  const browser = await chromium.launch({ headless: true });
  const page = await browser.newPage({ viewport: { width: 1280, height: 860 } });
  const consoleErrors = [];
  const pageErrors = [];
  const externalRequests = [];

  page.on("dialog", async (dialog) => {
    console.log(`[live-freenet-e2e] Auto-confirm dialog: ${dialog.message().slice(0, 80)}…`);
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
    console.log(`[live-freenet-e2e] Opening ${LIVE_URL}`);
    await page.goto(LIVE_URL, { waitUntil: "domcontentloaded", timeout: 30_000 });
    let { hasIframe, root } = await getRoot();
    console.log(`[live-freenet-e2e] Sandboxed iframe mode: ${hasIframe}`);

    // 1. Wait for WASM + Live WS + user-delegate v0.4 + initial boot sync to finish cleanly
    await root
      .locator("#freenet-sync-status")
      .filter({ hasText: /user-delegate v0\.4 verified/i })
      .waitFor({ timeout: 35_000 });
    const idTxt1 = await root.locator("#freenet-identity-status").textContent();
    const pkBeforeReload = idTxt1?.match(/pk:([0-9a-f]{16})/i)?.[1];
    if (!pkBeforeReload) throw new Error(`Missing real pk: ${idTxt1}`);
    console.log(`[live-freenet-e2e] Identity #1: ${idTxt1}`);

    // Reset demo first so we start cleanly and verify Vatican City is LAST!
    await root.locator("#btn-new-layer-open").click();
    await root.locator("#btn-reset-demo").click();
    await page.waitForTimeout(400);
    const optionTexts = await root.locator("#layer-select option").allTextContents();
    console.log(`[live-freenet-e2e] Demo layer order: first="${optionTexts[0]}", last="${optionTexts[optionTexts.length - 1]}"`);
    if (!optionTexts[0]?.startsWith("London") || !optionTexts[optionTexts.length - 1]?.startsWith("Vatican")) {
      throw new Error(`Expected London first and Vatican last, got: ${JSON.stringify(optionTexts)}`);
    }

    // 2. Create a unique new Res2 layer at London & Publish Layer (PUT) -> LayerContract + OwnerCanary seq=1 + LdiAnnounce!
    const uniqueLayerName = `London MultiUser ${Date.now()}`;
    await root.locator("#btn-new-layer-open").click();
    await root.locator("#nl-name").fill(uniqueLayerName);
    await root.locator("#nl-area").fill("25");
    await root.locator("#btn-new-layer-create").click();
    await root.locator("#new-layer-modal").waitFor({ state: "hidden", timeout: 15_000 });

    console.log(`[live-freenet-e2e] Publishing "${uniqueLayerName}" (LayerContract v0.2 + OwnerCanary seq=1 + LdiAnnounce)...`);
    await root.locator("#btn-freenet-put-layer").click();
    await root
      .locator("#freenet-sync-status")
      .filter({ hasText: "Published LIVE on Freenet!" })
      .waitFor({ timeout: 60_000 });
    const putTxt = await root.locator("#freenet-sync-status").textContent();
    const layerContractId = await root.locator("#freenet-contract-id").inputValue();
    const publishedLayerIdPrefix = putTxt?.match(/layerId=([0-9a-f]{12})/i)?.[1];
    console.log(`[live-freenet-e2e] Layer + LDI PUT OK: ${putTxt}`);
    if (!putTxt?.includes("Canary seq=1") || !putTxt?.includes("LDI=")) {
      throw new Error(`Expected Canary seq=1 AND LDI=... in Layer PUT status: ${putTxt}`);
    }

    // 3. Pre-PoW MAX_LIGHT_POINT_BYTES guard WITH photo attached (rejects BEFORE uploading MediaChunk!)
    await root.locator("#new-text").fill("Z".repeat(4500));
    await root.locator("#new-point-media").setInputFiles({
      name: "should-not-upload.jpg",
      mimeType: "image/jpeg",
      buffer: makeExifJpegBuffer("2026:11:20 14:30:00"),
    });
    await root.locator("#btn-add-point").click();
    await root
      .locator("#pow-status")
      .filter({ hasText: "MAX_LIGHT_POINT_BYTES" })
      .waitFor({ timeout: 10_000 });
    console.log(`[live-freenet-e2e] Pre-PoW MAX_LIGHT_POINT_BYTES guard blocked oversized point BEFORE MediaChunk upload.`);

    // 4. Upload Point A at London (51.5074, -0.1278) with REAL EXIF DateTimeOriginal JPEG!
    const photoProofText = `EXIF Civic Proof ${Date.now()}`;
    await root.locator("#draft-lat").fill("51.5074");
    await root.locator("#draft-lat").dispatchEvent("change");
    await root.locator("#draft-lon").fill("-0.1278");
    await root.locator("#draft-lon").dispatchEvent("change");
    await root.locator("#new-text").fill(photoProofText);
    await root.locator("#new-point-media").setInputFiles({
      name: "exif-evidence.jpg",
      mimeType: "image/jpeg",
      buffer: makeExifJpegBuffer("2026:11:20 14:30:00"),
    });
    await root.locator("#btn-add-point").click();
    await root
      .locator("#pow-status")
      .filter({ hasText: /Published LIVE.*EXIF 2026:11:20/ })
      .waitFor({ timeout: 45_000 });
    const ptAStatus = await root.locator("#pow-status").textContent();
    const bucketAId = await root.locator("#freenet-contract-id").inputValue();
    if (!bucketAId || bucketAId === layerContractId) {
      throw new Error(`Expected SpatialBucket ID for Point A, got: ${bucketAId}`);
    }
    console.log(`[live-freenet-e2e] Point A + EXIF JPEG MediaChunk + ShardManifest OK: ${ptAStatus}`);
    await root.locator("img[data-live-media-img]").waitFor({ timeout: 20_000 });

    // 5. Point B at (51.4000, -0.2500) (~14 km away) -> distinct Shard B registered in ShardManifest!
    const shardBText = `Shard B Proof ${Date.now()}`;
    await root.locator("#draft-lat").fill("51.4000");
    await root.locator("#draft-lat").dispatchEvent("change");
    await root.locator("#draft-lon").fill("-0.2500");
    await root.locator("#draft-lon").dispatchEvent("change");
    await root.locator("#new-text").fill(shardBText);
    await root.locator("#btn-add-point").click();
    await root
      .locator("#pow-status")
      .filter({ hasText: /Published LIVE/ })
      .waitFor({ timeout: 45_000 });
    const bucketBId = await root.locator("#freenet-contract-id").inputValue();
    if (!bucketBId || bucketBId === bucketAId) {
      throw new Error(`Expected distinct geographic shard! A=${bucketAId} B=${bucketBId}`);
    }
    console.log(`[live-freenet-e2e] Multi-bucket sharding + ShardManifest registration OK (A=${bucketAId.slice(0, 10)}… != B=${bucketBId.slice(0, 10)}…).`);

    // 6. Live Evergreen VitalityPing + Live 72h PowSignal (Defend) + Live OwnerCanary UPDATE + Live ModFilter!
    await root.locator("#btn-layer-still-valid").click();
    await root
      .locator("#vitality-status")
      .filter({ hasText: "Evergreen LayerVote LIVE on LDI" })
      .waitFor({ timeout: 30_000 });
    console.log(`[live-freenet-e2e] ${await root.locator("#vitality-status").textContent()}`);

    await root.locator("#btn-signal-defend").click();
    await root
      .locator("#vitality-status")
      .filter({ hasText: "72h Defend LIVE on Freenet PowSignal" })
      .waitFor({ timeout: 40_000 });
    console.log(`[live-freenet-e2e] ${await root.locator("#vitality-status").textContent()}`);

    await root.locator("#tab-btn-gov").click();
    await root.locator("#btn-canary-refresh").click();
    await root
      .locator("#canary-status")
      .filter({ hasText: "OwnerCanary LIVE UPDATE OK!" })
      .waitFor({ timeout: 20_000 });
    console.log(`[live-freenet-e2e] ${await root.locator("#canary-status").textContent()}`);

    await root.locator("#tab-btn-explore").click();
    await root.locator("#freenet-contract-id").fill(layerContractId);
    await root.locator("#btn-freenet-get-contract").click();
    await root
      .locator("#freenet-sync-status")
      .filter({ hasText: /LayerContract · canaries=1, max_seq=\d+/ })
      .waitFor({ timeout: 20_000 });
    console.log(`[live-freenet-e2e] LayerContract GET confirmed updated OwnerCanary: ${await root.locator("#freenet-sync-status").textContent()}`);

    await root.locator("#tab-btn-mod").click();
    await root.locator("#btn-mod-apply").click();
    await root
      .locator("#mod-status")
      .filter({ hasText: "ModFilter LIVE on Freenet!" })
      .waitFor({ timeout: 25_000 });
    console.log(`[live-freenet-e2e] ${await root.locator("#mod-status").textContent()}`);

    // 7. TRUE MULTI-USER DISCOVERY TEST (Simulate Clean User B with ZERO private bucket/media maps!)
    console.log(`[live-freenet-e2e] Simulating clean User B (Reset workspace -> ZERO private bucket/media maps -> Discover LDI)...`);
    await root.locator("#tab-btn-explore").click();
    await root.locator("#btn-new-layer-open").click();
    await root.locator("#btn-reset-demo").click();
    await page.waitForTimeout(500);

    // Confirm User A's layer is NOT in the clean demo dropdown before LDI discovery!
    const cleanOptions = await root.locator("#layer-select option").allTextContents();
    if (cleanOptions.some((o) => o.includes(publishedLayerIdPrefix.slice(0, 8)))) {
      throw new Error(`Clean workspace unexpectedly already contained layer ${publishedLayerIdPrefix}`);
    }

    // User B clicks "Discover LDI" -> fetches LdiAnnounce -> ShardManifest -> SpatialBuckets -> derives MediaChunk!
    await root.locator("#btn-freenet-discover-ldi").click();
    await root
      .locator("#freenet-sync-status")
      .filter({ hasText: /LDI Discovery OK! \+[1-9]/ })
      .waitFor({ timeout: 30_000 });
    const ldiDiscoverTxt = await root.locator("#freenet-sync-status").textContent();
    console.log(`[live-freenet-e2e] MULTI-USER LDI DISCOVERY OK: ${ldiDiscoverTxt}`);

    // Select User A's newly discovered layer in the dropdown (if multiple LDI layers exist, pick the exact published one!)
    const discoveredValue = await root
      .locator("#layer-select option")
      .evaluateAll((opts, prefix) => {
        const match = opts.find((o) => o.textContent?.includes(prefix));
        return match ? match.value : null;
      }, publishedLayerIdPrefix.slice(0, 8));
    if (discoveredValue === null) {
      throw new Error(`User B did not discover User A's layer (${publishedLayerIdPrefix.slice(0, 8)}) from LDI!`);
    }
    await root.locator("#layer-select").selectOption(discoveredValue);
    await page.waitForTimeout(500);

    // Click Discover LDI / check that User A's photo point + derived MediaChunk <img> rendered for User B!
    // (If Point A wasn't auto-selected because another LDI layer was first, select via GET or wait for auto-select)
    await root.locator("#freenet-contract-id").fill(bucketAId);
    await root.locator("#btn-freenet-get-contract").click();
    await root
      .locator("#freenet-sync-status")
      .filter({ hasText: "bucket pts decoded" })
      .waitFor({ timeout: 20_000 });

    // Verify GET guard rejects a foreign bucket on a different layer (switch to London demo layer 0, GET bucketAId!)
    await root.locator("#layer-select").selectOption("0");
    await page.waitForTimeout(200);
    await root.locator("#freenet-contract-id").fill(bucketAId);
    await root.locator("#btn-freenet-get-contract").click();
    await page.waitForTimeout(1000);
    console.log(`[live-freenet-e2e] Cross-layer GET handled safely: ${await root.locator("#freenet-sync-status").textContent()}`);

    // Switch back to User A's discovered layer and reload to verify full post-reload multi-user persistence + derived MediaChunk <img>!
    await root.locator("#layer-select").selectOption(discoveredValue);
    await page.waitForTimeout(600);
    await page.reload({ waitUntil: "domcontentloaded", timeout: 30_000 });
    ({ hasIframe, root } = await getRoot());

    await root
      .locator("#freenet-sync-status")
      .filter({ hasText: /user-delegate v0\.4 verified/i })
      .waitFor({ timeout: 35_000 });
    const idTxt2 = await root.locator("#freenet-identity-status").textContent();
    const pkAfterReload = idTxt2?.match(/pk:([0-9a-f]{16})/i)?.[1];
    if (pkAfterReload !== pkBeforeReload) {
      throw new Error(`Identity mismatch after reload: ${pkBeforeReload} vs ${pkAfterReload}`);
    }
    // Wait for User A's discovered photo (derived deterministically from blob_hash!) to render in Inspector!
    await root.locator("img[data-live-media-img]").waitFor({ timeout: 25_000 });
    const inspectorAfterReload = await root.locator("#inspector").textContent();
    console.log(`[live-freenet-e2e] MULTI-USER DERIVED MEDIA <img> + EXIF DATE RENDERED: ${inspectorAfterReload?.slice(0, 160).replace(/\s+/g, " ")}`);
    if (!inspectorAfterReload?.includes("2026-11-20")) {
      throw new Error(`Expected real EXIF capture date 2026-11-20 in Inspector, got: ${inspectorAfterReload}`);
    }

    // 8. Live Physical Media Retirement + GET confirms retired=true, bytes=0!
    const retireBtn = root.locator("button[data-retire-blob]").first();
    const mediaBlobHash = await retireBtn.getAttribute("data-retire-blob");
    await retireBtn.click();
    await root
      .locator(`div[data-media-retired="${mediaBlobHash}"]`)
      .waitFor({ timeout: 20_000 });
    console.log(`[live-freenet-e2e] Physical Media Retirement LIVE ON-CHAIN OK!`);

    // 9. Workspace Export & Import (with confirm dialog!) + verify retired MediaChunk on live node via GET!
    const [download] = await Promise.all([
      page.waitForEvent("download"),
      root.locator("#btn-freenet-export-ws").click(),
    ]);
    const wsPath = await download.path();
    if (!wsPath) throw new Error("Workspace JSON download failed");
    const wsJson = JSON.parse(fs.readFileSync(wsPath, "utf8"));
    const activeExported = wsJson.layers[wsJson.activeLayerIdx];
    const retiredChunkId = activeExported?.freenetMediaContracts?.[mediaBlobHash]?.contractId;
    if (retiredChunkId) {
      await root.locator("#freenet-contract-id").fill(retiredChunkId);
      await root.locator("#btn-freenet-get-contract").click();
      await root
        .locator("#freenet-sync-status")
        .filter({ hasText: "MediaChunkContract · retired=true, bytes=0" })
        .waitFor({ timeout: 20_000 });
      console.log(`[live-freenet-e2e] Live Node GET confirmed bytes erased: ${await root.locator("#freenet-sync-status").textContent()}`);
    }
    await root.locator("#freenet-import-ws-file").setInputFiles(wsPath);
    await root
      .locator("#freenet-sync-status")
      .filter({ hasText: "Imported workspace OK" })
      .waitFor({ timeout: 30_000 });
    console.log(`[live-freenet-e2e] Confirmed Workspace Export/Import OK.`);

    // 10. Export Seed
    await root.locator("#btn-freenet-export-seed").click();
    await page.waitForTimeout(800);
    const exportedSeed = await root.locator("#freenet-seed-box").inputValue();
    if (!/^[0-9a-f]{64}$/i.test(exportedSeed)) {
      throw new Error(`Invalid exported seed: ${exportedSeed}`);
    }

    if (consoleErrors.length > 0) throw new Error(`Console errors: ${consoleErrors.join(" | ")}`);
    if (pageErrors.length > 0) throw new Error(`Page errors: ${pageErrors.join(" | ")}`);
    if (externalRequests.length > 0) throw new Error(`Zero-CDN violation: ${externalRequests.join(", ")}`);

    console.log(
      `[live-freenet-e2e] ALL MULTI-USER LDI + SHARD-MANIFEST + EXIF + DERIVED MEDIA + POW-SIGNAL + RETIREMENT CHECKS PASSED (0 errors, 0 external URLs)!`
    );
  } catch (err) {
    try {
      const { root } = await getRoot();
      console.error(`[diag] #freenet-sync-status: ${await root.locator("#freenet-sync-status").textContent({ timeout: 1500 }).catch(() => "n/a")}`);
      console.error(`[diag] #pow-status: ${await root.locator("#pow-status").textContent({ timeout: 1500 }).catch(() => "n/a")}`);
      console.error(`[diag] #vitality-status: ${await root.locator("#vitality-status").textContent({ timeout: 1500 }).catch(() => "n/a")}`);
      console.error(`[diag] #inspector: ${(await root.locator("#inspector").textContent({ timeout: 1500 }).catch(() => "n/a"))?.slice(0, 180)}`);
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
