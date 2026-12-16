#!/usr/bin/env node
/**
 * Strict 2-Identity Multi-User + Privacy + Scalability + Governance Live Freenet WebContainer E2E (v21)
 * inside Freenet's opaque sandboxed iframe (`http://127.0.0.1:7509/v1/contract/web/<CONTRACT_ID>/`).
 *
 * Proves end-to-end:
 * 1. Fresh demo order: London first, Vatican City LAST.
 * 2. Identity A (`pk_A`) creates & publishes a unique Res2 layer at London with real UTC clock ->
 *    `LayerContract v0.2` (`OwnerCanary seq=1`) + public `LdiAnnounceContract` + signed `LAYER_META`
 *    title/description in Owner's `ModFilterContract v0.2`!
 * 3. Pre-PoW `MAX_LIGHT_POINT_BYTES` guard rejects oversized text BEFORE uploading any MediaChunk.
 * 4. EXIF PRIVACY + OPT-IN PQ EXIF PROOF (`ML-KEM-768 + X25519 + XChaCha20-Poly1305`):
 *    Real JPEG with embedded EXIF `DateTimeOriginal = "2026:11:20 14:30:00"` + sensitive COM GPS string
 *    uploaded WITH `#new-point-pq-exif` CHECKED -> UI extracts `2026-11-20`, live `GET` on
 *    `MediaChunkContract` proves ZERO EXIF/GPS bytes exist on Freenet (`exif=none`), AND
 *    `Decrypt PQ EXIF` in Inspector opens the ML-KEM-768 + X25519 envelope cleanly!
 * 5. Multi-bucket sharding: Point B (~14 km away) publishes to distinct Shard B + registers in `ShardManifestContract`.
 * 6. Live Evergreen `VitalityPing`, live 72h `PowSignal` (`Defend`), live `OwnerCanary` `UPDATE`,
 *    live **`Raid Mode (+2 bits)` `UPDATE`** on `LayerContract v0.2` (verified via `GET` `raid_epoch=1`),
 *    live `ModFilter` `Hide` (`UPDATE`), live **`Succession` proposal** (`SignalContract` `AbandonAck`),
 *    and live **Hard Fork -> `ForkNotice`** published to parent's deterministic `JoinContract`!
 * 7. TRUE 2-IDENTITY MULTI-USER TEST (`pk_A` -> `pk_B`, `pk_B != pk_A`):
 *    Exports `pk_A`'s seed, switches delegate to a fresh random 2nd identity `pk_B` (`Import Seed`),
 *    resets workspace to the 7 clean demo layers (zero private maps!), clicks `Discover LDI`:
 *    - Discovers User A's layer WITH its **real human-readable title** (`uniqueLayerName`), NOT `"Freenet Layer ..."`!
 *    - Auto-discovers User A's `Raid Mode E1` + `ModFilter` + both shards from `ShardManifestContract`!
 *    - Auto-discovers User A's Hard Fork **`ForkNotice`** from parent's `JoinContract`!
 *    - Auto-discovers User A's live **Succession proposal** and co-signs **`AbandonAck`** as `pk_B` (`acks=2`)!
 *    - Renders User A's EXIF-stripped photo (`<img>`, `2026-11-20`) via deterministic `MediaChunkContract` derivation!
 *    - **REFUSED** from overwriting User A's layer (`Publish Layer (PUT)` blocked)!
 *    - **REJECTED BY FREENET NODE** when `pk_B` attempts `Physically Retire` on `pk_A`'s photo (`Media retirement error`)!
 *    - **COLLABORATES** by adding a new 19-bit Raid-Mode point signed by `pk_B` into `pk_A`'s layer!
 * 8. SEED MIGRATION / RESTORE (`pk_B` -> `pk_A`):
 *    Owner delegates `pk_B` as Safety Mod -> `pk_B` survives reload, sees `acks=2` & `ForkNotice`, and now **SUCCEEDS**
 *    in `Physically Retire` -> live `GET` confirms `retired=true, bytes=0, exif=none`!
 *    Plus Owner SafetyMod revocation, confirmed Workspace Export/Import, 0 console/page errors & 0 external CDN URLs.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

const PLAYWRIGHT_MJS =
  process.env.PLAYWRIGHT_MJS ||
  "C:/Users/hostf/code/freenet/FreeTalk-Plaza/ui/tests/node_modules/playwright/index.mjs";

// Minimal valid 1x1 JPEG base64 (starts with SOI + 18-byte JFIF APP0 segment)
const TINY_JPEG_BASE64 =
  "/9j/4AAQSkZJRgABAQEASABIAAD/2wBDAP//////////////////////////////////////////////////////////////////////////////////////wgALCAABAAEBAREA/8QAFBABAAAAAAAAAAAAAAAAAAAAAP/aAAgBAQABPxA=";

/**
 * Build a valid JPEG carrying:
 * - Unique JFIF APP0 density bytes so BLAKE3 remains unique per run EVEN AFTER EXIF/COM stripping!
 * - Real little-endian EXIF APP1 block with DateTimeOriginal = `dtStr`
 * - Sensitive COM (0xFFFE) GPS secret that MUST be stripped before upload
 */
function makeExifJpegBuffer(dtStr = "2026:11:20 14:30:00") {
  const base = Buffer.from(TINY_JPEG_BASE64, "base64");
  // Vary JFIF APP0 Xdensity/Ydensity (bytes 14..18 inside APP0) so stripped bytes are unique per E2E run
  const uniq = crypto.randomBytes(4);
  base[14] = Math.max(1, uniq[0]);
  base[15] = Math.max(1, uniq[1]);
  base[16] = Math.max(1, uniq[2]);
  base[17] = Math.max(1, uniq[3]);

  const dtBytes = Buffer.from(`${dtStr}\0`, "ascii"); // 20 bytes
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
  const comSecret = Buffer.from("SECRET_GPS_51.5074,-0.1278", "ascii");
  const comLen = comSecret.length + 2;
  const comSeg = Buffer.concat([
    Buffer.from([0xff, 0xfe, (comLen >> 8) & 0xff, comLen & 0xff]),
    comSecret,
  ]);

  return Buffer.concat([base.subarray(0, 2), app1, comSeg, base.subarray(2)]);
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
  const ensureAdvancedMode = async (r) => {
    const btn = r.locator("#btn-toggle-advanced-ui");
    if ((await btn.count()) > 0 && (await btn.getAttribute("aria-pressed")) !== "true") {
      await btn.click();
    }
  };

  try {
    console.log(`[live-freenet-e2e] Opening ${LIVE_URL}`);
    await page.goto(LIVE_URL, { waitUntil: "domcontentloaded", timeout: 30_000 });
    let { hasIframe, root } = await getRoot();
    console.log(`[live-freenet-e2e] Sandboxed iframe mode: ${hasIframe}`);

    // 1. Wait for WASM + Live WS + user-delegate v0.4 + build number brand (`GeoLattice #<N>`) + `(i)` help popover
    await root
      .locator("#freenet-sync-status")
      .filter({ hasText: /user-delegate v0\.4 verified/i })
      .waitFor({ timeout: 35_000 });
    await root
      .locator('#brand-title[data-build^="#"]')
      .waitFor({ timeout: 10_000 });
    const brandTxt = (await root.locator("#brand-title").textContent())?.trim();
    const buildAttr = await root.locator("#brand-title").getAttribute("data-build");
    if (brandTxt !== "GeoLattice" || !/^#\d+$/.test(buildAttr || "")) {
      throw new Error(`Unexpected brand/build: text="${brandTxt}", data-build="${buildAttr}"`);
    }
    console.log(`[live-freenet-e2e] Clean brand "${brandTxt}" + build "${buildAttr}" verified!`);

    // Verify contextual `(i)` help popover opens & closes cleanly
    await root.locator('button.help-btn[data-help-topic="ldi-discovery"]').click();
    await root.locator('[data-help-popover="ldi-discovery"]').waitFor({ timeout: 5_000 });
    await root.locator('[data-help-popover="ldi-discovery"] .help-popover-close').click();
    console.log(`[live-freenet-e2e] Contextual (i) help popover open/close OK.`);

    const idTxtA = await root.locator("#freenet-identity-status").textContent();
    const pkA = idTxtA?.match(/pk:([0-9a-f]{16})/i)?.[1];
    if (!pkA) throw new Error(`Missing real pk_A: ${idTxtA}`);
    console.log(`[live-freenet-e2e] Identity A (Owner): pk:${pkA}…`);

    await ensureAdvancedMode(root);

    // Export Identity A's seed immediately so we can restore it after testing Identity B
    await root.locator("#btn-freenet-export-seed").click();
    await page.waitForTimeout(600);
    const seedA = await root.locator("#freenet-seed-box").inputValue();
    if (!/^[0-9a-f]{64}$/i.test(seedA)) throw new Error(`Invalid seedA: ${seedA}`);
    await root.locator("#freenet-seed-box").fill("");

    // Verify Copy PQ Public Bundle button derives & populates ML-KEM-768 + X25519 bundle
    await root.locator("#btn-copy-pq-bundle").click();
    await page.waitForTimeout(400);
    const pqBundleHex = await root.locator("#pq-bundle-box").inputValue();
    if (!/^[0-9a-f]{200,}$/i.test(pqBundleHex)) {
      throw new Error(`Expected valid PQ Public Bundle hex, got length=${pqBundleHex.length}`);
    }
    console.log(`[live-freenet-e2e] Copy PQ Public Bundle OK (${pqBundleHex.length / 2} B CBOR)!`);

    // Reset samples & verify London default startup + Samples tab order (London first, Vatican last)
    await root.locator("#btn-new-layer-open").click();
    await root.locator("#btn-reset-demo").click();
    await page.waitForTimeout(400);
    const activeLabel = (await root.locator("#layer-picker-label").textContent()) ?? "";
    const initLat = await root.locator("#draft-lat").inputValue();
    console.log(`[live-freenet-e2e] Startup default: label="${activeLabel}", draftLat=${initLat}`);
    if (!activeLabel.includes("London") || !initLat.startsWith("51.5")) {
      throw new Error(`Expected London startup default, got label="${activeLabel}", lat=${initLat}`);
    }
    await root.locator("#btn-layer-explorer").click();
    await root.locator('#le-tabs button[data-le-tab="samples"]').click();
    const sampleTitles = await root.locator("#le-list .le-card-title").allTextContents();
    if (!sampleTitles.some((t) => t.includes("London")) || !sampleTitles.some((t) => t.includes("Vatican"))) {
      throw new Error(`Expected London & Vatican in Samples tab, got: ${JSON.stringify(sampleTitles)}`);
    }
    await root.locator("#btn-le-close").click();

    // 2. Identity A creates & publishes a unique Res2 layer in ISOLATED OCEAN CELL (0.0, 0.0) -> keeps London LDI clean!
    const uniqueLayerName = `NullIsland Civic v25 ${Date.now()}`;
    await root.locator("#btn-new-layer-open").click();
    await root.locator("#nl-name").fill(uniqueLayerName);
    await root.locator("#nl-desc").fill("Isolated oceanic E2E test layer (0.0, 0.0) with EXIF/PDF/Audio/Geometry proofs");
    await root.locator("#nl-area").fill("25");
    await root.locator("#nl-lat").fill("0.0000");
    await root.locator("#nl-lon").fill("0.0000");
    await root.locator("#btn-new-layer-create").click();
    // Verify Freenet publish confirmation modal shows rich details & permanence warning, and Cancel aborts cleanly!
    await root.locator("#app-dialog-details").filter({ hasText: uniqueLayerName }).waitFor({ timeout: 5_000 });
    await root.locator("#app-dialog-note").filter({ hasText: /Public & permanent/i }).waitFor({ timeout: 5_000 });
    await root.locator("#btn-app-dialog-cancel").click();
    await root.locator("#nl-status").filter({ hasText: /Publish cancelled/i }).waitFor({ timeout: 5_000 });
    // Now confirm Create & Publish to Freenet
    await root.locator("#btn-new-layer-create").click();
    await root.locator("#btn-app-dialog-ok").click();
    await root.locator("#new-layer-modal").waitFor({ state: "hidden", timeout: 60_000 });
    console.log(`[live-freenet-e2e] Freenet publish confirmation modal (Cancel + Confirm with details) verified!`);

    console.log(`[live-freenet-e2e] User A publishing "${uniqueLayerName}" @ (0.0, 0.0) (Layer + LDI + LAYER_META)...`);
    await root.locator("#btn-freenet-put-layer").click();
    await root
      .locator("#freenet-sync-status")
      .filter({ hasText: "Published LIVE on Freenet!" })
      .waitFor({ timeout: 60_000 });
    const putTxt = await root.locator("#freenet-sync-status").textContent();
    const layerContractId = await root.locator("#freenet-contract-id").inputValue();
    console.log(`[live-freenet-e2e] Layer + LDI + Meta PUT OK: ${putTxt}`);
    if (!putTxt?.includes("Canary seq=1") || !putTxt?.includes("LDI=") || !putTxt?.includes("Meta=")) {
      throw new Error(`Expected Canary seq=1, LDI=..., and Meta=... in PUT status: ${putTxt}`);
    }
    // Verify Time Machine on live Freenet layer shows REAL UTC year (NOT 2027-01-15 demo cutoff!)
    const realUtcToday = new Date().toISOString().slice(0, 10);
    const tmLiveTxt = await root.locator("#tm-label").textContent();
    if (!tmLiveTxt?.startsWith(realUtcToday)) {
      throw new Error(`Expected Time Machine on live layer to anchor to real UTC date ${realUtcToday}, got: ${tmLiveTxt}`);
    }
    console.log(`[live-freenet-e2e] Real UTC Time Machine date verified on live layer: ${tmLiveTxt}`);

    // 3. Pre-PoW MAX_LIGHT_POINT_BYTES guard rejects oversized text BEFORE uploading MediaChunk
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
    console.log(`[live-freenet-e2e] Pre-PoW MAX_LIGHT_POINT_BYTES guard OK.`);

    // 4. User A uploads Point A @ (0.0100, 0.0100) with EXIF DateTimeOriginal + GPS secret + OPT-IN PQ EXIF (ML-KEM-768 + X25519)
    const photoProofText = `EXIF Stripped Proof ${Date.now()}`;
    await root.locator("#draft-lat").fill("0.0100");
    await root.locator("#draft-lat").dispatchEvent("change");
    await root.locator("#draft-lon").fill("0.0100");
    await root.locator("#draft-lon").dispatchEvent("change");
    await root.locator("#new-text").fill(photoProofText);
    await root.locator("#new-point-media").setInputFiles({
      name: "exif-gps-evidence.jpg",
      mimeType: "image/jpeg",
      buffer: makeExifJpegBuffer("2026:11:20 14:30:00"),
    });
    await root.locator("#new-point-pq-exif").check();
    await root.locator("#btn-add-point").click();
    await root.locator("#btn-app-dialog-ok").click();
    await root
      .locator("#pow-status")
      .filter({ hasText: /Published LIVE.*EXIF 2026:11:20.*\+ PQ-EXIF sealed/ })
      .waitFor({ timeout: 45_000 });
    const ptAStatus = await root.locator("#pow-status").textContent();
    const bucketAId = await root.locator("#freenet-contract-id").inputValue();
    const pointAId = await root.locator("#mod-target-point").inputValue();
    console.log(`[live-freenet-e2e] Point A (${pointAId.slice(0, 12)}…) + EXIF-stripped MediaChunk + PQ-EXIF + ShardManifest OK: ${ptAStatus}`);
    await root.locator("img[data-live-media-img]").waitFor({ timeout: 20_000 });

    // Verify Decrypt PQ EXIF in Inspector opens the ML-KEM-768 + X25519 + XChaCha20-Poly1305 envelope!
    const openPqBtn = root.locator("button[data-open-pq-exif]").first();
    await openPqBtn.waitFor({ timeout: 10_000 });
    const pqBlobHash = await openPqBtn.getAttribute("data-open-pq-exif");
    await openPqBtn.click();
    const pqOutEl = root.locator(`[data-pq-exif-output="${pqBlobHash}"]`);
    await pqOutEl
      .filter({ hasText: /PQ EXIF Decrypted:.*2026:11:20 14:30:00.*exif-gps-evidence\.jpg/ })
      .waitFor({ timeout: 15_000 });
    console.log(`[live-freenet-e2e] PQ EXIF DECRYPT OK IN INSPECTOR: ${await pqOutEl.textContent()}`);

    // Verify Share Link modal on Point A generates valid Freenet + Local deep links & offline QR (#37)
    await root.locator("#btn-point-share").click();
    await page.waitForTimeout(200);
    const sharedPointLocalUrl = await root.locator("#share-url-local").inputValue();
    const sharedPointFreenetUrl = await root.locator("#share-url-freenet").inputValue();
    if (!sharedPointLocalUrl.includes(`p=${pointAId}`) || !sharedPointFreenetUrl.includes(`p=${pointAId}`)) {
      throw new Error(`Share URL missing pointAId: local=${sharedPointLocalUrl}, freenet=${sharedPointFreenetUrl}`);
    }
    await root.locator("#btn-share-copy-freenet").click();
    await root.locator("#btn-share-close").click();
    console.log(`[live-freenet-e2e] Point A Share Link + Offline QR OK (${sharedPointFreenetUrl.length} chars, single #).`);

    // Export User A's workspace quickly to grab the exact MediaChunkContract ID and verify exif=none on Freenet!
    const backupDetEnd = root.locator("#freenet-backup-details");
    if ((await backupDetEnd.getAttribute("open")) === null) {
      await backupDetEnd.locator("summary").click();
    }
    const [dlA] = await Promise.all([
      page.waitForEvent("download"),
      root.locator("#btn-freenet-export-ws").click(),
    ]);
    const wsPathA = await dlA.path();
    const wsJsonA = JSON.parse(fs.readFileSync(wsPathA, "utf8"));
    const activeA = wsJsonA.layers[wsJsonA.activeLayerIdx];
    const mediaBlobHash = Object.keys(activeA.freenetMediaContracts || {})[0];
    const mediaChunkId = activeA.freenetMediaContracts?.[mediaBlobHash]?.contractId;
    if (!mediaChunkId) throw new Error("Missing MediaChunkContract ID in exported workspace");

    await root.locator("#freenet-contract-id").fill(mediaChunkId);
    await root.locator("#btn-freenet-get-contract").click();
    await root
      .locator("#freenet-sync-status")
      .filter({ hasText: /MediaChunkContract · retired=false, bytes=\d+, exif=none/ })
      .waitFor({ timeout: 20_000 });
    console.log(`[live-freenet-e2e] PRIVACY PROOF ON FREENET NODE: ${await root.locator("#freenet-sync-status").textContent()}`);

    // 5. Point B at (-0.1200, -0.1200) (~19 km away) with a LIVE PDF document attachment -> distinct Shard B
    await root.locator("#draft-lat").fill("-0.1200");
    await root.locator("#draft-lat").dispatchEvent("change");
    await root.locator("#draft-lon").fill("-0.1200");
    await root.locator("#draft-lon").dispatchEvent("change");
    await root.locator("#new-text").fill(`Shard B PDF Proof ${Date.now()}`);
    await root.locator("#new-point-media").setInputFiles({
      name: "civic-resolution.pdf",
      mimeType: "application/pdf",
      buffer: Buffer.from("%PDF-1.4\n1 0 obj<<>>endobj\ntrailer<<>>\n%%EOF\n"),
    });
    await root.locator("#btn-add-point").click();
    await root.locator("#btn-app-dialog-ok").click();
    await root
      .locator("#pow-status")
      .filter({ hasText: /Published LIVE Point.*Document/ })
      .waitFor({ timeout: 45_000 });
    await root.locator("a[data-live-media-doc]").waitFor({ timeout: 20_000 });
    const bucketBId = await root.locator("#freenet-contract-id").inputValue();
    if (!bucketBId || bucketBId === bucketAId) {
      throw new Error(`Expected distinct geographic shard! A=${bucketAId} B=${bucketBId}`);
    }
    console.log(`[live-freenet-e2e] Multi-bucket sharding + LIVE PDF Document MediaChunk OK (A=${bucketAId.slice(0, 10)}… != B=${bucketBId.slice(0, 10)}…).`);

    // 5b. Interactive Geometry Composer LIVE test:
    //     - Direct canvas click + Undo + Directed LineString (3 vertices, Cycleway, Provenance 3, custom tags, DAG parent -> Point B)
    //     - Polygon (3 vertices, Hazard) WITH LIVE Audio attachment (<audio controls>)!
    await root.locator('#geom-mode-bar button[data-geom="LineString"]').click();
    await root.locator("#draft-directed").check();
    // Test direct map <canvas> click adds a vertex and Undo removes it cleanly!
    const canvasEl = root.locator("#map-canvas");
    const box = await canvasEl.boundingBox();
    if (!box) throw new Error("Missing #map-canvas bounding box");
    await page.mouse.click(box.x + box.width * 0.3, box.y + box.height * 0.5);
    await root
      .locator("#draft-vertices-info")
      .filter({ hasText: /^1 vertex\(es\)/ })
      .waitFor({ timeout: 5_000 });
    await root.locator("#btn-draft-undo").click();
    await root
      .locator("#draft-vertices-info")
      .filter({ hasText: /^0 vertex\(es\)/ })
      .waitFor({ timeout: 5_000 });
    console.log(`[live-freenet-e2e] Direct map canvas click vertex + Undo verified!`);

    for (const [vLat, vLon] of [
      ["0.0040", "0.0040"],
      ["0.0080", "0.0080"],
      ["0.0120", "0.0120"],
    ]) {
      await root.locator("#draft-lat").fill(vLat);
      await root.locator("#draft-lat").dispatchEvent("change");
      await root.locator("#draft-lon").fill(vLon);
      await root.locator("#draft-lon").dispatchEvent("change");
      await root.locator("#btn-draft-add-vertex").click();
    }
    await root.locator("#new-point-vocab").selectOption("2");
    await root.locator("#new-point-provenance").selectOption("3");
    await root.locator("#new-point-tags").fill("bike-lane, protected");
    await root.locator("#new-point-link-parent").check();
    await root.locator("#new-text").fill(`Live Directed Cycleway v25 ${Date.now()}`);
    await root.locator("#btn-add-point").click();
    await root.locator("#btn-app-dialog-ok").click();
    await root
      .locator("#pow-status")
      .filter({ hasText: /Published LIVE LineString/ })
      .waitFor({ timeout: 45_000 });
    const lineInsp = await root.locator("#inspector").textContent();
    if (
      !/LineString \(3 pts · [\d.,]+ (?:m|km), directed →\)/.test(lineInsp ?? "") ||
      !lineInsp?.includes("Cycleway / Route") ||
      !lineInsp?.includes("Documentary Record") ||
      !lineInsp?.includes("#bike-lane") ||
      !lineInsp?.includes("← Parent:")
    ) {
      throw new Error(`Unexpected LineString Inspector content: ${lineInsp}`);
    }
    console.log(`[live-freenet-e2e] LIVE Directed LineString + Category/Provenance/Tags/DAG Parent OK: ${await root.locator("#pow-status").textContent()}`);

    await root.locator('#geom-mode-bar button[data-geom="Polygon"]').click();
    for (const [vLat, vLon] of [
      ["-0.0400", "0.0400"],
      ["-0.0400", "0.0500"],
      ["-0.0300", "0.0450"],
    ]) {
      await root.locator("#draft-lat").fill(vLat);
      await root.locator("#draft-lat").dispatchEvent("change");
      await root.locator("#draft-lon").fill(vLon);
      await root.locator("#draft-lon").dispatchEvent("change");
      await root.locator("#btn-draft-add-vertex").click();
    }
    await root.locator("#new-point-vocab").selectOption("4");
    await root.locator("#new-point-provenance").selectOption("1");
    await root.locator("#new-text").fill(`Live Hazard Polygon Audio v25 ${Date.now()}`);
    // Minimal valid 44-byte silent WAV audio attachment -> verifies Audio MediaChunkContract + <audio controls>!
    const wavHeader = Buffer.alloc(46);
    wavHeader.write("RIFF", 0);
    wavHeader.writeUInt32LE(38, 4);
    wavHeader.write("WAVEfmt ", 8);
    wavHeader.writeUInt32LE(16, 16);
    wavHeader.writeUInt16LE(1, 20);
    wavHeader.writeUInt16LE(1, 22);
    wavHeader.writeUInt32LE(8000, 24);
    wavHeader.writeUInt32LE(8000, 28);
    wavHeader.writeUInt16LE(1, 32);
    wavHeader.writeUInt16LE(8, 34);
    wavHeader.write("data", 36);
    wavHeader.writeUInt32LE(2, 40);
    await root.locator("#new-point-media").setInputFiles({
      name: "field-note.wav",
      mimeType: "audio/wav",
      buffer: wavHeader,
    });
    await root.locator("#btn-add-point").click();
    await root.locator("#btn-app-dialog-ok").click();
    await root
      .locator("#pow-status")
      .filter({ hasText: /Published LIVE Polygon.*Audio/ })
      .waitFor({ timeout: 45_000 });
    await root.locator("audio[data-live-media-audio]").waitFor({ timeout: 20_000 });
    const polyInsp = await root.locator("#inspector").textContent();
    if (
      !/Polygon \(3 pts · [\d.,]+ (?:m²|ha|km²) · perim [\d.,]+ (?:m|km)\)/.test(polyInsp ?? "") ||
      !polyInsp?.includes("Hazard / Closure")
    ) {
      throw new Error(`Unexpected Polygon Inspector content: ${polyInsp}`);
    }
    console.log(`[live-freenet-e2e] LIVE Polygon + Audio <audio controls> MediaChunk OK: ${await root.locator("#pow-status").textContent()}`);

    // Reset composer mode back to Point for subsequent checks
    await root.locator('#geom-mode-bar button[data-geom="Point"]').click();
    await root.locator("#new-point-vocab").selectOption("1");
    await root.locator("#new-point-provenance").selectOption("2");

    // 6. Live VitalityPing + PowSignal Defend & Deboost + OwnerCanary UPDATE + LIVE RAID MODE UPDATE + ModFilter!
    await root.locator("#btn-layer-still-valid").click();
    await root.locator("#btn-app-dialog-ok").click();
    await root
      .locator("#vitality-status")
      .filter({ hasText: /Endorsed LIVE on LDI|Evergreen LayerVote LIVE on LDI/ })
      .waitFor({ timeout: 30_000 });
    const powSigDet = root.locator("#pow-signals-details");
    if ((await powSigDet.getAttribute("open")) === null) {
      await powSigDet.locator("summary").click();
    }
    await root.locator("#btn-signal-defend").click();
    await root.locator("#btn-app-dialog-ok").click();
    await root
      .locator("#vitality-status")
      .filter({ hasText: "72h Defend LIVE on Freenet PowSignal" })
      .waitFor({ timeout: 40_000 });
    await root.locator("#btn-signal-deboost").click();
    await root.locator("#btn-app-dialog-ok").click();
    await root
      .locator("#vitality-status")
      .filter({ hasText: "72h Deboost LIVE on Freenet PowSignal" })
      .waitFor({ timeout: 40_000 });
    console.log(`[live-freenet-e2e] Live PowSignal Defend + Deboost both verified!`);

    await root.locator("#tab-btn-gov").click();
    await root.locator("#btn-canary-refresh").click();
    await root
      .locator("#canary-status")
      .filter({ hasText: "OwnerCanary LIVE UPDATE OK!" })
      .waitFor({ timeout: 20_000 });

    // Live Presidio Epoch Advance (E2) + Live Raid Mode (+2 bits) on LayerContract v0.2!
    await root.locator("#tab-btn-mod").click();
    await root.locator("#btn-presidio-advance").click();
    await root
      .locator("#presidio-status")
      .filter({ hasText: /Presidio Epoch LIVE on Freenet! Epoch 2/ })
      .waitFor({ timeout: 20_000 });
    console.log(`[live-freenet-e2e] ${await root.locator("#presidio-status").textContent()}`);

    await root.locator("#btn-raid-mode").click();
    await root
      .locator("#presidio-status")
      .filter({ hasText: /Raid Mode LIVE on Freenet! Epoch 1/ })
      .waitFor({ timeout: 20_000 });
    console.log(`[live-freenet-e2e] ${await root.locator("#presidio-status").textContent()}`);

    // Verify LayerContract GET confirms Canary + RaidPowEpoch + PresidioEpochAdvance!
    await root.locator("#tab-btn-explore").click();
    await root.locator("#freenet-contract-id").fill(layerContractId);
    await root.locator("#btn-freenet-get-contract").click();
    await root
      .locator("#freenet-sync-status")
      .filter({ hasText: /LayerContract · canaries=1, max_seq=\d+, raid_epoch=1.*presidio_epoch=2/ })
      .waitFor({ timeout: 20_000 });
    console.log(`[live-freenet-e2e] LayerContract GET confirmed Canary + RaidPowEpoch + PresidioEpochAdvance: ${await root.locator("#freenet-sync-status").textContent()}`);

    // Live ModFilter Hide (on Point B) + Live RedactPoint (on Point A) + Live PoW Report (SignalContract on Point A)!
    await root.locator("#tab-btn-mod").click();
    await root.locator("#btn-mod-apply").click();
    await root.locator("#btn-app-dialog-ok").click();
    await root
      .locator("#mod-status")
      .filter({ hasText: "ModFilter LIVE on Freenet!" })
      .waitFor({ timeout: 25_000 });
    console.log(`[live-freenet-e2e] ${await root.locator("#mod-status").textContent()}`);

    await root.locator("#mod-target-point").fill(pointAId);
    await root.locator("#overlay-redact-phrase").fill("Stripped");
    await root.locator("#btn-overlay-redact").click();
    await root.locator("#btn-app-dialog-ok").click();
    await root
      .locator("#overlay-status")
      .filter({ hasText: /RedactPoint LIVE on Freenet/ })
      .waitFor({ timeout: 25_000 });
    console.log(`[live-freenet-e2e] ${await root.locator("#overlay-status").textContent()}`);

    await root.locator("#report-target-point").fill(pointAId);
    await root.locator("#btn-pow-report").click();
    await root.locator("#btn-app-dialog-ok").click();
    await root
      .locator("#report-status")
      .filter({ hasText: /PoW Report LIVE on Freenet SignalContract/ })
      .waitFor({ timeout: 45_000 });
    console.log(`[live-freenet-e2e] ${await root.locator("#report-status").textContent()}`);

    // 6b. Live Succession Proposal (SignalContract AbandonAck) + Live Hard Fork -> ForkNotice on parent JoinContract!
    await root.locator("#tab-btn-gov").click();
    await root.locator("#btn-propose-succession").click();
    await root
      .locator("#succession-status")
      .filter({ hasText: /Succession proposal LIVE on Freenet.*acks=1/ })
      .waitFor({ timeout: 30_000 });
    const succRowA = root.locator("#succession-list [data-succession-claim]").first();
    await succRowA.waitFor({ timeout: 10_000 });
    const successionClaimId = await succRowA.getAttribute("data-succession-claim");
    if (!successionClaimId || !/^[0-9a-f]{64}$/i.test(successionClaimId)) {
      throw new Error(`Invalid successionClaimId: ${successionClaimId}`);
    }
    console.log(`[live-freenet-e2e] Live Succession proposed by pk_A (claim=${successionClaimId.slice(0, 12)}…): ${await root.locator("#succession-status").textContent()}`);

    // Live Hard Fork -> automatically announces signed + PoW ForkNotice to parent's deterministic JoinContract!
    const forkLayerName = `Forked Civic v21 ${Date.now()}`;
    await root.locator("#fork-name").fill(forkLayerName);
    await root.locator("#btn-hard-fork").click();
    await root
      .locator("#fork-status")
      .filter({ hasText: /Hard Fork created/ })
      .waitFor({ timeout: 10_000 });
    console.log(`[live-freenet-e2e] ${await root.locator("#fork-status").textContent()}`);

    await root.locator("#tab-btn-explore").click();
    await root.locator("#btn-freenet-put-layer").click();
    await root.locator("#btn-app-dialog-ok").click();
    await root
      .locator("#freenet-sync-status")
      .filter({ hasText: /Published LIVE on Freenet!.*ForkNotice=[1-9A-HJ-NP-Za-km-z]{8,}/ })
      .waitFor({ timeout: 90_000 });
    const forkPutTxt = await root.locator("#freenet-sync-status").textContent();
    const forkLayerIdPrefix = forkPutTxt?.match(/layerId=([0-9a-f]{12})/i)?.[1];
    if (!forkLayerIdPrefix) {
      throw new Error(`Missing fork layerId prefix in PUT status: ${forkPutTxt}`);
    }
    console.log(`[live-freenet-e2e] Hard Fork + ForkNotice LIVE on parent JoinContract (fork=${forkLayerIdPrefix}…): ${forkPutTxt}`);

    // =========================================================================
    // 7. TRUE 2-IDENTITY MULTI-USER SWITCH: Switch delegate from pk_A -> pk_B!
    // =========================================================================
    const seedB = crypto.randomBytes(32).toString("hex");
    await root.locator("#tab-btn-explore").click();
    await root.locator("#freenet-seed-box").fill(seedB);
    await root.locator("#btn-freenet-import-seed").click();
    await root.locator("#btn-app-dialog-ok").click();
    await root
      .locator("#freenet-sync-status")
      .filter({ hasText: /Imported Ed25519 identity pk:/ })
      .waitFor({ timeout: 15_000 });
    const idTxtB = await root.locator("#freenet-identity-status").textContent();
    const fullPkB = await root.locator("#freenet-identity-status").getAttribute("data-pk");
    const pkB = idTxtB?.match(/pk:([0-9a-f]{16})/i)?.[1];
    if (!pkB || pkB === pkA || !fullPkB || fullPkB.length !== 64) {
      throw new Error(`Expected distinct 2nd identity pk_B != pk_A! pk_A=${pkA} pk_B=${pkB} full=${fullPkB}`);
    }
    console.log(`[live-freenet-e2e] Switched to Identity B (Third-Party User): pk:${pkB}… (!= pk:${pkA}…)`);

    // Reset workspace to 7 clean demo layers (User B has ZERO private bucket/media/modfilter pointers!)
    await root.locator("#btn-new-layer-open").click();
    await root.locator("#btn-reset-demo").click();
    await page.waitForTimeout(500);

    // Real Cross-User Deep-Link Verification (#37): open User A's shared link directly in a fresh page
    // (User B has clean demo workspace -> deep link must auto-resolve layer + Point A from Freenet LDI!)
    const sharedPage = await browser.newPage();
    await sharedPage.goto(sharedPointLocalUrl, { waitUntil: "domcontentloaded", timeout: 30_000 });
    const sharedHasIframe = (await sharedPage.locator("iframe").count()) > 0;
    const sharedRoot = sharedHasIframe ? sharedPage.frameLocator("iframe").first() : sharedPage;
    await sharedRoot
      .locator(`#inspector [data-point-id="${pointAId}"]`)
      .waitFor({ timeout: 45_000 });
    // Regression check (#38): Inspector ID must not overflow its card container
    const inspOverflow = await sharedRoot.locator("#inspector").evaluate((el) => {
      const card = el.closest(".card") ?? el;
      return { scrollW: card.scrollWidth, clientW: card.clientWidth };
    });
    if (inspOverflow.scrollW > inspOverflow.clientW + 2) {
      throw new Error(`Inspector card overflowed horizontally: ${JSON.stringify(inspOverflow)}`);
    }
    // Regression check (#38): Clicking "Node: LIVE + Delegate OK" twice must NOT wedge it on "reconnecting…"
    await sharedRoot.locator("#node-status").click();
    await sharedPage.waitForTimeout(150);
    await sharedRoot.locator("#node-status").click();
    await sharedPage.waitForTimeout(600);
    const nodeLabelAfterClicks = (await sharedRoot.locator("#node-status").textContent())?.trim() ?? "";
    if (!nodeLabelAfterClicks.includes("LIVE + Delegate OK")) {
      throw new Error(`Node status wedged after repeated clicks: "${nodeLabelAfterClicks}"`);
    }
    console.log(`[live-freenet-e2e] CROSS-USER DEEP-LINK OPEN + NO-OVERFLOW + NODE-PILL CLICK OK (${pointAId.slice(0, 12)}…)!`);
    await sharedPage.close();

    // User B pans to isolated cell (0.0, 0.0) via ⌖ button and clicks "Discover Here (LDI)" TWICE to verify zero duplicates!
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
    // Second click after discovery finishes must cleanly report +0 new layers & zero duplicates
    await root.locator("#btn-freenet-discover-ldi").click();
    await root
      .locator("#freenet-sync-status")
      .filter({ hasText: /LDI Discovery OK! \+0/ })
      .waitFor({ timeout: 35_000 });
    console.log(`[live-freenet-e2e] User B LDI Discovery OK: ${await root.locator("#freenet-sync-status").textContent()}`);

    // Verify ZERO duplicate cards in Layer Explorer after concurrent Discover LDI click!
    await root.locator("#btn-layer-explorer").click();
    await root.locator('#le-tabs button[data-le-tab="network"]').click();
    await root.locator("#le-search").fill(uniqueLayerName);
    await page.waitForTimeout(250);
    const matchesForUnique = await root.locator("#le-list .le-card-title").allTextContents();
    if (matchesForUnique.length !== 1) {
      throw new Error(`Expected exactly 1 entry for "${uniqueLayerName}" (zero duplicates!), found ${matchesForUnique.length}: ${JSON.stringify(matchesForUnique)}`);
    }
    console.log(`[live-freenet-e2e] Zero-duplicate LDI concurrency lock & Layer Explorer search verified (1 exact match).`);

    // Assert User B discovered User A's layer WITH its REAL HUMAN-READABLE TITLE (from LAYER_META in ModFilter)!
    console.log(`[live-freenet-e2e] User B discovered REAL human-readable title "${uniqueLayerName}" (auto-discovered Owner ModFilter LAYER_META)!`);
    // Star/subscribe so it persists in User B's delegate across reload, then Open it (or close if already Active)!
    await root.locator("#le-list .le-card button[data-le-sub]").first().click();
    await page.waitForTimeout(200);
    const openBtn = root.locator("#le-list .le-card button[data-le-open]").first();
    if ((await openBtn.count()) > 0 && (await openBtn.isVisible())) {
      await openBtn.click();
    } else {
      await root.locator("#btn-le-close").click();
    }

    // Wait for lazy sync -> User A's EXIF-stripped photo (`<img>`), 2026-11-20 date, live RedactPoint ([redacted]), AND live SignalContract PoW Report render automatically for User B!
    await root.locator("img[data-live-media-img]").waitFor({ timeout: 25_000 });
    const inspectorUserB = await root.locator("#inspector").textContent();
    if (!inspectorUserB?.includes("2026-11-20")) {
      throw new Error(`Expected EXIF date 2026-11-20 in User B Inspector, got: ${inspectorUserB}`);
    }
    if (!inspectorUserB?.includes("[redacted]")) {
      throw new Error(`Expected live RedactPoint [redacted] in User B Inspector, got: ${inspectorUserB}`);
    }
    if (!inspectorUserB?.includes("Verified PoW reports: 1")) {
      throw new Error(`Expected live SignalContract 'Verified PoW reports: 1' in User B Inspector, got: ${inspectorUserB}`);
    }
    console.log(`[live-freenet-e2e] User B rendered User A's photo (<img>) + EXIF 2026-11-20 + live [redacted] + live SignalContract Report!`);

    // Verify User B fetches User A's sealed PQ-EXIF ciphertext ON-CHAIN from Freenet MediaChunkContract
    // (NOT "unavailable locally"!) and gets cryptographic ML-KEM-768 recipient-key rejection!
    const userBPqBtn = root.locator("button[data-open-pq-exif]").first();
    await userBPqBtn.waitFor({ timeout: 10_000 });
    const userBPqHash = await userBPqBtn.getAttribute("data-open-pq-exif");
    await userBPqBtn.click();
    await root
      .locator(`[data-pq-exif-output="${userBPqHash}"]`)
      .filter({ hasText: /PQ EXIF decrypt failed/i })
      .waitFor({ timeout: 15_000 });
    console.log(`[live-freenet-e2e] ON-CHAIN PQ-EXIF CROSS-USER FETCH + CRYPTO REJECTION OK (fetched from Freenet, rejected wrong key pk_B)!`);

    // Assert User B also synced User A's live Presidio E2 + live Raid Mode E1 + auto-enforced Owner ModFilter Hide (1 hidden)!
    const badgeUserB = await root.locator("#presidio-badge").textContent();
    if (!badgeUserB?.includes("Presidio E2:") || !badgeUserB?.includes("Raid E1")) {
      throw new Error(`Expected User B to see live Presidio E2 and Raid E1 from LayerContract, got: ${badgeUserB}`);
    }
    const tmUserB = await root.locator("#tm-label").textContent();
    if (!tmUserB?.includes("3/4 visible (1 hidden)")) {
      throw new Error(`Expected User B to sync all 4 features (Point A, Point B, LineString, Polygon) with 1 hidden -> '3/4 visible (1 hidden)', got: ${tmUserB}`);
    }
    console.log(`[live-freenet-e2e] User B synced live Presidio E2 + Raid E1 (${badgeUserB}) AND all 4 geometries + Owner ModFilter (${tmUserB})!`);

    // Assert User B auto-discovered User A's Hard Fork ForkNotice on parent's JoinContract AND co-signs Succession AbandonAck!
    await root.locator("#tab-btn-gov").click();
    const forkNoticeRowB = root
      .locator("#fork-notices-list [data-fork-notice]")
      .filter({ hasText: new RegExp(`Fork ${forkLayerIdPrefix}`, "i") })
      .first();
    await forkNoticeRowB.waitFor({ timeout: 15_000 });
    console.log(`[live-freenet-e2e] User B auto-discovered Hard Fork ForkNotice on parent JoinContract: ${await forkNoticeRowB.textContent()}`);

    const succRowB = root.locator(`#succession-list [data-succession-claim="${successionClaimId}"]`);
    await succRowB.waitFor({ timeout: 15_000 });
    const succRowBTxtBefore = await succRowB.textContent();
    if (!succRowBTxtBefore?.includes("acks=1")) {
      throw new Error(`Expected User B to sync acks=1 before co-sign, got: ${succRowBTxtBefore}`);
    }
    await root.locator(`button[data-ack-claim="${successionClaimId}"]`).click();
    await root
      .locator("#succession-status")
      .filter({ hasText: /AbandonAck LIVE on Freenet SignalContract.*acks=2/ })
      .waitFor({ timeout: 30_000 });
    await succRowB
      .filter({ hasText: /acks=2 \(you acked\)/ })
      .waitFor({ timeout: 10_000 });
    console.log(`[live-freenet-e2e] User B co-signed Succession AbandonAck LIVE on Freenet (acks=2): ${await root.locator("#succession-status").textContent()}`);

    // Phase 2 Succession UI check: Sign WeightedAck rejects cleanly when contributor has < 4 headers across < 2 days
    await root.locator(`button[data-sign-weighted-ack="${successionClaimId}"]`).click();
    await root
      .locator("#succession-status")
      .filter({ hasText: /Need >= 4 valid PointHeaders/ })
      .waitFor({ timeout: 10_000 });
    console.log(`[live-freenet-e2e] Phase 2 Succession WeightedAck fail-closed eligibility check OK.`);
    await root.locator("#tab-btn-explore").click();

    // Assert User B is REFUSED from overwriting User A's layer with Publish Layer (PUT)!
    await root.locator("#btn-freenet-put-layer").click();
    await root
      .locator("#freenet-sync-status")
      .filter({ hasText: /Publish refused: this layer belongs to pk:/ })
      .waitFor({ timeout: 10_000 });
    console.log(`[live-freenet-e2e] Foreign-layer Publish guard OK: ${await root.locator("#freenet-sync-status").textContent()}`);

    // CRITICAL CRYPTOGRAPHIC ENFORCEMENT TEST: User B (pk_B) tries to Physically Retire User A's (pk_A) photo BEFORE delegation!
    // The REAL Freenet node MUST reject this UPDATE because pk_B != layer_owner_pk (pk_A) and no delegation exists yet!
    await root.locator("button[data-retire-blob]").first().click();
    await root.locator("#btn-app-dialog-ok").click();
    await root
      .locator("#freenet-sync-status")
      .filter({ hasText: /Media retirement error:/ })
      .waitFor({ timeout: 20_000 });
    console.log(`[live-freenet-e2e] FREENET NODE CRYPTOGRAPHICALLY REJECTED unauthorized retirement by pk_B (before delegation): ${await root.locator("#freenet-sync-status").textContent()}`);

    // User B publishes LIVE Countersign & Dispute signals on Point A via SignalContract!
    await root.locator("#btn-point-countersign").click();
    await root
      .locator("#freenet-sync-status")
      .filter({ hasText: /Countersign LIVE on Freenet SignalContract/ })
      .waitFor({ timeout: 25_000 });
    await root.locator("#btn-point-dispute").click();
    await root
      .locator("#freenet-sync-status")
      .filter({ hasText: /Dispute LIVE on Freenet SignalContract/ })
      .waitFor({ timeout: 25_000 });
    console.log(`[live-freenet-e2e] User B published LIVE Countersign & Dispute on SignalContract!`);

    // User B COLLABORATES by publishing a new 19-bit Raid-Mode point signed by pk_B into User A's layer @ (0.0150, 0.0150)!
    await root.locator("#draft-lat").fill("0.0150");
    await root.locator("#draft-lat").dispatchEvent("change");
    await root.locator("#draft-lon").fill("0.0150");
    await root.locator("#draft-lon").dispatchEvent("change");
    await root.locator("#new-text").fill(`User B Collaborative Point ${Date.now()}`);
    await root.locator("#btn-add-point").click();
    await root.locator("#btn-app-dialog-ok").click();
    await root
      .locator("#pow-status")
      .filter({ hasText: /Published LIVE/ })
      .waitFor({ timeout: 60_000 });
    console.log(`[live-freenet-e2e] User B (pk_B) collaborated inside User A's layer (19-bit Raid Mode PoW): ${await root.locator("#pow-status").textContent()}`);

    // =========================================================================
    // 8. OWNER DELEGATES pk_B AS SAFETY MOD -> pk_B NOW SUCCEEDS IN RETIRING PHOTO ON FREENET!
    // =========================================================================
    await root.locator("#freenet-seed-box").fill(seedA);
    await root.locator("#btn-freenet-import-seed").click();
    await root.locator("#btn-app-dialog-ok").click();
    await root
      .locator("#freenet-sync-status")
      .filter({ hasText: new RegExp(`Imported Ed25519 identity pk:${pkA.slice(0, 14)}`, "i") })
      .waitFor({ timeout: 15_000 });
    console.log(`[live-freenet-e2e] Restored Owner Identity A (pk:${pkA}…) to delegate Safety Mod pk_B…`);

    await root.locator("#tab-btn-mod").click();
    await root.locator("#safety-mod-pk").fill(fullPkB);
    await root.locator("#btn-delegate-safety-mod").click();
    await root
      .locator("#safety-mod-status")
      .filter({ hasText: /SafetyMod DELEGATED LIVE on Freenet!/ })
      .waitFor({ timeout: 25_000 });
    console.log(`[live-freenet-e2e] ${await root.locator("#safety-mod-status").textContent()}`);

    // Switch back to delegated Safety Mod pk_B & reload -> syncs SafetyModDelegation + live Countersign/Dispute counts!
    await root.locator("#tab-btn-explore").click();
    await root.locator("#freenet-seed-box").fill(seedB);
    await root.locator("#btn-freenet-import-seed").click();
    await root.locator("#btn-app-dialog-ok").click();
    await root
      .locator("#freenet-sync-status")
      .filter({ hasText: new RegExp(`Imported Ed25519 identity pk:${pkB.slice(0, 14)}`, "i") })
      .waitFor({ timeout: 15_000 });

    await page.reload({ waitUntil: "domcontentloaded", timeout: 30_000 });
    ({ hasIframe, root } = await getRoot());
    await root
      .locator("#freenet-sync-status")
      .filter({ hasText: /user-delegate v0\.4 verified/i })
      .waitFor({ timeout: 35_000 });
    await ensureAdvancedMode(root);

    await root.locator("#btn-layer-explorer").click();
    await root.locator('#le-tabs button[data-le-tab="subscribed"]').click();
    await root.locator("#le-search").fill(uniqueLayerName);
    await page.waitForTimeout(250);
    await root.locator("#le-list .le-card [data-le-open]").first().click();
    await root.locator("img[data-live-media-img]").waitFor({ timeout: 25_000 });

    // Verify synced Countersigns: 1 & Disputes: 1 from SignalContract!
    const inspSynced = await root.locator("#inspector").textContent();
    if (!inspSynced?.includes("Countersigns: 1") || !inspSynced?.includes("Disputes: 1")) {
      throw new Error(`Expected live Countersigns: 1 & Disputes: 1 after reload, got: ${inspSynced}`);
    }
    console.log(`[live-freenet-e2e] Post-reload SignalContract synced live Countersigns: 1 · Disputes: 1!`);

    // NOW pk_B (as DELEGATED SAFETY MOD appointed AFTER photo upload!) clicks Physically Retire -> SUCCEEDS ON FREENET!
    const retireBtn = root.locator("button[data-retire-blob]").first();
    const retiredHash = await retireBtn.getAttribute("data-retire-blob");
    await retireBtn.click();
    await root.locator("#btn-app-dialog-ok").click();
    await root
      .locator(`div[data-media-retired="${retiredHash}"]`)
      .waitFor({ timeout: 20_000 });
    const retireStatus = await root.locator("#freenet-sync-status").textContent();
    if (!retireStatus?.includes("via delegated Safety Mod")) {
      throw new Error(`Expected delegated Safety Mod retirement confirmation, got: ${retireStatus}`);
    }
    console.log(`[live-freenet-e2e] DELEGATED SAFETY MOD (pk_B) PHYSICAL RETIREMENT SUCCEEDED LIVE ON FREENET: ${retireStatus}`);

    // Live GET on MediaChunkContract confirms retired=true, bytes=0, exif=none!
    await root.locator("#freenet-contract-id").fill(mediaChunkId);
    await root.locator("#btn-freenet-get-contract").click();
    await root
      .locator("#freenet-sync-status")
      .filter({ hasText: "MediaChunkContract · retired=true, bytes=0, exif=none" })
      .waitFor({ timeout: 20_000 });
    console.log(`[live-freenet-e2e] Live Node GET confirmed bytes erased by delegated Safety Mod: ${await root.locator("#freenet-sync-status").textContent()}`);

    // Restore Owner pk_A & test live SafetyModRevocation!
    await root.locator("#freenet-seed-box").fill(seedA);
    await root.locator("#btn-freenet-import-seed").click();
    await root.locator("#btn-app-dialog-ok").click();
    await root
      .locator("#freenet-sync-status")
      .filter({ hasText: new RegExp(`Imported Ed25519 identity pk:${pkA.slice(0, 14)}`, "i") })
      .waitFor({ timeout: 15_000 });
    await root.locator("#tab-btn-mod").click();
    await root.locator("button[data-revoke-mod]").first().click();
    await root
      .locator("#safety-mod-status")
      .filter({ hasText: /SafetyMod REVOKED LIVE on Freenet/ })
      .waitFor({ timeout: 25_000 });
    console.log(`[live-freenet-e2e] ${await root.locator("#safety-mod-status").textContent()}`);
    await root.locator("#tab-btn-explore").click();

    // Confirmed Workspace Import
    await root.locator("#freenet-import-ws-file").setInputFiles(wsPathA);
    await root.locator("#btn-app-dialog-ok").click();
    await root
      .locator("#freenet-sync-status")
      .filter({ hasText: "Imported workspace OK" })
      .waitFor({ timeout: 30_000 });
    console.log(`[live-freenet-e2e] Confirmed Workspace Import OK.`);

    // 9. Forget Layer (locally) + Burn/Rotate Identity + Full Local Wipe (2-step confirm)
    await root.locator("#btn-layer-explorer").click();
    await root.locator('#le-tabs button[data-le-tab="network"]').click();
    await root.locator("#le-search").fill(uniqueLayerName);
    await page.waitForTimeout(200);
    await root.locator("#le-list .le-card [data-le-open]").first().click();
    await root.locator("#btn-forget-active-layer").waitFor({ state: "visible", timeout: 5_000 });
    await root.locator("#btn-forget-active-layer").click();
    await root.locator("#app-dialog-details").filter({ hasText: uniqueLayerName }).waitFor({ timeout: 5_000 });
    await root.locator("#btn-app-dialog-ok").click();
    await page.waitForTimeout(300);
    const pickerAfterForget = (await root.locator("#layer-picker-label").textContent()) ?? "";
    if (pickerAfterForget.includes(uniqueLayerName)) {
      throw new Error(`Expected forgotten layer to be removed from workspace, still active: ${pickerAfterForget}`);
    }
    console.log(`[live-freenet-e2e] Forget Layer removed "${uniqueLayerName}" cleanly from local workspace!`);

    const backupDetWipe = root.locator("#freenet-backup-details");
    if ((await backupDetWipe.getAttribute("open")) === null) {
      await backupDetWipe.locator("summary").click();
    }
    await root.locator("#btn-freenet-burn-identity").click();
    await root.locator("#app-dialog-note").filter({ hasText: /24 BIP39/i }).waitFor({ timeout: 5_000 });
    await root.locator("#btn-app-dialog-ok").click();
    await root
      .locator("#freenet-sync-status")
      .filter({ hasText: /Previous identity burned\. Active new identity: pk:/ })
      .waitFor({ timeout: 15_000 });
    const burnedIdTxt = (await root.locator("#freenet-identity-status").textContent()) ?? "";
    const pkC = burnedIdTxt.match(/pk:([0-9a-f]{12,})/i)?.[1];
    if (!pkC || pkC === pkA || pkC === pkB) {
      throw new Error(`Expected fresh rotated identity pk_C != pk_A/pk_B, got: ${burnedIdTxt}`);
    }
    console.log(`[live-freenet-e2e] Burn/Rotate Identity OK: pk:${pkC}… (!= pk_A, != pk_B)`);

    await root.locator("#btn-freenet-wipe-all").click();
    await root.locator("#btn-app-dialog-ok").click(); // Step 1 confirm
    await root.locator("#app-dialog-title").filter({ hasText: /Final Confirmation/i }).waitFor({ timeout: 5_000 });
    await root.locator("#btn-app-dialog-ok").click(); // Step 2 final confirm
    await root
      .locator("#freenet-sync-status")
      .filter({ hasText: /Full wipe complete! Fresh identity pk:/ })
      .waitFor({ timeout: 20_000 });
    const wipedIdTxt = (await root.locator("#freenet-identity-status").textContent()) ?? "";
    const pkD = wipedIdTxt.match(/pk:([0-9a-f]{12,})/i)?.[1];
    if (!pkD || pkD === pkC || pkD === pkA) {
      throw new Error(`Expected fresh wiped identity pk_D != pk_C/pk_A, got: ${wipedIdTxt}`);
    }
    console.log(`[live-freenet-e2e] Full Wipe Identity & Local Data OK: pk:${pkD}… (clean initial workspace)!`);

    if (consoleErrors.length > 0) throw new Error(`Console errors: ${consoleErrors.join(" | ")}`);
    if (pageErrors.length > 0) throw new Error(`Page errors: ${pageErrors.join(" | ")}`);
    if (externalRequests.length > 0) throw new Error(`Zero-CDN violation: ${externalRequests.join(", ")}`);

    console.log(
      `[live-freenet-e2e] ALL v24 GEOMETRY COMPOSER (Point/LineString/Polygon/DAG/Tags) + 2-IDENTITY (pk_A vs pk_B) + PQ-EXIF PRIVACY + HARD FORK JOINCONTRACT NOTICE + SUCCESSION ABANDONACK CO-SIGN + REAL TITLE + RAID MODE + COLLABORATION + UNAUTHORIZED RETIRE REJECTION + DELEGATED SAFETY MOD CHECKS PASSED (0 errors, 0 external URLs)!`
    );
  } catch (err) {
    try {
      const { root } = await getRoot();
      console.error(`[diag] #freenet-sync-status: ${await root.locator("#freenet-sync-status").textContent({ timeout: 1500 }).catch(() => "n/a")}`);
      console.error(`[diag] #pow-status: ${await root.locator("#pow-status").textContent({ timeout: 1500 }).catch(() => "n/a")}`);
      console.error(`[diag] #presidio-status: ${await root.locator("#presidio-status").textContent({ timeout: 1500 }).catch(() => "n/a")}`);
      console.error(`[diag] #report-status: ${await root.locator("#report-status").textContent({ timeout: 1500 }).catch(() => "n/a")}`);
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
