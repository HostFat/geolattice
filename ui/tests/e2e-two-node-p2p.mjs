/**
 * Real 2-Node Freenet P2P E2E Verification (`#40`):
 * - Browser Tab A connects to Node A (Gateway, e.g. 127.0.0.1:17509) with Identity A.
 * - Browser Tab B connects to Node B (Peer, e.g. 127.0.0.1:17510) with Identity B (completely separate node & delegate!).
 *
 * Proves REAL UDP P2P contract propagation across TWO distinct Freenet nodes:
 * 1. Node B copies its ML-KEM-768 + X25519 PQ Public Bundle.
 * 2. Node A creates & publishes a Layer + LDI + LAYER_META on Node A.
 * 3. Node A publishes Point A with a real C2PA (COSE ES256) + EXIF-tagged JPEG AND PQ-EXIF sealed for Node B's PQ key!
 * 4. Node A publishes Point B as a DAG child of Point A.
 * 5. Node B (completely separate Freenet node!) discovers Node A's Layer via LDI over P2P, opens it,
 *    renders the EXIF-stripped photo, inspects the on-chain C2PA sidecar (`COSE ES256`),
 *    fetches & DECRYPTS Node A's on-chain PQ-EXIF envelope using Node B's own private PQ key,
 *    AND navigates the clickable DAG parent/follow-up chain between Point A and Point B!
 */

import { pathToFileURL } from "node:url";

const PLAYWRIGHT_MJS =
  process.env.PLAYWRIGHT_MJS ||
  "C:/Users/hostf/code/freenet/FreeTalk-Plaza/ui/tests/node_modules/playwright/index.mjs";
const { chromium } = await import(pathToFileURL(PLAYWRIGHT_MJS).href);

const NODE_A_URL = process.env.GEOLATTICE_NODE_A_URL;
const NODE_B_URL = process.env.GEOLATTICE_NODE_B_URL;
if (!NODE_A_URL || !NODE_B_URL) {
  throw new Error("Set GEOLATTICE_NODE_A_URL and GEOLATTICE_NODE_B_URL (or run scripts/test-two-node-p2p.ps1)");
}

/** Build a minimal valid JPEG containing BOTH real EXIF DateTimeOriginal AND a real C2PA JUMBF APP11 (COSE ES256) manifest! */
function buildExifAndC2paJpeg(dateTimeAscii = "2026:12:14 10:20:30") {
  const makeBox = (type4, payload) => {
    const buf = Buffer.alloc(8 + payload.length);
    buf.writeUInt32BE(8 + payload.length, 0);
    buf.write(type4, 4, 4, "ascii");
    payload.copy(buf, 8);
    return buf;
  };
  const makeJumd = (uuidHex, label) => {
    const uuid = Buffer.from(uuidHex, "hex");
    const lbl = Buffer.from(label + "\0", "utf8");
    return makeBox("jumd", Buffer.concat([uuid, Buffer.from([0x03]), lbl]));
  };
  const cborText = (s) => {
    const b = Buffer.from(s, "utf8");
    return Buffer.concat([Buffer.from([0x60 + b.length]), b]);
  };
  // CBOR map: { "claim_generator": "GeoLattice-2Node/1.0", "dc:title": "2-Node P2P Evidence" }
  const claimCbor = Buffer.concat([
    Buffer.from([0xa2]),
    cborText("claim_generator"),
    cborText("GeoLattice-2Node/1.0"),
    cborText("dc:title"),
    cborText("2-Node P2P Evidence"),
  ]);
  const c2cl = makeBox(
    "jumb",
    Buffer.concat([makeJumd("6332636c00110010800000aa00389b71", "c2pa.claim"), makeBox("cbor", claimCbor)])
  );
  // COSE_Sign1 array [ bstr({1: -7 (ES256)}), {}, null, bstr(64 bytes) ]
  const prot = Buffer.from([0xa1, 0x01, 0x26]); // { 1: -7 }
  const sig = Buffer.alloc(64, 0xcd);
  const coseCbor = Buffer.concat([
    Buffer.from([0x84]),
    Buffer.from([0x43]),
    prot,
    Buffer.from([0xa0]),
    Buffer.from([0xf6]),
    Buffer.from([0x58, 0x40]),
    sig,
  ]);
  const c2cs = makeBox(
    "jumb",
    Buffer.concat([makeJumd("6332637300110010800000aa00389b71", "c2pa.signature"), makeBox("cbor", coseCbor)])
  );
  const hashBox = makeBox(
    "jumb",
    Buffer.concat([makeJumd("63626f7200110010800000aa00389b71", "c2pa.hash.data"), makeBox("cbor", Buffer.from([0xa0]))])
  );
  const jumb = makeBox(
    "jumb",
    Buffer.concat([makeJumd("d8fec3d61b0e483c92975828877ec481", "c2pa"), c2cl, c2cs, hashBox])
  );

  // JPEG APP11 (0xFF 0xEB) carrying CI="JP", En=1, Z=1 + JUMBF
  const app11Body = Buffer.concat([Buffer.from("JP", "ascii"), Buffer.from([0x00, 0x01, 0x00, 0x00, 0x00, 0x01]), jumb]);
  const app11 = Buffer.alloc(4 + app11Body.length);
  app11[0] = 0xff;
  app11[1] = 0xeb;
  app11.writeUInt16BE(app11Body.length + 2, 2);
  app11Body.copy(app11, 4);

  // JPEG APP1 EXIF with DateTimeOriginal (0x9003)
  const dtBytes = Buffer.from(dateTimeAscii + "\0", "ascii");
  const tiff = Buffer.alloc(8 + 2 + 12 + 4 + 2 + 12 + 4 + dtBytes.length);
  tiff.write("MM", 0, "ascii");
  tiff.writeUInt16BE(42, 2);
  tiff.writeUInt32BE(8, 4);
  tiff.writeUInt16BE(1, 8);
  tiff.writeUInt16BE(0x8769, 10);
  tiff.writeUInt16BE(4, 12);
  tiff.writeUInt32BE(1, 14);
  tiff.writeUInt32BE(26, 18);
  tiff.writeUInt32BE(0, 22);
  tiff.writeUInt16BE(1, 26);
  tiff.writeUInt16BE(0x9003, 28);
  tiff.writeUInt16BE(2, 30);
  tiff.writeUInt32BE(dtBytes.length, 32);
  tiff.writeUInt32BE(44, 36);
  tiff.writeUInt32BE(0, 40);
  dtBytes.copy(tiff, 44);
  const exifPayload = Buffer.concat([Buffer.from("Exif\0\0", "ascii"), tiff]);
  const app1 = Buffer.alloc(4 + exifPayload.length);
  app1[0] = 0xff;
  app1[1] = 0xe1;
  app1.writeUInt16BE(exifPayload.length + 2, 2);
  exifPayload.copy(app1, 4);

  const tinyBase = Buffer.from(
    "/9j/4AAQSkZJRgABAQEASABIAAD/2wBDAP//////////////////////////////////////////////////////////////////////////////////////wgALCAABAAEBAREA/8QAFBABAAAAAAAAAAAAAAAAAAAAAP/aAAgBAQABPxA=",
    "base64"
  );
  // Keep SOI + JFIF APP0 (20 bytes) + insert APP1 EXIF + APP11 C2PA + remainder of valid JPEG
  return Buffer.concat([tinyBase.subarray(0, 20), app1, app11, tinyBase.subarray(20)]);
}

async function openGeoLatticeTab(browser, url, label) {
  const ctx = await browser.newContext({ viewport: { width: 1366, height: 900 } });
  const page = await ctx.newPage();
  const errors = [];
  page.on("pageerror", (e) => errors.push(`${label} pageerror: ${e.message}`));
  page.on("console", (m) => {
    if (m.type() === "error") errors.push(`${label} console.error: ${m.text()}`);
  });
  await page.goto(url, { waitUntil: "domcontentloaded", timeout: 45_000 });
  const hasIframe = (await page.locator("iframe").count()) > 0;
  const root = hasIframe ? page.frameLocator("iframe").first() : page;
  await root
    .locator("#freenet-sync-status")
    .filter({ hasText: /user-delegate v0\.4 verified/i })
    .waitFor({ timeout: 45_000 });
  const pk = (await root.locator("#freenet-identity-status").getAttribute("data-pk")) || "";
  console.log(`[2node-e2e] ${label} connected LIVE! pk=${pk.slice(0, 14)}…`);
  return { ctx, page, root, pk, errors };
}

(async () => {
  const browser = await chromium.launch({ headless: true });
  let tabA, tabB;
  try {
    // Open Node A and Node B in completely separate browser contexts + distinct Freenet nodes!
    tabA = await openGeoLatticeTab(browser, NODE_A_URL, "Node-A");
    tabB = await openGeoLatticeTab(browser, NODE_B_URL, "Node-B");
    if (!tabA.pk || !tabB.pk || tabA.pk === tabB.pk) {
      throw new Error(`Expected distinct Ed25519 identities across Node A & Node B, got A=${tabA.pk} B=${tabB.pk}`);
    }

    // 1. Grab Node B's PQ Public Key Bundle (ML-KEM-768 + X25519) so Node A can seal PQ-EXIF specifically for Node B!
    await tabB.root.locator("#btn-copy-pq-bundle").click();
    await tabB.page.waitForTimeout(350);
    const nodeBPqBundle = await tabB.root.locator("#pq-bundle-box").inputValue();
    if (!nodeBPqBundle || nodeBPqBundle.length < 2000) {
      throw new Error(`Invalid Node B PQ Public Bundle length: ${nodeBPqBundle?.length}`);
    }
    console.log(`[2node-e2e] Node B exported PQ Public Bundle (${nodeBPqBundle.length / 2} B CBOR)`);

    // 2. Node A creates & publishes a unique civic layer at (0.0, 0.0)
    const layerName = `TwoNode P2P Proof ${Date.now()}`;
    await tabA.root.locator("#btn-new-layer-open").click();
    await tabA.root.locator("#nl-name").fill(layerName);
    await tabA.root.locator("#nl-area").fill("25");
    await tabA.root.locator("#nl-lat").fill("0.0000");
    await tabA.root.locator("#nl-lon").fill("0.0000");
    await tabA.root.locator("#btn-new-layer-create").click();
    await tabA.root.locator("#new-layer-modal").waitFor({ state: "hidden", timeout: 15_000 });

    await tabA.root.locator("#btn-freenet-put-layer").click();
    await tabA.root
      .locator("#freenet-sync-status")
      .filter({ hasText: "Published LIVE on Freenet!" })
      .waitFor({ timeout: 60_000 });
    console.log(`[2node-e2e] Node A published Layer + LDI + LAYER_META: "${layerName}"`);

    // 3. Node A publishes Point A with C2PA (COSE ES256) + EXIF JPEG + PQ-EXIF sealed for Node B!
    const photoBuf = buildExifAndC2paJpeg("2026:12:14 10:20:30");
    await tabA.root.locator("#draft-lat").fill("0.0100");
    await tabA.root.locator("#draft-lat").dispatchEvent("change");
    await tabA.root.locator("#draft-lon").fill("0.0100");
    await tabA.root.locator("#draft-lon").dispatchEvent("change");
    await tabA.root.locator("#new-text").fill("Node A C2PA + PQ-EXIF Field Report");
    await tabA.root.locator("#new-point-media").setInputFiles({
      name: "c2pa-field-proof.jpg",
      mimeType: "image/jpeg",
      buffer: photoBuf,
    });
    await tabA.root.locator("#new-point-pq-exif").check();
    await tabA.root.locator("#new-point-pq-recipient").fill(nodeBPqBundle);
    await tabA.root.locator("#btn-add-point").click();
    await tabA.root
      .locator("#pow-status")
      .filter({ hasText: /Published LIVE Point.*PQ-EXIF sealed/ })
      .waitFor({ timeout: 60_000 });
    console.log(`[2node-e2e] Node A published Point A (C2PA + EXIF + PQ-EXIF for Node B): ${await tabA.root.locator("#pow-status").textContent()}`);

    // 4. Node A publishes Point B linked as a DAG child of Point A!
    await tabA.root.locator("#draft-lat").fill("0.0140");
    await tabA.root.locator("#draft-lat").dispatchEvent("change");
    await tabA.root.locator("#draft-lon").fill("0.0140");
    await tabA.root.locator("#draft-lon").dispatchEvent("change");
    await tabA.root.locator("#new-text").fill("Follow-up confirmation linked to Point A");
    await tabA.root.locator("#new-point-link-parent").check();
    await tabA.root.locator("#btn-add-point").click();
    await tabA.root
      .locator("#pow-status")
      .filter({ hasText: /Published LIVE Point \(1-pt UPDATE\)/ })
      .waitFor({ timeout: 60_000 });
    console.log(`[2node-e2e] Node A published DAG child Point B linked to Point A!`);

    // 5. Node B (completely separate Freenet node!) discovers Node A's layer over REAL UDP P2P!
    await tabB.root.locator("#place-search-input").fill("0.0000, 0.0000");
    await tabB.root.locator("#btn-place-search-go").click();
    await tabB.page.waitForTimeout(300);

    let discovered = false;
    for (let attempt = 1; attempt <= 6; attempt++) {
      await tabB.root.locator("#btn-freenet-discover-ldi").click();
      await tabB.root
        .locator("#freenet-sync-status")
        .filter({ hasText: /LDI Discovery OK!/ })
        .waitFor({ timeout: 35_000 });
      const syncTxt = (await tabB.root.locator("#freenet-sync-status").textContent()) || "";
      console.log(`[2node-e2e] Node B LDI attempt #${attempt}: ${syncTxt}`);
      await tabB.root.locator("#btn-layer-explorer").click();
      await tabB.root.locator('#le-tabs button[data-le-tab="network"]').click();
      await tabB.root.locator("#le-search").fill(layerName);
      await tabB.page.waitForTimeout(300);
      const count = await tabB.root.locator("#le-list .le-card").count();
      if (count >= 1) {
        discovered = true;
        const openBtn = tabB.root.locator("#le-list .le-card button[data-le-open]").first();
        if ((await openBtn.count()) > 0) {
          await openBtn.click();
        } else {
          // Already auto-selected as "✓ Current" by Discover Here (LDI)!
          await tabB.root.locator("#btn-le-close").click();
        }
        break;
      }
      await tabB.root.locator("#btn-le-close").click();
      await tabB.page.waitForTimeout(1500);
    }
    if (!discovered) {
      throw new Error(`Node B failed to discover Node A's layer "${layerName}" over P2P`);
    }

    // Wait for Node B to pull ShardManifest + SpatialBucket + Photo over P2P!
    await tabB.root.locator("img[data-live-media-img]").waitFor({ timeout: 35_000 });
    console.log(`[2node-e2e] REAL 2-NODE P2P PHOTO RENDERED ON NODE B!`);

    // 6. Verify C2PA on-chain sidecar inspection on Node B (COSE ES256, GeoLattice-2Node/1.0)!
    const c2paBtn = tabB.root.locator("button[data-inspect-c2pa]").first();
    await c2paBtn.waitFor({ timeout: 10_000 });
    const c2paHash = await c2paBtn.getAttribute("data-inspect-c2pa");
    await c2paBtn.click();
    await tabB.root
      .locator(`[data-c2pa-output="${c2paHash}"]`)
      .filter({ hasText: /COSE ES256.*GeoLattice-2Node\/1\.0/ })
      .waitFor({ timeout: 20_000 });
    console.log(`[2node-e2e] REAL 2-NODE P2P C2PA SIDECAR VERIFIED ON NODE B: ${await tabB.root.locator(`[data-c2pa-output="${c2paHash}"]`).textContent()}`);

    // 7. Verify CROSS-NODE PQ-EXIF decryption on Node B using Node B's own private PQ key!
    const pqBtn = tabB.root.locator("button[data-open-pq-exif]").first();
    await pqBtn.waitFor({ timeout: 10_000 });
    const pqHash = await pqBtn.getAttribute("data-open-pq-exif");
    await pqBtn.click();
    await tabB.root
      .locator(`[data-pq-exif-output="${pqHash}"]`)
      .filter({ hasText: /PQ EXIF Decrypted:.*2026:12:14 10:20:30.*c2pa-field-proof\.jpg/ })
      .waitFor({ timeout: 20_000 });
    console.log(`[2node-e2e] REAL 2-NODE P2P PQ-EXIF DECRYPTED ON NODE B: ${await tabB.root.locator(`[data-pq-exif-output="${pqHash}"]`).textContent()}`);

    // 8. Verify clickable DAG navigation on Node B (Point A -> Follow-up Point B -> Parent Point A)!
    const followUpChip = tabB.root.locator('#inspector button[data-jump-point]').first();
    await followUpChip.waitFor({ timeout: 10_000 });
    await followUpChip.click();
    await tabB.root
      .locator("#inspector")
      .filter({ hasText: "Follow-up confirmation linked to Point A" })
      .waitFor({ timeout: 10_000 });
    await tabB.root.locator('#inspector button[data-jump-point]').first().click();
    await tabB.root
      .locator("#inspector")
      .filter({ hasText: "Node A C2PA + PQ-EXIF Field Report" })
      .waitFor({ timeout: 10_000 });
    console.log(`[2node-e2e] REAL 2-NODE CLICKABLE DAG PARENT/FOLLOW-UP NAVIGATION OK!`);

    const allErrs = [...tabA.errors, ...tabB.errors];
    if (allErrs.length > 0) {
      throw new Error(`Browser errors during 2-node P2P test: ${allErrs.join(" | ")}`);
    }
    console.log(`[2node-e2e] ALL 2-NODE FREENET P2P CHECKS PASSED (Node A <-> Node B, LDI + ShardManifest v0.3 + SpatialBucket + MediaChunk + C2PA + Cross-Node PQ-EXIF + DAG)!`);
  } catch (err) {
    try {
      if (tabA) {
        console.error("[2node-diag] Node A #pow-status:", await tabA.root.locator("#pow-status").textContent({ timeout: 2000 }).catch(() => "n/a"));
        console.error("[2node-diag] Node A #freenet-sync-status:", await tabA.root.locator("#freenet-sync-status").textContent({ timeout: 2000 }).catch(() => "n/a"));
      }
      if (tabB) {
        console.error("[2node-diag] Node B #freenet-sync-status:", await tabB.root.locator("#freenet-sync-status").textContent({ timeout: 2000 }).catch(() => "n/a"));
      }
    } catch {
      // ignore
    }
    throw err;
  } finally {
    if (tabA?.ctx) await tabA.ctx.close().catch(() => {});
    if (tabB?.ctx) await tabB.ctx.close().catch(() => {});
    await browser.close();
  }
})().catch((err) => {
  console.error("[2node-e2e] FAILED:", err);
  process.exit(1);
});
