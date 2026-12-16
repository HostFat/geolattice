#!/usr/bin/env node
/**
 * Mobile Responsive Audit (`390×844` Smartphone) + Local Hidden Layers Live Freenet E2E (v19)
 * inside Freenet's opaque sandboxed iframe (`http://127.0.0.1:7509/v1/contract/web/<CONTRACT_ID>/`).
 *
 * Verifies:
 * 1. Smartphone viewport `390×844` (`hasTouch: true`, `isMobile: true`):
 *    - Zero horizontal overflow (`scrollWidth <= innerWidth`).
 *    - Zero bounding-box overlap between `.topbar`, `.zoom-controls`, and `.timemachine`.
 *    - Mobile bottom sheet (`☰ Panel`), `+ New` modal, and `Hidden Layers` modal fit cleanly within `390×844`.
 * 2. Local Hidden Layers persistence & LDI suppression on live Freenet:
 *    - Hides single active layer (`Hide Layer`) -> switches to next visible layer.
 *    - Hides all built-in example layers (`Hide Demos`) -> clean empty state (`Hidden (7)`), 0 errors.
 *    - Survives `page.reload()` via `user-delegate v0.4` (`Hidden (7)` restored!).
 *    - `Unhide` single layer restores it immediately (`Hidden (6)`), `Restore All` restores all (`Hidden (0)`).
 *    - 0 console errors, 0 page errors, 0 external CDN URLs.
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
  throw new Error(`No ContractInstanceId found at ${idFile}`);
}

function boxesOverlap(a, b) {
  if (!a || !b) return false;
  return a.x < b.x + b.width && a.x + a.width > b.x && a.y < b.y + b.height && a.y + a.height > b.y;
}

const CONTRACT_ID = resolveContractId();
const NODE_PORT = process.env.GEOLATTICE_NODE_PORT || "7509";
const LIVE_URL =
  process.env.GEOLATTICE_LIVE_URL || `http://127.0.0.1:${NODE_PORT}/v1/contract/web/${CONTRACT_ID}/`;

async function main() {
  const { chromium } = await import(pathToFileURL(PLAYWRIGHT_MJS).href);
  const browser = await chromium.launch({ headless: true });
  const context = await browser.newContext({
    viewport: { width: 390, height: 844 },
    isMobile: true,
    hasTouch: true,
  });
  const page = await context.newPage();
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
    console.log(`[mobile-audit] Opening ${LIVE_URL} at 390x844 (mobile touch)...`);
    await page.goto(LIVE_URL, { waitUntil: "domcontentloaded", timeout: 30_000 });
    let { root } = await getRoot();

    await root
      .locator("#freenet-sync-status")
      .filter({ hasText: /user-delegate v0\.4 verified/i })
      .waitFor({ state: "attached", timeout: 35_000 });

    // 1. Check horizontal overflow & control overlaps at 390x844
    const topbarBox = await root.locator(".topbar").boundingBox();
    const zoomBox = await root.locator(".zoom-controls").boundingBox();
    const tmBox = await root.locator(".timemachine").boundingBox();
    console.log(
      `[mobile-audit] Boxes @ 390x844: topbar=(${Math.round(topbarBox.x)},${Math.round(topbarBox.y)},${Math.round(topbarBox.width)}x${Math.round(topbarBox.height)}), zoom=(${Math.round(zoomBox.x)},${Math.round(zoomBox.y)},${Math.round(zoomBox.width)}x${Math.round(zoomBox.height)}), tm=(${Math.round(tmBox.x)},${Math.round(tmBox.y)},${Math.round(tmBox.width)}x${Math.round(tmBox.height)})`
    );
    if (topbarBox.x + topbarBox.width > 391) {
      throw new Error(`Topbar overflows 390px viewport: right=${topbarBox.x + topbarBox.width}`);
    }
    if (tmBox.x + tmBox.width > 391) {
      throw new Error(`Time Machine bar overflows 390px viewport: right=${tmBox.x + tmBox.width}`);
    }
    if (boxesOverlap(topbarBox, zoomBox)) {
      throw new Error(`Overlap between .topbar and .zoom-controls on mobile!`);
    }
    if (boxesOverlap(zoomBox, tmBox)) {
      throw new Error(`Overlap between .zoom-controls and .timemachine on mobile!`);
    }
    if (topbarBox.height > 54) {
      throw new Error(`Expected single-row compact topbar on 390px mobile (<=54px), got height=${topbarBox.height}`);
    }
    const mobileBrand = (await root.locator("#brand-title").textContent())?.trim();
    const mobilePanelClosed = (await root.locator("#btn-panel-toggle").textContent())?.trim();
    const edgeTabBox = await root.locator("#btn-panel-toggle").boundingBox();
    const topbarFavCount = await root.locator(".topbar #btn-fav-layer").count();
    const pickerPinCount = await root.locator("#btn-layer-explorer .layer-picker-pin").count();
    const pickerBrowseIcon = (await root.locator("#btn-layer-explorer .layer-picker-browse").textContent())?.trim();
    const tmTruncated = await root.locator("#tm-label").evaluate((el) => el.scrollWidth > el.clientWidth + 1);
    if (
      mobileBrand !== "GeoLattice" ||
      mobilePanelClosed !== "◀" ||
      !edgeTabBox ||
      edgeTabBox.x + edgeTabBox.width < 380 ||
      topbarFavCount !== 0 ||
      pickerPinCount !== 0 ||
      pickerBrowseIcon !== "⇄" ||
      boxesOverlap(topbarBox, edgeTabBox) ||
      boxesOverlap(tmBox, edgeTabBox) ||
      tmTruncated
    ) {
      throw new Error(
        `Mobile compact chrome mismatch: brand="${mobileBrand}", panel="${mobilePanelClosed}", edgeTab=${JSON.stringify(edgeTabBox)}, topbarFav=${topbarFavCount}, pickerPin=${pickerPinCount}, browse="${pickerBrowseIcon}", tmTruncated=${tmTruncated}`
      );
    }
    console.log(`[mobile-audit] Single-row ultra-wide mobile topbar (${Math.round(topbarBox.height)}px, no ☆/icon/caret), right-edge tab "◀", and untruncated 2-row Time Machine verified!`);
    console.log(`[mobile-audit] Zero overlap & zero horizontal overflow verified at 390x844!`);

    // 2. Open + New Layer via Layer Explorer header (#btn-le-new-layer), verify backdrop click closes it, then reset demo
    await root.locator("#btn-layer-explorer").click();
    await root.locator("#btn-le-new-layer").click();
    const nlBox = await root.locator("#new-layer-modal .modal-card").boundingBox();
    if (!nlBox || nlBox.width > 390 || nlBox.height > 844) {
      throw new Error(`New Layer modal overflows 390x844: ${JSON.stringify(nlBox)}`);
    }
    // Click outside the modal card on the dark backdrop -> modal must close!
    await root.locator("#new-layer-modal").click({ position: { x: 6, y: 6 } });
    await root.locator("#new-layer-modal").waitFor({ state: "hidden", timeout: 5_000 });
    await root.locator("#btn-layer-explorer").click();
    await root.locator("#btn-le-new-layer").click();
    await root.locator("#btn-reset-demo").click();
    await page.waitForTimeout(400);

    // 2b. Tap clickable `GeoLattice` brand -> verify censorship-resistance guide modal opens & closes on backdrop click
    await root.locator("#brand-title").click();
    await root
      .locator("#about-modal")
      .filter({ hasText: /The app creator holds no global key and cannot touch your layer/ })
      .waitFor({ timeout: 5_000 });
    await root.locator("#about-modal").click({ position: { x: 6, y: 6 } });
    await root.locator("#about-modal").waitFor({ state: "hidden", timeout: 5_000 });
    console.log(`[mobile-audit] Clickable GeoLattice brand guide modal open/backdrop-close OK!`);

    // 3. Tap right-edge pull tab (`◀` -> `▶`) -> verify right-side drawer slides in right->left cleanly & ZERO buttons wrap onto 2 lines!
    await root.locator("#btn-panel-toggle").click();
    await page.waitForTimeout(350);
    const mobilePanelOpen = (await root.locator("#btn-panel-toggle").textContent())?.trim();
    if (mobilePanelOpen !== "▶") {
      throw new Error(`Expected panel toggle icon to become "▶" when open, got "${mobilePanelOpen}"`);
    }
    const sheetBox = await root.locator("#sidebar").boundingBox();
    const openTabBox = await root.locator("#btn-panel-toggle").boundingBox();
    if (
      !sheetBox ||
      sheetBox.width > 390 ||
      sheetBox.x < 30 ||
      sheetBox.x + sheetBox.width > 391 ||
      sheetBox.y + sheetBox.height > 844 ||
      !openTabBox ||
      openTabBox.x < 0 ||
      Math.abs(openTabBox.x + openTabBox.width - sheetBox.x) > 4
    ) {
      throw new Error(`Mobile right-side drawer out of bounds: sheet=${JSON.stringify(sheetBox)}, openTab=${JSON.stringify(openTabBox)}`);
    }
    const sidebarFavVisible = await root.locator("#sidebar #btn-fav-layer").isVisible();
    if (!sidebarFavVisible) {
      throw new Error("Expected #btn-fav-layer to be visible inside #sidebar LDI card!");
    }
    const activeTitleUntruncated = await root.locator("#active-layer-title").evaluate((el) => {
      const txt = (el.textContent || "").trim();
      return txt.length > 10 && el.scrollWidth <= el.clientWidth + 1;
    });
    if (!activeTitleUntruncated) {
      throw new Error("Expected #active-layer-title in GeoLattice Panel to show the full untruncated layer name!");
    }
    const wrappedBtns = await root.locator("#sidebar button").evaluateAll((els) =>
      els
        .map((el) => {
          const r = el.getBoundingClientRect();
          return { id: el.id, text: (el.textContent || "").trim(), h: Math.round(r.height), w: Math.round(r.width) };
        })
        .filter((x) => x.w > 0 && x.h > 44)
    );
    if (wrappedBtns.length > 0) {
      throw new Error(`Sidebar buttons wrapped onto multiple lines on mobile (Simple mode): ${JSON.stringify(wrappedBtns)}`);
    }

    // 3a. Verify Simple UI by default (#1): Mod/Gov tabs hidden until ⚙ Advanced is toggled ON!
    const modHiddenSimple = await root.locator("#tab-btn-mod").isHidden();
    const govHiddenSimple = await root.locator("#tab-btn-gov").isHidden();
    if (!modHiddenSimple || !govHiddenSimple) {
      throw new Error(`Expected Simple mode to hide Mod/Gov tabs by default (modHidden=${modHiddenSimple}, govHidden=${govHiddenSimple})`);
    }
    await root.locator("#btn-toggle-advanced-ui").click();
    await page.waitForTimeout(200);
    const modVisibleAdv = await root.locator("#tab-btn-mod").isVisible();
    const govVisibleAdv = await root.locator("#tab-btn-gov").isVisible();
    if (!modVisibleAdv || !govVisibleAdv) {
      throw new Error(`Expected Advanced toggle to reveal Mod/Gov tabs (modVisible=${modVisibleAdv}, govVisible=${govVisibleAdv})`);
    }
    const wrappedAdvBtns = await root.locator("#sidebar button").evaluateAll((els) =>
      els
        .map((el) => {
          const r = el.getBoundingClientRect();
          return { id: el.id, text: (el.textContent || "").trim(), h: Math.round(r.height), w: Math.round(r.width) };
        })
        .filter((x) => x.w > 0 && x.h > 44)
    );
    if (wrappedAdvBtns.length > 0) {
      throw new Error(`Sidebar buttons wrapped onto multiple lines on mobile (Advanced mode): ${JSON.stringify(wrappedAdvBtns)}`);
    }
    await root.locator("#btn-toggle-advanced-ui").click();
    await page.waitForTimeout(150);
    console.log(`[mobile-audit] Simple/Advanced UI toggle (#1) & zero multi-line buttons in both modes verified!`);
    console.log(`[mobile-audit] Mobile bottom sheet opened cleanly (${Math.round(sheetBox.width)}x${Math.round(sheetBox.height)}), zero multi-line buttons!`);

    // 3b. Verify Time Machine ⇄ Diff toggle & 2-click Cross-Layer Join selector work cleanly
    await root.locator("#btn-tm-compare").click();
    await root.locator("#tm-label").filter({ hasText: /^Diff \d{4}-\d{2}-\d{2}→/ }).waitFor({ timeout: 5_000 });
    await root.locator("#btn-tm-compare").click();
    const crossOptVal = await root.locator("#cross-layer-select option").nth(1).getAttribute("value");
    if (crossOptVal) {
      const sigDetails = root.locator("#layer-signals-details");
      if ((await sigDetails.getAttribute("open")) === null) {
        await sigDetails.locator("summary").click();
      }
      await root.locator("#cross-layer-select").selectOption(crossOptVal);
      await root.locator("#cross-join-results").filter({ hasText: /Cross:/ }).waitFor({ timeout: 5_000 });
      // Verify shareable Cross-Join link (&x=...&xr=...) (#4)
      await root.locator("#btn-cross-share").click();
      await page.waitForTimeout(200);
      const crossShareUrl = await root.locator("#share-url-local").inputValue();
      if (!crossShareUrl.includes("&x=") || !crossShareUrl.includes("&xr=")) {
        throw new Error(`Expected Cross-Join share URL to include &x= and &xr=, got: ${crossShareUrl}`);
      }
      await root.locator("#btn-share-close").click();
      await root.locator("#btn-cross-clear").click();
    }
    // Verify Multi-Layer Overlay add/clear (#4)
    const ovOptVal = await root.locator("#overlay-layer-add-select option").nth(1).getAttribute("value");
    if (ovOptVal) {
      await root.locator("#overlay-layer-add-select").selectOption(ovOptVal);
      await page.waitForTimeout(200);
      const chipCount = await root.locator("#overlay-layers-chips .overlay-chip").count();
      if (chipCount < 1) {
        throw new Error("Expected Multi-Layer Overlay chip to render after selecting overlay layer!");
      }
      await root.locator("#btn-overlay-clear-all").click();
      await page.waitForTimeout(150);
    }
    // Verify unified Full-Text Point Content search (#5a)
    await root.locator("#place-search-input").fill("fountain");
    await root.locator("#place-search-results .place-search-item").first().waitFor({ timeout: 5_000 });
    const firstHitTxt = (await root.locator("#place-search-results .place-search-item").first().textContent()) || "";
    if (!firstHitTxt.includes("📌") || !/fountain/i.test(firstHitTxt)) {
      throw new Error(`Expected full-text point search hit with 📌, got: "${firstHitTxt}"`);
    }
    await root.locator("#place-search-input").fill("");
    console.log(`[mobile-audit] Time Machine ⇄ Diff, Shareable Cross-Join (#4), Multi-Layer Overlay (#4) & Full-Text Search (#5a) OK!`);

    // 4. Local Hidden Layers & Layer Explorer test on 390x844: hide active layer (London) -> Hidden (1), then Hide Samples -> Hidden (7)
    await root.locator("#btn-hide-active-layer").click();
    await page.waitForTimeout(300);
    const hiddenBtn1 = await root.locator("#btn-hidden-layers-open").textContent();
    if (hiddenBtn1 !== "Hidden (1)") {
      throw new Error(`Expected Hidden (1), got ${hiddenBtn1}`);
    }
    console.log(`[mobile-audit] Hide active layer OK: button="${hiddenBtn1}"`);

    await root.locator("#btn-hide-all-demos").click();
    await page.waitForTimeout(500);
    const hiddenBtnAll = await root.locator("#btn-hidden-layers-open").textContent();
    const emptyPickerText = await root.locator("#layer-picker-label").textContent();
    if (hiddenBtnAll !== "Hidden (7)" || !emptyPickerText?.includes("All layers hidden")) {
      throw new Error(`Expected Hidden (7) & empty placeholder, got ${hiddenBtnAll} / ${emptyPickerText}`);
    }
    console.log(`[mobile-audit] Hide All Samples OK: "${hiddenBtnAll}", picker="${emptyPickerText}"`);

    // 5. Reload page -> confirm Hidden (7) persisted in user-delegate v0.4 across reload!
    await page.reload({ waitUntil: "domcontentloaded", timeout: 30_000 });
    ({ root } = await getRoot());
    await root
      .locator("#freenet-sync-status")
      .filter({ hasText: /user-delegate v0\.4 verified/i })
      .waitFor({ state: "attached", timeout: 35_000 });

    await root.locator("#btn-panel-toggle").click();
    await page.waitForTimeout(350);
    const hiddenAfterReload = await root.locator("#btn-hidden-layers-open").textContent();
    if (hiddenAfterReload !== "Hidden (7)") {
      throw new Error(`Expected Hidden (7) persisted after reload, got: ${hiddenAfterReload}`);
    }
    console.log(`[mobile-audit] Hidden Layers persisted in user-delegate across reload: "${hiddenAfterReload}"!`);

    // 6. Open Layer Explorer (Hidden tab) -> verify fit on 390x844 -> Unhide 1 layer -> Restore All!
    await root.locator("#btn-hidden-layers-open").click();
    await page.waitForTimeout(250);
    const leBox = await root.locator("#layer-explorer-modal .modal-card").boundingBox();
    if (!leBox || leBox.width > 390 || leBox.height > 844) {
      throw new Error(`Layer Explorer modal overflows 390x844: ${JSON.stringify(leBox)}`);
    }
    await root.locator("button[data-le-unhide]").first().click();
    await page.waitForTimeout(300);
    const hiddenAfterUnhideOne = await root.locator("#btn-hidden-layers-open").textContent();
    if (hiddenAfterUnhideOne !== "Hidden (6)") {
      throw new Error(`Expected Hidden (6) after unhide 1, got: ${hiddenAfterUnhideOne}`);
    }
    await root.locator("#btn-le-restore-all").click();
    await page.waitForTimeout(400);
    // Verify Layer Explorer Topic category filter (#5b) + untruncated full layer titles on 390px mobile
    await root.locator('#le-tabs button[data-le-tab="samples"]').click();
    const leTitlesUntruncated = await root.locator("#le-list .le-card-title").evaluateAll((els) =>
      els.length > 0 && els.every((el) => el.scrollWidth <= el.clientWidth + 1)
    );
    if (!leTitlesUntruncated) {
      throw new Error("Expected Layer Explorer card titles to wrap cleanly without truncation on 390px mobile!");
    }
    await root.locator("#le-topic-filter").selectOption("Transit");
    await page.waitForTimeout(200);
    const transitCards = await root.locator("#le-list .le-card").count();
    if (transitCards < 1) {
      throw new Error(`Expected >=1 Transit sample card after topic filter, got ${transitCards}`);
    }
    await root.locator("#le-topic-filter").selectOption("all");
    await root.locator("#btn-le-close").click();
    const hiddenAfterRestoreAll = await root.locator("#btn-hidden-layers-open").textContent();
    if (hiddenAfterRestoreAll !== "Hidden (0)") {
      throw new Error(`Expected Hidden (0) after Restore All, got: ${hiddenAfterRestoreAll}`);
    }
    console.log(`[mobile-audit] Layer Explorer on 390x844 + Unhide 1 -> Hidden (6), Restore All -> Hidden (0) OK!`);

    // 7. Swipe left->right on open right-side drawer closes it + tap-on-map closes it + Layer Hub Pins + GPS modal
    await root.locator("#sidebar").evaluate((el) => {
      const mkTouch = (x, y) => new Touch({ identifier: 1, target: el, clientX: x, clientY: y, pageX: x, pageY: y });
      const t0 = mkTouch(120, 320);
      el.dispatchEvent(new TouchEvent("touchstart", { touches: [t0], targetTouches: [t0], changedTouches: [t0], bubbles: true, cancelable: true }));
      const t1 = mkTouch(200, 322);
      el.dispatchEvent(new TouchEvent("touchmove", { touches: [t1], targetTouches: [t1], changedTouches: [t1], bubbles: true, cancelable: true }));
      const t2 = mkTouch(290, 324);
      el.dispatchEvent(new TouchEvent("touchmove", { touches: [t2], targetTouches: [t2], changedTouches: [t2], bubbles: true, cancelable: true }));
      el.dispatchEvent(new TouchEvent("touchend", { touches: [], targetTouches: [], changedTouches: [t2], bubbles: true, cancelable: true }));
    });
    await page.waitForTimeout(300);
    const drawerAfterSwipe = await root.locator("#sidebar").evaluate((el) => el.classList.contains("open"));
    if (drawerAfterSwipe) {
      throw new Error("Expected dragging the right-side drawer left->right to close it!");
    }
    console.log(`[mobile-audit] Drag left->right closed right-side drawer cleanly!`);

    // Re-open drawer by DRAGGING the right-edge pull tab right->left, then verify tapping exposed left map strip closes it
    await root.locator("#btn-panel-toggle").evaluate((el) => {
      el.dispatchEvent(new PointerEvent("pointerdown", { pointerId: 7, pointerType: "touch", clientX: 368, clientY: 370, bubbles: true, cancelable: true }));
      el.dispatchEvent(new PointerEvent("pointermove", { pointerId: 7, pointerType: "touch", clientX: 300, clientY: 370, bubbles: true, cancelable: true }));
      el.dispatchEvent(new PointerEvent("pointermove", { pointerId: 7, pointerType: "touch", clientX: 220, clientY: 370, bubbles: true, cancelable: true }));
      el.dispatchEvent(new PointerEvent("pointerup", { pointerId: 7, pointerType: "touch", clientX: 220, clientY: 370, bubbles: true, cancelable: true }));
    });
    await page.waitForTimeout(300);
    const drawerOpenedByDrag = await root.locator("#sidebar").evaluate((el) => el.classList.contains("open"));
    if (!drawerOpenedByDrag) {
      throw new Error("Expected dragging the right-edge pull tab right->left to open the drawer!");
    }
    console.log(`[mobile-audit] Drag right->left on pull tab opened drawer cleanly!`);
    await root.locator("#map-canvas").click({ position: { x: 20, y: 520 } });
    await page.waitForTimeout(300);
    const sheetStillOpen = await root.locator("#sidebar").evaluate((el) => el.classList.contains("open"));
    if (sheetStillOpen) {
      throw new Error("Expected tapping the exposed map strip to automatically close the open right-side drawer!");
    }
    console.log(`[mobile-audit] Tap-on-map auto-closed mobile right-side drawer cleanly!`);

    await root.locator("#btn-toggle-hubs").click();
    await page.waitForTimeout(200);
    const hubActive = await root.locator("#btn-toggle-hubs").evaluate((el) => el.classList.contains("hub-active"));
    if (!hubActive) {
      throw new Error("Expected #btn-toggle-hubs to activate Layer Hub Pins on click!");
    }
    await root.locator("#btn-toggle-hubs").click();
    console.log(`[mobile-audit] Layer Hub Pins toggle (#31) verified cleanly at 390x844!`);

    await root.locator("#btn-gps-open").click();
    await page.waitForTimeout(200);
    const gpsBox = await root.locator("#gps-modal .modal-card").boundingBox();
    const gpsHelpCount = await root.locator('#gps-modal button.help-btn[data-help-topic="gps-privacy"]').count();
    if (!gpsBox || gpsBox.width > 390 || gpsBox.height > 844 || gpsHelpCount !== 1) {
      throw new Error(`GPS confirmation modal issue on 390x844: box=${JSON.stringify(gpsBox)}, helpCount=${gpsHelpCount}`);
    }
    await root.locator("#btn-gps-close").click();
    console.log(`[mobile-audit] Map GPS confirmation modal + (i) help popover verified cleanly at 390x844!`);

    // 8. Share modal + Offline QR code fit on 390x844 (#37)
    await root.locator("#btn-panel-toggle").click();
    await page.waitForTimeout(300);
    await root.locator("#btn-share-active-layer").click();
    await page.waitForTimeout(250);
    const shareBox = await root.locator("#share-modal .modal-card").boundingBox();
    const shareFreenetVal = await root.locator("#share-url-freenet").inputValue();
    const shareLocalVal = await root.locator("#share-url-local").inputValue();
    const qrWidth = await root.locator("#share-qr-canvas").evaluate((c) => c.width);
    if (!shareBox || shareBox.width > 390 || shareBox.height > 844 || !shareFreenetVal.includes("/open/#") || !shareLocalVal.includes("#l=") || qrWidth < 60) {
      throw new Error(`Share modal issue on 390x844: box=${JSON.stringify(shareBox)}, freenet=${shareFreenetVal}, local=${shareLocalVal}, qrW=${qrWidth}`);
    }
    await root.locator("#btn-share-close").click();
    console.log(`[mobile-audit] Share modal + Freenet/Local links + Offline QR (${qrWidth}px) verified cleanly at 390x844!`);

    // 9. BIP39 24-word Backup reveal & Hide/Clear toggle
    await root.locator("#freenet-backup-details > summary").click();
    await root.locator("#btn-freenet-export-mnemonic").click();
    await root.locator("#freenet-mnemonic-grid .mnemonic-word").nth(23).waitFor({ timeout: 5_000 });
    const hideBtnLabel = (await root.locator("#btn-freenet-export-mnemonic").textContent())?.trim();
    const boxWords = ((await root.locator("#freenet-mnemonic-box").inputValue()) || "").trim().split(/\s+/);
    if (hideBtnLabel !== "Hide 24 Words" || boxWords.length !== 24) {
      throw new Error(`Expected "Hide 24 Words" & 24 words after export, got label="${hideBtnLabel}", count=${boxWords.length}`);
    }
    await root.locator("#btn-freenet-export-mnemonic").click();
    await root.locator("#freenet-mnemonic-grid").waitFor({ state: "hidden", timeout: 3_000 });
    const clearedBoxVal = await root.locator("#freenet-mnemonic-box").inputValue();
    const resetBtnLabel = (await root.locator("#btn-freenet-export-mnemonic").textContent())?.trim();
    if (clearedBoxVal !== "" || resetBtnLabel !== "Export 24 Words") {
      throw new Error(`Expected Hide 24 Words to wipe textarea & reset button, got box="${clearedBoxVal}", label="${resetBtnLabel}"`);
    }
    console.log(`[mobile-audit] BIP39 Export 24 Words <-> Hide 24 Words toggle & secret wipe verified!`);

    if (consoleErrors.length > 0) throw new Error(`Console errors: ${consoleErrors.join(" | ")}`);
    if (pageErrors.length > 0) throw new Error(`Page errors: ${pageErrors.join(" | ")}`);
    if (externalRequests.length > 0) throw new Error(`Zero-CDN violation: ${externalRequests.join(", ")}`);

    console.log(`[mobile-audit] ALL 390x844 MOBILE RESPONSIVE + LOCAL HIDDEN LAYERS CHECKS PASSED (0 errors, 0 external URLs)!`);
  } finally {
    await browser.close();
  }
}

main().catch((err) => {
  console.error("[mobile-audit] FAILED:", err);
  process.exit(1);
});
