/**
 * Automated 14-Language Layout & Clipping Audit (GeoLattice App + geolattice.org site)
 * Verifies every single language (including RTL ar & fa, CJK zh-CN/zh-TW/ja, Cyrillic ru/uk,
 * and long European labels de/fr/es/pt-BR/it/tr) on BOTH Mobile (390x844) AND Desktop (1280x800):
 *   - Zero horizontal overflow
 *   - Zero clipped buttons or overflowing text inside buttons
 *   - Zero wrapped multi-line compact buttons (> 46px) in sidebar / topbar / tabs / Time Machine
 *   - Zero HUD overlap on mobile 390x844
 *   - Proper `lang` & `dir="rtl"` attributes
 */

import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const PLAYWRIGHT_MJS =
  process.env.PLAYWRIGHT_MJS ||
  "C:/Users/hostf/code/freenet/FreeTalk-Plaza/ui/tests/node_modules/playwright/index.mjs";
const { chromium } = await import(pathToFileURL(PLAYWRIGHT_MJS).href);

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const UI_DIST = path.resolve(__dirname, "../dist");
const SITE_DIR = path.resolve(__dirname, "../../site");

const LOCALES = [
  { code: "en", dir: "ltr" },
  { code: "it", dir: "ltr" },
  { code: "zh-CN", dir: "ltr" },
  { code: "zh-TW", dir: "ltr" },
  { code: "ru", dir: "ltr" },
  { code: "ar", dir: "rtl" },
  { code: "fa", dir: "rtl" },
  { code: "es", dir: "ltr" },
  { code: "pt-BR", dir: "ltr" },
  { code: "de", dir: "ltr" },
  { code: "fr", dir: "ltr" },
  { code: "tr", dir: "ltr" },
  { code: "uk", dir: "ltr" },
  { code: "ja", dir: "ltr" },
];

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".wasm": "application/wasm",
  ".json": "application/json",
  ".txt": "text/plain; charset=utf-8",
  ".bin": "application/octet-stream",
};

function startStaticServer(rootDir) {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      const urlPath = (req.url || "/").split("?")[0];
      const rel = urlPath === "/" ? "index.html" : urlPath.replace(/^\/+/, "");
      const filePath = path.join(rootDir, rel);
      if (!filePath.startsWith(rootDir) || !fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
        res.writeHead(404);
        res.end("Not found");
        return;
      }
      const ext = path.extname(filePath).toLowerCase();
      res.writeHead(200, { "Content-Type": MIME[ext] || "application/octet-stream" });
      fs.createReadStream(filePath).pipe(res);
    });
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolve({ server, url: `http://127.0.0.1:${addr.port}/` });
    });
  });
}

async function auditAppViewport(browser, appUrl, label, viewport, isMobile) {
  const ctx = await browser.newContext({
    viewport,
    hasTouch: isMobile,
    isMobile,
  });
  const page = await ctx.newPage();
  const pageErrors = [];
  page.on("pageerror", (e) => pageErrors.push(String(e)));

  await page.goto(appUrl, { waitUntil: "domcontentloaded", timeout: 30_000 });
  await page.locator("#brand-title").waitFor({ state: "visible", timeout: 15_000 });

  const issues = [];

  for (const loc of LOCALES) {
    // Open Language Picker using the platform's always-visible switcher button
    const switcherSel = isMobile ? "#btn-lang-mobile" : "#btn-lang-open";
    await page.locator(switcherSel).waitFor({ state: "visible", timeout: 5_000 });
    await page.locator(switcherSel).click();
    await page.locator("#lang-modal").waitFor({ state: "visible", timeout: 5_000 });

    // Check Language Modal itself has zero overflow
    const langModalCheck = await page.evaluate(() => {
      const card = document.querySelector("#lang-modal .modal-card");
      if (!card) return "missing lang modal card";
      const r = card.getBoundingClientRect();
      if (r.right > window.innerWidth + 1 || r.left < -1) return `lang modal out of viewport (${r.left}..${r.right})`;
      return null;
    });
    if (langModalCheck) issues.push(`[app/${label}/${loc.code}] ${langModalCheck}`);

    await page.locator(`#lang-modal-list button[data-lang-code="${loc.code}"]`).click();
    await page.locator("#lang-modal").waitFor({ state: "hidden", timeout: 5_000 });

    // Verify lang & dir attributes
    const meta = await page.evaluate(() => ({
      lang: document.documentElement.lang,
      dir: document.documentElement.dir,
      docOverflow: document.documentElement.scrollWidth - window.innerWidth,
      topbarRect: document.querySelector(".topbar")?.getBoundingClientRect(),
      zoomRect: document.querySelector(".zoom-controls")?.getBoundingClientRect(),
      tmRect: document.querySelector(".timemachine")?.getBoundingClientRect(),
      switcherRect: document.querySelector(window.innerWidth <= 920 ? "#btn-lang-mobile" : "#btn-lang-open")?.getBoundingClientRect(),
    }));
    if (meta.lang !== loc.code) issues.push(`[app/${label}/${loc.code}] lang mismatch: ${meta.lang}`);
    if (meta.dir !== loc.dir) issues.push(`[app/${label}/${loc.code}] dir mismatch: ${meta.dir}`);
    if (meta.docOverflow > 1) issues.push(`[app/${label}/${loc.code}] page horizontal overflow +${meta.docOverflow}px`);
    if (meta.topbarRect && meta.topbarRect.height > 54) {
      issues.push(`[app/${label}/${loc.code}] topbar wrapped to ${Math.round(meta.topbarRect.height)}px`);
    }
    if (meta.zoomRect && meta.tmRect && meta.zoomRect.bottom > meta.tmRect.top - 4) {
      issues.push(`[app/${label}/${loc.code}] zoom controls (${Math.round(meta.zoomRect.bottom)}) overlap Time Machine (${Math.round(meta.tmRect.top)})`);
    }
    if (!meta.switcherRect || meta.switcherRect.right > viewport.width + 1 || meta.switcherRect.left < -1) {
      issues.push(`[app/${label}/${loc.code}] language switcher out of viewport`);
    }

    // Check topbar & Time Machine buttons for clipping / wrapping
    const hudClip = await page.evaluate(() => {
      const bad = [];
      for (const sel of [".topbar button", ".timemachine button"]) {
        for (const b of document.querySelectorAll(sel)) {
          const st = getComputedStyle(b);
          if (st.display === "none" || st.visibility === "hidden") continue;
          const r = b.getBoundingClientRect();
          if (r.width === 0 || r.height === 0) continue;
          if (r.height > 44 && !b.classList.contains("layer-picker-btn")) {
            bad.push(`${b.id || b.textContent?.trim()} h=${Math.round(r.height)}px`);
          }
          if (!b.classList.contains("layer-picker-btn") && b.scrollWidth > b.clientWidth + 3) {
            bad.push(`${b.id || b.textContent?.trim()} clipped (${b.scrollWidth}>${b.clientWidth})`);
          }
        }
      }
      return bad;
    });
    if (hudClip.length) issues.push(`[app/${label}/${loc.code}] HUD button issues: ${hudClip.join(", ")}`);

    // Open GeoLattice Panel (on mobile via pull tab) and inspect ALL visible buttons in Simple & Advanced modes (all 3 tabs!)
    if (isMobile) {
      await page.locator("#btn-panel-toggle").click();
      await page.waitForTimeout(120);
    }
    const inspectSidebar = async (phase) => {
      const bad = await page.evaluate(() => {
        const sb = document.getElementById("sidebar");
        if (!sb) return ["missing sidebar"];
        const out = [];
        if (sb.scrollWidth > sb.clientWidth + 2) {
          out.push(`sidebar overflow ${sb.scrollWidth}>${sb.clientWidth}`);
        }
        for (const b of sb.querySelectorAll("button")) {
          const st = getComputedStyle(b);
          if (st.display === "none" || st.visibility === "hidden") continue;
          const r = b.getBoundingClientRect();
          if (r.width === 0 || r.height === 0) continue;
          if (r.height > 44) {
            out.push(`btn "${(b.textContent || "").trim()}" (#${b.id}) wrapped h=${Math.round(r.height)}px`);
          }
          if (b.scrollWidth > b.clientWidth + 3) {
            out.push(`btn "${(b.textContent || "").trim()}" (#${b.id}) clipped ${b.scrollWidth}>${b.clientWidth}`);
          }
        }
        return out;
      });
      if (bad.length) issues.push(`[app/${label}/${loc.code}] Panel(${phase}): ${bad.join("; ")}`);
    };
    await inspectSidebar("simple");
    // Toggle Advanced mode -> check Explore, Mod/Safety, Fork/Gov tabs -> toggle back to Simple
    await page.locator("#btn-toggle-advanced-ui").click();
    await inspectSidebar("adv-explore");
    await page.locator("#tab-btn-mod").click();
    await inspectSidebar("adv-mod");
    await page.locator("#tab-btn-gov").click();
    await inspectSidebar("adv-gov");
    await page.locator("#btn-toggle-advanced-ui").click();

    // Open New Layer modal & check zero overflow
    await page.locator("#btn-new-layer-open").click();
    await page.locator("#new-layer-modal").waitFor({ state: "visible", timeout: 5_000 });
    const nlOverflow = await page.evaluate(() => {
      const card = document.querySelector("#new-layer-modal .modal-card");
      return card ? card.scrollWidth - card.clientWidth : 999;
    });
    if (nlOverflow > 2) issues.push(`[app/${label}/${loc.code}] NewLayer modal overflow +${nlOverflow}px`);
    await page.locator("#btn-new-layer-close").click();

    if (isMobile) {
      await page.locator("#btn-sheet-close").click();
      await page.waitForTimeout(100);
    }

    // Open GPS modal & check zero overflow
    await page.locator("#btn-gps-open").click();
    await page.locator("#gps-modal").waitFor({ state: "visible", timeout: 5_000 });
    const gpsOverflow = await page.evaluate(() => {
      const card = document.querySelector("#gps-modal .modal-card");
      return card ? card.scrollWidth - card.clientWidth : 999;
    });
    if (gpsOverflow > 2) issues.push(`[app/${label}/${loc.code}] GPS modal overflow +${gpsOverflow}px`);
    await page.locator("#btn-gps-close").click();

    // Open Layer Explorer modal & check overflow/wrapping
    await page.locator("#btn-layer-explorer").click();
    await page.locator("#layer-explorer-modal").waitFor({ state: "visible", timeout: 5_000 });
    const leIssues = await page.evaluate(() => {
      const card = document.querySelector("#layer-explorer-modal .modal-card");
      if (!card) return ["missing LE card"];
      const bad = [];
      if (card.scrollWidth > card.clientWidth + 2) bad.push(`LE overflow ${card.scrollWidth}>${card.clientWidth}`);
      for (const b of card.querySelectorAll("#le-tabs button")) {
        const r = b.getBoundingClientRect();
        if (r.height > 42) bad.push(`LE tab "${(b.textContent || "").trim()}" wrapped h=${Math.round(r.height)}px`);
      }
      return bad;
    });
    if (leIssues.length) issues.push(`[app/${label}/${loc.code}] LayerExplorer: ${leIssues.join("; ")}`);
    await page.locator("#btn-le-close").click();

    // Open City Street Packs (Tier C) modal & check sticky header + zero overflow
    await page.locator("#btn-tierc-open").click();
    await page.locator("#tierc-modal").waitFor({ state: "visible", timeout: 5_000 });
    const tcIssues = await page.evaluate(() => {
      const card = document.querySelector("#tierc-modal .tierc-modal-card");
      const body = document.querySelector("#tierc-modal .tierc-modal-body");
      if (!card || !body) return ["missing TierC card"];
      const bad = [];
      if (card.scrollWidth > card.clientWidth + 2) bad.push(`TierC card overflow ${card.scrollWidth}>${card.clientWidth}`);
      if (body.scrollWidth > body.clientWidth + 2) bad.push(`TierC body overflow ${body.scrollWidth}>${body.clientWidth}`);
      return bad;
    });
    if (tcIssues.length) issues.push(`[app/${label}/${loc.code}] TierC: ${tcIssues.join("; ")}`);
    await page.locator("#btn-tierc-close").click();

    // Open About modal & check overflow
    await page.locator("#brand-title").click();
    await page.locator("#about-modal").waitFor({ state: "visible", timeout: 5_000 });
    const aboutOverflow = await page.evaluate(() => {
      const card = document.querySelector("#about-modal .modal-card");
      return card ? card.scrollWidth - card.clientWidth : 999;
    });
    if (aboutOverflow > 2) issues.push(`[app/${label}/${loc.code}] About modal overflow +${aboutOverflow}px`);
    await page.locator("#btn-about-close").click();
  }

  await ctx.close();
  if (pageErrors.length) issues.push(`[app/${label}] pageErrors: ${pageErrors.join(" | ")}`);
  return issues;
}

async function auditSiteViewport(browser, siteUrl, label, viewport, isMobile) {
  const ctx = await browser.newContext({ viewport, hasTouch: isMobile, isMobile });
  const page = await ctx.newPage();
  const pageErrors = [];
  page.on("pageerror", (e) => pageErrors.push(String(e)));

  await page.goto(siteUrl, { waitUntil: "domcontentloaded", timeout: 30_000 });
  await page.locator("#site-lang-btn").waitFor({ state: "visible", timeout: 10_000 });

  const issues = [];
  for (const loc of LOCALES) {
    await page.locator("#site-lang-btn").click();
    await page.locator("#site-lang-modal").waitFor({ state: "visible", timeout: 5_000 });
    await page.locator(`#site-lang-list button[data-lang="${loc.code}"]`).click();
    await page.locator("#site-lang-modal").waitFor({ state: "hidden", timeout: 5_000 });

    const res = await page.evaluate(() => {
      const docOverflow = document.documentElement.scrollWidth - window.innerWidth;
      const lang = document.documentElement.lang;
      const dir = document.documentElement.dir;
      const btn = document.getElementById("site-lang-btn")?.getBoundingClientRect();
      const clipped = [];
      for (const el of document.querySelectorAll("header a, header button, .btn")) {
        const r = el.getBoundingClientRect();
        if (r.width === 0 || r.height === 0) continue;
        if (r.right > window.innerWidth + 2 || r.left < -2) {
          clipped.push(`${(el.textContent || "").trim().slice(0, 24)} (${Math.round(r.left)}..${Math.round(r.right)})`);
        }
      }
      return { docOverflow, lang, dir, btnOk: Boolean(btn && btn.right <= window.innerWidth + 1 && btn.left >= -1), clipped };
    });
    if (res.lang !== loc.code) issues.push(`[site/${label}/${loc.code}] lang=${res.lang}`);
    if (res.dir !== loc.dir) issues.push(`[site/${label}/${loc.code}] dir=${res.dir}`);
    if (res.docOverflow > 1) issues.push(`[site/${label}/${loc.code}] overflow +${res.docOverflow}px`);
    if (!res.btnOk) issues.push(`[site/${label}/${loc.code}] #site-lang-btn clipped`);
    if (res.clipped.length) issues.push(`[site/${label}/${loc.code}] clipped: ${res.clipped.join(", ")}`);
  }

  await ctx.close();
  if (pageErrors.length) issues.push(`[site/${label}] pageErrors: ${pageErrors.join(" | ")}`);
  return issues;
}

const appSrv = await startStaticServer(UI_DIST);
const siteSrv = await startStaticServer(SITE_DIR);
const browser = await chromium.launch({ headless: true });

try {
  const allIssues = [
    ...(await auditAppViewport(browser, appSrv.url, "mobile-390", { width: 390, height: 844 }, true)),
    ...(await auditAppViewport(browser, appSrv.url, "desktop-1280", { width: 1280, height: 800 }, false)),
    ...(await auditSiteViewport(browser, siteSrv.url, "mobile-390", { width: 390, height: 844 }, true)),
    ...(await auditSiteViewport(browser, siteSrv.url, "desktop-1280", { width: 1280, height: 800 }, false)),
  ];

  if (allIssues.length > 0) {
    console.error(`[i18n-audit] FOUND ${allIssues.length} ISSUE(S):`);
    for (const iss of allIssues) console.error("  -", iss);
    process.exitCode = 1;
  } else {
    console.log(
      `[i18n-audit] PASS! All 14 languages (LTR + RTL ar/fa + CJK + Cyrillic) verified across GeoLattice App + geolattice.org on BOTH Mobile (390x844) & Desktop (1280x800) with ZERO overflow, ZERO clipped buttons, and ZERO HUD overlaps!`
    );
  }
} finally {
  await browser.close();
  appSrv.server.close();
  siteSrv.server.close();
}
