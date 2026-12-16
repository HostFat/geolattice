/**
 * Standalone Offline Street Pack Builder (`.html`) generator.
 *
 * GeoLattice itself is 100% Zero-CDN: Freenet's Content-Security-Policy sandbox
 * strictly blocks web apps from contacting external Internet servers (such as OpenStreetMap).
 * When a user explicitly clicks "Download Street Pack Builder (.html)", GeoLattice generates
 * this self-contained HTML tool locally in memory (pre-filled with the current map center
 * and nearest city name) so the user can open it OUTSIDE Freenet (in Chrome/Firefox/Brave
 * on PC or Android), fetch OpenStreetMap street data with automatic 4-mirror failover,
 * fast `out tags geom qt;` queries, 2x2 quadrant split for large radii, custom mirror option,
 * 1-tap Paste from GeoLattice, and a live streaming download progress bar.
 */

function escapeHtmlAttr(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/"/g, "&quot;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

export function buildStandalonePackBuilderHtml(prefill?: {
  lat?: number;
  lon?: number;
  cityName?: string;
}): string {
  const latStr = Number.isFinite(prefill?.lat) ? (prefill!.lat as number).toFixed(4) : "51.5074";
  const lonStr = Number.isFinite(prefill?.lon) ? (prefill!.lon as number).toFixed(4) : "-0.1278";
  const cityStr = escapeHtmlAttr((prefill?.cityName || "My City").slice(0, 48));

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>GeoLattice — Offline City Street Pack Builder (Tier C)</title>
  <style>
    :root { color-scheme: dark; }
    body {
      margin: 0; padding: 18px;
      font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
      background: #0b1220; color: #e2e8f0; line-height: 1.45;
    }
    .wrap { max-width: 640px; margin: 0 auto; }
    .card {
      background: #111c33; border: 1px solid #263656; border-radius: 12px;
      padding: 16px; margin-bottom: 14px;
    }
    h1 { margin: 0 0 8px; font-size: 1.25rem; color: #38bdf8; }
    h2 { margin: 0 0 8px; font-size: 0.98rem; color: #93c5fd; }
    p, li { font-size: 0.88rem; color: #cbd5e1; margin: 6px 0; }
    .warn {
      background: rgba(245, 158, 11, 0.14); border: 1px solid rgba(245, 158, 11, 0.45);
      border-radius: 10px; padding: 10px 12px; font-size: 0.84rem; color: #fde68a;
      margin-bottom: 14px;
    }
    label { display: block; font-size: 0.8rem; color: #94a3b8; margin: 8px 0 3px; }
    input, select, button {
      width: 100%; box-sizing: border-box; font: inherit; font-size: 0.92rem;
      border-radius: 8px; padding: 9px 11px; border: 1px solid #334155;
      background: #0f172a; color: #f8fafc;
    }
    .grid2 { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
    .row { display: flex; gap: 8px; align-items: center; }
    .btn {
      margin-top: 12px; cursor: pointer; font-weight: 700;
      background: #0284c7; border-color: #38bdf8; color: #fff;
    }
    .btn:disabled { opacity: 0.55; cursor: not-allowed; }
    .btn-sec {
      margin-top: 8px; cursor: pointer; background: #1e293b; border-color: #475569;
    }
    .prog-wrap {
      display: none; margin-top: 12px;
    }
    .prog-head {
      display: flex; justify-content: space-between; align-items: center;
      font-size: 0.78rem; color: #bae6fd; margin-bottom: 5px;
      font-family: ui-monospace, SFMono-Regular, monospace;
    }
    .prog-track {
      width: 100%; height: 10px; border-radius: 999px; overflow: hidden;
      background: #09101d; border: 1px solid #1e293b;
    }
    .prog-bar {
      height: 100%; width: 0%; border-radius: 999px;
      background: linear-gradient(90deg, #0284c7, #38bdf8, #34d399);
      background-size: 200% 100%;
      transition: width 180ms ease-out;
    }
    .prog-bar.pulse { animation: prog-shimmer 1.4s linear infinite; }
    .prog-bar.done { background: #10b981; }
    .prog-bar.err { background: #f43f5e; }
    @keyframes prog-shimmer {
      0% { background-position: 200% 0; }
      100% { background-position: 0% 0; }
    }
    .status {
      margin-top: 10px; padding: 10px; border-radius: 8px;
      background: #09101d; border: 1px solid #1e293b;
      font-family: ui-monospace, SFMono-Regular, monospace; font-size: 0.8rem;
      color: #7dd3fc; white-space: pre-wrap;
    }
    .small { font-size: 0.78rem; color: #94a3b8; }
  </style>
</head>
<body>
  <div class="wrap">
    <noscript>
      <div class="warn">
        <strong>JavaScript is disabled!</strong> On Android, tapping an HTML file often opens the built-in
        <em>HTML Viewer</em> which disables scripts. Tap the menu (⋮) or share icon and choose
        <strong>Open with Chrome / Brave / Firefox</strong>.
      </div>
    </noscript>

    <div class="card">
      <h1>🏙 GeoLattice — City Street Pack Builder (Tier C)</h1>
      <p>
        <strong>Why is this a separate HTML file outside Freenet?</strong><br />
        Freenet's security sandbox (<code>Content-Security-Policy</code>) strictly blocks Freenet web apps from
        contacting external Internet servers such as OpenStreetMap — guaranteeing that no Freenet dApp can silently
        leak your IP or phone home. Running this tiny standalone file in your regular browser lets you download
        public OpenStreetMap street data for <em>your</em> chosen city once, and then import it back into GeoLattice
        (offline in IndexedDB or published as immutable P2P chunks on Freenet).
      </p>
    </div>

    <div class="card">
      <h2>1. Choose City Center &amp; Radius</h2>
      <p class="small" style="margin-top:0;">
        Pre-filled automatically from your GeoLattice map center. Reusing this file for another city? Tap <strong>Copy Map Center</strong> in GeoLattice and paste below:
      </p>
      <div class="row" style="margin-bottom:6px;">
        <input id="paste-coords-box" type="text" placeholder="Paste 'City | lat, lon' or 'lat, lon' from GeoLattice…" style="flex:1;font-size:0.84rem;" />
        <button id="btn-paste-geolattice" class="btn-sec" type="button" style="width:auto;margin-top:0;white-space:nowrap;">📋 Paste</button>
      </div>

      <label for="city-name">City / Area Name</label>
      <input id="city-name" type="text" value="${cityStr}" placeholder="e.g. Buenos Aires" />

      <div class="grid2">
        <div>
          <label for="lat">Center Latitude</label>
          <input id="lat" type="number" step="0.0001" value="${latStr}" />
        </div>
        <div>
          <label for="lon">Center Longitude</label>
          <input id="lon" type="number" step="0.0001" value="${lonStr}" />
        </div>
      </div>

      <div class="grid2">
        <div>
          <label for="radius">Radius (km)</label>
          <select id="radius">
            <option value="2">2 km (neighborhood · fast, ~0.3 MB)</option>
            <option value="4" selected>4 km (city center · ~1–2 MB)</option>
            <option value="7">7 km (large area · auto 2×2 split)</option>
            <option value="10">10 km (metro core · auto 2×2 split)</option>
          </select>
        </div>
        <div>
          <label for="detail">Street Detail</label>
          <select id="detail">
            <option value="full" selected>Full streets + parks + transit</option>
            <option value="major">Main roads + transit + parks (lighter)</option>
          </select>
        </div>
      </div>

      <label for="mirror">OpenStreetMap Overpass Mirror</label>
      <select id="mirror">
        <option value="auto" selected>Auto (smart failover across live global mirrors — recommended)</option>
        <option value="maps.mail.ru/osm/tools/overpass/api/interpreter">maps.mail.ru (Global · CORS open)</option>
        <option value="maps.vk.com/osm/tools/overpass/api/interpreter">maps.vk.com (Global Mirror)</option>
        <option value="overpass.private.coffee/api/interpreter">overpass.private.coffee (Community Global)</option>
        <option value="overpass-api.de/api/interpreter">overpass-api.de (Main FOSSGIS Global)</option>
        <option value="ovp.dresel.systems/api/interpreter">ovp.dresel.systems (Europe only · Fast)</option>
        <option value="custom">Custom mirror endpoint…</option>
      </select>
      <div id="custom-mirror-wrap" style="display:none;margin-top:6px;">
        <input id="custom-mirror" type="text" placeholder="host/api/interpreter (e.g. overpass.private.coffee/api/interpreter)" />
      </div>
      <button id="btn-refresh-wiki-mirrors" class="btn-sec" type="button">↻ Refresh Extra Mirrors from OSM Wiki (optional)</button>

      <button id="btn-use-gps" class="btn-sec" type="button">📍 Fill Coordinates from Browser GPS (optional)</button>
      <button id="btn-build" class="btn" type="button">⬇ Fetch OpenStreetMap Streets &amp; Save Pack File</button>

      <div id="prog-wrap" class="prog-wrap">
        <div class="prog-head">
          <span id="prog-label">Preparing query…</span>
          <span id="prog-pct">0%</span>
        </div>
        <div class="prog-track">
          <div id="prog-bar" class="prog-bar"></div>
        </div>
      </div>

      <div id="status" class="status">Ready. Coordinates are pre-filled from GeoLattice — tap Fetch to start.</div>
    </div>

    <div class="card">
      <h2>2. Import Back Into GeoLattice</h2>
      <ol>
        <li>Open GeoLattice on Freenet and click the <strong>🏙</strong> button on the map (below HD).</li>
        <li>Click <strong>Import .glpack / OSM JSON / GeoJSON</strong> and select the downloaded <code>.osm.json</code> file.</li>
        <li>GeoLattice compiles it offline into compressed <code>GLT2</code> tiles (saved in local IndexedDB) and lets you optionally click <strong>Publish to Freenet</strong> to share it via <code>#pack=...</code> link &amp; QR!</li>
      </ol>
      <p class="small">Data source: OpenStreetMap contributors (ODbL 1.0). No API key or account required.</p>
    </div>
  </div>

  <script>
    (function () {
      const $ = (id) => document.getElementById(id);
      const statusEl = $("status");
      const btnBuild = $("btn-build");
      const btnGps = $("btn-use-gps");
      const btnPaste = $("btn-paste-geolattice");
      const pasteBox = $("paste-coords-box");
      const mirrorSelect = $("mirror");
      const customMirrorWrap = $("custom-mirror-wrap");
      const customMirrorInput = $("custom-mirror");
      const btnRefreshWiki = $("btn-refresh-wiki-mirrors");
      const progWrap = $("prog-wrap");
      const progBar = $("prog-bar");
      const progLabel = $("prog-label");
      const progPct = $("prog-pct");

      const ALL_MIRRORS = [
        "maps.mail.ru/osm/tools/overpass/api/interpreter",
        "overpass.private.coffee/api/interpreter",
        "maps.vk.com/osm/tools/overpass/api/interpreter",
        "overpass-api.de/api/interpreter",
      ];
      const EUROPE_MIRRORS = ["ovp.dresel.systems/api/interpreter"];

      function setStatus(msg) {
        statusEl.textContent = msg;
      }

      function applyPastedCoords(raw) {
        const txt = String(raw || "").trim();
        if (!txt) return false;
        let city = "";
        let coordPart = txt;
        if (txt.includes("|")) {
          const parts = txt.split("|");
          city = parts[0].trim();
          coordPart = parts.slice(1).join(" ").trim();
        }
        const m = coordPart.match(/(-?\\d{1,2}(?:\\.\\d+)?)\\s*[,\\s]+\\s*(-?\\d{1,3}(?:\\.\\d+)?)/);
        if (!m) return false;
        const lat = Number(m[1]);
        const lon = Number(m[2]);
        if (!Number.isFinite(lat) || !Number.isFinite(lon) || lat < -85 || lat > 85 || lon < -180 || lon > 180) {
          return false;
        }
        $("lat").value = lat.toFixed(4);
        $("lon").value = lon.toFixed(4);
        if (city) $("city-name").value = city.slice(0, 48);
        setStatus("✓ Applied coordinates from GeoLattice: " + (city ? city + " · " : "") + lat.toFixed(4) + ", " + lon.toFixed(4));
        return true;
      }

      pasteBox.addEventListener("input", () => {
        if (applyPastedCoords(pasteBox.value)) pasteBox.value = "";
      });

      btnPaste.addEventListener("click", async () => {
        if (pasteBox.value.trim()) {
          if (!applyPastedCoords(pasteBox.value)) setStatus("Could not parse coordinates. Format: 'City | lat, lon' or 'lat, lon'.");
          else pasteBox.value = "";
          return;
        }
        if (navigator.clipboard && typeof navigator.clipboard.readText === "function") {
          try {
            const clip = await navigator.clipboard.readText();
            if (applyPastedCoords(clip)) return;
            setStatus("Clipboard did not contain coordinates. Paste manually into the box on the left.");
            return;
          } catch {
            // fallback to manual paste
          }
        }
        pasteBox.focus();
        setStatus("Long-press inside the Paste box on the left and tap Paste (browser blocks automatic clipboard read on local files).");
      });

      mirrorSelect.addEventListener("change", () => {
        customMirrorWrap.style.display = mirrorSelect.value === "custom" ? "block" : "none";
      });

      btnRefreshWiki.addEventListener("click", async () => {
        btnRefreshWiki.disabled = true;
        setStatus("Querying official OpenStreetMap Wiki for public Overpass mirrors…");
        try {
          const wikiUrl =
            "https" +
            "://" +
            "wiki.openstreetmap.org/w/api.php?action=parse&page=Overpass_API&prop=wikitext&format=json&origin=*";
          const resp = await fetch(wikiUrl);
          if (!resp.ok) throw new Error("OSM Wiki HTTP " + resp.status);
          const data = await resp.json();
          const wt = String((data && data.parse && data.parse.wikitext && data.parse.wikitext["*"]) || "");
          const secIdx = wt.indexOf("Public Overpass API instances");
          const slice = secIdx >= 0 ? wt.slice(secIdx, secIdx + 12000) : wt;
          const re = /https?:\\/\\/([a-z0-9.-]+\\/[a-z0-9/_-]*interpreter)/gi;
          const blocked = /kumi\\.systems|openstreetmap\\.fr|osm\\.ch|nchc\\.org\\.tw|YOUR_API_KEY|maplark|geofabrik|nextgis|overspan|fairwaymapper|openstreetmap\\.ru|osm\\.jp/i;
          const added = [];
          let m;
          while ((m = re.exec(slice)) !== null) {
            const ep = m[1].replace(/\\/+$/, "");
            if (blocked.test(ep)) continue;
            if (ALL_MIRRORS.includes(ep)) continue;
            ALL_MIRRORS.push(ep);
            added.push(ep);
            const opt = document.createElement("option");
            opt.value = ep;
            opt.textContent = ep.split("/")[0] + " (from OSM Wiki)";
            mirrorSelect.insertBefore(opt, mirrorSelect.lastElementChild);
          }
          setStatus(
            added.length > 0
              ? "✓ Added " + added.length + " extra mirror(s) from OSM Wiki: " + added.map((x) => x.split("/")[0]).join(", ")
              : "✓ Checked OSM Wiki — all " + ALL_MIRRORS.length + " active global mirrors are already in your list!"
          );
        } catch (err) {
          setStatus("Could not query OSM Wiki: " + (err && err.message ? err.message : String(err)));
        } finally {
          btnRefreshWiki.disabled = false;
        }
      });

      function setProgress(pct, label, state) {
        progWrap.style.display = "block";
        const clamped = Math.max(0, Math.min(100, Math.round(pct)));
        progBar.style.width = clamped + "%";
        progLabel.textContent = label;
        progPct.textContent = clamped + "%";
        progBar.classList.toggle("pulse", state === "pulse");
        progBar.classList.toggle("done", state === "done");
        progBar.classList.toggle("err", state === "err");
      }

      function fmtBytes(n) {
        if (n >= 1024 * 1024) return (n / (1024 * 1024)).toFixed(2) + " MB";
        return Math.max(1, Math.round(n / 1024)) + " KB";
      }

      function sleep(ms) {
        return new Promise((r) => setTimeout(r, ms));
      }

      function buildOverpassQuery(bbox, detail) {
        const hwFilter =
          detail === "major"
            ? '["highway"~"^(motorway|motorway_link|trunk|trunk_link|primary|primary_link|secondary|secondary_link|tertiary|tertiary_link)$"]'
            : '["highway"~"^(motorway|motorway_link|trunk|trunk_link|primary|primary_link|secondary|secondary_link|tertiary|tertiary_link|residential|unclassified)$"]';
        return (
          "[out:json][timeout:55][maxsize:16777216];(" +
          "way" + hwFilter + "(" + bbox + ");" +
          'way["railway"~"^(rail|subway|light_rail|tram)$"](' + bbox + ");" +
          'way["waterway"~"^(river|canal)$"](' + bbox + ");" +
          'way["natural"="water"](' + bbox + ");" +
          'way["leisure"="park"](' + bbox + ");" +
          'node["railway"~"^(station|halt)$"](' + bbox + ");" +
          'node["station"="subway"](' + bbox + ");" +
          ");out tags geom qt;"
        );
      }

      async function fetchBoxWithFailover(bbox, detail, mirrors, stepIdx, totalSteps) {
        const query = buildOverpassQuery(bbox, detail);
        const basePct = (stepIdx / totalSteps) * 92;
        const stepSpan = 92 / totalSteps;
        let lastErr = "All Overpass mirrors failed";

        for (let mi = 0; mi < mirrors.length; mi++) {
          const mirrorPath = mirrors[mi];
          const host = mirrorPath.split("/")[0];
          const endpoint = "https" + "://" + mirrorPath;
          const startedAt = Date.now();
          const stepTag = totalSteps > 1 ? "Tile " + (stepIdx + 1) + "/" + totalSteps + " · " : "";

          let timerId = setInterval(() => {
            const sec = ((Date.now() - startedAt) / 1000).toFixed(0);
            const waitFrac = Math.min(0.32, (Date.now() - startedAt) / 60000);
            setProgress(
              basePct + stepSpan * waitFrac,
              stepTag + "Querying " + host + " (" + sec + "s)…",
              "pulse"
            );
          }, 350);

          setProgress(basePct + stepSpan * 0.06, stepTag + "Querying " + host + "…", "pulse");
          setStatus(
            stepTag + "Requesting OpenStreetMap streets from " + host + " (mirror " + (mi + 1) + "/" + mirrors.length + ")…"
          );

          const controller = typeof AbortController !== "undefined" ? new AbortController() : null;
          const abortTimer = controller ? setTimeout(() => controller.abort(), 65000) : null;

          try {
            const resp = await fetch(endpoint, {
              method: "POST",
              headers: { "Content-Type": "application/x-www-form-urlencoded;charset=UTF-8" },
              body: "data=" + encodeURIComponent(query),
              signal: controller ? controller.signal : undefined,
            });
            clearInterval(timerId);
            timerId = null;

            if (!resp.ok) {
              const retryable = resp.status === 429 || resp.status === 502 || resp.status === 503 || resp.status === 504;
              lastErr = host + " returned HTTP " + resp.status;
              if (retryable && mi + 1 < mirrors.length) {
                setStatus(stepTag + host + " busy (HTTP " + resp.status + ") — switching to mirror " + (mi + 2) + "/" + mirrors.length + "…");
                await sleep(1000);
                continue;
              }
              throw new Error(lastErr);
            }

            const totalLen = Number(resp.headers.get("content-length") || "0");
            let jsonText = "";
            if (resp.body && typeof resp.body.getReader === "function") {
              const reader = resp.body.getReader();
              const chunks = [];
              let received = 0;
              while (true) {
                const part = await reader.read();
                if (part.done) break;
                chunks.push(part.value);
                received += part.value.byteLength;
                const dlFrac =
                  totalLen > 0
                    ? Math.min(0.98, 0.32 + 0.66 * (received / totalLen))
                    : Math.min(0.95, 0.35 + 0.60 * (1 - Math.exp(-received / 900000)));
                setProgress(
                  basePct + stepSpan * dlFrac,
                  stepTag + "Downloading " + fmtBytes(received) + (totalLen > 0 ? " / " + fmtBytes(totalLen) : "") + "…",
                  "pulse"
                );
              }
              const merged = new Uint8Array(received);
              let off = 0;
              for (const ch of chunks) {
                merged.set(ch, off);
                off += ch.byteLength;
              }
              jsonText = new TextDecoder().decode(merged);
            } else {
              setProgress(basePct + stepSpan * 0.75, stepTag + "Downloading response…", "pulse");
              jsonText = await resp.text();
            }

            if (abortTimer) clearTimeout(abortTimer);
            const parsed = JSON.parse(jsonText);
            if (!parsed || !Array.isArray(parsed.elements)) {
              throw new Error(host + " returned unexpected payload");
            }
            if (parsed.remark && parsed.elements.length === 0) {
              throw new Error(host + " error: " + String(parsed.remark).slice(0, 100));
            }
            if (parsed.elements.length === 0 && mi + 1 < mirrors.length) {
              throw new Error(host + " returned 0 features (regional coverage or busy)");
            }
            setProgress(basePct + stepSpan, stepTag + "Downloaded " + parsed.elements.length + " features (" + fmtBytes(jsonText.length) + ")", "pulse");
            return { elements: parsed.elements, host };
          } catch (err) {
            if (timerId) clearInterval(timerId);
            if (abortTimer) clearTimeout(abortTimer);
            lastErr = err && err.name === "AbortError" ? host + " timed out (65s)" : (err && err.message ? err.message : String(err));
            if (mi + 1 < mirrors.length) {
              setStatus(stepTag + lastErr + " — automatically trying mirror " + (mi + 2) + "/" + mirrors.length + "…");
              await sleep(1000);
              continue;
            }
          }
        }
        throw new Error(lastErr + " — if public mirrors return 406/errors on local files, use 'Open Overpass Turbo (Auto-Run)' inside GeoLattice.");
      }

      btnGps.addEventListener("click", () => {
        if (!navigator.geolocation) {
          setStatus("Browser geolocation unavailable here. Use the coordinates pre-filled by GeoLattice or paste them above.");
          return;
        }
        if (typeof window !== "undefined" && window.isSecureContext === false) {
          setStatus(
            "Your browser blocks GPS on local files (file:// / content://).\\n" +
            "Good news: your coordinates are already pre-filled from GeoLattice! Or tap 'Copy Map Center' in GeoLattice and paste above."
          );
          return;
        }
        setStatus("Requesting browser GPS coordinates…");
        navigator.geolocation.getCurrentPosition(
          (pos) => {
            $("lat").value = pos.coords.latitude.toFixed(4);
            $("lon").value = pos.coords.longitude.toFixed(4);
            setStatus("✓ Filled coordinates from GPS: " + $("lat").value + ", " + $("lon").value);
          },
          (err) => {
            const msg = String((err && err.message) || err.code || "");
            if (/secure|origin|denied|permission/i.test(msg)) {
              setStatus(
                "Browser blocked GPS on this local file (" + msg + ").\\n" +
                "Use the coordinates already pre-filled by GeoLattice, or tap 'Copy Map Center' in GeoLattice and paste above."
              );
            } else {
              setStatus("GPS error: " + msg);
            }
          },
          { enableHighAccuracy: false, timeout: 12000 }
        );
      });

      btnBuild.addEventListener("click", async () => {
        const city = ($("city-name").value || "city-pack").trim();
        const lat = Number($("lat").value);
        const lon = Number($("lon").value);
        const radiusKm = Number($("radius").value) || 4;
        const detail = $("detail").value;
        const mirrorChoice = mirrorSelect.value;
        if (!Number.isFinite(lat) || !Number.isFinite(lon) || lat < -85 || lat > 85 || lon < -180 || lon > 180) {
          setStatus("Invalid latitude/longitude.");
          return;
        }

        const inEurope = lat >= 34 && lat <= 72 && lon >= -12 && lon <= 45;
        const autoPool = inEurope ? [...ALL_MIRRORS, ...EUROPE_MIRRORS] : [...ALL_MIRRORS];
        let mirrors;
        if (mirrorChoice === "custom") {
          const rawCustom = (customMirrorInput.value || "").trim().replace(/^https?:\\/\\//i, "").replace(/^\\/+/, "");
          if (!rawCustom || !rawCustom.includes(".")) {
            setStatus("Enter a valid custom Overpass host/path (e.g. overpass.private.coffee/api/interpreter).");
            return;
          }
          mirrors = [rawCustom, ...autoPool];
        } else if (mirrorChoice === "auto") {
          mirrors = autoPool;
        } else {
          mirrors = [mirrorChoice, ...autoPool.filter((m) => m !== mirrorChoice)];
        }

        const dLat = radiusKm / 111.0;
        const dLon = radiusKm / (111.0 * Math.max(0.2, Math.cos((lat * Math.PI) / 180)));
        const minLat = Math.max(-85, lat - dLat);
        const maxLat = Math.min(85, lat + dLat);
        const minLon = Math.max(-180, lon - dLon);
        const maxLon = Math.min(180, lon + dLon);

        const split = radiusKm >= 7 ? 2 : 1;
        const boxes = [];
        for (let gy = 0; gy < split; gy++) {
          for (let gx = 0; gx < split; gx++) {
            const s = (minLat + (gy * (maxLat - minLat)) / split).toFixed(5);
            const n = (minLat + ((gy + 1) * (maxLat - minLat)) / split).toFixed(5);
            const w = (minLon + (gx * (maxLon - minLon)) / split).toFixed(5);
            const e = (minLon + ((gx + 1) * (maxLon - minLon)) / split).toFixed(5);
            boxes.push(s + "," + w + "," + n + "," + e);
          }
        }

        btnBuild.disabled = true;
        setProgress(3, "Starting Overpass download…", "pulse");

        try {
          const seenKeys = new Set();
          const mergedElements = [];
          let usedHost = "";

          for (let i = 0; i < boxes.length; i++) {
            const res = await fetchBoxWithFailover(boxes[i], detail, mirrors, i, boxes.length);
            usedHost = res.host;
            for (const el of res.elements) {
              const key = el.type + ":" + el.id;
              if (!seenKeys.has(key)) {
                seenKeys.add(key);
                mergedElements.push(el);
              }
            }
            if (i + 1 < boxes.length) await sleep(600);
          }

          if (mergedElements.length === 0) {
            throw new Error("No roads/features returned for this area. Check coordinates or increase radius.");
          }

          setProgress(96, "Packaging .osm.json file…", "pulse");
          const finalJson = JSON.stringify({ packName: city, elements: mergedElements });
          const safeSlug =
            city
              .normalize("NFD")
              .replace(/[\\u0300-\\u036f]/g, "")
              .toLowerCase()
              .replace(/[^a-z0-9]+/g, "-")
              .replace(/^-+|-+$/g, "")
              .slice(0, 36) || "city";
          const fileName = safeSlug + ".osm.json";
          const blob = new Blob([finalJson], { type: "application/json" });
          const url = URL.createObjectURL(blob);
          const a = document.createElement("a");
          a.href = url;
          a.download = fileName;
          document.body.appendChild(a);
          a.click();
          setTimeout(() => {
            a.remove();
            URL.revokeObjectURL(url);
          }, 1800);

          setProgress(100, "Saved " + fileName + " (" + fmtBytes(blob.size) + ")", "done");
          setStatus(
            "✓ SUCCESS! Downloaded " + fileName + " (" + fmtBytes(blob.size) + ", " + mergedElements.length + " streets/features via " + usedHost + ").\\n" +
            "Now return to GeoLattice -> 🏙 City Street Packs -> Import .glpack / OSM JSON / GeoJSON!"
          );
        } catch (err) {
          const msg = err && err.message ? err.message : String(err);
          setProgress(100, "Failed: " + msg.slice(0, 48), "err");
          setStatus("Error: " + msg);
        } finally {
          btnBuild.disabled = false;
        }
      });
    })();
  </script>
</body>
</html>`;
}
