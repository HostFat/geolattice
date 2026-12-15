/**
 * Standalone Offline Street Pack Builder (`.html`) generator.
 *
 * GeoLattice itself is 100% Zero-CDN: Freenet's Content-Security-Policy sandbox
 * strictly blocks web apps from contacting external Internet servers (such as OpenStreetMap).
 * When a user explicitly clicks "Download Street Pack Builder (.html)", GeoLattice generates
 * this self-contained HTML tool locally in memory so the user can open it OUTSIDE Freenet
 * (in Chrome/Firefox on PC or Android), fetch OpenStreetMap street data for their city, and
 * import the downloaded file back into GeoLattice to compile into Tier C `GLT2` tiles and
 * optionally publish to Freenet.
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
    .btn {
      margin-top: 12px; cursor: pointer; font-weight: 700;
      background: #0284c7; border-color: #38bdf8; color: #fff;
    }
    .btn:disabled { opacity: 0.55; cursor: not-allowed; }
    .btn-sec {
      margin-top: 8px; cursor: pointer; background: #1e293b; border-color: #475569;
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
        <strong>Open with Chrome</strong> or <strong>Firefox</strong>.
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
      <label for="city-name">City / Area Name</label>
      <input id="city-name" type="text" value="${cityStr}" placeholder="e.g. Buenos Aires Centro" />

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
            <option value="7">7 km (large urban area · ~2–4 MB)</option>
            <option value="10">10 km (metro core · slower query)</option>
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
        <option value="overpass-api.de/api/interpreter">overpass-api.de (Main OSM)</option>
        <option value="overpass.kumi.systems/api/interpreter">overpass.kumi.systems (Mirror)</option>
        <option value="maps.mail.ru/osm/tools/overpass/api/interpreter">maps.mail.ru (Mirror)</option>
      </select>

      <button id="btn-use-gps" class="btn-sec" type="button">📍 Fill Coordinates from Browser GPS (optional)</button>
      <button id="btn-build" class="btn" type="button">⬇ Fetch OpenStreetMap Streets &amp; Save Pack File</button>
      <div id="status" class="status">Ready. Adjust coordinates/radius and tap Fetch.</div>
    </div>

    <div class="card">
      <h2>2. Import Back Into GeoLattice</h2>
      <ol>
        <li>Open GeoLattice on Freenet and click the <strong>🏙 Packs</strong> button on the map (or sidebar).</li>
        <li>Click <strong>Import .glpack / OSM JSON</strong> and select the downloaded <code>.osm.json</code> file.</li>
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

      function setStatus(msg) {
        statusEl.textContent = msg;
      }

      btnGps.addEventListener("click", () => {
        if (!navigator.geolocation) {
          setStatus("Browser geolocation unavailable here.");
          return;
        }
        setStatus("Requesting browser GPS coordinates…");
        navigator.geolocation.getCurrentPosition(
          (pos) => {
            $("lat").value = pos.coords.latitude.toFixed(4);
            $("lon").value = pos.coords.longitude.toFixed(4);
            setStatus("Filled coordinates: " + $("lat").value + ", " + $("lon").value);
          },
          (err) => setStatus("GPS error: " + (err.message || err.code)),
          { enableHighAccuracy: false, timeout: 12000 }
        );
      });

      btnBuild.addEventListener("click", async () => {
        const city = ($("city-name").value || "city-pack").trim();
        const lat = Number($("lat").value);
        const lon = Number($("lon").value);
        const radiusKm = Number($("radius").value) || 4;
        const detail = $("detail").value;
        const mirrorPath = $("mirror").value;
        if (!Number.isFinite(lat) || !Number.isFinite(lon) || lat < -85 || lat > 85 || lon < -180 || lon > 180) {
          setStatus("Invalid latitude/longitude.");
          return;
        }

        const dLat = radiusKm / 111.0;
        const dLon = radiusKm / (111.0 * Math.max(0.2, Math.cos((lat * Math.PI) / 180)));
        const s = (lat - dLat).toFixed(5);
        const n = (lat + dLat).toFixed(5);
        const w = (lon - dLon).toFixed(5);
        const e = (lon + dLon).toFixed(5);
        const bbox = s + "," + w + "," + n + "," + e;

        const hwFilter =
          detail === "major"
            ? '["highway"~"^(motorway|trunk|primary|secondary|tertiary)$"]'
            : '["highway"~"^(motorway|trunk|primary|secondary|tertiary|residential|unclassified|living_street|pedestrian|cycleway)$"]';

        const query =
          "[out:json][timeout:45];(" +
          "way" + hwFilter + "(" + bbox + ");" +
          'way["railway"~"^(rail|subway|light_rail|tram)$"](' + bbox + ");" +
          'way["waterway"~"^(river|canal)$"](' + bbox + ");" +
          'way["natural"="water"](' + bbox + ");" +
          'way["leisure"="park"](' + bbox + ");" +
          'node["railway"~"^(station|halt)$"](' + bbox + ");" +
          'node["station"="subway"](' + bbox + ");" +
          ");out body geom;";

        const endpoint = "https" + "://" + mirrorPath;
        btnBuild.disabled = true;
        setStatus("Querying OpenStreetMap Overpass (" + mirrorPath.split("/")[0] + ") for bbox " + bbox + "…\\nThis can take 5–25 seconds.");

        try {
          const resp = await fetch(endpoint, {
            method: "POST",
            headers: { "Content-Type": "application/x-www-form-urlencoded;charset=UTF-8" },
            body: "data=" + encodeURIComponent(query),
          });
          if (!resp.ok) {
            throw new Error("Overpass HTTP " + resp.status + " — try another mirror or smaller radius.");
          }
          const jsonText = await resp.text();
          const parsed = JSON.parse(jsonText);
          const count = Array.isArray(parsed.elements) ? parsed.elements.length : 0;
          if (count === 0) {
            throw new Error("No roads/features returned for this area. Check coordinates or increase radius.");
          }

          const safeSlug = city.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 36) || "city";
          const fileName = safeSlug + ".osm.json";
          const blob = new Blob([jsonText], { type: "application/json" });
          const url = URL.createObjectURL(blob);
          const a = document.createElement("a");
          a.href = url;
          a.download = fileName;
          document.body.appendChild(a);
          a.click();
          setTimeout(() => {
            a.remove();
            URL.revokeObjectURL(url);
          }, 1500);

          setStatus(
            "SUCCESS! Downloaded " + fileName + " (" + (blob.size / 1024).toFixed(0) + " KB, " + count + " OSM elements).\\n" +
            "Now return to GeoLattice -> City Street Packs -> Import .glpack / OSM JSON!"
          );
        } catch (err) {
          setStatus("Error: " + (err && err.message ? err.message : String(err)));
        } finally {
          btnBuild.disabled = false;
        }
      });
    })();
  </script>
</body>
</html>`;
}
