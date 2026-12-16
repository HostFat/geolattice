/**
 * Main application shell HTML template (extracted from main.ts for modular maintainability).
 * All default startup coordinates are centered on London (51.5074, -0.1278).
 * Heavy multi-chunk media ceiling is aligned to 24 MiB (64 × 384 KiB chunks).
 */

import { GPS_ROUNDING_SPECS } from "../geo/gps";
import { SUPPORTED_LOCALES } from "../i18n";
import { LAYER_TOPICS, PROVENANCE_LABELS, VOCAB_LABELS } from "../types/model";
import { helpIconHtml } from "./helpPopovers";

const DAY = 86_400;

export function renderAppShellHtml(demoNowTs: number, liveNowTsVal: number): string {
  const maxSlider = Math.max(demoNowTs, liveNowTsVal);
  return `
    <div class="shell">
      <canvas id="map-canvas" class="map-canvas"></canvas>

      <div class="left-overlay">
        <div class="topbar">
          <button type="button" id="brand-title" class="brand brand-btn" title="About GeoLattice — Censorship-Resistant Maps on Freenet">GeoLattice</button>
          <button type="button" id="btn-layer-explorer" class="layer-picker-btn" title="Browse &amp; switch layers">
            <span id="layer-picker-label" class="layer-picker-label">Loading layers…</span>
            <span id="nearby-layers-badge" class="nearby-badge" style="display:none;"></span>
            <span class="layer-picker-browse" aria-hidden="true">⇄</span>
          </button>
          <button type="button" id="node-status" class="pill hide-mobile node-status-btn" title="Freenet node status — click to reconnect">Node: checking…</button>
          <button id="btn-about-open" class="pill hide-mobile" style="cursor:pointer;">About</button>
          <button type="button" id="btn-lang-open" class="pill hide-mobile lang-pill-btn" title="Language">🌐 EN</button>
        </div>

        <div class="map-controls-row">
          <div class="zoom-controls">
            <button id="zoom-in" title="Zoom in">+</button>
            <button id="zoom-out" title="Zoom out">−</button>
            <button id="reset-view" title="Fit map to active layer points & shards (or layer center)">⌂</button>
            <button type="button" id="btn-toggle-hubs" title="Toggle spatial Layer Hub Pins on map (auto-enabled when zoomed out <= z7)">🌐</button>
            <button type="button" id="btn-gps-open" title="Opt-in GPS Privacy (disabled by default)">⌖</button>
            <button type="button" id="btn-toggle-hd-map" class="hd-btn hd-active" aria-pressed="true" title="HD Basemap Tiles from Freenet (10m roads, rail, urban areas, airports, 71k towns at z >= 6.5) — click to toggle">HD</button>
            <button type="button" id="btn-tierc-open" class="hd-btn" aria-label="City Street Packs" title="City Street Packs (Tier C — urban streets, names & transit from local .glpack / OSM or Freenet)"><svg class="hud-icon-svg" viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 20h18"/><path d="M5 20V9l4-2v13"/><path d="M9 20V4h6v16"/><path d="M15 20v-8h4v8"/><path d="M11 8h2M11 12h2M11 16h2"/></svg></button>
            <button type="button" id="btn-lang-mobile" class="hd-btn lang-hud-btn" aria-label="Language" title="Language">EN</button>
          </div>
          <div class="map-hud-stack">
            <div id="local-draft-banner" class="local-draft-banner" style="display:none;" role="status" title="Saved on this device only — may be lost until you publish to Freenet">
              <span id="local-draft-banner-text">⚠ Local draft · not on Freenet</span>
              <div class="local-draft-actions">
                <button type="button" id="btn-local-draft-publish" class="local-draft-pub-btn" title="Publish this local layer and all its features to Freenet P2P">Publish</button>
                <button type="button" id="btn-local-draft-rename" class="local-draft-icon-btn" title="Rename this local draft layer">✏</button>
                <button type="button" id="btn-local-draft-delete" class="local-draft-icon-btn danger" title="Permanently delete this local draft layer">🗑</button>
              </div>
            </div>
            <button type="button" id="btn-search-this-area" class="search-area-btn" style="display:none;" title="Query Freenet LDI layers in this map area">
              🔍 Search this area
            </button>
            <div id="draw-geom-bar" class="measure-bar" style="display:none;">
              <span id="draw-geom-readout" class="mono">╱ Tap map to add vertices</span>
              <button type="button" id="btn-qdraw-undo" title="Remove last vertex">Undo</button>
              <button type="button" id="btn-qdraw-clear" title="Clear vertices">Clear</button>
              <button type="button" id="btn-qdraw-cancel" title="Cancel drawing">Cancel</button>
              <button type="button" id="btn-qdraw-done" class="primary">✓ Done</button>
            </div>
            <div id="measure-bar" class="measure-bar" style="display:none;">
              <span id="measure-readout" class="mono">📏 Tap points on map to measure</span>
              <button type="button" id="btn-measure-undo" title="Undo last ruler vertex">Undo</button>
              <button type="button" id="btn-measure-clear" title="Clear ruler">Clear</button>
              <button type="button" id="btn-measure-done" class="primary">Done</button>
            </div>
          </div>
        </div>
      </div>

      <!-- NON-BLOCKING FIRST-OPEN MAP ACTION HINT PILL -->
      <div id="map-context-hint-wrap" class="map-context-hint-wrap" style="display:none;" role="status" aria-live="polite">
        <div id="map-context-hint" class="map-context-hint">
          <span id="map-context-hint-text">Tip: right-click on the map to drop a pin or measure</span>
          <button type="button" id="btn-map-context-hint-close" class="map-context-hint-close" aria-label="Dismiss tip" title="Dismiss tip">✕</button>
        </div>
      </div>

      <!-- NON-BLOCKING MAP ACTION CONFIRMATION TOAST (LIVE FREENET VS LOCAL DRAFT) -->
      <div id="map-action-toast-wrap" class="map-action-toast-wrap" style="display:none;" role="status" aria-live="polite">
        <div id="map-action-toast" class="map-action-toast">
          <span id="map-action-toast-text"></span>
          <button type="button" id="btn-map-toast-share" class="map-toast-share-btn" style="display:none;" title="Share Freenet link & QR">🔗 Share</button>
          <button type="button" id="btn-map-toast-close" class="map-context-hint-close" aria-label="Dismiss" title="Dismiss">✕</button>
        </div>
      </div>

      <!-- LANGUAGE PICKER MODAL (ALL 14 FORA LANGUAGES + RTL SUPPORT) -->
      <div id="lang-modal" class="modal-backdrop" style="z-index:96;">
        <div class="card modal-card" style="max-width:340px;">
          <div class="row" style="margin-bottom:8px;">
            <h3 id="lang-modal-title" style="margin:0;">Language</h3>
            <button type="button" id="btn-lang-close">Close ✕</button>
          </div>
          <div id="lang-modal-list" class="lang-modal-list" role="listbox" aria-label="Language">
            ${SUPPORTED_LOCALES.map(
              (loc) =>
                `<button type="button" class="lang-option-btn${loc.code === "en" ? " active" : ""}" data-lang-code="${loc.code}" aria-pressed="${loc.code === "en" ? "true" : "false"}"><span class="lang-native" dir="${loc.dir}">${loc.nativeName}</span><span class="lang-code mono">${loc.code}</span></button>`
            ).join("")}
          </div>
        </div>
      </div>

      <!-- IN-APP CONFIRM / RENAME DIALOG (WORKS RELIABLY INSIDE FREENET SANDBOX IFRAME) -->
      <div id="app-dialog-modal" class="modal-backdrop" style="z-index:95;">
        <div class="card modal-card" style="max-width:430px;">
          <div class="row" style="margin-bottom:6px;">
            <h3 id="app-dialog-title" style="margin:0;">Confirm</h3>
            <button type="button" id="btn-app-dialog-cancel-x">✕</button>
          </div>
          <p id="app-dialog-message" class="muted" style="margin:0 0 8px 0;font-size:12.5px;line-height:1.45;color:#e2e8f0;"></p>
          <div id="app-dialog-details" class="dialog-details-box" style="display:none;"></div>
          <div id="app-dialog-note" class="dialog-note-box" style="display:none;"></div>
          <div id="app-dialog-input-row" class="row" style="display:none;margin-bottom:8px;">
            <input type="text" id="app-dialog-input" style="flex:1;font-size:12.5px;" />
          </div>
          <div class="row" style="margin-bottom:0;justify-content:flex-end;gap:6px;">
            <button type="button" id="btn-app-dialog-cancel">Cancel</button>
            <button type="button" id="btn-app-dialog-ok" class="primary">OK</button>
          </div>
        </div>
      </div>

      <!-- FLOATING MAP CONTEXT MENU (LONG-PRESS MOBILE / RIGHT-CLICK DESKTOP) -->
      <div id="map-context-menu" class="map-context-menu" style="display:none;" role="menu">
        <div id="map-context-coords" class="mono map-context-coords"></div>
        <button type="button" id="ctx-pin-here" role="menuitem">➕ Add here (Pin / Line / Area)</button>
        <button type="button" id="ctx-measure-here" role="menuitem">📏 Measure from here</button>
        <button type="button" id="ctx-share-here" role="menuitem">🔗 Share this place</button>
        <button type="button" id="ctx-tierc-here" role="menuitem"><svg class="ctx-icon-svg" viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 20h18"/><path d="M5 20V9l4-2v13"/><path d="M9 20V4h6v16"/><path d="M15 20v-8h4v8"/><path d="M11 8h2M11 12h2M11 16h2"/></svg><span id="ctx-tierc-here-label">City street packs</span></button>
      </div>

      <!-- ADD HERE / EDIT LOCAL FEATURE MINI-COMPOSER (PIN / LINE / POLYGON) -->
      <div id="quick-pin-modal" class="modal-backdrop">
        <div class="card modal-card" style="max-width:440px;">
          <div class="row" style="margin-bottom:6px;">
            <h3 id="qp-modal-title" style="margin:0;">➕ Add Here</h3>
            <button type="button" id="btn-qp-close">Close ✕</button>
          </div>
          <div id="qp-coords-badge" class="mono" style="margin-bottom:6px;color:#7dd3fc;"></div>
          <div id="qp-layer-badge" class="denylist-box note" style="margin:0 0 6px 0;"></div>
          <div class="row" id="qp-target-row" style="margin-bottom:6px;">
            <select id="qp-target-select" style="flex:1;font-size:11.5px;" title="Choose which map layer receives this feature"></select>
          </div>
          <div id="qp-new-layer-fields" class="qp-new-layer-box" style="display:none;">
            <div class="mono" data-i18n="qp.new_layer_vis" style="font-size:10.5px;color:#bae6fd;margin-bottom:4px;">New layer visibility &amp; name:</div>
            <div class="mode-toggle-bar" id="qp-publish-mode-bar" role="radiogroup" aria-label="Publish mode">
              <button type="button" data-qp-mode="public" class="active">🌐 Public on Freenet</button>
              <button type="button" data-qp-mode="local">📝 Local Draft only</button>
            </div>
            <div id="qp-mode-explain" class="mono" style="font-size:10.5px;margin:4px 0 6px;color:#cbd5e1;"></div>
            <div class="row" style="margin-bottom:5px;">
              <input type="text" id="qp-new-layer-name" placeholder="Map / Layer name (e.g. Paris — Field Notes)" style="flex:1;font-size:12px;" />
            </div>
            <div class="row" style="margin-bottom:0;" id="qp-new-layer-tier-row">
              <select id="qp-new-layer-tier" style="flex:1;font-size:11px;" title="Discovery scope on Freenet">
                <option value="3">📍 City / Neighborhood (Res2 · ~55 km · instant)</option>
                <option value="2" selected>🏙 Metro / Region (Res1 · ~220 km · ~1s PoW)</option>
                <option value="1">🗺 Large Region / Continent (Res0 · ~1,100 km · ~3s PoW)</option>
                <option value="0">🌍 Worldwide (Global · visible everywhere · ~8–12s PoW)</option>
              </select>
            </div>
          </div>
          <div class="row" style="margin-bottom:6px;gap:6px;">
            <div class="bucket-bar" id="qp-geom-bar" style="flex:1;justify-content:space-between;" title="Choose geometry type">
              <button type="button" data-qp-geom="Point" class="active" style="flex:1;">● Pin</button>
              <button type="button" data-qp-geom="LineString" style="flex:1;">╱ Line</button>
              <button type="button" data-qp-geom="Polygon" style="flex:1;">⬠ Polygon</button>
            </div>
          </div>
          <div id="qp-geom-draw-row" class="qp-geom-draw-row" style="display:none;">
            <div id="qp-geom-summary" class="mono" style="font-size:10.5px;color:#bae6fd;margin-bottom:5px;"></div>
            <div class="row" style="margin-bottom:0;gap:6px;">
              <label id="qp-directed-wrap" style="display:none;align-items:center;gap:4px;font-size:11px;">
                <input type="checkbox" id="qp-directed" />
                Directed →
              </label>
              <button type="button" id="btn-qp-draw-on-map" class="primary" style="flex:1;">🗺 Draw on Map →</button>
            </div>
          </div>
          <div class="row">
            <select id="qp-vocab" style="flex:1;">
              <option value="1" selected>${VOCAB_LABELS[1]}</option>
              <option value="2">${VOCAB_LABELS[2]}</option>
              <option value="3">${VOCAB_LABELS[3]}</option>
              <option value="4">${VOCAB_LABELS[4]}</option>
              <option value="5">${VOCAB_LABELS[5]}</option>
              <option value="6">${VOCAB_LABELS[6]}</option>
            </select>
          </div>
          <div class="row">
            <textarea id="qp-body" rows="3" placeholder="What is here? (e.g. Drinking fountain, blocked bike lane, #accessible)" style="width:100%;font-size:12px;"></textarea>
          </div>
          <div class="row">
            <input type="text" id="qp-tags" placeholder="Tags (comma-separated, optional)…" style="flex:1;font-size:11px;" />
          </div>
          <div class="row" id="qp-file-row" style="align-items:center;">
            <input type="file" id="qp-file" accept="image/jpeg,image/png,image/webp,application/pdf,text/plain" style="flex:1;font-size:11px;" />
          </div>
          <div class="row" style="margin-top:6px;">
            <button type="button" id="btn-qp-open-full" title="Open full composer in sidebar (DAG, PQ-EXIF, audio/video)">More options…</button>
            <button type="button" id="btn-qp-publish" class="primary" style="flex:1;">Publish</button>
          </div>
          <div id="qp-status" class="mono" data-i18n="qp.exif_note" style="margin-top:4px;">EXIF/GPS metadata is stripped locally before upload.</div>
        </div>
      </div>

      <!-- OPT-IN GPS CONFIRMATION & PRECISION MODAL -->
      <div id="gps-modal" class="modal-backdrop">
        <div class="card modal-card" style="max-width:420px;">
          <div class="row" style="margin-bottom:6px;">
            <div style="display:flex;align-items:center;gap:6px;">
              <h3 data-i18n="gps.title" style="margin:0;">GPS Privacy (Opt-In)</h3>
              ${helpIconHtml("gps-privacy")}
            </div>
            <button type="button" id="btn-gps-close">Close ✕</button>
          </div>
          <p class="muted" data-i18n="gps.intro" style="margin:0 0 8px 0;">
            GPS is disabled by default. Choose your privacy precision below before allowing your browser to read your location — coordinates are rounded locally first.
          </p>
          <div class="row" style="margin-bottom:6px;">
            <span id="gps-perm-status" class="pill idle" style="font-size:11px;">Permission: checking…</span>
          </div>
          <div class="row">
            <label for="gps-mode" class="mono" data-i18n="gps.precision" style="white-space:nowrap;">Precision:</label>
            <select id="gps-mode" style="flex:1;">
              <option value="district_11km">${GPS_ROUNDING_SPECS.district_11km.label}</option>
              <option value="neighborhood_1km" selected>${GPS_ROUNDING_SPECS.neighborhood_1km.label}</option>
              <option value="block_100m">${GPS_ROUNDING_SPECS.block_100m.label}</option>
              <option value="exact">${GPS_ROUNDING_SPECS.exact.label}</option>
            </select>
          </div>
          <label style="display:flex;align-items:center;gap:6px;font-size:11.5px;margin-top:6px;">
            <input type="checkbox" id="gps-live-watch" />
            <span data-i18n="gps.live_follow">Live follow (keep tracking movement with rounded precision)</span>
          </label>
          <div class="row" style="margin-top:8px;">
            <button type="button" id="btn-gps-disable" style="display:none;">Turn Off GPS</button>
            <button type="button" id="btn-gps-confirm" class="primary" style="flex:1;">Enable GPS &amp; Center Map</button>
          </div>
          <div id="gps-output" class="mono" style="margin-top:4px;">GPS disabled — no navigator.geolocation requests made.</div>
        </div>
      </div>

      <!-- SHARE LINK & OFFLINE QR MODAL -->
      <div id="share-modal" class="modal-backdrop">
        <div class="card modal-card" style="max-width:470px;">
          <div class="row" style="margin-bottom:6px;">
            <div style="display:flex;align-items:center;gap:6px;">
              <h3 id="share-modal-title" style="margin:0;">Share Link &amp; Offline QR</h3>
              ${helpIconHtml("share-links")}
            </div>
            <button type="button" id="btn-share-close">Close ✕</button>
          </div>
          <div id="share-target-summary" class="mono" style="margin-bottom:6px;color:#bae6fd;"></div>
          <div id="share-unpublished-warn" class="denylist-box soft" style="display:none;margin-bottom:8px;">
            <div data-i18n="share.local_warn">Local-only layer: publish this layer to Freenet first so other users can open this link.</div>
            <button type="button" id="btn-share-publish-now" class="primary" style="margin-top:5px;">Publish Layer (PUT) Now</button>
          </div>
          <div class="row" style="flex-wrap:wrap;gap:8px;margin-bottom:6px;">
            <label style="display:flex;align-items:center;gap:5px;font-size:11px;">
              <input type="checkbox" id="share-opt-view" checked />
              <span data-i18n="share.opt_view">Include exact zoom/view</span>
            </label>
            <label style="display:flex;align-items:center;gap:5px;font-size:11px;">
              <input type="checkbox" id="share-opt-tm" />
              <span data-i18n="share.opt_tm">Lock Time Machine date</span>
            </label>
            <label id="share-opt-pack-wrap" style="display:none;align-items:center;gap:5px;font-size:11px;color:#86efac;">
              <input type="checkbox" id="share-opt-pack" checked />
              <span id="share-opt-pack-label" data-i18n="share.opt_pack">Bundle City Street Pack</span>
            </label>
          </div>
          <div id="share-freenet-row" style="margin-bottom:6px;">
            <div class="mono" data-i18n="share.freenet_label" style="margin-bottom:2px;">Freenet Universal Link (recommended for chat / mobile):</div>
            <div class="row" style="margin-bottom:0;">
              <input type="text" id="share-url-freenet" readonly style="font-size:11px;" />
              <button type="button" id="btn-share-copy-freenet" class="primary">Copy</button>
            </div>
          </div>
          <div style="margin-bottom:6px;">
            <div class="mono" data-i18n="share.local_label" style="margin-bottom:2px;">Local Node Link (127.0.0.1 / bookmarks):</div>
            <div class="row" style="margin-bottom:0;">
              <input type="text" id="share-url-local" readonly style="font-size:11px;" />
              <button type="button" id="btn-share-copy-local">Copy</button>
            </div>
          </div>
          <div class="row" style="margin-top:6px;flex-wrap:wrap;gap:6px;">
            <button type="button" id="btn-share-export-card" class="primary" title="Export a 1200x675 social-ready PNG map snapshot with embedded offline QR code">📸 Export Map Card (PNG)</button>
            <button type="button" id="btn-share-native" style="display:none;">Share via Device…</button>
            <span id="share-copy-status" class="mono" style="flex:1;min-width:120px;"></span>
          </div>
          <div class="share-qr-wrap">
            <canvas id="share-qr-canvas" width="180" height="180"></canvas>
            <div id="share-qr-caption" class="mono">Offline QR Code (Zero-CDN)</div>
          </div>
        </div>
      </div>

      <!-- SCALABLE LAYER EXPLORER MODAL / MOBILE SHEET -->
      <div id="layer-explorer-modal" class="modal-backdrop">
        <div class="card modal-card layer-explorer-card">
          <div class="row" style="margin-bottom:8px;">
            <div style="display:flex;align-items:center;gap:6px;">
              <h3 data-i18n="le.title" style="margin:0;">Layer Explorer</h3>
              ${helpIconHtml("layer-explorer")}
            </div>
            <div style="display:flex;gap:6px;flex-wrap:wrap;justify-content:flex-end;">
              <button type="button" id="btn-le-new-layer" class="primary" title="Create a new map layer">+ New Layer</button>
              <button type="button" id="btn-le-discover" title="Query Freenet LDI shards near the current map center & Global tier">Discover Here (LDI)</button>
              <button type="button" id="btn-le-close">Close ✕</button>
            </div>
          </div>
          <div id="le-discover-status" class="mono le-discover-status" style="display:none;"></div>
          <div class="row" style="margin-bottom:6px;">
            <input type="text" id="le-search" placeholder="Search layers by title, description, layer ID, or owner pk…" />
          </div>
          <div id="le-tabs" class="le-tabs">
            <button type="button" data-le-tab="area" class="active">In Area</button>
            <button type="button" data-le-tab="subscribed">Favorites ★</button>
            <button type="button" data-le-tab="global">Global</button>
            <button type="button" data-le-tab="network">Network</button>
            <button type="button" data-le-tab="samples">Samples</button>
            <button type="button" data-le-tab="hidden">Hidden</button>
          </div>
          <div class="le-controls-row">
            <div id="le-filter-chips" class="bucket-bar">
              <button type="button" data-le-filter="all" class="active">All</button>
              <button type="button" data-le-filter="Light">Light</button>
              <button type="button" data-le-filter="Heavy">Heavy</button>
              <button type="button" data-le-filter="Evergreen">Evergreen</button>
              <button type="button" data-le-filter="Mine">Mine</button>
            </div>
            <button type="button" id="btn-le-hide-empty" class="pill ok" aria-pressed="true" style="cursor:pointer;font-size:11px;padding:3px 8px;" title="Ignore empty layers (0 pts) by default — click to include empty layers">Hide empty: ON</button>
            <button type="button" id="btn-le-toggle-deboosted" class="pill" aria-pressed="false" style="cursor:pointer;font-size:11px;padding:3px 8px;" title="Deboosted layers are hidden from public discovery after 3 consecutive contested 72h epochs — click to show them anyway (zero censorship)">Deboosted: Hidden</button>
            <button type="button" id="btn-le-toggle-creator-cap" class="pill ok" aria-pressed="true" style="cursor:pointer;font-size:11px;padding:3px 8px;" title="Limit public discovery tabs to max 2 layers per creator by default — click to remove cap">Creator cap: 2</button>
            <button type="button" id="btn-le-toggle-nsfw" class="pill" aria-pressed="false" style="cursor:pointer;font-size:11px;padding:3px 8px;" title="NSFW-rated layers are hidden and generate zero network fetches until you enable this local toggle">NSFW: OFF</button>
            <button type="button" id="btn-le-toggle-btc-only" class="pill" aria-pressed="false" style="cursor:pointer;font-size:11px;padding:3px 8px;" title="Under a pre-mined PoW signal attack, enable this to count only Deboost/Defend ballots cryptographically anchored to a recent Bitcoin block (freenet-bitcoin tip - 2)">BTC-only: OFF</button>
            <select id="le-topic-filter" title="Filter by layer topic" style="width:auto;min-width:105px;font-size:11px;padding:3px 6px;">
              <option value="all" selected>Topic: All</option>
              ${LAYER_TOPICS.map((t) => `<option value="${t}">${t}</option>`).join("")}
            </select>
            <select id="le-sort" style="width:auto;min-width:130px;font-size:11px;padding:3px 6px;">
              <option value="score" selected>Sort: Score S</option>
              <option value="nearest">Sort: Nearest</option>
              <option value="evergreen">Sort: Evergreen</option>
              <option value="newest">Sort: Newest</option>
            </select>
          </div>
          <div class="row" style="margin:4px 0 6px 0;">
            <span id="le-summary" class="mono"></span>
            <div id="le-batch-actions" style="display:flex;gap:6px;"></div>
          </div>
          <div id="le-list" class="le-list"></div>
          <div style="display:flex;justify-content:center;margin-top:8px;">
            <button type="button" id="btn-le-more" style="display:none;">Show 25 more</button>
          </div>
        </div>
      </div>

      <div id="new-layer-modal" class="modal-backdrop">
        <div class="card modal-card" style="max-width:460px;">
          <div class="row">
            <h3 data-i18n="nl.title" style="margin:0;">Create New Map Layer</h3>
            <button id="btn-new-layer-close">Close ✕</button>
          </div>
          <div class="row">
            <input type="text" id="nl-name" placeholder="Map title (e.g. Asunción — Safe Cycling Routes)" />
          </div>
          <div class="row">
            <label for="nl-topic" class="mono" data-i18n="nl.topic" style="white-space:nowrap;">Topic:</label>
            <select id="nl-topic" style="flex:1;">
              ${LAYER_TOPICS.map((t) => `<option value="${t}" ${t === "Civic" ? "selected" : ""}>${t}</option>`).join("")}
            </select>
            <select id="nl-rating" title="3-tier content rating: NSFW layers stay hidden with zero background fetch until a user enables NSFW locally" style="width:auto;min-width:104px;">
              <option value="General" selected>General</option>
              <option value="Spicy">Spicy</option>
              <option value="NSFW">NSFW (18+)</option>
            </select>
          </div>
          <div class="row">
            <input type="text" id="nl-desc" placeholder="Short description (optional)" />
          </div>
          <div class="mode-toggle-bar" id="nl-publish-mode-bar" role="radiogroup" aria-label="Layer publish mode" style="margin:6px 0 4px;">
            <button type="button" data-nl-mode="public" class="active">🌐 Public on Freenet</button>
            <button type="button" data-nl-mode="local">📝 Local Draft only</button>
          </div>
          <div id="nl-mode-explain" class="mono" style="font-size:10.5px;color:#bae6fd;margin-bottom:6px;">
            Publishes immediately to Freenet P2P (shareable &amp; censorship-resistant).
          </div>
          <div class="mono" data-i18n="nl.profile_label" style="font-size:10.5px;color:var(--muted);margin:4px 0 3px;">Map profile &amp; geographic scope (auto-filled from viewport)</div>
          <div class="row">
            <select id="nl-weight" style="flex:1;">
              <option value="Light" selected>Standard Map (Light — fast, ≤ 4 KiB pts, ≤ 512 KiB photos)</option>
              <option value="Heavy">Archive / Dossier Map (Heavy — ≤ 64 KiB docs, ≤ 24 MiB PDF/video)</option>
            </select>
            ${helpIconHtml("new-layer-weight")}
          </div>
          <div class="row">
            <select id="nl-tier" title="Where other users can discover this layer on Freenet">
              <option value="3" selected>📍 City / Neighborhood (Res2 · ~55 km · instant PoW)</option>
              <option value="2">🏙 Metro / Region (Res1 · ~220 km · ~1s PoW)</option>
              <option value="1">🗺 Large Region / Continent (Res0 · ~1,100 km · ~3s PoW)</option>
              <option value="0">🌍 Worldwide (Global · visible everywhere · ~8–12s PoW)</option>
            </select>
          </div>
          <div class="row">
            <label class="mono" data-i18n="nl.area_km2" style="white-space:nowrap;">Area (km²):</label>
            <input type="number" id="nl-area" value="25" min="1" max="510000000" style="width:120px;background:#0f172a;color:var(--text);border:1px solid var(--panel-border);border-radius:6px;padding:4px 8px;" />
            <span id="nl-target-preview" class="pill">Genesis: —</span>
          </div>
          <label style="display:flex;align-items:center;gap:6px;font-size:11px;color:#a7f3d0;margin:4px 0;cursor:pointer;" title="Mines 22-bit genesis PoW (~10–15s) to reserve a slot in LdiAnnounceContract's Protected half, immune to low-PoW spam floods">
            <input type="checkbox" id="nl-protected-slot" />
            <span data-i18n="nl.protected_slot">🛡 Protected LDI Slot (22-bit PoW, ~10–15s — immune to spam eviction)</span>
          </label>
          <div class="row">
            <label class="mono" data-i18n="nl.center" style="white-space:nowrap;">Center:</label>
            <input type="number" id="nl-lat" step="0.0001" value="51.5074" title="Center latitude" style="width:92px;background:#0f172a;color:var(--text);border:1px solid var(--panel-border);border-radius:6px;padding:3px 6px;font-size:11px;" />
            <input type="number" id="nl-lon" step="0.0001" value="-0.1278" title="Center longitude" style="width:92px;background:#0f172a;color:var(--text);border:1px solid var(--panel-border);border-radius:6px;padding:3px 6px;font-size:11px;" />
            <span id="nl-center-preview" class="mono" style="font-size:10px;">(viewport)</span>
          </div>
          <div class="row" style="margin-top:8px;">
            <button id="btn-reset-demo" title="Reset back to the 7 initial international sample layers">Reset samples</button>
            <button id="btn-new-layer-create" class="primary">Solve PoW &amp; Create Layer</button>
          </div>
          <div id="nl-status" class="mono">Checking persistence backend…</div>
        </div>
      </div>

      <div id="about-modal" class="modal-backdrop">
        <div class="card modal-card about-modal-card" style="max-width:540px;">
          <div class="row">
            <h3 id="about-title" style="margin:0;">GeoLattice — Censorship-Resistant Maps on Freenet</h3>
            <button id="btn-about-close">Close ✕</button>
          </div>
          <div class="denylist-box note" data-i18n="about.banner" style="margin:8px 0;">
            Censorship-Resistant on Freenet P2P: The app creator holds no global key and cannot touch your layer. A layer's owner can hide points via ModFilter or retire media, but cannot erase the layer — and you can always disable their filter or 1-click Fork.
          </div>
          <div style="font-size:12px;line-height:1.5;margin:6px 0;">
            <strong data-i18n="about.what_title">What you can add &amp; do:</strong>
            <ul class="about-list">
              <li data-i18n="about.b1">Quick Map Actions: Press &amp; hold (mobile) or right-click (desktop) anywhere on the map to add a Pin/Line/Area, measure distances, share coordinates, or open City Street Packs.</li>
              <li data-i18n="about.b2">Layers &amp; Geometries: Publish Points, Lines/Routes, and Polygons in Light (≤ 4 KiB points, ≤ 512 KiB media) or Heavy archive layers (≤ 64 KiB dossiers, revisions, transcripts, ≤ 24 MiB PDF/audio/video).</li>
              <li data-i18n="about.b3">Verifiable Evidence &amp; Privacy: Automatic EXIF/GPS stripping before upload, built-in C2PA inspection, and opt-in post-quantum PQ-EXIF encryption (ML-KEM-768 + X25519).</li>
              <li data-i18n="about.b4">Time Machine, Diff &amp; Cross-Join: Replay history, compare before vs after, follow clickable DAG chains, and cross any two layers to spot spatial overlaps.</li>
              <li data-i18n="about.b5">Community Streets &amp; Open Formats: Auto-load P2P City Street tiles, cast PoW votes, share offline QR codes, and import/export GeoJSON, KML, and GPX.</li>
              <li data-i18n="about.b6">Sovereign Identity &amp; Custody: Back up or restore your Ed25519 key with 24 BIP39 words, forget individual layers, rotate identity, or run a full local wipe anytime.</li>
            </ul>
          </div>
          <div class="row" style="margin:6px 0 8px 0;gap:6px;flex-wrap:wrap;justify-content:flex-start;">
            <a class="tierc-download-link" data-i18n="about.hive_btn" style="flex:0 1 auto;padding:6px 10px;font-size:11.5px;" href="http://127.0.0.1:7509/v1/contract/web/AqiX61ZEVgTVWudkbTqDv8w57vsQ24ZhjytEGVwzas7A/#/h/EmzTkQsZyjpJASb4RtLkU6XCPcjC7YV6Mw6XBzQLqjUS/geolattice" target="_blank" rel="noopener noreferrer">🐝 Source on Hive (Freenet)</a>
            <span class="pill">🌐 geolattice.org</span>
            <span class="pill">github.com/HostFat/geolattice</span>
          </div>
          <details class="collapsible-section" style="margin-top:6px;">
            <summary data-i18n="about.tech_summary">Technical Details &amp; Backup Reminder</summary>
            <div class="mono" style="line-height:1.6;">
              Engine: Freenet P2P (<code>freenet-stdlib 0.12.3</code> / UI <code>0.12.4</code>, <code>freenet-migrate 0.8.0</code>) · BLAKE3-only PoW (<code>target_q8</code>) · Incremental <code>#[contract(update_validates)]</code><br/>
              Basemap (Zero-CDN): Tier A offline vector world (~4,500 cities) + Tier B on-demand Freenet HD tiles (highways, rail, urban areas, airports, ports &amp; ~71k municipalities) + Tier C modular city street packs (<code>.glpack</code> / IndexedDB / Freenet). Data: Natural Earth 10m (Public Domain / CC0), GeoNames cities5000 (CC-BY 4.0) &amp; OpenStreetMap contributors (ODbL).<br/>
              WASM components: 13 active Freenet contracts + user-delegate v0.4.0 · License: LGPL-3.0-or-later<br/>
              Author &amp; Website: <strong>HostFat</strong> · <code>geolattice.org</code><br/>
              Source (Freenet Hive): <a style="color:#7dd3fc;text-decoration:underline;" href="http://127.0.0.1:7509/v1/contract/web/AqiX61ZEVgTVWudkbTqDv8w57vsQ24ZhjytEGVwzas7A/#/h/EmzTkQsZyjpJASb4RtLkU6XCPcjC7YV6Mw6XBzQLqjUS/geolattice" target="_blank" rel="noopener noreferrer">Hive Repo (127.0.0.1:7509)</a> · <code>hive://EmzTkQsZyjpJASb4RtLkU6XCPcjC7YV6Mw6XBzQLqjUS/geolattice</code><br/>
              Source (GitHub): <code>github.com/HostFat/geolattice</code><br/>
              Migration: Use <strong>Export 24 Words (BIP39)</strong> + <strong>Export Workspace</strong> before switching devices.
            </div>
          </details>
        </div>
      </div>

      <!-- CITY STREET PACKS (TIER C — ON-DEMAND LOCAL & FREENET URBAN MAPS) -->
      <div id="tierc-modal" class="modal-backdrop">
        <div class="card modal-card tierc-modal-card" style="max-width:540px;">
          <div class="tierc-modal-sticky-top">
            <div class="row" style="margin-bottom:0;">
              <h3 data-i18n="tierc.title" style="margin:0;">🏙 City Street Packs (Tier C)</h3>
              <button type="button" id="btn-tierc-close">Close ✕</button>
            </div>
            <div id="tierc-status" class="mono tierc-status-bar" role="status" aria-live="polite"></div>
          </div>

          <div class="tierc-modal-body">
            <p class="muted" data-i18n="tierc.intro" style="margin:0 0 8px 0;font-size:11.5px;">
              Urban street names, parks, and transit stops (z &gt;= 11). Community street tiles auto-load from Freenet P2P when available; import &amp; contribute canonical cells for any city.
            </p>

            <div class="tierc-section" style="background:rgba(52,211,153,0.08);border-color:rgba(52,211,153,0.34);">
              <div class="row" style="margin-bottom:5px;align-items:center;gap:6px;">
                <span class="mono" data-i18n="tierc.community_title" style="color:#6ee7b7;font-weight:600;">🌐 Community Street Lattice (P2P Auto-Load)</span>
                <button type="button" id="btn-tierc-community-refresh" style="font-size:11px;padding:3px 8px;">↻ Refresh Here</button>
              </div>
              <label style="display:flex;align-items:center;gap:6px;font-size:11.5px;margin-bottom:5px;cursor:pointer;">
                <input type="checkbox" id="tierc-community-auto" checked />
                <span data-i18n="tierc.auto_label">Auto-load community street tiles on zoom (z &gt;= 11, synced with HD)</span>
              </label>
              <div id="tierc-community-list" class="tierc-packs-list" style="max-height:175px;"></div>
            </div>

            <div class="tierc-section">
              <div class="mono" data-i18n="tierc.installed_title" style="margin-bottom:5px;color:#e2e8f0;font-weight:600;">Installed &amp; Subscribed City Packs</div>
              <div id="tierc-packs-list" class="tierc-packs-list"></div>
            </div>

            <div class="tierc-section">
              <div class="mono" data-i18n="tierc.step1_title" style="margin-bottom:5px;color:#bae6fd;font-weight:600;">1. Download Streets Here (Grid-Aligned — Overpass Turbo)</div>
              <div class="row" style="margin-bottom:5px;flex-wrap:wrap;gap:6px;">
                <select id="tierc-direct-radius" title="Canonical grid cell size and street detail level around current map center" style="flex:1 1 175px;min-width:0;font-size:11.5px;">
                  <option value="1.5" selected>~2 km (1× z14 cell) — All streets</option>
                  <option value="4">~4 km (2×2 z14 = z13) — City center</option>
                  <option value="8">~9 km (1× z12 cell) — Major arteries</option>
                </select>
                <a id="btn-tierc-turbo-open" class="tierc-download-link" href="#" target="_blank" rel="noopener noreferrer" style="flex:1 1 190px;min-width:0;">🗺 Open Overpass Turbo (Auto-Run)</a>
              </div>
              <div id="tierc-direct-hint" class="mono" style="font-size:10.5px;color:#e2e8f0;margin-bottom:3px;">Centering on current map viewport…</div>
              <div id="tierc-radius-info" class="mono" style="font-size:10.5px;color:var(--muted);line-height:1.4;">Grid-aligned 1× z14 cell (~2 km) — ALL streets (motorways down to residential), parks, water, rail/metro &amp; stations. Ideal for megacities &amp; 100% clean P2P sharing.</div>
            </div>

            <div class="tierc-section">
              <div class="mono" data-i18n="tierc.step2_title" style="margin-bottom:4px;color:#bae6fd;font-weight:600;">2. Import Street File (Scenario B — Auto-Saved)</div>
              <div class="row" style="margin-bottom:4px;">
                <input type="file" id="tierc-file-input" style="display:none;" />
                <button type="button" id="btn-tierc-import-file" class="primary" style="flex:1;">📂 Import Street File (.geojson / .osm / .glpack)</button>
              </div>
              <div class="mono" data-i18n="tierc.import_hint" style="font-size:10.5px;color:var(--muted);">Accepts Overpass Turbo exports (.geojson / .osm), direct XML, native .glpack, or OSM .json. Auto-tiled into &lt;= 384 KiB GLT2 chunks.</div>
            </div>

            <div class="tierc-section">
              <div class="mono" data-i18n="tierc.sub_title" style="margin-bottom:4px;color:#bae6fd;font-weight:600;">Subscribe from Freenet (Scenario A — #pack ID)</div>
              <div class="row" style="margin-bottom:0;">
                <input type="text" id="tierc-freenet-cid" placeholder="Paste Tier C Pack Manifest Contract ID…" style="flex:1;font-size:11.5px;" />
                <button type="button" id="btn-tierc-subscribe" class="primary">Load Pack</button>
              </div>
            </div>

            <details class="tierc-section tierc-details" style="background:rgba(56,189,248,0.08);border-color:rgba(56,189,248,0.32);">
              <summary class="mono" data-i18n="tierc.howto_summary" style="color:#7dd3fc;font-weight:600;cursor:pointer;">ℹ How to add &amp; contribute a city street pack (3 quick steps)</summary>
              <ol class="muted" style="margin:6px 0 0 0;padding-left:18px;font-size:11px;line-height:1.45;">
                <li>Center the map on your target city (or wait for GPS) and choose a canonical grid preset above.</li>
                <li>Tap <strong>Open Overpass Turbo (Auto-Run)</strong>, wait ~3–5s for results, then tap <strong>Export → download as GeoJSON</strong> <em>(not "Save")</em>.</li>
                <li>Return here and tap <strong>Import Street File</strong> — it works immediately for you, and you can optionally click <strong>🌐 Contribute P2P</strong> to share canonical cells with everyone on Freenet.</li>
              </ol>
            </details>

            <details class="tierc-section tierc-details tierc-why-box">
              <summary class="mono" data-i18n="tierc.fallback_summary" style="color:#fde68a;font-weight:600;cursor:pointer;">⚙ Advanced Fallback: Offline .html Builder</summary>
              <p class="muted" style="margin:6px 0;font-size:11px;line-height:1.45;">
                Freenet's security sandbox (<code>Content-Security-Policy</code>) blocks background fetches to external servers (Zero-CDN privacy). Overpass Turbo above is the recommended global flow; if you want an offline standalone helper with custom mirror support (opened outside Freenet in Chrome/Firefox):
              </p>
              <div class="row" style="margin-bottom:0;flex-wrap:wrap;gap:6px;">
                <button type="button" id="btn-tierc-download-builder" style="flex:1 1 165px;min-width:0;">⬇ Download Builder (.html)</button>
                <button type="button" id="btn-tierc-copy-center" style="flex:0 1 auto;min-width:0;" title="Copy current map center & nearest city name to paste into an already-downloaded builder HTML">📋 Copy Center</button>
              </div>
            </details>
          </div>
        </div>
      </div>

      <!-- MULTI-FEATURE BATCH IMPORT WIZARD (KML / GeoJSON / GPX) -->
      <div id="batch-import-modal" class="modal-backdrop">
        <div class="card modal-card" style="max-width:540px;">
          <div class="row" style="margin-bottom:6px;">
            <h3 style="margin:0;">Batch Import Wizard (KML / GeoJSON / GPX)</h3>
            <button type="button" id="btn-batch-import-close">Close ✕</button>
          </div>
          <div id="batch-import-summary" class="mono" style="margin-bottom:6px;color:#bae6fd;"></div>
          <div class="row" style="margin-bottom:6px;">
            <select id="batch-import-vocab" title="Default category for imported features" style="flex:1;font-size:11px;">
              <option value="1" selected>${VOCAB_LABELS[1]}</option>
              <option value="2">${VOCAB_LABELS[2]}</option>
              <option value="3">${VOCAB_LABELS[3]}</option>
              <option value="4">${VOCAB_LABELS[4]}</option>
              <option value="5">${VOCAB_LABELS[5]}</option>
              <option value="6">${VOCAB_LABELS[6]}</option>
            </select>
            <select id="batch-import-provenance" title="Default provenance tier" style="flex:1;font-size:11px;">
              <option value="0">0 · ${PROVENANCE_LABELS[0]}</option>
              <option value="1" selected>1 · ${PROVENANCE_LABELS[1]}</option>
              <option value="2">2 · ${PROVENANCE_LABELS[2]}</option>
              <option value="3">3 · ${PROVENANCE_LABELS[3]}</option>
            </select>
          </div>
          <div class="row" style="margin-bottom:6px;">
            <button type="button" id="btn-batch-select-all">Select all</button>
            <button type="button" id="btn-batch-select-none">Select none</button>
            <span id="batch-selected-count" class="mono" style="margin-left:auto;"></span>
          </div>
          <div id="batch-import-list" class="batch-import-list"></div>
          <div id="batch-import-progress-wrap" style="display:none;margin-top:8px;">
            <div class="batch-progress-track"><div id="batch-import-progress-bar" class="batch-progress-bar"></div></div>
            <div id="batch-import-progress-text" class="mono" style="margin-top:4px;"></div>
          </div>
          <div class="row" style="margin-top:8px;margin-bottom:0;">
            <button type="button" id="btn-batch-import-cancel" style="display:none;">Stop</button>
            <button type="button" id="btn-batch-import-start" class="primary" style="flex:1;">Import &amp; Sign Selected</button>
          </div>
        </div>
      </div>

      <!-- RIGHT-EDGE PULL TAB TO OPEN/CLOSE GEOLATTICE PANEL ON MOBILE -->
      <button type="button" id="btn-panel-toggle" class="mobile-only panel-edge-tab" aria-label="Open Panel" title="Open GeoLattice Panel">◀</button>

      <aside id="sidebar" class="sidebar simple-mode">
        <div class="sheet-header">
          <strong data-i18n="panel.title" style="font-size:12px;">GeoLattice Panel</strong>
          <div style="display:flex;gap:6px;">
            <button id="btn-about-mobile" class="pill">About</button>
            <button id="btn-sheet-close">Close ✕</button>
          </div>
        </div>
        <div class="tabs">
          <button id="tab-btn-explore" class="active" data-tab="explore">Explore</button>
          <button id="tab-btn-mod" class="advanced-only" data-tab="mod">Mod / Safety</button>
          <button id="tab-btn-gov" class="advanced-only" data-tab="gov">Fork / Gov</button>
          <button type="button" id="btn-toggle-advanced-ui" class="adv-toggle-btn" aria-pressed="false" title="Show Governance, ModFilter, Fork, Succession, PQ-EXIF & Node Custody tools">⚙ Advanced</button>
        </div>

        <!-- TAB 1: EXPLORE & DRAW -->
        <div id="tab-explore" class="tab-panel">
          <section class="card">
            <div class="section-title-row">
              <h3 data-i18n="panel.ldi_title">Layer &amp; Discovery (LDI)</h3>
              ${helpIconHtml("ldi-discovery")}
            </div>
            <div class="place-search-wrap">
              <div class="row" style="margin-bottom:4px;">
                <input type="text" id="place-search-input" placeholder="Search points, layers, towns, airports, or lat,lon…" autocomplete="off" style="font-size:11px;" />
                <button type="button" id="btn-place-search-go" title="Jump to point, layer, place, or coordinates">Go</button>
              </div>
              <div id="place-search-results" class="place-search-results" style="display:none;"></div>
            </div>
            <div id="layer-pack-banner" class="denylist-box note" style="display:none;margin-bottom:6px;padding:6px 8px;">
              <div style="display:flex;align-items:center;justify-content:space-between;gap:6px;flex-wrap:wrap;">
                <span id="layer-pack-banner-text" style="font-size:11px;"></span>
                <button type="button" id="btn-layer-pack-load" class="primary" style="font-size:11px;padding:3px 8px;">🏙 Load Streets</button>
              </div>
            </div>
            <div id="active-layer-header" class="active-layer-header" style="display:none;">
              <div id="active-layer-title" class="active-layer-title"></div>
              <div id="active-layer-desc" class="active-layer-desc"></div>
            </div>
            <div id="layer-buckets-row" class="badge-list" style="margin-top:0;margin-bottom:6px;"></div>
            <div class="row">
              <button type="button" id="btn-new-layer-open" class="primary" title="Create a new map layer">+ New Layer</button>
              <button id="btn-freenet-discover-ldi" title="Discover layers & shards near the current map center, active layer, and Global tier">Discover Here (LDI)</button>
            </div>
            <div class="row">
              <button type="button" id="btn-share-active-layer" class="primary" title="Create a shareable Freenet link, Map Card PNG & QR for this layer">🔗 Share</button>
              <button id="btn-layer-still-valid" title="Cast an anonymous 17-bit PoW endorsement (1 per user per 72h) so quality layers rank higher">▲ Endorse</button>
              <button type="button" id="btn-fav-layer" class="fav-layer-btn" title="Pin active layer to Favorites ★">☆</button>
            </div>
            <div class="row">
              <button id="btn-hide-active-layer" title="Hide the active layer locally (samples or Freenet layers)">Hide Layer</button>
              <button type="button" id="btn-delete-active-draft" class="danger-btn" style="display:none;" title="Permanently delete this unpublished local draft layer">🗑 Delete Draft</button>
              <button type="button" id="btn-forget-active-layer" class="danger-btn" style="display:none;" title="Remove this layer from your local workspace (stays on Freenet P2P)">Forget</button>
              <button id="btn-hide-all-demos" title="Hide all 7 built-in sample layers in one click">Hide Samples</button>
              <button id="btn-hidden-layers-open" title="Manage locally hidden layers">Hidden (0)</button>
            </div>
            <div class="tech-strip advanced-only">
              <span id="wasm-status" class="pill warn">WASM: loading…</span>
              <span id="score-pill" class="pill">S: —</span>
              <span id="pow-pill" class="pill">PoW: —</span>
              <span id="cluster-pill" class="pill">Items: —</span>
            </div>
            <details class="collapsible-section" id="nearby-feed-details">
              <summary><span id="nearby-feed-summary">Nearby &amp; Recent Activity</span></summary>
              <div class="row" style="margin-bottom:4px;flex-wrap:wrap;gap:4px;">
                <select id="feed-sort" style="width:auto;min-width:105px;font-size:11px;padding:3px 6px;">
                  <option value="nearest" selected>Sort: Nearest</option>
                  <option value="recent">Sort: Recent</option>
                </select>
                <div id="feed-filter-chips" class="bucket-bar" style="margin:0;">
                  <button type="button" data-feed-filter="all" class="active">All</button>
                  <button type="button" data-feed-filter="media">📷 Media</button>
                  <button type="button" data-feed-filter="verified">✓ Verified</button>
                  <button type="button" data-feed-filter="disputed">⚠ Disputed</button>
                </div>
              </div>
              <div id="nearby-feed-list" class="nearby-feed-list"></div>
            </details>
            <details class="collapsible-section" id="map-filters-details">
              <summary><span id="map-filters-summary">Map Filters (Category / Provenance / Tag / Media)</span></summary>
              <div class="row">
                <select id="filter-vocab" title="Filter by category" style="flex:1;min-width:0;font-size:11px;">
                  <option value="all" selected>All Categories</option>
                  <option value="1">${VOCAB_LABELS[1]}</option>
                  <option value="2">${VOCAB_LABELS[2]}</option>
                  <option value="3">${VOCAB_LABELS[3]}</option>
                  <option value="4">${VOCAB_LABELS[4]}</option>
                  <option value="5">${VOCAB_LABELS[5]}</option>
                  <option value="6">${VOCAB_LABELS[6]}</option>
                </select>
                <select id="filter-provenance" title="Filter by provenance tier" style="flex:1;min-width:0;font-size:11px;">
                  <option value="all" selected>All Provenance</option>
                  <option value="0">${PROVENANCE_LABELS[0]}</option>
                  <option value="1">${PROVENANCE_LABELS[1]}</option>
                  <option value="2">${PROVENANCE_LABELS[2]}</option>
                  <option value="3">${PROVENANCE_LABELS[3]}</option>
                  <option value="4">${PROVENANCE_LABELS[4]}</option>
                </select>
              </div>
              <div class="row" style="margin-bottom:2px;">
                <input type="text" id="filter-tag" placeholder="Filter #tag or text…" style="flex:1;font-size:11px;" />
                <button type="button" id="btn-filter-media-only" title="Show only features with attached media">Media only</button>
                <button type="button" id="btn-filter-reset" title="Clear all map filters">Reset</button>
              </div>
            </details>
            <details class="collapsible-section" id="pow-signals-details">
              <summary><span id="pow-signals-summary">Community PoW Signals (72h Anti-Spam · Normal)</span></summary>
              <div class="row" style="margin-bottom:4px;gap:4px;flex-wrap:wrap;">
                <select id="signal-pow-bits" title="PoW work strength for Deboost/Defend ballot (higher bits = exponentially stronger signal)" style="width:auto;min-width:106px;font-size:11px;padding:3px 6px;">
                  <option value="18" selected>18b · 1u (~1s)</option>
                  <option value="20">20b · 4u (~4s)</option>
                  <option value="22">22b · 16u (~15s)</option>
                </select>
                <button id="btn-signal-deboost" title="Cast a 72h PoW Contest/Deboost signal against spam (requires 3 consecutive 72h epochs to deboost)">⚠ Contest</button>
                <button id="btn-signal-defend" title="Cast a 72h PoW Defend signal (defending costs half as much work as attacking)">🛡 Defend</button>
              </div>
              <div id="pow-signal-detail" class="mono" style="font-size:10.5px;margin-bottom:4px;">4-epoch window (E..E-3): Deboost 0u · Defend 0u · Floor 6u</div>
              <label style="display:flex;align-items:center;gap:6px;font-size:11px;color:var(--muted);cursor:pointer;">
                <input type="checkbox" id="chk-auto-fav-ping" checked />
                <span data-i18n="panel.auto_fav_ping">Send anonymous 16-bit FavoritePing when starring (★) a live layer</span>
              </label>
            </details>
            <details class="collapsible-section" id="layer-signals-details" open>
              <summary data-i18n="panel.overlay_summary">Multi-Layer Overlay, Cross-Join &amp; Map Export</summary>
              <div class="row advanced-only">
                <button id="btn-export-snapshot" title="Download portable GeoLattice JSON snapshot">JSON ↓</button>
              </div>
              <div class="row" style="margin-bottom:4px;">
                <select id="overlay-layer-add-select" title="Pin up to 3 extra layers simultaneously on the map with distinct colors" style="font-size:11px;">
                  <option value="">+ Overlay extra layer (max 3)…</option>
                </select>
                <button type="button" id="btn-overlay-clear-all" style="display:none;" title="Clear all simultaneous overlay layers">Clear</button>
              </div>
              <div id="overlay-layers-chips" class="badge-list" style="margin-top:0;margin-bottom:5px;display:none;"></div>
              <div class="row" style="margin-bottom:4px;">
                <button type="button" id="btn-export-geojson" title="Export active layer as RFC 7946 GeoJSON (QGIS / uMap)">GeoJSON ↓</button>
                <button type="button" id="btn-export-kml" title="Export active layer as KML 2.2 (Google My Maps / Google Earth / Organic Maps)">KML ↓</button>
                <button type="button" id="btn-export-gpx" title="Export active layer as GPX 1.1 (OsmAnd / Organic Maps / Garmin)">GPX ↓</button>
              </div>
              <div class="row" style="margin-bottom:4px;">
                <button type="button" id="btn-import-geo" title="Import GeoJSON, KML (Google My Maps/Earth), or GPX (single or multi-point batch wizard)">Import GeoJSON / KML / GPX ↑</button>
                <input type="file" id="import-geo-file" accept=".geojson,.json,.kml,.gpx,application/geo+json,application/vnd.google-earth.kml+xml,application/gpx+xml" style="display:none;" />
              </div>
              <div id="cross-join-box" class="cross-join-box" style="margin-top:4px;">
                <div class="row" style="margin-bottom:4px;">
                  <select id="cross-layer-select" title="Pick a second layer to cross/overlay spatially onto the active layer" style="font-size:11px;">
                    <option value="">⊕ Cross with 2nd layer…</option>
                  </select>
                  <select id="cross-radius-select" title="Spatial overlap radius" style="flex:0 0 74px;font-size:11px;">
                    <option value="100">100 m</option>
                    <option value="500" selected>500 m</option>
                    <option value="2000">2 km</option>
                    <option value="10000">10 km</option>
                  </select>
                  <button type="button" id="btn-cross-share" style="display:none;" title="Share Freenet link with both layers already crossed">🔗</button>
                  <button type="button" id="btn-cross-clear" style="display:none;" title="Clear crossed layer overlay">✕</button>
                </div>
                <div id="cross-join-results" class="mono" style="display:none;"></div>
              </div>
            </details>
            <div id="vitality-status" class="mono" style="margin-top:4px;">Completed layers stay discoverable via Evergreen PoW votes.</div>
          </section>

          <section class="card" style="margin-top:10px;">
            <div class="section-title-row">
              <h3 data-i18n="comp.title">Add Feature (Point / Line / Polygon)</h3>
              ${helpIconHtml("feature-composer")}
            </div>
            <div class="composer-tip muted" data-i18n="comp.tip">Tip: press &amp; hold (mobile) or right-click (desktop) anywhere on the map for Quick Pin &amp; Measure.</div>
            <div id="composer-target-banner" class="composer-target-banner"></div>
            <div class="row" style="margin-bottom:4px;">
              <div class="bucket-bar" id="geom-mode-bar" title="Choose geometry type">
                <button type="button" data-geom="Point" class="active">● Point</button>
                <button type="button" data-geom="LineString">╱ Line</button>
                <button type="button" data-geom="Polygon">⬠ Polygon</button>
              </div>
              <label id="draft-directed-wrap" style="display:none;align-items:center;gap:4px;font-size:11px;">
                <input type="checkbox" id="draft-directed" />
                Directed →
              </label>
            </div>
            <div id="draft-multi-controls" style="display:none;margin-bottom:5px;">
              <div class="row">
                <button type="button" id="btn-draft-add-vertex" title="Append current lat/lon as vertex">+ Vertex</button>
                <button type="button" id="btn-draft-undo" title="Remove last vertex">Undo</button>
                <button type="button" id="btn-draft-clear" title="Clear all vertices">Clear</button>
              </div>
              <div id="draft-vertices-info" class="mono">0 vertices — click map or press + Vertex</div>
            </div>
            <div class="row">
              <input type="text" id="new-text" placeholder="Civic observation (≤ 4 KiB CBOR)…" />
            </div>
            <div class="row" style="margin-top:4px;">
              <input type="number" id="draft-lat" step="0.0001" value="51.5074" title="Latitude" style="width:86px;background:#0f172a;color:var(--text);border:1px solid var(--panel-border);border-radius:6px;padding:3px 6px;font-size:11px;" />
              <input type="number" id="draft-lon" step="0.0001" value="-0.1278" title="Longitude" style="width:86px;background:#0f172a;color:var(--text);border:1px solid var(--panel-border);border-radius:6px;padding:3px 6px;font-size:11px;" />
              <button type="button" id="btn-pan-to-draft" title="Center map viewport on these coordinates">⌖</button>
              <button id="btn-add-point" class="primary">Sign &amp; Add</button>
            </div>
            <details class="collapsible-section" id="composer-details" open>
              <summary><span data-i18n="comp.details_summary">Category, Provenance, Tags, DAG &amp; Media</span>${helpIconHtml("provenance-dag")}</summary>
              <div class="row">
                <select id="new-point-vocab" title="Category" style="flex:1;min-width:0;">
                  <option value="1" selected>${VOCAB_LABELS[1]}</option>
                  <option value="2">${VOCAB_LABELS[2]}</option>
                  <option value="3">${VOCAB_LABELS[3]}</option>
                  <option value="4">${VOCAB_LABELS[4]}</option>
                  <option value="5">${VOCAB_LABELS[5]}</option>
                  <option value="6">${VOCAB_LABELS[6]}</option>
                </select>
                <select id="new-point-provenance" title="Provenance Tier" style="flex:1;min-width:0;">
                  <option value="0">0 · ${PROVENANCE_LABELS[0]}</option>
                  <option value="1">1 · ${PROVENANCE_LABELS[1]}</option>
                  <option value="2" selected>2 · ${PROVENANCE_LABELS[2]}</option>
                  <option value="3">3 · ${PROVENANCE_LABELS[3]}</option>
                  <option value="4">4 · ${PROVENANCE_LABELS[4]}</option>
                </select>
              </div>
              <div class="row" style="margin-top:4px;">
                <input type="text" id="new-point-tags" placeholder="Tags (comma-separated, optional)…" style="font-size:11px;" />
              </div>
              <div class="row" style="margin-top:2px;">
                <label style="display:flex;align-items:center;gap:5px;font-size:11px;">
                  <input type="checkbox" id="new-point-link-parent" />
                  <span id="new-point-link-label">Reply / link to selected point (DAG parent)</span>
                </label>
              </div>
              <div class="row" style="margin-top:4px;">
                <input type="file" id="new-point-media" accept="image/*,application/pdf,audio/*,video/*" style="font-size:11px;max-width:100%;" title="Optional photo, PDF, audio, or event video (Light ≤ 512 KiB · Heavy multi-chunk ≤ 24 MiB)" />
              </div>
              <div class="row" id="new-point-event-row" style="display:none;margin-top:2px;">
                <label style="display:flex;align-items:center;gap:5px;font-size:11px;">
                  <input type="checkbox" id="new-point-is-event" />
                  Event record (enables Heavy video ≤ 60 s / 24 MiB + CoverFrame)
                </label>
              </div>
              <div class="row advanced-only" style="margin-top:2px;">
                <label style="display:flex;align-items:center;gap:5px;font-size:11px;">
                  <input type="checkbox" id="new-point-pq-exif" />
                  Attach PQ-encrypted EXIF envelope (ML-KEM-768 + X25519, photos)
                </label>
              </div>
              <div class="row advanced-only" id="new-point-pq-recipient-row" style="display:none;margin-top:2px;">
                <input type="text" id="new-point-pq-recipient" placeholder="Optional recipient PQ bundle hex (blank = seal to self)" style="font-size:11px;" />
              </div>
            </details>
            <div id="draft-coord" class="mono" style="margin-top:4px;">51.5074, -0.1278 (click map, edit, or enable GPS)</div>
            <div class="row" style="margin-top:4px;margin-bottom:0;">
              <div id="pow-status" class="mono" style="flex:1;"></div>
              <button type="button" id="btn-share-last-point" style="display:none;white-space:nowrap;font-size:11px;padding:3px 7px;" title="Share link & QR to this newly added feature">🔗 Share</button>
            </div>
          </section>

          <section class="card" style="margin-top:10px;">
            <div class="section-title-row">
              <h3 data-i18n="insp.title">Feature Inspector &amp; Media Safety</h3>
              ${helpIconHtml("inspector")}
            </div>
            <div id="inspector" class="muted" data-i18n="insp.empty">Tap a point, line, or polygon on the map (or tap a cluster to expand).</div>
          </section>

          <section class="card" style="margin-top:10px;">
            <div class="section-title-row">
              <h3 data-i18n="sync.title">Live Freenet P2P Sync &amp; Custody</h3>
              ${helpIconHtml("freenet-sync")}
            </div>
            <div id="freenet-identity-status" class="mono" style="margin-bottom:6px;">Identity: offline preview</div>
            <div class="row">
              <button id="btn-freenet-put-layer" class="primary">Publish Layer</button>
              <button id="btn-freenet-register-del" class="advanced-only">Sync Delegate</button>
            </div>
            <details class="collapsible-section" id="freenet-backup-details">
              <summary data-i18n="sync.backup_summary">🔑 Identity Backup (24 BIP39 Words) &amp; Workspace</summary>
              <div class="muted" data-i18n="sync.backup_note" style="font-size:10.5px;margin-bottom:5px;line-height:1.4;">
                Your Ed25519 identity is stored locally in user-delegate as a 256-bit key (24 BIP39 words). Save offline — do not reuse a Bitcoin wallet seed with real funds.
              </div>
              <div class="row" style="margin-bottom:4px;">
                <button type="button" id="btn-freenet-export-mnemonic" class="primary" title="Reveal your 24-word BIP39 recovery phrase from user-delegate">Export 24 Words</button>
                <button type="button" id="btn-freenet-copy-mnemonic" style="display:none;" title="Copy 24-word BIP39 phrase to clipboard">📋 Copy</button>
                <button type="button" id="btn-freenet-restore-mnemonic" title="Restore Ed25519 identity from 24 BIP39 words (or 64-hex seed)">Restore</button>
              </div>
              <div id="freenet-mnemonic-grid" class="mnemonic-grid" style="display:none;"></div>
              <div class="row" style="margin-bottom:5px;">
                <textarea id="freenet-mnemonic-box" rows="2" placeholder="Paste 24 BIP39 English words (or 64-hex seed) to restore identity…" autocomplete="off" spellcheck="false" style="font-size:11px;font-family:ui-monospace,SFMono-Regular,Consolas,monospace;"></textarea>
              </div>
              <div class="row" style="margin-bottom:5px;">
                <button id="btn-freenet-export-ws" title="Export workspace index JSON for backup or device migration">Export Workspace</button>
                <button id="btn-freenet-import-ws" title="Import workspace JSON (restores subscribed layers & pointers)">Import Workspace</button>
                <input type="file" id="freenet-import-ws-file" accept=".json,application/json" style="display:none;" />
              </div>
              <div class="row" style="margin-bottom:0;">
                <button type="button" id="btn-freenet-burn-identity" class="danger-btn" title="Destroy current Ed25519 key & generate a new random identity (old layers become non-owned)">🔄 New Identity</button>
                <button type="button" id="btn-freenet-wipe-all" class="danger-btn" title="Burn current identity AND erase all local workspace data (layers, drafts, favorites, hidden, GPS & packs)">🔥 Wipe Identity &amp; Data</button>
              </div>
            </details>
            <details class="collapsible-section advanced-only" id="freenet-advanced-details" open>
              <summary data-i18n="sync.adv_summary">Direct Contract GET, Raw Hex Seed &amp; PQ Bundle</summary>
              <div class="row">
                <input type="text" id="freenet-contract-id" placeholder="Freenet ContractInstanceId to GET / Subscribe…" />
                <button id="btn-freenet-get-contract">GET</button>
              </div>
              <div class="row">
                <input type="text" id="freenet-seed-box" placeholder="64-hex seed or 24 BIP39 words (Export / Import)" />
                <button id="btn-freenet-export-seed" title="Export 32-byte Ed25519 raw hex seed from user-delegate">Export Hex</button>
                <button id="btn-freenet-import-seed" title="Import 64-hex seed or 24 BIP39 words into user-delegate">Import</button>
              </div>
              <div class="row">
                <input type="text" id="pq-bundle-box" readonly placeholder="My ML-KEM-768 + X25519 PQ public bundle hex…" style="font-size:11px;" />
                <button type="button" id="btn-copy-pq-bundle" title="Derive & copy your hybrid PQ public bundle so others can encrypt EXIF to you">Copy PQ Bundle</button>
              </div>
            </details>
            <div id="freenet-sync-status" class="mono" style="margin-top:4px;">Offline preview — open via Freenet gateway (or ?node=...) for live P2P sync.</div>
          </section>
        </div>

        <!-- TAB 2: MODFILTER COMPOSER & POW REPORT -->
        <div id="tab-mod" class="tab-panel hidden">
          <section class="card">
            <div class="section-title-row">
              <h3>ModFilter Composer (Owner)</h3>
              ${helpIconHtml("mod-filter")}
            </div>
            <div class="row">
              <input type="text" id="mod-target-point" placeholder="Target point_id (e.g. pt-london-01)" />
            </div>
            <div class="row">
              <select id="mod-action">
                <option value="Hide">Hide (hide point)</option>
                <option value="Unhide">Unhide (restore point)</option>
                <option value="PermanentIllegalMedia">PermanentIllegalMedia (irreversible)</option>
              </select>
            </div>
            <div class="row">
              <input type="text" id="mod-media-hash" placeholder="Media blob_hash (only for PermanentIllegalMedia)" />
            </div>
            <div class="row">
              <input type="text" id="mod-reason" placeholder="Reason (e.g. duplicate / verification)" />
            </div>
            <div class="row">
              <button id="btn-mod-apply" class="primary">Append ModFilter Event</button>
            </div>
            <div id="mod-status" class="mono">ModFilter log replays chronologically in Time Machine.</div>
          </section>

          <section class="card" style="margin-top:10px;">
            <h3>Community Soft Mod Overlay (Redaction / Note)</h3>
            <div class="row">
              <input type="text" id="overlay-redact-phrase" placeholder="Phrase to redact (e.g. phone/address)" />
              <button id="btn-overlay-redact">Redact</button>
            </div>
            <div class="row">
              <input type="text" id="overlay-note-text" placeholder="Context ModNote for selected point…" />
              <button id="btn-overlay-note">Add Note</button>
            </div>
            <div id="overlay-status" class="mono">Opt-in community overlays: zero global creator key.</div>
          </section>

          <section class="card" style="margin-top:10px;">
            <div class="section-title-row">
              <h3>Presidio Epochs &amp; Raid Mode</h3>
              ${helpIconHtml("presidio-raid")}
            </div>
            <div id="presidio-badge" class="pill" style="margin-bottom:6px;">Presidio: —</div>
            <div class="row">
              <button id="btn-presidio-advance" class="primary">Presidio Epoch</button>
              <button id="btn-raid-mode">Raid Mode (+2b)</button>
            </div>
            <div id="presidio-status" class="mono">Auto-quarantines &amp; freezes unmonitored media uploads.</div>
          </section>

          <section class="card" style="margin-top:10px;">
            <h3>Safety Mods Delegation (LayerContract v0.2)</h3>
            <div class="row">
              <input type="text" id="safety-mod-pk" placeholder="64-hex Ed25519 pubkey to delegate as Safety Mod" />
            </div>
            <div class="row">
              <button id="btn-delegate-safety-mod" class="primary">Delegate Safety Mod</button>
            </div>
            <div id="safety-mod-list" style="display:flex;flex-direction:column;gap:4px;margin:6px 0;"></div>
            <div id="safety-mod-status" class="mono">Delegated Safety Mods can physically retire illegal media on Freenet.</div>
          </section>

          <section class="card" style="margin-top:10px;">
            <div class="section-title-row">
              <h3>PoW Report (SignalContract)</h3>
              ${helpIconHtml("pow-report")}
            </div>
            <div class="row">
              <input type="text" id="report-target-point" placeholder="Target point_id to report" />
            </div>
            <div class="row">
              <select id="report-reason">
                <option value="1">1 — Obvious spam / fabrication</option>
                <option value="2">2 — Wrong coordinates</option>
                <option value="9">9 — Illegal content</option>
              </select>
            </div>
            <div class="row">
              <button id="btn-pow-report" class="primary">Solve PoW &amp; Submit Report</button>
            </div>
            <div id="report-status" class="mono">Report PoW floor &gt; point creation floor (BLAKE3 target_q8).</div>
          </section>
        </div>

        <!-- TAB 3: 1-CLICK SOFT/HARD FORK, CANARY, SUCCESSION & DIAGNOSTICS -->
        <div id="tab-gov" class="tab-panel hidden">
          <section class="card">
            <div class="section-title-row">
              <h3>1-Click Fork (Soft / Hard Fork)</h3>
              ${helpIconHtml("fork")}
            </div>
            <div class="row">
              <input type="text" id="fork-name" placeholder="Fork name (optional)" />
            </div>
            <div class="row">
              <button id="btn-soft-fork">Soft Fork</button>
              <button id="btn-hard-fork" class="primary">Hard Fork (tips)</button>
            </div>
            <div class="row">
              <button id="btn-publish-fork-notice" title="Announce this published Hard Fork to the parent layer's deterministic JoinContract">Publish ForkNotice (On-Chain)</button>
            </div>
            <div id="fork-notices-list" style="display:flex;flex-direction:column;gap:4px;margin:6px 0;"></div>
            <div id="fork-status" class="mono">Captures up to 32 parent_snapshot_tips and evaluates ForkNotice promotion in WASM.</div>
          </section>

          <section class="card" style="margin-top:10px;">
            <div class="section-title-row">
              <h3>OwnerCanary &amp; Live Succession</h3>
              ${helpIconHtml("canary-succession")}
            </div>
            <div id="canary-badge" class="pill" style="margin-bottom:8px;">Canary: —</div>
            <div class="row">
              <button id="btn-canary-refresh" class="primary">Refresh OwnerCanary (+1 seq)</button>
            </div>
            <div id="canary-status" class="mono">BLAKE3 freshness anchors prevent pre-signing.</div>
            <hr style="border-color:var(--panel-border);margin:8px 0;" />
            <div class="row">
              <button id="btn-propose-succession" class="primary">Propose Succession (On-Chain)</button>
            </div>
            <div id="succession-list" style="display:flex;flex-direction:column;gap:4px;margin:6px 0;"></div>
            <details class="collapsible-section" id="succession-import-details">
              <summary>Import Co-Signer WeightedAck CBOR Bundle</summary>
              <div class="row">
                <input type="text" id="succession-ack-input" placeholder="Paste WeightedAck CBOR hex from another contributor…" style="font-size:11px;" />
                <button id="btn-import-weighted-ack">Import Ack</button>
              </div>
            </details>
            <div id="succession-status" class="mono" style="margin-top:4px;">Phase 1: SignalContract AbandonAck · Phase 2: WeightedAck (weight ≥ 32) → LayerContract v0.2 UPDATE.</div>
          </section>

          <details class="collapsible-section" id="dev-diagnostics-details" style="margin-top:10px;">
            <summary>Developer Diagnostics &amp; Offline Self-Tests</summary>
            <div class="row">
              <label style="display:flex;align-items:center;gap:5px;font-size:11px;">
                <input type="checkbox" id="denylist-unreachable" />
                Simulate unreachable overlay (fail-soft)
              </label>
            </div>
            <div class="row">
              <button id="btn-pq-test">Test PQ EXIF (ML-KEM-768 + X25519)</button>
            </div>
            <div id="pq-status" class="mono">Zero CDN · Offline vector basemap z0–z7 active.</div>
            <div class="row" style="margin-top:6px;">
              <button id="btn-audit-contested">Simulate Contested Succession (35 / 17.5)</button>
            </div>
          </details>
        </div>
      </aside>

      <footer id="timemachine-footer" class="timemachine">
        <div class="tm-row-controls">
          <strong data-i18n="tm.title" style="white-space:nowrap;">Time Machine</strong>
          ${helpIconHtml("time-machine")}
          <button id="tm-play" title="Play timeline">▶</button>
          <input id="tm-slider" type="range" min="${demoNowTs - 90 * DAY}" max="${maxSlider}" step="${DAY}" value="${maxSlider}" />
          <button type="button" id="btn-tm-compare" class="tm-compare-btn" title="Temporal Diff: lock current date as Date A, then slide to Date B to highlight added (+), updated (~), and hidden (-) features">⇄ Diff</button>
        </div>
        <div class="tm-row-meta">
          <button type="button" id="btn-tm-collapse" class="tm-collapse-btn" title="Collapse or expand Time Machine slider">⏱</button>
          <label style="white-space:nowrap;display:flex;align-items:center;gap:5px;">
            <input type="checkbox" id="tm-modfilter" checked />
            <span data-i18n="tm.modfilter">ModFilter</span>
          </label>
          <span id="tm-label" class="mono"></span>
        </div>
      </footer>
    </div>
  `;
}
