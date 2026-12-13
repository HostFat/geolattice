import "./styles.css";
import {
  bytesToHex,
  decodedBucketPointToCivic,
  FreenetWsClient,
  getOrCreateOfflineSeedHex,
  isLocalStorageWritable,
  random32BytesHex,
} from "./freenet/freenetWs";
import { buildPqExifMetadataJson, sanitizeAndPreparePhoto } from "./media/photoPipeline";
import { probeFreenetNode, resolveConfiguredNodeUrl } from "./freenet/nodeClient";
import {
  createInitialGpsState,
  GPS_ROUNDING_SPECS,
  GpsRoundingMode,
  requestOptInBrowserGps,
  roundCoordinate,
} from "./geo/gps";
import {
  auditSuccessionQuorum,
  evaluateCanaryStatus,
  refreshOwnerCanary,
} from "./governance/canary";
import { createNewLayer } from "./governance/createLayer";
import { evaluateDenylistPolicy } from "./governance/denylist";
import { createOneClickFork, ForkKind } from "./governance/fork";
import { appendModFilterEvent } from "./governance/modFilter";
import { PowReportRecord, solvePowReport } from "./governance/report";
import {
  applyOverlayRedactions,
  classifyLayerBuckets,
  computeEvergreenVitality,
  ensureLayerGovDefaults,
  evaluatePowSignalStatus,
  evaluatePresidioStatus,
  exportLayerSnapshotJson,
  LdiBucket,
  solveVitalityPingPow,
  submitPowSignalBallot,
} from "./governance/zeroCreator";
import { OfflineVectorMap } from "./map/MapCanvas";
import { createInitialLayers, DEMO_NOW_TS } from "./state/sampleData";
import {
  clearPersistedWorkspace,
  loadPersistedWorkspace,
  savePersistedWorkspace,
} from "./state/storage";
import { evaluateTimeMachine } from "./state/timeMachine";
import {
  CivicLayer,
  CivicPoint,
  Coord,
  ModAction,
  PointGeometry,
  pointGeometryToRpc,
  PROVENANCE_LABELS,
  ProvenanceTier,
  SuccessionProposalItem,
  toCoordE7,
  VOCAB_LABELS,
} from "./types/model";
import { GeoLatticeWasm } from "./wasm/bridge";
import { bindHelpPopovers, helpIconHtml } from "./ui/helpPopovers";

const DAY = 86_400;
const liveNowTs = (): number => Math.floor(Date.now() / 1000);

async function bootstrap(): Promise<void> {
  const app = document.getElementById("app");
  if (!app) return;

  app.innerHTML = `
    <div class="shell">
      <canvas id="map-canvas" class="map-canvas"></canvas>

      <div class="left-overlay">
        <div class="topbar">
          <span id="brand-title" class="brand">GeoLattice</span>
          <select id="layer-select" style="width:auto;min-width:190px;max-width:100%;"></select>
          <button id="btn-fav-layer" title="Pin to local Favorites">☆</button>
          <button id="btn-new-layer-open" class="primary">+ New</button>
          <button id="btn-panel-toggle" class="mobile-only">☰ Panel</button>
          <span id="node-status" class="pill hide-mobile">Node: checking…</span>
          <button id="btn-about-open" class="pill hide-mobile" style="cursor:pointer;">About</button>
        </div>

        <div class="zoom-controls">
          <button id="zoom-in" title="Zoom in">+</button>
          <button id="zoom-out" title="Zoom out">−</button>
          <button id="reset-view" title="Center on active layer">◎</button>
        </div>
      </div>

      <div id="new-layer-modal" class="modal-backdrop">
        <div class="card modal-card" style="max-width:460px;">
          <div class="row">
            <h3 style="margin:0;">Create New Layer (BLAKE3 Genesis)</h3>
            <button id="btn-new-layer-close">Close ✕</button>
          </div>
          <div class="row">
            <input type="text" id="nl-name" placeholder="Layer name (e.g. London — Thames Bike Lanes)" />
          </div>
          <div class="row">
            <input type="text" id="nl-desc" placeholder="Short description (optional)" />
          </div>
          <div class="row">
            <select id="nl-weight" style="flex:1;">
              <option value="Light" selected>Weight class: Light (SpatialBucket ≤ 4 KiB · media ≤ 512 KiB)</option>
              <option value="Heavy">Weight class: Heavy (TileIndex + PointHeavy ≤ 64 KiB · media ≤ 32 MiB)</option>
            </select>
            ${helpIconHtml("new-layer-weight")}
          </div>
          <div class="row">
            <select id="nl-tier">
              <option value="3" selected>LDI Tier: Res2 (Neighborhood / City — 18.0-bit floor)</option>
              <option value="2">LDI Tier: Res1 (Region / Country — 20.0-bit floor)</option>
              <option value="1">LDI Tier: Res0 (Continent — 21.5-bit floor)</option>
              <option value="0">LDI Tier: Global (Worldwide — 23.0-bit floor, mod 8)</option>
            </select>
          </div>
          <div class="row">
            <label class="mono" style="white-space:nowrap;">Area (km²):</label>
            <input type="number" id="nl-area" value="25" min="1" max="510000000" style="width:120px;background:#0f172a;color:var(--text);border:1px solid var(--panel-border);border-radius:6px;padding:4px 8px;" />
            <span id="nl-target-preview" class="pill">Genesis: —</span>
          </div>
          <div class="row">
            <label class="mono" style="white-space:nowrap;">Center:</label>
            <input type="number" id="nl-lat" step="0.0001" value="51.5074" title="Center latitude" style="width:92px;background:#0f172a;color:var(--text);border:1px solid var(--panel-border);border-radius:6px;padding:3px 6px;font-size:11px;" />
            <input type="number" id="nl-lon" step="0.0001" value="-0.1278" title="Center longitude" style="width:92px;background:#0f172a;color:var(--text);border:1px solid var(--panel-border);border-radius:6px;padding:3px 6px;font-size:11px;" />
            <span id="nl-center-preview" class="mono" style="font-size:10px;">(viewport)</span>
          </div>
          <div class="row" style="margin-top:8px;">
            <button id="btn-reset-demo" title="Reset back to the 7 initial international demo layers">Reset demo</button>
            <button id="btn-new-layer-create" class="primary">Solve PoW &amp; Create Layer</button>
          </div>
          <div id="nl-status" class="mono">Checking persistence backend…</div>
        </div>
      </div>

      <div id="about-modal" class="modal-backdrop">
        <div class="card modal-card" style="max-width:520px;">
          <div class="row">
            <h3 id="about-title" style="margin:0;">GeoLattice — Zero Global Creator Power</h3>
            <button id="btn-about-close">Close ✕</button>
          </div>
          <p class="muted" style="margin:6px 0;">
            Decentralized geospatial annotation app on Freenet (<code>freenet-stdlib 0.12.3</code>, <code>freenet-migrate 0.8.0</code>).
            Zero CDN, vendored Natural Earth 50m offline world basemap, BLAKE3-only PoW (<code>target_q8</code>), opt-in hybrid PQ EXIF encryption (<code>ML-KEM-768 + X25519 + XChaCha20-Poly1305</code>).
          </p>
          <div class="denylist-box note" style="margin:8px 0;">
            <strong>Zero Global Creator Power (Fora-inspired):</strong> There is <strong>no global admin key and no global creator denylist</strong>. Media safety is enforced per-layer by each Layer Owner &amp; delegated Safety Mods (<strong>physical media retirement</strong> + <strong>Presidio Epochs</strong> auto-quarantine/freeze), user-chosen <strong>Community Mod Overlays</strong> (redactions, notes, opt-in blocklists), and ownerless 72h <strong>PowSignal</strong> (<code>Deboost/Defend</code>). Releases support <strong>immutable burn-key containers</strong> &amp; 1-click mirrors.
          </div>
          <div class="mono" style="line-height:1.6;">
            License: LGPL-3.0-or-later<br/>
            Basemap: Natural Earth 50m (Public Domain / CC0, packed offline)<br/>
            WASM components: 13 active Freenet contracts + user-delegate v0.4.0<br/>
            Migration: Use <strong>Export Seed</strong> + <strong>Export Workspace</strong> before moving to an immutable burn-key release.
          </div>
        </div>
      </div>

      <div id="hidden-layers-modal" class="modal-backdrop">
        <div class="card modal-card" style="max-width:480px;">
          <div class="row">
            <h3 style="margin:0;">Locally Hidden Layers</h3>
            <button id="btn-hidden-layers-close">Close ✕</button>
          </div>
          <p class="muted" style="margin:4px 0 8px 0;">
            Hidden layers stay off your dropdown and are skipped by automatic LDI sync (zero wasted RPCs). This list is strictly local to your device/delegate and never affects other Freenet users.
          </p>
          <div class="row" style="margin-bottom:8px;">
            <button id="btn-modal-hide-demos" title="Hide all built-in example layers">Hide All Demos</button>
            <button id="btn-modal-unhide-all" class="primary" title="Restore all locally hidden layers">Restore All</button>
          </div>
          <div id="hidden-layers-list" style="display:flex;flex-direction:column;gap:6px;max-height:50dvh;overflow-y:auto;"></div>
        </div>
      </div>

      <aside id="sidebar" class="sidebar">
        <div class="sheet-header">
          <div>
            <div class="sheet-handle"></div>
            <strong style="font-size:12px;">GeoLattice Panel</strong>
          </div>
          <div style="display:flex;gap:6px;">
            <button id="btn-about-mobile" class="pill">About</button>
            <button id="btn-sheet-close">Close ✕</button>
          </div>
        </div>
        <div class="tabs">
          <button id="tab-btn-explore" class="active" data-tab="explore">Explore</button>
          <button id="tab-btn-mod" data-tab="mod">Mod / Safety</button>
          <button id="tab-btn-gov" data-tab="gov">Fork / Gov</button>
        </div>

        <!-- TAB 1: EXPLORE & DRAW -->
        <div id="tab-explore" class="tab-panel">
          <section class="card">
            <div class="section-title-row">
              <h3>Layer &amp; Discovery (LDI)</h3>
              ${helpIconHtml("ldi-discovery")}
            </div>
            <div class="row" style="margin-bottom:4px;">
              <div class="bucket-bar" id="ldi-bucket-bar" title="Filter layer dropdown by discovery bucket">
                <button data-bucket="All" class="active">All</button>
                <button data-bucket="Active">Active</button>
                <button data-bucket="Evergreen">Evergreen</button>
                <button data-bucket="New">New</button>
              </div>
            </div>
            <div id="layer-buckets-row" class="badge-list" style="margin-top:0;margin-bottom:6px;"></div>
            <div class="row">
              <button id="btn-freenet-discover-ldi" title="Discover layers & shards near the current map center, active layer, and Global tier">Discover Here (LDI)</button>
              <button id="btn-layer-still-valid" class="primary">✓ Still Valid</button>
            </div>
            <div class="row">
              <button id="btn-hide-active-layer" title="Hide the active layer locally (demos or Freenet layers)">Hide Layer</button>
              <button id="btn-hide-all-demos" title="Hide all 7 built-in example layers in one click">Hide Demos</button>
              <button id="btn-hidden-layers-open" title="Manage locally hidden layers">Hidden (0)</button>
            </div>
            <div class="tech-strip">
              <span id="wasm-status" class="pill warn">WASM: loading…</span>
              <span id="score-pill" class="pill">S: —</span>
              <span id="pow-pill" class="pill">PoW: —</span>
              <span id="cluster-pill" class="pill">Items: —</span>
            </div>
            <details class="collapsible-section" id="layer-signals-details" open>
              <summary>Community Signals &amp; Snapshot Export</summary>
              <div class="row">
                <button id="btn-signal-deboost">Deboost (72h PoW)</button>
                <button id="btn-signal-defend">Defend (72h PoW)</button>
                <button id="btn-export-snapshot" title="Download portable JSON snapshot">Export JSON</button>
              </div>
            </details>
            <div id="vitality-status" class="mono" style="margin-top:4px;">Completed layers stay discoverable via Evergreen PoW votes.</div>
          </section>

          <section class="card" style="margin-top:10px;">
            <div class="section-title-row">
              <h3>Add Feature (Point / Line / Polygon)</h3>
              ${helpIconHtml("feature-composer")}
            </div>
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
              <input type="number" id="draft-lat" step="0.0001" value="41.9029" title="Latitude" style="width:86px;background:#0f172a;color:var(--text);border:1px solid var(--panel-border);border-radius:6px;padding:3px 6px;font-size:11px;" />
              <input type="number" id="draft-lon" step="0.0001" value="12.4534" title="Longitude" style="width:86px;background:#0f172a;color:var(--text);border:1px solid var(--panel-border);border-radius:6px;padding:3px 6px;font-size:11px;" />
              <button type="button" id="btn-pan-to-draft" title="Center map viewport on these coordinates">⌖</button>
              <button id="btn-add-point" class="primary">Sign &amp; Add</button>
            </div>
            <details class="collapsible-section" id="composer-details" open>
              <summary><span>Category, Provenance, Tags, DAG &amp; Media</span>${helpIconHtml("provenance-dag")}</summary>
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
                <input type="file" id="new-point-media" accept="image/*,application/pdf,audio/*,video/*" style="font-size:11px;max-width:100%;" title="Optional photo, PDF, audio, or event video (Light ≤ 512 KiB · Heavy multi-chunk ≤ 32 MiB)" />
              </div>
              <div class="row" id="new-point-event-row" style="display:none;margin-top:2px;">
                <label style="display:flex;align-items:center;gap:5px;font-size:11px;">
                  <input type="checkbox" id="new-point-is-event" />
                  Event record (enables Heavy video ≤ 60 s / 32 MiB + CoverFrame)
                </label>
              </div>
              <div class="row" style="margin-top:2px;">
                <label style="display:flex;align-items:center;gap:5px;font-size:11px;">
                  <input type="checkbox" id="new-point-pq-exif" />
                  Attach PQ-encrypted EXIF envelope (ML-KEM-768 + X25519, photos)
                </label>
              </div>
              <div class="row" id="new-point-pq-recipient-row" style="display:none;margin-top:2px;">
                <input type="text" id="new-point-pq-recipient" placeholder="Optional recipient PQ bundle hex (blank = seal to self)" style="font-size:11px;" />
              </div>
            </details>
            <div id="draft-coord" class="mono" style="margin-top:4px;">41.9029, 12.4534 (click map, edit, or enable GPS)</div>
            <div id="pow-status" class="mono"></div>
          </section>

          <section class="card" style="margin-top:10px;">
            <div class="section-title-row">
              <h3>Feature Inspector &amp; Media Safety</h3>
              ${helpIconHtml("inspector")}
            </div>
            <div id="inspector" class="muted">Tap a point, line, or polygon on the map (or tap a cluster to expand).</div>
          </section>

          <section class="card" style="margin-top:10px;">
            <div class="section-title-row">
              <h3>Live Freenet P2P Sync &amp; Custody</h3>
              ${helpIconHtml("freenet-sync")}
            </div>
            <div id="freenet-identity-status" class="mono" style="margin-bottom:6px;">Identity: offline preview</div>
            <div class="row">
              <button id="btn-freenet-put-layer" class="primary">Publish Layer (PUT)</button>
              <button id="btn-freenet-register-del">Sync Delegate</button>
            </div>
            <details class="collapsible-section" id="freenet-advanced-details" open>
              <summary>Direct Contract GET, Identity Seed &amp; Workspace Backup</summary>
              <div class="row">
                <input type="text" id="freenet-contract-id" placeholder="Freenet ContractInstanceId to GET / Subscribe…" />
                <button id="btn-freenet-get-contract">GET</button>
              </div>
              <div class="row">
                <input type="text" id="freenet-seed-box" placeholder="64-hex backup seed (Export / Import)" />
                <button id="btn-freenet-export-seed" title="Export 32-byte Ed25519 seed from user-delegate for backup">Export Seed</button>
                <button id="btn-freenet-import-seed" title="Import 64-hex Ed25519 seed into user-delegate">Import</button>
              </div>
              <div class="row">
                <button id="btn-freenet-export-ws" title="Export workspace index JSON (for ImmutableRelease or device migration)">Export Workspace</button>
                <button id="btn-freenet-import-ws" title="Import workspace JSON (restores layer & bucket pointers)">Import Workspace</button>
                <input type="file" id="freenet-import-ws-file" accept=".json,application/json" style="display:none;" />
              </div>
            </details>
            <div id="freenet-sync-status" class="mono" style="margin-top:4px;">Offline preview — open via Freenet gateway (or ?node=...) for live P2P sync.</div>
          </section>

          <section class="card" style="margin-top:10px;">
            <div class="section-title-row">
              <h3>GPS Privacy (Opt-In)</h3>
              ${helpIconHtml("gps-privacy")}
            </div>
            <div class="row">
              <label style="display:flex;align-items:center;gap:5px;white-space:nowrap;">
                <input type="checkbox" id="gps-opt-in" />
                GPS
              </label>
              <select id="gps-mode" style="flex:1;">
                <option value="district_11km">${GPS_ROUNDING_SPECS.district_11km.label}</option>
                <option value="neighborhood_1km" selected>${GPS_ROUNDING_SPECS.neighborhood_1km.label}</option>
                <option value="block_100m">${GPS_ROUNDING_SPECS.block_100m.label}</option>
                <option value="exact">${GPS_ROUNDING_SPECS.exact.label}</option>
              </select>
            </div>
            <div id="gps-output" class="mono">GPS disabled — no navigator.geolocation requests made.</div>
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
              <input type="text" id="mod-target-point" placeholder="Target point_id (e.g. pt-vatican-01)" />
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
              <button id="btn-presidio-advance" class="primary">Advance Presidio Epoch</button>
              <button id="btn-raid-mode">Raid Mode (+2 bits)</button>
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
              <button id="btn-soft-fork">Soft Fork (ModFilter)</button>
              <button id="btn-hard-fork" class="primary">Hard Fork (capture tips)</button>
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
              <button id="btn-audit-contested">Simulate Contested Succession (35 norm / 17.5 adv)</button>
            </div>
          </details>
        </div>
      </aside>

      <footer class="timemachine">
        <strong style="white-space:nowrap;">Time Machine</strong>
        ${helpIconHtml("time-machine")}
        <button id="tm-play" title="Play timeline">▶</button>
        <input id="tm-slider" type="range" min="${DEMO_NOW_TS - 90 * DAY}" max="${Math.max(DEMO_NOW_TS, liveNowTs())}" step="${DAY}" value="${Math.max(DEMO_NOW_TS, liveNowTs())}" />
        <label style="white-space:nowrap;display:flex;align-items:center;gap:5px;">
          <input type="checkbox" id="tm-modfilter" checked />
          ModFilter
        </label>
        <span id="tm-label" class="mono" style="min-width:210px;text-align:right;"></span>
      </footer>
    </div>
  `;

  bindHelpPopovers(app);
  if (window.innerWidth <= 860) {
    for (const id of ["layer-signals-details", "composer-details", "freenet-advanced-details"]) {
      const el = document.getElementById(id) as HTMLDetailsElement | null;
      if (el) el.open = false;
    }
  }

  // Stamp exact WebContainer build number (`version.txt`) into topbar brand & About modal
  const brandTitleEl = document.getElementById("brand-title") as HTMLElement | null;
  const aboutTitleEl = document.getElementById("about-title") as HTMLElement | null;
  const applyBuildLabel = (ver: string): void => {
    const clean = ver.trim().replace(/^#/, "");
    const suffix = clean ? `#${clean}` : "#dev";
    if (brandTitleEl) brandTitleEl.textContent = `GeoLattice ${suffix}`;
    if (aboutTitleEl) aboutTitleEl.textContent = `GeoLattice ${suffix} — Zero Global Creator Power`;
  };
  applyBuildLabel("dev");
  void fetch("./version.txt", { cache: "no-store" })
    .then((r) => (r.ok ? r.text() : ""))
    .then((txt) => {
      const num = txt.trim();
      if (/^\d+$/.test(num)) applyBuildLabel(num);
    })
    .catch(() => {
      // keep #dev in offline local preview
    });

  const loaded = loadPersistedWorkspace(createInitialLayers);
  const layers: CivicLayer[] = loaded.layers;
  const hiddenLayerIds = new Set<string>(loaded.hiddenLayerIds);
  layers.forEach((l) => ensureLayerGovDefaults(l, DEMO_NOW_TS));
  let activeLayerIdx = loaded.activeLayerIdx;
  let activeBucketFilter: "All" | LdiBucket = "All";
  let cutoffTs = layers[activeLayerIdx]?.freenetLayerContractId ? liveNowTs() : DEMO_NOW_TS;
  let applyModFilter = true;
  let selectedPoint: CivicPoint | null = null;
  const initialCenter = layers[activeLayerIdx]?.center ?? { lat: 51.5074, lon: -0.1278 };
  let draftCoord: Coord = { ...initialCenter };
  let draftGeomKind: "Point" | "LineString" | "Polygon" = "Point";
  let draftVertices: Coord[] = [];
  let draftDirected = false;
  let mapInstance: OfflineVectorMap | null = null;
  let gpsState = createInitialGpsState();
  let wasm: GeoLatticeWasm | null = null;
  let freenetWs: FreenetWsClient | null = null;
  let ldiDiscoveryInFlight: Promise<{ discoveredCount: number; syncedPoints: number }> | null = null;
  const storageWritable = isLocalStorageWritable();
  const offlineSeedHex = getOrCreateOfflineSeedHex();
  const mediaPreviewCache = new Map<string, { url?: string; retired?: boolean; reason?: string; error?: string }>();
  const syncedBucketIds = new Set<string>();
  const heavyFetchInFlight = new Set<string>();
  let panSyncTimer: number | null = null;
  let persistDebounceTimer: number | null = null;
  let playTimer: number | null = null;
  let canarySeq = 1;
  const approvedDownloads = new Set<string>();
  const reports: PowReportRecord[] = [];

  const canvas = document.getElementById("map-canvas") as HTMLCanvasElement;
  const layerSelect = document.getElementById("layer-select") as HTMLSelectElement;
  const wasmStatus = document.getElementById("wasm-status") as HTMLElement;
  const nodeStatus = document.getElementById("node-status") as HTMLElement;
  const scorePill = document.getElementById("score-pill") as HTMLElement;
  const powPill = document.getElementById("pow-pill") as HTMLElement;
  const clusterPill = document.getElementById("cluster-pill") as HTMLElement;
  const inspector = document.getElementById("inspector") as HTMLElement;
  const denylistUnreachable = document.getElementById("denylist-unreachable") as HTMLInputElement;
  const gpsOptIn = document.getElementById("gps-opt-in") as HTMLInputElement;
  const gpsMode = document.getElementById("gps-mode") as HTMLSelectElement;
  const gpsOutput = document.getElementById("gps-output") as HTMLElement;
  const tmSlider = document.getElementById("tm-slider") as HTMLInputElement;
  const tmModFilter = document.getElementById("tm-modfilter") as HTMLInputElement;
  const tmLabel = document.getElementById("tm-label") as HTMLElement;
  const tmPlay = document.getElementById("tm-play") as HTMLButtonElement;
  const draftCoordEl = document.getElementById("draft-coord") as HTMLElement;
  const draftLatEl = document.getElementById("draft-lat") as HTMLInputElement;
  const draftLonEl = document.getElementById("draft-lon") as HTMLInputElement;
  const geomModeBar = document.getElementById("geom-mode-bar") as HTMLElement;
  const draftDirectedWrap = document.getElementById("draft-directed-wrap") as HTMLElement;
  const draftDirectedEl = document.getElementById("draft-directed") as HTMLInputElement;
  const draftMultiControls = document.getElementById("draft-multi-controls") as HTMLElement;
  const draftVerticesInfo = document.getElementById("draft-vertices-info") as HTMLElement;
  const newPointVocabEl = document.getElementById("new-point-vocab") as HTMLSelectElement;
  const newPointProvenanceEl = document.getElementById("new-point-provenance") as HTMLSelectElement;
  const newPointTagsEl = document.getElementById("new-point-tags") as HTMLInputElement;
  const newPointLinkParentEl = document.getElementById("new-point-link-parent") as HTMLInputElement;
  const newPointLinkLabelEl = document.getElementById("new-point-link-label") as HTMLElement;
  const newPointMediaEl = document.getElementById("new-point-media") as HTMLInputElement;
  const newPointEventRow = document.getElementById("new-point-event-row") as HTMLElement;
  const newPointIsEventEl = document.getElementById("new-point-is-event") as HTMLInputElement;
  const newPointPqExifEl = document.getElementById("new-point-pq-exif") as HTMLInputElement;
  const newPointPqRecipientRow = document.getElementById("new-point-pq-recipient-row") as HTMLElement;
  const newPointPqRecipientEl = document.getElementById("new-point-pq-recipient") as HTMLInputElement;
  const newTextEl = document.getElementById("new-text") as HTMLInputElement;
  const powStatusEl = document.getElementById("pow-status") as HTMLElement;
  const pqStatusEl = document.getElementById("pq-status") as HTMLElement;

  let pqSeedCache: { pk: string; seedHex: string } | null = null;
  async function resolveCurrentPqSeedHex(): Promise<string> {
    if (!wasm) throw new Error("WASM engine not loaded");
    if (freenetWs?.delegateReady && freenetWs.identityPublicKeyHex) {
      const pk = freenetWs.identityPublicKeyHex;
      if (pqSeedCache && pqSeedCache.pk === pk) {
        return pqSeedCache.seedHex;
      }
      const edSeed = await freenetWs.exportBackupSeedHex();
      const derived = wasm.blake3Hex(
        bytesToHex(new TextEncoder().encode(`geolattice:pq-exif-seed:v1:${edSeed}`))
      );
      pqSeedCache = { pk, seedHex: derived };
      return derived;
    }
    return wasm.blake3Hex(
      bytesToHex(new TextEncoder().encode(`geolattice:pq-exif-seed:v1:${offlineSeedHex}`))
    );
  }

  newPointPqExifEl.addEventListener("change", () => {
    newPointPqRecipientRow.style.display = newPointPqExifEl.checked ? "flex" : "none";
  });

  const modTargetPoint = document.getElementById("mod-target-point") as HTMLInputElement;
  const modAction = document.getElementById("mod-action") as HTMLSelectElement;
  const modMediaHash = document.getElementById("mod-media-hash") as HTMLInputElement;
  const modReason = document.getElementById("mod-reason") as HTMLInputElement;
  const modStatus = document.getElementById("mod-status") as HTMLElement;

  const reportTargetPoint = document.getElementById("report-target-point") as HTMLInputElement;
  const reportReason = document.getElementById("report-reason") as HTMLSelectElement;
  const reportStatus = document.getElementById("report-status") as HTMLElement;

  const forkName = document.getElementById("fork-name") as HTMLInputElement;
  const forkNoticesList = document.getElementById("fork-notices-list") as HTMLElement;
  const forkStatus = document.getElementById("fork-status") as HTMLElement;
  const canaryBadge = document.getElementById("canary-badge") as HTMLElement;
  const canaryStatusEl = document.getElementById("canary-status") as HTMLElement;
  const successionListEl = document.getElementById("succession-list") as HTMLElement;
  const successionStatusEl = document.getElementById("succession-status") as HTMLElement;
  const aboutModal = document.getElementById("about-modal") as HTMLElement;
  const hiddenLayersModal = document.getElementById("hidden-layers-modal") as HTMLElement;
  const hiddenLayersList = document.getElementById("hidden-layers-list") as HTMLElement;
  const btnHiddenLayersOpen = document.getElementById("btn-hidden-layers-open") as HTMLButtonElement;
  const newLayerModal = document.getElementById("new-layer-modal") as HTMLElement;
  const nlName = document.getElementById("nl-name") as HTMLInputElement;
  const nlDesc = document.getElementById("nl-desc") as HTMLInputElement;
  const nlWeight = document.getElementById("nl-weight") as HTMLSelectElement;
  const nlTier = document.getElementById("nl-tier") as HTMLSelectElement;
  const nlArea = document.getElementById("nl-area") as HTMLInputElement;
  const nlTargetPreview = document.getElementById("nl-target-preview") as HTMLElement;
  const nlLat = document.getElementById("nl-lat") as HTMLInputElement;
  const nlLon = document.getElementById("nl-lon") as HTMLInputElement;
  const nlCenterPreview = document.getElementById("nl-center-preview") as HTMLElement;
  const nlStatus = document.getElementById("nl-status") as HTMLElement;

  const sidebar = document.getElementById("sidebar") as HTMLElement;
  const btnPanelToggle = document.getElementById("btn-panel-toggle") as HTMLButtonElement | null;
  const btnFavLayer = document.getElementById("btn-fav-layer") as HTMLButtonElement;
  const layerBucketsRow = document.getElementById("layer-buckets-row") as HTMLElement;
  const vitalityStatus = document.getElementById("vitality-status") as HTMLElement;
  const overlayRedactPhrase = document.getElementById("overlay-redact-phrase") as HTMLInputElement;
  const overlayNoteText = document.getElementById("overlay-note-text") as HTMLInputElement;
  const overlayStatus = document.getElementById("overlay-status") as HTMLElement;
  const presidioBadge = document.getElementById("presidio-badge") as HTMLElement;
  const presidioStatus = document.getElementById("presidio-status") as HTMLElement;
  const safetyModPkInput = document.getElementById("safety-mod-pk") as HTMLInputElement;
  const safetyModList = document.getElementById("safety-mod-list") as HTMLElement;
  const safetyModStatus = document.getElementById("safety-mod-status") as HTMLElement;
  const freenetContractIdInput = document.getElementById("freenet-contract-id") as HTMLInputElement;
  const freenetSyncStatus = document.getElementById("freenet-sync-status") as HTMLElement;
  const freenetIdentityStatus = document.getElementById("freenet-identity-status") as HTMLElement;
  const freenetSeedBox = document.getElementById("freenet-seed-box") as HTMLInputElement;
  const freenetImportWsFile = document.getElementById("freenet-import-ws-file") as HTMLInputElement;

  function buildDraftGeometry(): PointGeometry {
    if (draftGeomKind === "LineString") {
      return {
        kind: "LineString",
        vertices: draftVertices.map((v) => ({ ...v })),
        directed: draftDirected,
      };
    }
    if (draftGeomKind === "Polygon") {
      return {
        kind: "Polygon",
        outer: draftVertices.map((v) => ({ ...v })),
      };
    }
    return { kind: "Point", coord: { ...draftCoord } };
  }

  function updateDraftGeometryUi(): void {
    geomModeBar.querySelectorAll<HTMLButtonElement>("button[data-geom]").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.geom === draftGeomKind);
    });
    const isMulti = draftGeomKind !== "Point";
    draftMultiControls.style.display = isMulti ? "block" : "none";
    draftDirectedWrap.style.display = draftGeomKind === "LineString" ? "flex" : "none";
    if (draftGeomKind === "LineString") {
      draftVerticesInfo.textContent = `${draftVertices.length} vertex(es) (min 2)${draftDirected ? " · directed →" : ""} — click map or + Vertex`;
    } else if (draftGeomKind === "Polygon") {
      draftVerticesInfo.textContent = `${draftVertices.length} vertex(es) (min 3, auto-closed) — click map or + Vertex`;
    }
    if (mapInstance) {
      if (draftGeomKind === "Point") {
        mapInstance.setDraftGeometry({ kind: "Point", coord: { ...draftCoord } });
      } else if (draftVertices.length > 0) {
        mapInstance.setDraftGeometry(buildDraftGeometry());
      } else {
        mapInstance.setDraftGeometry({ kind: "Point", coord: { ...draftCoord } });
      }
    }
  }

  function setDraftCoord(c: Coord): void {
    draftCoord = { lat: Number(c.lat.toFixed(6)), lon: Number(c.lon.toFixed(6)) };
    draftLatEl.value = draftCoord.lat.toFixed(4);
    draftLonEl.value = draftCoord.lon.toFixed(4);
    draftCoordEl.textContent = `${draftCoord.lat.toFixed(4)}, ${draftCoord.lon.toFixed(4)}`;
    updateDraftGeometryUi();
  }
  setDraftCoord(draftCoord);
  draftLatEl.addEventListener("change", () => {
    const lat = Number(draftLatEl.value);
    if (Number.isFinite(lat) && lat >= -90 && lat <= 90) {
      draftCoord.lat = lat;
      draftCoordEl.textContent = `${draftCoord.lat.toFixed(4)}, ${draftCoord.lon.toFixed(4)}`;
      updateDraftGeometryUi();
    }
  });
  draftLonEl.addEventListener("change", () => {
    const lon = Number(draftLonEl.value);
    if (Number.isFinite(lon) && lon >= -180 && lon <= 180) {
      draftCoord.lon = lon;
      draftCoordEl.textContent = `${draftCoord.lat.toFixed(4)}, ${draftCoord.lon.toFixed(4)}`;
      updateDraftGeometryUi();
    }
  });

  geomModeBar.querySelectorAll<HTMLButtonElement>("button[data-geom]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const next = btn.dataset.geom as "Point" | "LineString" | "Polygon";
      if (next !== "Point" && next !== "LineString" && next !== "Polygon") return;
      draftGeomKind = next;
      updateDraftGeometryUi();
    });
  });
  draftDirectedEl.addEventListener("change", () => {
    draftDirected = draftDirectedEl.checked;
    updateDraftGeometryUi();
  });
  document.getElementById("btn-draft-add-vertex")?.addEventListener("click", () => {
    if (draftVertices.length >= 256) {
      powStatusEl.textContent = "Maximum 256 vertices reached.";
      return;
    }
    const lat = Number(draftLatEl.value);
    const lon = Number(draftLonEl.value);
    const v: Coord =
      Number.isFinite(lat) && Number.isFinite(lon) && lat >= -90 && lat <= 90 && lon >= -180 && lon <= 180
        ? { lat: Number(lat.toFixed(6)), lon: Number(lon.toFixed(6)) }
        : { ...draftCoord };
    draftCoord = v;
    draftVertices.push({ ...v });
    updateDraftGeometryUi();
  });
  document.getElementById("btn-draft-undo")?.addEventListener("click", () => {
    draftVertices.pop();
    updateDraftGeometryUi();
  });
  document.getElementById("btn-pan-to-draft")?.addEventListener("click", () => {
    const lat = Number(draftLatEl.value);
    const lon = Number(draftLonEl.value);
    if (Number.isFinite(lat) && Number.isFinite(lon) && lat >= -90 && lat <= 90 && lon >= -180 && lon <= 180) {
      setDraftCoord({ lat, lon });
      mapInstance?.setViewport({ centerLat: lat, centerLon: lon, zoom: 11 });
    }
  });
  document.getElementById("btn-draft-clear")?.addEventListener("click", () => {
    draftVertices = [];
    updateDraftGeometryUi();
  });

  function updatePersistenceNotice(): void {
    if (freenetWs?.delegateReady) {
      nlStatus.textContent = "Persisted in Freenet user-delegate v0.4 across page reloads.";
    } else if (storageWritable) {
      nlStatus.textContent = "Offline preview: persisted in local browser storage.";
    } else {
      nlStatus.textContent = "Session-only preview (sandboxed origin without active delegate).";
    }
  }
  updatePersistenceNotice();

  function isValidCivicLayer(x: unknown): x is CivicLayer {
    if (!x || typeof x !== "object") return false;
    const o = x as Record<string, unknown>;
    return (
      typeof o.layerId === "string" &&
      typeof o.name === "string" &&
      (o.weightClass === "Light" || o.weightClass === "Heavy") &&
      typeof o.ldiTier === "number" &&
      typeof o.areaKm2 === "number" &&
      typeof o.pointPowFloorQ8 === "number" &&
      typeof o.ownerPk === "string" &&
      Array.isArray(o.points) &&
      Array.isArray(o.modEvents)
    );
  }

  const DEFAULT_DEMO_LAYER_IDS = new Set(createInitialLayers().map((l) => l.layerId));

  function buildCompactWorkspacePayload(compactForDelegate = true): {
    version: 2;
    activeLayerIdx: number;
    activeLayerId: string | null;
    lastSelectedPointId: string | null;
    hiddenLayerIds: string[];
    layers: CivicLayer[];
  } {
    // Strip `freenet-p2p` points for bucket-backed layers AND skip unmodified static demo layers
    // in the 128 KiB delegate slot so workspace storage stays tiny (<3 KB even with many layers!).
    const compactLayers: CivicLayer[] = [];
    for (const l of layers) {
      const isDefaultDemo = DEFAULT_DEMO_LAYER_IDS.has(l.layerId);
      const isUnmodifiedDemo =
        compactForDelegate &&
        isDefaultDemo &&
        !l.freenetLayerContractId &&
        !l.favorite &&
        !l.raidPowEpoch &&
        (l.modEvents?.length ?? 0) <= 1 &&
        (l.overlayNotes?.length ?? 0) === 0 &&
        (l.overlayRedactions?.length ?? 0) === 0 &&
        !l.points.some((p) => p.tags.includes("offline-preview") || p.tags.includes("freenet-p2p"));
      if (isUnmodifiedDemo) continue;

      const hasLiveBuckets =
        Boolean(l.freenetBucketContractId) ||
        (l.freenetBuckets && Object.keys(l.freenetBuckets).length > 0);
      const { freenetBucketPointCounts: _omitCounts, ...rest } = l;
      const stripHeaders = (pts: CivicPoint[]): CivicPoint[] =>
        pts.map(({ headerCborHex: _h, ...p }) => p);
      if (compactForDelegate && l.freenetLayerContractId) {
        // Scalability: omit on-chain reconstructible caches (`freenetBuckets` when ShardManifest exists,
        // `modEvents`/overlays when ModFilter exists, derivable `freenetMediaContracts`, `forkNotices`,
        // `successions`, `weightedAckBundles`, and `safetyMods`) from the 128 KiB delegate slot so 100+ published layers fit!
        const pqEntries = rest.pqExifEnvelopes ? Object.entries(rest.pqExifEnvelopes) : [];
        const compactPqEnvelopes =
          pqEntries.length > 6 ? Object.fromEntries(pqEntries.slice(-6)) : rest.pqExifEnvelopes;
        compactLayers.push({
          ...rest,
          points: stripHeaders(
            hasLiveBuckets ? rest.points.filter((p) => !p.tags.includes("freenet-p2p")) : rest.points
          ),
          freenetBuckets: rest.freenetShardManifestContractId ? {} : rest.freenetBuckets,
          freenetTileIndices: rest.freenetShardManifestContractId ? {} : rest.freenetTileIndices,
          freenetMediaContracts: {},
          safetyMods: [],
          forkNotices: [],
          successions: [],
          weightedAckBundles: undefined,
          pqExifEnvelopes: compactPqEnvelopes,
          modEvents: rest.freenetModFilterContractId ? [] : rest.modEvents,
          overlayNotes: rest.freenetModFilterContractId ? [] : rest.overlayNotes,
          overlayRedactions: rest.freenetModFilterContractId ? [] : rest.overlayRedactions,
        });
      } else {
        compactLayers.push(
          hasLiveBuckets
            ? { ...rest, points: stripHeaders(rest.points.filter((p) => !p.tags.includes("freenet-p2p"))) }
            : { ...rest, points: stripHeaders(rest.points) }
        );
      }
    }
    return {
      version: 2,
      activeLayerIdx: Math.max(-1, Math.min(layers.length - 1, activeLayerIdx)),
      activeLayerId: layers[activeLayerIdx]?.layerId ?? null,
      lastSelectedPointId: selectedPoint?.pointId ?? null,
      hiddenLayerIds: Array.from(hiddenLayerIds),
      layers: compactLayers,
    };
  }

  async function persistWorkspace(): Promise<void> {
    if (persistDebounceTimer !== null) {
      window.clearTimeout(persistDebounceTimer);
      persistDebounceTimer = null;
    }
    if (freenetWs?.delegateReady) {
      try {
        await freenetWs.saveWorkspaceToDelegate(buildCompactWorkspacePayload());
      } catch (err) {
        freenetSyncStatus.textContent = `Delegate persistence warning: ${(err as Error).message}`;
      }
      return;
    }
    if (storageWritable) {
      savePersistedWorkspace(layers, activeLayerIdx, Array.from(hiddenLayerIds));
    }
  }

  /** Debounced persistence for frequent non-critical UI actions (avoids spamming delegate writes). */
  function schedulePersistWorkspace(): void {
    if (persistDebounceTimer !== null) {
      window.clearTimeout(persistDebounceTimer);
    }
    persistDebounceTimer = window.setTimeout(() => {
      persistDebounceTimer = null;
      void persistWorkspace();
    }, 250);
  }

  /**
   * Authoritative node reconciliation for a single SpatialBucketContract:
   * - PRUNES any `freenet-p2p` point belonging to `bucketContractId` that the node evicted (e.g. >360 cap).
   * - Adds/updates every authoritative point returned by the live Freenet node.
   */
  function reconcileBucketPointsOnLayer(
    layer: CivicLayer,
    bucketContractId: string,
    authoritativePoints: CivicPoint[]
  ): { total: number; added: number; pruned: number } {
    const incomingById = new Map(authoritativePoints.map((p) => [p.pointId, p]));
    const existingIds = new Set<string>();
    let pruned = 0;
    layer.points = layer.points.filter((p) => {
      const ownedByThisBucket =
        p.freenetBucketContractId === bucketContractId ||
        (!p.freenetBucketContractId &&
          p.tags.includes("freenet-p2p") &&
          layer.freenetBucketContractId === bucketContractId);
      if (ownedByThisBucket && !incomingById.has(p.pointId)) {
        pruned += 1;
        return false;
      }
      if (incomingById.has(p.pointId)) {
        existingIds.add(p.pointId);
      }
      return true;
    });

    let added = 0;
    for (const pt of authoritativePoints) {
      if (!existingIds.has(pt.pointId)) {
        layer.points.push(pt);
        added += 1;
      }
    }
    return { total: authoritativePoints.length, added, pruned };
  }

  function mergePointsIntoLayer(layer: CivicLayer, incoming: CivicPoint[]): number {
    const existingIds = new Set(layer.points.map((p) => p.pointId));
    let added = 0;
    for (const pt of incoming) {
      if (!existingIds.has(pt.pointId)) {
        layer.points.push(pt);
        existingIds.add(pt.pointId);
        added += 1;
      }
    }
    return added;
  }

  function getLayerBucketEntries(
    layer: CivicLayer,
    viewportOnly = false
  ): Array<{ shardKey: string; contractId: string; cell?: string; epoch?: number }> {
    const out: Array<{ shardKey: string; contractId: string; cell?: string; epoch?: number }> = [];
    const seenIds = new Set<string>();
    const entries = layer.freenetBuckets ? Object.entries(layer.freenetBuckets) : [];
    const useViewportFilter = viewportOnly && Boolean(wasm) && entries.length > 8;
    const bounds = useViewportFilter ? map.getVisibleBounds(0.35) : null;

    for (const [shardKey, b] of entries) {
      if (!b?.contractId || seenIds.has(b.contractId)) continue;
      if (useViewportFilter && bounds && wasm && b.cell) {
        try {
          const c = wasm.decodePointCellCenter(b.cell);
          if (
            c.lat < bounds.minLat ||
            c.lat > bounds.maxLat ||
            c.lon < bounds.minLon ||
            c.lon > bounds.maxLon
          ) {
            continue;
          }
        } catch {
          // keep shard if cell decode fails
        }
      }
      seenIds.add(b.contractId);
      out.push({ shardKey, contractId: b.contractId, cell: b.cell, epoch: b.epoch });
    }
    if (out.length === 0 && entries.length > 0) {
      const [shardKey, b] = entries[0];
      if (b?.contractId) {
        seenIds.add(b.contractId);
        out.push({ shardKey, contractId: b.contractId, cell: b.cell, epoch: b.epoch });
      }
    }
    if (layer.freenetBucketContractId && !seenIds.has(layer.freenetBucketContractId)) {
      out.push({ shardKey: "primary", contractId: layer.freenetBucketContractId });
    }
    return out;
  }

  function getLayerBucketIds(layer: CivicLayer): string[] {
    return getLayerBucketEntries(layer, false).map((e) => e.contractId);
  }

  function mergeLayerSuccessions(
    layer: CivicLayer,
    incoming: SuccessionProposalItem[]
  ): void {
    const byClaim = new Map<string, SuccessionProposalItem>();
    for (const ex of layer.successions ?? []) {
      byClaim.set(ex.claimId, { ...ex, ackPks: [...ex.ackPks] });
    }
    for (const s of incoming) {
      const prev = byClaim.get(s.claimId);
      if (!prev) {
        byClaim.set(s.claimId, { ...s, ackPks: [...s.ackPks] });
      } else {
        const mergedAcks = Array.from(new Set([...prev.ackPks, ...s.ackPks]));
        byClaim.set(s.claimId, {
          ...prev,
          ...s,
          source: prev.source === "layer" || s.source === "layer" ? "layer" : "signal",
          ackPks: mergedAcks,
          ackCount: Math.max(prev.ackCount, s.ackCount, mergedAcks.length),
          totalWeight: s.totalWeight ?? prev.totalWeight,
          prevOwnerPk: s.prevOwnerPk ?? prev.prevOwnerPk,
        });
      }
    }
    layer.successions = Array.from(byClaim.values());
  }

  async function syncAllLayerContractsFromNode(
    layer: CivicLayer,
    viewportOnly = false,
    includeJoinNotices = true
  ): Promise<number> {
    if (!freenetWs?.connected) return 0;
    let totalLivePts = 0;

    // 1. Sync LayerContract v0.2 (OwnerCanary liveness proof + live RaidPowEpoch + finalized Successions!)
    if (layer.freenetLayerContractId) {
      try {
        const lr = await freenetWs.getAndDecodeContract(layer.freenetLayerContractId);
        if (lr.decodedLayerCanaries && lr.decodedLayerCanaries.length > 0) {
          const latest = lr.decodedLayerCanaries.reduce((a, b) => (b.seq > a.seq ? b : a));
          layer.ownerCanarySeq = Math.max(layer.ownerCanarySeq ?? 0, latest.seq);
          layer.ownerCanaryTs = Math.max(layer.ownerCanaryTs, latest.declared_ts);
        }
        if (lr.decodedLayerRaid && lr.decodedLayerRaid.pow_epoch >= (layer.raidPowEpoch ?? 0)) {
          layer.raidPowEpoch = lr.decodedLayerRaid.pow_epoch;
          layer.pointPowFloorQ8 = Math.max(
            layer.pointPowFloorQ8,
            lr.decodedLayerRaid.elevated_point_pow_q8
          );
        }
        if (lr.decodedLayerPresidioEpoch && lr.decodedLayerPresidioEpoch > (layer.presidio?.epoch ?? 1)) {
          ensureLayerGovDefaults(layer, liveNowTs());
          layer.presidio!.epoch = lr.decodedLayerPresidioEpoch;
          layer.presidio!.mediaInEpoch = 0;
        }
        if (lr.decodedLayerSafetyMods) {
          layer.safetyMods = lr.decodedLayerSafetyMods.map((d) => ({
            delegationId: d.delegation_id_hex,
            ownerPk: d.owner_pk_hex,
            modPk: d.mod_pk_hex,
            delegatedSeq: d.delegated_seq,
            revoked: d.revoked,
            delegationCborHex: d.delegation_cbor_hex,
          }));
        }
        if (lr.decodedLayerSuccessions && lr.decodedLayerSuccessions.length > 0) {
          mergeLayerSuccessions(layer, lr.decodedLayerSuccessions);
        }
      } catch {
        // ignore transient GET error
      }

      // 1b. Multi-user discovery: fetch ALL public geographic shards registered in ShardManifestContract v0.2!
      try {
        const manifest = await freenetWs.discoverShardsFromManifest(layer);
        layer.freenetShardManifestContractId = manifest.manifestContractId;
        layer.freenetShardManifestKeyHex = manifest.manifestKeyHex;
        layer.freenetBuckets = { ...(layer.freenetBuckets ?? {}), ...manifest.buckets };
        const firstBucket = Object.values(manifest.buckets)[0];
        if (firstBucket && !layer.freenetBucketContractId) {
          layer.freenetBucketContractId = firstBucket.contractId;
          layer.freenetBucketKeyHex = firstBucket.keyHex;
        }
      } catch {
        // manifest may not exist yet if no points have been published to this layer
      }

      // 1c. Multi-user ModFilter auto-discovery: derive Owner's ModFilterContract(layerId, ownerPk)
      //     -> retrieves real human-readable Layer Title/Description (LAYER_META) + Hide/Unhide/ModNotes!
      try {
        const mf = await freenetWs.discoverOwnerModFilter(layer);
        layer.freenetModFilterContractId = mf.contractId;
        layer.freenetModFilterKeyHex = mf.keyHex;
        if (mf.layerMeta) {
          layer.name = mf.layerMeta.name;
          if (mf.layerMeta.description) {
            layer.description = mf.layerMeta.description;
          }
        }
        const existingRevs = new Set(layer.modEvents.map((e) => e.rev));
        for (const ev of mf.events) {
          if (!existingRevs.has(ev.rev)) {
            layer.modEvents.push({
              rev: ev.rev,
              declaredTs: ev.declared_ts,
              authorityPk: layer.ownerPk,
              targetPointId: ev.target_point_id,
              targetMediaHash: ev.target_media_hash ?? undefined,
              action: ev.action,
              reason: `on-chain ModFilter rev=${ev.rev}`,
            });
          }
        }
        if (mf.permanentIllegalHashes.length > 0) {
          layer.retiredMediaHashes = Array.from(
            new Set([...(layer.retiredMediaHashes ?? []), ...mf.permanentIllegalHashes])
          );
        }
        if (mf.overlayNotes.length > 0) {
          layer.overlayNotes = layer.overlayNotes ?? [];
          for (const n of mf.overlayNotes) {
            const exists = layer.overlayNotes.some(
              (x) => x.pointId === n.target_point_id && x.note === n.note
            );
            if (!exists) {
              layer.overlayNotes.push({
                pointId: n.target_point_id,
                note: n.note,
                actor: `pk:${n.actor_pk_hex.slice(0, 8)}`,
              });
            }
          }
        }
        if (mf.overlayRedactions.length > 0) {
          layer.overlayRedactions = layer.overlayRedactions ?? [];
          for (const r of mf.overlayRedactions) {
            const existing = layer.overlayRedactions.find((x) => x.pointId === r.target_point_id);
            if (existing) {
              existing.phrases = Array.from(new Set([...existing.phrases, ...r.phrases]));
            } else {
              layer.overlayRedactions.push({
                pointId: r.target_point_id,
                phrases: [...r.phrases],
              });
            }
          }
        }
      } catch {
        // owner may not have published ModFilterContract yet
      }

      // 1d. Multi-user SignalContract discovery (live PoW Reports / Countersigns / Disputes / AbandonAcks)
      let liveCountersigns: Record<string, number> = {};
      let liveDisputes: Record<string, number> = {};
      try {
        const sigs = await freenetWs.discoverLayerSignals(layer);
        layer.freenetSignalContractId = sigs.contractId;
        layer.freenetSignalKeyHex = sigs.keyHex;
        liveCountersigns = sigs.countersignCounts;
        liveDisputes = sigs.disputeCounts;
        if (sigs.successions.length > 0) {
          mergeLayerSuccessions(layer, sigs.successions);
        }
        for (const r of sigs.reports) {
          const already = reports.some(
            (x) => x.targetPointId === r.target_id_hex && x.challengeHex === r.signal_id_hex
          );
          if (!already) {
            reports.push({
              targetPointId: r.target_id_hex,
              reasonCode: r.reason_code,
              reasonLabel: `On-chain Report (code ${r.reason_code})`,
              challengeHex: r.signal_id_hex,
              targetQ8: 14 * 256,
              nonce: r.seq,
              attempts: 1,
              elapsedMs: 0,
              verified: true,
            });
          }
        }
      } catch {
        // no SignalContract published for this layer yet
      }

      // 1e. Multi-user JoinContract discovery (live ForkNotices announcing Hard Forks of this layer!)
      //     Gated by `includeJoinNotices` so bulk LDI sweeps skip O(N) missing JoinContract timeouts.
      if (includeJoinNotices) {
        try {
          const joined = await freenetWs.discoverForkNotices(layer);
          layer.freenetJoinContractId = joined.joinContractId;
          layer.freenetJoinKeyHex = joined.joinKeyHex;
          layer.forkNotices = joined.forkNotices;
        } catch {
          // no JoinContract ForkNotices published for this layer yet
        }
      }

      // 2. Sync per-cell shards: Heavy layers sync compact TileIndexContracts (lazy PointHeavy on tap);
      //    Light layers sync SpatialBucketContracts with authoritative pruning.
      layer.freenetBucketPointCounts = layer.freenetBucketPointCounts ?? {};
      if (layer.weightClass === "Heavy") {
        layer.freenetTileIndices = layer.freenetTileIndices ?? {};
        for (const entry of getLayerBucketEntries(layer, viewportOnly)) {
          if (!entry.cell) continue;
          const shardEpoch = entry.epoch ?? 0;
          try {
            const tile = await freenetWs.discoverTileIndexPoints(
              layer,
              entry.cell,
              shardEpoch,
              layer.pointPowFloorQ8
            );
            layer.freenetTileIndices[entry.shardKey] = {
              contractId: tile.tileContractId,
              keyHex: tile.tileKeyHex,
              cell: entry.cell,
              epoch: shardEpoch,
            };
            // Merge lightweight TilePointSummary pins without overwriting already-loaded full PointHeavy records
            const existingById = new Map(layer.points.map((p) => [p.pointId, p]));
            for (const pin of tile.points) {
              const ex = existingById.get(pin.pointId);
              if (!ex) {
                layer.points.push(pin);
              } else if (!ex.heavyBodyLoaded) {
                Object.assign(ex, pin);
              }
            }
            layer.freenetBucketPointCounts[entry.shardKey] = tile.points.length;
            syncedBucketIds.add(tile.tileContractId);
            totalLivePts += tile.points.length;
          } catch {
            // tile index shard may not exist yet
          }
        }
      } else {
        for (const entry of getLayerBucketEntries(layer, viewportOnly)) {
          try {
            const res = await freenetWs.getAndDecodeContract(
              entry.contractId,
              layer.freenetMediaContracts,
              true,
              layer.pqExifEnvelopes
            );
            if (res.decodedBucketPoints !== null) {
              reconcileBucketPointsOnLayer(layer, entry.contractId, res.decodedBucketPoints);
              layer.freenetBucketPointCounts[entry.shardKey] = res.decodedBucketPoints.length;
              syncedBucketIds.add(entry.contractId);
              totalLivePts += res.decodedBucketPoints.length;
            }
          } catch {
            // bucket may not be reachable yet
          }
        }
      }

      // Apply live SignalContract Countersign/Dispute counts onto synced points!
      for (const pt of layer.points) {
        if (liveCountersigns[pt.pointId] !== undefined) {
          pt.countersigns = Math.max(pt.countersigns, liveCountersigns[pt.pointId]);
        }
        if (liveDisputes[pt.pointId] !== undefined) {
          pt.disputes = Math.max(pt.disputes, liveDisputes[pt.pointId]);
        }
      }
      return totalLivePts;
    }

    // Fallback bucket sync if layer has buckets without freenetLayerContractId
    layer.freenetBucketPointCounts = layer.freenetBucketPointCounts ?? {};
    for (const entry of getLayerBucketEntries(layer, viewportOnly)) {
      try {
        const res = await freenetWs.getAndDecodeContract(entry.contractId, layer.freenetMediaContracts);
        if (res.decodedBucketPoints !== null) {
          reconcileBucketPointsOnLayer(layer, entry.contractId, res.decodedBucketPoints);
          layer.freenetBucketPointCounts[entry.shardKey] = res.decodedBucketPoints.length;
          syncedBucketIds.add(entry.contractId);
          totalLivePts += res.decodedBucketPoints.length;
        }
      } catch {
        // bucket may not be reachable yet
      }
    }

    return totalLivePts;
  }

  function setSheetOpen(open: boolean): void {
    sidebar.classList.toggle("open", open);
    if (btnPanelToggle) {
      btnPanelToggle.textContent = open ? "✕ Map" : "☰ Panel";
    }
  }
  btnPanelToggle?.addEventListener("click", () => setSheetOpen(!sidebar.classList.contains("open")));
  document.getElementById("btn-sheet-close")?.addEventListener("click", () => setSheetOpen(false));
  document.getElementById("btn-about-mobile")?.addEventListener("click", () => {
    aboutModal.style.display = "flex";
  });

  document.getElementById("btn-about-open")?.addEventListener("click", () => {
    aboutModal.style.display = "flex";
  });
  document.getElementById("btn-about-close")?.addEventListener("click", () => {
    aboutModal.style.display = "none";
  });

  function updateNewLayerTargetPreview(): void {
    if (!wasm) return;
    const area = Math.max(1, Number(nlArea.value) || 1);
    const tier = Number(nlTier.value) as 0 | 1 | 2 | 3;
    const t = wasm.layerTargetQ8(area * 100, tier);
    nlTargetPreview.textContent = `Network genesis: ${t.bits.toFixed(2)} bits`;
  }

  nlArea.addEventListener("input", updateNewLayerTargetPreview);
  nlTier.addEventListener("change", updateNewLayerTargetPreview);

  document.getElementById("btn-new-layer-open")?.addEventListener("click", () => {
    const vp = map.getViewport();
    nlLat.value = vp.centerLat.toFixed(4);
    nlLon.value = vp.centerLon.toFixed(4);
    nlCenterPreview.textContent = `(viewport)`;
    updateNewLayerTargetPreview();
    updatePersistenceNotice();
    newLayerModal.style.display = "flex";
    nlName.focus();
  });
  document.getElementById("btn-new-layer-close")?.addEventListener("click", () => {
    newLayerModal.style.display = "none";
  });

  document.getElementById("btn-reset-demo")?.addEventListener("click", () => {
    clearPersistedWorkspace();
    syncedBucketIds.clear();
    reports.length = 0;
    hiddenLayerIds.clear();
    const fresh = createInitialLayers();
    layers.splice(0, layers.length, ...fresh);
    activeLayerIdx = 0;
    void persistWorkspace();
    rebuildLayerDropdown();
    renderInspector(null);
    centerOnActiveLayer();
    refreshLayerView();
    newLayerModal.style.display = "none";
  });

  document.getElementById("btn-new-layer-create")?.addEventListener("click", async () => {
    if (!wasm) return;
    const vp = map.getViewport();
    const parsedLat = Number(nlLat.value);
    const parsedLon = Number(nlLon.value);
    const layerCenter: Coord = {
      lat: Number.isFinite(parsedLat) && parsedLat >= -90 && parsedLat <= 90 ? parsedLat : vp.centerLat,
      lon: Number.isFinite(parsedLon) && parsedLon >= -180 && parsedLon <= 180 ? parsedLon : vp.centerLon,
    };
    nlStatus.textContent = "Solving BLAKE3 genesis PoW…";
    try {
      const res = await createNewLayer(
        {
          name: nlName.value,
          description: nlDesc.value,
          weightClass: nlWeight.value as "Light" | "Heavy",
          ldiTier: Number(nlTier.value) as 0 | 1 | 2 | 3,
          areaKm2: Number(nlArea.value) || 25,
          center: layerCenter,
          nowTs: cutoffTs,
        },
        wasm,
        (checked) => {
          nlStatus.textContent = `Genesis PoW: ${checked} hashes checked…`;
        }
      );
      layers.push(res.layer);
      activeLayerIdx = layers.length - 1;
      await persistWorkspace();
      rebuildLayerDropdown();
      renderInspector(null);
      centerOnActiveLayer();
      refreshLayerView();
      nlName.value = "";
      nlDesc.value = "";
      nlStatus.textContent = `Layer created (${res.layer.layerId.slice(0, 12)}…) in ${res.elapsedMs} ms · network target ${res.frozenNetworkTargetBits.toFixed(2)} bits`;
      newLayerModal.style.display = "none";
    } catch (err) {
      nlStatus.textContent = `Error: ${(err as Error).message}`;
    }
  });

  // Sidebar tab switching
  const tabBtns = Array.from(document.querySelectorAll<HTMLButtonElement>(".tabs button"));
  const tabPanels = Array.from(document.querySelectorAll<HTMLElement>(".tab-panel"));
  for (const btn of tabBtns) {
    btn.addEventListener("click", () => {
      const target = btn.dataset.tab;
      tabBtns.forEach((b) => b.classList.toggle("active", b === btn));
      tabPanels.forEach((p) => p.classList.toggle("hidden", p.id !== `tab-${target}`));
    });
  }

  const bucketBtns = Array.from(document.querySelectorAll<HTMLButtonElement>("#ldi-bucket-bar button"));
  for (const b of bucketBtns) {
    b.addEventListener("click", () => {
      activeBucketFilter = (b.dataset.bucket as "All" | LdiBucket) ?? "All";
      bucketBtns.forEach((btn) => btn.classList.toggle("active", btn === b));
      rebuildLayerDropdown();
    });
  }

  function ensureActiveLayerVisible(): void {
    const cur = layers[activeLayerIdx];
    if (cur && !hiddenLayerIds.has(cur.layerId)) return;
    const firstVisible = layers.findIndex((l) => !hiddenLayerIds.has(l.layerId));
    activeLayerIdx = firstVisible; // -1 when all layers are hidden
  }

  function renderHiddenLayersModal(): void {
    const hiddenEntries = Array.from(hiddenLayerIds).map((id) => {
      const found = layers.find((l) => l.layerId === id);
      const isDemo = DEFAULT_DEMO_LAYER_IDS.has(id);
      return {
        layerId: id,
        name: found?.name ?? `Hidden Layer ${id.slice(0, 12)}…`,
        badge: found?.freenetLayerContractId ? "Freenet" : isDemo ? "Demo" : "Local",
      };
    });
    btnHiddenLayersOpen.textContent = `Hidden (${hiddenEntries.length})`;
    if (hiddenEntries.length === 0) {
      hiddenLayersList.innerHTML = `<div class="muted">No locally hidden layers.</div>`;
      return;
    }
    hiddenLayersList.innerHTML = hiddenEntries
      .map(
        (h) => `<div class="row" style="padding:6px 8px;border:1px solid var(--panel-border);border-radius:6px;background:rgba(30,41,59,0.55);margin-bottom:0;">
          <div style="min-width:0;flex:1;">
            <div style="font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">${h.name}</div>
            <div class="mono">${h.badge} · ${h.layerId.slice(0, 12)}…</div>
          </div>
          <button data-unhide-layer="${h.layerId}">Unhide</button>
        </div>`
      )
      .join("");
    hiddenLayersList.querySelectorAll<HTMLButtonElement>("button[data-unhide-layer]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const lid = btn.dataset.unhideLayer;
        if (!lid) return;
        hiddenLayerIds.delete(lid);
        const idx = layers.findIndex((l) => l.layerId === lid);
        if (idx >= 0) {
          activeLayerIdx = idx;
          const restored = layers[idx];
          if (freenetWs?.connected && restored.freenetLayerContractId) {
            void syncAllLayerContractsFromNode(restored, true).then(() => {
              rebuildLayerDropdown();
              refreshLayerView();
            });
          }
        }
        void persistWorkspace();
        rebuildLayerDropdown();
        renderHiddenLayersModal();
        centerOnActiveLayer();
        refreshLayerView();
        vitalityStatus.textContent = `Restored hidden layer ${lid.slice(0, 12)}….`;
      });
    });
  }

  function hideActiveLayerLocally(): void {
    const cur = layers[activeLayerIdx];
    if (!cur) {
      vitalityStatus.textContent = "No active visible layer to hide.";
      return;
    }
    hiddenLayerIds.add(cur.layerId);
    ensureActiveLayerVisible();
    void persistWorkspace();
    rebuildLayerDropdown();
    renderInspector(null);
    centerOnActiveLayer();
    refreshLayerView();
    vitalityStatus.textContent = `Locally hidden "${cur.name}" (stored in Hidden Layers list).`;
  }

  function hideAllDemoLayersLocally(): void {
    let added = 0;
    for (const demoId of DEFAULT_DEMO_LAYER_IDS) {
      const l = layers.find((x) => x.layerId === demoId);
      if (l && l.freenetLayerContractId) continue; // keep if user actually published it live
      if (!hiddenLayerIds.has(demoId)) {
        hiddenLayerIds.add(demoId);
        added += 1;
      }
    }
    ensureActiveLayerVisible();
    void persistWorkspace();
    rebuildLayerDropdown();
    renderHiddenLayersModal();
    renderInspector(null);
    centerOnActiveLayer();
    refreshLayerView();
    vitalityStatus.textContent =
      added > 0
        ? `Locally hid ${added} example layer(s). Use "Hidden (${hiddenLayerIds.size})" anytime to restore.`
        : `All example layers are already hidden.`;
  }

  document.getElementById("btn-hide-active-layer")?.addEventListener("click", hideActiveLayerLocally);
  document.getElementById("btn-hide-all-demos")?.addEventListener("click", hideAllDemoLayersLocally);
  btnHiddenLayersOpen.addEventListener("click", () => {
    renderHiddenLayersModal();
    hiddenLayersModal.style.display = "flex";
  });
  document.getElementById("btn-hidden-layers-close")?.addEventListener("click", () => {
    hiddenLayersModal.style.display = "none";
  });
  document.getElementById("btn-modal-hide-demos")?.addEventListener("click", hideAllDemoLayersLocally);
  document.getElementById("btn-modal-unhide-all")?.addEventListener("click", () => {
    const count = hiddenLayerIds.size;
    hiddenLayerIds.clear();
    ensureActiveLayerVisible();
    void persistWorkspace();
    rebuildLayerDropdown();
    renderHiddenLayersModal();
    centerOnActiveLayer();
    refreshLayerView();
    hiddenLayersModal.style.display = "none";
    vitalityStatus.textContent = count > 0 ? `Restored ${count} hidden layer(s).` : "No hidden layers to restore.";
  });

  function deduplicateLayersInPlace(): void {
    const activeId = layers[activeLayerIdx]?.layerId ?? null;
    const seen = new Set<string>();
    const unique: CivicLayer[] = [];
    for (const l of layers) {
      if (seen.has(l.layerId)) continue;
      seen.add(l.layerId);
      unique.push(l);
    }
    if (unique.length !== layers.length) {
      layers.splice(0, layers.length, ...unique);
      if (activeId) {
        const idx = layers.findIndex((l) => l.layerId === activeId);
        activeLayerIdx = idx >= 0 ? idx : Math.max(0, Math.min(layers.length - 1, activeLayerIdx));
      } else {
        activeLayerIdx = Math.max(0, Math.min(layers.length - 1, activeLayerIdx));
      }
    }
  }

  function syncTimeMachineRangeForLayer(layer: CivicLayer | undefined): void {
    const isLive = Boolean(layer?.freenetLayerContractId);
    const maxTs = isLive ? liveNowTs() : DEMO_NOW_TS;
    const minTs = maxTs - 90 * DAY;
    tmSlider.min = String(minTs);
    tmSlider.max = String(maxTs);
    cutoffTs = maxTs;
    tmSlider.value = String(cutoffTs);
  }
  syncTimeMachineRangeForLayer(layers[activeLayerIdx]);

  function rebuildLayerDropdown(): void {
    deduplicateLayersInPlace();
    ensureActiveLayerVisible();
    layerSelect.innerHTML = "";
    let visibleCount = 0;
    const emittedIds = new Set<string>();
    layers.forEach((l, i) => {
      if (hiddenLayerIds.has(l.layerId) || emittedIds.has(l.layerId)) return;
      emittedIds.add(l.layerId);
      ensureLayerGovDefaults(l, cutoffTs);
      const buckets = classifyLayerBuckets(l, cutoffTs);
      if (activeBucketFilter !== "All" && !buckets.includes(activeBucketFilter) && i !== activeLayerIdx) {
        return;
      }
      const opt = document.createElement("option");
      opt.value = String(i);
      const star = l.favorite ? "★ " : "";
      opt.textContent = `${star}${l.name} [${l.weightClass}]`;
      layerSelect.appendChild(opt);
      visibleCount += 1;
    });
    if (visibleCount === 0) {
      const opt = document.createElement("option");
      opt.value = "-1";
      opt.disabled = true;
      opt.selected = true;
      opt.textContent = `All layers hidden — click + New, Discover LDI, or Hidden (${hiddenLayerIds.size})`;
      layerSelect.appendChild(opt);
    } else {
      layerSelect.value = String(activeLayerIdx);
    }
    btnHiddenLayersOpen.textContent = `Hidden (${hiddenLayerIds.size})`;
  }
  rebuildLayerDropdown();

  function renderInspector(pt: CivicPoint | null): void {
    selectedPoint = pt;
    const layer = layers[activeLayerIdx];
    if (!pt || !layer) {
      newPointLinkLabelEl.textContent = "Reply / link to selected point (select one first)";
      inspector.innerHTML = `<span class="muted">No point selected.</span>`;
      return;
    }
    newPointLinkLabelEl.textContent = `Reply / link to ${pt.pointId.slice(0, 12)}… (DAG parent)`;
    ensureLayerGovDefaults(layer, cutoffTs);
    modTargetPoint.value = pt.pointId;
    reportTargetPoint.value = pt.pointId;

    const dateStr = new Date(pt.createdTs * 1000).toISOString().slice(0, 10);
    const unreachable = denylistUnreachable.checked;
    const presidioState = evaluatePresidioStatus(layer);
    const retiredSet = new Set(layer.retiredMediaHashes ?? []);
    const mediaHtml = pt.media.length
      ? pt.media
          .map((m) => {
            if (retiredSet.has(m.blobHash)) {
              return `<div class="denylist-box hard" data-media-retired="${m.blobHash}">Physically retired by Layer Owner / Safety Mod — media bytes permanently erased from chunk contract.</div>`;
            }
            const dec = evaluateDenylistPolicy(m, unreachable || presidioState !== "Normal");
            const alreadyDownloaded = approvedDownloads.has(m.blobHash);
            if (dec.action === "block_hard") {
              return `<div class="denylist-box hard">
                <div>Blocked by active user-chosen overlay (${m.kind}).</div>
                <button data-retire-blob="${m.blobHash}" style="margin-top:4px;">Physically Retire (Safety Mod)</button>
              </div>`;
            }
            if (dec.action === "click_to_download_soft" || dec.action === "click_to_download_fail_soft") {
              const reason = presidioState !== "Normal" ? `Presidio ${presidioState}: visual quarantine active.` : dec.message;
              return `<div class="denylist-box soft">
                <div>${reason}</div>
                <div style="display:flex;gap:6px;flex-wrap:wrap;margin-top:4px;">
                  ${
                    alreadyDownloaded
                      ? `<span class="mono" style="color:var(--emerald);">✓ Explicit download authorized</span>`
                      : `<button data-download-blob="${m.blobHash}">Click to download (${m.kind})</button>`
                  }
                  <button data-retire-blob="${m.blobHash}">Physically Retire</button>
                </div>
              </div>`;
            }
            const binding = layer.freenetMediaContracts?.[m.blobHash];
            const isManifestMedia =
              Boolean(m.isMultiChunkManifest) || m.sizeBytes > 512 * 1024 || m.kind === "Video";
            const cacheKey = isManifestMedia
              ? `manifest:${m.blobHash}`
              : m.freenetChunkContractId ?? binding?.contractId ?? "";
            const chunkId = m.freenetChunkContractId ?? binding?.contractId;
            const cachedMedia = cacheKey ? mediaPreviewCache.get(cacheKey) : undefined;
            if (cachedMedia?.retired) {
              return `<div class="denylist-box hard" data-media-retired="${m.blobHash}">Physically retired on Freenet MediaChunkContract v0.2 — bytes permanently erased (${cachedMedia.reason ?? "Safety Mod"}).</div>`;
            }
            const isVideoMedia =
              m.kind === "Video" || (m.mimeType ?? "").toLowerCase().startsWith("video/");
            const isAudioMedia =
              m.kind === "Audio" || (m.mimeType ?? "").toLowerCase().startsWith("audio/");
            const isDocMedia =
              m.kind === "Document" ||
              m.mimeType === "application/pdf" ||
              m.mimeType === "text/plain";
            const docExt =
              m.mimeType === "application/pdf"
                ? ".pdf"
                : m.mimeType === "text/plain"
                  ? ".txt"
                  : "";
            const srcLabel = isManifestMedia
              ? `MediaManifest (${m.chunkCount ? `${m.chunkCount} chunks` : "multi-chunk"})`
              : `MediaChunkContract (${chunkId?.slice(0, 12)}…)`;
            const liveImgHtml = cachedMedia?.url
              ? isVideoMedia
                ? `<div style="margin:6px 0;"><video controls data-live-media-video="${m.blobHash}" src="${cachedMedia.url}" style="max-width:100%;max-height:200px;border-radius:6px;border:1px solid var(--panel-border);"></video><div class="mono" style="color:var(--emerald);">Reassembled live video from ${srcLabel}</div></div>`
                : isAudioMedia
                  ? `<div style="margin:6px 0;"><audio controls data-live-media-audio="${m.blobHash}" src="${cachedMedia.url}" style="width:100%;max-width:100%;"></audio><div class="mono" style="color:var(--emerald);">Loaded live audio from ${srcLabel}</div></div>`
                  : isDocMedia
                    ? `<div style="margin:6px 0;"><a data-live-media-doc="${m.blobHash}" href="${cachedMedia.url}" download="geolattice-${m.blobHash.slice(0, 10)}${docExt}" style="color:var(--accent);text-decoration:underline;">Download ${m.mimeType ?? "Document"} (${(m.sizeBytes / 1024).toFixed(1)} KB)</a><div class="mono" style="color:var(--emerald);">Loaded live document from ${srcLabel}</div></div>`
                    : `<div style="margin:6px 0;"><img data-live-media-img="${m.blobHash}" src="${cachedMedia.url}" alt="Live Freenet media" style="max-width:100%;max-height:180px;border-radius:6px;border:1px solid var(--panel-border);" /><div class="mono" style="color:var(--emerald);">Loaded live from ${srcLabel}</div></div>`
              : cachedMedia?.error
                ? `<div class="mono" style="color:var(--rose);" data-live-media-error="${m.blobHash}">Media fetch error: ${cachedMedia.error}</div>`
                : cacheKey || (freenetWs?.connected && layer.freenetLayerContractId)
                  ? `<div class="mono" data-live-media-loading="${m.blobHash}">Deriving &amp; loading live bytes from Freenet ${isManifestMedia ? "MediaManifest + chunks" : "MediaChunkContract"}…</div>`
                  : "";
            const dayIso = m.captureDayUtc
              ? new Date(m.captureDayUtc * 86_400_000).toISOString().slice(0, 10)
              : null;
            const dayNote = dayIso
              ? m.captureDateSource === "exif_datetime_original"
                ? ` · EXIF ${dayIso}`
                : ` · ${dayIso} (UTC day)`
              : "";
            const pqExifBtnHtml =
              m.hasPqExif || m.pqExifEnvelopeHex
                ? `<button data-open-pq-exif="${m.blobHash}" style="margin-top:4px;">Decrypt PQ EXIF</button>`
                : "";
            const pqExifOutHtml =
              m.hasPqExif || m.pqExifEnvelopeHex
                ? `<div class="mono" data-pq-exif-output="${m.blobHash}" style="margin-top:4px;word-break:break-word;"></div>`
                : "";
            return `<div class="denylist-box">
              <div>${m.kind} · ${(m.sizeBytes / 1024).toFixed(1)} KB${dayNote}${m.hasPqExif || m.pqExifEnvelopeHex ? " · PQ-EXIF (ML-KEM-768)" : ""}${m.coverHash ? " · Cover≤64KB" : ""}</div>
              ${liveImgHtml}
              <div style="display:flex;gap:6px;flex-wrap:wrap;margin-top:4px;">
                ${pqExifBtnHtml}
                <button data-retire-blob="${m.blobHash}" style="margin-top:4px;">Physically Retire (Safety Mod)</button>
              </div>
              ${pqExifOutHtml}
            </div>`;
          })
          .join("")
      : `<span class="mono">No media attachments</span>`;

    const redacted = applyOverlayRedactions(pt.bodyText, layer, pt.pointId);
    const ptNotes = (layer.overlayNotes ?? []).filter((n) => n.pointId === pt.pointId);
    const notesHtml = ptNotes
      .map((n) => `<div class="denylist-box note"><strong>Community ModNote (${n.actor}):</strong> ${n.note}</div>`)
      .join("");
    const ptReports = reports.filter((r) => r.targetPointId === pt.pointId);
    const reportsHtml = ptReports.length
      ? `<div class="mono" style="color:var(--amber);margin-top:4px;">Verified PoW reports: ${ptReports.length}</div>`
      : "";

    const geomDesc =
      pt.geometry.kind === "LineString"
        ? `LineString (${pt.geometry.vertices.length} pts${pt.geometry.directed ? ", directed →" : ""})`
        : pt.geometry.kind === "Polygon"
          ? `Polygon (${pt.geometry.outer.length} pts)`
          : "Point";
    const escHtml = (s: string) =>
      s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
    const tagsHtml = pt.tags.length
      ? `<div class="mono" style="margin-top:2px;">Tags: ${pt.tags.map((t) => `#${escHtml(t)}`).join(" ")}</div>`
      : "";
    const parentsHtml = pt.dagParents.length
      ? `<div class="mono" style="margin-top:2px;color:var(--accent);">DAG Parent(s): ${pt.dagParents.map((p) => escHtml(p.slice(0, 12)) + "…").join(", ")}</div>`
      : "";
    const isHeavyLive = layer.weightClass === "Heavy" && Boolean(layer.freenetLayerContractId);
    const revisionsHtml =
      pt.revisions && pt.revisions.length > 0
        ? `<div class="denylist-box note" style="margin-top:6px;">
            <strong>PointRevisions (${pt.revisions.length}):</strong>
            ${pt.revisions
              .map(
                (r) =>
                  `<div class="mono" style="margin-top:3px;">rev #${r.revisionSeq} (${new Date(r.createdTs * 1000).toISOString().slice(0, 10)} · pk:${escHtml(r.authorPk.slice(0, 8))}): ${escHtml(r.bodyText ?? "")}</div>`
              )
              .join("")}
          </div>`
        : "";
    const heavyRevFormHtml =
      isHeavyLive && pt.heavyBodyLoaded !== false
        ? `<div style="margin-top:6px;">
            <div class="row">
              <input type="text" id="heavy-rev-text" placeholder="Append PointRevision update (author only)…" style="font-size:11px;" />
              <button id="btn-append-revision">Append Rev</button>
            </div>
            <div id="heavy-rev-status" class="mono"></div>
          </div>`
        : isHeavyLive && pt.heavyBodyLoaded === false
          ? `<div class="mono" style="color:var(--accent);margin-top:4px;">Lazy-loading full 64 KiB PointHeavyContract from Freenet…</div>`
          : "";

    inspector.innerHTML = `
      <div><strong>${escHtml(pt.categoryLabel)}</strong> (${PROVENANCE_LABELS[pt.provenance]})${isHeavyLive ? ` <span class="pill ok" style="font-size:10px;padding:1px 6px;">Heavy</span>` : ""}</div>
      <div style="margin:6px 0;">${redacted.text}${redacted.redactedCount > 0 ? ` <span class="pill warn">${redacted.redactedCount} redacted</span>` : ""}</div>
      ${revisionsHtml}
      ${notesHtml}
      <div class="mono">ID: ${pt.pointId} · ${dateStr} · ${geomDesc}</div>
      ${tagsHtml}
      ${parentsHtml}
      <div class="mono">Countersigns: ${pt.countersigns} · Still Valid: ${pt.stillValidCount ?? pt.countersigns} · Disputes: ${pt.disputes}</div>
      <div style="display:flex;gap:5px;flex-wrap:wrap;margin:6px 0;">
        <button id="btn-point-still-valid">✓ Still Valid (PoW)</button>
        <button id="btn-point-countersign" title="Sign live SignalRecord::Countersign (12-bit PoW)">✓ Countersign</button>
        <button id="btn-point-dispute" title="Sign live SignalRecord::Dispute (12-bit PoW)">⚑ Dispute</button>
      </div>
      ${heavyRevFormHtml}
      ${reportsHtml}
      <div>${mediaHtml}</div>
    `;

    // Heavy Layer lazy-load: if user tapped a compact TileIndex pin, fetch full PointHeavyContract on demand!
    if (isHeavyLive && pt.heavyBodyLoaded === false && freenetWs?.connected && !heavyFetchInFlight.has(pt.pointId)) {
      heavyFetchInFlight.add(pt.pointId);
      void freenetWs
        .fetchPointHeavyDetails(layer, pt.pointId, pt.isEvent)
        .then((full) => {
          Object.assign(pt, full.point);
          pt.heavyBodyLoaded = true;
          refreshLayerView();
          if (selectedPoint?.pointId === pt.pointId) {
            renderInspector(pt);
          }
        })
        .catch(() => {
          // keep summary pin if contract unreachable
        })
        .finally(() => {
          heavyFetchInFlight.delete(pt.pointId);
        });
    }

    // Heavy Layer append-only PointRevision handler
    inspector.querySelector("#btn-append-revision")?.addEventListener("click", async () => {
      const revInput = inspector.querySelector("#heavy-rev-text") as HTMLInputElement | null;
      const revStatus = inspector.querySelector("#heavy-rev-status") as HTMLElement | null;
      const revBody = (revInput?.value ?? "").trim();
      if (!revBody) {
        if (revStatus) revStatus.textContent = "Enter revision update text first.";
        return;
      }
      if (!freenetWs?.delegateReady) {
        if (revStatus) revStatus.textContent = "Connect via Freenet with verified user-delegate first.";
        return;
      }
      try {
        const res = await freenetWs.publishHeavyPointRevision(layer, pt, revBody, (m) => {
          if (revStatus) revStatus.textContent = m;
        });
        pt.revisions = [
          ...(pt.revisions ?? []),
          {
            revisionId: res.revisionIdHex,
            revisionSeq: res.revisionSeq,
            authorPk: freenetWs.identityPublicKeyHex ?? pt.authorPk,
            createdTs: liveNowTs(),
            bodyText: revBody,
            tags: pt.tags,
          },
        ];
        await persistWorkspace();
        freenetSyncStatus.textContent = `PointRevision #${res.revisionSeq} LIVE on PointHeavyContract (${res.contractId.slice(0, 12)}…) · id=${res.revisionIdHex.slice(0, 12)}…`;
        renderInspector(pt);
      } catch (err) {
        if (revStatus) revStatus.textContent = `Revision error: ${(err as Error).message}`;
      }
    });

    const handlePointSignal = async (kind: "Countersign" | "Dispute"): Promise<void> => {
      if (freenetWs?.delegateReady && layer.freenetLayerContractId) {
        vitalityStatus.textContent = `Solving 12-bit ${kind} PoW & publishing to SignalContract…`;
        try {
          const declaredDay = Math.floor(liveNowTs() / 86_400);
          const live = await freenetWs.publishSignalRecord(layer, {
            kind,
            targetIdHex: pt.pointId,
            reasonCode: 0,
            seq: 1,
            declaredDay,
          });
          layer.freenetSignalContractId = live.signalContractId;
          layer.freenetSignalKeyHex = live.signalKeyHex;
          if (kind === "Countersign") {
            pt.countersigns += 1;
            pt.stillValidCount = (pt.stillValidCount ?? 0) + 1;
          } else {
            pt.disputes += 1;
          }
          await persistWorkspace();
          const msg = `${kind} LIVE on Freenet SignalContract (${live.signalContractId.slice(0, 12)}…) · nonce=${live.powNonce}`;
          vitalityStatus.textContent = msg;
          freenetSyncStatus.textContent = msg;
          renderInspector(pt);
          refreshLayerView();
        } catch (err) {
          vitalityStatus.textContent = `${kind} error: ${(err as Error).message}`;
        }
        return;
      }
      if (kind === "Countersign") {
        pt.countersigns += 1;
        pt.stillValidCount = (pt.stillValidCount ?? 0) + 1;
      } else {
        pt.disputes += 1;
      }
      schedulePersistWorkspace();
      vitalityStatus.textContent = `${kind} recorded locally on ${pt.pointId.slice(0, 12)}….`;
      renderInspector(pt);
      refreshLayerView();
    };
    inspector.querySelector("#btn-point-still-valid")?.addEventListener("click", () => {
      if (freenetWs?.delegateReady && layer.freenetLayerContractId) {
        void handlePointSignal("Countersign");
        return;
      }
      if (!wasm) return;
      const res = solveVitalityPingPow(wasm, layer, "PointStillValid", cutoffTs, pt.pointId);
      void persistWorkspace();
      vitalityStatus.textContent = `PointStillValid local PoW OK (${res.elapsedMs.toFixed(1)} ms, nonce=${res.nonce}) · Evergreen=${res.vitalityScore}`;
      renderInspector(pt);
      refreshLayerView();
    });
    inspector.querySelector("#btn-point-countersign")?.addEventListener("click", () => void handlePointSignal("Countersign"));
    inspector.querySelector("#btn-point-dispute")?.addEventListener("click", () => void handlePointSignal("Dispute"));

    inspector.querySelectorAll<HTMLButtonElement>("button[data-download-blob]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const hash = btn.dataset.downloadBlob;
        if (hash) {
          approvedDownloads.add(hash);
          renderInspector(pt);
        }
      });
    });

    inspector.querySelectorAll<HTMLButtonElement>("button[data-open-pq-exif]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        if (!wasm) return;
        const hash = btn.dataset.openPqExif;
        if (!hash) return;
        const outEl = inspector.querySelector<HTMLElement>(`[data-pq-exif-output="${hash}"]`);
        const att = pt.media.find((m) => m.blobHash === hash);
        const envelopeHex =
          att?.pqExifEnvelopeHex ??
          (att?.pqExifEnvelopeHash ? layer.pqExifEnvelopes?.[att.pqExifEnvelopeHash] : undefined);
        if (!envelopeHex) {
          if (outEl) {
            outEl.textContent = `PQ EXIF envelope ciphertext not available locally (hash=${att?.pqExifEnvelopeHash?.slice(0, 12) ?? "none"}…).`;
          }
          return;
        }
        if (outEl) outEl.textContent = "Decrypting ML-KEM-768 + X25519 + XChaCha20-Poly1305 envelope…";
        try {
          const seedHex = await resolveCurrentPqSeedHex();
          const opened = wasm.openPqExifEnvelope({
            recipientSeedHex: seedHex,
            envelopeCborHex: envelopeHex,
          });
          let summary = opened.plaintext_json;
          try {
            const parsed = JSON.parse(opened.plaintext_json) as {
              rawExifDateTime?: string | null;
              captureDayUtc?: number;
              captureDateSource?: string;
              fileName?: string | null;
              coarseLat?: number;
              coarseLon?: number;
              originalSizeBytes?: number;
            };
            const dayStr =
              parsed.rawExifDateTime ??
              (parsed.captureDayUtc
                ? new Date(parsed.captureDayUtc * 86_400_000).toISOString().slice(0, 10)
                : "n/a");
            summary = `date=${dayStr} (${parsed.captureDateSource ?? "exif"}) · file=${parsed.fileName ?? "photo"} · coord=${parsed.coarseLat ?? "?"},${parsed.coarseLon ?? "?"} · orig=${parsed.originalSizeBytes ?? "?"} B`;
          } catch {
            // show raw JSON if custom format
          }
          if (outEl) {
            outEl.style.color = "var(--emerald)";
            outEl.textContent = `✓ PQ EXIF Decrypted: ${summary} · hash=${opened.envelope_hash_hex.slice(0, 12)}…`;
          }
        } catch (err) {
          if (outEl) {
            outEl.style.color = "var(--rose)";
            outEl.textContent = `PQ EXIF decrypt failed (wrong recipient key or tampered AAD): ${(err as Error).message}`;
          }
        }
      });
    });

    inspector.querySelectorAll<HTMLButtonElement>("button[data-retire-blob]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const hash = btn.dataset.retireBlob;
        if (!hash) return;
        const binding = layer.freenetMediaContracts?.[hash];
        const att = pt.media.find((m) => m.blobHash === hash);
        const chunkId = att?.freenetChunkContractId ?? binding?.contractId;
        const chunkKey = att?.freenetChunkKeyHex ?? binding?.keyHex;
        if (freenetWs?.delegateReady && chunkId && chunkKey) {
          presidioStatus.textContent = `Signing physical MediaRetirement inside user-delegate & updating MediaChunkContract…`;
          try {
            const ret = await freenetWs.retireMediaChunk(
              layer,
              hash,
              chunkId,
              chunkKey,
              "Physically retired by Layer Owner / Safety Mod"
            );
            const old = mediaPreviewCache.get(chunkId);
            if (old?.url) URL.revokeObjectURL(old.url);
            mediaPreviewCache.set(chunkId, {
              retired: true,
              reason: `retirement_id=${ret.retirementIdHex.slice(0, 12)}…`,
            });
            layer.retiredMediaHashes = Array.from(new Set([...(layer.retiredMediaHashes ?? []), hash]));
            await persistWorkspace();
            const roleTag = ret.asSafetyMod ? " (via delegated Safety Mod)" : " (as Layer Owner)";
            const okMsg = `Media ${hash.slice(0, 10)}… PHYSICALLY RETIRED LIVE${roleTag} on Freenet MediaChunkContract (${chunkId.slice(0, 12)}…) — bytes erased!`;
            presidioStatus.textContent = okMsg;
            freenetSyncStatus.textContent = okMsg;
            renderInspector(pt);
          } catch (err) {
            const msg = `Media retirement error: ${(err as Error).message}`;
            presidioStatus.textContent = msg;
            freenetSyncStatus.textContent = msg;
          }
          return;
        }
        layer.retiredMediaHashes = Array.from(new Set([...(layer.retiredMediaHashes ?? []), hash]));
        schedulePersistWorkspace();
        presidioStatus.textContent = `Media ${hash.slice(0, 10)}… retired in local preview.`;
        renderInspector(pt);
      });
    });

    // Block 3 + Multi-user + Heavy Multi-Chunk: Auto-derive & fetch ANY live MediaChunkContract or MediaManifestContract!
    if (freenetWs?.connected) {
      for (const m of pt.media) {
        if (retiredSet.has(m.blobHash)) continue;
        const isManifestMedia =
          Boolean(m.isMultiChunkManifest) || m.sizeBytes > 512 * 1024 || m.kind === "Video";
        if (isManifestMedia && /^[0-9a-f]{64}$/i.test(m.blobHash)) {
          const mKey = `manifest:${m.blobHash}`;
          if (mediaPreviewCache.has(mKey)) continue;
          mediaPreviewCache.set(mKey, {});
          void freenetWs
            .fetchMediaManifestAndReassemble(layer, m.blobHash)
            .then((res) => {
              m.chunkCount = res.chunkCount;
              m.freenetManifestContractId = res.manifestContractId;
              if (res.retired) {
                mediaPreviewCache.set(mKey, {
                  retired: true,
                  reason: res.retirementReason ?? "Chunk retired on-chain",
                });
                layer.retiredMediaHashes = Array.from(
                  new Set([...(layer.retiredMediaHashes ?? []), m.blobHash])
                );
              } else if (res.bytes && res.bytes.length > 0) {
                const copy = new Uint8Array(res.bytes.length);
                copy.set(res.bytes);
                const url = URL.createObjectURL(new Blob([copy], { type: res.mimeType }));
                mediaPreviewCache.set(mKey, { url, retired: false });
              }
              if (selectedPoint?.pointId === pt.pointId) {
                renderInspector(pt);
              }
            })
            .catch((err) => {
              mediaPreviewCache.set(mKey, { error: (err as Error).message });
              if (selectedPoint?.pointId === pt.pointId) {
                renderInspector(pt);
              }
            });
          continue;
        }
        const binding = layer.freenetMediaContracts?.[m.blobHash];
        const resolveAndFetch = async (): Promise<void> => {
          let chunkId = m.freenetChunkContractId ?? binding?.contractId;
          let chunkKey = m.freenetChunkKeyHex ?? binding?.keyHex;
          let derivedNow = false;
          if (!chunkId && layer.freenetLayerContractId && /^[0-9a-f]{64}$/i.test(m.blobHash)) {
            const derived = await freenetWs!.deriveMediaChunkBinding(layer, m.blobHash);
            chunkId = derived.contractId;
            chunkKey = derived.keyHex;
            m.freenetChunkContractId = chunkId;
            m.freenetChunkKeyHex = chunkKey;
            layer.freenetMediaContracts = layer.freenetMediaContracts ?? {};
            layer.freenetMediaContracts[m.blobHash] = {
              contractId: chunkId,
              keyHex: chunkKey,
              mimeType: m.mimeType ?? "image/jpeg",
            };
            derivedNow = true;
          }
          if (!chunkId) return;
          if (mediaPreviewCache.has(chunkId)) {
            const cached = mediaPreviewCache.get(chunkId);
            if (derivedNow && (cached?.url || cached?.retired) && selectedPoint?.pointId === pt.pointId) {
              renderInspector(pt);
            }
            return;
          }
          mediaPreviewCache.set(chunkId, {}); // mark in-flight
          try {
            const chunk = await freenetWs!.fetchMediaChunk(chunkId);
            if (chunk.retired) {
              mediaPreviewCache.set(chunkId, {
                retired: true,
                reason: chunk.retirementReason ?? "Retired on-chain",
              });
              layer.retiredMediaHashes = Array.from(
                new Set([...(layer.retiredMediaHashes ?? []), m.blobHash])
              );
            } else if (chunk.bytes && chunk.bytes.length > 0) {
              const mime = m.mimeType ?? binding?.mimeType ?? "image/png";
              const copy = new Uint8Array(chunk.bytes.length);
              copy.set(chunk.bytes);
              const url = URL.createObjectURL(new Blob([copy], { type: mime }));
              mediaPreviewCache.set(chunkId, { url, retired: false });
            }
            if (selectedPoint?.pointId === pt.pointId) {
              renderInspector(pt);
            }
          } catch (err) {
            mediaPreviewCache.set(chunkId, { error: (err as Error).message });
          }
        };
        void resolveAndFetch();
      }
    }
  }

  denylistUnreachable.addEventListener("change", () => renderInspector(selectedPoint));

  const map = new OfflineVectorMap(
    canvas,
    { centerLat: 41.9029, centerLon: 12.4534, zoom: 14.5 },
    {
      onSelectPoint: (pt) => {
        renderInspector(pt);
        if (pt && window.innerWidth <= 860) {
          setSheetOpen(true);
        }
      },
      onViewportChange: (_vp, rendered, clusters) => {
        clusterPill.textContent =
          clusters > 0 ? `Clusters: ${clusters} (${rendered} items)` : `Items: ${rendered}`;
        // Scalability: lazy-sync newly intersecting viewport shards on pan/zoom (debounced 600ms, 0 RPCs if already synced)
        const active = layers[activeLayerIdx];
        if (
          freenetWs?.connected &&
          active?.freenetLayerContractId &&
          active.freenetBuckets &&
          Object.keys(active.freenetBuckets).length > 8
        ) {
          if (panSyncTimer !== null) window.clearTimeout(panSyncTimer);
          panSyncTimer = window.setTimeout(async () => {
            panSyncTimer = null;
            if (!freenetWs?.connected || layers[activeLayerIdx]?.layerId !== active.layerId) return;
            const visibleEntries = getLayerBucketEntries(active, true).filter(
              (e) => !syncedBucketIds.has(e.contractId)
            );
            if (visibleEntries.length === 0) return;
            let loadedPts = 0;
            for (const entry of visibleEntries) {
              try {
                const res = await freenetWs.getAndDecodeContract(
                  entry.contractId,
                  active.freenetMediaContracts,
                  true,
                  active.pqExifEnvelopes
                );
                if (res.decodedBucketPoints !== null) {
                  reconcileBucketPointsOnLayer(active, entry.contractId, res.decodedBucketPoints);
                  active.freenetBucketPointCounts = active.freenetBucketPointCounts ?? {};
                  active.freenetBucketPointCounts[entry.shardKey] = res.decodedBucketPoints.length;
                  syncedBucketIds.add(entry.contractId);
                  loadedPts += res.decodedBucketPoints.length;
                }
              } catch {
                // skip unreachable shard
              }
            }
            if (loadedPts > 0 && layers[activeLayerIdx]?.layerId === active.layerId) {
              refreshLayerView();
              freenetSyncStatus.textContent = `Viewport pan-sync loaded ${loadedPts} live point(s) from ${visibleEntries.length} shard(s).`;
            }
          }, 600);
        }
      },
      onMapClickCoord: (c) => {
        const rounded = roundCoordinate(c, gpsState.mode).rounded;
        if (draftGeomKind === "LineString" || draftGeomKind === "Polygon") {
          if (draftVertices.length < 256) {
            draftVertices.push({ ...rounded });
          }
        }
        setDraftCoord(rounded);
      },
    }
  );
  mapInstance = map;
  updateDraftGeometryUi();

  function refreshLayerView(): void {
    const layer = layers[activeLayerIdx];
    if (!layer) {
      map.setPoints([]);
      tmLabel.textContent = `0 visible · Hidden (${hiddenLayerIds.size})`;
      btnFavLayer.textContent = "☆";
      btnFavLayer.classList.remove("fav-active");
      layerBucketsRow.innerHTML = `<span class="pill">No active layer</span>`;
      presidioBadge.textContent = "Presidio: —";
      presidioBadge.className = "pill";
      canaryBadge.textContent = "Canary: —";
      canaryBadge.className = "pill";
      forkNoticesList.innerHTML = "";
      successionListEl.innerHTML = "";
      scorePill.textContent = "S: —";
      powPill.textContent = "Genesis: —";
      return;
    }
    ensureLayerGovDefaults(layer, cutoffTs);
    newPointEventRow.style.display = layer.weightClass === "Heavy" ? "flex" : "none";
    newTextEl.placeholder =
      layer.weightClass === "Heavy"
        ? "Heavy civic dossier / report (≤ 64 KiB CBOR)…"
        : "Civic observation (≤ 4 KiB CBOR)…";
    const snap = evaluateTimeMachine(layer, cutoffTs, applyModFilter);
    map.setPoints(snap.visiblePoints);

    const dateStr = new Date(cutoffTs * 1000).toISOString().slice(0, 10);
    tmLabel.textContent = `${dateStr} · ${snap.visiblePoints.length}/${snap.totalExistingAtCutoff} visible (${snap.hiddenPointIds.size} hidden)`;

    // Update Favorite button & Evergreen / LDI Signal badges
    btnFavLayer.textContent = layer.favorite ? "★" : "☆";
    btnFavLayer.classList.toggle("fav-active", Boolean(layer.favorite));

    const buckets = classifyLayerBuckets(layer, cutoffTs);
    const vitality = computeEvergreenVitality(layer);
    const sigStat = evaluatePowSignalStatus(layer);
    const sigClass = sigStat === "Normal" ? "ok" : sigStat === "Contested" ? "warn" : "danger";
    layerBucketsRow.innerHTML =
      buckets.map((b) => `<span class="pill ok">${b}</span>`).join("") +
      `<span class="pill">Evergreen: ${vitality}</span>` +
      `<span class="pill ${sigClass}">Signal: ${sigStat} (${layer.powSignal!.deboostUnits}↓/${layer.powSignal!.defendUnits}↑)</span>`;

    // Update Presidio badge
    const pState = evaluatePresidioStatus(layer);
    const pr = layer.presidio!;
    presidioBadge.textContent = `Presidio E${pr.epoch}: ${pState} (${pr.mediaInEpoch}/${pr.quarantineAfter}q/${pr.freezeAfter}f)${layer.raidPowEpoch ? ` · Raid E${layer.raidPowEpoch}` : ""}`;
    presidioBadge.className = pState === "Normal" ? "pill ok" : pState === "Quarantined" ? "pill warn" : "pill danger";

    renderSafetyModList(layer);
    renderForkNoticesList(layer);
    renderSuccessionList(layer);

    const cStat = evaluateCanaryStatus(layer, cutoffTs);
    canaryBadge.textContent = `Canary: ${cStat.label}`;
    canaryBadge.className =
      cStat.state === "active"
        ? "pill ok"
        : cStat.state === "due_soon"
          ? "pill warn"
          : "pill danger";

    if (wasm) {
      const contributors = new Set(snap.visiblePoints.map((p) => p.authorPk)).size;
      const lastTs = snap.visiblePoints.reduce((acc, p) => Math.max(acc, p.createdTs), 0);
      const score = wasm.rankingScore({
        effectivePointsTotal: snap.visiblePoints.length,
        effectivePointsViewport: snap.visiblePoints.length,
        distinctContributors: contributors,
        effectiveAreaKm2: layer.areaKm2,
        lastActivityTs: lastTs,
        nowLocalTs: cutoffTs,
        recentArrivals: layer.recentArrivals,
      });
      scorePill.textContent = `S: ${score.score.toFixed(1)} (Δd=${score.delta_days}d)`;

      const target = wasm.layerTargetQ8(layer.areaKm2 * 100, layer.ldiTier);
      powPill.textContent = `Genesis: ${target.bits.toFixed(2)} bits`;
    }
  }

  function centerOnActiveLayer(): void {
    const layer = layers[activeLayerIdx];
    if (!layer || !layer.center) {
      map.setViewport({ centerLat: 20.0, centerLon: 0.0, zoom: 2.2 });
      return;
    }
    map.setViewport({
      centerLat: layer.center.lat,
      centerLon: layer.center.lon,
      zoom: layer.defaultZoom ?? 10.5,
    });
  }

  layerSelect.addEventListener("change", () => {
    activeLayerIdx = Number(layerSelect.value);
    syncTimeMachineRangeForLayer(layers[activeLayerIdx]);
    void persistWorkspace();
    renderInspector(null);
    centerOnActiveLayer();
    refreshLayerView();
    const active = layers[activeLayerIdx];
    if (freenetWs?.connected && active?.freenetLayerContractId) {
      void syncAllLayerContractsFromNode(active, true).then((pts) => {
        if (layers[activeLayerIdx]?.layerId === active.layerId) {
          rebuildLayerDropdown();
          refreshLayerView();
          if (!selectedPoint && active.points.length > 0) {
            const preferred =
              [...active.points].reverse().find((p) => p.tags.includes("freenet-p2p") && p.media.some((m) => m.kind === "Image")) ??
              [...active.points].reverse().find((p) => p.tags.includes("freenet-p2p") && p.media.length > 0) ??
              [...active.points].reverse().find((p) => p.tags.includes("freenet-p2p"));
            if (preferred) {
              map.setSelectedPoint(preferred.pointId);
              renderInspector(preferred);
            }
          }
          if (pts > 0) {
            freenetSyncStatus.textContent = `Lazy-synced active layer (${pts} live point(s) in viewport shards).`;
          }
        }
      });
    }
  });

  document.getElementById("zoom-in")?.addEventListener("click", () => map.zoomBy(1.2));
  document.getElementById("zoom-out")?.addEventListener("click", () => map.zoomBy(-1.2));
  document.getElementById("reset-view")?.addEventListener("click", () => centerOnActiveLayer());

  tmSlider.addEventListener("input", () => {
    cutoffTs = Number(tmSlider.value);
    refreshLayerView();
  });
  tmModFilter.addEventListener("change", () => {
    applyModFilter = tmModFilter.checked;
    refreshLayerView();
  });

  tmPlay.addEventListener("click", () => {
    if (playTimer !== null) {
      window.clearInterval(playTimer);
      playTimer = null;
      tmPlay.textContent = "▶";
      return;
    }
    if (cutoffTs >= DEMO_NOW_TS) cutoffTs = DEMO_NOW_TS - 90 * DAY;
    tmPlay.textContent = "⏸";
    playTimer = window.setInterval(() => {
      cutoffTs = Math.min(DEMO_NOW_TS, cutoffTs + 3 * DAY);
      tmSlider.value = String(cutoffTs);
      refreshLayerView();
      if (cutoffTs >= DEMO_NOW_TS && playTimer !== null) {
        window.clearInterval(playTimer);
        playTimer = null;
        tmPlay.textContent = "▶";
      }
    }, 350);
  });

  // GPS opt-in handler
  async function updateGps(): Promise<void> {
    gpsState.enabled = gpsOptIn.checked;
    gpsState.mode = gpsMode.value as GpsRoundingMode;
    if (!gpsState.enabled) {
      gpsState.reading = null;
      map.setGpsReading(null);
      gpsOutput.textContent = "GPS disabled — no navigator.geolocation requests made.";
      return;
    }
    gpsOutput.textContent = "Acquiring opt-in GPS position…";
    try {
      const reading = await requestOptInBrowserGps(gpsState.mode);
      gpsState.reading = reading;
      setDraftCoord(reading.rounded);
      map.setGpsReading(reading);
      map.setViewport({ centerLat: reading.rounded.lat, centerLon: reading.rounded.lon, zoom: 11 });
      gpsOutput.textContent = `Rounded: ${reading.rounded.lat}, ${reading.rounded.lon} (${reading.coarseCellLabel}, r≈${reading.radiusMeters}m)`;
    } catch (err) {
      gpsOutput.textContent = `GPS unavailable: ${(err as Error).message}`;
    }
  }
  gpsOptIn.addEventListener("change", () => void updateGps());
  gpsMode.addEventListener("change", () => {
    gpsState.mode = gpsMode.value as GpsRoundingMode;
    if (gpsState.enabled && gpsState.reading) {
      const reRounded = roundCoordinate(gpsState.reading.rounded, gpsState.mode);
      gpsState.reading = reRounded;
      map.setGpsReading(reRounded);
      gpsOutput.textContent = `Rounded: ${reRounded.rounded.lat}, ${reRounded.rounded.lon} (${reRounded.coarseCellLabel})`;
    }
  });

  // Add signed feature (Point / LineString / Polygon + Category/Provenance/Tags/DAG + Image/PDF/Audio + Real UTC clock)
  document.getElementById("btn-add-point")?.addEventListener("click", async () => {
    if (!wasm) return;
    const text = newTextEl.value.trim() || "New civic observation";
    const layer = layers[activeLayerIdx];
    if (!layer) {
      powStatusEl.textContent = "Create or unhide a layer first before adding a feature.";
      return;
    }
    if (draftGeomKind === "LineString" && draftVertices.length < 2) {
      powStatusEl.textContent = "LineString requires at least 2 vertices (click map or press + Vertex).";
      return;
    }
    if (draftGeomKind === "Polygon" && draftVertices.length < 3) {
      powStatusEl.textContent = "Polygon requires at least 3 vertices (click map or press + Vertex).";
      return;
    }

    const draftGeometry = buildDraftGeometry();
    const geomCenter: Coord = (() => {
      if (draftGeometry.kind === "Point") return { ...draftGeometry.coord };
      const pts = draftGeometry.kind === "LineString" ? draftGeometry.vertices : draftGeometry.outer;
      let sumLat = 0;
      let sumLon = 0;
      for (const v of pts) {
        sumLat += v.lat;
        sumLon += v.lon;
      }
      return { lat: sumLat / pts.length, lon: sumLon / pts.length };
    })();

    const vocabCodeRaw = Number(newPointVocabEl.value);
    const vocabCode = Number.isInteger(vocabCodeRaw) && vocabCodeRaw >= 1 && vocabCodeRaw <= 6 ? vocabCodeRaw : 1;
    const provRaw = Number(newPointProvenanceEl.value);
    const provenance: ProvenanceTier =
      provRaw === 0 || provRaw === 1 || provRaw === 2 || provRaw === 3 || provRaw === 4 ? provRaw : 2;
    const userTags = newPointTagsEl.value
      .split(",")
      .map((t) => t.trim().slice(0, 32))
      .filter((t) => t.length > 0);
    const buildTags = (baseTag: string): string[] =>
      Array.from(new Set([baseTag, ...userTags])).slice(0, 8);
    const dagParentsHex: string[] = [];
    if (newPointLinkParentEl.checked && selectedPoint) {
      if (/^[0-9a-f]{64}$/i.test(selectedPoint.pointId)) {
        dagParentsHex.push(selectedPoint.pointId.toLowerCase());
      } else {
        dagParentsHex.push(
          wasm.blake3Hex(bytesToHex(new TextEncoder().encode(selectedPoint.pointId)))
        );
      }
    }

    const selectedFile = newPointMediaEl.files?.[0] ?? null;
    const attachPqExif = newPointPqExifEl.checked;
    const recipientBundleInput = newPointPqRecipientEl.value.trim().toLowerCase();
    const isSelectedImage = selectedFile
      ? (selectedFile.type || "").toLowerCase().startsWith("image/") ||
        /\.(jpe?g|png|webp|gif|bmp)$/i.test(selectedFile.name)
      : false;
    const inferNonImageMime = (f: File): string => {
      if (f.type && f.type.trim()) return f.type.trim().toLowerCase();
      const lower = f.name.toLowerCase();
      if (lower.endsWith(".pdf")) return "application/pdf";
      if (lower.endsWith(".mp3")) return "audio/mpeg";
      if (lower.endsWith(".ogg")) return "audio/ogg";
      if (lower.endsWith(".wav")) return "audio/wav";
      if (lower.endsWith(".webm")) return "audio/webm";
      if (lower.endsWith(".mp4")) return "video/mp4";
      if (lower.endsWith(".txt")) return "text/plain";
      return "application/octet-stream";
    };

    if (freenetWs?.delegateReady && layer.freenetLayerContractId && layer.weightClass === "Heavy") {
      powStatusEl.textContent = "Validating Heavy feature (≤ 64 KiB CBOR) before media upload…";
      try {
        const t0 = performance.now();
        const nowTs = liveNowTs();
        const liveTags = buildTags("freenet-p2p");
        const isEvent = newPointIsEventEl.checked;
        const heavyMediaRpc: Array<{
          blob_hash_hex: string;
          mime_id: number;
          size_bytes: number;
          kind: number;
          capture_day_utc: number;
          exif_encrypted_hash_hex?: string | null;
          cover_hash_hex?: string | null;
          duration_ms?: number | null;
        }> = [];
        const heavyUiMedia: CivicPoint["media"] = [];

        if (selectedFile) {
          const rawBuf = new Uint8Array(await selectedFile.arrayBuffer());
          const uploadDayUtc = Math.floor(nowTs / 86_400);
          if (isSelectedImage) {
            powStatusEl.textContent = "Sanitizing photo EXIF/GPS for Heavy layer…";
            const prepPhoto = await sanitizeAndPreparePhoto(
              rawBuf,
              selectedFile.type || "image/jpeg",
              nowTs,
              wasm
            );
            const uploaded = await freenetWs.publishMediaChunk(layer, prepPhoto.bytes, prepPhoto.mimeType);
            layer.freenetMediaContracts = layer.freenetMediaContracts ?? {};
            layer.freenetMediaContracts[uploaded.blobHashHex] = {
              contractId: uploaded.chunkContractId,
              keyHex: uploaded.chunkKeyHex,
              mimeType: uploaded.mimeType,
            };
            heavyMediaRpc.push({
              blob_hash_hex: uploaded.blobHashHex,
              mime_id: uploaded.mimeId,
              size_bytes: uploaded.sizeBytes,
              kind: 0,
              capture_day_utc: prepPhoto.captureDayUtc,
              exif_encrypted_hash_hex: null,
            });
            heavyUiMedia.push({
              blobHash: uploaded.blobHashHex,
              kind: "Image",
              sizeBytes: uploaded.sizeBytes,
              mimeType: uploaded.mimeType,
              captureDayUtc: prepPhoto.captureDayUtc,
              captureDateSource: prepPhoto.captureDateSource,
              rawExifDateTime: prepPhoto.rawExifDateTime,
              freenetChunkContractId: uploaded.chunkContractId,
              freenetChunkKeyHex: uploaded.chunkKeyHex,
            });
          } else {
            const resolvedMime = inferNonImageMime(selectedFile);
            const isVideo = resolvedMime.startsWith("video/");
            const isAudio = resolvedMime.startsWith("audio/");
            if (isVideo && !isEvent) {
              throw new Error("Video attachments require 'Event record' checked (max 60 s / 32 MiB).");
            }
            if (rawBuf.length === 0 || rawBuf.length > 32 * 1024 * 1024) {
              throw new Error(`Heavy media size ${(rawBuf.length / 1024 / 1024).toFixed(2)} MiB exceeds 32 MiB limit.`);
            }
            const kindNum = isVideo ? 2 : isAudio ? 1 : 3;
            const kindLabel: "Video" | "Audio" | "Document" = isVideo ? "Video" : isAudio ? "Audio" : "Document";
            let coverHashHex: string | undefined;
            if (isVideo) {
              // Generate a lightweight 1×1 PNG CoverFrame (<= 64 KiB) for video policy compliance
              const coverBytes = new Uint8Array([
                0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48,
                0x44, 0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x02, 0x00, 0x00,
                0x00, 0x90, 0x77, 0x53, 0xde, 0x00, 0x00, 0x00, 0x0c, 0x49, 0x44, 0x41, 0x54, 0x08,
                0xd7, 0x63, 0x60, 0x60, 0x60, 0x00, 0x00, 0x00, 0x04, 0x00, 0x01, 0x5c, 0xcd, 0xff,
                0x69, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82,
              ]);
              const coverUp = await freenetWs.publishMediaChunk(layer, coverBytes, "image/png");
              coverHashHex = coverUp.blobHashHex;
            }
            if (rawBuf.length > 512 * 1024 || isVideo) {
              const mm = await freenetWs.publishMediaManifestAndChunks(layer, rawBuf, resolvedMime, kindNum, {
                captureDayUtc: uploadDayUtc,
                coverHashHex,
                durationMs: isVideo ? 15_000 : undefined,
                onProgress: (m) => {
                  powStatusEl.textContent = m;
                },
              });
              layer.freenetMediaContracts = {
                ...(layer.freenetMediaContracts ?? {}),
                ...mm.chunkContracts,
              };
              heavyMediaRpc.push({
                blob_hash_hex: mm.blobHashHex,
                mime_id: mm.mimeId,
                size_bytes: mm.totalSizeBytes,
                kind: kindNum,
                capture_day_utc: uploadDayUtc,
                cover_hash_hex: coverHashHex ?? null,
                duration_ms: isVideo ? 15_000 : null,
              });
              heavyUiMedia.push({
                blobHash: mm.blobHashHex,
                kind: kindLabel,
                sizeBytes: mm.totalSizeBytes,
                mimeType: mm.mimeType,
                captureDayUtc: uploadDayUtc,
                captureDateSource: "upload_day_utc",
                isMultiChunkManifest: true,
                freenetManifestContractId: mm.manifestContractId,
                chunkCount: mm.chunkCount,
                coverHash: coverHashHex,
                durationMs: isVideo ? 15_000 : undefined,
              });
            } else {
              powStatusEl.textContent = `Publishing ${(rawBuf.length / 1024).toFixed(1)} KB ${kindLabel} to MediaChunkContract…`;
              const up = await freenetWs.publishMediaChunk(layer, rawBuf, resolvedMime);
              layer.freenetMediaContracts = layer.freenetMediaContracts ?? {};
              layer.freenetMediaContracts[up.blobHashHex] = {
                contractId: up.chunkContractId,
                keyHex: up.chunkKeyHex,
                mimeType: up.mimeType,
              };
              heavyMediaRpc.push({
                blob_hash_hex: up.blobHashHex,
                mime_id: up.mimeId,
                size_bytes: up.sizeBytes,
                kind: kindNum,
                capture_day_utc: uploadDayUtc,
              });
              heavyUiMedia.push({
                blobHash: up.blobHashHex,
                kind: kindLabel,
                sizeBytes: up.sizeBytes,
                mimeType: up.mimeType,
                captureDayUtc: uploadDayUtc,
                captureDateSource: "upload_day_utc",
                freenetChunkContractId: up.chunkContractId,
                freenetChunkKeyHex: up.chunkKeyHex,
              });
            }
          }
        }

        const pubH = await freenetWs.publishHeavyPointAndTile(
          layer,
          {
            lat: geomCenter.lat,
            lon: geomCenter.lon,
            geometry: draftGeometry,
            vocabCode,
            provenance,
            createdTs: nowTs,
            bodyText: text,
            tags: liveTags,
            dagParentsHex,
            isEvent,
            media: heavyMediaRpc,
          },
          (msg) => {
            powStatusEl.textContent = msg;
          }
        );

        const isNewShard = !layer.freenetTileIndices?.[pubH.shardKey];
        layer.freenetTileIndices = layer.freenetTileIndices ?? {};
        layer.freenetTileIndices[pubH.shardKey] = {
          contractId: pubH.tileContractId,
          keyHex: pubH.tileKeyHex,
          cell: pubH.pointCellU64,
          epoch: pubH.epoch,
        };
        if (isNewShard || !layer.freenetShardManifestContractId) {
          try {
            const reg = await freenetWs.registerActiveShardInManifest(
              layer,
              pubH.pointCellU64,
              pubH.epoch,
              layer.pointPowFloorQ8
            );
            layer.freenetShardManifestContractId = reg.manifestContractId;
            layer.freenetShardManifestKeyHex = reg.manifestKeyHex;
          } catch {
            // non-fatal
          }
        }

        const createdHeavy: CivicPoint = {
          pointId: pubH.pointIdHex,
          layerId: layer.layerId,
          authorPk: pubH.authorPkHex,
          authorLabel: `pk:${pubH.authorPkHex.slice(0, 8)}`,
          createdTs: nowTs,
          vocabCode,
          categoryLabel: VOCAB_LABELS[vocabCode] ?? "Civic Observation",
          provenance,
          isEvent,
          geometry: draftGeometry,
          bodyText: text,
          tags: liveTags,
          dagParents: dagParentsHex,
          countersigns: 0,
          disputes: 0,
          media: heavyUiMedia,
          freenetBucketContractId: pubH.tileContractId,
          freenetPointHeavyContractId: pubH.pointHeavyContractId,
          freenetPointHeavyKeyHex: pubH.pointHeavyKeyHex,
          headerCborHex: pubH.headerCborHex,
          heavyBodyLoaded: true,
          revisions: [],
        };
        mergePointsIntoLayer(layer, [createdHeavy]);
        selectedPoint = createdHeavy;
        freenetContractIdInput.value = pubH.pointHeavyContractId;
        await persistWorkspace();
        newTextEl.value = "";
        newPointTagsEl.value = "";
        newPointLinkParentEl.checked = false;
        newPointMediaEl.value = "";
        newPointIsEventEl.checked = false;
        draftVertices = [];
        updateDraftGeometryUi();
        const dtMs = (performance.now() - t0).toFixed(0);
        const mmNote = heavyUiMedia[0]?.isMultiChunkManifest
          ? ` · MediaManifest=${heavyUiMedia[0].freenetManifestContractId?.slice(0, 10)}… (${heavyUiMedia[0].chunkCount} chunks)`
          : "";
        powStatusEl.textContent = `Published LIVE HEAVY ${draftGeometry.kind} in ${dtMs} ms · PointHeavy=${pubH.pointHeavyContractId.slice(0, 12)}… · TileIndex=${pubH.tileContractId.slice(0, 12)}… · CBOR=${pubH.cborBytes} B${mmNote}`;
        refreshLayerView();
        map.setSelectedPoint(createdHeavy.pointId);
        renderInspector(createdHeavy);
      } catch (err) {
        powStatusEl.textContent = `Heavy publish error: ${(err as Error).message}`;
      }
      return;
    }

    if (freenetWs?.delegateReady && layer.freenetLayerContractId) {
      powStatusEl.textContent = "Validating feature size (MAX_LIGHT_POINT_BYTES) before media upload…";
      try {
        const t0 = performance.now();
        const nowTs = liveNowTs();
        const liveTags = buildTags("freenet-p2p");

        // Guard #13 fix: check MAX_LIGHT_POINT_BYTES (4096 B) BEFORE uploading any MediaChunk (zero orphan chunks!)
        freenetWs.precheckPointSize(layer, {
          lat: geomCenter.lat,
          lon: geomCenter.lon,
          geometry: draftGeometry,
          vocabCode,
          provenance,
          createdTs: nowTs,
          bodyText: text,
          tags: liveTags,
          dagParentsHex,
          hasMediaPlaceholder: Boolean(selectedFile),
          hasPqExifPlaceholder: Boolean(selectedFile && isSelectedImage && attachPqExif),
        });

        const mediaRpcInputs: Array<{
          blob_hash_hex: string;
          mime_id: number;
          size_bytes: number;
          kind: number;
          capture_day_utc: number;
          exif_encrypted_hash_hex?: string | null;
        }> = [];
        const uiMediaAttachments: CivicPoint["media"] = [];

        if (selectedFile) {
          const rawBuf = new Uint8Array(await selectedFile.arrayBuffer());
          if (isSelectedImage) {
            powStatusEl.textContent = "Extracting EXIF DateTimeOriginal & stripping GPS/EXIF metadata…";
            const prepPhoto = await sanitizeAndPreparePhoto(
              rawBuf,
              selectedFile.type || "image/jpeg",
              nowTs,
              wasm
            );

            const resizeTag = prepPhoto.wasResized
              ? `resized ${(prepPhoto.originalSizeBytes / 1024).toFixed(0)}→${(prepPhoto.bytes.length / 1024).toFixed(0)} KB, `
              : "";
            const exifTag =
              prepPhoto.captureDateSource === "exif_datetime_original"
                ? `EXIF ${prepPhoto.rawExifDateTime} extracted & GPS/EXIF stripped`
                : "no EXIF date -> upload day UTC, metadata stripped";
            powStatusEl.textContent = `Publishing ${(prepPhoto.bytes.length / 1024).toFixed(1)} KB sanitized media (${resizeTag}${exifTag})…`;
            const uploaded = await freenetWs.publishMediaChunk(layer, prepPhoto.bytes, prepPhoto.mimeType);
            layer.freenetMediaContracts = layer.freenetMediaContracts ?? {};
            layer.freenetMediaContracts[uploaded.blobHashHex] = {
              contractId: uploaded.chunkContractId,
              keyHex: uploaded.chunkKeyHex,
              mimeType: uploaded.mimeType,
            };

            let pqEnvelopeHash: string | undefined;
            let pqEnvelopeHex: string | undefined;
            if (attachPqExif) {
              powStatusEl.textContent = "Sealing opt-in PQ EXIF envelope (ML-KEM-768 + X25519 + XChaCha20-Poly1305)…";
              let recipientBundleCborHex = recipientBundleInput;
              if (!recipientBundleCborHex) {
                const myPqSeed = await resolveCurrentPqSeedHex();
                recipientBundleCborHex = wasm.derivePqPublicBundle(myPqSeed).bundle_cbor_hex;
              }
              const exifJson = buildPqExifMetadataJson({
                sanitized: prepPhoto,
                fileName: selectedFile.name,
                coarseLat: geomCenter.lat,
                coarseLon: geomCenter.lon,
                sealedAtTs: nowTs,
              });
              const sealed = wasm.sealPqExifEnvelope({
                recipientBundleCborHex,
                plaintextJson: exifJson,
                entropyHex: random32BytesHex(),
                blobHashHex: uploaded.blobHashHex,
              });
              pqEnvelopeHash = sealed.envelope_hash_hex;
              pqEnvelopeHex = sealed.envelope_cbor_hex;
              layer.pqExifEnvelopes = layer.pqExifEnvelopes ?? {};
              layer.pqExifEnvelopes[pqEnvelopeHash] = pqEnvelopeHex;
            }

            mediaRpcInputs.push({
              blob_hash_hex: uploaded.blobHashHex,
              mime_id: uploaded.mimeId,
              size_bytes: uploaded.sizeBytes,
              kind: 0,
              capture_day_utc: prepPhoto.captureDayUtc,
              exif_encrypted_hash_hex: pqEnvelopeHash ?? null,
            });
            uiMediaAttachments.push({
              blobHash: uploaded.blobHashHex,
              kind: "Image",
              sizeBytes: uploaded.sizeBytes,
              mimeType: uploaded.mimeType,
              captureDayUtc: prepPhoto.captureDayUtc,
              captureDateSource: prepPhoto.captureDateSource,
              rawExifDateTime: prepPhoto.rawExifDateTime,
              freenetChunkContractId: uploaded.chunkContractId,
              freenetChunkKeyHex: uploaded.chunkKeyHex,
              hasPqExif: Boolean(pqEnvelopeHex),
              pqExifEnvelopeHash: pqEnvelopeHash,
              pqExifEnvelopeHex: pqEnvelopeHex,
            });
          } else {
            if (rawBuf.length === 0 || rawBuf.length > 512 * 1024) {
              throw new Error(
                `Attachment size ${(rawBuf.length / 1024).toFixed(1)} KiB exceeds MediaChunkContract limit (512 KiB).`
              );
            }
            const resolvedMime = inferNonImageMime(selectedFile);
            const isAudio = resolvedMime.startsWith("audio/");
            const mediaKindNum = isAudio ? 1 : 3;
            const mediaKindLabel: "Audio" | "Document" = isAudio ? "Audio" : "Document";
            const uploadDayUtc = Math.floor(nowTs / 86_400);
            powStatusEl.textContent = `Publishing ${(rawBuf.length / 1024).toFixed(1)} KB ${mediaKindLabel} (${resolvedMime}) to MediaChunkContract v0.2…`;
            const uploaded = await freenetWs.publishMediaChunk(layer, rawBuf, resolvedMime);
            layer.freenetMediaContracts = layer.freenetMediaContracts ?? {};
            layer.freenetMediaContracts[uploaded.blobHashHex] = {
              contractId: uploaded.chunkContractId,
              keyHex: uploaded.chunkKeyHex,
              mimeType: uploaded.mimeType,
            };
            mediaRpcInputs.push({
              blob_hash_hex: uploaded.blobHashHex,
              mime_id: uploaded.mimeId,
              size_bytes: uploaded.sizeBytes,
              kind: mediaKindNum,
              capture_day_utc: uploadDayUtc,
              exif_encrypted_hash_hex: null,
            });
            uiMediaAttachments.push({
              blobHash: uploaded.blobHashHex,
              kind: mediaKindLabel,
              sizeBytes: uploaded.sizeBytes,
              mimeType: uploaded.mimeType,
              captureDayUtc: uploadDayUtc,
              captureDateSource: "upload_day_utc",
              freenetChunkContractId: uploaded.chunkContractId,
              freenetChunkKeyHex: uploaded.chunkKeyHex,
            });
          }
        }

        const pub = await freenetWs.publishPointToBucket(
          layer,
          {
            lat: geomCenter.lat,
            lon: geomCenter.lon,
            geometry: draftGeometry,
            vocabCode,
            provenance,
            createdTs: nowTs,
            bodyText: text,
            tags: liveTags,
            dagParentsHex,
            media: mediaRpcInputs,
          },
          (msg) => {
            powStatusEl.textContent = msg;
          }
        );

        const isNewShard = !layer.freenetBuckets?.[pub.shardKey];
        layer.freenetBuckets = layer.freenetBuckets ?? {};
        layer.freenetBuckets[pub.shardKey] = {
          contractId: pub.bucketContractId,
          keyHex: pub.bucketKeyHex,
          cell: pub.pointCellU64,
          epoch: pub.epoch,
        };
        layer.freenetBucketContractId = pub.bucketContractId;
        layer.freenetBucketKeyHex = pub.bucketKeyHex;

        // Multi-user discovery: register every geographic shard in the layer's public ShardManifestContract v0.2!
        if (isNewShard || !layer.freenetShardManifestContractId) {
          powStatusEl.textContent = `Registering shard ${pub.pointCellU64.slice(-6)} in public ShardManifestContract v0.2…`;
          try {
            const reg = await freenetWs.registerActiveShardInManifest(
              layer,
              pub.pointCellU64,
              pub.epoch,
              layer.pointPowFloorQ8
            );
            layer.freenetShardManifestContractId = reg.manifestContractId;
            layer.freenetShardManifestKeyHex = reg.manifestKeyHex;
          } catch {
            // non-fatal if manifest update retries later
          }
        }

        // Reconcile authoritative state from the node after UPDATE and verify pid survived 360-pt cap!
        let authoritativeCount = 1;
        let evictedByCap = false;
        if (pub.wasUpdate) {
          const liveBucket = await freenetWs.getAndDecodeContract(
            pub.bucketContractId,
            layer.freenetMediaContracts,
            false,
            layer.pqExifEnvelopes
          );
          authoritativeCount = liveBucket.decodedBucketPoints?.length ?? 1;
          if (liveBucket.decodedBucketPoints) {
            reconcileBucketPointsOnLayer(layer, pub.bucketContractId, liveBucket.decodedBucketPoints);
            evictedByCap = !liveBucket.decodedBucketPoints.some((p) => p.pointId === pub.pointIdHex);
          }
        }
        layer.freenetBucketPointCounts = layer.freenetBucketPointCounts ?? {};
        layer.freenetBucketPointCounts[pub.shardKey] = authoritativeCount;

        const dtMs = (performance.now() - t0).toFixed(0);
        if (evictedByCap) {
          await persistWorkspace();
          refreshLayerView();
          powStatusEl.textContent = `Warning: feature ${pub.pointIdHex.slice(0, 12)}… was evicted by the 360-point cap on shard ${pub.pointCellU64.slice(-6)} (${authoritativeCount} pts on node).`;
          return;
        }

        const created =
          layer.points.find((p) => p.pointId === pub.pointIdHex) ??
          ({
            pointId: pub.pointIdHex,
            layerId: layer.layerId,
            authorPk: pub.authorPkHex,
            authorLabel: `pk:${pub.authorPkHex.slice(0, 8)}`,
            createdTs: nowTs,
            vocabCode,
            categoryLabel: VOCAB_LABELS[vocabCode] ?? "Civic Observation",
            provenance,
            isEvent: false,
            geometry: draftGeometry,
            bodyText: text,
            tags: liveTags,
            dagParents: dagParentsHex,
            countersigns: 0,
            disputes: 0,
            media: uiMediaAttachments,
            freenetBucketContractId: pub.bucketContractId,
          } as CivicPoint);
        // Preserve EXIF source label & PQ EXIF envelope on local object
        if (uiMediaAttachments.length > 0 && created.media.length > 0) {
          created.media[0].captureDateSource = uiMediaAttachments[0].captureDateSource;
          created.media[0].rawExifDateTime = uiMediaAttachments[0].rawExifDateTime;
          if (uiMediaAttachments[0].hasPqExif) {
            created.media[0].hasPqExif = true;
            created.media[0].pqExifEnvelopeHash = uiMediaAttachments[0].pqExifEnvelopeHash;
            created.media[0].pqExifEnvelopeHex = uiMediaAttachments[0].pqExifEnvelopeHex;
          }
        }
        mergePointsIntoLayer(layer, [created]);
        selectedPoint = created;
        freenetContractIdInput.value = pub.bucketContractId;
        await persistWorkspace();
        newTextEl.value = "";
        newPointTagsEl.value = "";
        newPointLinkParentEl.checked = false;
        newPointMediaEl.value = "";
        newPointPqExifEl.checked = false;
        newPointPqRecipientEl.value = "";
        newPointPqRecipientRow.style.display = "none";
        draftVertices = [];
        updateDraftGeometryUi();
        const pqNote = uiMediaAttachments[0]?.hasPqExif ? " + PQ-EXIF sealed" : "";
        const mediaNote =
          uiMediaAttachments.length > 0
            ? ` · MediaChunk=${uiMediaAttachments[0].freenetChunkContractId?.slice(0, 12)}… (${uiMediaAttachments[0].captureDateSource === "exif_datetime_original" ? `EXIF ${uiMediaAttachments[0].rawExifDateTime?.slice(0, 10)}` : uiMediaAttachments[0].kind}${pqNote})`
            : "";
        powStatusEl.textContent = `Published LIVE ${draftGeometry.kind} (${pub.wasUpdate ? "1-pt UPDATE" : "PUT"}) in ${dtMs} ms · Bucket=${pub.bucketContractId} · cell=${pub.pointCellU64.slice(-6)} · point=${pub.pointIdHex.slice(0, 12)}… (${authoritativeCount} pts)${mediaNote}`;
        refreshLayerView();
        map.setSelectedPoint(created.pointId);
        renderInspector(created);
      } catch (err) {
        powStatusEl.textContent = `Bucket publish error: ${(err as Error).message}`;
      }
      return;
    }

    const offlineMedia: CivicPoint["media"] = [];
    if (selectedFile) {
      try {
        const rawBuf = new Uint8Array(await selectedFile.arrayBuffer());
        if (isSelectedImage) {
          const prepPhoto = await sanitizeAndPreparePhoto(
            rawBuf,
            selectedFile.type || "image/jpeg",
            cutoffTs,
            wasm
          );
          const blobHash = wasm.blake3Hex(bytesToHex(prepPhoto.bytes));
          let pqEnvelopeHash: string | undefined;
          let pqEnvelopeHex: string | undefined;
          if (attachPqExif) {
            const recipientBundleCborHex =
              recipientBundleInput ||
              wasm.derivePqPublicBundle(await resolveCurrentPqSeedHex()).bundle_cbor_hex;
            const exifJson = buildPqExifMetadataJson({
              sanitized: prepPhoto,
              fileName: selectedFile.name,
              coarseLat: geomCenter.lat,
              coarseLon: geomCenter.lon,
              sealedAtTs: cutoffTs,
            });
            const sealed = wasm.sealPqExifEnvelope({
              recipientBundleCborHex,
              plaintextJson: exifJson,
              entropyHex: random32BytesHex(),
              blobHashHex: blobHash,
            });
            pqEnvelopeHash = sealed.envelope_hash_hex;
            pqEnvelopeHex = sealed.envelope_cbor_hex;
            layer.pqExifEnvelopes = layer.pqExifEnvelopes ?? {};
            layer.pqExifEnvelopes[pqEnvelopeHash] = pqEnvelopeHex;
          }
          offlineMedia.push({
            blobHash,
            kind: "Image",
            sizeBytes: prepPhoto.bytes.length,
            mimeType: prepPhoto.mimeType,
            captureDayUtc: prepPhoto.captureDayUtc,
            captureDateSource: prepPhoto.captureDateSource,
            rawExifDateTime: prepPhoto.rawExifDateTime,
            hasPqExif: Boolean(pqEnvelopeHex),
            pqExifEnvelopeHash: pqEnvelopeHash,
            pqExifEnvelopeHex: pqEnvelopeHex,
          });
        } else {
          if (rawBuf.length === 0 || rawBuf.length > 512 * 1024) {
            powStatusEl.textContent = `Attachment size ${(rawBuf.length / 1024).toFixed(1)} KiB exceeds 512 KiB limit.`;
            return;
          }
          const resolvedMime = inferNonImageMime(selectedFile);
          const isAudio = resolvedMime.startsWith("audio/");
          const blobHash = wasm.blake3Hex(bytesToHex(rawBuf));
          offlineMedia.push({
            blobHash,
            kind: isAudio ? "Audio" : "Document",
            sizeBytes: rawBuf.length,
            mimeType: resolvedMime,
            captureDayUtc: Math.floor(cutoffTs / 86_400),
            captureDateSource: "upload_day_utc",
          });
        }
      } catch (err) {
        powStatusEl.textContent = `Media preparation error: ${(err as Error).message}`;
        return;
      }
    }

    const offlineTags = buildTags("offline-preview");
    const e7 = toCoordE7(geomCenter);
    const t0 = performance.now();
    const signed = wasm.createSignedPointCbor({
      layerIdHex: layer.layerId,
      vocabIdHex: "aa".repeat(32),
      vocabCode,
      authorSeedHex: offlineSeedHex,
      latE7: e7.lat_e7,
      lonE7: e7.lon_e7,
      geometry: pointGeometryToRpc(draftGeometry),
      createdTs: cutoffTs,
      provenance,
      bodyText: text,
      secondaryTags: offlineTags,
      dagParentsHex,
      targetQ8: 10 * 256,
    });
    const dtMs = (performance.now() - t0).toFixed(1);
    const created: CivicPoint = {
      pointId: signed.point_id_hex.slice(0, 16),
      layerId: layer.layerId,
      authorPk: signed.author_pk_hex,
      authorLabel: "local-preview",
      createdTs: cutoffTs,
      vocabCode,
      categoryLabel: VOCAB_LABELS[vocabCode] ?? "Civic Observation",
      provenance,
      isEvent: false,
      geometry: draftGeometry,
      bodyText: text,
      tags: offlineTags,
      dagParents: dagParentsHex,
      countersigns: 0,
      disputes: 0,
      media: offlineMedia,
    };
    layer.points.push(created);
    await persistWorkspace();
    newTextEl.value = "";
    newPointTagsEl.value = "";
    newPointLinkParentEl.checked = false;
    newPointMediaEl.value = "";
    newPointPqExifEl.checked = false;
    newPointPqRecipientEl.value = "";
    newPointPqRecipientRow.style.display = "none";
    draftVertices = [];
    updateDraftGeometryUi();
    powStatusEl.textContent = `Local preview ${draftGeometry.kind} signed in ${dtMs} ms · nonce=${signed.pow_nonce} · CBOR=${signed.cbor_bytes} B${offlineMedia[0]?.hasPqExif ? " · PQ-EXIF sealed" : ""} (publish layer for live Freenet bucket)`;
    refreshLayerView();
    map.setSelectedPoint(created.pointId);
    renderInspector(created);
  });

  // PQ EXIF self-test
  document.getElementById("btn-pq-test")?.addEventListener("click", () => {
    if (!wasm) return;
    const t0 = performance.now();
    const res = wasm.pqSelfTest(
      `GPS=${draftCoord.lat},${draftCoord.lon};TS=${cutoffTs}`,
      "11".repeat(32),
      "22".repeat(32)
    );
    const dtMs = (performance.now() - t0).toFixed(1);
    pqStatusEl.textContent = res.roundtrip_ok
      ? `PQ OK in ${dtMs} ms · ML-KEM-768 ct=${res.mlkem768_ct_bytes}B · envelope=${res.envelope_cbor_bytes}B`
      : "PQ self-test failed";
  });

  // ModFilter composer (Block 2: live delegate-signed ModFilterContract v0.2 PUT/UPDATE when published!)
  document.getElementById("btn-mod-apply")?.addEventListener("click", async () => {
    const layer = layers[activeLayerIdx];
    try {
      const ev = appendModFilterEvent(layer, {
        action: modAction.value as ModAction,
        targetPointId: modTargetPoint.value || layer.points[0]?.pointId || "",
        targetMediaHash: modMediaHash.value,
        reason: modReason.value,
        declaredTs: freenetWs?.delegateReady && layer.freenetLayerContractId ? liveNowTs() : cutoffTs,
      });
      if (freenetWs?.delegateReady && layer.freenetLayerContractId) {
        modStatus.textContent = `Signing ModFilter rev=${ev.rev} inside user-delegate & syncing ModFilterContract v0.2…`;
        const live = await freenetWs.publishModFilterEvent(layer, {
          rev: ev.rev,
          declaredTs: ev.declaredTs,
          targetPointIdHex: ev.targetPointId,
          targetMediaHashHex: ev.targetMediaHash,
          action: ev.action,
          reasonCode: 1,
        });
        layer.freenetModFilterContractId = live.modFilterContractId;
        layer.freenetModFilterKeyHex = live.modFilterKeyHex;
        await persistWorkspace();
        modStatus.textContent = `ModFilter LIVE on Freenet! rev=${ev.rev} (${ev.action}) · ContractId=${live.modFilterContractId}`;
      } else {
        schedulePersistWorkspace();
        modStatus.textContent = `Event rev=${ev.rev} (${ev.action}) on ${ev.targetPointId} recorded locally.`;
      }
      refreshLayerView();
    } catch (err) {
      modStatus.textContent = `ModFilter error: ${(err as Error).message}`;
    }
  });

  // PoW Report composer (live delegate-signed + 14-bit PoW SignalContract when published!)
  document.getElementById("btn-pow-report")?.addEventListener("click", async () => {
    if (!wasm) return;
    const layer = layers[activeLayerIdx];
    const targetId = reportTargetPoint.value.trim() || layer.points[0]?.pointId || "pt-vatican-01";
    const reasonCode = Number(reportReason.value);
    const reasonLabel = reportReason.options[reportReason.selectedIndex]?.text || "Report";
    reportStatus.textContent = "Solving 14-bit BLAKE3 Report PoW…";
    try {
      if (freenetWs?.delegateReady && layer.freenetLayerContractId) {
        const nowTs = liveNowTs();
        const declaredDay = Math.floor(nowTs / 86_400);
        const nextSeq = reports.filter((r) => r.targetPointId === targetId).length + 1;
        const live = await freenetWs.publishSignalRecord(
          layer,
          {
            kind: "Report",
            targetIdHex: targetId,
            reasonCode,
            seq: nextSeq,
            declaredDay,
          },
          (checked) => {
            reportStatus.textContent = `14-bit Report PoW: ${checked} hashes…`;
          }
        );
        layer.freenetSignalContractId = live.signalContractId;
        layer.freenetSignalKeyHex = live.signalKeyHex;
        reports.push({
          targetPointId: targetId,
          reasonCode,
          reasonLabel,
          challengeHex: live.signalIdHex,
          targetQ8: 14 * 256,
          nonce: live.powNonce,
          attempts: live.powNonce + 1,
          elapsedMs: 0,
          verified: true,
        });
        await persistWorkspace();
        reportStatus.textContent = `PoW Report LIVE on Freenet SignalContract (${live.signalContractId.slice(0, 12)}…) · nonce=${live.powNonce} on ${targetId.slice(0, 12)}…`;
        if (selectedPoint && selectedPoint.pointId === targetId) {
          renderInspector(selectedPoint);
        }
        return;
      }
      const rec = await solvePowReport(wasm, {
        layerId: layer.layerId,
        targetPointId: targetId,
        reasonCode,
        reasonLabel,
        targetQ8: 11 * 256,
        onProgress: (checked) => {
          reportStatus.textContent = `PoW Report: ${checked} attempts…`;
        },
      });
      reports.push(rec);
      reportStatus.textContent = `PoW Report OK (${rec.elapsedMs} ms, nonce=${rec.nonce}, verified=${rec.verified}) on ${rec.targetPointId}`;
      if (selectedPoint && selectedPoint.pointId === targetId) {
        renderInspector(selectedPoint);
      }
    } catch (err) {
      reportStatus.textContent = `Report error: ${(err as Error).message}`;
    }
  });

  function renderForkNoticesList(layer: CivicLayer): void {
    const notices = layer.forkNotices ?? [];
    if (notices.length === 0) {
      forkNoticesList.innerHTML = `<div class="mono">No on-chain ForkNotices discovered on JoinContract for this layer yet.</div>`;
      return;
    }
    forkNoticesList.innerHTML = notices
      .map(
        (n) => `<div class="row" data-fork-notice="${n.noticeId}" style="padding:4px 6px;border:1px solid var(--panel-border);border-radius:6px;margin-bottom:0;flex-wrap:wrap;gap:4px;">
          <span class="mono" style="color:var(--accent);">Fork ${n.forkLayerId.slice(0, 12)}… · pk:${n.signerPk.slice(0, 8)} · tips=${n.parentSnapshotTips.length}</span>
          ${
            n.forkLayerContractId
              ? `<button data-inspect-fork-contract="${n.forkLayerContractId}" style="padding:2px 6px;font-size:11px;">GET Fork</button>`
              : ""
          }
        </div>`
      )
      .join("");
    forkNoticesList
      .querySelectorAll<HTMLButtonElement>("button[data-inspect-fork-contract]")
      .forEach((btn) => {
        btn.addEventListener("click", () => {
          const cid = btn.dataset.inspectForkContract;
          if (!cid) return;
          freenetContractIdInput.value = cid;
          document.getElementById("tab-btn-explore")?.click();
          document.getElementById("btn-freenet-get-contract")?.click();
        });
      });
  }

  // 1-Click Soft / Hard Fork
  function triggerFork(kind: ForkKind): void {
    if (!wasm) return;
    const parent = layers[activeLayerIdx];
    const res = createOneClickFork(parent, kind, forkName.value, cutoffTs, wasm);
    if (kind === "hard") {
      res.forkLayer.freenetJoinContractId = undefined;
      res.forkLayer.freenetJoinKeyHex = undefined;
      res.forkLayer.forkNotices = [];
      res.forkLayer.successions = [];
      res.forkLayer.safetyMods = [];
      res.forkLayer.freenetSignalContractId = undefined;
      res.forkLayer.freenetSignalKeyHex = undefined;
      res.forkLayer.freenetShardManifestContractId = undefined;
      res.forkLayer.freenetShardManifestKeyHex = undefined;
      res.forkLayer.freenetLdiContractId = undefined;
      res.forkLayer.freenetLdiKeyHex = undefined;
      res.forkLayer.freenetLdiRecordCborHex = undefined;
      res.forkLayer.freenetGenesisCborHex = undefined;
      res.forkLayer.pqExifEnvelopes = {};
    }
    layers.push(res.forkLayer);
    activeLayerIdx = layers.length - 1;
    void persistWorkspace();
    rebuildLayerDropdown();
    forkName.value = "";
    forkStatus.textContent =
      kind === "hard"
        ? `Hard Fork created (${res.forkLayer.layerId.slice(0, 12)}…) · tips=${res.capturedTips.length} · genesis=${res.requiredCreationBits.toFixed(2)} bits · promo=${res.promotionDecision.decision}`
        : `Local Soft Fork created · tips=${res.capturedTips.length} · 0 PoW`;
    refreshLayerView();
  }
  document.getElementById("btn-soft-fork")?.addEventListener("click", () => triggerFork("soft"));
  document.getElementById("btn-hard-fork")?.addEventListener("click", () => triggerFork("hard"));

  document.getElementById("btn-publish-fork-notice")?.addEventListener("click", async () => {
    const layer = layers[activeLayerIdx];
    if (!layer) return;
    if (!freenetWs?.delegateReady) {
      forkStatus.textContent = "Connect via live Freenet node with verified user-delegate first.";
      return;
    }
    if (
      !layer.freenetLayerContractId ||
      !layer.freenetGenesisCborHex ||
      !layer.parentLayerId ||
      !/^[0-9a-f]{64}$/i.test(layer.parentLayerId)
    ) {
      forkStatus.textContent =
        "Publish a Hard Fork of a Freenet-published parent layer first (needs parentLayerId + genesis CBOR).";
      return;
    }
    forkStatus.textContent = "Solving 12-bit ForkNotice PoW & publishing to parent JoinContract…";
    try {
      const nowTs = liveNowTs();
      const parentLayer = layers.find((l) => l.layerId === layer.parentLayerId);
      const fn = await freenetWs.publishForkNotice(
        layer.parentLayerId,
        layer.freenetGenesisCborHex,
        nowTs,
        {
          existingJoinContractId: parentLayer?.freenetJoinContractId,
          existingJoinKeyHex: parentLayer?.freenetJoinKeyHex,
          onProgress: (checked) => {
            forkStatus.textContent = `12-bit ForkNotice PoW: ${checked} hashes…`;
          },
        }
      );
      if (parentLayer) {
        parentLayer.freenetJoinContractId = fn.joinContractId;
        parentLayer.freenetJoinKeyHex = fn.joinKeyHex;
        try {
          const synced = await freenetWs.discoverForkNotices(parentLayer);
          parentLayer.forkNotices = synced.forkNotices;
        } catch {
          // keep local update if immediate GET fails
        }
      }
      await persistWorkspace();
      const msg = `ForkNotice LIVE on parent JoinContract (${fn.joinContractId.slice(0, 12)}…) · notice=${fn.noticeIdHex.slice(0, 12)}… · nonce=${fn.powNonce}`;
      forkStatus.textContent = msg;
      freenetSyncStatus.textContent = msg;
      refreshLayerView();
    } catch (err) {
      forkStatus.textContent = `ForkNotice error: ${(err as Error).message}`;
    }
  });

  function renderSuccessionList(layer: CivicLayer): void {
    const proposals = layer.successions ?? [];
    if (proposals.length === 0) {
      successionListEl.innerHTML = `<div class="mono">No active on-chain succession proposals for this layer yet.</div>`;
      return;
    }
    const myPk = freenetWs?.identityPublicKeyHex?.toLowerCase();
    const bundles = Object.values(layer.weightedAckBundles ?? {});
    successionListEl.innerHTML = proposals
      .map((s, idx) => {
        const youAcked = myPk ? s.ackPks.some((p) => p.toLowerCase() === myPk) : false;
        const claimBundles = bundles.filter((b) => b.claimId === s.claimId);
        const collectedWeight = claimBundles.reduce((acc, b) => acc + b.weight, 0);
        const badge =
          s.source === "layer"
            ? `Finalized (w=${s.totalWeight ?? 0})`
            : `acks=${s.ackCount}${youAcked ? " (you acked)" : ""}${collectedWeight > 0 ? ` · WeightedAcks=${collectedWeight}/32` : ""}`;
        return `<div class="row" data-succession-claim="${s.claimId}" style="padding:4px 6px;border:1px solid var(--panel-border);border-radius:6px;margin-bottom:0;flex-wrap:wrap;gap:4px;">
          <span class="mono" style="color:${s.source === "layer" ? "var(--emerald)" : "var(--amber)"};">claim:${s.claimId.slice(0, 10)}… · cand:pk:${s.candidatePk.slice(0, 8)} · d=${s.depth} · ${badge}</span>
          <div style="display:flex;gap:4px;flex-wrap:wrap;">
            <button ${idx === 0 ? 'id="btn-ack-succession" ' : ""}data-ack-claim="${s.claimId}" style="padding:2px 6px;font-size:11px;">Co-sign AbandonAck</button>
            ${
              s.source !== "layer"
                ? `<button data-sign-weighted-ack="${s.claimId}" style="padding:2px 6px;font-size:11px;" title="Sign a contributor WeightedAck using >= 4 of your PointHeaders across >= 2 days">Sign WeightedAck</button>
                   <button data-finalize-succession="${s.claimId}" style="padding:2px 6px;font-size:11px;" title="Submit full-quorum SuccessionSnapshot (weight >= 32) to LayerContract v0.2">Finalize Succession</button>`
                : ""
            }
          </div>
        </div>`;
      })
      .join("");

    successionListEl
      .querySelectorAll<HTMLButtonElement>("button[data-ack-claim]")
      .forEach((btn) => {
        btn.addEventListener("click", async () => {
          const claimId = btn.dataset.ackClaim;
          if (!claimId) return;
          const target = (layer.successions ?? []).find((x) => x.claimId === claimId);
          if (!target) return;
          if (freenetWs?.delegateReady && layer.freenetLayerContractId) {
            successionStatusEl.textContent = `Solving 12-bit AbandonAck PoW & co-signing claim ${claimId.slice(0, 10)}… on Freenet…`;
            try {
              const nowTs = liveNowTs();
              const declaredDay = Math.floor(nowTs / 86_400);
              const res = await freenetWs.publishSuccessionAck(
                layer,
                {
                  claimIdHex: target.claimId,
                  candidatePkHex: target.candidatePk,
                  depth: target.depth,
                  seq: 1,
                  declaredDay,
                },
                (checked) => {
                  successionStatusEl.textContent = `12-bit AbandonAck PoW: ${checked} hashes…`;
                }
              );
              layer.freenetSignalContractId = res.signalContractId;
              layer.freenetSignalKeyHex = res.signalKeyHex;
              mergeLayerSuccessions(layer, [
                {
                  claimId: res.claimIdHex,
                  candidatePk: res.candidatePkHex,
                  depth: res.depth,
                  ackCount: target.ackPks.includes(res.ackerPkHex)
                    ? target.ackCount
                    : target.ackCount + 1,
                  ackPks: Array.from(new Set([...target.ackPks, res.ackerPkHex])),
                  maxDeclaredDay: declaredDay,
                  source: "signal",
                },
              ]);
              try {
                const synced = await freenetWs.discoverLayerSignals(layer);
                if (synced.successions.length > 0) {
                  mergeLayerSuccessions(layer, synced.successions);
                }
              } catch {
                // local merge already applied
              }
              const updated = (layer.successions ?? []).find((x) => x.claimId === res.claimIdHex);
              await persistWorkspace();
              renderSuccessionList(layer);
              const msg = `AbandonAck LIVE on Freenet SignalContract (${res.signalContractId.slice(0, 12)}…) · claim=${res.claimIdHex.slice(0, 12)}… · acks=${updated?.ackCount ?? target.ackCount} · nonce=${res.powNonce}`;
              successionStatusEl.textContent = msg;
              freenetSyncStatus.textContent = msg;
            } catch (err) {
              successionStatusEl.textContent = `AbandonAck error: ${(err as Error).message}`;
            }
            return;
          }
          const localAcker = `local-${Date.now().toString(16)}`;
          target.ackPks = Array.from(new Set([...target.ackPks, localAcker]));
          target.ackCount = target.ackPks.length;
          schedulePersistWorkspace();
          renderSuccessionList(layer);
          successionStatusEl.textContent = `Local AbandonAck added to claim ${claimId.slice(0, 10)}… (acks=${target.ackCount}).`;
        });
      });

    successionListEl
      .querySelectorAll<HTMLButtonElement>("button[data-sign-weighted-ack]")
      .forEach((btn) => {
        btn.addEventListener("click", async () => {
          const claimId = btn.dataset.signWeightedAck;
          if (!claimId) return;
          if (!freenetWs?.delegateReady || !freenetWs.identityPublicKeyHex || !layer.freenetLayerContractId) {
            successionStatusEl.textContent = "Connect to Freenet with an active published layer to sign a WeightedAck.";
            return;
          }
          const myPkHex = freenetWs.identityPublicKeyHex.toLowerCase();
          const headers = layer.points
            .filter((p) => p.authorPk.toLowerCase() === myPkHex && p.headerCborHex)
            .map((p) => p.headerCborHex!);
          successionStatusEl.textContent = `Checking ${headers.length} synced PointHeader(s) & signing WeightedAck in user-delegate…`;
          try {
            const nowTs = liveNowTs();
            const res = await freenetWs.signWeightedAckForSuccession(layer, {
              claimIdHex: claimId,
              observedCanarySeq: Math.max(1, layer.ownerCanarySeq ?? 1),
              lastCanaryTs: Math.max(0, Math.floor(layer.ownerCanaryTs || 0)),
              evidenceHeadersCborHex: headers,
              declaredDay: Math.floor(nowTs / 86_400),
            });
            layer.weightedAckBundles = layer.weightedAckBundles ?? {};
            layer.weightedAckBundles[`${res.claimIdHex}:${res.ackerPkHex}`] = {
              claimId: res.claimIdHex,
              ackerPk: res.ackerPkHex,
              weight: res.baseWeight,
              ackCborHex: res.ackCborHex,
            };
            const ackInput = document.getElementById("succession-ack-input") as HTMLInputElement | null;
            if (ackInput) ackInput.value = res.ackCborHex;
            renderSuccessionList(layer);
            successionStatusEl.textContent = `WeightedAck signed! weight=${res.baseWeight} (${res.headerCount} headers across ${res.distinctDays} days) · CBOR placed in Import box for sharing.`;
          } catch (err) {
            successionStatusEl.textContent = `WeightedAck not eligible yet: ${(err as Error).message}`;
          }
        });
      });

    successionListEl
      .querySelectorAll<HTMLButtonElement>("button[data-finalize-succession]")
      .forEach((btn) => {
        btn.addEventListener("click", async () => {
          const claimId = btn.dataset.finalizeSuccession;
          if (!claimId) return;
          const target = (layer.successions ?? []).find((x) => x.claimId === claimId);
          if (!target) return;
          if (!freenetWs?.delegateReady || !layer.freenetLayerContractId || !layer.freenetLayerKeyHex) {
            successionStatusEl.textContent = "Connect to Freenet with an active published layer to finalize SuccessionSnapshot.";
            return;
          }
          const claimAcks = Object.values(layer.weightedAckBundles ?? {})
            .filter((b) => b.claimId === claimId)
            .map((b) => b.ackCborHex);
          if (claimAcks.length === 0) {
            successionStatusEl.textContent =
              "No WeightedAcks collected for this claim yet. Contributors must click 'Sign WeightedAck' (≥ 4 PointHeaders across ≥ 2 days) and share/import their CBOR until total weight ≥ 32.";
            return;
          }
          successionStatusEl.textContent = `Verifying ${claimAcks.length} WeightedAck(s) & submitting SuccessionSnapshot UPDATE to LayerContract v0.2…`;
          try {
            const res = await freenetWs.publishSuccessionSnapshotUpdate(layer, {
              depth: target.depth,
              newOwnerPkHex: target.candidatePk,
              lastCanarySeq: Math.max(1, layer.ownerCanarySeq ?? 1),
              lastCanaryTs: Math.max(0, Math.floor(layer.ownerCanaryTs || 0)),
              weightedAcksCborHex: claimAcks,
              qSuccessionMin: 32,
            });
            target.source = "layer";
            target.totalWeight = res.totalWeight;
            layer.ownerPk = target.candidatePk;
            await persistWorkspace();
            renderSuccessionList(layer);
            refreshLayerView();
            const msg = `Succession FINALIZED LIVE on LayerContract v0.2 (${res.contractId.slice(0, 12)}…) · new owner pk:${target.candidatePk.slice(0, 12)}… · weight=${res.totalWeight}/${res.qSuccessionMin}`;
            successionStatusEl.textContent = msg;
            freenetSyncStatus.textContent = msg;
          } catch (err) {
            successionStatusEl.textContent = `Finalize Succession: ${(err as Error).message}`;
          }
        });
      });
  }

  document.getElementById("btn-import-weighted-ack")?.addEventListener("click", () => {
    if (!wasm) return;
    const layer = layers[activeLayerIdx];
    if (!layer) return;
    const ackInput = document.getElementById("succession-ack-input") as HTMLInputElement | null;
    const rawHex = (ackInput?.value ?? "").trim().toLowerCase();
    if (!/^[0-9a-f]{64,}$/.test(rawHex)) {
      successionStatusEl.textContent = "Paste a valid WeightedAck CBOR hex bundle first.";
      return;
    }
    const proposal = (layer.successions ?? [])[0];
    if (!proposal) {
      successionStatusEl.textContent = "No active succession proposal on this layer yet.";
      return;
    }
    try {
      const check = wasm.assembleSuccessionSnapshot({
        layerIdHex: layer.layerId,
        depth: proposal.depth,
        prevOwnerPkHex: layer.ownerPk,
        lastCanarySeq: Math.max(1, layer.ownerCanarySeq ?? 1),
        lastCanaryTs: Math.max(0, Math.floor(layer.ownerCanaryTs || 0)),
        newOwnerPkHex: proposal.candidatePk,
        weightedAcksCborHex: [rawHex],
        minPointPowQ8: layer.genesisPointPowFloorQ8 ?? layer.pointPowFloorQ8,
        qSuccessionMin: 32,
      });
      layer.weightedAckBundles = layer.weightedAckBundles ?? {};
      const key = `${check.claim_id_hex}:${wasm.blake3Hex(rawHex).slice(0, 16)}`;
      layer.weightedAckBundles[key] = {
        claimId: check.claim_id_hex,
        ackerPk: key,
        weight: check.total_weight,
        ackCborHex: rawHex,
      };
      if (ackInput) ackInput.value = "";
      renderSuccessionList(layer);
      successionStatusEl.textContent = `Imported verified WeightedAck (+${check.total_weight} weight) for claim ${check.claim_id_hex.slice(0, 12)}….`;
    } catch (err) {
      successionStatusEl.textContent = `WeightedAck rejected: ${(err as Error).message}`;
    }
  });

  document.getElementById("btn-propose-succession")?.addEventListener("click", async () => {
    if (!wasm) return;
    const layer = layers[activeLayerIdx];
    if (!layer) return;
    if (freenetWs?.delegateReady && freenetWs.identityPublicKeyHex && layer.freenetLayerContractId) {
      successionStatusEl.textContent =
        "Computing canonical Succession claim_id & solving 12-bit AbandonAck PoW…";
      try {
        const nowTs = liveNowTs();
        const declaredDay = Math.floor(nowTs / 86_400);
        const candidatePkHex = freenetWs.identityPublicKeyHex;
        const res = await freenetWs.publishSuccessionAck(
          layer,
          {
            candidatePkHex,
            depth: 1,
            seq: 1,
            declaredDay,
          },
          (checked) => {
            successionStatusEl.textContent = `12-bit Succession PoW: ${checked} hashes…`;
          }
        );
        layer.freenetSignalContractId = res.signalContractId;
        layer.freenetSignalKeyHex = res.signalKeyHex;
        mergeLayerSuccessions(layer, [
          {
            claimId: res.claimIdHex,
            candidatePk: res.candidatePkHex,
            depth: res.depth,
            ackCount: 1,
            ackPks: [res.ackerPkHex],
            maxDeclaredDay: declaredDay,
            source: "signal",
          },
        ]);
        try {
          const synced = await freenetWs.discoverLayerSignals(layer);
          if (synced.successions.length > 0) {
            mergeLayerSuccessions(layer, synced.successions);
          }
        } catch {
          // local merge already applied
        }
        const updated = (layer.successions ?? []).find((x) => x.claimId === res.claimIdHex);
        await persistWorkspace();
        renderSuccessionList(layer);
        const msg = `Succession proposal LIVE on Freenet (${res.signalContractId.slice(0, 12)}…) · claim=${res.claimIdHex.slice(0, 12)}… · cand=pk:${res.candidatePkHex.slice(0, 8)} · acks=${updated?.ackCount ?? 1}`;
        successionStatusEl.textContent = msg;
        freenetSyncStatus.textContent = msg;
      } catch (err) {
        successionStatusEl.textContent = `Succession proposal error: ${(err as Error).message}`;
      }
      return;
    }
    const candidatePk = wasm.blake3Hex(offlineSeedHex);
    const prevOwnerPk = /^[0-9a-f]{64}$/i.test(layer.ownerPk)
      ? layer.ownerPk
      : wasm.blake3Hex(bytesToHex(new TextEncoder().encode(layer.ownerPk)));
    const layerIdHex = /^[0-9a-f]{64}$/i.test(layer.layerId)
      ? layer.layerId
      : wasm.blake3Hex(bytesToHex(new TextEncoder().encode(layer.layerId)));
    const cid = wasm.computeSuccessionClaimId({
      layerIdHex,
      depth: 1,
      prevOwnerPkHex: prevOwnerPk,
      lastCanarySeq: Math.max(1, layer.ownerCanarySeq ?? 1),
      lastCanaryTs: Math.max(0, Math.floor(layer.ownerCanaryTs || 0)),
      candidatePkHex: candidatePk,
    });
    mergeLayerSuccessions(layer, [
      {
        claimId: cid.claim_id_hex,
        candidatePk,
        depth: 1,
        ackCount: 1,
        ackPks: [candidatePk],
        source: "signal",
      },
    ]);
    schedulePersistWorkspace();
    renderSuccessionList(layer);
    successionStatusEl.textContent = `Local succession proposal created · claim=${cid.claim_id_hex.slice(0, 12)}… · acks=1 (publish layer for live Freenet co-signing).`;
  });

  // OwnerCanary refresh (Block 2: live delegate-signed LayerContract v0.2 UPDATE!) & Contested Succession audit
  document.getElementById("btn-canary-refresh")?.addEventListener("click", async () => {
    if (!wasm) return;
    const layer = layers[activeLayerIdx];
    const nextSeq = Math.max(canarySeq, layer.ownerCanarySeq ?? 1) + 1;
    if (freenetWs?.delegateReady && layer.freenetLayerContractId && layer.freenetLayerKeyHex) {
      const nowTs = liveNowTs();
      canaryStatusEl.textContent = `Signing OwnerCanary seq=${nextSeq} inside user-delegate & updating LayerContract v0.2…`;
      try {
        const res = await freenetWs.publishOwnerCanaryUpdate(layer, nextSeq, nowTs);
        canarySeq = res.seq;
        layer.ownerCanarySeq = res.seq;
        layer.ownerCanaryTs = nowTs;
        await persistWorkspace();
        canaryStatusEl.textContent = `OwnerCanary LIVE UPDATE OK! seq=${res.seq} · canaryId=${res.canaryIdHex.slice(0, 14)}… · Contract=${res.contractId.slice(0, 12)}…`;
        refreshLayerView();
      } catch (err) {
        canaryStatusEl.textContent = `OwnerCanary UPDATE error: ${(err as Error).message}`;
      }
      return;
    }
    const refreshed = refreshOwnerCanary(layer, nextSeq - 1, cutoffTs, wasm);
    canarySeq = refreshed.seq;
    layer.ownerCanarySeq = refreshed.seq;
    schedulePersistWorkspace();
    canaryStatusEl.textContent = `OwnerCanary seq=${refreshed.seq} refreshed locally · anchor=${refreshed.freshnessAnchorHex.slice(0, 16)}…`;
    refreshLayerView();
  });

  document.getElementById("btn-audit-contested")?.addEventListener("click", () => {
    if (!wasm) return;
    const audit = auditSuccessionQuorum(wasm, 35, 17.5, 200.0);
    successionStatusEl.textContent = `${audit.uiHeadline} (Q_min=${audit.qMin}, α=${audit.alpha})`;
  });

  // Zero-Creator-Power & Evergreen LDI handlers
  btnFavLayer.addEventListener("click", () => {
    const layer = layers[activeLayerIdx];
    if (!layer) return;
    ensureLayerGovDefaults(layer, cutoffTs);
    layer.favorite = !layer.favorite;
    vitalityStatus.textContent = layer.favorite
      ? "Pinned to local Favorites ★ (use '✓ Still Valid' to send an on-chain Evergreen LDI vote)."
      : "Removed from local Favorites.";
    void persistWorkspace();
    rebuildLayerDropdown();
    refreshLayerView();
  });

  document.getElementById("btn-layer-still-valid")?.addEventListener("click", async () => {
    if (!wasm) return;
    const layer = layers[activeLayerIdx];
    if (!layer) return;
    const nowTs = liveNowTs();
    if (freenetWs?.connected && layer.freenetLdiContractId && layer.freenetLdiRecordCborHex) {
      vitalityStatus.textContent = "Solving 17-bit Evergreen LayerVote PoW & updating live LdiAnnounceContract…";
      try {
        const live = await freenetWs.publishLdiVitalityPing(layer, 1, nowTs);
        ensureLayerGovDefaults(layer, nowTs);
        layer.vitality!.layerVotes += live.weight;
        layer.vitality!.lastPingTs = nowTs;
        await persistWorkspace();
        vitalityStatus.textContent = `Evergreen LayerVote LIVE on LDI (${live.ldiContractId.slice(0, 12)}…) · +${live.weight} vitality!`;
        refreshLayerView();
      } catch (err) {
        vitalityStatus.textContent = `VitalityPing error: ${(err as Error).message}`;
      }
      return;
    }
    const res = solveVitalityPingPow(wasm, layer, "LayerVote", cutoffTs);
    schedulePersistWorkspace();
    vitalityStatus.textContent = `LayerVote PoW OK (${res.elapsedMs.toFixed(1)} ms, nonce=${res.nonce}) · Evergreen=${res.vitalityScore}`;
    refreshLayerView();
  });

  document.getElementById("btn-signal-deboost")?.addEventListener("click", async () => {
    if (!wasm) return;
    const layer = layers[activeLayerIdx];
    const nowTs = liveNowTs();
    if (freenetWs?.connected && layer.freenetLayerContractId) {
      vitalityStatus.textContent = "Solving 18-bit 72h Deboost PoW & publishing to PowSignalContract…";
      try {
        const live = await freenetWs.publishPowSignalBallot(layer, "Deboost", nowTs);
        ensureLayerGovDefaults(layer, nowTs);
        layer.powSignal!.deboostUnits += live.workUnits;
        await persistWorkspace();
        vitalityStatus.textContent = `72h Deboost LIVE on Freenet PowSignal (${live.signalContractId.slice(0, 12)}…) · +${live.workUnits}u · Status=${evaluatePowSignalStatus(layer)}`;
        refreshLayerView();
      } catch (err) {
        vitalityStatus.textContent = `PowSignal Deboost error: ${(err as Error).message}`;
      }
      return;
    }
    const res = submitPowSignalBallot(wasm, layer, "Deboost", cutoffTs);
    schedulePersistWorkspace();
    vitalityStatus.textContent = `72h Deboost PoW +${res.workUnits}u (${res.elapsedMs.toFixed(1)} ms) · Status=${res.status}`;
    refreshLayerView();
  });

  document.getElementById("btn-signal-defend")?.addEventListener("click", async () => {
    if (!wasm) return;
    const layer = layers[activeLayerIdx];
    const nowTs = liveNowTs();
    if (freenetWs?.connected && layer.freenetLayerContractId) {
      vitalityStatus.textContent = "Solving 18-bit 72h Defend PoW & publishing to PowSignalContract…";
      try {
        const live = await freenetWs.publishPowSignalBallot(layer, "Defend", nowTs);
        ensureLayerGovDefaults(layer, nowTs);
        layer.powSignal!.defendUnits += live.workUnits;
        await persistWorkspace();
        vitalityStatus.textContent = `72h Defend LIVE on Freenet PowSignal (${live.signalContractId.slice(0, 12)}…) · +${live.workUnits}u · Status=${evaluatePowSignalStatus(layer)}`;
        refreshLayerView();
      } catch (err) {
        vitalityStatus.textContent = `PowSignal Defend error: ${(err as Error).message}`;
      }
      return;
    }
    const res = submitPowSignalBallot(wasm, layer, "Defend", cutoffTs);
    schedulePersistWorkspace();
    vitalityStatus.textContent = `72h Defend PoW +${res.workUnits}u (${res.elapsedMs.toFixed(1)} ms) · Status=${res.status}`;
    refreshLayerView();
  });

  document.getElementById("btn-export-snapshot")?.addEventListener("click", () => {
    const layer = layers[activeLayerIdx];
    const json = exportLayerSnapshotJson(layer);
    const blob = new Blob([json], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `geolattice-${layer.layerId.slice(0, 12)}.geolattice.json`;
    a.click();
    URL.revokeObjectURL(url);
    vitalityStatus.textContent = `Exported portable layer snapshot (${(json.length / 1024).toFixed(1)} KB).`;
  });

  document.getElementById("btn-overlay-redact")?.addEventListener("click", async () => {
    const layer = layers[activeLayerIdx];
    ensureLayerGovDefaults(layer, cutoffTs);
    const pid = modTargetPoint.value.trim() || selectedPoint?.pointId || layer.points[0]?.pointId;
    const phrase = overlayRedactPhrase.value.trim();
    if (!pid || !phrase) {
      overlayStatus.textContent = "Enter a target point_id and phrase to redact.";
      return;
    }
    if (freenetWs?.delegateReady && layer.freenetLayerContractId) {
      overlayStatus.textContent = `Signing RedactPoint "${phrase}" inside user-delegate & syncing ModFilterContract v0.2…`;
      try {
        const res = await freenetWs.publishRedactPointOverlay(layer, pid, [phrase], liveNowTs());
        if (layer.ownerPk === freenetWs.identityPublicKeyHex) {
          layer.freenetModFilterContractId = res.modFilterContractId;
          layer.freenetModFilterKeyHex = res.modFilterKeyHex;
        }
        layer.overlayRedactions!.push({ pointId: pid, phrases: [phrase] });
        overlayRedactPhrase.value = "";
        await persistWorkspace();
        overlayStatus.textContent = `RedactPoint LIVE on Freenet (${res.modFilterContractId.slice(0, 12)}…) redacted "${phrase}" on ${pid.slice(0, 12)}….`;
        if (selectedPoint?.pointId === pid) renderInspector(selectedPoint);
      } catch (err) {
        overlayStatus.textContent = `RedactPoint error: ${(err as Error).message}`;
      }
      return;
    }
    layer.overlayRedactions!.push({ pointId: pid, phrases: [phrase] });
    overlayRedactPhrase.value = "";
    void persistWorkspace();
    overlayStatus.textContent = `Community Overlay redacted "${phrase}" on ${pid}.`;
    if (selectedPoint?.pointId === pid) renderInspector(selectedPoint);
  });

  document.getElementById("btn-overlay-note")?.addEventListener("click", async () => {
    const layer = layers[activeLayerIdx];
    ensureLayerGovDefaults(layer, cutoffTs);
    const pid = modTargetPoint.value.trim() || selectedPoint?.pointId || layer.points[0]?.pointId;
    const note = overlayNoteText.value.trim();
    if (!pid || !note) {
      overlayStatus.textContent = "Enter a target point_id and ModNote text.";
      return;
    }
    if (freenetWs?.delegateReady && layer.freenetLayerContractId) {
      overlayStatus.textContent = "Signing Community ModNote inside user-delegate & syncing ModFilterContract v0.2…";
      try {
        const res = await freenetWs.publishModNoteOverlay(layer, pid, note, liveNowTs());
        if (layer.ownerPk === freenetWs.identityPublicKeyHex) {
          layer.freenetModFilterContractId = res.modFilterContractId;
          layer.freenetModFilterKeyHex = res.modFilterKeyHex;
        }
        layer.overlayNotes!.push({
          pointId: pid,
          note,
          actor: `pk:${(freenetWs.identityPublicKeyHex ?? "mod").slice(0, 8)}`,
        });
        overlayNoteText.value = "";
        await persistWorkspace();
        overlayStatus.textContent = `Community ModNote LIVE on Freenet (${res.modFilterContractId.slice(0, 12)}…) on ${pid.slice(0, 12)}….`;
        if (selectedPoint?.pointId === pid) renderInspector(selectedPoint);
      } catch (err) {
        overlayStatus.textContent = `ModNote error: ${(err as Error).message}`;
      }
      return;
    }
    layer.overlayNotes!.push({ pointId: pid, note, actor: "community-overlay" });
    overlayNoteText.value = "";
    void persistWorkspace();
    overlayStatus.textContent = `Community ModNote attached to ${pid}.`;
    if (selectedPoint?.pointId === pid) renderInspector(selectedPoint);
  });

  document.getElementById("btn-presidio-advance")?.addEventListener("click", async () => {
    const layer = layers[activeLayerIdx];
    ensureLayerGovDefaults(layer, cutoffTs);
    const nextEpoch = layer.presidio!.epoch + 1;
    if (freenetWs?.delegateReady && layer.freenetLayerContractId && layer.freenetLayerKeyHex) {
      presidioStatus.textContent = `Signing PresidioEpochAdvance E${nextEpoch} inside user-delegate & updating LayerContract v0.2…`;
      try {
        const res = await freenetWs.publishPresidioEpochAdvance(layer, nextEpoch);
        layer.presidio!.epoch = res.presidioEpoch;
        layer.presidio!.mediaInEpoch = 0;
        await persistWorkspace();
        presidioStatus.textContent = `Presidio Epoch LIVE on Freenet! Epoch ${res.presidioEpoch} · Contract=${res.contractId.slice(0, 12)}…`;
        refreshLayerView();
        if (selectedPoint) renderInspector(selectedPoint);
      } catch (err) {
        presidioStatus.textContent = `Presidio UPDATE error: ${(err as Error).message}`;
      }
      return;
    }
    layer.presidio!.epoch = nextEpoch;
    layer.presidio!.mediaInEpoch = 0;
    void persistWorkspace();
    presidioStatus.textContent = `Presidio advanced to Epoch ${layer.presidio!.epoch} · media counter reset.`;
    refreshLayerView();
    if (selectedPoint) renderInspector(selectedPoint);
  });

  function renderSafetyModList(layer: CivicLayer): void {
    const mods = layer.safetyMods ?? [];
    if (mods.length === 0) {
      safetyModList.innerHTML = `<div class="mono">No delegated Safety Mods yet (Owner-only retirement).</div>`;
      return;
    }
    safetyModList.innerHTML = mods
      .map(
        (m) => `<div class="row" style="padding:4px 6px;border:1px solid var(--panel-border);border-radius:6px;margin-bottom:0;">
          <span class="mono" style="color:${m.revoked ? "var(--rose)" : "var(--emerald)"};">pk:${m.modPk.slice(0, 12)}… · seq=${m.delegatedSeq} · ${m.revoked ? "Revoked" : "Active"}</span>
          ${m.revoked ? "" : `<button data-revoke-mod="${m.delegationId}" style="padding:2px 6px;font-size:11px;">Revoke</button>`}
        </div>`
      )
      .join("");
    safetyModList.querySelectorAll<HTMLButtonElement>("button[data-revoke-mod]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const did = btn.dataset.revokeMod;
        if (!did) return;
        const target = (layer.safetyMods ?? []).find((x) => x.delegationId === did);
        if (!target) return;
        if (freenetWs?.delegateReady && layer.freenetLayerContractId && layer.freenetLayerKeyHex) {
          safetyModStatus.textContent = `Signing SafetyModRevocation inside user-delegate & updating LayerContract v0.2…`;
          try {
            const res = await freenetWs.publishSafetyModRevocation(layer, did);
            target.revoked = true;
            await persistWorkspace();
            safetyModStatus.textContent = `SafetyMod REVOKED LIVE on Freenet (${res.revocationIdHex.slice(0, 12)}…) · pk:${target.modPk.slice(0, 10)}…`;
            renderSafetyModList(layer);
    renderForkNoticesList(layer);
    renderSuccessionList(layer);
          } catch (err) {
            safetyModStatus.textContent = `SafetyMod revoke error: ${(err as Error).message}`;
          }
          return;
        }
        target.revoked = true;
        renderSafetyModList(layer);
    renderForkNoticesList(layer);
    renderSuccessionList(layer);
      });
    });
  }

  document.getElementById("btn-delegate-safety-mod")?.addEventListener("click", async () => {
    const layer = layers[activeLayerIdx];
    if (!layer) return;
    const modPk = safetyModPkInput.value.trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(modPk)) {
      safetyModStatus.textContent = "Enter a valid 64-character hex Ed25519 public key.";
      return;
    }
    const nextSeq = (layer.safetyMods ?? []).reduce((m, x) => Math.max(m, x.delegatedSeq), 0) + 1;
    if (freenetWs?.delegateReady && layer.freenetLayerContractId && layer.freenetLayerKeyHex) {
      safetyModStatus.textContent = `Signing SafetyModDelegation (seq=${nextSeq}) inside user-delegate & updating LayerContract v0.2…`;
      try {
        const res = await freenetWs.publishSafetyModDelegation(layer, modPk, nextSeq);
        layer.safetyMods = layer.safetyMods ?? [];
        layer.safetyMods.push({
          delegationId: res.delegationIdHex,
          ownerPk: freenetWs.identityPublicKeyHex ?? layer.ownerPk,
          modPk: res.modPkHex,
          delegatedSeq: nextSeq,
          revoked: false,
          delegationCborHex: res.delegationCborHex,
        });
        safetyModPkInput.value = "";
        await persistWorkspace();
        safetyModStatus.textContent = `SafetyMod DELEGATED LIVE on Freenet! pk:${res.modPkHex.slice(0, 12)}… · id=${res.delegationIdHex.slice(0, 12)}…`;
        renderSafetyModList(layer);
    renderForkNoticesList(layer);
    renderSuccessionList(layer);
      } catch (err) {
        safetyModStatus.textContent = `SafetyMod delegation error: ${(err as Error).message}`;
      }
      return;
    }
    layer.safetyMods = layer.safetyMods ?? [];
    layer.safetyMods.push({
      delegationId: `local-${Date.now()}`,
      ownerPk: layer.ownerPk,
      modPk,
      delegatedSeq: nextSeq,
      revoked: false,
      delegationCborHex: "",
    });
    safetyModPkInput.value = "";
    safetyModStatus.textContent = `SafetyMod pk:${modPk.slice(0, 12)}… delegated in local preview.`;
    renderSafetyModList(layer);
    renderForkNoticesList(layer);
    renderSuccessionList(layer);
  });

  document.getElementById("btn-raid-mode")?.addEventListener("click", async () => {
    const layer = layers[activeLayerIdx];
    ensureLayerGovDefaults(layer, cutoffTs);
    const nextEpoch = (layer.raidPowEpoch ?? 0) + 1;
    const elevatedFloorQ8 = Math.min(21 * 256, layer.pointPowFloorQ8 + 2 * 256);
    if (freenetWs?.delegateReady && layer.freenetLayerContractId && layer.freenetLayerKeyHex) {
      presidioStatus.textContent = `Signing RaidPowEpoch E${nextEpoch} (${(elevatedFloorQ8 / 256).toFixed(1)} bits) inside user-delegate & updating LayerContract v0.2…`;
      try {
        const res = await freenetWs.publishRaidPowEpochUpdate(layer, nextEpoch, elevatedFloorQ8);
        layer.raidPowEpoch = res.powEpoch;
        layer.pointPowFloorQ8 = res.elevatedPointPowQ8;
        await persistWorkspace();
        presidioStatus.textContent = `Raid Mode LIVE on Freenet! Epoch ${res.powEpoch} · point floor ${(res.elevatedPointPowQ8 / 256).toFixed(1)} bits · Contract=${res.contractId.slice(0, 12)}…`;
        refreshLayerView();
      } catch (err) {
        presidioStatus.textContent = `Raid Mode UPDATE error: ${(err as Error).message}`;
      }
      return;
    }
    layer.raidPowEpoch = nextEpoch;
    layer.pointPowFloorQ8 = elevatedFloorQ8;
    void persistWorkspace();
    presidioStatus.textContent = `Raid Mode Epoch ${layer.raidPowEpoch} active · point floor ${(layer.pointPowFloorQ8 / 256).toFixed(1)} bits (existing points grandfathered).`;
    refreshLayerView();
  });

  // Load WASM + probe Freenet node (badge is NEVER green until WS + delegate command actually succeed!)
  try {
    wasm = await GeoLatticeWasm.loadBrowser("./geolattice_common.wasm");
    wasmStatus.textContent = "WASM: geolattice-common OK";
    wasmStatus.className = "pill ok";
  } catch (err) {
    wasmStatus.textContent = `WASM error: ${(err as Error).message}`;
    wasmStatus.className = "pill warn";
  }

  /** Multi-user Freenet LDI discovery: fetches public LdiAnnounceContracts + ShardManifests + SpatialBuckets + PowSignals! */
  async function discoverFromFreenetLdi(selectFirstDiscovered = false): Promise<{
    discoveredCount: number;
    syncedPoints: number;
  }> {
    if (!freenetWs?.connected) return { discoveredCount: 0, syncedPoints: 0 };
    if (ldiDiscoveryInFlight) {
      // Concurrency lock: wait for in-flight discovery instead of pushing duplicate layer entries!
      return ldiDiscoveryInFlight;
    }
    const run = (async (): Promise<{ discoveredCount: number; syncedPoints: number }> => {
    const vp = map.getViewport();
    const activeCenter = layers[activeLayerIdx]?.center ?? { lat: vp.centerLat, lon: vp.centerLon };
    const rawProbes: Array<{ tier: 0 | 1 | 2 | 3; lat: number; lon: number }> = [
      { tier: 3, lat: activeCenter.lat, lon: activeCenter.lon },
      { tier: 3, lat: vp.centerLat, lon: vp.centerLon },
      { tier: 2, lat: activeCenter.lat, lon: activeCenter.lon },
      { tier: 1, lat: activeCenter.lat, lon: activeCenter.lon },
      { tier: 0, lat: 0, lon: 0 },
    ];
    const probeKeys = new Set<string>();
    const probes = rawProbes.filter((p) => {
      const k = `${p.tier}:${Math.round(p.lat * 2)}:${Math.round(p.lon * 2)}`;
      if (probeKeys.has(k)) return false;
      probeKeys.add(k);
      return true;
    });
    const seenLdiIds = new Set<string>();
    let discoveredCount = 0;
    let syncedPoints = 0;
    let firstNewIdx: number | null = null;

    // Fetch live 72h PowSignal Deboost/Defend totals (optional; may not exist yet)
    let signalTotals = new Map<string, { deboostUnits: number; defendUnits: number }>();
    try {
      signalTotals = await freenetWs.fetchPowSignalTotals(liveNowTs());
    } catch {
      // no signals in current 72h epoch yet
    }

    for (const pr of probes) {
      try {
        const res = await freenetWs.discoverLayersFromLdi(pr.tier, pr.lat, pr.lon);
        if (seenLdiIds.has(res.ldiContractId)) continue;
        seenLdiIds.add(res.ldiContractId);
        for (const remoteLayer of res.layers) {
          // Locally hidden layer: keep reference for Hidden Layers modal, skip network sync & auto-selection!
          if (hiddenLayerIds.has(remoteLayer.layerId)) {
            if (!layers.some((l) => l.layerId === remoteLayer.layerId)) {
              ensureLayerGovDefaults(remoteLayer, liveNowTs());
              layers.push(remoteLayer);
            }
            continue;
          }
          const sig = signalTotals.get(remoteLayer.layerId);
          if (sig) {
            ensureLayerGovDefaults(remoteLayer, liveNowTs());
            remoteLayer.powSignal!.deboostUnits = sig.deboostUnits;
            remoteLayer.powSignal!.defendUnits = sig.defendUnits;
          }
          const existingIdx = layers.findIndex((l) => l.layerId === remoteLayer.layerId);
          let targetLayer: CivicLayer;
          if (existingIdx >= 0) {
            const ex = layers[existingIdx];
            ex.freenetLdiContractId = remoteLayer.freenetLdiContractId;
            ex.freenetLdiKeyHex = remoteLayer.freenetLdiKeyHex;
            ex.freenetLdiRecordCborHex = remoteLayer.freenetLdiRecordCborHex;
            if (sig) {
              ensureLayerGovDefaults(ex, liveNowTs());
              ex.powSignal!.deboostUnits = sig.deboostUnits;
              ex.powSignal!.defendUnits = sig.defendUnits;
            }
            targetLayer = ex;
          } else {
            ensureLayerGovDefaults(remoteLayer, liveNowTs());
            layers.push(remoteLayer);
            const newIdx = layers.length - 1;
            if (firstNewIdx === null) firstNewIdx = newIdx;
            discoveredCount += 1;
            targetLayer = remoteLayer;
          }

          // O(1) lazy LDI discovery: only resolve lightweight LAYER_META title/description here;
          // full ShardManifest / SpatialBucket / Signal / Join sync runs lazily on active layer selection!
          if (targetLayer.name.startsWith("Freenet Layer ")) {
            try {
              const mf = await freenetWs.discoverOwnerModFilter(targetLayer, 1_500);
              targetLayer.freenetModFilterContractId = mf.contractId;
              targetLayer.freenetModFilterKeyHex = mf.keyHex;
              if (mf.layerMeta) {
                targetLayer.name = mf.layerMeta.name;
                if (mf.layerMeta.description) {
                  targetLayer.description = mf.layerMeta.description;
                }
              }
            } catch {
              // owner may not have published LAYER_META ModFilter yet
            }
          }
        }
      } catch {
        // no LDI contract at this (tier, cell) yet
      }
    }

    if (selectFirstDiscovered && firstNewIdx !== null) {
      activeLayerIdx = firstNewIdx;
      const active = layers[activeLayerIdx];
      syncTimeMachineRangeForLayer(active);
      syncedPoints += await syncAllLayerContractsFromNode(active, true, true);
      centerOnActiveLayer();
      const ptWithMedia =
        [...active.points].reverse().find((p) => p.media.length > 0) ??
        active.points[active.points.length - 1];
      if (ptWithMedia) {
        map.setSelectedPoint(ptWithMedia.pointId);
        renderInspector(ptWithMedia);
      }
    } else if (selectFirstDiscovered && layers[activeLayerIdx]?.freenetLayerContractId) {
      syncTimeMachineRangeForLayer(layers[activeLayerIdx]);
      syncedPoints += await syncAllLayerContractsFromNode(layers[activeLayerIdx], true, true);
    }

    deduplicateLayersInPlace();
    if (discoveredCount > 0 || syncedPoints > 0) {
      rebuildLayerDropdown();
      refreshLayerView();
    }
    return { discoveredCount, syncedPoints };
    })();
    ldiDiscoveryInFlight = run;
    try {
      return await run;
    } finally {
      if (ldiDiscoveryInFlight === run) {
        ldiDiscoveryInFlight = null;
      }
    }
  }

  async function initAndRestoreDelegate(): Promise<void> {
    if (!freenetWs) return;
    nodeStatus.textContent = "Node: connecting…";
    nodeStatus.className = "pill warn";
    freenetSyncStatus.textContent = "Connecting WebSocket & verifying user-delegate v0.4…";
    try {
      const init = await freenetWs.initDelegateCustody();
      nodeStatus.textContent = "Node: LIVE + Delegate OK";
      nodeStatus.className = "pill ok";
      freenetIdentityStatus.textContent = `Identity: pk:${init.publicKeyHex.slice(0, 16)}… (${init.createdFreshKey ? "created" : "restored"} in user-delegate v0.4)`;
      freenetIdentityStatus.dataset.pk = init.publicKeyHex;
      freenetIdentityStatus.title = `Full Ed25519 public key: ${init.publicKeyHex}`;
      updatePersistenceNotice();

      // Restore durable workspace from user-delegate with strict schema validation (v1 & compact v2)
      let restoredNote = "";
      let bootPreferredPt: CivicPoint | undefined;
      try {
        const saved = await freenetWs.loadWorkspaceFromDelegate<{
          version?: number;
          activeLayerIdx?: number;
          activeLayerId?: string | null;
          lastSelectedPointId?: string | null;
          hiddenLayerIds?: unknown[];
          layers?: unknown[];
        }>();
        if (saved && (saved.version === 1 || saved.version === 2) && Array.isArray(saved.layers)) {
          hiddenLayerIds.clear();
          if (Array.isArray(saved.hiddenLayerIds)) {
            for (const h of saved.hiddenLayerIds) {
              if (typeof h === "string" && h.length > 0) hiddenLayerIds.add(h);
            }
          }
          const validSaved = saved.layers.filter(isValidCivicLayer);
          let mergedLayers: CivicLayer[] = [];
          if (saved.version === 2) {
            const baseDemos = createInitialLayers();
            const savedById = new Map(validSaved.map((l) => [l.layerId, l]));
            mergedLayers = baseDemos.map((d) => savedById.get(d.layerId) ?? d);
            const demoIds = new Set(baseDemos.map((d) => d.layerId));
            for (const custom of validSaved) {
              if (!demoIds.has(custom.layerId)) mergedLayers.push(custom);
            }
          } else {
            mergedLayers = validSaved;
          }
          if (mergedLayers.length > 0) {
            layers.splice(0, layers.length, ...mergedLayers);
            layers.forEach((l) => ensureLayerGovDefaults(l, DEMO_NOW_TS));
            if (saved.activeLayerId) {
              const foundIdx = layers.findIndex((l) => l.layerId === saved.activeLayerId);
              activeLayerIdx =
                foundIdx >= 0
                  ? foundIdx
                  : Math.max(0, Math.min(layers.length - 1, saved.activeLayerIdx ?? 0));
            } else {
              activeLayerIdx = Math.max(0, Math.min(layers.length - 1, saved.activeLayerIdx ?? 0));
            }
            ensureActiveLayerVisible();
            deduplicateLayersInPlace();
            syncTimeMachineRangeForLayer(layers[activeLayerIdx]);
            rebuildLayerDropdown();
            centerOnActiveLayer();
            // Scalability: lazy-sync ONLY the active visible layer on boot (O(1) startup regardless of workspace size!)
            const active = layers[activeLayerIdx];
            const syncedPts = active ? await syncAllLayerContractsFromNode(active, true) : 0;
            if (active?.freenetBucketContractId) {
              freenetContractIdInput.value = active.freenetBucketContractId;
            } else if (active?.freenetLayerContractId) {
              freenetContractIdInput.value = active.freenetLayerContractId;
            }
            rebuildLayerDropdown();
            refreshLayerView();
            bootPreferredPt = active
              ? (saved.lastSelectedPointId
                  ? active.points.find((p) => p.pointId === saved.lastSelectedPointId)
                  : undefined) ??
                [...active.points].reverse().find((p) => p.tags.includes("freenet-p2p") && p.media.some((m) => m.kind === "Image")) ??
                [...active.points].reverse().find((p) => p.tags.includes("freenet-p2p") && p.media.length > 0) ??
                [...active.points].reverse().find((p) => p.tags.includes("freenet-p2p"))
              : undefined;
            restoredNote = ` · restored ${layers.length} layers (${syncedPts} live pts on active layer${hiddenLayerIds.size > 0 ? `, ${hiddenLayerIds.size} hidden` : ""})`;
          }
        }
      } catch (loadErr) {
        restoredNote = ` · workspace restore skipped (${(loadErr as Error).message})`;
      }

      // Auto-discover layers published by other users in the active viewport's LDI
      let ldiNote = "";
      try {
        const ldi = await discoverFromFreenetLdi(false);
        if (ldi.discoveredCount > 0) {
          ldiNote = ` · LDI discovered +${ldi.discoveredCount} network layer(s) (${ldi.syncedPoints} pts)`;
        }
      } catch {
        // ignore LDI discovery miss on empty node
      }

      freenetSyncStatus.textContent = `Live WS + user-delegate v0.4 verified (pk:${init.publicKeyHex.slice(0, 12)}…) · BLAKE3 OK${restoredNote}${ldiNote}`;

      // Select & render preferred point AFTER boot status + LDI discovery complete so heavy media fetches never delay boot!
      if (bootPreferredPt) {
        map.setSelectedPoint(bootPreferredPt.pointId);
        renderInspector(bootPreferredPt);
      }
    } catch (err) {
      nodeStatus.textContent = "Node: WS/Delegate error";
      nodeStatus.className = "pill warn";
      freenetIdentityStatus.textContent = "Identity: delegate unavailable (session-only)";
      updatePersistenceNotice();
      freenetSyncStatus.textContent = `WS / Delegate init failed: ${(err as Error).message}`;
    }
  }

  const nodeProbe = await probeFreenetNode(resolveConfiguredNodeUrl());
  nodeStatus.title = nodeProbe.detail;
  if (nodeProbe.mode === "gateway_reachable" && nodeProbe.wsUrl && wasm) {
    if (!nodeProbe.webappId) {
      nodeStatus.textContent = "Node: missing webappId";
      nodeStatus.className = "pill warn";
      freenetSyncStatus.textContent =
        "Freenet node reachable, but WebContainer ContractInstanceId (webappId) could not be resolved.";
    } else {
      freenetWs = new FreenetWsClient(
        nodeProbe.wsUrl,
        wasm,
        nodeProbe.webappId,
        (cid, stateHex) => {
          if (!wasm) return;
          try {
            const decoded = wasm.decodeSpatialBucketState(stateHex);
            const targetLayer =
              layers.find((l) => getLayerBucketIds(l).includes(cid)) ?? layers[activeLayerIdx];
            const rec = reconcileBucketPointsOnLayer(
              targetLayer,
              cid,
              decoded.points.map((p) =>
                decodedBucketPointToCivic(
                  p,
                  cid,
                  targetLayer.freenetMediaContracts,
                  targetLayer.pqExifEnvelopes
                )
              )
            );
            refreshLayerView();
            freenetSyncStatus.textContent = `Live P2P UpdateNotification on ${cid.slice(0, 14)}… (${rec.total} bucket pts, +${rec.added} new, -${rec.pruned} pruned)`;
          } catch {
            freenetSyncStatus.textContent = `Live P2P UpdateNotification on ${cid.slice(0, 14)}… (${stateHex.length / 2} B)`;
          }
        },
        (reason) => {
          nodeStatus.textContent = "Node: WS reconnecting…";
          nodeStatus.className = "pill warn";
          updatePersistenceNotice();
          freenetSyncStatus.textContent = `Freenet WebSocket disconnected (${reason}).`;
        },
        () => {
          freenetSyncStatus.textContent = "Freenet WebSocket reconnected — re-verifying user-delegate v0.4…";
          void initAndRestoreDelegate();
        }
      );
      await initAndRestoreDelegate();
    }
  } else {
    nodeStatus.textContent = "Node: Offline preview";
    nodeStatus.className = "pill";
    freenetIdentityStatus.textContent = storageWritable
      ? "Identity: offline localStorage preview"
      : "Identity: ephemeral session-only preview";
  }

  document.getElementById("btn-freenet-discover-ldi")?.addEventListener("click", async () => {
    if (!freenetWs?.connected) {
      freenetSyncStatus.textContent = "Connect via live Freenet WebContainer first.";
      return;
    }
    freenetSyncStatus.textContent = "Discovering public layers & shards from Freenet LDI + ShardManifest…";
    try {
      const res = await discoverFromFreenetLdi(true);
      freenetSyncStatus.textContent = `LDI Discovery OK! +${res.discoveredCount} new network layer(s), ${res.syncedPoints} live point(s) synced across ShardManifest buckets.`;
    } catch (err) {
      freenetSyncStatus.textContent = `LDI discovery error: ${(err as Error).message}`;
    }
  });

  document.getElementById("btn-freenet-register-del")?.addEventListener("click", async () => {
    if (!freenetWs) {
      freenetSyncStatus.textContent = "Connect via live Freenet WebContainer (or ?node=...&webapp=...) first.";
      return;
    }
    await initAndRestoreDelegate();
  });

  document.getElementById("btn-freenet-export-seed")?.addEventListener("click", async () => {
    if (!freenetWs?.delegateReady) {
      freenetSyncStatus.textContent = "Active user-delegate required to export identity seed.";
      return;
    }
    try {
      const seed = await freenetWs.exportBackupSeedHex();
      freenetSeedBox.value = seed;
      freenetSyncStatus.textContent = `Exported 32-byte Ed25519 seed for pk:${freenetWs.identityPublicKeyHex?.slice(0, 12)}… (save offline!).`;
    } catch (err) {
      freenetSyncStatus.textContent = `Export seed error: ${(err as Error).message}`;
    }
  });

  document.getElementById("btn-freenet-import-seed")?.addEventListener("click", async () => {
    if (!freenetWs?.delegateReady) {
      freenetSyncStatus.textContent = "Active user-delegate required to import identity seed.";
      return;
    }
    const seed = freenetSeedBox.value.trim();
    if (!/^[0-9a-f]{64}$/i.test(seed)) {
      freenetSyncStatus.textContent = "Enter a valid 64-character hex Ed25519 seed first.";
      return;
    }
    if (
      typeof window !== "undefined" &&
      !window.confirm(
        "Overwrite the current 'default' Ed25519 identity in user-delegate with this seed? Make sure you backed up the existing seed first."
      )
    ) {
      freenetSyncStatus.textContent = "Seed import cancelled.";
      return;
    }
    try {
      const pk = await freenetWs.importBackupSeedHex(seed);
      pqSeedCache = null;
      freenetIdentityStatus.textContent = `Identity: pk:${pk.slice(0, 16)}… (imported into user-delegate v0.4)`;
      freenetIdentityStatus.dataset.pk = pk;
      freenetIdentityStatus.title = `Full Ed25519 public key: ${pk}`;
      freenetSeedBox.value = "";
      refreshLayerView();
      freenetSyncStatus.textContent = `Imported Ed25519 identity pk:${pk.slice(0, 14)}… into user-delegate.`;
    } catch (err) {
      freenetSyncStatus.textContent = `Import seed error: ${(err as Error).message}`;
    }
  });

  // Block 1: Full Workspace JSON Export & Import (enables safe migration across -ImmutableRelease containers!)
  document.getElementById("btn-freenet-export-ws")?.addEventListener("click", () => {
    const payload = buildCompactWorkspacePayload(false);
    const json = JSON.stringify(payload, null, 2);
    const blob = new Blob([json], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `geolattice-workspace-${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
    freenetSyncStatus.textContent = `Exported full workspace index (${payload.layers.length} layers, ${(json.length / 1024).toFixed(1)} KB) for backup / ImmutableRelease migration.`;
  });

  document.getElementById("btn-freenet-import-ws")?.addEventListener("click", () => {
    freenetImportWsFile.click();
  });

  freenetImportWsFile.addEventListener("change", async () => {
    const file = freenetImportWsFile.files?.[0];
    if (!file) return;
    try {
      const text = await file.text();
      const parsed = JSON.parse(text) as {
        version?: number;
        activeLayerIdx?: number;
        hiddenLayerIds?: unknown[];
        layers?: unknown[];
      };
      const candidateLayers = Array.isArray(parsed.layers)
        ? parsed.layers.filter(isValidCivicLayer)
        : isValidCivicLayer(parsed)
          ? [parsed]
          : [];
      if (candidateLayers.length === 0) {
        throw new Error("Invalid workspace JSON schema (no valid CivicLayer entries found).");
      }
      if (
        typeof window !== "undefined" &&
        !window.confirm(
          `Replace current workspace (${layers.length} layers) with ${candidateLayers.length} imported layer(s)?`
        )
      ) {
        freenetImportWsFile.value = "";
        freenetSyncStatus.textContent = "Workspace import cancelled.";
        return;
      }
      const foreignOwners = freenetWs?.identityPublicKeyHex
        ? candidateLayers.filter(
            (l) => l.freenetLayerContractId && l.ownerPk !== freenetWs?.identityPublicKeyHex
          ).length
        : 0;
      hiddenLayerIds.clear();
      if (Array.isArray(parsed.hiddenLayerIds)) {
        for (const h of parsed.hiddenLayerIds) {
          if (typeof h === "string" && h.length > 0) hiddenLayerIds.add(h);
        }
      }
      layers.splice(0, layers.length, ...candidateLayers);
      layers.forEach((l) => ensureLayerGovDefaults(l, DEMO_NOW_TS));
      activeLayerIdx = Math.max(0, Math.min(layers.length - 1, parsed.activeLayerIdx ?? 0));
      ensureActiveLayerVisible();
      let syncedPts = 0;
      if (freenetWs?.connected && layers[activeLayerIdx]) {
        syncedPts = await syncAllLayerContractsFromNode(layers[activeLayerIdx], true);
      }
      await persistWorkspace();
      rebuildLayerDropdown();
      centerOnActiveLayer();
      refreshLayerView();
      freenetImportWsFile.value = "";
      const ownerWarn =
        foreignOwners > 0
          ? ` (note: ${foreignOwners} imported layer(s) belong to another owner key — import matching seed to retire media/update canary)`
          : "";
      freenetSyncStatus.textContent = `Imported workspace OK (${layers.length} layers, ${syncedPts} live bucket pts synced & persisted).${ownerWarn}`;
    } catch (err) {
      freenetSyncStatus.textContent = `Import workspace error: ${(err as Error).message}`;
    }
  });

  document.getElementById("btn-freenet-put-layer")?.addEventListener("click", async () => {
    if (!freenetWs?.delegateReady) {
      freenetSyncStatus.textContent = "Connect via live Freenet node with verified user-delegate first.";
      return;
    }
    const layer = layers[activeLayerIdx];
    if (!layer) {
      freenetSyncStatus.textContent = "Create or unhide a layer first before publishing.";
      return;
    }
    // Guard against overwriting another owner's already-published layer
    if (
      layer.freenetLayerContractId &&
      layer.ownerPk &&
      freenetWs.identityPublicKeyHex &&
      layer.ownerPk !== freenetWs.identityPublicKeyHex
    ) {
      freenetSyncStatus.textContent = `Publish refused: this layer belongs to pk:${layer.ownerPk.slice(0, 12)}…. Use 1-Click Hard Fork to publish your own copy.`;
      return;
    }
    const prevLayerId = layer.layerId;
    const nowTs = liveNowTs();
    freenetSyncStatus.textContent = "Solving curve PoW & signing LayerContract v0.2 + OwnerCanary seq=1…";
    try {
      const res = await freenetWs.publishLayerContract(layer, {
        declaredTs: nowTs,
        onProgress: (msg) => {
          freenetSyncStatus.textContent = msg;
        },
      });
      layer.layerId = res.layerIdHex;
      layer.ownerPk = res.creatorPkHex;
      layer.genesisPointPowFloorQ8 = layer.genesisPointPowFloorQ8 ?? layer.pointPowFloorQ8;
      layer.freenetLayerContractId = res.contractId;
      layer.freenetLayerKeyHex = res.contractKeyHex;
      layer.freenetH3Cell = res.h3CellU64;
      layer.freenetGenesisCborHex = res.genesisCborHex;
      layer.ownerCanarySeq = Math.max(layer.ownerCanarySeq ?? 0, res.initialCanarySeq);
      layer.ownerCanaryTs = nowTs;
      if (prevLayerId !== res.layerIdHex) {
        layer.freenetBucketContractId = undefined;
        layer.freenetBucketKeyHex = undefined;
        layer.freenetBuckets = {};
        layer.freenetBucketPointCounts = {};
        layer.freenetModFilterContractId = undefined;
        layer.freenetModFilterKeyHex = undefined;
        layer.freenetSignalContractId = undefined;
        layer.freenetSignalKeyHex = undefined;
        layer.freenetShardManifestContractId = undefined;
        layer.freenetShardManifestKeyHex = undefined;
      }

      // Multi-user discovery: announce layer into public ownerless LdiAnnounceContract!
      let ldiNote = "";
      try {
        freenetSyncStatus.textContent = "Announcing layer in public Freenet LdiAnnounceContract…";
        const ldi = await freenetWs.announceLayerToLdi(layer, res.genesisCborHex, nowTs);
        layer.freenetLdiContractId = ldi.ldiContractId;
        layer.freenetLdiKeyHex = ldi.ldiKeyHex;
        layer.freenetLdiRecordCborHex = ldi.recordCborHex;
        ldiNote = ` · LDI=${ldi.ldiContractId.slice(0, 12)}…`;
      } catch (ldiErr) {
        ldiNote = ` · LDI skipped (${(ldiErr as Error).message})`;
      }

      // Multi-user title & description: publish signed LAYER_META into Owner's ModFilterContract v0.2!
      let metaNote = "";
      try {
        freenetSyncStatus.textContent = "Publishing signed layer title & description to Owner ModFilterContract…";
        const metaPayload = JSON.stringify({
          n: layer.name.slice(0, 100),
          d: (layer.description || "").slice(0, 220),
        });
        const mf = await freenetWs.publishModNoteOverlay(
          layer,
          layer.layerId,
          `LAYER_META:${metaPayload}`,
          nowTs
        );
        layer.freenetModFilterContractId = mf.modFilterContractId;
        layer.freenetModFilterKeyHex = mf.modFilterKeyHex;
        metaNote = ` · Meta=${mf.modFilterContractId.slice(0, 10)}…`;
      } catch {
        // non-fatal if ModFilter metadata publish fails
      }

      // Auto-announce live ForkNotice to parent layer's deterministic JoinContract when publishing a Hard Fork!
      let forkNoticeNote = "";
      if (
        layer.parentFreenetContractId &&
        layer.parentLayerId &&
        /^[0-9a-f]{64}$/i.test(layer.parentLayerId)
      ) {
        try {
          freenetSyncStatus.textContent =
            "Publishing signed + PoW ForkNotice to parent layer's JoinContract…";
          const parentLayer = layers.find((l) => l.layerId === layer.parentLayerId);
          const fn = await freenetWs.publishForkNotice(
            layer.parentLayerId,
            res.genesisCborHex,
            nowTs,
            {
              existingJoinContractId: parentLayer?.freenetJoinContractId,
              existingJoinKeyHex: parentLayer?.freenetJoinKeyHex,
            }
          );
          if (parentLayer) {
            parentLayer.freenetJoinContractId = fn.joinContractId;
            parentLayer.freenetJoinKeyHex = fn.joinKeyHex;
            parentLayer.forkNotices = parentLayer.forkNotices ?? [];
            if (!parentLayer.forkNotices.some((x) => x.noticeId === fn.noticeIdHex)) {
              parentLayer.forkNotices.push({
                noticeId: fn.noticeIdHex,
                parentLayerId: layer.parentLayerId,
                forkLayerId: fn.forkLayerIdHex,
                signerPk: fn.signerPkHex,
                forkGenesisTs: nowTs,
                declaredDay: fn.declaredDay,
                parentSnapshotTips: layer.parentSnapshotTips,
                hasQuorumFallback: false,
                tier: layer.ldiTier,
                areaKm2: layer.areaKm2,
                centerLat: layer.center?.lat ?? 0,
                centerLon: layer.center?.lon ?? 0,
                forkGenesisCborHex: res.genesisCborHex,
                forkLayerContractId: res.contractId,
                forkLayerContractKeyHex: res.contractKeyHex,
              });
            }
          }
          forkNoticeNote = ` · ForkNotice=${fn.joinContractId.slice(0, 12)}…`;
          forkStatus.textContent = `Hard Fork published & ForkNotice LIVE on parent JoinContract (${fn.joinContractId.slice(0, 12)}…) · notice=${fn.noticeIdHex.slice(0, 12)}…`;
        } catch (fnErr) {
          forkNoticeNote = ` · ForkNotice skipped (${(fnErr as Error).message})`;
        }
      }

      freenetContractIdInput.value = res.contractId;
      syncTimeMachineRangeForLayer(layer);
      await persistWorkspace();
      refreshLayerView();
      freenetSyncStatus.textContent = `Published LIVE on Freenet! ContractId=${res.contractId} · layerId=${res.layerIdHex.slice(0, 12)}… · PoW=${res.creationPowBits.toFixed(2)} bits · Canary seq=${res.initialCanarySeq}${ldiNote}${metaNote}${forkNoticeNote} · persisted in delegate.`;
    } catch (err) {
      freenetSyncStatus.textContent = `PUT error: ${(err as Error).message}`;
    }
  });

  document.getElementById("btn-freenet-get-contract")?.addEventListener("click", async () => {
    if (!freenetWs?.connected) {
      freenetSyncStatus.textContent = "Connect via live Freenet node first.";
      return;
    }
    const cid = freenetContractIdInput.value.trim();
    if (!cid) {
      freenetSyncStatus.textContent = "Enter a ContractInstanceId first.";
      return;
    }
    freenetSyncStatus.textContent = `Fetching, subscribing & decoding ${cid.slice(0, 14)}…`;
    try {
      const layer = layers[activeLayerIdx];
      const res = await freenetWs.getAndDecodeContract(
        cid,
        layer.freenetMediaContracts,
        true,
        layer.pqExifEnvelopes
      );
      if (res.decodedBucketPoints !== null) {
        // Guard #8 fix: verify decoded bucket points actually match a layer_id (never silently inject into wrong layer!)
        const foreignPoint = res.decodedBucketPoints.find((p) => p.layerId !== layer.layerId);
        let targetLayer = layer;
        if (foreignPoint) {
          const matchingLayer = layers.find((l) => l.layerId === foreignPoint.layerId);
          if (!matchingLayer) {
            freenetSyncStatus.textContent = `GET refused merge: bucket ${cid.slice(0, 14)}… belongs to layer ${foreignPoint.layerId.slice(0, 12)}…, not active layer ${layer.layerId.slice(0, 12)}…. Discover/select that layer first.`;
            return;
          }
          targetLayer = matchingLayer;
        }
        const rec = reconcileBucketPointsOnLayer(targetLayer, cid, res.decodedBucketPoints);
        refreshLayerView();
        freenetSyncStatus.textContent = `GET + SUBSCRIBE OK on ${cid.slice(0, 14)}… (${res.stateBytes} B · ${rec.total} bucket pts decoded, +${rec.added} new, -${rec.pruned} pruned).`;
      } else if (res.decodedLayerCanaries !== null) {
        const maxSeq = res.decodedLayerCanaries.reduce((m, c) => Math.max(m, c.seq), 0);
        if (maxSeq > 0) {
          layer.ownerCanarySeq = Math.max(layer.ownerCanarySeq ?? 0, maxSeq);
        }
        if (res.decodedLayerRaid && res.decodedLayerRaid.pow_epoch >= (layer.raidPowEpoch ?? 0)) {
          layer.raidPowEpoch = res.decodedLayerRaid.pow_epoch;
          layer.pointPowFloorQ8 = Math.max(
            layer.pointPowFloorQ8,
            res.decodedLayerRaid.elevated_point_pow_q8
          );
        }
        if (res.decodedLayerPresidioEpoch && res.decodedLayerPresidioEpoch > (layer.presidio?.epoch ?? 1)) {
          ensureLayerGovDefaults(layer, liveNowTs());
          layer.presidio!.epoch = res.decodedLayerPresidioEpoch;
          layer.presidio!.mediaInEpoch = 0;
        }
        if (res.decodedLayerSafetyMods) {
          layer.safetyMods = res.decodedLayerSafetyMods.map((d) => ({
            delegationId: d.delegation_id_hex,
            ownerPk: d.owner_pk_hex,
            modPk: d.mod_pk_hex,
            delegatedSeq: d.delegated_seq,
            revoked: d.revoked,
            delegationCborHex: d.delegation_cbor_hex,
          }));
        }
        if (res.decodedLayerSuccessions && res.decodedLayerSuccessions.length > 0) {
          mergeLayerSuccessions(layer, res.decodedLayerSuccessions);
        }
        refreshLayerView();
        const raidInfo = res.decodedLayerRaid
          ? `, raid_epoch=${res.decodedLayerRaid.pow_epoch} (${(res.decodedLayerRaid.elevated_point_pow_q8 / 256).toFixed(1)}b)`
          : "";
        const presInfo = res.decodedLayerPresidioEpoch
          ? `, presidio_epoch=${res.decodedLayerPresidioEpoch}`
          : "";
        const modInfo =
          res.decodedLayerSafetyMods && res.decodedLayerSafetyMods.length > 0
            ? `, safety_mods=${res.decodedLayerSafetyMods.filter((m) => !m.revoked).length}`
            : "";
        const succInfo =
          res.decodedLayerSuccessions && res.decodedLayerSuccessions.length > 0
            ? `, successions=${res.decodedLayerSuccessions.length}`
            : "";
        freenetSyncStatus.textContent = `GET + SUBSCRIBE OK on ${cid.slice(0, 14)}… (${res.stateBytes} B LayerContract · canaries=${res.decodedLayerCanaries.length}, max_seq=${maxSeq}${raidInfo}${presInfo}${modInfo}${succInfo}).`;
      } else if (res.decodedModFilter !== null) {
        freenetSyncStatus.textContent = `GET + SUBSCRIBE OK on ${cid.slice(0, 14)}… (${res.stateBytes} B ModFilterContract · events=${res.decodedModFilter.events.length}, perm_illegal=${res.decodedModFilter.permanent_illegal_hashes.length}).`;
      } else if (res.decodedSignals !== null) {
        if (res.decodedSignals.successions.length > 0) {
          mergeLayerSuccessions(layer, res.decodedSignals.successions);
          refreshLayerView();
        }
        freenetSyncStatus.textContent = `GET + SUBSCRIBE OK on ${cid.slice(0, 14)}… (${res.stateBytes} B SignalContract · reports=${res.decodedSignals.reports.length}, successions=${res.decodedSignals.successions.length}, total=${res.decodedSignals.total_signals}).`;
      } else if (res.decodedJoinNotices !== null) {
        layer.forkNotices = res.decodedJoinNotices.forkNotices;
        refreshLayerView();
        freenetSyncStatus.textContent = `GET + SUBSCRIBE OK on ${cid.slice(0, 14)}… (${res.stateBytes} B JoinContract · fork_notices=${res.decodedJoinNotices.forkNotices.length}, members=${res.decodedJoinNotices.memberCount}).`;
      } else if (res.decodedMediaChunk !== null) {
        const exifSource =
          wasm && res.decodedMediaChunk.data_hex
            ? wasm.extractExifCaptureDay(res.decodedMediaChunk.data_hex).source
            : "none";
        freenetSyncStatus.textContent = `GET + SUBSCRIBE OK on ${cid.slice(0, 14)}… (${res.stateBytes} B MediaChunkContract · retired=${res.decodedMediaChunk.retired}, bytes=${res.decodedMediaChunk.size_bytes}, exif=${exifSource}).`;
      } else {
        freenetSyncStatus.textContent = `GET + SUBSCRIBE OK on ${cid.slice(0, 14)}… (${res.stateBytes} B CBOR state).`;
      }
    } catch (err) {
      freenetSyncStatus.textContent = `GET error: ${(err as Error).message}`;
    }
  });

  centerOnActiveLayer();
  refreshLayerView();
}

void bootstrap();
