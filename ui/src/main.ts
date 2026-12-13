import "./styles.css";
import { FreenetWsClient, getOrCreateLocalSeedHex } from "./freenet/freenetWs";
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
  PROVENANCE_LABELS,
  toCoordE7,
} from "./types/model";
import { GeoLatticeWasm } from "./wasm/bridge";

const DAY = 86_400;

async function bootstrap(): Promise<void> {
  const app = document.getElementById("app");
  if (!app) return;

  app.innerHTML = `
    <div class="shell">
      <canvas id="map-canvas" class="map-canvas"></canvas>

      <div class="left-overlay">
        <div class="topbar">
          <span class="brand">GeoLattice</span>
          <div class="bucket-bar hide-mobile" id="ldi-bucket-bar" title="LDI Multi-Bucket Discovery">
            <button data-bucket="All" class="active">All</button>
            <button data-bucket="Active">Active</button>
            <button data-bucket="Evergreen">Evergreen</button>
            <button data-bucket="New">New</button>
          </div>
          <select id="layer-select" style="width:auto;min-width:190px;max-width:100%;"></select>
          <button id="btn-fav-layer" title="Pin to Favorites & send opt-in Evergreen ping">☆</button>
          <button id="btn-new-layer-open" class="primary">+ New</button>
          <button id="btn-panel-toggle" class="mobile-only">☰ Panel</button>
          <span id="wasm-status" class="pill warn hide-mobile">WASM: loading…</span>
          <span id="node-status" class="pill hide-mobile">Node: checking…</span>
          <span id="score-pill" class="pill hide-mobile">S: —</span>
          <span id="pow-pill" class="pill hide-mobile">PoW: —</span>
          <span id="cluster-pill" class="pill hide-mobile">Points: —</span>
          <button id="btn-about-open" class="pill hide-mobile" style="cursor:pointer;">About &amp; Source</button>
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
            <select id="nl-weight">
              <option value="Light" selected>Weight class: Light (inline SpatialBucket)</option>
              <option value="Heavy">Weight class: Heavy (TileIndex + Event Media/Video)</option>
            </select>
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
            <span id="nl-center-preview" class="mono">Center: current map viewport</span>
          </div>
          <div class="row" style="margin-top:8px;">
            <button id="btn-reset-demo" title="Reset back to the 7 initial international demo layers">Reset demo</button>
            <button id="btn-new-layer-create" class="primary">Solve PoW &amp; Create Layer</button>
          </div>
          <div id="nl-status" class="mono">New layers are persisted locally across page reloads.</div>
        </div>
      </div>

      <div id="about-modal" class="modal-backdrop">
        <div class="card modal-card" style="max-width:520px;">
          <div class="row">
            <h3 style="margin:0;">GeoLattice v1.0 — Zero Global Creator Power</h3>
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
            Source: github.com/HostFat/geolattice (reproducible WASM hashes in migrations/registry.toml)<br/>
            WASM components: 15 isolated contracts + user-delegate v0.3.0
          </div>
        </div>
      </div>

      <aside id="sidebar" class="sidebar">
        <div class="sheet-header">
          <div>
            <div class="sheet-handle"></div>
            <strong style="font-size:12px;">GeoLattice Inspector</strong>
          </div>
          <div style="display:flex;gap:6px;">
            <button id="btn-about-mobile" class="pill">About</button>
            <button id="btn-sheet-close">Close ✕</button>
          </div>
        </div>
        <div class="tabs">
          <button id="tab-btn-explore" class="active" data-tab="explore">Explore</button>
          <button id="tab-btn-mod" data-tab="mod">Mod / Safety</button>
          <button id="tab-btn-gov" data-tab="gov">Fork / Canary</button>
        </div>

        <!-- TAB 1: EXPLORE -->
        <div id="tab-explore" class="tab-panel">
          <section class="card">
            <h3>Evergreen Vitality &amp; LDI Signal</h3>
            <div id="layer-buckets-row" class="badge-list" style="margin-top:0;margin-bottom:6px;"></div>
            <div class="row">
              <button id="btn-layer-still-valid" class="primary">✓ Still Valid (PoW)</button>
              <button id="btn-export-snapshot" title="Download portable JSON snapshot">Export Backup</button>
            </div>
            <div class="row">
              <button id="btn-signal-deboost">Deboost (72h PoW)</button>
              <button id="btn-signal-defend">Defend (72h PoW)</button>
            </div>
            <div id="vitality-status" class="mono">Completed layers stay discoverable via Evergreen PoW votes &amp; Favorites.</div>
          </section>

          <section class="card" style="margin-top:10px;">
            <h3>Browser GPS (Opt-In + Privacy Rounding)</h3>
            <div class="row">
              <label style="display:flex;align-items:center;gap:6px;">
                <input type="checkbox" id="gps-opt-in" />
                Enable GPS (disabled by default)
              </label>
            </div>
            <div class="row">
              <select id="gps-mode">
                <option value="district_11km">${GPS_ROUNDING_SPECS.district_11km.label}</option>
                <option value="neighborhood_1km" selected>${GPS_ROUNDING_SPECS.neighborhood_1km.label}</option>
                <option value="block_100m">${GPS_ROUNDING_SPECS.block_100m.label}</option>
                <option value="exact">${GPS_ROUNDING_SPECS.exact.label}</option>
              </select>
            </div>
            <div id="gps-output" class="mono">GPS disabled — no navigator.geolocation requests made.</div>
          </section>

          <section class="card" style="margin-top:10px;">
            <h3>Point Inspector &amp; Per-Layer Media Safety</h3>
            <div class="row">
              <label style="display:flex;align-items:center;gap:5px;font-size:11px;">
                <input type="checkbox" id="denylist-unreachable" />
                Simulate unreachable overlay (fail-soft)
              </label>
            </div>
            <div id="inspector" class="muted">Tap a point on the map (or tap a cluster to expand it).</div>
          </section>

          <section class="card" style="margin-top:10px;">
            <h3>New Point (WASM BLAKE3 PoW + Ed25519)</h3>
            <div class="row">
              <input type="text" id="new-text" placeholder="Civic observation…" />
            </div>
            <div class="row">
              <span id="draft-coord" class="mono">Click map or enable GPS</span>
              <button id="btn-add-point" class="primary">Sign &amp; Add</button>
            </div>
            <div id="pow-status" class="mono"></div>
          </section>

          <section class="card" style="margin-top:10px;">
            <h3>Live Freenet P2P Sync (WebSocket + Delegate)</h3>
            <div class="row">
              <button id="btn-freenet-put-layer" class="primary">Publish Layer (PUT)</button>
              <button id="btn-freenet-register-del">Register Delegate</button>
            </div>
            <div class="row">
              <input type="text" id="freenet-contract-id" placeholder="Freenet ContractInstanceId to GET / Subscribe…" />
              <button id="btn-freenet-get-contract">GET</button>
            </div>
            <div id="freenet-sync-status" class="mono">Offline preview — open via Freenet gateway (or ?node=...) for live P2P sync.</div>
          </section>

          <section class="card" style="margin-top:10px;">
            <h3>Offline Crypto Diagnostics</h3>
            <div class="row">
              <button id="btn-pq-test">Test PQ EXIF (ML-KEM-768 + X25519)</button>
            </div>
            <div id="pq-status" class="mono">Zero CDN · Offline vector basemap z0–z7 active.</div>
          </section>
        </div>

        <!-- TAB 2: MODFILTER COMPOSER & POW REPORT -->
        <div id="tab-mod" class="tab-panel hidden">
          <section class="card">
            <h3>ModFilter Composer</h3>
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
            <h3>Layer Presidio Epochs &amp; Raid Mode (Owner / Safety Mod)</h3>
            <div id="presidio-badge" class="pill" style="margin-bottom:6px;">Presidio: —</div>
            <div class="row">
              <button id="btn-presidio-advance" class="primary">Advance Presidio Epoch</button>
              <button id="btn-raid-mode">Raid Mode (+2 bits)</button>
            </div>
            <div id="presidio-status" class="mono">Auto-quarantines &amp; freezes unmonitored media uploads.</div>
          </section>

          <section class="card" style="margin-top:10px;">
            <h3>PoW Report (SignalRecord::Report)</h3>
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

        <!-- TAB 3: 1-CLICK SOFT/HARD FORK & OWNER CANARY -->
        <div id="tab-gov" class="tab-panel hidden">
          <section class="card">
            <h3>1-Click Fork (Soft / Hard Fork)</h3>
            <div class="row">
              <input type="text" id="fork-name" placeholder="Fork name (optional)" />
            </div>
            <div class="row">
              <button id="btn-soft-fork">Soft Fork (ModFilter)</button>
              <button id="btn-hard-fork" class="primary">Hard Fork (capture tips)</button>
            </div>
            <div id="fork-status" class="mono">Captures up to 32 parent_snapshot_tips and evaluates ForkNotice promotion in WASM.</div>
          </section>

          <section class="card" style="margin-top:10px;">
            <h3>OwnerCanary &amp; Succession</h3>
            <div id="canary-badge" class="pill" style="margin-bottom:8px;">Canary: —</div>
            <div class="row">
              <button id="btn-canary-refresh" class="primary">Refresh OwnerCanary (+1 seq)</button>
            </div>
            <div id="canary-status" class="mono">BLAKE3 freshness anchors prevent pre-signing.</div>
            <hr style="border-color:var(--panel-border);margin:8px 0;" />
            <div class="row">
              <button id="btn-audit-contested">Simulate Contested Succession (35 norm / 17.5 adv)</button>
            </div>
            <div id="succession-status" class="mono">Evaluates normative Q_succession_min + advisory α_succession.</div>
          </section>
        </div>
      </aside>

      <footer class="timemachine">
        <strong style="white-space:nowrap;">Time Machine</strong>
        <button id="tm-play" title="Play timeline">▶</button>
        <input id="tm-slider" type="range" min="${DEMO_NOW_TS - 90 * DAY}" max="${DEMO_NOW_TS}" step="${DAY}" value="${DEMO_NOW_TS}" />
        <label style="white-space:nowrap;display:flex;align-items:center;gap:5px;">
          <input type="checkbox" id="tm-modfilter" checked />
          ModFilter
        </label>
        <span id="tm-label" class="mono" style="min-width:210px;text-align:right;"></span>
      </footer>
    </div>
  `;

  const loaded = loadPersistedWorkspace(createInitialLayers);
  const layers: CivicLayer[] = loaded.layers;
  layers.forEach((l) => ensureLayerGovDefaults(l, DEMO_NOW_TS));
  let activeLayerIdx = loaded.activeLayerIdx;
  let activeBucketFilter: "All" | LdiBucket = "All";
  let cutoffTs = DEMO_NOW_TS;
  let applyModFilter = true;
  let selectedPoint: CivicPoint | null = null;
  let draftCoord: Coord = { lat: 41.9029, lon: 12.4534 };
  let gpsState = createInitialGpsState();
  let wasm: GeoLatticeWasm | null = null;
  let freenetWs: FreenetWsClient | null = null;
  const localSeedHex = getOrCreateLocalSeedHex();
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
  const newTextEl = document.getElementById("new-text") as HTMLInputElement;
  const powStatusEl = document.getElementById("pow-status") as HTMLElement;
  const pqStatusEl = document.getElementById("pq-status") as HTMLElement;

  const modTargetPoint = document.getElementById("mod-target-point") as HTMLInputElement;
  const modAction = document.getElementById("mod-action") as HTMLSelectElement;
  const modMediaHash = document.getElementById("mod-media-hash") as HTMLInputElement;
  const modReason = document.getElementById("mod-reason") as HTMLInputElement;
  const modStatus = document.getElementById("mod-status") as HTMLElement;

  const reportTargetPoint = document.getElementById("report-target-point") as HTMLInputElement;
  const reportReason = document.getElementById("report-reason") as HTMLSelectElement;
  const reportStatus = document.getElementById("report-status") as HTMLElement;

  const forkName = document.getElementById("fork-name") as HTMLInputElement;
  const forkStatus = document.getElementById("fork-status") as HTMLElement;
  const canaryBadge = document.getElementById("canary-badge") as HTMLElement;
  const canaryStatusEl = document.getElementById("canary-status") as HTMLElement;
  const successionStatusEl = document.getElementById("succession-status") as HTMLElement;
  const aboutModal = document.getElementById("about-modal") as HTMLElement;
  const newLayerModal = document.getElementById("new-layer-modal") as HTMLElement;
  const nlName = document.getElementById("nl-name") as HTMLInputElement;
  const nlDesc = document.getElementById("nl-desc") as HTMLInputElement;
  const nlWeight = document.getElementById("nl-weight") as HTMLSelectElement;
  const nlTier = document.getElementById("nl-tier") as HTMLSelectElement;
  const nlArea = document.getElementById("nl-area") as HTMLInputElement;
  const nlTargetPreview = document.getElementById("nl-target-preview") as HTMLElement;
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
  const freenetContractIdInput = document.getElementById("freenet-contract-id") as HTMLInputElement;
  const freenetSyncStatus = document.getElementById("freenet-sync-status") as HTMLElement;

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
    nlCenterPreview.textContent = `Center: ${vp.centerLat.toFixed(4)}, ${vp.centerLon.toFixed(4)} (current viewport)`;
    updateNewLayerTargetPreview();
    newLayerModal.style.display = "flex";
    nlName.focus();
  });
  document.getElementById("btn-new-layer-close")?.addEventListener("click", () => {
    newLayerModal.style.display = "none";
  });

  document.getElementById("btn-reset-demo")?.addEventListener("click", () => {
    clearPersistedWorkspace();
    const fresh = createInitialLayers();
    layers.splice(0, layers.length, ...fresh);
    activeLayerIdx = 0;
    rebuildLayerDropdown();
    renderInspector(null);
    centerOnActiveLayer();
    refreshLayerView();
    newLayerModal.style.display = "none";
  });

  document.getElementById("btn-new-layer-create")?.addEventListener("click", async () => {
    if (!wasm) return;
    const vp = map.getViewport();
    nlStatus.textContent = "Solving BLAKE3 genesis PoW…";
    try {
      const res = await createNewLayer(
        {
          name: nlName.value,
          description: nlDesc.value,
          weightClass: nlWeight.value as "Light" | "Heavy",
          ldiTier: Number(nlTier.value) as 0 | 1 | 2 | 3,
          areaKm2: Number(nlArea.value) || 25,
          center: { lat: vp.centerLat, lon: vp.centerLon },
          nowTs: cutoffTs,
        },
        wasm,
        (checked) => {
          nlStatus.textContent = `Genesis PoW: ${checked} hashes checked…`;
        }
      );
      layers.push(res.layer);
      activeLayerIdx = layers.length - 1;
      savePersistedWorkspace(layers, activeLayerIdx);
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

  function rebuildLayerDropdown(): void {
    layerSelect.innerHTML = "";
    layers.forEach((l, i) => {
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
    });
    layerSelect.value = String(activeLayerIdx);
  }
  rebuildLayerDropdown();

  function renderInspector(pt: CivicPoint | null): void {
    selectedPoint = pt;
    if (!pt) {
      inspector.innerHTML = `<span class="muted">No point selected.</span>`;
      return;
    }
    const layer = layers[activeLayerIdx];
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
              return `<div class="denylist-box hard">Physically retired by Layer Owner / Safety Mod — media bytes permanently erased from chunk contract.</div>`;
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
            return `<div class="denylist-box">
              <div>${m.kind} · ${(m.sizeBytes / 1024).toFixed(0)} KB${m.hasPqExif ? " · PQ-EXIF" : ""}${m.coverHash ? " · Cover≤64KB" : ""}</div>
              <button data-retire-blob="${m.blobHash}" style="margin-top:4px;">Physically Retire (Safety Mod)</button>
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

    inspector.innerHTML = `
      <div><strong>${pt.categoryLabel}</strong> (${PROVENANCE_LABELS[pt.provenance]})</div>
      <div style="margin:6px 0;">${redacted.text}${redacted.redactedCount > 0 ? ` <span class="pill warn">${redacted.redactedCount} redacted</span>` : ""}</div>
      ${notesHtml}
      <div class="mono">ID: ${pt.pointId} · ${dateStr} · ${pt.geometry.kind}</div>
      <div class="mono">Countersigns: ${pt.countersigns} · Still Valid: ${pt.stillValidCount ?? pt.countersigns} · Disputes: ${pt.disputes}</div>
      <div style="margin:6px 0;">
        <button id="btn-point-still-valid">✓ Still Valid Here (PoW)</button>
      </div>
      ${reportsHtml}
      <div>${mediaHtml}</div>
    `;

    inspector.querySelector("#btn-point-still-valid")?.addEventListener("click", () => {
      if (!wasm) return;
      const res = solveVitalityPingPow(wasm, layer, "PointStillValid", cutoffTs, pt.pointId);
      savePersistedWorkspace(layers, activeLayerIdx);
      vitalityStatus.textContent = `PointStillValid PoW OK (${res.elapsedMs.toFixed(1)} ms, nonce=${res.nonce}) · Evergreen=${res.vitalityScore}`;
      renderInspector(pt);
      refreshLayerView();
    });

    inspector.querySelectorAll<HTMLButtonElement>("button[data-download-blob]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const hash = btn.dataset.downloadBlob;
        if (hash) {
          approvedDownloads.add(hash);
          renderInspector(pt);
        }
      });
    });

    inspector.querySelectorAll<HTMLButtonElement>("button[data-retire-blob]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const hash = btn.dataset.retireBlob;
        if (hash) {
          layer.retiredMediaHashes = Array.from(new Set([...(layer.retiredMediaHashes ?? []), hash]));
          savePersistedWorkspace(layers, activeLayerIdx);
          presidioStatus.textContent = `Media ${hash.slice(0, 10)}… physically retired by Layer Safety Mod.`;
          renderInspector(pt);
        }
      });
    });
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
      },
      onMapClickCoord: (c) => {
        const rounded = roundCoordinate(c, gpsState.mode);
        draftCoord = rounded.rounded;
        draftCoordEl.textContent = `${draftCoord.lat.toFixed(4)}, ${draftCoord.lon.toFixed(4)}`;
      },
    }
  );

  function refreshLayerView(): void {
    const layer = layers[activeLayerIdx];
    ensureLayerGovDefaults(layer, cutoffTs);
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
    if (layer.center) {
      map.setViewport({
        centerLat: layer.center.lat,
        centerLon: layer.center.lon,
        zoom: layer.defaultZoom ?? 10.5,
      });
      return;
    }
    if (layer.layerId.startsWith("1a") || layer.parentLayerId?.startsWith("1a")) {
      map.setViewport({ centerLat: 41.895, centerLon: 12.482, zoom: 11.2 });
    } else if (layer.layerId.startsWith("2b")) {
      map.setViewport({ centerLat: 39.2, centerLon: 15.2, zoom: 5.4 });
    } else {
      map.setViewport({ centerLat: 46.1, centerLon: 9.6, zoom: 6.4 });
    }
  }

  layerSelect.addEventListener("change", () => {
    activeLayerIdx = Number(layerSelect.value);
    savePersistedWorkspace(layers, activeLayerIdx);
    renderInspector(null);
    centerOnActiveLayer();
    refreshLayerView();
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
      draftCoord = reading.rounded;
      draftCoordEl.textContent = `${draftCoord.lat.toFixed(4)}, ${draftCoord.lon.toFixed(4)}`;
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

  // Add signed point
  document.getElementById("btn-add-point")?.addEventListener("click", () => {
    if (!wasm) return;
    const text = newTextEl.value.trim() || "New local civic observation";
    const layer = layers[activeLayerIdx];
    const e7 = toCoordE7(draftCoord);
    const t0 = performance.now();
    const signed = wasm.createSignedPointCbor({
      layerIdHex: layer.layerId,
      vocabIdHex: "aa".repeat(32),
      vocabCode: 1,
      authorSeedHex: localSeedHex,
      latE7: e7.lat_e7,
      lonE7: e7.lon_e7,
      createdTs: cutoffTs,
      provenance: 2,
      bodyText: text,
      secondaryTags: ["offline-ui"],
      dagParentsHex: [],
      targetQ8: 10 * 256,
    });
    const dtMs = (performance.now() - t0).toFixed(1);
    const created: CivicPoint = {
      pointId: signed.point_id_hex.slice(0, 16),
      layerId: layer.layerId,
      authorPk: signed.author_pk_hex,
      authorLabel: "local-wasm-signer",
      createdTs: cutoffTs,
      vocabCode: 1,
      categoryLabel: "User observation",
      provenance: 2,
      isEvent: false,
      geometry: { kind: "Point", coord: { ...draftCoord } },
      bodyText: text,
      tags: ["offline-ui"],
      dagParents: [],
      countersigns: 0,
      disputes: 0,
      media: [],
    };
    layer.points.push(created);
    savePersistedWorkspace(layers, activeLayerIdx);
    newTextEl.value = "";
    powStatusEl.textContent = `Signed in ${dtMs} ms · nonce=${signed.pow_nonce} · CBOR=${signed.cbor_bytes} B`;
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

  // ModFilter composer
  document.getElementById("btn-mod-apply")?.addEventListener("click", () => {
    const layer = layers[activeLayerIdx];
    try {
      const ev = appendModFilterEvent(layer, {
        action: modAction.value as ModAction,
        targetPointId: modTargetPoint.value || layer.points[0]?.pointId || "",
        targetMediaHash: modMediaHash.value,
        reason: modReason.value,
        declaredTs: cutoffTs,
      });
      modStatus.textContent = `Event rev=${ev.rev} (${ev.action}) on ${ev.targetPointId} recorded.`;
      savePersistedWorkspace(layers, activeLayerIdx);
      refreshLayerView();
    } catch (err) {
      modStatus.textContent = `ModFilter error: ${(err as Error).message}`;
    }
  });

  // PoW Report composer (resumable chunked BLAKE3 solver)
  document.getElementById("btn-pow-report")?.addEventListener("click", async () => {
    if (!wasm) return;
    const layer = layers[activeLayerIdx];
    const targetId = reportTargetPoint.value.trim() || layer.points[0]?.pointId || "pt-vatican-01";
    const reasonCode = Number(reportReason.value);
    const reasonLabel = reportReason.options[reportReason.selectedIndex]?.text || "Report";
    reportStatus.textContent = "Solving BLAKE3 PoW…";
    try {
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

  // 1-Click Soft / Hard Fork
  function triggerFork(kind: ForkKind): void {
    if (!wasm) return;
    const parent = layers[activeLayerIdx];
    const res = createOneClickFork(parent, kind, forkName.value, cutoffTs, wasm);
    layers.push(res.forkLayer);
    activeLayerIdx = layers.length - 1;
    savePersistedWorkspace(layers, activeLayerIdx);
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

  // OwnerCanary refresh & Contested Succession audit
  document.getElementById("btn-canary-refresh")?.addEventListener("click", () => {
    if (!wasm) return;
    const layer = layers[activeLayerIdx];
    const refreshed = refreshOwnerCanary(layer, canarySeq, cutoffTs, wasm);
    canarySeq = refreshed.seq;
    savePersistedWorkspace(layers, activeLayerIdx);
    canaryStatusEl.textContent = `OwnerCanary seq=${refreshed.seq} refreshed · anchor=${refreshed.freshnessAnchorHex.slice(0, 16)}…`;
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
    ensureLayerGovDefaults(layer, cutoffTs);
    layer.favorite = !layer.favorite;
    if (layer.favorite && wasm) {
      const res = solveVitalityPingPow(wasm, layer, "FavoritePing", cutoffTs);
      vitalityStatus.textContent = `Pinned ★ + opt-in FavoritePing PoW OK (${res.elapsedMs.toFixed(1)} ms) · Evergreen=${res.vitalityScore}`;
    } else {
      vitalityStatus.textContent = layer.favorite ? "Pinned to local Favorites ★." : "Removed from Favorites.";
    }
    savePersistedWorkspace(layers, activeLayerIdx);
    rebuildLayerDropdown();
    refreshLayerView();
  });

  document.getElementById("btn-layer-still-valid")?.addEventListener("click", () => {
    if (!wasm) return;
    const layer = layers[activeLayerIdx];
    const res = solveVitalityPingPow(wasm, layer, "LayerVote", cutoffTs);
    savePersistedWorkspace(layers, activeLayerIdx);
    vitalityStatus.textContent = `LayerVote PoW OK (${res.elapsedMs.toFixed(1)} ms, nonce=${res.nonce}) · Evergreen=${res.vitalityScore}`;
    refreshLayerView();
  });

  document.getElementById("btn-signal-deboost")?.addEventListener("click", () => {
    if (!wasm) return;
    const layer = layers[activeLayerIdx];
    const res = submitPowSignalBallot(wasm, layer, "Deboost", cutoffTs);
    savePersistedWorkspace(layers, activeLayerIdx);
    vitalityStatus.textContent = `72h Deboost PoW +${res.workUnits}u (${res.elapsedMs.toFixed(1)} ms) · Status=${res.status}`;
    refreshLayerView();
  });

  document.getElementById("btn-signal-defend")?.addEventListener("click", () => {
    if (!wasm) return;
    const layer = layers[activeLayerIdx];
    const res = submitPowSignalBallot(wasm, layer, "Defend", cutoffTs);
    savePersistedWorkspace(layers, activeLayerIdx);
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

  document.getElementById("btn-overlay-redact")?.addEventListener("click", () => {
    const layer = layers[activeLayerIdx];
    ensureLayerGovDefaults(layer, cutoffTs);
    const pid = modTargetPoint.value.trim() || selectedPoint?.pointId || layer.points[0]?.pointId;
    const phrase = overlayRedactPhrase.value.trim();
    if (!pid || !phrase) {
      overlayStatus.textContent = "Enter a target point_id and phrase to redact.";
      return;
    }
    layer.overlayRedactions!.push({ pointId: pid, phrases: [phrase] });
    overlayRedactPhrase.value = "";
    savePersistedWorkspace(layers, activeLayerIdx);
    overlayStatus.textContent = `Community Overlay redacted "${phrase}" on ${pid}.`;
    if (selectedPoint?.pointId === pid) renderInspector(selectedPoint);
  });

  document.getElementById("btn-overlay-note")?.addEventListener("click", () => {
    const layer = layers[activeLayerIdx];
    ensureLayerGovDefaults(layer, cutoffTs);
    const pid = modTargetPoint.value.trim() || selectedPoint?.pointId || layer.points[0]?.pointId;
    const note = overlayNoteText.value.trim();
    if (!pid || !note) {
      overlayStatus.textContent = "Enter a target point_id and ModNote text.";
      return;
    }
    layer.overlayNotes!.push({ pointId: pid, note, actor: "community-overlay" });
    overlayNoteText.value = "";
    savePersistedWorkspace(layers, activeLayerIdx);
    overlayStatus.textContent = `Community ModNote attached to ${pid}.`;
    if (selectedPoint?.pointId === pid) renderInspector(selectedPoint);
  });

  document.getElementById("btn-presidio-advance")?.addEventListener("click", () => {
    const layer = layers[activeLayerIdx];
    ensureLayerGovDefaults(layer, cutoffTs);
    layer.presidio!.epoch += 1;
    layer.presidio!.mediaInEpoch = 0;
    savePersistedWorkspace(layers, activeLayerIdx);
    presidioStatus.textContent = `Presidio advanced to Epoch ${layer.presidio!.epoch} · media counter reset.`;
    refreshLayerView();
    if (selectedPoint) renderInspector(selectedPoint);
  });

  document.getElementById("btn-raid-mode")?.addEventListener("click", () => {
    const layer = layers[activeLayerIdx];
    ensureLayerGovDefaults(layer, cutoffTs);
    layer.raidPowEpoch = (layer.raidPowEpoch ?? 0) + 1;
    layer.pointPowFloorQ8 = Math.min(21 * 256, layer.pointPowFloorQ8 + 2 * 256);
    savePersistedWorkspace(layers, activeLayerIdx);
    presidioStatus.textContent = `Raid Mode Epoch ${layer.raidPowEpoch} active · point floor ${(layer.pointPowFloorQ8 / 256).toFixed(1)} bits (existing points grandfathered).`;
    refreshLayerView();
  });

  // Load WASM + probe Freenet node
  try {
    wasm = await GeoLatticeWasm.loadBrowser("./geolattice_common.wasm");
    wasmStatus.textContent = "WASM: geolattice-common OK";
    wasmStatus.className = "pill ok";
  } catch (err) {
    wasmStatus.textContent = `WASM error: ${(err as Error).message}`;
    wasmStatus.className = "pill warn";
  }

  const nodeProbe = await probeFreenetNode(resolveConfiguredNodeUrl());
  nodeStatus.textContent =
    nodeProbe.mode === "live_node" ? `Node: LIVE (${nodeProbe.nodeHttpUrl})` : "Node: Offline preview";
  nodeStatus.className = nodeProbe.mode === "live_node" ? "pill ok" : "pill";
  nodeStatus.title = nodeProbe.detail;

  if (nodeProbe.mode === "live_node" && nodeProbe.wsUrl && wasm) {
    freenetWs = new FreenetWsClient(nodeProbe.wsUrl, wasm, (cid, bytes) => {
      freenetSyncStatus.textContent = `Live P2P UpdateNotification on ${cid.slice(0, 14)}… (${bytes} B)`;
    });
    freenetSyncStatus.textContent = `Connecting native WebSocket to ${nodeProbe.wsUrl}…`;
    try {
      await freenetWs.connect(4000);
      freenetSyncStatus.textContent = `Live Freenet WebSocket connected (${nodeProbe.nodeHttpUrl}). Ready for PUT/GET/Delegate.`;
      try {
        const reg = await freenetWs.registerUserDelegate();
        nodeStatus.textContent = `Node: LIVE + Delegate OK`;
        freenetSyncStatus.textContent = `Live WS + user-delegate v0.3 registered (${reg.delegateIdHex.slice(0, 12)}…) · BLAKE3 verified.`;
      } catch (delErr) {
        freenetSyncStatus.textContent = `Live WS connected (delegate skipped: ${(delErr as Error).message})`;
      }
    } catch (wsErr) {
      freenetSyncStatus.textContent = `Node reachable, WS handshake deferred: ${(wsErr as Error).message}`;
    }
  }

  document.getElementById("btn-freenet-register-del")?.addEventListener("click", async () => {
    if (!freenetWs) {
      freenetSyncStatus.textContent = "Connect via live Freenet node (?node=http://127.0.0.1:7509 or WebContainer) first.";
      return;
    }
    freenetSyncStatus.textContent = "Registering user-delegate v0.3.0…";
    try {
      const reg = await freenetWs.registerUserDelegate();
      freenetSyncStatus.textContent = `user-delegate v0.3 registered (${reg.delegateIdHex.slice(0, 14)}…) · BLAKE3 verified.`;
    } catch (err) {
      freenetSyncStatus.textContent = `Delegate error: ${(err as Error).message}`;
    }
  });

  document.getElementById("btn-freenet-put-layer")?.addEventListener("click", async () => {
    if (!freenetWs) {
      freenetSyncStatus.textContent = "Connect via live Freenet node first.";
      return;
    }
    const layer = layers[activeLayerIdx];
    freenetSyncStatus.textContent = "Solving PoW & publishing LayerContract v0.2 (PUT + SUBSCRIBE)…";
    try {
      const res = await freenetWs.publishLayerContract(layer, localSeedHex, cutoffTs);
      freenetContractIdInput.value = res.contractId;
      freenetSyncStatus.textContent = `Published LIVE on Freenet! ContractId=${res.contractId}`;
    } catch (err) {
      freenetSyncStatus.textContent = `PUT error: ${(err as Error).message}`;
    }
  });

  document.getElementById("btn-freenet-get-contract")?.addEventListener("click", async () => {
    if (!freenetWs) {
      freenetSyncStatus.textContent = "Connect via live Freenet node first.";
      return;
    }
    const cid = freenetContractIdInput.value.trim();
    if (!cid) {
      freenetSyncStatus.textContent = "Enter a ContractInstanceId first.";
      return;
    }
    freenetSyncStatus.textContent = `Fetching & subscribing to ${cid.slice(0, 14)}…`;
    try {
      const res = await freenetWs.getAndSubscribeContract(cid);
      freenetSyncStatus.textContent = `GET + SUBSCRIBE OK on ${cid.slice(0, 14)}… (${res.stateBytes} B CBOR state).`;
    } catch (err) {
      freenetSyncStatus.textContent = `GET error: ${(err as Error).message}`;
    }
  });

  centerOnActiveLayer();
  refreshLayerView();
}

void bootstrap();
