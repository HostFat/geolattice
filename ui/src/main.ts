import "./styles.css";
import { entropyHexToMnemonic24, parseSeedInputToHex } from "./crypto/bip39";
import {
  bytesToHex,
  decodedBucketPointToCivic,
  FreenetWsClient,
  getOrCreateOfflineSeedHex,
  hexToBytes,
  isLocalStorageWritable,
  random32BytesHex,
} from "./freenet/freenetWs";
import { buildPqExifMetadataJson, sanitizeAndPreparePhoto } from "./media/photoPipeline";
import { extractVideoMetadataAndCoverFrame, MAX_HEAVY_MEDIA_BYTES } from "./media/videoHelper";
import { probeFreenetNode, resolveConfiguredNodeUrl } from "./freenet/nodeClient";
import { buildViewportLdiProbes } from "./geo/ldiProbes";
import {
  createInitialGpsState,
  GPS_ROUNDING_SPECS,
  GpsPermissionState,
  GpsRoundingMode,
  GpsWatchHandle,
  PersistedGpsPrefs,
  queryGpsPermissionState,
  requestOptInBrowserGps,
  roundCoordinate,
  RoundedGpsReading,
  sanitizePersistedGpsPrefs,
  watchOptInBrowserGps,
} from "./geo/gps";
import {
  exportLayerToGeoJson,
  exportLayerToGpx,
  exportLayerToKml,
  ImportedGeoFeature,
  parseGeoJsonToFeatures,
  parseGpxToFeatures,
  parseKmlToFeatures,
} from "./geo/geoExchange";
import { computeCrossLayerJoin } from "./geo/spatialJoin";
import {
  formatArea,
  formatDistance,
  haversineMeters,
  polygonAreaSqMeters,
  polygonPerimeterMeters,
  polylineLengthMeters,
} from "./geo/measure";
import {
  findNearestPlaceName,
  OfflinePlaceResult,
  searchLayersByQuery,
  searchOfflinePlaces,
  searchPointsAcrossLayers,
} from "./geo/placeSearch";
import { renderMapShareCardPng } from "./ui/mapCardExport";
import { BasemapTileManager } from "./map/basemapTileLoader";
import {
  CommunityStreetManager,
  sliceFeaturesToCanonicalStreetTiles,
  slippyTilesInBounds,
} from "./map/communityStreets";
import { buildStandalonePackBuilderHtml } from "./map/tierCBuilderHtml";
import {
  buildOverpassTurboUrl,
  describeTierCRadiusDetail,
  parseTierCImportFile,
  PersistedTierCPackRef,
  TierCPackManager,
} from "./map/tierCPacks";
import {
  buildPointHistoryTimeline,
  computeLayerTemporalDiff,
  computeWordDiff,
} from "./state/temporalDiff";
import {
  createDefaultMapFilter,
  filterVisiblePoints,
  isMapFilterActive,
  MapFilterState,
} from "./state/mapFilters";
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
  computeNetworkMedianDeboost,
  DEFAULT_EXPLORER_GOV_PREFS,
  ensureLayerGovDefaults,
  evaluatePowSignalDetailed,
  evaluatePowSignalStatus,
  evaluatePresidioStatus,
  exportLayerSnapshotJson,
  sanitizeContentRating,
  sanitizeExplorerGovPrefs,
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
  buildCompactWorkspacePayload,
  deduplicateLayersInPlace as deduplicateLayersArr,
  getLayerShardEntries,
  isLayerFavorite,
  isValidCivicLayer,
  mergeLayerSuccessions,
  mergePointsIntoLayer,
  reconcileBucketPointsOnLayer,
} from "./state/workspaceHelper";
import {
  CivicLayer,
  CivicPoint,
  Coord,
  ExplorerGovernancePrefs,
  geometryCentroid,
  LayerTopic,
  ModAction,
  PointGeometry,
  pointGeometryToRpc,
  PROVENANCE_LABELS,
  ProvenanceTier,
  toCoordE7,
  VOCAB_LABELS,
} from "./types/model";
import { GeoLatticeWasm } from "./wasm/bridge";
import { bindHelpPopovers } from "./ui/helpPopovers";
import { createLayerExplorer, haversineKm, LayerExplorerController } from "./ui/layerExplorer";
import { renderQrToCanvas } from "./ui/qrCode";
import {
  buildShareUrls,
  copyTextReliable,
  encodeShareParams,
  parseShareTargetFromLocation,
  ShareTarget,
  syncBrowserAddressBar,
} from "./ui/shareLink";
import { renderAppShellHtml } from "./ui/shellTemplate";
import {
  applyAppTranslations,
  detectInitialLocale,
  LocaleCode,
  setLocale,
  t as tr,
} from "./i18n";

const DAY = 86_400;
const liveNowTs = (): number => Math.floor(Date.now() / 1000);

async function bootstrap(): Promise<void> {
  const app = document.getElementById("app");
  if (!app) return;

  app.innerHTML = renderAppShellHtml(DEMO_NOW_TS, liveNowTs());
  setLocale(detectInitialLocale(), false);
  applyAppTranslations(app);

  // Language Switcher Modal (all 14 Fora languages + instant DOM refresh & RTL support)
  const langModalEl = document.getElementById("lang-modal") as HTMLElement | null;
  const openLangModal = (): void => {
    if (langModalEl) langModalEl.style.display = "flex";
  };
  const closeLangModal = (): void => {
    if (langModalEl) langModalEl.style.display = "none";
  };
  document.getElementById("btn-lang-open")?.addEventListener("click", openLangModal);
  document.getElementById("btn-lang-mobile")?.addEventListener("click", openLangModal);
  document.getElementById("btn-lang-close")?.addEventListener("click", closeLangModal);
  langModalEl?.addEventListener("click", (ev) => {
    if (ev.target === langModalEl) closeLangModal();
  });
  let onLocaleChangedHook: (() => void) | null = null;
  document.querySelectorAll<HTMLButtonElement>("#lang-modal-list button[data-lang-code]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const code = btn.dataset.langCode as LocaleCode | undefined;
      if (!code) return;
      setLocale(code, true);
      applyAppTranslations(app);
      onLocaleChangedHook?.();
      closeLangModal();
    });
  });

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
    if (brandTitleEl) {
      brandTitleEl.textContent = "GeoLattice";
      brandTitleEl.dataset.build = suffix;
      brandTitleEl.title = `GeoLattice ${suffix} — click for guide & censorship resistance info`;
    }
    if (aboutTitleEl) {
      const base = tr("about.title");
      aboutTitleEl.textContent = base.replace(/^GeoLattice\b/, `GeoLattice ${suffix}`);
    }
  };
  brandTitleEl?.addEventListener("click", () => {
    const am = document.getElementById("about-modal");
    if (am) am.style.display = "flex";
  });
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
  let lastLdiSearchCenter: Coord = { ...(layers[activeLayerIdx]?.center ?? { lat: 51.5074, lon: -0.1278 }) };
  let cutoffTs = layers[activeLayerIdx]?.freenetLayerContractId ? liveNowTs() : DEMO_NOW_TS;
  let compareBaseTs: number | null = null;
  let crossedLayerId: string | null = null;
  let crossRadiusMeters = 500;
  let overlayLayerIds: string[] = [...loaded.overlayLayerIds];
  let advancedMode: boolean = loaded.advancedMode;
  let seenMapContextHint: boolean = loaded.seenMapContextHint;
  let explorerGovPrefs: ExplorerGovernancePrefs = loaded.explorerGovPrefs
    ? sanitizeExplorerGovPrefs(loaded.explorerGovPrefs)
    : { ...DEFAULT_EXPLORER_GOV_PREFS };
  const OVERLAY_PALETTE = ["#e879f9", "#fbbf24", "#34d399"] as const;
  let applyModFilter = true;
  let selectedPoint: CivicPoint | null = null;
  const initialCenter = layers[activeLayerIdx]?.center ?? { lat: 51.5074, lon: -0.1278 };
  let draftCoord: Coord = { ...initialCenter };
  let draftGeomKind: "Point" | "LineString" | "Polygon" = "Point";
  let draftVertices: Coord[] = [];
  let draftDirected = false;
  let mapInstance: OfflineVectorMap | null = null;
  let tierCPacksRef: TierCPackManager | null = null;
  let gpsState = createInitialGpsState();
  let wasm: GeoLatticeWasm | null = null;
  let freenetWs: FreenetWsClient | null = null;
  let ldiDiscoveryInFlight: Promise<{ discoveredCount: number; syncedPoints: number }> | null = null;
  const storageWritable = isLocalStorageWritable();
  let offlineSeedHex = getOrCreateOfflineSeedHex();
  const MAX_MEDIA_PREVIEW_CACHE = 24;
  const mediaPreviewCache = new Map<string, { url?: string; retired?: boolean; reason?: string; error?: string }>();
  function setMediaPreviewCache(
    key: string,
    val: { url?: string; retired?: boolean; reason?: string; error?: string }
  ): void {
    const prev = mediaPreviewCache.get(key);
    if (prev?.url && prev.url !== val.url) {
      URL.revokeObjectURL(prev.url);
    }
    mediaPreviewCache.delete(key);
    mediaPreviewCache.set(key, val);
    while (mediaPreviewCache.size > MAX_MEDIA_PREVIEW_CACHE) {
      const oldestKey = mediaPreviewCache.keys().next().value;
      if (oldestKey === undefined) break;
      const oldestVal = mediaPreviewCache.get(oldestKey);
      if (oldestVal?.url) URL.revokeObjectURL(oldestVal.url);
      mediaPreviewCache.delete(oldestKey);
    }
  }
  function clearMediaPreviewCache(): void {
    for (const v of mediaPreviewCache.values()) {
      if (v.url) URL.revokeObjectURL(v.url);
    }
    mediaPreviewCache.clear();
  }
  if (typeof window !== "undefined") {
    window.addEventListener("pagehide", () => clearMediaPreviewCache());
  }
  const syncedBucketIds = new Set<string>();
  const heavyFetchInFlight = new Set<string>();
  let addPointInFlight = false;
  let panSyncTimer: number | null = null;
  let persistDebounceTimer: number | null = null;
  let playTimer: number | null = null;
  function stopTimeMachinePlay(): void {
    if (playTimer !== null) {
      window.clearInterval(playTimer);
      playTimer = null;
    }
    if (typeof tmPlay !== "undefined" && tmPlay) {
      tmPlay.textContent = "▶";
    }
  }
  const approvedDownloads = new Set<string>();
  const reports: PowReportRecord[] = [];

  const canvas = document.getElementById("map-canvas") as HTMLCanvasElement;
  const btnSearchThisArea = document.getElementById("btn-search-this-area") as HTMLButtonElement;
  const btnToggleHubs = document.getElementById("btn-toggle-hubs") as HTMLButtonElement;
  const btnGpsOpen = document.getElementById("btn-gps-open") as HTMLButtonElement;
  const btnToggleHdMap = document.getElementById("btn-toggle-hd-map") as HTMLButtonElement | null;
  const gpsModal = document.getElementById("gps-modal") as HTMLElement;
  const btnGpsClose = document.getElementById("btn-gps-close") as HTMLButtonElement;
  const btnGpsConfirm = document.getElementById("btn-gps-confirm") as HTMLButtonElement;
  const btnGpsDisable = document.getElementById("btn-gps-disable") as HTMLButtonElement;
  const gpsPermStatus = document.getElementById("gps-perm-status") as HTMLElement | null;
  const gpsLiveWatch = document.getElementById("gps-live-watch") as HTMLInputElement | null;
  const shareModal = document.getElementById("share-modal") as HTMLElement;
  const shareModalTitle = document.getElementById("share-modal-title") as HTMLElement;
  const shareTargetSummary = document.getElementById("share-target-summary") as HTMLElement;
  const shareUnpublishedWarn = document.getElementById("share-unpublished-warn") as HTMLElement;
  const shareOptView = document.getElementById("share-opt-view") as HTMLInputElement;
  const shareOptTm = document.getElementById("share-opt-tm") as HTMLInputElement;
  const shareOptPackWrap = document.getElementById("share-opt-pack-wrap") as HTMLElement | null;
  const shareOptPack = document.getElementById("share-opt-pack") as HTMLInputElement | null;
  const shareOptPackLabel = document.getElementById("share-opt-pack-label") as HTMLElement | null;
  const shareFreenetRow = document.getElementById("share-freenet-row") as HTMLElement;
  const shareUrlFreenet = document.getElementById("share-url-freenet") as HTMLInputElement;
  const shareUrlLocal = document.getElementById("share-url-local") as HTMLInputElement;
  const shareCopyStatus = document.getElementById("share-copy-status") as HTMLElement;
  const shareQrCanvas = document.getElementById("share-qr-canvas") as HTMLCanvasElement;
  const shareQrCaption = document.getElementById("share-qr-caption") as HTMLElement;
  const btnShareNative = document.getElementById("btn-share-native") as HTMLButtonElement;
  const btnShareExportCard = document.getElementById("btn-share-export-card") as HTMLButtonElement | null;
  const btnShareLastPoint = document.getElementById("btn-share-last-point") as HTMLButtonElement;
  let lastPublishedShareCtx: { layerId: string; pointId: string } | null = null;
  let activeShareContext: {
    layer: CivicLayer;
    point?: CivicPoint;
    customCoord?: Coord;
    bundledPack?: { cid: string; name: string } | null;
  } | null = null;
  let measureActive = false;
  let measureCoords: Coord[] = [];
  let contextMenuCoord: Coord | null = null;
  let nearbyFeedSort: "nearest" | "recent" = "nearest";
  let nearbyFeedFilter: "all" | "media" | "verified" | "disputed" = "all";
  let resolvedWebappId: string | null =
    (typeof window !== "undefined"
      ? window.location.pathname.match(/\/v[12]\/contract\/web\/([^/]+)/)?.[1] ?? null
      : null);
  let pendingDeepLink: ShareTarget | null = parseShareTargetFromLocation();
  let forceShowHubs = false;
  const pqBundleBox = document.getElementById("pq-bundle-box") as HTMLInputElement;
  const wasmStatus = document.getElementById("wasm-status") as HTMLElement;
  const nodeStatus = document.getElementById("node-status") as HTMLButtonElement;
  const scorePill = document.getElementById("score-pill") as HTMLElement;
  const powPill = document.getElementById("pow-pill") as HTMLElement;
  const clusterPill = document.getElementById("cluster-pill") as HTMLElement;
  const inspector = document.getElementById("inspector") as HTMLElement;
  const denylistUnreachable = document.getElementById("denylist-unreachable") as HTMLInputElement;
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
  const btnHiddenLayersOpen = document.getElementById("btn-hidden-layers-open") as HTMLButtonElement;
  let layerExplorer: LayerExplorerController | null = null;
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
  const activeLayerHeaderEl = document.getElementById("active-layer-header") as HTMLElement | null;
  const activeLayerTitleEl = document.getElementById("active-layer-title") as HTMLElement | null;
  const activeLayerDescEl = document.getElementById("active-layer-desc") as HTMLElement | null;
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
        // Pass active multi-vertex kind even with 0 vertices so Layer Hub Pins auto-suppress while drawing
        mapInstance.setDraftGeometry(
          draftGeomKind === "LineString"
            ? { kind: "LineString", vertices: [], directed: draftDirected }
            : { kind: "Polygon", outer: [] }
        );
      }
    }
  }

  function setDraftCoord(c: Coord): void {
    draftCoord = { lat: Number(c.lat.toFixed(6)), lon: Number(c.lon.toFixed(6)) };
    draftLatEl.value = draftCoord.lat.toFixed(5);
    draftLonEl.value = draftCoord.lon.toFixed(5);
    draftCoordEl.textContent = `${draftCoord.lat.toFixed(5)}, ${draftCoord.lon.toFixed(5)}`;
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

  const DEFAULT_DEMO_LAYER_IDS = new Set(createInitialLayers().map((l) => l.layerId));

  function currentGpsPrefs(): PersistedGpsPrefs {
    return {
      enabled: gpsState.enabled,
      mode: gpsState.mode,
      watching: gpsState.watching,
    };
  }

  function buildWorkspaceForStorage(compactForDelegate = true) {
    return buildCompactWorkspacePayload({
      layers,
      activeLayerIdx,
      lastSelectedPointId: selectedPoint?.pointId ?? null,
      hiddenLayerIds,
      defaultDemoIds: DEFAULT_DEMO_LAYER_IDS,
      identityPk: freenetWs?.identityPublicKeyHex ?? null,
      compactForDelegate,
      gpsPrefs: currentGpsPrefs(),
      advancedMode,
      overlayLayerIds,
      tierCPacks: tierCPacksRef ? tierCPacksRef.toWorkspaceRefs() : undefined,
      seenMapContextHint,
      explorerGovPrefs,
    });
  }

  let persistChain: Promise<void> = Promise.resolve();

  function persistWorkspace(): Promise<void> {
    if (persistDebounceTimer !== null) {
      window.clearTimeout(persistDebounceTimer);
      persistDebounceTimer = null;
    }
    const run = async (): Promise<void> => {
      if (freenetWs?.delegateReady) {
        try {
          await freenetWs.saveWorkspaceToDelegate(buildWorkspaceForStorage(true));
        } catch (err) {
          freenetSyncStatus.textContent = `Delegate persistence warning: ${(err as Error).message}`;
        }
        return;
      }
      if (storageWritable) {
        savePersistedWorkspace(
          layers,
          activeLayerIdx,
          Array.from(hiddenLayerIds),
          currentGpsPrefs(),
          advancedMode,
          overlayLayerIds,
          tierCPacksRef ? tierCPacksRef.toWorkspaceRefs() : undefined,
          seenMapContextHint,
          explorerGovPrefs
        );
      }
    };
    const next = persistChain.then(run, run);
    persistChain = next.catch(() => {});
    return next;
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

  function getLayerBucketEntries(
    layer: CivicLayer,
    viewportOnly = false
  ): Array<{ shardKey: string; contractId: string; cell?: string; epoch?: number; floorQ8?: number; ownerPk?: string }> {
    return getLayerShardEntries(layer, viewportOnly, wasm, () => map.getVisibleBounds(0.35));
  }

  function getLayerBucketIds(layer: CivicLayer): string[] {
    return getLayerBucketEntries(layer, false).map((e) => e.contractId);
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
        const lr = await freenetWs.getAndDecodeContract(
          layer.freenetLayerContractId,
          undefined,
          true,
          undefined,
          "layer"
        );
        if (lr.decodedLayerCanaries && lr.decodedLayerCanaries.length > 0) {
          const latest = lr.decodedLayerCanaries.reduce((a, b) => (b.seq > a.seq ? b : a));
          // Use authoritative on-chain canary timestamp (NEVER Math.max with a fake Date.now()!)
          if (
            latest.seq > (layer.ownerCanarySeq ?? 0) ||
            layer.ownerCanaryTs === 0 ||
            layer.discoveredFromLdi
          ) {
            layer.ownerCanarySeq = latest.seq;
            layer.ownerCanaryTs = latest.declared_ts;
          }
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
          // Apply highest-depth finalized SuccessionSnapshot while preserving immutable genesisOwnerPk!
          const topSucc = [...lr.decodedLayerSuccessions].sort((a, b) => b.depth - a.depth)[0];
          if (topSucc && topSucc.candidatePk && topSucc.candidatePk !== layer.ownerPk) {
            layer.genesisOwnerPk = layer.genesisOwnerPk ?? topSucc.prevOwnerPk ?? layer.ownerPk;
            layer.ownerPk = topSucc.candidatePk;
            if (topSucc.snapshotCborHex) {
              layer.successionSnapshotCborHex = topSucc.snapshotCborHex;
            }
          }
        }
      } catch {
        // ignore transient GET error
      }

      // 1b. Multi-user discovery: fetch ALL public geographic shards registered in ShardManifestContract v0.3!
      try {
        const localBefore = { ...(layer.freenetBuckets ?? {}) };
        const manifest = await freenetWs.discoverShardsFromManifest(layer);
        layer.freenetShardManifestContractId = manifest.manifestContractId;
        layer.freenetShardManifestKeyHex = manifest.manifestKeyHex;
        layer.freenetBuckets = { ...localBefore, ...manifest.buckets };
        const firstBucket = Object.values(manifest.buckets)[0];
        if (firstBucket && !layer.freenetBucketContractId) {
          layer.freenetBucketContractId = firstBucket.contractId;
          layer.freenetBucketKeyHex = firstBucket.keyHex;
        }
        // Self-healing resilience: if a known local shard was evicted or shadowed by a lower floor, re-register it!
        if (freenetWs.delegateReady) {
          let reRegistered = 0;
          for (const [sKey, loc] of Object.entries(localBefore)) {
            if (reRegistered >= 2) break; // bound work per sync
            const remote = manifest.buckets[sKey];
            const locFloor = loc.floorQ8 ?? layer.pointPowFloorQ8;
            if (loc.cell && (!remote || remote.floorQ8 < locFloor)) {
              try {
                await freenetWs.registerActiveShardInManifest(
                  layer,
                  loc.cell,
                  loc.epoch ?? 0,
                  locFloor,
                  loc.ownerPk ?? layer.ownerPk
                );
                reRegistered++;
              } catch {
                // non-fatal
              }
            }
          }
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
          if (mf.layerMeta.packCid) {
            layer.recommendedTierCPackCid = mf.layerMeta.packCid;
            layer.recommendedTierCPackName = mf.layerMeta.packName;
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
          const shardFloor = entry.floorQ8 ?? layer.pointPowFloorQ8;
          try {
            const tile = await freenetWs.discoverTileIndexPoints(
              layer,
              entry.cell,
              shardEpoch,
              shardFloor
            );
            layer.freenetTileIndices[entry.shardKey] = {
              contractId: tile.tileContractId,
              keyHex: tile.tileKeyHex,
              cell: entry.cell,
              epoch: shardEpoch,
              floorQ8: shardFloor,
              ownerPk: entry.ownerPk ?? layer.ownerPk,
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
              layer.pqExifEnvelopes,
              "bucket"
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
        const res = await freenetWs.getAndDecodeContract(
          entry.contractId,
          layer.freenetMediaContracts,
          true,
          undefined,
          "bucket"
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

    return totalLivePts;
  }

  function setSheetOpen(open: boolean): void {
    sidebar.style.transition = "";
    sidebar.style.transform = "";
    sidebar.style.pointerEvents = "";
    sidebar.classList.toggle("open", open);
    if (btnPanelToggle) {
      btnPanelToggle.style.transition = "";
      btnPanelToggle.style.transform = "";
      btnPanelToggle.classList.toggle("panel-open", open);
      btnPanelToggle.textContent = open ? "▶" : "◀";
      btnPanelToggle.setAttribute("aria-label", open ? "Close Panel" : "Open Panel");
      btnPanelToggle.title = open ? "Close GeoLattice Panel (or drag right)" : "Open GeoLattice Panel (or drag left)";
    }
  }
  let suppressToggleClickUntil = 0;
  btnPanelToggle?.addEventListener("click", () => {
    if (Date.now() < suppressToggleClickUntil) return;
    setSheetOpen(!sidebar.classList.contains("open"));
  });
  document.getElementById("btn-sheet-close")?.addEventListener("click", () => setSheetOpen(false));

  // Mobile UX: tapping the exposed map while the right-side drawer is open dismisses it cleanly
  // (capture phase prevents placing an accidental draft point/vertex on that dismiss tap!)
  const dismissSheetOnMapTap = (ev: Event): void => {
    if (window.innerWidth <= 860 && sidebar.classList.contains("open")) {
      setSheetOpen(false);
      ev.stopImmediatePropagation();
      ev.preventDefault();
    }
  };
  canvas.addEventListener("click", dismissSheetOnMapTap, true);
  canvas.addEventListener("touchend", dismissSheetOnMapTap, true);

  // Mobile UX: right-edge pull tab supports dragging right->left to open and left->right to close
  // Uses Pointer Events + pointer capture so touch, stylus, and mouse dragging all work seamlessly
  // (and the tab sits slightly inward with a left grab halo outside Android's system Back bezel).
  const TAB_RIGHT_INSET = 4;
  const getDrawerWidth = (): number => sidebar.offsetWidth || Math.min(window.innerWidth * 0.88, 352);
  if (btnPanelToggle) {
    let tabPointerId: number | null = null;
    let tabStartX = 0;
    let tabStartTime = 0;
    let tabWasOpen = false;
    let tabDragged = false;
    let tabLastDx = 0;

    const applyTabDrag = (clientX: number): void => {
      const dx = clientX - tabStartX;
      const drawerW = getDrawerWidth();
      const tabOpenShift = Math.max(0, drawerW - TAB_RIGHT_INSET);
      if (!tabDragged && Math.abs(dx) < 4) return;
      tabDragged = true;
      sidebar.style.transition = "none";
      btnPanelToggle.style.transition = "none";
      if (!tabWasOpen) {
        const clamped = Math.max(-drawerW, Math.min(0, dx));
        tabLastDx = clamped;
        const progress = Math.min(1, Math.max(0, -clamped / drawerW));
        sidebar.style.pointerEvents = "auto";
        sidebar.style.transform = `translateX(${drawerW * (1 - progress)}px)`;
        btnPanelToggle.style.transform = `translate3d(${-tabOpenShift * progress}px, -50%, 0)`;
      } else {
        const clamped = Math.max(0, Math.min(drawerW, dx));
        tabLastDx = clamped;
        const progress = Math.min(1, Math.max(0, clamped / drawerW));
        sidebar.style.transform = `translateX(${drawerW * progress}px)`;
        btnPanelToggle.style.transform = `translate3d(${-tabOpenShift * (1 - progress)}px, -50%, 0)`;
      }
    };

    const finishTabDrag = (cancelled = false): void => {
      if (tabPointerId === null) return;
      try {
        if (btnPanelToggle.hasPointerCapture?.(tabPointerId)) {
          btnPanelToggle.releasePointerCapture(tabPointerId);
        }
      } catch {
        // ignore
      }
      tabPointerId = null;
      if (!tabDragged) return;
      suppressToggleClickUntil = Date.now() + 350;
      const drawerW = getDrawerWidth();
      const elapsed = Math.max(1, Date.now() - tabStartTime);
      const vx = Math.abs(tabLastDx) / elapsed;
      const threshold = Math.min(56, drawerW * 0.16);
      if (!tabWasOpen) {
        const shouldOpen = !cancelled && (tabLastDx <= -threshold || (tabLastDx <= -18 && vx > 0.25));
        setSheetOpen(shouldOpen);
      } else {
        const shouldClose = !cancelled && (tabLastDx >= threshold || (tabLastDx >= 18 && vx > 0.25));
        setSheetOpen(!shouldClose);
      }
      tabDragged = false;
      tabLastDx = 0;
    };

    btnPanelToggle.addEventListener("pointerdown", (ev) => {
      if (window.innerWidth > 860 || (ev.pointerType === "mouse" && ev.button !== 0)) return;
      tabPointerId = ev.pointerId;
      tabDragged = false;
      tabWasOpen = sidebar.classList.contains("open");
      tabStartX = ev.clientX;
      tabStartTime = Date.now();
      tabLastDx = 0;
      try {
        btnPanelToggle.setPointerCapture(ev.pointerId);
      } catch {
        // ignore if synthetic event
      }
    });
    btnPanelToggle.addEventListener("pointermove", (ev) => {
      if (tabPointerId === null || ev.pointerId !== tabPointerId) return;
      applyTabDrag(ev.clientX);
    });
    btnPanelToggle.addEventListener("pointerup", (ev) => {
      if (tabPointerId === null || ev.pointerId !== tabPointerId) return;
      finishTabDrag(false);
    });
    btnPanelToggle.addEventListener("pointercancel", (ev) => {
      if (tabPointerId === null || ev.pointerId !== tabPointerId) return;
      finishTabDrag(false);
    });
  }

  // Mobile UX: dragging the open right-side drawer left->right closes it smoothly (with vertical scroll lock)
  {
    let drawerStartX = 0;
    let drawerStartY = 0;
    let drawerStartTime = 0;
    let drawerAxis: "none" | "x" | "y" = "none";
    let drawerTracking = false;
    let drawerLastDx = 0;
    sidebar.addEventListener(
      "touchstart",
      (ev) => {
        if (window.innerWidth > 860 || !sidebar.classList.contains("open") || ev.touches.length !== 1) return;
        const target = ev.target as HTMLElement | null;
        if (target && /^(INPUT|TEXTAREA|SELECT|OPTION)$/.test(target.tagName)) return;
        drawerTracking = true;
        drawerAxis = "none";
        drawerStartX = ev.touches[0].clientX;
        drawerStartY = ev.touches[0].clientY;
        drawerStartTime = Date.now();
        drawerLastDx = 0;
      },
      { passive: true }
    );
    sidebar.addEventListener(
      "touchmove",
      (ev) => {
        if (!drawerTracking || ev.touches.length !== 1) return;
        const dx = ev.touches[0].clientX - drawerStartX;
        const dy = ev.touches[0].clientY - drawerStartY;
        if (drawerAxis === "none") {
          if (Math.hypot(dx, dy) < 8) return;
          if (dx > 0 && Math.abs(dx) > Math.abs(dy) * 1.2) {
            drawerAxis = "x";
            sidebar.style.transition = "none";
            if (btnPanelToggle) btnPanelToggle.style.transition = "none";
          } else {
            drawerAxis = "y";
            return;
          }
        }
        if (drawerAxis !== "x") return;
        ev.preventDefault();
        const drawerW = getDrawerWidth();
        const tabOpenShift = Math.max(0, drawerW - TAB_RIGHT_INSET);
        const clamped = Math.max(0, Math.min(drawerW, dx));
        drawerLastDx = clamped;
        const progress = Math.min(1, Math.max(0, clamped / drawerW));
        sidebar.style.transform = `translateX(${drawerW * progress}px)`;
        if (btnPanelToggle) {
          btnPanelToggle.style.transform = `translate3d(${-tabOpenShift * (1 - progress)}px, -50%, 0)`;
        }
      },
      { passive: false }
    );
    const finishDrawerDrag = (): void => {
      if (!drawerTracking) return;
      drawerTracking = false;
      if (drawerAxis !== "x") {
        drawerAxis = "none";
        return;
      }
      drawerAxis = "none";
      const drawerW = getDrawerWidth();
      const elapsed = Math.max(1, Date.now() - drawerStartTime);
      const vx = drawerLastDx / elapsed;
      const threshold = Math.min(75, drawerW * 0.24);
      const shouldClose = drawerLastDx >= threshold || (drawerLastDx >= 28 && vx > 0.35);
      setSheetOpen(!shouldClose);
      drawerLastDx = 0;
    };
    sidebar.addEventListener("touchend", finishDrawerDrag, { passive: true });
    sidebar.addEventListener("touchcancel", finishDrawerDrag, { passive: true });
  }
  document.getElementById("btn-about-mobile")?.addEventListener("click", () => {
    aboutModal.style.display = "flex";
  });

  document.getElementById("btn-about-open")?.addEventListener("click", () => {
    aboutModal.style.display = "flex";
  });
  document.getElementById("btn-about-close")?.addEventListener("click", () => {
    aboutModal.style.display = "none";
  });
  aboutModal.addEventListener("click", (ev) => {
    if (ev.target === aboutModal) aboutModal.style.display = "none";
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

  const nlPublishModeBar = document.getElementById("nl-publish-mode-bar") as HTMLElement | null;
  const nlModeExplainEl = document.getElementById("nl-mode-explain") as HTMLElement | null;
  const btnNewLayerCreateEl = document.getElementById("btn-new-layer-create") as HTMLButtonElement | null;
  let nlPublishMode: "public" | "local" = "public";

  function syncNewLayerPublishModeUi(): void {
    const isNodeLive = Boolean(freenetWs?.delegateReady);
    nlPublishModeBar?.querySelectorAll<HTMLButtonElement>("button[data-nl-mode]").forEach((b) => {
      b.classList.toggle("active", b.dataset.nlMode === nlPublishMode);
    });
    if (nlModeExplainEl) {
      if (nlPublishMode === "public") {
        nlModeExplainEl.style.color = isNodeLive ? "#bae6fd" : "#fde68a";
        nlModeExplainEl.textContent = isNodeLive
          ? "Publishes immediately to Freenet P2P (shareable & censorship-resistant)."
          : "Offline preview: will be created as a local draft until you connect to a Freenet node.";
      } else {
        nlModeExplainEl.style.color = "#fde68a";
        nlModeExplainEl.textContent =
          "⚠ Saved ONLY on this device — invisible on Freenet and may be lost if data is cleared, until you click Publish.";
      }
    }
    if (btnNewLayerCreateEl) {
      btnNewLayerCreateEl.textContent =
        nlPublishMode === "public" && isNodeLive
          ? "Create & Publish to Freenet"
          : "Create Local Draft (Not Published)";
    }
  }

  nlPublishModeBar?.querySelectorAll<HTMLButtonElement>("button[data-nl-mode]").forEach((btn) => {
    btn.addEventListener("click", () => {
      nlPublishMode = btn.dataset.nlMode === "local" ? "local" : "public";
      syncNewLayerPublishModeUi();
    });
  });

  function openNewLayerModal(): void {
    const vp = map.getViewport();
    nlLat.value = vp.centerLat.toFixed(4);
    nlLon.value = vp.centerLon.toFixed(4);
    nlCenterPreview.textContent = `(viewport)`;
    nlPublishMode = freenetWs?.delegateReady ? "public" : "local";
    syncNewLayerPublishModeUi();
    updateNewLayerTargetPreview();
    updatePersistenceNotice();
    newLayerModal.style.display = "flex";
    nlName.focus();
  }
  document.getElementById("btn-new-layer-open")?.addEventListener("click", openNewLayerModal);
  document.getElementById("btn-le-new-layer")?.addEventListener("click", () => {
    layerExplorer?.close();
    openNewLayerModal();
  });
  document.getElementById("btn-new-layer-close")?.addEventListener("click", () => {
    newLayerModal.style.display = "none";
  });
  newLayerModal.addEventListener("click", (ev) => {
    if (ev.target === newLayerModal) newLayerModal.style.display = "none";
  });
  document.addEventListener("keydown", (ev) => {
    if (ev.key !== "Escape") return;
    if (newLayerModal.style.display === "flex") newLayerModal.style.display = "none";
    if (aboutModal.style.display === "flex") aboutModal.style.display = "none";
    if (shareModal.style.display === "flex") shareModal.style.display = "none";
    if (gpsModal.style.display === "flex") gpsModal.style.display = "none";
    const batchEl = document.getElementById("batch-import-modal");
    if (batchEl && batchEl.style.display === "flex") {
      const closeBtn = document.getElementById("btn-batch-import-close") as HTMLButtonElement | null;
      if (closeBtn && !closeBtn.disabled) batchEl.style.display = "none";
    }
    const tierCEl = document.getElementById("tierc-modal");
    if (tierCEl && tierCEl.style.display === "flex") tierCEl.style.display = "none";
    const qpEl = document.getElementById("quick-pin-modal");
    if (qpEl && qpEl.style.display === "flex") qpEl.style.display = "none";
    if (appDialogModalEl && appDialogModalEl.style.display === "flex") closeAppDialog(null);
    const ctxEl = document.getElementById("map-context-menu");
    if (ctxEl && ctxEl.style.display !== "none") ctxEl.style.display = "none";
    if (measureActive) setMeasureMode(false);
    if (qpDrawActive) setQuickDrawMode(false);
  });

  document.getElementById("btn-reset-demo")?.addEventListener("click", () => {
    stopTimeMachinePlay();
    clearMediaPreviewCache();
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
    const wantPublic = nlPublishMode === "public" && Boolean(freenetWs?.delegateReady);
    const nlProtectedEl = document.getElementById("nl-protected-slot") as HTMLInputElement | null;
    if (wantPublic) {
      const previewName = nlName.value.trim() || "Untitled Civic Layer";
      const previewTier = Number(nlTier.value) as 0 | 1 | 2 | 3;
      const previewArea = Number(nlArea.value) || 25;
      const scopeStr =
        formatLdiScopeLabel(previewTier) + (nlProtectedEl?.checked ? " · 🛡 Protected 22-bit PoW" : "");
      const okCreatePub = await openAppConfirm({
        title: "🌐 Create & Publish Layer to Freenet P2P?",
        message: "You are about to create and publish this new layer publicly on the Freenet peer-to-peer network.",
        details: [
          { label: "Layer", value: `${previewName} (${nlWeight.value})` },
          { label: "Discovery", value: scopeStr },
          { label: "Center", value: `${layerCenter.lat.toFixed(4)}, ${layerCenter.lon.toFixed(4)} (${previewArea} km²)` },
          { label: "Signed by", value: shortSignerPk() },
        ],
        note: "Public & permanent: once distributed on Freenet P2P, no central server can erase it. Switch to 'Local Draft' if you want to test privately first.",
        confirmLabel: "Create & Publish",
      });
      if (!okCreatePub) {
        nlStatus.textContent = "Publish cancelled — switch to Local Draft or edit before creating.";
        return;
      }
    }
    if (btnNewLayerCreateEl) btnNewLayerCreateEl.disabled = true;
    nlStatus.textContent = "Solving BLAKE3 genesis PoW…";
    try {
      const nlTopicEl = document.getElementById("nl-topic") as HTMLSelectElement | null;
      const nlRatingEl = document.getElementById("nl-rating") as HTMLSelectElement | null;
      const res = await createNewLayer(
        {
          name: nlName.value,
          description: nlDesc.value,
          topic: (nlTopicEl?.value as LayerTopic) || "Civic",
          weightClass: nlWeight.value as "Light" | "Heavy",
          ldiTier: Number(nlTier.value) as 0 | 1 | 2 | 3,
          areaKm2: Number(nlArea.value) || 25,
          center: layerCenter,
          nowTs: wantPublic ? liveNowTs() : cutoffTs,
        },
        wasm,
        (checked) => {
          nlStatus.textContent = `Genesis PoW: ${checked} hashes checked…`;
        }
      );
      res.layer.contentRating = sanitizeContentRating(nlRatingEl?.value);
      if (nlProtectedEl?.checked) {
        res.layer.ldiProtectedSlot = true;
      }
      layers.push(res.layer);
      activeLayerIdx = layers.length - 1;
      await persistWorkspace();
      rebuildLayerDropdown();
      renderInspector(null);
      centerOnActiveLayer();
      if (res.layer.center) setDraftCoord(res.layer.center);
      refreshLayerView();
      if (wantPublic) {
        nlStatus.textContent = "Publishing new layer LIVE to Freenet P2P…";
        const ok = await publishLayerToFreenetNow(
          res.layer,
          (msg) => {
            nlStatus.textContent = msg;
          },
          true
        );
        if (!ok) {
          nlStatus.textContent = `Created locally, but Freenet publish failed: ${freenetSyncStatus.textContent}`;
          return;
        }
      } else {
        showMapActionToast({
          live: false,
          text: `⚠ Created local draft "${res.layer.name}" — NOT on Freenet yet (may be lost until published)`,
        });
      }
      nlName.value = "";
      nlDesc.value = "";
      nlStatus.textContent = wantPublic
        ? `Layer published LIVE (${res.layer.layerId.slice(0, 12)}…) · network target ${res.frozenNetworkTargetBits.toFixed(2)} bits`
        : `Local draft created (${res.layer.layerId.slice(0, 12)}…) in ${res.elapsedMs} ms · NOT published on Freenet yet`;
      newLayerModal.style.display = "none";
    } catch (err) {
      nlStatus.textContent = `Error: ${(err as Error).message}`;
    } finally {
      if (btnNewLayerCreateEl) btnNewLayerCreateEl.disabled = false;
    }
  });

  // Sidebar tab switching + Simple vs Advanced UI toggle (#1)
  const tabBtns = Array.from(document.querySelectorAll<HTMLButtonElement>(".tabs button[data-tab]"));
  const tabPanels = Array.from(document.querySelectorAll<HTMLElement>(".tab-panel"));
  const btnToggleAdvancedUi = document.getElementById("btn-toggle-advanced-ui") as HTMLButtonElement | null;

  function applyAdvancedModeUi(persist = false): void {
    sidebar.classList.toggle("simple-mode", !advancedMode);
    if (btnToggleAdvancedUi) {
      btnToggleAdvancedUi.classList.toggle("active", advancedMode);
      btnToggleAdvancedUi.setAttribute("aria-pressed", advancedMode ? "true" : "false");
      btnToggleAdvancedUi.textContent = advancedMode ? `✓ ${tr("panel.advanced").replace(/^⚙\s*/, "")}` : tr("panel.advanced");
    }
    if (!advancedMode) {
      // Return cleanly to Explore tab when leaving Advanced mode
      tabBtns.forEach((b) => b.classList.toggle("active", b.dataset.tab === "explore"));
      tabPanels.forEach((p) => p.classList.toggle("hidden", p.id !== "tab-explore"));
    }
    if (persist) schedulePersistWorkspace();
  }
  applyAdvancedModeUi(false);
  onLocaleChangedHook = () => {
    applyAdvancedModeUi(false);
    if (brandTitleEl?.dataset.build) {
      applyBuildLabel(brandTitleEl.dataset.build);
    }
    layerExplorer?.refresh();
  };
  btnToggleAdvancedUi?.addEventListener("click", () => {
    advancedMode = !advancedMode;
    applyAdvancedModeUi(true);
  });

  for (const btn of tabBtns) {
    btn.addEventListener("click", () => {
      const target = btn.dataset.tab;
      if (target && target !== "explore" && !advancedMode) {
        advancedMode = true;
        applyAdvancedModeUi(true);
      }
      tabBtns.forEach((b) => b.classList.toggle("active", b === btn));
      tabPanels.forEach((p) => p.classList.toggle("hidden", p.id !== `tab-${target}`));
    });
  }

  function ensureActiveLayerVisible(): void {
    const cur = layers[activeLayerIdx];
    if (cur && !hiddenLayerIds.has(cur.layerId)) return;
    const firstVisible = layers.findIndex((l) => !hiddenLayerIds.has(l.layerId));
    activeLayerIdx = firstVisible; // -1 when all layers are hidden
  }

  function hideLayerByIdLocally(layerId: string): void {
    const target = layers.find((l) => l.layerId === layerId);
    hiddenLayerIds.add(layerId);
    ensureActiveLayerVisible();
    void persistWorkspace();
    rebuildLayerDropdown();
    renderInspector(null);
    centerOnActiveLayer();
    refreshLayerView();
    vitalityStatus.textContent = `Locally hidden "${target?.name ?? layerId.slice(0, 12)}" (stored in Hidden tab).`;
  }

  function unhideLayerByIdLocally(layerId: string): void {
    hiddenLayerIds.delete(layerId);
    const idx = layers.findIndex((l) => l.layerId === layerId);
    if (idx >= 0) {
      activeLayerIdx = idx;
      const restored = layers[idx];
      if (restored.center) setDraftCoord(restored.center);
      if (freenetWs?.connected && restored.freenetLayerContractId) {
        void syncAllLayerContractsFromNode(restored, true).then(() => {
          rebuildLayerDropdown();
          refreshLayerView();
        });
      }
    }
    void persistWorkspace();
    rebuildLayerDropdown();
    centerOnActiveLayer();
    refreshLayerView();
    vitalityStatus.textContent = `Restored hidden layer ${layerId.slice(0, 12)}….`;
  }

  function hideActiveLayerLocally(): void {
    const cur = layers[activeLayerIdx];
    if (!cur) {
      vitalityStatus.textContent = "No active visible layer to hide.";
      return;
    }
    hideLayerByIdLocally(cur.layerId);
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
    renderInspector(null);
    centerOnActiveLayer();
    refreshLayerView();
    vitalityStatus.textContent =
      added > 0
        ? `Locally hid ${added} sample layer(s). Use "Hidden (${hiddenLayerIds.size})" anytime to restore.`
        : `All sample layers are already hidden.`;
  }

  function restoreAllHiddenLayersLocally(): void {
    const count = hiddenLayerIds.size;
    hiddenLayerIds.clear();
    ensureActiveLayerVisible();
    void persistWorkspace();
    rebuildLayerDropdown();
    centerOnActiveLayer();
    refreshLayerView();
    vitalityStatus.textContent = count > 0 ? `Restored ${count} hidden layer(s).` : "No hidden layers to restore.";
  }

  document.getElementById("btn-hide-active-layer")?.addEventListener("click", hideActiveLayerLocally);
  document.getElementById("btn-hide-all-demos")?.addEventListener("click", hideAllDemoLayersLocally);
  btnHiddenLayersOpen.addEventListener("click", () => {
    layerExplorer?.open("hidden");
  });

  function deduplicateLayersInPlace(): void {
    activeLayerIdx = deduplicateLayersArr(layers, activeLayerIdx);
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

  function syncMapLayerHubs(): void {
    if (!mapInstance) return;
    const activeId = layers[activeLayerIdx]?.layerId ?? null;
    const hubs: Array<{
      layerId: string;
      name: string;
      center: Coord;
      areaKm2: number;
      weightClass: "Light" | "Heavy";
      pointCount: number;
      isActive: boolean;
      isSample: boolean;
    }> = [];
    const medianDeboost = computeNetworkMedianDeboost(layers, explorerGovPrefs.btcAnchoredOnly);
    const idPk = freenetWs?.identityPublicKeyHex ?? null;
    for (const l of layers) {
      if (hiddenLayerIds.has(l.layerId)) continue;
      const isActiveHub = l.layerId === activeId;
      const isFavHub = isLayerFavorite(l);
      const isMineHub = Boolean(idPk && l.ownerPk === idPk);
      if (!isActiveHub && !isFavHub && !isMineHub) {
        if (!explorerGovPrefs.showNsfw && sanitizeContentRating(l.contentRating) === "NSFW") continue;
        const st = evaluatePowSignalStatus(l, {
          networkMedianDeboost: medianDeboost,
          btcAnchoredOnly: explorerGovPrefs.btcAnchoredOnly,
        });
        if (!explorerGovPrefs.showDeboosted && st === "Deboosted") continue;
      }
      let hubCenter: Coord | null = l.ldiTier !== 0 ? (l.center ?? null) : null;
      if (l.ldiTier === 0 && l.points.length > 0) {
        let sumLat = 0;
        let sumLon = 0;
        for (const p of l.points) {
          const c = geometryCentroid(p.geometry);
          sumLat += c.lat;
          sumLon += c.lon;
        }
        hubCenter = { lat: sumLat / l.points.length, lon: sumLon / l.points.length };
      }
      if (!hubCenter) continue;
      hubs.push({
        layerId: l.layerId,
        name: l.name,
        center: hubCenter,
        areaKm2: l.areaKm2,
        weightClass: l.weightClass,
        pointCount: l.points.length,
        isActive: l.layerId === activeId,
        isSample: DEFAULT_DEMO_LAYER_IDS.has(l.layerId) && !l.freenetLayerContractId,
      });
    }
    mapInstance.setLayerHubs(hubs);
    btnToggleHubs.classList.toggle("hub-active", forceShowHubs || mapInstance.isLayerHubsVisible());
  }

  function rebuildLayerDropdown(): void {
    deduplicateLayersInPlace();
    ensureActiveLayerVisible();
    layers.forEach((l) => ensureLayerGovDefaults(l, cutoffTs));
    btnHiddenLayersOpen.textContent = `Hidden (${hiddenLayerIds.size})`;
    syncMapLayerHubs();
    layerExplorer?.refresh();
  }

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

    const escHtml = (s: string) =>
      s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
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
              return `<div class="denylist-box hard" data-media-retired="${escHtml(m.blobHash)}">Physically retired on Freenet MediaChunkContract v0.2 — bytes permanently erased (${escHtml(cachedMedia.reason ?? "Safety Mod")}).</div>`;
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
                ? `<div class="mono" style="color:var(--rose);display:flex;align-items:center;gap:6px;flex-wrap:wrap;" data-live-media-error="${escHtml(m.blobHash)}"><span>Media fetch error: ${escHtml(cachedMedia.error)}</span><button type="button" data-retry-media-key="${escHtml(cacheKey)}" style="font-size:10px;padding:2px 6px;">↻ Retry</button></div>`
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
            const c2paBadgeHtml =
              m.hasC2pa || m.c2paSidecarHash
                ? ` <span class="pill ok" style="font-size:10px;padding:1px 6px;">✓ C2PA</span>`
                : "";
            const c2paBtnHtml =
              m.hasC2pa || m.c2paSidecarHash
                ? `<button data-inspect-c2pa="${m.blobHash}" style="margin-top:4px;">Inspect C2PA</button>`
                : "";
            const c2paOutHtml =
              m.hasC2pa || m.c2paSidecarHash
                ? `<div class="mono" data-c2pa-output="${m.blobHash}" style="margin-top:4px;word-break:break-word;">${m.c2paSummary ? escHtml(m.c2paSummary) : ""}</div>`
                : "";
            return `<div class="denylist-box">
              <div>${m.kind} · ${(m.sizeBytes / 1024).toFixed(1)} KB${dayNote}${m.hasPqExif || m.pqExifEnvelopeHex ? " · PQ-EXIF (ML-KEM-768)" : ""}${m.coverHash ? " · Cover≤64KB" : ""}${c2paBadgeHtml}</div>
              ${liveImgHtml}
              <div style="display:flex;gap:6px;flex-wrap:wrap;margin-top:4px;">
                ${pqExifBtnHtml}
                ${c2paBtnHtml}
                <button data-retire-blob="${m.blobHash}" style="margin-top:4px;">Physically Retire (Safety Mod)</button>
              </div>
              ${pqExifOutHtml}
              ${c2paOutHtml}
            </div>`;
          })
          .join("")
      : `<span class="mono">No media attachments</span>`;

    const redacted = applyOverlayRedactions(pt.bodyText, layer, pt.pointId);
    const ptNotes = (layer.overlayNotes ?? []).filter((n) => n.pointId === pt.pointId);
    const notesHtml = ptNotes
      .map((n) => `<div class="denylist-box note"><strong>Community ModNote (${escHtml(n.actor)}):</strong> ${escHtml(n.note)}</div>`)
      .join("");
    const ptReports = reports.filter((r) => r.targetPointId === pt.pointId);
    const reportsHtml = ptReports.length
      ? `<div class="mono" style="color:var(--amber);margin-top:4px;">Verified PoW reports: ${ptReports.length}</div>`
      : "";

    const geomDesc =
      pt.geometry.kind === "LineString"
        ? `LineString (${pt.geometry.vertices.length} pts · ${formatDistance(polylineLengthMeters(pt.geometry.vertices))}${pt.geometry.directed ? ", directed →" : ""})`
        : pt.geometry.kind === "Polygon"
          ? `Polygon (${pt.geometry.outer.length} pts · ${formatArea(polygonAreaSqMeters(pt.geometry.outer))} · perim ${formatDistance(polygonPerimeterMeters(pt.geometry.outer))})`
          : "Point";
    const tagsHtml = pt.tags.length
      ? `<div class="mono" style="margin-top:2px;">Tags: ${pt.tags.map((t) => `#${escHtml(t)}`).join(" ")}</div>`
      : "";
    const dagChildren = layer.points.filter(
      (other) => other.pointId !== pt.pointId && other.dagParents.includes(pt.pointId)
    );
    const renderDagChip = (pid: string, dirPrefix: string): string => {
      const target = layer.points.find((x) => x.pointId === pid);
      if (target) {
        const snippet = target.bodyText.slice(0, 26).trim() || target.categoryLabel;
        return `<button type="button" class="dag-link-chip" data-jump-point="${escHtml(pid)}" title="Jump to linked feature ${escHtml(pid)}">${dirPrefix} ${escHtml(snippet)}${target.bodyText.length > 26 ? "…" : ""}</button>`;
      }
      return `<span class="mono" title="${escHtml(pid)}">${dirPrefix} ${escHtml(pid.slice(0, 12))}…</span>`;
    };
    const parentsHtml =
      pt.dagParents.length > 0 || dagChildren.length > 0
        ? `<div style="display:flex;flex-wrap:wrap;gap:4px;margin-top:4px;align-items:center;">
            ${pt.dagParents.map((p) => renderDagChip(p, "← Parent:")).join("")}
            ${dagChildren.map((c) => renderDagChip(c.pointId, "→ Follow-up:")).join("")}
          </div>`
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

    const heavyAudioAtt = pt.media.find(
      (m) => m.kind === "Audio" || (m.mimeType ?? "").toLowerCase().startsWith("audio/")
    );
    const transcriptsHtml =
      pt.transcripts && pt.transcripts.length > 0
        ? `<div class="denylist-box note" style="margin-top:6px;">
            <strong>AudioTranscripts (${pt.transcripts.length}):</strong>
            ${pt.transcripts
              .map(
                (t) =>
                  `<div class="mono" style="margin-top:3px;">[${escHtml(t.lang)}] (${escHtml(t.source)} · pk:${escHtml(t.authorPk.slice(0, 8))}): ${escHtml(t.text)}</div>`
              )
              .join("")}
          </div>`
        : "";
    const heavyTranscriptFormHtml =
      isHeavyLive && pt.heavyBodyLoaded !== false && heavyAudioAtt
        ? `<div style="margin-top:6px;">
            <div class="row">
              <input type="text" id="heavy-tr-lang" value="en" maxlength="2" title="2-letter language code (e.g. en, it, fr)" style="width:42px;text-align:center;font-size:11px;" />
              <input type="text" id="heavy-tr-text" placeholder="Add signed AudioTranscriptRecord (12-bit PoW)…" style="font-size:11px;flex:1;" />
              <button id="btn-append-transcript">Add Transcript</button>
            </div>
            <div id="heavy-tr-status" class="mono"></div>
          </div>`
        : "";

    const shortPointId =
      pt.pointId.length > 22 ? `${pt.pointId.slice(0, 12)}…${pt.pointId.slice(-6)}` : pt.pointId;
    const isLongBody = redacted.text.length > 360 || redacted.text.split("\n").length > 6;
    const redactedBadgeHtml =
      redacted.redactedCount > 0 ? ` <span class="pill warn">${redacted.redactedCount} redacted</span>` : "";
    const bodyBlockHtml = isLongBody
      ? `<div class="inspector-body-box" data-inspector-body>${escHtml(redacted.text)}</div>
         <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;margin:2px 0 6px;">
           <button type="button" class="inspector-body-toggle" data-toggle-inspector-body>Expand full text (${redacted.text.length.toLocaleString()} chars)</button>${redactedBadgeHtml}
         </div>`
      : `<div style="margin:6px 0;white-space:pre-wrap;overflow-wrap:anywhere;">${escHtml(redacted.text)}${redactedBadgeHtml}</div>`;

    const ptCoord =
      pt.geometry.kind === "Point"
        ? pt.geometry.coord
        : pt.geometry.kind === "LineString"
          ? pt.geometry.vertices[0] ?? layer.center
          : pt.geometry.outer[0] ?? layer.center;
    const ptCoordText = ptCoord
      ? `${ptCoord.lat.toFixed(6)}, ${ptCoord.lon.toFixed(6)}`
      : null;
    const historyTimeline = buildPointHistoryTimeline(layer, pt);
    const hasPinDiff = historyTimeline.length >= 2;
    const pinDiffBtnHtml = hasPinDiff
      ? `<button type="button" id="btn-point-temporal-diff" title="Compare earlier vs later text/tags/media across revisions & DAG follow-ups">⇄ Diff (${historyTimeline[0].dateIso}→${historyTimeline[historyTimeline.length - 1].dateIso})</button>`
      : "";
    const isLocalEditablePt =
      !layer.freenetLayerContractId &&
      !pt.freenetBucketContractId &&
      !pt.freenetPointHeavyContractId &&
      !pt.tags.includes("freenet-p2p") &&
      (!DEFAULT_DEMO_LAYER_IDS.has(layer.layerId) || pt.authorLabel === "local-preview");
    const localPtActionsHtml = isLocalEditablePt
      ? `<div style="display:flex;gap:5px;flex-wrap:wrap;margin:6px 0 2px;padding-top:6px;border-top:1px dashed rgba(251,191,36,0.35);">
           <button type="button" id="btn-point-edit-local" class="primary" title="Edit text, category, tags, or geometry of this local draft feature">✏️ Edit Local</button>
           <button type="button" id="btn-point-delete-local" style="border-color:rgba(251,113,133,0.55);color:#fda4af;" title="Permanently delete this local feature from the draft">🗑 Delete Local</button>
         </div>`
      : "";

    inspector.innerHTML = `
      <div><strong>${escHtml(pt.categoryLabel)}</strong> (${PROVENANCE_LABELS[pt.provenance]})${isHeavyLive ? ` <span class="pill ok" style="font-size:10px;padding:1px 6px;">Heavy</span>` : ""}${isLocalEditablePt ? ` <span class="pill warn" style="font-size:10px;padding:1px 6px;">Local Draft</span>` : ""}</div>
      ${bodyBlockHtml}
      <div id="pin-temporal-diff-host" style="display:none;"></div>
      ${revisionsHtml}
      ${transcriptsHtml}
      ${notesHtml}
      <div class="mono" data-point-id="${escHtml(pt.pointId)}" title="Full ID: ${escHtml(pt.pointId)}">ID: ${escHtml(shortPointId)} · ${dateStr} · ${geomDesc}</div>
      ${tagsHtml}
      ${parentsHtml}
      <div class="mono">Countersigns: ${pt.countersigns} · Still Valid: ${pt.stillValidCount ?? pt.countersigns} · Disputes: ${pt.disputes}</div>
      ${localPtActionsHtml}
      <div style="display:flex;gap:5px;flex-wrap:wrap;margin:6px 0;">
        <button id="btn-point-still-valid">✓ Still Valid</button>
        <button id="btn-point-countersign" title="Sign live SignalRecord::Countersign (12-bit PoW)">✓ Countersign</button>
        <button id="btn-point-dispute" title="Sign live SignalRecord::Dispute (12-bit PoW)">⚑ Dispute</button>
        <button type="button" id="btn-point-share" title="Create shareable Freenet link & offline QR for this feature">🔗 Share</button>
        ${ptCoordText ? `<button type="button" id="btn-point-copy-coords" title="Copy WGS84 coordinates (${escHtml(ptCoordText)}) to clipboard">📋 Coords</button>` : ""}
        ${pinDiffBtnHtml}
      </div>
      ${heavyRevFormHtml}
      ${heavyTranscriptFormHtml}
      ${reportsHtml}
      <div>${mediaHtml}</div>
    `;

    if (isLocalEditablePt) {
      inspector.querySelector("#btn-point-edit-local")?.addEventListener("click", () => {
        openEditLocalFeatureModal(pt);
      });
      inspector.querySelector("#btn-point-delete-local")?.addEventListener("click", async () => {
        const confirmed = await openAppConfirm({
          title: "Delete Local Feature",
          message: `Delete local ${pt.geometry.kind} "${pt.bodyText.slice(0, 60)}" from "${layer.name}"?`,
          confirmLabel: "🗑 Delete",
          danger: true,
        });
        if (!confirmed) return;
        const idx = layer.points.findIndex((p) => p.pointId === pt.pointId);
        if (idx >= 0) {
          layer.points.splice(idx, 1);
          selectedPoint = null;
          await persistWorkspace();
          rebuildLayerDropdown();
          refreshLayerView();
          map.setSelectedPoint(null);
          renderInspector(null);
          showMapActionToast({
            live: false,
            text: `🗑 Deleted local ${pt.geometry.kind} from "${layer.name}"`,
          });
        }
      });
    }

    // Point-level Temporal Diff ("2019 vs 2024") inline viewer
    if (hasPinDiff) {
      const diffBtn = inspector.querySelector("#btn-point-temporal-diff") as HTMLButtonElement | null;
      const diffHost = inspector.querySelector("#pin-temporal-diff-host") as HTMLElement | null;
      const renderPinDiffBox = (idxA: number, idxB: number): void => {
        if (!diffHost) return;
        const eA = historyTimeline[idxA];
        const eB = historyTimeline[idxB];
        const tokens = computeWordDiff(eA.text, eB.text);
        const diffHtml = tokens
          .map((t) =>
            t.kind === "del"
              ? `<span class="diff-del">${escHtml(t.text)}</span>`
              : t.kind === "add"
                ? `<span class="diff-add">${escHtml(t.text)}</span>`
                : escHtml(t.text)
          )
          .join(" ");
        const optHtml = (sel: number) =>
          historyTimeline
            .map(
              (h, i) =>
                `<option value="${i}" ${i === sel ? "selected" : ""}>${escHtml(h.dateIso)} · ${escHtml(h.label)}</option>`
            )
            .join("");
        const mediaDelta = eB.mediaCount - eA.mediaCount;
        diffHost.innerHTML = `<div class="diff-box">
          <div class="row" style="margin-bottom:5px;gap:4px;">
            <select id="pin-diff-sel-a" style="font-size:11px;">${optHtml(idxA)}</select>
            <span class="mono">→</span>
            <select id="pin-diff-sel-b" style="font-size:11px;">${optHtml(idxB)}</select>
          </div>
          <div>${diffHtml || `<span class="muted">No text difference.</span>`}</div>
          <div class="mono" style="margin-top:5px;">Media delta: ${mediaDelta >= 0 ? `+${mediaDelta}` : mediaDelta} · Tags: ${escHtml(eA.tags.join(", ") || "none")} → ${escHtml(eB.tags.join(", ") || "none")}</div>
        </div>`;
        const selA = diffHost.querySelector("#pin-diff-sel-a") as HTMLSelectElement | null;
        const selB = diffHost.querySelector("#pin-diff-sel-b") as HTMLSelectElement | null;
        const onCh = () => renderPinDiffBox(Number(selA?.value ?? 0), Number(selB?.value ?? historyTimeline.length - 1));
        selA?.addEventListener("change", onCh);
        selB?.addEventListener("change", onCh);
      };
      diffBtn?.addEventListener("click", () => {
        if (!diffHost) return;
        const opening = diffHost.style.display === "none";
        diffHost.style.display = opening ? "block" : "none";
        if (opening) renderPinDiffBox(0, historyTimeline.length - 1);
      });
    }

    // Expand / Collapse handler for long Heavy dossier bodies
    inspector.querySelector("[data-toggle-inspector-body]")?.addEventListener("click", (ev) => {
      const btn = ev.currentTarget as HTMLButtonElement;
      const box = inspector.querySelector("[data-inspector-body]") as HTMLElement | null;
      if (!box) return;
      const expanded = box.classList.toggle("expanded");
      btn.textContent = expanded
        ? "Collapse text"
        : `Expand full text (${redacted.text.length.toLocaleString()} chars)`;
    });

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

    // Heavy Layer append-only AudioTranscriptRecord handler
    inspector.querySelector("#btn-append-transcript")?.addEventListener("click", async () => {
      const trInput = inspector.querySelector("#heavy-tr-text") as HTMLInputElement | null;
      const trLang = inspector.querySelector("#heavy-tr-lang") as HTMLInputElement | null;
      const trStatus = inspector.querySelector("#heavy-tr-status") as HTMLElement | null;
      const trText = (trInput?.value ?? "").trim();
      const lang = (trLang?.value ?? "en").trim().toLowerCase() || "en";
      if (!trText) {
        if (trStatus) trStatus.textContent = "Enter transcript text first.";
        return;
      }
      if (!heavyAudioAtt || !freenetWs?.delegateReady) {
        if (trStatus) trStatus.textContent = "Connect via Freenet with verified user-delegate first.";
        return;
      }
      try {
        const res = await freenetWs.publishHeavyAudioTranscript(
          layer,
          pt,
          heavyAudioAtt.blobHash,
          trText,
          lang,
          (m) => {
            if (trStatus) trStatus.textContent = m;
          }
        );
        pt.transcripts = [
          ...(pt.transcripts ?? []),
          {
            transcriptId: res.transcriptIdHex,
            audioBlobHash: heavyAudioAtt.blobHash,
            lang: lang.slice(0, 2),
            source: "Manual",
            text: trText,
            declaredDay: res.declaredDay,
            authorPk: freenetWs.identityPublicKeyHex ?? pt.authorPk,
          },
        ];
        await persistWorkspace();
        freenetSyncStatus.textContent = `AudioTranscriptRecord LIVE on PointHeavyContract (${res.contractId.slice(0, 12)}…) · id=${res.transcriptIdHex.slice(0, 12)}…`;
        renderInspector(pt);
      } catch (err) {
        if (trStatus) trStatus.textContent = `Transcript error: ${(err as Error).message}`;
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
    inspector.querySelector("#btn-point-share")?.addEventListener("click", () => openShareModal(layer, pt));
    const copyCoordsBtn = inspector.querySelector("#btn-point-copy-coords") as HTMLButtonElement | null;
    if (copyCoordsBtn && ptCoordText) {
      copyCoordsBtn.addEventListener("click", async () => {
        const ok = await copyTextReliable(ptCoordText);
        copyCoordsBtn.textContent = ok ? "✓ Copied" : "📋 Coords";
        vitalityStatus.textContent = ok
          ? `Copied coordinates: ${ptCoordText}`
          : `Coordinates: ${ptCoordText}`;
        if (ok) {
          window.setTimeout(() => {
            if (copyCoordsBtn.isConnected) copyCoordsBtn.textContent = "📋 Coords";
          }, 1800);
        }
      });
    }
    syncAddressBarToCurrentView();

    inspector.querySelectorAll<HTMLButtonElement>("button[data-download-blob]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const hash = btn.dataset.downloadBlob;
        if (hash) {
          approvedDownloads.add(hash);
          renderInspector(pt);
        }
      });
    });

    inspector.querySelectorAll<HTMLButtonElement>("button[data-jump-point]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const targetId = btn.dataset.jumpPoint;
        if (!targetId) return;
        const target = layer.points.find((x) => x.pointId === targetId);
        if (!target) return;
        const c = geometryCentroid(target.geometry);
        map.setViewport({ centerLat: c.lat, centerLon: c.lon, zoom: Math.max(11.5, map.getViewport().zoom) });
        map.setSelectedPoint(target.pointId);
        renderInspector(target);
        syncAddressBarToCurrentView();
      });
    });

    inspector.querySelectorAll<HTMLButtonElement>("button[data-inspect-c2pa]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        if (!wasm) return;
        const hash = btn.dataset.inspectC2pa;
        if (!hash) return;
        const outEl = inspector.querySelector<HTMLElement>(`[data-c2pa-output="${hash}"]`);
        const att = pt.media.find((m) => m.blobHash === hash);
        if (!att?.c2paSidecarHash) {
          if (outEl) outEl.textContent = "No C2PA sidecar hash committed on this attachment.";
          return;
        }
        if (!freenetWs?.connected) {
          if (outEl) outEl.textContent = att.c2paSummary || `C2PA hash=${att.c2paSidecarHash.slice(0, 14)}… (connect to Freenet to fetch sidecar).`;
          return;
        }
        if (outEl) {
          outEl.style.color = "var(--accent)";
          outEl.textContent = `Fetching C2PA JUMBF sidecar ${att.c2paSidecarHash.slice(0, 12)}… from Freenet…`;
        }
        try {
          const fetched = await freenetWs.fetchMediaChunkByHash(layer, att.c2paSidecarHash, 10_000);
          if (!fetched.bytes || fetched.bytes.length === 0) {
            throw new Error("Empty or retired C2PA sidecar chunk");
          }
          const info = wasm.inspectC2paManifest(bytesToHex(fetched.bytes));
          const summary = info.present
            ? `✓ C2PA (${info.status === "c2pa_cose_signed" ? `COSE ${info.signing_alg ?? "signed"}` : info.status}) · gen=${info.claim_generator ?? "unknown"}${info.title ? ` · title=${info.title}` : ""}${info.has_data_hash_assertion ? " · hash-bound" : ""} · ${info.manifest_bytes} B`
            : "Sidecar fetched, but no valid C2PA JUMBF manifest found.";
          att.c2paSummary = summary;
          if (outEl) {
            outEl.style.color = info.has_cose_signature ? "var(--emerald)" : "var(--amber)";
            outEl.textContent = summary;
          }
        } catch (err) {
          if (outEl) {
            outEl.style.color = "var(--rose)";
            outEl.textContent = `C2PA sidecar fetch failed: ${(err as Error).message}`;
          }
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
        let envelopeHex =
          att?.pqExifEnvelopeHex ??
          (att?.pqExifEnvelopeHash ? layer.pqExifEnvelopes?.[att.pqExifEnvelopeHash] : undefined);
        // Cross-user / unlimited-photo on-chain fetch: download sealed PQ-EXIF ciphertext from Freenet MediaChunkContract!
        if (!envelopeHex && att?.pqExifEnvelopeHash && freenetWs?.connected && layer.freenetLayerContractId) {
          if (outEl) {
            outEl.style.color = "var(--accent)";
            outEl.textContent = `Fetching sealed PQ EXIF envelope ${att.pqExifEnvelopeHash.slice(0, 12)}… from Freenet…`;
          }
          try {
            const fetched = await freenetWs.fetchMediaChunkByHash(layer, att.pqExifEnvelopeHash, 10_000);
            if (fetched.bytes && fetched.bytes.length > 0) {
              envelopeHex = bytesToHex(fetched.bytes);
              att.pqExifEnvelopeHex = envelopeHex;
              layer.pqExifEnvelopes = layer.pqExifEnvelopes ?? {};
              layer.pqExifEnvelopes[att.pqExifEnvelopeHash] = envelopeHex;
            }
          } catch {
            // fall through to unavailable message below
          }
        }
        if (!envelopeHex) {
          if (outEl) {
            outEl.textContent = `PQ EXIF envelope ciphertext unavailable (hash=${att?.pqExifEnvelopeHash?.slice(0, 12) ?? "none"}…).`;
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
        const isManifestMedia =
          Boolean(att?.isMultiChunkManifest) || (att?.sizeBytes ?? 0) > 512 * 1024 || att?.kind === "Video";
        const chunkId = att?.freenetChunkContractId ?? binding?.contractId;
        const chunkKey = att?.freenetChunkKeyHex ?? binding?.keyHex;
        if (
          freenetWs?.delegateReady &&
          ((isManifestMedia && /^[0-9a-f]{64}$/i.test(hash)) || (chunkId && chunkKey))
        ) {
          const okRetire = await openAppConfirm({
            title: "🗑 Physically Retire Media on Freenet?",
            message: "This will publish a signed MediaRetirement update that permanently erases the media bytes from Freenet.",
            details: [
              { label: "Layer", value: layer.name },
              { label: "Media", value: `${att?.kind ?? "Media"} · hash ${hash.slice(0, 14)}…` },
              { label: "Signed by", value: shortSignerPk() },
            ],
            note: "Irreversible on Freenet P2P: once retired, the original media bytes cannot be recovered from this contract.",
            confirmLabel: "Retire Media",
            danger: true,
          });
          if (!okRetire) {
            presidioStatus.textContent = "Media retirement cancelled.";
            return;
          }
        }
        // Bug B fix: Multi-chunk MediaManifestContract physical retirement erases ALL underlying chunks on-chain!
        if (freenetWs?.delegateReady && isManifestMedia && /^[0-9a-f]{64}$/i.test(hash)) {
          presidioStatus.textContent = `Physically retiring multi-chunk MediaManifest chunks on Freenet…`;
          try {
            const ret = await freenetWs.retireMediaManifest(
              layer,
              hash,
              "Physically retired by Layer Owner / Safety Mod"
            );
            const mKey = `manifest:${hash}`;
            setMediaPreviewCache(mKey, {
              retired: true,
              reason: `${ret.retiredChunks}/${ret.totalChunks} chunks erased`,
            });
            layer.retiredMediaHashes = Array.from(new Set([...(layer.retiredMediaHashes ?? []), hash]));
            await persistWorkspace();
            const roleTag = ret.asSafetyMod ? " (via delegated Safety Mod)" : " (as Layer Owner)";
            const okMsg = `Multi-chunk media ${hash.slice(0, 10)}… PHYSICALLY RETIRED LIVE${roleTag} (${ret.retiredChunks}/${ret.totalChunks} chunks erased on Freenet)!`;
            presidioStatus.textContent = okMsg;
            freenetSyncStatus.textContent = okMsg;
            renderInspector(pt);
          } catch (err) {
            const msg = `Multi-chunk retirement error: ${(err as Error).message}`;
            presidioStatus.textContent = msg;
            freenetSyncStatus.textContent = msg;
          }
          return;
        }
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
            setMediaPreviewCache(chunkId, {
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

    inspector.querySelectorAll<HTMLButtonElement>("button[data-retry-media-key]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const key = btn.dataset.retryMediaKey;
        if (key) {
          mediaPreviewCache.delete(key);
          freenetWs?.clearNotFound(`pub:${key}`);
          renderInspector(pt);
        }
      });
    });

    // Block 3 + Multi-user + Heavy Multi-Chunk: Auto-derive & fetch ANY live MediaChunkContract or MediaManifestContract!
    // Respect denylist & Presidio quarantine fail-closed: NEVER auto-fetch hard-blocked or unapproved soft/quarantined blobs.
    if (freenetWs?.connected) {
      for (const m of pt.media) {
        if (retiredSet.has(m.blobHash)) continue;
        const fetchDec = evaluateDenylistPolicy(m, unreachable || presidioState !== "Normal");
        if (fetchDec.action === "block_hard") continue;
        if (
          (fetchDec.action === "click_to_download_soft" ||
            fetchDec.action === "click_to_download_fail_soft") &&
          !approvedDownloads.has(m.blobHash)
        ) {
          continue;
        }
        const isManifestMedia =
          Boolean(m.isMultiChunkManifest) || m.sizeBytes > 512 * 1024 || m.kind === "Video";
        if (isManifestMedia && /^[0-9a-f]{64}$/i.test(m.blobHash)) {
          const mKey = `manifest:${m.blobHash}`;
          if (mediaPreviewCache.has(mKey)) continue;
          setMediaPreviewCache(mKey, {});
          void freenetWs
            .fetchMediaManifestAndReassemble(layer, m.blobHash)
            .then((res) => {
              m.chunkCount = res.chunkCount;
              m.freenetManifestContractId = res.manifestContractId;
              if (res.retired) {
                setMediaPreviewCache(mKey, {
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
                setMediaPreviewCache(mKey, { url, retired: false });
              }
              if (selectedPoint?.pointId === pt.pointId) {
                renderInspector(pt);
              }
            })
            .catch((err) => {
              setMediaPreviewCache(mKey, { error: (err as Error).message });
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
          setMediaPreviewCache(chunkId, {}); // mark in-flight
          try {
            let chunk = await freenetWs!.fetchMediaChunk(chunkId).catch(async (firstErr) => {
              // Succession continuity fallback: try deriving with genesisOwnerPk if active ownerPk missed!
              if (layer.genesisOwnerPk && layer.genesisOwnerPk !== layer.ownerPk && /^[0-9a-f]{64}$/i.test(m.blobHash)) {
                const res = await freenetWs!.fetchMediaChunkByHash(layer, m.blobHash);
                m.freenetChunkContractId = res.contractId;
                m.freenetChunkKeyHex = res.keyHex;
                return res;
              }
              throw firstErr;
            });
            if (chunk.retired) {
              setMediaPreviewCache(chunkId, {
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
              setMediaPreviewCache(chunkId, { url, retired: false });
            }
            if (selectedPoint?.pointId === pt.pointId) {
              renderInspector(pt);
            }
          } catch (err) {
            setMediaPreviewCache(chunkId, { error: (err as Error).message });
            if (selectedPoint?.pointId === pt.pointId) {
              renderInspector(pt);
            }
          }
        };
        void resolveAndFetch();
      }
    }
  }

  denylistUnreachable.addEventListener("change", () => renderInspector(selectedPoint));

  const map = new OfflineVectorMap(
    canvas,
    { centerLat: 51.5074, centerLon: -0.1278, zoom: 11.5 },
    {
      onSelectPoint: (pt) => {
        renderInspector(pt);
        if (pt && window.innerWidth <= 860) {
          setSheetOpen(true);
        }
      },
      onSelectOverlayPoint: (ovLayerId, pt) => {
        const idx = layers.findIndex((l) => l.layerId === ovLayerId);
        if (idx >= 0) {
          switchToLayer(idx);
          map.setSelectedPoint(pt.pointId);
          renderInspector(pt);
          if (window.innerWidth <= 860) setSheetOpen(true);
          vitalityStatus.textContent = `Switched to overlay layer "${layers[idx].name}" & opened feature.`;
        }
      },
      onViewportChange: (vp, rendered, clusters) => {
        canvas.dataset.vpLat = vp.centerLat.toFixed(4);
        canvas.dataset.vpLon = vp.centerLon.toFixed(4);
        canvas.dataset.vpZoom = vp.zoom.toFixed(2);
        clusterPill.textContent =
          clusters > 0 ? `Clusters: ${clusters} (${rendered} items)` : `Items: ${rendered}`;

        // Contextual "Search this area" button appears when panning >= 25 km away from last LDI search
        const distFromLastSearch = haversineKm({ lat: vp.centerLat, lon: vp.centerLon }, lastLdiSearchCenter);
        if (freenetWs?.connected && distFromLastSearch >= 25) {
          btnSearchThisArea.style.display = "inline-flex";
        }
        btnToggleHubs.classList.toggle("hub-active", forceShowHubs || Boolean(mapInstance?.isLayerHubsVisible()));
        layerExplorer?.refresh();

        // Scalability (Bug D fix): lazy-sync newly intersecting viewport shards on pan/zoom for BOTH Light & Heavy!
        const active = layers[activeLayerIdx];
        const shardCount =
          (active?.freenetBuckets ? Object.keys(active.freenetBuckets).length : 0) +
          (active?.weightClass === "Heavy" && active?.freenetTileIndices
            ? Object.keys(active.freenetTileIndices).length
            : 0);
        if (freenetWs?.connected && active?.freenetLayerContractId && shardCount > 8) {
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
                if (active.weightClass === "Heavy" && entry.cell) {
                  const shardFloor = entry.floorQ8 ?? active.pointPowFloorQ8;
                  const tile = await freenetWs.discoverTileIndexPoints(
                    active,
                    entry.cell,
                    entry.epoch ?? 0,
                    shardFloor
                  );
                  active.freenetTileIndices = active.freenetTileIndices ?? {};
                  active.freenetTileIndices[entry.shardKey] = {
                    contractId: tile.tileContractId,
                    keyHex: tile.tileKeyHex,
                    cell: entry.cell,
                    epoch: entry.epoch ?? 0,
                    floorQ8: shardFloor,
                    ownerPk: entry.ownerPk ?? active.ownerPk,
                  };
                  const existingById = new Map(active.points.map((p) => [p.pointId, p]));
                  for (const pin of tile.points) {
                    const ex = existingById.get(pin.pointId);
                    if (!ex) active.points.push(pin);
                    else if (!ex.heavyBodyLoaded) Object.assign(ex, pin);
                  }
                  active.freenetBucketPointCounts = active.freenetBucketPointCounts ?? {};
                  active.freenetBucketPointCounts[entry.shardKey] = tile.points.length;
                  syncedBucketIds.add(tile.tileContractId);
                  loadedPts += tile.points.length;
                } else {
                  const res = await freenetWs.getAndDecodeContract(
                    entry.contractId,
                    active.freenetMediaContracts,
                    true,
                    active.pqExifEnvelopes,
                    "bucket"
                  );
                  if (res.decodedBucketPoints !== null) {
                    reconcileBucketPointsOnLayer(active, entry.contractId, res.decodedBucketPoints);
                    active.freenetBucketPointCounts = active.freenetBucketPointCounts ?? {};
                    active.freenetBucketPointCounts[entry.shardKey] = res.decodedBucketPoints.length;
                    syncedBucketIds.add(entry.contractId);
                    loadedPts += res.decodedBucketPoints.length;
                  }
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
        const ctxEl = document.getElementById("map-context-menu");
        if (ctxEl && ctxEl.style.display !== "none") ctxEl.style.display = "none";
        // Manual map taps place the pin/vertex freely at exact tapped coordinates (~1 m / 5 decimals).
        // GPS privacy rounding (`gpsState.mode`) applies ONLY to live GPS sensor readings, never manual drawing!
        const exact: Coord = {
          lat: Number(c.lat.toFixed(5)),
          lon: Number(c.lon.toFixed(5)),
        };
        if (measureActive) {
          measureCoords.push(exact);
          map.setMeasurePoints(measureCoords);
          renderMeasureBar();
          return;
        }
        if (qpDrawActive) {
          if (qpGeomKind === "Point") {
            qpDrawVertices = [exact];
          } else if (qpDrawVertices.length < 256) {
            qpDrawVertices.push(exact);
          }
          renderQuickDrawOverlay();
          return;
        }
        if (draftGeomKind === "LineString" || draftGeomKind === "Polygon") {
          if (draftVertices.length < 256) {
            draftVertices.push({ ...exact });
          }
        }
        setDraftCoord(exact);
      },
      onMapContextMenu: (c, clientX, clientY) => {
        userHasMovedMap = true;
        openMapContextMenu({ lat: Number(c.lat.toFixed(5)), lon: Number(c.lon.toFixed(5)) }, clientX, clientY);
      },
      onUserInteract: () => {
        userHasMovedMap = true;
      },
      onSelectLayerHub: (cluster) => {
        if (cluster.layers.length === 1) {
          const idx = layers.findIndex((l) => l.layerId === cluster.layers[0].layerId);
          if (idx >= 0) {
            switchToLayer(idx);
            return;
          }
        }
        map.setViewport({
          centerLat: cluster.center.lat,
          centerLon: cluster.center.lon,
          zoom: Math.max(map.getViewport().zoom, 9.5),
        });
        layerExplorer?.open("area");
      },
    }
  );
  mapInstance = map;
  updateDraftGeometryUi();
  btnToggleHubs.addEventListener("click", () => {
    forceShowHubs = !forceShowHubs;
    map.setForceShowLayerHubs(forceShowHubs);
    btnToggleHubs.classList.toggle("hub-active", forceShowHubs || map.isLayerHubsVisible());
    vitalityStatus.textContent = forceShowHubs
      ? "Layer Hub Pins ON (tap any hub pin on the map to switch or explore that area)."
      : "Layer Hub Pins auto mode (visible when zoomed out ≤ z7).";
  });

  let mapFilter: MapFilterState = createDefaultMapFilter();

  function refreshLayerView(): void {
    const layer = layers[activeLayerIdx];
    if (!layer) {
      map.setPoints([]);
      map.setExtraLayerOverlays([]);
      map.setCrossLayerOverlay(null);
      map.setTemporalDiffHighlight(null);
      tmLabel.textContent = `0 visible · Hidden (${hiddenLayerIds.size})`;
      btnFavLayer.textContent = "☆";
      btnFavLayer.classList.remove("fav-active");
      if (activeLayerHeaderEl) activeLayerHeaderEl.style.display = "none";
      layerBucketsRow.innerHTML = `<span class="pill">No active layer</span>`;
      presidioBadge.textContent = "Presidio: —";
      presidioBadge.className = "pill";
      canaryBadge.textContent = "Canary: —";
      canaryBadge.className = "pill";
      forkNoticesList.innerHTML = "";
      successionListEl.innerHTML = "";
      scorePill.textContent = "S: —";
      powPill.textContent = "Genesis: —";
      renderComposerTargetBanner(undefined);
      syncLayerDependentControls(undefined);
      if (layerPackBannerEl) layerPackBannerEl.style.display = "none";
      if (nearbyFeedSummaryEl) nearbyFeedSummaryEl.textContent = "Nearby & Recent Activity (0)";
      if (nearbyFeedListEl) nearbyFeedListEl.innerHTML = `<div class="muted" style="padding:4px;">No active layer.</div>`;
      return;
    }
    ensureLayerGovDefaults(layer, cutoffTs);
    newPointEventRow.style.display = layer.weightClass === "Heavy" ? "flex" : "none";
    newTextEl.placeholder =
      layer.weightClass === "Heavy"
        ? "Heavy civic dossier / report (≤ 64 KiB CBOR)…"
        : "Civic observation (≤ 4 KiB CBOR)…";
    const snap = evaluateTimeMachine(layer, cutoffTs, applyModFilter);
    const filteredVisible = filterVisiblePoints(snap.visiblePoints, mapFilter);
    map.setPoints(filteredVisible);

    // Temporal Diff Compare A vs B (Time Machine)
    const btnTmCompare = document.getElementById("btn-tm-compare") as HTMLButtonElement | null;
    const dateStr = new Date(cutoffTs * 1000).toISOString().slice(0, 10);
    const filterActive = isMapFilterActive(mapFilter);
    if (compareBaseTs !== null) {
      const layerDiff = computeLayerTemporalDiff(layer, compareBaseTs, cutoffTs, applyModFilter);
      map.setTemporalDiffHighlight({
        addedIds: layerDiff.addedIds,
        updatedIds: layerDiff.updatedIds,
        removedPoints: layerDiff.removedPoints,
      });
      const dateA = new Date(layerDiff.tsA * 1000).toISOString().slice(0, 10);
      const dateB = new Date(layerDiff.tsB * 1000).toISOString().slice(0, 10);
      tmLabel.textContent = `Diff ${dateA}→${dateB} · +${layerDiff.addedIds.size} ~${layerDiff.updatedIds.size} -${layerDiff.removedIds.size}`;
      btnTmCompare?.classList.add("active");
    } else {
      map.setTemporalDiffHighlight(null);
      btnTmCompare?.classList.remove("active");
      tmLabel.textContent = filterActive
        ? `${dateStr} · ${filteredVisible.length}/${snap.visiblePoints.length} filtered (${snap.hiddenPointIds.size} hidden)`
        : `${dateStr} · ${snap.visiblePoints.length}/${snap.totalExistingAtCutoff} visible (${snap.hiddenPointIds.size} hidden)`;
    }

    // Simultaneous Multi-Layer Overlays (up to 3 extra layers in distinct colors)
    const ovAddSel = document.getElementById("overlay-layer-add-select") as HTMLSelectElement | null;
    const ovClearBtn = document.getElementById("btn-overlay-clear-all") as HTMLButtonElement | null;
    const ovChipsEl = document.getElementById("overlay-layers-chips") as HTMLElement | null;
    overlayLayerIds = overlayLayerIds
      .filter((id) => id !== layer.layerId && !hiddenLayerIds.has(id) && layers.some((l) => l.layerId === id))
      .slice(0, 3);
    if (ovAddSel) {
      const ovCandidates = layers.filter(
        (l) => l.layerId !== layer.layerId && !hiddenLayerIds.has(l.layerId) && !overlayLayerIds.includes(l.layerId)
      );
      ovAddSel.innerHTML =
        `<option value="">+ Overlay extra layer (${overlayLayerIds.length}/3)…</option>` +
        ovCandidates
          .map(
            (l) =>
              `<option value="${l.layerId.replace(/"/g, "&quot;")}">${l.name.replace(/</g, "&lt;")} (${l.points.length} pts)</option>`
          )
          .join("");
      ovAddSel.disabled = overlayLayerIds.length >= 3;
    }
    const extraOverlays = overlayLayerIds
      .map((id, idx) => {
        const ovL = layers.find((l) => l.layerId === id);
        if (!ovL) return null;
        const ovCutoff = ovL.freenetLayerContractId ? cutoffTs : Math.max(cutoffTs, DEMO_NOW_TS);
        const ovSnap = evaluateTimeMachine(ovL, ovCutoff, applyModFilter);
        return {
          layerId: ovL.layerId,
          layerName: ovL.name,
          color: OVERLAY_PALETTE[idx % OVERLAY_PALETTE.length],
          points: ovSnap.visiblePoints,
        };
      })
      .filter((x): x is NonNullable<typeof x> => x !== null);
    map.setExtraLayerOverlays(extraOverlays);
    if (ovClearBtn) ovClearBtn.style.display = extraOverlays.length > 0 ? "inline-flex" : "none";
    if (ovChipsEl) {
      if (extraOverlays.length === 0) {
        ovChipsEl.style.display = "none";
        ovChipsEl.innerHTML = "";
      } else {
        const escO = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
        ovChipsEl.style.display = "flex";
        ovChipsEl.innerHTML = extraOverlays
          .map(
            (ov) => `<span class="overlay-chip" title="${escO(ov.layerName)} (${ov.points.length} pts)">
              <span class="overlay-chip-dot" style="background:${ov.color};"></span>
              <span class="overlay-chip-label">${escO(ov.layerName)} (${ov.points.length})</span>
              <button type="button" data-remove-overlay="${escO(ov.layerId)}" title="Remove overlay">✕</button>
            </span>`
          )
          .join("");
        ovChipsEl.querySelectorAll<HTMLButtonElement>("button[data-remove-overlay]").forEach((b) => {
          b.addEventListener("click", () => {
            const rid = b.dataset.removeOverlay;
            if (!rid) return;
            overlayLayerIds = overlayLayerIds.filter((x) => x !== rid);
            schedulePersistWorkspace();
            refreshLayerView();
          });
        });
      }
    }

    // 2-Click Cross-Layer Spatial Join Overlay & Overlap Detection
    const crossSel = document.getElementById("cross-layer-select") as HTMLSelectElement | null;
    const crossClearBtn = document.getElementById("btn-cross-clear") as HTMLButtonElement | null;
    const crossShareBtn = document.getElementById("btn-cross-share") as HTMLButtonElement | null;
    const crossResultsEl = document.getElementById("cross-join-results") as HTMLElement | null;
    if (crossedLayerId === layer.layerId) crossedLayerId = null;
    if (crossSel) {
      const otherCandidates = layers.filter(
        (l) => l.layerId !== layer.layerId && !hiddenLayerIds.has(l.layerId)
      );
      const desiredVal = crossedLayerId && otherCandidates.some((l) => l.layerId === crossedLayerId) ? crossedLayerId : "";
      crossSel.innerHTML =
        `<option value="">⊕ Cross with 2nd layer…</option>` +
        otherCandidates
          .map(
            (l) =>
              `<option value="${l.layerId.replace(/"/g, "&quot;")}" ${l.layerId === desiredVal ? "selected" : ""}>${l.name.replace(/</g, "&lt;")} (${l.points.length} pts)</option>`
          )
          .join("");
      if (!desiredVal) crossedLayerId = null;
    }
    if (crossedLayerId) {
      const layerB = layers.find((l) => l.layerId === crossedLayerId);
      if (layerB) {
        const bCutoff = layerB.freenetLayerContractId ? cutoffTs : Math.max(cutoffTs, DEMO_NOW_TS);
        const snapB = evaluateTimeMachine(layerB, bCutoff, applyModFilter);
        const joinRes = computeCrossLayerJoin(layer, layerB, filteredVisible, snapB.visiblePoints, crossRadiusMeters);
        map.setCrossLayerOverlay({
          layerName: layerB.name,
          points: snapB.visiblePoints,
          matches: joinRes.matches,
        });
        if (crossClearBtn) crossClearBtn.style.display = "inline-flex";
        if (crossShareBtn) crossShareBtn.style.display = "inline-flex";
        if (crossResultsEl) {
          crossResultsEl.style.display = "block";
          const esc = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
          const chips = joinRes.matches
            .slice(0, 8)
            .map(
              (m, idx) =>
                `<button type="button" class="cross-match-chip" data-cross-jump="${idx}" title="Jump to overlap between ${esc(m.pointA.bodyText.slice(0, 40))} and ${esc(m.pointB.bodyText.slice(0, 40))}">${m.relation === "inside" ? "◉ inside" : `↔ ${m.distanceMeters}m`}: ${esc((m.pointA.bodyText || m.pointA.categoryLabel).slice(0, 20))} × ${esc((m.pointB.bodyText || m.pointB.categoryLabel).slice(0, 20))}</button>`
            )
            .join("");
          crossResultsEl.innerHTML = `<div style="margin-bottom:4px;color:#f5d0fe;"><strong>Cross:</strong> ${esc(layerB.name.slice(0, 28))} (${snapB.visiblePoints.length} pts) · <strong>${joinRes.matches.length} overlap(s)</strong> within ${crossRadiusMeters >= 1000 ? `${crossRadiusMeters / 1000} km` : `${crossRadiusMeters} m`}</div>
            ${chips ? `<div style="display:flex;flex-wrap:wrap;gap:4px;">${chips}</div>` : `<div class="muted">No overlaps within radius — try increasing radius or switching layer.</div>`}`;
          crossResultsEl.querySelectorAll<HTMLButtonElement>("button[data-cross-jump]").forEach((btn) => {
            btn.addEventListener("click", () => {
              const m = joinRes.matches[Number(btn.dataset.crossJump)];
              if (!m) return;
              map.setViewport({
                centerLat: m.anchorCoord.lat,
                centerLon: m.anchorCoord.lon,
                zoom: Math.max(map.getViewport().zoom, 13),
              });
              map.setSelectedPoint(m.pointA.pointId);
              renderInspector(m.pointA);
            });
          });
        }
      } else {
        crossedLayerId = null;
        map.setCrossLayerOverlay(null);
      }
    } else {
      map.setCrossLayerOverlay(null);
      if (crossClearBtn) crossClearBtn.style.display = "none";
      if (crossShareBtn) crossShareBtn.style.display = "none";
      if (crossResultsEl) crossResultsEl.style.display = "none";
    }
    const filterSummaryEl = document.getElementById("map-filters-summary");
    if (filterSummaryEl) {
      filterSummaryEl.textContent = filterActive
        ? `Map Filters (ACTIVE: ${filteredVisible.length}/${snap.visiblePoints.length})`
        : "Map Filters (Category / Provenance / Tag / Media)";
    }

    // Update strictly explicit Favorite ★ button, full untruncated active layer header & Evergreen / LDI Signal badges
    const isFav = isLayerFavorite(layer);
    btnFavLayer.textContent = isFav ? "★" : "☆";
    btnFavLayer.classList.toggle("fav-active", isFav);
    if (activeLayerHeaderEl && activeLayerTitleEl && activeLayerDescEl) {
      activeLayerHeaderEl.style.display = "block";
      activeLayerTitleEl.textContent = layer.name;
      const desc = (layer.description || "").trim();
      if (desc && desc !== layer.name.trim()) {
        activeLayerDescEl.textContent = desc;
        activeLayerDescEl.style.display = "block";
      } else {
        activeLayerDescEl.textContent = "";
        activeLayerDescEl.style.display = "none";
      }
    }
    layerExplorer?.refresh();

    const buckets = classifyLayerBuckets(layer, cutoffTs);
    const vitality = computeEvergreenVitality(layer);
    const medianDeboost = computeNetworkMedianDeboost(layers, explorerGovPrefs.btcAnchoredOnly);
    const sigStat = evaluatePowSignalStatus(layer, {
      networkMedianDeboost: medianDeboost,
      btcAnchoredOnly: explorerGovPrefs.btcAnchoredOnly,
    });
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
    renderLayerRecommendedPackBanner(layer);
    renderNearbyFeed(layer, filteredVisible);
    renderComposerTargetBanner(layer);
    syncLayerDependentControls(layer);
  }

  function syncLayerDependentControls(layer: CivicLayer | undefined): void {
    const hasLayer = Boolean(layer);
    const layerBtnIds = [
      "btn-share-active-layer",
      "btn-layer-still-valid",
      "btn-signal-deboost",
      "btn-signal-defend",
      "btn-hide-active-layer",
      "btn-fav-layer",
      "btn-export-geojson",
      "btn-export-kml",
      "btn-export-gpx",
      "btn-export-snapshot",
      "btn-freenet-put-layer",
      "reset-view",
    ];
    for (const id of layerBtnIds) {
      const btn = document.getElementById(id) as HTMLButtonElement | null;
      if (btn) btn.disabled = !hasLayer;
    }
    const sigSummaryEl = document.getElementById("pow-signals-summary");
    const sigDetailEl = document.getElementById("pow-signal-detail");
    const chkAutoFav = document.getElementById("chk-auto-fav-ping") as HTMLInputElement | null;
    if (chkAutoFav) chkAutoFav.checked = explorerGovPrefs.autoFavoritePing;
    if (sigSummaryEl && sigDetailEl) {
      if (!layer) {
        sigSummaryEl.textContent = "Community PoW Signals (72h Anti-Spam · —)";
        sigDetailEl.textContent = "Select a layer to inspect 4-epoch Deboost/Defend status.";
      } else {
        const medianDeboost = computeNetworkMedianDeboost(layers, explorerGovPrefs.btcAnchoredOnly);
        const ev = evaluatePowSignalDetailed(layer, {
          networkMedianDeboost: medianDeboost,
          btcAnchoredOnly: explorerGovPrefs.btcAnchoredOnly,
        });
        const badgeLabel =
          ev.status === "Deboosted"
            ? "Deboosted"
            : ev.status === "Contested"
              ? `⚠ Contested (${ev.consecutiveContestedEpochs}/3)`
              : "Normal";
        sigSummaryEl.textContent = `Community PoW Signals (72h · ${badgeLabel})`;
        const btcSt = freenetWs?.getBitcoinOracleStatus();
        const btcLabel = btcSt?.online && btcSt.anchorHeight
          ? `BTC #${btcSt.anchorHeight}`
          : "BTC fail-open";
        sigDetailEl.textContent = `4-epoch (E..E-3): Deboost ${ev.weightedDeboost}u · Defend ${ev.weightedDefend}u · Floor ${ev.threshold}u · ${btcLabel}${explorerGovPrefs.btcAnchoredOnly ? " · BTC-only" : ""}`;
      }
    }
    const btnHideDemos = document.getElementById("btn-hide-all-demos") as HTMLButtonElement | null;
    if (btnHideDemos) {
      const visibleSamples = layers.filter(
        (l) => DEFAULT_DEMO_LAYER_IDS.has(l.layerId) && !l.freenetLayerContractId && !hiddenLayerIds.has(l.layerId)
      ).length;
      btnHideDemos.style.display = visibleSamples > 0 ? "inline-flex" : "none";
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

  function buildTargetForShare(
    layer: CivicLayer,
    point?: CivicPoint,
    opts?: { includeView?: boolean; includeTimeMachine?: boolean; packContractId?: string; customCoord?: Coord }
  ): ShareTarget {
    const ptCoord = opts?.customCoord ?? (point ? geometryCentroid(point.geometry) : undefined);
    const vp = mapInstance?.getViewport();
    const target: ShareTarget = {
      layerId: layer.layerId,
      tier: layer.ldiTier,
      center: layer.center ?? ptCoord,
      pointId: point?.pointId,
      at: ptCoord ?? (opts?.includeView && vp ? { lat: vp.centerLat, lon: vp.centerLon } : undefined),
      zoom: opts?.includeView && vp ? vp.zoom : point || opts?.customCoord ? 14 : undefined,
      ts: opts?.includeTimeMachine ? cutoffTs : undefined,
      crossLayerId: crossedLayerId && crossedLayerId !== layer.layerId ? crossedLayerId : undefined,
      crossRadiusMeters:
        crossedLayerId && crossedLayerId !== layer.layerId ? crossRadiusMeters : undefined,
      packContractId: opts?.packContractId || undefined,
    };
    return target;
  }

  function syncAddressBarToCurrentView(): void {
    if (pendingDeepLink) return;
    const layer = layers[activeLayerIdx];
    if (!layer) return;
    const target = buildTargetForShare(layer, selectedPoint ?? undefined, {
      includeView: false,
      includeTimeMachine: false,
    });
    const params = encodeShareParams(target);
    if (params) {
      syncBrowserAddressBar(`#${params}`);
    }
  }

  function refreshShareModalUrls(): void {
    if (!activeShareContext) return;
    const { layer, point, customCoord, bundledPack } = activeShareContext;
    const packContractId =
      bundledPack && shareOptPack && shareOptPack.checked ? bundledPack.cid : undefined;
    const target = buildTargetForShare(layer, point, {
      includeView: shareOptView.checked,
      includeTimeMachine: shareOptTm.checked,
      packContractId,
      customCoord,
    });
    const urls = buildShareUrls({
      target,
      webappId: resolvedWebappId,
    });
    const isSample = DEFAULT_DEMO_LAYER_IDS.has(layer.layerId);
    const isLocalUnpublished = !isSample && !layer.freenetLayerContractId;
    shareUnpublishedWarn.style.display = isLocalUnpublished ? "block" : "none";

    shareModalTitle.textContent = customCoord
      ? "Share Place Link, Map Card & QR"
      : point
        ? "Share Feature Link, Map Card & QR"
        : "Share Layer Link, Map Card & QR";
    const ptLabel = customCoord
      ? ` · @ ${customCoord.lat.toFixed(4)}, ${customCoord.lon.toFixed(4)}`
      : point
        ? ` · Feature ${point.pointId.slice(0, 12)}… (${point.categoryLabel})`
        : "";
    const packTxt = packContractId && bundledPack ? ` · +🏙 ${bundledPack.name}` : "";
    const tmLabelTxt = shareOptTm.checked ? ` · Time Machine ${new Date(cutoffTs * 1000).toISOString().slice(0, 10)}` : "";
    shareTargetSummary.textContent = `${layer.name}${ptLabel}${packTxt}${tmLabelTxt}`;

    if (urls.freenetUrl) {
      shareFreenetRow.style.display = "block";
      shareUrlFreenet.value = urls.freenetUrl;
    } else {
      shareFreenetRow.style.display = "none";
      shareUrlFreenet.value = "";
    }
    shareUrlLocal.value = urls.localUrl;

    const primaryUrl = urls.freenetUrl ?? urls.localUrl;
    if (typeof navigator !== "undefined" && typeof navigator.share === "function") {
      btnShareNative.style.display = "inline-flex";
    } else {
      btnShareNative.style.display = "none";
    }
    try {
      const qr = renderQrToCanvas(shareQrCanvas, primaryUrl, 184);
      shareQrCaption.textContent = `Offline QR v${qr.version} (${primaryUrl.length} chars · Zero-CDN)`;
    } catch (err) {
      shareQrCaption.textContent = `QR unavailable: ${(err as Error).message}`;
    }
  }

  function resolveBundledPackForShare(layer: CivicLayer, coord?: Coord): { cid: string; name: string } | null {
    const ref = coord ?? layer.center ?? (layer.points[0] ? geometryCentroid(layer.points[0].geometry) : undefined);
    if (ref && tierCPacksRef) {
      const cov = tierCPacksRef.findCoveringFreenetPack(ref.lat, ref.lon);
      if (cov?.manifestContractId) {
        return { cid: cov.manifestContractId, name: cov.manifest.name };
      }
    }
    if (layer.recommendedTierCPackCid) {
      return { cid: layer.recommendedTierCPackCid, name: layer.recommendedTierCPackName ?? "City Streets" };
    }
    return null;
  }

  function openShareModal(layer: CivicLayer, point?: CivicPoint, customCoord?: Coord): void {
    const refCoord = customCoord ?? (point ? geometryCentroid(point.geometry) : layer.center);
    const bundledPack = resolveBundledPackForShare(layer, refCoord);
    activeShareContext = { layer, point, customCoord, bundledPack };
    shareCopyStatus.textContent = "";
    shareOptView.checked = true;
    shareOptTm.checked = false;
    if (shareOptPackWrap && shareOptPack && shareOptPackLabel) {
      if (bundledPack) {
        shareOptPackWrap.style.display = "flex";
        shareOptPack.checked = true;
        shareOptPackLabel.textContent = `Bundle "${bundledPack.name}" streets`;
      } else {
        shareOptPackWrap.style.display = "none";
        shareOptPack.checked = false;
      }
    }
    refreshShareModalUrls();
    shareModal.style.display = "flex";
  }

  function openSharePackModal(packName: string, manifestContractId: string): void {
    activeShareContext = null;
    shareCopyStatus.textContent = "";
    shareUnpublishedWarn.style.display = "none";
    if (shareOptPackWrap) shareOptPackWrap.style.display = "none";
    const urls = buildShareUrls({
      target: { layerId: "", packContractId: manifestContractId },
      webappId: resolvedWebappId,
    });
    shareModalTitle.textContent = "Share City Street Pack (Tier C) & Offline QR";
    shareTargetSummary.textContent = `🏙 ${packName} · Manifest ${manifestContractId.slice(0, 14)}…`;
    if (urls.freenetUrl) {
      shareFreenetRow.style.display = "block";
      shareUrlFreenet.value = urls.freenetUrl;
    } else {
      shareFreenetRow.style.display = "none";
      shareUrlFreenet.value = "";
    }
    shareUrlLocal.value = urls.localUrl;
    const primaryUrl = urls.freenetUrl ?? urls.localUrl;
    btnShareNative.style.display =
      typeof navigator !== "undefined" && typeof navigator.share === "function" ? "inline-flex" : "none";
    try {
      const qr = renderQrToCanvas(shareQrCanvas, primaryUrl, 184);
      shareQrCaption.textContent = `Offline QR v${qr.version} (${primaryUrl.length} chars · Zero-CDN)`;
    } catch (err) {
      shareQrCaption.textContent = `QR unavailable: ${(err as Error).message}`;
    }
    shareModal.style.display = "flex";
  }

  shareOptView.addEventListener("change", refreshShareModalUrls);
  shareOptTm.addEventListener("change", refreshShareModalUrls);
  shareOptPack?.addEventListener("change", refreshShareModalUrls);
  btnShareExportCard?.addEventListener("click", async () => {
    const primaryUrl = shareUrlFreenet.value.trim() || shareUrlLocal.value.trim();
    if (!primaryUrl) return;
    btnShareExportCard.disabled = true;
    shareCopyStatus.style.color = "var(--accent)";
    shareCopyStatus.textContent = "Rendering 1200×675 Map Card PNG…";
    try {
      const vp = map.getViewport();
      const ctxLayer = activeShareContext?.layer ?? layers[activeLayerIdx];
      const ctxPt = activeShareContext?.point;
      const title = ctxPt
        ? `${ctxPt.categoryLabel} — ${ctxLayer?.name ?? "GeoLattice"}`
        : ctxLayer?.name ?? shareTargetSummary.textContent ?? "GeoLattice Map";
      const subtitle = ctxLayer
        ? `${ctxLayer.points.length} pts · ${vp.centerLat.toFixed(4)}, ${vp.centerLon.toFixed(4)} (z${vp.zoom.toFixed(1)})`
        : `${vp.centerLat.toFixed(4)}, ${vp.centerLon.toFixed(4)} (z${vp.zoom.toFixed(1)})`;
      const packBadge =
        activeShareContext?.bundledPack && shareOptPack?.checked
          ? `🏙 Includes "${activeShareContext.bundledPack.name}" City Street Pack (Freenet P2P)`
          : null;
      const rendered = await renderMapShareCardPng({
        sourceCanvas: map.getCanvas(),
        title,
        subtitle,
        shareUrl: primaryUrl,
        packBadge,
      });
      const slug =
        title
          .normalize("NFD")
          .replace(/[\u0300-\u036f]/g, "")
          .toLowerCase()
          .replace(/[^a-z0-9]+/g, "-")
          .replace(/^-+|-+$/g, "")
          .slice(0, 36) || "map";
      const url = URL.createObjectURL(rendered.blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `geolattice-${slug}-card.png`;
      document.body.appendChild(a);
      a.click();
      setTimeout(() => {
        a.remove();
        URL.revokeObjectURL(url);
      }, 1500);
      shareCopyStatus.style.color = "var(--emerald)";
      shareCopyStatus.textContent = `✓ Exported ${rendered.width}×${rendered.height} PNG Map Card (${(rendered.blob.size / 1024).toFixed(0)} KB)!`;
    } catch (err) {
      shareCopyStatus.style.color = "var(--rose)";
      shareCopyStatus.textContent = `Map Card error: ${(err as Error).message}`;
    } finally {
      btnShareExportCard.disabled = false;
    }
  });
  document.getElementById("btn-share-close")?.addEventListener("click", () => {
    shareModal.style.display = "none";
  });
  shareModal.addEventListener("click", (ev) => {
    if (ev.target === shareModal) shareModal.style.display = "none";
  });
  document.getElementById("btn-share-copy-freenet")?.addEventListener("click", async () => {
    const val = shareUrlFreenet.value.trim();
    if (!val) return;
    shareUrlFreenet.select();
    const ok = await copyTextReliable(val);
    shareCopyStatus.style.color = ok ? "var(--emerald)" : "var(--amber)";
    shareCopyStatus.textContent = ok ? "✓ Freenet link copied!" : "Select & copy the link above.";
  });
  document.getElementById("btn-share-copy-local")?.addEventListener("click", async () => {
    const val = shareUrlLocal.value.trim();
    if (!val) return;
    shareUrlLocal.select();
    const ok = await copyTextReliable(val);
    shareCopyStatus.style.color = ok ? "var(--emerald)" : "var(--amber)";
    shareCopyStatus.textContent = ok ? "✓ Local node link copied!" : "Select & copy the link above.";
  });
  btnShareNative.addEventListener("click", async () => {
    if (typeof navigator === "undefined" || typeof navigator.share !== "function") return;
    const primaryUrl = shareUrlFreenet.value.trim() || shareUrlLocal.value.trim();
    if (!primaryUrl) return;
    const shareTitle = activeShareContext
      ? activeShareContext.point
        ? `${activeShareContext.layer.name} — ${activeShareContext.point.categoryLabel}`
        : activeShareContext.layer.name
      : shareModalTitle.textContent || "GeoLattice";
    try {
      await navigator.share({
        title: shareTitle,
        url: primaryUrl,
      });
    } catch {
      // user cancelled native share sheet
    }
  });
  document.getElementById("btn-share-publish-now")?.addEventListener("click", () => {
    if (!activeShareContext) return;
    const idx = layers.findIndex((l) => l.layerId === activeShareContext!.layer.layerId);
    if (idx >= 0 && idx !== activeLayerIdx) {
      switchToLayer(idx);
    }
    shareModal.style.display = "none";
    document.getElementById("btn-freenet-put-layer")?.click();
  });
  // Offline Place & Coordinate Search (Tier A ~4,500 cities + 246 countries + lazy Freenet Tier B ~73k GeoNames municipalities/airports/ports)
  const placeSearchInput = document.getElementById("place-search-input") as HTMLInputElement | null;
  const placeSearchResultsEl = document.getElementById("place-search-results") as HTMLElement | null;
  let lastPlaceResults: OfflinePlaceResult[] = [];

  const basemapTiles = new BasemapTileManager({
    onUpdate: () => {
      map.render();
      if (btnToggleHdMap) {
        const st = basemapTiles.getStatus();
        btnToggleHdMap.classList.toggle("hd-active", st.enabled);
        btnToggleHdMap.setAttribute("aria-pressed", st.enabled ? "true" : "false");
        btnToggleHdMap.title = st.enabled
          ? `HD Basemap ON (${st.loadedCount} Freenet tile(s) cached, ${st.visibleLoaded}/${st.visibleTotal} visible) — click to turn OFF`
          : "HD Basemap OFF (using lightweight offline Tier A) — click to turn ON";
      }
    },
    onSearchReady: () => {
      if (placeSearchInput && placeSearchInput.value.trim().length >= 2) {
        renderPlaceSearchSuggestions(placeSearchInput.value);
      }
    },
  });
  map.setBasemapTileManager(basemapTiles);

  // Tier C Community Urban Street Packs (local IndexedDB + Freenet immutable MediaChunkContract)
  const btnTierCOpen = document.getElementById("btn-tierc-open") as HTMLButtonElement | null;
  const tierCModal = document.getElementById("tierc-modal") as HTMLElement | null;
  const tierCStatusEl = document.getElementById("tierc-status") as HTMLElement | null;
  const tierCPacksListEl = document.getElementById("tierc-packs-list") as HTMLElement | null;
  const tierCFileInput = document.getElementById("tierc-file-input") as HTMLInputElement | null;
  const tierCFreenetCidInput = document.getElementById("tierc-freenet-cid") as HTMLInputElement | null;
  const tierCCommunityAutoEl = document.getElementById("tierc-community-auto") as HTMLInputElement | null;
  const tierCCommunityListEl = document.getElementById("tierc-community-list") as HTMLElement | null;
  const btnTierCCommunityRefresh = document.getElementById("btn-tierc-community-refresh") as HTMLButtonElement | null;

  const COMMUNITY_STREETS_PREFS_KEY = "geolattice:communityStreets:v1";
  let renderCommunityStreetsList = (): void => {};
  const communityStreets = new CommunityStreetManager(() => {
    map.render();
    updateTierCOpenButtonState();
    renderCommunityStreetsList();
  });
  map.setCommunityStreetManager(communityStreets);

  function loadCommunityStreetPrefs(): void {
    try {
      if (!isLocalStorageWritable()) return;
      const raw = window.localStorage.getItem(COMMUNITY_STREETS_PREFS_KEY);
      if (!raw) return;
      const parsed = JSON.parse(raw) as { enabled?: boolean; blockedPublishers?: string[] };
      if (typeof parsed.enabled === "boolean") {
        communityStreets.setEnabled(parsed.enabled);
      }
      if (Array.isArray(parsed.blockedPublishers)) {
        communityStreets.setBlockedPublishers(parsed.blockedPublishers.filter((x) => typeof x === "string"));
      }
    } catch {
      // ignore corrupted local preferences
    }
  }
  function saveCommunityStreetPrefs(): void {
    try {
      if (!isLocalStorageWritable()) return;
      window.localStorage.setItem(
        COMMUNITY_STREETS_PREFS_KEY,
        JSON.stringify({
          enabled: communityStreets.isEnabled(),
          blockedPublishers: communityStreets.getBlockedPublishers(),
        })
      );
    } catch {
      // ignore storage quota errors
    }
  }
  loadCommunityStreetPrefs();
  if (tierCCommunityAutoEl) {
    tierCCommunityAutoEl.checked = communityStreets.isEnabled();
  }

  let renderTierCPacksList = (): void => {};
  function updateTierCOpenButtonState(): void {
    if (!btnTierCOpen) return;
    const activeCount = tierCPacks.activeEnabledCount();
    const commCount = communityStreets.loadedTileCount();
    btnTierCOpen.classList.toggle("hd-active", activeCount > 0 || commCount > 0);
    if (activeCount > 0 || commCount > 0) {
      btnTierCOpen.title = `City Street Packs (Tier C): ${activeCount} local pack(s), ${commCount} community P2P tile(s) cached`;
    } else {
      btnTierCOpen.title =
        "City Street Packs (Tier C — Community P2P Street Lattice & local .glpack / OSM packs)";
    }
  }
  const tierCPacks = new TierCPackManager({
    onUpdate: () => {
      map.render();
      updateTierCOpenButtonState();
      renderTierCPacksList();
      renderCommunityStreetsList();
    },
  });
  map.setTierCManager(tierCPacks);
  tierCPacksRef = tierCPacks;
  void tierCPacks.initFromIndexedDb();

  function setTierCStatus(msg: string, tone?: "info" | "ok" | "warn" | "err"): void {
    if (!tierCStatusEl) return;
    tierCStatusEl.textContent = msg;
    const inferred =
      tone ??
      (msg.startsWith("✓")
        ? "ok"
        : /error|failed/i.test(msg)
          ? "err"
          : /timed out|timeout|not reachable|cancelled|⚠/i.test(msg)
            ? "warn"
            : "info");
    tierCStatusEl.classList.toggle("is-ok", inferred === "ok");
    tierCStatusEl.classList.toggle("is-warn", inferred === "warn");
    tierCStatusEl.classList.toggle("is-err", inferred === "err");
  }

  async function refreshCommunityStreetsForViewport(forceBypassCache = false): Promise<{
    foundTiles: number;
    checkedZ10: number;
    timedOutZ10: number;
  }> {
    if (!freenetWs?.connected || !communityStreets.isEnabled()) {
      renderCommunityStreetsList();
      return { foundTiles: 0, checkedZ10: 0, timedOutZ10: 0 };
    }
    const vp = map.getViewport();
    const b = map.getVisibleBounds(0.02);
    let checkedZ10 = 0;
    let timedOutZ10 = 0;
    if (forceBypassCache) {
      freenetWs.clearPublicChunkNegativeCache();
      communityStreets.clearNegativeCaches();
      const z10Cells = slippyTilesInBounds(b.minLon, b.minLat, b.maxLon, b.maxLat, 10, 4);
      checkedZ10 = z10Cells.length;
      for (const z10 of z10Cells) {
        const res = await freenetWs.fetchStreetIndexDetailed(z10.x, z10.y, liveNowTs(), 12_000, true);
        if (res.index) {
          communityStreets.ingestIndex(res.index);
        } else if (res.status === "timeout") {
          timedOutZ10++;
        }
      }
    }
    await communityStreets.refreshViewportNow(
      b.minLon,
      b.minLat,
      b.maxLon,
      b.maxLat,
      Math.max(vp.zoom, 13),
      tierCPacks.getEnabledPackBounds()
    );
    renderCommunityStreetsList();
    const foundTiles = communityStreets.getTilesInViewportSummary(
      b.minLon,
      b.minLat,
      b.maxLon,
      b.maxLat,
      tierCPacks.getEnabledPackBounds()
    ).length;
    return { foundTiles, checkedZ10, timedOutZ10 };
  }

  renderCommunityStreetsList = (): void => {
    if (!tierCCommunityListEl) return;
    const vp = map.getViewport();
    const b = map.getVisibleBounds(0.02);
    const localBounds = tierCPacks.getEnabledPackBounds();
    const summary = communityStreets.getTilesInViewportSummary(
      b.minLon,
      b.minLat,
      b.maxLon,
      b.maxLat,
      localBounds
    );
    const blocked = communityStreets.getBlockedPublishers();
    const blockedHtml =
      blocked.length > 0
        ? `<div class="muted" style="font-size:10.5px;padding:4px 6px;display:flex;flex-wrap:wrap;align-items:center;gap:5px;">
            <span>Blocked publishers (${blocked.length}):</span>
            ${blocked
              .map(
                (pk) =>
                  `<button type="button" data-comm-unblock="${pk}" style="font-size:10px;padding:2px 6px;">Unblock pk:${pk.slice(0, 8)}…</button>`
              )
              .join("")}
          </div>`
        : "";

    if (summary.length === 0) {
      const hint = !communityStreets.isEnabled()
        ? "Community auto-load is OFF. Enable Auto-load above to discover shared streets from Freenet."
        : !freenetWs?.connected
          ? "Connect to your Freenet node to discover Community Street tiles in this area."
          : vp.zoom < 11
            ? `Current zoom z${vp.zoom.toFixed(1)} is below z11. Zoom into a city or click ↻ Refresh Here to check z10 community street indices.`
            : "No Community Street tiles found in this viewport yet. Download an area below, import it, and tap 🌐 Contribute P2P to share canonical z14/z12 cells!";
      tierCCommunityListEl.innerHTML = `${blockedHtml}<div class="muted" style="font-size:11px;padding:6px;">${hint}</div>`;
    } else {
      const cardsHtml = summary
        .map((t) => {
          const entry = t.activeEntry;
          const statusPill = t.coveredByLocalPack
            ? `<span class="pill" style="font-size:10px;">Local pack active</span>`
            : t.loaded
              ? `<span class="pill ok" style="font-size:10px;">Loaded</span>`
              : entry
                ? `<span class="pill warn" style="font-size:10px;">Syncing…</span>`
                : `<span class="pill" style="font-size:10px;">Blocked</span>`;
          if (!entry) {
            return `<div class="tierc-pack-card" data-comm-tile="${t.tileKey}">
              <div class="tierc-pack-head">
                <strong style="font-size:11.5px;">z${t.zoom} (${t.x}, ${t.y})</strong>
                ${statusPill}
              </div>
              <div class="mono" style="font-size:10px;color:var(--muted);">All ${t.allEntries.length} version(s) hidden by local publisher blocklist.</div>
            </div>`;
          }
          const dateStr = new Date(entry.created_day * 86_400_000).toISOString().slice(0, 10);
          const kb = Math.max(1, Math.round(entry.size_bytes / 1024));
          const activeIdx = Math.max(
            0,
            t.allEntries.findIndex(
              (e) => e.chunk_blake3_hex.toLowerCase() === entry.chunk_blake3_hex.toLowerCase()
            )
          );
          const protBadge = entry.is_protected
            ? ` <span class="pill ok" style="font-size:9.5px;">22b+</span>`
            : "";
          return `<div class="tierc-pack-card" data-comm-tile="${t.tileKey}">
            <div class="tierc-pack-head">
              <strong style="font-size:11.5px;">z${t.zoom} (${t.x}, ${t.y})${protBadge}</strong>
              ${statusPill}
            </div>
            <div class="mono" style="font-size:10px;color:var(--muted);">
              ${entry.road_count} roads · ${kb} KB · ${dateStr} · pk:${entry.publisher_pk_hex.slice(0, 10)}… · ▲ ${entry.endorse_count} · ⚠ ${entry.contest_count}
            </div>
            <div class="tierc-pack-actions">
              <button type="button" data-comm-endorse="${t.tileKey}" data-z10x="${t.z10_x}" data-z10y="${t.z10_y}" data-zoom="${t.zoom}" data-x="${t.x}" data-y="${t.y}" data-hash="${entry.chunk_blake3_hex}">▲ Good</button>
              <button type="button" data-comm-contest="${t.tileKey}" data-z10x="${t.z10_x}" data-z10y="${t.z10_y}" data-zoom="${t.zoom}" data-x="${t.x}" data-y="${t.y}" data-hash="${entry.chunk_blake3_hex}">⚠ Flag</button>
              ${
                t.allEntries.length > 1
                  ? `<button type="button" data-comm-switch="${t.tileKey}" data-next-idx="${(activeIdx + 1) % t.allEntries.length}">Switch (${activeIdx + 1}/${t.allEntries.length})</button>`
                  : ""
              }
              <button type="button" data-comm-block="${entry.publisher_pk_hex}" style="color:var(--rose);">Block pk</button>
            </div>
          </div>`;
        })
        .join("");
      tierCCommunityListEl.innerHTML = blockedHtml + cardsHtml;
    }

    tierCCommunityListEl.querySelectorAll<HTMLButtonElement>("button[data-comm-unblock]").forEach((b) => {
      b.addEventListener("click", () => {
        const pk = b.dataset.commUnblock;
        if (!pk) return;
        communityStreets.unblockPublisher(pk);
        saveCommunityStreetPrefs();
        void refreshCommunityStreetsForViewport(false);
        if (tierCStatusEl) tierCStatusEl.textContent = `✓ Unblocked publisher pk:${pk.slice(0, 10)}….`;
      });
    });

    const wireVoteButton = (b: HTMLButtonElement, kind: 1 | 2) => {
      b.addEventListener("click", async () => {
        if (!freenetWs?.connected) {
          if (tierCStatusEl) tierCStatusEl.textContent = "Connect to your Freenet node first to vote on Community Street tiles.";
          return;
        }
        const z10X = Number(b.dataset.z10x);
        const z10Y = Number(b.dataset.z10y);
        const zoom = Number(b.dataset.zoom);
        const x = Number(b.dataset.x);
        const y = Number(b.dataset.y);
        const hash = b.dataset.hash ?? "";
        if (!hash) return;
        const ok = await openAppConfirm({
          title: kind === 1 ? "▲ Endorse Community Street Tile?" : "⚠ Flag Community Street Tile?",
          message:
            kind === 1
              ? "Publish an anonymous 72h Proof-of-Work endorsement so peers prefer this street tile version."
              : "Publish an anonymous 72h Proof-of-Work warning if this tile has bad/missing roads or spam.",
          details: [
            { label: "Cell", value: `z${zoom} (${x}, ${y}) · macro z10 (${z10X}, ${z10Y})` },
            { label: "Chunk", value: `${hash.slice(0, 16)}…` },
            { label: "Privacy", value: "Anonymous 72h rotating tag + 16-bit BLAKE3 PoW (no public key exposed)" },
          ],
          note: "Non-destructive: votes only affect client-side ranking and never delete any contributor's tile.",
          confirmLabel: kind === 1 ? "▲ Endorse Tile" : "⚠ Flag Tile",
          danger: kind === 2,
        });
        if (!ok) return;
        b.disabled = true;
        try {
          if (tierCStatusEl) {
            tierCStatusEl.textContent = `Solving 16-bit PoW & publishing ${kind === 1 ? "Endorse" : "Flag"} vote for z${zoom}/${x}/${y}…`;
          }
          await freenetWs.publishStreetTileVote({
            z10X,
            z10Y,
            zoom,
            x,
            y,
            chunkBlake3Hex: hash,
            kind,
            nowTs: liveNowTs(),
          });
          const refreshed = await freenetWs.fetchStreetIndex(z10X, z10Y, liveNowTs(), 7_000, true);
          if (refreshed) communityStreets.ingestIndex(refreshed);
          if (tierCStatusEl) {
            tierCStatusEl.textContent = `✓ Published ${kind === 1 ? "▲ Good" : "⚠ Flag"} vote for z${zoom} (${x}, ${y})!`;
          }
        } catch (err) {
          if (tierCStatusEl) tierCStatusEl.textContent = `Vote error: ${(err as Error).message}`;
        } finally {
          b.disabled = false;
        }
      });
    };
    tierCCommunityListEl.querySelectorAll<HTMLButtonElement>("button[data-comm-endorse]").forEach((b) => wireVoteButton(b, 1));
    tierCCommunityListEl.querySelectorAll<HTMLButtonElement>("button[data-comm-contest]").forEach((b) => wireVoteButton(b, 2));

    tierCCommunityListEl.querySelectorAll<HTMLButtonElement>("button[data-comm-switch]").forEach((b) => {
      b.addEventListener("click", () => {
        const tileKey = b.dataset.commSwitch;
        const nextIdx = Number(b.dataset.nextIdx ?? "0");
        if (!tileKey) return;
        const hit = summary.find((s) => s.tileKey === tileKey);
        const nextEntry = hit?.allEntries[nextIdx];
        if (!nextEntry) return;
        communityStreets.setPreferredVersion(tileKey, nextEntry.chunk_blake3_hex);
        void refreshCommunityStreetsForViewport(false);
        if (tierCStatusEl) {
          tierCStatusEl.textContent = `Switched z${hit.zoom} (${hit.x}, ${hit.y}) to version by pk:${nextEntry.publisher_pk_hex.slice(0, 10)}….`;
        }
      });
    });

    tierCCommunityListEl.querySelectorAll<HTMLButtonElement>("button[data-comm-block]").forEach((b) => {
      b.addEventListener("click", async () => {
        const pk = b.dataset.commBlock;
        if (!pk) return;
        const ok = await openAppConfirm({
          title: "Block Community Street Publisher Locally?",
          message: `Hide all Community Street tiles signed by pk:${pk.slice(0, 14)}… on your device.`,
          details: [
            { label: "Scope", value: "Local device only — never censors anything on Freenet" },
            { label: "Reversible", value: "You can unblock this publisher anytime from this list" },
          ],
          confirmLabel: "Block Publisher",
          danger: true,
        });
        if (!ok) return;
        communityStreets.blockPublisher(pk);
        saveCommunityStreetPrefs();
        void refreshCommunityStreetsForViewport(false);
        if (tierCStatusEl) tierCStatusEl.textContent = `✓ Blocked publisher pk:${pk.slice(0, 10)}… locally.`;
      });
    });
  };

  tierCCommunityAutoEl?.addEventListener("change", () => {
    const on = tierCCommunityAutoEl.checked;
    communityStreets.setEnabled(on);
    saveCommunityStreetPrefs();
    if (on) {
      freenetWs?.clearPublicChunkNegativeCache();
      communityStreets.clearNegativeCaches();
      void refreshCommunityStreetsForViewport(false);
    }
    if (tierCStatusEl) {
      tierCStatusEl.textContent = on
        ? "✓ Community Street Lattice auto-load ON (shared z14/z12 tiles load automatically as you zoom in)."
        : "Community Street Lattice auto-load OFF (only local/subscribed street packs will render).";
    }
  });

  btnTierCCommunityRefresh?.addEventListener("click", async () => {
    if (!freenetWs?.connected) {
      setTierCStatus("Connect to your Freenet node first to refresh Community Street tiles.", "warn");
      return;
    }
    btnTierCCommunityRefresh.disabled = true;
    try {
      setTierCStatus("Checking Freenet StreetIndexContract for this viewport…", "info");
      const res = await refreshCommunityStreetsForViewport(true);
      if (res.foundTiles > 0) {
        setTierCStatus(`✓ Found ${res.foundTiles} Community Street tile(s) in this viewport!`, "ok");
      } else if (res.timedOutZ10 > 0) {
        setTierCStatus(
          `⚠ Freenet DHT timed out on ${res.timedOutZ10}/${res.checkedZ10} z10 cell(s) — tap ↻ Refresh Here again in a few seconds.`,
          "warn"
        );
      } else {
        setTierCStatus(
          `Checked Freenet (${res.checkedZ10} z10 cell(s)) — no Community Street tiles published in this area yet.`,
          "info"
        );
      }
    } finally {
      btnTierCCommunityRefresh.disabled = false;
    }
  });

  renderTierCPacksList = (): void => {
    if (!tierCPacksListEl) return;
    const list = tierCPacks.listPacks();
    const pendingList = tierCPacks.listPendingRefs();
    if (list.length === 0 && pendingList.length === 0) {
      tierCPacksListEl.innerHTML = `<div class="muted" style="font-size:11.5px;padding:6px;">No city street packs installed yet. Import a <code>.glpack</code> / OSM JSON file, load a Freenet Pack ID, or download the offline builder above.</div>`;
      return;
    }
    const loadedHtml = list
      .map((rec) => {
        const m = rec.manifest;
        const kb = (rec.totalBytes / 1024).toFixed(0);
        const badge = rec.manifestContractId
          ? `<span class="pill ok" style="font-size:10px;">Freenet P2P</span>`
          : `<span class="pill" style="font-size:10px;">Local</span>`;
        return `<div class="tierc-pack-card" data-pack-id="${m.id}">
          <div class="tierc-pack-head">
            <strong style="font-size:12px;">${m.name.replace(/</g, "&lt;")}</strong>
            <div style="display:flex;align-items:center;gap:5px;">
              ${badge}
              <label style="display:flex;align-items:center;gap:4px;font-size:11px;cursor:pointer;">
                <input type="checkbox" data-tierc-toggle="${m.id}" ${rec.enabled ? "checked" : ""} /> On
              </label>
            </div>
          </div>
          <div class="mono" style="font-size:10.5px;color:var(--muted);">
            ${m.tiles.length} tile(s) · ${kb} KB · bbox ${m.minLat.toFixed(2)}..${m.maxLat.toFixed(2)}, ${m.minLon.toFixed(2)}..${m.maxLon.toFixed(2)}
            ${rec.manifestContractId ? ` · id=${rec.manifestContractId.slice(0, 12)}…` : ""}
          </div>
          <div class="tierc-pack-actions">
            <button type="button" data-tierc-zoom="${m.id}">Zoom</button>
            <button type="button" data-tierc-export="${m.id}">Export .glpack</button>
            ${
              rec.manifestContractId
                ? `<button type="button" class="primary" data-tierc-share="${m.id}">Share #pack &amp; QR</button>`
                : `<button type="button" class="primary" data-tierc-publish="${m.id}">Publish to Freenet</button>`
            }
            <button type="button" data-tierc-contribute="${m.id}" title="Slice into canonical z14/z12 grid cells and contribute to Freenet Community Street Lattice">🌐 Contribute P2P</button>
            <button type="button" data-tierc-delete="${m.id}" style="color:var(--rose);">Delete</button>
          </div>
        </div>`;
      })
      .join("");
    const pendingHtml = pendingList
      .map(({ ref, loading, error }) => {
        const kb = (ref.totalBytes / 1024).toFixed(0);
        const badge = loading
          ? `<span class="pill warn" style="font-size:10px;">Restoring…</span>`
          : `<span class="pill warn" style="font-size:10px;">Freenet Pending</span>`;
        return `<div class="tierc-pack-card" data-pack-id="${ref.id}">
          <div class="tierc-pack-head">
            <strong style="font-size:12px;">${ref.name.replace(/</g, "&lt;")}</strong>
            <div style="display:flex;align-items:center;gap:5px;">
              ${badge}
              <label style="display:flex;align-items:center;gap:4px;font-size:11px;cursor:pointer;">
                <input type="checkbox" data-tierc-toggle="${ref.id}" ${ref.enabled ? "checked" : ""} /> On
              </label>
            </div>
          </div>
          <div class="mono" style="font-size:10.5px;color:var(--muted);">
            ${ref.tileCount} tile(s) · ${kb} KB${ref.manifestContractId ? ` · id=${ref.manifestContractId.slice(0, 12)}…` : ""}
            ${error ? ` · ${error.replace(/</g, "&lt;")}` : " · syncing from Freenet…"}
          </div>
          <div class="tierc-pack-actions">
            <button type="button" class="primary" data-tierc-retry="${ref.id}" ${loading ? "disabled" : ""}>↻ Retry</button>
            <button type="button" data-tierc-delete="${ref.id}" style="color:var(--rose);">Delete</button>
          </div>
        </div>`;
      })
      .join("");
    tierCPacksListEl.innerHTML = loadedHtml + pendingHtml;

    tierCPacksListEl.querySelectorAll<HTMLInputElement>("input[data-tierc-toggle]").forEach((cb) => {
      cb.addEventListener("change", async () => {
        const pid = cb.dataset.tiercToggle;
        if (!pid) return;
        await tierCPacks.setPackEnabled(pid, cb.checked);
        await persistWorkspace();
        if (tierCStatusEl) {
          tierCStatusEl.textContent = `✓ Saved pack state (${cb.checked ? "On" : "Off"}) to workspace.`;
        }
      });
    });
    tierCPacksListEl.querySelectorAll<HTMLButtonElement>("button[data-tierc-retry]").forEach((b) => {
      b.addEventListener("click", async () => {
        const pid = b.dataset.tiercRetry;
        if (!pid) return;
        if (tierCStatusEl) tierCStatusEl.textContent = "Retrying Tier C pack restore from Freenet…";
        const ok = await tierCPacks.retryPendingRestore(pid, 1);
        if (ok) {
          await persistWorkspace();
          if (tierCStatusEl) tierCStatusEl.textContent = "✓ Restored City Street Pack from Freenet.";
        } else if (tierCStatusEl) {
          tierCStatusEl.textContent = "Pack manifest not reachable yet — kept saved in workspace for retry.";
        }
      });
    });
    tierCPacksListEl.querySelectorAll<HTMLButtonElement>("button[data-tierc-zoom]").forEach((b) => {
      b.addEventListener("click", () => {
        const rec = b.dataset.tiercZoom ? tierCPacks.getPack(b.dataset.tiercZoom) : undefined;
        if (!rec) return;
        const m = rec.manifest;
        map.fitBounds(
          [
            { lat: m.minLat, lon: m.minLon },
            { lat: m.maxLat, lon: m.maxLon },
          ],
          { lat: (m.minLat + m.maxLat) / 2, lon: (m.minLon + m.maxLon) / 2 },
          13.0
        );
        if (tierCModal) tierCModal.style.display = "none";
      });
    });
    tierCPacksListEl.querySelectorAll<HTMLButtonElement>("button[data-tierc-export]").forEach((b) => {
      b.addEventListener("click", async () => {
        const pid = b.dataset.tiercExport;
        if (!pid) return;
        try {
          const rec = tierCPacks.getPack(pid);
          const bytes = await tierCPacks.exportPackBytes(pid);
          const copy = new Uint8Array(bytes.byteLength);
          copy.set(bytes);
          const slug = (rec?.manifest.name ?? pid).toLowerCase().replace(/[^a-z0-9]+/g, "-").slice(0, 32) || "city";
          const url = URL.createObjectURL(new Blob([copy], { type: "application/octet-stream" }));
          const a = document.createElement("a");
          a.href = url;
          a.download = `${slug}.glpack`;
          document.body.appendChild(a);
          a.click();
          setTimeout(() => {
            a.remove();
            URL.revokeObjectURL(url);
          }, 1200);
          if (tierCStatusEl) tierCStatusEl.textContent = `✓ Exported ${slug}.glpack (${(bytes.length / 1024).toFixed(1)} KB).`;
        } catch (err) {
          if (tierCStatusEl) tierCStatusEl.textContent = `Export error: ${(err as Error).message}`;
        }
      });
    });
    tierCPacksListEl.querySelectorAll<HTMLButtonElement>("button[data-tierc-share]").forEach((b) => {
      b.addEventListener("click", () => {
        const rec = b.dataset.tiercShare ? tierCPacks.getPack(b.dataset.tiercShare) : undefined;
        if (rec?.manifestContractId) {
          if (tierCModal) tierCModal.style.display = "none";
          openSharePackModal(rec.manifest.name, rec.manifestContractId);
        }
      });
    });
    tierCPacksListEl.querySelectorAll<HTMLButtonElement>("button[data-tierc-publish]").forEach((b) => {
      b.addEventListener("click", async () => {
        const pid = b.dataset.tiercPublish;
        if (!pid) return;
        if (!freenetWs?.connected) {
          if (tierCStatusEl) tierCStatusEl.textContent = "Connect to your Freenet node first to publish a City Pack.";
          return;
        }
        const packRec = tierCPacks.getPack(pid);
        const packMeta = packRec?.manifest;
        const okPack = await openAppConfirm({
          title: "🏙 Publish Street Pack to Freenet P2P?",
          message: "You are about to publish this City Street Pack as public immutable chunks on Freenet.",
          details: [
            { label: "Pack", value: packMeta?.name ?? pid.slice(0, 14) },
            {
              label: "Data",
              value:
                packRec && packMeta
                  ? `${packMeta.tiles.length} tile(s) · ~${Math.max(1, Math.round(packRec.totalBytes / 1024))} KB`
                  : "Compiled GLT2 street tiles",
            },
            { label: "Sharing", value: "Immutable <= 384 KiB chunks, shareable via #pack= link & QR" },
          ],
          note: "Public & permanent: once distributed on Freenet P2P, anyone with the #pack= link can subscribe to these street tiles.",
          confirmLabel: "Publish Pack",
        });
        if (!okPack) {
          if (tierCStatusEl) tierCStatusEl.textContent = "Street pack publish cancelled.";
          return;
        }
        b.disabled = true;
        try {
          const res = await tierCPacks.publishPackToFreenet(
            pid,
            (bytes) => freenetWs!.publishImmutablePublicChunk(bytes),
            (msg) => {
              if (tierCStatusEl) tierCStatusEl.textContent = msg;
            }
          );
          await persistWorkspace();
          const rec = tierCPacks.getPack(pid);
          if (tierCStatusEl) {
            tierCStatusEl.textContent = `✓ Published LIVE on Freenet! Manifest=${res.manifestContractId.slice(0, 14)}… (${res.tileCount} tile(s), ${(res.totalBytes / 1024).toFixed(0)} KB).`;
          }
          if (rec) {
            if (tierCModal) tierCModal.style.display = "none";
            openSharePackModal(rec.manifest.name, res.manifestContractId);
          }
        } catch (err) {
          if (tierCStatusEl) tierCStatusEl.textContent = `Publish error: ${(err as Error).message}`;
        } finally {
          b.disabled = false;
        }
      });
    });
    tierCPacksListEl.querySelectorAll<HTMLButtonElement>("button[data-tierc-contribute]").forEach((b) => {
      b.addEventListener("click", async () => {
        const pid = b.dataset.tiercContribute;
        if (!pid) return;
        if (!freenetWs?.connected || !freenetWs.delegateReady || !freenetWs.identityPublicKeyHex) {
          if (tierCStatusEl) {
            tierCStatusEl.textContent =
              "Connect to your live Freenet node (verified user-delegate) first to contribute Community Street tiles.";
          }
          return;
        }
        const packRec = tierCPacks.getPack(pid);
        if (!packRec) {
          if (tierCStatusEl) tierCStatusEl.textContent = "Pack not found in workspace.";
          return;
        }
        b.disabled = true;
        try {
          if (tierCStatusEl) {
            tierCStatusEl.textContent = `Slicing "${packRec.manifest.name}" onto canonical z14/z12 Slippy grid…`;
          }
          const extracted = await tierCPacks.extractPackDecodedFeatures(pid);
          const sliced = await sliceFeaturesToCanonicalStreetTiles({
            sourceBounds: extracted.bounds,
            polys: extracted.polys,
            lines: extracted.lines,
            pois: extracted.pois,
          });
          if (sliced.candidates.length === 0) {
            if (tierCStatusEl) {
              tierCStatusEl.textContent = `No complete canonical z14/z12 street cells found in "${packRec.manifest.name}" (skipped ${sliced.skippedBorderCells} partial border cell(s), ${sliced.skippedEmptyCells} empty). Tip: download with a canonical grid preset above!`;
            }
            return;
          }
          const totalRoads = sliced.candidates.reduce((acc, c) => acc + c.roadCount, 0);
          const totalKb = Math.max(
            1,
            Math.round(sliced.candidates.reduce((acc, c) => acc + c.sizeBytes, 0) / 1024)
          );
          const zoomLabel = sliced.candidates[0].zoom === 14 ? "z14 full streets" : "z12 major arteries";
          const okContrib = await openAppConfirm({
            title: "🌐 Contribute Canonical Street Tiles to Freenet?",
            message:
              "Publish verified canonical street tiles into the ownerless Community Street Lattice so other GeoLattice users auto-load streets when zooming into this area.",
            details: [
              { label: "Source pack", value: packRec.manifest.name },
              {
                label: "Canonical cells",
                value: `${sliced.candidates.length} cell(s) (${zoomLabel}) · skipped ${sliced.skippedBorderCells} partial border, ${sliced.skippedEmptyCells} empty`,
              },
              { label: "Content", value: `${totalRoads} roads · ~${totalKb} KB total (<= 384 KiB/cell)` },
              {
                label: "Proof-of-Work",
                value: `18-bit BLAKE3 PoW per cell · signed by pk:${freenetWs.identityPublicKeyHex.slice(0, 12)}…`,
              },
            ],
            note: "Public & permanent on Freenet P2P. Other users automatically discover these streets at z >= 11 without needing a #pack= link, and can endorse/flag or switch versions locally.",
            confirmLabel: `🌐 Contribute ${sliced.candidates.length} Cell(s)`,
          });
          if (!okContrib) {
            if (tierCStatusEl) tierCStatusEl.textContent = "Community street contribution cancelled.";
            return;
          }
          const affectedZ10 = new Set<string>();
          let publishedCount = 0;
          let lastIndexCid = "";
          const pubDay = Math.max(1, Math.floor(liveNowTs() / 86_400));
          for (let i = 0; i < sliced.candidates.length; i++) {
            const cand = sliced.candidates[i];
            const pubRes = await freenetWs.publishStreetTileEntry(cand, liveNowTs(), {
              onProgress: (msg) => {
                setTierCStatus(`[${i + 1}/${sliced.candidates.length}] ${msg}`, "info");
              },
            });
            lastIndexCid = pubRes.indexContractId;
            // Optimistically merge the Freenet-acknowledged tile into our local index cache right away
            // so it appears immediately in Community Street Lattice even if remote DHT GET lags!
            communityStreets.ingestPublishedEntry(cand.z10_x, cand.z10_y, {
              zoom: cand.zoom,
              x: cand.x,
              y: cand.y,
              chunk_blake3_hex: pubRes.chunkBlake3Hex,
              chunk_contract_id: pubRes.chunkContractId,
              publisher_pk_hex: freenetWs.identityPublicKeyHex,
              created_day: pubDay,
              road_count: cand.roadCount,
              size_bytes: cand.sizeBytes,
              detail_level: cand.detailLevel,
              pow_bits: pubRes.powBits,
              is_protected: pubRes.powBits >= 22,
              endorse_count: 0,
              contest_count: 0,
              weighted_votes: 0,
            });
            affectedZ10.add(`${cand.z10_x}_${cand.z10_y}`);
            publishedCount++;
          }
          for (const z10Key of affectedZ10) {
            const [zx, zy] = z10Key.split("_").map(Number);
            const liveIdx = await freenetWs.fetchStreetIndexDetailed(zx, zy, liveNowTs(), 10_000, true);
            if (liveIdx.index) communityStreets.ingestIndex(liveIdx.index);
          }
          renderCommunityStreetsList();
          setTierCStatus(
            `✓ Contributed ${publishedCount} canonical ${zoomLabel} tile(s) (${totalRoads} roads, ~${totalKb} KB${lastIndexCid ? ` · Index=${lastIndexCid.slice(0, 10)}…` : ""}) to Freenet Community Street Lattice!`,
            "ok"
          );
          showMapActionToast({
            live: true,
            text: `🌐 Contributed ${publishedCount} community street tile(s) to Freenet`,
          });
        } catch (err) {
          setTierCStatus(`Contribute error: ${(err as Error).message}`, "err");
        } finally {
          b.disabled = false;
        }
      });
    });
    tierCPacksListEl.querySelectorAll<HTMLButtonElement>("button[data-tierc-delete]").forEach((b) => {
      b.addEventListener("click", async () => {
        const pid = b.dataset.tiercDelete;
        if (!pid) return;
        await tierCPacks.deletePack(pid);
        await persistWorkspace();
        if (tierCStatusEl) tierCStatusEl.textContent = "Removed pack from workspace.";
      });
    });
  };

  const tierCDirectRadiusEl = document.getElementById("tierc-direct-radius") as HTMLSelectElement | null;
  const tierCTurboLinkEl = document.getElementById("btn-tierc-turbo-open") as HTMLAnchorElement | null;
  const tierCDirectHintEl = document.getElementById("tierc-direct-hint") as HTMLElement | null;
  const tierCRadiusInfoEl = document.getElementById("tierc-radius-info") as HTMLElement | null;

  function refreshTierCDirectDownloadLink(): void {
    const vp = map.getViewport();
    const radiusKm = Number(tierCDirectRadiusEl?.value || "1.5") || 1.5;
    const nearestCity = findNearestPlaceName(
      vp.centerLat,
      vp.centerLon,
      map.getWorldMap(),
      basemapTiles.getGlobalSearchEntries()
    );
    let gridLabel = `±${radiusKm} km`;
    if (tierCTurboLinkEl) {
      const turbo = buildOverpassTurboUrl({
        lat: vp.centerLat,
        lon: vp.centerLon,
        radiusKm,
      });
      tierCTurboLinkEl.href = turbo.url;
      gridLabel = turbo.gridLabel;
    }
    if (tierCDirectHintEl) {
      tierCDirectHintEl.textContent = `Target area: ${nearestCity} (${vp.centerLat.toFixed(4)}, ${vp.centerLon.toFixed(4)}) · ${gridLabel}`;
    }
    if (tierCRadiusInfoEl) {
      tierCRadiusInfoEl.textContent = describeTierCRadiusDetail(radiusKm);
    }
  }

  tierCDirectRadiusEl?.addEventListener("change", refreshTierCDirectDownloadLink);

  btnTierCOpen?.addEventListener("click", () => {
    renderTierCPacksList();
    renderCommunityStreetsList();
    refreshTierCDirectDownloadLink();
    if (tierCModal) tierCModal.style.display = "flex";
    if (freenetWs?.connected && communityStreets.isEnabled()) {
      void refreshCommunityStreetsForViewport(false);
    }
  });
  document.getElementById("btn-tierc-close")?.addEventListener("click", () => {
    if (tierCModal) tierCModal.style.display = "none";
  });
  tierCModal?.addEventListener("click", (ev) => {
    if (ev.target === tierCModal) tierCModal.style.display = "none";
  });
  document.getElementById("btn-tierc-import-file")?.addEventListener("click", () => {
    tierCFileInput?.click();
  });
  tierCFileInput?.addEventListener("change", async () => {
    const file = tierCFileInput.files?.[0];
    if (!file) return;
    if (tierCStatusEl) tierCStatusEl.textContent = `Compiling ${file.name} into GLT2 street tiles…`;
    try {
      const buf = new Uint8Array(await file.arrayBuffer());
      const parsed = await parseTierCImportFile(buf, file.name, (cLat, cLon) =>
        findNearestPlaceName(cLat, cLon, map.getWorldMap(), basemapTiles.getGlobalSearchEntries())
      );
      const rec = await tierCPacks.addLocalPack(parsed.manifest, parsed.payloads);
      const m = rec.manifest;
      map.fitBounds(
        [
          { lat: m.minLat, lon: m.minLon },
          { lat: m.maxLat, lon: m.maxLon },
        ],
        { lat: (m.minLat + m.maxLat) / 2, lon: (m.minLon + m.maxLon) / 2 },
        13.2
      );
      const idbOk = await tierCPacks.isIndexedDbAvailable();
      if (!idbOk && !rec.manifestContractId) {
        if (freenetWs?.connected) {
          if (tierCStatusEl) {
            tierCStatusEl.textContent = `Persisting "${m.name}" on your Freenet node so it survives reload…`;
          }
          try {
            const pub = await tierCPacks.publishPackToFreenet(
              m.id,
              (bytes) => freenetWs!.publishImmutablePublicChunk(bytes),
              (msg) => {
                if (tierCStatusEl) tierCStatusEl.textContent = `${msg} (auto-saving so pack survives reload)`;
              }
            );
            await persistWorkspace();
            if (tierCStatusEl) {
              tierCStatusEl.textContent = `✓ Imported "${m.name}" (${pub.tileCount} tile(s), ${(pub.totalBytes / 1024).toFixed(1)} KB) & persisted on Freenet (${pub.manifestContractId.slice(0, 12)}…) — survives page reload!`;
            }
          } catch (pubErr) {
            await persistWorkspace();
            if (tierCStatusEl) {
              tierCStatusEl.textContent = `Imported "${m.name}" in RAM only (Freenet persist failed: ${(pubErr as Error).message}). Click "Publish to Freenet" to keep it across reloads.`;
            }
          }
        } else {
          await persistWorkspace();
          if (tierCStatusEl) {
            tierCStatusEl.textContent = `✓ Imported "${m.name}" in RAM only (Freenet sandbox blocks IndexedDB & node is offline — connect node and click "Publish to Freenet" to keep it across reloads).`;
          }
        }
      } else {
        await persistWorkspace();
        if (tierCStatusEl) {
          tierCStatusEl.textContent = `✓ Imported "${m.name}" (${parsed.inputKind} -> ${m.tiles.length} GLT2 tile(s), ${(rec.totalBytes / 1024).toFixed(1)} KB saved in IndexedDB)!`;
        }
      }
    } catch (err) {
      if (tierCStatusEl) tierCStatusEl.textContent = `Import error: ${(err as Error).message}`;
    } finally {
      tierCFileInput.value = "";
    }
  });
  document.getElementById("btn-tierc-subscribe")?.addEventListener("click", async () => {
    const cid = (tierCFreenetCidInput?.value ?? "").trim();
    if (!cid) {
      if (tierCStatusEl) tierCStatusEl.textContent = "Paste a Tier C Pack Manifest Contract ID first.";
      return;
    }
    if (!freenetWs?.connected) {
      if (tierCStatusEl) tierCStatusEl.textContent = "Connect to your Freenet node first to fetch a Freenet pack.";
      return;
    }
    if (tierCStatusEl) tierCStatusEl.textContent = `Fetching Tier C pack manifest ${cid.slice(0, 12)}… from Freenet…`;
    try {
      const rec = await tierCPacks.subscribeFreenetPack(cid);
      await persistWorkspace();
      const m = rec.manifest;
      map.fitBounds(
        [
          { lat: m.minLat, lon: m.minLon },
          { lat: m.maxLat, lon: m.maxLon },
        ],
        { lat: (m.minLat + m.maxLat) / 2, lon: (m.minLon + m.maxLon) / 2 },
        13.2
      );
      if (tierCFreenetCidInput) tierCFreenetCidInput.value = "";
      if (tierCStatusEl) {
        tierCStatusEl.textContent = `✓ Subscribed to "${m.name}" (${m.tiles.length} tile(s) streaming on-demand from Freenet)!`;
      }
    } catch (err) {
      if (tierCStatusEl) tierCStatusEl.textContent = `Freenet pack error: ${(err as Error).message}`;
    }
  });
  document.getElementById("btn-tierc-copy-center")?.addEventListener("click", async () => {
    const vp = map.getViewport();
    const nearestCity = findNearestPlaceName(
      vp.centerLat,
      vp.centerLon,
      map.getWorldMap(),
      basemapTiles.getGlobalSearchEntries()
    );
    const clipText = `${nearestCity} | ${vp.centerLat.toFixed(4)}, ${vp.centerLon.toFixed(4)}`;
    const ok = await copyTextReliable(clipText);
    if (tierCStatusEl) {
      tierCStatusEl.textContent = ok
        ? `✓ Copied "${clipText}" — paste it into your downloaded geolattice-pack-builder.html!`
        : `Copy manually: ${clipText}`;
    }
  });
  document.getElementById("btn-tierc-download-builder")?.addEventListener("click", () => {
    const vp = map.getViewport();
    const nearestCity = findNearestPlaceName(
      vp.centerLat,
      vp.centerLon,
      map.getWorldMap(),
      basemapTiles.getGlobalSearchEntries()
    );
    const html = buildStandalonePackBuilderHtml({
      lat: vp.centerLat,
      lon: vp.centerLon,
      cityName: nearestCity,
    });
    const url = URL.createObjectURL(new Blob([html], { type: "text/html;charset=utf-8" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = "geolattice-pack-builder.html";
    document.body.appendChild(a);
    a.click();
    setTimeout(() => {
      a.remove();
      URL.revokeObjectURL(url);
    }, 1500);
    if (tierCStatusEl) {
      tierCStatusEl.textContent =
        `✓ Downloaded geolattice-pack-builder.html pre-filled for "${nearestCity}" (${vp.centerLat.toFixed(4)}, ${vp.centerLon.toFixed(4)}). Open in Chrome/Brave/Firefox outside Freenet!`;
    }
  });

  btnToggleHdMap?.addEventListener("click", () => {
    const nextOn = !basemapTiles.isEnabled();
    if (nextOn) {
      freenetWs?.clearPublicChunkNegativeCache();
      communityStreets.clearNegativeCaches();
    }
    basemapTiles.setEnabled(nextOn);
    communityStreets.setHdMasterEnabled(nextOn);
    const st = basemapTiles.getStatus();
    if (nextOn) {
      const detail =
        st.visibleLoaded > 0
          ? `${st.visibleLoaded}/${st.visibleTotal} HD tile(s) ready`
          : st.loadingCount > 0
            ? `loading ${st.loadingCount} HD tile(s) from Freenet…`
            : "enabled for zoom >= 6.5 (pan/zoom to fetch Freenet HD tiles)";
      vitalityStatus.textContent = `HD Basemap ON — ${detail}.`;
    } else {
      vitalityStatus.textContent = "HD Basemap disabled — using lightweight offline Tier A vector map.";
    }
  });

  // ============================================================================
  // Blocco 1: Map Context Menu, Quick-Pin Mini-Composer, Ruler, Nearby Feed,
  //           Layer Recommended Street Pack Banner & Collapsible Time Machine
  // ============================================================================
  const mapContextMenuEl = document.getElementById("map-context-menu") as HTMLElement | null;
  const mapContextCoordsEl = document.getElementById("map-context-coords") as HTMLElement | null;
  const mapContextHintWrapEl = document.getElementById("map-context-hint-wrap") as HTMLElement | null;
  const mapContextHintTextEl = document.getElementById("map-context-hint-text") as HTMLElement | null;
  const btnMapContextHintClose = document.getElementById("btn-map-context-hint-close") as HTMLButtonElement | null;
  const mapActionToastWrapEl = document.getElementById("map-action-toast-wrap") as HTMLElement | null;
  const mapActionToastEl = document.getElementById("map-action-toast") as HTMLElement | null;
  const mapActionToastTextEl = document.getElementById("map-action-toast-text") as HTMLElement | null;
  const btnMapToastShare = document.getElementById("btn-map-toast-share") as HTMLButtonElement | null;
  const btnMapToastClose = document.getElementById("btn-map-toast-close") as HTMLButtonElement | null;
  const localDraftBannerEl = document.getElementById("local-draft-banner") as HTMLElement | null;
  const localDraftBannerTextEl = document.getElementById("local-draft-banner-text") as HTMLElement | null;
  const btnLocalDraftPublish = document.getElementById("btn-local-draft-publish") as HTMLButtonElement | null;
  const btnLocalDraftRename = document.getElementById("btn-local-draft-rename") as HTMLButtonElement | null;
  const btnLocalDraftDelete = document.getElementById("btn-local-draft-delete") as HTMLButtonElement | null;
  const btnDeleteActiveDraft = document.getElementById("btn-delete-active-draft") as HTMLButtonElement | null;
  const btnForgetActiveLayer = document.getElementById("btn-forget-active-layer") as HTMLButtonElement | null;
  const composerTargetBannerEl = document.getElementById("composer-target-banner") as HTMLElement | null;
  let mapContextHintAutoTimer: number | null = null;
  let mapContextHintShownThisBoot = false;
  let mapActionToastTimer: number | null = null;
  let mapActionToastShareCtx: { layerId: string; pointId: string } | null = null;

  function countUnsyncedLocalPins(layer: CivicLayer): number {
    return layer.points.filter(
      (p) => !p.freenetBucketContractId && !p.freenetPointHeavyContractId && !p.tags.includes("freenet-p2p")
    ).length;
  }

  function isUnpublishedUserDraft(layer: CivicLayer | undefined): boolean {
    return Boolean(layer && !layer.freenetLayerContractId && !DEFAULT_DEMO_LAYER_IDS.has(layer.layerId));
  }

  const appDialogModalEl = document.getElementById("app-dialog-modal") as HTMLElement | null;
  const appDialogTitleEl = document.getElementById("app-dialog-title") as HTMLElement | null;
  const appDialogMessageEl = document.getElementById("app-dialog-message") as HTMLElement | null;
  const appDialogDetailsEl = document.getElementById("app-dialog-details") as HTMLElement | null;
  const appDialogNoteEl = document.getElementById("app-dialog-note") as HTMLElement | null;
  const appDialogInputRowEl = document.getElementById("app-dialog-input-row") as HTMLElement | null;
  const appDialogInputEl = document.getElementById("app-dialog-input") as HTMLInputElement | null;
  const btnAppDialogOk = document.getElementById("btn-app-dialog-ok") as HTMLButtonElement | null;
  const btnAppDialogCancel = document.getElementById("btn-app-dialog-cancel") as HTMLButtonElement | null;
  const btnAppDialogCancelX = document.getElementById("btn-app-dialog-cancel-x") as HTMLButtonElement | null;
  let activeDialogResolve: ((val: string | boolean | null) => void) | null = null;

  function closeAppDialog(result: string | boolean | null): void {
    if (appDialogModalEl) appDialogModalEl.style.display = "none";
    const fn = activeDialogResolve;
    activeDialogResolve = null;
    fn?.(result);
  }

  btnAppDialogCancel?.addEventListener("click", () => closeAppDialog(null));
  btnAppDialogCancelX?.addEventListener("click", () => closeAppDialog(null));
  appDialogModalEl?.addEventListener("click", (ev) => {
    if (ev.target === appDialogModalEl) closeAppDialog(null);
  });
  btnAppDialogOk?.addEventListener("click", () => {
    const isPrompt = appDialogInputRowEl?.style.display !== "none";
    closeAppDialog(isPrompt ? (appDialogInputEl?.value ?? "") : true);
  });
  appDialogInputEl?.addEventListener("keydown", (ev) => {
    if (ev.key === "Enter") {
      ev.preventDefault();
      closeAppDialog(appDialogInputEl.value);
    }
  });

  function shortSignerPk(): string {
    const pk = freenetWs?.identityPublicKeyHex;
    return pk ? `pk:${pk.slice(0, 12)}… (your Ed25519 key)` : "local Ed25519 key";
  }

  function formatLdiScopeLabel(tier: number | undefined): string {
    if (tier === 0) return "Worldwide (Global tier)";
    if (tier === 1) return "Large Region / Continent (Res0 · ~1,100 km)";
    if (tier === 2) return "Metro / Region (Res1 · ~220 km)";
    return "City / Neighborhood (Res2 · ~55 km)";
  }

  function escapeDialogHtml(s: string): string {
    return s
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function openAppConfirm(opts: {
    title: string;
    message: string;
    details?: Array<{ label: string; value: string }>;
    note?: string;
    confirmLabel?: string;
    danger?: boolean;
  }): Promise<boolean> {
    if (!appDialogModalEl || !appDialogTitleEl || !appDialogMessageEl || !btnAppDialogOk) {
      return Promise.resolve(true);
    }
    if (activeDialogResolve) closeAppDialog(null);
    appDialogTitleEl.textContent = opts.title;
    appDialogMessageEl.textContent = opts.message;
    if (appDialogDetailsEl) {
      if (opts.details && opts.details.length > 0) {
        appDialogDetailsEl.innerHTML = opts.details
          .map(
            (row) =>
              `<div class="dialog-detail-row"><span class="dialog-detail-label">${escapeDialogHtml(row.label)}</span><span class="dialog-detail-val">${escapeDialogHtml(row.value)}</span></div>`
          )
          .join("");
        appDialogDetailsEl.style.display = "flex";
      } else {
        appDialogDetailsEl.innerHTML = "";
        appDialogDetailsEl.style.display = "none";
      }
    }
    if (appDialogNoteEl) {
      if (opts.note) {
        appDialogNoteEl.textContent = opts.note;
        appDialogNoteEl.style.display = "block";
      } else {
        appDialogNoteEl.textContent = "";
        appDialogNoteEl.style.display = "none";
      }
    }
    if (appDialogInputRowEl) appDialogInputRowEl.style.display = "none";
    btnAppDialogOk.textContent = opts.confirmLabel ?? "Confirm";
    btnAppDialogOk.className = opts.danger ? "" : "primary";
    btnAppDialogOk.style.borderColor = opts.danger ? "rgba(251,113,133,0.7)" : "";
    btnAppDialogOk.style.background = opts.danger ? "rgba(190,18,60,0.85)" : "";
    btnAppDialogOk.style.color = opts.danger ? "#fff1f2" : "";
    appDialogModalEl.style.display = "flex";
    return new Promise((resolve) => {
      activeDialogResolve = (v) => resolve(v === true);
    });
  }

  function openAppPrompt(opts: {
    title: string;
    message: string;
    initialValue: string;
    confirmLabel?: string;
  }): Promise<string | null> {
    if (!appDialogModalEl || !appDialogTitleEl || !appDialogMessageEl || !appDialogInputEl || !btnAppDialogOk) {
      return Promise.resolve(null);
    }
    if (activeDialogResolve) closeAppDialog(null);
    appDialogTitleEl.textContent = opts.title;
    appDialogMessageEl.textContent = opts.message;
    if (appDialogDetailsEl) {
      appDialogDetailsEl.innerHTML = "";
      appDialogDetailsEl.style.display = "none";
    }
    if (appDialogNoteEl) {
      appDialogNoteEl.textContent = "";
      appDialogNoteEl.style.display = "none";
    }
    if (appDialogInputRowEl) appDialogInputRowEl.style.display = "flex";
    appDialogInputEl.value = opts.initialValue;
    btnAppDialogOk.textContent = opts.confirmLabel ?? "Save";
    btnAppDialogOk.className = "primary";
    btnAppDialogOk.style.borderColor = "";
    btnAppDialogOk.style.background = "";
    btnAppDialogOk.style.color = "";
    appDialogModalEl.style.display = "flex";
    appDialogInputEl.focus();
    appDialogInputEl.select();
    return new Promise((resolve) => {
      activeDialogResolve = (v) => resolve(typeof v === "string" ? v : null);
    });
  }

  async function deleteLocalDraftLayerById(layerId: string): Promise<void> {
    const idx = layers.findIndex((l) => l.layerId === layerId);
    if (idx < 0) return;
    const target = layers[idx];
    if (!isUnpublishedUserDraft(target)) return;
    const ok = await openAppConfirm({
      title: "Delete Local Draft",
      message: `Permanently delete local draft "${target.name}" and its ${target.points.length} local feature(s)? This cannot be undone.`,
      confirmLabel: "🗑 Delete Draft",
      danger: true,
    });
    if (!ok) return;
    const deletedName = target.name;
    layers.splice(idx, 1);
    hiddenLayerIds.delete(layerId);
    overlayLayerIds = overlayLayerIds.filter((x) => x !== layerId);
    if (crossedLayerId === layerId) crossedLayerId = null;
    if (idx < activeLayerIdx) {
      activeLayerIdx -= 1;
    } else if (activeLayerIdx >= layers.length) {
      activeLayerIdx = Math.max(0, layers.length - 1);
    }
    ensureActiveLayerVisible();
    selectedPoint = null;
    await persistWorkspace();
    rebuildLayerDropdown();
    refreshLayerView();
    map.setSelectedPoint(null);
    renderInspector(null);
    showMapActionToast({
      live: false,
      text: `🗑 Permanently deleted local draft "${deletedName}"`,
    });
  }

  async function forgetLayerByIdLocally(layerId: string): Promise<void> {
    const idx = layers.findIndex((l) => l.layerId === layerId);
    if (idx < 0) return;
    const target = layers[idx];
    if (DEFAULT_DEMO_LAYER_IDS.has(target.layerId) && !target.freenetLayerContractId) {
      vitalityStatus.textContent = `Built-in sample "${target.name}" cannot be forgotten — use Hide Layer instead.`;
      return;
    }
    if (isUnpublishedUserDraft(target)) {
      await deleteLocalDraftLayerById(layerId);
      return;
    }
    const isOwned = Boolean(freenetWs?.identityPublicKeyHex && target.ownerPk === freenetWs.identityPublicKeyHex);
    const ok = await openAppConfirm({
      title: "🧹 Forget Layer from This Device?",
      message: "Remove this layer completely from your local workspace (Favorites, Overlays, Cross-Join & Hidden list).",
      details: [
        { label: "Layer", value: `${target.name} (${target.weightClass})` },
        { label: "Ownership", value: isOwned ? `Yours (${shortSignerPk()})` : "Third-party layer" },
        { label: "Freenet P2P", value: "Layer stays on the Freenet network; can be rediscovered via LDI or link" },
      ],
      note: isOwned
        ? "Note: Your Ed25519 key still owns this layer on Freenet. To cryptographically sever all ownership from this device, use '🔄 New Identity' or '🔥 Wipe Identity & Data' in Identity Backup."
        : "This only clears your local workspace reference in user-delegate.",
      confirmLabel: "Forget Locally",
      danger: true,
    });
    if (!ok) return;
    const forgottenName = target.name;
    layers.splice(idx, 1);
    hiddenLayerIds.delete(layerId);
    overlayLayerIds = overlayLayerIds.filter((x) => x !== layerId);
    if (crossedLayerId === layerId) crossedLayerId = null;
    if (idx < activeLayerIdx) {
      activeLayerIdx -= 1;
    } else if (activeLayerIdx >= layers.length) {
      activeLayerIdx = Math.max(0, layers.length - 1);
    }
    ensureActiveLayerVisible();
    selectedPoint = null;
    await persistWorkspace();
    rebuildLayerDropdown();
    refreshLayerView();
    map.setSelectedPoint(null);
    renderInspector(null);
    showMapActionToast({
      live: false,
      text: `🧹 Forgot "${forgottenName}" from this device`,
    });
  }

  async function renameLocalDraftLayerById(layerId: string): Promise<void> {
    const target = layers.find((l) => l.layerId === layerId);
    if (!target || !isUnpublishedUserDraft(target)) return;
    const nextName = await openAppPrompt({
      title: "Rename Local Draft",
      message: "Choose a new name for this local draft layer:",
      initialValue: target.name,
      confirmLabel: "Rename",
    });
    if (!nextName || !nextName.trim() || nextName.trim() === target.name) return;
    target.name = nextName.trim().slice(0, 100);
    await persistWorkspace();
    rebuildLayerDropdown();
    refreshLayerView();
  }

  function renderComposerTargetBanner(layer: CivicLayer | undefined): void {
    const isDraft = isUnpublishedUserDraft(layer);
    const isForgettableLive = Boolean(layer && layer.freenetLayerContractId);
    if (btnDeleteActiveDraft) {
      btnDeleteActiveDraft.style.display = isDraft ? "inline-flex" : "none";
    }
    if (btnForgetActiveLayer) {
      btnForgetActiveLayer.style.display = isForgettableLive ? "inline-flex" : "none";
    }
    if (localDraftBannerEl && localDraftBannerTextEl) {
      if (!layer || layer.freenetLayerContractId) {
        localDraftBannerEl.style.display = "none";
      } else {
        const isSample = DEFAULT_DEMO_LAYER_IDS.has(layer.layerId);
        const userLocalPins = layer.points.filter((p) => p.authorLabel === "local-preview").length;
        if (!isSample) {
          const cnt = countUnsyncedLocalPins(layer);
          localDraftBannerTextEl.textContent =
            cnt > 0
              ? `⚠ Local draft (${cnt}) · not on Freenet`
              : "⚠ Local draft · not on Freenet";
          localDraftBannerEl.style.display = "inline-flex";
          if (btnLocalDraftPublish) {
            btnLocalDraftPublish.style.display = freenetWs?.delegateReady ? "inline-flex" : "none";
            btnLocalDraftPublish.disabled = false;
            btnLocalDraftPublish.textContent = cnt > 0 ? `Publish (+${cnt})` : "Publish";
          }
          if (btnLocalDraftRename) btnLocalDraftRename.style.display = "inline-flex";
          if (btnLocalDraftDelete) btnLocalDraftDelete.style.display = "inline-flex";
        } else if (userLocalPins > 0) {
          localDraftBannerTextEl.textContent = `⚠ ${userLocalPins} local item${userLocalPins === 1 ? "" : "s"} on Sample`;
          localDraftBannerEl.style.display = "inline-flex";
          if (btnLocalDraftPublish) {
            btnLocalDraftPublish.style.display = freenetWs?.delegateReady ? "inline-flex" : "none";
            btnLocalDraftPublish.disabled = false;
            btnLocalDraftPublish.textContent = "Publish copy";
          }
          if (btnLocalDraftRename) btnLocalDraftRename.style.display = "none";
          if (btnLocalDraftDelete) btnLocalDraftDelete.style.display = "none";
        } else {
          localDraftBannerEl.style.display = "none";
        }
      }
    }
    if (!composerTargetBannerEl) return;
    if (!layer) {
      composerTargetBannerEl.className = "composer-target-banner local";
      composerTargetBannerEl.textContent = "⚠ No active layer — create or unhide a layer first.";
      return;
    }
    const isSample = DEFAULT_DEMO_LAYER_IDS.has(layer.layerId) && !layer.freenetLayerContractId;
    if (layer.freenetLayerContractId && freenetWs?.delegateReady) {
      composerTargetBannerEl.className = "composer-target-banner live";
      composerTargetBannerEl.textContent = `🟢 Publishing LIVE to Freenet in "${layer.name}"`;
    } else if (isSample) {
      composerTargetBannerEl.className = "composer-target-banner local";
      composerTargetBannerEl.textContent = `⚠ Sample layer ("${layer.name}") — items save locally only. Create (+ New) & Publish to go live on Freenet.`;
    } else if (!layer.freenetLayerContractId) {
      composerTargetBannerEl.className = "composer-target-banner local";
      composerTargetBannerEl.textContent = `⚠ Local draft ("${layer.name}") — not on Freenet (may be lost). Click Publish to upload layer & all features.`;
    } else {
      composerTargetBannerEl.className = "composer-target-banner local";
      composerTargetBannerEl.textContent = `⚠ Offline preview ("${layer.name}") — connect to a Freenet node to publish live.`;
    }
  }

  btnLocalDraftRename?.addEventListener("click", () => {
    const layer = layers[activeLayerIdx];
    if (layer) void renameLocalDraftLayerById(layer.layerId);
  });
  btnLocalDraftDelete?.addEventListener("click", () => {
    const layer = layers[activeLayerIdx];
    if (layer) void deleteLocalDraftLayerById(layer.layerId);
  });
  btnDeleteActiveDraft?.addEventListener("click", () => {
    const layer = layers[activeLayerIdx];
    if (layer) void deleteLocalDraftLayerById(layer.layerId);
  });
  btnForgetActiveLayer?.addEventListener("click", () => {
    const layer = layers[activeLayerIdx];
    if (layer) void forgetLayerByIdLocally(layer.layerId);
  });

  btnLocalDraftPublish?.addEventListener("click", async () => {
    const layer = layers[activeLayerIdx];
    if (!layer || !freenetWs?.delegateReady) return;
    btnLocalDraftPublish.disabled = true;
    const origText = btnLocalDraftPublish.textContent;
    btnLocalDraftPublish.textContent = "Publishing…";
    try {
      await publishLayerToFreenetNow(layer, (msg) => {
        if (localDraftBannerTextEl) localDraftBannerTextEl.textContent = `⏳ ${msg.slice(0, 62)}`;
      });
    } finally {
      btnLocalDraftPublish.disabled = false;
      btnLocalDraftPublish.textContent = origText || "Publish";
      refreshLayerView();
    }
  });

  function showMapActionToast(opts: {
    live: boolean;
    text: string;
    shareCtx?: { layerId: string; pointId: string };
  }): void {
    if (!mapActionToastWrapEl || !mapActionToastEl || !mapActionToastTextEl) return;
    dismissMapContextHint(false);
    mapActionToastEl.className = `map-action-toast ${opts.live ? "live" : "local"}`;
    mapActionToastTextEl.textContent = opts.text;
    mapActionToastShareCtx = opts.shareCtx ?? null;
    if (btnMapToastShare) {
      btnMapToastShare.style.display = opts.live && opts.shareCtx ? "inline-flex" : "none";
    }
    mapActionToastWrapEl.style.display = "flex";
    if (mapActionToastTimer !== null) window.clearTimeout(mapActionToastTimer);
    mapActionToastTimer = window.setTimeout(() => {
      mapActionToastTimer = null;
      if (mapActionToastWrapEl) mapActionToastWrapEl.style.display = "none";
    }, 6_500);
  }

  btnMapToastClose?.addEventListener("click", () => {
    if (mapActionToastTimer !== null) {
      window.clearTimeout(mapActionToastTimer);
      mapActionToastTimer = null;
    }
    if (mapActionToastWrapEl) mapActionToastWrapEl.style.display = "none";
  });
  btnMapToastShare?.addEventListener("click", () => {
    if (!mapActionToastShareCtx) return;
    const layer = layers.find((l) => l.layerId === mapActionToastShareCtx!.layerId);
    const pt = layer?.points.find((p) => p.pointId === mapActionToastShareCtx!.pointId);
    if (layer) openShareModal(layer, pt);
  });

  function dismissMapContextHint(persist = false): void {
    if (mapContextHintAutoTimer !== null) {
      window.clearTimeout(mapContextHintAutoTimer);
      mapContextHintAutoTimer = null;
    }
    if (mapContextHintWrapEl) mapContextHintWrapEl.style.display = "none";
    if (persist && !seenMapContextHint) {
      seenMapContextHint = true;
      schedulePersistWorkspace();
    }
  }

  function maybeShowMapContextHint(): void {
    if (seenMapContextHint || mapContextHintShownThisBoot || !mapContextHintWrapEl || !mapContextHintTextEl) return;
    mapContextHintShownThisBoot = true;
    const isTouchPrimary =
      (typeof window.matchMedia === "function" && window.matchMedia("(pointer: coarse)").matches) ||
      (typeof navigator !== "undefined" && navigator.maxTouchPoints > 0 && window.innerWidth <= 900);
    mapContextHintTextEl.textContent = isTouchPrimary
      ? "Tip: press & hold on the map to drop a pin or measure"
      : "Tip: right-click on the map to drop a pin or measure";
    mapContextHintWrapEl.style.display = "flex";
    if (mapContextHintAutoTimer !== null) window.clearTimeout(mapContextHintAutoTimer);
    mapContextHintAutoTimer = window.setTimeout(() => {
      mapContextHintAutoTimer = null;
      if (mapContextHintWrapEl) mapContextHintWrapEl.style.display = "none";
    }, 14_000);
  }

  btnMapContextHintClose?.addEventListener("click", () => {
    dismissMapContextHint(true);
  });
  const quickPinModalEl = document.getElementById("quick-pin-modal") as HTMLElement | null;
  const qpModalTitleEl = document.getElementById("qp-modal-title") as HTMLElement | null;
  const qpCoordsBadgeEl = document.getElementById("qp-coords-badge") as HTMLElement | null;
  const qpLayerBadgeEl = document.getElementById("qp-layer-badge") as HTMLElement | null;
  const qpTargetRowEl = document.getElementById("qp-target-row") as HTMLElement | null;
  const qpTargetSelectEl = document.getElementById("qp-target-select") as HTMLSelectElement | null;
  const qpNewLayerFieldsEl = document.getElementById("qp-new-layer-fields") as HTMLElement | null;
  const qpPublishModeBar = document.getElementById("qp-publish-mode-bar") as HTMLElement | null;
  const qpModeExplainEl = document.getElementById("qp-mode-explain") as HTMLElement | null;
  const qpNewLayerNameEl = document.getElementById("qp-new-layer-name") as HTMLInputElement | null;
  const qpNewLayerTierEl = document.getElementById("qp-new-layer-tier") as HTMLSelectElement | null;
  const qpGeomBarEl = document.getElementById("qp-geom-bar") as HTMLElement | null;
  const qpGeomDrawRowEl = document.getElementById("qp-geom-draw-row") as HTMLElement | null;
  const qpGeomSummaryEl = document.getElementById("qp-geom-summary") as HTMLElement | null;
  const qpDirectedWrapEl = document.getElementById("qp-directed-wrap") as HTMLElement | null;
  const qpDirectedEl = document.getElementById("qp-directed") as HTMLInputElement | null;
  const btnQpDrawOnMapEl = document.getElementById("btn-qp-draw-on-map") as HTMLButtonElement | null;
  const btnQpPublishEl = document.getElementById("btn-qp-publish") as HTMLButtonElement | null;
  const btnQpOpenFullEl = document.getElementById("btn-qp-open-full") as HTMLButtonElement | null;
  const qpFileRowEl = document.getElementById("qp-file-row") as HTMLElement | null;
  let qpNewLayerMode: "public" | "local" = "public";
  let qpGeomKind: "Point" | "LineString" | "Polygon" = "Point";
  let qpDrawVertices: Coord[] = [];
  let qpDrawActive = false;
  let editingLocalPointId: string | null = null;
  const qpVocabEl = document.getElementById("qp-vocab") as HTMLSelectElement | null;
  const qpBodyEl = document.getElementById("qp-body") as HTMLTextAreaElement | null;
  const qpTagsEl = document.getElementById("qp-tags") as HTMLInputElement | null;
  const qpFileEl = document.getElementById("qp-file") as HTMLInputElement | null;
  const qpStatusEl = document.getElementById("qp-status") as HTMLElement | null;
  const drawGeomBarEl = document.getElementById("draw-geom-bar") as HTMLElement | null;
  const drawGeomReadoutEl = document.getElementById("draw-geom-readout") as HTMLElement | null;
  const measureBarEl = document.getElementById("measure-bar") as HTMLElement | null;
  const measureReadoutEl = document.getElementById("measure-readout") as HTMLElement | null;
  const layerPackBannerEl = document.getElementById("layer-pack-banner") as HTMLElement | null;
  const layerPackBannerTextEl = document.getElementById("layer-pack-banner-text") as HTMLElement | null;
  const btnLayerPackLoad = document.getElementById("btn-layer-pack-load") as HTMLButtonElement | null;
  const nearbyFeedDetailsEl = document.getElementById("nearby-feed-details") as HTMLDetailsElement | null;
  const nearbyFeedSummaryEl = document.getElementById("nearby-feed-summary") as HTMLElement | null;
  const nearbyFeedListEl = document.getElementById("nearby-feed-list") as HTMLElement | null;
  const feedSortEl = document.getElementById("feed-sort") as HTMLSelectElement | null;
  const feedFilterChipsEl = document.getElementById("feed-filter-chips") as HTMLElement | null;
  const tmFooterEl = document.getElementById("timemachine-footer") as HTMLElement | null;
  const btnTmCollapse = document.getElementById("btn-tm-collapse") as HTMLButtonElement | null;

  function renderMeasureBar(): void {
    if (!measureBarEl || !measureReadoutEl) return;
    if (!measureActive) {
      measureBarEl.style.display = "none";
      return;
    }
    measureBarEl.style.display = "flex";
    if (measureCoords.length === 0) {
      measureReadoutEl.textContent = "📏 Tap map points to measure distance & area";
    } else if (measureCoords.length === 1) {
      measureReadoutEl.textContent = `📏 1 pt (${measureCoords[0].lat.toFixed(4)}, ${measureCoords[0].lon.toFixed(4)}) — tap next point`;
    } else {
      const dist = formatDistance(polylineLengthMeters(measureCoords));
      const areaPart =
        measureCoords.length >= 3 ? ` · Area ${formatArea(polygonAreaSqMeters(measureCoords))}` : "";
      measureReadoutEl.textContent = `📏 ${dist}${areaPart} (${measureCoords.length} pts)`;
    }
  }

  function setMeasureMode(active: boolean, initialCoord?: Coord): void {
    measureActive = active;
    if (!active) {
      measureCoords = [];
    } else if (initialCoord) {
      measureCoords = [{ ...initialCoord }];
    }
    map.setMeasurePoints(measureCoords);
    renderMeasureBar();
  }

  document.getElementById("btn-measure-undo")?.addEventListener("click", () => {
    measureCoords.pop();
    map.setMeasurePoints(measureCoords);
    renderMeasureBar();
  });
  document.getElementById("btn-measure-clear")?.addEventListener("click", () => {
    measureCoords = [];
    map.setMeasurePoints(measureCoords);
    renderMeasureBar();
  });
  document.getElementById("btn-measure-done")?.addEventListener("click", () => {
    setMeasureMode(false);
  });

  function openMapContextMenu(coord: Coord, clientX: number, clientY: number): void {
    if (!mapContextMenuEl || !mapContextCoordsEl) return;
    dismissMapContextHint(true);
    contextMenuCoord = coord;
    mapContextCoordsEl.textContent = `${coord.lat.toFixed(5)}, ${coord.lon.toFixed(5)}`;
    mapContextMenuEl.style.display = "flex";
    const menuW = Math.min(220, window.innerWidth - 16);
    const menuH = 178;
    const left = Math.max(8, Math.min(window.innerWidth - menuW - 8, clientX));
    const top = Math.max(8, Math.min(window.innerHeight - menuH - 8, clientY));
    mapContextMenuEl.style.left = `${Math.round(left)}px`;
    mapContextMenuEl.style.top = `${Math.round(top)}px`;
  }

  function closeMapContextMenu(): void {
    if (mapContextMenuEl) mapContextMenuEl.style.display = "none";
  }

  function syncQuickPinTargetUi(): void {
    const val = qpTargetSelectEl?.value ?? "__new__";
    const isNew = val === "__new__";
    const isPublishActive = val === "__publish_active__";
    const isLocalDraft = val === "__local__";
    const isNodeLive = Boolean(freenetWs?.delegateReady);

    if (qpNewLayerFieldsEl) qpNewLayerFieldsEl.style.display = isNew ? "block" : "none";
    const qpTierRowEl = document.getElementById("qp-new-layer-tier-row");
    if (qpTierRowEl) {
      qpTierRowEl.style.display = isNew && qpNewLayerMode === "public" ? "flex" : "none";
    }
    qpPublishModeBar?.querySelectorAll<HTMLButtonElement>("button[data-qp-mode]").forEach((b) => {
      b.classList.toggle("active", b.dataset.qpMode === qpNewLayerMode);
    });
    if (qpModeExplainEl) {
      if (qpNewLayerMode === "public") {
        qpModeExplainEl.style.color = isNodeLive ? "#bae6fd" : "#fde68a";
        qpModeExplainEl.textContent = isNodeLive
          ? "Published immediately on Freenet P2P (shareable & censorship-resistant)."
          : "Offline preview: saved locally until you connect to a Freenet node.";
      } else {
        qpModeExplainEl.style.color = "#fde68a";
        qpModeExplainEl.textContent =
          "⚠ Saved ONLY on this device — invisible on Freenet and may be lost if data is cleared, until you click Publish.";
      }
    }
    if (qpLayerBadgeEl) {
      if (isNew) {
        const willGoLive = qpNewLayerMode === "public" && isNodeLive;
        qpLayerBadgeEl.className = willGoLive ? "denylist-box note" : "denylist-box soft";
        qpLayerBadgeEl.textContent = willGoLive
          ? "🌐 Creates a new PUBLIC layer on Freenet and publishes this pin LIVE (1 tap)."
          : "⚠ Creates a NEW LOCAL DRAFT layer on this device only — NOT on Freenet (may be lost until published).";
      } else if (isPublishActive) {
        const cur = layers[activeLayerIdx];
        const cnt = cur ? countUnsyncedLocalPins(cur) : 0;
        qpLayerBadgeEl.className = "denylist-box note";
        qpLayerBadgeEl.textContent = `🚀 Publishes "${cur?.name ?? "draft"}"${cnt > 0 ? ` (+${cnt} existing local pin${cnt === 1 ? "" : "s"})` : ""} to Freenet, then publishes this pin LIVE.`;
      } else if (isLocalDraft) {
        const cur = layers[activeLayerIdx];
        qpLayerBadgeEl.className = "denylist-box soft";
        qpLayerBadgeEl.textContent = `⚠ Local only: saved inside "${cur?.name ?? "draft"}" on this device — NOT visible on Freenet (may be lost until published).`;
      } else {
        const picked = layers.find((l) => l.layerId === val);
        qpLayerBadgeEl.className = isNodeLive ? "denylist-box note" : "denylist-box soft";
        qpLayerBadgeEl.textContent = isNodeLive
          ? `🟢 LIVE on Freenet: pin will be published publicly into "${picked?.name ?? "layer"}".`
          : `⚠ Offline preview: pin will be saved locally in "${picked?.name ?? "layer"}".`;
      }
    }
    if (btnQpPublishEl) {
      if (isNew) {
        btnQpPublishEl.textContent =
          qpNewLayerMode === "public" && isNodeLive
            ? "Create & Publish to Freenet"
            : "Create Local Draft (Not Published)";
        btnQpPublishEl.className = qpNewLayerMode === "public" && isNodeLive ? "primary" : "";
      } else if (isPublishActive) {
        btnQpPublishEl.textContent = "Publish Layer & Pin to Freenet";
        btnQpPublishEl.className = "primary";
      } else if (isLocalDraft || !isNodeLive) {
        btnQpPublishEl.textContent = "Save Local Draft Only";
        btnQpPublishEl.className = "";
      } else {
        btnQpPublishEl.textContent = "Publish Pin to Freenet";
        btnQpPublishEl.className = "primary";
      }
    }
  }

  qpPublishModeBar?.querySelectorAll<HTMLButtonElement>("button[data-qp-mode]").forEach((btn) => {
    btn.addEventListener("click", () => {
      qpNewLayerMode = btn.dataset.qpMode === "local" ? "local" : "public";
      syncQuickPinTargetUi();
    });
  });

  qpTargetSelectEl?.addEventListener("change", () => syncQuickPinTargetUi());

  function populateQuickPinModal(coord: Coord): void {
    const active = layers[activeLayerIdx];
    const isActiveSample = Boolean(active && DEFAULT_DEMO_LAYER_IDS.has(active.layerId) && !active.freenetLayerContractId);
    const isActiveLive = Boolean(active && active.freenetLayerContractId);
    const isNodeLive = Boolean(freenetWs?.delegateReady);

    const nearestPlace = findNearestPlaceName(
      coord.lat,
      coord.lon,
      map.getWorldMap(),
      basemapTiles.getGlobalSearchEntries()
    );
    if (qpCoordsBadgeEl) {
      qpCoordsBadgeEl.textContent = `Location: ${nearestPlace} (${coord.lat.toFixed(5)}, ${coord.lon.toFixed(5)})`;
    }
    if (qpNewLayerNameEl) {
      qpNewLayerNameEl.value = `${nearestPlace} — Field Notes`;
    }

    if (qpTargetSelectEl) {
      const opts: Array<{ value: string; label: string }> = [];
      if (active && isActiveLive) {
        opts.push({ value: active.layerId, label: `🟢 Active: ${active.name} (LIVE on Freenet)` });
      }
      if (active && !isActiveLive && !isActiveSample && isNodeLive) {
        opts.push({
          value: "__local__",
          label: `📝 Keep adding to local draft "${active.name}" (not published)`,
        });
        opts.push({
          value: "__publish_active__",
          label: `🚀 Publish "${active.name}" to Freenet & add pin`,
        });
      }
      opts.push({ value: "__new__", label: "✨ Create a NEW layer here (Public or Local Draft)…" });

      // Other LIVE Freenet layers the user can publish into
      for (const l of layers) {
        if (!l.freenetLayerContractId || hiddenLayerIds.has(l.layerId)) continue;
        if (active && l.layerId === active.layerId) continue;
        opts.push({ value: l.layerId, label: `🟢 ${l.name} (LIVE on Freenet)` });
      }
      if (active && isActiveSample) {
        opts.push({
          value: "__local__",
          label: `📝 Save local draft only in Sample "${active.name}"`,
        });
      }

      qpTargetSelectEl.innerHTML = "";
      for (const o of opts) {
        const optEl = document.createElement("option");
        optEl.value = o.value;
        optEl.textContent = o.label;
        qpTargetSelectEl.appendChild(optEl);
      }

      qpNewLayerMode = isNodeLive ? "public" : "local";
      // Smart anti-confusion default:
      // - Already on a LIVE Freenet layer -> stay on it
      // - Already working inside your own Local Draft -> keep adding to that Local Draft (banner reminds you to Publish!)
      // - On a built-in Sample (e.g. London) or no layer -> prompt to create a NEW layer here (Public or Local Draft)!
      if (active && isActiveLive) {
        qpTargetSelectEl.value = active.layerId;
      } else if (active && !isActiveSample) {
        qpTargetSelectEl.value = "__local__";
      } else {
        qpTargetSelectEl.value = "__new__";
      }
    }
    syncQuickPinTargetUi();
  }

  function renderQuickDrawOverlay(): void {
    if (!qpDrawActive) {
      if (drawGeomBarEl) drawGeomBarEl.style.display = "none";
      return;
    }
    if (drawGeomBarEl) drawGeomBarEl.style.display = "flex";
    const previewGeom: PointGeometry | null =
      qpGeomKind === "Point"
        ? qpDrawVertices[0]
          ? { kind: "Point", coord: qpDrawVertices[0] }
          : null
        : qpGeomKind === "LineString"
          ? { kind: "LineString", vertices: qpDrawVertices.slice(), directed: Boolean(qpDirectedEl?.checked) }
          : { kind: "Polygon", outer: qpDrawVertices.slice() };
    map.setDraftGeometry(previewGeom);
    if (drawGeomReadoutEl) {
      if (qpGeomKind === "Point") {
        const c = qpDrawVertices[0];
        drawGeomReadoutEl.textContent = c
          ? `● Pin at ${c.lat.toFixed(5)}, ${c.lon.toFixed(5)} — tap map to move`
          : "● Tap map to place pin";
      } else if (qpGeomKind === "LineString") {
        const lenTxt = qpDrawVertices.length >= 2 ? ` · ${formatDistance(polylineLengthMeters(qpDrawVertices))}` : " (need ≥ 2 pts)";
        drawGeomReadoutEl.textContent = `╱ Line (${qpDrawVertices.length} pt${qpDrawVertices.length === 1 ? "" : "s"}${lenTxt}) — tap map`;
      } else {
        const areaTxt = qpDrawVertices.length >= 3 ? ` · ${formatArea(polygonAreaSqMeters(qpDrawVertices))}` : " (need ≥ 3 pts)";
        drawGeomReadoutEl.textContent = `⬠ Polygon (${qpDrawVertices.length} pt${qpDrawVertices.length === 1 ? "" : "s"}${areaTxt}) — tap map`;
      }
    }
  }

  function setQuickDrawMode(active: boolean): void {
    qpDrawActive = active;
    if (active) {
      if (measureActive) setMeasureMode(false);
      if (quickPinModalEl) quickPinModalEl.style.display = "none";
      if (window.innerWidth <= 860) setSheetOpen(false);
      renderQuickDrawOverlay();
    } else {
      if (drawGeomBarEl) drawGeomBarEl.style.display = "none";
      map.setDraftGeometry(null);
    }
  }

  document.getElementById("btn-qdraw-undo")?.addEventListener("click", () => {
    qpDrawVertices.pop();
    renderQuickDrawOverlay();
  });
  document.getElementById("btn-qdraw-clear")?.addEventListener("click", () => {
    qpDrawVertices = [];
    renderQuickDrawOverlay();
  });
  document.getElementById("btn-qdraw-cancel")?.addEventListener("click", () => {
    setQuickDrawMode(false);
    editingLocalPointId = null;
  });
  document.getElementById("btn-qdraw-done")?.addEventListener("click", () => {
    if (qpGeomKind === "LineString" && qpDrawVertices.length < 2) {
      if (drawGeomReadoutEl) drawGeomReadoutEl.textContent = "╱ Tap at least 2 points on the map for a Line";
      return;
    }
    if (qpGeomKind === "Polygon" && qpDrawVertices.length < 3) {
      if (drawGeomReadoutEl) drawGeomReadoutEl.textContent = "⬠ Tap at least 3 points on the map for a Polygon";
      return;
    }
    if (qpGeomKind === "Point" && qpDrawVertices.length < 1) {
      if (drawGeomReadoutEl) drawGeomReadoutEl.textContent = "● Tap the map to place the pin";
      return;
    }
    if (qpDrawVertices[0]) setDraftCoord(qpDrawVertices[0]);
    setQuickDrawMode(false);
    syncQuickPinGeomUi();
    if (quickPinModalEl) quickPinModalEl.style.display = "flex";
    qpBodyEl?.focus();
  });

  function syncQuickPinGeomUi(): void {
    qpGeomBarEl?.querySelectorAll<HTMLButtonElement>("button[data-qp-geom]").forEach((b) => {
      b.classList.toggle("active", b.dataset.qpGeom === qpGeomKind);
    });
    const showDrawRow = qpGeomKind !== "Point" || editingLocalPointId !== null;
    if (qpGeomDrawRowEl) qpGeomDrawRowEl.style.display = showDrawRow ? "block" : "none";
    if (qpDirectedWrapEl) qpDirectedWrapEl.style.display = qpGeomKind === "LineString" ? "flex" : "none";
    if (qpGeomSummaryEl) {
      if (qpGeomKind === "Point") {
        const c = qpDrawVertices[0] ?? draftCoord;
        qpGeomSummaryEl.textContent = `● Pin at ${c.lat.toFixed(5)}, ${c.lon.toFixed(5)}`;
      } else if (qpGeomKind === "LineString") {
        const n = qpDrawVertices.length;
        const len = n >= 2 ? ` · ${formatDistance(polylineLengthMeters(qpDrawVertices))}` : " — tap Draw on Map to add vertices (≥ 2)";
        qpGeomSummaryEl.textContent = `╱ Line: ${n} vertex${n === 1 ? "" : "es"}${len}`;
      } else {
        const n = qpDrawVertices.length;
        const area = n >= 3 ? ` · ${formatArea(polygonAreaSqMeters(qpDrawVertices))}` : " — tap Draw on Map to add vertices (≥ 3)";
        qpGeomSummaryEl.textContent = `⬠ Polygon: ${n} vertex${n === 1 ? "" : "es"}${area}`;
      }
    }
    if (btnQpDrawOnMapEl) {
      btnQpDrawOnMapEl.textContent =
        qpGeomKind === "Point"
          ? "🗺 Move Pin on Map →"
          : qpDrawVertices.length >= (qpGeomKind === "Polygon" ? 3 : 2)
            ? `🗺 Edit ${qpGeomKind === "Polygon" ? "Polygon" : "Line"} on Map →`
            : `🗺 Draw ${qpGeomKind === "Polygon" ? "Polygon" : "Line"} on Map →`;
    }
  }

  qpGeomBarEl?.querySelectorAll<HTMLButtonElement>("button[data-qp-geom]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const next = (btn.dataset.qpGeom as "Point" | "LineString" | "Polygon") || "Point";
      qpGeomKind = next;
      if (qpDrawVertices.length === 0) qpDrawVertices = [{ ...draftCoord }];
      syncQuickPinGeomUi();
    });
  });

  btnQpDrawOnMapEl?.addEventListener("click", () => {
    if (qpDrawVertices.length === 0) qpDrawVertices = [{ ...draftCoord }];
    setQuickDrawMode(true);
  });

  function openEditLocalFeatureModal(pt: CivicPoint): void {
    const layer = layers[activeLayerIdx];
    if (!layer || !quickPinModalEl) return;
    editingLocalPointId = pt.pointId;
    qpGeomKind = pt.geometry.kind;
    qpDrawVertices =
      pt.geometry.kind === "Point"
        ? [{ ...pt.geometry.coord }]
        : pt.geometry.kind === "LineString"
          ? pt.geometry.vertices.map((v) => ({ ...v }))
          : pt.geometry.outer.map((v) => ({ ...v }));
    if (qpDirectedEl) {
      qpDirectedEl.checked = pt.geometry.kind === "LineString" ? Boolean(pt.geometry.directed) : false;
    }
    if (qpDrawVertices[0]) setDraftCoord(qpDrawVertices[0]);
    if (qpModalTitleEl) qpModalTitleEl.textContent = "✏️ Edit Local Feature";
    if (qpCoordsBadgeEl) qpCoordsBadgeEl.textContent = `Editing local ${pt.geometry.kind} in "${layer.name}"`;
    if (qpLayerBadgeEl) {
      qpLayerBadgeEl.className = "denylist-box soft";
      qpLayerBadgeEl.textContent = `📝 Local draft item — changes stay on this device until you click Publish on "${layer.name}".`;
    }
    if (qpTargetRowEl) qpTargetRowEl.style.display = "none";
    if (qpNewLayerFieldsEl) qpNewLayerFieldsEl.style.display = "none";
    if (qpFileRowEl) qpFileRowEl.style.display = "none";
    if (btnQpOpenFullEl) btnQpOpenFullEl.style.display = "none";
    if (qpVocabEl) qpVocabEl.value = String(pt.vocabCode);
    if (qpBodyEl) qpBodyEl.value = pt.bodyText;
    if (qpTagsEl) qpTagsEl.value = pt.tags.filter((t) => t !== "offline-preview").join(", ");
    if (qpStatusEl) qpStatusEl.textContent = "Edit text, category, tags, or tap Map button to move/redraw vertices.";
    if (btnQpPublishEl) {
      btnQpPublishEl.disabled = false;
      btnQpPublishEl.className = "primary";
      btnQpPublishEl.textContent = "Save Local Changes";
    }
    syncQuickPinGeomUi();
    quickPinModalEl.style.display = "flex";
    qpBodyEl?.focus();
  }

  document.getElementById("ctx-pin-here")?.addEventListener("click", () => {
    const c = contextMenuCoord;
    closeMapContextMenu();
    if (!c || !quickPinModalEl) return;
    editingLocalPointId = null;
    qpGeomKind = "Point";
    qpDrawVertices = [{ ...c }];
    if (qpDirectedEl) qpDirectedEl.checked = false;
    if (qpModalTitleEl) qpModalTitleEl.textContent = "➕ Add Here";
    if (qpTargetRowEl) qpTargetRowEl.style.display = "flex";
    if (qpFileRowEl) qpFileRowEl.style.display = "flex";
    if (btnQpOpenFullEl) btnQpOpenFullEl.style.display = "inline-flex";
    setDraftCoord(c);
    populateQuickPinModal(c);
    syncQuickPinGeomUi();
    if (qpBodyEl) qpBodyEl.value = "";
    if (qpTagsEl) qpTagsEl.value = "";
    if (qpFileEl) qpFileEl.value = "";
    if (qpStatusEl) qpStatusEl.textContent = "EXIF/GPS metadata is stripped locally before upload.";
    if (btnQpPublishEl) btnQpPublishEl.disabled = false;
    quickPinModalEl.style.display = "flex";
    qpBodyEl?.focus();
  });
  document.getElementById("ctx-measure-here")?.addEventListener("click", () => {
    const c = contextMenuCoord;
    closeMapContextMenu();
    if (!c) return;
    setMeasureMode(true, c);
  });
  document.getElementById("ctx-share-here")?.addEventListener("click", () => {
    const c = contextMenuCoord;
    closeMapContextMenu();
    const layer = layers[activeLayerIdx];
    if (!c || !layer) return;
    openShareModal(layer, undefined, c);
  });
  document.getElementById("ctx-tierc-here")?.addEventListener("click", () => {
    const c = contextMenuCoord;
    closeMapContextMenu();
    if (c) map.setViewport({ centerLat: c.lat, centerLon: c.lon });
    renderTierCPacksList();
    refreshTierCDirectDownloadLink();
    if (tierCModal) tierCModal.style.display = "flex";
  });

  document.getElementById("btn-qp-close")?.addEventListener("click", () => {
    editingLocalPointId = null;
    if (quickPinModalEl) quickPinModalEl.style.display = "none";
  });
  quickPinModalEl?.addEventListener("click", (ev) => {
    if (ev.target === quickPinModalEl) {
      editingLocalPointId = null;
      quickPinModalEl.style.display = "none";
    }
  });
  document.getElementById("btn-qp-open-full")?.addEventListener("click", () => {
    if (quickPinModalEl) quickPinModalEl.style.display = "none";
    draftGeomKind = qpGeomKind;
    draftVertices = qpDrawVertices.slice();
    draftDirected = Boolean(qpDirectedEl?.checked);
    updateDraftGeometryUi();
    if (qpVocabEl) newPointVocabEl.value = qpVocabEl.value;
    if (qpBodyEl && qpBodyEl.value.trim()) newTextEl.value = qpBodyEl.value.trim();
    if (qpTagsEl && qpTagsEl.value.trim()) newPointTagsEl.value = qpTagsEl.value.trim();
    if (window.innerWidth <= 860) setSheetOpen(true);
    newTextEl.focus();
  });
  document.getElementById("btn-qp-publish")?.addEventListener("click", async () => {
    if (!wasm) return;
    // Validate Line/Polygon minimum vertices — launch on-map drawing automatically if incomplete!
    if (qpGeomKind === "LineString" && qpDrawVertices.length < 2) {
      setQuickDrawMode(true);
      return;
    }
    if (qpGeomKind === "Polygon" && qpDrawVertices.length < 3) {
      setQuickDrawMode(true);
      return;
    }

    // In-place update when editing an existing local draft feature (Point / LineString / Polygon)
    if (editingLocalPointId) {
      const layer = layers[activeLayerIdx];
      const pt = layer?.points.find((p) => p.pointId === editingLocalPointId);
      if (layer && pt) {
        const nextGeom: PointGeometry =
          qpGeomKind === "Point"
            ? { kind: "Point", coord: { ...(qpDrawVertices[0] ?? draftCoord) } }
            : qpGeomKind === "LineString"
              ? {
                  kind: "LineString",
                  vertices: qpDrawVertices.map((v) => ({ ...v })),
                  directed: Boolean(qpDirectedEl?.checked),
                }
              : { kind: "Polygon", outer: qpDrawVertices.map((v) => ({ ...v })) };
        const nextVocab = Number(qpVocabEl?.value || pt.vocabCode);
        const parsedTags = (qpTagsEl?.value ?? "")
          .split(",")
          .map((t) => t.trim().replace(/^#/, ""))
          .filter(Boolean);
        pt.geometry = nextGeom;
        pt.vocabCode = nextVocab;
        pt.categoryLabel = VOCAB_LABELS[nextVocab] ?? pt.categoryLabel;
        pt.bodyText = qpBodyEl?.value.trim() || pt.bodyText;
        pt.tags = Array.from(new Set([...parsedTags, "offline-preview"]));
        editingLocalPointId = null;
        await persistWorkspace();
        rebuildLayerDropdown();
        refreshLayerView();
        map.setSelectedPoint(pt.pointId);
        renderInspector(pt);
        if (quickPinModalEl) quickPinModalEl.style.display = "none";
        showMapActionToast({
          live: false,
          text: `✓ Updated local ${pt.geometry.kind} in "${layer.name}"`,
        });
      }
      return;
    }

    const choice = qpTargetSelectEl?.value ?? "__new__";
    const pinCoord: Coord = { ...(qpDrawVertices[0] ?? draftCoord) };
    let qpSkipFeatureConfirm = false;
    if (btnQpPublishEl) btnQpPublishEl.disabled = true;

    try {
      if (choice === "__new__") {
        const layerTitle = qpNewLayerNameEl?.value.trim() || "New GeoLattice Map";
        const tierNum = (Number(qpNewLayerTierEl?.value ?? "2") as 0 | 1 | 2 | 3);
        const defaultArea = tierNum === 0 ? 1_000_000 : tierNum === 1 ? 50_000 : tierNum === 2 ? 500 : 25;
        const wantPublic = qpNewLayerMode === "public" && Boolean(freenetWs?.delegateReady);
        if (qpStatusEl) qpStatusEl.textContent = `Creating "${layerTitle}" (solving genesis PoW)…`;
        const created = await createNewLayer(
          {
            name: layerTitle,
            description: "",
            topic: "Civic",
            weightClass: "Light",
            ldiTier: tierNum,
            areaKm2: defaultArea,
            center: pinCoord,
            nowTs: liveNowTs(),
          },
          wasm,
          (checked) => {
            if (qpStatusEl) qpStatusEl.textContent = `Creating "${layerTitle}" · ${checked} hashes…`;
          }
        );
        layers.push(created.layer);
        activeLayerIdx = layers.length - 1;
        await persistWorkspace();
        rebuildLayerDropdown();
        if (wantPublic) {
          if (qpStatusEl) qpStatusEl.textContent = `Publishing "${layerTitle}" to Freenet P2P…`;
          const ok = await publishLayerToFreenetNow(created.layer, (msg) => {
            if (qpStatusEl) qpStatusEl.textContent = msg;
          });
          if (!ok) {
            if (qpStatusEl) qpStatusEl.textContent = `Layer publish failed: ${freenetSyncStatus.textContent}`;
            return;
          }
          qpSkipFeatureConfirm = true;
        }
      } else if (choice === "__publish_active__") {
        const active = layers[activeLayerIdx];
        if (!active) {
          if (qpStatusEl) qpStatusEl.textContent = "No active layer to publish.";
          return;
        }
        if (freenetWs?.delegateReady && !active.freenetLayerContractId) {
          if (qpStatusEl) qpStatusEl.textContent = `Publishing "${active.name}" to Freenet P2P…`;
          const ok = await publishLayerToFreenetNow(active, (msg) => {
            if (qpStatusEl) qpStatusEl.textContent = msg;
          });
          if (!ok) {
            if (qpStatusEl) qpStatusEl.textContent = `Layer publish failed: ${freenetSyncStatus.textContent}`;
            return;
          }
          qpSkipFeatureConfirm = true;
        }
      } else if (choice !== "__local__") {
        const pickedIdx = layers.findIndex((l) => l.layerId === choice);
        if (pickedIdx >= 0) {
          activeLayerIdx = pickedIdx;
          rebuildLayerDropdown();
        }
      }

      if (!layers[activeLayerIdx]) {
        if (qpStatusEl) qpStatusEl.textContent = "Create or select a layer first.";
        return;
      }

      setDraftCoord(pinCoord);
      draftGeomKind = qpGeomKind;
      draftVertices = qpGeomKind === "Point" ? [] : qpDrawVertices.map((v) => ({ ...v }));
      draftDirected = Boolean(qpDirectedEl?.checked);
      updateDraftGeometryUi();
      if (qpVocabEl) newPointVocabEl.value = qpVocabEl.value;
      newTextEl.value = qpBodyEl?.value.trim() || "Field observation";
      if (qpTagsEl) newPointTagsEl.value = qpTagsEl.value.trim();
      if (qpFileEl?.files && qpFileEl.files.length > 0 && typeof DataTransfer !== "undefined") {
        try {
          const dt = new DataTransfer();
          dt.items.add(qpFileEl.files[0]);
          newPointMediaEl.files = dt.files;
        } catch {
          // fallback if DataTransfer assignment unsupported
        }
      }
      if (qpStatusEl) {
        qpStatusEl.textContent = layers[activeLayerIdx]?.freenetLayerContractId
          ? `Signing & publishing ${qpGeomKind} to Freenet…`
          : `Signing local draft ${qpGeomKind}…`;
      }
      const addedOk = await handleAddPoint(qpSkipFeatureConfirm);
      if (addedOk) {
        if (quickPinModalEl) quickPinModalEl.style.display = "none";
      } else if (qpStatusEl) {
        qpStatusEl.textContent = powStatusEl.textContent || "Could not add feature — check inputs and try again.";
      }
    } catch (err) {
      if (qpStatusEl) qpStatusEl.textContent = `Error: ${(err as Error).message}`;
    } finally {
      if (btnQpPublishEl) btnQpPublishEl.disabled = false;
    }
  });

  function renderLayerRecommendedPackBanner(layer: CivicLayer): void {
    if (!layerPackBannerEl || !layerPackBannerTextEl) return;
    const cid = layer.recommendedTierCPackCid;
    if (!cid || tierCPacks.hasManifestContractId(cid)) {
      layerPackBannerEl.style.display = "none";
      return;
    }
    layerPackBannerTextEl.textContent = `🏙 Street map available for this layer: "${layer.recommendedTierCPackName ?? "City Streets"}" (Freenet P2P)`;
    layerPackBannerEl.style.display = "block";
  }

  btnLayerPackLoad?.addEventListener("click", async () => {
    const layer = layers[activeLayerIdx];
    const cid = layer?.recommendedTierCPackCid;
    if (!cid || !freenetWs?.connected) {
      vitalityStatus.textContent = "Connect to your Freenet node first to load the bundled city street pack.";
      return;
    }
    btnLayerPackLoad.disabled = true;
    try {
      const rec = await tierCPacks.subscribeFreenetPack(cid);
      await persistWorkspace();
      renderLayerRecommendedPackBanner(layer);
      vitalityStatus.textContent = `✓ Loaded "${rec.manifest.name}" city street pack from Freenet!`;
    } catch (err) {
      vitalityStatus.textContent = `Street pack load error: ${(err as Error).message}`;
    } finally {
      btnLayerPackLoad.disabled = false;
    }
  });

  function renderNearbyFeed(layer: CivicLayer, visiblePts: readonly CivicPoint[]): void {
    if (nearbyFeedSummaryEl) {
      nearbyFeedSummaryEl.textContent = `Nearby & Recent Activity (${visiblePts.length})`;
    }
    if (!nearbyFeedListEl || !nearbyFeedDetailsEl?.open) return;
    const origin = gpsState.reading?.rounded ?? {
      lat: map.getViewport().centerLat,
      lon: map.getViewport().centerLon,
    };
    const filtered = visiblePts.filter((pt) => {
      if (nearbyFeedFilter === "media") return pt.media.length > 0;
      if (nearbyFeedFilter === "verified") {
        return ((pt.countersigns ?? 0) + (pt.stillValidCount ?? 0)) > 0 && (pt.disputes ?? 0) === 0;
      }
      if (nearbyFeedFilter === "disputed") return (pt.disputes ?? 0) > 0;
      return true;
    });
    const decorated = filtered.map((pt) => {
      const c = geometryCentroid(pt.geometry);
      return { pt, coord: c, distM: haversineMeters(origin, c) };
    });
    if (nearbyFeedSort === "nearest") {
      decorated.sort((a, b) => a.distM - b.distM);
    } else {
      decorated.sort((a, b) => b.pt.createdTs - a.pt.createdTs);
    }
    const escF = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
    if (decorated.length === 0) {
      nearbyFeedListEl.innerHTML = `<div class="muted" style="font-size:11px;padding:4px;">No points match this filter in "${escF(layer.name)}".</div>`;
      return;
    }
    nearbyFeedListEl.innerHTML = decorated
      .slice(0, 40)
      .map(({ pt, distM }) => {
        const trustIcon =
          (pt.disputes ?? 0) > 0
            ? "⚠"
            : (pt.countersigns ?? 0) + (pt.stillValidCount ?? 0) > 0
              ? "✓"
              : "•";
        const mediaIcon = pt.media.length > 0 ? " 📷" : "";
        const dateStr = new Date(pt.createdTs * 1000).toISOString().slice(0, 10);
        const snippet = pt.bodyText.replace(/\s+/g, " ").trim().slice(0, 68) || pt.categoryLabel;
        return `<button type="button" class="nearby-feed-item" data-feed-pid="${escF(pt.pointId)}">
          <div class="nearby-feed-head">
            <strong>${trustIcon} ${escF(pt.categoryLabel)}${mediaIcon}</strong>
            <span class="mono" style="color:#7dd3fc;">${formatDistance(distM)} · ${dateStr}</span>
          </div>
          <div class="nearby-feed-sub">${escF(snippet)}</div>
        </button>`;
      })
      .join("");
    nearbyFeedListEl.querySelectorAll<HTMLButtonElement>("button[data-feed-pid]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const pid = btn.dataset.feedPid;
        const pt = visiblePts.find((p) => p.pointId === pid);
        if (!pt) return;
        const c = geometryCentroid(pt.geometry);
        map.setViewport({ centerLat: c.lat, centerLon: c.lon, zoom: Math.max(map.getViewport().zoom, 13.5) });
        map.setSelectedPoint(pt.pointId);
        renderInspector(pt);
        if (window.innerWidth <= 860) setSheetOpen(true);
      });
    });
  }

  nearbyFeedDetailsEl?.addEventListener("toggle", () => {
    if (nearbyFeedDetailsEl.open) refreshLayerView();
  });
  feedSortEl?.addEventListener("change", () => {
    nearbyFeedSort = feedSortEl.value === "recent" ? "recent" : "nearest";
    refreshLayerView();
  });
  feedFilterChipsEl?.querySelectorAll<HTMLButtonElement>("button[data-feed-filter]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const f = btn.dataset.feedFilter;
      nearbyFeedFilter =
        f === "media" || f === "verified" || f === "disputed" ? f : "all";
      feedFilterChipsEl.querySelectorAll("button").forEach((b) => b.classList.toggle("active", b === btn));
      refreshLayerView();
    });
  });

  const shellEl = app.querySelector(".shell") as HTMLElement | null;
  function syncBottomHudOffset(): void {
    if (!tmFooterEl) return;
    const collapsed = tmFooterEl.classList.contains("tm-collapsed");
    shellEl?.classList.toggle("tm-collapsed-shell", collapsed);
    const rect = tmFooterEl.getBoundingClientRect();
    const bottomMargin = window.innerWidth <= 860 ? 16 : 18;
    if (rect.height > 0) {
      map.setBottomHudOffsetPx(Math.round(rect.height + bottomMargin));
    }
  }

  btnTmCollapse?.addEventListener("click", () => {
    if (!tmFooterEl) return;
    const collapsed = tmFooterEl.classList.toggle("tm-collapsed");
    btnTmCollapse.setAttribute("aria-expanded", collapsed ? "false" : "true");
    btnTmCollapse.title = collapsed ? "Expand Time Machine slider" : "Collapse Time Machine slider";
    syncBottomHudOffset();
  });
  window.addEventListener("resize", () => syncBottomHudOffset());
  window.requestAnimationFrame(() => syncBottomHudOffset());

  function jumpToOfflinePlace(place: OfflinePlaceResult): void {
    userHasMovedMap = true;
    if (place.kind === "layer" && place.layerId) {
      const idx = layers.findIndex((l) => l.layerId === place.layerId);
      if (idx >= 0) {
        switchToLayer(idx);
        if (placeSearchInput) placeSearchInput.value = place.label.replace(/^🗂\s*/, "");
        if (placeSearchResultsEl) placeSearchResultsEl.style.display = "none";
        vitalityStatus.textContent = `Switched to layer "${layers[idx].name}".`;
        if (window.innerWidth <= 860) setSheetOpen(false);
        return;
      }
    }
    if (place.kind === "point" && place.layerId && place.pointId) {
      const idx = layers.findIndex((l) => l.layerId === place.layerId);
      if (idx >= 0) {
        if (idx !== activeLayerIdx) switchToLayer(idx);
        const pt = layers[idx].points.find((p) => p.pointId === place.pointId);
        if (pt) {
          map.setViewport({ centerLat: place.lat, centerLon: place.lon, zoom: place.zoom });
          map.setSelectedPoint(pt.pointId);
          renderInspector(pt);
          if (placeSearchInput) placeSearchInput.value = place.label.replace(/^📌\s*/, "");
          if (placeSearchResultsEl) placeSearchResultsEl.style.display = "none";
          vitalityStatus.textContent = `Found point in "${layers[idx].name}".`;
          if (window.innerWidth <= 860) setSheetOpen(true);
          return;
        }
      }
    }
    map.setViewport({ centerLat: place.lat, centerLon: place.lon, zoom: place.zoom });
    setDraftCoord({ lat: place.lat, lon: place.lon });
    if (placeSearchInput) placeSearchInput.value = place.label;
    if (placeSearchResultsEl) placeSearchResultsEl.style.display = "none";
    vitalityStatus.textContent = `Jumped offline to ${place.label} (${place.lat.toFixed(4)}, ${place.lon.toFixed(4)})`;
    if (window.innerWidth <= 860) setSheetOpen(false);
  }

  function runUnifiedSearch(raw: string, limit = 12): OfflinePlaceResult[] {
    const activeId = layers[activeLayerIdx]?.layerId ?? null;
    const idPk = freenetWs?.identityPublicKeyHex ?? null;
    const medianDeboost = computeNetworkMedianDeboost(layers, explorerGovPrefs.btcAnchoredOnly);
    const searchableLayers = layers.filter((l) => {
      if (hiddenLayerIds.has(l.layerId)) return false;
      if (l.layerId === activeId || isLayerFavorite(l) || (idPk && l.ownerPk === idPk)) return true;
      if (!explorerGovPrefs.showNsfw && sanitizeContentRating(l.contentRating) === "NSFW") return false;
      if (!explorerGovPrefs.showDeboosted) {
        const st = evaluatePowSignalStatus(l, {
          networkMedianDeboost: medianDeboost,
          btcAnchoredOnly: explorerGovPrefs.btcAnchoredOnly,
        });
        if (st === "Deboosted") return false;
      }
      return true;
    });
    const pointHits = searchPointsAcrossLayers(
      raw,
      searchableLayers,
      hiddenLayerIds,
      activeId,
      Math.min(5, limit)
    );
    const layerHits = searchLayersByQuery(raw, searchableLayers, hiddenLayerIds, Math.min(3, limit));
    const placeHits = searchOfflinePlaces(
      raw,
      map.getWorldMap(),
      limit,
      basemapTiles.getGlobalSearchEntries(),
      basemapTiles.getLoadedTiles()
    );
    if (placeHits[0]?.kind === "coord") return placeHits.slice(0, limit);
    return [...pointHits, ...layerHits, ...placeHits].slice(0, limit);
  }

  function renderPlaceSearchSuggestions(raw: string): void {
    if (!placeSearchResultsEl) return;
    if (raw.trim().length >= 2 && basemapTiles.getGlobalSearchState() === "idle") {
      void basemapTiles.ensureGlobalSearchIndexLoaded();
    }
    lastPlaceResults = runUnifiedSearch(raw, 12);
    if (lastPlaceResults.length === 0) {
      if (raw.trim().length >= 2 && basemapTiles.getGlobalSearchState() === "loading") {
        placeSearchResultsEl.innerHTML = `<div class="place-search-item"><span class="mono">Loading 73k global towns index from Freenet…</span></div>`;
        placeSearchResultsEl.style.display = "block";
        return;
      }
      placeSearchResultsEl.style.display = "none";
      placeSearchResultsEl.innerHTML = "";
      return;
    }
    const escP = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
    const loadingHint =
      basemapTiles.getGlobalSearchState() === "loading"
        ? `<div class="place-search-item" style="pointer-events:none;opacity:0.75;"><span class="mono">Loading full 73k global towns index from Freenet…</span></div>`
        : "";
    const groupOf = (k: OfflinePlaceResult["kind"]): string =>
      k === "point" ? "Points" : k === "layer" ? "Layers" : "Places & Coordinates";
    let prevGroup = "";
    const distinctGroups = new Set(lastPlaceResults.map((r) => groupOf(r.kind))).size;
    placeSearchResultsEl.innerHTML =
      lastPlaceResults
        .map((r, i) => {
          const g = groupOf(r.kind);
          const hdr =
            distinctGroups > 1 && g !== prevGroup
              ? `<div class="search-group-hdr">${g}</div>`
              : "";
          prevGroup = g;
          return `${hdr}<button type="button" class="place-search-item" data-place-idx="${i}">
          <strong>${escP(r.label)}</strong>
          <span class="mono">${escP(r.subtitle)}</span>
        </button>`;
        })
        .join("") + loadingHint;
    placeSearchResultsEl.style.display = "block";
    placeSearchResultsEl.querySelectorAll<HTMLButtonElement>("button[data-place-idx]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const idx = Number(btn.dataset.placeIdx ?? "-1");
        if (lastPlaceResults[idx]) jumpToOfflinePlace(lastPlaceResults[idx]);
      });
    });
  }

  let placeSearchDebounceTimer: number | null = null;
  placeSearchInput?.addEventListener("input", () => {
    if (placeSearchDebounceTimer !== null) window.clearTimeout(placeSearchDebounceTimer);
    placeSearchDebounceTimer = window.setTimeout(() => {
      placeSearchDebounceTimer = null;
      renderPlaceSearchSuggestions(placeSearchInput.value);
    }, 120);
  });
  placeSearchInput?.addEventListener("keydown", (ev) => {
    if (ev.key === "Enter") {
      ev.preventDefault();
      const results = runUnifiedSearch(placeSearchInput.value, 1);
      if (results[0]) jumpToOfflinePlace(results[0]);
    } else if (ev.key === "Escape" && placeSearchResultsEl) {
      placeSearchResultsEl.style.display = "none";
    }
  });
  document.getElementById("btn-place-search-go")?.addEventListener("click", () => {
    if (!placeSearchInput) return;
    const results = runUnifiedSearch(placeSearchInput.value, 1);
    if (results[0]) {
      jumpToOfflinePlace(results[0]);
    } else {
      vitalityStatus.textContent = `No place, point, or coordinate matched "${placeSearchInput.value.trim()}".`;
    }
  });
  document.addEventListener("click", (ev) => {
    const t = ev.target as HTMLElement | null;
    if (placeSearchResultsEl && !t?.closest(".place-search-wrap")) {
      placeSearchResultsEl.style.display = "none";
    }
    if (mapContextMenuEl && mapContextMenuEl.style.display !== "none" && !t?.closest("#map-context-menu")) {
      mapContextMenuEl.style.display = "none";
    }
  });

  // Map Filters (Category / Provenance / #tag / Media only)
  const filterVocabEl = document.getElementById("filter-vocab") as HTMLSelectElement | null;
  const filterProvEl = document.getElementById("filter-provenance") as HTMLSelectElement | null;
  const filterTagEl = document.getElementById("filter-tag") as HTMLInputElement | null;
  const btnFilterMediaOnly = document.getElementById("btn-filter-media-only") as HTMLButtonElement | null;
  filterVocabEl?.addEventListener("change", () => {
    mapFilter.vocabCode = filterVocabEl.value === "all" ? "all" : Number(filterVocabEl.value);
    refreshLayerView();
  });
  filterProvEl?.addEventListener("change", () => {
    mapFilter.provenance = filterProvEl.value === "all" ? "all" : Number(filterProvEl.value);
    refreshLayerView();
  });
  filterTagEl?.addEventListener("input", () => {
    mapFilter.tagQuery = filterTagEl.value;
    refreshLayerView();
  });
  btnFilterMediaOnly?.addEventListener("click", () => {
    mapFilter.mediaOnly = !mapFilter.mediaOnly;
    btnFilterMediaOnly.classList.toggle("primary", mapFilter.mediaOnly);
    refreshLayerView();
  });
  document.getElementById("btn-filter-reset")?.addEventListener("click", () => {
    mapFilter = createDefaultMapFilter();
    if (filterVocabEl) filterVocabEl.value = "all";
    if (filterProvEl) filterProvEl.value = "all";
    if (filterTagEl) filterTagEl.value = "";
    btnFilterMediaOnly?.classList.remove("primary");
    refreshLayerView();
  });

  // GeoJSON Export + GeoJSON / GPX Import
  document.getElementById("btn-export-geojson")?.addEventListener("click", () => {
    const layer = layers[activeLayerIdx];
    if (!layer) return;
    const snap = evaluateTimeMachine(layer, cutoffTs, applyModFilter);
    const pts = filterVisiblePoints(snap.visiblePoints, mapFilter);
    const geojson = exportLayerToGeoJson(layer, pts);
    const blob = new Blob([geojson], { type: "application/geo+json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${layer.name.toLowerCase().replace(/[^a-z0-9]+/g, "-").slice(0, 48) || "geolattice-layer"}.geojson`;
    a.style.display = "none";
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 10_000);
    vitalityStatus.textContent = `Exported ${pts.length} feature(s) as standard RFC 7946 GeoJSON.`;
  });

  const downloadGeoFile = (content: string, mime: string, ext: string, label: string): void => {
    const layer = layers[activeLayerIdx];
    if (!layer) return;
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${layer.name.toLowerCase().replace(/[^a-z0-9]+/g, "-").slice(0, 48) || "geolattice-layer"}.${ext}`;
    a.style.display = "none";
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 10_000);
    vitalityStatus.textContent = label;
  };
  document.getElementById("btn-export-kml")?.addEventListener("click", () => {
    const layer = layers[activeLayerIdx];
    if (!layer) return;
    const snap = evaluateTimeMachine(layer, cutoffTs, applyModFilter);
    const pts = filterVisiblePoints(snap.visiblePoints, mapFilter);
    downloadGeoFile(
      exportLayerToKml(layer, pts),
      "application/vnd.google-earth.kml+xml",
      "kml",
      `Exported ${pts.length} feature(s) as KML 2.2 (Google My Maps / Google Earth / Organic Maps).`
    );
  });
  document.getElementById("btn-export-gpx")?.addEventListener("click", () => {
    const layer = layers[activeLayerIdx];
    if (!layer) return;
    const snap = evaluateTimeMachine(layer, cutoffTs, applyModFilter);
    const pts = filterVisiblePoints(snap.visiblePoints, mapFilter);
    downloadGeoFile(
      exportLayerToGpx(layer, pts),
      "application/gpx+xml",
      "gpx",
      `Exported ${pts.length} feature(s) as GPX 1.1 (OsmAnd / Organic Maps / Garmin).`
    );
  });

  document.getElementById("cross-layer-select")?.addEventListener("change", (ev) => {
    const val = (ev.currentTarget as HTMLSelectElement).value;
    crossedLayerId = val || null;
    refreshLayerView();
  });
  document.getElementById("cross-radius-select")?.addEventListener("change", (ev) => {
    crossRadiusMeters = Number((ev.currentTarget as HTMLSelectElement).value) || 500;
    refreshLayerView();
  });
  document.getElementById("overlay-layer-add-select")?.addEventListener("change", (ev) => {
    const sel = ev.currentTarget as HTMLSelectElement;
    const lid = sel.value;
    if (lid && !overlayLayerIds.includes(lid) && overlayLayerIds.length < 3) {
      overlayLayerIds = [...overlayLayerIds, lid];
      schedulePersistWorkspace();
      refreshLayerView();
    }
    sel.value = "";
  });
  document.getElementById("btn-overlay-clear-all")?.addEventListener("click", () => {
    overlayLayerIds = [];
    schedulePersistWorkspace();
    refreshLayerView();
  });
  document.getElementById("btn-cross-share")?.addEventListener("click", () => {
    const layer = layers[activeLayerIdx];
    if (layer) openShareModal(layer);
  });
  document.getElementById("btn-cross-clear")?.addEventListener("click", () => {
    crossedLayerId = null;
    refreshLayerView();
    syncAddressBarToCurrentView();
  });
  document.getElementById("btn-tm-compare")?.addEventListener("click", () => {
    if (compareBaseTs === null) {
      compareBaseTs = cutoffTs;
      vitalityStatus.textContent = `Temporal Diff active: Date A locked to ${new Date(compareBaseTs * 1000).toISOString().slice(0, 10)}. Drag Time Machine slider to Date B!`;
    } else {
      compareBaseTs = null;
      vitalityStatus.textContent = "Temporal Diff comparison cleared.";
    }
    refreshLayerView();
  });
  // Multi-Feature Batch Import Wizard (#3 — KML / GeoJSON / GPX with progressive PoW & Freenet publish)
  const batchModal = document.getElementById("batch-import-modal") as HTMLElement | null;
  const batchSummaryEl = document.getElementById("batch-import-summary") as HTMLElement | null;
  const batchListEl = document.getElementById("batch-import-list") as HTMLElement | null;
  const batchVocabEl = document.getElementById("batch-import-vocab") as HTMLSelectElement | null;
  const batchProvEl = document.getElementById("batch-import-provenance") as HTMLSelectElement | null;
  const batchCountEl = document.getElementById("batch-selected-count") as HTMLElement | null;
  const batchProgWrap = document.getElementById("batch-import-progress-wrap") as HTMLElement | null;
  const batchProgBar = document.getElementById("batch-import-progress-bar") as HTMLElement | null;
  const batchProgText = document.getElementById("batch-import-progress-text") as HTMLElement | null;
  const btnBatchStart = document.getElementById("btn-batch-import-start") as HTMLButtonElement | null;
  const btnBatchCancel = document.getElementById("btn-batch-import-cancel") as HTMLButtonElement | null;
  let pendingBatchFeatures: ImportedGeoFeature[] = [];
  let pendingBatchFmt = "GeoJSON";
  let batchImportRunning = false;
  let batchImportAborted = false;

  function updateBatchSelectedCount(): void {
    if (!batchListEl || !batchCountEl) return;
    const boxes = Array.from(batchListEl.querySelectorAll<HTMLInputElement>("input[data-batch-idx]"));
    const checked = boxes.filter((b) => b.checked).length;
    batchCountEl.textContent = `${checked}/${boxes.length} selected`;
    if (btnBatchStart && !batchImportRunning) {
      btnBatchStart.disabled = checked === 0;
      const layer = layers[activeLayerIdx];
      const liveMode = Boolean(freenetWs?.delegateReady && layer?.freenetLayerContractId);
      btnBatchStart.textContent = liveMode
        ? `Publish Selected (${checked}) LIVE on Freenet`
        : `Import Selected (${checked}) to Layer`;
    }
  }

  function openBatchImportWizard(features: ImportedGeoFeature[], fileName: string, fmt: string): void {
    if (!batchModal || !batchListEl || !batchSummaryEl) return;
    const capped = features.slice(0, 200);
    pendingBatchFeatures = capped;
    pendingBatchFmt = fmt;
    batchImportRunning = false;
    batchImportAborted = false;
    if (batchProgWrap) batchProgWrap.style.display = "none";
    if (btnBatchCancel) btnBatchCancel.style.display = "none";
    const layer = layers[activeLayerIdx];
    const liveMode = Boolean(freenetWs?.delegateReady && layer?.freenetLayerContractId);
    batchSummaryEl.textContent = `${fileName} (${fmt}) · ${capped.length}${features.length > 200 ? ` of ${features.length}` : ""} feature(s) → "${layer?.name ?? "Active Layer"}" (${liveMode ? "LIVE Freenet PoW publish" : "Local layer import"})`;
    const escB = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
    batchListEl.innerHTML = capped
      .map((f, i) => {
        const c = geometryCentroid(f.geometry);
        const kindTag =
          f.geometry.kind === "Point"
            ? "Point"
            : f.geometry.kind === "LineString"
              ? `Line (${f.geometry.vertices.length}v)`
              : `Polygon (${f.geometry.outer.length}v)`;
        const title = f.name || f.description || `Feature #${i + 1}`;
        return `<label class="batch-import-row">
          <input type="checkbox" data-batch-idx="${i}" checked style="margin-top:2px;" />
          <div style="min-width:0;flex:1;">
            <div style="font-weight:600;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${escB(title)}</div>
            <div class="mono">${escB(kindTag)} · ${c.lat.toFixed(4)}, ${c.lon.toFixed(4)}${f.tags.length ? ` · #${escB(f.tags.slice(0, 2).join(" #"))}` : ""}</div>
          </div>
        </label>`;
      })
      .join("");
    batchListEl.querySelectorAll<HTMLInputElement>("input[data-batch-idx]").forEach((cb) => {
      cb.addEventListener("change", updateBatchSelectedCount);
    });
    updateBatchSelectedCount();
    batchModal.style.display = "flex";
  }

  document.getElementById("btn-batch-import-close")?.addEventListener("click", () => {
    if (batchImportRunning) batchImportAborted = true;
    if (batchModal) batchModal.style.display = "none";
  });
  batchModal?.addEventListener("click", (ev) => {
    if (ev.target === batchModal && !batchImportRunning) batchModal.style.display = "none";
  });
  document.getElementById("btn-batch-select-all")?.addEventListener("click", () => {
    batchListEl?.querySelectorAll<HTMLInputElement>("input[data-batch-idx]").forEach((cb) => {
      cb.checked = true;
    });
    updateBatchSelectedCount();
  });
  document.getElementById("btn-batch-select-none")?.addEventListener("click", () => {
    batchListEl?.querySelectorAll<HTMLInputElement>("input[data-batch-idx]").forEach((cb) => {
      cb.checked = false;
    });
    updateBatchSelectedCount();
  });
  btnBatchCancel?.addEventListener("click", () => {
    batchImportAborted = true;
    if (batchProgText) batchProgText.textContent = "Stopping after current feature…";
  });
  btnBatchStart?.addEventListener("click", async () => {
    if (batchImportRunning || !batchListEl) return;
    const layer = layers[activeLayerIdx];
    if (!layer) return;
    const selectedIndices = Array.from(batchListEl.querySelectorAll<HTMLInputElement>("input[data-batch-idx]"))
      .filter((cb) => cb.checked)
      .map((cb) => Number(cb.dataset.batchIdx));
    if (selectedIndices.length === 0) return;

    const livePublish = Boolean(freenetWs?.delegateReady && layer.freenetLayerContractId);
    if (livePublish) {
      const okBatch = await openAppConfirm({
        title: `📦 Publish ${selectedIndices.length} Feature(s) to Freenet P2P?`,
        message: "Each selected feature will be signed with PoW and published publicly onto this live Freenet layer.",
        details: [
          { label: "Layer", value: `${layer.name} (${layer.weightClass})` },
          { label: "Features", value: `${selectedIndices.length} selected from ${pendingBatchFmt}` },
          { label: "Signed by", value: shortSignerPk() },
        ],
        note: "Public & permanent on Freenet P2P: once distributed, published features cannot be centrally erased (you can stop mid-way or hide items via ModFilter).",
        confirmLabel: `Publish ${selectedIndices.length} Feature(s)`,
      });
      if (!okBatch) {
        if (batchProgText) batchProgText.textContent = "Batch publish cancelled.";
        return;
      }
    }

    batchImportRunning = true;
    batchImportAborted = false;
    btnBatchStart.disabled = true;
    if (btnBatchCancel) btnBatchCancel.style.display = "inline-flex";
    if (batchProgWrap) batchProgWrap.style.display = "block";

    const defaultVocab = Number(batchVocabEl?.value ?? "1") || 1;
    const defaultProv = Number(batchProvEl?.value ?? "1") as ProvenanceTier;
    const fmtTag = `${pendingBatchFmt.toLowerCase()}-import`;
    const importedCoords: Coord[] = [];
    let okCount = 0;
    let errCount = 0;

    for (let step = 0; step < selectedIndices.length; step++) {
      if (batchImportAborted) break;
      const feat = pendingBatchFeatures[selectedIndices[step]];
      if (!feat) continue;
      const pct = Math.round(((step + 1) / selectedIndices.length) * 100);
      if (batchProgBar) batchProgBar.style.width = `${pct}%`;
      if (batchProgText) {
        batchProgText.textContent = `${livePublish ? "Solving PoW & publishing LIVE" : "Importing"} ${step + 1}/${selectedIndices.length}: ${feat.name.slice(0, 36)}…`;
      }

      const c = geometryCentroid(feat.geometry);
      importedCoords.push(c);
      const bodyText = (feat.description || feat.name || `Imported feature #${step + 1}`).slice(0, 3200);
      const vocabCode = feat.vocabCode ?? defaultVocab;
      const tags = Array.from(new Set([...feat.tags, fmtTag])).slice(0, 12);

      try {
        if (livePublish && freenetWs) {
          const ts = liveNowTs();
          if (layer.weightClass === "Heavy") {
            const res = await freenetWs.publishHeavyPointAndTile(layer, {
              lat: c.lat,
              lon: c.lon,
              geometry: feat.geometry,
              createdTs: ts,
              vocabCode,
              provenance: defaultProv,
              bodyText,
              tags,
              dagParentsHex: [],
              isEvent: false,
            });
            const isNewShard = !layer.freenetTileIndices?.[res.shardKey];
            layer.freenetTileIndices = layer.freenetTileIndices ?? {};
            layer.freenetTileIndices[res.shardKey] = {
              contractId: res.tileContractId,
              keyHex: res.tileKeyHex,
              cell: res.pointCellU64,
              epoch: res.epoch,
              floorQ8: layer.pointPowFloorQ8,
              ownerPk: layer.ownerPk,
            };
            if (isNewShard || !layer.freenetShardManifestContractId) {
              try {
                const reg = await freenetWs.registerActiveShardInManifest(
                  layer,
                  res.pointCellU64,
                  res.epoch,
                  layer.pointPowFloorQ8,
                  layer.ownerPk
                );
                layer.freenetShardManifestContractId = reg.manifestContractId;
                layer.freenetShardManifestKeyHex = reg.manifestKeyHex;
              } catch {
                // non-fatal
              }
            }
            layer.points.push({
              pointId: res.pointIdHex,
              layerId: layer.layerId,
              authorPk: res.authorPkHex,
              authorLabel: `pk:${res.authorPkHex.slice(0, 8)}`,
              createdTs: ts,
              vocabCode,
              categoryLabel: VOCAB_LABELS[vocabCode] ?? "Imported Feature",
              provenance: defaultProv,
              isEvent: false,
              geometry: feat.geometry,
              bodyText,
              tags: Array.from(new Set([...tags, "freenet-p2p", "heavy"])),
              dagParents: [],
              countersigns: 0,
              disputes: 0,
              media: [],
              freenetBucketContractId: res.tileContractId,
              freenetPointHeavyContractId: res.pointHeavyContractId,
              freenetPointHeavyKeyHex: res.pointHeavyKeyHex,
              headerCborHex: res.headerCborHex,
              heavyBodyLoaded: true,
              revisions: [],
            });
          } else {
            const res = await freenetWs.publishPointToBucket(layer, {
              lat: c.lat,
              lon: c.lon,
              geometry: feat.geometry,
              createdTs: ts,
              vocabCode,
              provenance: defaultProv,
              bodyText,
              tags,
              dagParentsHex: [],
            });
            const isNewShard = !layer.freenetBuckets?.[res.shardKey];
            layer.freenetBuckets = layer.freenetBuckets ?? {};
            layer.freenetBuckets[res.shardKey] = {
              contractId: res.bucketContractId,
              keyHex: res.bucketKeyHex,
              cell: res.pointCellU64,
              epoch: res.epoch,
              floorQ8: layer.pointPowFloorQ8,
              ownerPk: layer.ownerPk,
            };
            layer.freenetBucketContractId = res.bucketContractId;
            layer.freenetBucketKeyHex = res.bucketKeyHex;
            if (isNewShard || !layer.freenetShardManifestContractId) {
              try {
                const reg = await freenetWs.registerActiveShardInManifest(
                  layer,
                  res.pointCellU64,
                  res.epoch,
                  layer.pointPowFloorQ8,
                  layer.ownerPk
                );
                layer.freenetShardManifestContractId = reg.manifestContractId;
                layer.freenetShardManifestKeyHex = reg.manifestKeyHex;
              } catch {
                // non-fatal
              }
            }
            layer.points.push({
              pointId: res.pointIdHex,
              layerId: layer.layerId,
              authorPk: res.authorPkHex,
              authorLabel: `pk:${res.authorPkHex.slice(0, 8)}`,
              createdTs: ts,
              vocabCode,
              categoryLabel: VOCAB_LABELS[vocabCode] ?? "Imported Feature",
              provenance: defaultProv,
              isEvent: false,
              geometry: feat.geometry,
              bodyText,
              tags: Array.from(new Set([...tags, "freenet-p2p"])),
              dagParents: [],
              countersigns: 0,
              disputes: 0,
              media: [],
              freenetBucketContractId: res.bucketContractId,
            });
          }
        } else {
          const ts = liveNowTs();
          const pid = wasm
            ? wasm.blake3Hex(bytesToHex(new TextEncoder().encode(`batch:${layer.layerId}:${ts}:${step}:${feat.name}`)))
            : `batch-${ts}-${step}`;
          layer.points.push({
            pointId: pid,
            layerId: layer.layerId,
            authorPk: freenetWs?.identityPublicKeyHex ?? layer.ownerPk,
            authorLabel: "imported",
            createdTs: ts,
            vocabCode,
            categoryLabel: VOCAB_LABELS[vocabCode] ?? "Imported Feature",
            provenance: defaultProv,
            isEvent: false,
            geometry: feat.geometry,
            bodyText,
            tags,
            dagParents: [],
            countersigns: 0,
            disputes: 0,
            media: [],
          });
        }
        okCount++;
      } catch {
        errCount++;
      }
      await new Promise((r) => setTimeout(r, 0));
    }

    batchImportRunning = false;
    if (btnBatchCancel) btnBatchCancel.style.display = "none";
    btnBatchStart.disabled = false;
    syncTimeMachineRangeForLayer(layer);
    void persistWorkspace();
    rebuildLayerDropdown();
    refreshLayerView();
    if (importedCoords.length > 0) map.fitBounds(importedCoords, importedCoords[0], 12.0);
    const doneMsg = `Batch import finished: ${okCount} ${livePublish ? "published LIVE" : "imported"}${errCount > 0 ? `, ${errCount} skipped` : ""}${batchImportAborted ? " (stopped early)" : ""}.`;
    if (batchProgText) batchProgText.textContent = doneMsg;
    vitalityStatus.textContent = doneMsg;
    if (!batchImportAborted && errCount === 0 && batchModal) {
      window.setTimeout(() => {
        if (batchModal) batchModal.style.display = "none";
      }, 650);
    }
  });

  const importGeoFileInput = document.getElementById("import-geo-file") as HTMLInputElement | null;
  document.getElementById("btn-import-geo")?.addEventListener("click", () => {
    importGeoFileInput?.click();
  });
  importGeoFileInput?.addEventListener("change", async () => {
    const file = importGeoFileInput.files?.[0];
    if (!file) return;
    const layer = layers[activeLayerIdx];
    if (!layer) return;
    try {
      const text = await file.text();
      const lower = file.name.toLowerCase();
      const isKml = lower.endsWith(".kml") || text.includes("<kml") || text.includes("<Placemark");
      const isGpx = !isKml && (lower.endsWith(".gpx") || text.includes("<gpx"));
      const imported = isKml
        ? parseKmlToFeatures(text)
        : isGpx
          ? parseGpxToFeatures(text)
          : parseGeoJsonToFeatures(text);
      if (imported.length === 0) {
        vitalityStatus.textContent = `No valid Point, LineString, or Polygon features found in ${file.name}.`;
        return;
      }
      const fmt = isKml ? "KML" : isGpx ? "GPX" : "GeoJSON";
      if (imported.length >= 2) {
        openBatchImportWizard(imported, file.name, fmt);
        vitalityStatus.textContent = `Opened Batch Import Wizard for ${imported.length} ${fmt} feature(s) from ${file.name}.`;
        return;
      }
      const first = imported[0];
      const firstCenter = geometryCentroid(first.geometry);
      setDraftCoord(firstCenter);
      newTextEl.value = first.description || first.name;
      if (first.tags.length > 0) newPointTagsEl.value = first.tags.join(", ");
      if (first.geometry.kind === "Point") {
        draftGeomKind = "Point";
        draftVertices = [];
      } else if (first.geometry.kind === "LineString") {
        draftGeomKind = "LineString";
        draftVertices = [...first.geometry.vertices];
        draftDirected = Boolean(first.geometry.directed);
        draftDirectedEl.checked = draftDirected;
      } else {
        draftGeomKind = "Polygon";
        draftVertices = [...first.geometry.outer];
      }
      updateDraftGeometryUi();
      const allCoords: Coord[] =
        first.geometry.kind === "Point"
          ? [first.geometry.coord]
          : first.geometry.kind === "LineString"
            ? first.geometry.vertices
            : first.geometry.outer;
      map.fitBounds(allCoords, firstCenter, 12.0);
      const summaryMsg = `Loaded ${fmt} ${first.geometry.kind} ("${first.name}") into Composer — review on map & click Sign & Add to publish LIVE!`;
      vitalityStatus.textContent = summaryMsg;
      powStatusEl.textContent = summaryMsg;
    } catch (err) {
      vitalityStatus.textContent = `Geo import error: ${(err as Error).message}`;
    } finally {
      importGeoFileInput.value = "";
    }
  });

  function fitActiveLayerViewport(): void {
    const layer = layers[activeLayerIdx];
    if (!layer) return;
    const coords: Coord[] = [];
    for (const p of layer.points) {
      coords.push(geometryCentroid(p.geometry));
    }
    if (coords.length === 0 && wasm) {
      for (const s of Object.values(layer.freenetBuckets ?? {})) {
        if (!s.cell) continue;
        try {
          coords.push(wasm.decodePointCellCenter(s.cell));
        } catch {
          // ignore
        }
      }
      for (const s of Object.values(layer.freenetTileIndices ?? {})) {
        if (!s.cell) continue;
        try {
          coords.push(wasm.decodePointCellCenter(s.cell));
        } catch {
          // ignore
        }
      }
    }
    map.fitBounds(coords, layer.center, layer.defaultZoom ?? 10.5);
  }

  document.getElementById("btn-share-active-layer")?.addEventListener("click", () => {
    const layer = layers[activeLayerIdx];
    if (layer) openShareModal(layer);
  });
  btnShareLastPoint.addEventListener("click", () => {
    if (!lastPublishedShareCtx) return;
    const layer = layers.find((l) => l.layerId === lastPublishedShareCtx!.layerId);
    const pt = layer?.points.find((p) => p.pointId === lastPublishedShareCtx!.pointId);
    if (layer && pt) openShareModal(layer, pt);
  });

  async function resolveDeepLinkTarget(target: ShareTarget, allowNetworkFetch: boolean): Promise<boolean> {
    if (target.packContractId && allowNetworkFetch && freenetWs?.connected) {
      try {
        const rec = await tierCPacks.subscribeFreenetPack(target.packContractId);
        await persistWorkspace();
        const m = rec.manifest;
        // Only hijack the viewport if this is a standalone `#pack=` link;
        // for unified `#l=...&pack=...` links, let the shared layer/point focus win!
        if (!target.layerId && !target.cid) {
          map.fitBounds(
            [
              { lat: m.minLat, lon: m.minLon },
              { lat: m.maxLat, lon: m.maxLon },
            ],
            { lat: (m.minLat + m.maxLat) / 2, lon: (m.minLon + m.maxLon) / 2 },
            target.zoom ?? 13.2
          );
          bootViewportInitialized = true;
        }
        const msg = `Subscribed to shared City Street Pack "${m.name}" (${m.tiles.length} tile(s) on Freenet).`;
        vitalityStatus.textContent = msg;
        freenetSyncStatus.textContent = msg;
        if (!target.layerId && !target.cid) return true;
      } catch (err) {
        freenetSyncStatus.textContent = `Shared pack load error: ${(err as Error).message}`;
      }
    }
    if (!target.layerId && target.cid && allowNetworkFetch && freenetWs?.connected) {
      freenetContractIdInput.value = target.cid;
      document.getElementById("btn-freenet-get-contract")?.click();
      return true;
    }
    if (!target.layerId) return false;

    let idx = layers.findIndex((l) => l.layerId === target.layerId);
    if (idx < 0 && allowNetworkFetch && freenetWs?.connected) {
      const probeCoords = target.center ?? target.at ?? { lat: 0, lon: 0 };
      const probeTiers: Array<0 | 1 | 2 | 3> = Array.from(
        new Set<0 | 1 | 2 | 3>([target.tier ?? 3, 3, 2, 1, 0])
      );
      freenetSyncStatus.textContent = `Resolving shared link (layer ${target.layerId.slice(0, 12)}…) from Freenet LDI…`;
      for (const t of probeTiers) {
        try {
          const res = await freenetWs.discoverLayersFromLdi(t, probeCoords.lat, probeCoords.lon);
          const match = res.layers.find((l) => l.layerId === target.layerId);
          if (match) {
            ensureLayerGovDefaults(match, liveNowTs());
            layers.push(match);
            idx = layers.length - 1;
            break;
          }
        } catch {
          // try next tier
        }
      }
    }

    if (idx < 0) return false;

    hiddenLayerIds.delete(layers[idx].layerId);
    activeLayerIdx = idx;
    const layer = layers[activeLayerIdx];
    syncTimeMachineRangeForLayer(layer);
    if (target.ts) {
      const minTs = Number(tmSlider.min);
      const maxTs = Number(tmSlider.max);
      cutoffTs = Math.max(minTs, Math.min(maxTs, target.ts));
      tmSlider.value = String(cutoffTs);
    }
    const explicitLocation = Boolean(target.at || target.pointId);
    const preserveActiveGps = !explicitLocation && Boolean(gpsState.reading || gpsAutoRestoreAttempted);
    if (!preserveActiveGps) {
      const focusCoord = target.at ?? layer.center;
      if (focusCoord) {
        map.setViewport({
          centerLat: focusCoord.lat,
          centerLon: focusCoord.lon,
          zoom: target.zoom ?? (target.pointId ? 14 : layer.defaultZoom ?? 11),
        });
        setDraftCoord(focusCoord);
      } else {
        centerOnActiveLayer();
      }
      bootViewportInitialized = true;
    }

    if (allowNetworkFetch && freenetWs?.connected && layer.freenetLayerContractId) {
      await syncAllLayerContractsFromNode(layer, true, true);
    }

    if (target.crossLayerId && target.crossLayerId !== layer.layerId) {
      crossedLayerId = target.crossLayerId;
      if (target.crossRadiusMeters) {
        crossRadiusMeters = target.crossRadiusMeters;
        const crSel = document.getElementById("cross-radius-select") as HTMLSelectElement | null;
        if (crSel) crSel.value = String(crossRadiusMeters);
      }
    }

    rebuildLayerDropdown();
    refreshLayerView();

    if (target.pointId) {
      let pt = layer.points.find((p) => p.pointId === target.pointId);
      if (
        allowNetworkFetch &&
        freenetWs?.connected &&
        layer.freenetLayerContractId &&
        layer.weightClass === "Heavy" &&
        (!pt || pt.heavyBodyLoaded === false)
      ) {
        try {
          const full = await freenetWs.fetchPointHeavyDetails(layer, target.pointId, pt?.isEvent ?? false);
          if (pt) Object.assign(pt, full.point);
          else {
            layer.points.push(full.point);
            pt = full.point;
          }
          pt.heavyBodyLoaded = true;
          refreshLayerView();
        } catch {
          // keep summary if unreachable
        }
      }
      if (pt) {
        const ptCoord = target.at ?? geometryCentroid(pt.geometry);
        map.setViewport({
          centerLat: ptCoord.lat,
          centerLon: ptCoord.lon,
          zoom: target.zoom ?? 14,
        });
        map.setSelectedPoint(pt.pointId);
        renderInspector(pt);
        if (window.innerWidth <= 860) {
          setSheetOpen(true);
        }
        const msg = `Opened shared feature ${pt.pointId.slice(0, 12)}… in "${layer.name}".`;
        vitalityStatus.textContent = msg;
        freenetSyncStatus.textContent = msg;
        return true;
      }
    }

    const msg = `Opened shared layer "${layer.name}".`;
    vitalityStatus.textContent = msg;
    if (allowNetworkFetch) freenetSyncStatus.textContent = msg;
    return true;
  }

  function switchToLayer(idx: number): void {
    if (idx < 0 || idx >= layers.length) return;
    stopTimeMachinePlay();
    activeLayerIdx = idx;
    const active = layers[activeLayerIdx];
    syncTimeMachineRangeForLayer(active);
    void persistWorkspace();
    renderInspector(null);
    centerOnActiveLayer();
    // Bug E fix: align composer draftCoord to the newly selected layer's center!
    if (active?.center) {
      setDraftCoord(active.center);
    }
    rebuildLayerDropdown();
    refreshLayerView();
    syncAddressBarToCurrentView();
    if (freenetWs?.connected) {
      // Free stale Freenet subscription slots via ContractRequest::Unsubscribe (v0.2.178+ / freenet-stdlib 0.12.4)
      const keepIds = new Set<string>();
      const activeAndOverlays = [
        active,
        ...overlayLayerIds.map((id) => layers.find((l) => l.layerId === id)).filter(Boolean),
        crossedLayerId ? layers.find((l) => l.layerId === crossedLayerId) : undefined,
      ].filter((l): l is CivicLayer => Boolean(l));
      for (const l of activeAndOverlays) {
        if (l.freenetLayerContractId) keepIds.add(l.freenetLayerContractId);
        if (l.freenetModFilterContractId) keepIds.add(l.freenetModFilterContractId);
        if (l.freenetShardManifestContractId) keepIds.add(l.freenetShardManifestContractId);
        for (const cid of getLayerBucketIds(l)) keepIds.add(cid);
      }
      void freenetWs.pruneOldSubscriptions(keepIds, 20);
    }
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
  }

  async function endorseLayerNow(layer: CivicLayer): Promise<void> {
    if (!wasm) return;
    const nowTs = liveNowTs();
    if (freenetWs?.connected && layer.freenetLdiContractId && layer.freenetLdiRecordCborHex) {
      const okEndorse = await openAppConfirm({
        title: "▲ Publish Endorsement to Freenet P2P?",
        message: "Cast an anonymous 17-bit PoW endorsement on the live Freenet LDI contract to boost this layer's ranking.",
        details: [
          { label: "Layer", value: layer.name },
          { label: "Proof of Work", value: "17-bit BLAKE3 (~0.3–1s, 1 vote per user per 72h)" },
          { label: "Privacy", value: "Anonymous daily rotating tag — no username or text" },
        ],
        confirmLabel: "Publish Endorsement",
      });
      if (!okEndorse) {
        vitalityStatus.textContent = "Endorsement cancelled.";
        return;
      }
      vitalityStatus.textContent = "Solving 17-bit anonymous Endorse PoW & updating live LdiAnnounceContract…";
      try {
        const live = await freenetWs.publishLdiVitalityPing(layer, 1, nowTs);
        ensureLayerGovDefaults(layer, nowTs);
        layer.vitality!.layerVotes += live.weight;
        layer.vitality!.lastPingTs = nowTs;
        await persistWorkspace();
        vitalityStatus.textContent = `▲ Endorsed LIVE on LDI (${live.ldiContractId.slice(0, 12)}…) · +${live.weight} vitality!`;
        refreshLayerView();
      } catch (err) {
        vitalityStatus.textContent = `Endorse PoW error: ${(err as Error).message}`;
      }
      return;
    }
    const res = solveVitalityPingPow(wasm, layer, "LayerVote", cutoffTs);
    schedulePersistWorkspace();
    vitalityStatus.textContent = `▲ Endorsed locally (${res.elapsedMs.toFixed(1)} ms, nonce=${res.nonce}) · Evergreen=${res.vitalityScore}`;
    refreshLayerView();
  }

  async function castPowSignalNow(
    layer: CivicLayer,
    direction: "Deboost" | "Defend",
    powBits: number
  ): Promise<void> {
    if (!wasm) return;
    const clampedBits = Math.max(18, Math.min(24, Math.floor(powBits)));
    const nowTs = liveNowTs();
    const curEpoch = Math.floor(nowTs / (72 * 3600));
    if (freenetWs?.connected && layer.freenetLayerContractId) {
      const okSig = await openAppConfirm({
        title: direction === "Deboost" ? "⚠ Publish Contest (Deboost) Ballot?" : "🛡 Publish Defend Ballot?",
        message:
          direction === "Deboost"
            ? "Publish a public 72-hour PoW Contest ballot on Freenet to signal spam or abuse in public Explore lists (never deletes the layer)."
            : "Publish a public 72-hour PoW Defend ballot on Freenet (defending costs half as much PoW as contesting).",
        details: [
          { label: "Layer", value: layer.name },
          { label: "Direction", value: `${direction} · ${clampedBits}-bit BLAKE3 PoW (72h epoch #${curEpoch})` },
          { label: "Visibility", value: "Public PoW signal contract (fail-open Bitcoin anchor if available)" },
        ],
        confirmLabel: direction === "Deboost" ? "Publish Deboost" : "Publish Defend",
        danger: direction === "Deboost",
      });
      if (!okSig) {
        vitalityStatus.textContent = `${direction} ballot cancelled.`;
        return;
      }
      vitalityStatus.textContent = `Solving ${clampedBits}-bit 72h ${direction} PoW & publishing to PowSignalContract…`;
      try {
        const live = await freenetWs.publishPowSignalBallot(layer, direction, nowTs, clampedBits);
        ensureLayerGovDefaults(layer, nowTs);
        const anchored = Boolean(live.btcAnchorHeight);
        if (direction === "Deboost") layer.powSignal!.deboostUnits += live.workUnits;
        else layer.powSignal!.defendUnits += live.workUnits;
        if (!layer.powSignal!.epochSeries || layer.powSignal!.epochSeries.length === 0) {
          layer.powSignal!.epochSeries = [
            {
              epoch72h: curEpoch,
              deboostUnits: layer.powSignal!.deboostUnits,
              defendUnits: layer.powSignal!.defendUnits,
              btcAnchoredDeboostUnits: anchored && direction === "Deboost" ? live.workUnits : 0,
              btcAnchoredDefendUnits: anchored && direction === "Defend" ? live.workUnits : 0,
            },
            { epoch72h: Math.max(0, curEpoch - 1), deboostUnits: layer.powSignal!.prevDeboostUnits, defendUnits: layer.powSignal!.prevDefendUnits },
            { epoch72h: Math.max(0, curEpoch - 2), deboostUnits: 0, defendUnits: 0 },
            { epoch72h: Math.max(0, curEpoch - 3), deboostUnits: 0, defendUnits: 0 },
          ];
        } else if (layer.powSignal!.epochSeries[0].epoch72h === curEpoch) {
          if (direction === "Deboost") {
            layer.powSignal!.epochSeries[0].deboostUnits += live.workUnits;
            if (anchored) {
              layer.powSignal!.epochSeries[0].btcAnchoredDeboostUnits =
                (layer.powSignal!.epochSeries[0].btcAnchoredDeboostUnits ?? 0) + live.workUnits;
            }
          } else {
            layer.powSignal!.epochSeries[0].defendUnits += live.workUnits;
            if (anchored) {
              layer.powSignal!.epochSeries[0].btcAnchoredDefendUnits =
                (layer.powSignal!.epochSeries[0].btcAnchoredDefendUnits ?? 0) + live.workUnits;
            }
          }
        } else if (curEpoch > layer.powSignal!.epochSeries[0].epoch72h) {
          layer.powSignal!.epochSeries = [
            {
              epoch72h: curEpoch,
              deboostUnits: direction === "Deboost" ? live.workUnits : 0,
              defendUnits: direction === "Defend" ? live.workUnits : 0,
              btcAnchoredDeboostUnits: anchored && direction === "Deboost" ? live.workUnits : 0,
              btcAnchoredDefendUnits: anchored && direction === "Defend" ? live.workUnits : 0,
            },
            ...layer.powSignal!.epochSeries,
          ].slice(0, 4);
        }
        await persistWorkspace();
        const medianDeboost = computeNetworkMedianDeboost(layers, explorerGovPrefs.btcAnchoredOnly);
        const st = evaluatePowSignalStatus(layer, {
          networkMedianDeboost: medianDeboost,
          btcAnchoredOnly: explorerGovPrefs.btcAnchoredOnly,
        });
        const anchorTag = live.btcAnchorHeight ? ` · BTC #${live.btcAnchorHeight}` : "";
        vitalityStatus.textContent = `72h ${direction} LIVE on Freenet PowSignal (${live.signalContractId.slice(0, 12)}…) · +${live.workUnits}u (${clampedBits}b${anchorTag}) · Status=${st}`;
        refreshLayerView();
      } catch (err) {
        vitalityStatus.textContent = `PowSignal ${direction} error: ${(err as Error).message}`;
      }
      return;
    }
    const res = submitPowSignalBallot(wasm, layer, direction, cutoffTs, clampedBits);
    schedulePersistWorkspace();
    vitalityStatus.textContent = `72h ${direction} PoW +${res.workUnits}u (${clampedBits}b, ${res.elapsedMs.toFixed(1)} ms) · Status=${res.status}`;
    refreshLayerView();
  }

  function toggleLayerSubscription(layerId: string): void {
    const target = layers.find((l) => l.layerId === layerId);
    if (!target) return;
    ensureLayerGovDefaults(target, cutoffTs);
    const next = !isLayerFavorite(target);
    target.favorite = next;
    vitalityStatus.textContent = next
      ? `Added ★ "${target.name}" to Favorites (persisted in user-delegate).`
      : `Removed ★ "${target.name}" from Favorites.`;
    void persistWorkspace();
    rebuildLayerDropdown();
    refreshLayerView();
    // Fora Activity Ping pattern (opt-out): send lightweight anonymous 16-bit FavoritePing on ★
    if (
      next &&
      explorerGovPrefs.autoFavoritePing &&
      freenetWs?.connected &&
      target.freenetLdiContractId &&
      target.freenetLdiRecordCborHex
    ) {
      void freenetWs
        .publishLdiVitalityPing(target, 3, liveNowTs())
        .then((live) => {
          ensureLayerGovDefaults(target, liveNowTs());
          target.vitality!.favoritePings += live.weight;
          target.vitality!.lastPingTs = liveNowTs();
          vitalityStatus.textContent = `Added ★ "${target.name}" · anonymous 16-bit FavoritePing sent (+${live.weight}).`;
          refreshLayerView();
        })
        .catch(() => {
          // non-fatal background ping
        });
    }
  }

  layerExplorer = createLayerExplorer({
    getLayers: () => layers,
    getActiveLayerIdx: () => activeLayerIdx,
    getHiddenLayerIds: () => hiddenLayerIds,
    defaultDemoIds: DEFAULT_DEMO_LAYER_IDS,
    getIdentityPk: () => freenetWs?.identityPublicKeyHex ?? null,
    getMapCenter: () => {
      const vp = map.getViewport();
      return { lat: vp.centerLat, lon: vp.centerLon };
    },
    getVisibleBounds: () => map.getVisibleBounds(0.25),
    getCutoffTs: () => cutoffTs,
    onSelectLayer: (idx) => switchToLayer(idx),
    onCrossLayer: (lid) => {
      crossedLayerId = crossedLayerId === lid ? null : lid;
      refreshLayerView();
      if (crossedLayerId) {
        const other = layers.find((l) => l.layerId === crossedLayerId);
        if (other) {
          vitalityStatus.textContent = `Crossed "${other.name}" onto active layer (radius ${crossRadiusMeters >= 1000 ? `${crossRadiusMeters / 1000} km` : `${crossRadiusMeters} m`}).`;
        }
      }
    },
    getCrossedLayerId: () => crossedLayerId,
    onToggleOverlayLayer: (lid) => {
      if (overlayLayerIds.includes(lid)) {
        overlayLayerIds = overlayLayerIds.filter((x) => x !== lid);
      } else if (overlayLayerIds.length < 3) {
        overlayLayerIds = [...overlayLayerIds, lid];
      } else {
        vitalityStatus.textContent = "Maximum 3 simultaneous overlay layers reached — remove one first.";
        return;
      }
      schedulePersistWorkspace();
      refreshLayerView();
    },
    getOverlayLayerIds: () => overlayLayerIds,
    onToggleSubscribe: (lid) => toggleLayerSubscription(lid),
    onShareLayer: (lid) => {
      const target = layers.find((l) => l.layerId === lid);
      if (target) openShareModal(target);
    },
    onHideLayer: (lid) => hideLayerByIdLocally(lid),
    onUnhideLayer: (lid) => unhideLayerByIdLocally(lid),
    onDeleteLocalDraft: (lid) => {
      void deleteLocalDraftLayerById(lid);
    },
    onForgetLayer: (lid) => forgetLayerByIdLocally(lid),
    onHideAllSamples: () => hideAllDemoLayersLocally(),
    onRestoreAllHidden: () => restoreAllHiddenLayersLocally(),
    getGovPrefs: () => explorerGovPrefs,
    onChangeGovPrefs: (next) => {
      explorerGovPrefs = sanitizeExplorerGovPrefs(next);
      schedulePersistWorkspace();
      refreshLayerView();
    },
    onEndorseLayer: async (lid) => {
      const target = layers.find((l) => l.layerId === lid);
      if (target) await endorseLayerNow(target);
    },
    onDefendLayer: async (lid) => {
      const target = layers.find((l) => l.layerId === lid);
      if (!target) return;
      const bitsSel = document.getElementById("signal-pow-bits") as HTMLSelectElement | null;
      const bits = Number(bitsSel?.value ?? 18) || 18;
      await castPowSignalNow(target, "Defend", bits);
    },
    onDiscoverHere: async () => {
      const vp = map.getViewport();
      if (!freenetWs?.connected) {
        const msg = "Offline preview — open via Freenet node to query live LDI.";
        freenetSyncStatus.textContent = msg;
        vitalityStatus.textContent = msg;
        return { status: msg, discoveredCount: 0, ok: false };
      }
      const res = await discoverFromFreenetLdi(false, true);
      const netTotal = layers.filter((l) => !DEFAULT_DEMO_LAYER_IDS.has(l.layerId) && !hiddenLayerIds.has(l.layerId)).length;
      const msg =
        res.discoveredCount > 0
          ? `✓ Found +${res.discoveredCount} new network layer(s) near ${vp.centerLat.toFixed(2)}, ${vp.centerLon.toFixed(2)} (${netTotal} in directory).`
          : `✓ Checked LDI near ${vp.centerLat.toFixed(2)}, ${vp.centerLon.toFixed(2)}: no new layers here (${netTotal} known in directory).`;
      freenetSyncStatus.textContent = `LDI Discovery OK! +${res.discoveredCount} new network layer(s) in directory.`;
      vitalityStatus.textContent = msg;
      return { status: msg, discoveredCount: res.discoveredCount, ok: true };
    },
  });
  rebuildLayerDropdown();

  btnSearchThisArea.addEventListener("click", async () => {
    if (!freenetWs?.connected) return;
    btnSearchThisArea.disabled = true;
    btnSearchThisArea.textContent = "Searching LDI…";
    try {
      const res = await discoverFromFreenetLdi(false, true);
      const vp = map.getViewport();
      lastLdiSearchCenter = { lat: vp.centerLat, lon: vp.centerLon };
      btnSearchThisArea.style.display = "none";
      const areaCount = layerExplorer?.getTabCounts().area ?? 0;
      freenetSyncStatus.textContent = `Searched this area: ${areaCount} layer(s) in area (+${res.discoveredCount} newly discovered).`;
    } catch (err) {
      freenetSyncStatus.textContent = `Area search error: ${(err as Error).message}`;
    } finally {
      btnSearchThisArea.disabled = false;
      btnSearchThisArea.textContent = "🔍 Search this area";
    }
  });

  document.getElementById("zoom-in")?.addEventListener("click", () => {
    userHasMovedMap = true;
    map.zoomBy(1.2);
  });
  document.getElementById("zoom-out")?.addEventListener("click", () => {
    userHasMovedMap = true;
    map.zoomBy(-1.2);
  });
  document.getElementById("reset-view")?.addEventListener("click", () => {
    userHasMovedMap = true;
    fitActiveLayerViewport();
  });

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
      stopTimeMachinePlay();
      return;
    }
    const minTs = Number(tmSlider.min) || (DEMO_NOW_TS - 90 * DAY);
    const maxTs = Number(tmSlider.max) || DEMO_NOW_TS;
    if (cutoffTs >= maxTs) cutoffTs = minTs;
    tmPlay.textContent = "⏸";
    playTimer = window.setInterval(() => {
      const curMax = Number(tmSlider.max) || maxTs;
      cutoffTs = Math.min(curMax, cutoffTs + 3 * DAY);
      tmSlider.value = String(cutoffTs);
      refreshLayerView();
      if (cutoffTs >= curMax) {
        stopTimeMachinePlay();
      }
    }, 350);
  });

  // Opt-in GPS button directly on map + precision confirmation modal (disabled by default)
  // Full support for Freenet v0.2.178+ shell geolocation bridge (per-app consent, watchPosition, /permission/apps).
  let activeGpsWatch: GpsWatchHandle | null = null;
  let gpsRequestInFlight = false;
  let pendingGpsPersist = false;

  function persistGpsPrefsNow(): void {
    if (freenetWs?.delegateReady || storageWritable) {
      pendingGpsPersist = false;
      void persistWorkspace();
    } else {
      pendingGpsPersist = true;
    }
  }

  function renderGpsPermBadge(state: GpsPermissionState): void {
    gpsState.permission = state;
    if (!gpsPermStatus) return;
    if (state === "granted") {
      gpsPermStatus.textContent = "Permission: granted";
      gpsPermStatus.className = "pill ok";
    } else if (state === "prompt") {
      gpsPermStatus.textContent = "Permission: will prompt (Freenet shell)";
      gpsPermStatus.className = "pill idle";
    } else if (state === "denied") {
      gpsPermStatus.textContent = "Permission: denied (reset in /permission/apps)";
      gpsPermStatus.className = "pill warn";
    } else {
      gpsPermStatus.textContent = "Permission: opt-in ready";
      gpsPermStatus.className = "pill idle";
    }
  }

  function syncGpsModalUi(): void {
    btnGpsOpen.classList.toggle("gps-active", gpsState.enabled);
    btnGpsOpen.title = gpsState.enabled
      ? `GPS ${gpsState.watching ? "live watch" : "active"} (${GPS_ROUNDING_SPECS[gpsState.mode].label}) — tap to re-center, change precision, or turn off`
      : "Opt-in GPS Privacy (disabled by default)";
    btnGpsDisable.style.display = gpsState.enabled || gpsState.watching ? "inline-flex" : "none";
    btnGpsConfirm.textContent = gpsState.enabled
      ? gpsLiveWatch?.checked
        ? "Apply Precision & Live Follow"
        : "Re-center & Apply Precision"
      : gpsLiveWatch?.checked
        ? "Enable Live GPS Follow"
        : "Enable GPS & Center Map";
  }
  syncGpsModalUi();

  function applyGpsReading(
    reading: RoundedGpsReading,
    opts: { centerMap: boolean; applyZoom: boolean; updateDraft: boolean; persistChange: boolean; autoRestore?: boolean }
  ): void {
    const spec = GPS_ROUNDING_SPECS[reading.mode];
    const prevRounded = gpsState.reading?.rounded ?? null;
    const moved =
      !prevRounded ||
      prevRounded.lat !== reading.rounded.lat ||
      prevRounded.lon !== reading.rounded.lon;
    gpsState.enabled = true;
    gpsState.reading = reading;
    gpsState.error = null;
    if (opts.updateDraft) {
      setDraftCoord(reading.rounded);
    }
    map.setGpsReading(reading);
    // Respect manual map panning: if the user already moved the map away (e.g. exploring another city
    // while a slow GPS auto-restore or live-watch update arrives), show the GPS dot without yanking the camera!
    const suppressAutoYank = Boolean((opts.autoRestore || !opts.applyZoom) && userHasMovedMap);
    if (opts.centerMap && !suppressAutoYank && (opts.applyZoom || moved)) {
      map.setViewport(
        opts.applyZoom
          ? {
              centerLat: reading.rounded.lat,
              centerLon: reading.rounded.lon,
              zoom: spec.recommendedZoom,
            }
          : {
              centerLat: reading.rounded.lat,
              centerLon: reading.rounded.lon,
            }
      );
    }
    const accNote = reading.sensorAccuracyMeters ? `, sensor ±${reading.sensorAccuracyMeters}m` : "";
    gpsOutput.textContent = `${gpsState.watching ? "Live follow" : "Centered"} @ ${reading.rounded.lat}, ${reading.rounded.lon} (${reading.coarseCellLabel}, r≈${reading.radiusMeters}m${accNote}, z${spec.recommendedZoom})`;
    renderGpsPermBadge("granted");
    syncGpsModalUi();
    if (tierCModal && tierCModal.style.display === "flex") {
      refreshTierCDirectDownloadLink();
    }
    if (opts.persistChange) {
      persistGpsPrefsNow();
    }
  }

  function stopGpsWatch(): void {
    if (activeGpsWatch) {
      activeGpsWatch.stop();
      activeGpsWatch = null;
    }
    gpsState.watching = false;
  }

  async function enableAndCenterGps(opts?: {
    centerMap?: boolean;
    autoRestore?: boolean;
    overrideMode?: GpsRoundingMode;
    overrideWatch?: boolean;
  }): Promise<void> {
    if (gpsRequestInFlight) return;
    const centerMap = opts?.centerMap ?? true;
    const autoRestore = opts?.autoRestore ?? false;
    if (!autoRestore && centerMap) {
      // Explicit user tap on "Enable GPS & Center Map" re-engages camera centering
      userHasMovedMap = false;
    }
    gpsState.mode = opts?.overrideMode ?? (gpsMode.value as GpsRoundingMode);
    gpsMode.value = gpsState.mode;
    const wantWatch = opts?.overrideWatch ?? Boolean(gpsLiveWatch?.checked);
    if (gpsLiveWatch) gpsLiveWatch.checked = wantWatch;

    // Stop any previous watch before starting a fresh request (only when not waiting on an open consent bar)
    stopGpsWatch();

    gpsRequestInFlight = true;
    btnGpsConfirm.disabled = true;
    gpsOutput.textContent = autoRestore
      ? "Restoring previously enabled GPS position…"
      : "Waiting for Freenet consent bar (top of window) & browser GPS lock…";

    if (wantWatch) {
      let firstFixSettled = false;
      gpsState.watching = true;
      activeGpsWatch = watchOptInBrowserGps(
        () => gpsState.mode,
        {
          onReading: (reading) => {
            const isFirst = !firstFixSettled;
            firstFixSettled = true;
            gpsRequestInFlight = false;
            btnGpsConfirm.disabled = false;
            applyGpsReading(reading, {
              centerMap,
              applyZoom: isFirst,
              updateDraft: isFirst,
              persistChange: isFirst && !autoRestore,
              autoRestore,
            });
            if (isFirst) {
              gpsModal.style.display = "none";
            }
          },
          onError: (err, fatal) => {
            if (fatal) {
              firstFixSettled = true;
              gpsRequestInFlight = false;
              btnGpsConfirm.disabled = false;
              stopGpsWatch();
              gpsState.enabled = false;
              gpsState.reading = null;
              gpsState.error = err.message;
              map.setGpsReading(null);
              if (err.code === 1) renderGpsPermBadge("denied");
              syncGpsModalUi();
              gpsOutput.textContent = `GPS stopped: ${err.message}`;
              vitalityStatus.textContent = `GPS stopped: ${err.message}`;
              persistGpsPrefsNow();
            } else {
              // Non-fatal transient TIMEOUT / POSITION_UNAVAILABLE: watch stays alive per Freenet spec
              gpsRequestInFlight = false;
              btnGpsConfirm.disabled = false;
              gpsOutput.textContent = `GPS watch waiting for signal: ${err.message}`;
            }
          },
        }
      );
      return;
    }

    try {
      const reading = await requestOptInBrowserGps(gpsState.mode);
      applyGpsReading(reading, {
        centerMap,
        applyZoom: true,
        updateDraft: true,
        persistChange: !autoRestore,
        autoRestore,
      });
      gpsModal.style.display = "none";
    } catch (err) {
      const e = err as { code?: number; message?: string };
      gpsState.enabled = false;
      gpsState.reading = null;
      gpsState.error = e.message || "GPS unavailable";
      map.setGpsReading(null);
      if (e.code === 1) {
        renderGpsPermBadge("denied");
        persistGpsPrefsNow();
      }
      syncGpsModalUi();
      gpsOutput.textContent = `GPS unavailable: ${gpsState.error}`;
    } finally {
      gpsRequestInFlight = false;
      btnGpsConfirm.disabled = false;
    }
  }

  /** Automatically re-enable GPS on page load ONLY if the user previously opted in and kept it ON. */
  let gpsAutoRestoreAttempted = false;
  let bootViewportInitialized = false;
  let userHasMovedMap = false;
  let initialDelegateRestoreCompleted = false;
  async function maybeRestorePersistedGps(
    prefs: PersistedGpsPrefs | null,
    centerMap: boolean
  ): Promise<void> {
    if (gpsAutoRestoreAttempted || !prefs) return;
    gpsState.mode = prefs.mode;
    gpsMode.value = prefs.mode;
    if (gpsLiveWatch) gpsLiveWatch.checked = prefs.watching;
    if (!prefs.enabled) {
      syncGpsModalUi();
      return;
    }
    gpsAutoRestoreAttempted = true;
    const perm = await queryGpsPermissionState();
    renderGpsPermBadge(perm);
    if (perm === "denied" || perm === "prompt") {
      // Respect Freenet's per-app consent: auto-restore silently only when "Always allow" ('granted') is active;
      // if the user chose "this tab only" ('prompt') or denied/revoked ('denied'), never pop an unsolicited shell bar on boot.
      gpsState.enabled = false;
      gpsState.watching = false;
      syncGpsModalUi();
      void persistWorkspace();
      return;
    }
    await enableAndCenterGps({
      centerMap,
      autoRestore: true,
      overrideMode: prefs.mode,
      overrideWatch: prefs.watching,
    });
  }

  function disableGps(): void {
    stopGpsWatch();
    gpsRequestInFlight = false;
    btnGpsConfirm.disabled = false;
    gpsState.enabled = false;
    gpsState.reading = null;
    gpsState.error = null;
    map.setGpsReading(null);
    gpsOutput.textContent = "GPS disabled — no navigator.geolocation requests made.";
    syncGpsModalUi();
    gpsModal.style.display = "none";
    persistGpsPrefsNow();
  }

  window.addEventListener("pagehide", () => stopGpsWatch());

  btnGpsOpen.addEventListener("click", () => {
    gpsMode.value = gpsState.mode;
    if (gpsLiveWatch) gpsLiveWatch.checked = gpsState.watching;
    syncGpsModalUi();
    gpsModal.style.display = "flex";
    void queryGpsPermissionState().then((st) => renderGpsPermBadge(st));
  });
  gpsLiveWatch?.addEventListener("change", () => syncGpsModalUi());
  btnGpsClose.addEventListener("click", () => {
    gpsModal.style.display = "none";
  });
  gpsModal.addEventListener("click", (ev) => {
    if (ev.target === gpsModal) gpsModal.style.display = "none";
  });
  btnGpsConfirm.addEventListener("click", () => void enableAndCenterGps());
  btnGpsDisable.addEventListener("click", () => disableGps());
  gpsMode.addEventListener("change", () => {
    gpsState.mode = gpsMode.value as GpsRoundingMode;
    if (gpsState.enabled && gpsState.reading) {
      const reRounded = roundCoordinate(
        gpsState.reading.rounded,
        gpsState.mode,
        gpsState.reading.sensorAccuracyMeters
      );
      const spec = GPS_ROUNDING_SPECS[gpsState.mode];
      gpsState.reading = reRounded;
      map.setGpsReading(reRounded);
      gpsOutput.textContent = `Rounded: ${reRounded.rounded.lat}, ${reRounded.rounded.lon} (${reRounded.coarseCellLabel}, z${spec.recommendedZoom})`;
      schedulePersistWorkspace();
    }
  });

  // Add signed feature (Point / LineString / Polygon + Category/Provenance/Tags/DAG + Image/PDF/Audio + Real UTC clock)
  async function handleAddPoint(skipConfirm = false): Promise<boolean> {
    if (!wasm || addPointInFlight) return false;
    const text = newTextEl.value.trim() || "New civic observation";
    const layer = layers[activeLayerIdx];
    if (!layer) {
      powStatusEl.textContent = "Create or unhide a layer first before adding a feature.";
      return false;
    }
    if (draftGeomKind === "LineString" && draftVertices.length < 2) {
      powStatusEl.textContent = "LineString requires at least 2 vertices (click map or press + Vertex).";
      return false;
    }
    if (draftGeomKind === "Polygon" && draftVertices.length < 3) {
      powStatusEl.textContent = "Polygon requires at least 3 vertices (click map or press + Vertex).";
      return false;
    }
    addPointInFlight = true;
    const addBtnEl = document.getElementById("btn-add-point") as HTMLButtonElement | null;
    if (addBtnEl) addBtnEl.disabled = true;
    try {
      return await handleAddPointInner(layer, text, skipConfirm);
    } finally {
      addPointInFlight = false;
      if (addBtnEl) addBtnEl.disabled = false;
    }
  }

  async function handleAddPointInner(layer: CivicLayer, text: string, skipConfirm = false): Promise<boolean> {
    if (!wasm) return false;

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

    const confirmLiveFeaturePublish = async (): Promise<boolean> => {
      if (skipConfirm) return true;
      const geomLabel =
        draftGeometry.kind === "Point"
          ? "Point"
          : draftGeometry.kind === "LineString"
            ? `LineString (${draftGeometry.vertices.length} vertices${draftGeometry.directed ? ", directed" : ""})`
            : `Polygon (${draftGeometry.outer.length} vertices)`;
      const details: Array<{ label: string; value: string }> = [
        { label: "Layer", value: `${layer.name} (${layer.weightClass})` },
        { label: "Feature", value: `${geomLabel} · ${geomCenter.lat.toFixed(5)}, ${geomCenter.lon.toFixed(5)}` },
        { label: "Content", value: text.length > 90 ? `${text.slice(0, 90)}…` : text },
      ];
      if (selectedFile) {
        const kb = Math.max(1, Math.round(selectedFile.size / 1024));
        const privNote = isSelectedImage
          ? attachPqExif
            ? "EXIF stripped + PQ-EXIF encrypted"
            : "EXIF/GPS stripped before upload"
          : "uploaded as Freenet chunk(s)";
        details.push({ label: "Media", value: `${selectedFile.name} (${kb} KB · ${privNote})` });
      }
      details.push({ label: "Signed by", value: shortSignerPk() });
      const ok = await openAppConfirm({
        title: "📍 Publish Feature to Freenet P2P?",
        message: "You are about to sign and publish this feature publicly onto the Freenet peer-to-peer network.",
        details,
        note: "Public & permanent: once distributed on Freenet P2P, no central server can erase it (layer owners can only hide it via optional ModFilter or physically retire attached media).",
        confirmLabel: "Publish to Freenet",
      });
      if (!ok) {
        powStatusEl.textContent = "Publish cancelled — nothing was sent to Freenet.";
      }
      return ok;
    };

    if (freenetWs?.delegateReady && layer.freenetLayerContractId && layer.weightClass === "Heavy") {
      if (!(await confirmLiveFeaturePublish())) return false;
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
          c2pa_sidecar_hash_hex?: string | null;
          cover_hash_hex?: string | null;
          duration_ms?: number | null;
        }> = [];
        const heavyUiMedia: CivicPoint["media"] = [];

        if (selectedFile) {
          const rawBuf = new Uint8Array(await selectedFile.arrayBuffer());
          const uploadDayUtc = Math.floor(nowTs / 86_400);
          if (isSelectedImage) {
            const rawHex = bytesToHex(rawBuf);
            let c2paSidecarHash: string | undefined;
            let c2paSummary: string | undefined;
            try {
              const c2pa = wasm.inspectC2paManifest(rawHex);
              if (c2pa.present && c2pa.manifest_jumb_hex) {
                powStatusEl.textContent = `C2PA manifest detected (${c2pa.signing_alg ?? c2pa.status}) — uploading C2PA sidecar chunk…`;
                const c2paChunk = await freenetWs.publishMediaChunk(
                  layer,
                  hexToBytes(c2pa.manifest_jumb_hex),
                  "application/octet-stream"
                );
                c2paSidecarHash = c2paChunk.blobHashHex;
                c2paSummary = `✓ C2PA (${c2pa.status === "c2pa_cose_signed" ? `COSE ${c2pa.signing_alg ?? "signed"}` : c2pa.status}) · gen=${c2pa.claim_generator ?? "unknown"} · ${c2pa.manifest_bytes} B`;
              }
            } catch {
              // non-fatal if image has no C2PA
            }
            powStatusEl.textContent = "Sanitizing photo EXIF/GPS for Heavy layer…";
            const prepPhoto = await sanitizeAndPreparePhoto(
              rawBuf,
              selectedFile.type || "image/jpeg",
              nowTs,
              wasm,
              rawHex
            );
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
              pqEnvelopeHex = sealed.envelope_cbor_hex;
              powStatusEl.textContent = "Publishing sealed PQ EXIF envelope to Freenet MediaChunkContract…";
              const envChunk = await freenetWs.publishMediaChunk(
                layer,
                hexToBytes(pqEnvelopeHex),
                "application/octet-stream"
              );
              pqEnvelopeHash = envChunk.blobHashHex;
              layer.pqExifEnvelopes = layer.pqExifEnvelopes ?? {};
              layer.pqExifEnvelopes[pqEnvelopeHash] = pqEnvelopeHex;
            }
            heavyMediaRpc.push({
              blob_hash_hex: uploaded.blobHashHex,
              mime_id: uploaded.mimeId,
              size_bytes: uploaded.sizeBytes,
              kind: 0,
              capture_day_utc: prepPhoto.captureDayUtc,
              exif_encrypted_hash_hex: pqEnvelopeHash ?? null,
              c2pa_sidecar_hash_hex: c2paSidecarHash ?? null,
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
              hasPqExif: Boolean(pqEnvelopeHex),
              pqExifEnvelopeHash: pqEnvelopeHash,
              pqExifEnvelopeHex: pqEnvelopeHex,
              hasC2pa: Boolean(c2paSidecarHash),
              c2paSidecarHash,
              c2paSummary,
            });
          } else {
            const resolvedMime = inferNonImageMime(selectedFile);
            const isVideo = resolvedMime.startsWith("video/");
            const isAudio = resolvedMime.startsWith("audio/");
            if (isVideo && !isEvent) {
              throw new Error("Video attachments require 'Event record' checked (max 60 s / 24 MiB).");
            }
            if (rawBuf.length === 0 || rawBuf.length > MAX_HEAVY_MEDIA_BYTES) {
              throw new Error(`Heavy media size ${(rawBuf.length / 1024 / 1024).toFixed(2)} MiB exceeds 24 MiB limit (64 × 384 KiB chunks).`);
            }
            const kindNum = isVideo ? 2 : isAudio ? 1 : 3;
            const kindLabel: "Video" | "Audio" | "Document" = isVideo ? "Video" : isAudio ? "Audio" : "Document";
            let coverHashHex: string | undefined;
            let videoDurationMs: number | undefined;
            if (isVideo) {
              powStatusEl.textContent = "Reading video duration (≤ 60 s) & extracting real first-frame CoverFrame…";
              const vidMeta = await extractVideoMetadataAndCoverFrame(selectedFile);
              videoDurationMs = vidMeta.durationMs;
              const coverUp = await freenetWs.publishMediaChunk(layer, vidMeta.coverBytes, vidMeta.coverMime);
              coverHashHex = coverUp.blobHashHex;
            }
            if (rawBuf.length > 512 * 1024 || isVideo) {
              const mm = await freenetWs.publishMediaManifestAndChunks(layer, rawBuf, resolvedMime, kindNum, {
                captureDayUtc: uploadDayUtc,
                coverHashHex,
                durationMs: videoDurationMs,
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
                duration_ms: videoDurationMs ?? null,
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
                durationMs: videoDurationMs,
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
          floorQ8: layer.pointPowFloorQ8,
          ownerPk: layer.ownerPk,
        };
        if (isNewShard || !layer.freenetShardManifestContractId) {
          try {
            const reg = await freenetWs.registerActiveShardInManifest(
              layer,
              pubH.pointCellU64,
              pubH.epoch,
              layer.pointPowFloorQ8,
              layer.ownerPk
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
        lastPublishedShareCtx = { layerId: layer.layerId, pointId: createdHeavy.pointId };
        btnShareLastPoint.style.display = "inline-flex";
        refreshLayerView();
        map.setSelectedPoint(createdHeavy.pointId);
        renderInspector(createdHeavy);
        showMapActionToast({
          live: true,
          text: `✅ Published LIVE on Freenet in "${layer.name}"`,
          shareCtx: { layerId: layer.layerId, pointId: createdHeavy.pointId },
        });
        return true;
      } catch (err) {
        powStatusEl.textContent = `Heavy publish error: ${(err as Error).message}`;
        return false;
      }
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

        if (!(await confirmLiveFeaturePublish())) return false;

        const mediaRpcInputs: Array<{
          blob_hash_hex: string;
          mime_id: number;
          size_bytes: number;
          kind: number;
          capture_day_utc: number;
          exif_encrypted_hash_hex?: string | null;
          c2pa_sidecar_hash_hex?: string | null;
        }> = [];
        const uiMediaAttachments: CivicPoint["media"] = [];

        if (selectedFile) {
          const rawBuf = new Uint8Array(await selectedFile.arrayBuffer());
          if (isSelectedImage) {
            // Compute raw hex ONCE for both C2PA inspection and EXIF extraction!
            const rawHex = bytesToHex(rawBuf);
            // Inspect real C2PA Content Credentials JUMBF manifest BEFORE stripping metadata!
            let c2paSidecarHash: string | undefined;
            let c2paSummary: string | undefined;
            try {
              const c2pa = wasm.inspectC2paManifest(rawHex);
              if (c2pa.present && c2pa.manifest_jumb_hex) {
                powStatusEl.textContent = `C2PA manifest detected (${c2pa.signing_alg ?? c2pa.status}) — uploading C2PA sidecar chunk…`;
                const c2paChunk = await freenetWs.publishMediaChunk(
                  layer,
                  hexToBytes(c2pa.manifest_jumb_hex),
                  "application/octet-stream"
                );
                c2paSidecarHash = c2paChunk.blobHashHex;
                c2paSummary = `✓ C2PA (${c2pa.status === "c2pa_cose_signed" ? `COSE ${c2pa.signing_alg ?? "signed"}` : c2pa.status}) · gen=${c2pa.claim_generator ?? "unknown"} · ${c2pa.manifest_bytes} B`;
              }
            } catch {
              // non-fatal if image has no C2PA
            }

            powStatusEl.textContent = "Extracting EXIF DateTimeOriginal & stripping GPS/EXIF metadata…";
            const prepPhoto = await sanitizeAndPreparePhoto(
              rawBuf,
              selectedFile.type || "image/jpeg",
              nowTs,
              wasm,
              rawHex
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
              pqEnvelopeHex = sealed.envelope_cbor_hex;
              // Publish sealed PQ-EXIF ciphertext on-chain (MediaChunkContract) so ANY authorized recipient
              // can fetch & decrypt it across devices/browsers with ZERO 6-photo delegate limit!
              powStatusEl.textContent = "Publishing sealed PQ EXIF envelope to Freenet MediaChunkContract…";
              const envChunk = await freenetWs.publishMediaChunk(
                layer,
                hexToBytes(pqEnvelopeHex),
                "application/octet-stream"
              );
              pqEnvelopeHash = envChunk.blobHashHex;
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
              c2pa_sidecar_hash_hex: c2paSidecarHash ?? null,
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
              hasC2pa: Boolean(c2paSidecarHash),
              c2paSidecarHash,
              c2paSummary,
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
          floorQ8: layer.pointPowFloorQ8,
          ownerPk: layer.ownerPk,
        };
        layer.freenetBucketContractId = pub.bucketContractId;
        layer.freenetBucketKeyHex = pub.bucketKeyHex;

        // Multi-user discovery: register every geographic shard in the layer's public ShardManifestContract v0.3!
        if (isNewShard || !layer.freenetShardManifestContractId) {
          powStatusEl.textContent = `Registering shard ${pub.pointCellU64.slice(-6)} in public ShardManifestContract v0.3…`;
          try {
            const reg = await freenetWs.registerActiveShardInManifest(
              layer,
              pub.pointCellU64,
              pub.epoch,
              layer.pointPowFloorQ8,
              layer.ownerPk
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
            layer.pqExifEnvelopes,
            "bucket"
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
          return false;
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
        lastPublishedShareCtx = { layerId: layer.layerId, pointId: created.pointId };
        btnShareLastPoint.style.display = "inline-flex";
        refreshLayerView();
        map.setSelectedPoint(created.pointId);
        renderInspector(created);
        showMapActionToast({
          live: true,
          text: `✅ Published LIVE on Freenet in "${layer.name}"`,
          shareCtx: { layerId: layer.layerId, pointId: created.pointId },
        });
        return true;
      } catch (err) {
        powStatusEl.textContent = `Bucket publish error: ${(err as Error).message}`;
        return false;
      }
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
            return false;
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
        return false;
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
    showMapActionToast({
      live: false,
      text: `⚠ Saved locally only in "${layer.name}" (not on Freenet yet)`,
    });
    return true;
  }
  document.getElementById("btn-add-point")?.addEventListener("click", () => {
    void handleAddPoint();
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
    if (!layer) {
      modStatus.textContent = "No active layer selected.";
      return;
    }
    try {
      const targetPointId = modTargetPoint.value || layer.points[0]?.pointId || "";
      const action = modAction.value as ModAction;
      const targetMediaHash = modMediaHash.value;
      const reason = modReason.value;
      const declaredTs = freenetWs?.delegateReady && layer.freenetLayerContractId ? liveNowTs() : cutoffTs;
      if (freenetWs?.delegateReady && layer.freenetLayerContractId) {
        const nextRev = layer.modEvents.reduce((m, e) => Math.max(m, e.rev), 0) + 1;
        const okMod = await openAppConfirm({
          title: "🛡 Publish ModFilter Rule to Freenet?",
          message: "You are about to sign and publish a public moderation rule on this layer's ModFilterContract.",
          details: [
            { label: "Layer", value: layer.name },
            { label: "Action", value: `${action} (rev ${nextRev})` },
            { label: "Target", value: targetPointId ? `${targetPointId.slice(0, 18)}…` : "Layer-wide" },
            ...(reason.trim() ? [{ label: "Reason", value: reason.trim().slice(0, 80) }] : []),
            { label: "Signed by", value: shortSignerPk() },
          ],
          note: "ModFilter rules are public and non-destructive: viewers apply them by default, or can toggle ModFilter off locally.",
          confirmLabel: "Publish ModFilter",
        });
        if (!okMod) {
          modStatus.textContent = "ModFilter publish cancelled.";
          return;
        }
        modStatus.textContent = `Signing ModFilter rev=${nextRev} inside user-delegate & syncing ModFilterContract v0.2…`;
        const live = await freenetWs.publishModFilterEvent(layer, {
          rev: nextRev,
          declaredTs,
          targetPointIdHex: targetPointId,
          targetMediaHashHex: targetMediaHash || undefined,
          action,
          reasonCode: 1,
        });
        const ev = appendModFilterEvent(layer, {
          action,
          targetPointId,
          targetMediaHash,
          reason,
          declaredTs,
        });
        layer.freenetModFilterContractId = live.modFilterContractId;
        layer.freenetModFilterKeyHex = live.modFilterKeyHex;
        await persistWorkspace();
        modStatus.textContent = `ModFilter LIVE on Freenet! rev=${ev.rev} (${ev.action}) · ContractId=${live.modFilterContractId}`;
      } else {
        const ev = appendModFilterEvent(layer, {
          action,
          targetPointId,
          targetMediaHash,
          reason,
          declaredTs,
        });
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
    if (!layer) {
      reportStatus.textContent = "No active layer selected.";
      return;
    }
    const targetId = reportTargetPoint.value.trim() || layer.points[0]?.pointId || "pt-london-01";
    const reasonCode = Number(reportReason.value);
    const reasonLabel = reportReason.options[reportReason.selectedIndex]?.text || "Report";
    reportStatus.textContent = "Solving 14-bit BLAKE3 Report PoW…";
    try {
      if (freenetWs?.delegateReady && layer.freenetLayerContractId) {
        const okRep = await openAppConfirm({
          title: "🚩 Publish PoW Report to Freenet?",
          message: "You are about to publish a public 14-bit PoW abuse/accuracy report on this layer's SignalContract.",
          details: [
            { label: "Layer", value: layer.name },
            { label: "Target", value: `${targetId.slice(0, 18)}…` },
            { label: "Reason", value: reasonLabel },
            { label: "Signed by", value: shortSignerPk() },
          ],
          confirmLabel: "Publish Report",
        });
        if (!okRep) {
          reportStatus.textContent = "PoW Report cancelled.";
          return;
        }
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
    if (!parent) {
      forkStatus.textContent = "No active layer selected to fork.";
      return;
    }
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
            target.snapshotCborHex = res.snapshotCborHex;
            // Preserve immutable genesisOwnerPk so ALL pre-succession shards/media remain readable!
            layer.genesisOwnerPk = layer.genesisOwnerPk ?? layer.ownerPk;
            layer.ownerPk = target.candidatePk;
            layer.successionSnapshotCborHex = res.snapshotCborHex;
            // Re-announce updated ownership in public LDI using AnnounceAuthority::Successor(snapshot)!
            let ldiSuccNote = "";
            if (layer.freenetGenesisCborHex) {
              try {
                const ldiRes = await freenetWs.announceLayerToLdi(
                  layer,
                  layer.freenetGenesisCborHex,
                  liveNowTs(),
                  { successionSnapshotCborHex: res.snapshotCborHex }
                );
                layer.freenetLdiContractId = ldiRes.ldiContractId;
                layer.freenetLdiKeyHex = ldiRes.ldiKeyHex;
                layer.freenetLdiRecordCborHex = ldiRes.recordCborHex;
                ldiSuccNote = " · LDI re-announced (Successor authority)";
              } catch {
                // non-fatal if LDI refresh retries later
              }
            }
            await persistWorkspace();
            renderSuccessionList(layer);
            refreshLayerView();
            const msg = `Succession FINALIZED LIVE on LayerContract v0.2 (${res.contractId.slice(0, 12)}…) · new owner pk:${target.candidatePk.slice(0, 12)}… · weight=${res.totalWeight}/${res.qSuccessionMin}${ldiSuccNote}`;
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
    const proposals = layer.successions ?? [];
    if (proposals.length === 0) {
      successionStatusEl.textContent = "No active succession proposal on this layer yet.";
      return;
    }
    let matchedCheck: ReturnType<typeof wasm.assembleSuccessionSnapshot> | null = null;
    let lastErr: Error | null = null;
    for (const proposal of proposals) {
      try {
        matchedCheck = wasm.assembleSuccessionSnapshot({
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
        break;
      } catch (err) {
        lastErr = err as Error;
      }
    }
    if (!matchedCheck) {
      successionStatusEl.textContent = `WeightedAck rejected: ${lastErr?.message ?? "No matching succession proposal"}`;
      return;
    }
    layer.weightedAckBundles = layer.weightedAckBundles ?? {};
    const key = `${matchedCheck.claim_id_hex}:${wasm.blake3Hex(rawHex).slice(0, 16)}`;
    layer.weightedAckBundles[key] = {
      claimId: matchedCheck.claim_id_hex,
      ackerPk: key,
      weight: matchedCheck.total_weight,
      ackCborHex: rawHex,
    };
    if (ackInput) ackInput.value = "";
    renderSuccessionList(layer);
    successionStatusEl.textContent = `Imported verified WeightedAck (+${matchedCheck.total_weight} weight) for claim ${matchedCheck.claim_id_hex.slice(0, 12)}….`;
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
    if (!layer) {
      canaryStatusEl.textContent = "No active layer selected.";
      return;
    }
    const prevSeq = layer.ownerCanarySeq ?? 1;
    const nextSeq = prevSeq + 1;
    if (freenetWs?.delegateReady && layer.freenetLayerContractId && layer.freenetLayerKeyHex) {
      const nowTs = liveNowTs();
      canaryStatusEl.textContent = `Signing OwnerCanary seq=${nextSeq} inside user-delegate & updating LayerContract v0.2…`;
      try {
        const res = await freenetWs.publishOwnerCanaryUpdate(layer, nextSeq, nowTs);
        layer.ownerCanarySeq = res.seq;
        layer.ownerCanaryTs = nowTs;
        // Keep public LDI pt_bucket & activity day fresh whenever the owner refreshes their canary!
        let ldiRefreshNote = "";
        if (layer.freenetGenesisCborHex) {
          try {
            const ldiRes = await freenetWs.announceLayerToLdi(layer, layer.freenetGenesisCborHex, nowTs, {
              seqOverride: res.seq + 1,
            });
            layer.freenetLdiContractId = ldiRes.ldiContractId;
            layer.freenetLdiKeyHex = ldiRes.ldiKeyHex;
            layer.freenetLdiRecordCborHex = ldiRes.recordCborHex;
            ldiRefreshNote = " · LDI refreshed";
          } catch {
            // non-fatal
          }
        }
        await persistWorkspace();
        canaryStatusEl.textContent = `OwnerCanary LIVE UPDATE OK! seq=${res.seq} · canaryId=${res.canaryIdHex.slice(0, 14)}… · Contract=${res.contractId.slice(0, 12)}…${ldiRefreshNote}`;
        refreshLayerView();
      } catch (err) {
        canaryStatusEl.textContent = `OwnerCanary UPDATE error: ${(err as Error).message}`;
      }
      return;
    }
    const refreshed = refreshOwnerCanary(layer, prevSeq, cutoffTs, wasm);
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
    toggleLayerSubscription(layer.layerId);
  });

  document.getElementById("chk-auto-fav-ping")?.addEventListener("change", (ev) => {
    const checked = (ev.target as HTMLInputElement).checked;
    explorerGovPrefs = { ...explorerGovPrefs, autoFavoritePing: checked };
    schedulePersistWorkspace();
  });

  document.getElementById("btn-layer-still-valid")?.addEventListener("click", async () => {
    const layer = layers[activeLayerIdx];
    if (!layer) return;
    await endorseLayerNow(layer);
  });

  document.getElementById("btn-signal-deboost")?.addEventListener("click", async () => {
    const layer = layers[activeLayerIdx];
    if (!layer) return;
    const bitsSel = document.getElementById("signal-pow-bits") as HTMLSelectElement | null;
    const bits = Number(bitsSel?.value ?? 18) || 18;
    await castPowSignalNow(layer, "Deboost", bits);
  });

  document.getElementById("btn-signal-defend")?.addEventListener("click", async () => {
    const layer = layers[activeLayerIdx];
    if (!layer) return;
    const bitsSel = document.getElementById("signal-pow-bits") as HTMLSelectElement | null;
    const bits = Number(bitsSel?.value ?? 18) || 18;
    await castPowSignalNow(layer, "Defend", bits);
  });

  document.getElementById("btn-export-snapshot")?.addEventListener("click", () => {
    const layer = layers[activeLayerIdx];
    if (!layer) return;
    const json = exportLayerSnapshotJson(layer);
    const blob = new Blob([json], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `geolattice-${layer.layerId.slice(0, 12)}.geolattice.json`;
    a.style.display = "none";
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 10_000);
    vitalityStatus.textContent = `Exported portable layer snapshot (${(json.length / 1024).toFixed(1)} KB).`;
  });

  document.getElementById("btn-overlay-redact")?.addEventListener("click", async () => {
    const layer = layers[activeLayerIdx];
    if (!layer) return;
    ensureLayerGovDefaults(layer, cutoffTs);
    const pid = modTargetPoint.value.trim() || selectedPoint?.pointId || layer.points[0]?.pointId;
    const phrase = overlayRedactPhrase.value.trim();
    if (!pid || !phrase) {
      overlayStatus.textContent = "Enter a target point_id and phrase to redact.";
      return;
    }
    if (freenetWs?.delegateReady && layer.freenetLayerContractId) {
      const okRed = await openAppConfirm({
        title: "✂ Publish RedactPoint Overlay to Freenet?",
        message: "You are about to publish a public text redaction rule on ModFilterContract.",
        details: [
          { label: "Layer", value: layer.name },
          { label: "Target", value: `${pid.slice(0, 18)}…` },
          { label: "Phrase", value: `"${phrase.slice(0, 60)}"` },
          { label: "Signed by", value: shortSignerPk() },
        ],
        note: "Public & non-destructive: redacts the phrase when ModFilter is enabled, without altering the underlying immutable point.",
        confirmLabel: "Publish Redaction",
      });
      if (!okRed) {
        overlayStatus.textContent = "RedactPoint publish cancelled.";
        return;
      }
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
    if (!layer) return;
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
    if (!layer) return;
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
          } catch (err) {
            safetyModStatus.textContent = `SafetyMod revoke error: ${(err as Error).message}`;
          }
          return;
        }
        target.revoked = true;
        schedulePersistWorkspace();
        renderSafetyModList(layer);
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
    schedulePersistWorkspace();
    safetyModStatus.textContent = `SafetyMod pk:${modPk.slice(0, 12)}… delegated in local preview.`;
    renderSafetyModList(layer);
  });

  document.getElementById("btn-raid-mode")?.addEventListener("click", async () => {
    const layer = layers[activeLayerIdx];
    if (!layer) return;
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
  async function discoverFromFreenetLdi(
    selectFirstDiscovered = false,
    forceRefresh = false
  ): Promise<{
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
    lastLdiSearchCenter = { lat: vp.centerLat, lon: vp.centerLon };
    btnSearchThisArea.style.display = "none";
    const activeCenter = layers[activeLayerIdx]?.center ?? { lat: vp.centerLat, lon: vp.centerLon };
    const probes = buildViewportLdiProbes({
      activeCenter,
      viewportCenter: { lat: vp.centerLat, lon: vp.centerLon },
      zoom: vp.zoom,
      bounds: map.getVisibleBounds(0),
      explicitAreaSearch: forceRefresh,
    });
    const seenLdiIds = new Set<string>();
    let discoveredCount = 0;
    let syncedPoints = 0;
    let firstNewIdx: number | null = null;

    // Fail-open background probe of `freenet-bitcoin` mainnet tip-2 anchor (never blocks discovery!)
    try {
      await freenetWs.fetchBitcoinTipAnchor(false);
    } catch {
      // fail-open
    }

    // Fetch live 4-epoch (12-day) PowSignal Deboost/Defend window (E, E-1, E-2, E-3)
    let signalWindow = new Map<
      string,
      Array<{
        epoch72h: number;
        deboostUnits: number;
        defendUnits: number;
        btcAnchoredDeboostUnits?: number;
        btcAnchoredDefendUnits?: number;
      }>
    >();
    let signalWindowFetched = false;
    try {
      signalWindow = await freenetWs.fetchPowSignalEpochWindow(liveNowTs(), 4);
      signalWindowFetched = true;
    } catch {
      // no signals in recent 72h epochs yet
    }

    const applyEpochSeriesToLayer = (
      target: CivicLayer,
      series:
        | Array<{
            epoch72h: number;
            deboostUnits: number;
            defendUnits: number;
            btcAnchoredDeboostUnits?: number;
            btcAnchoredDefendUnits?: number;
          }>
        | undefined
    ): void => {
      if (!series || series.length === 0) {
        if (signalWindowFetched && target.powSignal) {
          target.powSignal.deboostUnits = 0;
          target.powSignal.defendUnits = 0;
          target.powSignal.prevDeboostUnits = 0;
          target.powSignal.prevDefendUnits = 0;
          target.powSignal.epochSeries = [];
        }
        return;
      }
      ensureLayerGovDefaults(target, liveNowTs());
      target.powSignal!.deboostUnits = series[0]?.deboostUnits ?? 0;
      target.powSignal!.defendUnits = series[0]?.defendUnits ?? 0;
      target.powSignal!.prevDeboostUnits = series[1]?.deboostUnits ?? 0;
      target.powSignal!.prevDefendUnits = series[1]?.defendUnits ?? 0;
      target.powSignal!.epochSeries = series;
    };

    // Fetch LDI cells in parallel batches of 4 for fast continental/regional viewport sweeps
    const ldiResults: Array<Awaited<ReturnType<FreenetWsClient["discoverLayersFromLdi"]>> | null> = [];
    for (let i = 0; i < probes.length; i += 4) {
      const batch = probes.slice(i, i + 4);
      const settled = await Promise.all(
        batch.map((pr) =>
          freenetWs!
            .discoverLayersFromLdi(pr.tier, pr.lat, pr.lon, undefined, {
              forceRefresh,
              timeoutMs: pr.isSweep ? 1_600 : 3_000,
            })
            .catch(() => null)
        )
      );
      ldiResults.push(...settled);
    }

    const pendingMetaTargets: CivicLayer[] = [];
    for (const res of ldiResults) {
      if (!res) continue;
      try {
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
          const series = signalWindow.get(remoteLayer.layerId);
          applyEpochSeriesToLayer(remoteLayer, series);
          const existingIdx = layers.findIndex((l) => l.layerId === remoteLayer.layerId);
          let targetLayer: CivicLayer;
          if (existingIdx >= 0) {
            const ex = layers[existingIdx];
            if (remoteLayer.freenetLdiContractId) ex.freenetLdiContractId = remoteLayer.freenetLdiContractId;
            if (remoteLayer.freenetLdiKeyHex) ex.freenetLdiKeyHex = remoteLayer.freenetLdiKeyHex;
            if (remoteLayer.freenetLdiRecordCborHex) ex.freenetLdiRecordCborHex = remoteLayer.freenetLdiRecordCborHex;
            if (remoteLayer.ldiProtectedSlot) ex.ldiProtectedSlot = true;
            applyEpochSeriesToLayer(ex, series);
            targetLayer = ex;
          } else {
            ensureLayerGovDefaults(remoteLayer, liveNowTs());
            layers.push(remoteLayer);
            const newIdx = layers.length - 1;
            const isNsfw = sanitizeContentRating(remoteLayer.contentRating) === "NSFW";
            const isDeboosted = evaluatePowSignalStatus(remoteLayer, {
              btcAnchoredOnly: explorerGovPrefs.btcAnchoredOnly,
            }) === "Deboosted";
            if (
              firstNewIdx === null &&
              (!isNsfw || explorerGovPrefs.showNsfw) &&
              (!isDeboosted || explorerGovPrefs.showDeboosted)
            ) {
              firstNewIdx = newIdx;
            }
            discoveredCount += 1;
            targetLayer = remoteLayer;
          }
          if (targetLayer.name.startsWith("Freenet Layer ") && !pendingMetaTargets.includes(targetLayer)) {
            pendingMetaTargets.push(targetLayer);
          }
        }
      } catch {
        // no LDI contract at this (tier, cell) yet
      }
    }

    // Resolve lightweight LAYER_META title/description/rating in parallel batches of 4
    // (full ShardManifest / SpatialBucket / Signal / Join sync runs lazily on active layer selection).
    for (let i = 0; i < pendingMetaTargets.length; i += 4) {
      const metaBatch = pendingMetaTargets.slice(i, i + 4);
      await Promise.all(
        metaBatch.map(async (targetLayer) => {
          try {
            const mf = await freenetWs!.discoverOwnerModFilter(targetLayer, 1_500);
            targetLayer.freenetModFilterContractId = mf.contractId;
            targetLayer.freenetModFilterKeyHex = mf.keyHex;
            if (mf.layerMeta) {
              targetLayer.name = mf.layerMeta.name;
              if (mf.layerMeta.description) {
                targetLayer.description = mf.layerMeta.description;
              }
              if (mf.layerMeta.contentRating) {
                targetLayer.contentRating = mf.layerMeta.contentRating;
                if (
                  mf.layerMeta.contentRating === "NSFW" &&
                  !explorerGovPrefs.showNsfw &&
                  firstNewIdx !== null &&
                  layers[firstNewIdx]?.layerId === targetLayer.layerId
                ) {
                  firstNewIdx = null;
                }
              }
              if (mf.layerMeta.packCid) {
                targetLayer.recommendedTierCPackCid = mf.layerMeta.packCid;
                targetLayer.recommendedTierCPackName = mf.layerMeta.packName;
              }
            }
          } catch {
            // owner may not have published LAYER_META ModFilter yet
          }
        })
      );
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

  let delegateRetryTimer: number | null = null;
  let delegateRetryDelayMs = 2000;
  let delegateInitInFlight = false;
  let delegateInitPending = false;

  function setNodeStatusUi(label: string, tone: "ok" | "warn" | "idle"): void {
    nodeStatus.textContent = label;
    const isAlert = tone === "warn";
    nodeStatus.className = `pill hide-mobile node-status-btn${tone === "ok" ? " ok" : tone === "warn" ? " warn node-status-alert" : ""}`;
    if (isAlert) {
      nodeStatus.title = "Freenet node disconnected or retrying — tap to reconnect now";
    } else if (tone === "ok") {
      nodeStatus.title = "Freenet node connected & delegate ready (tap to check liveness)";
    } else {
      nodeStatus.title = "Offline preview mode";
    }
  }

  async function initAndRestoreDelegate(): Promise<void> {
    if (!freenetWs) return;
    if (delegateInitInFlight) {
      delegateInitPending = true;
      return;
    }
    delegateInitInFlight = true;
    delegateInitPending = false;
    if (delegateRetryTimer !== null) {
      window.clearTimeout(delegateRetryTimer);
      delegateRetryTimer = null;
    }
    setNodeStatusUi("Node: connecting…", "warn");
    freenetSyncStatus.textContent = "Connecting WebSocket & verifying user-delegate v0.4…";
    try {
      const init = await freenetWs.initDelegateCustody();
      delegateRetryDelayMs = 2000;
      setNodeStatusUi("Node: LIVE + Delegate OK", "ok");
      freenetIdentityStatus.textContent = `Identity: pk:${init.publicKeyHex.slice(0, 16)}… (${init.createdFreshKey ? "created" : "restored"} in user-delegate v0.4)`;
      freenetIdentityStatus.dataset.pk = init.publicKeyHex;
      freenetIdentityStatus.title = `Full Ed25519 public key: ${init.publicKeyHex}`;
      updatePersistenceNotice();

      // Reconnect after transient node restart (e.g. Android background restart):
      // Keep the user's current viewport, GPS state, and active edits untouched — sync silently in background!
      if (initialDelegateRestoreCompleted) {
        const active = layers[activeLayerIdx];
        const syncedPts = active ? await syncAllLayerContractsFromNode(active, true) : 0;
        refreshLayerView();
        freenetSyncStatus.textContent = `Reconnected LIVE + user-delegate v0.4 (pk:${init.publicKeyHex.slice(0, 12)}…) · synced ${syncedPts} live pts (viewport preserved)`;
        return;
      }

      // Restore durable workspace from user-delegate with strict schema validation (v1 & compact v2)
      let restoredNote = "";
      let bootPreferredPt: CivicPoint | undefined;
      let restoredGpsPrefs: PersistedGpsPrefs | null = null;
      let restoredTierCPacks: PersistedTierCPackRef[] = [];
      try {
        const saved = await freenetWs.loadWorkspaceFromDelegate<{
          version?: number;
          activeLayerIdx?: number;
          activeLayerId?: string | null;
          lastSelectedPointId?: string | null;
          hiddenLayerIds?: unknown[];
          gpsPrefs?: unknown;
          advancedMode?: unknown;
          overlayLayerIds?: unknown[];
          tierCPacks?: PersistedTierCPackRef[];
          seenMapContextHint?: unknown;
          explorerGovPrefs?: unknown;
          layers?: unknown[];
        }>();
        if (saved) {
          restoredGpsPrefs = sanitizePersistedGpsPrefs(saved.gpsPrefs);
          if (saved.explorerGovPrefs) {
            explorerGovPrefs = sanitizeExplorerGovPrefs(saved.explorerGovPrefs);
          }
          if (typeof saved.advancedMode === "boolean") {
            advancedMode = saved.advancedMode;
            applyAdvancedModeUi(false);
  onLocaleChangedHook = () => {
    applyAdvancedModeUi(false);
    if (brandTitleEl?.dataset.build) {
      applyBuildLabel(brandTitleEl.dataset.build);
    }
    layerExplorer?.refresh();
  };
          }
          if (saved.seenMapContextHint === true) {
            seenMapContextHint = true;
            dismissMapContextHint(false);
          }
        }
        // Show the non-blocking first-open hint immediately after reading delegate state
        // (do NOT wait behind slow active-layer shard sync or network LDI discovery!).
        maybeShowMapContextHint();
        if (saved) {
          if (Array.isArray(saved.overlayLayerIds)) {
            overlayLayerIds = saved.overlayLayerIds
              .filter((x): x is string => typeof x === "string" && x.length > 0)
              .slice(0, 3);
          }
          if (Array.isArray(saved.tierCPacks)) {
            restoredTierCPacks = saved.tierCPacks.filter(
              (x): x is PersistedTierCPackRef => Boolean(x && typeof x.id === "string")
            );
            // Synchronously seed pending refs BEFORE any async boot step so an early
            // `persistWorkspace()` (e.g. GPS restore / LDI) can NEVER wipe saved packs!
            if (restoredTierCPacks.length > 0) {
              tierCPacks.seedPendingWorkspaceRefs(restoredTierCPacks);
            }
          }
        }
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
              if (!demoIds.has(custom.layerId)) {
                mergedLayers.push(custom);
              }
            }
          } else {
            mergedLayers = [...validSaved];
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
            if (!gpsState.reading && !gpsAutoRestoreAttempted && !userHasMovedMap) {
              centerOnActiveLayer();
              bootViewportInitialized = true;
            }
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

      // Activate on-demand Freenet Tier B HD basemap tiles (12s P2P timeout for mobile/remote peers), Tier C & 73k search
      basemapTiles.setFetcher((blake3Hex, contractId) =>
        freenetWs ? freenetWs.fetchImmutablePublicChunk(blake3Hex, contractId, 12_000) : Promise.resolve(null)
      );
      tierCPacks.setFetcher(async (blake3Hex, contractId) => {
        if (!freenetWs) return null;
        if (!blake3Hex) {
          const res = await freenetWs.fetchMediaChunk(contractId, 20_000);
          return res.retired ? null : res.bytes;
        }
        return freenetWs.fetchImmutablePublicChunk(blake3Hex, contractId, 20_000, true);
      });
      communityStreets.setFetchers(
        (z10x, z10y) =>
          freenetWs ? freenetWs.fetchStreetIndex(z10x, z10y, liveNowTs(), 6_000) : Promise.resolve(null),
        (blake3Hex, contractId) =>
          freenetWs
            ? freenetWs.fetchImmutablePublicChunk(blake3Hex, contractId, 12_000, true)
            : Promise.resolve(null)
      );
      if (restoredTierCPacks.length > 0 || tierCPacks.listPendingRefs().length > 0) {
        void tierCPacks.restoreWorkspaceRefs(restoredTierCPacks);
      }
      map.render();

      // Restore persisted GPS immediately after delegate workspace load (don't wait behind LDI discovery!)
      // Only defer GPS centering when the URL carries an EXPLICIT shared point/coordinate (`p=` or `at=`),
      // NOT when the address bar merely holds the auto-synced active layer (`#l=layer-london-001`).
      const hasExplicitDeepLinkLocation = Boolean(pendingDeepLink?.pointId || pendingDeepLink?.at);
      if (pendingGpsPersist) {
        pendingGpsPersist = false;
        void persistWorkspace();
      } else if (restoredGpsPrefs?.enabled) {
        void maybeRestorePersistedGps(restoredGpsPrefs, !hasExplicitDeepLinkLocation);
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
      initialDelegateRestoreCompleted = true;

      // If opened via a shared deep link (?l=... or #l=...), resolve it from Freenet LDI / ShardManifest now!
      let resolvedDeepLink = false;
      if (pendingDeepLink) {
        const dl = pendingDeepLink;
        pendingDeepLink = null;
        const resolved = await resolveDeepLinkTarget(dl, true);
        if (resolved) {
          resolvedDeepLink = true;
          syncAddressBarToCurrentView();
        }
      }

      if (resolvedDeepLink) return;

      // Select & render preferred point AFTER boot status + LDI discovery complete so heavy media fetches never delay boot!
      if (bootPreferredPt) {
        map.setSelectedPoint(bootPreferredPt.pointId);
        renderInspector(bootPreferredPt);
      }
    } catch (err) {
      setNodeStatusUi("Node: WS/Delegate error (tap)", "warn");
      freenetIdentityStatus.textContent = "Identity: delegate unavailable (retrying…)";
      updatePersistenceNotice();
      freenetSyncStatus.textContent = `WS / Delegate init failed: ${(err as Error).message} — retrying automatically…`;
      // Resilient mobile boot retry: if the phone node is still restarting, keep retrying automatically!
      if (freenetWs && delegateRetryTimer === null) {
        const delay = delegateRetryDelayMs;
        delegateRetryDelayMs = Math.min(15_000, Math.round(delegateRetryDelayMs * 1.8));
        delegateRetryTimer = window.setTimeout(() => {
          delegateRetryTimer = null;
          if (!freenetWs) return;
          if (!freenetWs.connected) {
            void freenetWs.forceReconnectNow();
          } else if (!freenetWs.delegateReady) {
            void initAndRestoreDelegate();
          }
        }, delay);
      }
    } finally {
      delegateInitInFlight = false;
      if (delegateInitPending) {
        delegateInitPending = false;
        if (freenetWs?.connected && !freenetWs.delegateReady) {
          void initAndRestoreDelegate();
        } else if (freenetWs?.connected && freenetWs.delegateReady) {
          setNodeStatusUi("Node: LIVE + Delegate OK", "ok");
        }
      }
    }
  }

  const nodeProbe = await probeFreenetNode(resolveConfiguredNodeUrl());
  if (nodeProbe.webappId) resolvedWebappId = nodeProbe.webappId;
  nodeStatus.title = nodeProbe.detail;
  if (nodeProbe.mode === "gateway_reachable" && nodeProbe.wsUrl && wasm) {
    if (!nodeProbe.webappId) {
      setNodeStatusUi("Node: missing webappId", "warn");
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
            const decodedLayerId = decoded.points[0]?.layer_id_hex;
            const targetLayer =
              (decodedLayerId ? layers.find((l) => l.layerId === decodedLayerId) : undefined) ??
              layers.find((l) => getLayerBucketIds(l).includes(cid));
            if (!targetLayer) {
              freenetSyncStatus.textContent = `Live P2P UpdateNotification on ${cid.slice(0, 14)}… (${decoded.points.length} bucket pts for untracked layer)`;
              return;
            }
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
          setNodeStatusUi("Node: WS reconnecting…", "warn");
          updatePersistenceNotice();
          freenetSyncStatus.textContent = `Freenet WebSocket disconnected (${reason}).`;
        },
        () => {
          freenetSyncStatus.textContent = "Freenet WebSocket reconnected — re-verifying user-delegate v0.4…";
          void initAndRestoreDelegate();
        }
      );
      // Mobile wake / zombie-socket resilience: immediately wake up & verify socket when tab resumes or network returns!
      let wakeCheckAt = 0;
      let nodeCheckInFlight = false;
      const checkAndResumeNodeConnection = async (): Promise<void> => {
        if (!freenetWs || delegateInitInFlight || nodeCheckInFlight) return;
        const now = Date.now();
        if (now - wakeCheckAt < 1200) return;
        wakeCheckAt = now;
        if (!freenetWs.connected) {
          setNodeStatusUi("Node: reconnecting…", "warn");
          await freenetWs.forceReconnectNow();
          return;
        }
        if (!freenetWs.delegateReady) {
          await initAndRestoreDelegate();
          return;
        }
        nodeCheckInFlight = true;
        try {
          const alive = await freenetWs.verifyConnectionAlive(3_000);
          if (!alive) {
            setNodeStatusUi("Node: WS reconnecting…", "warn");
            await freenetWs.forceReconnectNow();
          }
        } finally {
          nodeCheckInFlight = false;
        }
      };
      document.addEventListener("visibilitychange", () => {
        if (document.visibilityState === "visible") {
          void checkAndResumeNodeConnection();
        }
      });
      window.addEventListener("online", () => {
        void checkAndResumeNodeConnection();
      });
      window.addEventListener("focus", () => {
        void checkAndResumeNodeConnection();
      });
      nodeStatus.addEventListener("click", async () => {
        if (!freenetWs || delegateInitInFlight || nodeCheckInFlight) return;
        if (freenetWs.connected && freenetWs.delegateReady) {
          // Already LIVE: run a silent non-destructive liveness check; only reconnect if the socket is actually dead.
          nodeCheckInFlight = true;
          try {
            const alive = await freenetWs.verifyConnectionAlive(3_000);
            if (!alive) {
              setNodeStatusUi("Node: reconnecting…", "warn");
              freenetSyncStatus.textContent = "Stale WebSocket detected — reconnecting to Freenet node…";
              await freenetWs.forceReconnectNow();
            }
          } finally {
            nodeCheckInFlight = false;
          }
          return;
        }
        if (!freenetWs.connected) {
          setNodeStatusUi("Node: reconnecting…", "warn");
          freenetSyncStatus.textContent = "Manual reconnect requested — reconnecting to Freenet node…";
          await freenetWs.forceReconnectNow();
          return;
        }
        await initAndRestoreDelegate();
      });

      await initAndRestoreDelegate();
    }
  } else {
    setNodeStatusUi("Node: Offline preview", "idle");
    freenetIdentityStatus.textContent = storageWritable
      ? "Identity: offline localStorage preview"
      : "Identity: ephemeral session-only preview";
    let resolvedOfflineLink = false;
    if (pendingDeepLink) {
      const dl = pendingDeepLink;
      pendingDeepLink = null;
      resolvedOfflineLink = await resolveDeepLinkTarget(dl, false);
      syncAddressBarToCurrentView();
    }
    if (loaded.gpsPrefs?.enabled) {
      void maybeRestorePersistedGps(loaded.gpsPrefs, !resolvedOfflineLink);
    }
  }

  const btnDiscoverLdiSidebar = document.getElementById("btn-freenet-discover-ldi") as HTMLButtonElement | null;
  btnDiscoverLdiSidebar?.addEventListener("click", async () => {
    const vp = map.getViewport();
    if (!freenetWs?.connected) {
      const msg = "Offline preview — open via Freenet node to query live LDI.";
      freenetSyncStatus.textContent = msg;
      vitalityStatus.textContent = msg;
      return;
    }
    btnDiscoverLdiSidebar.disabled = true;
    btnDiscoverLdiSidebar.textContent = "⏳ Searching…";
    const startMsg = `Querying Freenet LDI near ${vp.centerLat.toFixed(2)}, ${vp.centerLon.toFixed(2)}…`;
    freenetSyncStatus.textContent = startMsg;
    vitalityStatus.textContent = startMsg;
    try {
      const res = await discoverFromFreenetLdi(true, true);
      const netTotal = layers.filter((l) => !DEFAULT_DEMO_LAYER_IDS.has(l.layerId) && !hiddenLayerIds.has(l.layerId)).length;
      freenetSyncStatus.textContent = `LDI Discovery OK! +${res.discoveredCount} new network layer(s), ${res.syncedPoints} live point(s) synced across ShardManifest buckets.`;
      vitalityStatus.textContent =
        res.discoveredCount > 0
          ? `✓ LDI near ${vp.centerLat.toFixed(2)}, ${vp.centerLon.toFixed(2)}: +${res.discoveredCount} new layer(s), ${res.syncedPoints} live pt(s) (${netTotal} in directory).`
          : `✓ Checked LDI near ${vp.centerLat.toFixed(2)}, ${vp.centerLon.toFixed(2)}: no new layers here (${netTotal} in directory).`;
    } catch (err) {
      const errMsg = `LDI discovery error: ${(err as Error).message}`;
      freenetSyncStatus.textContent = errMsg;
      vitalityStatus.textContent = errMsg;
    } finally {
      btnDiscoverLdiSidebar.disabled = false;
      btnDiscoverLdiSidebar.textContent = "Discover Here (LDI)";
    }
  });

  document.getElementById("btn-freenet-register-del")?.addEventListener("click", async () => {
    if (!freenetWs) {
      freenetSyncStatus.textContent = "Connect via live Freenet WebContainer (or ?node=...&webapp=...) first.";
      return;
    }
    await initAndRestoreDelegate();
  });

  const freenetMnemonicBox = document.getElementById("freenet-mnemonic-box") as HTMLTextAreaElement | null;
  const freenetMnemonicGrid = document.getElementById("freenet-mnemonic-grid") as HTMLElement | null;
  const btnCopyMnemonic = document.getElementById("btn-freenet-copy-mnemonic") as HTMLButtonElement | null;

  async function importSeedMaterial(rawInput: string, clearEl?: HTMLInputElement | HTMLTextAreaElement | null): Promise<void> {
    if (!freenetWs?.delegateReady) {
      freenetSyncStatus.textContent = "Active user-delegate required to import identity seed.";
      return;
    }
    let parsed: { seedHex: string; format: "bip39-24" | "hex-64" };
    try {
      parsed = parseSeedInputToHex(rawInput);
    } catch (err) {
      freenetSyncStatus.textContent = `Invalid seed/mnemonic: ${(err as Error).message}`;
      return;
    }
    const fmtLabel = parsed.format === "bip39-24" ? "24-word BIP39 phrase" : "64-hex seed";
    const confirmedSeed = await openAppConfirm({
      title: "Restore / Overwrite Identity?",
      message:
        `Overwrite the current Ed25519 identity in user-delegate using this ${fmtLabel}? Make sure you backed up the existing 24 words first.`,
      confirmLabel: "Restore Identity",
      danger: true,
    });
    if (!confirmedSeed) {
      freenetSyncStatus.textContent = "Seed import cancelled.";
      return;
    }
    try {
      const pk = await freenetWs.importBackupSeedHex(parsed.seedHex);
      pqSeedCache = null;
      freenetIdentityStatus.textContent = `Identity: pk:${pk.slice(0, 16)}… (imported into user-delegate v0.4)`;
      freenetIdentityStatus.dataset.pk = pk;
      freenetIdentityStatus.title = `Full Ed25519 public key: ${pk}`;
      if (clearEl) clearEl.value = "";
      if (freenetMnemonicGrid) {
        freenetMnemonicGrid.style.display = "none";
        freenetMnemonicGrid.innerHTML = "";
      }
      if (btnCopyMnemonic) btnCopyMnemonic.style.display = "none";
      refreshLayerView();
      freenetSyncStatus.textContent = `Imported Ed25519 identity pk:${pk.slice(0, 14)}… into user-delegate (${fmtLabel}).`;
    } catch (err) {
      freenetSyncStatus.textContent = `Import seed error: ${(err as Error).message}`;
    }
  }

  const btnExportMnemonic = document.getElementById("btn-freenet-export-mnemonic") as HTMLButtonElement | null;
  const freenetBackupDetails = document.getElementById("freenet-backup-details") as HTMLDetailsElement | null;
  let mnemonicRevealed = false;

  function hideRevealedMnemonic(silent = false): void {
    mnemonicRevealed = false;
    if (freenetMnemonicGrid) {
      freenetMnemonicGrid.innerHTML = "";
      freenetMnemonicGrid.style.display = "none";
    }
    if (freenetMnemonicBox) freenetMnemonicBox.value = "";
    if (btnCopyMnemonic) btnCopyMnemonic.style.display = "none";
    if (btnExportMnemonic) {
      btnExportMnemonic.textContent = tr("sync.export_24");
      btnExportMnemonic.classList.add("primary");
      btnExportMnemonic.title = "Reveal your 24-word BIP39 recovery phrase from user-delegate";
    }
    if (!silent) {
      freenetSyncStatus.textContent = "24-word BIP39 recovery phrase hidden & cleared from screen.";
    }
  }

  freenetBackupDetails?.addEventListener("toggle", () => {
    if (!freenetBackupDetails.open && mnemonicRevealed) {
      hideRevealedMnemonic(true);
    }
  });

  btnExportMnemonic?.addEventListener("click", async () => {
    if (mnemonicRevealed) {
      hideRevealedMnemonic(false);
      return;
    }
    if (!freenetWs?.delegateReady) {
      freenetSyncStatus.textContent = "Active user-delegate required to export 24-word BIP39 phrase.";
      return;
    }
    try {
      const seedHex = await freenetWs.exportBackupSeedHex();
      const mnemonic = entropyHexToMnemonic24(seedHex);
      const words = mnemonic.split(" ");
      if (freenetMnemonicBox) freenetMnemonicBox.value = mnemonic;
      if (freenetMnemonicGrid) {
        freenetMnemonicGrid.innerHTML = words
          .map((w, i) => `<span class="mnemonic-word"><span class="mn-idx">${i + 1}.</span>${w}</span>`)
          .join("");
        freenetMnemonicGrid.style.display = "grid";
      }
      if (btnCopyMnemonic) btnCopyMnemonic.style.display = "inline-flex";
      mnemonicRevealed = true;
      btnExportMnemonic.textContent = tr("sync.hide_24");
      btnExportMnemonic.classList.remove("primary");
      btnExportMnemonic.title = "Hide & clear the 24-word BIP39 recovery phrase from screen";
      freenetSyncStatus.textContent = `Exported 24-word BIP39 phrase for pk:${freenetWs.identityPublicKeyHex?.slice(0, 12)}… (save offline!).`;
    } catch (err) {
      freenetSyncStatus.textContent = `Export 24 words error: ${(err as Error).message}`;
    }
  });

  btnCopyMnemonic?.addEventListener("click", async () => {
    const val = freenetMnemonicBox?.value.trim() ?? "";
    if (!val) return;
    const copied = await copyTextReliable(val);
    freenetSyncStatus.textContent = copied
      ? "✓ 24-word BIP39 phrase copied to clipboard (paste into an offline backup & clear clipboard)."
      : "Select & copy the 24 words above.";
  });

  document.getElementById("btn-freenet-restore-mnemonic")?.addEventListener("click", async () => {
    await importSeedMaterial(freenetMnemonicBox?.value ?? "", freenetMnemonicBox);
    if (mnemonicRevealed) hideRevealedMnemonic(true);
  });

  async function rotateIdentityToFreshKey(): Promise<string> {
    const freshSeedHex = random32BytesHex();
    if (freenetWs?.delegateReady) {
      const newPk = await freenetWs.importBackupSeedHex(freshSeedHex);
      pqSeedCache = null;
      freenetIdentityStatus.textContent = `Identity: pk:${newPk.slice(0, 16)}… (fresh Ed25519 key in user-delegate v0.4)`;
      return newPk;
    }
    offlineSeedHex = freshSeedHex;
    pqSeedCache = null;
    if (storageWritable) {
      try {
        window.localStorage.setItem("geolattice_offline_ed25519_seed_v1", freshSeedHex);
      } catch {
        // ignore
      }
    }
    const pseudoPk = wasm ? wasm.blake3Hex(freshSeedHex) : freshSeedHex;
    freenetIdentityStatus.textContent = `Identity: pk:${pseudoPk.slice(0, 16)}… (fresh offline key)`;
    return pseudoPk;
  }

  document.getElementById("btn-freenet-burn-identity")?.addEventListener("click", async () => {
    const curPk = freenetWs?.identityPublicKeyHex ?? null;
    const ownedCount = curPk ? layers.filter((l) => l.ownerPk === curPk).length : 0;
    const okBurn = await openAppConfirm({
      title: "🔄 Burn Current Identity & Generate New Key?",
      message: "Overwrite your local Ed25519 private key with a brand new random identity.",
      details: [
        { label: "Current key", value: curPk ? `pk:${curPk.slice(0, 14)}… (will be destroyed)` : "Offline preview key" },
        {
          label: "Owned layers",
          value:
            ownedCount > 0
              ? `${ownedCount} layer(s) in workspace will become third-party / non-owned`
              : "No owned layers in current workspace",
        },
        { label: "Workspace", value: "Saved layers & favorites remain on this device (read-only / forkable)" },
      ],
      note: "IRREVERSIBLE without your 24 BIP39 backup words! Export & save your 24 words first if you ever want owner control (ModFilter, Canary, SafetyMod, media retirement) over layers published with this key. Published layers stay on Freenet P2P.",
      confirmLabel: "Burn & Generate New Key",
      danger: true,
    });
    if (!okBurn) return;
    try {
      hideRevealedMnemonic(true);
      freenetSeedBox.value = "";
      const newPk = await rotateIdentityToFreshKey();
      rebuildLayerDropdown();
      refreshLayerView();
      if (selectedPoint) renderInspector(selectedPoint);
      freenetSyncStatus.textContent = `✓ Previous identity burned. Active new identity: pk:${newPk.slice(0, 16)}… (old layers are now non-owned).`;
    } catch (err) {
      freenetSyncStatus.textContent = `New identity error: ${(err as Error).message}`;
    }
  });

  document.getElementById("btn-freenet-wipe-all")?.addEventListener("click", async () => {
    const curPk = freenetWs?.identityPublicKeyHex ?? null;
    const customLayerCount = layers.filter((l) => !DEFAULT_DEMO_LAYER_IDS.has(l.layerId) || Boolean(l.freenetLayerContractId)).length;
    const packCount = tierCPacks.listPacks().length;
    const okStep1 = await openAppConfirm({
      title: "🔥 Wipe Identity & All Local Data?",
      message: "Permanently destroy your current identity AND erase all local GeoLattice workspace data on this device.",
      details: [
        { label: "Identity", value: curPk ? `pk:${curPk.slice(0, 14)}… → replaced with a fresh random key` : "Replaced with a fresh random key" },
        {
          label: "Local data",
          value: `${customLayerCount} custom/live layer(s), ${hiddenLayerIds.size} hidden, ${packCount} street pack(s), favorites & GPS prefs will be erased`,
        },
        { label: "Freenet P2P", value: "Already-published layers remain on the network, unlinked from your new identity" },
      ],
      note: "IRREVERSIBLE without your 24 BIP39 backup words & Workspace JSON export! GeoLattice and user-delegate will keep zero history of your previous identity.",
      confirmLabel: "Continue to Final Confirm",
      danger: true,
    });
    if (!okStep1) return;
    const okStep2 = await openAppConfirm({
      title: "⚠ Final Confirmation — Erase Everything?",
      message: `Confirm to permanently destroy ${curPk ? `pk:${curPk.slice(0, 14)}…` : "your current identity"} and reset GeoLattice to a clean initial state.`,
      confirmLabel: "🔥 Wipe Now",
      danger: true,
    });
    if (!okStep2) return;
    try {
      hideRevealedMnemonic(true);
      freenetSeedBox.value = "";
      stopTimeMachinePlay();
      disableGps();
      clearMediaPreviewCache();
      clearPersistedWorkspace();
      await tierCPacks.clearAllPacks();
      communityStreets.resetPreferences();
      try {
        if (isLocalStorageWritable()) window.localStorage.removeItem(COMMUNITY_STREETS_PREFS_KEY);
      } catch {
        // ignore
      }
      if (tierCCommunityAutoEl) tierCCommunityAutoEl.checked = true;
      const newPk = await rotateIdentityToFreshKey();
      reports.length = 0;
      hiddenLayerIds.clear();
      overlayLayerIds = [];
      crossedLayerId = null;
      compareBaseTs = null;
      selectedPoint = null;
      const fresh = createInitialLayers();
      layers.splice(0, layers.length, ...fresh);
      activeLayerIdx = 0;
      await persistWorkspace();
      rebuildLayerDropdown();
      renderInspector(null);
      map.setSelectedPoint(null);
      centerOnActiveLayer();
      refreshLayerView();
      freenetSyncStatus.textContent = `✓ Full wipe complete! Fresh identity pk:${newPk.slice(0, 16)}… & clean workspace saved.`;
      showMapActionToast({
        live: false,
        text: `🔥 Identity burned & local workspace wiped (new pk:${newPk.slice(0, 10)}…)`,
      });
    } catch (err) {
      freenetSyncStatus.textContent = `Wipe error: ${(err as Error).message}`;
    }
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
    await importSeedMaterial(freenetSeedBox.value, freenetSeedBox);
  });

  document.getElementById("btn-copy-pq-bundle")?.addEventListener("click", async () => {
    if (!wasm) {
      freenetSyncStatus.textContent = "WASM engine still loading.";
      return;
    }
    try {
      const seedHex = await resolveCurrentPqSeedHex();
      const pub = wasm.derivePqPublicBundle(seedHex);
      pqBundleBox.value = pub.bundle_cbor_hex;
      pqBundleBox.select();
      const copied = await copyTextReliable(pub.bundle_cbor_hex);
      freenetSyncStatus.textContent = `PQ Public Bundle ready (ML-KEM-768 ${pub.mlkem768_ek_bytes} B + X25519 · hash=${pub.bundle_hash_hex.slice(0, 12)}…)${copied ? " — copied to clipboard!" : " — select & copy from box."}`;
    } catch (err) {
      freenetSyncStatus.textContent = `PQ bundle error: ${(err as Error).message}`;
    }
  });

  // Block 1: Full Workspace JSON Export & Import (enables safe migration across devices!)
  document.getElementById("btn-freenet-export-ws")?.addEventListener("click", () => {
    const payload = buildWorkspaceForStorage(false);
    const json = JSON.stringify(payload, null, 2);
    const blob = new Blob([json], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `geolattice-workspace-${Date.now()}.json`;
    a.style.display = "none";
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 10_000);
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
      const confirmedWs = await openAppConfirm({
        title: "Replace Workspace?",
        message: `Replace current workspace (${layers.length} layers) with ${candidateLayers.length} imported layer(s)?`,
        confirmLabel: "Replace Workspace",
        danger: true,
      });
      if (!confirmedWs) {
        freenetSyncStatus.textContent = "Workspace import cancelled.";
        return;
      }
      const foreignOwners = freenetWs?.identityPublicKeyHex
        ? candidateLayers.filter(
            (l) => l.freenetLayerContractId && l.ownerPk !== freenetWs?.identityPublicKeyHex
          ).length
        : 0;
      stopTimeMachinePlay();
      selectedPoint = null;
      overlayLayerIds = [];
      crossedLayerId = null;
      compareBaseTs = null;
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
      syncTimeMachineRangeForLayer(layers[activeLayerIdx]);
      let syncedPts = 0;
      if (freenetWs?.connected && layers[activeLayerIdx]) {
        syncedPts = await syncAllLayerContractsFromNode(layers[activeLayerIdx], true);
      }
      await persistWorkspace();
      rebuildLayerDropdown();
      renderInspector(null);
      centerOnActiveLayer();
      refreshLayerView();
      const ownerWarn =
        foreignOwners > 0
          ? ` (note: ${foreignOwners} imported layer(s) belong to another owner key — import matching seed to retire media/update canary)`
          : "";
      freenetSyncStatus.textContent = `Imported workspace OK (${layers.length} layers, ${syncedPts} live bucket pts synced & persisted).${ownerWarn}`;
    } catch (err) {
      freenetSyncStatus.textContent = `Import workspace error: ${(err as Error).message}`;
    } finally {
      freenetImportWsFile.value = "";
    }
  });

  /** Upload any local-only draft points sitting inside a newly published layer so ZERO local pins are ever left behind. */
  async function syncLocalDraftPointsToFreenet(
    layer: CivicLayer,
    report: (msg: string) => void
  ): Promise<number> {
    if (!freenetWs?.delegateReady || !layer.freenetLayerContractId) return 0;
    const pending = layer.points.filter(
      (p) => !p.freenetBucketContractId && !p.freenetPointHeavyContractId && !p.tags.includes("freenet-p2p")
    );
    if (pending.length === 0) return 0;
    let synced = 0;
    const nowTs = liveNowTs();
    for (let i = 0; i < pending.length; i++) {
      const pt = pending[i];
      report(`Syncing local pin ${i + 1}/${pending.length} to Freenet…`);
      try {
        const c = geometryCentroid(pt.geometry);
        const cleanTags = Array.from(
          new Set([...pt.tags.filter((t) => t !== "offline-preview"), "freenet-p2p"])
        );
        if (layer.weightClass === "Heavy") {
          const pubH = await freenetWs.publishHeavyPointAndTile(layer, {
            lat: c.lat,
            lon: c.lon,
            geometry: pt.geometry,
            vocabCode: pt.vocabCode,
            provenance: pt.provenance,
            createdTs: Math.min(nowTs, pt.createdTs || nowTs),
            bodyText: pt.bodyText,
            tags: cleanTags,
            dagParentsHex: [],
            isEvent: Boolean(pt.isEvent),
          });
          const isNewShard = !layer.freenetTileIndices?.[pubH.shardKey];
          layer.freenetTileIndices = layer.freenetTileIndices ?? {};
          layer.freenetTileIndices[pubH.shardKey] = {
            contractId: pubH.tileContractId,
            keyHex: pubH.tileKeyHex,
            cell: pubH.pointCellU64,
            epoch: pubH.epoch,
            floorQ8: layer.pointPowFloorQ8,
            ownerPk: layer.ownerPk,
          };
          if (isNewShard || !layer.freenetShardManifestContractId) {
            try {
              const reg = await freenetWs.registerActiveShardInManifest(
                layer,
                pubH.pointCellU64,
                pubH.epoch,
                layer.pointPowFloorQ8,
                layer.ownerPk
              );
              layer.freenetShardManifestContractId = reg.manifestContractId;
              layer.freenetShardManifestKeyHex = reg.manifestKeyHex;
            } catch {
              // non-fatal
            }
          }
          pt.pointId = pubH.pointIdHex;
          pt.layerId = layer.layerId;
          pt.authorPk = pubH.authorPkHex;
          pt.authorLabel = `pk:${pubH.authorPkHex.slice(0, 8)}`;
          pt.tags = cleanTags;
          pt.freenetBucketContractId = pubH.tileContractId;
          pt.freenetPointHeavyContractId = pubH.pointHeavyContractId;
          pt.freenetPointHeavyKeyHex = pubH.pointHeavyKeyHex;
          pt.headerCborHex = pubH.headerCborHex;
          pt.heavyBodyLoaded = true;
          synced += 1;
        } else {
          const pub = await freenetWs.publishPointToBucket(layer, {
            lat: c.lat,
            lon: c.lon,
            geometry: pt.geometry,
            vocabCode: pt.vocabCode,
            provenance: pt.provenance,
            createdTs: Math.min(nowTs, pt.createdTs || nowTs),
            bodyText: pt.bodyText,
            tags: cleanTags,
            dagParentsHex: [],
          });
          const isNewShard = !layer.freenetBuckets?.[pub.shardKey];
          layer.freenetBucketContractId = pub.bucketContractId;
          layer.freenetBucketKeyHex = pub.bucketKeyHex;
          layer.freenetBuckets = layer.freenetBuckets ?? {};
          layer.freenetBuckets[pub.shardKey] = {
            contractId: pub.bucketContractId,
            keyHex: pub.bucketKeyHex,
            cell: pub.pointCellU64,
            epoch: pub.epoch,
            floorQ8: layer.pointPowFloorQ8,
            ownerPk: layer.ownerPk,
          };
          if (isNewShard || !layer.freenetShardManifestContractId) {
            try {
              const reg = await freenetWs.registerActiveShardInManifest(
                layer,
                pub.pointCellU64,
                pub.epoch,
                layer.pointPowFloorQ8,
                layer.ownerPk
              );
              layer.freenetShardManifestContractId = reg.manifestContractId;
              layer.freenetShardManifestKeyHex = reg.manifestKeyHex;
            } catch {
              // non-fatal
            }
          }
          pt.pointId = pub.pointIdHex;
          pt.layerId = layer.layerId;
          pt.authorPk = pub.authorPkHex;
          pt.authorLabel = `pk:${pub.authorPkHex.slice(0, 8)}`;
          pt.tags = cleanTags;
          pt.freenetBucketContractId = pub.bucketContractId;
          synced += 1;
        }
      } catch {
        // Keep unsynced local pin intact so user never loses it on a transient error
      }
    }
    return synced;
  }

  async function publishLayerToFreenetNow(
    layer: CivicLayer,
    onStatus?: (msg: string) => void,
    skipConfirm = false
  ): Promise<boolean> {
    const report = (msg: string) => {
      freenetSyncStatus.textContent = msg;
      onStatus?.(msg);
    };
    if (!freenetWs?.delegateReady) {
      report("Connect via live Freenet node with verified user-delegate first.");
      return false;
    }
    // Guard against overwriting another owner's already-published layer
    if (
      layer.freenetLayerContractId &&
      layer.ownerPk &&
      freenetWs.identityPublicKeyHex &&
      layer.ownerPk !== freenetWs.identityPublicKeyHex
    ) {
      report(
        `Publish refused: this layer belongs to pk:${layer.ownerPk.slice(0, 12)}…. Use 1-Click Hard Fork to publish your own copy.`
      );
      return false;
    }
    // Idempotent Publish: if this owned layer is ALREADY LIVE on Freenet, never create a duplicate layer —
    // simply sync any remaining unsynced local pins and confirm live contract IDs!
    if (
      layer.freenetLayerContractId &&
      freenetWs.identityPublicKeyHex &&
      layer.ownerPk === freenetWs.identityPublicKeyHex
    ) {
      const unsyncedLocal = layer.points.filter((pt) => !pt.freenetBucketContractId);
      if (unsyncedLocal.length > 0) {
        const okSync = await openAppConfirm({
          title: `🌐 Sync ${unsyncedLocal.length} Local Feature(s) to Freenet?`,
          message: "This layer is already live on Freenet. Confirm to sign and publish your remaining local draft feature(s).",
          details: [
            { label: "Layer", value: `${layer.name} (${layer.weightClass})` },
            { label: "Pending", value: `${unsyncedLocal.length} unsynced local feature(s)` },
            { label: "Signed by", value: shortSignerPk() },
          ],
          note: "Public & permanent: synced features will be distributed on Freenet P2P and cannot be centrally erased.",
          confirmLabel: "Sync to Freenet",
        });
        if (!okSync) {
          report("Sync cancelled — local draft feature(s) remain on this device only.");
          return false;
        }
      }
      const syncedLocal = await syncLocalDraftPointsToFreenet(layer, report);
      freenetContractIdInput.value = layer.freenetLayerContractId;
      syncTimeMachineRangeForLayer(layer);
      await persistWorkspace();
      refreshLayerView();
      const ldiPart = layer.freenetLdiContractId ? ` · LDI=${layer.freenetLdiContractId.slice(0, 12)}…` : "";
      const metaPart = layer.freenetModFilterContractId ? ` · Meta=${layer.freenetModFilterContractId.slice(0, 10)}…` : "";
      const pinPart = syncedLocal > 0 ? ` · +${syncedLocal} local pin(s) synced` : "";
      report(
        `Published LIVE on Freenet! ContractId=${layer.freenetLayerContractId} · layerId=${layer.layerId.slice(0, 12)}… · Canary seq=${layer.ownerCanarySeq ?? 1}${ldiPart}${metaPart}${pinPart} · persisted in delegate.`
      );
      return true;
    }

    if (!skipConfirm) {
      const scopeStr =
        formatLdiScopeLabel(layer.ldiTier) + (layer.ldiProtectedSlot ? " · 🛡 Protected 22-bit PoW" : "");
      const okPublishLayer = await openAppConfirm({
        title: "🌐 Publish Layer to Freenet P2P?",
        message: "You are about to publish this layer publicly to the Freenet peer-to-peer network (LayerContract + LDI discovery).",
        details: [
          { label: "Layer", value: `${layer.name} (${layer.weightClass})` },
          {
            label: "Contents",
            value:
              layer.points.length > 0
                ? `${layer.points.length} feature(s) will also be published`
                : "Empty layer (you can add pins, lines & areas after)",
          },
          { label: "Discovery", value: scopeStr },
          { label: "Signed by", value: shortSignerPk() },
        ],
        note: "Public & permanent: once distributed on Freenet P2P, no central server can erase it. You can later hide points via optional ModFilter, and anyone can fork the layer.",
        confirmLabel: "Publish to Freenet",
      });
      if (!okPublishLayer) {
        report("Publish cancelled — layer stays local on this device.");
        return false;
      }
    }
    const prevLayerId = layer.layerId;
    const nowTs = liveNowTs();
    report("Solving curve PoW & signing LayerContract v0.2 + OwnerCanary seq=1…");
    try {
      const res = await freenetWs.publishLayerContract(layer, {
        declaredTs: nowTs,
        onProgress: (msg) => {
          report(msg);
        },
      });
      layer.layerId = res.layerIdHex;
      layer.ownerPk = res.creatorPkHex;
      layer.genesisPointPowFloorQ8 = layer.genesisPointPowFloorQ8 ?? layer.pointPowFloorQ8;
      layer.freenetLayerContractId = res.contractId;
      layer.freenetLayerKeyHex = res.contractKeyHex;
      layer.freenetH3Cell = res.h3CellU64;
      layer.freenetGenesisCborHex = res.genesisCborHex;
      layer.genesisOwnerPk = layer.genesisOwnerPk ?? layer.ownerPk;
      layer.ownerCanarySeq = Math.max(layer.ownerCanarySeq ?? 0, res.initialCanarySeq);
      layer.ownerCanaryTs = nowTs;
      if (prevLayerId !== res.layerIdHex) {
        layer.freenetBucketContractId = undefined;
        layer.freenetBucketKeyHex = undefined;
        layer.freenetBuckets = {};
        layer.freenetTileIndices = {};
        layer.freenetBucketPointCounts = {};
        layer.freenetModFilterContractId = undefined;
        layer.freenetModFilterKeyHex = undefined;
        layer.freenetSignalContractId = undefined;
        layer.freenetSignalKeyHex = undefined;
        layer.freenetShardManifestContractId = undefined;
        layer.freenetShardManifestKeyHex = undefined;
        overlayLayerIds = overlayLayerIds.map((id) => (id === prevLayerId ? res.layerIdHex : id));
        if (crossedLayerId === prevLayerId) crossedLayerId = res.layerIdHex;
        if (hiddenLayerIds.delete(prevLayerId)) hiddenLayerIds.add(res.layerIdHex);
      }

      // Multi-user discovery: announce layer into public ownerless LdiAnnounceContract!
      let ldiNote = "";
      try {
        report("Announcing layer in public Freenet LdiAnnounceContract…");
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
        report("Publishing signed layer title & description to Owner ModFilterContract…");
        const bundled = resolveBundledPackForShare(layer, layer.center);
        if (bundled) {
          layer.recommendedTierCPackCid = bundled.cid;
          layer.recommendedTierCPackName = bundled.name;
        }
        const layerRating = sanitizeContentRating(layer.contentRating);
        const metaPayload = JSON.stringify({
          n: layer.name.slice(0, 100),
          d: (layer.description || "").slice(0, 220),
          ...(layerRating !== "General" ? { r: layerRating } : {}),
          ...(bundled ? { p: bundled.cid, pn: bundled.name.slice(0, 48) } : {}),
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
          report("Publishing signed + PoW ForkNotice to parent layer's JoinContract…");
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

      const syncedLocal = await syncLocalDraftPointsToFreenet(layer, report);
      const localPinNote = syncedLocal > 0 ? ` · +${syncedLocal} local pin(s) synced` : "";

      freenetContractIdInput.value = res.contractId;
      syncTimeMachineRangeForLayer(layer);
      await persistWorkspace();
      rebuildLayerDropdown();
      refreshLayerView();
      report(
        `Published LIVE on Freenet! ContractId=${res.contractId} · layerId=${res.layerIdHex.slice(0, 12)}… · PoW=${res.creationPowBits.toFixed(2)} bits · Canary seq=${res.initialCanarySeq}${ldiNote}${metaNote}${forkNoticeNote}${localPinNote} · persisted in delegate.`
      );
      showMapActionToast({
        live: true,
        text: `✅ "${layer.name}" is now LIVE on Freenet${syncedLocal > 0 ? ` (+${syncedLocal} local pin${syncedLocal === 1 ? "" : "s"} synced)` : ""}`,
        shareCtx: { layerId: layer.layerId, pointId: layer.points[0]?.pointId ?? "" },
      });
      return true;
    } catch (err) {
      report(`PUT error: ${(err as Error).message}`);
      return false;
    }
  }

  document.getElementById("btn-freenet-put-layer")?.addEventListener("click", async () => {
    const layer = layers[activeLayerIdx];
    if (!layer) {
      freenetSyncStatus.textContent = "Create or unhide a layer first before publishing.";
      return;
    }
    await publishLayerToFreenetNow(layer);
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
        layer?.freenetMediaContracts,
        true,
        layer?.pqExifEnvelopes
      );
      if (res.decodedBucketPoints !== null) {
        if (!layer) {
          freenetSyncStatus.textContent = `GET OK on ${cid.slice(0, 14)}… (${res.stateBytes} B · ${res.decodedBucketPoints.length} bucket pts, no active layer selected).`;
          return;
        }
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
        if (layer) {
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
        }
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
        if (layer && res.decodedSignals.successions.length > 0) {
          mergeLayerSuccessions(layer, res.decodedSignals.successions);
          refreshLayerView();
        }
        freenetSyncStatus.textContent = `GET + SUBSCRIBE OK on ${cid.slice(0, 14)}… (${res.stateBytes} B SignalContract · reports=${res.decodedSignals.reports.length}, successions=${res.decodedSignals.successions.length}, total=${res.decodedSignals.total_signals}).`;
      } else if (res.decodedJoinNotices !== null) {
        if (layer) {
          layer.forkNotices = res.decodedJoinNotices.forkNotices;
          refreshLayerView();
        }
        freenetSyncStatus.textContent = `GET + SUBSCRIBE OK on ${cid.slice(0, 14)}… (${res.stateBytes} B JoinContract · fork_notices=${res.decodedJoinNotices.forkNotices.length}, members=${res.decodedJoinNotices.memberCount}).`;
      } else if (res.decodedMediaChunk !== null) {
        const exifSource =
          wasm && res.decodedMediaChunk.data_hex
            ? wasm.extractExifCaptureDay(res.decodedMediaChunk.data_hex).source
            : "none";
        freenetSyncStatus.textContent = `GET + SUBSCRIBE OK on ${cid.slice(0, 14)}… (${res.stateBytes} B MediaChunkContract · retired=${res.decodedMediaChunk.retired}, bytes=${res.decodedMediaChunk.size_bytes}, exif=${exifSource}).`;
      } else if (res.decodedTileIndex !== null) {
        let added = 0;
        if (layer) {
          const existingById = new Map(layer.points.map((p) => [p.pointId, p]));
          for (const pin of res.decodedTileIndex.points) {
            if (pin.layerId === layer.layerId && !existingById.has(pin.pointId)) {
              layer.points.push(pin);
              added += 1;
            }
          }
          if (added > 0) refreshLayerView();
        }
        freenetSyncStatus.textContent = `GET + SUBSCRIBE OK on ${cid.slice(0, 14)}… (${res.stateBytes} B TileIndexContract · ${res.decodedTileIndex.points.length} pin(s), +${added} merged).`;
      } else if (res.decodedPointHeavy !== null) {
        const pt = res.decodedPointHeavy.point;
        if (pt && layer && pt.layerId === layer.layerId) {
          const ex = layer.points.find((p) => p.pointId === pt.pointId);
          if (ex) Object.assign(ex, pt);
          else layer.points.push(pt);
          refreshLayerView();
          map.setSelectedPoint(pt.pointId);
          renderInspector(pt);
        }
        freenetSyncStatus.textContent = `GET + SUBSCRIBE OK on ${cid.slice(0, 14)}… (${res.stateBytes} B PointHeavyContract · point=${pt?.pointId.slice(0, 12) ?? "empty"}… · revisions=${res.decodedPointHeavy.revisionCount} · transcripts=${res.decodedPointHeavy.transcriptCount}).`;
      } else if (res.decodedMediaManifest !== null) {
        freenetSyncStatus.textContent = `GET + SUBSCRIBE OK on ${cid.slice(0, 14)}… (${res.stateBytes} B MediaManifestContract · blob=${res.decodedMediaManifest.blobHashHex.slice(0, 12)}… · ${res.decodedMediaManifest.chunkCount} chunks · ${(res.decodedMediaManifest.totalSizeBytes / 1024).toFixed(1)} KB).`;
      } else {
        freenetSyncStatus.textContent = `GET + SUBSCRIBE OK on ${cid.slice(0, 14)}… (${res.stateBytes} B CBOR state).`;
      }
    } catch (err) {
      freenetSyncStatus.textContent = `GET error: ${(err as Error).message}`;
    }
  });

  if (!gpsState.reading && !gpsAutoRestoreAttempted && !bootViewportInitialized && !userHasMovedMap) {
    centerOnActiveLayer();
  }
  refreshLayerView();
  maybeShowMapContextHint();
}

void bootstrap();
