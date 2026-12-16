/**
 * Scalable Layer Explorer (replaces the flat `<select>` dropdown for 10s–1000s of layers).
 *
 * Pure query/sort/paginate engine (`queryExplorerLayers`) + responsive desktop modal / mobile sheet UI.
 * Keeps `Subscribed ★` / owned layers separate from ephemeral LDI `Network` layers and built-in `Samples`.
 */

import {
  classifyLayerBuckets,
  computeEvergreenVitality,
  computeNetworkMedianDeboost,
  DEFAULT_EXPLORER_GOV_PREFS,
  ensureLayerGovDefaults,
  evaluatePowSignalDetailed,
  evaluatePresidioStatus,
  PowSignalEvaluation,
  sanitizeContentRating,
} from "../governance/zeroCreator";
import { t as tr } from "../i18n";
import { isLayerFavorite } from "../state/workspaceHelper";
import { CivicLayer, ContentRating, Coord, ExplorerGovernancePrefs, inferLayerTopic, LayerTopic } from "../types/model";

export type ExplorerTab = "area" | "subscribed" | "global" | "network" | "samples" | "hidden";
export type ExplorerFilter = "all" | "Light" | "Heavy" | "Evergreen" | "Mine";
export type ExplorerSort = "score" | "nearest" | "evergreen" | "newest";

export interface GeoBounds {
  minLat: number;
  maxLat: number;
  minLon: number;
  maxLon: number;
}

export interface ExplorerLayerRow {
  layer: CivicLayer;
  index: number;
  distanceKm: number | null;
  inArea: boolean;
  isSample: boolean;
  isSubscribed: boolean;
  isMine: boolean;
  isHidden: boolean;
  evergreenScore: number;
  rankScore: number;
  signalStatus: "Normal" | "Contested" | "Deboosted";
  signalEval: PowSignalEvaluation;
  contentRating: ContentRating;
  latestTs: number;
}

export interface ExplorerQueryResult {
  totalMatching: number;
  pageItems: ExplorerLayerRow[];
  remaining: number;
  tabCounts: Record<ExplorerTab, number>;
  skippedEmptyCount: number;
  hiddenDeboostedCount: number;
  hiddenNsfwCount: number;
  cappedCreatorCount: number;
}

const TIER_LABELS: Record<number, string> = {
  0: "Global",
  1: "Res0",
  2: "Res1",
  3: "Res2",
};

export function haversineKm(a: Coord, b: Coord): number {
  const R = 6371;
  const dLat = ((b.lat - a.lat) * Math.PI) / 180;
  const dLon = ((b.lon - a.lon) * Math.PI) / 180;
  const lat1 = (a.lat * Math.PI) / 180;
  const lat2 = (b.lat * Math.PI) / 180;
  const h =
    Math.sin(dLat / 2) * Math.sin(dLat / 2) +
    Math.cos(lat1) * Math.cos(lat2) * Math.sin(dLon / 2) * Math.sin(dLon / 2);
  return 2 * R * Math.asin(Math.min(1, Math.sqrt(h)));
}

export function isLayerInArea(layer: CivicLayer, mapCenter: Coord, bounds: GeoBounds): boolean {
  if (layer.ldiTier === 0) return true;
  if (!layer.center) return false;
  const { lat, lon } = layer.center;
  if (lat >= bounds.minLat && lat <= bounds.maxLat && lon >= bounds.minLon && lon <= bounds.maxLon) {
    return true;
  }
  const approxRadiusKm = Math.max(35, Math.min(800, Math.sqrt(Math.max(1, layer.areaKm2) / Math.PI) * 1.5));
  return haversineKm(layer.center, mapCenter) <= approxRadiusKm;
}

/**
 * Anti-spam discovery ranking (Fora-aligned):
 * - Logarithmic point contribution `log2(1 + pts) * 3.5` stops point-stuffing spam.
 * - Unique community PoW endorsements (`VitalityPing` / `evergreenScore`) dominate ranking.
 * - Active OwnerCanary & healthy Presidio earn a modest boost; frozen/stale layers lose priority.
 * - Protected 22-bit PoW slot adds a small tiebreak (+2), never GPU pay-to-win.
 * - 4-epoch adaptive PowSignal attenuates `Contested` (0.7×) and `Deboosted` (0.15×).
 */
export function computeFastRankScore(
  layer: CivicLayer,
  cutoffTs: number,
  opts?: {
    networkMedianDeboost?: number;
    btcAnchoredOnly?: boolean;
    precomputedEvergreen?: number;
    precomputedSigEval?: PowSignalEvaluation;
  }
): number {
  if (opts?.precomputedEvergreen === undefined || opts?.precomputedSigEval === undefined) {
    ensureLayerGovDefaults(layer, cutoffTs);
  }
  const pts = layer.points.length;
  const pointScore = Math.log2(1 + pts) * 3.5;
  const evergreen = opts?.precomputedEvergreen ?? computeEvergreenVitality(layer);
  const sigEval = opts?.precomputedSigEval ?? evaluatePowSignalDetailed(layer, opts);
  const presidio = evaluatePresidioStatus(layer);
  const canaryAgeDays =
    layer.ownerCanaryTs > 0 ? Math.max(0, (cutoffTs - layer.ownerCanaryTs) / 86_400) : 999;
  const cadence = Math.max(1, layer.ownerCanaryCadenceDays || 30);
  const canaryBonus = canaryAgeDays <= cadence ? 4 : canaryAgeDays <= cadence * 2 ? 1.5 : 0;
  const presidioAdj = presidio === "Frozen" ? -3 : presidio === "Quarantined" ? -1 : 0;
  const protectedBonus = layer.ldiProtectedSlot ? 2 : 0;
  const liveBonus = layer.freenetLayerContractId ? 3 : 0;
  const arrivalMult = 1 / (1 + Math.max(0, layer.recentArrivals ?? 0) * 0.08);
  const sigMult = sigEval.status === "Deboosted" ? 0.15 : sigEval.status === "Contested" ? 0.7 : 1.0;
  const raw = Math.max(
    0,
    (pointScore + evergreen * 2.2 + canaryBonus + presidioAdj + protectedBonus + liveBonus) *
      arrivalMult *
      sigMult
  );
  return Math.round(raw * 10) / 10;
}

export function queryExplorerLayers(opts: {
  layers: CivicLayer[];
  hiddenLayerIds: Set<string>;
  defaultDemoIds: Set<string>;
  identityPk: string | null;
  mapCenter: Coord;
  bounds: GeoBounds;
  cutoffTs: number;
  tab: ExplorerTab;
  filter: ExplorerFilter;
  sort: ExplorerSort;
  topicFilter?: LayerTopic | "all";
  searchQuery: string;
  limit: number;
  hideEmpty?: boolean;
  activeLayerIdx?: number;
  govPrefs?: Partial<ExplorerGovernancePrefs>;
}): ExplorerQueryResult {
  const q = opts.searchQuery.trim().toLowerCase();
  const hideEmpty = opts.hideEmpty ?? false;
  const prefs: ExplorerGovernancePrefs = opts.govPrefs
    ? { ...DEFAULT_EXPLORER_GOV_PREFS, ...opts.govPrefs }
    : { ...DEFAULT_EXPLORER_GOV_PREFS, creatorCapEnabled: false };
  const isPublicDiscoveryTab =
    opts.tab === "area" || opts.tab === "global" || opts.tab === "network";
  const networkMedianDeboost = computeNetworkMedianDeboost(opts.layers, prefs.btcAnchoredOnly);
  const sigOpts = { networkMedianDeboost, btcAnchoredOnly: prefs.btcAnchoredOnly };
  const tabCounts: Record<ExplorerTab, number> = {
    area: 0,
    subscribed: 0,
    global: 0,
    network: 0,
    samples: 0,
    hidden: 0,
  };
  let skippedEmptyCount = 0;
  let hiddenDeboostedCount = 0;
  let hiddenNsfwCount = 0;
  let cappedCreatorCount = 0;

  const isRowEmptyForHide = (r: { layer: CivicLayer; index: number; isSubscribed: boolean; isHidden: boolean }): boolean => {
    if (!hideEmpty || q.length >= 2) return false;
    if (r.isHidden || r.isSubscribed) return false;
    if (opts.activeLayerIdx !== undefined && r.index === opts.activeLayerIdx) return false;
    return r.layer.points.length === 0;
  };

  const isRowGatedInPublic = (r: {
    index: number;
    isSubscribed: boolean;
    isMine: boolean;
    isHidden: boolean;
    signalStatus: "Normal" | "Contested" | "Deboosted";
    contentRating: ContentRating;
  }): "deboosted" | "nsfw" | null => {
    if (r.isHidden) return null;
    if (!prefs.showNsfw && r.contentRating === "NSFW") {
      if (!r.isSubscribed && !r.isMine && r.index !== opts.activeLayerIdx) return "nsfw";
    }
    if (!prefs.showDeboosted && r.signalStatus === "Deboosted") {
      if (!r.isSubscribed && !r.isMine && r.index !== opts.activeLayerIdx) return "deboosted";
    }
    return null;
  };

  const rows: ExplorerLayerRow[] = [];
  for (let i = 0; i < opts.layers.length; i++) {
    const layer = opts.layers[i];
    ensureLayerGovDefaults(layer, opts.cutoffTs);
    const isHidden = opts.hiddenLayerIds.has(layer.layerId);
    const isSample = opts.defaultDemoIds.has(layer.layerId) && !layer.freenetLayerContractId;
    const isMine = Boolean(opts.identityPk && layer.ownerPk === opts.identityPk);
    const isSubscribed = isLayerFavorite(layer);
    const inArea = isLayerInArea(layer, opts.mapCenter, opts.bounds);
    const distanceKm = layer.center ? haversineKm(layer.center, opts.mapCenter) : null;
    const evergreenScore = computeEvergreenVitality(layer);
    const signalEval = evaluatePowSignalDetailed(layer, sigOpts);
    const signalStatus = signalEval.status;
    const contentRating = sanitizeContentRating(layer.contentRating);
    const rankScore = computeFastRankScore(layer, opts.cutoffTs, {
      ...sigOpts,
      precomputedEvergreen: evergreenScore,
      precomputedSigEval: signalEval,
    });
    let latestTs = Math.max(layer.ownerCanaryTs || 0, layer.vitality?.lastPingTs || 0);
    for (let pi = 0; pi < layer.points.length; pi++) {
      const ts = layer.points[pi].createdTs;
      if (ts > latestTs) latestTs = ts;
    }

    const row: ExplorerLayerRow = {
      layer,
      index: i,
      distanceKm,
      inArea,
      isSample,
      isSubscribed,
      isMine,
      isHidden,
      evergreenScore,
      rankScore,
      signalStatus,
      signalEval,
      contentRating,
      latestTs,
    };

    const emptySkipped = isRowEmptyForHide(row);
    const publicGate = isRowGatedInPublic(row);
    if (isHidden) {
      tabCounts.hidden += 1;
    } else {
      if (isSubscribed) tabCounts.subscribed += 1;
      if (!prefs.showNsfw && contentRating === "NSFW" && !isSubscribed && !isMine && i !== opts.activeLayerIdx) {
        hiddenNsfwCount += 1;
      }
      if (!prefs.showDeboosted && signalStatus === "Deboosted" && !isSubscribed && !isMine && i !== opts.activeLayerIdx) {
        hiddenDeboostedCount += 1;
      }
      if (!emptySkipped && isSample) {
        tabCounts.samples += 1;
      }
      if (!emptySkipped && !publicGate) {
        if (inArea) tabCounts.area += 1;
        if (layer.ldiTier === 0) tabCounts.global += 1;
        if (!isSample) tabCounts.network += 1;
      } else if (emptySkipped && !publicGate) {
        skippedEmptyCount += 1;
      }
    }

    rows.push(row);
  }

  let filtered = rows.filter((r) => {
    if (opts.tab === "hidden") return r.isHidden;
    if (r.isHidden) return false;
    if (opts.tab !== "subscribed" && isRowEmptyForHide(r)) return false;
    if (isPublicDiscoveryTab && opts.filter !== "Mine") {
      const gate = isRowGatedInPublic(r);
      if (gate !== null) return false;
    }
    if (opts.tab === "area") return r.inArea;
    if (opts.tab === "subscribed") return r.isSubscribed;
    if (opts.tab === "global") return r.layer.ldiTier === 0;
    if (opts.tab === "network") return !r.isSample;
    if (opts.tab === "samples") return r.isSample;
    return true;
  });

  if (opts.filter === "Light") {
    filtered = filtered.filter((r) => r.layer.weightClass === "Light");
  } else if (opts.filter === "Heavy") {
    filtered = filtered.filter((r) => r.layer.weightClass === "Heavy");
  } else if (opts.filter === "Evergreen") {
    filtered = filtered.filter((r) => classifyLayerBuckets(r.layer, opts.cutoffTs).includes("Evergreen"));
  } else if (opts.filter === "Mine") {
    filtered = filtered.filter((r) => r.isMine);
  }

  if (opts.topicFilter && opts.topicFilter !== "all") {
    filtered = filtered.filter((r) => inferLayerTopic(r.layer) === opts.topicFilter);
  }

  if (q.length > 0) {
    filtered = filtered.filter((r) => {
      const hay = `${r.layer.name} ${r.layer.description} ${inferLayerTopic(r.layer)} ${r.layer.layerId} ${r.layer.ownerPk}`.toLowerCase();
      return hay.includes(q);
    });
  }

  filtered.sort((a, b) => {
    if (opts.sort === "nearest") {
      const da = a.distanceKm ?? 999_999;
      const db = b.distanceKm ?? 999_999;
      if (Math.abs(da - db) > 0.05) return da - db;
      return b.rankScore - a.rankScore;
    }
    if (opts.sort === "evergreen") {
      if (b.evergreenScore !== a.evergreenScore) return b.evergreenScore - a.evergreenScore;
      return b.rankScore - a.rankScore;
    }
    if (opts.sort === "newest") {
      if (b.latestTs !== a.latestTs) return b.latestTs - a.latestTs;
      return b.rankScore - a.rankScore;
    }
    // Default "score": Subscribed slightly boosted only on ties; rankScore dominates
    if (b.rankScore !== a.rankScore) return b.rankScore - a.rankScore;
    return (a.distanceKm ?? 999_999) - (b.distanceKm ?? 999_999);
  });

  // Per-creator local cap on public discovery tabs (anti-Sybil diversity, skipped on search / Mine / Favorites)
  if (
    isPublicDiscoveryTab &&
    prefs.creatorCapEnabled &&
    opts.filter !== "Mine" &&
    q.length < 2
  ) {
    const perOwnerCount = new Map<string, number>();
    const capped: ExplorerLayerRow[] = [];
    for (const r of filtered) {
      if (r.isSubscribed || r.isSample || r.index === opts.activeLayerIdx) {
        capped.push(r);
        continue;
      }
      const ownerKey = r.layer.ownerPk || r.layer.layerId;
      const seen = perOwnerCount.get(ownerKey) ?? 0;
      if (seen >= prefs.creatorCapMax) {
        cappedCreatorCount += 1;
        continue;
      }
      perOwnerCount.set(ownerKey, seen + 1);
      capped.push(r);
    }
    filtered = capped;
  }

  const totalMatching = filtered.length;
  const pageItems = filtered.slice(0, Math.max(1, opts.limit));
  return {
    totalMatching,
    pageItems,
    remaining: Math.max(0, totalMatching - pageItems.length),
    tabCounts,
    skippedEmptyCount,
    hiddenDeboostedCount,
    hiddenNsfwCount,
    cappedCreatorCount,
  };
}

function escHtml(s: string): string {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

function formatDistance(km: number | null, tier: number): string {
  const tierLabel = TIER_LABELS[tier] ?? "Res2";
  if (tier === 0) return "Global";
  if (km === null) return tierLabel;
  if (km < 1) return `${Math.round(km * 1000)} m · ${tierLabel}`;
  if (km < 100) return `${km.toFixed(1)} km · ${tierLabel}`;
  return `${Math.round(km).toLocaleString("en-US")} km · ${tierLabel}`;
}

export interface LayerExplorerController {
  open: (tab?: ExplorerTab) => void;
  close: () => void;
  refresh: () => void;
  getTabCounts: () => Record<ExplorerTab, number>;
}

export function createLayerExplorer(opts: {
  getLayers: () => CivicLayer[];
  getActiveLayerIdx: () => number;
  getHiddenLayerIds: () => Set<string>;
  defaultDemoIds: Set<string>;
  getIdentityPk: () => string | null;
  getMapCenter: () => Coord;
  getVisibleBounds: () => GeoBounds;
  getCutoffTs: () => number;
  onSelectLayer: (index: number) => void;
  onCrossLayer?: (layerId: string) => void;
  getCrossedLayerId?: () => string | null;
  onToggleOverlayLayer?: (layerId: string) => void;
  getOverlayLayerIds?: () => string[];
  onToggleSubscribe: (layerId: string) => void;
  onShareLayer?: (layerId: string) => void;
  onHideLayer: (layerId: string) => void;
  onUnhideLayer: (layerId: string) => void;
  onDeleteLocalDraft?: (layerId: string) => void;
  onForgetLayer?: (layerId: string) => void | Promise<void>;
  onHideAllSamples: () => void;
  onRestoreAllHidden: () => void;
  onDiscoverHere: () => Promise<{ status: string; discoveredCount: number; ok: boolean }>;
  getGovPrefs?: () => ExplorerGovernancePrefs;
  onChangeGovPrefs?: (next: ExplorerGovernancePrefs) => void;
  onEndorseLayer?: (layerId: string) => Promise<void>;
  onDefendLayer?: (layerId: string) => Promise<void>;
}): LayerExplorerController {
  const modal = document.getElementById("layer-explorer-modal") as HTMLElement;
  const btnOpen = document.getElementById("btn-layer-explorer") as HTMLButtonElement;
  const btnLabel = document.getElementById("layer-picker-label") as HTMLElement;
  const nearbyBadge = document.getElementById("nearby-layers-badge") as HTMLElement;
  const btnClose = document.getElementById("btn-le-close") as HTMLButtonElement;
  const searchInput = document.getElementById("le-search") as HTMLInputElement;
  const tabsEl = document.getElementById("le-tabs") as HTMLElement;
  const filterChipsEl = document.getElementById("le-filter-chips") as HTMLElement;
  const btnHideEmpty = document.getElementById("btn-le-hide-empty") as HTMLButtonElement | null;
  const btnToggleDeboosted = document.getElementById("btn-le-toggle-deboosted") as HTMLButtonElement | null;
  const btnToggleCreatorCap = document.getElementById("btn-le-toggle-creator-cap") as HTMLButtonElement | null;
  const btnToggleNsfw = document.getElementById("btn-le-toggle-nsfw") as HTMLButtonElement | null;
  const btnToggleBtcOnly = document.getElementById("btn-le-toggle-btc-only") as HTMLButtonElement | null;
  const topicSelect = document.getElementById("le-topic-filter") as HTMLSelectElement | null;
  const sortSelect = document.getElementById("le-sort") as HTMLSelectElement;
  const listEl = document.getElementById("le-list") as HTMLElement;
  const summaryEl = document.getElementById("le-summary") as HTMLElement;
  const batchActionsEl = document.getElementById("le-batch-actions") as HTMLElement;
  const btnMore = document.getElementById("btn-le-more") as HTMLButtonElement;
  const btnDiscover = document.getElementById("btn-le-discover") as HTMLButtonElement;
  const discoverStatusEl = document.getElementById("le-discover-status") as HTMLElement;
  const btnHiddenOpen = document.getElementById("btn-hidden-layers-open") as HTMLButtonElement | null;

  let activeTab: ExplorerTab = "area";
  let activeFilter: ExplorerFilter = "all";
  let activeTopic: LayerTopic | "all" = "all";
  let activeSort: ExplorerSort = "score";
  let hideEmptyLayers = true;
  let searchQuery = "";
  let pageLimit = 25;
  let lastTabCounts: Record<ExplorerTab, number> = {
    area: 0,
    subscribed: 0,
    global: 0,
    network: 0,
    samples: 0,
    hidden: 0,
  };

  let localGovPrefs: ExplorerGovernancePrefs = { ...DEFAULT_EXPLORER_GOV_PREFS };
  const getPrefs = (): ExplorerGovernancePrefs => opts.getGovPrefs?.() ?? localGovPrefs;
  const updatePrefs = (patch: Partial<ExplorerGovernancePrefs>): void => {
    const next: ExplorerGovernancePrefs = { ...getPrefs(), ...patch };
    localGovPrefs = next;
    opts.onChangeGovPrefs?.(next);
  };

  function updateTopbarSummary(
    layers: CivicLayer[],
    activeIdx: number,
    activeLayer: CivicLayer | undefined,
    hiddenSet: Set<string>,
    areaCount: number,
    activeCountedInArea: boolean
  ): void {
    btnOpen.classList.remove("layer-status-live", "layer-status-sample", "layer-status-draft");
    if (activeLayer && !hiddenSet.has(activeLayer.layerId)) {
      const star = isLayerFavorite(activeLayer) ? "★ " : "";
      const tag = activeLayer.weightClass === "Heavy" ? " [H]" : "";
      const isLive = Boolean(activeLayer.freenetLayerContractId);
      const isSample = opts.defaultDemoIds.has(activeLayer.layerId) && !isLive;
      btnOpen.classList.add(isLive ? "layer-status-live" : isSample ? "layer-status-sample" : "layer-status-draft");
      btnLabel.textContent = `${star}${activeLayer.name}${tag}`;
      const statusText = isLive ? "LIVE on Freenet" : isSample ? "Built-in Sample (local)" : "Local Draft — NOT on Freenet";
      btnOpen.title = `${activeLayer.name} (${activeLayer.weightClass} · ${statusText}) — Click to browse or switch layers`;
    } else {
      btnLabel.textContent =
        hiddenSet.size > 0
          ? `All layers hidden (${hiddenSet.size}) — Explore`
          : "Explore Layers…";
      btnOpen.title = "Open Layer Explorer";
    }
    const otherInArea = Math.max(0, areaCount - (activeCountedInArea ? 1 : 0));
    if (otherInArea > 0) {
      nearbyBadge.textContent = `+${otherInArea}`;
      nearbyBadge.style.display = "inline-flex";
      nearbyBadge.title = `${areaCount} layer(s) in this area`;
    } else {
      nearbyBadge.style.display = "none";
    }
    if (btnHiddenOpen) {
      btnHiddenOpen.textContent = `Hidden (${hiddenSet.size})`;
    }
    void layers;
    void activeIdx;
  }

  function render(): void {
    const layers = opts.getLayers();
    const activeIdx = opts.getActiveLayerIdx();
    const activeLayer = layers[activeIdx];
    const hiddenSet = opts.getHiddenLayerIds();
    const govPrefs = getPrefs();
    const modalOpen = modal.style.display === "flex";

    // Fast path when explorer modal is closed: only compute lightweight nearby count for topbar badge!
    if (!modalOpen) {
      const mapCenter = opts.getMapCenter();
      const bounds = opts.getVisibleBounds();
      const identityPk = opts.getIdentityPk();
      let areaCount = 0;
      let activeCountedInArea = false;
      for (let i = 0; i < layers.length; i++) {
        const l = layers[i];
        if (hiddenSet.has(l.layerId)) continue;
        const isFav = isLayerFavorite(l);
        const isMine = Boolean(identityPk && l.ownerPk === identityPk);
        if (hideEmptyLayers && !isFav && i !== activeIdx && l.points.length === 0) continue;
        if (!govPrefs.showNsfw && sanitizeContentRating(l.contentRating) === "NSFW" && !isFav && !isMine && i !== activeIdx) {
          continue;
        }
        if (isLayerInArea(l, mapCenter, bounds)) {
          areaCount += 1;
          if (i === activeIdx) activeCountedInArea = true;
        }
      }
      lastTabCounts.area = areaCount;
      lastTabCounts.hidden = hiddenSet.size;
      updateTopbarSummary(layers, activeIdx, activeLayer, hiddenSet, areaCount, activeCountedInArea);
      return;
    }

    const result = queryExplorerLayers({
      layers,
      hiddenLayerIds: hiddenSet,
      defaultDemoIds: opts.defaultDemoIds,
      identityPk: opts.getIdentityPk(),
      mapCenter: opts.getMapCenter(),
      bounds: opts.getVisibleBounds(),
      cutoffTs: opts.getCutoffTs(),
      tab: activeTab,
      filter: activeFilter,
      topicFilter: activeTopic,
      sort: activeSort,
      searchQuery,
      limit: pageLimit,
      hideEmpty: hideEmptyLayers,
      activeLayerIdx: activeIdx,
      govPrefs,
    });
    lastTabCounts = result.tabCounts;

    if (btnHideEmpty) {
      btnHideEmpty.className = `pill ${hideEmptyLayers ? "ok" : ""}`;
      btnHideEmpty.setAttribute("aria-pressed", String(hideEmptyLayers));
      btnHideEmpty.textContent = hideEmptyLayers
        ? result.skippedEmptyCount > 0
          ? `Hide empty (${result.skippedEmptyCount})`
          : "Hide empty: ON"
        : "Show empty: ALL";
    }
    if (btnToggleDeboosted) {
      btnToggleDeboosted.className = `pill ${govPrefs.showDeboosted ? "warn" : ""}`;
      btnToggleDeboosted.setAttribute("aria-pressed", String(govPrefs.showDeboosted));
      btnToggleDeboosted.textContent = govPrefs.showDeboosted
        ? "Deboosted: Shown"
        : result.hiddenDeboostedCount > 0
          ? `Show deboosted (${result.hiddenDeboostedCount})`
          : "Deboosted: Hidden";
    }
    if (btnToggleCreatorCap) {
      btnToggleCreatorCap.className = `pill ${govPrefs.creatorCapEnabled ? "ok" : ""}`;
      btnToggleCreatorCap.setAttribute("aria-pressed", String(govPrefs.creatorCapEnabled));
      btnToggleCreatorCap.textContent = govPrefs.creatorCapEnabled
        ? result.cappedCreatorCount > 0
          ? `Creator cap: ${govPrefs.creatorCapMax} (-${result.cappedCreatorCount})`
          : `Creator cap: ${govPrefs.creatorCapMax}`
        : "Creator cap: OFF";
    }
    if (btnToggleNsfw) {
      btnToggleNsfw.className = `pill ${govPrefs.showNsfw ? "danger" : ""}`;
      btnToggleNsfw.setAttribute("aria-pressed", String(govPrefs.showNsfw));
      btnToggleNsfw.textContent = govPrefs.showNsfw
        ? "NSFW: ON"
        : result.hiddenNsfwCount > 0
          ? `NSFW: OFF (${result.hiddenNsfwCount})`
          : "NSFW: OFF";
    }
    if (btnToggleBtcOnly) {
      btnToggleBtcOnly.className = `pill ${govPrefs.btcAnchoredOnly ? "ok" : ""}`;
      btnToggleBtcOnly.setAttribute("aria-pressed", String(govPrefs.btcAnchoredOnly));
      btnToggleBtcOnly.textContent = govPrefs.btcAnchoredOnly ? "BTC-only: ON" : "BTC-only: OFF";
    }

    const activeCountedInArea = Boolean(
      activeLayer &&
        !hiddenSet.has(activeLayer.layerId) &&
        isLayerInArea(activeLayer, opts.getMapCenter(), opts.getVisibleBounds())
    );
    updateTopbarSummary(layers, activeIdx, activeLayer, hiddenSet, result.tabCounts.area, activeCountedInArea);

    // Update tab badges
    const tabLabels: Record<ExplorerTab, string> = {
      area: `${tr("le.tab_area")} (${result.tabCounts.area})`,
      subscribed: `${tr("le.tab_favorites")} (${result.tabCounts.subscribed})`,
      global: `${tr("le.tab_global")} (${result.tabCounts.global})`,
      network: `${tr("le.tab_network")} (${result.tabCounts.network})`,
      samples: `${tr("le.tab_samples")} (${result.tabCounts.samples})`,
      hidden: `${tr("le.tab_hidden")} (${result.tabCounts.hidden})`,
    };
    tabsEl.querySelectorAll<HTMLButtonElement>("button[data-le-tab]").forEach((btn) => {
      const t = btn.dataset.leTab as ExplorerTab;
      btn.classList.toggle("active", t === activeTab);
      if (tabLabels[t]) btn.textContent = tabLabels[t];
    });

    const extraSummary: string[] = [];
    if (result.skippedEmptyCount > 0) extraSummary.push(`${result.skippedEmptyCount} empty hidden`);
    if (result.hiddenDeboostedCount > 0 && !govPrefs.showDeboosted) {
      extraSummary.push(`${result.hiddenDeboostedCount} deboosted hidden`);
    }
    if (result.cappedCreatorCount > 0) extraSummary.push(`${result.cappedCreatorCount} creator-capped`);
    if (result.hiddenNsfwCount > 0 && !govPrefs.showNsfw) {
      extraSummary.push(`${result.hiddenNsfwCount} NSFW hidden`);
    }
    summaryEl.textContent = `Showing ${result.pageItems.length} of ${result.totalMatching} layer(s) · Favorites ★: ${result.tabCounts.subscribed}${extraSummary.length > 0 ? ` · ${extraSummary.join(" · ")}` : ""}`;

    // Contextual batch actions for Samples / Hidden tabs
    if (activeTab === "samples" && result.tabCounts.samples > 0) {
      batchActionsEl.innerHTML = `<button type="button" id="btn-le-hide-samples">Hide All Samples (${result.tabCounts.samples})</button>`;
      batchActionsEl.querySelector("#btn-le-hide-samples")?.addEventListener("click", () => {
        opts.onHideAllSamples();
        render();
      });
    } else if (activeTab === "hidden" && result.tabCounts.hidden > 0) {
      batchActionsEl.innerHTML = `<button type="button" id="btn-le-restore-all" class="primary">Restore All Hidden (${result.tabCounts.hidden})</button>`;
      batchActionsEl.querySelector("#btn-le-restore-all")?.addEventListener("click", () => {
        opts.onRestoreAllHidden();
        render();
      });
    } else {
      batchActionsEl.innerHTML = "";
    }

    if (result.pageItems.length === 0) {
      const emptyHint =
        activeTab === "network" || activeTab === "area"
          ? "No layers match here yet. Pan the map and click 'Discover Here (LDI)' or '+ New' to create one."
          : activeTab === "subscribed"
            ? "No Favorites yet. Click ☆ on any layer to pin it here."
            : activeTab === "hidden"
              ? "No locally hidden layers."
              : "No layers match your search/filter.";
      listEl.innerHTML = `<div class="muted" style="padding:14px 6px;text-align:center;">${emptyHint}</div>`;
    } else {
      listEl.innerHTML = result.pageItems
        .map((row) => {
          const isActive = row.index === activeIdx && !row.isHidden;
          const distText = formatDistance(row.distanceKm, row.layer.ldiTier);
          const weightBadge =
            row.layer.weightClass === "Heavy"
              ? `<span class="pill ok le-pill">Heavy</span>`
              : `<span class="pill le-pill">Light</span>`;
          const sourceBadge = row.isSample
            ? `<span class="pill warn le-pill">Sample</span>`
            : row.isMine
              ? `<span class="pill ok le-pill">Mine</span>`
              : row.layer.freenetLayerContractId
                ? `<span class="pill le-pill">Live</span>`
                : `<span class="pill le-pill">Local</span>`;
          const topicBadge = `<span class="pill le-pill" title="Layer topic category">${escHtml(inferLayerTopic(row.layer))}</span>`;
          const ratingBadge =
            row.contentRating === "NSFW"
              ? `<span class="pill danger le-pill" title="NSFW content rating">NSFW</span>`
              : row.contentRating === "Spicy"
                ? `<span class="pill warn le-pill" title="Spicy content rating">Spicy</span>`
                : "";
          const protectedBadge = row.layer.ldiProtectedSlot
            ? `<span class="pill ok le-pill" title="22-bit PoW protected anti-Sybil LDI slot">🛡 22b</span>`
            : "";
          const sigBadge =
            row.signalStatus === "Deboosted"
              ? `<span class="pill danger le-pill" title="Deboosted after 3 consecutive contested 72h epochs (weighted ${row.signalEval.weightedDeboost}u vs ${row.signalEval.weightedDefend}u)">Deboosted</span>`
              : row.signalStatus === "Contested"
                ? `<span class="pill warn le-pill" title="72h anti-ambush limbo (${row.signalEval.consecutiveContestedEpochs}/3 epochs) — Defend costs half!">⚠ Contested (${row.signalEval.consecutiveContestedEpochs}/3)</span>`
                : "";
          const endorseBtn =
            !row.isHidden && opts.onEndorseLayer && (row.layer.freenetLayerContractId || !row.isSample)
              ? `<button type="button" class="le-act-btn" data-le-endorse="${escHtml(row.layer.layerId)}" title="Cast anonymous 17-bit PoW Endorse vote (1/user/72h) to boost discovery">▲ ${row.layer.vitality?.layerVotes ?? 0}</button>`
              : "";
          const defendBtn =
            !row.isHidden &&
            opts.onDefendLayer &&
            (row.signalStatus === "Contested" || row.signalStatus === "Deboosted")
              ? `<button type="button" class="le-act-btn primary" style="background:rgba(16,185,129,0.22);border-color:rgba(16,185,129,0.7);color:#a7f3d0;" data-le-defend="${escHtml(row.layer.layerId)}" title="Cast 72h PoW Defend ballot (defending costs half as much as attacking)">🛡 Defend</button>`
              : "";
          const subBtn = row.isHidden
            ? ""
            : `<button type="button" class="le-act-btn ${row.isSubscribed ? "fav-active" : ""}" data-le-sub="${escHtml(row.layer.layerId)}" title="${row.isSubscribed ? "Remove from Favorites ★" : "Add to Favorites ★"}">${row.isSubscribed ? "★" : "☆"}</button>`;
          const shareBtn = row.isHidden
            ? ""
            : `<button type="button" class="le-act-btn" data-le-share="${escHtml(row.layer.layerId)}" title="Share link & QR for this layer">🔗</button>`;
          const isLocalDraft = !row.layer.freenetLayerContractId && !row.isSample;
          const deleteBtn =
            isLocalDraft && opts.onDeleteLocalDraft
              ? `<button type="button" class="le-act-btn danger-btn" data-le-delete="${escHtml(row.layer.layerId)}" title="Permanently delete this unpublished local draft">🗑 Delete</button>`
              : "";
          const forgetBtn =
            !row.isSample && !isLocalDraft && opts.onForgetLayer
              ? `<button type="button" class="le-act-btn danger-btn" data-le-forget="${escHtml(row.layer.layerId)}" title="Remove this layer from your local workspace (stays on Freenet P2P)">Forget</button>`
              : "";
          const hideBtn = row.isHidden
            ? `<button type="button" class="le-act-btn primary" data-le-unhide="${escHtml(row.layer.layerId)}">Restore</button>`
            : `<button type="button" class="le-act-btn" data-le-hide="${escHtml(row.layer.layerId)}" title="Hide locally">Hide</button>`;
          const openBtn = row.isHidden
            ? ""
            : isActive
              ? `<span class="pill ok le-current-badge" title="Currently open on the map">✓ Current</span>`
              : `<button type="button" class="le-act-btn primary" data-le-open="${row.index}">Open</button>`;
          const crossedId = opts.getCrossedLayerId?.() ?? null;
          const isCrossed = crossedId === row.layer.layerId;
          const overlayIds = opts.getOverlayLayerIds?.() ?? [];
          const isOverlaid = overlayIds.includes(row.layer.layerId);
          const overlayBtn =
            row.isHidden || isActive || !opts.onToggleOverlayLayer
              ? ""
              : `<button type="button" class="le-act-btn ${isOverlaid ? "fav-active" : ""}" data-le-overlay="${escHtml(row.layer.layerId)}" title="${isOverlaid ? "Remove from multi-layer map overlay" : "Overlay simultaneously on map (up to 3 extra layers)"}">${isOverlaid ? "✕ Layer" : "+ Layer"}</button>`;
          const crossBtn =
            row.isHidden || isActive || !opts.onCrossLayer
              ? ""
              : `<button type="button" class="le-act-btn ${isCrossed ? "fav-active" : ""}" data-le-cross="${escHtml(row.layer.layerId)}" title="${isCrossed ? "Remove spatial cross-overlay" : "2-click Cross-Layer Spatial Join: overlay on active layer & find overlaps"}">${isCrossed ? "✕ Cross" : "⊕ Cross"}</button>`;

          const titleOpenAttr = row.isHidden ? `style="cursor:default;"` : `data-le-open="${row.index}"`;
          const descHtml =
            row.layer.description && row.layer.description.trim() && row.layer.description.trim() !== row.layer.name.trim()
              ? `<div class="le-card-desc">${escHtml(row.layer.description.trim())}</div>`
              : "";
          return `<div class="le-card ${isActive ? "active" : ""}" data-explorer-layer-id="${escHtml(row.layer.layerId)}">
            <div class="le-card-top">
              <div class="le-card-title" ${titleOpenAttr} title="${escHtml(row.layer.description || row.layer.name)}">
                <strong>${escHtml(row.layer.name)}</strong>
              </div>
              <div class="le-card-badges">${topicBadge}${ratingBadge}${protectedBadge}${weightBadge}${sourceBadge}${sigBadge}</div>
            </div>
            ${descHtml}
            <div class="le-card-bottom">
              <span class="mono">${escHtml(distText)} · S:${row.rankScore.toFixed(1)} · Ev:${row.evergreenScore} · ${row.layer.points.length} pts</span>
              <div class="le-card-actions">${openBtn}${defendBtn}${endorseBtn}${overlayBtn}${crossBtn}${shareBtn}${subBtn}${deleteBtn}${forgetBtn}${hideBtn}</div>
            </div>
          </div>`;
        })
        .join("");
    }

    if (result.remaining > 0) {
      btnMore.style.display = "inline-flex";
      btnMore.textContent = `Show 25 more (${result.remaining} remaining)`;
    } else {
      btnMore.style.display = "none";
    }
  }

  // Single delegated click handler on listEl (zero per-card listener churn on re-renders)
  listEl.addEventListener("click", async (ev) => {
    const target = ev.target as HTMLElement | null;
    if (!target) return;
    const actionEl = target.closest<HTMLElement>(
      "[data-le-open],button[data-le-sub],button[data-le-overlay],button[data-le-cross],button[data-le-share],button[data-le-delete],button[data-le-forget],button[data-le-endorse],button[data-le-defend],button[data-le-hide],button[data-le-unhide]"
    );
    if (!actionEl) return;
    ev.stopPropagation();

    if (actionEl.dataset.leOpen !== undefined) {
      const idx = Number(actionEl.dataset.leOpen);
      if (!Number.isNaN(idx)) {
        opts.onSelectLayer(idx);
        close();
      }
      return;
    }
    if (actionEl.dataset.leSub) {
      opts.onToggleSubscribe(actionEl.dataset.leSub);
      render();
      return;
    }
    if (actionEl.dataset.leOverlay && opts.onToggleOverlayLayer) {
      opts.onToggleOverlayLayer(actionEl.dataset.leOverlay);
      render();
      return;
    }
    if (actionEl.dataset.leCross && opts.onCrossLayer) {
      opts.onCrossLayer(actionEl.dataset.leCross);
      close();
      return;
    }
    if (actionEl.dataset.leShare && opts.onShareLayer) {
      close();
      opts.onShareLayer(actionEl.dataset.leShare);
      return;
    }
    if (actionEl.dataset.leDelete && opts.onDeleteLocalDraft) {
      opts.onDeleteLocalDraft(actionEl.dataset.leDelete);
      render();
      return;
    }
    if (actionEl.dataset.leForget && opts.onForgetLayer) {
      await opts.onForgetLayer(actionEl.dataset.leForget);
      render();
      return;
    }
    if (actionEl.dataset.leEndorse && opts.onEndorseLayer) {
      const btn = actionEl as HTMLButtonElement;
      const id = btn.dataset.leEndorse!;
      btn.disabled = true;
      const prev = btn.textContent;
      btn.textContent = "⏳";
      try {
        await opts.onEndorseLayer(id);
      } finally {
        btn.disabled = false;
        btn.textContent = prev;
        render();
      }
      return;
    }
    if (actionEl.dataset.leDefend && opts.onDefendLayer) {
      const btn = actionEl as HTMLButtonElement;
      const id = btn.dataset.leDefend!;
      btn.disabled = true;
      const prev = btn.textContent;
      btn.textContent = "⏳ PoW…";
      try {
        await opts.onDefendLayer(id);
      } finally {
        btn.disabled = false;
        btn.textContent = prev;
        render();
      }
      return;
    }
    if (actionEl.dataset.leHide) {
      opts.onHideLayer(actionEl.dataset.leHide);
      render();
      return;
    }
    if (actionEl.dataset.leUnhide) {
      opts.onUnhideLayer(actionEl.dataset.leUnhide);
      render();
    }
  });

  function open(tab?: ExplorerTab): void {
    if (tab) activeTab = tab;
    pageLimit = 25;
    modal.style.display = "flex";
    render();
    if (window.innerWidth > 860) {
      searchInput.focus();
    }
  }

  function close(): void {
    modal.style.display = "none";
  }

  btnOpen.addEventListener("click", () => open());
  btnClose.addEventListener("click", close);
  modal.addEventListener("click", (ev) => {
    if (ev.target === modal) close();
  });
  document.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape" && modal.style.display === "flex") close();
  });

  searchInput.addEventListener("input", () => {
    searchQuery = searchInput.value;
    pageLimit = 25;
    render();
  });

  tabsEl.querySelectorAll<HTMLButtonElement>("button[data-le-tab]").forEach((btn) => {
    btn.addEventListener("click", () => {
      activeTab = (btn.dataset.leTab as ExplorerTab) ?? "area";
      pageLimit = 25;
      render();
    });
  });

  filterChipsEl.querySelectorAll<HTMLButtonElement>("button[data-le-filter]").forEach((btn) => {
    btn.addEventListener("click", () => {
      activeFilter = (btn.dataset.leFilter as ExplorerFilter) ?? "all";
      filterChipsEl.querySelectorAll("button").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      pageLimit = 25;
      render();
    });
  });

  btnHideEmpty?.addEventListener("click", () => {
    hideEmptyLayers = !hideEmptyLayers;
    pageLimit = 25;
    render();
  });

  btnToggleDeboosted?.addEventListener("click", () => {
    updatePrefs({ showDeboosted: !getPrefs().showDeboosted });
    pageLimit = 25;
    render();
  });

  btnToggleCreatorCap?.addEventListener("click", () => {
    updatePrefs({ creatorCapEnabled: !getPrefs().creatorCapEnabled });
    pageLimit = 25;
    render();
  });

  btnToggleNsfw?.addEventListener("click", () => {
    updatePrefs({ showNsfw: !getPrefs().showNsfw });
    pageLimit = 25;
    render();
  });

  btnToggleBtcOnly?.addEventListener("click", () => {
    updatePrefs({ btcAnchoredOnly: !getPrefs().btcAnchoredOnly });
    pageLimit = 25;
    render();
  });

  topicSelect?.addEventListener("change", () => {
    activeTopic = (topicSelect.value as LayerTopic | "all") ?? "all";
    pageLimit = 25;
    render();
  });

  sortSelect.addEventListener("change", () => {
    activeSort = (sortSelect.value as ExplorerSort) ?? "score";
    render();
  });

  btnMore.addEventListener("click", () => {
    pageLimit += 25;
    render();
  });

  btnDiscover.addEventListener("click", async () => {
    const c = opts.getMapCenter();
    btnDiscover.disabled = true;
    btnDiscover.textContent = "⏳ Searching…";
    discoverStatusEl.style.display = "block";
    discoverStatusEl.style.color = "var(--accent)";
    discoverStatusEl.textContent = `Querying Freenet LDI shards near ${c.lat.toFixed(2)}, ${c.lon.toFixed(2)}…`;
    try {
      const res = await opts.onDiscoverHere();
      discoverStatusEl.style.color = res.ok ? "var(--emerald)" : "var(--amber)";
      discoverStatusEl.textContent = res.status;
      if (res.discoveredCount > 0 && (activeTab === "samples" || activeTab === "hidden")) {
        activeTab = "network";
      }
    } catch (err) {
      discoverStatusEl.style.color = "var(--rose)";
      discoverStatusEl.textContent = `LDI search error: ${(err as Error).message}`;
    } finally {
      btnDiscover.disabled = false;
      btnDiscover.textContent = "Discover Here (LDI)";
      render();
    }
  });

  return {
    open,
    close,
    refresh: render,
    getTabCounts: () => ({ ...lastTabCounts }),
  };
}
