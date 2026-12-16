/**
 * Pure offline HTML5 Canvas Mercator Vector Map Renderer (z1.5–z16).
 * - Renders vendored Natural Earth 50m offline world map (`world-ne50m.glmap`,
 *   239 countries/territories, 373 lakes, 254 rivers, 650 cities, Public Domain)
 *   with ZERO CDN and instant fallback while loading.
 * - Includes horizontal world wrap, collision-free progressive labels,
 *   dynamic metric scale bar, and live cursor coordinates.
 * - Renders zoom-adaptive clusters (z < 9) and individual Point/LineString/Polygon
 *   geometries (z >= 9) + GPS privacy rounding ring + selection highlight.
 */

import { RoundedGpsReading } from "../geo/gps";
import { formatArea, formatDistance, haversineMeters, polygonAreaSqMeters } from "../geo/measure";
import { CrossLayerMatch } from "../geo/spatialJoin";
import { aggregateForZoom, CLUSTER_ZOOM_THRESHOLD, MapRenderItem } from "./aggregation";
import { BasemapTileManager } from "./basemapTileLoader";
import { CommunityStreetManager } from "./communityStreets";
import { TierCPackManager } from "./tierCPacks";
import { OFFLINE_LANDMASSES, REFERENCE_CITIES } from "./basemapData";
import {
  GlMapRing,
  GlTileLine,
  GlTilePoly,
  GltLineKind,
  GltPoiKind,
  GltPolyKind,
  GlVectorTile,
  GlWorldMap,
  loadOfflineWorldMap,
} from "./glmapLoader";
import {
  clusterLayerHubs,
  formatHubLabel,
  LAYER_HUB_AUTO_ZOOM_MAX,
  LayerHubCluster,
  LayerHubInput,
} from "./layerHubs";
import { CivicPoint, Coord, geometryCentroid, PointGeometry, PROVENANCE_COLORS } from "../types/model";

export interface MapViewport {
  centerLat: number;
  centerLon: number;
  zoom: number; // 1.5 .. 18.5
}

export interface ExtraLayerOverlay {
  layerId: string;
  layerName: string;
  color: string;
  points: CivicPoint[];
}

export interface MapCallbacks {
  onSelectPoint: (pt: CivicPoint | null) => void;
  onSelectOverlayPoint?: (layerId: string, pt: CivicPoint) => void;
  onViewportChange: (vp: MapViewport, renderedCount: number, clusterCount: number) => void;
  onMapClickCoord: (coord: Coord) => void;
  onMapContextMenu?: (coord: Coord, clientX: number, clientY: number) => void;
  onSelectLayerHub?: (cluster: LayerHubCluster) => void;
  onUserInteract?: () => void;
}

const TILE_SIZE = 256;

/**
 * Convert a browser `WheelEvent` (`deltaY`, `deltaMode`, `ctrlKey`) into a smooth,
 * hardware-normalized zoom increment (works consistently on 60–120 Hz notebook touchpads,
 * touchpad pinch-to-zoom, and discrete mouse scroll wheels).
 */
export function computeWheelZoomDelta(deltaY: number, deltaMode: number, ctrlKey: boolean): number {
  if (!Number.isFinite(deltaY) || deltaY === 0) return 0;
  // Normalize DOM_DELTA_LINE (1) ≈ 33 px/line (~100 px per 3-line notch) and DOM_DELTA_PAGE (2) ≈ 120 px
  const deltaPx = deltaMode === 1 ? deltaY * 33 : deltaMode === 2 ? deltaY * 120 : deltaY;
  const factor = ctrlKey ? 0.01 : 0.0025;
  const maxStep = ctrlKey ? 0.35 : 0.38;
  return Math.max(-maxStep, Math.min(maxStep, -deltaPx * factor));
}

function clampLat(lat: number): number {
  return Math.max(-85.0511, Math.min(85.0511, lat));
}

function wrapLon(lon: number): number {
  let l = lon;
  while (l > 180) l -= 360;
  while (l < -180) l += 360;
  return l;
}

function lonToWorldX(lon: number, zoom: number): number {
  return ((lon + 180) / 360) * TILE_SIZE * Math.pow(2, zoom);
}

function latToWorldY(lat: number, zoom: number): number {
  const rad = (clampLat(lat) * Math.PI) / 180;
  const merc = Math.log(Math.tan(Math.PI / 4 + rad / 2));
  return ((1 - merc / Math.PI) / 2) * TILE_SIZE * Math.pow(2, zoom);
}

function worldXToLon(wx: number, zoom: number): number {
  return (wx / (TILE_SIZE * Math.pow(2, zoom))) * 360 - 180;
}

function worldYToLat(wy: number, zoom: number): number {
  const n = Math.PI - (2 * Math.PI * wy) / (TILE_SIZE * Math.pow(2, zoom));
  return (180 / Math.PI) * Math.atan(0.5 * (Math.exp(n) - Math.exp(-n)));
}

const SCALE_BAR_STEPS = [
  5_000_000, 2_000_000, 1_000_000, 500_000, 200_000, 100_000, 50_000, 20_000, 10_000,
  5_000, 2_000, 1_000, 500, 200, 100, 50, 20, 10, 5,
] as const;

/** Pick a clean metric scale bar step from 5 m (z18.5 street level) up to 5,000 km (z1.5 global). */
export function chooseScaleBarMeters(
  metersPerPx: number,
  minBarTarget: number,
  maxBarTarget: number
): number {
  if (!Number.isFinite(metersPerPx) || metersPerPx <= 0) return 100;
  const idealPx = (minBarTarget + maxBarTarget) * 0.5;
  let bestStep: number = SCALE_BAR_STEPS[SCALE_BAR_STEPS.length - 1];
  let bestDiff = Infinity;
  for (let i = 0; i < SCALE_BAR_STEPS.length; i++) {
    const s = SCALE_BAR_STEPS[i];
    const px = s / metersPerPx;
    if (px >= minBarTarget && px <= maxBarTarget) {
      const diff = Math.abs(px - idealPx);
      if (diff < bestDiff) {
        bestDiff = diff;
        bestStep = s;
      }
    }
  }
  if (bestDiff < Infinity) return bestStep;
  // Fallback to closest endpoint when zoomed all the way in/out
  const smallestPx = SCALE_BAR_STEPS[SCALE_BAR_STEPS.length - 1] / metersPerPx;
  return smallestPx > maxBarTarget
    ? SCALE_BAR_STEPS[SCALE_BAR_STEPS.length - 1]
    : SCALE_BAR_STEPS[0];
}

interface TileRenderBuckets {
  land10m: GlTilePoly[];
  urban: GlTilePoly[];
  park: GlTilePoly[];
  lake: GlTilePoly[];
  admin1: GlTileLine[];
  river: GlTileLine[];
  motorway: GlTileLine[];
  primary: GlTileLine[];
  secondary: GlTileLine[];
  residential: GlTileLine[];
  rail: GlTileLine[];
  railOrMetro: GlTileLine[];
  secOrRes: GlTileLine[];
}

const tileBucketsCache = new WeakMap<GlVectorTile, TileRenderBuckets>();

function getTileBuckets(tile: GlVectorTile): TileRenderBuckets {
  let b = tileBucketsCache.get(tile);
  if (b) return b;
  b = {
    land10m: [],
    urban: [],
    park: [],
    lake: [],
    admin1: [],
    river: [],
    motorway: [],
    primary: [],
    secondary: [],
    residential: [],
    rail: [],
    railOrMetro: [],
    secOrRes: [],
  };
  for (let i = 0; i < tile.polys.length; i++) {
    const p = tile.polys[i];
    if (p.kind === GltPolyKind.Land10m) b.land10m.push(p);
    else if (p.kind === GltPolyKind.UrbanArea) b.urban.push(p);
    else if (p.kind === GltPolyKind.Park) b.park.push(p);
    else if (p.kind === GltPolyKind.Lake) b.lake.push(p);
  }
  for (let i = 0; i < tile.lines.length; i++) {
    const ln = tile.lines[i];
    switch (ln.kind) {
      case GltLineKind.Admin1Border:
        b.admin1.push(ln);
        break;
      case GltLineKind.River:
        b.river.push(ln);
        break;
      case GltLineKind.Motorway:
        b.motorway.push(ln);
        break;
      case GltLineKind.PrimaryRoad:
        b.primary.push(ln);
        break;
      case GltLineKind.SecondaryRoad:
        b.secondary.push(ln);
        b.secOrRes.push(ln);
        break;
      case GltLineKind.ResidentialRoad:
        b.residential.push(ln);
        b.secOrRes.push(ln);
        break;
      case GltLineKind.Railroad:
        b.rail.push(ln);
        b.railOrMetro.push(ln);
        break;
      case GltLineKind.MetroLine:
        b.railOrMetro.push(ln);
        break;
    }
  }
  tileBucketsCache.set(tile, b);
  return b;
}

interface LabelBox {
  x1: number;
  y1: number;
  x2: number;
  y2: number;
}

function collides(boxes: LabelBox[], box: LabelBox): boolean {
  for (let i = 0; i < boxes.length; i++) {
    const b = boxes[i];
    if (box.x1 < b.x2 && box.x2 > b.x1 && box.y1 < b.y2 && box.y2 > b.y1) {
      return true;
    }
  }
  return false;
}

export class OfflineVectorMap {
  private readonly canvas: HTMLCanvasElement;
  private readonly ctx: CanvasRenderingContext2D;
  private readonly callbacks: MapCallbacks;
  private vp: MapViewport;
  private points: CivicPoint[] = [];
  private pointsVersion = 0;
  private dagChildCounts = new Map<string, number>();
  private aggCacheKey = "";
  private lastNotifiedVpKey = "";
  private selectedPointId: string | null = null;
  private gpsReading: RoundedGpsReading | null = null;
  private lastItems: MapRenderItem[] = [];
  private frameWorldPx = TILE_SIZE;
  private frameCx = TILE_SIZE / 2;
  private frameCy = TILE_SIZE / 2;
  private frameHalfW = 160;
  private frameHalfH = 120;
  private worldMap: GlWorldMap | null = null;
  private tileManager: BasemapTileManager | null = null;
  private tierCManager: TierCPackManager | null = null;
  private communityStreetManager: CommunityStreetManager | null = null;
  private hoverCoord: Coord | null = null;
  private draftGeometry: PointGeometry | null = null;
  private layerHubs: LayerHubInput[] = [];
  private forceShowLayerHubs = false;
  private suppressLayerHubs = false;
  private lastHubClusters: LayerHubCluster[] = [];
  private temporalDiffOverlay: {
    addedIds: Set<string>;
    updatedIds: Set<string>;
    removedPoints: CivicPoint[];
  } | null = null;
  private crossLayerOverlay: {
    layerName: string;
    points: CivicPoint[];
    matches: CrossLayerMatch[];
  } | null = null;
  private extraLayerOverlays: ExtraLayerOverlay[] = [];
  private measurePoints: Coord[] = [];
  private bottomHudOffsetPx: number | null = null;

  private dragging = false;
  private dragMoved = false;
  private lastMouseX = 0;
  private lastMouseY = 0;
  private pinchDist = 0;
  private touchStartX = 0;
  private touchStartY = 0;
  private touchMoved = false;
  private longPressTimer: number | null = null;
  private longPressFired = false;
  private longPressStartTs: number | null = null;
  private longPressX = 0;
  private longPressY = 0;
  private longPressRafId: number | null = null;
  private longPressRingVisible = false;
  private pendingWheelDelta = 0;
  private pendingWheelX = 0;
  private pendingWheelY = 0;
  private wheelRafId: number | null = null;
  private lastTouchEndTs = 0;
  private hoverRenderTimer: number | null = null;

  constructor(canvas: HTMLCanvasElement, initial: MapViewport, callbacks: MapCallbacks) {
    this.canvas = canvas;
    const ctx = canvas.getContext("2d");
    if (!ctx) throw new Error("2D canvas context unavailable");
    this.ctx = ctx;
    this.vp = { ...initial };
    this.callbacks = callbacks;

    this.attachEvents();
    this.resize();

    void loadOfflineWorldMap().then((loaded) => {
      if (loaded) {
        this.worldMap = loaded;
        this.render();
      }
    });
  }

  getViewport(): MapViewport {
    return { ...this.vp };
  }

  getWorldMap(): GlWorldMap | null {
    return this.worldMap;
  }

  setBasemapTileManager(mgr: BasemapTileManager | null): void {
    this.tileManager = mgr;
    this.render();
  }

  setTierCManager(mgr: TierCPackManager | null): void {
    this.tierCManager = mgr;
    this.render();
  }

  setCommunityStreetManager(mgr: CommunityStreetManager | null): void {
    this.communityStreetManager = mgr;
    this.render();
  }

  setDraftGeometry(draft: PointGeometry | null): void {
    this.draftGeometry = draft;
    this.suppressLayerHubs = Boolean(draft && (draft.kind === "LineString" || draft.kind === "Polygon"));
    this.render();
  }

  setTemporalDiffHighlight(
    diff: { addedIds: Set<string>; updatedIds: Set<string>; removedPoints: CivicPoint[] } | null
  ): void {
    this.temporalDiffOverlay = diff;
    this.render();
  }

  setCrossLayerOverlay(
    overlay: { layerName: string; points: CivicPoint[]; matches: CrossLayerMatch[] } | null
  ): void {
    this.crossLayerOverlay = overlay;
    this.render();
  }

  setExtraLayerOverlays(overlays: ExtraLayerOverlay[]): void {
    this.extraLayerOverlays = overlays;
    this.render();
  }

  getCanvas(): HTMLCanvasElement {
    return this.canvas;
  }

  setMeasurePoints(points: Coord[]): void {
    this.measurePoints = points.slice();
    this.render();
  }

  setBottomHudOffsetPx(px: number | null): void {
    this.bottomHudOffsetPx = px;
    this.render();
  }

  setLayerHubs(hubs: LayerHubInput[]): void {
    this.layerHubs = hubs;
    this.render();
  }

  setForceShowLayerHubs(enabled: boolean): void {
    this.forceShowLayerHubs = enabled;
    this.render();
  }

  isLayerHubsVisible(): boolean {
    if (this.suppressLayerHubs || this.layerHubs.length === 0) return false;
    return this.forceShowLayerHubs || this.vp.zoom <= LAYER_HUB_AUTO_ZOOM_MAX;
  }

  getVisibleBounds(marginDeg = 0.25): { minLat: number; maxLat: number; minLon: number; maxLon: number } {
    const w = this.canvas.clientWidth || 1024;
    const h = this.canvas.clientHeight || 768;
    const cx = lonToWorldX(this.vp.centerLon, this.vp.zoom);
    const cy = latToWorldY(this.vp.centerLat, this.vp.zoom);
    const minLon = Math.max(-180, worldXToLon(cx - w / 2, this.vp.zoom) - marginDeg);
    const maxLon = Math.min(180, worldXToLon(cx + w / 2, this.vp.zoom) + marginDeg);
    const maxLat = Math.min(85, worldYToLat(cy - h / 2, this.vp.zoom) + marginDeg);
    const minLat = Math.max(-85, worldYToLat(cy + h / 2, this.vp.zoom) - marginDeg);
    return { minLat, maxLat, minLon, maxLon };
  }

  setViewport(vp: Partial<MapViewport>): void {
    this.vp = {
      centerLat: clampLat(vp.centerLat ?? this.vp.centerLat),
      centerLon: wrapLon(vp.centerLon ?? this.vp.centerLon),
      zoom: Math.max(1.5, Math.min(18.5, vp.zoom ?? this.vp.zoom)),
    };
    this.render();
  }

  setPoints(points: CivicPoint[]): void {
    this.points = points;
    this.pointsVersion++;
    this.dagChildCounts.clear();
    for (let i = 0; i < points.length; i++) {
      const p = points[i];
      for (let j = 0; j < p.dagParents.length; j++) {
        const pid = p.dagParents[j];
        if (pid !== p.pointId) {
          this.dagChildCounts.set(pid, (this.dagChildCounts.get(pid) ?? 0) + 1);
        }
      }
    }
    this.render();
  }

  setSelectedPoint(pointId: string | null): void {
    this.selectedPointId = pointId;
    this.render();
  }

  setGpsReading(reading: RoundedGpsReading | null): void {
    this.gpsReading = reading;
    this.render();
  }

  zoomBy(delta: number): void {
    this.setViewport({ zoom: this.vp.zoom + delta });
  }

  private getLogicalSize(): [number, number] {
    const rect = this.canvas.getBoundingClientRect();
    return [Math.max(320, rect.width), Math.max(240, rect.height)];
  }

  zoomAt(canvasX: number, canvasY: number, delta: number): void {
    const newZoom = Math.max(1.5, Math.min(18.5, this.vp.zoom + delta));
    if (Math.abs(newZoom - this.vp.zoom) < 1e-6) return;
    const [w, h] = this.getLogicalSize();
    const anchor = this.unproject(canvasX, canvasY, w, h);
    const axNew = lonToWorldX(anchor.lon, newZoom);
    const ayNew = latToWorldY(anchor.lat, newZoom);
    const cxNew = axNew - (canvasX - w / 2);
    const cyNew = ayNew - (canvasY - h / 2);
    this.setViewport({
      centerLon: worldXToLon(cxNew, newZoom),
      centerLat: worldYToLat(cyNew, newZoom),
      zoom: newZoom,
    });
  }

  /** Frame all provided coordinates inside the current canvas viewport with padding (Mercator-accurate). */
  fitBounds(coords: Coord[], fallbackCenter?: Coord, fallbackZoom = 11.0): void {
    if (coords.length === 0) {
      if (fallbackCenter) {
        this.setViewport({ centerLat: fallbackCenter.lat, centerLon: fallbackCenter.lon, zoom: fallbackZoom });
      }
      return;
    }
    if (coords.length === 1) {
      this.setViewport({ centerLat: coords[0].lat, centerLon: coords[0].lon, zoom: Math.max(11.5, fallbackZoom) });
      return;
    }
    let minLat = Infinity;
    let maxLat = -Infinity;
    let minLon = Infinity;
    let maxLon = -Infinity;
    for (const c of coords) {
      if (c.lat < minLat) minLat = c.lat;
      if (c.lat > maxLat) maxLat = c.lat;
      if (c.lon < minLon) minLon = c.lon;
      if (c.lon > maxLon) maxLon = c.lon;
    }
    const yTop = latToWorldY(maxLat, 0);
    const yBot = latToWorldY(minLat, 0);
    const centerLat = worldYToLat((yTop + yBot) / 2, 0);
    const centerLon = (minLon + maxLon) / 2;
    const [lw, lh] = this.getLogicalSize();
    const w = lw * 0.72;
    const h = lh * 0.68;
    const spanLon = Math.max(0.002, maxLon - minLon);
    const spanY = Math.max(0.001, Math.abs(yBot - yTop));
    const zoomLon = Math.log2((w * 360) / (TILE_SIZE * spanLon));
    const zoomLat = Math.log2(h / spanY);
    const zoom = Math.max(1.8, Math.min(14.5, Math.min(zoomLon, zoomLat)));
    this.setViewport({ centerLat, centerLon, zoom });
  }

  resize(): void {
    const dpr = Math.min(2, window.devicePixelRatio || 1);
    const rect = this.canvas.getBoundingClientRect();
    const w = Math.max(320, Math.floor(rect.width));
    const h = Math.max(240, Math.floor(rect.height));
    this.canvas.width = Math.floor(w * dpr);
    this.canvas.height = Math.floor(h * dpr);
    this.ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    this.render();
  }

  private syncFrameProj(w: number, h: number): void {
    const worldPx = TILE_SIZE * Math.pow(2, this.vp.zoom);
    this.frameWorldPx = worldPx;
    this.frameCx = ((this.vp.centerLon + 180) / 360) * worldPx;
    const cRad = (clampLat(this.vp.centerLat) * Math.PI) / 180;
    this.frameCy = ((1 - Math.log(Math.tan(Math.PI / 4 + cRad / 2)) / Math.PI) / 2) * worldPx;
    this.frameHalfW = w * 0.5;
    this.frameHalfH = h * 0.5;
  }

  private project(lon: number, lat: number, w: number, h: number, lonOffset = 0): [number, number] {
    const worldPx = TILE_SIZE * Math.pow(2, this.vp.zoom);
    const cx = ((this.vp.centerLon + 180) / 360) * worldPx;
    const cRad = (clampLat(this.vp.centerLat) * Math.PI) / 180;
    const cy = ((1 - Math.log(Math.tan(Math.PI / 4 + cRad / 2)) / Math.PI) / 2) * worldPx;
    const px = ((lon + lonOffset + 180) / 360) * worldPx;
    const pRad = (clampLat(lat) * Math.PI) / 180;
    const py = ((1 - Math.log(Math.tan(Math.PI / 4 + pRad / 2)) / Math.PI) / 2) * worldPx;
    return [w * 0.5 + (px - cx), h * 0.5 + (py - cy)];
  }

  private unproject(sx: number, sy: number, w: number, h: number): Coord {
    const cx = lonToWorldX(this.vp.centerLon, this.vp.zoom);
    const cy = latToWorldY(this.vp.centerLat, this.vp.zoom);
    const wx = cx + (sx - w / 2);
    const wy = cy + (sy - h / 2);
    return {
      lat: clampLat(worldYToLat(wy, this.vp.zoom)),
      lon: wrapLon(worldXToLon(wx, this.vp.zoom)),
    };
  }

  private drawRingPath(ring: GlMapRing, lonOffset: number, closed: boolean): void {
    const ctx = this.ctx;
    const c = ring.coords;
    const len = c.length;
    const worldPx = this.frameWorldPx;
    const scaleLon = worldPx / 360;
    const baseX = this.frameHalfW - this.frameCx + (lonOffset + 180) * scaleLon;
    const halfWorld = worldPx * 0.5;
    const invPiHalfWorld = halfWorld / Math.PI;
    const baseY = this.frameHalfH - this.frameCy + halfWorld;
    const DEG2RAD = Math.PI / 180;
    const PI_4 = Math.PI / 4;
    ctx.beginPath();
    for (let i = 0; i < len; i += 2) {
      const sx = baseX + c[i] * scaleLon;
      let lat = c[i + 1];
      if (lat > 85.0511) lat = 85.0511;
      else if (lat < -85.0511) lat = -85.0511;
      const sy = baseY - Math.log(Math.tan(PI_4 + lat * DEG2RAD * 0.5)) * invPiHalfWorld;
      if (i === 0) ctx.moveTo(sx, sy);
      else ctx.lineTo(sx, sy);
    }
    if (closed) ctx.closePath();
  }

  render(): void {
    if (this.hoverRenderTimer !== null) {
      window.clearTimeout(this.hoverRenderTimer);
      this.hoverRenderTimer = null;
    }
    const [w, h] = this.getLogicalSize();
    const ctx = this.ctx;
    this.syncFrameProj(w, h);

    // 1. Ocean background with subtle depth gradient
    const oceanGrad = ctx.createLinearGradient(0, 0, 0, h);
    oceanGrad.addColorStop(0, "#081426");
    oceanGrad.addColorStop(0.5, "#0b1a30");
    oceanGrad.addColorStop(1, "#071222");
    ctx.fillStyle = oceanGrad;
    ctx.fillRect(0, 0, w, h);

    // 2. Graticule / fine metric lattice
    this.drawGrid(w, h);

    // Determine visible geographic bounds for O(1) bbox culling
    const worldPx = TILE_SIZE * Math.pow(2, this.vp.zoom);
    const cx = lonToWorldX(this.vp.centerLon, this.vp.zoom);
    const cy = latToWorldY(this.vp.centerLat, this.vp.zoom);
    const rawMinLon = worldXToLon(cx - w / 2, this.vp.zoom);
    const rawMaxLon = worldXToLon(cx + w / 2, this.vp.zoom);
    const visMaxLat = clampLat(worldYToLat(cy - h / 2, this.vp.zoom));
    const visMinLat = clampLat(worldYToLat(cy + h / 2, this.vp.zoom));
    const wrapOffsets = worldPx < w * 1.4 || rawMinLon < -180 || rawMaxLon > 180 ? [-360, 0, 360] : [0];

    const ringVisible = (r: GlMapRing, lonOff: number): boolean => {
      if (r.maxLat < visMinLat || r.minLat > visMaxLat) return false;
      if (r.maxLon + lonOff < rawMinLon || r.minLon + lonOff > rawMaxLon) return false;
      return true;
    };

    // 3. Offline Real Vector Basemap (Tier A GLM2 + Tier B HD Freenet GLT2 tiles)
    const hdTiles: GlVectorTile[] = this.tileManager
      ? this.tileManager.getVisibleTilesAndPrefetch(
          rawMinLon,
          visMinLat,
          rawMaxLon,
          visMaxLat,
          this.vp.zoom
        )
      : [];
    const localPackBounds = this.tierCManager ? this.tierCManager.getEnabledPackBounds() : [];
    const localTierCTiles: GlVectorTile[] = this.tierCManager
      ? this.tierCManager.getVisibleTilesAndPrefetch(
          rawMinLon,
          visMinLat,
          rawMaxLon,
          visMaxLat,
          this.vp.zoom
        )
      : [];
    const communityTiles: GlVectorTile[] = this.communityStreetManager
      ? this.communityStreetManager.getVisibleTilesAndPrefetch(
          rawMinLon,
          visMinLat,
          rawMaxLon,
          visMaxLat,
          this.vp.zoom,
          localPackBounds
        )
      : [];
    const tierCTiles: GlVectorTile[] =
      communityTiles.length > 0 && localTierCTiles.length > 0
        ? [...communityTiles, ...localTierCTiles]
        : localTierCTiles.length > 0
          ? localTierCTiles
          : communityTiles;

    if (this.worldMap) {
      const landFill = this.vp.zoom >= 9 ? "#15253b" : "#182b45";
      const borderStroke = this.vp.zoom >= 9 ? "#32527a" : "#3a5e8c";

      // 3a. Tier A Countries (land fill + crisp coastlines/borders)
      ctx.fillStyle = landFill;
      ctx.strokeStyle = borderStroke;
      ctx.lineWidth = this.vp.zoom >= 6 ? 1.1 : 0.85;
      ctx.lineJoin = "round";

      for (const lonOff of wrapOffsets) {
        for (const country of this.worldMap.countries) {
          for (const ring of country.rings) {
            if (!ringVisible(ring, lonOff)) continue;
            this.drawRingPath(ring, lonOff, true);
            ctx.fill();
            ctx.stroke();
          }
        }
      }

      // 3a-ii. Tier A Major Urban Footprints (z4.5+)
      if (this.vp.zoom >= 4.5 && this.worldMap.urbanAreas.length > 0) {
        ctx.fillStyle = "rgba(56, 88, 128, 0.34)";
        for (const lonOff of wrapOffsets) {
          for (const u of this.worldMap.urbanAreas) {
            if (this.vp.zoom < u.minZoom) continue;
            if (!ringVisible(u.ring, lonOff)) continue;
            this.drawRingPath(u.ring, lonOff, true);
            ctx.fill();
          }
        }
      }

      // 3a-iii. Tier A Major Admin-1 Borders (z3.8+)
      if (this.vp.zoom >= 3.8 && this.worldMap.admin1Borders.length > 0) {
        ctx.save();
        ctx.strokeStyle = "rgba(74, 111, 158, 0.42)";
        ctx.lineWidth = 0.7;
        ctx.setLineDash([4, 3]);
        for (const lonOff of wrapOffsets) {
          for (const b of this.worldMap.admin1Borders) {
            if (this.vp.zoom < b.minZoom) continue;
            if (!ringVisible(b.ring, lonOff)) continue;
            this.drawRingPath(b.ring, lonOff, false);
            ctx.stroke();
          }
        }
        ctx.restore();
      }

      // 3b. Tier A Major Lakes (inland water)
      ctx.fillStyle = "#0b1a30";
      ctx.strokeStyle = "#2b4d78";
      ctx.lineWidth = 0.7;
      for (const lonOff of wrapOffsets) {
        for (const lake of this.worldMap.lakes) {
          if (!ringVisible(lake, lonOff)) continue;
          this.drawRingPath(lake, lonOff, true);
          ctx.fill();
          ctx.stroke();
        }
      }

      // 3c. Tier A Major Rivers (visible at z3+)
      if (this.vp.zoom >= 3.0) {
        ctx.strokeStyle = "rgba(56, 139, 214, 0.36)";
        ctx.lineWidth = this.vp.zoom >= 6 ? 1.2 : 0.8;
        for (const lonOff of wrapOffsets) {
          for (const river of this.worldMap.rivers) {
            if (!ringVisible(river, lonOff)) continue;
            this.drawRingPath(river, lonOff, false);
            ctx.stroke();
          }
        }
      }

      // 3d. Tier B Freenet HD Vector Tiles (10m coastlines, urban footprints, Admin-1, roads, rail, rivers)
      const placed: LabelBox[] = [];
      const pad = 4;

      if (hdTiles.length > 0) {
        for (const tile of hdTiles) {
          const tb = getTileBuckets(tile);
          for (const lonOff of wrapOffsets) {
            if (tile.maxLon + lonOff < rawMinLon || tile.minLon + lonOff > rawMaxLon) continue;
            const [tx0, ty0] = this.project(tile.minLon, tile.maxLat, w, h, lonOff);
            const [tx1, ty1] = this.project(tile.maxLon, tile.minLat, w, h, lonOff);
            ctx.save();
            ctx.beginPath();
            ctx.rect(tx0 - 0.5, ty0 - 0.5, tx1 - tx0 + 1, ty1 - ty0 + 1);
            ctx.clip();

            // Repaint clean ocean inside HD tile so 10m coastline replaces coarser Tier A cleanly
            ctx.fillStyle = oceanGrad;
            ctx.fillRect(tx0 - 1, ty0 - 1, tx1 - tx0 + 2, ty1 - ty0 + 2);

            // 10m Land polygons
            ctx.fillStyle = landFill;
            ctx.strokeStyle = borderStroke;
            ctx.lineWidth = this.vp.zoom >= 9 ? 1.15 : 0.95;
            ctx.lineJoin = "round";
            for (let i = 0; i < tb.land10m.length; i++) {
              const p = tb.land10m[i];
              if (!ringVisible(p.ring, lonOff)) continue;
              this.drawRingPath(p.ring, lonOff, true);
              ctx.fill();
              ctx.stroke();
            }

            // 10m Urban Areas (distinct metropolitan footprint tint)
            if (tb.urban.length > 0) {
              ctx.fillStyle = "rgba(62, 98, 142, 0.36)";
              ctx.strokeStyle = "rgba(96, 142, 196, 0.28)";
              ctx.lineWidth = 0.6;
              for (let i = 0; i < tb.urban.length; i++) {
                const p = tb.urban[i];
                if (this.vp.zoom < p.minZoom) continue;
                if (!ringVisible(p.ring, lonOff)) continue;
                this.drawRingPath(p.ring, lonOff, true);
                ctx.fill();
                ctx.stroke();
              }
            }

            // Future Tier C Parks (if present in tile)
            if (tb.park.length > 0) {
              ctx.fillStyle = "rgba(22, 101, 74, 0.35)";
              for (let i = 0; i < tb.park.length; i++) {
                const p = tb.park[i];
                if (this.vp.zoom < p.minZoom) continue;
                if (!ringVisible(p.ring, lonOff)) continue;
                this.drawRingPath(p.ring, lonOff, true);
                ctx.fill();
              }
            }

            // 10m Lakes
            if (tb.lake.length > 0) {
              ctx.fillStyle = "#0a192e";
              ctx.strokeStyle = "#2d5585";
              ctx.lineWidth = 0.75;
              for (let i = 0; i < tb.lake.length; i++) {
                const p = tb.lake[i];
                if (this.vp.zoom < p.minZoom) continue;
                if (!ringVisible(p.ring, lonOff)) continue;
                this.drawRingPath(p.ring, lonOff, true);
                ctx.fill();
                ctx.stroke();
              }
            }

            // Admin-1 regional / provincial borders
            if (tb.admin1.length > 0) {
              ctx.strokeStyle = "rgba(88, 130, 184, 0.52)";
              ctx.lineWidth = 0.85;
              ctx.setLineDash([5, 3]);
              for (let i = 0; i < tb.admin1.length; i++) {
                const ln = tb.admin1[i];
                if (this.vp.zoom < ln.minZoom) continue;
                if (!ringVisible(ln.ring, lonOff)) continue;
                this.drawRingPath(ln.ring, lonOff, false);
                ctx.stroke();
              }
              ctx.setLineDash([]);
            }

            // 10m Rivers
            if (tb.river.length > 0) {
              ctx.strokeStyle = "rgba(56, 152, 226, 0.45)";
              ctx.lineWidth = this.vp.zoom >= 9 ? 1.35 : 1.0;
              for (let i = 0; i < tb.river.length; i++) {
                const ln = tb.river[i];
                if (this.vp.zoom < ln.minZoom) continue;
                if (!ringVisible(ln.ring, lonOff)) continue;
                this.drawRingPath(ln.ring, lonOff, false);
                ctx.stroke();
              }
            }

            // Railroads (dashed steel track)
            if (this.vp.zoom >= 7.2 && tb.rail.length > 0) {
              ctx.strokeStyle = "rgba(148, 163, 184, 0.42)";
              ctx.lineWidth = this.vp.zoom >= 10 ? 1.2 : 0.85;
              ctx.setLineDash([4, 4]);
              for (let i = 0; i < tb.rail.length; i++) {
                const ln = tb.rail[i];
                if (this.vp.zoom < ln.minZoom) continue;
                if (!ringVisible(ln.ring, lonOff)) continue;
                this.drawRingPath(ln.ring, lonOff, false);
                ctx.stroke();
              }
              ctx.setLineDash([]);
            }

            // Secondary & residential roads
            if (this.vp.zoom >= 8.2 && tb.secOrRes.length > 0) {
              ctx.strokeStyle = "rgba(100, 130, 168, 0.48)";
              ctx.lineWidth = this.vp.zoom >= 11 ? 1.2 : 0.85;
              for (let i = 0; i < tb.secOrRes.length; i++) {
                const ln = tb.secOrRes[i];
                if (this.vp.zoom < ln.minZoom) continue;
                if (!ringVisible(ln.ring, lonOff)) continue;
                this.drawRingPath(ln.ring, lonOff, false);
                ctx.stroke();
              }
            }

            // Primary highways
            if (this.vp.zoom >= 7.2 && tb.primary.length > 0) {
              ctx.strokeStyle = "rgba(196, 154, 88, 0.62)";
              ctx.lineWidth = this.vp.zoom >= 10 ? 1.65 : 1.1;
              for (let i = 0; i < tb.primary.length; i++) {
                const ln = tb.primary[i];
                if (this.vp.zoom < ln.minZoom) continue;
                if (!ringVisible(ln.ring, lonOff)) continue;
                this.drawRingPath(ln.ring, lonOff, false);
                ctx.stroke();
              }
            }

            // Motorways / Major Highways (dark casing + warm amber core)
            if (tb.motorway.length > 0) {
              ctx.lineCap = "round";
              for (let i = 0; i < tb.motorway.length; i++) {
                const ln = tb.motorway[i];
                if (this.vp.zoom < ln.minZoom) continue;
                if (!ringVisible(ln.ring, lonOff)) continue;
                this.drawRingPath(ln.ring, lonOff, false);
                ctx.strokeStyle = "rgba(10, 18, 32, 0.72)";
                ctx.lineWidth = this.vp.zoom >= 10 ? 3.4 : 2.3;
                ctx.stroke();
                ctx.strokeStyle = "rgba(232, 168, 68, 0.84)";
                ctx.lineWidth = this.vp.zoom >= 10 ? 1.8 : 1.25;
                ctx.stroke();
              }
            }

            ctx.restore();
          }
        }
      }

      // 3e. Tier C Community Urban Street Packs (overlay on top of Tier A/B land without repainting ocean!)
      if (tierCTiles.length > 0) {
        const z = this.vp.zoom;
        const resW = z >= 17 ? 4.4 : z >= 15.5 ? 3.1 : z >= 14.5 ? 2.1 : 1.15;
        const secW = z >= 17 ? 5.8 : z >= 15.5 ? 4.0 : z >= 14 ? 2.6 : 1.5;
        const priW = z >= 17 ? 7.0 : z >= 15.5 ? 5.0 : z >= 14 ? 3.3 : 2.1;
        const mwW = z >= 17 ? 8.2 : z >= 15.5 ? 5.8 : 3.6;
        for (const tile of tierCTiles) {
          const tb = getTileBuckets(tile);
          for (const lonOff of wrapOffsets) {
            if (tile.maxLon + lonOff < rawMinLon || tile.minLon + lonOff > rawMaxLon) continue;
            // Urban parks
            if (tb.park.length > 0) {
              ctx.fillStyle = "rgba(22, 128, 86, 0.34)";
              for (let i = 0; i < tb.park.length; i++) {
                const p = tb.park[i];
                if (z < p.minZoom || !ringVisible(p.ring, lonOff)) continue;
                this.drawRingPath(p.ring, lonOff, true);
                ctx.fill();
              }
            }
            // Urban waterbodies
            if (tb.lake.length > 0) {
              ctx.fillStyle = "rgba(12, 34, 62, 0.78)";
              ctx.strokeStyle = "rgba(56, 152, 226, 0.45)";
              ctx.lineWidth = 0.8;
              for (let i = 0; i < tb.lake.length; i++) {
                const p = tb.lake[i];
                if (z < p.minZoom || !ringVisible(p.ring, lonOff)) continue;
                this.drawRingPath(p.ring, lonOff, true);
                ctx.fill();
                ctx.stroke();
              }
            }
            // Rivers/canals
            if (tb.river.length > 0) {
              ctx.strokeStyle = "rgba(56, 152, 226, 0.56)";
              ctx.lineWidth = z >= 13 ? 1.8 : 1.2;
              for (let i = 0; i < tb.river.length; i++) {
                const ln = tb.river[i];
                if (z < ln.minZoom || !ringVisible(ln.ring, lonOff)) continue;
                this.drawRingPath(ln.ring, lonOff, false);
                ctx.stroke();
              }
            }
            // Residential streets (scaled clearly up to z18.5)
            ctx.lineCap = "round";
            ctx.lineJoin = "round";
            if (tb.residential.length > 0) {
              if (z >= 15.5) {
                ctx.strokeStyle = "rgba(8, 15, 28, 0.72)";
                ctx.lineWidth = resW + 1.8;
                for (let i = 0; i < tb.residential.length; i++) {
                  const ln = tb.residential[i];
                  if (z < ln.minZoom || !ringVisible(ln.ring, lonOff)) continue;
                  this.drawRingPath(ln.ring, lonOff, false);
                  ctx.stroke();
                }
              }
              ctx.strokeStyle = z >= 15.5 ? "rgba(176, 200, 228, 0.68)" : "rgba(148, 175, 208, 0.48)";
              ctx.lineWidth = resW;
              for (let i = 0; i < tb.residential.length; i++) {
                const ln = tb.residential[i];
                if (z < ln.minZoom || !ringVisible(ln.ring, lonOff)) continue;
                this.drawRingPath(ln.ring, lonOff, false);
                ctx.stroke();
              }
            }
            // Secondary & tertiary avenues
            if (tb.secondary.length > 0) {
              if (z >= 15) {
                ctx.strokeStyle = "rgba(8, 15, 28, 0.76)";
                ctx.lineWidth = secW + 2.0;
                for (let i = 0; i < tb.secondary.length; i++) {
                  const ln = tb.secondary[i];
                  if (z < ln.minZoom || !ringVisible(ln.ring, lonOff)) continue;
                  this.drawRingPath(ln.ring, lonOff, false);
                  ctx.stroke();
                }
              }
              ctx.strokeStyle = "rgba(196, 220, 245, 0.78)";
              ctx.lineWidth = secW;
              for (let i = 0; i < tb.secondary.length; i++) {
                const ln = tb.secondary[i];
                if (z < ln.minZoom || !ringVisible(ln.ring, lonOff)) continue;
                this.drawRingPath(ln.ring, lonOff, false);
                ctx.stroke();
              }
            }
            // Primary arterials
            if (tb.primary.length > 0) {
              if (z >= 14.5) {
                ctx.strokeStyle = "rgba(8, 15, 28, 0.80)";
                ctx.lineWidth = priW + 2.2;
                for (let i = 0; i < tb.primary.length; i++) {
                  const ln = tb.primary[i];
                  if (z < ln.minZoom || !ringVisible(ln.ring, lonOff)) continue;
                  this.drawRingPath(ln.ring, lonOff, false);
                  ctx.stroke();
                }
              }
              ctx.strokeStyle = "rgba(236, 194, 114, 0.88)";
              ctx.lineWidth = priW;
              for (let i = 0; i < tb.primary.length; i++) {
                const ln = tb.primary[i];
                if (z < ln.minZoom || !ringVisible(ln.ring, lonOff)) continue;
                this.drawRingPath(ln.ring, lonOff, false);
                ctx.stroke();
              }
            }
            // Motorways / expressways
            if (tb.motorway.length > 0) {
              for (let i = 0; i < tb.motorway.length; i++) {
                const ln = tb.motorway[i];
                if (z < ln.minZoom || !ringVisible(ln.ring, lonOff)) continue;
                this.drawRingPath(ln.ring, lonOff, false);
                ctx.strokeStyle = "rgba(10, 18, 32, 0.84)";
                ctx.lineWidth = mwW + 2.4;
                ctx.stroke();
                ctx.strokeStyle = "rgba(245, 178, 72, 0.94)";
                ctx.lineWidth = mwW;
                ctx.stroke();
              }
            }
            // Rail & Metro lines
            if (tb.railOrMetro.length > 0) {
              ctx.strokeStyle = "rgba(167, 139, 250, 0.68)";
              ctx.lineWidth = 1.6;
              ctx.setLineDash([5, 4]);
              for (let i = 0; i < tb.railOrMetro.length; i++) {
                const ln = tb.railOrMetro[i];
                if (z < ln.minZoom || !ringVisible(ln.ring, lonOff)) continue;
                this.drawRingPath(ln.ring, lonOff, false);
                ctx.stroke();
              }
              ctx.setLineDash([]);
            }
          }
        }
      }

      // 4. Collision-free progressive labels (HD POIs + Cities + Highway shields + Country names)
      ctx.textAlign = "left";
      ctx.textBaseline = "middle";

      // 4a-i. Tier B HD POIs (Capitals, Cities, Airports, Ports, GeoNames cities5000 municipalities)
      if (hdTiles.length > 0) {
        for (const tile of hdTiles) {
          for (let i = 0; i < tile.pois.length; i++) {
            const poi = tile.pois[i];
            if (this.vp.zoom < poi.minZoom) continue;
            if (poi.lat < visMinLat || poi.lat > visMaxLat) continue;
            for (const lonOff of wrapOffsets) {
              const [sx, sy] = this.project(poi.lon, poi.lat, w, h, lonOff);
              if (sx < 16 || sx > w - 60 || sy < 40 || sy > h - 90) continue;

              const isCap = poi.kind === GltPoiKind.Capital;
              const isAirport = poi.kind === GltPoiKind.Airport;
              const isPort = poi.kind === GltPoiKind.Port;
              const isMajor = poi.kind === GltPoiKind.City;

              const labelText =
                isAirport && poi.code
                  ? `✈ ${poi.code}`
                  : isAirport
                    ? `✈ ${poi.name}`
                    : isPort
                      ? `⚓ ${poi.name}`
                      : poi.name;

              ctx.font = isCap
                ? "600 11.5px system-ui, -apple-system, sans-serif"
                : isMajor
                  ? "600 10.5px system-ui, -apple-system, sans-serif"
                  : isAirport || isPort
                    ? "600 10px system-ui, -apple-system, sans-serif"
                    : "10px system-ui, -apple-system, sans-serif";
              const tw = ctx.measureText(labelText).width;
              const box: LabelBox = {
                x1: sx - 4 - pad,
                y1: sy - 7 - pad,
                x2: sx + 7 + tw + pad,
                y2: sy + 7 + pad,
              };
              if (collides(placed, box)) continue;
              placed.push(box);

              if (isAirport) {
                ctx.fillStyle = "#38bdf8";
                ctx.fillText(labelText, sx - 2, sy);
              } else if (isPort) {
                ctx.fillStyle = "#5eead4";
                ctx.fillText(labelText, sx - 2, sy);
              } else if (isCap) {
                ctx.fillStyle = "#f1f5f9";
                ctx.strokeStyle = "#0b1526";
                ctx.lineWidth = 1.5;
                ctx.beginPath();
                ctx.arc(sx, sy, 2.9, 0, Math.PI * 2);
                ctx.fill();
                ctx.stroke();
                ctx.fillStyle = "#e2e8f0";
                ctx.fillText(labelText, sx + 6, sy);
              } else if (isMajor) {
                ctx.fillStyle = "#94a3b8";
                ctx.beginPath();
                ctx.arc(sx, sy, 2.1, 0, Math.PI * 2);
                ctx.fill();
                ctx.fillStyle = "#cbd5e1";
                ctx.fillText(labelText, sx + 5.5, sy);
              } else {
                ctx.fillStyle = "#64748b";
                ctx.beginPath();
                ctx.arc(sx, sy, 1.6, 0, Math.PI * 2);
                ctx.fill();
                ctx.fillStyle = "rgba(186, 204, 226, 0.85)";
                ctx.fillText(labelText, sx + 5, sy);
              }
            }
          }
        }

        // 4a-ii. Subtle highway route shield pills at z >= 8.2 (collision-free)
        if (this.vp.zoom >= 8.2) {
          ctx.font = "700 9px ui-monospace, SFMono-Regular, monospace";
          ctx.textAlign = "center";
          ctx.textBaseline = "middle";
          const seenRefs = new Set<string>();
          for (const tile of hdTiles) {
            for (let i = 0; i < tile.lines.length; i++) {
              const ln = tile.lines[i];
              if (ln.kind !== GltLineKind.Motorway || !ln.name || seenRefs.has(ln.name)) continue;
              const c = ln.ring.coords;
              if (c.length < 4) continue;
              const midIdx = Math.floor(c.length / 4) * 2;
              const mlon = c[midIdx];
              const mlat = c[midIdx + 1];
              if (mlat < visMinLat || mlat > visMaxLat) continue;
              const [sx, sy] = this.project(mlon, mlat, w, h, 0);
              if (sx < 36 || sx > w - 60 || sy < 44 || sy > h - 94) continue;
              const tw = ctx.measureText(ln.name).width;
              const pw = tw + 8;
              const box: LabelBox = {
                x1: sx - pw / 2 - 4,
                y1: sy - 8,
                x2: sx + pw / 2 + 4,
                y2: sy + 8,
              };
              if (collides(placed, box)) continue;
              placed.push(box);
              seenRefs.add(ln.name);
              ctx.fillStyle = "rgba(15, 23, 42, 0.88)";
              ctx.strokeStyle = "rgba(232, 168, 68, 0.72)";
              ctx.lineWidth = 1;
              ctx.beginPath();
              ctx.roundRect(sx - pw / 2, sy - 6.5, pw, 13, 3);
              ctx.fill();
              ctx.stroke();
              ctx.fillStyle = "#fde68a";
              ctx.fillText(ln.name, sx, sy + 0.5);
            }
          }
          ctx.textAlign = "left";
        }
      }

      // 4a-ii-b. Tier C Urban Transit Stations & Street Name Labels (collision-free across tile boundaries)
      if (tierCTiles.length > 0) {
        const placedByName = new Map<string, Array<[number, number]>>();
        ctx.textAlign = "left";
        ctx.textBaseline = "middle";
        for (const tile of tierCTiles) {
          // Stations & Landmarks
          for (let i = 0; i < tile.pois.length; i++) {
            const poi = tile.pois[i];
            if (this.vp.zoom < poi.minZoom || !poi.name) continue;
            if (poi.lat < visMinLat || poi.lat > visMaxLat) continue;
            const [sx, sy] = this.project(poi.lon, poi.lat, w, h, 0);
            if (sx < 16 || sx > w - 60 || sy < 40 || sy > h - 90) continue;
            const isStation = poi.kind === GltPoiKind.Station;
            const label = isStation ? `🚇 ${poi.name}` : poi.name;
            ctx.font = isStation ? "600 10px system-ui, -apple-system, sans-serif" : "10px system-ui, -apple-system, sans-serif";
            const tw = ctx.measureText(label).width;
            const box: LabelBox = { x1: sx - 4, y1: sy - 7, x2: sx + tw + 8, y2: sy + 7 };
            if (collides(placed, box)) continue;
            placed.push(box);
            ctx.fillStyle = isStation ? "#c4b5fd" : "#cbd5e1";
            ctx.fillText(label, sx + 2, sy);
          }

          // Street names at z >= 13.0 — prioritized by road hierarchy & rotated cleanly along the road!
          if (this.vp.zoom >= 13.0) {
            const z = this.vp.zoom;
            const fontPx = z >= 16.5 ? 12.5 : z >= 14.8 ? 11.5 : 10.5;
            const tb = getTileBuckets(tile);
            const hierarchyLists: GlTileLine[][] = [
              tb.motorway,
              tb.primary,
              tb.secondary,
              ...(z >= 14.0 ? [tb.residential] : []),
            ];
            ctx.font = `600 ${fontPx}px system-ui, -apple-system, sans-serif`;
            ctx.textAlign = "center";
            ctx.textBaseline = "middle";
            ctx.lineJoin = "round";

            for (const list of hierarchyLists) {
              for (let i = 0; i < list.length; i++) {
                const ln = list[i];
                if (!ln.name || z < ln.minZoom) continue;
                if (!ringVisible(ln.ring, 0)) continue;
                const c = ln.ring.coords;
                if (c.length < 4) continue;

                // Pick the longest visible segment on screen for crisp placement & rotation angle
                let bestSegLen = 0;
                let bestMx = 0;
                let bestMy = 0;
                let bestAngle = 0;
                for (let j = 0; j + 3 < c.length; j += 2) {
                  const [x1, y1] = this.project(c[j], c[j + 1], w, h, 0);
                  const [x2, y2] = this.project(c[j + 2], c[j + 3], w, h, 0);
                  const mx = (x1 + x2) * 0.5;
                  const my = (y1 + y2) * 0.5;
                  if (mx < 28 || mx > w - 64 || my < 46 || my > h - 92) continue;
                  const segLen = Math.hypot(x2 - x1, y2 - y1);
                  if (segLen > bestSegLen) {
                    bestSegLen = segLen;
                    bestMx = mx;
                    bestMy = my;
                    let ang = Math.atan2(y2 - y1, x2 - x1);
                    if (ang > Math.PI / 2) ang -= Math.PI;
                    else if (ang < -Math.PI / 2) ang += Math.PI;
                    bestAngle = ang;
                  }
                }
                if (bestSegLen < (z >= 16 ? 26 : 18)) continue;

                // Allow long avenues to repeat only if spaced >= 240px apart on screen
                const prevPts = placedByName.get(ln.name);
                if (prevPts && prevPts.some(([px, py]) => Math.hypot(px - bestMx, py - bestMy) < 240)) {
                  continue;
                }

                const tw = ctx.measureText(ln.name).width;
                const halfW = tw * 0.5 + 3;
                const halfH = fontPx * 0.65;
                const cosA = Math.abs(Math.cos(bestAngle));
                const sinA = Math.abs(Math.sin(bestAngle));
                // Compact axis-aligned projection of rotated text box (keeps steep streets from blocking parallel neighbors)
                const effHalfX = Math.max(halfH, halfW * cosA * 0.72 + halfH * sinA);
                const effHalfY = Math.max(halfH, halfW * sinA * 0.72 + halfH * cosA);
                const box: LabelBox = {
                  x1: bestMx - effHalfX,
                  y1: bestMy - effHalfY,
                  x2: bestMx + effHalfX,
                  y2: bestMy + effHalfY,
                };
                if (collides(placed, box)) continue;
                placed.push(box);
                if (prevPts) prevPts.push([bestMx, bestMy]);
                else placedByName.set(ln.name, [[bestMx, bestMy]]);

                ctx.save();
                ctx.translate(bestMx, bestMy);
                ctx.rotate(bestAngle);
                ctx.lineWidth = 3.4;
                ctx.strokeStyle = "rgba(8, 14, 26, 0.94)";
                ctx.strokeText(ln.name, 0, 0);
                ctx.fillStyle =
                  ln.kind === GltLineKind.PrimaryRoad || ln.kind === GltLineKind.Motorway
                    ? "#fde68a"
                    : ln.kind === GltLineKind.SecondaryRoad
                      ? "#f1f5f9"
                      : "#cbd5e1";
                ctx.fillText(ln.name, 0, 0);
                ctx.restore();
              }
            }
            ctx.textAlign = "left";
          }
        }
      }

      // 4a-iii. Tier A Cities (fills areas without HD tiles loaded yet)
      for (const city of this.worldMap.cities) {
        if (this.vp.zoom < city.minZoom) continue;
        if (city.lat < visMinLat || city.lat > visMaxLat) continue;
        for (const lonOff of wrapOffsets) {
          const [sx, sy] = this.project(city.lon, city.lat, w, h, lonOff);
          if (sx < 16 || sx > w - 60 || sy < 40 || sy > h - 90) continue;
          ctx.font = city.isCapital
            ? "600 11px system-ui, -apple-system, sans-serif"
            : "10.5px system-ui, -apple-system, sans-serif";
          const tw = ctx.measureText(city.name).width;
          const box: LabelBox = {
            x1: sx - 4 - pad,
            y1: sy - 7 - pad,
            x2: sx + 7 + tw + pad,
            y2: sy + 7 + pad,
          };
          if (collides(placed, box)) continue;
          placed.push(box);

          if (city.isCapital) {
            ctx.fillStyle = "#e2e8f0";
            ctx.strokeStyle = "#0b1526";
            ctx.lineWidth = 1.5;
            ctx.beginPath();
            ctx.arc(sx, sy, 2.7, 0, Math.PI * 2);
            ctx.fill();
            ctx.stroke();
            ctx.fillStyle = "#cbd5e1";
          } else {
            ctx.fillStyle = "#64748b";
            ctx.beginPath();
            ctx.arc(sx, sy, 1.9, 0, Math.PI * 2);
            ctx.fill();
            ctx.fillStyle = "#94a3b8";
          }
          ctx.fillText(city.name, sx + 6, sy);
        }
      }

      // 4b. Country names (subtle uppercase at z1.8..z6.8)
      if (this.vp.zoom >= 1.8 && this.vp.zoom <= 6.8) {
        ctx.font = "600 10px system-ui, -apple-system, sans-serif";
        ctx.textAlign = "center";
        ctx.textBaseline = "middle";
        for (const country of this.worldMap.countries) {
          if (this.vp.zoom < country.minZoom) continue;
          if (country.labelLat < visMinLat || country.labelLat > visMaxLat) continue;
          const label = country.name.toUpperCase();
          const tw = ctx.measureText(label).width;
          for (const lonOff of wrapOffsets) {
            const [sx, sy] = this.project(country.labelLon, country.labelLat, w, h, lonOff);
            if (sx < 40 || sx > w - 40 || sy < 40 || sy > h - 90) continue;
            const box: LabelBox = {
              x1: sx - tw / 2 - pad,
              y1: sy - 6 - pad,
              x2: sx + tw / 2 + pad,
              y2: sy + 6 + pad,
            };
            if (collides(placed, box)) continue;
            placed.push(box);
            ctx.fillStyle = "rgba(148, 163, 184, 0.55)";
            ctx.fillText(label, sx, sy);
          }
        }
      }
    } else {
      // Instant fallback while world-ne50m.glmap loads
      ctx.fillStyle = "#16263f";
      ctx.strokeStyle = "#33527d";
      ctx.lineWidth = 1.0;
      for (const land of OFFLINE_LANDMASSES) {
        for (const ring of land.rings) {
          ctx.beginPath();
          for (let i = 0; i < ring.length; i++) {
            const [sx, sy] = this.project(ring[i][0], ring[i][1], w, h);
            if (i === 0) ctx.moveTo(sx, sy);
            else ctx.lineTo(sx, sy);
          }
          ctx.closePath();
          ctx.fill();
          ctx.stroke();
        }
      }
      ctx.font = "11px system-ui, -apple-system, sans-serif";
      ctx.textAlign = "left";
      ctx.textBaseline = "middle";
      for (const city of REFERENCE_CITIES) {
        if (this.vp.zoom < city.minZoom) continue;
        const [sx, sy] = this.project(city.lon, city.lat, w, h);
        if (sx < -40 || sx > w + 40 || sy < -20 || sy > h + 20) continue;
        ctx.fillStyle = "#64748b";
        ctx.beginPath();
        ctx.arc(sx, sy, 2, 0, Math.PI * 2);
        ctx.fill();
        ctx.fillStyle = "#94a3b8";
        ctx.fillText(city.name, sx + 5, sy);
      }
    }

    // 5. GPS privacy rounding ring (opt-in only)
    if (this.gpsReading) {
      const [gx, gy] = this.project(
        this.gpsReading.rounded.lon,
        this.gpsReading.rounded.lat,
        w,
        h
      );
      const metersPerPx =
        (156543.03392 * Math.cos((this.gpsReading.rounded.lat * Math.PI) / 180)) /
        Math.pow(2, this.vp.zoom);
      const pxRadius = Math.max(8, Math.min(180, this.gpsReading.radiusMeters / metersPerPx));
      ctx.fillStyle = "rgba(56, 189, 248, 0.14)";
      ctx.strokeStyle = "#38bdf8";
      ctx.lineWidth = 1.5;
      ctx.beginPath();
      ctx.arc(gx, gy, pxRadius, 0, Math.PI * 2);
      ctx.fill();
      ctx.stroke();

      ctx.fillStyle = "#38bdf8";
      ctx.beginPath();
      ctx.arc(gx, gy, 4, 0, Math.PI * 2);
      ctx.fill();
    }

    // 6. Layer geometries & zoom-adaptive clusters (memoized across pan/hover at same zoom bucket)
    const aggZoomBucket =
      this.vp.zoom < CLUSTER_ZOOM_THRESHOLD ? Math.round(this.vp.zoom * 10) : -1;
    const nextAggKey = `${this.pointsVersion}:${aggZoomBucket}`;
    if (nextAggKey !== this.aggCacheKey) {
      this.lastItems = aggregateForZoom(this.points, this.vp.zoom);
      this.aggCacheKey = nextAggKey;
    }
    let clusterCount = 0;

    // 6a. Subtle dashed DAG lineage connectors (parent -> child) when features are unclustered
    if (this.vp.zoom >= 7.5) {
      const featureCoordById = new Map<string, [number, number]>();
      for (const item of this.lastItems) {
        if (item.kind === "feature") {
          featureCoordById.set(
            item.point.pointId,
            this.project(item.centroid.lon, item.centroid.lat, w, h)
          );
        }
      }
      ctx.save();
      for (const item of this.lastItems) {
        if (item.kind !== "feature" || item.point.dagParents.length === 0) continue;
        const childPos = featureCoordById.get(item.point.pointId);
        if (!childPos) continue;
        for (const parentId of item.point.dagParents) {
          const parentPos = featureCoordById.get(parentId);
          if (!parentPos) continue;
          const highlighted =
            item.point.pointId === this.selectedPointId || parentId === this.selectedPointId;
          ctx.beginPath();
          ctx.setLineDash([4, 4]);
          ctx.strokeStyle = highlighted ? "rgba(56, 189, 248, 0.92)" : "rgba(148, 163, 184, 0.45)";
          ctx.lineWidth = highlighted ? 2.0 : 1.15;
          ctx.moveTo(parentPos[0], parentPos[1]);
          ctx.lineTo(childPos[0], childPos[1]);
          ctx.stroke();
          // Small midpoint directional arrow parent -> child
          const mx = (parentPos[0] + childPos[0]) / 2;
          const my = (parentPos[1] + childPos[1]) / 2;
          const ang = Math.atan2(childPos[1] - parentPos[1], childPos[0] - parentPos[0]);
          ctx.setLineDash([]);
          ctx.fillStyle = highlighted ? "#38bdf8" : "rgba(148, 163, 184, 0.65)";
          ctx.beginPath();
          ctx.moveTo(mx + 4 * Math.cos(ang), my + 4 * Math.sin(ang));
          ctx.lineTo(mx - 4 * Math.cos(ang - 0.55), my - 4 * Math.sin(ang - 0.55));
          ctx.lineTo(mx - 4 * Math.cos(ang + 0.55), my - 4 * Math.sin(ang + 0.55));
          ctx.closePath();
          ctx.fill();
        }
      }
      ctx.restore();
    }

    for (const item of this.lastItems) {
      if (item.kind === "cluster") {
        clusterCount++;
        const [sx, sy] = this.project(item.centroid.lon, item.centroid.lat, w, h);
        const r = Math.min(28, 13 + Math.log2(item.count) * 4);
        ctx.fillStyle = "rgba(15, 23, 42, 0.92)";
        ctx.strokeStyle = PROVENANCE_COLORS[item.maxProvenance];
        ctx.lineWidth = 2.5;
        ctx.beginPath();
        ctx.arc(sx, sy, r, 0, Math.PI * 2);
        ctx.fill();
        ctx.stroke();

        ctx.fillStyle = "#f8fafc";
        ctx.font = "bold 12px system-ui, sans-serif";
        ctx.textAlign = "center";
        ctx.textBaseline = "middle";
        ctx.fillText(String(item.count), sx, sy);
        continue;
      }

      const pt = item.point;
      const isSelected = pt.pointId === this.selectedPointId;
      const color = PROVENANCE_COLORS[pt.provenance];

      if (pt.geometry.kind === "Polygon") {
        ctx.beginPath();
        pt.geometry.outer.forEach((v, idx) => {
          const [sx, sy] = this.project(v.lon, v.lat, w, h);
          if (idx === 0) ctx.moveTo(sx, sy);
          else ctx.lineTo(sx, sy);
        });
        ctx.closePath();
        ctx.fillStyle = isSelected ? "rgba(251, 191, 36, 0.28)" : "rgba(52, 211, 153, 0.18)";
        ctx.strokeStyle = isSelected ? "#fbbf24" : color;
        ctx.lineWidth = isSelected ? 2.5 : 1.8;
        ctx.fill();
        ctx.stroke();
      } else if (pt.geometry.kind === "LineString") {
        ctx.beginPath();
        const verts = pt.geometry.vertices.map((v) => this.project(v.lon, v.lat, w, h));
        verts.forEach(([sx, sy], idx) => {
          if (idx === 0) ctx.moveTo(sx, sy);
          else ctx.lineTo(sx, sy);
        });
        ctx.strokeStyle = isSelected ? "#fbbf24" : color;
        ctx.lineWidth = isSelected ? 3.5 : 2.4;
        ctx.stroke();

        if (pt.geometry.directed && verts.length >= 2) {
          const [x1, y1] = verts[verts.length - 2];
          const [x2, y2] = verts[verts.length - 1];
          const ang = Math.atan2(y2 - y1, x2 - x1);
          ctx.fillStyle = isSelected ? "#fbbf24" : color;
          ctx.beginPath();
          ctx.moveTo(x2, y2);
          ctx.lineTo(x2 - 9 * Math.cos(ang - 0.45), y2 - 9 * Math.sin(ang - 0.45));
          ctx.lineTo(x2 - 9 * Math.cos(ang + 0.45), y2 - 9 * Math.sin(ang + 0.45));
          ctx.closePath();
          ctx.fill();
        }
      }

      const [mx, my] = this.project(item.centroid.lon, item.centroid.lat, w, h);

      // Temporal Diff Compare A vs B highlight rings (+ emerald added, ~ amber updated)
      if (this.temporalDiffOverlay) {
        if (this.temporalDiffOverlay.addedIds.has(pt.pointId)) {
          ctx.strokeStyle = "#34d399";
          ctx.lineWidth = 2.6;
          ctx.beginPath();
          ctx.arc(mx, my, 12.5, 0, Math.PI * 2);
          ctx.stroke();
        } else if (this.temporalDiffOverlay.updatedIds.has(pt.pointId)) {
          ctx.strokeStyle = "#fbbf24";
          ctx.lineWidth = 2.6;
          ctx.setLineDash([3, 2]);
          ctx.beginPath();
          ctx.arc(mx, my, 12.5, 0, Math.PI * 2);
          ctx.stroke();
          ctx.setLineDash([]);
        }
      }

      // Community Trust Rings (verified emerald halo vs disputed amber dashed ring)
      const disputes = pt.disputes ?? 0;
      const verified = (pt.countersigns ?? 0) + (pt.stillValidCount ?? 0);
      if (disputes > 0) {
        ctx.strokeStyle = "#f59e0b";
        ctx.lineWidth = 2;
        ctx.setLineDash([3, 2]);
        ctx.beginPath();
        ctx.arc(mx, my, isSelected ? 13 : 10, 0, Math.PI * 2);
        ctx.stroke();
        ctx.setLineDash([]);
      } else if (verified > 0) {
        ctx.strokeStyle = "#10b981";
        ctx.lineWidth = 2;
        ctx.beginPath();
        ctx.arc(mx, my, isSelected ? 13 : 9.8, 0, Math.PI * 2);
        ctx.stroke();
      }

      if (isSelected) {
        ctx.strokeStyle = "#f8fafc";
        ctx.lineWidth = 2.5;
        ctx.beginPath();
        ctx.arc(mx, my, 11, 0, Math.PI * 2);
        ctx.stroke();
      }
      ctx.fillStyle = color;
      ctx.strokeStyle = "#0b1526";
      ctx.lineWidth = 2;
      ctx.beginPath();
      ctx.arc(mx, my, isSelected ? 7.5 : 6, 0, Math.PI * 2);
      ctx.fill();
      ctx.stroke();

      // Micro media evidence indicator (bottom-right sky-blue dot when photo/doc attached)
      if (pt.media.length > 0) {
        ctx.fillStyle = "#38bdf8";
        ctx.strokeStyle = "#0b1526";
        ctx.lineWidth = 1.4;
        ctx.beginPath();
        ctx.arc(mx + 6.5, my + 6.2, 3.2, 0, Math.PI * 2);
        ctx.fill();
        ctx.stroke();
      }

      // Corner update-count badge BEFORE click when feature has revisions or DAG follow-ups (O(1) lookup)
      const revCount = pt.revisions?.length ?? 0;
      const dagChildCount = this.dagChildCounts.get(pt.pointId) ?? 0;
      const historyCount = revCount + dagChildCount;
      if (historyCount > 0) {
        const bx = mx + 7;
        const by = my - 7;
        ctx.fillStyle = "#f59e0b";
        ctx.strokeStyle = "#0b1526";
        ctx.lineWidth = 1.4;
        ctx.beginPath();
        ctx.arc(bx, by, 6, 0, Math.PI * 2);
        ctx.fill();
        ctx.stroke();
        ctx.fillStyle = "#0b1526";
        ctx.font = "bold 9px system-ui, sans-serif";
        ctx.textAlign = "center";
        ctx.textBaseline = "middle";
        ctx.fillText(historyCount > 9 ? "9+" : String(historyCount), bx, by + 0.4);
      }
    }

    // 6a-bis. Temporal Diff removed/hidden ghost pins (dashed rose rings)
    if (this.temporalDiffOverlay && this.temporalDiffOverlay.removedPoints.length > 0) {
      ctx.save();
      for (const rp of this.temporalDiffOverlay.removedPoints) {
        const rc =
          rp.geometry.kind === "Point"
            ? rp.geometry.coord
            : rp.geometry.kind === "LineString"
              ? rp.geometry.vertices[0]
              : rp.geometry.outer[0];
        if (!rc) continue;
        const [rx, ry] = this.project(rc.lon, rc.lat, w, h);
        ctx.strokeStyle = "#fb7185";
        ctx.fillStyle = "rgba(251, 113, 133, 0.22)";
        ctx.lineWidth = 2;
        ctx.setLineDash([3, 2]);
        ctx.beginPath();
        ctx.arc(rx, ry, 8.5, 0, Math.PI * 2);
        ctx.fill();
        ctx.stroke();
        ctx.setLineDash([]);
      }
      ctx.restore();
    }

    // 6a-ter. 2-Click Cross-Layer Spatial Join Overlay (Layer B in magenta + glowing match rings)
    if (this.crossLayerOverlay) {
      ctx.save();
      for (const bp of this.crossLayerOverlay.points) {
        if (bp.geometry.kind === "Polygon" && bp.geometry.outer.length >= 3) {
          ctx.beginPath();
          bp.geometry.outer.forEach((v, idx) => {
            const [sx, sy] = this.project(v.lon, v.lat, w, h);
            if (idx === 0) ctx.moveTo(sx, sy);
            else ctx.lineTo(sx, sy);
          });
          ctx.closePath();
          ctx.fillStyle = "rgba(232, 121, 249, 0.16)";
          ctx.strokeStyle = "#e879f9";
          ctx.lineWidth = 1.8;
          ctx.setLineDash([5, 3]);
          ctx.fill();
          ctx.stroke();
          ctx.setLineDash([]);
        } else if (bp.geometry.kind === "LineString" && bp.geometry.vertices.length >= 2) {
          ctx.beginPath();
          bp.geometry.vertices.forEach((v, idx) => {
            const [sx, sy] = this.project(v.lon, v.lat, w, h);
            if (idx === 0) ctx.moveTo(sx, sy);
            else ctx.lineTo(sx, sy);
          });
          ctx.strokeStyle = "#e879f9";
          ctx.lineWidth = 2.4;
          ctx.setLineDash([5, 3]);
          ctx.stroke();
          ctx.setLineDash([]);
        }
        const bc =
          bp.geometry.kind === "Point"
            ? bp.geometry.coord
            : bp.geometry.kind === "LineString"
              ? bp.geometry.vertices[0]
              : bp.geometry.outer[0];
        if (bc) {
          const [bx, by] = this.project(bc.lon, bc.lat, w, h);
          ctx.fillStyle = "#e879f9";
          ctx.strokeStyle = "#0b1526";
          ctx.lineWidth = 1.8;
          ctx.beginPath();
          ctx.moveTo(bx, by - 6.5);
          ctx.lineTo(bx + 6.5, by);
          ctx.lineTo(bx, by + 6.5);
          ctx.lineTo(bx - 6.5, by);
          ctx.closePath();
          ctx.fill();
          ctx.stroke();
        }
      }

      // Highlight every spatial overlap/match with a pulsing amber cross-ring + dashed link
      for (const m of this.crossLayerOverlay.matches) {
        const [ax, ay] = this.project(m.anchorCoord.lon, m.anchorCoord.lat, w, h);
        ctx.strokeStyle = m.relation === "inside" ? "#fbbf24" : "#f472b6";
        ctx.fillStyle = m.relation === "inside" ? "rgba(251, 191, 36, 0.18)" : "rgba(244, 114, 182, 0.15)";
        ctx.lineWidth = 2;
        ctx.beginPath();
        ctx.arc(ax, ay, 15, 0, Math.PI * 2);
        ctx.fill();
        ctx.stroke();
      }
      ctx.restore();
    }

    // 6a-iii. Simultaneous Multi-Layer Overlays (up to 3 extra layers in distinct colors)
    if (this.extraLayerOverlays.length > 0) {
      ctx.save();
      for (const ov of this.extraLayerOverlays) {
        ctx.strokeStyle = ov.color;
        ctx.fillStyle = ov.color;
        for (const pt of ov.points) {
          if (pt.geometry.kind === "Polygon" && pt.geometry.outer.length >= 3) {
            ctx.beginPath();
            pt.geometry.outer.forEach((v, idx) => {
              const [sx, sy] = this.project(v.lon, v.lat, w, h);
              if (idx === 0) ctx.moveTo(sx, sy);
              else ctx.lineTo(sx, sy);
            });
            ctx.closePath();
            ctx.globalAlpha = 0.16;
            ctx.fill();
            ctx.globalAlpha = 0.85;
            ctx.lineWidth = 1.8;
            ctx.setLineDash([5, 3]);
            ctx.stroke();
            ctx.setLineDash([]);
          } else if (pt.geometry.kind === "LineString" && pt.geometry.vertices.length >= 2) {
            ctx.beginPath();
            pt.geometry.vertices.forEach((v, idx) => {
              const [sx, sy] = this.project(v.lon, v.lat, w, h);
              if (idx === 0) ctx.moveTo(sx, sy);
              else ctx.lineTo(sx, sy);
            });
            ctx.globalAlpha = 0.88;
            ctx.lineWidth = 2.4;
            ctx.stroke();
          } else if (pt.geometry.kind === "Point") {
            const [ox, oy] = this.project(pt.geometry.coord.lon, pt.geometry.coord.lat, w, h);
            if (ox < -20 || ox > w + 20 || oy < -20 || oy > h + 20) continue;
            ctx.globalAlpha = 0.94;
            ctx.fillStyle = ov.color;
            ctx.strokeStyle = "#0b1526";
            ctx.lineWidth = 1.8;
            ctx.beginPath();
            ctx.arc(ox, oy, 5.2, 0, Math.PI * 2);
            ctx.fill();
            ctx.stroke();
            ctx.strokeStyle = ov.color;
          }
        }
      }
      ctx.restore();
    }

    // 6b. Interactive Draft Geometry preview (Point crosshair / LineString / Polygon)
    if (this.draftGeometry) {
      this.drawDraftGeometry(w, h, this.draftGeometry);
    }

    // 6b-bis. Interactive Multi-Point Measure Ruler overlay (distance + polygon area)
    if (this.measurePoints.length > 0) {
      this.drawMeasureOverlay(w, h);
    }

    // 6c. Spatial Layer Hub Pins / footprints (auto at zoom <= 7 or when toggled ON; hidden while drawing Line/Polygon)
    if (this.isLayerHubsVisible()) {
      this.drawLayerHubs(w, h);
    } else {
      this.lastHubClusters = [];
    }

    // 7. Dynamic metric scale bar + cursor coordinates (positioned cleanly above Time Machine)
    this.drawScaleAndHud(w, h);

    // 7b. Mobile touch long-press radial progress ring (120ms..550ms visual affordance)
    this.drawLongPressRing();

    const vpKey = `${this.vp.centerLat.toFixed(5)}:${this.vp.centerLon.toFixed(5)}:${this.vp.zoom.toFixed(3)}:${this.lastItems.length}:${clusterCount}`;
    if (vpKey !== this.lastNotifiedVpKey) {
      this.lastNotifiedVpKey = vpKey;
      this.callbacks.onViewportChange(this.getViewport(), this.lastItems.length, clusterCount);
    }
  }

  private drawLongPressRing(): void {
    if (this.longPressStartTs === null) return;
    const elapsed = performance.now() - this.longPressStartTs;
    if (elapsed < 120) return;
    const progress = Math.max(0, Math.min(1, (elapsed - 120) / (550 - 120)));
    this.longPressRingVisible = true;
    const ctx = this.ctx;
    const x = this.longPressX;
    const y = this.longPressY;
    const radius = 24;

    ctx.save();
    // Soft translucent ripple halo
    ctx.fillStyle = "rgba(56, 189, 248, 0.16)";
    ctx.beginPath();
    ctx.arc(x, y, radius + 4 + progress * 5, 0, Math.PI * 2);
    ctx.fill();

    // Background ring track
    ctx.strokeStyle = "rgba(148, 163, 184, 0.35)";
    ctx.lineWidth = 3;
    ctx.beginPath();
    ctx.arc(x, y, radius, 0, Math.PI * 2);
    ctx.stroke();

    // Animated radial progress arc
    const startAngle = -Math.PI / 2;
    ctx.strokeStyle = "#38bdf8";
    ctx.lineWidth = 3.5;
    ctx.lineCap = "round";
    ctx.beginPath();
    ctx.arc(x, y, radius, startAngle, startAngle + progress * Math.PI * 2);
    ctx.stroke();

    // Center touch dot
    ctx.fillStyle = "#e0f2fe";
    ctx.beginPath();
    ctx.arc(x, y, 3.5, 0, Math.PI * 2);
    ctx.fill();
    ctx.restore();
  }

  private drawLayerHubs(w: number, h: number): void {
    const ctx = this.ctx;
    const clusters = clusterLayerHubs(
      this.layerHubs,
      (lon, lat) => this.project(lon, lat, w, h),
      w,
      h
    );
    this.lastHubClusters = clusters;

    ctx.save();
    ctx.font = "600 11px system-ui, -apple-system, sans-serif";
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";

    for (const c of clusters) {
      const sx = c.screenX;
      const sy = c.screenY;

      // Subtle translucent footprint halo scaled by layer area
      const metersPerPx =
        (156543.03392 * Math.cos((c.center.lat * Math.PI) / 180)) / Math.pow(2, this.vp.zoom);
      const radiusMeters = Math.sqrt(Math.max(1, c.maxAreaKm2) / Math.PI) * 1000;
      const haloPx = Math.max(14, Math.min(54, radiusMeters / Math.max(1, metersPerPx)));

      ctx.fillStyle = c.hasActive
        ? "rgba(56, 189, 248, 0.14)"
        : c.hasHeavy
          ? "rgba(52, 211, 153, 0.14)"
          : "rgba(167, 139, 250, 0.14)";
      ctx.strokeStyle = c.hasActive
        ? "rgba(56, 189, 248, 0.65)"
        : c.hasHeavy
          ? "rgba(52, 211, 153, 0.65)"
          : "rgba(167, 139, 250, 0.65)";
      ctx.lineWidth = 1.4;
      ctx.setLineDash([4, 3]);
      ctx.beginPath();
      ctx.arc(sx, sy, haloPx, 0, Math.PI * 2);
      ctx.fill();
      ctx.stroke();
      ctx.setLineDash([]);

      // Crisp rounded Hub Pin badge
      const label = formatHubLabel(c);
      const tw = ctx.measureText(label).width;
      const padX = 9;
      const pillW = Math.max(54, tw + padX * 2 + 12);
      const pillH = 22;
      const px = sx - pillW / 2;
      const py = sy - pillH / 2;

      ctx.fillStyle = c.hasActive ? "rgba(2, 132, 199, 0.94)" : "rgba(15, 23, 42, 0.92)";
      ctx.strokeStyle = c.hasActive ? "#7dd3fc" : c.hasHeavy ? "#34d399" : "#a78bfa";
      ctx.lineWidth = 1.5;
      ctx.beginPath();
      ctx.roundRect(px, py, pillW, pillH, 11);
      ctx.fill();
      ctx.stroke();

      // Pin dot inside pill
      ctx.fillStyle = c.hasActive ? "#f8fafc" : c.hasHeavy ? "#34d399" : "#c4b5fd";
      ctx.beginPath();
      ctx.arc(px + 10, sy, 3.2, 0, Math.PI * 2);
      ctx.fill();

      ctx.fillStyle = "#f8fafc";
      ctx.fillText(label, sx + 5, sy + 0.5);

      c.hitBox = { x1: px - 4, y1: py - 4, x2: px + pillW + 4, y2: py + pillH + 4 };
    }
    ctx.restore();
  }

  private hitTestLayerHub(x: number, y: number, extraPad = 0): LayerHubCluster | null {
    if (!this.isLayerHubsVisible()) return null;
    for (let i = this.lastHubClusters.length - 1; i >= 0; i--) {
      const c = this.lastHubClusters[i];
      const b = c.hitBox;
      if (b && x >= b.x1 - extraPad && x <= b.x2 + extraPad && y >= b.y1 - extraPad && y <= b.y2 + extraPad) {
        return c;
      }
    }
    return null;
  }

  private drawDraftGeometry(w: number, h: number, draft: PointGeometry): void {
    const ctx = this.ctx;
    ctx.save();
    if (draft.kind === "Point") {
      const [dx, dy] = this.project(draft.coord.lon, draft.coord.lat, w, h);
      ctx.strokeStyle = "#38bdf8";
      ctx.lineWidth = 2;
      ctx.setLineDash([4, 3]);
      ctx.beginPath();
      ctx.arc(dx, dy, 12, 0, Math.PI * 2);
      ctx.stroke();
      ctx.setLineDash([]);
      ctx.beginPath();
      ctx.moveTo(dx - 16, dy);
      ctx.lineTo(dx + 16, dy);
      ctx.moveTo(dx, dy - 16);
      ctx.lineTo(dx, dy + 16);
      ctx.stroke();
      ctx.fillStyle = "#38bdf8";
      ctx.beginPath();
      ctx.arc(dx, dy, 4.5, 0, Math.PI * 2);
      ctx.fill();
    } else if (draft.kind === "LineString" && draft.vertices.length > 0) {
      const verts = draft.vertices.map((v) => this.project(v.lon, v.lat, w, h));
      if (verts.length >= 2) {
        ctx.strokeStyle = "#38bdf8";
        ctx.lineWidth = 3;
        ctx.setLineDash([6, 4]);
        ctx.beginPath();
        verts.forEach(([sx, sy], idx) => {
          if (idx === 0) ctx.moveTo(sx, sy);
          else ctx.lineTo(sx, sy);
        });
        ctx.stroke();
        ctx.setLineDash([]);
        if (draft.directed) {
          const [x1, y1] = verts[verts.length - 2];
          const [x2, y2] = verts[verts.length - 1];
          const ang = Math.atan2(y2 - y1, x2 - x1);
          ctx.fillStyle = "#38bdf8";
          ctx.beginPath();
          ctx.moveTo(x2, y2);
          ctx.lineTo(x2 - 10 * Math.cos(ang - 0.45), y2 - 10 * Math.sin(ang - 0.45));
          ctx.lineTo(x2 - 10 * Math.cos(ang + 0.45), y2 - 10 * Math.sin(ang + 0.45));
          ctx.closePath();
          ctx.fill();
        }
      }
      verts.forEach(([sx, sy], idx) => {
        ctx.fillStyle = idx === 0 ? "#34d399" : "#38bdf8";
        ctx.strokeStyle = "#0b1526";
        ctx.lineWidth = 2;
        ctx.beginPath();
        ctx.arc(sx, sy, 5, 0, Math.PI * 2);
        ctx.fill();
        ctx.stroke();
      });
    } else if (draft.kind === "Polygon" && draft.outer.length > 0) {
      const verts = draft.outer.map((v) => this.project(v.lon, v.lat, w, h));
      if (verts.length >= 2) {
        ctx.beginPath();
        verts.forEach(([sx, sy], idx) => {
          if (idx === 0) ctx.moveTo(sx, sy);
          else ctx.lineTo(sx, sy);
        });
        if (verts.length >= 3) {
          ctx.closePath();
          ctx.fillStyle = "rgba(56, 189, 248, 0.22)";
          ctx.fill();
        }
        ctx.strokeStyle = "#38bdf8";
        ctx.lineWidth = 2.5;
        ctx.setLineDash([6, 4]);
        ctx.stroke();
        ctx.setLineDash([]);
      }
      verts.forEach(([sx, sy], idx) => {
        ctx.fillStyle = idx === 0 ? "#34d399" : "#38bdf8";
        ctx.strokeStyle = "#0b1526";
        ctx.lineWidth = 2;
        ctx.beginPath();
        ctx.arc(sx, sy, 5, 0, Math.PI * 2);
        ctx.fill();
        ctx.stroke();
      });
    }
    ctx.restore();
  }

  private drawMeasureOverlay(w: number, h: number): void {
    const pts = this.measurePoints;
    if (pts.length === 0) return;
    const ctx = this.ctx;
    const proj = pts.map((p) => this.project(p.lon, p.lat, w, h));
    ctx.save();

    if (proj.length >= 3) {
      ctx.beginPath();
      proj.forEach(([x, y], i) => {
        if (i === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      });
      ctx.closePath();
      ctx.fillStyle = "rgba(34, 211, 238, 0.16)";
      ctx.fill();
    }

    if (proj.length >= 2) {
      ctx.strokeStyle = "#22d3ee";
      ctx.lineWidth = 2.6;
      ctx.setLineDash([7, 4]);
      ctx.beginPath();
      proj.forEach(([x, y], i) => {
        if (i === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      });
      ctx.stroke();
      ctx.setLineDash([]);

      // Per-segment distance pills when segment is wide enough on screen
      ctx.font = "600 11px ui-monospace, SFMono-Regular, monospace";
      ctx.textAlign = "center";
      ctx.textBaseline = "middle";
      for (let i = 1; i < proj.length; i++) {
        const [x1, y1] = proj[i - 1];
        const [x2, y2] = proj[i];
        if (Math.hypot(x2 - x1, y2 - y1) < 54) continue;
        const label = formatDistance(haversineMeters(pts[i - 1], pts[i]));
        const midX = (x1 + x2) / 2;
        const midY = (y1 + y2) / 2;
        const tw = ctx.measureText(label).width + 10;
        ctx.fillStyle = "rgba(8, 18, 36, 0.88)";
        ctx.strokeStyle = "rgba(34, 211, 238, 0.7)";
        ctx.lineWidth = 1;
        ctx.fillRect(midX - tw / 2, midY - 9, tw, 18);
        ctx.strokeRect(midX - tw / 2, midY - 9, tw, 18);
        ctx.fillStyle = "#cffafe";
        ctx.fillText(label, midX, midY + 0.5);
      }
    }

    // Polygon area pill at centroid when >= 3 points
    if (proj.length >= 3) {
      const cx = proj.reduce((s, [x]) => s + x, 0) / proj.length;
      const cy = proj.reduce((s, [, y]) => s + y, 0) / proj.length;
      const areaLabel = `Area ${formatArea(polygonAreaSqMeters(pts))}`;
      ctx.font = "700 11px ui-monospace, SFMono-Regular, monospace";
      const tw = ctx.measureText(areaLabel).width + 12;
      ctx.fillStyle = "rgba(8, 18, 36, 0.9)";
      ctx.strokeStyle = "rgba(56, 189, 248, 0.85)";
      ctx.lineWidth = 1.2;
      ctx.fillRect(cx - tw / 2, cy - 10, tw, 20);
      ctx.strokeRect(cx - tw / 2, cy - 10, tw, 20);
      ctx.fillStyle = "#7dd3fc";
      ctx.textAlign = "center";
      ctx.textBaseline = "middle";
      ctx.fillText(areaLabel, cx, cy + 0.5);
    }

    proj.forEach(([x, y], idx) => {
      ctx.fillStyle = idx === 0 ? "#34d399" : "#22d3ee";
      ctx.strokeStyle = "#081224";
      ctx.lineWidth = 2;
      ctx.beginPath();
      ctx.arc(x, y, 5.5, 0, Math.PI * 2);
      ctx.fill();
      ctx.stroke();
    });

    ctx.restore();
  }

  private drawScaleAndHud(w: number, h: number): void {
    const ctx = this.ctx;
    const isNarrow = w < 540;
    const isMobileLayout = w <= 860;
    const marginX = isMobileLayout ? 8 : 12;
    // Clear the actual Time Machine footer height (adapts cleanly when collapsed vs expanded!)
    const baseY =
      this.bottomHudOffsetPx !== null
        ? h - this.bottomHudOffsetPx
        : isMobileLayout
          ? h - 88
          : h - 72;

    // Metric scale bar (compact range on narrow screens so it never pushes coords off-screen)
    const metersPerPx =
      (156543.03392 * Math.cos((this.vp.centerLat * Math.PI) / 180)) /
      Math.pow(2, this.vp.zoom);
    const minBarTarget = isNarrow ? 34 : 55;
    const maxBarTarget = isNarrow ? 80 : 128;
    const scaleMeters = chooseScaleBarMeters(metersPerPx, minBarTarget, maxBarTarget);
    const barPx = Math.max(
      isNarrow ? 32 : 40,
      Math.min(isNarrow ? 82 : 132, scaleMeters / metersPerPx)
    );
    const scaleLabel = scaleMeters >= 1000 ? `${scaleMeters / 1000} km` : `${scaleMeters} m`;

    const cLat = this.hoverCoord ? this.hoverCoord.lat : this.vp.centerLat;
    const cLon = this.hoverCoord ? this.hoverCoord.lon : this.vp.centerLon;
    const zoomStr = `z${this.vp.zoom.toFixed(1)}`;
    const coordFull = `${cLat.toFixed(3)}°, ${cLon.toFixed(3)}°`;
    const coordCompact = `${cLat.toFixed(2)}°, ${cLon.toFixed(2)}°`;
    const hdStatus = this.tileManager?.getStatus();
    const mapSource =
      hdStatus && hdStatus.visibleLoaded > 0
        ? "NE 10m HD"
        : hdStatus && hdStatus.loadingCount > 0
          ? "HD loading…"
          : this.worldMap
            ? "Offline Vector"
            : "Offline Coarse";

    ctx.font = isNarrow
      ? "10.5px ui-monospace, SFMono-Regular, monospace"
      : "11px ui-monospace, SFMono-Regular, monospace";

    // Hard width ceiling: never overflow viewport on mobile, never overlap desktop sidebar
    const maxHudW = isMobileLayout
      ? Math.max(100, w - marginX * 2)
      : Math.max(180, w - 384);

    // Progressive fallback so text never gets clipped off-screen at any zoom or viewport width
    const candidates = isNarrow
      ? [`${zoomStr} · ${coordCompact}`, zoomStr, ""]
      : [
          `${zoomStr} · ${mapSource} · ${coordFull}`,
          `${zoomStr} · ${coordCompact}`,
          zoomStr,
          "",
        ];
    let hudText = "";
    for (const cand of candidates) {
      const needed = cand ? barPx + 36 + ctx.measureText(cand).width : barPx + 18;
      if (needed <= maxHudW) {
        hudText = cand;
        break;
      }
    }

    const neededW = hudText ? barPx + 36 + ctx.measureText(hudText).width : barPx + 18;
    const hudW = Math.min(maxHudW, Math.max(barPx + 18, neededW));

    ctx.save();
    ctx.fillStyle = "rgba(15, 23, 42, 0.84)";
    ctx.strokeStyle = "rgba(148, 163, 184, 0.2)";
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.roundRect(marginX, baseY - 22, hudW, 24, 6);
    ctx.fill();
    ctx.stroke();
    ctx.clip();

    // Scale bracket
    const sx = marginX + 8;
    const sy = baseY - 7;
    ctx.strokeStyle = "#94a3b8";
    ctx.lineWidth = 1.5;
    ctx.beginPath();
    ctx.moveTo(sx, sy - 4);
    ctx.lineTo(sx, sy);
    ctx.lineTo(sx + barPx, sy);
    ctx.lineTo(sx + barPx, sy - 4);
    ctx.stroke();

    ctx.fillStyle = "#cbd5e1";
    ctx.textAlign = "center";
    ctx.textBaseline = "bottom";
    ctx.fillText(scaleLabel, sx + barPx / 2, sy - 2);

    if (hudText) {
      ctx.fillStyle = "#94a3b8";
      ctx.textAlign = "left";
      ctx.textBaseline = "middle";
      ctx.fillText(hudText, sx + barPx + 12, baseY - 10);
    }
    ctx.restore();
  }

  private drawGrid(w: number, h: number): void {
    const ctx = this.ctx;
    const step = this.vp.zoom < 3.5 ? 30 : this.vp.zoom < 6.5 ? 10 : this.vp.zoom < 9.5 ? 2 : 0.1;
    const cx = lonToWorldX(this.vp.centerLon, this.vp.zoom);
    const cy = latToWorldY(this.vp.centerLat, this.vp.zoom);
    const minLon = worldXToLon(cx - w / 2, this.vp.zoom);
    const maxLon = worldXToLon(cx + w / 2, this.vp.zoom);
    const maxLat = clampLat(worldYToLat(cy - h / 2, this.vp.zoom));
    const minLat = clampLat(worldYToLat(cy + h / 2, this.vp.zoom));

    ctx.strokeStyle = "rgba(148, 163, 184, 0.07)";
    ctx.lineWidth = 1;
    ctx.beginPath();

    const startLon = Math.floor(minLon / step) * step;
    const endLon = Math.ceil(maxLon / step) * step;
    for (let lon = startLon; lon <= endLon; lon += step) {
      const [sx] = this.project(lon, this.vp.centerLat, w, h);
      ctx.moveTo(sx, 0);
      ctx.lineTo(sx, h);
    }

    const startLat = Math.floor(minLat / step) * step;
    const endLat = Math.ceil(maxLat / step) * step;
    for (let lat = startLat; lat <= endLat; lat += step) {
      const [, sy] = this.project(this.vp.centerLon, lat, w, h);
      ctx.moveTo(0, sy);
      ctx.lineTo(w, sy);
    }
    ctx.stroke();
  }

  private attachEvents(): void {
    this.canvas.addEventListener("mousedown", (e) => {
      if (e.button !== 0) return;
      this.dragging = true;
      this.dragMoved = false;
      this.lastMouseX = e.clientX;
      this.lastMouseY = e.clientY;
    });

    this.canvas.addEventListener("mousemove", (e) => {
      const rect = this.canvas.getBoundingClientRect();
      const [w, h] = this.getLogicalSize();
      this.hoverCoord = this.unproject(e.clientX - rect.left, e.clientY - rect.top, w, h);
      if (!this.dragging && this.hoverRenderTimer === null) {
        // Coalesce hover HUD redraws (~8 Hz) instead of re-rendering the full vector map at 120 Hz!
        this.hoverRenderTimer = window.setTimeout(() => {
          this.hoverRenderTimer = null;
          if (!this.dragging) this.render();
        }, 120);
      }
    });

    window.addEventListener("mousemove", (e) => {
      if (!this.dragging) return;
      const dx = e.clientX - this.lastMouseX;
      const dy = e.clientY - this.lastMouseY;
      if (Math.abs(dx) > 2 || Math.abs(dy) > 2) {
        this.dragMoved = true;
        this.callbacks.onUserInteract?.();
      }
      this.lastMouseX = e.clientX;
      this.lastMouseY = e.clientY;

      const cx = lonToWorldX(this.vp.centerLon, this.vp.zoom) - dx;
      const cy = latToWorldY(this.vp.centerLat, this.vp.zoom) - dy;
      this.vp.centerLon = wrapLon(worldXToLon(cx, this.vp.zoom));
      this.vp.centerLat = clampLat(worldYToLat(cy, this.vp.zoom));
      this.render();
    });

    window.addEventListener("mouseup", () => {
      this.dragging = false;
    });

    this.canvas.addEventListener(
      "wheel",
      (e) => {
        e.preventDefault();
        const dz = computeWheelZoomDelta(e.deltaY, e.deltaMode, e.ctrlKey);
        if (dz === 0) return;
        this.callbacks.onUserInteract?.();
        const rect = this.canvas.getBoundingClientRect();
        this.pendingWheelX = e.clientX - rect.left;
        this.pendingWheelY = e.clientY - rect.top;
        this.pendingWheelDelta = Math.max(-0.8, Math.min(0.8, this.pendingWheelDelta + dz));
        if (this.wheelRafId === null) {
          this.wheelRafId = window.requestAnimationFrame(() => {
            this.wheelRafId = null;
            const d = this.pendingWheelDelta;
            this.pendingWheelDelta = 0;
            if (Math.abs(d) > 1e-5) {
              this.zoomAt(this.pendingWheelX, this.pendingWheelY, d);
            }
          });
        }
      },
      { passive: false }
    );

    this.canvas.addEventListener("click", (e) => {
      if (this.dragMoved) return;
      // Ignore synthetic click emitted by mobile browsers right after touchend!
      if (performance.now() - this.lastTouchEndTs < 500) return;
      const rect = this.canvas.getBoundingClientRect();
      const [w, h] = this.getLogicalSize();
      const x = e.clientX - rect.left;
      const y = e.clientY - rect.top;

      // Hit-test Layer Hub Pins first when hubs are visible
      const hitHub = this.hitTestLayerHub(x, y, 2);
      if (hitHub && this.callbacks.onSelectLayerHub) {
        this.callbacks.onSelectLayerHub(hitHub);
        return;
      }

      for (const item of this.lastItems) {
        const [ix, iy] = this.project(item.centroid.lon, item.centroid.lat, w, h);
        const dist = Math.hypot(x - ix, y - iy);
        if (item.kind === "cluster" && dist <= 24) {
          this.setViewport({
            centerLat: item.centroid.lat,
            centerLon: item.centroid.lon,
            zoom: Math.max(CLUSTER_ZOOM_THRESHOLD + 0.5, this.vp.zoom + 2.5),
          });
          return;
        }
        if (item.kind === "feature" && dist <= 16) {
          this.selectedPointId = item.point.pointId;
          this.callbacks.onSelectPoint(item.point);
          this.render();
          return;
        }
      }

      if (this.callbacks.onSelectOverlayPoint && this.extraLayerOverlays.length > 0) {
        for (const ov of this.extraLayerOverlays) {
          for (const pt of ov.points) {
            const c = geometryCentroid(pt.geometry);
            const [ox, oy] = this.project(c.lon, c.lat, w, h);
            if (Math.hypot(x - ox, y - oy) <= 16) {
              this.callbacks.onSelectOverlayPoint(ov.layerId, pt);
              return;
            }
          }
        }
      }

      const coord = this.unproject(x, y, w, h);
      this.callbacks.onMapClickCoord(coord);
    });

    // Desktop right-click context menu
    this.canvas.addEventListener("contextmenu", (e) => {
      if (!this.callbacks.onMapContextMenu) return;
      e.preventDefault();
      const rect = this.canvas.getBoundingClientRect();
      const [w, h] = this.getLogicalSize();
      const x = e.clientX - rect.left;
      const y = e.clientY - rect.top;
      const coord = this.unproject(x, y, w, h);
      this.callbacks.onMapContextMenu(coord, e.clientX, e.clientY);
    });

    const clearLongPress = () => {
      if (this.longPressTimer !== null) {
        window.clearTimeout(this.longPressTimer);
        this.longPressTimer = null;
      }
      if (this.longPressRafId !== null) {
        window.cancelAnimationFrame(this.longPressRafId);
        this.longPressRafId = null;
      }
      const wasVisible = this.longPressRingVisible;
      this.longPressStartTs = null;
      this.longPressRingVisible = false;
      if (wasVisible) {
        this.render();
      }
    };

    const tickLongPressRing = () => {
      this.longPressRafId = null;
      if (this.longPressStartTs === null || this.touchMoved || !this.dragging) return;
      const elapsed = performance.now() - this.longPressStartTs;
      if (elapsed >= 120) {
        this.render();
      }
      if (elapsed < 560) {
        this.longPressRafId = window.requestAnimationFrame(tickLongPressRing);
      }
    };

    this.canvas.addEventListener(
      "touchstart",
      (e) => {
        clearLongPress();
        this.longPressFired = false;
        if (e.touches.length === 1) {
          this.dragging = true;
          this.touchMoved = false;
          this.pinchDist = 0;
          this.lastMouseX = e.touches[0].clientX;
          this.lastMouseY = e.touches[0].clientY;
          this.touchStartX = this.lastMouseX;
          this.touchStartY = this.lastMouseY;
          if (this.callbacks.onMapContextMenu) {
            const startClientX = this.touchStartX;
            const startClientY = this.touchStartY;
            const rect = this.canvas.getBoundingClientRect();
            this.longPressStartTs = performance.now();
            this.longPressX = startClientX - rect.left;
            this.longPressY = startClientY - rect.top;
            this.longPressRingVisible = false;
            this.longPressRafId = window.requestAnimationFrame(tickLongPressRing);
            this.longPressTimer = window.setTimeout(() => {
              this.longPressTimer = null;
              if (this.longPressRafId !== null) {
                window.cancelAnimationFrame(this.longPressRafId);
                this.longPressRafId = null;
              }
              this.longPressStartTs = null;
              this.longPressRingVisible = false;
              if (!this.touchMoved && this.dragging) {
                this.longPressFired = true;
                this.dragging = false;
                this.render();
                const latestRect = this.canvas.getBoundingClientRect();
                const [lw, lh] = this.getLogicalSize();
                const coord = this.unproject(
                  startClientX - latestRect.left,
                  startClientY - latestRect.top,
                  lw,
                  lh
                );
                this.callbacks.onMapContextMenu?.(coord, startClientX, startClientY);
              }
            }, 550);
          }
        } else if (e.touches.length === 2) {
          this.dragging = false;
          this.touchMoved = true;
          this.pinchDist = Math.hypot(
            e.touches[0].clientX - e.touches[1].clientX,
            e.touches[0].clientY - e.touches[1].clientY
          );
        }
      },
      { passive: true }
    );

    this.canvas.addEventListener(
      "touchmove",
      (e) => {
        if (e.touches.length === 1 && this.dragging) {
          e.preventDefault();
          const t = e.touches[0];
          const dx = t.clientX - this.lastMouseX;
          const dy = t.clientY - this.lastMouseY;
          if (Math.hypot(t.clientX - this.touchStartX, t.clientY - this.touchStartY) > 8) {
            this.touchMoved = true;
            this.callbacks.onUserInteract?.();
            clearLongPress();
          }
          this.lastMouseX = t.clientX;
          this.lastMouseY = t.clientY;
          const cx = lonToWorldX(this.vp.centerLon, this.vp.zoom) - dx;
          const cy = latToWorldY(this.vp.centerLat, this.vp.zoom) - dy;
          this.vp.centerLon = wrapLon(worldXToLon(cx, this.vp.zoom));
          this.vp.centerLat = clampLat(worldYToLat(cy, this.vp.zoom));
          this.render();
        } else if (e.touches.length === 2) {
          clearLongPress();
          e.preventDefault();
          const dist = Math.hypot(
            e.touches[0].clientX - e.touches[1].clientX,
            e.touches[0].clientY - e.touches[1].clientY
          );
          if (this.pinchDist > 0 && dist > 0) {
            const ratio = dist / this.pinchDist;
            if (Math.abs(ratio - 1) > 0.015) {
              this.callbacks.onUserInteract?.();
              const rect = this.canvas.getBoundingClientRect();
              const midX = (e.touches[0].clientX + e.touches[1].clientX) / 2 - rect.left;
              const midY = (e.touches[0].clientY + e.touches[1].clientY) / 2 - rect.top;
              this.zoomAt(midX, midY, Math.log2(ratio));
              this.pinchDist = dist;
            }
          } else {
            this.pinchDist = dist;
          }
        }
      },
      { passive: false }
    );

    this.canvas.addEventListener("touchcancel", () => {
      clearLongPress();
      this.dragging = false;
      this.pinchDist = 0;
    });

    this.canvas.addEventListener(
      "touchend",
      (e) => {
        clearLongPress();
        if (e.touches.length === 0) {
          this.lastTouchEndTs = performance.now();
          this.dragging = false;
          this.pinchDist = 0;
          if (this.longPressFired) {
            this.longPressFired = false;
            return;
          }
          if (!this.touchMoved && e.changedTouches.length === 1) {
            const t = e.changedTouches[0];
            const rect = this.canvas.getBoundingClientRect();
            const [w, h] = this.getLogicalSize();
            const x = t.clientX - rect.left;
            const y = t.clientY - rect.top;
            const hitHub = this.hitTestLayerHub(x, y, 8);
            if (hitHub && this.callbacks.onSelectLayerHub) {
              this.callbacks.onSelectLayerHub(hitHub);
              return;
            }
            for (const item of this.lastItems) {
              const [ix, iy] = this.project(item.centroid.lon, item.centroid.lat, w, h);
              const dist = Math.hypot(x - ix, y - iy);
              if (item.kind === "cluster" && dist <= 30) {
                this.setViewport({
                  centerLat: item.centroid.lat,
                  centerLon: item.centroid.lon,
                  zoom: Math.max(CLUSTER_ZOOM_THRESHOLD + 0.5, this.vp.zoom + 2.5),
                });
                return;
              }
              if (item.kind === "feature" && dist <= 24) {
                this.selectedPointId = item.point.pointId;
                this.callbacks.onSelectPoint(item.point);
                this.render();
                return;
              }
            }
            if (this.callbacks.onSelectOverlayPoint && this.extraLayerOverlays.length > 0) {
              for (const ov of this.extraLayerOverlays) {
                for (const pt of ov.points) {
                  const c = geometryCentroid(pt.geometry);
                  const [ox, oy] = this.project(c.lon, c.lat, w, h);
                  if (Math.hypot(x - ox, y - oy) <= 24) {
                    this.callbacks.onSelectOverlayPoint(ov.layerId, pt);
                    return;
                  }
                }
              }
            }
            this.callbacks.onMapClickCoord(this.unproject(x, y, w, h));
          }
        }
      },
      { passive: true }
    );

    window.addEventListener("resize", () => this.resize());
  }
}
