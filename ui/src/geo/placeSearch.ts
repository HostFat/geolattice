/**
 * 100% Offline Place & Coordinate Search (Zero-CDN).
 * Searches vendored Natural Earth 50m cities (650) & countries (239) from `world-ne50m.glmap`,
 * plus smart parsing of pasted coordinates, `geo:` URIs, OpenStreetMap, and Google Maps URLs.
 */

import { REFERENCE_CITIES } from "../map/basemapData";
import { GlSearchIndexEntry, GltPoiKind, GlVectorTile, GlWorldMap } from "../map/glmapLoader";
import { CivicLayer, geometryCentroid } from "../types/model";

export interface OfflinePlaceResult {
  label: string;
  subtitle: string;
  lat: number;
  lon: number;
  zoom: number;
  kind: "coord" | "city" | "country" | "airport" | "port" | "point" | "layer";
  /** Present when `kind === "point"` or `"layer"` (match across open/visible layers). */
  layerId?: string;
  pointId?: string;
}

const CITY_ALIASES: Record<string, string> = {
  roma: "rome",
  londra: "london",
  parigi: "paris",
  mosca: "moscow",
  pechino: "beijing",
  milano: "milan",
  napoli: "naples",
  venezia: "venice",
  firenze: "florence",
  torino: "turin",
  genova: "genoa",
  berlino: "berlin",
  vienna: "vienna",
  lisbona: "lisbon",
  atene: "athens",
  bruxelles: "brussels",
  ginevra: "geneva",
  zurigo: "zurich",
  monaco: "munich",
  varsavia: "warsaw",
  praga: "prague",
  stoccolma: "stockholm",
  ilcairo: "cairo",
  gerusalemme: "jerusalem",
  cittadelmessico: "mexico city",
  nuovayork: "new york",
  sanpietroburgo: "saint petersburg",
  seul: "seoul",
  giacarta: "jakarta",
};

function normText(s: string): string {
  return s
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase()
    .trim();
}

const worldMapNormCache = new WeakMap<
  GlWorldMap,
  { citiesNorm: string[]; countriesNorm: string[] }
>();

function getWorldMapNormNames(worldMap: GlWorldMap): {
  citiesNorm: string[];
  countriesNorm: string[];
} {
  let cached = worldMapNormCache.get(worldMap);
  if (!cached) {
    cached = {
      citiesNorm: worldMap.cities.map((c) => normText(c.name)),
      countriesNorm: worldMap.countries.map((co) => normText(co.name)),
    };
    worldMapNormCache.set(worldMap, cached);
  }
  return cached;
}

export function parseCoordOrMapUrl(raw: string): OfflinePlaceResult | null {
  const s = raw.trim();
  if (!s) return null;

  // 1. OpenStreetMap hash: #map=14/41.9028/12.4964
  const osmHash = s.match(/#map=(\d+(?:\.\d+)?)\/(-?\d+(?:\.\d+)?)\/(-?\d+(?:\.\d+)?)/i);
  if (osmHash) {
    const zoom = Math.max(2, Math.min(16, Number(osmHash[1])));
    const lat = Number(osmHash[2]);
    const lon = Number(osmHash[3]);
    if (isValidLatLon(lat, lon)) {
      return {
        label: `${lat.toFixed(4)}, ${lon.toFixed(4)}`,
        subtitle: `OpenStreetMap link (z${zoom.toFixed(0)})`,
        lat,
        lon,
        zoom,
        kind: "coord",
      };
    }
  }

  // 2. OpenStreetMap query: mlat=...&mlon=...
  const osmQuery = s.match(/mlat=(-?\d+(?:\.\d+)?)[^0-9-]+mlon=(-?\d+(?:\.\d+)?)/i);
  if (osmQuery) {
    const lat = Number(osmQuery[1]);
    const lon = Number(osmQuery[2]);
    if (isValidLatLon(lat, lon)) {
      return {
        label: `${lat.toFixed(4)}, ${lon.toFixed(4)}`,
        subtitle: "OpenStreetMap coordinates",
        lat,
        lon,
        zoom: 13.5,
        kind: "coord",
      };
    }
  }

  // 3. Google Maps /@lat,lon,zoomz
  const gmaps = s.match(/@(-?\d+(?:\.\d+)?),(-?\d+(?:\.\d+)?)(?:,(\d+(?:\.\d+)?)z)?/i);
  if (gmaps) {
    const lat = Number(gmaps[1]);
    const lon = Number(gmaps[2]);
    const zoom = gmaps[3] ? Math.max(2, Math.min(16, Number(gmaps[3]))) : 13.5;
    if (isValidLatLon(lat, lon)) {
      return {
        label: `${lat.toFixed(4)}, ${lon.toFixed(4)}`,
        subtitle: `Map URL (z${zoom.toFixed(0)})`,
        lat,
        lon,
        zoom,
        kind: "coord",
      };
    }
  }

  // 4. geo:lat,lon URI
  const geoUri = s.match(/^geo:(-?\d+(?:\.\d+)?),(-?\d+(?:\.\d+)?)/i);
  if (geoUri) {
    const lat = Number(geoUri[1]);
    const lon = Number(geoUri[2]);
    if (isValidLatLon(lat, lon)) {
      return {
        label: `${lat.toFixed(4)}, ${lon.toFixed(4)}`,
        subtitle: "geo: URI coordinates",
        lat,
        lon,
        zoom: 13.5,
        kind: "coord",
      };
    }
  }

  // 5. Plain "lat, lon" or "lat lon"
  const pair = s.match(/^(-?\d{1,2}(?:\.\d+)?)\s*[,;\s]\s*(-?\d{1,3}(?:\.\d+)?)$/);
  if (pair) {
    const lat = Number(pair[1]);
    const lon = Number(pair[2]);
    if (isValidLatLon(lat, lon)) {
      return {
        label: `${lat.toFixed(4)}, ${lon.toFixed(4)}`,
        subtitle: "Exact WGS84 coordinates",
        lat,
        lon,
        zoom: 13.5,
        kind: "coord",
      };
    }
  }

  return null;
}

function isValidLatLon(lat: number, lon: number): boolean {
  return Number.isFinite(lat) && Number.isFinite(lon) && lat >= -85.05 && lat <= 85.05 && lon >= -180 && lon <= 180;
}

export function searchOfflinePlaces(
  query: string,
  worldMap: GlWorldMap | null,
  limit = 8,
  globalIndex?: readonly GlSearchIndexEntry[],
  loadedTiles?: readonly GlVectorTile[]
): OfflinePlaceResult[] {
  const parsedCoord = parseCoordOrMapUrl(query);
  if (parsedCoord) return [parsedCoord];

  const qRaw = normText(query);
  if (qRaw.length < 2) return [];
  const compactKey = qRaw.replace(/\s+/g, "");
  const aliasTarget = CITY_ALIASES[compactKey] ?? CITY_ALIASES[qRaw];
  const terms = aliasTarget ? [qRaw, aliasTarget] : [qRaw];

  const scored: Array<{ score: number; item: OfflinePlaceResult }> = [];
  const seen = new Set<string>();

  const scoreName = (nameNorm: string, bonus: number, codeNorm = ""): number => {
    let best = 0;
    for (const t of terms) {
      if (nameNorm === t || (codeNorm && codeNorm === t)) best = Math.max(best, 100);
      else if (nameNorm.startsWith(t)) best = Math.max(best, 75);
      else if (nameNorm.includes(` ${t}`)) best = Math.max(best, 60);
      else if (nameNorm.includes(t)) best = Math.max(best, 40);
    }
    if (best === 0) return 0;
    return best + bonus;
  };

  if (worldMap) {
    const { citiesNorm, countriesNorm } = getWorldMapNormNames(worldMap);
    for (let i = 0; i < worldMap.cities.length; i++) {
      const c = worldMap.cities[i];
      const nameNorm = citiesNorm[i];
      const bonus = 10 + (c.isCapital ? 12 : c.isMajor ? 6 : 2);
      const sc = scoreName(nameNorm, bonus);
      if (sc > 0) {
        const key = `${nameNorm}:${c.lat.toFixed(1)}:${c.lon.toFixed(1)}`;
        if (seen.has(key)) continue;
        seen.add(key);
        const ccSuffix = c.countryCode ? ` (${c.countryCode})` : "";
        scored.push({
          score: sc,
          item: {
            label: `${c.name}${ccSuffix}`,
            subtitle: `${c.isCapital ? "Capital city" : "City"} · ${c.lat.toFixed(2)}, ${c.lon.toFixed(2)}`,
            lat: c.lat,
            lon: c.lon,
            zoom: 11.5,
            kind: "city",
          },
        });
      }
    }
    for (let i = 0; i < worldMap.countries.length; i++) {
      const co = worldMap.countries[i];
      const sc = scoreName(countriesNorm[i], 0);
      if (sc > 0) {
        const key = `country:${co.name}`;
        if (seen.has(key)) continue;
        seen.add(key);
        scored.push({
          score: sc,
          item: {
            label: co.name,
            subtitle: `Country / Territory · ${co.labelLat.toFixed(2)}, ${co.labelLon.toFixed(2)}`,
            lat: co.labelLat,
            lon: co.labelLon,
            zoom: Math.max(4.2, Math.min(7.5, co.minZoom + 2.2)),
            kind: "country",
          },
        });
      }
    }
  } else {
    for (const c of REFERENCE_CITIES) {
      const sc = scoreName(normText(c.name), 18);
      if (sc > 0) {
        scored.push({
          score: sc,
          item: {
            label: c.name,
            subtitle: `City · ${c.lat.toFixed(2)}, ${c.lon.toFixed(2)}`,
            lat: c.lat,
            lon: c.lon,
            zoom: 11.5,
            kind: "city",
          },
        });
      }
    }
  }

  // Search global Freenet GLS2 index (~73k GeoNames municipalities, airports, ports) if loaded
  if (globalIndex && globalIndex.length > 0) {
    for (let i = 0; i < globalIndex.length; i++) {
      const e = globalIndex[i];
      const codeNorm = e.code ? e.code.toLowerCase() : "";
      const isAirport = e.kind === GltPoiKind.Airport;
      const isPort = e.kind === GltPoiKind.Port;
      const sc = scoreName(e.normName, e.popTier * 1.4, isAirport ? codeNorm : "");
      if (sc <= 0) continue;
      const key = `${e.normName}:${e.lat.toFixed(1)}:${e.lon.toFixed(1)}`;
      if (seen.has(key)) continue;
      seen.add(key);
      const label =
        isAirport && e.code
          ? `✈ ${e.name} (${e.code})`
          : isAirport
            ? `✈ ${e.name}`
            : isPort
              ? `⚓ ${e.name}`
              : e.code
                ? `${e.name} (${e.code})`
                : e.name;
      const subtitle = isAirport
        ? `Airport · ${e.lat.toFixed(2)}, ${e.lon.toFixed(2)}`
        : isPort
          ? `Port · ${e.lat.toFixed(2)}, ${e.lon.toFixed(2)}`
          : `${e.kind === GltPoiKind.Capital ? "Capital" : e.kind === GltPoiKind.City ? "City" : "Town"} · ${e.lat.toFixed(2)}, ${e.lon.toFixed(2)}`;
      scored.push({
        score: sc,
        item: {
          label,
          subtitle,
          lat: e.lat,
          lon: e.lon,
          zoom: isAirport || isPort ? 12.2 : 11.8,
          kind: isAirport ? "airport" : isPort ? "port" : "city",
        },
      });
    }
  } else if (loadedTiles && loadedTiles.length > 0) {
    // Fallback while global search chunks are loading: search POIs inside already loaded HD tiles
    for (const tile of loadedTiles) {
      for (let i = 0; i < tile.pois.length; i++) {
        const poi = tile.pois[i];
        const norm = normText(poi.name);
        const isAirport = poi.kind === GltPoiKind.Airport;
        const isPort = poi.kind === GltPoiKind.Port;
        const sc = scoreName(norm, poi.kind <= 1 ? 10 : 5, isAirport ? poi.code.toLowerCase() : "");
        if (sc <= 0) continue;
        const key = `${norm}:${poi.lat.toFixed(1)}:${poi.lon.toFixed(1)}`;
        if (seen.has(key)) continue;
        seen.add(key);
        scored.push({
          score: sc,
          item: {
            label: isAirport && poi.code ? `✈ ${poi.name} (${poi.code})` : isPort ? `⚓ ${poi.name}` : poi.code ? `${poi.name} (${poi.code})` : poi.name,
            subtitle: `${isAirport ? "Airport" : isPort ? "Port" : "Town (HD tile)"} · ${poi.lat.toFixed(2)}, ${poi.lon.toFixed(2)}`,
            lat: poi.lat,
            lon: poi.lon,
            zoom: 12.0,
            kind: isAirport ? "airport" : isPort ? "port" : "city",
          },
        });
      }
    }
  }

  scored.sort((a, b) => b.score - a.score || a.item.label.localeCompare(b.item.label));
  return scored.slice(0, limit).map((s) => s.item);
}

/**
 * Full-text search across point bodies, `#tags`, and category labels across all non-hidden layers.
 * Returns `OfflinePlaceResult` items (`kind: "point"`) that jump straight to the matching feature.
 */
export function searchPointsAcrossLayers(
  query: string,
  layers: readonly CivicLayer[],
  hiddenLayerIds: Set<string>,
  activeLayerId?: string | null,
  limit = 6
): OfflinePlaceResult[] {
  const qRaw = normText(query).replace(/^#/, "");
  if (qRaw.length < 2) return [];
  const scored: Array<{ score: number; item: OfflinePlaceResult }> = [];
  for (const layer of layers) {
    if (hiddenLayerIds.has(layer.layerId)) continue;
    const activeBonus = activeLayerId && layer.layerId === activeLayerId ? 15 : 0;
    for (const pt of layer.points) {
      const bodyNorm = normText(pt.bodyText);
      const catNorm = normText(pt.categoryLabel);
      const tagsNorm = pt.tags.map((t) => normText(t.replace(/^#/, "")));
      let sc = 0;
      if (tagsNorm.some((t) => t === qRaw)) sc = 110;
      else if (tagsNorm.some((t) => t.includes(qRaw))) sc = 85;
      else if (bodyNorm.includes(` ${qRaw}`) || bodyNorm.startsWith(qRaw)) sc = 78;
      else if (bodyNorm.includes(qRaw)) sc = 62;
      else if (catNorm.includes(qRaw)) sc = 50;
      if (sc <= 0) continue;
      const c = geometryCentroid(pt.geometry);
      const snippet = pt.bodyText.length > 56 ? `${pt.bodyText.slice(0, 56)}…` : pt.bodyText;
      scored.push({
        score: sc + activeBonus,
        item: {
          label: `📌 ${snippet}`,
          subtitle: `${layer.name} · ${pt.categoryLabel}${pt.tags.length ? ` · #${pt.tags.slice(0, 2).join(" #")}` : ""}`,
          lat: c.lat,
          lon: c.lon,
          zoom: 13.0,
          kind: "point",
          layerId: layer.layerId,
          pointId: pt.pointId,
        },
      });
    }
  }
  scored.sort((a, b) => b.score - a.score);
  return scored.slice(0, limit).map((s) => s.item);
}

/**
 * Find the closest known city/town name to `(lat, lon)` using offline `world-ne50m.glmap`
 * + any loaded Freenet 73k `GLS2` entries (used to smart-prefill City Street Pack names).
 */
export function findNearestPlaceName(
  lat: number,
  lon: number,
  worldMap: GlWorldMap | null,
  globalSearchEntries?: readonly GlSearchIndexEntry[],
  maxDistKm = 120
): string {
  const cosLat = Math.max(0.15, Math.cos((lat * Math.PI) / 180));
  const approxKm = (aLat: number, aLon: number): number => {
    const dy = (aLat - lat) * 111.0;
    const dx = (aLon - lon) * 111.0 * cosLat;
    return Math.hypot(dx, dy);
  };

  let bestName = "";
  let bestDist = maxDistKm;

  if (globalSearchEntries && globalSearchEntries.length > 0) {
    for (let i = 0; i < globalSearchEntries.length; i++) {
      const e = globalSearchEntries[i];
      if (e.kind !== GltPoiKind.Capital && e.kind !== GltPoiKind.City && e.kind !== GltPoiKind.Town) continue;
      if (Math.abs(e.lat - lat) > 1.5 || Math.abs(e.lon - lon) > 2.5) continue;
      const d = approxKm(e.lat, e.lon);
      if (d < bestDist) {
        bestDist = d;
        bestName = e.name;
      }
    }
  }
  if (worldMap) {
    for (let i = 0; i < worldMap.cities.length; i++) {
      const c = worldMap.cities[i];
      const d = approxKm(c.lat, c.lon);
      if (d < bestDist) {
        bestDist = d;
        bestName = c.name;
      }
    }
  }
  for (let i = 0; i < REFERENCE_CITIES.length; i++) {
    const c = REFERENCE_CITIES[i];
    const d = approxKm(c.lat, c.lon);
    if (d < bestDist) {
      bestDist = d;
      bestName = c.name;
    }
  }
  return bestName || `Area ${lat.toFixed(2)}, ${lon.toFixed(2)}`;
}

/** Search visible layers by title, description, or topic for the unified search bar. */
export function searchLayersByQuery(
  raw: string,
  layers: readonly CivicLayer[],
  hiddenLayerIds: ReadonlySet<string>,
  limit = 4
): OfflinePlaceResult[] {
  const q = normText(raw);
  if (q.length < 2) return [];
  const scored: Array<{ score: number; res: OfflinePlaceResult }> = [];
  for (const layer of layers) {
    if (hiddenLayerIds.has(layer.layerId)) continue;
    const nameN = normText(layer.name);
    const descN = normText(layer.description ?? "");
    const topicN = normText(layer.topic ?? "");
    let score = 0;
    if (nameN === q) score = 100;
    else if (nameN.startsWith(q)) score = 88;
    else if (nameN.includes(q)) score = 74;
    else if (topicN === q || topicN.startsWith(q)) score = 66;
    else if (descN.includes(q)) score = 55;
    if (score === 0) continue;
    const firstPt = layer.points[0] ? geometryCentroid(layer.points[0].geometry) : null;
    const center = layer.center ?? firstPt ?? { lat: 51.5074, lon: -0.1278 };
    scored.push({
      score,
      res: {
        label: `🗂 ${layer.name}`,
        subtitle: `Layer · ${layer.topic ?? "Civic"} · ${layer.points.length} pts`,
        lat: center.lat,
        lon: center.lon,
        zoom: 12.2,
        kind: "layer",
        layerId: layer.layerId,
      },
    });
  }
  scored.sort((a, b) => b.score - a.score);
  return scored.slice(0, limit).map((x) => x.res);
}
