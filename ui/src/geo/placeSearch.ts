/**
 * 100% Offline Place & Coordinate Search (Zero-CDN).
 * Searches vendored Natural Earth 50m cities (650) & countries (239) from `world-ne50m.glmap`,
 * plus smart parsing of pasted coordinates, `geo:` URIs, OpenStreetMap, and Google Maps URLs.
 */

import { REFERENCE_CITIES } from "../map/basemapData";
import { GlWorldMap } from "../map/glmapLoader";

export interface OfflinePlaceResult {
  label: string;
  subtitle: string;
  lat: number;
  lon: number;
  zoom: number;
  kind: "coord" | "city" | "country";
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
  limit = 8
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

  const scoreName = (nameNorm: string, isCapital: boolean, isCity: boolean): number => {
    let best = 0;
    for (const t of terms) {
      if (nameNorm === t) best = Math.max(best, 100);
      else if (nameNorm.startsWith(t)) best = Math.max(best, 75);
      else if (nameNorm.includes(` ${t}`)) best = Math.max(best, 60);
      else if (nameNorm.includes(t)) best = Math.max(best, 40);
    }
    if (best === 0) return 0;
    return best + (isCity ? 10 : 0) + (isCapital ? 8 : 0);
  };

  if (worldMap) {
    for (const c of worldMap.cities) {
      const sc = scoreName(normText(c.name), c.isCapital, true);
      if (sc > 0) {
        const key = `city:${c.name}:${c.lat.toFixed(1)}:${c.lon.toFixed(1)}`;
        if (seen.has(key)) continue;
        seen.add(key);
        scored.push({
          score: sc,
          item: {
            label: c.name,
            subtitle: `${c.isCapital ? "Capital city" : "City"} · ${c.lat.toFixed(2)}, ${c.lon.toFixed(2)}`,
            lat: c.lat,
            lon: c.lon,
            zoom: 11.5,
            kind: "city",
          },
        });
      }
    }
    for (const co of worldMap.countries) {
      const sc = scoreName(normText(co.name), false, false);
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
      const sc = scoreName(normText(c.name), true, true);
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

  scored.sort((a, b) => b.score - a.score || a.item.label.localeCompare(b.item.label));
  return scored.slice(0, limit).map((s) => s.item);
}
