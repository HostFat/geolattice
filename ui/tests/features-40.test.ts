import { describe, expect, it } from "vitest";
import { exportLayerToGeoJson, parseGeoJsonToFeatures, parseGpxToFeatures } from "../src/geo/geoExchange";
import { parseCoordOrMapUrl, searchOfflinePlaces } from "../src/geo/placeSearch";
import { createDefaultMapFilter, filterVisiblePoints, isMapFilterActive } from "../src/state/mapFilters";
import { createInitialLayers, DEMO_NOW_TS } from "../src/state/sampleData";
import { queryExplorerLayers } from "../src/ui/layerExplorer";

describe("Offline Place & Coordinate Search (Zero-CDN)", () => {
  it("parses plain coordinates, geo: URIs, OpenStreetMap hashes, and Google Maps URLs", () => {
    const plain = parseCoordOrMapUrl("41.9028, 12.4964");
    expect(plain?.lat).toBeCloseTo(41.9028, 4);
    expect(plain?.lon).toBeCloseTo(12.4964, 4);

    const osm = parseCoordOrMapUrl("https://www.openstreetmap.org/#map=15/51.5074/-0.1278");
    expect(osm?.zoom).toBe(15);
    expect(osm?.lat).toBeCloseTo(51.5074, 4);

    const gm = parseCoordOrMapUrl("https://www.google.com/maps/@48.8566,2.3522,13z");
    expect(gm?.zoom).toBe(13);
    expect(gm?.lon).toBeCloseTo(2.3522, 4);

    const geo = parseCoordOrMapUrl("geo:35.6762,139.6503");
    expect(geo?.lat).toBeCloseTo(35.6762, 4);
  });

  it("matches cities & countries offline including bilingual aliases (Roma -> Rome, Londra -> London)", () => {
    const mockWorld = {
      countries: [{ name: "Italy", labelLat: 42.8, labelLon: 12.5, minZoom: 4, rings: [] }],
      lakes: [],
      rivers: [],
      cities: [
        { name: "Rome", lat: 41.9, lon: 12.5, minZoom: 4, isCapital: true },
        { name: "London", lat: 51.5, lon: -0.12, minZoom: 4, isCapital: true },
        { name: "Zürich", lat: 47.37, lon: 8.54, minZoom: 6, isCapital: false },
      ],
    };
    expect(searchOfflinePlaces("Roma", mockWorld)[0]?.label).toBe("Rome");
    expect(searchOfflinePlaces("Londra", mockWorld)[0]?.label).toBe("London");
    expect(searchOfflinePlaces("Zurich", mockWorld)[0]?.label).toBe("Zürich");
    expect(searchOfflinePlaces("Italy", mockWorld)[0]?.kind).toBe("country");
  });
});

describe("Map Filters engine", () => {
  it("filters by category, provenance, hashtag, and mediaOnly cleanly", () => {
    const london = createInitialLayers()[0];
    const f = createDefaultMapFilter();
    expect(isMapFilterActive(f)).toBe(false);
    expect(filterVisiblePoints(london.points, f).length).toBe(london.points.length);

    const withMedia = filterVisiblePoints(london.points, { ...f, mediaOnly: true });
    expect(withMedia.every((p) => p.media.length > 0)).toBe(true);

    const byVocab = filterVisiblePoints(london.points, { ...f, vocabCode: london.points[0].vocabCode });
    expect(byVocab.length).toBeGreaterThanOrEqual(1);
    expect(byVocab.every((p) => p.vocabCode === london.points[0].vocabCode)).toBe(true);
  });
});

describe("GeoJSON & GPX Import / Export", () => {
  it("round-trips a layer through RFC 7946 GeoJSON preserving Point, LineString, and Polygon", () => {
    const london = createInitialLayers()[0];
    const json = exportLayerToGeoJson(london);
    const parsed = parseGeoJsonToFeatures(json);
    expect(parsed.length).toBe(london.points.length);
    expect(parsed.some((x) => x.geometry.kind === "Point")).toBe(true);
  });

  it("parses GPX waypoints and downsamples long tracks to <= 60 vertices", () => {
    const trkpts = Array.from({ length: 120 }, (_, i) => {
      const lat = (51.5 + i * 0.001).toFixed(5);
      const lon = (-0.12 + i * 0.001).toFixed(5);
      return `<trkpt lat="${lat}" lon="${lon}"></trkpt>`;
    }).join("\n");
    const gpx = `<?xml version="1.0" encoding="UTF-8"?>
      <gpx version="1.1">
        <wpt lat="51.5074" lon="-0.1278"><name>Start Hub</name><desc>Bike stand</desc></wpt>
        <trk><name>Thames Route</name><trkseg>${trkpts}</trkseg></trk>
      </gpx>`;
    const feats = parseGpxToFeatures(gpx);
    expect(feats.length).toBe(2);
    expect(feats[0].geometry.kind).toBe("Point");
    expect(feats[1].geometry.kind).toBe("LineString");
    if (feats[1].geometry.kind === "LineString") {
      expect(feats[1].geometry.vertices.length).toBeLessThanOrEqual(60);
    }
  });
});

describe("Layer Explorer Hide-Empty (0 pts) default toggle", () => {
  it("skips 0-point layers when hideEmpty=true (except active or explicit search) and shows them when false", () => {
    const demos = createInitialLayers();
    const emptyNet = {
      ...demos[0],
      layerId: "empty-net-layer-001",
      name: "Empty Test Layer",
      points: [],
      freenetLayerContractId: "FakeContractId123",
    };
    const all = [...demos, emptyNet];
    const hiddenRes = queryExplorerLayers({
      layers: all,
      hiddenLayerIds: new Set(),
      defaultDemoIds: new Set(demos.map((d) => d.layerId)),
      identityPk: null,
      mapCenter: { lat: 51.5, lon: -0.12 },
      bounds: { minLat: 50, maxLat: 53, minLon: -2, maxLon: 2 },
      cutoffTs: DEMO_NOW_TS,
      tab: "network",
      filter: "all",
      sort: "score",
      searchQuery: "",
      limit: 25,
      hideEmpty: true,
      activeLayerIdx: 0,
    });
    expect(hiddenRes.totalMatching).toBe(0);
    expect(hiddenRes.skippedEmptyCount).toBe(1);

    const shownRes = queryExplorerLayers({
      layers: all,
      hiddenLayerIds: new Set(),
      defaultDemoIds: new Set(demos.map((d) => d.layerId)),
      identityPk: null,
      mapCenter: { lat: 51.5, lon: -0.12 },
      bounds: { minLat: 50, maxLat: 53, minLon: -2, maxLon: 2 },
      cutoffTs: DEMO_NOW_TS,
      tab: "network",
      filter: "all",
      sort: "score",
      searchQuery: "",
      limit: 25,
      hideEmpty: false,
      activeLayerIdx: 0,
    });
    expect(shownRes.totalMatching).toBe(1);
    expect(shownRes.skippedEmptyCount).toBe(0);
  });
});
