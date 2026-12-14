/**
 * Standards-based GeoJSON (RFC 7946) & GPX 1.0/1.1 Import / Export (100% offline, Zero-CDN).
 * - Exports any GeoLattice layer + visible features as clean GeoJSON for QGIS / uMap / journalism.
 * - Imports GeoJSON FeatureCollections/Geometries and GPX tracks/routes/waypoints, automatically
 *   downsampling long GPS tracks to <= 64 vertices so they publish cleanly within GeoLattice protocol caps.
 */

import { CivicLayer, CivicPoint, Coord, PointGeometry } from "../types/model";

export interface ImportedGeoFeature {
  name: string;
  description: string;
  geometry: PointGeometry;
  tags: string[];
  vocabCode?: number;
}

const MAX_IMPORT_VERTICES = 60;

function clampCoord(lat: number, lon: number): Coord | null {
  if (!Number.isFinite(lat) || !Number.isFinite(lon)) return null;
  if (lat < -85.0511 || lat > 85.0511 || lon < -180 || lon > 180) return null;
  return { lat, lon };
}

/** Downsample long GPX/GeoJSON vertex lists while preserving start, end, and shape. */
export function downsampleCoords(coords: Coord[], maxVertices = MAX_IMPORT_VERTICES): Coord[] {
  if (coords.length <= maxVertices) return coords;
  const out: Coord[] = [];
  const step = (coords.length - 1) / (maxVertices - 1);
  for (let i = 0; i < maxVertices - 1; i++) {
    out.push(coords[Math.round(i * step)]);
  }
  out.push(coords[coords.length - 1]);
  return out;
}

function pointGeometryToGeoJson(g: PointGeometry): Record<string, unknown> {
  if (g.kind === "Point") {
    return { type: "Point", coordinates: [g.coord.lon, g.coord.lat] };
  }
  if (g.kind === "LineString") {
    return {
      type: "LineString",
      coordinates: g.vertices.map((v) => [v.lon, v.lat]),
    };
  }
  const ring = g.outer.map((v) => [v.lon, v.lat]);
  if (ring.length > 0) {
    const first = ring[0];
    const last = ring[ring.length - 1];
    if (first[0] !== last[0] || first[1] !== last[1]) {
      ring.push([first[0], first[1]]);
    }
  }
  return { type: "Polygon", coordinates: [ring] };
}

export function exportLayerToGeoJson(layer: CivicLayer, pointsOverride?: CivicPoint[]): string {
  const pts = pointsOverride ?? layer.points;
  const fc = {
    type: "FeatureCollection",
    name: layer.name,
    properties: {
      layerId: layer.layerId,
      description: layer.description,
      weightClass: layer.weightClass,
      ldiTier: layer.ldiTier,
      areaKm2: layer.areaKm2,
      freenetLayerContractId: layer.freenetLayerContractId ?? null,
      exportedAt: new Date().toISOString(),
    },
    features: pts.map((p) => ({
      type: "Feature",
      id: p.pointId,
      geometry: pointGeometryToGeoJson(p.geometry),
      properties: {
        pointId: p.pointId,
        category: p.categoryLabel,
        vocabCode: p.vocabCode,
        provenance: p.provenance,
        bodyText: p.bodyText,
        tags: p.tags,
        dagParents: p.dagParents,
        authorPk: p.authorPk,
        createdTs: p.createdTs,
        createdIso: new Date(p.createdTs * 1000).toISOString(),
        countersigns: p.countersigns,
        disputes: p.disputes,
        mediaCount: p.media.length,
        directed: p.geometry.kind === "LineString" ? Boolean(p.geometry.directed) : undefined,
      },
    })),
  };
  return JSON.stringify(fc, null, 2);
}

function parseRingCoords(raw: unknown): Coord[] {
  if (!Array.isArray(raw)) return [];
  const out: Coord[] = [];
  for (const item of raw) {
    if (!Array.isArray(item) || item.length < 2) continue;
    const c = clampCoord(Number(item[1]), Number(item[0]));
    if (c) out.push(c);
  }
  return out;
}

function parseGeoJsonGeometry(geom: unknown, props: Record<string, unknown>, out: ImportedGeoFeature[]): void {
  if (!geom || typeof geom !== "object") return;
  const g = geom as Record<string, unknown>;
  const type = String(g.type ?? "");
  const name = String(props.name ?? props.title ?? props.category ?? "").trim();
  const desc = String(props.bodyText ?? props.description ?? props.desc ?? props.note ?? name ?? "").trim();
  const rawTags = Array.isArray(props.tags)
    ? props.tags.map((t) => String(t).trim()).filter(Boolean)
    : [];
  const vocabCode = typeof props.vocabCode === "number" ? props.vocabCode : undefined;

  if (type === "Point" && Array.isArray(g.coordinates) && g.coordinates.length >= 2) {
    const c = clampCoord(Number(g.coordinates[1]), Number(g.coordinates[0]));
    if (c) {
      out.push({
        name: name || "Imported Point",
        description: desc || "Imported from GeoJSON",
        geometry: { kind: "Point", coord: c },
        tags: rawTags,
        vocabCode,
      });
    }
    return;
  }

  if (type === "LineString") {
    const verts = downsampleCoords(parseRingCoords(g.coordinates));
    if (verts.length >= 2) {
      out.push({
        name: name || "Imported LineString",
        description: desc || `Imported LineString (${verts.length} pts)`,
        geometry: { kind: "LineString", vertices: verts, directed: Boolean(props.directed) },
        tags: rawTags,
        vocabCode,
      });
    }
    return;
  }

  if (type === "MultiLineString" && Array.isArray(g.coordinates)) {
    for (const line of g.coordinates) {
      parseGeoJsonGeometry({ type: "LineString", coordinates: line }, props, out);
    }
    return;
  }

  if (type === "Polygon" && Array.isArray(g.coordinates) && g.coordinates.length > 0) {
    let outer = parseRingCoords(g.coordinates[0]);
    if (
      outer.length >= 4 &&
      Math.abs(outer[0].lat - outer[outer.length - 1].lat) < 1e-7 &&
      Math.abs(outer[0].lon - outer[outer.length - 1].lon) < 1e-7
    ) {
      outer = outer.slice(0, -1);
    }
    outer = downsampleCoords(outer);
    if (outer.length >= 3) {
      out.push({
        name: name || "Imported Polygon",
        description: desc || `Imported Polygon (${outer.length} pts)`,
        geometry: { kind: "Polygon", outer },
        tags: rawTags,
        vocabCode,
      });
    }
    return;
  }

  if (type === "MultiPolygon" && Array.isArray(g.coordinates)) {
    for (const poly of g.coordinates) {
      parseGeoJsonGeometry({ type: "Polygon", coordinates: poly }, props, out);
    }
  }
}

export function parseGeoJsonToFeatures(jsonText: string): ImportedGeoFeature[] {
  const parsed = JSON.parse(jsonText) as Record<string, unknown>;
  const out: ImportedGeoFeature[] = [];
  if (!parsed || typeof parsed !== "object") return out;
  const type = String(parsed.type ?? "");
  if (type === "FeatureCollection" && Array.isArray(parsed.features)) {
    for (const f of parsed.features) {
      if (!f || typeof f !== "object") continue;
      const feat = f as Record<string, unknown>;
      const props =
        feat.properties && typeof feat.properties === "object"
          ? (feat.properties as Record<string, unknown>)
          : {};
      parseGeoJsonGeometry(feat.geometry, props, out);
    }
  } else if (type === "Feature") {
    const props =
      parsed.properties && typeof parsed.properties === "object"
        ? (parsed.properties as Record<string, unknown>)
        : {};
    parseGeoJsonGeometry(parsed.geometry, props, out);
  } else if (type) {
    parseGeoJsonGeometry(parsed, {}, out);
  }
  return out;
}

function decodeXmlEntities(s: string): string {
  return s
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, "$1")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&amp;/g, "&")
    .trim();
}

function extractXmlTag(block: string, tag: string): string {
  const m = block.match(new RegExp(`<${tag}[^>]*>([\\s\\S]*?)<\\/${tag}>`, "i"));
  return m ? decodeXmlEntities(m[1]) : "";
}

function parseLatLonAttrs(tagStr: string): Coord | null {
  const latM = tagStr.match(/\blat\s*=\s*["'](-?\d+(?:\.\d+)?)["']/i);
  const lonM = tagStr.match(/\blon\s*=\s*["'](-?\d+(?:\.\d+)?)["']/i);
  if (!latM || !lonM) return null;
  return clampCoord(Number(latM[1]), Number(lonM[1]));
}

function escapeXml(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

function parseKmlCoordinateList(raw: string): Coord[] {
  const out: Coord[] = [];
  const tokens = raw.trim().split(/\s+/).filter(Boolean);
  for (const tok of tokens) {
    const parts = tok.split(",");
    if (parts.length < 2) continue;
    const lon = Number(parts[0]);
    const lat = Number(parts[1]);
    const c = clampCoord(lat, lon);
    if (c) out.push(c);
  }
  return out;
}

/**
 * Export any GeoLattice layer + visible features as KML 2.2
 * (1-click compatible with Google My Maps, Google Earth, Organic Maps, OsmAnd, QGIS).
 */
export function exportLayerToKml(layer: CivicLayer, pointsOverride?: CivicPoint[]): string {
  const pts = pointsOverride ?? layer.points;
  const placemarks = pts
    .map((p) => {
      const title = p.categoryLabel || "GeoLattice Feature";
      const descParts = [p.bodyText];
      if (p.tags.length > 0) descParts.push(`Tags: ${p.tags.map((t) => `#${t}`).join(" ")}`);
      descParts.push(`Date: ${new Date(p.createdTs * 1000).toISOString().slice(0, 10)}`);
      const desc = descParts.filter(Boolean).join("\n");

      let geomXml = "";
      if (p.geometry.kind === "Point") {
        geomXml = `<Point><coordinates>${p.geometry.coord.lon},${p.geometry.coord.lat},0</coordinates></Point>`;
      } else if (p.geometry.kind === "LineString") {
        const coords = p.geometry.vertices.map((v) => `${v.lon},${v.lat},0`).join(" ");
        geomXml = `<LineString><tessellate>1</tessellate><coordinates>${coords}</coordinates></LineString>`;
      } else {
        const ring = [...p.geometry.outer];
        if (ring.length > 0) {
          const first = ring[0];
          const last = ring[ring.length - 1];
          if (first.lat !== last.lat || first.lon !== last.lon) ring.push(first);
        }
        const coords = ring.map((v) => `${v.lon},${v.lat},0`).join(" ");
        geomXml = `<Polygon><tessellate>1</tessellate><outerBoundaryIs><LinearRing><coordinates>${coords}</coordinates></LinearRing></outerBoundaryIs></Polygon>`;
      }

      return `    <Placemark>
      <name>${escapeXml(title)}</name>
      <description>${escapeXml(desc)}</description>
      ${geomXml}
    </Placemark>`;
    })
    .join("\n");

  const kmlNs = ["http:", "", "www.opengis.net", "kml", "2.2"].join("/");
  return `<?xml version="1.0" encoding="UTF-8"?>
<kml xmlns="${kmlNs}">
  <Document>
    <name>${escapeXml(layer.name)}</name>
    <description>${escapeXml(layer.description || "Exported from GeoLattice")}</description>
${placemarks}
  </Document>
</kml>
`;
}

/**
 * Zero-dependency KML 2.2 parser (Google My Maps, Google Earth, Organic Maps, OsmAnd).
 * Extracts `<Placemark>` Point, LineString, Polygon, and MultiGeometry blocks with automatic <= 60 vertex downsampling.
 */
export function parseKmlToFeatures(xmlText: string): ImportedGeoFeature[] {
  const out: ImportedGeoFeature[] = [];
  const pmRe = /<Placemark\b[^>]*>([\s\S]*?)<\/Placemark>/gi;
  let m: RegExpExecArray | null;
  while ((m = pmRe.exec(xmlText)) !== null) {
    const body = m[1];
    const name = extractXmlTag(body, "name") || "KML Placemark";
    const rawDesc = extractXmlTag(body, "description")
      .replace(/<br\s*\/?>/gi, "\n")
      .replace(/<[^>]+>/g, " ")
      .replace(/\s+/g, " ")
      .trim();
    const desc = rawDesc || name;

    // 1. Points inside Placemark
    const ptRe = /<Point\b[^>]*>([\s\S]*?)<\/Point>/gi;
    let gm: RegExpExecArray | null;
    while ((gm = ptRe.exec(body)) !== null) {
      const coords = parseKmlCoordinateList(extractXmlTag(gm[1], "coordinates"));
      if (coords.length >= 1) {
        out.push({
          name,
          description: desc,
          geometry: { kind: "Point", coord: coords[0] },
          tags: ["kml-import"],
        });
      }
    }

    // 2. LineStrings inside Placemark
    const lsRe = /<LineString\b[^>]*>([\s\S]*?)<\/LineString>/gi;
    while ((gm = lsRe.exec(body)) !== null) {
      const coords = downsampleCoords(parseKmlCoordinateList(extractXmlTag(gm[1], "coordinates")));
      if (coords.length >= 2) {
        out.push({
          name,
          description: desc,
          geometry: { kind: "LineString", vertices: coords, directed: false },
          tags: ["kml-import"],
        });
      }
    }

    // 3. Polygons inside Placemark
    const polyRe = /<Polygon\b[^>]*>([\s\S]*?)<\/Polygon>/gi;
    while ((gm = polyRe.exec(body)) !== null) {
      const outerBlock = extractXmlTag(gm[1], "outerBoundaryIs") || gm[1];
      let coords = parseKmlCoordinateList(extractXmlTag(outerBlock, "coordinates"));
      if (
        coords.length >= 4 &&
        Math.abs(coords[0].lat - coords[coords.length - 1].lat) < 1e-7 &&
        Math.abs(coords[0].lon - coords[coords.length - 1].lon) < 1e-7
      ) {
        coords = coords.slice(0, -1);
      }
      coords = downsampleCoords(coords);
      if (coords.length >= 3) {
        out.push({
          name,
          description: desc,
          geometry: { kind: "Polygon", outer: coords },
          tags: ["kml-import"],
        });
      }
    }
  }
  return out;
}

/**
 * Export any GeoLattice layer + visible features as GPX 1.1
 * (1-click compatible with OsmAnd, Organic Maps, Garmin, Komoot, Strava, AllTrails).
 */
export function exportLayerToGpx(layer: CivicLayer, pointsOverride?: CivicPoint[]): string {
  const pts = pointsOverride ?? layer.points;
  const wpts: string[] = [];
  const trks: string[] = [];

  for (const p of pts) {
    const title = p.categoryLabel || "GeoLattice Feature";
    const desc = p.bodyText || title;
    const timeIso = new Date(p.createdTs * 1000).toISOString();

    if (p.geometry.kind === "Point") {
      wpts.push(`  <wpt lat="${p.geometry.coord.lat}" lon="${p.geometry.coord.lon}">
    <time>${timeIso}</time>
    <name>${escapeXml(title)}</name>
    <desc>${escapeXml(desc)}</desc>
  </wpt>`);
    } else if (p.geometry.kind === "LineString") {
      const seg = p.geometry.vertices
        .map((v) => `      <trkpt lat="${v.lat}" lon="${v.lon}"></trkpt>`)
        .join("\n");
      trks.push(`  <trk>
    <name>${escapeXml(title)}</name>
    <desc>${escapeXml(desc)}</desc>
    <trkseg>
${seg}
    </trkseg>
  </trk>`);
    } else {
      const ring = [...p.geometry.outer];
      if (ring.length > 0) ring.push(ring[0]);
      const seg = ring
        .map((v) => `      <trkpt lat="${v.lat}" lon="${v.lon}"></trkpt>`)
        .join("\n");
      trks.push(`  <trk>
    <name>${escapeXml(title)} (Area)</name>
    <desc>${escapeXml(desc)}</desc>
    <trkseg>
${seg}
    </trkseg>
  </trk>`);
    }
  }

  const gpxNs = ["http:", "", "www.topografix.com", "GPX", "1", "1"].join("/");
  return `<?xml version="1.0" encoding="UTF-8"?>
<gpx version="1.1" creator="GeoLattice" xmlns="${gpxNs}">
  <metadata>
    <name>${escapeXml(layer.name)}</name>
    <desc>${escapeXml(layer.description || "Exported from GeoLattice")}</desc>
  </metadata>
${[...wpts, ...trks].join("\n")}
</gpx>
`;
}

/**
 * Zero-dependency GPX 1.0/1.1 parser (works in browser AND Node/Vitest without DOMParser!).
 * Extracts `<wpt>` waypoints, `<trk>` tracks, and `<rte>` routes.
 */
export function parseGpxToFeatures(xmlText: string): ImportedGeoFeature[] {
  const out: ImportedGeoFeature[] = [];

  // 1. Waypoints (<wpt lat="..." lon="...">...</wpt> or self-closing)
  const wptRe = /<wpt\b([^>]*?)(?:\/>|>([\s\S]*?)<\/wpt>)/gi;
  let m: RegExpExecArray | null;
  while ((m = wptRe.exec(xmlText)) !== null) {
    const c = parseLatLonAttrs(m[1]);
    if (!c) continue;
    const inner = m[2] ?? "";
    const name = extractXmlTag(inner, "name") || "GPX Waypoint";
    const desc = extractXmlTag(inner, "desc") || extractXmlTag(inner, "cmt") || name;
    out.push({
      name,
      description: desc,
      geometry: { kind: "Point", coord: c },
      tags: ["gpx-import"],
    });
  }

  // 2. Tracks (<trk> ... <trkpt lat="..." lon="..."> ... </trk>)
  const trkRe = /<trk\b[^>]*>([\s\S]*?)<\/trk>/gi;
  while ((m = trkRe.exec(xmlText)) !== null) {
    const body = m[1];
    const name = extractXmlTag(body, "name") || "GPX Track";
    const desc = extractXmlTag(body, "desc") || name;
    const pts: Coord[] = [];
    const ptRe = /<trkpt\b([^>]*?)(?:\/>|>)/gi;
    let pm: RegExpExecArray | null;
    while ((pm = ptRe.exec(body)) !== null) {
      const c = parseLatLonAttrs(pm[1]);
      if (c) pts.push(c);
    }
    const simplified = downsampleCoords(pts);
    if (simplified.length >= 2) {
      out.push({
        name,
        description: desc,
        geometry: { kind: "LineString", vertices: simplified, directed: true },
        tags: ["gpx-track"],
      });
    }
  }

  // 3. Routes (<rte> ... <rtept lat="..." lon="..."> ... </rte>)
  const rteRe = /<rte\b[^>]*>([\s\S]*?)<\/rte>/gi;
  while ((m = rteRe.exec(xmlText)) !== null) {
    const body = m[1];
    const name = extractXmlTag(body, "name") || "GPX Route";
    const desc = extractXmlTag(body, "desc") || name;
    const pts: Coord[] = [];
    const ptRe = /<rtept\b([^>]*?)(?:\/>|>)/gi;
    let pm: RegExpExecArray | null;
    while ((pm = ptRe.exec(body)) !== null) {
      const c = parseLatLonAttrs(pm[1]);
      if (c) pts.push(c);
    }
    const simplified = downsampleCoords(pts);
    if (simplified.length >= 2) {
      out.push({
        name,
        description: desc,
        geometry: { kind: "LineString", vertices: simplified, directed: true },
        tags: ["gpx-route"],
      });
    }
  }

  return out;
}
