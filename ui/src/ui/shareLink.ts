/**
 * Deep-Linking, Share URL Builder/Parser, Freenet Bridge Clipboard Proxy & Live Address-Bar Sync.
 *
 * Works seamlessly in BOTH Freenet delivery formats:
 * - Public Freenet universal link (single `#`, safe in Telegram/WhatsApp/Signal):
 *     `https://freenet.org/open/#<webappId>/?l=<layerId>&t=<tier>&c=<lat>,<lon>&p=<pointId>&at=<lat>,<lon>`
 * - Local Freenet gateway link (forwarded by `freenetBridge` via `location.hash` up to 8 KiB):
 *     `http://127.0.0.1:7509/v1/contract/web/<webappId>/#l=<layerId>&...`
 *
 * Zero external requests / Zero CDN.
 */

import { Coord } from "../types/model";

export interface ShareTarget {
  layerId: string;
  tier?: 0 | 1 | 2 | 3;
  center?: Coord;
  pointId?: string;
  at?: Coord;
  zoom?: number;
  ts?: number;
  cid?: string;
  /** Optional crossed 2nd layer ID for shareable 2-click Cross-Layer Spatial Join links (`&x=...&xr=...`). */
  crossLayerId?: string;
  crossRadiusMeters?: number;
  /** Optional Tier C City Street Pack immutable Freenet manifest Contract ID (`#pack=...`). */
  packContractId?: string;
}

function fmtCoord(c: Coord): string {
  return `${c.lat.toFixed(5)},${c.lon.toFixed(5)}`;
}

function parseCoordPair(raw: string | null): Coord | undefined {
  if (!raw) return undefined;
  const parts = raw.split(",");
  if (parts.length !== 2) return undefined;
  const lat = Number(parts[0]);
  const lon = Number(parts[1]);
  if (!Number.isFinite(lat) || !Number.isFinite(lon) || lat < -90 || lat > 90 || lon < -180 || lon > 180) {
    return undefined;
  }
  return { lat, lon };
}

export function encodeShareParams(target: ShareTarget): string {
  const params = new URLSearchParams();
  if (target.layerId) params.set("l", target.layerId);
  if (target.tier !== undefined) params.set("t", String(target.tier));
  if (target.center) params.set("c", fmtCoord(target.center));
  if (target.pointId) params.set("p", target.pointId);
  if (target.at) params.set("at", fmtCoord(target.at));
  if (target.zoom !== undefined && Number.isFinite(target.zoom)) {
    params.set("z", target.zoom.toFixed(1));
  }
  if (target.ts !== undefined && Number.isFinite(target.ts) && target.ts > 0) {
    params.set("ts", String(Math.floor(target.ts)));
  }
  if (target.cid) params.set("cid", target.cid);
  if (target.crossLayerId) params.set("x", target.crossLayerId);
  if (
    target.crossLayerId &&
    target.crossRadiusMeters !== undefined &&
    Number.isFinite(target.crossRadiusMeters) &&
    target.crossRadiusMeters > 0
  ) {
    params.set("xr", String(Math.round(target.crossRadiusMeters)));
  }
  if (target.packContractId) params.set("pack", target.packContractId);
  return params.toString();
}

function parseParamsObject(raw: string): ShareTarget | null {
  const cleaned = raw.replace(/^[#?]+/, "").trim();
  if (!cleaned) return null;
  // Handle nested fragment/query if someone passed `<webappId>/?l=...` or `<webappId>/#l=...`
  const qIdx = cleaned.indexOf("?");
  const hIdx = cleaned.indexOf("#");
  let payload = cleaned;
  if (
    qIdx >= 0 &&
    !cleaned.startsWith("l=") &&
    !cleaned.startsWith("p=") &&
    !cleaned.startsWith("cid=") &&
    !cleaned.startsWith("pack=")
  ) {
    payload = cleaned.slice(qIdx + 1);
  } else if (hIdx >= 0) {
    payload = cleaned.slice(hIdx + 1);
  }
  const sp = new URLSearchParams(payload);
  const layerId = (sp.get("l") ?? "").trim();
  const pointId = (sp.get("p") ?? "").trim() || undefined;
  const cid = (sp.get("cid") ?? "").trim() || undefined;
  const packContractId = (sp.get("pack") ?? "").trim() || undefined;
  if (!layerId && !cid && !packContractId) return null;

  const tierRaw = sp.get("t");
  const tierNum = tierRaw !== null ? Number(tierRaw) : NaN;
  const tier =
    tierNum === 0 || tierNum === 1 || tierNum === 2 || tierNum === 3
      ? (tierNum as 0 | 1 | 2 | 3)
      : undefined;
  const center = parseCoordPair(sp.get("c"));
  const at = parseCoordPair(sp.get("at"));
  const zRaw = sp.get("z");
  const zNum = zRaw !== null ? Number(zRaw) : NaN;
  const zoom = Number.isFinite(zNum) && zNum >= 1.5 && zNum <= 18.5 ? zNum : undefined;
  const tsRaw = sp.get("ts");
  const tsNum = tsRaw !== null ? Number(tsRaw) : NaN;
  const ts = Number.isFinite(tsNum) && tsNum > 1_000_000_000 ? Math.floor(tsNum) : undefined;
  const crossLayerId = (sp.get("x") ?? "").trim() || undefined;
  const xrRaw = sp.get("xr");
  const xrNum = xrRaw !== null ? Number(xrRaw) : NaN;
  const crossRadiusMeters =
    crossLayerId && Number.isFinite(xrNum) && xrNum >= 50 && xrNum <= 50_000 ? Math.round(xrNum) : undefined;

  return {
    layerId,
    tier,
    center,
    pointId,
    at,
    zoom,
    ts,
    cid,
    crossLayerId,
    crossRadiusMeters,
    packContractId,
  };
}

/** Parse deep-link target from current `location.search` and `location.hash` (hash takes priority). */
export function parseShareTargetFromLocation(
  search = typeof window !== "undefined" ? window.location.search : "",
  hash = typeof window !== "undefined" ? window.location.hash : ""
): ShareTarget | null {
  return parseParamsObject(hash) ?? parseParamsObject(search);
}

export function buildShareUrls(opts: {
  target: ShareTarget;
  webappId: string | null;
  localBaseUrl?: string;
}): {
  params: string;
  hashFragment: string;
  freenetUrl: string | null;
  localUrl: string;
} {
  const params = encodeShareParams(opts.target);
  const hashFragment = params ? `#${params}` : "";
  const webappId = opts.webappId?.trim() || null;

  const freenetOrigin = ["https:", "", "freenet.org", "open"].join("/");
  const freenetUrl = webappId ? `${freenetOrigin}/#${webappId}/?${params}` : null;

  let base = opts.localBaseUrl;
  if (!base) {
    if (webappId) {
      const origin =
        typeof window !== "undefined" &&
        window.location?.origin &&
        window.location.origin !== "null" &&
        /^https?:\/\//i.test(window.location.origin)
          ? window.location.origin
          : "http://127.0.0.1:7509";
      base = `${origin}/v1/contract/web/${webappId}/`;
    } else if (typeof window !== "undefined") {
      base = `${window.location.origin}${window.location.pathname}`;
    }
  }
  const cleanBase = (base ?? "http://127.0.0.1:7509/").split("#")[0].split("?")[0];
  const localUrl = `${cleanBase}${hashFragment}`;

  return {
    params,
    hashFragment,
    freenetUrl,
    localUrl,
  };
}

/** Sync the outer Freenet shell address bar (via `freenetBridge` `type:'hash'`) without polluting history. */
export function syncBrowserAddressBar(hashFragment: string): void {
  if (typeof window === "undefined" || !hashFragment.startsWith("#")) return;
  try {
    if (window.parent && window.parent !== window) {
      window.parent.postMessage({ type: "hash", hash: hashFragment.slice(0, 8192) }, "*");
      return;
    }
  } catch {
    // ignore cross-origin postMessage restrictions
  }
  try {
    if (window.location.hash !== hashFragment) {
      window.history.replaceState(window.history.state, "", hashFragment);
    }
  } catch {
    // sandboxed opaque origins disallow history.replaceState directly
  }
}

/**
 * Reliable clipboard writer that works inside Freenet's sandboxed iframe via `freenetBridge`
 * (`postMessage({ type: 'clipboard', text })`) AND falls back to `navigator.clipboard.writeText`.
 */
export async function copyTextReliable(text: string): Promise<boolean> {
  let ok = false;
  if (typeof window !== "undefined" && window.parent && window.parent !== window) {
    try {
      window.parent.postMessage({ type: "clipboard", text: text.slice(0, 4096) }, "*");
      ok = true;
      // Inside Freenet's opaque sandboxed iframe (`window.origin === "null"`), the parent bridge
      // handles clipboard cleanly; avoid invoking navigator.clipboard directly (which emits a
      // Chromium Permissions Policy console error even inside try/catch).
      if (
        (typeof window.origin === "string" && window.origin === "null") ||
        window.location.origin === "null" ||
        window.location.search.includes("__sandbox=1")
      ) {
        return true;
      }
    } catch {
      // fall through
    }
  }
  try {
    if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
      ok = true;
    }
  } catch {
    // sandboxed iframe may reject direct clipboard API while parent proxy succeeded
  }
  return ok;
}
