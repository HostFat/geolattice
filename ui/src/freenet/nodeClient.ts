/**
 * Freenet node reachability & WebSocket endpoint helper.
 * - Supports explicit `?node=http://127.0.0.1:7509` query override.
 * - Auto-detects when served inside a live Freenet WebContainer (`/v1/contract/web/<ID>/`),
 *   including Freenet's opaque-origin sandboxed iframe (via `document.referrer`).
 * - Gracefully falls back to offline preview mode when no node gateway is reachable.
 */

export interface NodeConnectionStatus {
  mode: "live_node" | "offline_preview";
  nodeHttpUrl: string | null;
  wsUrl: string | null;
  detail: string;
}

export function resolveConfiguredNodeUrl(): string | null {
  if (typeof window === "undefined") return null;
  const params = new URLSearchParams(window.location.search);
  const explicit = params.get("node");
  if (explicit && /^https?:\/\/(127\.0\.0\.1|localhost)(:\d+)?$/i.test(explicit)) {
    return explicit.replace(/\/+$/, "");
  }
  // Auto-detect when served directly from a Freenet HTTP gateway WebContainer
  if (window.location.pathname.includes("/v1/contract/web/") && window.location.origin !== "null") {
    return window.location.origin.replace(/\/+$/, "");
  }
  // Freenet sandboxed iframe has opaque origin ("null"), but referrer carries the gateway origin
  if (window.location.origin === "null" && document.referrer) {
    try {
      const refUrl = new URL(document.referrer);
      if (refUrl.pathname.includes("/v1/contract/web/") || refUrl.port === "7509") {
        return refUrl.origin.replace(/\/+$/, "");
      }
    } catch {
      // ignore invalid referrer
    }
  }
  return null;
}

export async function probeFreenetNode(nodeHttpUrl: string | null): Promise<NodeConnectionStatus> {
  if (!nodeHttpUrl) {
    return {
      mode: "offline_preview",
      nodeHttpUrl: null,
      wsUrl: null,
      detail: "Local offline mode (append ?node=http://127.0.0.1:7509 or open via Freenet WebContainer)",
    };
  }
  const wsUrl = nodeHttpUrl.replace(/^http/i, "ws") + "/v1/contract/command?encodingProtocol=native";
  try {
    const controller = new AbortController();
    const timer = window.setTimeout(() => controller.abort(), 2500);
    await fetch(`${nodeHttpUrl}/`, { mode: "no-cors", signal: controller.signal });
    window.clearTimeout(timer);
    return {
      mode: "live_node",
      nodeHttpUrl,
      wsUrl,
      detail: `Freenet node reachable (${nodeHttpUrl})`,
    };
  } catch (err) {
    return {
      mode: "offline_preview",
      nodeHttpUrl,
      wsUrl,
      detail: `Node ${nodeHttpUrl} unreachable (${(err as Error).message})`,
    };
  }
}
