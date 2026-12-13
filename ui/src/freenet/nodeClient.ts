/**
 * Freenet node reachability & WebSocket endpoint helper.
 * Supports explicit `?node=http://127.0.0.1:7511` query override for E2E
 * testing against an isolated real `freenet network` node, and gracefully
 * falls back to offline WebContainer mode when no node gateway is reachable.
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
  return null;
}

export async function probeFreenetNode(nodeHttpUrl: string | null): Promise<NodeConnectionStatus> {
  if (!nodeHttpUrl) {
    return {
      mode: "offline_preview",
      nodeHttpUrl: null,
      wsUrl: null,
      detail: "Local offline mode (append ?node=http://127.0.0.1:7509 for a live node)",
    };
  }
  const wsUrl = nodeHttpUrl.replace(/^http/i, "ws") + "/v1/contract/command?encodingProtocol=native";
  try {
    const controller = new AbortController();
    const timer = window.setTimeout(() => controller.abort(), 2500);
    // Use no-cors opaque probe if cross-origin (localhost Vite -> localhost Freenet gateway)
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
