/**
 * Freenet node & WebContainer endpoint resolver.
 * - Resolves the gateway HTTP/WS endpoint and exact Base58 WebContainer `webappId`
 *   (used as the 32-byte `OriginPolicy::SameWebApp` delegate parameter).
 * - Never marks the node "LIVE" on a mere HTTP probe alone; live status is
 *   driven strictly by the active native WebSocket + verified delegate execution.
 */

export interface NodeConnectionStatus {
  mode: "gateway_reachable" | "offline_preview";
  nodeHttpUrl: string | null;
  wsUrl: string | null;
  webappId: string | null;
  detail: string;
}

function extractWebappIdFromPath(pathname: string): string | null {
  const m = pathname.match(/\/v1\/contract\/web\/([1-9A-HJ-NP-Za-km-z]{32,64})/);
  return m ? m[1] : null;
}

export function resolveConfiguredNodeUrl(): string | null {
  if (typeof window === "undefined") return null;
  const params = new URLSearchParams(window.location.search);
  const explicit = params.get("node");
  if (explicit && /^https?:\/\/(127\.0\.0\.1|localhost)(:\d+)?$/i.test(explicit)) {
    return explicit.replace(/\/+$/, "");
  }
  if (window.location.pathname.includes("/v1/contract/web/") && window.location.origin !== "null") {
    return window.location.origin.replace(/\/+$/, "");
  }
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

export async function resolveWebappContractId(): Promise<string | null> {
  if (typeof window === "undefined") return null;

  // Authoritative WebContainer container ID ALWAYS takes priority over untrusted ?webapp= query params
  // so a crafted link can never silently swap the user's DelegateKey / identity inside Freenet!
  const fromPath = extractWebappIdFromPath(window.location.pathname);
  if (fromPath) return fromPath;

  if (document.referrer) {
    try {
      const refUrl = new URL(document.referrer);
      const fromRef = extractWebappIdFromPath(refUrl.pathname);
      if (fromRef) return fromRef;
    } catch {
      // ignore
    }
  }

  // Fallback to build-stamped `./webapp-id.txt` written by `deploy-freenet.ps1`
  try {
    const resp = await fetch("./webapp-id.txt");
    if (resp.ok) {
      const id = (await resp.text()).trim();
      if (/^[1-9A-HJ-NP-Za-km-z]{32,64}$/.test(id)) return id;
    }
  } catch {
    // offline Vite dev without webapp-id.txt
  }

  // Only allow explicit ?webapp= override during local dev (outside a real WebContainer)
  const params = new URLSearchParams(window.location.search);
  const explicit = params.get("webapp");
  if (explicit && /^[1-9A-HJ-NP-Za-km-z]{32,64}$/.test(explicit)) return explicit;

  return null;
}

export async function probeFreenetNode(nodeHttpUrl: string | null): Promise<NodeConnectionStatus> {
  if (!nodeHttpUrl) {
    return {
      mode: "offline_preview",
      nodeHttpUrl: null,
      wsUrl: null,
      webappId: null,
      detail: "Offline preview mode (open via Freenet WebContainer or append ?node=http://127.0.0.1:7509)",
    };
  }
  const authParams = new URLSearchParams(
    typeof window !== "undefined" ? window.location.search : ""
  );
  const authToken = authParams.get("authToken");
  const qs = authToken
    ? `encodingProtocol=native&authToken=${encodeURIComponent(authToken)}`
    : "encodingProtocol=native";
  const wsUrl = nodeHttpUrl.replace(/^http/i, "ws") + `/v1/contract/command?${qs}`;
  const webappId = await resolveWebappContractId();

  try {
    const controller = new AbortController();
    const timer = window.setTimeout(() => controller.abort(), 2500);
    await fetch(`${nodeHttpUrl}/`, { mode: "no-cors", signal: controller.signal });
    window.clearTimeout(timer);
    return {
      mode: "gateway_reachable",
      nodeHttpUrl,
      wsUrl,
      webappId,
      detail: `Gateway reachable (${nodeHttpUrl})`,
    };
  } catch (err) {
    return {
      mode: "offline_preview",
      nodeHttpUrl,
      wsUrl: null,
      webappId,
      detail: `Node ${nodeHttpUrl} unreachable (${(err as Error).message})`,
    };
  }
}
