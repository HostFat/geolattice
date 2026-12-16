/**
 * Real Browser WebSocket Client for Freenet (`encodingProtocol=native` bincode via `geolattice_common.wasm`).
 *
 * Implements the full GeoLattice live Freenet protocol:
 * - Single-source BLAKE3 verification (`./contractHashes.generated.ts`, build-time verified from `migrations/registry.toml`).
 * - Exact 32-byte WebContainer `ContractInstanceId` passed in `user-delegate v0.4.0` params (`OriginPolicy::SameWebApp`).
 * - Delegate-first initialization (`list_keys` before 432 KB `RegisterDelegate`) + durable `put_app_state` / `get_app_state`.
 * - Serialized RPC queue (`rpcChain`), zero waiter collisions.
 * - Block 1: Per-point geographic bucket sharding (`${cell}:${epoch}`), 1-point delta `UPDATE` (never hits 360-pt wall!),
 *   `MAX_LIGHT_POINT_BYTES` enforcement pre-PoW, authoritative node pruning.
 * - Block 2: Live `LayerContract v0.2` initial `OwnerCanary` (seq=1) + `UPDATE` on canary refresh,
 *   plus live `ModFilterContract v0.2` (`PUT`/`UPDATE`/`GET` + CBOR decode).
 * - Block 3: Live `MediaChunkContract v0.2` photo upload (`PUT`), `MediaRef` attachment in points,
 *   live image fetch (`GET`), and delegate-signed physical retirement (`UPDATE`, erasing bytes on-chain).
 */

import {
  CivicLayer,
  CivicMediaAttachment,
  CivicPoint,
  ForkNoticeItem,
  geometryCentroid,
  ModAction,
  PointGeometry,
  pointGeometryToRpc,
  ProvenanceTier,
  SuccessionProposalItem,
  VOCAB_LABELS,
} from "../types/model";
import { GeoLatticeWasm } from "../wasm/bridge";
import { EXPECTED_CONTRACT_HASHES } from "./contractHashes.generated";

export { EXPECTED_CONTRACT_HASHES };

const FALLBACK_LOCAL_SEED_KEY = "geolattice:offline_seed_hex:v1";
/** Canonical single-key owner / delegated SafetyMod retirement quorum for deterministic MediaChunk derivation. */
const CANONICAL_MEDIA_SAFETY_QUORUM = 1;

const HEX_LUT: string[] = Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, "0"));

export function bytesToHex(bytes: Uint8Array): string {
  const parts = new Array<string>(bytes.length);
  for (let i = 0; i < bytes.length; i++) parts[i] = HEX_LUT[bytes[i]];
  return parts.join("");
}

export function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function utf8ToHex(text: string): string {
  return bytesToHex(new TextEncoder().encode(text));
}

function hexToUtf8(hex: string): string {
  return new TextDecoder().decode(hexToBytes(hex));
}

export function random32BytesHex(): string {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return bytesToHex(bytes);
}

export function mimeTypeToId(mime: string): number {
  const m = mime.toLowerCase();
  if (m.includes("png")) return 1;
  if (m.includes("jpeg") || m.includes("jpg")) return 2;
  if (m.includes("webp")) return 3;
  if (m.includes("gif")) return 4;
  if (m.includes("pdf")) return 10;
  if (m.includes("audio/mpeg") || m.includes("mp3")) return 20;
  if (m.includes("audio/ogg") || m.includes("opus")) return 21;
  if (m.includes("audio/webm")) return 22;
  if (m.includes("audio/")) return 23;
  if (m.includes("text/plain")) return 30;
  if (m.includes("video/mp4")) return 40;
  if (m.includes("video/webm")) return 41;
  if (m.includes("video/")) return 40;
  return 99;
}

export function mimeIdToType(id: number): string {
  switch (id) {
    case 1:
      return "image/png";
    case 2:
      return "image/jpeg";
    case 3:
      return "image/webp";
    case 4:
      return "image/gif";
    case 10:
      return "application/pdf";
    case 20:
      return "audio/mpeg";
    case 21:
      return "audio/ogg";
    case 22:
      return "audio/webm";
    case 23:
      return "audio/wav";
    case 30:
      return "text/plain";
    case 40:
      return "video/mp4";
    case 41:
      return "video/webm";
    default:
      return "application/octet-stream";
  }
}

/** Detect whether `localStorage` is actually writable (false inside Freenet's opaque sandboxed iframe). */
export function isLocalStorageWritable(): boolean {
  try {
    if (typeof window === "undefined" || !window.localStorage) return false;
    const k = "__geolattice_probe__";
    window.localStorage.setItem(k, "1");
    window.localStorage.removeItem(k);
    return true;
  } catch {
    return false;
  }
}

/** Offline-only seed helper (never relied on inside Freenet sandbox — use `user-delegate` there!). */
export function getOrCreateOfflineSeedHex(): string {
  if (isLocalStorageWritable()) {
    const existing = window.localStorage.getItem(FALLBACK_LOCAL_SEED_KEY);
    if (existing && /^[0-9a-f]{64}$/i.test(existing)) return existing.toLowerCase();
    const fresh = random32BytesHex();
    window.localStorage.setItem(FALLBACK_LOCAL_SEED_KEY, fresh);
    return fresh;
  }
  return random32BytesHex();
}

/** Yield to the browser event loop without the 4ms `setTimeout(0)` nested-timer clamp. */
const yieldToEventLoop: () => Promise<void> =
  typeof MessageChannel !== "undefined"
    ? () =>
        new Promise<void>((resolve) => {
          const ch = new MessageChannel();
          ch.port1.onmessage = () => {
            ch.port1.onmessage = null;
            resolve();
          };
          ch.port2.postMessage(null);
        })
    : () => new Promise<void>((resolve) => setTimeout(resolve, 0));

/** Solve BLAKE3 `target_q8` PoW asynchronously in non-blocking chunks so the browser UI stays responsive. */
export async function solvePowAsync(
  wasm: GeoLatticeWasm,
  challengeHex: string,
  targetQ8: number,
  onProgress?: (checked: number) => void
): Promise<number> {
  let nonce = 0;
  const chunk = 50_000;
  for (let round = 0; round < 2000; round++) {
    const step = wasm.powSolveStep(challengeHex, targetQ8, nonce, chunk);
    if (step.found && step.nonce !== undefined) {
      return step.nonce;
    }
    nonce = step.next_nonce ?? nonce + step.checked;
    onProgress?.(nonce);
    await yieldToEventLoop();
  }
  throw new Error(`PoW did not find solution within ${nonce} attempts`);
}

export interface DecodedBucketMedia {
  blob_hash_hex: string;
  mime_id: number;
  size_bytes: number;
  kind: number;
  capture_day_utc?: number | null;
  exif_encrypted_hash_hex?: string | null;
  c2pa_sidecar_hash_hex?: string | null;
}

export interface DecodedBucketPoint {
  point_id_hex: string;
  layer_id_hex: string;
  author_pk_hex: string;
  created_ts: number;
  vocab_code: number;
  provenance: number;
  lat: number;
  lon: number;
  geometry?: PointGeometry;
  body_text: string;
  tags: string[];
  dag_parents: string[];
  media?: DecodedBucketMedia[];
  header_cbor_hex?: string;
}

export function decodedBucketPointToCivic(
  p: DecodedBucketPoint,
  bucketContractId?: string,
  mediaBindings?: Record<string, { contractId: string; keyHex: string; mimeType: string }>,
  pqExifEnvelopes?: Record<string, string>
): CivicPoint {
  const kindMap = ["Image", "Audio", "Video", "Document"] as const;
  const media: CivicMediaAttachment[] = (p.media ?? []).map((m) => {
    const binding = mediaBindings?.[m.blob_hash_hex];
    const pqHash = m.exif_encrypted_hash_hex ?? undefined;
    const pqHex = pqHash ? pqExifEnvelopes?.[pqHash] : undefined;
    const c2paHash = m.c2pa_sidecar_hash_hex ?? undefined;
    return {
      blobHash: m.blob_hash_hex,
      kind: kindMap[m.kind] ?? "Image",
      sizeBytes: m.size_bytes,
      mimeType: binding?.mimeType ?? mimeIdToType(m.mime_id),
      captureDayUtc: m.capture_day_utc ?? undefined,
      freenetChunkContractId: binding?.contractId,
      freenetChunkKeyHex: binding?.keyHex,
      hasPqExif: Boolean(pqHash || pqHex),
      pqExifEnvelopeHash: pqHash,
      pqExifEnvelopeHex: pqHex,
      hasC2pa: Boolean(c2paHash),
      c2paSidecarHash: c2paHash,
    };
  });
  const baseLabel = VOCAB_LABELS[p.vocab_code] ?? "Freenet P2P observation";
  const geometry: PointGeometry = p.geometry ?? { kind: "Point", coord: { lat: p.lat, lon: p.lon } };
  return {
    pointId: p.point_id_hex,
    layerId: p.layer_id_hex,
    authorPk: p.author_pk_hex,
    authorLabel: `pk:${p.author_pk_hex.slice(0, 8)}`,
    createdTs: p.created_ts,
    vocabCode: p.vocab_code,
    categoryLabel: media.length > 0 ? `${baseLabel} + media` : baseLabel,
    provenance: Math.max(0, Math.min(4, p.provenance)) as ProvenanceTier,
    isEvent: false,
    geometry,
    bodyText: p.body_text,
    tags: p.tags,
    dagParents: p.dag_parents,
    countersigns: 0,
    disputes: 0,
    media,
    freenetBucketContractId: bucketContractId,
    headerCborHex: p.header_cbor_hex,
  };
}

export class FreenetWsClient {
  private readonly wsUrl: string;
  private readonly wasm: GeoLatticeWasm;
  private readonly webappId: string;
  private ws: WebSocket | null = null;
  private publicChunkWs: WebSocket | null = null;
  private publicChunkChain: Promise<unknown> = Promise.resolve();
  private readonly wasmCache = new Map<string, string>();
  private readonly wasmInFlight = new Map<string, Promise<string>>();
  private connectInFlight: Promise<void> | null = null;
  private lastTimedOutContractId: string | null = null;
  private lastTimedOutAtMs = 0;
  private readonly subscribedContracts: string[] = [];
  private readonly notFoundCache = new Map<string, number>();
  private readonly lastWorkspaceChunkCounts = new Map<string, number>();
  private activeStreamingPuts = 0;
  private readonly streamingPutQueue: Array<() => void> = [];
  private rpcChain: Promise<unknown> = Promise.resolve();
  private activeWaiter: ((msg: Record<string, unknown>) => boolean) | null = null;
  private activeWaiterAbort: ((reason: string) => void) | null = null;
  private onNotificationCb?: (contractId: string, stateHex: string) => void;
  private onDisconnectCb?: (reason: string) => void;
  private onReconnectCb?: () => void;
  private reconnectTimer: number | null = null;
  private reconnectDelayMs = 1500;
  private autoReconnect = true;

  public delegateKeyBincodeHex: string | null = null;
  public delegateIdHex: string | null = null;
  public identityPublicKeyHex: string | null = null;
  public connected = false;
  public delegateReady = false;

  constructor(
    wsUrl: string,
    wasm: GeoLatticeWasm,
    webappId: string,
    onNotification?: (contractId: string, stateHex: string) => void,
    onDisconnect?: (reason: string) => void,
    onReconnect?: () => void
  ) {
    this.wsUrl = wsUrl;
    this.wasm = wasm;
    this.webappId = webappId;
    this.onNotificationCb = onNotification;
    this.onDisconnectCb = onDisconnect;
    this.onReconnectCb = onReconnect;
  }

  private reconnectInFlight: Promise<boolean> | null = null;
  /** Fail-open `freenet-bitcoin` oracle cache (official Freenet.org mainnet bridge). */
  private btcTipAnchor: { height: number; hashPrefixHex: string; blockTime: number; tipHeight: number } | null = null;
  private btcOracleLastCheckMs = 0;
  private verifiedBtcBlocks = new Map<number, string>();

  public static readonly FREENET_BITCOIN_MAINNET_BRIDGE_B58 =
    "4MZnDAQWccEWXBUb1wt4iTEkDi6Z2MCcZ9WQN1umRsVL";

  public getBitcoinOracleStatus(): {
    online: boolean;
    tipHeight: number | null;
    anchorHeight: number | null;
    verifiedBlockCount: number;
  } {
    return {
      online: Boolean(this.btcTipAnchor),
      tipHeight: this.btcTipAnchor?.tipHeight ?? null,
      anchorHeight: this.btcTipAnchor?.height ?? null,
      verifiedBlockCount: this.verifiedBtcBlocks.size,
    };
  }

  public getVerifiedBitcoinAnchors(): Array<{ height: number; hash_prefix_hex: string }> {
    return Array.from(this.verifiedBtcBlocks.entries()).map(([height, hash_prefix_hex]) => ({
      height,
      hash_prefix_hex,
    }));
  }

  /**
   * Fail-open background read of `freenet-bitcoin` `BitcoinTipContract` via frozen pointer record.
   * Zero hardcoded tip contract IDs: resolves `(bridge_vk, "freenet-bitcoin.tip")` at runtime and
   * Ed25519-verifies both pointer & block headers. Returns `null` silently if offline/unreachable.
   */
  async fetchBitcoinTipAnchor(
    forceRefresh = false
  ): Promise<{ height: number; hashPrefixHex: string; blockTime: number; tipHeight: number } | null> {
    const nowMs = Date.now();
    if (!forceRefresh && nowMs - this.btcOracleLastCheckMs < 5 * 60_000) {
      return this.btcTipAnchor;
    }
    try {
      await this.connect();
      const bridge = FreenetWsClient.FREENET_BITCOIN_MAINNET_BRIDGE_B58;
      const ptr = this.wasm.deriveFreenetBitcoinPointer(bridge);
      const ptrReq = this.wasm.freenetEncodeGetContract(ptr.pointer_contract_id, false);
      const ptrResp = await this.sendFrameSerialized(
        ptrReq.frame_hex,
        (m) => m.kind === "get_response" && m.contract_id === ptr.pointer_contract_id,
        `get:btc-ptr:${ptr.pointer_contract_id.slice(0, 8)}`,
        1_800,
        ptr.pointer_contract_id
      );
      const ptrHex = String(ptrResp.state_hex ?? "");
      if (!ptrHex) {
        this.btcOracleLastCheckMs = nowMs - (5 * 60_000 - 25_000);
        return this.btcTipAnchor;
      }
      const resolved = this.wasm.resolveFreenetBitcoinTipContract({
        pointerStateHex: ptrHex,
        bridgeVkB58: bridge,
        network: "bitcoin",
      });
      const tipReq = this.wasm.freenetEncodeGetContract(resolved.tip_contract_id, false);
      const tipResp = await this.sendFrameSerialized(
        tipReq.frame_hex,
        (m) => m.kind === "get_response" && m.contract_id === resolved.tip_contract_id,
        `get:btc-tip:${resolved.tip_contract_id.slice(0, 8)}`,
        1_800,
        resolved.tip_contract_id
      );
      const tipHex = String(tipResp.state_hex ?? "");
      if (!tipHex) {
        this.btcOracleLastCheckMs = nowMs - (5 * 60_000 - 25_000);
        return this.btcTipAnchor;
      }
      const decoded = this.wasm.decodeFreenetBitcoinTipState({
        stateHex: tipHex,
        bridgeVkB58: bridge,
        network: "bitcoin",
      });
      for (const blk of decoded.verified_blocks) {
        this.verifiedBtcBlocks.set(blk.height, blk.hash_prefix_hex);
      }
      // Keep >= 2,016 verified blocks (~14 days) so the entire 4-epoch (12-day) PowSignal window verifies!
      if (this.verifiedBtcBlocks.size > 2_016) {
        const heights = Array.from(this.verifiedBtcBlocks.keys()).sort((a, b) => a - b);
        for (const h of heights.slice(0, heights.length - 2_016)) {
          this.verifiedBtcBlocks.delete(h);
        }
      }
      if (decoded.anchor && decoded.tip_height) {
        this.btcTipAnchor = {
          height: decoded.anchor.height,
          hashPrefixHex: decoded.anchor.hash_prefix_hex,
          blockTime: decoded.anchor.block_time,
          tipHeight: decoded.tip_height,
        };
        this.btcOracleLastCheckMs = nowMs;
      } else {
        this.btcOracleLastCheckMs = nowMs - (5 * 60_000 - 25_000);
      }
      return this.btcTipAnchor;
    } catch {
      // Fail-open with short 25s retry backoff instead of pinning offline for 5 minutes.
      this.btcOracleLastCheckMs = nowMs - (5 * 60_000 - 25_000);
      return this.btcTipAnchor;
    }
  }

  private isCachedNotFound(key: string): boolean {
    const exp = this.notFoundCache.get(key);
    if (!exp) return false;
    if (exp <= Date.now()) {
      this.notFoundCache.delete(key);
      return false;
    }
    return true;
  }

  private markNotFound(key: string, ttlMs: number): void {
    this.notFoundCache.set(key, Date.now() + ttlMs);
  }

  public clearNotFound(key?: string): void {
    if (key) this.notFoundCache.delete(key);
    else this.notFoundCache.clear();
  }

  public clearPublicChunkNegativeCache(): void {
    for (const k of Array.from(this.notFoundCache.keys())) {
      if (k.startsWith("pub:") || k.startsWith("streetIdx:")) this.notFoundCache.delete(k);
    }
  }

  /** Bound concurrent streaming PUTs to <= 2 (respects Freenet v0.2.177 #6802 streaming PUT cap). */
  private async withPutConcurrencySlot<T>(fn: () => Promise<T>): Promise<T> {
    const MAX_CONCURRENT_PUTS = 2;
    if (this.activeStreamingPuts >= MAX_CONCURRENT_PUTS) {
      await new Promise<void>((resolve) => this.streamingPutQueue.push(resolve));
    }
    this.activeStreamingPuts++;
    try {
      return await fn();
    } finally {
      this.activeStreamingPuts--;
      const next = this.streamingPutQueue.shift();
      if (next) next();
    }
  }

  private resetSocketSubState(): void {
    this.subscribedContracts.length = 0;
    if (this.publicChunkWs) {
      try {
        this.publicChunkWs.close();
      } catch {
        // ignore
      }
      this.publicChunkWs = null;
    }
  }

  private abortActiveWaiter(reason: string): void {
    const abort = this.activeWaiterAbort;
    this.activeWaiter = null;
    this.activeWaiterAbort = null;
    if (abort) abort(reason);
  }

  private scheduleReconnect(): void {
    if (!this.autoReconnect || this.reconnectTimer !== null || typeof window === "undefined") return;
    const delay = this.reconnectDelayMs;
    this.reconnectDelayMs = Math.min(20_000, Math.round(this.reconnectDelayMs * 1.8));
    this.reconnectTimer = window.setTimeout(async () => {
      this.reconnectTimer = null;
      if (this.connected) return;
      try {
        await this.connect(5000);
        this.reconnectDelayMs = 1500;
        this.onReconnectCb?.();
      } catch {
        this.scheduleReconnect();
      }
    }, delay);
  }

  /**
   * Immediately reset backoff, tear down any stale/zombie socket, and reconnect now.
   * Used on mobile wake (`visibilitychange` / `online` / `focus`) and manual tap on the Node pill.
   */
  async forceReconnectNow(): Promise<boolean> {
    if (this.reconnectInFlight) return this.reconnectInFlight;
    const run = (async (): Promise<boolean> => {
      if (this.reconnectTimer !== null && typeof window !== "undefined") {
        window.clearTimeout(this.reconnectTimer);
        this.reconnectTimer = null;
      }
      this.reconnectDelayMs = 1500;
      if (this.ws) {
        const old = this.ws;
        this.ws = null;
        old.onopen = null;
        old.onerror = null;
        old.onclose = null;
        old.onmessage = null;
        try {
          old.close();
        } catch {
          // ignore close errors on already-dead socket
        }
      }
      this.connected = false;
      this.delegateReady = false;
      this.resetSocketSubState();
      this.abortActiveWaiter("WebSocket reset for reconnect");
      try {
        await this.connect(5000);
        this.reconnectDelayMs = 1500;
        this.onReconnectCb?.();
        return true;
      } catch {
        this.onDisconnectCb?.("Node unreachable — retrying…");
        this.scheduleReconnect();
        return false;
      }
    })();
    this.reconnectInFlight = run;
    try {
      return await run;
    } finally {
      if (this.reconnectInFlight === run) this.reconnectInFlight = null;
    }
  }

  /**
   * Lightweight liveness probe after mobile sleep/resume to detect "zombie" WebSockets
   * whose TCP connection died while the phone suspended the browser tab.
   */
  async verifyConnectionAlive(timeoutMs = 3_000): Promise<boolean> {
    if (!this.connected || !this.ws || this.ws.readyState !== WebSocket.OPEN) {
      return false;
    }
    if (!this.delegateReady || !this.delegateKeyBincodeHex) {
      return true;
    }
    try {
      const enc = this.wasm.freenetEncodeDelegateCmd({
        delegateKeyBincodeHex: this.delegateKeyBincodeHex,
        webappId: this.webappId,
        cmdOp: "list_keys",
      });
      await this.sendFrameSerialized(
        enc.frame_hex,
        (m) => m.kind === "delegate_response",
        "delegate:ping",
        timeoutMs
      );
      return true;
    } catch {
      return false;
    }
  }

  async connect(timeoutMs = 5000): Promise<void> {
    if (this.ws && this.ws.readyState === WebSocket.OPEN) return;
    if (this.connectInFlight) return this.connectInFlight;
    if (this.reconnectTimer !== null && typeof window !== "undefined") {
      window.clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    const p = new Promise<void>((resolve, reject) => {
      const ws = new WebSocket(this.wsUrl);
      ws.binaryType = "arraybuffer";
      let settled = false;
      const timer = window.setTimeout(() => {
        if (!settled) {
          settled = true;
          try {
            ws.close();
          } catch {
            // ignore
          }
          reject(new Error("WebSocket connect timeout"));
        }
      }, timeoutMs);

      ws.onopen = () => {
        window.clearTimeout(timer);
        this.ws = ws;
        this.connected = true;
        this.reconnectDelayMs = 1500;
        if (!settled) {
          settled = true;
          resolve();
        }
      };
      ws.onerror = () => {
        window.clearTimeout(timer);
        if (this.ws === ws) this.ws = null;
        this.connected = false;
        this.delegateReady = false;
        this.resetSocketSubState();
        this.abortActiveWaiter("WebSocket error");
        if (!settled) {
          settled = true;
          reject(new Error("WebSocket connection error"));
        }
      };
      ws.onclose = () => {
        window.clearTimeout(timer);
        if (this.ws === ws) this.ws = null;
        const wasConnected = this.connected;
        this.connected = false;
        this.delegateReady = false;
        this.resetSocketSubState();
        this.abortActiveWaiter("WebSocket closed");
        if (!settled) {
          settled = true;
          reject(new Error("WebSocket closed before opening"));
        }
        if (wasConnected) {
          this.onDisconnectCb?.("WebSocket closed — auto-reconnecting…");
          this.scheduleReconnect();
        }
      };
      ws.onmessage = (ev) => {
        if (!(ev.data instanceof ArrayBuffer)) return;
        const hex = bytesToHex(new Uint8Array(ev.data));
        let decoded: Record<string, unknown>;
        try {
          decoded = this.wasm.freenetDecodeHostResponse(hex);
        } catch {
          return;
        }
        if (decoded.kind === "update_notification" && this.onNotificationCb) {
          this.onNotificationCb(String(decoded.contract_id ?? ""), String(decoded.state_hex ?? ""));
        }
        if (this.activeWaiter && this.activeWaiter(decoded)) {
          this.activeWaiter = null;
        }
      };
    }).finally(() => {
      if (this.connectInFlight === p) this.connectInFlight = null;
    });
    this.connectInFlight = p;
    return p;
  }

  /**
   * Freenet 0.2.16 PUT acknowledgement helper: on `PUT(subscribe: true)`, the node sometimes delivers
   * `UpdateNotification(contract_id)` before/instead of `PutResponse` once stored & subscribed.
   */
  private isPutAck(m: Record<string, unknown>, contractId: string): boolean {
    return (
      (m.kind === "put_response" || m.kind === "update_notification") &&
      m.contract_id === contractId
    );
  }

  /** Serialized RPC execution: guarantees zero waiter collisions across concurrent UI actions. */
  private sendFrameSerialized(
    frameHex: string,
    predicate: (msg: Record<string, unknown>) => boolean,
    label = "rpc",
    timeoutMs = 30_000,
    expectedContractId?: string,
    trackSubContractId?: string
  ): Promise<Record<string, unknown>> {
    const run = async (): Promise<Record<string, unknown>> => {
      if (!this.ws || this.ws.readyState !== WebSocket.OPEN) {
        throw new Error(`Freenet WebSocket not connected (${label})`);
      }
      return await new Promise<Record<string, unknown>>((resolve, reject) => {
        const timer = window.setTimeout(() => {
          this.activeWaiter = null;
          this.activeWaiterAbort = null;
          if (expectedContractId) {
            this.lastTimedOutContractId = expectedContractId;
            this.lastTimedOutAtMs = Date.now();
          }
          reject(new Error(`Timed out waiting for Freenet HostResponse (${label})`));
        }, timeoutMs);
        this.activeWaiterAbort = (reason: string) => {
          window.clearTimeout(timer);
          this.activeWaiter = null;
          this.activeWaiterAbort = null;
          reject(new Error(`Freenet RPC aborted (${label}): ${reason}`));
        };
        this.activeWaiter = (msg) => {
          if (msg.kind === "error") {
            const errText = String(msg.message ?? "");
            // Ignore delayed error frames explicitly referencing an earlier timed-out contract probe
            // so a stale short-timeout probe never aborts the next queued RPC!
            if (
              this.lastTimedOutContractId &&
              Date.now() - this.lastTimedOutAtMs < 15_000 &&
              this.lastTimedOutContractId !== expectedContractId &&
              errText.includes(this.lastTimedOutContractId)
            ) {
              return false;
            }
            window.clearTimeout(timer);
            this.activeWaiterAbort = null;
            reject(new Error(errText || "Freenet host error"));
            return true;
          }
          if (predicate(msg)) {
            window.clearTimeout(timer);
            this.activeWaiterAbort = null;
            if (trackSubContractId) {
              this.trackContractSubscription(trackSubContractId);
            }
            resolve(msg);
            return true;
          }
          return false;
        };
        this.ws!.send(hexToBytes(frameHex));
      });
    };
    const next = this.rpcChain.then(run, run);
    this.rpcChain = next.catch(() => undefined);
    return next;
  }

  async fetchVerifiedContractWasmHex(name: string): Promise<string> {
    const cached = this.wasmCache.get(name);
    if (cached) return cached;
    const inflight = this.wasmInFlight.get(name);
    if (inflight) return inflight;
    const p = (async () => {
      const resp = await fetch(`./contracts/${name}.wasm`);
      if (!resp.ok) {
        throw new Error(`Contract artifact ./contracts/${name}.wasm not bundled (${resp.status})`);
      }
      const bytes = new Uint8Array(await resp.arrayBuffer());
      const hex = bytesToHex(bytes);
      const actualHash = this.wasm.blake3Hex(hex);
      const expected = EXPECTED_CONTRACT_HASHES[name];
      if (!expected) {
        throw new Error(`No expected BLAKE3 hash registered for ${name}.wasm`);
      }
      if (actualHash !== expected) {
        throw new Error(`BLAKE3 mismatch for ${name}.wasm: got ${actualHash}, expected ${expected}`);
      }
      this.wasmCache.set(name, hex);
      return hex;
    })().finally(() => {
      this.wasmInFlight.delete(name);
    });
    this.wasmInFlight.set(name, p);
    return p;
  }

  private async sendDelegateCommand(input: {
    cmdOp:
      | "create_key"
      | "import_key"
      | "list_keys"
      | "sign_payload"
      | "put_app_state"
      | "get_app_state"
      | "export_key_seed";
    alias?: string;
    seedHex?: string;
    payloadHex?: string;
    slot?: string;
    dataHex?: string;
    overwrite?: boolean;
  }): Promise<Record<string, unknown>> {
    if (!this.delegateKeyBincodeHex) {
      throw new Error("Delegate key not derived yet");
    }
    const enc = this.wasm.freenetEncodeDelegateCmd({
      delegateKeyBincodeHex: this.delegateKeyBincodeHex,
      webappId: this.webappId,
      ...input,
    });
    const resp = await this.sendFrameSerialized(
      enc.frame_hex,
      (m) => m.kind === "delegate_response",
      `delegate:${input.cmdOp}`
    );
    const replies = Array.isArray(resp.replies) ? (resp.replies as Record<string, unknown>[]) : [];
    const first = replies[0];
    if (!first) {
      throw new Error("Empty delegate response (no ApplicationMessage reply)");
    }
    if (first.type === "Error") {
      throw new Error(`Delegate rejected command: ${String(first.message ?? "unknown")}`);
    }
    return first;
  }

  /**
   * Delegate-first initialization:
   * 1. Derives `DelegateKey` with exact 32-byte `webappId` params.
   * 2. Tries `list_keys` FIRST (avoids re-uploading 432 KB WASM when already registered).
   * 3. Registers `user-delegate v0.4.0` ONLY if missing, then ensures `"default"` Ed25519 key exists.
   */
  async initDelegateCustody(): Promise<{
    publicKeyHex: string;
    registeredFresh: boolean;
    createdFreshKey: boolean;
  }> {
    await this.connect();
    const wasmHex = await this.fetchVerifiedContractWasmHex("user-delegate");
    const derived = this.wasm.freenetDeriveDelegateKey(wasmHex, this.webappId);
    this.delegateKeyBincodeHex = derived.delegate_key_bincode_hex;
    this.delegateIdHex = derived.delegate_id_hex;

    let registeredFresh = false;
    let keysReply: Record<string, unknown>;
    try {
      keysReply = await this.sendDelegateCommand({ cmdOp: "list_keys" });
    } catch {
      const reg = this.wasm.freenetEncodeRegisterDelegate(wasmHex, this.webappId);
      await this.sendFrameSerialized(
        reg.frame_hex,
        (m) => m.kind === "ok" || m.kind === "delegate_response",
        "delegate:register"
      );
      registeredFresh = true;
      keysReply = await this.sendDelegateCommand({ cmdOp: "list_keys" });
    }

    const keys = Array.isArray(keysReply.keys)
      ? (keysReply.keys as Array<{ alias: string; public_key_hex: string }>)
      : [];
    const existing = keys.find((k) => k.alias === "default");
    let publicKeyHex: string;
    let createdFreshKey = false;
    if (existing) {
      publicKeyHex = existing.public_key_hex;
    } else {
      const created = await this.sendDelegateCommand({
        cmdOp: "create_key",
        alias: "default",
        seedHex: random32BytesHex(),
      });
      publicKeyHex = String(created.public_key_hex ?? "");
      if (!/^[0-9a-f]{64}$/i.test(publicKeyHex)) {
        throw new Error(`Invalid public key returned by create_key: ${JSON.stringify(created)}`);
      }
      createdFreshKey = true;
    }

    this.identityPublicKeyHex = publicKeyHex;
    this.delegateReady = true;
    return { publicKeyHex, registeredFresh, createdFreshKey };
  }

  async signWithDelegate(payloadHex: string, alias = "default"): Promise<{
    publicKeyHex: string;
    signatureHex: string;
  }> {
    const rep = await this.sendDelegateCommand({
      cmdOp: "sign_payload",
      alias,
      payloadHex,
    });
    const sig = String(rep.signature_hex ?? "");
    const pk = String(rep.public_key_hex ?? "");
    if (sig.length !== 128 || pk.length !== 64) {
      throw new Error(`Invalid delegate signature reply: ${JSON.stringify(rep)}`);
    }
    return { publicKeyHex: pk, signatureHex: sig };
  }

  async exportBackupSeedHex(alias = "default"): Promise<string> {
    const rep = await this.sendDelegateCommand({ cmdOp: "export_key_seed", alias });
    const seed = String(rep.seed_hex ?? "");
    if (!/^[0-9a-f]{64}$/i.test(seed)) throw new Error("Failed to export seed from delegate");
    return seed;
  }

  async importBackupSeedHex(seedHex: string, alias = "default"): Promise<string> {
    const rep = await this.sendDelegateCommand({
      cmdOp: "import_key",
      alias,
      seedHex: seedHex.trim(),
      overwrite: true,
    });
    const pk = String(rep.public_key_hex ?? "");
    if (pk.length !== 64) throw new Error("Invalid public key after import_key");
    this.identityPublicKeyHex = pk;
    return pk;
  }

  /**
   * Persist workspace JSON in `user-delegate` with transparent multi-chunk sharding:
   * - Payloads <= 96 KiB write directly to `slot` (fast path, 100% backward-compatible).
   * - Payloads > 96 KiB split across `${slot}__c0..${slot}__cN` (up to 16 chunks = 1.5 MiB),
   *   lifting the legacy 128 KiB single-slot cap cleanly with zero delegate WASM changes.
   */
  async saveWorkspaceToDelegate(workspaceObj: unknown, slot = "workspace"): Promise<number> {
    const CHUNK_LIMIT = 96 * 1024;
    const MAX_CHUNKS = 16;
    const prevChunks = this.lastWorkspaceChunkCounts.get(slot) ?? 0;
    const json = JSON.stringify(workspaceObj);
    const bytes = new TextEncoder().encode(json);
    const cleanupOrphans = async (fromIdx: number) => {
      for (let i = fromIdx; i < prevChunks; i++) {
        try {
          await this.sendDelegateCommand({
            cmdOp: "put_app_state",
            slot: `${slot}__c${i}`,
            dataHex: "",
          });
        } catch {
          // best-effort orphan cleanup for Freenet v0.2.177 delegate quota (#6819)
        }
      }
    };
    if (bytes.length <= CHUNK_LIMIT) {
      const rep = await this.sendDelegateCommand({
        cmdOp: "put_app_state",
        slot,
        dataHex: bytesToHex(bytes),
      });
      await cleanupOrphans(0);
      this.lastWorkspaceChunkCounts.set(slot, 0);
      return Number(rep.bytes ?? bytes.length);
    }
    const chunkCount = Math.ceil(bytes.length / CHUNK_LIMIT);
    if (chunkCount > MAX_CHUNKS) {
      throw new Error(`Workspace (${bytes.length} B) exceeds ${MAX_CHUNKS * (CHUNK_LIMIT / 1024)} KiB chunked delegate limit`);
    }
    for (let i = 0; i < chunkCount; i++) {
      const slice = bytes.subarray(i * CHUNK_LIMIT, Math.min(bytes.length, (i + 1) * CHUNK_LIMIT));
      await this.sendDelegateCommand({
        cmdOp: "put_app_state",
        slot: `${slot}__c${i}`,
        dataHex: bytesToHex(slice),
      });
    }
    const metaBytes = new TextEncoder().encode(
      JSON.stringify({ __gl_chunked_ws: 1, count: chunkCount, totalBytes: bytes.length })
    );
    await this.sendDelegateCommand({
      cmdOp: "put_app_state",
      slot,
      dataHex: bytesToHex(metaBytes),
    });
    await cleanupOrphans(chunkCount);
    this.lastWorkspaceChunkCounts.set(slot, chunkCount);
    return bytes.length;
  }

  async loadWorkspaceFromDelegate<T>(slot = "workspace"): Promise<T | null> {
    const rep = await this.sendDelegateCommand({ cmdOp: "get_app_state", slot });
    const dataHex = rep.data_hex as string | null | undefined;
    if (!dataHex) return null;
    const parsed = JSON.parse(hexToUtf8(dataHex)) as Record<string, unknown>;
    if (parsed && parsed.__gl_chunked_ws === 1 && typeof parsed.count === "number" && parsed.count > 0) {
      this.lastWorkspaceChunkCounts.set(slot, parsed.count);
      const chunks: Uint8Array[] = [];
      let total = 0;
      for (let i = 0; i < parsed.count; i++) {
        const cRep = await this.sendDelegateCommand({ cmdOp: "get_app_state", slot: `${slot}__c${i}` });
        const cHex = cRep.data_hex as string | null | undefined;
        if (!cHex) return null;
        const buf = hexToBytes(cHex);
        chunks.push(buf);
        total += buf.length;
      }
      const merged = new Uint8Array(total);
      let off = 0;
      for (const c of chunks) {
        merged.set(c, off);
        off += c.length;
      }
      return JSON.parse(new TextDecoder().decode(merged)) as T;
    }
    this.lastWorkspaceChunkCounts.set(slot, 0);
    return parsed as T;
  }

  /** Record a contract subscription in LRU order so stale slots can be freed via `ContractRequest::Unsubscribe`. */
  trackContractSubscription(contractId: string): void {
    const cid = contractId.trim();
    if (!cid) return;
    const idx = this.subscribedContracts.indexOf(cid);
    if (idx !== -1) this.subscribedContracts.splice(idx, 1);
    this.subscribedContracts.push(cid);
  }

  /** Free a single Freenet subscription slot via `ContractRequest::Unsubscribe` (Freenet v0.2.178+). */
  async unsubscribeContract(contractId: string, timeoutMs = 4_000): Promise<boolean> {
    const cid = contractId.trim();
    const idx = this.subscribedContracts.indexOf(cid);
    if (idx !== -1) this.subscribedContracts.splice(idx, 1);
    if (!cid || !this.connected || !this.ws || this.ws.readyState !== WebSocket.OPEN) return false;
    try {
      const req = this.wasm.freenetEncodeUnsubscribeContract(cid);
      const resp = await this.sendFrameSerialized(
        req.frame_hex,
        (m) => (m.kind === "unsubscribe_response" && m.contract_id === cid) || m.kind === "ok",
        `unsubscribe:${cid.slice(0, 8)}`,
        timeoutMs
      );
      return resp.kind === "unsubscribe_response" || resp.kind === "ok";
    } catch {
      return false;
    }
  }

  /** Unsubscribe from oldest contracts not in `keepIds` when active subscriptions exceed `maxActive`. */
  async pruneOldSubscriptions(keepIds: Set<string>, maxActive = 20): Promise<number> {
    if (!this.connected || this.subscribedContracts.length <= maxActive) return 0;
    const toDrop: string[] = [];
    for (const cid of this.subscribedContracts) {
      if (this.subscribedContracts.length - toDrop.length <= maxActive) break;
      if (!keepIds.has(cid)) toDrop.push(cid);
    }
    let freed = 0;
    for (const cid of toDrop) {
      if (await this.unsubscribeContract(cid)) freed++;
    }
    return freed;
  }

  /**
   * Publish a GeoLattice layer as a real `LayerContract v0.2` on Freenet WITH initial `SignedOwnerCanary` (seq=1):
   * - Only sets `parent_layer_id` if the parent layer has a real `parentFreenetContractId`.
   * - Solves real curve PoW asynchronously (non-blocking).
   * - Signs both `LayerGenesis` AND initial `SignedOwnerCanary` (seq=1) inside `user-delegate`.
   */
  async publishLayerContract(
    layer: CivicLayer,
    opts?: {
      declaredTs?: number;
      targetPowQ8Override?: number;
      onProgress?: (msg: string) => void;
    }
  ): Promise<{
    contractId: string;
    contractKeyHex: string;
    layerIdHex: string;
    h3CellU64: string;
    creatorPkHex: string;
    creationPowBits: number;
    initialCanarySeq: number;
    genesisCborHex: string;
  }> {
    if (!this.delegateReady || !this.identityPublicKeyHex) {
      throw new Error("user-delegate not initialized");
    }
    const creatorPkHex = this.identityPublicKeyHex;
    const layerWasmHex = await this.fetchVerifiedContractWasmHex("layer");
    const center = layer.center ?? { lat: 51.5074, lon: -0.1278 };
    const centerLatE7 = Math.round(center.lat * 1e7);
    const centerLonE7 = Math.round(center.lon * 1e7);
    const areaKm2E2 = Math.max(100, Math.round(layer.areaKm2 * 100));
    const curve = this.wasm.layerTargetQ8(areaKm2E2, layer.ldiTier);
    const minCreationPowQ8 = opts?.targetPowQ8Override ?? curve.target_q8;
    const vocabIdHex = this.wasm.blake3Hex(utf8ToHex(`geolattice:vocab:default:v1:${layer.name}`));

    // Block 1 fix: NEVER attach a dangling `parent_layer_id` unless parent was genuinely published on Freenet!
    const validParentLayerId =
      layer.parentFreenetContractId &&
      layer.parentLayerId &&
      /^[0-9a-f]{64}$/i.test(layer.parentLayerId)
        ? layer.parentLayerId
        : undefined;
    const validParentTips = validParentLayerId
      ? layer.parentSnapshotTips.filter((t) => /^[0-9a-f]{64}$/i.test(t))
      : [];

    const prep1 = this.wasm.prepareLayerGenesis({
      creatorPkHex,
      centerLatE7,
      centerLonE7,
      areaKm2E2,
      tier: layer.ldiTier,
      weightClass: layer.weightClass,
      vocabIdHex,
      pointPowFloorQ8: layer.pointPowFloorQ8,
      parentLayerIdHex: validParentLayerId,
      parentSnapshotTipsHex: validParentTips,
    });

    const effectiveGenesisPowQ8 = layer.ldiProtectedSlot
      ? Math.max(minCreationPowQ8, 22 * 256)
      : minCreationPowQ8;
    opts?.onProgress?.(
      layer.ldiProtectedSlot
        ? `Solving ${(effectiveGenesisPowQ8 / 256).toFixed(2)}-bit Protected Slot BLAKE3 genesis PoW…`
        : `Solving ${(effectiveGenesisPowQ8 / 256).toFixed(2)}-bit BLAKE3 genesis PoW…`
    );
    const powNonce = await solvePowAsync(
      this.wasm,
      prep1.pow_challenge_hex,
      effectiveGenesisPowQ8,
      (n) =>
        opts?.onProgress?.(
          `Solving ${(effectiveGenesisPowQ8 / 256).toFixed(2)}-bit PoW (${n.toLocaleString()} hashes)…`
        )
    );

    const prep2 = this.wasm.prepareLayerGenesis({
      creatorPkHex,
      centerLatE7,
      centerLonE7,
      areaKm2E2,
      tier: layer.ldiTier,
      weightClass: layer.weightClass,
      vocabIdHex,
      pointPowFloorQ8: layer.pointPowFloorQ8,
      parentLayerIdHex: validParentLayerId,
      parentSnapshotTipsHex: validParentTips,
      powNonce,
    });
    opts?.onProgress?.("Signing LayerGenesis inside user-delegate…");
    const sig = await this.signWithDelegate(prep2.signing_bytes_hex);

    const fin = this.wasm.finalizeLayerContract({
      creatorPkHex,
      centerLatE7,
      centerLonE7,
      areaKm2E2,
      tier: layer.ldiTier,
      weightClass: layer.weightClass,
      vocabIdHex,
      pointPowFloorQ8: layer.pointPowFloorQ8,
      minCreationPowQ8,
      parentLayerIdHex: validParentLayerId,
      parentSnapshotTipsHex: validParentTips,
      powNonce,
      creatorSigHex: sig.signatureHex,
    });

    // Block 2: sign initial OwnerCanary (seq=1) inside user-delegate so LayerContract starts with live liveness proof!
    const declaredTs = opts?.declaredTs ?? Math.floor(Date.now() / 1000);
    const cadenceDays = Math.max(1, Math.min(365, layer.ownerCanaryCadenceDays || 14));
    const anchor0Hex = this.wasm.blake3Hex(utf8ToHex(`canary:genesis:0:${fin.layer_id_hex}:${declaredTs}`));
    const anchor1Hex = this.wasm.blake3Hex(utf8ToHex(`canary:genesis:1:${fin.layer_id_hex}:${declaredTs}`));
    const canaryPrep = this.wasm.prepareOwnerCanary({
      layerIdHex: fin.layer_id_hex,
      ownerPkHex: creatorPkHex,
      seq: 1,
      declaredTs,
      cadenceDays,
      anchor0Hex,
      anchor1Hex,
    });
    opts?.onProgress?.("Signing initial OwnerCanary (seq=1) inside user-delegate…");
    const canarySig = await this.signWithDelegate(canaryPrep.signing_bytes_hex);
    const canaryFin = this.wasm.finalizeLayerCanaryUpdate({
      layerIdHex: fin.layer_id_hex,
      ownerPkHex: creatorPkHex,
      seq: 1,
      declaredTs,
      cadenceDays,
      anchor0Hex,
      anchor1Hex,
      sigHex: canarySig.signatureHex,
    });

    opts?.onProgress?.("Publishing LayerContract v0.2 + OwnerCanary seq=1 to Freenet (PUT + SUBSCRIBE)…");
    const put = this.wasm.freenetEncodePutContract({
      wasmHex: layerWasmHex,
      paramsHex: fin.params_hex,
      stateHex: canaryFin.state_hex,
      subscribe: true,
    });
    const resp = await this.sendFrameSerialized(
      put.frame_hex,
      (m) => this.isPutAck(m, put.contract_id),
      `put:layer:${put.contract_id.slice(0, 8)}`,
      30_000,
      put.contract_id,
      put.contract_id
    );
    return {
      contractId: String(resp.contract_id ?? put.contract_id),
      contractKeyHex: put.contract_key_hex,
      layerIdHex: fin.layer_id_hex,
      h3CellU64: fin.h3_cell_u64,
      creatorPkHex,
      creationPowBits: effectiveGenesisPowQ8 / 256,
      initialCanarySeq: 1,
      genesisCborHex: fin.genesis_cbor_hex,
    };
  }

  /** Block 2: Sign a fresh `SignedOwnerCanary` inside `user-delegate` and `UPDATE` the live `LayerContract v0.2`. */
  async publishOwnerCanaryUpdate(
    layer: CivicLayer,
    nextSeq: number,
    declaredTs: number
  ): Promise<{ canaryIdHex: string; seq: number; contractId: string }> {
    if (!this.delegateReady || !this.identityPublicKeyHex) {
      throw new Error("user-delegate not initialized");
    }
    if (!layer.freenetLayerContractId || !layer.freenetLayerKeyHex) {
      throw new Error("Layer is not published on Freenet yet");
    }
    const ownerPkHex = this.identityPublicKeyHex;
    const cadenceDays = Math.max(1, Math.min(365, layer.ownerCanaryCadenceDays || 14));
    const anchor0Hex = this.wasm.blake3Hex(utf8ToHex(`canary:anchor0:${layer.layerId}:${nextSeq}:${declaredTs}`));
    const anchor1Hex = this.wasm.blake3Hex(utf8ToHex(`canary:anchor1:${layer.layerId}:${nextSeq}:${declaredTs}`));
    const prep = this.wasm.prepareOwnerCanary({
      layerIdHex: layer.layerId,
      ownerPkHex,
      seq: nextSeq,
      declaredTs,
      cadenceDays,
      anchor0Hex,
      anchor1Hex,
    });
    const sig = await this.signWithDelegate(prep.signing_bytes_hex);
    const fin = this.wasm.finalizeLayerCanaryUpdate({
      layerIdHex: layer.layerId,
      ownerPkHex,
      seq: nextSeq,
      declaredTs,
      cadenceDays,
      anchor0Hex,
      anchor1Hex,
      sigHex: sig.signatureHex,
      successionSnapshotCborHex: layer.successionSnapshotCborHex,
    });
    const upd = this.wasm.freenetEncodeUpdateContract(layer.freenetLayerKeyHex, fin.state_hex);
    await this.sendFrameSerialized(
      upd.frame_hex,
      (m) => m.kind === "update_response" && m.contract_id === layer.freenetLayerContractId,
      `update:canary:${layer.freenetLayerContractId.slice(0, 8)}`
    );
    return {
      canaryIdHex: fin.canary_id_hex,
      seq: nextSeq,
      contractId: layer.freenetLayerContractId,
    };
  }

  /** Block 2: Sign a `ModFilterEvent` inside `user-delegate` and `PUT`/`UPDATE` `ModFilterContract v0.2` on Freenet. */
  async publishModFilterEvent(
    layer: CivicLayer,
    input: {
      rev: number;
      declaredTs: number;
      targetPointIdHex: string;
      targetMediaHashHex?: string;
      action: ModAction;
      reasonCode: number;
    }
  ): Promise<{ eventIdHex: string; modFilterContractId: string; modFilterKeyHex: string }> {
    if (!this.delegateReady || !this.identityPublicKeyHex) {
      throw new Error("user-delegate not initialized");
    }
    const authorityPkHex = this.identityPublicKeyHex;
    // Ensure targetPointIdHex is a valid 32-byte hash (hash short/demo IDs deterministically)
    const targetPidHex = /^[0-9a-f]{64}$/i.test(input.targetPointIdHex)
      ? input.targetPointIdHex.toLowerCase()
      : this.wasm.blake3Hex(utf8ToHex(input.targetPointIdHex));
    const mediaHashHex =
      input.targetMediaHashHex && /^[0-9a-f]{64}$/i.test(input.targetMediaHashHex)
        ? input.targetMediaHashHex.toLowerCase()
        : input.action === "PermanentIllegalMedia"
          ? this.wasm.blake3Hex(utf8ToHex(input.targetMediaHashHex || targetPidHex))
          : undefined;

    const prep = this.wasm.prepareModFilterEvent({
      layerIdHex: layer.layerId,
      authorityPkHex,
      rev: input.rev,
      declaredTs: input.declaredTs,
      targetPointIdHex: targetPidHex,
      targetMediaHashHex: mediaHashHex,
      action: input.action,
      reasonCode: input.reasonCode,
    });
    const sig = await this.signWithDelegate(prep.signing_bytes_hex);
    const fin = this.wasm.finalizeModFilterContract({
      layerIdHex: layer.layerId,
      authorityPkHex,
      rev: input.rev,
      declaredTs: input.declaredTs,
      targetPointIdHex: targetPidHex,
      targetMediaHashHex: mediaHashHex,
      action: input.action,
      reasonCode: input.reasonCode,
      sigHex: sig.signatureHex,
    });

    if (layer.freenetModFilterContractId && layer.freenetModFilterKeyHex) {
      try {
        const upd = this.wasm.freenetEncodeUpdateContract(
          layer.freenetModFilterKeyHex,
          fin.state_delta_hex
        );
        await this.sendFrameSerialized(
          upd.frame_hex,
          (m) => m.kind === "update_response" && m.contract_id === layer.freenetModFilterContractId,
          `update:mod-filter:${layer.freenetModFilterContractId.slice(0, 8)}`
        );
        return {
          eventIdHex: fin.event_id_hex,
          modFilterContractId: layer.freenetModFilterContractId,
          modFilterKeyHex: layer.freenetModFilterKeyHex,
        };
      } catch {
        // fallback to PUT (creates or CRDT-merges)
      }
    }

    const modWasmHex = await this.fetchVerifiedContractWasmHex("mod-filter");
    const put = this.wasm.freenetEncodePutContract({
      wasmHex: modWasmHex,
      paramsHex: fin.params_hex,
      stateHex: fin.state_delta_hex,
      subscribe: true,
    });
    const resp = await this.sendFrameSerialized(
      put.frame_hex,
      (m) => this.isPutAck(m, put.contract_id),
      `put:mod-filter:${put.contract_id.slice(0, 8)}`
    );
    return {
      eventIdHex: fin.event_id_hex,
      modFilterContractId: String(resp.contract_id ?? put.contract_id),
      modFilterKeyHex: put.contract_key_hex,
    };
  }

  /**
   * Publish a delegate-signed `OverlayActionKind::ModNote` to `ModFilterContract v0.2`
   * (used both for on-chain layer title/description `LAYER_META:{...}` and live ModNotes!).
   */
  async publishModNoteOverlay(
    layer: CivicLayer,
    targetPointIdHex: string,
    note: string,
    declaredTs: number
  ): Promise<{ actionIdHex: string; modFilterContractId: string; modFilterKeyHex: string }> {
    if (!this.delegateReady || !this.identityPublicKeyHex) {
      throw new Error("user-delegate not initialized");
    }
    const actorPkHex = this.identityPublicKeyHex;
    const authorityPkHex = actorPkHex;
    const targetPidHex = /^[0-9a-f]{64}$/i.test(targetPointIdHex)
      ? targetPointIdHex.toLowerCase()
      : this.wasm.blake3Hex(utf8ToHex(targetPointIdHex));
    const trimmedNote = note.trim().slice(0, 390);
    if (!trimmedNote) throw new Error("ModNote cannot be empty");

    const prep = this.wasm.prepareModNoteAction({
      layerIdHex: layer.layerId,
      targetPointIdHex: targetPidHex,
      note: trimmedNote,
      declaredTs,
      actorPkHex,
    });
    const sig = await this.signWithDelegate(prep.signing_bytes_hex);
    const fin = this.wasm.finalizeModFilterOverlayAction({
      layerIdHex: layer.layerId,
      authorityPkHex,
      targetPointIdHex: targetPidHex,
      note: trimmedNote,
      declaredTs,
      actorPkHex,
      sigHex: sig.signatureHex,
    });

    if (
      layer.freenetModFilterContractId &&
      layer.freenetModFilterKeyHex &&
      layer.ownerPk === actorPkHex
    ) {
      try {
        const upd = this.wasm.freenetEncodeUpdateContract(
          layer.freenetModFilterKeyHex,
          fin.state_delta_hex
        );
        await this.sendFrameSerialized(
          upd.frame_hex,
          (m) => m.kind === "update_response" && m.contract_id === layer.freenetModFilterContractId,
          `update:mod-note:${layer.freenetModFilterContractId.slice(0, 8)}`
        );
        return {
          actionIdHex: fin.action_id_hex,
          modFilterContractId: layer.freenetModFilterContractId,
          modFilterKeyHex: layer.freenetModFilterKeyHex,
        };
      } catch {
        // fallback to PUT
      }
    }

    const modWasmHex = await this.fetchVerifiedContractWasmHex("mod-filter");
    const put = this.wasm.freenetEncodePutContract({
      wasmHex: modWasmHex,
      paramsHex: fin.params_hex,
      stateHex: fin.state_delta_hex,
      subscribe: true,
    });
    const resp = await this.sendFrameSerialized(
      put.frame_hex,
      (m) => this.isPutAck(m, put.contract_id),
      `put:mod-note:${put.contract_id.slice(0, 8)}`
    );
    return {
      actionIdHex: fin.action_id_hex,
      modFilterContractId: String(resp.contract_id ?? put.contract_id),
      modFilterKeyHex: put.contract_key_hex,
    };
  }

  /**
   * Deterministically discover & fetch the Layer Owner's `ModFilterContract v0.2`
   * (gives third-party readers both the real human-readable layer title/description AND Hide/Unhide events!).
   */
  async discoverOwnerModFilter(
    layer: CivicLayer,
    timeoutMs = 3_500
  ): Promise<{
    contractId: string;
    keyHex: string;
    events: Array<{
      rev: number;
      declared_ts: number;
      action: ModAction;
      target_point_id: string;
      target_media_hash?: string | null;
      reason_code: number;
    }>;
    permanentIllegalHashes: string[];
    overlayNotes: Array<{
      target_point_id: string;
      note: string;
      actor_pk_hex: string;
      declared_ts: number;
    }>;
    overlayRedactions: Array<{
      target_point_id: string;
      phrases: string[];
      actor_pk_hex: string;
      declared_ts: number;
    }>;
    layerMeta: {
      name: string;
      description: string;
      packCid?: string;
      packName?: string;
      contentRating?: "General" | "Spicy" | "NSFW";
    } | null;
  }> {
    await this.connect();
    const ownerCandidates = Array.from(
      new Set([layer.ownerPk, layer.genesisOwnerPk].filter((v): v is string => Boolean(v && v.length === 64)))
    );
    let derived: { contract_id: string; contract_key_hex: string } | null = null;
    let resp: Record<string, unknown> | null = null;
    let matchedOwnerPk = layer.ownerPk;
    let lastErr: Error | null = null;
    for (const candidateOwner of ownerCandidates) {
      try {
        const d = this.wasm.deriveModFilterContract({
          codeHashHex: EXPECTED_CONTRACT_HASHES["mod-filter"],
          layerIdHex: layer.layerId,
          authorityPkHex: candidateOwner,
        });
        const req = this.wasm.freenetEncodeGetContract(d.contract_id, true);
        const r = await this.sendFrameSerialized(
          req.frame_hex,
          (m) => m.kind === "get_response" && m.contract_id === d.contract_id,
          `get:mod-filter:${d.contract_id.slice(0, 8)}`,
          timeoutMs,
          d.contract_id,
          d.contract_id
        );
        derived = d;
        resp = r;
        matchedOwnerPk = candidateOwner;
        break;
      } catch (err) {
        lastErr = err as Error;
      }
    }
    if (!derived || !resp) {
      throw lastErr ?? new Error("ModFilterContract not found");
    }
    const dec = this.wasm.decodeModFilterState(String(resp.state_hex ?? ""));
    const overlayNotes = dec.overlay_notes ?? [];
    const overlayRedactions = dec.overlay_redactions ?? [];
    let layerMeta: {
      name: string;
      description: string;
      packCid?: string;
      packName?: string;
      contentRating?: "General" | "Spicy" | "NSFW";
    } | null = null;
    let bestTs = -1;
    for (const n of overlayNotes) {
      if (
        n.target_point_id === layer.layerId &&
        (n.actor_pk_hex === matchedOwnerPk || n.actor_pk_hex === layer.ownerPk || n.actor_pk_hex === layer.genesisOwnerPk) &&
        n.note.startsWith("LAYER_META:") &&
        n.declared_ts >= bestTs
      ) {
        try {
          const parsed = JSON.parse(n.note.slice("LAYER_META:".length)) as {
            n?: string;
            d?: string;
            p?: string;
            pn?: string;
            r?: string;
          };
          if (typeof parsed.n === "string" && parsed.n.trim().length > 0) {
            bestTs = n.declared_ts;
            const rating =
              parsed.r === "Spicy" || parsed.r === "NSFW" ? parsed.r : "General";
            layerMeta = {
              name: parsed.n.trim(),
              description: typeof parsed.d === "string" ? parsed.d.trim() : "",
              packCid: typeof parsed.p === "string" && parsed.p.trim().length > 8 ? parsed.p.trim() : undefined,
              packName: typeof parsed.pn === "string" && parsed.pn.trim().length > 0 ? parsed.pn.trim() : undefined,
              contentRating: rating,
            };
          }
        } catch {
          // ignore malformed meta note
        }
      }
    }
    return {
      contractId: derived.contract_id,
      keyHex: derived.contract_key_hex,
      events: dec.events,
      permanentIllegalHashes: dec.permanent_illegal_hashes,
      overlayNotes: overlayNotes.filter(
        (n) => !(n.target_point_id === layer.layerId && n.note.startsWith("LAYER_META:"))
      ),
      overlayRedactions,
      layerMeta,
    };
  }

  /** Publish a delegate-signed `OverlayActionKind::RedactPoint` into `ModFilterContract v0.2`. */
  async publishRedactPointOverlay(
    layer: CivicLayer,
    targetPointIdHex: string,
    phrases: string[],
    declaredTs: number
  ): Promise<{ actionIdHex: string; modFilterContractId: string; modFilterKeyHex: string }> {
    if (!this.delegateReady || !this.identityPublicKeyHex) {
      throw new Error("user-delegate not initialized");
    }
    const actorPkHex = this.identityPublicKeyHex;
    const targetPidHex = /^[0-9a-f]{64}$/i.test(targetPointIdHex)
      ? targetPointIdHex.toLowerCase()
      : this.wasm.blake3Hex(utf8ToHex(targetPointIdHex));
    const cleanPhrases = phrases.map((p) => p.trim()).filter((p) => p.length > 0 && p.length <= 160);
    if (cleanPhrases.length === 0) throw new Error("At least one non-empty phrase is required");

    const prep = this.wasm.prepareRedactAction({
      layerIdHex: layer.layerId,
      targetPointIdHex: targetPidHex,
      phrases: cleanPhrases,
      declaredTs,
      actorPkHex,
    });
    const sig = await this.signWithDelegate(prep.signing_bytes_hex);
    const fin = this.wasm.finalizeModFilterRedactAction({
      layerIdHex: layer.layerId,
      authorityPkHex: actorPkHex,
      targetPointIdHex: targetPidHex,
      phrases: cleanPhrases,
      declaredTs,
      actorPkHex,
      sigHex: sig.signatureHex,
    });

    if (
      layer.freenetModFilterContractId &&
      layer.freenetModFilterKeyHex &&
      layer.ownerPk === actorPkHex
    ) {
      try {
        const upd = this.wasm.freenetEncodeUpdateContract(
          layer.freenetModFilterKeyHex,
          fin.state_delta_hex
        );
        await this.sendFrameSerialized(
          upd.frame_hex,
          (m) => m.kind === "update_response" && m.contract_id === layer.freenetModFilterContractId,
          `update:redact:${layer.freenetModFilterContractId.slice(0, 8)}`
        );
        return {
          actionIdHex: fin.action_id_hex,
          modFilterContractId: layer.freenetModFilterContractId,
          modFilterKeyHex: layer.freenetModFilterKeyHex,
        };
      } catch {
        // fallback to PUT
      }
    }

    const modWasmHex = await this.fetchVerifiedContractWasmHex("mod-filter");
    const put = this.wasm.freenetEncodePutContract({
      wasmHex: modWasmHex,
      paramsHex: fin.params_hex,
      stateHex: fin.state_delta_hex,
      subscribe: true,
    });
    const resp = await this.sendFrameSerialized(
      put.frame_hex,
      (m) => this.isPutAck(m, put.contract_id),
      `put:redact:${put.contract_id.slice(0, 8)}`
    );
    return {
      actionIdHex: fin.action_id_hex,
      modFilterContractId: String(resp.contract_id ?? put.contract_id),
      modFilterKeyHex: put.contract_key_hex,
    };
  }

  /** Sign a `PresidioEpochAdvance` inside `user-delegate` and publish via `UPDATE` to `LayerContract v0.2`! */
  async publishPresidioEpochAdvance(
    layer: CivicLayer,
    nextEpoch: number
  ): Promise<{ advanceIdHex: string; presidioEpoch: number; contractId: string }> {
    if (!this.delegateReady || !this.identityPublicKeyHex) {
      throw new Error("user-delegate not initialized");
    }
    if (!layer.freenetLayerContractId || !layer.freenetLayerKeyHex) {
      throw new Error("Layer is not published on Freenet yet");
    }
    const signerPkHex = this.identityPublicKeyHex;
    const prep = this.wasm.preparePresidioAdvance({
      layerIdHex: layer.layerId,
      presidioEpoch: nextEpoch,
      signerPkHex,
    });
    const sig = await this.signWithDelegate(prep.signing_bytes_hex);
    const fin = this.wasm.finalizeLayerPresidioAdvance({
      layerIdHex: layer.layerId,
      presidioEpoch: nextEpoch,
      signerPkHex,
      sigHex: sig.signatureHex,
      successionSnapshotCborHex: layer.successionSnapshotCborHex,
    });
    const upd = this.wasm.freenetEncodeUpdateContract(layer.freenetLayerKeyHex, fin.state_hex);
    await this.sendFrameSerialized(
      upd.frame_hex,
      (m) => m.kind === "update_response" && m.contract_id === layer.freenetLayerContractId,
      `update:presidio:${layer.freenetLayerContractId.slice(0, 8)}`
    );
    return {
      advanceIdHex: fin.advance_id_hex,
      presidioEpoch: nextEpoch,
      contractId: layer.freenetLayerContractId,
    };
  }

  /** Publish a delegate-signed + PoW `SignalRecord` (`Report` / `Countersign` / `Dispute`) to `SignalContract`. */
  async publishSignalRecord(
    layer: CivicLayer,
    input: {
      kind: "Report" | "Countersign" | "Dispute";
      targetIdHex: string;
      reasonCode: number;
      seq: number;
      declaredDay: number;
    },
    onProgress?: (checked: number) => void
  ): Promise<{ signalIdHex: string; signalContractId: string; signalKeyHex: string; powNonce: number }> {
    if (!this.delegateReady || !this.identityPublicKeyHex) {
      throw new Error("user-delegate not initialized");
    }
    const authorPkHex = this.identityPublicKeyHex;
    const targetIdHex = /^[0-9a-f]{64}$/i.test(input.targetIdHex)
      ? input.targetIdHex.toLowerCase()
      : this.wasm.blake3Hex(utf8ToHex(input.targetIdHex));

    const prep1 = this.wasm.prepareSignalRecord({
      layerIdHex: layer.layerId,
      kind: input.kind,
      targetIdHex,
      authorPkHex,
      seq: input.seq,
      declaredDay: input.declaredDay,
      reasonCode: input.reasonCode,
    });
    const powNonce = await solvePowAsync(
      this.wasm,
      prep1.pow_challenge_hex,
      prep1.min_pow_q8,
      onProgress
    );
    const prep2 = this.wasm.prepareSignalRecord({
      layerIdHex: layer.layerId,
      kind: input.kind,
      targetIdHex,
      authorPkHex,
      seq: input.seq,
      declaredDay: input.declaredDay,
      reasonCode: input.reasonCode,
      powNonce,
    });
    const sig = await this.signWithDelegate(prep2.signing_bytes_hex);
    const fin = this.wasm.finalizeSignalRecord({
      layerIdHex: layer.layerId,
      kind: input.kind,
      targetIdHex,
      authorPkHex,
      seq: input.seq,
      declaredDay: input.declaredDay,
      reasonCode: input.reasonCode,
      powNonce,
      sigHex: sig.signatureHex,
    });

    const derived = this.wasm.deriveSignalContract({
      codeHashHex: EXPECTED_CONTRACT_HASHES["signal"],
      layerIdHex: layer.layerId,
    });

    if (layer.freenetSignalContractId && layer.freenetSignalKeyHex) {
      try {
        const upd = this.wasm.freenetEncodeUpdateContract(
          layer.freenetSignalKeyHex,
          fin.state_delta_hex
        );
        await this.sendFrameSerialized(
          upd.frame_hex,
          (m) => m.kind === "update_response" && m.contract_id === layer.freenetSignalContractId,
          `update:signal:${derived.contract_id.slice(0, 8)}`
        );
        return {
          signalIdHex: fin.signal_id_hex,
          signalContractId: derived.contract_id,
          signalKeyHex: derived.contract_key_hex,
          powNonce,
        };
      } catch {
        // fallback to PUT
      }
    }

    const signalWasmHex = await this.fetchVerifiedContractWasmHex("signal");
    const put = this.wasm.freenetEncodePutContract({
      wasmHex: signalWasmHex,
      paramsHex: fin.params_hex,
      stateHex: fin.state_delta_hex,
      subscribe: true,
    });
    const resp = await this.sendFrameSerialized(
      put.frame_hex,
      (m) => this.isPutAck(m, put.contract_id),
      `put:signal:${put.contract_id.slice(0, 8)}`,
      30_000,
      put.contract_id,
      put.contract_id
    );
    return {
      signalIdHex: fin.signal_id_hex,
      signalContractId: String(resp.contract_id ?? put.contract_id),
      signalKeyHex: put.contract_key_hex,
      powNonce,
    };
  }

  /** Deterministically discover & fetch a layer's public `SignalContract` (`Report` / `Countersign` / `Dispute` / `AbandonAck`). */
  async discoverLayerSignals(layer: CivicLayer): Promise<{
    contractId: string;
    keyHex: string;
    reports: Array<{
      signal_id_hex: string;
      target_id_hex: string;
      author_pk_hex: string;
      reason_code: number;
      declared_day: number;
      seq: number;
    }>;
    countersignCounts: Record<string, number>;
    disputeCounts: Record<string, number>;
    successions: SuccessionProposalItem[];
  }> {
    await this.connect();
    const derived = this.wasm.deriveSignalContract({
      codeHashHex: EXPECTED_CONTRACT_HASHES["signal"],
      layerIdHex: layer.layerId,
    });
    const req = this.wasm.freenetEncodeGetContract(derived.contract_id, true);
    const resp = await this.sendFrameSerialized(
      req.frame_hex,
      (m) => m.kind === "get_response" && m.contract_id === derived.contract_id,
      `get:signal:${derived.contract_id.slice(0, 8)}`,
      3_000,
      derived.contract_id,
      derived.contract_id
    );
    const dec = this.wasm.decodeSignalState(String(resp.state_hex ?? ""));
    const successions: SuccessionProposalItem[] = (dec.successions ?? []).map((s) => ({
      claimId: s.claim_id_hex,
      candidatePk: s.candidate_pk_hex,
      depth: s.depth,
      ackCount: s.ack_count,
      ackPks: s.ack_pks,
      maxDeclaredDay: s.max_declared_day,
      source: "signal",
    }));
    return {
      contractId: derived.contract_id,
      keyHex: derived.contract_key_hex,
      reports: dec.reports,
      countersignCounts: dec.countersign_counts,
      disputeCounts: dec.dispute_counts,
      successions,
    };
  }

  /**
   * Propose or co-sign a live Succession `AbandonAck` on the layer's deterministic `SignalContract`
   * (`SignalKind::AbandonAck`, 12-bit PoW + Ed25519 signature, targeting canonical `claim_id`).
   */
  async publishSuccessionAck(
    layer: CivicLayer,
    input: {
      claimIdHex?: string;
      candidatePkHex: string;
      depth: number;
      seq: number;
      declaredDay: number;
    },
    onProgress?: (checked: number) => void
  ): Promise<{
    signalIdHex: string;
    claimIdHex: string;
    candidatePkHex: string;
    depth: number;
    ackerPkHex: string;
    signalContractId: string;
    signalKeyHex: string;
    powNonce: number;
  }> {
    if (!this.delegateReady || !this.identityPublicKeyHex) {
      throw new Error("user-delegate not initialized");
    }
    const ackerPkHex = this.identityPublicKeyHex;
    const candidatePkHex = input.candidatePkHex.trim().toLowerCase();
    const claimIdHex =
      input.claimIdHex && /^[0-9a-f]{64}$/i.test(input.claimIdHex)
        ? input.claimIdHex.toLowerCase()
        : this.wasm.computeSuccessionClaimId({
            layerIdHex: layer.layerId,
            depth: input.depth,
            prevOwnerPkHex: layer.ownerPk,
            lastCanarySeq: Math.max(1, layer.ownerCanarySeq ?? 1),
            lastCanaryTs: Math.max(0, Math.floor(layer.ownerCanaryTs || 0)),
            candidatePkHex,
          }).claim_id_hex;

    const prep1 = this.wasm.prepareSuccessionAck({
      layerIdHex: layer.layerId,
      claimIdHex,
      candidatePkHex,
      depth: input.depth,
      ackerPkHex,
      seq: input.seq,
      declaredDay: input.declaredDay,
    });
    const powNonce = await solvePowAsync(
      this.wasm,
      prep1.pow_challenge_hex,
      prep1.min_pow_q8,
      onProgress
    );
    const prep2 = this.wasm.prepareSuccessionAck({
      layerIdHex: layer.layerId,
      claimIdHex,
      candidatePkHex,
      depth: input.depth,
      ackerPkHex,
      seq: input.seq,
      declaredDay: input.declaredDay,
      powNonce,
    });
    const sig = await this.signWithDelegate(prep2.signing_bytes_hex);
    const fin = this.wasm.finalizeSuccessionAck({
      layerIdHex: layer.layerId,
      claimIdHex,
      candidatePkHex,
      depth: input.depth,
      ackerPkHex,
      seq: input.seq,
      declaredDay: input.declaredDay,
      powNonce,
      sigHex: sig.signatureHex,
    });

    const signalWasmHex = await this.fetchVerifiedContractWasmHex("signal");
    const derived = this.wasm.deriveSignalContract({
      signalWasmHex,
      layerIdHex: layer.layerId,
    });

    if (layer.freenetSignalContractId && layer.freenetSignalKeyHex) {
      try {
        const upd = this.wasm.freenetEncodeUpdateContract(
          layer.freenetSignalKeyHex,
          fin.state_delta_hex
        );
        await this.sendFrameSerialized(
          upd.frame_hex,
          (m) => m.kind === "update_response" && m.contract_id === layer.freenetSignalContractId,
          `update:succession-ack:${derived.contract_id.slice(0, 8)}`
        );
        return {
          signalIdHex: fin.signal_id_hex,
          claimIdHex: fin.claim_id_hex,
          candidatePkHex,
          depth: input.depth,
          ackerPkHex,
          signalContractId: derived.contract_id,
          signalKeyHex: derived.contract_key_hex,
          powNonce,
        };
      } catch {
        // fallback to PUT (creates or CRDT-merges)
      }
    }

    const put = this.wasm.freenetEncodePutContract({
      wasmHex: signalWasmHex,
      paramsHex: fin.params_hex,
      stateHex: fin.state_delta_hex,
      subscribe: true,
    });
    const resp = await this.sendFrameSerialized(
      put.frame_hex,
      (m) => this.isPutAck(m, put.contract_id),
      `put:succession-ack:${put.contract_id.slice(0, 8)}`
    );
    return {
      signalIdHex: fin.signal_id_hex,
      claimIdHex: fin.claim_id_hex,
      candidatePkHex,
      depth: input.depth,
      ackerPkHex,
      signalContractId: String(resp.contract_id ?? put.contract_id),
      signalKeyHex: put.contract_key_hex,
      powNonce,
    };
  }

  /** Phase 2 Succession: Sign a contributor `WeightedAck` inside `user-delegate` backed by >= 4 real PointHeaders across >= 2 UTC days. */
  async signWeightedAckForSuccession(
    layer: CivicLayer,
    input: {
      claimIdHex: string;
      observedCanarySeq: number;
      lastCanaryTs: number;
      evidenceHeadersCborHex: string[];
      declaredDay: number;
    }
  ): Promise<{
    ackCborHex: string;
    ackerPkHex: string;
    claimIdHex: string;
    baseWeight: number;
    headerCount: number;
    distinctDays: number;
  }> {
    if (!this.delegateReady || !this.identityPublicKeyHex) {
      throw new Error("user-delegate not initialized");
    }
    const ackerPkHex = this.identityPublicKeyHex;
    const minPointPowQ8 = layer.genesisPointPowFloorQ8 ?? layer.pointPowFloorQ8;
    const prep = this.wasm.prepareWeightedAck({
      claimIdHex: input.claimIdHex,
      layerIdHex: layer.layerId,
      observedCanarySeq: input.observedCanarySeq,
      lastCanaryTs: input.lastCanaryTs,
      ackerPkHex,
      evidenceHeadersCborHex: input.evidenceHeadersCborHex,
      declaredDay: input.declaredDay,
      minPointPowQ8,
    });
    const sig = await this.signWithDelegate(prep.signing_bytes_hex);
    const assembled = this.wasm.assembleWeightedAck({
      claimIdHex: input.claimIdHex,
      layerIdHex: layer.layerId,
      observedCanarySeq: input.observedCanarySeq,
      lastCanaryTs: input.lastCanaryTs,
      ackerPkHex,
      evidenceHeadersCborHex: prep.selected_headers_cbor_hex,
      declaredDay: input.declaredDay,
      minPointPowQ8,
      sigHex: sig.signatureHex,
    });
    return {
      ackCborHex: assembled.ack_cbor_hex,
      ackerPkHex: assembled.acker_pk_hex,
      claimIdHex: assembled.claim_id_hex,
      baseWeight: assembled.base_weight,
      headerCount: prep.header_count,
      distinctDays: prep.distinct_days,
    };
  }

  /** Phase 2 Succession: Assemble & submit a verified full-quorum `SuccessionSnapshot` via `UPDATE` to `LayerContract v0.2`! */
  async publishSuccessionSnapshotUpdate(
    layer: CivicLayer,
    input: {
      depth: number;
      newOwnerPkHex: string;
      lastCanarySeq: number;
      lastCanaryTs: number;
      weightedAcksCborHex: string[];
      qSuccessionMin?: number;
    }
  ): Promise<{
    claimIdHex: string;
    totalWeight: number;
    qSuccessionMin: number;
    ackCount: number;
    contractId: string;
    snapshotCborHex: string;
  }> {
    if (!layer.freenetLayerContractId || !layer.freenetLayerKeyHex) {
      throw new Error("Layer is not published on Freenet yet");
    }
    const minPointPowQ8 = layer.genesisPointPowFloorQ8 ?? layer.pointPowFloorQ8;
    const qSuccessionMin = input.qSuccessionMin ?? 32;
    const snap = this.wasm.assembleSuccessionSnapshot({
      layerIdHex: layer.layerId,
      depth: input.depth,
      prevOwnerPkHex: layer.ownerPk,
      lastCanarySeq: input.lastCanarySeq,
      lastCanaryTs: input.lastCanaryTs,
      newOwnerPkHex: input.newOwnerPkHex,
      weightedAcksCborHex: input.weightedAcksCborHex,
      minPointPowQ8,
      qSuccessionMin,
    });
    if (!snap.quorum_met || !snap.state_hex) {
      throw new Error(
        `Normative quorum not reached yet: total_weight=${snap.total_weight} / ${snap.q_succession_min} across ${snap.ack_count} WeightedAck(s). Collect more contributor WeightedAcks first.`
      );
    }
    const upd = this.wasm.freenetEncodeUpdateContract(layer.freenetLayerKeyHex, snap.state_hex);
    await this.sendFrameSerialized(
      upd.frame_hex,
      (m) => m.kind === "update_response" && m.contract_id === layer.freenetLayerContractId,
      `update:succession:${layer.freenetLayerContractId.slice(0, 8)}`
    );
    return {
      claimIdHex: snap.claim_id_hex,
      totalWeight: snap.total_weight,
      qSuccessionMin: snap.q_succession_min,
      ackCount: snap.ack_count,
      contractId: layer.freenetLayerContractId,
      snapshotCborHex: snap.snapshot_cbor_hex,
    };
  }

  /**
   * Publish a signed + 12-bit PoW `ForkNotice` to the parent layer's deterministic `JoinContract`
   * so all users inspecting the parent layer discover the Hard Fork on Freenet!
   */
  async publishForkNotice(
    parentLayerIdHex: string,
    forkGenesisCborHex: string,
    forkGenesisTs: number,
    opts?: {
      declaredDay?: number;
      existingJoinContractId?: string;
      existingJoinKeyHex?: string;
      onProgress?: (checked: number) => void;
    }
  ): Promise<{
    noticeIdHex: string;
    joinIdHex: string;
    joinContractId: string;
    joinKeyHex: string;
    forkLayerIdHex: string;
    signerPkHex: string;
    declaredDay: number;
    powNonce: number;
  }> {
    if (!this.delegateReady || !this.identityPublicKeyHex) {
      throw new Error("user-delegate not initialized");
    }
    const derived = this.wasm.deriveJoinContract({
      codeHashHex: EXPECTED_CONTRACT_HASHES["join"],
      parentLayerIdHex,
    });
    const joinWasmHex = await this.fetchVerifiedContractWasmHex("join");
    const prep1 = this.wasm.prepareForkNotice({
      parentLayerIdHex,
      forkGenesisCborHex,
      forkGenesisTs,
      declaredDay: opts?.declaredDay,
    });
    const powNonce = await solvePowAsync(
      this.wasm,
      prep1.pow_challenge_hex,
      prep1.min_pow_q8,
      opts?.onProgress
    );
    const prep2 = this.wasm.prepareForkNotice({
      parentLayerIdHex,
      forkGenesisCborHex,
      forkGenesisTs,
      declaredDay: prep1.declared_day,
      powNonce,
    });
    const sig = await this.signWithDelegate(prep2.signing_bytes_hex);
    const fin = this.wasm.finalizeJoinForkNotice({
      parentLayerIdHex,
      forkGenesisCborHex,
      forkGenesisTs,
      declaredDay: prep1.declared_day,
      powNonce,
      sigHex: sig.signatureHex,
    });

    if (opts?.existingJoinContractId && opts?.existingJoinKeyHex) {
      try {
        const upd = this.wasm.freenetEncodeUpdateContract(
          opts.existingJoinKeyHex,
          fin.state_delta_hex
        );
        await this.sendFrameSerialized(
          upd.frame_hex,
          (m) => m.kind === "update_response" && m.contract_id === opts.existingJoinContractId,
          `update:join-fork:${derived.contract_id.slice(0, 8)}`
        );
        return {
          noticeIdHex: fin.notice_id_hex,
          joinIdHex: fin.join_id_hex,
          joinContractId: derived.contract_id,
          joinKeyHex: derived.contract_key_hex,
          forkLayerIdHex: fin.fork_layer_id_hex,
          signerPkHex: prep2.signer_pk_hex,
          declaredDay: prep1.declared_day,
          powNonce,
        };
      } catch {
        // fallback to PUT
      }
    }

    const put = this.wasm.freenetEncodePutContract({
      wasmHex: joinWasmHex,
      paramsHex: fin.params_hex,
      stateHex: fin.state_delta_hex,
      subscribe: true,
    });
    const resp = await this.sendFrameSerialized(
      put.frame_hex,
      (m) => this.isPutAck(m, put.contract_id),
      `put:join-fork:${put.contract_id.slice(0, 8)}`
    );
    return {
      noticeIdHex: fin.notice_id_hex,
      joinIdHex: fin.join_id_hex,
      joinContractId: String(resp.contract_id ?? put.contract_id),
      joinKeyHex: put.contract_key_hex,
      forkLayerIdHex: fin.fork_layer_id_hex,
      signerPkHex: prep2.signer_pk_hex,
      declaredDay: prep1.declared_day,
      powNonce,
    };
  }

  /** Deterministically discover live `ForkNotice`s targeting `layer` from its `JoinContract`! */
  async discoverForkNotices(layer: CivicLayer): Promise<{
    joinContractId: string;
    joinKeyHex: string;
    forkNotices: ForkNoticeItem[];
    memberCount: number;
  }> {
    await this.connect();
    const derived = this.wasm.deriveJoinContract({
      codeHashHex: EXPECTED_CONTRACT_HASHES["join"],
      parentLayerIdHex: layer.layerId,
    });
    const req = this.wasm.freenetEncodeGetContract(derived.contract_id, true);
    const resp = await this.sendFrameSerialized(
      req.frame_hex,
      (m) => m.kind === "get_response" && m.contract_id === derived.contract_id,
      `get:join:${derived.contract_id.slice(0, 8)}`,
      1_800,
      derived.contract_id,
      derived.contract_id
    );
    const dec = this.wasm.decodeJoinState(
      String(resp.state_hex ?? ""),
      undefined,
      EXPECTED_CONTRACT_HASHES["layer"]
    );
    const forkNotices: ForkNoticeItem[] = dec.fork_notices.map((n) => ({
      noticeId: n.notice_id_hex,
      parentLayerId: n.parent_layer_id_hex,
      forkLayerId: n.fork_layer_id_hex,
      signerPk: n.signer_pk_hex,
      forkGenesisTs: n.fork_genesis_ts,
      declaredDay: n.declared_day,
      parentSnapshotTips: n.parent_snapshot_tips_hex,
      hasQuorumFallback: n.has_quorum_fallback,
      tier: n.tier,
      areaKm2: n.area_km2,
      centerLat: n.center_lat,
      centerLon: n.center_lon,
      forkGenesisCborHex: n.fork_genesis_cbor_hex,
      forkLayerContractId: n.fork_layer_contract_id ?? undefined,
      forkLayerContractKeyHex: n.fork_layer_contract_key_hex ?? undefined,
    }));
    return {
      joinContractId: derived.contract_id,
      joinKeyHex: derived.contract_key_hex,
      forkNotices,
      memberCount: dec.member_count,
    };
  }

  /** Sign a `RaidPowEpoch` inside `user-delegate` and publish it via `UPDATE` to `LayerContract v0.2`! */
  async publishRaidPowEpochUpdate(
    layer: CivicLayer,
    nextEpoch: number,
    elevatedPointPowQ8: number
  ): Promise<{ epochIdHex: string; powEpoch: number; elevatedPointPowQ8: number; contractId: string }> {
    if (!this.delegateReady || !this.identityPublicKeyHex) {
      throw new Error("user-delegate not initialized");
    }
    if (!layer.freenetLayerContractId || !layer.freenetLayerKeyHex) {
      throw new Error("Layer is not published on Freenet yet");
    }
    const ownerPkHex = this.identityPublicKeyHex;
    const minFloorQ8 = layer.genesisPointPowFloorQ8 ?? Math.min(layer.pointPowFloorQ8, elevatedPointPowQ8);
    const powEpochNonceHex = random32BytesHex().slice(0, 32); // 16 random bytes
    const prep = this.wasm.prepareRaidPowEpoch({
      layerIdHex: layer.layerId,
      powEpoch: nextEpoch,
      powEpochNonceHex,
      elevatedPointPowQ8,
      ownerPkHex,
    });
    const sig = await this.signWithDelegate(prep.signing_bytes_hex);
    const fin = this.wasm.finalizeLayerRaidUpdate({
      layerIdHex: layer.layerId,
      powEpoch: nextEpoch,
      powEpochNonceHex,
      elevatedPointPowQ8,
      minFloorQ8,
      ownerPkHex,
      sigHex: sig.signatureHex,
      successionSnapshotCborHex: layer.successionSnapshotCborHex,
    });
    const upd = this.wasm.freenetEncodeUpdateContract(layer.freenetLayerKeyHex, fin.state_hex);
    await this.sendFrameSerialized(
      upd.frame_hex,
      (m) => m.kind === "update_response" && m.contract_id === layer.freenetLayerContractId,
      `update:raid:${layer.freenetLayerContractId.slice(0, 8)}`
    );
    return {
      epochIdHex: fin.epoch_id_hex,
      powEpoch: nextEpoch,
      elevatedPointPowQ8,
      contractId: layer.freenetLayerContractId,
    };
  }

  /** Block 3: Upload a media blob (photo/image <= 512 KiB) as a real `MediaChunkContract v0.2` on Freenet. */
  async publishMediaChunk(
    layer: CivicLayer,
    bytes: Uint8Array,
    mimeType: string
  ): Promise<{
    blobHashHex: string;
    sizeBytes: number;
    mimeId: number;
    mimeType: string;
    chunkContractId: string;
    chunkKeyHex: string;
  }> {
    if (!this.delegateReady || !this.identityPublicKeyHex) {
      throw new Error("user-delegate not initialized");
    }
    return this.withPutConcurrencySlot(async () => {
      const mediaWasmHex = await this.fetchVerifiedContractWasmHex("media-chunk");
      const built = this.wasm.buildMediaChunkContract({
        dataHex: bytesToHex(bytes),
        layerIdHex: layer.layerId,
        layerOwnerPkHex: layer.ownerPk,
        safetyModQuorum: CANONICAL_MEDIA_SAFETY_QUORUM,
      });
      const put = this.wasm.freenetEncodePutContract({
        wasmHex: mediaWasmHex,
        paramsHex: built.params_hex,
        stateHex: built.state_hex,
        subscribe: false,
      });
      const resp = await this.sendFrameSerialized(
        put.frame_hex,
        (m) => this.isPutAck(m, put.contract_id),
        `put:media-chunk:${put.contract_id.slice(0, 8)}`,
        30_000,
        put.contract_id
      );
      this.clearNotFound(put.contract_id);
      return {
        blobHashHex: built.blob_hash_hex,
        sizeBytes: built.size_bytes,
        mimeId: mimeTypeToId(mimeType),
        mimeType,
        chunkContractId: String(resp.contract_id ?? put.contract_id),
        chunkKeyHex: put.contract_key_hex,
      };
    });
  }

  /**
   * Publish an immutable public `MediaChunkContract` (`retirement_authority: None`, BLAKE3 content-addressed).
   * Used for community Tier C City Street Packs (`GLT2` tiles + pack manifests), bounded to <= 2 concurrent PUTs (#6802).
   */
  async publishImmutablePublicChunk(
    bytes: Uint8Array,
    timeoutMs = 35_000
  ): Promise<{
    blake3Hex: string;
    contractId: string;
    keyHex: string;
    sizeBytes: number;
  }> {
    await this.connect();
    if (bytes.length === 0 || bytes.length > 480 * 1024) {
      throw new Error(`Immutable public chunk size ${bytes.length} B exceeds 480 KiB transport bound`);
    }
    return this.withPutConcurrencySlot(async () => {
      const mediaWasmHex = await this.fetchVerifiedContractWasmHex("media-chunk");
      const built = this.wasm.buildMediaChunkContract({
        dataHex: bytesToHex(bytes),
        layerIdHex: "",
        layerOwnerPkHex: "",
      });
      const put = this.wasm.freenetEncodePutContract({
        wasmHex: mediaWasmHex,
        paramsHex: built.params_hex,
        stateHex: built.state_hex,
        subscribe: false,
      });
      const resp = await this.sendFrameSerialized(
        put.frame_hex,
        (m) => this.isPutAck(m, put.contract_id),
        `put:public-chunk:${put.contract_id.slice(0, 8)}`,
        timeoutMs
      );
      this.clearNotFound(`pub:${put.contract_id}`);
      return {
        blake3Hex: built.blob_hash_hex,
        contractId: String(resp.contract_id ?? put.contract_id),
        keyHex: put.contract_key_hex,
        sizeBytes: built.size_bytes,
      };
    });
  }

  /** Block 3: Fetch & decode a live `MediaChunkContract v0.2` with mobile stream-retry resilience (Freenet v0.2.176 #6768). */
  async fetchMediaChunk(
    chunkContractId: string,
    timeoutMs = 25_000
  ): Promise<{
    retired: boolean;
    retirementReason: string | null;
    bytes: Uint8Array | null;
    sizeBytes: number;
  }> {
    await this.connect();
    const cid = chunkContractId.trim();
    const attemptOnce = async () => {
      const req = this.wasm.freenetEncodeGetContract(cid, false);
      const resp = await this.sendFrameSerialized(
        req.frame_hex,
        (m) => m.kind === "get_response" && m.contract_id === cid,
        `get:media-chunk:${cid.slice(0, 8)}`,
        timeoutMs
      );
      const dec = this.wasm.decodeMediaChunkState(String(resp.state_hex ?? ""));
      return {
        retired: dec.retired,
        retirementReason: dec.retirement_reason ?? null,
        bytes: dec.data_hex ? hexToBytes(dec.data_hex) : null,
        sizeBytes: dec.size_bytes,
      };
    };
    try {
      return await attemptOnce();
    } catch (err) {
      const msg = String((err as Error)?.message ?? "").toLowerCase();
      // Only retry transient stream/timeout failures (never NotFound)
      if (msg.includes("not found") || msg.includes("notfound") || msg.includes("missing")) {
        throw err;
      }
      await new Promise((r) => setTimeout(r, 320 + Math.floor(Math.random() * 240)));
      return await attemptOnce();
    }
  }

  private resetPublicChunkWs(): void {
    if (this.publicChunkWs) {
      try {
        this.publicChunkWs.onmessage = null;
        this.publicChunkWs.close();
      } catch {
        // ignore
      }
      this.publicChunkWs = null;
    }
  }

  /** Detect delayed Freenet host errors explicitly referencing a different contract ID from an earlier timed-out GET. */
  private isForeignContractError(errMsg: string, expectedCid: string): boolean {
    const matches = errMsg.match(/[1-9A-HJ-NP-Za-km-z]{42,46}/g);
    if (!matches || matches.length === 0) return false;
    return !matches.includes(expectedCid);
  }

  private async ensurePublicChunkWs(timeoutMs = 5_000): Promise<WebSocket | null> {
    if (!this.connected) return null;
    if (this.publicChunkWs && this.publicChunkWs.readyState === WebSocket.OPEN) {
      return this.publicChunkWs;
    }
    if (this.publicChunkWs) {
      try {
        this.publicChunkWs.close();
      } catch {
        // ignore
      }
      this.publicChunkWs = null;
    }
    return new Promise<WebSocket | null>((resolve) => {
      const sock = new WebSocket(this.wsUrl);
      sock.binaryType = "arraybuffer";
      const timer = setTimeout(() => {
        try {
          sock.close();
        } catch {
          // ignore
        }
        resolve(null);
      }, timeoutMs);
      sock.onopen = () => {
        clearTimeout(timer);
        this.publicChunkWs = sock;
        resolve(sock);
      };
      sock.onerror = () => {
        clearTimeout(timer);
        resolve(null);
      };
      sock.onclose = () => {
        if (this.publicChunkWs === sock) this.publicChunkWs = null;
      };
    });
  }

  /**
   * Fetch & cryptographically BLAKE3-verify a public immutable `MediaChunkContract`
   * (used for Tier B HD basemap tiles, Tier C City Street Packs, and Global Search Index chunks).
   * Features:
   * - Dedicated read-only WebSocket so downloads never block delegate writes.
   * - 120s negative NotFound cache (complements Freenet v0.2.177 #6807/#6817 backoff).
   * - 1 automatic jittered retry on transient stream/timeout failures (Freenet v0.2.176 #6768).
   */
  async fetchImmutablePublicChunk(
    expectedBlake3Hex: string | null,
    chunkContractId: string,
    timeoutMs = 5_000,
    bypassNegativeCache = false
  ): Promise<Uint8Array | null> {
    if (!this.connected) return null;
    const cid = chunkContractId.trim();
    if (!cid) return null;
    if (!bypassNegativeCache && this.isCachedNotFound(`pub:${cid}`)) {
      return null;
    }
    const fetchOnce = async (): Promise<{ stateHex: string | null; notFound: boolean; retryable: boolean }> => {
      const sock = await this.ensurePublicChunkWs(4_000);
      if (!sock || sock.readyState !== WebSocket.OPEN) {
        return { stateHex: null, notFound: false, retryable: true };
      }
      const req = this.wasm.freenetEncodeGetContract(cid, false);
      return new Promise((resolve) => {
        let done = false;
        const finish = (val: { stateHex: string | null; notFound: boolean; retryable: boolean }) => {
          if (done) return;
          done = true;
          clearTimeout(timer);
          sock.onmessage = null;
          sock.removeEventListener("close", onSocketDrop);
          sock.removeEventListener("error", onSocketDrop);
          resolve(val);
        };
        const onSocketDrop = () => {
          finish({ stateHex: null, notFound: false, retryable: true });
        };
        sock.addEventListener("close", onSocketDrop, { once: true });
        sock.addEventListener("error", onSocketDrop, { once: true });
        const timer = setTimeout(() => {
          // Timeouts are transient (NOT NotFound) — recycle the socket so a delayed response/error
          // from this timed-out GET can never poison the next queued chunk or StreetIndex fetch!
          this.resetPublicChunkWs();
          finish({ stateHex: null, notFound: false, retryable: true });
        }, timeoutMs);
        sock.onmessage = (ev) => {
          const buf = ev.data instanceof ArrayBuffer ? new Uint8Array(ev.data) : null;
          if (!buf) return;
          try {
            const decoded = this.wasm.freenetDecodeHostResponse(bytesToHex(buf));
            if (decoded.kind === "get_response" && decoded.contract_id === cid) {
              finish({ stateHex: String(decoded.state_hex ?? ""), notFound: false, retryable: false });
            } else if (decoded.kind === "error") {
              const rawMsg = String(decoded.message ?? "");
              if (this.isForeignContractError(rawMsg, cid)) {
                return;
              }
              const msg = rawMsg.toLowerCase();
              const nf =
                msg.includes("not found") ||
                msg.includes("notfound") ||
                msg.includes("missing") ||
                msg.includes("get failed") ||
                msg.includes("failed to get");
              const streamErr = msg.includes("stream") || msg.includes("cancelled") || msg.includes("reset");
              finish({ stateHex: null, notFound: nf, retryable: streamErr && !nf });
            }
          } catch {
            // ignore unrelated frame
          }
        };
        try {
          sock.send(hexToBytes(req.frame_hex));
        } catch {
          finish({ stateHex: null, notFound: false, retryable: true });
        }
      });
    };

    const task = this.publicChunkChain.then(async (): Promise<Uint8Array | null> => {
      let res = await fetchOnce();
      if (!res.stateHex && res.retryable && !res.notFound) {
        await new Promise((r) => setTimeout(r, 300 + Math.floor(Math.random() * 250)));
        res = await fetchOnce();
      }
      if (!res.stateHex) {
        if (res.notFound) this.markNotFound(`pub:${cid}`, 120_000);
        return null;
      }
      this.clearNotFound(`pub:${cid}`);
      const dec = this.wasm.decodeMediaChunkState(res.stateHex);
      if (dec.retired || !dec.data_hex) return null;
      const bytes = hexToBytes(dec.data_hex);
      if (bytes.length === 0) return null;
      if (expectedBlake3Hex) {
        const actualHash = (dec.blake3_hex ?? this.wasm.blake3Hex(dec.data_hex)).toLowerCase();
        if (actualHash !== expectedBlake3Hex.toLowerCase()) {
          throw new Error(
            `Immutable chunk BLAKE3 mismatch for ${cid.slice(0, 10)}: expected ${expectedBlake3Hex.slice(0, 12)}, got ${actualHash.slice(0, 12)}`
          );
        }
      }
      return bytes;
    });
    this.publicChunkChain = task.catch(() => null);
    return task;
  }

  /** Sign a `SafetyModDelegation` inside `user-delegate` and publish via `UPDATE` to `LayerContract v0.2`! */
  async publishSafetyModDelegation(
    layer: CivicLayer,
    modPkHex: string,
    delegatedSeq: number
  ): Promise<{ delegationIdHex: string; delegationCborHex: string; modPkHex: string; contractId: string }> {
    if (!this.delegateReady || !this.identityPublicKeyHex) {
      throw new Error("user-delegate not initialized");
    }
    if (!layer.freenetLayerContractId || !layer.freenetLayerKeyHex) {
      throw new Error("Layer is not published on Freenet yet");
    }
    const cleanModPk = modPkHex.trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(cleanModPk)) {
      throw new Error("Safety Mod public key must be a valid 64-character hex Ed25519 key");
    }
    const ownerPkHex = this.identityPublicKeyHex;
    const prep = this.wasm.prepareSafetyModDelegation({
      layerIdHex: layer.layerId,
      ownerPkHex,
      modPkHex: cleanModPk,
      delegatedSeq,
    });
    const sig = await this.signWithDelegate(prep.signing_bytes_hex);
    const fin = this.wasm.finalizeLayerSafetyModDelegation({
      layerIdHex: layer.layerId,
      ownerPkHex,
      modPkHex: cleanModPk,
      delegatedSeq,
      sigHex: sig.signatureHex,
      successionSnapshotCborHex: layer.successionSnapshotCborHex,
    });
    const upd = this.wasm.freenetEncodeUpdateContract(layer.freenetLayerKeyHex, fin.state_hex);
    await this.sendFrameSerialized(
      upd.frame_hex,
      (m) => m.kind === "update_response" && m.contract_id === layer.freenetLayerContractId,
      `update:safety-mod:${layer.freenetLayerContractId.slice(0, 8)}`
    );
    return {
      delegationIdHex: fin.delegation_id_hex,
      delegationCborHex: fin.delegation_cbor_hex,
      modPkHex: cleanModPk,
      contractId: layer.freenetLayerContractId,
    };
  }

  /** Sign a `SafetyModRevocation` inside `user-delegate` and publish via `UPDATE` to `LayerContract v0.2`! */
  async publishSafetyModRevocation(
    layer: CivicLayer,
    targetDelegationIdHex: string
  ): Promise<{ revocationIdHex: string; contractId: string }> {
    if (!this.delegateReady || !this.identityPublicKeyHex) {
      throw new Error("user-delegate not initialized");
    }
    if (!layer.freenetLayerContractId || !layer.freenetLayerKeyHex) {
      throw new Error("Layer is not published on Freenet yet");
    }
    const ownerPkHex = this.identityPublicKeyHex;
    const prep = this.wasm.prepareSafetyModRevocation({
      layerIdHex: layer.layerId,
      targetDelegationIdHex,
      ownerPkHex,
    });
    const sig = await this.signWithDelegate(prep.signing_bytes_hex);
    const fin = this.wasm.finalizeLayerSafetyModRevocation({
      layerIdHex: layer.layerId,
      targetDelegationIdHex,
      ownerPkHex,
      sigHex: sig.signatureHex,
      successionSnapshotCborHex: layer.successionSnapshotCborHex,
    });
    const upd = this.wasm.freenetEncodeUpdateContract(layer.freenetLayerKeyHex, fin.state_hex);
    await this.sendFrameSerialized(
      upd.frame_hex,
      (m) => m.kind === "update_response" && m.contract_id === layer.freenetLayerContractId,
      `update:revoke-mod:${layer.freenetLayerContractId.slice(0, 8)}`
    );
    return {
      revocationIdHex: fin.revocation_id_hex,
      contractId: layer.freenetLayerContractId,
    };
  }

  /** Block 3: Physically retire a `MediaChunkContract v0.2` via delegate-signed `UPDATE` (owner OR delegated Safety Mod!). */
  async retireMediaChunk(
    layer: CivicLayer,
    blobHashHex: string,
    chunkContractId: string,
    chunkKeyHex: string,
    reason: string
  ): Promise<{ retirementIdHex: string; asSafetyMod: boolean }> {
    if (!this.delegateReady || !this.identityPublicKeyHex) {
      throw new Error("user-delegate not initialized");
    }
    const myPk = this.identityPublicKeyHex.toLowerCase();
    // Automatically attach active SafetyModDelegation certificate if current identity is a delegated Safety Mod!
    const myDelegations =
      myPk !== layer.ownerPk.toLowerCase()
        ? (layer.safetyMods ?? [])
            .filter((d) => !d.revoked && d.modPk.toLowerCase() === myPk && d.delegationCborHex)
            .map((d) => d.delegationCborHex)
        : [];
    const prep = this.wasm.prepareMediaRetirement({
      layerIdHex: layer.layerId,
      chunkHashHex: blobHashHex,
      reason,
    });
    const sig = await this.signWithDelegate(prep.signing_bytes_hex);
    const fin = this.wasm.finalizeMediaRetirementUpdate({
      layerIdHex: layer.layerId,
      chunkHashHex: blobHashHex,
      reason,
      ownerPkHex: this.identityPublicKeyHex,
      ownerSigHex: sig.signatureHex,
      layerOwnerPkHex: layer.ownerPk,
      delegationsCborHex: myDelegations,
    });
    const upd = this.wasm.freenetEncodeUpdateContract(chunkKeyHex, fin.state_hex);
    await this.sendFrameSerialized(
      upd.frame_hex,
      (m) => m.kind === "update_response" && m.contract_id === chunkContractId,
      `update:retire-media:${chunkContractId.slice(0, 8)}`
    );
    return { retirementIdHex: fin.retirement_id_hex, asSafetyMod: myDelegations.length > 0 };
  }

  /**
   * Block 1 + Block 3: Publish a delegate-signed `PointImmutable` (optionally with real `MediaRef`s)
   * into its **per-point geographic shard `SpatialBucketContract` (`${pointCell}:${epoch}`)** using
   * a **1-point delta `UPDATE`** (NEVER hits the 360-point validation wall, zero stale client cache!).
   */
  async publishPointToBucket(
    layer: CivicLayer,
    pointInput: {
      lat: number;
      lon: number;
      geometry?: PointGeometry;
      vocabCode?: number;
      provenance?: ProvenanceTier;
      createdTs: number;
      bodyText: string;
      tags: string[];
      dagParentsHex: string[];
      media?: Array<{
        blob_hash_hex: string;
        mime_id: number;
        size_bytes: number;
        kind?: number;
        capture_day_utc?: number | null;
        exif_encrypted_hash_hex?: string | null;
      }>;
    },
    onProgress?: (msg: string) => void
  ): Promise<{
    pointIdHex: string;
    authorPkHex: string;
    pointCellU64: string;
    epoch: number;
    shardKey: string;
    bucketContractId: string;
    bucketKeyHex: string;
    cborBytes: number;
    wasUpdate: boolean;
  }> {
    if (!this.delegateReady || !this.identityPublicKeyHex) {
      throw new Error("user-delegate not initialized");
    }
    const authorPkHex = this.identityPublicKeyHex;
    const bucketWasmHex = await this.fetchVerifiedContractWasmHex("spatial-bucket");
    const vocabIdHex = this.wasm.blake3Hex(utf8ToHex(`geolattice:vocab:default:v1:${layer.name}`));
    const geomRpc = pointInput.geometry ? pointGeometryToRpc(pointInput.geometry) : undefined;
    const centroid = pointInput.geometry ? geometryCentroid(pointInput.geometry) : { lat: pointInput.lat, lon: pointInput.lon };
    const latE7 = Math.round(centroid.lat * 1e7);
    const lonE7 = Math.round(centroid.lon * 1e7);
    const vocabCode = pointInput.vocabCode ?? 1;
    const provenance = pointInput.provenance ?? 2;
    const floorQ8 = layer.pointPowFloorQ8;

    // Step 1: Pre-PoW MAX_LIGHT_POINT_BYTES (4096 B) check + per-point shard cell derivation!
    const prep1 = this.wasm.preparePointForDelegate({
      layerIdHex: layer.layerId,
      vocabIdHex,
      vocabCode,
      authorPkHex,
      latE7,
      lonE7,
      geometry: geomRpc,
      createdTs: pointInput.createdTs,
      provenance,
      bodyText: pointInput.bodyText,
      secondaryTags: pointInput.tags,
      dagParentsHex: pointInput.dagParentsHex,
      media: pointInput.media,
    });
    const pointCellU64 = prep1.point_cell_u64;

    // Scalability: Automatic Overflow Epoch Rollover when a 5.5 km cell approaches the 360-pt cap (>= 320 pts)!
    let epoch = layer.raidPowEpoch ?? 0;
    if (layer.freenetBuckets) {
      for (const b of Object.values(layer.freenetBuckets)) {
        if (b.cell === pointCellU64 && b.epoch > epoch) {
          epoch = b.epoch;
        }
      }
    }
    const SHARD_OVERFLOW_THRESHOLD = 320;
    while ((layer.freenetBucketPointCounts?.[`${pointCellU64}:${epoch}`] ?? 0) >= SHARD_OVERFLOW_THRESHOLD) {
      epoch += 1;
    }
    const shardKey = `${pointCellU64}:${epoch}`;

    onProgress?.(`Solving ${(floorQ8 / 256).toFixed(1)}-bit point PoW (${prep1.estimated_cbor_bytes} B)…`);
    const powNonce = await solvePowAsync(this.wasm, prep1.pow_challenge_hex, floorQ8);

    const prep2 = this.wasm.preparePointForDelegate({
      layerIdHex: layer.layerId,
      vocabIdHex,
      vocabCode,
      authorPkHex,
      latE7,
      lonE7,
      geometry: geomRpc,
      createdTs: pointInput.createdTs,
      provenance,
      bodyText: pointInput.bodyText,
      secondaryTags: pointInput.tags,
      dagParentsHex: pointInput.dagParentsHex,
      media: pointInput.media,
      powNonce,
    });
    onProgress?.("Signing PointImmutable inside user-delegate…");
    const sig = await this.signWithDelegate(prep2.signing_bytes_hex);

    const fin = this.wasm.finalizePointAndBucket({
      layerIdHex: layer.layerId,
      vocabIdHex,
      vocabCode,
      authorPkHex,
      layerOwnerPkHex: layer.ownerPk,
      h3CellU64: pointCellU64,
      epoch,
      latE7,
      lonE7,
      geometry: geomRpc,
      createdTs: pointInput.createdTs,
      provenance,
      bodyText: pointInput.bodyText,
      secondaryTags: pointInput.tags,
      dagParentsHex: pointInput.dagParentsHex,
      media: pointInput.media,
      floorQ8,
      powNonce,
      authorSigHex: sig.signatureHex,
    });

    const existingShard = layer.freenetBuckets?.[shardKey];
    if (existingShard) {
      // 1-point delta UPDATE: always passes `incoming.validate` (1 <= 360) and lets the node perform canonical CRDT merge!
      onProgress?.(`Updating SpatialBucket shard ${pointCellU64.slice(-6)} (1-pt delta UPDATE)…`);
      const upd = this.wasm.freenetEncodeUpdateContract(
        existingShard.keyHex,
        fin.bucket_delta_hex
      );
      await this.sendFrameSerialized(
        upd.frame_hex,
        (m) => m.kind === "update_response" && m.contract_id === existingShard.contractId,
        `update:bucket:${existingShard.contractId.slice(0, 8)}`
      );
      return {
        pointIdHex: fin.point_id_hex,
        authorPkHex,
        pointCellU64,
        epoch,
        shardKey,
        bucketContractId: existingShard.contractId,
        bucketKeyHex: existingShard.keyHex,
        cborBytes: fin.cbor_bytes,
        wasUpdate: true,
      };
    }

    onProgress?.(`Publishing SpatialBucket shard ${pointCellU64.slice(-6)} (PUT + SUBSCRIBE)…`);
    const put = this.wasm.freenetEncodePutContract({
      wasmHex: bucketWasmHex,
      paramsHex: fin.bucket_params_hex,
      stateHex: fin.bucket_delta_hex,
      subscribe: true,
    });
    const resp = await this.sendFrameSerialized(
      put.frame_hex,
      (m) => this.isPutAck(m, put.contract_id),
      `put:bucket:${put.contract_id.slice(0, 8)}`
    );
    return {
      pointIdHex: fin.point_id_hex,
      authorPkHex,
      pointCellU64,
      epoch,
      shardKey,
      bucketContractId: String(resp.contract_id ?? put.contract_id),
      bucketKeyHex: put.contract_key_hex,
      cborBytes: fin.cbor_bytes,
      wasUpdate: false,
    };
  }

  /** Fetch & subscribe to any contract, decoding `SpatialBucketState`, `LayerState`, `ModFilterState`, `MediaChunkState`, `SignalState`, or `JoinState`. */
  async getAndDecodeContract(
    contractId: string,
    mediaBindings?: Record<string, { contractId: string; keyHex: string; mimeType: string }>,
    subscribe = true,
    pqExifEnvelopes?: Record<string, string>,
    hint?:
      | "bucket"
      | "layer"
      | "mod-filter"
      | "media-chunk"
      | "signal"
      | "join"
      | "tile-index"
      | "point-heavy"
      | "media-manifest"
  ): Promise<{
    contractId: string;
    stateBytes: number;
    stateHex: string;
    decodedBucketPoints: CivicPoint[] | null;
    decodedLayerCanaries: Array<{ owner_pk_hex: string; seq: number; declared_ts: number; cadence_days: number }> | null;
    decodedLayerRaid: { pow_epoch: number; elevated_point_pow_q8: number } | null;
    decodedLayerPresidioEpoch: number | null;
    decodedLayerSafetyMods: Array<{
      delegation_id_hex: string;
      owner_pk_hex: string;
      mod_pk_hex: string;
      delegated_seq: number;
      revoked: boolean;
      delegation_cbor_hex: string;
    }> | null;
    decodedLayerSuccessions: SuccessionProposalItem[] | null;
    decodedModFilter: {
      events: Array<{
        rev: number;
        declared_ts: number;
        action: ModAction;
        target_point_id: string;
        target_media_hash?: string | null;
        reason_code: number;
      }>;
      permanent_illegal_hashes: string[];
      overlay_notes?: Array<{
        target_point_id: string;
        note: string;
        actor_pk_hex: string;
        declared_ts: number;
      }>;
      overlay_redactions?: Array<{
        target_point_id: string;
        phrases: string[];
        actor_pk_hex: string;
        declared_ts: number;
      }>;
    } | null;
    decodedMediaChunk: {
      retired: boolean;
      retirement_reason?: string | null;
      data_hex?: string | null;
      size_bytes: number;
    } | null;
    decodedSignals: {
      reports: Array<{
        signal_id_hex: string;
        target_id_hex: string;
        author_pk_hex: string;
        reason_code: number;
        declared_day: number;
        seq: number;
      }>;
      countersign_counts: Record<string, number>;
      dispute_counts: Record<string, number>;
      total_signals: number;
      successions: SuccessionProposalItem[];
    } | null;
    decodedJoinNotices: {
      forkNotices: ForkNoticeItem[];
      memberCount: number;
    } | null;
    decodedTileIndex: {
      points: CivicPoint[];
    } | null;
    decodedPointHeavy: {
      point: CivicPoint | null;
      revisionCount: number;
      transcriptCount: number;
    } | null;
    decodedMediaManifest: {
      blobHashHex: string;
      kind: number;
      mimeId: number;
      totalSizeBytes: number;
      chunkCount: number;
      chunkHashesHex: string[];
    } | null;
  }> {
    await this.connect();
    const cid = contractId.trim();
    const req = this.wasm.freenetEncodeGetContract(cid, subscribe);
    const resp = await this.sendFrameSerialized(
      req.frame_hex,
      (m) => m.kind === "get_response" && m.contract_id === cid,
      `get:${cid.slice(0, 8)}`
    );
    if (subscribe) this.trackContractSubscription(cid);
    const stateHex = String(resp.state_hex ?? "");
    const stateBytes = Number(resp.state_bytes ?? 0);

    let decodedBucketPoints: CivicPoint[] | null = null;
    let decodedLayerCanaries: Array<{
      owner_pk_hex: string;
      seq: number;
      declared_ts: number;
      cadence_days: number;
    }> | null = null;
    let decodedLayerRaid: { pow_epoch: number; elevated_point_pow_q8: number } | null = null;
    let decodedLayerPresidioEpoch: number | null = null;
    let decodedLayerSafetyMods: Array<{
      delegation_id_hex: string;
      owner_pk_hex: string;
      mod_pk_hex: string;
      delegated_seq: number;
      revoked: boolean;
      delegation_cbor_hex: string;
    }> | null = null;
    let decodedLayerSuccessions: SuccessionProposalItem[] | null = null;
    let decodedModFilter: {
      events: Array<{
        rev: number;
        declared_ts: number;
        action: ModAction;
        target_point_id: string;
        target_media_hash?: string | null;
        reason_code: number;
      }>;
      permanent_illegal_hashes: string[];
      overlay_notes?: Array<{
        target_point_id: string;
        note: string;
        actor_pk_hex: string;
        declared_ts: number;
      }>;
      overlay_redactions?: Array<{
        target_point_id: string;
        phrases: string[];
        actor_pk_hex: string;
        declared_ts: number;
      }>;
    } | null = null;
    let decodedMediaChunk: {
      retired: boolean;
      retirement_reason?: string | null;
      data_hex?: string | null;
      size_bytes: number;
    } | null = null;
    let decodedSignals: {
      reports: Array<{
        signal_id_hex: string;
        target_id_hex: string;
        author_pk_hex: string;
        reason_code: number;
        declared_day: number;
        seq: number;
      }>;
      countersign_counts: Record<string, number>;
      dispute_counts: Record<string, number>;
      total_signals: number;
      successions: SuccessionProposalItem[];
    } | null = null;
    let decodedJoinNotices: {
      forkNotices: ForkNoticeItem[];
      memberCount: number;
    } | null = null;
    let decodedTileIndex: {
      points: CivicPoint[];
    } | null = null;
    let decodedPointHeavy: {
      point: CivicPoint | null;
      revisionCount: number;
      transcriptCount: number;
    } | null = null;
    let decodedMediaManifest: {
      blobHashHex: string;
      kind: number;
      mimeId: number;
      totalSizeBytes: number;
      chunkCount: number;
      chunkHashesHex: string[];
    } | null = null;

    const tryDecodeKind = (
      kind:
        | "bucket"
        | "layer"
        | "mod-filter"
        | "media-chunk"
        | "signal"
        | "join"
        | "tile-index"
        | "point-heavy"
        | "media-manifest"
    ): boolean => {
      try {
        switch (kind) {
          case "bucket": {
            const b = this.wasm.decodeSpatialBucketState(stateHex);
            decodedBucketPoints = b.points.map((p) =>
              decodedBucketPointToCivic(p, cid, mediaBindings, pqExifEnvelopes)
            );
            return true;
          }
          case "layer": {
            const l = this.wasm.decodeLayerState(stateHex);
            decodedLayerCanaries = l.canaries;
            decodedLayerRaid = l.raid_pow_epoch ?? null;
            decodedLayerPresidioEpoch = l.presidio_epoch ?? null;
            decodedLayerSafetyMods = l.safety_mods ?? null;
            decodedLayerSuccessions = (l.successions ?? []).map((s) => ({
              claimId: s.claim_id_hex,
              candidatePk: s.candidate_pk_hex,
              depth: s.depth,
              ackCount: s.ack_count,
              ackPks: s.ack_pks,
              source: "layer",
              totalWeight: s.total_weight,
              prevOwnerPk: s.prev_owner_pk_hex,
            }));
            return true;
          }
          case "mod-filter": {
            decodedModFilter = this.wasm.decodeModFilterState(stateHex);
            return true;
          }
          case "media-chunk": {
            decodedMediaChunk = this.wasm.decodeMediaChunkState(stateHex);
            return true;
          }
          case "signal": {
            const s = this.wasm.decodeSignalState(stateHex);
            decodedSignals = {
              reports: s.reports,
              countersign_counts: s.countersign_counts,
              dispute_counts: s.dispute_counts,
              total_signals: s.total_signals,
              successions: (s.successions ?? []).map((x) => ({
                claimId: x.claim_id_hex,
                candidatePk: x.candidate_pk_hex,
                depth: x.depth,
                ackCount: x.ack_count,
                ackPks: x.ack_pks,
                maxDeclaredDay: x.max_declared_day,
                source: "signal",
              })),
            };
            return true;
          }
          case "join": {
            const j = this.wasm.decodeJoinState(stateHex);
            decodedJoinNotices = {
              memberCount: j.member_count,
              forkNotices: j.fork_notices.map((n) => ({
                noticeId: n.notice_id_hex,
                parentLayerId: n.parent_layer_id_hex,
                forkLayerId: n.fork_layer_id_hex,
                signerPk: n.signer_pk_hex,
                forkGenesisTs: n.fork_genesis_ts,
                declaredDay: n.declared_day,
                parentSnapshotTips: n.parent_snapshot_tips_hex,
                hasQuorumFallback: n.has_quorum_fallback,
                tier: n.tier,
                areaKm2: n.area_km2,
                centerLat: n.center_lat,
                centerLon: n.center_lon,
                forkGenesisCborHex: n.fork_genesis_cbor_hex,
                forkLayerContractId: n.fork_layer_contract_id ?? undefined,
                forkLayerContractKeyHex: n.fork_layer_contract_key_hex ?? undefined,
              })),
            };
            return true;
          }
          case "tile-index": {
            const ti = this.wasm.decodeTileIndexState(stateHex);
            decodedTileIndex = {
              points: ti.points.map((s) => ({
                pointId: s.point_id_hex,
                layerId: s.layer_id_hex,
                authorPk: s.author_pk_hex,
                authorLabel: `pk:${s.author_pk_hex.slice(0, 8)}`,
                createdTs: s.created_ts,
                vocabCode: s.vocab_code,
                categoryLabel: `${VOCAB_LABELS[s.vocab_code] ?? "Heavy Entry"}${s.media_count > 0 ? ` (${s.media_count} media)` : ""}`,
                provenance: Math.max(0, Math.min(4, s.provenance)) as ProvenanceTier,
                isEvent: s.has_video,
                geometry: { kind: "Point", coord: { lat: s.lat, lon: s.lon } },
                bodyText: "Tap to lazy-load full Heavy record from PointHeavyContract…",
                tags: ["freenet-p2p", "heavy-tile"],
                dagParents: s.dag_parents,
                countersigns: 0,
                disputes: 0,
                media: [],
                freenetBucketContractId: cid,
                headerCborHex: s.header_cbor_hex,
                heavyBodyLoaded: false,
              })),
            };
            return true;
          }
          case "point-heavy": {
            const ph = this.wasm.decodePointHeavyState(stateHex);
            const pt = ph.point
              ? decodedBucketPointToCivic(ph.point, cid, mediaBindings, pqExifEnvelopes)
              : null;
            if (pt) {
              pt.heavyBodyLoaded = true;
              pt.freenetPointHeavyContractId = cid;
              pt.revisions = ph.revisions.map((r) => ({
                revisionId: r.revision_id_hex,
                revisionSeq: r.revision_seq,
                authorPk: r.author_pk_hex,
                createdTs: r.created_ts,
                bodyText: r.new_body_text ?? undefined,
                tags: r.new_tags ?? undefined,
              }));
              pt.transcripts = (ph.transcripts ?? []).map((t) => ({
                transcriptId: t.transcript_id_hex,
                audioBlobHash: t.audio_blob_hash_hex,
                lang: t.lang,
                source: t.source,
                text: t.text,
                declaredDay: t.declared_day,
                authorPk: t.author_pk_hex,
              }));
            }
            decodedPointHeavy = {
              point: pt,
              revisionCount: ph.revisions.length,
              transcriptCount: ph.transcript_count,
            };
            return true;
          }
          case "media-manifest": {
            const mm = this.wasm.decodeMediaManifestState(stateHex);
            decodedMediaManifest = {
              blobHashHex: mm.blob_hash_hex,
              kind: mm.kind,
              mimeId: mm.mime_id,
              totalSizeBytes: mm.total_size_bytes,
              chunkCount: mm.chunk_hashes_hex.length,
              chunkHashesHex: mm.chunk_hashes_hex,
            };
            return true;
          }
        }
      } catch {
        return false;
      }
    };

    const allKinds: Array<
      "bucket" | "layer" | "mod-filter" | "media-chunk" | "signal" | "join" | "tile-index" | "point-heavy" | "media-manifest"
    > = [
      "bucket",
      "layer",
      "mod-filter",
      "media-chunk",
      "signal",
      "join",
      "tile-index",
      "point-heavy",
      "media-manifest",
    ];
    const order = hint ? [hint, ...allKinds.filter((k) => k !== hint)] : allKinds;
    for (const k of order) {
      if (tryDecodeKind(k)) break;
    }
    return {
      contractId: cid,
      stateBytes,
      stateHex,
      decodedBucketPoints,
      decodedLayerCanaries,
      decodedLayerRaid,
      decodedLayerPresidioEpoch,
      decodedLayerSafetyMods,
      decodedLayerSuccessions,
      decodedModFilter,
      decodedMediaChunk,
      decodedSignals,
      decodedJoinNotices,
      decodedTileIndex,
      decodedPointHeavy,
      decodedMediaManifest,
    };
  }

  /** Pre-check MAX_LIGHT_POINT_BYTES (4096 B) BEFORE uploading any MediaChunk (prevents orphan chunks!). */
  precheckPointSize(
    layer: CivicLayer,
    pointInput: {
      lat: number;
      lon: number;
      geometry?: PointGeometry;
      vocabCode?: number;
      provenance?: ProvenanceTier;
      createdTs: number;
      bodyText: string;
      tags: string[];
      dagParentsHex: string[];
      hasMediaPlaceholder?: boolean;
      hasPqExifPlaceholder?: boolean;
    }
  ): { estimatedCborBytes: number; pointCellU64: string } {
    const authorPkHex = this.identityPublicKeyHex ?? "00".repeat(32);
    const vocabIdHex = this.wasm.blake3Hex(utf8ToHex(`geolattice:vocab:default:v1:${layer.name}`));
    const geomRpc = pointInput.geometry ? pointGeometryToRpc(pointInput.geometry) : undefined;
    const centroid = pointInput.geometry ? geometryCentroid(pointInput.geometry) : { lat: pointInput.lat, lon: pointInput.lon };
    const placeholderMedia = pointInput.hasMediaPlaceholder
      ? [
          {
            blob_hash_hex: "aa".repeat(32),
            mime_id: 1,
            size_bytes: 1024,
            kind: 0,
            capture_day_utc: Math.floor(pointInput.createdTs / 86_400),
            exif_encrypted_hash_hex: pointInput.hasPqExifPlaceholder ? "bb".repeat(32) : null,
          },
        ]
      : [];
    const prep = this.wasm.preparePointForDelegate({
      layerIdHex: layer.layerId,
      vocabIdHex,
      vocabCode: pointInput.vocabCode ?? 1,
      authorPkHex,
      latE7: Math.round(centroid.lat * 1e7),
      lonE7: Math.round(centroid.lon * 1e7),
      geometry: geomRpc,
      createdTs: pointInput.createdTs,
      provenance: pointInput.provenance ?? 2,
      bodyText: pointInput.bodyText,
      secondaryTags: pointInput.tags,
      dagParentsHex: pointInput.dagParentsHex,
      media: placeholderMedia,
    });
    return {
      estimatedCborBytes: prep.estimated_cbor_bytes,
      pointCellU64: prep.point_cell_u64,
    };
  }

  /** Deterministically derive `MediaChunkContract v0.2` address from `(blobHash, layer)` — works for ANY third-party reader! */
  async deriveMediaChunkBinding(
    layer: CivicLayer,
    blobHashHex: string,
    ownerPkOverride?: string
  ): Promise<{ contractId: string; keyHex: string }> {
    const derived = this.wasm.deriveMediaChunkContract({
      codeHashHex: EXPECTED_CONTRACT_HASHES["media-chunk"],
      blobHashHex,
      layerIdHex: layer.layerId,
      layerOwnerPkHex: ownerPkOverride ?? layer.ownerPk,
      safetyModQuorum: CANONICAL_MEDIA_SAFETY_QUORUM,
    });
    return { contractId: derived.contract_id, keyHex: derived.contract_key_hex };
  }

  /**
   * Fetch a `MediaChunkContract v0.2` by its `blobHashHex` across both current `ownerPk` and
   * `genesisOwnerPk` (ensuring pre-succession media and on-chain PQ-EXIF envelopes stay readable forever).
   */
  async fetchMediaChunkByHash(
    layer: CivicLayer,
    blobHashHex: string,
    timeoutMs = 10_000
  ): Promise<{
    contractId: string;
    keyHex: string;
    retired: boolean;
    retirementReason: string | null;
    bytes: Uint8Array | null;
    sizeBytes: number;
  }> {
    const owners = Array.from(
      new Set([layer.ownerPk, layer.genesisOwnerPk].filter((v): v is string => Boolean(v && v.length === 64)))
    );
    let lastErr: Error | null = null;
    for (const ownerPk of owners) {
      try {
        const binding = await this.deriveMediaChunkBinding(layer, blobHashHex, ownerPk);
        const res = await this.fetchMediaChunk(binding.contractId, timeoutMs);
        return { contractId: binding.contractId, keyHex: binding.keyHex, ...res };
      } catch (err) {
        lastErr = err as Error;
      }
    }
    throw lastErr ?? new Error(`MediaChunkContract not found for blob ${blobHashHex.slice(0, 12)}…`);
  }

  /** Register a geographic `(cell, epoch, floor, ownerPk)` shard in public `ShardManifestContract v0.3`. */
  async registerActiveShardInManifest(
    layer: CivicLayer,
    cellU64: string,
    epoch: number,
    floorQ8: number,
    ownerPkOverride?: string
  ): Promise<{ manifestContractId: string; manifestKeyHex: string; entryIdHex: string }> {
    if (!this.delegateReady || !this.identityPublicKeyHex) {
      throw new Error("user-delegate not initialized");
    }
    const declarerPkHex = this.identityPublicKeyHex;
    const shardOwnerPkHex = ownerPkOverride ?? layer.ownerPk;
    const manifestWasmHex = await this.fetchVerifiedContractWasmHex("shard-manifest");
    const prep1 = this.wasm.prepareActiveShardEntry({
      layerIdHex: layer.layerId,
      cellU64,
      epoch,
      floorQ8,
      declarerPkHex,
      ownerPkHex: shardOwnerPkHex,
    });
    const powNonce = await solvePowAsync(this.wasm, prep1.pow_challenge_hex, prep1.min_pow_q8);
    const prep2 = this.wasm.prepareActiveShardEntry({
      layerIdHex: layer.layerId,
      cellU64,
      epoch,
      floorQ8,
      declarerPkHex,
      ownerPkHex: shardOwnerPkHex,
      powNonce,
    });
    const sig = await this.signWithDelegate(prep2.signing_bytes_hex);
    const fin = this.wasm.finalizeActiveShardManifest({
      layerIdHex: layer.layerId,
      cellU64,
      epoch,
      floorQ8,
      declarerPkHex,
      ownerPkHex: shardOwnerPkHex,
      powNonce,
      sigHex: sig.signatureHex,
    });
    const derived = this.wasm.deriveShardManifestContract({
      codeHashHex: EXPECTED_CONTRACT_HASHES["shard-manifest"],
      layerIdHex: layer.layerId,
    });

    if (layer.freenetShardManifestContractId && layer.freenetShardManifestKeyHex) {
      try {
        const upd = this.wasm.freenetEncodeUpdateContract(
          layer.freenetShardManifestKeyHex,
          fin.state_delta_hex
        );
        await this.sendFrameSerialized(
          upd.frame_hex,
          (m) => m.kind === "update_response" && m.contract_id === layer.freenetShardManifestContractId,
          `update:shard-manifest:${derived.contract_id.slice(0, 8)}`
        );
        return {
          manifestContractId: derived.contract_id,
          manifestKeyHex: derived.contract_key_hex,
          entryIdHex: fin.entry_id_hex,
        };
      } catch {
        // fallback to PUT (creates or CRDT-merges)
      }
    }

    const put = this.wasm.freenetEncodePutContract({
      wasmHex: manifestWasmHex,
      paramsHex: fin.params_hex,
      stateHex: fin.state_delta_hex,
      subscribe: true,
    });
    const resp = await this.sendFrameSerialized(
      put.frame_hex,
      (m) => this.isPutAck(m, put.contract_id),
      `put:shard-manifest:${put.contract_id.slice(0, 8)}`
    );
    return {
      manifestContractId: String(resp.contract_id ?? put.contract_id),
      manifestKeyHex: put.contract_key_hex,
      entryIdHex: fin.entry_id_hex,
    };
  }

  /** Discover ALL public geographic SpatialBucket shards for `layer` directly from `ShardManifestContract v0.3`! */
  async discoverShardsFromManifest(layer: CivicLayer): Promise<{
    manifestContractId: string;
    manifestKeyHex: string;
    buckets: Record<
      string,
      { contractId: string; keyHex: string; cell: string; epoch: number; floorQ8: number; ownerPk: string }
    >;
  }> {
    await this.connect();
    const derived = this.wasm.deriveShardManifestContract({
      codeHashHex: EXPECTED_CONTRACT_HASHES["shard-manifest"],
      layerIdHex: layer.layerId,
    });
    const req = this.wasm.freenetEncodeGetContract(derived.contract_id, true);
    const resp = await this.sendFrameSerialized(
      req.frame_hex,
      (m) => m.kind === "get_response" && m.contract_id === derived.contract_id,
      `get:shard-manifest:${derived.contract_id.slice(0, 8)}`,
      4_000,
      derived.contract_id,
      derived.contract_id
    );
    const decoded = this.wasm.decodeShardManifestState(String(resp.state_hex ?? ""));
    const buckets: Record<
      string,
      { contractId: string; keyHex: string; cell: string; epoch: number; floorQ8: number; ownerPk: string }
    > = {};
    const bucketCodeHash = EXPECTED_CONTRACT_HASHES["spatial-bucket"];
    for (const s of decoded.active_shards) {
      // Use the shard's own owner_pk snapshot (falls back to genesisOwnerPk then ownerPk) so succession NEVER orphans history!
      const shardOwnerPk = s.owner_pk_hex || layer.genesisOwnerPk || layer.ownerPk;
      const b = this.wasm.deriveSpatialBucketContract({
        codeHashHex: bucketCodeHash,
        layerIdHex: layer.layerId,
        h3CellU64: s.cell_u64,
        epoch: s.epoch,
        floorQ8: s.floor_q8,
        layerOwnerPkHex: shardOwnerPk,
      });
      buckets[`${s.cell_u64}:${s.epoch}`] = {
        contractId: b.contract_id,
        keyHex: b.contract_key_hex,
        cell: s.cell_u64,
        epoch: s.epoch,
        floorQ8: s.floor_q8,
        ownerPk: shardOwnerPk,
      };
    }
    return {
      manifestContractId: derived.contract_id,
      manifestKeyHex: derived.contract_key_hex,
      buckets,
    };
  }

  /** Announce or refresh a published layer in public ownerless `LdiAnnounceContract` (supports Creator & Successor authority!). */
  async announceLayerToLdi(
    layer: CivicLayer,
    genesisCborHex: string,
    nowTs: number,
    opts?: { successionSnapshotCborHex?: string; status?: number; seqOverride?: number }
  ): Promise<{ ldiContractId: string; ldiKeyHex: string; recordCborHex: string }> {
    if (!this.delegateReady || !this.identityPublicKeyHex) {
      throw new Error("user-delegate not initialized");
    }
    const ldiWasmHex = await this.fetchVerifiedContractWasmHex("ldi-announce");
    const declaredDay = Math.floor(nowTs / 86_400);
    const seq = opts?.seqOverride ?? Math.max(1, (layer.ownerCanarySeq ?? 0) + 1);
    const successionSnapshotCborHex = opts?.successionSnapshotCborHex ?? layer.successionSnapshotCborHex;
    const status = opts?.status ?? 0;
    const ptBucket = Math.min(255, Math.max(1, layer.points.length));
    const prep1 = this.wasm.prepareLdiAnnounce({
      genesisCborHex,
      epoch: 0,
      seq,
      signerPkHex: this.identityPublicKeyHex,
      declaredDay,
      ptBucket,
      contribBucket: 1,
      successionSnapshotCborHex,
      status,
    });
    const entrySig = await this.signWithDelegate(prep1.signing_bytes_hex);
    const prep2 = this.wasm.prepareLdiAnnounce({
      genesisCborHex,
      epoch: 0,
      seq,
      signerPkHex: this.identityPublicKeyHex,
      declaredDay,
      ptBucket,
      contribBucket: 1,
      entrySigHex: entrySig.signatureHex,
      successionSnapshotCborHex,
      status,
    });
    const updatePowNonce = await solvePowAsync(
      this.wasm,
      prep2.update_pow_challenge_hex,
      prep2.min_update_pow_q8
    );
    const fin = this.wasm.finalizeLdiAnnounce({
      genesisCborHex,
      epoch: 0,
      seq,
      signerPkHex: this.identityPublicKeyHex,
      declaredDay,
      ptBucket,
      contribBucket: 1,
      entrySigHex: entrySig.signatureHex,
      updatePowNonce,
      successionSnapshotCborHex,
      status,
    });
    const put = this.wasm.freenetEncodePutContract({
      wasmHex: ldiWasmHex,
      paramsHex: fin.params_hex,
      stateHex: fin.state_delta_hex,
      subscribe: true,
    });
    const resp = await this.sendFrameSerialized(
      put.frame_hex,
      (m) => this.isPutAck(m, put.contract_id),
      `put:ldi:${put.contract_id.slice(0, 8)}`
    );
    const ldiCid = String(resp.contract_id ?? put.contract_id);
    this.clearNotFound(`ldi:${ldiCid}`);
    this.trackContractSubscription(ldiCid);
    return {
      ldiContractId: ldiCid,
      ldiKeyHex: put.contract_key_hex,
      recordCborHex: fin.record_cbor_hex,
    };
  }

  /** Discover layers published by ANY user from a public `LdiAnnounceContract(tier, centerLat, centerLon)`! */
  async discoverLayersFromLdi(
    tier: 0 | 1 | 2 | 3,
    centerLat: number,
    centerLon: number,
    cellOverride?: string,
    opts?: { forceRefresh?: boolean; timeoutMs?: number }
  ): Promise<{
    ldiContractId: string;
    ldiKeyHex: string;
    layers: CivicLayer[];
  }> {
    await this.connect();
    const derived = this.wasm.deriveLdiAnnounceContract({
      codeHashHex: EXPECTED_CONTRACT_HASHES["ldi-announce"],
      tier,
      centerLatE7: Math.round(centerLat * 1e7),
      centerLonE7: Math.round(centerLon * 1e7),
      cellU64Override: cellOverride,
      epoch: 0,
    });
    const negKey = `ldi:${derived.contract_id}`;
    if (opts?.forceRefresh) {
      this.clearNotFound(negKey);
    }
    if (this.isCachedNotFound(negKey)) {
      return {
        ldiContractId: derived.contract_id,
        ldiKeyHex: derived.contract_key_hex,
        layers: [],
      };
    }
    const req = this.wasm.freenetEncodeGetContract(derived.contract_id, true);
    let resp: Record<string, unknown>;
    try {
      resp = await this.sendFrameSerialized(
        req.frame_hex,
        (m) => m.kind === "get_response" && m.contract_id === derived.contract_id,
        `get:ldi:${derived.contract_id.slice(0, 8)}`,
        opts?.timeoutMs ?? 3_500,
        derived.contract_id,
        derived.contract_id
      );
      this.clearNotFound(negKey);
    } catch (err) {
      const msg = String((err as Error)?.message ?? "").toLowerCase();
      if (
        msg.includes("not found") ||
        msg.includes("notfound") ||
        msg.includes("missing") ||
        msg.includes("get failed") ||
        msg.includes("failed to get")
      ) {
        this.markNotFound(negKey, 45_000);
      } else if (msg.includes("timed out")) {
        this.markNotFound(negKey, 15_000);
      }
      throw err;
    }

    const dec = this.wasm.decodeLdiAnnounceState(
      String(resp.state_hex ?? ""),
      undefined,
      EXPECTED_CONTRACT_HASHES["layer"]
    );
    const tierNames = ["Global", "Res0", "Res1", "Res2"];
    const layers: CivicLayer[] = dec.entries
      .filter((e) => e.status === 0)
      .map((e) => ({
        layerId: e.layer_id_hex,
        name: `Freenet Layer ${e.layer_id_hex.slice(0, 8)}… (${tierNames[e.tier] ?? "Res2"} · ${e.area_km2.toFixed(0)} km²)`,
        description: `Discovered live from Freenet LDI (${derived.contract_id.slice(0, 12)}…) · owner pk:${e.creator_pk_hex.slice(0, 10)}…`,
        weightClass: e.weight_class,
        ldiTier: e.tier as 0 | 1 | 2 | 3,
        areaKm2: Math.max(1, e.area_km2),
        pointPowFloorQ8: e.point_pow_floor_q8,
        genesisPointPowFloorQ8: e.point_pow_floor_q8,
        ldiProtectedSlot: Boolean(e.protected_slot),
        ownerPk: e.active_owner_pk_hex || e.creator_pk_hex,
        genesisOwnerPk: e.creator_pk_hex,
        ownerCanaryTs: e.last_activity_day && e.last_activity_day > 0 ? e.last_activity_day * 86_400 : 0,
        ownerCanaryCadenceDays: 14,
        parentSnapshotTips: [],
        recentArrivals: 1,
        center: { lat: e.center_lat, lon: e.center_lon },
        defaultZoom: e.tier === 3 ? 12 : e.tier === 2 ? 7 : 4,
        points: [],
        modEvents: [],
        vitality: {
          layerVotes: e.vitality_score,
          pointConfirmations: 0,
          favoritePings: 0,
          lastPingTs: e.last_activity_day && e.last_activity_day > 0 ? e.last_activity_day * 86_400 : 0,
        },
        freenetLayerContractId: e.layer_contract_id ?? undefined,
        freenetLayerKeyHex: e.layer_contract_key_hex ?? undefined,
        freenetH3Cell: e.cell_u64,
        freenetLdiContractId: derived.contract_id,
        freenetLdiKeyHex: derived.contract_key_hex,
        freenetLdiRecordCborHex: e.record_cbor_hex,
        freenetGenesisCborHex: e.genesis_cbor_hex || undefined,
        discoveredFromLdi: true,
      }));
    return {
      ldiContractId: derived.contract_id,
      ldiKeyHex: derived.contract_key_hex,
      layers,
    };
  }

  /** Publish a live Evergreen `VitalityPing` PoW (`LayerVote`/`PointStillValid`/`FavoritePing`) to `LdiAnnounceContract`. */
  async publishLdiVitalityPing(
    layer: CivicLayer,
    kind: 1 | 2 | 3,
    nowTs: number
  ): Promise<{ weight: number; ldiContractId: string }> {
    if (!this.connected || !layer.freenetLdiContractId || !layer.freenetLdiKeyHex || !layer.freenetLdiRecordCborHex) {
      throw new Error("Layer is not announced in live LDI yet");
    }
    const epoch72h = Math.floor(nowTs / (72 * 3600));
    const seedTag = this.wasm.blake3Hex(
      utf8ToHex(`vitality:${this.identityPublicKeyHex ?? "anon"}:${layer.layerId}:${epoch72h}`)
    );
    const authorTagHex = seedTag.slice(0, 32); // 16 bytes
    const prep = this.wasm.buildLdiVitalityPing({
      recordCborHex: layer.freenetLdiRecordCborHex,
      layerIdHex: layer.layerId,
      epoch72h,
      kind,
      authorTagHex,
    });
    const nonce = await solvePowAsync(
      this.wasm,
      prep.pow_challenge_hex!,
      prep.min_pow_q8!
    );
    const fin = this.wasm.buildLdiVitalityPing({
      recordCborHex: layer.freenetLdiRecordCborHex,
      layerIdHex: layer.layerId,
      epoch72h,
      kind,
      authorTagHex,
      powNonce: nonce,
    });
    const upd = this.wasm.freenetEncodeUpdateContract(layer.freenetLdiKeyHex, fin.state_delta_hex!);
    await this.sendFrameSerialized(
      upd.frame_hex,
      (m) => m.kind === "update_response" && m.contract_id === layer.freenetLdiContractId,
      `update:vitality:${layer.freenetLdiContractId.slice(0, 8)}`
    );
    return { weight: fin.weight ?? 1, ldiContractId: layer.freenetLdiContractId };
  }

  /** Publish a live 72-hour epoch `PowSignalBallot` (`Deboost` / `Defend`) to ownerless `PowSignalContract` v0.2.
   * Automatically attaches a fail-open `freenet-bitcoin` `tip - 2` anti-premining commitment when reachable! */
  async publishPowSignalBallot(
    layer: CivicLayer,
    direction: "Deboost" | "Defend",
    nowTs: number,
    targetPowBits = 18
  ): Promise<{ ballotIdHex: string; workUnits: number; signalContractId: string; btcAnchorHeight?: number }> {
    await this.connect();
    const signalWasmHex = await this.fetchVerifiedContractWasmHex("pow-signal");
    const epoch72h = Math.floor(nowTs / (72 * 3600));
    const dirCode: 1 | 2 = direction === "Deboost" ? 1 : 2;
    const ballotSalt = Math.floor(Math.random() * 1_000_000_000) + 1;
    const clampedBits = Math.max(18, Math.min(24, Math.floor(targetPowBits)));
    const btcAnchor = await this.fetchBitcoinTipAnchor(false);
    const prep = this.wasm.buildPowSignalBallot({
      epoch72h,
      targetLayerIdHex: layer.layerId,
      direction: dirCode,
      ballotSalt,
      ...(btcAnchor
        ? {
            btcAnchorHeight: btcAnchor.height,
            btcAnchorHashPrefixHex: btcAnchor.hashPrefixHex,
          }
        : {}),
    });
    const targetQ8 = Math.max(prep.min_pow_q8 ?? 18 * 256, clampedBits * 256);
    const nonce = await solvePowAsync(this.wasm, prep.pow_challenge_hex!, targetQ8);
    const fin = this.wasm.buildPowSignalBallot({
      epoch72h,
      targetLayerIdHex: layer.layerId,
      direction: dirCode,
      ballotSalt,
      powNonce: nonce,
      ...(btcAnchor
        ? {
            btcAnchorHeight: btcAnchor.height,
            btcAnchorHashPrefixHex: btcAnchor.hashPrefixHex,
          }
        : {}),
    });
    const put = this.wasm.freenetEncodePutContract({
      wasmHex: signalWasmHex,
      paramsHex: fin.params_hex!,
      stateHex: fin.state_delta_hex!,
      subscribe: true,
    });
    const resp = await this.sendFrameSerialized(
      put.frame_hex,
      (m) => this.isPutAck(m, put.contract_id),
      `put:pow-signal:${put.contract_id.slice(0, 8)}`,
      30_000,
      put.contract_id,
      put.contract_id
    );
    this.clearNotFound(`powsig:${epoch72h}`);
    return {
      ballotIdHex: fin.ballot_id_hex!,
      workUnits: fin.work_units ?? 1,
      signalContractId: String(resp.contract_id ?? put.contract_id),
      btcAnchorHeight: btcAnchor?.height,
    };
  }

  /** Fetch live 72h `PowSignalContract` Deboost/Defend totals for a single epoch (with negative caching). */
  async fetchPowSignalTotals(
    nowTs: number,
    epochOverride?: number,
    timeoutMs = 2_500
  ): Promise<Map<string, { deboostUnits: number; defendUnits: number; btcAnchoredDeboostUnits?: number; btcAnchoredDefendUnits?: number }>> {
    await this.connect();
    const curEpoch = Math.floor(nowTs / (72 * 3600));
    const epoch72h = epochOverride ?? curEpoch;
    const negKey = `powsig:${epoch72h}`;
    if (this.isCachedNotFound(negKey)) {
      return new Map();
    }
    const derived = this.wasm.derivePowSignalContract({
      codeHashHex: EXPECTED_CONTRACT_HASHES["pow-signal"],
      epoch72h,
    });
    const req = this.wasm.freenetEncodeGetContract(derived.contract_id, false);
    let resp: Record<string, unknown>;
    try {
      resp = await this.sendFrameSerialized(
        req.frame_hex,
        (m) => m.kind === "get_response" && m.contract_id === derived.contract_id,
        `get:pow-signal:${derived.contract_id.slice(0, 8)}`,
        timeoutMs,
        derived.contract_id
      );
      this.clearNotFound(negKey);
    } catch (err) {
      // Completed historical epochs (E-1..E-3) rarely change: negative-cache 15m; current epoch 45s.
      this.markNotFound(negKey, epoch72h < curEpoch ? 15 * 60_000 : 45_000);
      throw err;
    }
    const dec = this.wasm.decodePowSignalState(
      String(resp.state_hex ?? ""),
      epoch72h,
      this.getVerifiedBitcoinAnchors()
    );
    const map = new Map<
      string,
      { deboostUnits: number; defendUnits: number; btcAnchoredDeboostUnits?: number; btcAnchoredDefendUnits?: number }
    >();
    for (const t of dec.targets) {
      map.set(t.target_id_hex, {
        deboostUnits: t.deboost_units,
        defendUnits: t.defend_units,
        btcAnchoredDeboostUnits: t.btc_anchored_deboost_units,
        btcAnchoredDefendUnits: t.btc_anchored_defend_units,
      });
    }
    return map;
  }

  /**
   * Fetch the full 4-epoch sliding window (`E, E-1, E-2, E-3` = 12 days) from `PowSignalContract`
   * so client-side decay `(8, 4, 2, 1)/8` and 3-epoch anti-ambush limbo (`E-2, E-1, E`) work live!
   */
  async fetchPowSignalEpochWindow(
    nowTs: number,
    epochCount = 4
  ): Promise<
    Map<
      string,
      Array<{
        epoch72h: number;
        deboostUnits: number;
        defendUnits: number;
        btcAnchoredDeboostUnits?: number;
        btcAnchoredDefendUnits?: number;
      }>
    >
  > {
    const curEpoch = Math.floor(nowTs / (72 * 3600));
    const epochs: number[] = [];
    for (let i = 0; i < Math.max(1, Math.min(4, epochCount)); i++) {
      if (curEpoch >= i) epochs.push(curEpoch - i);
    }
    const perEpochMaps = await Promise.all(
      epochs.map((ep, idx) =>
        this.fetchPowSignalTotals(nowTs, ep, idx === 0 ? 2_200 : 1_400).catch(
          () =>
            new Map<
              string,
              {
                deboostUnits: number;
                defendUnits: number;
                btcAnchoredDeboostUnits?: number;
                btcAnchoredDefendUnits?: number;
              }
            >()
        )
      )
    );
    const allTargetIds = new Set<string>();
    for (const m of perEpochMaps) {
      for (const tid of m.keys()) allTargetIds.add(tid);
    }
    const result = new Map<
      string,
      Array<{
        epoch72h: number;
        deboostUnits: number;
        defendUnits: number;
        btcAnchoredDeboostUnits?: number;
        btcAnchoredDefendUnits?: number;
      }>
    >();
    for (const tid of allTargetIds) {
      result.set(
        tid,
        epochs.map((ep, idx) => {
          const hit = perEpochMaps[idx].get(tid);
          return {
            epoch72h: ep,
            deboostUnits: hit?.deboostUnits ?? 0,
            defendUnits: hit?.defendUnits ?? 0,
            ...(hit?.btcAnchoredDeboostUnits !== undefined
              ? { btcAnchoredDeboostUnits: hit.btcAnchoredDeboostUnits }
              : {}),
            ...(hit?.btcAnchoredDefendUnits !== undefined
              ? { btcAnchoredDefendUnits: hit.btcAnchoredDefendUnits }
              : {}),
          };
        })
      );
    }
    return result;
  }

  // =========================================================================
  // Community Street Lattice (Tier C P2P Auto-Discovery via StreetIndexContract v0.1)
  // =========================================================================

  /**
   * Detailed fetch of live `StreetIndexContract` for a `z10` macro-cell (`~28-39 km`) on the dedicated
   * background read-only WebSocket (`publicChunkChain`). Distinguishes `ok`, `not_found`, and `timeout`
   * so manual `Refresh Here` gives accurate diagnostics and never poisons adjacent cells after a timeout.
   */
  async fetchStreetIndexDetailed(
    z10X: number,
    z10Y: number,
    nowTs: number,
    timeoutMs = 5_000,
    bypassNegativeCache = false
  ): Promise<{
    status: "ok" | "not_found" | "timeout" | "offline";
    contractId: string;
    index: {
      z10_x: number;
      z10_y: number;
      tiles: Array<{
        zoom: number;
        x: number;
        y: number;
        entries: Array<{
          zoom: number;
          x: number;
          y: number;
          chunk_blake3_hex: string;
          chunk_contract_id: string;
          publisher_pk_hex: string;
          created_day: number;
          road_count: number;
          size_bytes: number;
          detail_level: number;
          pow_bits: number;
          is_protected: boolean;
          endorse_count: number;
          contest_count: number;
          weighted_votes: number;
        }>;
      }>;
      vote_count: number;
    } | null;
  }> {
    const codeHash = EXPECTED_CONTRACT_HASHES["street-index"];
    if (!this.connected || !codeHash) {
      return { status: "offline", contractId: "", index: null };
    }
    const derived = this.wasm.deriveStreetIndexContract({
      codeHashHex: codeHash,
      z10X,
      z10Y,
    });
    const cid = derived.contract_id;
    const negKey = `streetIdx:${z10X}_${z10Y}`;
    if (!bypassNegativeCache && this.isCachedNotFound(negKey)) {
      return { status: "not_found", contractId: cid, index: null };
    }
    const fetchOnce = async (): Promise<{ stateHex: string | null; notFound: boolean; timedOut: boolean }> => {
      const sock = await this.ensurePublicChunkWs(4_000);
      if (!sock || sock.readyState !== WebSocket.OPEN) {
        return { stateHex: null, notFound: false, timedOut: true };
      }
      const req = this.wasm.freenetEncodeGetContract(cid, false);
      return new Promise((resolve) => {
        let done = false;
        const finish = (val: { stateHex: string | null; notFound: boolean; timedOut: boolean }) => {
          if (done) return;
          done = true;
          clearTimeout(timer);
          sock.onmessage = null;
          sock.removeEventListener("close", onDrop);
          sock.removeEventListener("error", onDrop);
          resolve(val);
        };
        const onDrop = () => finish({ stateHex: null, notFound: false, timedOut: true });
        sock.addEventListener("close", onDrop, { once: true });
        sock.addEventListener("error", onDrop, { once: true });
        const timer = setTimeout(() => {
          this.resetPublicChunkWs();
          finish({ stateHex: null, notFound: false, timedOut: true });
        }, timeoutMs);
        sock.onmessage = (ev) => {
          const buf = ev.data instanceof ArrayBuffer ? new Uint8Array(ev.data) : null;
          if (!buf) return;
          try {
            const decoded = this.wasm.freenetDecodeHostResponse(bytesToHex(buf));
            if (decoded.kind === "get_response" && decoded.contract_id === cid) {
              finish({ stateHex: String(decoded.state_hex ?? ""), notFound: false, timedOut: false });
            } else if (decoded.kind === "error") {
              const rawMsg = String(decoded.message ?? "");
              if (this.isForeignContractError(rawMsg, cid)) {
                return;
              }
              const msg = rawMsg.toLowerCase();
              const nf =
                msg.includes("not found") ||
                msg.includes("notfound") ||
                msg.includes("missing") ||
                msg.includes("get failed") ||
                msg.includes("failed to get");
              finish({ stateHex: null, notFound: nf, timedOut: !nf });
            }
          } catch {
            // ignore unrelated frame
          }
        };
        try {
          sock.send(hexToBytes(req.frame_hex));
        } catch {
          finish({ stateHex: null, notFound: false, timedOut: true });
        }
      });
    };

    const task = this.publicChunkChain.then(async () => {
      let res = await fetchOnce();
      if (!res.stateHex && res.timedOut && bypassNegativeCache) {
        await new Promise((r) => setTimeout(r, 300));
        res = await fetchOnce();
      }
      if (!res.stateHex || res.stateHex.length === 0) {
        if (res.notFound) {
          this.markNotFound(negKey, 90_000);
          return { status: "not_found" as const, contractId: cid, index: null };
        }
        return { status: "timeout" as const, contractId: cid, index: null };
      }
      this.clearNotFound(negKey);
      const nowEpoch72h = Math.floor(nowTs / (72 * 3600));
      const index = this.wasm.decodeStreetIndexState(res.stateHex, z10X, z10Y, nowEpoch72h);
      return { status: "ok" as const, contractId: cid, index };
    });
    this.publicChunkChain = task.then(
      () => null,
      () => null
    );
    return task;
  }

  /** Fetch live `StreetIndexContract` for a `z10` macro-cell (`~28-39 km`). */
  async fetchStreetIndex(
    z10X: number,
    z10Y: number,
    nowTs: number,
    timeoutMs = 5_000,
    bypassNegativeCache = false
  ) {
    const res = await this.fetchStreetIndexDetailed(z10X, z10Y, nowTs, timeoutMs, bypassNegativeCache);
    return res.index;
  }

  /** Publish one canonical `z14` / `z12` Tier C street tile chunk + signed PoW entry into `StreetIndexContract`. */
  async publishStreetTileEntry(
    candidate: {
      z10_x: number;
      z10_y: number;
      zoom: 12 | 14;
      x: number;
      y: number;
      detailLevel: 1 | 2;
      roadCount: number;
      payload: Uint8Array;
    },
    nowTs: number,
    opts?: { minPowBits?: number; onProgress?: (msg: string) => void }
  ): Promise<{
    indexContractId: string;
    chunkContractId: string;
    chunkBlake3Hex: string;
    powBits: number;
  }> {
    if (!this.delegateReady || !this.identityPublicKeyHex) {
      throw new Error("Connect to live Freenet node with verified user-delegate first.");
    }
    await this.connect();
    opts?.onProgress?.(`Uploading immutable tile z${candidate.zoom}/${candidate.x}/${candidate.y} (${(candidate.payload.length / 1024).toFixed(0)} KB)…`);
    const chunk = await this.publishImmutablePublicChunk(candidate.payload);
    const wasmHex = await this.fetchVerifiedContractWasmHex("street-index");
    const createdDay = Math.max(1, Math.floor(nowTs / 86_400));
    const prep = this.wasm.buildStreetTileEntryState({
      z10X: candidate.z10_x,
      z10Y: candidate.z10_y,
      zoom: candidate.zoom,
      x: candidate.x,
      y: candidate.y,
      chunkBlake3Hex: chunk.blake3Hex,
      chunkContractId: chunk.contractId,
      publisherPkHex: this.identityPublicKeyHex,
      createdDay,
      roadCount: candidate.roadCount,
      sizeBytes: candidate.payload.length,
      detailLevel: candidate.detailLevel,
    });
    const signed = await this.signWithDelegate(prep.signing_payload_hex!);
    const minBits = Math.max(18, Math.min(24, Math.floor(opts?.minPowBits ?? 18)));
    opts?.onProgress?.(`Solving ${minBits}-bit BLAKE3 PoW for z${candidate.zoom}/${candidate.x}/${candidate.y}…`);
    const nonce = await solvePowAsync(this.wasm, prep.pow_challenge_hex!, minBits * 256);
    const fin = this.wasm.buildStreetTileEntryState({
      z10X: candidate.z10_x,
      z10Y: candidate.z10_y,
      zoom: candidate.zoom,
      x: candidate.x,
      y: candidate.y,
      chunkBlake3Hex: chunk.blake3Hex,
      chunkContractId: chunk.contractId,
      publisherPkHex: signed.publicKeyHex,
      createdDay,
      roadCount: candidate.roadCount,
      sizeBytes: candidate.payload.length,
      detailLevel: candidate.detailLevel,
      powNonce: nonce,
      sigHex: signed.signatureHex,
    });
    const put = this.wasm.freenetEncodePutContract({
      wasmHex,
      paramsHex: fin.params_hex,
      stateHex: fin.state_hex!,
      subscribe: true,
    });
    opts?.onProgress?.(`Publishing z${candidate.zoom}/${candidate.x}/${candidate.y} to StreetIndexContract…`);
    await this.sendFrameSerialized(
      put.frame_hex,
      (m) => this.isPutAck(m, put.contract_id),
      `put:street-index:${candidate.z10_x}_${candidate.z10_y}`,
      30_000,
      put.contract_id,
      put.contract_id
    );
    this.clearNotFound(`streetIdx:${candidate.z10_x}_${candidate.z10_y}`);
    return {
      indexContractId: put.contract_id,
      chunkContractId: chunk.contractId,
      chunkBlake3Hex: chunk.blake3Hex,
      powBits: fin.pow_bits ?? minBits,
    };
  }

  /** Publish an anonymous 72h PoW `Endorse` (1) or `Contest` (2) vote on a community street tile. */
  async publishStreetTileVote(opts: {
    z10X: number;
    z10Y: number;
    zoom: number;
    x: number;
    y: number;
    chunkBlake3Hex: string;
    kind: 1 | 2;
    nowTs: number;
  }): Promise<{ indexContractId: string; powBits: number }> {
    await this.connect();
    const wasmHex = await this.fetchVerifiedContractWasmHex("street-index");
    const epoch72h = Math.max(1, Math.floor(opts.nowTs / (72 * 3600)));
    const authorIdentity = this.identityPublicKeyHex ?? random32BytesHex();
    const tagInput = new TextEncoder().encode(
      `geolattice:street-vote-tag:v1:${epoch72h}:${opts.zoom}:${opts.x}:${opts.y}:${authorIdentity}`
    );
    const authorTagHex = this.wasm.blake3Hex(bytesToHex(tagInput)).slice(0, 32);
    const prep = this.wasm.buildStreetVoteState({
      z10X: opts.z10X,
      z10Y: opts.z10Y,
      epoch72h,
      zoom: opts.zoom,
      x: opts.x,
      y: opts.y,
      chunkBlake3Hex: opts.chunkBlake3Hex,
      authorTagHex,
      kind: opts.kind,
    });
    const nonce = await solvePowAsync(this.wasm, prep.pow_challenge_hex!, 16 * 256);
    const fin = this.wasm.buildStreetVoteState({
      z10X: opts.z10X,
      z10Y: opts.z10Y,
      epoch72h,
      zoom: opts.zoom,
      x: opts.x,
      y: opts.y,
      chunkBlake3Hex: opts.chunkBlake3Hex,
      authorTagHex,
      kind: opts.kind,
      powNonce: nonce,
    });
    const put = this.wasm.freenetEncodePutContract({
      wasmHex,
      paramsHex: fin.params_hex,
      stateHex: fin.state_hex!,
      subscribe: true,
    });
    await this.sendFrameSerialized(
      put.frame_hex,
      (m) => this.isPutAck(m, put.contract_id),
      `put:street-vote:${opts.z10X}_${opts.z10Y}`,
      30_000,
      put.contract_id,
      put.contract_id
    );
    this.clearNotFound(`streetIdx:${opts.z10X}_${opts.z10Y}`);
    return {
      indexContractId: put.contract_id,
      powBits: fin.pow_bits ?? 16,
    };
  }

  // =========================================================================
  // Heavy Layer Protocol: MediaManifestContract (32 MiB), PointHeavyContract (64 KiB + revisions), TileIndexContract
  // =========================================================================

  /** Upload a multi-chunk media asset (up to 32 MiB = 64 × 512 KiB chunks) via `MediaChunkContract` + `MediaManifestContract`. */
  async publishMediaManifestAndChunks(
    layer: CivicLayer,
    bytes: Uint8Array,
    mimeType: string,
    kindNum: number,
    opts?: {
      captureDayUtc?: number;
      coverHashHex?: string;
      durationMs?: number;
      onProgress?: (msg: string) => void;
    }
  ): Promise<{
    blobHashHex: string;
    totalSizeBytes: number;
    mimeId: number;
    mimeType: string;
    manifestContractId: string;
    manifestKeyHex: string;
    chunkCount: number;
    chunkContracts: Record<string, { contractId: string; keyHex: string; mimeType: string }>;
  }> {
    if (!this.delegateReady || !this.identityPublicKeyHex) {
      throw new Error("user-delegate not initialized");
    }
    // Use 384 KiB chunks (well under Freenet's ~512 KiB WS/transport frame ceiling including CBOR + bincode headers; 64 × 384 KiB = 24 MiB)
    const MAX_CHUNK = 384 * 1024;
    const MAX_TOTAL = 64 * MAX_CHUNK; // 24 MiB
    if (bytes.length === 0 || bytes.length > MAX_TOTAL) {
      throw new Error(`Multi-chunk media size ${(bytes.length / 1024 / 1024).toFixed(2)} MiB out of 1B..=24MiB bounds`);
    }
    const chunkCount = Math.ceil(bytes.length / MAX_CHUNK);
    if (chunkCount > 64) {
      throw new Error(`Too many chunks (${chunkCount} > 64)`);
    }
    const chunkHashesHex: string[] = [];
    const chunkSizes: number[] = [];
    const chunkContracts: Record<string, { contractId: string; keyHex: string; mimeType: string }> = {};

    for (let i = 0; i < chunkCount; i++) {
      const start = i * MAX_CHUNK;
      const slice = bytes.subarray(start, Math.min(bytes.length, start + MAX_CHUNK));
      opts?.onProgress?.(
        `Uploading Heavy media chunk ${i + 1}/${chunkCount} (${(slice.length / 1024).toFixed(0)} KiB)…`
      );
      const up = await this.publishMediaChunk(layer, slice, mimeType);
      chunkHashesHex.push(up.blobHashHex);
      chunkSizes.push(slice.length);
      chunkContracts[up.blobHashHex] = {
        contractId: up.chunkContractId,
        keyHex: up.chunkKeyHex,
        mimeType,
      };
    }

    const mimeId = mimeTypeToId(mimeType);
    const uploaderPkHex = this.identityPublicKeyHex;
    const prep1 = this.wasm.prepareMediaManifest({
      kind: kindNum,
      mimeId,
      totalSizeBytes: bytes.length,
      chunkHashesHex,
      chunkSizes,
      coverHashHex: opts?.coverHashHex ?? null,
      captureDayUtc: opts?.captureDayUtc ?? null,
      durationMs: opts?.durationMs ?? null,
      uploaderPkHex,
    });
    opts?.onProgress?.(`Solving 12-bit MediaManifest PoW (${chunkCount} chunks)…`);
    const powNonce = await solvePowAsync(this.wasm, prep1.pow_challenge_hex, prep1.min_pow_q8);
    const prep2 = this.wasm.prepareMediaManifest({
      kind: kindNum,
      mimeId,
      totalSizeBytes: bytes.length,
      chunkHashesHex,
      chunkSizes,
      coverHashHex: opts?.coverHashHex ?? null,
      captureDayUtc: opts?.captureDayUtc ?? null,
      durationMs: opts?.durationMs ?? null,
      uploaderPkHex,
      powNonce,
    });
    opts?.onProgress?.("Signing MediaManifestRecord inside user-delegate…");
    const sig = await this.signWithDelegate(prep2.signing_bytes_hex);
    const manifestWasmHex = await this.fetchVerifiedContractWasmHex("media-manifest");
    const fin = this.wasm.finalizeMediaManifest({
      mediaManifestWasmHex: manifestWasmHex,
      kind: kindNum,
      mimeId,
      totalSizeBytes: bytes.length,
      chunkHashesHex,
      chunkSizes,
      coverHashHex: opts?.coverHashHex ?? null,
      captureDayUtc: opts?.captureDayUtc ?? null,
      durationMs: opts?.durationMs ?? null,
      uploaderPkHex,
      powNonce,
      sigHex: sig.signatureHex,
    });
    opts?.onProgress?.(`Publishing MediaManifestContract (${fin.contract_id.slice(0, 10)}…)…`);
    const put = this.wasm.freenetEncodePutContract({
      wasmHex: manifestWasmHex,
      paramsHex: fin.params_hex,
      stateHex: fin.state_hex,
      subscribe: true,
    });
    const resp = await this.sendFrameSerialized(
      put.frame_hex,
      (m) => this.isPutAck(m, put.contract_id),
      `put:media-manifest:${put.contract_id.slice(0, 8)}`
    );
    return {
      blobHashHex: fin.blob_hash_hex,
      totalSizeBytes: bytes.length,
      mimeId,
      mimeType,
      manifestContractId: String(resp.contract_id ?? put.contract_id),
      manifestKeyHex: fin.contract_key_hex,
      chunkCount,
      chunkContracts,
    };
  }

  /** Deterministically fetch a `MediaManifestContract` and reassemble all `MediaChunkContract`s (fail-closed if any chunk retired). */
  async fetchMediaManifestAndReassemble(
    layer: CivicLayer,
    blobHashHex: string
  ): Promise<{
    retired: boolean;
    retirementReason?: string;
    bytes: Uint8Array | null;
    mimeType: string;
    chunkCount: number;
    manifestContractId: string;
  }> {
    await this.connect();
    const derived = this.wasm.deriveMediaManifestContract({
      codeHashHex: EXPECTED_CONTRACT_HASHES["media-manifest"],
      blobHashHex,
    });
    const req = this.wasm.freenetEncodeGetContract(derived.contract_id, false);
    const resp = await this.sendFrameSerialized(
      req.frame_hex,
      (m) => m.kind === "get_response" && m.contract_id === derived.contract_id,
      `get:media-manifest:${derived.contract_id.slice(0, 8)}`,
      10_000,
      derived.contract_id
    );
    const dec = this.wasm.decodeMediaManifestState(String(resp.state_hex ?? ""));
    const mimeType = mimeIdToType(dec.mime_id);
    const parts: Uint8Array[] = [];
    let totalLen = 0;
    for (const chHash of dec.chunk_hashes_hex) {
      // Try both current ownerPk and genesisOwnerPk so pre-succession multi-chunk media stays readable!
      const ch = await this.fetchMediaChunkByHash(layer, chHash);
      if (ch.retired) {
        return {
          retired: true,
          retirementReason: ch.retirementReason ?? "Chunk retired on-chain",
          bytes: null,
          mimeType,
          chunkCount: dec.chunk_hashes_hex.length,
          manifestContractId: derived.contract_id,
        };
      }
      if (!ch.bytes) {
        throw new Error(`Missing chunk bytes for ${chHash.slice(0, 12)}…`);
      }
      parts.push(ch.bytes);
      totalLen += ch.bytes.length;
    }
    const merged = new Uint8Array(totalLen);
    let offset = 0;
    for (const p of parts) {
      merged.set(p, offset);
      offset += p.length;
    }
    return {
      retired: false,
      bytes: merged,
      mimeType,
      chunkCount: parts.length,
      manifestContractId: derived.contract_id,
    };
  }

  /** Physically retire a multi-chunk `MediaManifestContract`'s underlying `MediaChunkContract`s (Owner or Safety Mod). */
  async retireMediaManifest(
    layer: CivicLayer,
    blobHashHex: string,
    reason: string
  ): Promise<{ retiredChunks: number; totalChunks: number; asSafetyMod: boolean; manifestContractId: string }> {
    if (!this.delegateReady || !this.identityPublicKeyHex) {
      throw new Error("user-delegate not initialized");
    }
    await this.connect();
    const derived = this.wasm.deriveMediaManifestContract({
      codeHashHex: EXPECTED_CONTRACT_HASHES["media-manifest"],
      blobHashHex,
    });
    const req = this.wasm.freenetEncodeGetContract(derived.contract_id, false);
    const resp = await this.sendFrameSerialized(
      req.frame_hex,
      (m) => m.kind === "get_response" && m.contract_id === derived.contract_id,
      `get:media-manifest-retire:${derived.contract_id.slice(0, 8)}`,
      10_000
    );
    const dec = this.wasm.decodeMediaManifestState(String(resp.state_hex ?? ""));
    let retiredChunks = 0;
    let asSafetyMod = false;
    for (const chHash of dec.chunk_hashes_hex) {
      const chBind = await this.deriveMediaChunkBinding(layer, chHash);
      const ret = await this.retireMediaChunk(layer, chHash, chBind.contractId, chBind.keyHex, reason);
      retiredChunks += 1;
      asSafetyMod = asSafetyMod || ret.asSafetyMod;
    }
    return {
      retiredChunks,
      totalChunks: dec.chunk_hashes_hex.length,
      asSafetyMod,
      manifestContractId: derived.contract_id,
    };
  }

  /** Publish a Heavy feature (up to 64 KiB CBOR) via `PointHeavyContract` + `TileIndexContract`! */
  async publishHeavyPointAndTile(
    layer: CivicLayer,
    pointInput: {
      lat: number;
      lon: number;
      geometry?: PointGeometry;
      vocabCode?: number;
      provenance?: ProvenanceTier;
      createdTs: number;
      bodyText: string;
      tags: string[];
      dagParentsHex: string[];
      isEvent?: boolean;
      media?: Array<{
        blob_hash_hex: string;
        mime_id: number;
        size_bytes: number;
        kind?: number;
        capture_day_utc?: number | null;
        exif_encrypted_hash_hex?: string | null;
        cover_hash_hex?: string | null;
        duration_ms?: number | null;
      }>;
    },
    onProgress?: (msg: string) => void
  ): Promise<{
    pointIdHex: string;
    authorPkHex: string;
    pointCellU64: string;
    epoch: number;
    shardKey: string;
    pointHeavyContractId: string;
    pointHeavyKeyHex: string;
    tileContractId: string;
    tileKeyHex: string;
    headerCborHex: string;
    cborBytes: number;
    wasTileUpdate: boolean;
  }> {
    if (!this.delegateReady || !this.identityPublicKeyHex) {
      throw new Error("user-delegate not initialized");
    }
    const authorPkHex = this.identityPublicKeyHex;
    const pointHeavyWasmHex = await this.fetchVerifiedContractWasmHex("point-heavy");
    const tileIndexWasmHex = await this.fetchVerifiedContractWasmHex("tile-index");
    const vocabIdHex = this.wasm.blake3Hex(utf8ToHex(`geolattice:vocab:default:v1:${layer.name}`));
    const geomRpc = pointInput.geometry ? pointGeometryToRpc(pointInput.geometry) : undefined;
    const centroid = pointInput.geometry
      ? geometryCentroid(pointInput.geometry)
      : { lat: pointInput.lat, lon: pointInput.lon };
    const latE7 = Math.round(centroid.lat * 1e7);
    const lonE7 = Math.round(centroid.lon * 1e7);
    const vocabCode = pointInput.vocabCode ?? 1;
    const provenance = pointInput.provenance ?? 2;
    const floorQ8 = layer.pointPowFloorQ8;
    const isEvent = Boolean(pointInput.isEvent);

    const prep1 = this.wasm.prepareHeavyPointForDelegate({
      layerIdHex: layer.layerId,
      vocabIdHex,
      vocabCode,
      authorPkHex,
      latE7,
      lonE7,
      geometry: geomRpc,
      createdTs: pointInput.createdTs,
      provenance,
      bodyText: pointInput.bodyText,
      secondaryTags: pointInput.tags,
      dagParentsHex: pointInput.dagParentsHex,
      media: pointInput.media,
      isEvent,
    });
    const pointCellU64 = prep1.point_cell_u64;
    const epoch = layer.raidPowEpoch ?? 0;
    const shardKey = `${pointCellU64}:${epoch}`;

    onProgress?.(`Solving ${(floorQ8 / 256).toFixed(1)}-bit Heavy point PoW (${prep1.estimated_cbor_bytes} B)…`);
    const powNonce = await solvePowAsync(this.wasm, prep1.pow_challenge_hex, floorQ8);

    const prep2 = this.wasm.prepareHeavyPointForDelegate({
      layerIdHex: layer.layerId,
      vocabIdHex,
      vocabCode,
      authorPkHex,
      latE7,
      lonE7,
      geometry: geomRpc,
      createdTs: pointInput.createdTs,
      provenance,
      bodyText: pointInput.bodyText,
      secondaryTags: pointInput.tags,
      dagParentsHex: pointInput.dagParentsHex,
      media: pointInput.media,
      isEvent,
      powNonce,
    });
    onProgress?.("Signing Heavy PointImmutable inside user-delegate…");
    const authorSig = await this.signWithDelegate(prep2.signing_bytes_hex);

    const heavyBuilt = this.wasm.prepareHeavyTileSummary({
      pointHeavyWasmHex,
      layerIdHex: layer.layerId,
      layerOwnerPkHex: layer.ownerPk,
      vocabIdHex,
      vocabCode,
      authorPkHex,
      latE7,
      lonE7,
      geometry: geomRpc,
      createdTs: pointInput.createdTs,
      provenance,
      bodyText: pointInput.bodyText,
      secondaryTags: pointInput.tags,
      dagParentsHex: pointInput.dagParentsHex,
      media: pointInput.media,
      isEvent,
      floorQ8,
      powNonce,
      authorSigHex: authorSig.signatureHex,
    });

    onProgress?.(`Publishing PointHeavyContract (${heavyBuilt.point_heavy_contract_id.slice(0, 10)}…)…`);
    const putHeavy = this.wasm.freenetEncodePutContract({
      wasmHex: pointHeavyWasmHex,
      paramsHex: heavyBuilt.point_heavy_params_hex,
      stateHex: heavyBuilt.point_heavy_state_hex,
      subscribe: true,
    });
    const respHeavy = await this.sendFrameSerialized(
      putHeavy.frame_hex,
      (m) => this.isPutAck(m, putHeavy.contract_id),
      `put:point-heavy:${putHeavy.contract_id.slice(0, 8)}`
    );

    onProgress?.("Signing compact TilePointSummary inside user-delegate…");
    const tileSig = await this.signWithDelegate(heavyBuilt.tile_signing_bytes_hex);
    const tileBuilt = this.wasm.finalizeTileIndexDelta({
      tileIndexWasmHex,
      layerIdHex: layer.layerId,
      h3CellU64: pointCellU64,
      epoch,
      floorQ8,
      headerCborHex: heavyBuilt.header_cbor_hex,
      centroidLatE7: heavyBuilt.centroid_lat_e7,
      centroidLonE7: heavyBuilt.centroid_lon_e7,
      geomBit: heavyBuilt.geom_bit,
      mediaCount: heavyBuilt.media_count,
      hasVideo: heavyBuilt.has_video,
      coverHashHex: heavyBuilt.cover_hash_hex,
      indexSigHex: tileSig.signatureHex,
    });

    const existingTile = layer.freenetTileIndices?.[shardKey];
    let wasTileUpdate = false;
    let tileContractId = tileBuilt.tile_contract_id;
    let tileKeyHex = tileBuilt.tile_contract_key_hex;
    if (existingTile) {
      try {
        onProgress?.(`Updating TileIndexContract shard ${pointCellU64.slice(-6)}…`);
        const upd = this.wasm.freenetEncodeUpdateContract(existingTile.keyHex, tileBuilt.tile_delta_hex);
        await this.sendFrameSerialized(
          upd.frame_hex,
          (m) => m.kind === "update_response" && m.contract_id === existingTile.contractId,
          `update:tile-index:${existingTile.contractId.slice(0, 8)}`
        );
        wasTileUpdate = true;
        tileContractId = existingTile.contractId;
        tileKeyHex = existingTile.keyHex;
      } catch {
        // fallback to PUT
      }
    }
    if (!wasTileUpdate) {
      onProgress?.(`Publishing TileIndexContract shard ${pointCellU64.slice(-6)}…`);
      const putTile = this.wasm.freenetEncodePutContract({
        wasmHex: tileIndexWasmHex,
        paramsHex: tileBuilt.tile_params_hex,
        stateHex: tileBuilt.tile_delta_hex,
        subscribe: true,
      });
      const respTile = await this.sendFrameSerialized(
        putTile.frame_hex,
        (m) => this.isPutAck(m, putTile.contract_id),
        `put:tile-index:${putTile.contract_id.slice(0, 8)}`
      );
      tileContractId = String(respTile.contract_id ?? putTile.contract_id);
      tileKeyHex = putTile.contract_key_hex;
    }

    return {
      pointIdHex: heavyBuilt.point_id_hex,
      authorPkHex,
      pointCellU64,
      epoch,
      shardKey,
      pointHeavyContractId: String(respHeavy.contract_id ?? putHeavy.contract_id),
      pointHeavyKeyHex: heavyBuilt.point_heavy_contract_key_hex,
      tileContractId,
      tileKeyHex,
      headerCborHex: heavyBuilt.header_cbor_hex,
      cborBytes: heavyBuilt.cbor_bytes,
      wasTileUpdate,
    };
  }

  /** Fetch compact `TilePointSummary` pins for a Heavy layer shard without downloading heavy bodies! */
  async discoverTileIndexPoints(
    layer: CivicLayer,
    h3CellU64: string,
    epoch: number,
    floorQ8: number
  ): Promise<{ tileContractId: string; tileKeyHex: string; points: CivicPoint[] }> {
    await this.connect();
    const derived = this.wasm.deriveTileIndexContract({
      codeHashHex: EXPECTED_CONTRACT_HASHES["tile-index"],
      layerIdHex: layer.layerId,
      h3CellU64,
      epoch,
      floorQ8,
    });
    const req = this.wasm.freenetEncodeGetContract(derived.contract_id, true);
    const resp = await this.sendFrameSerialized(
      req.frame_hex,
      (m) => m.kind === "get_response" && m.contract_id === derived.contract_id,
      `get:tile-index:${derived.contract_id.slice(0, 8)}`,
      5_000,
      derived.contract_id,
      derived.contract_id
    );
    const dec = this.wasm.decodeTileIndexState(String(resp.state_hex ?? ""));
    const points: CivicPoint[] = dec.points.map((s) => ({
      pointId: s.point_id_hex,
      layerId: s.layer_id_hex,
      authorPk: s.author_pk_hex,
      authorLabel: `pk:${s.author_pk_hex.slice(0, 8)}`,
      createdTs: s.created_ts,
      vocabCode: s.vocab_code,
      categoryLabel: `${VOCAB_LABELS[s.vocab_code] ?? "Heavy Entry"}${s.media_count > 0 ? ` (${s.media_count} media)` : ""}`,
      provenance: Math.max(0, Math.min(4, s.provenance)) as ProvenanceTier,
      isEvent: s.has_video,
      geometry: { kind: "Point", coord: { lat: s.lat, lon: s.lon } },
      bodyText: "Tap to lazy-load full Heavy record from PointHeavyContract…",
      tags: ["freenet-p2p", "heavy-tile"],
      dagParents: s.dag_parents,
      countersigns: 0,
      disputes: 0,
      media: [],
      freenetBucketContractId: derived.contract_id,
      headerCborHex: s.header_cbor_hex,
      heavyBodyLoaded: false,
    }));
    return {
      tileContractId: derived.contract_id,
      tileKeyHex: derived.contract_key_hex,
      points,
    };
  }

  /** Lazy-fetch full `PointHeavyContract` (64 KiB body, full geometry, multi-chunk media refs, revisions). */
  async fetchPointHeavyDetails(
    layer: CivicLayer,
    pointIdHex: string,
    isEventHint = false
  ): Promise<{
    point: CivicPoint;
    contractId: string;
    contractKeyHex: string;
    stateHex: string;
    isEvent: boolean;
    floorQ8: number;
    ownerPk: string;
  }> {
    await this.connect();
    const pointHeavyCodeHash = EXPECTED_CONTRACT_HASHES["point-heavy"];
    // Try current floor, genesis floor, AND all known intermediate Raid shard floors!
    const shardFloors = [
      ...Object.values(layer.freenetBuckets ?? {}).map((b) => b.floorQ8),
      ...Object.values(layer.freenetTileIndices ?? {}).map((t) => t.floorQ8),
    ];
    const floorCandidates = Array.from(
      new Set(
        [layer.pointPowFloorQ8, layer.genesisPointPowFloorQ8, ...shardFloors].filter(
          (v): v is number => typeof v === "number" && v > 0
        )
      )
    );
    // Try both active ownerPk and genesisOwnerPk so pre-succession Heavy points stay fetchable after succession!
    const ownerCandidates = Array.from(
      new Set([layer.ownerPk, layer.genesisOwnerPk].filter((v): v is string => Boolean(v && v.length === 64)))
    );
    const tryFlags = isEventHint ? [true, false] : [false, true];
    let lastErr: Error | null = null;
    for (const ownerPkCandidate of ownerCandidates) {
      for (const floorQ8 of floorCandidates) {
        for (const isEvent of tryFlags) {
          try {
            const derived = this.wasm.derivePointHeavyContract({
              codeHashHex: pointHeavyCodeHash,
              layerIdHex: layer.layerId,
              pointIdHex,
              layerOwnerPkHex: ownerPkCandidate,
              isEvent,
              floorQ8,
            });
          const req = this.wasm.freenetEncodeGetContract(derived.contract_id, true);
          const resp = await this.sendFrameSerialized(
            req.frame_hex,
            (m) => m.kind === "get_response" && m.contract_id === derived.contract_id,
            `get:point-heavy:${derived.contract_id.slice(0, 8)}`,
            6_000,
            derived.contract_id,
            derived.contract_id
          );
          const stateHex = String(resp.state_hex ?? "");
          const dec = this.wasm.decodePointHeavyState(stateHex);
          if (!dec.point) throw new Error("Empty PointHeavyState");
          const civic = decodedBucketPointToCivic(
            dec.point,
            derived.contract_id,
            layer.freenetMediaContracts,
            layer.pqExifEnvelopes
          );
          civic.isEvent = isEvent;
          civic.freenetPointHeavyContractId = derived.contract_id;
          civic.freenetPointHeavyKeyHex = derived.contract_key_hex;
          civic.heavyBodyLoaded = true;
          civic.revisions = dec.revisions.map((r) => ({
            revisionId: r.revision_id_hex,
            revisionSeq: r.revision_seq,
            authorPk: r.author_pk_hex,
            createdTs: r.created_ts,
            bodyText: r.new_body_text ?? undefined,
            tags: r.new_tags ?? undefined,
          }));
          civic.transcripts = (dec.transcripts ?? []).map((t) => ({
            transcriptId: t.transcript_id_hex,
            audioBlobHash: t.audio_blob_hash_hex,
            lang: t.lang,
            source: t.source,
            text: t.text,
            declaredDay: t.declared_day,
            authorPk: t.author_pk_hex,
          }));
          // Mark attachments > 512 KiB or video/manifest refs as multi-chunk manifests
          for (const m of civic.media) {
            if (m.sizeBytes > 512 * 1024 || m.kind === "Video" || !layer.freenetMediaContracts?.[m.blobHash]) {
              m.isMultiChunkManifest = m.sizeBytes > 512 * 1024 || m.kind === "Video";
            }
          }
          return {
            point: civic,
            contractId: derived.contract_id,
            contractKeyHex: derived.contract_key_hex,
            stateHex,
            isEvent,
            floorQ8,
            ownerPk: ownerPkCandidate,
          };
        } catch (err) {
          lastErr = err as Error;
        }
        }
      }
    }
    throw lastErr ?? new Error("PointHeavyContract not found");
  }

  /** Author appends a delegate-signed + PoW `PointRevision` to a live `PointHeavyContract`! */
  async publishHeavyPointRevision(
    layer: CivicLayer,
    pt: CivicPoint,
    newBodyText: string,
    onProgress?: (msg: string) => void
  ): Promise<{ revisionIdHex: string; revisionSeq: number; contractId: string }> {
    if (!this.delegateReady || !this.identityPublicKeyHex) {
      throw new Error("user-delegate not initialized");
    }
    const authorPkHex = this.identityPublicKeyHex;
    onProgress?.("Fetching latest PointHeavyContract state…");
    const live = await this.fetchPointHeavyDetails(layer, pt.pointId, pt.isEvent);
    const nextSeq =
      (live.point.revisions?.reduce((mx, r) => Math.max(mx, r.revisionSeq), 0) ?? 0) + 1;
    const vocabIdHex = this.wasm.blake3Hex(utf8ToHex(`geolattice:vocab:default:v1:${layer.name}`));
    const nowTs = Math.floor(Date.now() / 1000);
    const floorQ8 = live.floorQ8;

    const prep1 = this.wasm.preparePointRevision({
      layerIdHex: layer.layerId,
      targetPointIdHex: pt.pointId,
      revisionSeq: nextSeq,
      authorPkHex,
      createdTs: nowTs,
      vocabIdHex,
      newBodyText,
      secondaryTags: pt.tags,
    });
    onProgress?.(`Solving ${(floorQ8 / 256).toFixed(1)}-bit PointRevision PoW (seq=${nextSeq})…`);
    const powNonce = await solvePowAsync(this.wasm, prep1.pow_challenge_hex, floorQ8);
    const prep2 = this.wasm.preparePointRevision({
      layerIdHex: layer.layerId,
      targetPointIdHex: pt.pointId,
      revisionSeq: nextSeq,
      authorPkHex,
      createdTs: nowTs,
      vocabIdHex,
      newBodyText,
      secondaryTags: pt.tags,
      powNonce,
    });
    onProgress?.("Signing PointRevision inside user-delegate…");
    const sig = await this.signWithDelegate(prep2.signing_bytes_hex);
    const fin = this.wasm.finalizePointRevision({
      existingStateHex: live.stateHex,
      layerIdHex: layer.layerId,
      targetPointIdHex: pt.pointId,
      layerOwnerPkHex: live.ownerPk,
      revisionSeq: nextSeq,
      authorPkHex,
      createdTs: nowTs,
      vocabIdHex,
      newBodyText,
      secondaryTags: pt.tags,
      floorQ8,
      powNonce,
      sigHex: sig.signatureHex,
    });
    onProgress?.(`Updating PointHeavyContract (${live.contractId.slice(0, 10)}…)…`);
    const upd = this.wasm.freenetEncodeUpdateContract(live.contractKeyHex, fin.state_delta_hex);
    await this.sendFrameSerialized(
      upd.frame_hex,
      (m) => m.kind === "update_response" && m.contract_id === live.contractId,
      `update:point-heavy-rev:${live.contractId.slice(0, 8)}`
    );
    return {
      revisionIdHex: fin.revision_id_hex,
      revisionSeq: nextSeq,
      contractId: live.contractId,
    };
  }

  /** Publish a signed + 12-bit PoW `AudioTranscriptRecord` on a live `PointHeavyContract`! */
  async publishHeavyAudioTranscript(
    layer: CivicLayer,
    pt: CivicPoint,
    audioBlobHashHex: string,
    text: string,
    lang = "en",
    onProgress?: (msg: string) => void
  ): Promise<{ transcriptIdHex: string; declaredDay: number; contractId: string }> {
    if (!this.delegateReady || !this.identityPublicKeyHex) {
      throw new Error("user-delegate not initialized");
    }
    const authorPkHex = this.identityPublicKeyHex;
    onProgress?.("Fetching latest PointHeavyContract state…");
    const live = await this.fetchPointHeavyDetails(layer, pt.pointId, pt.isEvent);
    const declaredDay = Math.floor(Date.now() / 86_400_000);
    const cleanLang = (lang.trim().toLowerCase().slice(0, 2) || "en").padEnd(2, "n");

    const prep1 = this.wasm.prepareAudioTranscript({
      layerIdHex: layer.layerId,
      pointIdHex: pt.pointId,
      audioBlobHashHex,
      lang: cleanLang,
      text,
      declaredDay,
      authorPkHex,
    });
    onProgress?.("Solving 12-bit AudioTranscript PoW…");
    const powNonce = await solvePowAsync(this.wasm, prep1.pow_challenge_hex, prep1.min_pow_q8);
    const prep2 = this.wasm.prepareAudioTranscript({
      layerIdHex: layer.layerId,
      pointIdHex: pt.pointId,
      audioBlobHashHex,
      lang: cleanLang,
      text,
      declaredDay,
      authorPkHex,
      powNonce,
    });
    onProgress?.("Signing AudioTranscriptRecord inside user-delegate…");
    const sig = await this.signWithDelegate(prep2.signing_bytes_hex);
    const fin = this.wasm.finalizeAudioTranscript({
      existingStateHex: live.stateHex,
      layerIdHex: layer.layerId,
      pointIdHex: pt.pointId,
      audioBlobHashHex,
      lang: cleanLang,
      text,
      declaredDay,
      authorPkHex,
      powNonce,
      sigHex: sig.signatureHex,
    });
    onProgress?.(`Updating PointHeavyContract (${live.contractId.slice(0, 10)}…)…`);
    const upd = this.wasm.freenetEncodeUpdateContract(live.contractKeyHex, fin.state_delta_hex);
    await this.sendFrameSerialized(
      upd.frame_hex,
      (m) => m.kind === "update_response" && m.contract_id === live.contractId,
      `update:point-heavy-transcript:${live.contractId.slice(0, 8)}`
    );
    return {
      transcriptIdHex: fin.transcript_id_hex,
      declaredDay,
      contractId: live.contractId,
    };
  }
}
