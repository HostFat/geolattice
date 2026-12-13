/**
 * Real Browser WebSocket Client for Freenet (`encodingProtocol=native` bincode via `geolattice_common.wasm`).
 *
 * Handles:
 * - Native `freenet-stdlib 0.12.3` `ClientRequest` / `HostResponse` binary framing.
 * - Lazy loading & BLAKE3 verification of committed contract/delegate WASMs from `./contracts/`.
 * - Live `user-delegate v0.3.0` registration & real Ed25519 identity custody.
 * - Live `LayerContract v0.2` `PUT`, `GET`, `UPDATE`, and `SUBSCRIBE` P2P sync.
 */

import { CivicLayer } from "../types/model";
import { GeoLatticeWasm } from "../wasm/bridge";

/** Expected BLAKE3 hashes matching `migrations/registry.toml`. */
export const EXPECTED_CONTRACT_HASHES: Record<string, string> = {
  "user-delegate": "1216bb70dead57e5774dd5d95c2ae012618c798830ba18d10d58602c364ccf50",
  layer: "ddca8390da4a30e110c93b517a8cdbdd190c9e24c2345004a276c7e7e33dfd32",
  "spatial-bucket": "7bbdd3fe5ecc83c0ae8cad98ab0498fbfd05eec31da457d03defb01c4331afc8",
  "mod-filter": "80300237cf4069a659b8d8789c97c2010c4a31b79015424b46e3425ae8962557",
  "ldi-announce": "73b3cd85a07a6bfe3a9aa8f7a00a882b74774e111e55b58c8ff73cc40b234007",
  "pow-signal": "11057b323f7734442caa827cf03b85141b50e02cb0378f774cc8c6f6ec31774a",
  "media-chunk": "b85a51a9a14ed0d013995b1622c58364383c92a3ed01eaa685e2ffdb935a74ef",
};

const IDENTITY_SEED_KEY = "geolattice:local_identity_seed_hex:v1";

function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) out += bytes[i].toString(16).padStart(2, "0");
  return out;
}

function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/** Retrieve or generate a random 32-byte Ed25519 identity seed (never hardcoded!). */
export function getOrCreateLocalSeedHex(): string {
  try {
    const existing = window.localStorage.getItem(IDENTITY_SEED_KEY);
    if (existing && /^[0-9a-f]{64}$/i.test(existing)) {
      return existing.toLowerCase();
    }
  } catch {
    // opaque origin sandbox without localStorage: generate session seed
  }
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  const hex = bytesToHex(bytes);
  try {
    window.localStorage.setItem(IDENTITY_SEED_KEY, hex);
  } catch {
    // ignore
  }
  return hex;
}

export class FreenetWsClient {
  private readonly wsUrl: string;
  private readonly wasm: GeoLatticeWasm;
  private ws: WebSocket | null = null;
  private readonly wasmCache = new Map<string, string>();
  private pendingWaiters: Array<(msg: Record<string, unknown>) => boolean> = [];
  private onUpdateCb?: (contractId: string, stateBytes: number) => void;
  public delegateKeyHex: string | null = null;
  public delegateIdHex: string | null = null;
  public connected = false;

  constructor(
    wsUrl: string,
    wasm: GeoLatticeWasm,
    onUpdate?: (contractId: string, stateBytes: number) => void
  ) {
    this.wsUrl = wsUrl;
    this.wasm = wasm;
    this.onUpdateCb = onUpdate;
  }

  async connect(timeoutMs = 5000): Promise<void> {
    if (this.ws && this.ws.readyState === WebSocket.OPEN) return;
    await new Promise<void>((resolve, reject) => {
      const ws = new WebSocket(this.wsUrl);
      ws.binaryType = "arraybuffer";
      const timer = window.setTimeout(() => {
        ws.close();
        reject(new Error("WebSocket connect timeout"));
      }, timeoutMs);

      ws.onopen = () => {
        window.clearTimeout(timer);
        this.ws = ws;
        this.connected = true;
        resolve();
      };
      ws.onerror = () => {
        window.clearTimeout(timer);
        this.connected = false;
        reject(new Error("WebSocket connection error"));
      };
      ws.onclose = () => {
        this.connected = false;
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
        if (decoded.kind === "update_notification" && this.onUpdateCb) {
          this.onUpdateCb(String(decoded.contract_id ?? ""), Number(decoded.state_bytes ?? 0));
        }
        for (let i = 0; i < this.pendingWaiters.length; i++) {
          if (this.pendingWaiters[i](decoded)) {
            this.pendingWaiters.splice(i, 1);
            break;
          }
        }
      };
    });
  }

  private sendFrameAndWait(
    frameHex: string,
    predicate: (msg: Record<string, unknown>) => boolean,
    timeoutMs = 10_000
  ): Promise<Record<string, unknown>> {
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) {
      return Promise.reject(new Error("Freenet WebSocket not connected"));
    }
    return new Promise((resolve, reject) => {
      const timer = window.setTimeout(() => {
        const idx = this.pendingWaiters.indexOf(handler);
        if (idx >= 0) this.pendingWaiters.splice(idx, 1);
        reject(new Error("Timed out waiting for Freenet HostResponse"));
      }, timeoutMs);
      const handler = (msg: Record<string, unknown>): boolean => {
        if (msg.kind === "error" || predicate(msg)) {
          window.clearTimeout(timer);
          if (msg.kind === "error") {
            reject(new Error(String(msg.message ?? "Freenet host error")));
          } else {
            resolve(msg);
          }
          return true;
        }
        return false;
      };
      this.pendingWaiters.push(handler);
      this.ws!.send(hexToBytes(frameHex));
    });
  }

  async fetchVerifiedContractWasmHex(name: string): Promise<string> {
    const cached = this.wasmCache.get(name);
    if (cached) return cached;
    const resp = await fetch(`./contracts/${name}.wasm`);
    if (!resp.ok) {
      throw new Error(`Contract artifact ./contracts/${name}.wasm not bundled (${resp.status})`);
    }
    const bytes = new Uint8Array(await resp.arrayBuffer());
    const hex = bytesToHex(bytes);
    const actualHash = this.wasm.blake3Hex(hex);
    const expected = EXPECTED_CONTRACT_HASHES[name];
    if (expected && actualHash !== expected) {
      throw new Error(`BLAKE3 mismatch for ${name}.wasm: got ${actualHash}, expected ${expected}`);
    }
    this.wasmCache.set(name, hex);
    return hex;
  }

  /** Register `user-delegate v0.3.0` on the live local Freenet node. */
  async registerUserDelegate(): Promise<{ delegateIdHex: string; verifiedHash: string }> {
    await this.connect();
    const wasmHex = await this.fetchVerifiedContractWasmHex("user-delegate");
    const encoded = this.wasm.freenetEncodeRegisterDelegate(wasmHex, "");
    await this.sendFrameAndWait(
      encoded.frame_hex,
      (m) => m.kind === "ok" || m.kind === "delegate_response"
    );
    this.delegateKeyHex = encoded.delegate_key_hex;
    this.delegateIdHex = encoded.delegate_id_hex;
    return {
      delegateIdHex: encoded.delegate_id_hex,
      verifiedHash: EXPECTED_CONTRACT_HASHES["user-delegate"],
    };
  }

  /** Publish a GeoLattice layer as a real `LayerContract v0.2` on Freenet (`PUT` + `SUBSCRIBE`). */
  async publishLayerContract(
    layer: CivicLayer,
    creatorSeedHex: string,
    nowTs: number
  ): Promise<{ contractId: string; contractKeyHex: string; layerIdHex: string }> {
    await this.connect();
    const layerWasmHex = await this.fetchVerifiedContractWasmHex("layer");
    const encState = this.wasm.encodeLayerContractState({
      creatorSeedHex,
      areaKm2E2: Math.max(100, Math.round(layer.areaKm2 * 100)),
      tier: layer.ldiTier,
      weightClass: layer.weightClass,
      vocabIdHex: "aa".repeat(32),
      pointPowFloorQ8: Math.max(10 * 256, Math.min(layer.pointPowFloorQ8, 14 * 256)),
      minCreationPowQ8: 10 * 256,
      canarySeq: 1,
      canaryTs: nowTs,
      canaryCadenceDays: layer.ownerCanaryCadenceDays || 14,
    });
    const put = this.wasm.freenetEncodePutContract({
      wasmHex: layerWasmHex,
      paramsHex: encState.params_hex,
      stateHex: encState.state_hex,
      subscribe: true,
    });
    const resp = await this.sendFrameAndWait(
      put.frame_hex,
      (m) => m.kind === "put_response" && m.contract_id === put.contract_id
    );
    return {
      contractId: String(resp.contract_id ?? put.contract_id),
      contractKeyHex: put.contract_key_hex,
      layerIdHex: encState.layer_id_hex,
    };
  }

  /** Fetch & subscribe to an existing `LayerContract v0.2` by its Freenet `ContractInstanceId`. */
  async getAndSubscribeContract(contractId: string): Promise<{ stateBytes: number; stateHex: string }> {
    await this.connect();
    const req = this.wasm.freenetEncodeGetContract(contractId.trim(), true);
    const resp = await this.sendFrameAndWait(
      req.frame_hex,
      (m) => m.kind === "get_response" && m.contract_id === contractId.trim()
    );
    return {
      stateBytes: Number(resp.state_bytes ?? 0),
      stateHex: String(resp.state_hex ?? ""),
    };
  }
}
