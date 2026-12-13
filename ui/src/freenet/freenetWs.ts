/**
 * Real Browser WebSocket Client for Freenet (`encodingProtocol=native` bincode via `geolattice_common.wasm`).
 *
 * Addresses every live WebContainer requirement cleanly:
 * - Single-source BLAKE3 verification (`./contractHashes.generated.ts` from `migrations/registry.toml`).
 * - Exact 32-byte WebContainer `ContractInstanceId` passed in `user-delegate v0.4.0` params
 *   for both `RegisterDelegate` and `ApplicationMessages` (`OriginPolicy::SameWebApp`).
 * - Delegate-first initialization: tries `list_keys` before sending 432 KB `RegisterDelegate`.
 * - Serialized request queue (prevents concurrent waiter collisions).
 * - Durable delegate storage (`put_app_state` / `get_app_state`) surviving `page.reload()` inside
 *   Freenet's opaque sandboxed iframe (where `localStorage`/`indexedDB` throw `SecurityError`).
 * - Real 2-step delegate-signed `LayerContract v0.2` & `SpatialBucketContract` `PUT`/`GET`/`UPDATE`
 *   with asynchronous non-blocking curve PoW, real geographic cells, and live `UpdateNotification` decoding.
 */

import { CivicLayer, CivicPoint, ProvenanceTier } from "../types/model";
import { GeoLatticeWasm } from "../wasm/bridge";
import { EXPECTED_CONTRACT_HASHES } from "./contractHashes.generated";

export { EXPECTED_CONTRACT_HASHES };

const FALLBACK_LOCAL_SEED_KEY = "geolattice:offline_seed_hex:v1";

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
    await new Promise((r) => setTimeout(r, 0));
  }
  throw new Error(`PoW did not find solution within ${nonce} attempts`);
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
  body_text: string;
  tags: string[];
  dag_parents: string[];
}

export function decodedBucketPointToCivic(p: DecodedBucketPoint): CivicPoint {
  return {
    pointId: p.point_id_hex,
    layerId: p.layer_id_hex,
    authorPk: p.author_pk_hex,
    authorLabel: `pk:${p.author_pk_hex.slice(0, 8)}`,
    createdTs: p.created_ts,
    vocabCode: p.vocab_code,
    categoryLabel: "Freenet P2P observation",
    provenance: Math.max(0, Math.min(4, p.provenance)) as ProvenanceTier,
    isEvent: false,
    geometry: { kind: "Point", coord: { lat: p.lat, lon: p.lon } },
    bodyText: p.body_text,
    tags: p.tags,
    dagParents: p.dag_parents,
    countersigns: 0,
    disputes: 0,
    media: [],
  };
}

export class FreenetWsClient {
  private readonly wsUrl: string;
  private readonly wasm: GeoLatticeWasm;
  private readonly webappId: string;
  private ws: WebSocket | null = null;
  private readonly wasmCache = new Map<string, string>();
  private rpcChain: Promise<unknown> = Promise.resolve();
  private activeWaiter: ((msg: Record<string, unknown>) => boolean) | null = null;
  private onNotificationCb?: (contractId: string, stateHex: string) => void;
  private onDisconnectCb?: (reason: string) => void;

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
    onDisconnect?: (reason: string) => void
  ) {
    this.wsUrl = wsUrl;
    this.wasm = wasm;
    this.webappId = webappId;
    this.onNotificationCb = onNotification;
    this.onDisconnectCb = onDisconnect;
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
        this.delegateReady = false;
        reject(new Error("WebSocket connection error"));
      };
      ws.onclose = () => {
        this.connected = false;
        this.delegateReady = false;
        this.onDisconnectCb?.("WebSocket closed");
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
    });
  }

  /** Serialized RPC execution: guarantees zero waiter collisions across concurrent UI actions. */
  private sendFrameSerialized(
    frameHex: string,
    predicate: (msg: Record<string, unknown>) => boolean,
    timeoutMs = 15_000
  ): Promise<Record<string, unknown>> {
    const run = async (): Promise<Record<string, unknown>> => {
      if (!this.ws || this.ws.readyState !== WebSocket.OPEN) {
        throw new Error("Freenet WebSocket not connected");
      }
      return await new Promise<Record<string, unknown>>((resolve, reject) => {
        const timer = window.setTimeout(() => {
          this.activeWaiter = null;
          reject(new Error("Timed out waiting for Freenet HostResponse"));
        }, timeoutMs);
        this.activeWaiter = (msg) => {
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
  }

  private async sendDelegateCommand(input: {
    cmdOp:
      | "create_key"
      | "import_key"
      | "get_public_key"
      | "list_keys"
      | "sign_payload"
      | "put_app_state"
      | "get_app_state"
      | "export_key_seed"
      | "create_pq_key";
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
      (m) => m.kind === "delegate_response"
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
   * 4. Verifies `user-delegate` truly executes commands under `OriginPolicy::SameWebApp`.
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
      // Delegate not yet registered on this node -> register once with exact 32-byte webappId params
      const reg = this.wasm.freenetEncodeRegisterDelegate(wasmHex, this.webappId);
      await this.sendFrameSerialized(
        reg.frame_hex,
        (m) => m.kind === "ok" || m.kind === "delegate_response"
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

  async saveWorkspaceToDelegate(workspaceObj: unknown, slot = "workspace"): Promise<number> {
    const json = JSON.stringify(workspaceObj);
    const rep = await this.sendDelegateCommand({
      cmdOp: "put_app_state",
      slot,
      dataHex: utf8ToHex(json),
    });
    return Number(rep.bytes ?? json.length);
  }

  async loadWorkspaceFromDelegate<T>(slot = "workspace"): Promise<T | null> {
    const rep = await this.sendDelegateCommand({ cmdOp: "get_app_state", slot });
    const dataHex = rep.data_hex as string | null | undefined;
    if (!dataHex) return null;
    return JSON.parse(hexToUtf8(dataHex)) as T;
  }

  /**
   * Publish a GeoLattice layer as a real `LayerContract v0.2` on Freenet:
   * - Derives real geographic cell from `layer.center`.
   * - Preserves `parentLayerId` and `parentSnapshotTips` for forks.
   * - Solves real PoW asynchronously (non-blocking) at the exact declared `minCreationPowQ8`.
   * - Signs `LayerGenesis` inside `user-delegate v0.4.0` (`SignPayload` — private key never leaves delegate!).
   */
  async publishLayerContract(
    layer: CivicLayer,
    opts?: {
      /** If true, uses the full frozen LDI curve (18–23 bits); default uses real curve for local Res2 (~18 bits). */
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
  }> {
    if (!this.delegateReady || !this.identityPublicKeyHex) {
      throw new Error("user-delegate not initialized");
    }
    const creatorPkHex = this.identityPublicKeyHex;
    const layerWasmHex = await this.fetchVerifiedContractWasmHex("layer");
    const center = layer.center ?? { lat: 41.9029, lon: 12.4534 };
    const centerLatE7 = Math.round(center.lat * 1e7);
    const centerLonE7 = Math.round(center.lon * 1e7);
    const areaKm2E2 = Math.max(100, Math.round(layer.areaKm2 * 100));
    const curve = this.wasm.layerTargetQ8(areaKm2E2, layer.ldiTier);
    const minCreationPowQ8 = opts?.targetPowQ8Override ?? curve.target_q8;
    const vocabIdHex = this.wasm.blake3Hex(utf8ToHex(`geolattice:vocab:default:v1:${layer.name}`));

    const validParentLayerId =
      layer.parentLayerId && /^[0-9a-f]{64}$/i.test(layer.parentLayerId)
        ? layer.parentLayerId
        : undefined;
    const validParentTips = validParentLayerId
      ? layer.parentSnapshotTips.filter((t) => /^[0-9a-f]{64}$/i.test(t))
      : [];

    // Step 1a: compute PoW challenge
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

    // Step 1b: solve PoW asynchronously (non-blocking UI)
    opts?.onProgress?.(`Solving ${(minCreationPowQ8 / 256).toFixed(2)}-bit BLAKE3 genesis PoW…`);
    const powNonce = await solvePowAsync(
      this.wasm,
      prep1.pow_challenge_hex,
      minCreationPowQ8,
      (n) => opts?.onProgress?.(`Solving ${(minCreationPowQ8 / 256).toFixed(2)}-bit PoW (${n.toLocaleString()} hashes)…`)
    );

    // Step 1c: get exact canonical signing bytes INCLUDING `powNonce`, then sign inside `user-delegate`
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

    // Step 2: verify PoW + delegate sig and emit canonical CBOR params & state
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

    opts?.onProgress?.("Publishing LayerContract v0.2 to Freenet (PUT + SUBSCRIBE)…");
    const put = this.wasm.freenetEncodePutContract({
      wasmHex: layerWasmHex,
      paramsHex: fin.params_hex,
      stateHex: fin.state_hex,
      subscribe: true,
    });
    const resp = await this.sendFrameSerialized(
      put.frame_hex,
      (m) => m.kind === "put_response" && m.contract_id === put.contract_id
    );
    return {
      contractId: String(resp.contract_id ?? put.contract_id),
      contractKeyHex: put.contract_key_hex,
      layerIdHex: fin.layer_id_hex,
      h3CellU64: fin.h3_cell_u64,
      creatorPkHex,
      creationPowBits: minCreationPowQ8 / 256,
    };
  }

  /**
   * Publish a delegate-signed `PointImmutable` into the layer's real `SpatialBucketContract`
   * on Freenet (`PUT` for first point in bucket, `UPDATE` for subsequent points).
   */
  async publishPointToBucket(
    layer: CivicLayer,
    pointInput: {
      lat: number;
      lon: number;
      createdTs: number;
      bodyText: string;
      tags: string[];
      dagParentsHex: string[];
    },
    existingBucketStateHex?: string,
    onProgress?: (msg: string) => void
  ): Promise<{
    pointIdHex: string;
    authorPkHex: string;
    bucketContractId: string;
    bucketKeyHex: string;
    bucketStateHex: string;
    pointCount: number;
  }> {
    if (!this.delegateReady || !this.identityPublicKeyHex) {
      throw new Error("user-delegate not initialized");
    }
    const authorPkHex = this.identityPublicKeyHex;
    const bucketWasmHex = await this.fetchVerifiedContractWasmHex("spatial-bucket");
    const vocabIdHex = this.wasm.blake3Hex(utf8ToHex(`geolattice:vocab:default:v1:${layer.name}`));
    const latE7 = Math.round(pointInput.lat * 1e7);
    const lonE7 = Math.round(pointInput.lon * 1e7);
    const floorQ8 = layer.pointPowFloorQ8;

    const prep1 = this.wasm.preparePointForDelegate({
      layerIdHex: layer.layerId,
      vocabIdHex,
      vocabCode: 1,
      authorPkHex,
      latE7,
      lonE7,
      createdTs: pointInput.createdTs,
      provenance: 2,
      bodyText: pointInput.bodyText,
      secondaryTags: pointInput.tags,
      dagParentsHex: pointInput.dagParentsHex,
    });
    onProgress?.(`Solving ${(floorQ8 / 256).toFixed(1)}-bit point PoW…`);
    const powNonce = await solvePowAsync(this.wasm, prep1.pow_challenge_hex, floorQ8);

    const prep2 = this.wasm.preparePointForDelegate({
      layerIdHex: layer.layerId,
      vocabIdHex,
      vocabCode: 1,
      authorPkHex,
      latE7,
      lonE7,
      createdTs: pointInput.createdTs,
      provenance: 2,
      bodyText: pointInput.bodyText,
      secondaryTags: pointInput.tags,
      dagParentsHex: pointInput.dagParentsHex,
      powNonce,
    });
    onProgress?.("Signing PointImmutable inside user-delegate…");
    const sig = await this.signWithDelegate(prep2.signing_bytes_hex);

    const h3CellU64 = layer.freenetH3Cell ?? "9223372036854775809";
    const fin = this.wasm.finalizePointAndBucket({
      layerIdHex: layer.layerId,
      vocabIdHex,
      vocabCode: 1,
      authorPkHex,
      layerOwnerPkHex: layer.ownerPk,
      h3CellU64,
      latE7,
      lonE7,
      createdTs: pointInput.createdTs,
      provenance: 2,
      bodyText: pointInput.bodyText,
      secondaryTags: pointInput.tags,
      dagParentsHex: pointInput.dagParentsHex,
      floorQ8,
      powNonce,
      authorSigHex: sig.signatureHex,
      existingBucketStateHex,
    });

    if (layer.freenetBucketContractId && layer.freenetBucketKeyHex) {
      onProgress?.("Updating live SpatialBucketContract on Freenet (UPDATE)…");
      const upd = this.wasm.freenetEncodeUpdateContract(
        layer.freenetBucketKeyHex,
        fin.bucket_state_hex
      );
      await this.sendFrameSerialized(
        upd.frame_hex,
        (m) => m.kind === "update_response" && m.contract_id === layer.freenetBucketContractId
      );
      return {
        pointIdHex: fin.point_id_hex,
        authorPkHex,
        bucketContractId: layer.freenetBucketContractId,
        bucketKeyHex: layer.freenetBucketKeyHex,
        bucketStateHex: fin.bucket_state_hex,
        pointCount: fin.point_count,
      };
    }

    onProgress?.("Publishing SpatialBucketContract to Freenet (PUT + SUBSCRIBE)…");
    const put = this.wasm.freenetEncodePutContract({
      wasmHex: bucketWasmHex,
      paramsHex: fin.bucket_params_hex,
      stateHex: fin.bucket_state_hex,
      subscribe: true,
    });
    const resp = await this.sendFrameSerialized(
      put.frame_hex,
      (m) => m.kind === "put_response" && m.contract_id === put.contract_id
    );
    return {
      pointIdHex: fin.point_id_hex,
      authorPkHex,
      bucketContractId: String(resp.contract_id ?? put.contract_id),
      bucketKeyHex: put.contract_key_hex,
      bucketStateHex: fin.bucket_state_hex,
      pointCount: fin.point_count,
    };
  }

  /** Fetch & subscribe to any contract, decoding `SpatialBucketState` or `LayerState` CBOR! */
  async getAndDecodeContract(contractId: string): Promise<{
    contractId: string;
    stateBytes: number;
    stateHex: string;
    decodedBucketPoints: CivicPoint[] | null;
    decodedLayerCanaries: number | null;
  }> {
    await this.connect();
    const cid = contractId.trim();
    const req = this.wasm.freenetEncodeGetContract(cid, true);
    const resp = await this.sendFrameSerialized(
      req.frame_hex,
      (m) => m.kind === "get_response" && m.contract_id === cid
    );
    const stateHex = String(resp.state_hex ?? "");
    const stateBytes = Number(resp.state_bytes ?? 0);

    let decodedBucketPoints: CivicPoint[] | null = null;
    let decodedLayerCanaries: number | null = null;
    try {
      const b = this.wasm.decodeSpatialBucketState(stateHex);
      decodedBucketPoints = b.points.map(decodedBucketPointToCivic);
    } catch {
      try {
        const l = this.wasm.decodeLayerState(stateHex);
        decodedLayerCanaries = l.canaries.length;
      } catch {
        // other contract state format
      }
    }
    return { contractId: cid, stateBytes, stateHex, decodedBucketPoints, decodedLayerCanaries };
  }
}
