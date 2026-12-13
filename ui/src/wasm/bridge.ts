/**
 * Zero-wasm-bindgen bridge to the real Rust `geolattice-common` WASM binary
 * (`geolattice_common.wasm`). Runs bit-identical BLAKE3 `target_q8` PoW,
 * unified ranking `S`, governance quorums, EXIF sanitization, and hybrid PQ
 * `ML-KEM-768 + X25519 + XChaCha20-Poly1305` directly in the browser or Node.
 */

interface WasmExports {
  memory: WebAssembly.Memory;
  gl_alloc: (len: number) => number;
  gl_dealloc: (ptr: number, len: number) => void;
  gl_rpc: (ptr: number, len: number) => bigint;
}

export interface LayerTargetResult {
  target_q8: number;
  bits: number;
  expected_hashes: number;
}

export interface PowSolveStepResult {
  found: boolean;
  algo?: number;
  nonce?: number;
  next_nonce?: number;
  checked: number;
}

export interface RankingScoreResult {
  score: number;
  delta_days: number;
  stage1_arrival_multiplier: number;
  stage1_adjusted_score: number;
}

export interface SanitizedExifResult {
  capture_day_utc: number | null;
  orientation: number;
  coarse_cell: number | null;
}

export interface PqSelfTestResult {
  roundtrip_ok: boolean;
  bundle_hash_hex: string;
  envelope_hash_hex: string;
  mlkem768_ek_bytes: number;
  mlkem768_ct_bytes: number;
  envelope_cbor_bytes: number;
}

export interface SignedPointCborResult {
  point_id_hex: string;
  author_pk_hex: string;
  pow_nonce: number;
  cbor_bytes: number;
  cbor_hex: string;
}

export class GeoLatticeWasm {
  private readonly exports: WasmExports;
  private readonly enc = new TextEncoder();
  private readonly dec = new TextDecoder();

  private constructor(exports: WasmExports) {
    this.exports = exports;
  }

  static async fromBytes(bytes: ArrayBuffer | Uint8Array): Promise<GeoLatticeWasm> {
    const buf = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    const { instance } = await WebAssembly.instantiate(buf, {});
    return new GeoLatticeWasm(instance.exports as unknown as WasmExports);
  }

  static async loadBrowser(url = "./geolattice_common.wasm"): Promise<GeoLatticeWasm> {
    const resp = await fetch(url);
    if (!resp.ok) {
      throw new Error(`Failed to load WASM (${resp.status}) from ${url}`);
    }
    const bytes = await resp.arrayBuffer();
    return GeoLatticeWasm.fromBytes(bytes);
  }

  private rpc<T>(payload: Record<string, unknown>): T {
    const reqBytes = this.enc.encode(JSON.stringify(payload));
    const inPtr = this.exports.gl_alloc(reqBytes.length);
    new Uint8Array(this.exports.memory.buffer, inPtr, reqBytes.length).set(reqBytes);
    const packed = this.exports.gl_rpc(inPtr, reqBytes.length);
    this.exports.gl_dealloc(inPtr, reqBytes.length);

    const outPtr = Number((packed >> 32n) & 0xffffffffn);
    const outLen = Number(packed & 0xffffffffn);
    const outSlice = new Uint8Array(this.exports.memory.buffer, outPtr, outLen);
    const jsonStr = this.dec.decode(outSlice);
    this.exports.gl_dealloc(outPtr, outLen);

    const parsed = JSON.parse(jsonStr) as
      | { status: "ok"; result: T }
      | { status: "err"; message: string };
    if (parsed.status === "err") {
      throw new Error(`WASM RPC error: ${parsed.message}`);
    }
    return parsed.result;
  }

  blake3Hex(dataHex: string): string {
    return this.rpc<{ hash_hex: string }>({ op: "blake3_hex", data_hex: dataHex }).hash_hex;
  }

  layerTargetQ8(areaKm2E2: number, tier: 0 | 1 | 2 | 3): LayerTargetResult {
    return this.rpc<LayerTargetResult>({
      op: "layer_target_q8",
      area_km2_e2: Math.round(areaKm2E2),
      tier,
    });
  }

  powSolveStep(
    challengeHex: string,
    targetQ8: number,
    startNonce: number,
    maxIters: number
  ): PowSolveStepResult {
    return this.rpc<PowSolveStepResult>({
      op: "pow_solve_step",
      challenge_hex: challengeHex,
      target_q8: targetQ8,
      start_nonce: startNonce,
      max_iters: maxIters,
    });
  }

  powVerify(challengeHex: string, nonce: number, targetQ8: number): boolean {
    return this.rpc<{ valid: boolean }>({
      op: "pow_verify",
      challenge_hex: challengeHex,
      nonce,
      target_q8: targetQ8,
    }).valid;
  }

  rankingScore(input: {
    effectivePointsTotal: number;
    effectivePointsViewport: number;
    distinctContributors: number;
    effectiveAreaKm2: number;
    lastActivityTs: number;
    nowLocalTs: number;
    recentArrivals: number;
  }): RankingScoreResult {
    return this.rpc<RankingScoreResult>({
      op: "ranking_score",
      effective_points_total: input.effectivePointsTotal,
      effective_points_viewport: input.effectivePointsViewport,
      distinct_contributors: input.distinctContributors,
      effective_area_km2: input.effectiveAreaKm2,
      last_activity_ts: input.lastActivityTs,
      now_local_ts: input.nowLocalTs,
      recent_arrivals: input.recentArrivals,
    });
  }

  evaluateForkPromotion(input: {
    sPostFork: number;
    sParent: number;
    activeShards: number;
    emptyDagParentsRatio: number;
  }): { decision: string; reason: string } {
    return this.rpc<{ decision: string; reason: string }>({
      op: "evaluate_fork_promotion",
      s_post_fork: input.sPostFork,
      s_parent: input.sParent,
      active_shards: input.activeShards,
      empty_dag_parents_ratio: input.emptyDagParentsRatio,
    });
  }

  evaluateQuorum(input: {
    normativeWeight: number;
    clientEffectiveWeight: number;
    wActive: number;
    kind: "notice" | "succession" | "fork";
  }): { verdict: string; q_min: number; alpha: number } {
    return this.rpc<{ verdict: string; q_min: number; alpha: number }>({
      op: "evaluate_quorum",
      normative_weight: input.normativeWeight,
      client_effective_weight: input.clientEffectiveWeight,
      w_active: input.wActive,
      kind: input.kind,
    });
  }

  sanitizeExif(input: {
    captureTsUtc: number | null;
    latE7: number | null;
    lonE7: number | null;
    orientation: number;
    cameraMake: string | null;
    cameraModel: string | null;
    coarseCell: number | null;
  }): SanitizedExifResult {
    return this.rpc<SanitizedExifResult>({
      op: "sanitize_exif",
      capture_ts_utc: input.captureTsUtc,
      lat_e7: input.latE7,
      lon_e7: input.lonE7,
      orientation: input.orientation,
      camera_make: input.cameraMake,
      camera_model: input.cameraModel,
      coarse_cell: input.coarseCell,
    });
  }

  pqSelfTest(plaintext: string, seedHex: string, entropyHex: string): PqSelfTestResult {
    return this.rpc<PqSelfTestResult>({
      op: "pq_self_test",
      plaintext,
      seed_hex: seedHex,
      entropy_hex: entropyHex,
    });
  }

  createSignedPointCbor(input: {
    layerIdHex: string;
    vocabIdHex: string;
    vocabCode: number;
    authorSeedHex: string;
    latE7: number;
    lonE7: number;
    createdTs: number;
    provenance: 0 | 1 | 2 | 3 | 4;
    bodyText: string;
    secondaryTags: string[];
    dagParentsHex: string[];
    targetQ8: number;
  }): SignedPointCborResult {
    return this.rpc<SignedPointCborResult>({
      op: "create_signed_point_cbor",
      layer_id_hex: input.layerIdHex,
      vocab_id_hex: input.vocabIdHex,
      vocab_code: input.vocabCode,
      author_seed_hex: input.authorSeedHex,
      lat_e7: input.latE7,
      lon_e7: input.lonE7,
      created_ts: input.createdTs,
      provenance: input.provenance,
      body_text: input.bodyText,
      secondary_tags: input.secondaryTags,
      dag_parents_hex: input.dagParentsHex,
      target_q8: input.targetQ8,
    });
  }

  freenetEncodePutContract(input: {
    wasmHex: string;
    paramsHex: string;
    stateHex: string;
    subscribe: boolean;
  }): { contract_id: string; contract_key_hex: string; frame_hex: string; frame_bytes: number } {
    return this.rpc({
      op: "freenet_encode_put_contract",
      wasm_hex: input.wasmHex,
      params_hex: input.paramsHex,
      state_hex: input.stateHex,
      subscribe: input.subscribe,
    });
  }

  freenetEncodeGetContract(contractId: string, subscribe = true): {
    contract_id: string;
    frame_hex: string;
  } {
    return this.rpc({
      op: "freenet_encode_get_contract",
      contract_id: contractId,
      subscribe,
    });
  }

  freenetEncodeUpdateContract(contractKeyHex: string, stateHex: string): {
    contract_id: string;
    frame_hex: string;
  } {
    return this.rpc({
      op: "freenet_encode_update_contract",
      contract_key_hex: contractKeyHex,
      state_hex: stateHex,
    });
  }

  freenetEncodeRegisterDelegate(wasmHex: string, paramsHex = ""): {
    delegate_key_hex: string;
    delegate_id_hex: string;
    frame_hex: string;
    frame_bytes: number;
  } {
    return this.rpc({
      op: "freenet_encode_register_delegate",
      wasm_hex: wasmHex,
      params_hex: paramsHex,
    });
  }

  freenetEncodeDelegateCmd(input: {
    delegateKeyHex: string;
    cmdOp: "create_key" | "get_public_key" | "list_keys" | "sign_payload" | "create_pq_key";
    alias?: string;
    seedHex?: string;
    payloadHex?: string;
  }): { frame_hex: string } {
    return this.rpc({
      op: "freenet_encode_delegate_cmd",
      delegate_key: input.delegateKeyHex,
      cmd_op: input.cmdOp,
      alias: input.alias,
      seed_hex: input.seedHex,
      payload_hex: input.payloadHex,
    });
  }

  freenetDecodeHostResponse(frameHex: string): Record<string, unknown> {
    return this.rpc({
      op: "freenet_decode_host_response",
      frame_hex: frameHex,
    });
  }

  encodeLayerContractState(input: {
    creatorSeedHex: string;
    areaKm2E2: number;
    tier: number;
    weightClass: "Light" | "Heavy";
    vocabIdHex: string;
    pointPowFloorQ8: number;
    minCreationPowQ8: number;
    canarySeq: number;
    canaryTs: number;
    canaryCadenceDays: number;
  }): { layer_id_hex: string; creator_pk_hex: string; params_hex: string; state_hex: string } {
    return this.rpc({
      op: "encode_layer_contract_state",
      creator_seed_hex: input.creatorSeedHex,
      area_km2_e2: Math.round(input.areaKm2E2),
      tier: input.tier,
      weight_class: input.weightClass,
      vocab_id_hex: input.vocabIdHex,
      point_pow_floor_q8: input.pointPowFloorQ8,
      min_creation_pow_q8: input.minCreationPowQ8,
      canary_seq: input.canarySeq,
      canary_ts: input.canaryTs,
      canary_cadence_days: input.canaryCadenceDays,
    });
  }
}
