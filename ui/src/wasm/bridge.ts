/**
 * Zero-wasm-bindgen bridge to the real Rust `geolattice-common` WASM binary
 * (`geolattice_common.wasm`). Runs bit-identical BLAKE3 `target_q8` PoW,
 * unified ranking `S`, governance quorums, EXIF sanitization, and hybrid PQ
 * `ML-KEM-768 + X25519 + XChaCha20-Poly1305` directly in the browser or Node.
 */

import type { GeometryRpcInput } from "../types/model";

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
    let packed = 0n;
    try {
      new Uint8Array(this.exports.memory.buffer, inPtr, reqBytes.length).set(reqBytes);
      packed = this.exports.gl_rpc(inPtr, reqBytes.length);
    } finally {
      this.exports.gl_dealloc(inPtr, reqBytes.length);
    }

    const outPtr = Number((packed >> 32n) & 0xffffffffn);
    const outLen = Number(packed & 0xffffffffn);
    let jsonStr = "";
    try {
      const outSlice = new Uint8Array(this.exports.memory.buffer, outPtr, outLen);
      jsonStr = this.dec.decode(outSlice);
    } finally {
      this.exports.gl_dealloc(outPtr, outLen);
    }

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
    geometry?: unknown;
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
      lat_e7: Math.round(input.latE7),
      lon_e7: Math.round(input.lonE7),
      geometry: input.geometry ?? null,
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

  /** Encode a native `ContractRequest::Unsubscribe` frame (Freenet v0.2.178+ / freenet-stdlib 0.12.4). */
  freenetEncodeUnsubscribeContract(contractId: string): {
    contract_id: string;
    frame_hex: string;
  } {
    return this.rpc({
      op: "freenet_encode_unsubscribe_contract",
      contract_id: contractId,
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

  freenetDeriveDelegateKey(wasmHex: string, webappId: string): {
    delegate_key_bincode_hex: string;
    delegate_id_hex: string;
    webapp_params_hex: string;
  } {
    return this.rpc({
      op: "freenet_derive_delegate_key",
      wasm_hex: wasmHex,
      webapp_id: webappId,
    });
  }

  freenetEncodeRegisterDelegate(wasmHex: string, webappId: string): {
    delegate_key_bincode_hex: string;
    delegate_id_hex: string;
    frame_hex: string;
    frame_bytes: number;
  } {
    return this.rpc({
      op: "freenet_encode_register_delegate",
      wasm_hex: wasmHex,
      webapp_id: webappId,
    });
  }

  freenetEncodeDelegateCmd(input: {
    delegateKeyBincodeHex: string;
    webappId: string;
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
  }): { frame_hex: string } {
    return this.rpc({
      op: "freenet_encode_delegate_cmd",
      delegate_key_bincode_hex: input.delegateKeyBincodeHex,
      webapp_id: input.webappId,
      cmd_op: input.cmdOp,
      alias: input.alias,
      seed_hex: input.seedHex,
      payload_hex: input.payloadHex,
      slot: input.slot,
      data_hex: input.dataHex,
      overwrite: input.overwrite,
    });
  }

  freenetDecodeHostResponse(frameHex: string): Record<string, unknown> {
    return this.rpc({
      op: "freenet_decode_host_response",
      frame_hex: frameHex,
    });
  }

  prepareLayerGenesis(input: {
    creatorPkHex: string;
    centerLatE7: number;
    centerLonE7: number;
    areaKm2E2: number;
    tier: number;
    weightClass: "Light" | "Heavy";
    vocabIdHex: string;
    pointPowFloorQ8: number;
    parentLayerIdHex?: string;
    parentSnapshotTipsHex: string[];
    powNonce?: number;
  }): { h3_cell_u64: string; pow_challenge_hex: string; signing_bytes_hex: string } {
    return this.rpc({
      op: "prepare_layer_genesis",
      creator_pk_hex: input.creatorPkHex,
      center_lat_e7: Math.round(input.centerLatE7),
      center_lon_e7: Math.round(input.centerLonE7),
      area_km2_e2: Math.round(input.areaKm2E2),
      tier: input.tier,
      weight_class: input.weightClass,
      vocab_id_hex: input.vocabIdHex,
      point_pow_floor_q8: input.pointPowFloorQ8,
      parent_layer_id_hex: input.parentLayerIdHex ?? null,
      parent_snapshot_tips_hex: input.parentSnapshotTipsHex,
      pow_nonce: input.powNonce ?? null,
    });
  }

  finalizeLayerContract(input: {
    creatorPkHex: string;
    centerLatE7: number;
    centerLonE7: number;
    areaKm2E2: number;
    tier: number;
    weightClass: "Light" | "Heavy";
    vocabIdHex: string;
    pointPowFloorQ8: number;
    minCreationPowQ8: number;
    parentLayerIdHex?: string;
    parentSnapshotTipsHex: string[];
    powNonce: number;
    creatorSigHex: string;
  }): {
    layer_id_hex: string;
    h3_cell_u64: string;
    genesis_cbor_hex: string;
    params_hex: string;
    state_hex: string;
  } {
    return this.rpc({
      op: "finalize_layer_contract",
      creator_pk_hex: input.creatorPkHex,
      center_lat_e7: Math.round(input.centerLatE7),
      center_lon_e7: Math.round(input.centerLonE7),
      area_km2_e2: Math.round(input.areaKm2E2),
      tier: input.tier,
      weight_class: input.weightClass,
      vocab_id_hex: input.vocabIdHex,
      point_pow_floor_q8: input.pointPowFloorQ8,
      min_creation_pow_q8: input.minCreationPowQ8,
      parent_layer_id_hex: input.parentLayerIdHex ?? null,
      parent_snapshot_tips_hex: input.parentSnapshotTipsHex,
      pow_nonce: input.powNonce,
      creator_sig_hex: input.creatorSigHex,
    });
  }

  preparePointForDelegate(input: {
    layerIdHex: string;
    vocabIdHex: string;
    vocabCode: number;
    authorPkHex: string;
    latE7: number;
    lonE7: number;
    geometry?: unknown;
    createdTs: number;
    provenance: number;
    bodyText: string;
    secondaryTags: string[];
    dagParentsHex: string[];
    media?: Array<{
      blob_hash_hex: string;
      mime_id: number;
      size_bytes: number;
      kind?: number;
      capture_day_utc?: number | null;
      exif_encrypted_hash_hex?: string | null;
      c2pa_sidecar_hash_hex?: string | null;
    }>;
    powNonce?: number;
  }): {
    pow_challenge_hex: string;
    signing_bytes_hex: string;
    point_cell_u64: string;
    estimated_cbor_bytes: number;
  } {
    return this.rpc({
      op: "prepare_point_for_delegate",
      layer_id_hex: input.layerIdHex,
      vocab_id_hex: input.vocabIdHex,
      vocab_code: input.vocabCode,
      author_pk_hex: input.authorPkHex,
      lat_e7: Math.round(input.latE7),
      lon_e7: Math.round(input.lonE7),
      geometry: input.geometry ?? null,
      created_ts: input.createdTs,
      provenance: input.provenance,
      body_text: input.bodyText,
      secondary_tags: input.secondaryTags,
      dag_parents_hex: input.dagParentsHex,
      media: input.media ?? [],
      pow_nonce: input.powNonce ?? null,
    });
  }

  finalizePointAndBucket(input: {
    layerIdHex: string;
    vocabIdHex: string;
    vocabCode: number;
    authorPkHex: string;
    layerOwnerPkHex: string;
    h3CellU64?: string;
    epoch?: number;
    latE7: number;
    lonE7: number;
    geometry?: unknown;
    createdTs: number;
    provenance: number;
    bodyText: string;
    secondaryTags: string[];
    dagParentsHex: string[];
    media?: Array<{
      blob_hash_hex: string;
      mime_id: number;
      size_bytes: number;
      kind?: number;
      capture_day_utc?: number | null;
      exif_encrypted_hash_hex?: string | null;
      c2pa_sidecar_hash_hex?: string | null;
    }>;
    floorQ8: number;
    powNonce: number;
    authorSigHex: string;
    existingBucketStateHex?: string;
  }): {
    point_id_hex: string;
    point_cell_u64: string;
    cbor_bytes: number;
    bucket_params_hex: string;
    bucket_state_hex: string;
    bucket_delta_hex: string;
    point_count: number;
  } {
    return this.rpc({
      op: "finalize_point_and_bucket",
      layer_id_hex: input.layerIdHex,
      vocab_id_hex: input.vocabIdHex,
      vocab_code: input.vocabCode,
      author_pk_hex: input.authorPkHex,
      layer_owner_pk_hex: input.layerOwnerPkHex,
      h3_cell_u64: input.h3CellU64 ?? null,
      epoch: input.epoch ?? 0,
      lat_e7: Math.round(input.latE7),
      lon_e7: Math.round(input.lonE7),
      geometry: input.geometry ?? null,
      created_ts: input.createdTs,
      provenance: input.provenance,
      body_text: input.bodyText,
      secondary_tags: input.secondaryTags,
      dag_parents_hex: input.dagParentsHex,
      media: input.media ?? [],
      floor_q8: input.floorQ8,
      pow_nonce: input.powNonce,
      author_sig_hex: input.authorSigHex,
      existing_bucket_state_hex: input.existingBucketStateHex ?? null,
    });
  }

  decodeSpatialBucketState(stateHex: string): {
    points: Array<{
      point_id_hex: string;
      layer_id_hex: string;
      author_pk_hex: string;
      created_ts: number;
      vocab_code: number;
      provenance: number;
      lat: number;
      lon: number;
      geometry?:
        | { kind: "Point"; coord: { lat: number; lon: number } }
        | { kind: "LineString"; vertices: Array<{ lat: number; lon: number }>; directed: boolean }
        | { kind: "Polygon"; outer: Array<{ lat: number; lon: number }> };
      body_text: string;
      tags: string[];
      dag_parents: string[];
      media?: Array<{
        blob_hash_hex: string;
        mime_id: number;
        size_bytes: number;
        kind: number;
        capture_day_utc?: number | null;
        exif_encrypted_hash_hex?: string | null;
        c2pa_sidecar_hash_hex?: string | null;
      }>;
      header_cbor_hex?: string;
    }>;
    revision_count: number;
  } {
    return this.rpc({ op: "decode_spatial_bucket_state", state_hex: stateHex });
  }

  decodeLayerState(stateHex: string): {
    canaries: Array<{
      owner_pk_hex: string;
      seq: number;
      declared_ts: number;
      cadence_days: number;
    }>;
    co_mod_count: number;
    raid_pow_epoch?: {
      pow_epoch: number;
      elevated_point_pow_q8: number;
    } | null;
    presidio_epoch?: number | null;
    safety_mods?: Array<{
      delegation_id_hex: string;
      owner_pk_hex: string;
      mod_pk_hex: string;
      delegated_seq: number;
      revoked: boolean;
      delegation_cbor_hex: string;
    }>;
    successions?: Array<{
      claim_id_hex: string;
      prev_owner_pk_hex: string;
      candidate_pk_hex: string;
      depth: number;
      last_canary_seq: number;
      last_canary_ts: number;
      ack_count: number;
      total_weight: number;
      ack_pks: string[];
      snapshot_cbor_hex: string;
    }>;
  } {
    return this.rpc({ op: "decode_layer_state", state_hex: stateHex });
  }

  prepareOwnerCanary(input: {
    layerIdHex: string;
    ownerPkHex: string;
    seq: number;
    declaredTs: number;
    cadenceDays: number;
    anchor0Hex: string;
    anchor1Hex: string;
  }): { signing_bytes_hex: string } {
    return this.rpc({
      op: "prepare_owner_canary",
      layer_id_hex: input.layerIdHex,
      owner_pk_hex: input.ownerPkHex,
      seq: input.seq,
      declared_ts: input.declaredTs,
      cadence_days: input.cadenceDays,
      anchor0_hex: input.anchor0Hex,
      anchor1_hex: input.anchor1Hex,
    });
  }

  finalizeLayerCanaryUpdate(input: {
    layerIdHex: string;
    ownerPkHex: string;
    seq: number;
    declaredTs: number;
    cadenceDays: number;
    anchor0Hex: string;
    anchor1Hex: string;
    sigHex: string;
    successionSnapshotCborHex?: string;
  }): { canary_id_hex: string; state_hex: string } {
    return this.rpc({
      op: "finalize_layer_canary_update",
      layer_id_hex: input.layerIdHex,
      owner_pk_hex: input.ownerPkHex,
      seq: input.seq,
      declared_ts: input.declaredTs,
      cadence_days: input.cadenceDays,
      anchor0_hex: input.anchor0Hex,
      anchor1_hex: input.anchor1Hex,
      sig_hex: input.sigHex,
      succession_snapshot_cbor_hex: input.successionSnapshotCborHex ?? null,
    });
  }

  prepareModFilterEvent(input: {
    layerIdHex: string;
    authorityPkHex: string;
    rev: number;
    declaredTs: number;
    targetPointIdHex: string;
    targetMediaHashHex?: string;
    action: "Hide" | "Unhide" | "PermanentIllegalMedia";
    reasonCode: number;
  }): { signing_bytes_hex: string } {
    return this.rpc({
      op: "prepare_mod_filter_event",
      layer_id_hex: input.layerIdHex,
      authority_pk_hex: input.authorityPkHex,
      rev: input.rev,
      declared_ts: input.declaredTs,
      target_point_id_hex: input.targetPointIdHex,
      target_media_hash_hex: input.targetMediaHashHex ?? null,
      action: input.action,
      reason_code: input.reasonCode,
    });
  }

  finalizeModFilterContract(input: {
    layerIdHex: string;
    authorityPkHex: string;
    rev: number;
    declaredTs: number;
    targetPointIdHex: string;
    targetMediaHashHex?: string;
    action: "Hide" | "Unhide" | "PermanentIllegalMedia";
    reasonCode: number;
    sigHex: string;
  }): { event_id_hex: string; params_hex: string; state_delta_hex: string } {
    return this.rpc({
      op: "finalize_mod_filter_contract",
      layer_id_hex: input.layerIdHex,
      authority_pk_hex: input.authorityPkHex,
      rev: input.rev,
      declared_ts: input.declaredTs,
      target_point_id_hex: input.targetPointIdHex,
      target_media_hash_hex: input.targetMediaHashHex ?? null,
      action: input.action,
      reason_code: input.reasonCode,
      sig_hex: input.sigHex,
    });
  }

  decodeModFilterState(stateHex: string): {
    events: Array<{
      rev: number;
      declared_ts: number;
      action: "Hide" | "Unhide" | "PermanentIllegalMedia";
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
  } {
    return this.rpc({ op: "decode_mod_filter_state", state_hex: stateHex });
  }

  buildMediaChunkContract(input: {
    dataHex: string;
    layerIdHex: string;
    layerOwnerPkHex: string;
    safetyModQuorum?: number;
  }): { blob_hash_hex: string; size_bytes: number; params_hex: string; state_hex: string } {
    return this.rpc({
      op: "build_media_chunk_contract",
      data_hex: input.dataHex,
      layer_id_hex: input.layerIdHex,
      layer_owner_pk_hex: input.layerOwnerPkHex,
      safety_mod_quorum: input.safetyModQuorum ?? 1,
    });
  }

  decodeMediaChunkState(stateHex: string): {
    retired: boolean;
    retirement_reason?: string | null;
    data_hex?: string | null;
    size_bytes: number;
    blake3_hex?: string | null;
  } {
    return this.rpc({ op: "decode_media_chunk_state", state_hex: stateHex });
  }

  prepareMediaRetirement(input: {
    layerIdHex: string;
    chunkHashHex: string;
    reason: string;
  }): { signing_bytes_hex: string } {
    return this.rpc({
      op: "prepare_media_retirement",
      layer_id_hex: input.layerIdHex,
      chunk_hash_hex: input.chunkHashHex,
      reason: input.reason,
    });
  }

  finalizeMediaRetirementUpdate(input: {
    layerIdHex: string;
    chunkHashHex: string;
    reason: string;
    ownerPkHex: string;
    ownerSigHex: string;
    layerOwnerPkHex?: string;
    delegationsCborHex?: string[];
  }): { retirement_id_hex: string; state_hex: string } {
    return this.rpc({
      op: "finalize_media_retirement_update",
      layer_id_hex: input.layerIdHex,
      chunk_hash_hex: input.chunkHashHex,
      reason: input.reason,
      owner_pk_hex: input.ownerPkHex,
      owner_sig_hex: input.ownerSigHex,
      layer_owner_pk_hex: input.layerOwnerPkHex ?? null,
      delegations_cbor_hex: input.delegationsCborHex ?? [],
    });
  }

  deriveMediaChunkContract(input: {
    mediaChunkWasmHex?: string;
    codeHashHex?: string;
    blobHashHex: string;
    layerIdHex: string;
    layerOwnerPkHex: string;
    safetyModQuorum?: number;
  }): { contract_id: string; contract_key_hex: string; params_hex: string } {
    return this.rpc({
      op: "derive_media_chunk_contract",
      media_chunk_wasm_hex: input.mediaChunkWasmHex ?? "",
      code_hash_hex: input.codeHashHex ?? null,
      blob_hash_hex: input.blobHashHex,
      layer_id_hex: input.layerIdHex,
      layer_owner_pk_hex: input.layerOwnerPkHex,
      safety_mod_quorum: input.safetyModQuorum ?? 1,
    });
  }

  deriveSpatialBucketContract(input: {
    spatialBucketWasmHex?: string;
    codeHashHex?: string;
    layerIdHex: string;
    h3CellU64: string;
    epoch?: number;
    floorQ8: number;
    layerOwnerPkHex: string;
  }): { contract_id: string; contract_key_hex: string; params_hex: string } {
    return this.rpc({
      op: "derive_spatial_bucket_contract",
      spatial_bucket_wasm_hex: input.spatialBucketWasmHex ?? "",
      code_hash_hex: input.codeHashHex ?? null,
      layer_id_hex: input.layerIdHex,
      h3_cell_u64: input.h3CellU64,
      epoch: input.epoch ?? 0,
      floor_q8: input.floorQ8,
      layer_owner_pk_hex: input.layerOwnerPkHex,
    });
  }

  deriveShardManifestContract(input: {
    shardManifestWasmHex?: string;
    codeHashHex?: string;
    layerIdHex: string;
  }): { contract_id: string; contract_key_hex: string; params_hex: string } {
    return this.rpc({
      op: "derive_shard_manifest_contract",
      shard_manifest_wasm_hex: input.shardManifestWasmHex ?? "",
      code_hash_hex: input.codeHashHex ?? null,
      layer_id_hex: input.layerIdHex,
    });
  }

  prepareActiveShardEntry(input: {
    layerIdHex: string;
    cellU64: string;
    epoch: number;
    floorQ8: number;
    declarerPkHex: string;
    ownerPkHex?: string;
    powNonce?: number;
  }): { pow_challenge_hex: string; signing_bytes_hex: string; min_pow_q8: number } {
    return this.rpc({
      op: "prepare_active_shard_entry",
      layer_id_hex: input.layerIdHex,
      cell_u64: input.cellU64,
      epoch: input.epoch,
      floor_q8: input.floorQ8,
      declarer_pk_hex: input.declarerPkHex,
      owner_pk_hex: input.ownerPkHex ?? null,
      pow_nonce: input.powNonce ?? null,
    });
  }

  finalizeActiveShardManifest(input: {
    layerIdHex: string;
    cellU64: string;
    epoch: number;
    floorQ8: number;
    declarerPkHex: string;
    ownerPkHex?: string;
    powNonce: number;
    sigHex: string;
  }): { entry_id_hex: string; params_hex: string; state_delta_hex: string } {
    return this.rpc({
      op: "finalize_active_shard_manifest",
      layer_id_hex: input.layerIdHex,
      cell_u64: input.cellU64,
      epoch: input.epoch,
      floor_q8: input.floorQ8,
      declarer_pk_hex: input.declarerPkHex,
      owner_pk_hex: input.ownerPkHex ?? null,
      pow_nonce: input.powNonce,
      sig_hex: input.sigHex,
    });
  }

  decodeShardManifestState(stateHex: string): {
    active_shards: Array<{
      cell_u64: string;
      epoch: number;
      floor_q8: number;
      declarer_pk_hex: string;
      owner_pk_hex?: string | null;
    }>;
  } {
    return this.rpc({ op: "decode_shard_manifest_state", state_hex: stateHex });
  }

  deriveLdiAnnounceContract(input: {
    ldiWasmHex?: string;
    codeHashHex?: string;
    tier: number;
    centerLatE7: number;
    centerLonE7: number;
    cellU64Override?: string;
    epoch?: number;
  }): {
    contract_id: string;
    contract_key_hex: string;
    params_hex: string;
    cell_u64: string;
    min_announce_pow_q8: number;
    min_update_pow_q8: number;
  } {
    return this.rpc({
      op: "derive_ldi_announce_contract",
      ldi_wasm_hex: input.ldiWasmHex ?? "",
      code_hash_hex: input.codeHashHex ?? null,
      tier: input.tier,
      center_lat_e7: Math.round(input.centerLatE7),
      center_lon_e7: Math.round(input.centerLonE7),
      cell_u64_override: input.cellU64Override ?? null,
      epoch: input.epoch ?? 0,
    });
  }

  prepareLdiAnnounce(input: {
    genesisCborHex: string;
    epoch?: number;
    seq: number;
    signerPkHex: string;
    declaredDay: number;
    ptBucket?: number;
    contribBucket?: number;
    entrySigHex?: string;
    successionSnapshotCborHex?: string;
    status?: number;
  }): {
    signing_bytes_hex: string;
    update_pow_challenge_hex: string;
    min_update_pow_q8: number;
    cell_u64: string;
  } {
    return this.rpc({
      op: "prepare_ldi_announce",
      genesis_cbor_hex: input.genesisCborHex,
      epoch: input.epoch ?? 0,
      seq: input.seq,
      signer_pk_hex: input.signerPkHex,
      declared_day: input.declaredDay,
      pt_bucket: input.ptBucket ?? 1,
      contrib_bucket: input.contribBucket ?? 1,
      entry_sig_hex: input.entrySigHex ?? null,
      succession_snapshot_cbor_hex: input.successionSnapshotCborHex ?? null,
      status: input.status ?? 0,
    });
  }

  finalizeLdiAnnounce(input: {
    genesisCborHex: string;
    epoch?: number;
    seq: number;
    signerPkHex: string;
    declaredDay: number;
    ptBucket?: number;
    contribBucket?: number;
    entrySigHex: string;
    updatePowNonce: number;
    successionSnapshotCborHex?: string;
    status?: number;
  }): {
    layer_id_hex: string;
    record_cbor_hex: string;
    params_hex: string;
    state_delta_hex: string;
  } {
    return this.rpc({
      op: "finalize_ldi_announce",
      genesis_cbor_hex: input.genesisCborHex,
      epoch: input.epoch ?? 0,
      seq: input.seq,
      signer_pk_hex: input.signerPkHex,
      declared_day: input.declaredDay,
      pt_bucket: input.ptBucket ?? 1,
      contrib_bucket: input.contribBucket ?? 1,
      entry_sig_hex: input.entrySigHex,
      update_pow_nonce: input.updatePowNonce,
      succession_snapshot_cbor_hex: input.successionSnapshotCborHex ?? null,
      status: input.status ?? 0,
    });
  }

  decodeLdiAnnounceState(
    stateHex: string,
    layerWasmHex?: string,
    layerCodeHashHex?: string
  ): {
    entries: Array<{
      layer_id_hex: string;
      creator_pk_hex: string;
      active_owner_pk_hex?: string;
      tier: number;
      cell_u64: string;
      area_km2: number;
      weight_class: "Light" | "Heavy";
      point_pow_floor_q8: number;
      genesis_pow_bits?: number;
      protected_slot?: boolean;
      seq: number;
      status: number;
      last_activity_day?: number;
      vitality_score: number;
      center_lat: number;
      center_lon: number;
      genesis_cbor_hex?: string;
      record_cbor_hex: string;
      layer_contract_id?: string | null;
      layer_contract_key_hex?: string | null;
    }>;
    vitality_ping_count: number;
  } {
    return this.rpc({
      op: "decode_ldi_announce_state",
      state_hex: stateHex,
      layer_wasm_hex: layerWasmHex ?? null,
      layer_code_hash_hex: layerCodeHashHex ?? null,
    });
  }

  buildLdiVitalityPing(input: {
    recordCborHex: string;
    layerIdHex: string;
    epoch72h: number;
    kind: number;
    authorTagHex: string;
    powNonce?: number;
  }): {
    pow_challenge_hex?: string;
    min_pow_q8?: number;
    state_delta_hex?: string;
    weight?: number;
  } {
    return this.rpc({
      op: "build_ldi_vitality_ping",
      record_cbor_hex: input.recordCborHex,
      layer_id_hex: input.layerIdHex,
      epoch_72h: input.epoch72h,
      kind: input.kind,
      author_tag_hex: input.authorTagHex,
      pow_nonce: input.powNonce ?? null,
    });
  }

  derivePowSignalContract(input: {
    powSignalWasmHex?: string;
    codeHashHex?: string;
    epoch72h: number;
  }): { contract_id: string; contract_key_hex: string; params_hex: string } {
    return this.rpc({
      op: "derive_pow_signal_contract",
      pow_signal_wasm_hex: input.powSignalWasmHex ?? "",
      code_hash_hex: input.codeHashHex ?? null,
      epoch_72h: input.epoch72h,
    });
  }

  buildPowSignalBallot(input: {
    epoch72h: number;
    targetLayerIdHex: string;
    direction: 1 | 2;
    ballotSalt: number;
    powNonce?: number;
    btcAnchorHeight?: number;
    btcAnchorHashPrefixHex?: string;
  }): {
    pow_challenge_hex?: string;
    min_pow_q8?: number;
    ballot_id_hex?: string;
    work_units?: number;
    params_hex?: string;
    state_delta_hex?: string;
  } {
    return this.rpc({
      op: "build_pow_signal_ballot",
      epoch_72h: input.epoch72h,
      target_layer_id_hex: input.targetLayerIdHex,
      direction: input.direction,
      ballot_salt: input.ballotSalt,
      pow_nonce: input.powNonce ?? null,
      btc_anchor_height: input.btcAnchorHeight ?? null,
      btc_anchor_hash_prefix_hex: input.btcAnchorHashPrefixHex ?? null,
    });
  }

  decodePowSignalState(
    stateHex: string,
    epoch72h: number,
    verifiedBtcAnchors?: Array<{ height: number; hash_prefix_hex: string }>
  ): {
    targets: Array<{
      target_id_hex: string;
      deboost_units: number;
      defend_units: number;
      btc_anchored_deboost_units?: number;
      btc_anchored_defend_units?: number;
      btc_anchored_ballots?: number;
    }>;
  } {
    return this.rpc({
      op: "decode_pow_signal_state",
      state_hex: stateHex,
      epoch_72h: epoch72h,
      verified_btc_anchors: verifiedBtcAnchors ?? [],
    });
  }

  deriveStreetIndexContract(opts: {
    codeHashHex?: string;
    streetIndexWasmHex?: string;
    z10X: number;
    z10Y: number;
  }): { contract_id: string; contract_key_hex: string; params_hex: string } {
    return this.rpc({
      op: "derive_street_index_contract",
      code_hash_hex: opts.codeHashHex,
      street_index_wasm_hex: opts.streetIndexWasmHex ?? "",
      z10_x: opts.z10X,
      z10_y: opts.z10Y,
    });
  }

  buildStreetTileEntryState(opts: {
    z10X: number;
    z10Y: number;
    zoom: number;
    x: number;
    y: number;
    chunkBlake3Hex: string;
    chunkContractId: string;
    publisherPkHex: string;
    createdDay: number;
    roadCount: number;
    sizeBytes: number;
    detailLevel: number;
    powNonce?: number;
    sigHex?: string;
  }): {
    signing_payload_hex?: string;
    pow_challenge_hex?: string;
    state_hex?: string;
    params_hex: string;
    pow_bits?: number;
  } {
    return this.rpc({
      op: "build_street_tile_entry_state",
      z10_x: opts.z10X,
      z10_y: opts.z10Y,
      zoom: opts.zoom,
      x: opts.x,
      y: opts.y,
      chunk_blake3_hex: opts.chunkBlake3Hex,
      chunk_contract_id: opts.chunkContractId,
      publisher_pk_hex: opts.publisherPkHex,
      created_day: opts.createdDay,
      road_count: opts.roadCount,
      size_bytes: opts.sizeBytes,
      detail_level: opts.detailLevel,
      pow_nonce: opts.powNonce,
      sig_hex: opts.sigHex,
    });
  }

  buildStreetVoteState(opts: {
    z10X: number;
    z10Y: number;
    epoch72h: number;
    zoom: number;
    x: number;
    y: number;
    chunkBlake3Hex: string;
    authorTagHex: string;
    kind: 1 | 2;
    powNonce?: number;
  }): {
    pow_challenge_hex?: string;
    state_hex?: string;
    params_hex: string;
    pow_bits?: number;
  } {
    return this.rpc({
      op: "build_street_vote_state",
      z10_x: opts.z10X,
      z10_y: opts.z10Y,
      epoch_72h: opts.epoch72h,
      zoom: opts.zoom,
      x: opts.x,
      y: opts.y,
      chunk_blake3_hex: opts.chunkBlake3Hex,
      author_tag_hex: opts.authorTagHex,
      kind: opts.kind,
      pow_nonce: opts.powNonce,
    });
  }

  decodeStreetIndexState(
    stateHex: string,
    z10X: number,
    z10Y: number,
    nowEpoch72h?: number
  ): {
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
  } {
    return this.rpc({
      op: "decode_street_index_state",
      state_hex: stateHex,
      z10_x: z10X,
      z10_y: z10Y,
      now_epoch_72h: nowEpoch72h,
    });
  }

  deriveFreenetBitcoinPointer(bridgeVkB58: string): {
    pointer_contract_id: string;
    pointer_contract_key_hex: string;
    bridge_vk_hex: string;
  } {
    return this.rpc({
      op: "derive_freenet_bitcoin_pointer",
      bridge_vk_b58: bridgeVkB58,
    });
  }

  resolveFreenetBitcoinTipContract(input: {
    pointerStateHex: string;
    bridgeVkB58: string;
    network?: "bitcoin" | "signet" | "testnet4" | "regtest";
  }): {
    pointer_version: number;
    tip_code_hash_hex: string;
    tip_contract_id: string;
    tip_contract_key_hex: string;
  } {
    return this.rpc({
      op: "resolve_freenet_bitcoin_tip_contract",
      pointer_state_hex: input.pointerStateHex,
      bridge_vk_b58: input.bridgeVkB58,
      network: input.network ?? "bitcoin",
    });
  }

  decodeFreenetBitcoinTipState(input: {
    stateHex: string;
    bridgeVkB58: string;
    network?: "bitcoin" | "signet" | "testnet4" | "regtest";
  }): {
    tip_height: number | null;
    anchor: { height: number; hash_prefix_hex: string; block_time: number } | null;
    verified_blocks: Array<{ height: number; hash_prefix_hex: string; block_time: number }>;
  } {
    return this.rpc({
      op: "decode_freenet_bitcoin_tip_state",
      state_hex: input.stateHex,
      bridge_vk_b58: input.bridgeVkB58,
      network: input.network ?? "bitcoin",
    });
  }

  extractExifCaptureDay(imageHex: string): {
    capture_day_utc: number | null;
    raw_exif_datetime: string | null;
    source: "exif_datetime_original" | "none";
  } {
    return this.rpc({ op: "extract_exif_capture_day", image_hex: imageHex });
  }

  inspectC2paManifest(dataHex: string): {
    present: boolean;
    status: "none" | "c2pa_cose_signed" | "c2pa_unsigned" | "invalid";
    manifest_hash_hex: string | null;
    manifest_jumb_hex: string | null;
    manifest_bytes: number;
    claim_generator: string | null;
    title: string | null;
    signing_alg: string | null;
    has_cose_signature: boolean;
    has_data_hash_assertion: boolean;
    labels: string[];
  } {
    return this.rpc({ op: "inspect_c2pa_manifest", data_hex: dataHex });
  }

  deriveModFilterContract(input: {
    modFilterWasmHex?: string;
    codeHashHex?: string;
    layerIdHex: string;
    authorityPkHex: string;
  }): { contract_id: string; contract_key_hex: string; params_hex: string } {
    return this.rpc({
      op: "derive_mod_filter_contract",
      mod_filter_wasm_hex: input.modFilterWasmHex ?? "",
      code_hash_hex: input.codeHashHex ?? null,
      layer_id_hex: input.layerIdHex,
      authority_pk_hex: input.authorityPkHex,
    });
  }

  prepareModNoteAction(input: {
    layerIdHex: string;
    targetPointIdHex: string;
    note: string;
    declaredTs: number;
    actorPkHex: string;
  }): { signing_bytes_hex: string } {
    return this.rpc({
      op: "prepare_mod_note_action",
      layer_id_hex: input.layerIdHex,
      target_point_id_hex: input.targetPointIdHex,
      note: input.note,
      declared_ts: input.declaredTs,
      actor_pk_hex: input.actorPkHex,
    });
  }

  finalizeModFilterOverlayAction(input: {
    layerIdHex: string;
    authorityPkHex: string;
    targetPointIdHex: string;
    note: string;
    declaredTs: number;
    actorPkHex: string;
    sigHex: string;
  }): { action_id_hex: string; params_hex: string; state_delta_hex: string } {
    return this.rpc({
      op: "finalize_mod_filter_overlay_action",
      layer_id_hex: input.layerIdHex,
      authority_pk_hex: input.authorityPkHex,
      target_point_id_hex: input.targetPointIdHex,
      note: input.note,
      declared_ts: input.declaredTs,
      actor_pk_hex: input.actorPkHex,
      sig_hex: input.sigHex,
    });
  }

  prepareRaidPowEpoch(input: {
    layerIdHex: string;
    powEpoch: number;
    powEpochNonceHex: string;
    elevatedPointPowQ8: number;
    ownerPkHex: string;
  }): { signing_bytes_hex: string } {
    return this.rpc({
      op: "prepare_raid_pow_epoch",
      layer_id_hex: input.layerIdHex,
      pow_epoch: input.powEpoch,
      pow_epoch_nonce_hex: input.powEpochNonceHex,
      elevated_point_pow_q8: input.elevatedPointPowQ8,
      owner_pk_hex: input.ownerPkHex,
    });
  }

  finalizeLayerRaidUpdate(input: {
    layerIdHex: string;
    powEpoch: number;
    powEpochNonceHex: string;
    elevatedPointPowQ8: number;
    minFloorQ8: number;
    ownerPkHex: string;
    sigHex: string;
    successionSnapshotCborHex?: string;
  }): { epoch_id_hex: string; state_hex: string } {
    return this.rpc({
      op: "finalize_layer_raid_update",
      layer_id_hex: input.layerIdHex,
      pow_epoch: input.powEpoch,
      pow_epoch_nonce_hex: input.powEpochNonceHex,
      elevated_point_pow_q8: input.elevatedPointPowQ8,
      min_floor_q8: input.minFloorQ8,
      owner_pk_hex: input.ownerPkHex,
      sig_hex: input.sigHex,
      succession_snapshot_cbor_hex: input.successionSnapshotCborHex ?? null,
    });
  }

  decodePointCellCenter(cellU64: string): { lat: number; lon: number } {
    return this.rpc({ op: "decode_point_cell_center", cell_u64: cellU64 });
  }

  preparePresidioAdvance(input: {
    layerIdHex: string;
    presidioEpoch: number;
    signerPkHex: string;
  }): { signing_bytes_hex: string } {
    return this.rpc({
      op: "prepare_presidio_advance",
      layer_id_hex: input.layerIdHex,
      presidio_epoch: input.presidioEpoch,
      signer_pk_hex: input.signerPkHex,
    });
  }

  finalizeLayerPresidioAdvance(input: {
    layerIdHex: string;
    presidioEpoch: number;
    signerPkHex: string;
    sigHex: string;
    successionSnapshotCborHex?: string;
  }): { advance_id_hex: string; state_hex: string } {
    return this.rpc({
      op: "finalize_layer_presidio_advance",
      layer_id_hex: input.layerIdHex,
      presidio_epoch: input.presidioEpoch,
      signer_pk_hex: input.signerPkHex,
      sig_hex: input.sigHex,
      succession_snapshot_cbor_hex: input.successionSnapshotCborHex ?? null,
    });
  }

  prepareRedactAction(input: {
    layerIdHex: string;
    targetPointIdHex: string;
    phrases: string[];
    declaredTs: number;
    actorPkHex: string;
  }): { signing_bytes_hex: string } {
    return this.rpc({
      op: "prepare_redact_action",
      layer_id_hex: input.layerIdHex,
      target_point_id_hex: input.targetPointIdHex,
      phrases: input.phrases,
      declared_ts: input.declaredTs,
      actor_pk_hex: input.actorPkHex,
    });
  }

  finalizeModFilterRedactAction(input: {
    layerIdHex: string;
    authorityPkHex: string;
    targetPointIdHex: string;
    phrases: string[];
    declaredTs: number;
    actorPkHex: string;
    sigHex: string;
  }): { action_id_hex: string; params_hex: string; state_delta_hex: string } {
    return this.rpc({
      op: "finalize_mod_filter_redact_action",
      layer_id_hex: input.layerIdHex,
      authority_pk_hex: input.authorityPkHex,
      target_point_id_hex: input.targetPointIdHex,
      phrases: input.phrases,
      declared_ts: input.declaredTs,
      actor_pk_hex: input.actorPkHex,
      sig_hex: input.sigHex,
    });
  }

  deriveSignalContract(input: {
    signalWasmHex?: string;
    codeHashHex?: string;
    layerIdHex: string;
  }): { contract_id: string; contract_key_hex: string; params_hex: string } {
    return this.rpc({
      op: "derive_signal_contract",
      signal_wasm_hex: input.signalWasmHex ?? "",
      code_hash_hex: input.codeHashHex ?? null,
      layer_id_hex: input.layerIdHex,
    });
  }

  prepareSignalRecord(input: {
    layerIdHex: string;
    kind: "Countersign" | "Dispute" | "Report" | "VoteUp" | "VoteDown" | "AbandonAck" | "ForkMigrationAck";
    targetIdHex: string;
    authorPkHex: string;
    seq: number;
    declaredDay: number;
    reasonCode: number;
    payloadHashHex?: string;
    powNonce?: number;
  }): { pow_challenge_hex: string; signing_bytes_hex: string; min_pow_q8: number } {
    return this.rpc({
      op: "prepare_signal_record",
      layer_id_hex: input.layerIdHex,
      kind: input.kind,
      target_id_hex: input.targetIdHex,
      author_pk_hex: input.authorPkHex,
      seq: input.seq,
      declared_day: input.declaredDay,
      reason_code: input.reasonCode,
      payload_hash_hex: input.payloadHashHex ?? null,
      pow_nonce: input.powNonce ?? null,
    });
  }

  finalizeSignalRecord(input: {
    layerIdHex: string;
    kind: "Countersign" | "Dispute" | "Report" | "VoteUp" | "VoteDown" | "AbandonAck" | "ForkMigrationAck";
    targetIdHex: string;
    authorPkHex: string;
    seq: number;
    declaredDay: number;
    reasonCode: number;
    payloadHashHex?: string;
    powNonce: number;
    sigHex: string;
  }): { signal_id_hex: string; params_hex: string; state_delta_hex: string } {
    return this.rpc({
      op: "finalize_signal_record",
      layer_id_hex: input.layerIdHex,
      kind: input.kind,
      target_id_hex: input.targetIdHex,
      author_pk_hex: input.authorPkHex,
      seq: input.seq,
      declared_day: input.declaredDay,
      reason_code: input.reasonCode,
      payload_hash_hex: input.payloadHashHex ?? null,
      pow_nonce: input.powNonce,
      sig_hex: input.sigHex,
    });
  }

  decodeSignalState(stateHex: string): {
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
    successions?: Array<{
      claim_id_hex: string;
      candidate_pk_hex: string;
      depth: number;
      ack_count: number;
      ack_pks: string[];
      max_declared_day: number;
    }>;
  } {
    return this.rpc({ op: "decode_signal_state", state_hex: stateHex });
  }

  prepareSafetyModDelegation(input: {
    layerIdHex: string;
    ownerPkHex: string;
    modPkHex: string;
    delegatedSeq: number;
  }): { signing_bytes_hex: string } {
    return this.rpc({
      op: "prepare_safety_mod_delegation",
      layer_id_hex: input.layerIdHex,
      owner_pk_hex: input.ownerPkHex,
      mod_pk_hex: input.modPkHex,
      delegated_seq: input.delegatedSeq,
    });
  }

  finalizeLayerSafetyModDelegation(input: {
    layerIdHex: string;
    ownerPkHex: string;
    modPkHex: string;
    delegatedSeq: number;
    sigHex: string;
    successionSnapshotCborHex?: string;
  }): { delegation_id_hex: string; delegation_cbor_hex: string; state_hex: string } {
    return this.rpc({
      op: "finalize_layer_safety_mod_delegation",
      layer_id_hex: input.layerIdHex,
      owner_pk_hex: input.ownerPkHex,
      mod_pk_hex: input.modPkHex,
      delegated_seq: input.delegatedSeq,
      sig_hex: input.sigHex,
      succession_snapshot_cbor_hex: input.successionSnapshotCborHex ?? null,
    });
  }

  prepareSafetyModRevocation(input: {
    layerIdHex: string;
    targetDelegationIdHex: string;
    ownerPkHex: string;
  }): { signing_bytes_hex: string } {
    return this.rpc({
      op: "prepare_safety_mod_revocation",
      layer_id_hex: input.layerIdHex,
      target_delegation_id_hex: input.targetDelegationIdHex,
      owner_pk_hex: input.ownerPkHex,
    });
  }

  finalizeLayerSafetyModRevocation(input: {
    layerIdHex: string;
    targetDelegationIdHex: string;
    ownerPkHex: string;
    sigHex: string;
    successionSnapshotCborHex?: string;
  }): { revocation_id_hex: string; state_hex: string } {
    return this.rpc({
      op: "finalize_layer_safety_mod_revocation",
      layer_id_hex: input.layerIdHex,
      target_delegation_id_hex: input.targetDelegationIdHex,
      owner_pk_hex: input.ownerPkHex,
      sig_hex: input.sigHex,
      succession_snapshot_cbor_hex: input.successionSnapshotCborHex ?? null,
    });
  }

  // --- Live ForkNotice (JoinContract) ---

  deriveJoinContract(input: {
    joinWasmHex?: string;
    codeHashHex?: string;
    parentLayerIdHex: string;
  }): {
    contract_id: string;
    contract_key_hex: string;
    params_hex: string;
    join_id_hex: string;
    min_proposal_pow_q8: number;
    min_genesis_pow_q8: number;
  } {
    return this.rpc({
      op: "derive_join_contract",
      join_wasm_hex: input.joinWasmHex ?? "",
      code_hash_hex: input.codeHashHex ?? null,
      parent_layer_id_hex: input.parentLayerIdHex,
    });
  }

  prepareForkNotice(input: {
    parentLayerIdHex: string;
    forkGenesisCborHex: string;
    forkGenesisTs: number;
    declaredDay?: number;
    powNonce?: number;
  }): {
    join_id_hex: string;
    parent_layer_id_hex: string;
    fork_layer_id_hex: string;
    signer_pk_hex: string;
    declared_day: number;
    pow_challenge_hex: string;
    signing_bytes_hex: string;
    min_pow_q8: number;
  } {
    return this.rpc({
      op: "prepare_fork_notice",
      parent_layer_id_hex: input.parentLayerIdHex,
      fork_genesis_cbor_hex: input.forkGenesisCborHex,
      fork_genesis_ts: input.forkGenesisTs,
      declared_day: input.declaredDay ?? null,
      pow_nonce: input.powNonce ?? null,
    });
  }

  finalizeJoinForkNotice(input: {
    parentLayerIdHex: string;
    forkGenesisCborHex: string;
    forkGenesisTs: number;
    declaredDay?: number;
    powNonce: number;
    sigHex: string;
  }): {
    notice_id_hex: string;
    join_id_hex: string;
    parent_layer_id_hex: string;
    fork_layer_id_hex: string;
    params_hex: string;
    state_delta_hex: string;
  } {
    return this.rpc({
      op: "finalize_join_fork_notice",
      parent_layer_id_hex: input.parentLayerIdHex,
      fork_genesis_cbor_hex: input.forkGenesisCborHex,
      fork_genesis_ts: input.forkGenesisTs,
      declared_day: input.declaredDay ?? null,
      pow_nonce: input.powNonce,
      sig_hex: input.sigHex,
    });
  }

  decodeJoinState(
    stateHex: string,
    layerWasmHex?: string,
    layerCodeHashHex?: string
  ): {
    fork_notices: Array<{
      notice_id_hex: string;
      parent_layer_id_hex: string;
      fork_layer_id_hex: string;
      signer_pk_hex: string;
      fork_genesis_ts: number;
      declared_day: number;
      parent_snapshot_tips_hex: string[];
      has_quorum_fallback: boolean;
      tier: number;
      area_km2: number;
      center_lat: number;
      center_lon: number;
      fork_genesis_cbor_hex: string;
      fork_layer_contract_id?: string | null;
      fork_layer_contract_key_hex?: string | null;
    }>;
    member_count: number;
  } {
    return this.rpc({
      op: "decode_join_state",
      state_hex: stateHex,
      layer_wasm_hex: layerWasmHex ?? null,
      layer_code_hash_hex: layerCodeHashHex ?? null,
    });
  }

  // --- Live Succession (SignalContract AbandonAck + LayerContract v0.2 SuccessionSnapshot) ---

  computeSuccessionClaimId(input: {
    layerIdHex: string;
    depth: number;
    prevOwnerPkHex: string;
    lastCanarySeq: number;
    lastCanaryTs: number;
    candidatePkHex: string;
  }): {
    claim_id_hex: string;
    depth: number;
    prev_owner_pk_hex: string;
    candidate_pk_hex: string;
  } {
    return this.rpc({
      op: "compute_succession_claim_id",
      layer_id_hex: input.layerIdHex,
      depth: input.depth,
      prev_owner_pk_hex: input.prevOwnerPkHex,
      last_canary_seq: input.lastCanarySeq,
      last_canary_ts: input.lastCanaryTs,
      candidate_pk_hex: input.candidatePkHex,
    });
  }

  prepareSuccessionAck(input: {
    layerIdHex: string;
    claimIdHex: string;
    candidatePkHex: string;
    depth: number;
    ackerPkHex: string;
    seq: number;
    declaredDay: number;
    powNonce?: number;
  }): {
    pow_challenge_hex: string;
    signing_bytes_hex: string;
    min_pow_q8: number;
  } {
    return this.rpc({
      op: "prepare_succession_ack",
      layer_id_hex: input.layerIdHex,
      claim_id_hex: input.claimIdHex,
      candidate_pk_hex: input.candidatePkHex,
      depth: input.depth,
      acker_pk_hex: input.ackerPkHex,
      seq: input.seq,
      declared_day: input.declaredDay,
      pow_nonce: input.powNonce ?? null,
    });
  }

  finalizeSuccessionAck(input: {
    layerIdHex: string;
    claimIdHex: string;
    candidatePkHex: string;
    depth: number;
    ackerPkHex: string;
    seq: number;
    declaredDay: number;
    powNonce: number;
    sigHex: string;
  }): {
    signal_id_hex: string;
    claim_id_hex: string;
    params_hex: string;
    state_delta_hex: string;
  } {
    return this.rpc({
      op: "finalize_succession_ack",
      layer_id_hex: input.layerIdHex,
      claim_id_hex: input.claimIdHex,
      candidate_pk_hex: input.candidatePkHex,
      depth: input.depth,
      acker_pk_hex: input.ackerPkHex,
      seq: input.seq,
      declared_day: input.declaredDay,
      pow_nonce: input.powNonce,
      sig_hex: input.sigHex,
    });
  }

  prepareWeightedAck(input: {
    claimIdHex: string;
    layerIdHex: string;
    observedCanarySeq: number;
    lastCanaryTs: number;
    ackerPkHex: string;
    evidenceHeadersCborHex: string[];
    declaredDay: number;
    minPointPowQ8: number;
  }): {
    signing_bytes_hex: string;
    base_weight: number;
    header_count: number;
    distinct_days: number;
    selected_headers_cbor_hex: string[];
  } {
    return this.rpc({
      op: "prepare_weighted_ack",
      claim_id_hex: input.claimIdHex,
      layer_id_hex: input.layerIdHex,
      observed_canary_seq: input.observedCanarySeq,
      last_canary_ts: input.lastCanaryTs,
      acker_pk_hex: input.ackerPkHex,
      evidence_headers_cbor_hex: input.evidenceHeadersCborHex,
      declared_day: input.declaredDay,
      min_point_pow_q8: input.minPointPowQ8,
    });
  }

  assembleWeightedAck(input: {
    claimIdHex: string;
    layerIdHex: string;
    observedCanarySeq: number;
    lastCanaryTs: number;
    ackerPkHex: string;
    evidenceHeadersCborHex: string[];
    declaredDay: number;
    minPointPowQ8: number;
    sigHex: string;
  }): {
    ack_cbor_hex: string;
    acker_pk_hex: string;
    claim_id_hex: string;
    base_weight: number;
  } {
    return this.rpc({
      op: "assemble_weighted_ack",
      claim_id_hex: input.claimIdHex,
      layer_id_hex: input.layerIdHex,
      observed_canary_seq: input.observedCanarySeq,
      last_canary_ts: input.lastCanaryTs,
      acker_pk_hex: input.ackerPkHex,
      evidence_headers_cbor_hex: input.evidenceHeadersCborHex,
      declared_day: input.declaredDay,
      min_point_pow_q8: input.minPointPowQ8,
      sig_hex: input.sigHex,
    });
  }

  assembleSuccessionSnapshot(input: {
    layerIdHex: string;
    depth: number;
    prevOwnerPkHex: string;
    lastCanarySeq: number;
    lastCanaryTs: number;
    newOwnerPkHex: string;
    weightedAcksCborHex: string[];
    minPointPowQ8: number;
    qSuccessionMin: number;
  }): {
    claim_id_hex: string;
    ack_count: number;
    total_weight: number;
    q_succession_min: number;
    quorum_met: boolean;
    snapshot_cbor_hex: string;
    state_hex: string | null;
  } {
    return this.rpc({
      op: "assemble_succession_snapshot",
      layer_id_hex: input.layerIdHex,
      depth: input.depth,
      prev_owner_pk_hex: input.prevOwnerPkHex,
      last_canary_seq: input.lastCanarySeq,
      last_canary_ts: input.lastCanaryTs,
      new_owner_pk_hex: input.newOwnerPkHex,
      weighted_acks_cbor_hex: input.weightedAcksCborHex,
      min_point_pow_q8: input.minPointPowQ8,
      q_succession_min: input.qSuccessionMin,
    });
  }

  // --- Opt-in Hybrid PQ EXIF (ML-KEM-768 + X25519 + XChaCha20-Poly1305) ---

  derivePqPublicBundle(seedHex: string): {
    bundle_cbor_hex: string;
    bundle_hash_hex: string;
    x25519_pk_hex: string;
    mlkem768_ek_bytes: number;
  } {
    return this.rpc({
      op: "derive_pq_public_bundle",
      seed_hex: seedHex,
    });
  }

  sealPqExifEnvelope(input: {
    recipientBundleCborHex: string;
    plaintextJson: string;
    entropyHex: string;
    blobHashHex?: string;
  }): {
    envelope_cbor_hex: string;
    envelope_hash_hex: string;
    blob_hash_hex: string;
    recipient_bundle_hash_hex: string;
    mlkem768_ct_bytes: number;
    envelope_bytes: number;
  } {
    return this.rpc({
      op: "seal_pq_exif_envelope",
      recipient_bundle_cbor_hex: input.recipientBundleCborHex,
      plaintext_json: input.plaintextJson,
      entropy_hex: input.entropyHex,
      blob_hash_hex: input.blobHashHex ?? null,
    });
  }

  openPqExifEnvelope(input: {
    recipientSeedHex: string;
    envelopeCborHex: string;
  }): {
    plaintext_json: string;
    blob_hash_hex: string;
    envelope_hash_hex: string;
  } {
    return this.rpc({
      op: "open_pq_exif_envelope",
      recipient_seed_hex: input.recipientSeedHex,
      envelope_cbor_hex: input.envelopeCborHex,
    });
  }

  // --- Heavy Layers: PointHeavyContract (64 KiB + revisions), TileIndexContract, MediaManifestContract (32 MiB) ---

  prepareHeavyPointForDelegate(input: {
    layerIdHex: string;
    vocabIdHex: string;
    vocabCode: number;
    authorPkHex: string;
    latE7: number;
    lonE7: number;
    geometry?: GeometryRpcInput;
    createdTs: number;
    provenance: number;
    bodyText: string;
    secondaryTags: string[];
    dagParentsHex: string[];
    media?: Array<{
      blob_hash_hex: string;
      mime_id: number;
      size_bytes: number;
      kind?: number;
      capture_day_utc?: number | null;
      exif_encrypted_hash_hex?: string | null;
      c2pa_sidecar_hash_hex?: string | null;
      cover_hash_hex?: string | null;
      duration_ms?: number | null;
    }>;
    isEvent?: boolean;
    powNonce?: number;
  }): {
    point_cell_u64: string;
    pow_challenge_hex: string;
    signing_bytes_hex: string;
    estimated_cbor_bytes: number;
  } {
    return this.rpc({
      op: "prepare_heavy_point_for_delegate",
      layer_id_hex: input.layerIdHex,
      vocab_id_hex: input.vocabIdHex,
      vocab_code: input.vocabCode,
      author_pk_hex: input.authorPkHex,
      lat_e7: Math.round(input.latE7),
      lon_e7: Math.round(input.lonE7),
      geometry: input.geometry ?? null,
      created_ts: input.createdTs,
      provenance: input.provenance,
      body_text: input.bodyText,
      secondary_tags: input.secondaryTags,
      dag_parents_hex: input.dagParentsHex,
      media: input.media ?? [],
      is_event: input.isEvent ?? false,
      pow_nonce: input.powNonce ?? null,
    });
  }

  prepareHeavyTileSummary(input: {
    pointHeavyWasmHex: string;
    layerIdHex: string;
    layerOwnerPkHex: string;
    vocabIdHex: string;
    vocabCode: number;
    authorPkHex: string;
    latE7: number;
    lonE7: number;
    geometry?: GeometryRpcInput;
    createdTs: number;
    provenance: number;
    bodyText: string;
    secondaryTags: string[];
    dagParentsHex: string[];
    media?: Array<{
      blob_hash_hex: string;
      mime_id: number;
      size_bytes: number;
      kind?: number;
      capture_day_utc?: number | null;
      exif_encrypted_hash_hex?: string | null;
      c2pa_sidecar_hash_hex?: string | null;
      cover_hash_hex?: string | null;
      duration_ms?: number | null;
    }>;
    isEvent?: boolean;
    floorQ8: number;
    powNonce: number;
    authorSigHex: string;
  }): {
    point_id_hex: string;
    point_cell_u64: string;
    centroid_lat_e7: number;
    centroid_lon_e7: number;
    geom_bit: number;
    media_count: number;
    has_video: boolean;
    cover_hash_hex: string | null;
    header_cbor_hex: string;
    tile_signing_bytes_hex: string;
    point_heavy_params_hex: string;
    point_heavy_state_hex: string;
    point_heavy_contract_id: string;
    point_heavy_contract_key_hex: string;
    cbor_bytes: number;
  } {
    return this.rpc({
      op: "prepare_heavy_tile_summary",
      point_heavy_wasm_hex: input.pointHeavyWasmHex,
      layer_id_hex: input.layerIdHex,
      layer_owner_pk_hex: input.layerOwnerPkHex,
      vocab_id_hex: input.vocabIdHex,
      vocab_code: input.vocabCode,
      author_pk_hex: input.authorPkHex,
      lat_e7: Math.round(input.latE7),
      lon_e7: Math.round(input.lonE7),
      geometry: input.geometry ?? null,
      created_ts: input.createdTs,
      provenance: input.provenance,
      body_text: input.bodyText,
      secondary_tags: input.secondaryTags,
      dag_parents_hex: input.dagParentsHex,
      media: input.media ?? [],
      is_event: input.isEvent ?? false,
      floor_q8: input.floorQ8,
      pow_nonce: input.powNonce,
      author_sig_hex: input.authorSigHex,
    });
  }

  finalizeTileIndexDelta(input: {
    tileIndexWasmHex: string;
    layerIdHex: string;
    h3CellU64: string;
    epoch: number;
    floorQ8: number;
    headerCborHex: string;
    centroidLatE7: number;
    centroidLonE7: number;
    geomBit: number;
    mediaCount: number;
    hasVideo: boolean;
    coverHashHex?: string | null;
    indexSigHex: string;
  }): {
    point_id_hex: string;
    tile_params_hex: string;
    tile_delta_hex: string;
    tile_contract_id: string;
    tile_contract_key_hex: string;
  } {
    return this.rpc({
      op: "finalize_tile_index_delta",
      tile_index_wasm_hex: input.tileIndexWasmHex,
      layer_id_hex: input.layerIdHex,
      h3_cell_u64: input.h3CellU64,
      epoch: input.epoch,
      floor_q8: input.floorQ8,
      header_cbor_hex: input.headerCborHex,
      centroid_lat_e7: input.centroidLatE7,
      centroid_lon_e7: input.centroidLonE7,
      geom_bit: input.geomBit,
      media_count: input.mediaCount,
      has_video: input.hasVideo,
      cover_hash_hex: input.coverHashHex ?? null,
      index_sig_hex: input.indexSigHex,
    });
  }

  deriveTileIndexContract(input: {
    tileIndexWasmHex?: string;
    codeHashHex?: string;
    layerIdHex: string;
    h3CellU64: string;
    epoch: number;
    floorQ8: number;
  }): { contract_id: string; contract_key_hex: string } {
    return this.rpc({
      op: "derive_tile_index_contract",
      tile_index_wasm_hex: input.tileIndexWasmHex ?? "",
      code_hash_hex: input.codeHashHex ?? null,
      layer_id_hex: input.layerIdHex,
      h3_cell_u64: input.h3CellU64,
      epoch: input.epoch,
      floor_q8: input.floorQ8,
    });
  }

  derivePointHeavyContract(input: {
    pointHeavyWasmHex?: string;
    codeHashHex?: string;
    layerIdHex: string;
    pointIdHex: string;
    layerOwnerPkHex: string;
    isEvent: boolean;
    floorQ8: number;
  }): { contract_id: string; contract_key_hex: string } {
    return this.rpc({
      op: "derive_point_heavy_contract",
      point_heavy_wasm_hex: input.pointHeavyWasmHex ?? "",
      code_hash_hex: input.codeHashHex ?? null,
      layer_id_hex: input.layerIdHex,
      point_id_hex: input.pointIdHex,
      layer_owner_pk_hex: input.layerOwnerPkHex,
      is_event: input.isEvent,
      floor_q8: input.floorQ8,
    });
  }

  decodeTileIndexState(stateHex: string): {
    points: Array<{
      point_id_hex: string;
      layer_id_hex: string;
      author_pk_hex: string;
      created_ts: number;
      vocab_code: number;
      provenance: number;
      lat: number;
      lon: number;
      geom_bit: number;
      media_count: number;
      has_video: boolean;
      cover_hash_hex: string | null;
      dag_parents: string[];
      header_cbor_hex: string;
    }>;
  } {
    return this.rpc({ op: "decode_tile_index_state", state_hex: stateHex });
  }

  decodePointHeavyState(stateHex: string): {
    point: {
      point_id_hex: string;
      layer_id_hex: string;
      author_pk_hex: string;
      created_ts: number;
      vocab_code: number;
      provenance: number;
      lat: number;
      lon: number;
      geometry?:
        | { kind: "Point"; coord: { lat: number; lon: number } }
        | { kind: "LineString"; vertices: Array<{ lat: number; lon: number }>; directed: boolean }
        | { kind: "Polygon"; outer: Array<{ lat: number; lon: number }> };
      body_text: string;
      tags: string[];
      dag_parents: string[];
      media?: Array<{
        blob_hash_hex: string;
        mime_id: number;
        size_bytes: number;
        kind: number;
        capture_day_utc?: number | null;
        exif_encrypted_hash_hex?: string | null;
        c2pa_sidecar_hash_hex?: string | null;
        cover_hash_hex?: string | null;
        duration_ms?: number | null;
      }>;
      header_cbor_hex?: string;
    } | null;
    revisions: Array<{
      revision_id_hex: string;
      revision_seq: number;
      author_pk_hex: string;
      created_ts: number;
      new_body_text: string | null;
      new_tags: string[] | null;
    }>;
    transcript_count: number;
    transcripts?: Array<{
      transcript_id_hex: string;
      audio_blob_hash_hex: string;
      lang: string;
      source: "Manual" | "OnDeviceModel";
      text: string;
      declared_day: number;
      author_pk_hex: string;
    }>;
  } {
    return this.rpc({ op: "decode_point_heavy_state", state_hex: stateHex });
  }

  prepareMediaManifest(input: {
    kind: number;
    mimeId: number;
    totalSizeBytes: number;
    chunkHashesHex: string[];
    chunkSizes: number[];
    coverHashHex?: string | null;
    captureDayUtc?: number | null;
    durationMs?: number | null;
    uploaderPkHex: string;
    powNonce?: number;
  }): {
    blob_hash_hex: string;
    min_pow_q8: number;
    pow_challenge_hex: string;
    signing_bytes_hex: string;
  } {
    return this.rpc({
      op: "prepare_media_manifest",
      kind: input.kind,
      mime_id: input.mimeId,
      total_size_bytes: input.totalSizeBytes,
      chunk_hashes_hex: input.chunkHashesHex,
      chunk_sizes: input.chunkSizes,
      cover_hash_hex: input.coverHashHex ?? null,
      capture_day_utc: input.captureDayUtc ?? null,
      duration_ms: input.durationMs ?? null,
      uploader_pk_hex: input.uploaderPkHex,
      pow_nonce: input.powNonce ?? null,
    });
  }

  finalizeMediaManifest(input: {
    mediaManifestWasmHex: string;
    kind: number;
    mimeId: number;
    totalSizeBytes: number;
    chunkHashesHex: string[];
    chunkSizes: number[];
    coverHashHex?: string | null;
    captureDayUtc?: number | null;
    durationMs?: number | null;
    uploaderPkHex: string;
    powNonce: number;
    sigHex: string;
  }): {
    blob_hash_hex: string;
    params_hex: string;
    state_hex: string;
    contract_id: string;
    contract_key_hex: string;
  } {
    return this.rpc({
      op: "finalize_media_manifest",
      media_manifest_wasm_hex: input.mediaManifestWasmHex,
      kind: input.kind,
      mime_id: input.mimeId,
      total_size_bytes: input.totalSizeBytes,
      chunk_hashes_hex: input.chunkHashesHex,
      chunk_sizes: input.chunkSizes,
      cover_hash_hex: input.coverHashHex ?? null,
      capture_day_utc: input.captureDayUtc ?? null,
      duration_ms: input.durationMs ?? null,
      uploader_pk_hex: input.uploaderPkHex,
      pow_nonce: input.powNonce,
      sig_hex: input.sigHex,
    });
  }

  deriveMediaManifestContract(input: {
    mediaManifestWasmHex?: string;
    codeHashHex?: string;
    blobHashHex: string;
  }): { contract_id: string; contract_key_hex: string } {
    return this.rpc({
      op: "derive_media_manifest_contract",
      media_manifest_wasm_hex: input.mediaManifestWasmHex ?? "",
      code_hash_hex: input.codeHashHex ?? null,
      blob_hash_hex: input.blobHashHex,
    });
  }

  decodeMediaManifestState(stateHex: string): {
    blob_hash_hex: string;
    kind: number;
    mime_id: number;
    total_size_bytes: number;
    chunk_hashes_hex: string[];
    chunk_sizes: number[];
    cover_hash_hex: string | null;
    duration_ms: number | null;
    uploader_pk_hex: string;
  } {
    return this.rpc({ op: "decode_media_manifest_state", state_hex: stateHex });
  }

  preparePointRevision(input: {
    layerIdHex: string;
    targetPointIdHex: string;
    revisionSeq: number;
    authorPkHex: string;
    createdTs: number;
    vocabIdHex: string;
    newBodyText: string;
    secondaryTags: string[];
    powNonce?: number;
  }): { pow_challenge_hex: string; signing_bytes_hex: string } {
    return this.rpc({
      op: "prepare_point_revision",
      layer_id_hex: input.layerIdHex,
      target_point_id_hex: input.targetPointIdHex,
      revision_seq: input.revisionSeq,
      author_pk_hex: input.authorPkHex,
      created_ts: input.createdTs,
      vocab_id_hex: input.vocabIdHex,
      new_body_text: input.newBodyText,
      secondary_tags: input.secondaryTags,
      pow_nonce: input.powNonce ?? null,
    });
  }

  finalizePointRevision(input: {
    existingStateHex: string;
    layerIdHex: string;
    targetPointIdHex: string;
    layerOwnerPkHex: string;
    revisionSeq: number;
    authorPkHex: string;
    createdTs: number;
    vocabIdHex: string;
    newBodyText: string;
    secondaryTags: string[];
    floorQ8: number;
    powNonce: number;
    sigHex: string;
  }): { revision_id_hex: string; state_delta_hex: string } {
    return this.rpc({
      op: "finalize_point_revision",
      existing_state_hex: input.existingStateHex,
      layer_id_hex: input.layerIdHex,
      target_point_id_hex: input.targetPointIdHex,
      layer_owner_pk_hex: input.layerOwnerPkHex,
      revision_seq: input.revisionSeq,
      author_pk_hex: input.authorPkHex,
      created_ts: input.createdTs,
      vocab_id_hex: input.vocabIdHex,
      new_body_text: input.newBodyText,
      secondary_tags: input.secondaryTags,
      floor_q8: input.floorQ8,
      pow_nonce: input.powNonce,
      sig_hex: input.sigHex,
    });
  }

  prepareAudioTranscript(input: {
    layerIdHex: string;
    pointIdHex: string;
    audioBlobHashHex: string;
    lang: string;
    text: string;
    declaredDay: number;
    authorPkHex: string;
    powNonce?: number;
  }): { min_pow_q8: number; pow_challenge_hex: string; signing_bytes_hex: string } {
    return this.rpc({
      op: "prepare_audio_transcript",
      layer_id_hex: input.layerIdHex,
      point_id_hex: input.pointIdHex,
      audio_blob_hash_hex: input.audioBlobHashHex,
      lang: input.lang,
      text: input.text,
      declared_day: input.declaredDay,
      author_pk_hex: input.authorPkHex,
      pow_nonce: input.powNonce,
    });
  }

  finalizeAudioTranscript(input: {
    existingStateHex: string;
    layerIdHex: string;
    pointIdHex: string;
    audioBlobHashHex: string;
    lang: string;
    text: string;
    declaredDay: number;
    authorPkHex: string;
    powNonce: number;
    sigHex: string;
  }): { transcript_id_hex: string; state_delta_hex: string } {
    return this.rpc({
      op: "finalize_audio_transcript",
      existing_state_hex: input.existingStateHex,
      layer_id_hex: input.layerIdHex,
      point_id_hex: input.pointIdHex,
      audio_blob_hash_hex: input.audioBlobHashHex,
      lang: input.lang,
      text: input.text,
      declared_day: input.declaredDay,
      author_pk_hex: input.authorPkHex,
      pow_nonce: input.powNonce,
      sig_hex: input.sigHex,
    });
  }
}
