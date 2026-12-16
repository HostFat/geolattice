//! Zero-`wasm-bindgen` browser WASM bridge exposing `geolattice-common`
//! (BLAKE3 `target_q8` PoW, unified ranking `S`, governance quorums,
//! EXIF sanitization, hybrid PQ `ML-KEM-768 + X25519 + XChaCha20-Poly1305`,
//! and canonical CBOR point/fork helpers) over a minimal C-ABI JSON RPC.

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

use freenet_stdlib::client_api::{
    ClientError, ClientRequest, ContractRequest, ContractResponse, DelegateRequest, HostResponse,
};
use freenet_stdlib::prelude::{
    CodeHash, ContractCode, ContractContainer, ContractInstanceId, ContractKey,
    ContractWasmAPIVersion, Delegate, DelegateCode, DelegateContainer, DelegateKey,
    DelegateWasmAPIVersion, InboundDelegateMsg, OutboundDelegateMsg, Parameters, State,
    UpdateData, WrappedContract, WrappedState,
};
use geolattice_common::canonical::{
    cbor_decode_strict, cbor_encode_canonical, decode_hex, encode_hex, CanonicalWriter, Hash32,
    LangCode, PubKey, Sig64,
};
use geolattice_common::crypto::{
    public_key_from_seed, sign_ed25519, verify_signature, SIG_ALGO_ED25519,
};
use geolattice_common::delegate_protocol::{DelegateCommand, DelegateReply};
use geolattice_common::fora_gov::{
    leading_zero_bits, BtcBlockAnchor, MediaRetirement, OverlayAction, OverlayActionKind,
    OverlayCoModCert, PowSignalBallot, PowSignalDirection, PowSignalParams, PowSignalScope,
    PresidioEpochAdvance, PresidioPolicy, RaidPowEpoch, RedactionRule, SafetyModDelegation,
    SafetyModRevocation, VitalityKind, VitalityPing, LDI_PROTECTED_POW_BITS,
    MAX_SAFETY_MOD_QUORUM,
};
use geolattice_common::media::{
    compute_manifest_blob_hash, sanitize_exif, validate_media_ref_policy, AudioTranscriptRecord,
    FullExifMetadata, MediaChunkKind, MediaManifestRecord, PqExifEnvelope, PqPublicKeyBundle,
    TilePointSummary, TranscriptSource, MAX_MEDIA_CHUNK_BYTES,
};
use geolattice_common::pow::{
    layer_creation_target_q8, pow_digest, solve_pow, verify_pow, LdiTier, PowCurveConfig,
    PowProof, POW_ALGO_BLAKE3,
};
use geolattice_common::pq_exif::{pq_derive_public_bundle, pq_open_exif, pq_seal_exif};
use geolattice_common::ranking::{
    asymmetric_delta_days, compute_layer_score, evaluate_fork_notice_promotion, evaluate_quorum,
    stage1_arrival_multiplier, ForkNoticeDecision, GovernanceThresholds, LayerScoreInput,
    QuorumVerdict, RankingConstants,
};
use geolattice_common::types::{
    ActiveShardEntry, AnnounceAuthority, AnnounceEntry, AnnounceRecord, AnnounceStatus, CoModCert,
    CoModRevocation, CompactionAttestation, CompactionRecord, Coord, CounterClaim,
    ForkNoticeRecord, Geometry, JoinMemberEntry, JoinMode, LayerGenesis, MediaKind, MediaRef,
    ModAction, ModFilterEvent, OverflowEpochPointer, PointBody, PointHeader, PointImmutable,
    PointRevision, PowRatchetUpdate, ProvenanceTier, RankClaim, SanitizedExif, SignalKind,
    SignalRecord, SignedOwnerCanary, SplitRecord, SuccessionSnapshot, WeightClass, WeightedAck,
    MAX_LIGHT_POINT_BYTES, MAX_SUCCESSION_DEPTH,
};
use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
pub struct VerifiedBtcAnchorInput {
    pub height: u32,
    pub hash_prefix_hex: String,
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum RpcRequest {
    Blake3Hex {
        data_hex: String,
    },
    LayerTargetQ8 {
        area_km2_e2: u64,
        tier: u8,
    },
    PowSolveStep {
        challenge_hex: String,
        target_q8: u16,
        start_nonce: u64,
        max_iters: u64,
    },
    PowVerify {
        challenge_hex: String,
        nonce: u64,
        target_q8: u16,
    },
    RankingScore {
        effective_points_total: u64,
        effective_points_viewport: u64,
        distinct_contributors: u64,
        effective_area_km2: f64,
        last_activity_ts: u64,
        now_local_ts: u64,
        recent_arrivals: u32,
    },
    EvaluateForkPromotion {
        s_post_fork: f64,
        s_parent: f64,
        active_shards: usize,
        empty_dag_parents_ratio: f64,
    },
    EvaluateQuorum {
        normative_weight: u32,
        client_effective_weight: f64,
        w_active: f64,
        kind: String,
    },
    SanitizeExif {
        capture_ts_utc: Option<u64>,
        lat_e7: Option<i32>,
        lon_e7: Option<i32>,
        orientation: u8,
        camera_make: Option<String>,
        camera_model: Option<String>,
        coarse_cell: Option<u64>,
    },
    PqSelfTest {
        plaintext: String,
        seed_hex: String,
        entropy_hex: String,
    },
    CreateSignedPointCbor {
        layer_id_hex: String,
        vocab_id_hex: String,
        vocab_code: u16,
        author_seed_hex: String,
        lat_e7: i32,
        lon_e7: i32,
        #[serde(default)]
        geometry: Option<GeometryRpcInput>,
        created_ts: u64,
        provenance: u8,
        body_text: String,
        secondary_tags: Vec<String>,
        dag_parents_hex: Vec<String>,
        target_q8: u16,
    },
    /// Encode a native `freenet-stdlib` `ClientRequest::ContractOp(ContractRequest::Put)` frame.
    FreenetEncodePutContract {
        wasm_hex: String,
        params_hex: String,
        state_hex: String,
        subscribe: bool,
    },
    /// Encode a native `ContractRequest::Get` frame.
    FreenetEncodeGetContract {
        contract_id: String,
        subscribe: bool,
    },
    /// Encode a native `ContractRequest::Update` frame.
    FreenetEncodeUpdateContract {
        contract_key_hex: String,
        state_hex: String,
    },
    /// Encode a native `ContractRequest::Unsubscribe` frame (Freenet v0.2.178+ / freenet-stdlib 0.12.4).
    FreenetEncodeUnsubscribeContract {
        contract_id: String,
    },
    /// Derive deterministic `DelegateKey` & 32-byte params from `(wasm_hex, webapp_id)` without registering.
    FreenetDeriveDelegateKey {
        wasm_hex: String,
        webapp_id: String,
    },
    /// Encode a native `DelegateRequest::RegisterDelegate` frame with exact 32-byte `webapp_id` params.
    FreenetEncodeRegisterDelegate {
        wasm_hex: String,
        webapp_id: String,
    },
    /// Encode a `DelegateCommand` CBOR inside `DelegateRequest::ApplicationMessages` with 32-byte `webapp_id` params.
    FreenetEncodeDelegateCmd {
        delegate_key_bincode_hex: String,
        webapp_id: String,
        cmd_op: String,
        alias: Option<String>,
        seed_hex: Option<String>,
        payload_hex: Option<String>,
        slot: Option<String>,
        data_hex: Option<String>,
        overwrite: Option<bool>,
    },
    /// Decode a binary WebSocket frame (`Result<HostResponse, ClientError>`) from Freenet.
    FreenetDecodeHostResponse {
        frame_hex: String,
    },
    /// Step 1 of delegate-signed LayerContract creation: derives geographic cell + returns PoW challenge & canonical signing bytes.
    PrepareLayerGenesis {
        creator_pk_hex: String,
        center_lat_e7: i32,
        center_lon_e7: i32,
        area_km2_e2: u64,
        tier: u8,
        weight_class: String,
        vocab_id_hex: String,
        point_pow_floor_q8: u16,
        parent_layer_id_hex: Option<String>,
        parent_snapshot_tips_hex: Vec<String>,
        #[serde(default)]
        pow_nonce: Option<u64>,
    },
    /// Step 2 of delegate-signed LayerContract creation: verifies pre-solved PoW + delegate signature and emits canonical CBOR params & state.
    FinalizeLayerContract {
        creator_pk_hex: String,
        center_lat_e7: i32,
        center_lon_e7: i32,
        area_km2_e2: u64,
        tier: u8,
        weight_class: String,
        vocab_id_hex: String,
        point_pow_floor_q8: u16,
        min_creation_pow_q8: u16,
        parent_layer_id_hex: Option<String>,
        parent_snapshot_tips_hex: Vec<String>,
        pow_nonce: u64,
        creator_sig_hex: String,
    },
    /// Step 1 of delegate-signed PointImmutable: enforces MAX_LIGHT_POINT_BYTES (4096 B) BEFORE PoW
    /// and returns PoW challenge, canonical signing bytes, and per-point geographic bucket cell.
    PreparePointForDelegate {
        layer_id_hex: String,
        vocab_id_hex: String,
        vocab_code: u16,
        author_pk_hex: String,
        lat_e7: i32,
        lon_e7: i32,
        #[serde(default)]
        geometry: Option<GeometryRpcInput>,
        created_ts: u64,
        provenance: u8,
        body_text: String,
        secondary_tags: Vec<String>,
        dag_parents_hex: Vec<String>,
        #[serde(default)]
        media: Vec<MediaRefRpcInput>,
        #[serde(default)]
        pow_nonce: Option<u64>,
    },
    /// Step 2 of delegate-signed PointImmutable: verifies PoW + delegate signature and builds
    /// per-point sharded `SpatialBucketContract` params, 1-point delta (never exceeds max_points),
    /// and canonically truncated (`keep_first_n(360)`) full state.
    FinalizePointAndBucket {
        layer_id_hex: String,
        vocab_id_hex: String,
        vocab_code: u16,
        author_pk_hex: String,
        layer_owner_pk_hex: String,
        h3_cell_u64: Option<String>,
        #[serde(default)]
        epoch: u32,
        lat_e7: i32,
        lon_e7: i32,
        #[serde(default)]
        geometry: Option<GeometryRpcInput>,
        created_ts: u64,
        provenance: u8,
        body_text: String,
        secondary_tags: Vec<String>,
        dag_parents_hex: Vec<String>,
        #[serde(default)]
        media: Vec<MediaRefRpcInput>,
        floor_q8: u16,
        pow_nonce: u64,
        author_sig_hex: String,
        existing_bucket_state_hex: Option<String>,
    },
    /// Decode a `SpatialBucketState` CBOR from Freenet `GetResponse` or `UpdateNotification` into UI points.
    DecodeSpatialBucketState {
        state_hex: String,
    },
    /// Decode a `LayerState` CBOR from Freenet `GetResponse` or `UpdateNotification`.
    DecodeLayerState {
        state_hex: String,
    },
    /// Step 1 of delegate-signed `SignedOwnerCanary` for `LayerContract v0.2` (initial PUT or UPDATE).
    PrepareOwnerCanary {
        layer_id_hex: String,
        owner_pk_hex: String,
        seq: u64,
        declared_ts: u64,
        cadence_days: u16,
        anchor0_hex: String,
        anchor1_hex: String,
    },
    /// Step 2 of delegate-signed `SignedOwnerCanary`: verifies signature and emits a 1-canary `LayerState` CBOR.
    FinalizeLayerCanaryUpdate {
        layer_id_hex: String,
        owner_pk_hex: String,
        seq: u64,
        declared_ts: u64,
        cadence_days: u16,
        anchor0_hex: String,
        anchor1_hex: String,
        sig_hex: String,
        #[serde(default)]
        succession_snapshot_cbor_hex: Option<String>,
    },
    /// Step 1 of delegate-signed `ModFilterEvent` for `ModFilterContract v0.2`.
    PrepareModFilterEvent {
        layer_id_hex: String,
        authority_pk_hex: String,
        rev: u64,
        declared_ts: u64,
        target_point_id_hex: String,
        target_media_hash_hex: Option<String>,
        action: String,
        reason_code: u16,
    },
    /// Step 2 of delegate-signed `ModFilterEvent`: emits canonical `ModFilterParams` + 1-event `ModFilterState` delta.
    FinalizeModFilterContract {
        layer_id_hex: String,
        authority_pk_hex: String,
        rev: u64,
        declared_ts: u64,
        target_point_id_hex: String,
        target_media_hash_hex: Option<String>,
        action: String,
        reason_code: u16,
        sig_hex: String,
    },
    /// Decode a `ModFilterState` CBOR from Freenet `GetResponse` or `UpdateNotification`.
    DecodeModFilterState {
        state_hex: String,
    },
    /// Build a live `MediaChunkContract v0.2` (`PUT`) with per-layer `LayerRetirementBinding`.
    BuildMediaChunkContract {
        data_hex: String,
        layer_id_hex: String,
        layer_owner_pk_hex: String,
        #[serde(default)]
        safety_mod_quorum: Option<u8>,
    },
    /// Decode a `MediaChunkState` CBOR from Freenet (live bytes OR physically retired tombstone).
    DecodeMediaChunkState {
        state_hex: String,
    },
    /// Step 1 of delegate-signed physical `MediaRetirement` (`MediaChunkContract v0.2` `UPDATE`).
    PrepareMediaRetirement {
        layer_id_hex: String,
        chunk_hash_hex: String,
        reason: String,
    },
    /// Step 2 of delegate-signed physical `MediaRetirement`: verifies owner sig and emits retired `MediaChunkState` (`data = None`).
    FinalizeMediaRetirementUpdate {
        layer_id_hex: String,
        chunk_hash_hex: String,
        reason: String,
        owner_pk_hex: String,
        owner_sig_hex: String,
        #[serde(default)]
        layer_owner_pk_hex: Option<String>,
        #[serde(default)]
        delegations_cbor_hex: Vec<String>,
    },
    /// Deterministically derive `MediaChunkContract v0.2` address from `(blob_hash, layer_id, owner_pk, quorum)`
    /// so ANY third-party user can fetch and display photos attached by other authors without private maps!
    DeriveMediaChunkContract {
        #[serde(default)]
        media_chunk_wasm_hex: String,
        #[serde(default)]
        code_hash_hex: Option<String>,
        blob_hash_hex: String,
        layer_id_hex: String,
        layer_owner_pk_hex: String,
        #[serde(default)]
        safety_mod_quorum: Option<u8>,
    },
    /// Deterministically derive `SpatialBucketContract` address from `(layer_id, cell, epoch, floor, owner_pk)`.
    DeriveSpatialBucketContract {
        #[serde(default)]
        spatial_bucket_wasm_hex: String,
        #[serde(default)]
        code_hash_hex: Option<String>,
        layer_id_hex: String,
        h3_cell_u64: String,
        #[serde(default)]
        epoch: u32,
        floor_q8: u16,
        layer_owner_pk_hex: String,
    },
    /// Deterministically derive `ShardManifestContract v0.2` address for a `layer_id` (`shard_key=0`).
    DeriveShardManifestContract {
        #[serde(default)]
        shard_manifest_wasm_hex: String,
        #[serde(default)]
        code_hash_hex: Option<String>,
        layer_id_hex: String,
    },
    /// Step 1 of registering a geographic bucket shard in public `ShardManifestContract v0.3`.
    PrepareActiveShardEntry {
        layer_id_hex: String,
        cell_u64: String,
        epoch: u32,
        floor_q8: u16,
        declarer_pk_hex: String,
        #[serde(default)]
        owner_pk_hex: Option<String>,
        #[serde(default)]
        pow_nonce: Option<u64>,
    },
    /// Step 2 of registering a geographic bucket shard in public `ShardManifestContract v0.3`.
    FinalizeActiveShardManifest {
        layer_id_hex: String,
        cell_u64: String,
        epoch: u32,
        floor_q8: u16,
        declarer_pk_hex: String,
        #[serde(default)]
        owner_pk_hex: Option<String>,
        pow_nonce: u64,
        sig_hex: String,
    },
    /// Decode `ShardManifestState` CBOR into public active geographic shards.
    DecodeShardManifestState {
        state_hex: String,
    },
    /// Deterministically derive public `LdiAnnounceContract` address for `(tier, cell, epoch=0)`.
    /// When `code_hash_hex` is supplied, derives directly from that 32-byte code hash (used for zero-bloat
    /// Dual-Read of legacy LDI generations without bundling old WASM binaries).
    DeriveLdiAnnounceContract {
        #[serde(default)]
        ldi_wasm_hex: String,
        #[serde(default)]
        code_hash_hex: Option<String>,
        tier: u8,
        center_lat_e7: i32,
        center_lon_e7: i32,
        #[serde(default)]
        cell_u64_override: Option<String>,
        #[serde(default)]
        epoch: u32,
    },
    /// Step 1 of announcing a layer into public `LdiAnnounceContract`: returns `AnnounceEntry` signing bytes.
    PrepareLdiAnnounce {
        genesis_cbor_hex: String,
        #[serde(default)]
        epoch: u32,
        seq: u64,
        signer_pk_hex: String,
        declared_day: u32,
        #[serde(default)]
        pt_bucket: u8,
        #[serde(default)]
        contrib_bucket: u8,
        #[serde(default)]
        entry_sig_hex: Option<String>,
        #[serde(default)]
        succession_snapshot_cbor_hex: Option<String>,
        #[serde(default)]
        status: Option<u8>,
    },
    /// Step 2 of announcing a layer into public `LdiAnnounceContract`: verifies sig + update PoW and emits params + 1-entry delta.
    FinalizeLdiAnnounce {
        genesis_cbor_hex: String,
        #[serde(default)]
        epoch: u32,
        seq: u64,
        signer_pk_hex: String,
        declared_day: u32,
        #[serde(default)]
        pt_bucket: u8,
        #[serde(default)]
        contrib_bucket: u8,
        entry_sig_hex: String,
        update_pow_nonce: u64,
        #[serde(default)]
        succession_snapshot_cbor_hex: Option<String>,
        #[serde(default)]
        status: Option<u8>,
    },
    /// Decode public `LdiAnnounceState` CBOR into discoverable layers (deriving `LayerContract` IDs if `layer_code_hash_hex` or `layer_wasm_hex` is given).
    DecodeLdiAnnounceState {
        state_hex: String,
        #[serde(default)]
        layer_wasm_hex: Option<String>,
        #[serde(default)]
        layer_code_hash_hex: Option<String>,
    },
    /// Build a 1-ping `LdiAnnounceState` delta (containing the layer's `AnnounceRecord` + `VitalityPing` PoW).
    BuildLdiVitalityPing {
        record_cbor_hex: String,
        layer_id_hex: String,
        epoch_72h: u32,
        kind: u8,
        author_tag_hex: String,
        #[serde(default)]
        pow_nonce: Option<u64>,
    },
    /// Deterministically derive 72h `PowSignalContract` address (`Deboost` / `Defend`).
    DerivePowSignalContract {
        #[serde(default)]
        pow_signal_wasm_hex: String,
        #[serde(default)]
        code_hash_hex: Option<String>,
        epoch_72h: u32,
    },
    /// Build a 1-ballot `PowSignalState` delta (or return challenge before solving PoW).
    /// Supports optional anti-premining `btc_anchor` (`freenet-bitcoin` tip - 2 commitment).
    BuildPowSignalBallot {
        epoch_72h: u32,
        target_layer_id_hex: String,
        direction: u8,
        ballot_salt: u64,
        #[serde(default)]
        pow_nonce: Option<u64>,
        #[serde(default)]
        btc_anchor_height: Option<u32>,
        #[serde(default)]
        btc_anchor_hash_prefix_hex: Option<String>,
    },
    /// Decode 72h `PowSignalState` CBOR into per-target `deboost_units` / `defend_units`
    /// plus verified Bitcoin-anchored subtotals when `verified_btc_anchors` are provided.
    DecodePowSignalState {
        state_hex: String,
        epoch_72h: u32,
        #[serde(default)]
        verified_btc_anchors: Vec<VerifiedBtcAnchorInput>,
    },
    /// Deterministically derive `StreetIndexContract v0.1` address for a `z10` macro-cell (`z10_x`, `z10_y`).
    DeriveStreetIndexContract {
        #[serde(default)]
        street_index_wasm_hex: String,
        #[serde(default)]
        code_hash_hex: Option<String>,
        z10_x: u16,
        z10_y: u16,
    },
    /// Prepare signing payload + PoW challenge (or finalize single-entry `StreetIndexState` CBOR)
    /// for a canonical `z14` / `z12` Tier C street tile.
    BuildStreetTileEntryState {
        z10_x: u16,
        z10_y: u16,
        zoom: u8,
        x: u32,
        y: u32,
        chunk_blake3_hex: String,
        chunk_contract_id: String,
        publisher_pk_hex: String,
        created_day: u32,
        road_count: u32,
        size_bytes: u32,
        detail_level: u8,
        #[serde(default)]
        pow_nonce: Option<u64>,
        #[serde(default)]
        sig_hex: Option<String>,
    },
    /// Prepare PoW challenge (or finalize single-vote `StreetIndexState` CBOR) for a 72h anonymous
    /// `Endorse` (1) or `Contest` (2) vote on a community street tile.
    BuildStreetVoteState {
        z10_x: u16,
        z10_y: u16,
        epoch_72h: u32,
        zoom: u8,
        x: u32,
        y: u32,
        chunk_blake3_hex: String,
        author_tag_hex: String,
        kind: u8,
        #[serde(default)]
        pow_nonce: Option<u64>,
    },
    /// Decode `StreetIndexState` CBOR for a `z10` macro-cell into ranked entries + vote counts.
    DecodeStreetIndexState {
        state_hex: String,
        z10_x: u16,
        z10_y: u16,
        #[serde(default)]
        now_epoch_72h: Option<u32>,
    },
    /// Derive the frozen `freenet-migrate` pointer contract ID for `freenet-bitcoin.tip`
    /// given a trusted bridge Ed25519 public key (base58). Zero hardcoded tip contract IDs!
    DeriveFreenetBitcoinPointer {
        bridge_vk_b58: String,
    },
    /// Verify a 100-byte Ed25519-signed `freenet-pointer` record and derive the live
    /// `freenet-bitcoin` `BitcoinTipContract` ID for `network` ("bitcoin" | "signet").
    ResolveFreenetBitcoinTipContract {
        pointer_state_hex: String,
        bridge_vk_b58: String,
        #[serde(default)]
        network: Option<String>,
    },
    /// Decode and Ed25519-verify a live `freenet-bitcoin` `BitcoinTipStateV1` CBOR state,
    /// returning the `tip - 2` anti-premining anchor plus all verified recent blocks.
    DecodeFreenetBitcoinTipState {
        state_hex: String,
        bridge_vk_b58: String,
        #[serde(default)]
        network: Option<String>,
    },
    /// Parse real JPEG EXIF `DateTimeOriginal` (tag 0x9003) in pure Rust/WASM (honest photo date extraction!).
    ExtractExifCaptureDay {
        image_hex: String,
    },
    /// Parse & inspect real C2PA Content Credentials JUMBF manifest (`APP11 JP` in JPEG, `caBX` in PNG, or standalone JUMBF sidecar).
    InspectC2paManifest {
        data_hex: String,
    },
    /// Deterministically derive `ModFilterContract v0.2` address for `(layer_id, authority_pk)`
    /// so third-party readers auto-discover the Layer Owner's `Hide`/`Unhide` log and layer title metadata.
    DeriveModFilterContract {
        #[serde(default)]
        mod_filter_wasm_hex: String,
        #[serde(default)]
        code_hash_hex: Option<String>,
        layer_id_hex: String,
        authority_pk_hex: String,
    },
    /// Step 1 of delegate-signed `OverlayAction::ModNote` inside `ModFilterContract v0.2`.
    PrepareModNoteAction {
        layer_id_hex: String,
        target_point_id_hex: String,
        note: String,
        declared_ts: u64,
        actor_pk_hex: String,
    },
    /// Step 2 of delegate-signed `OverlayAction::ModNote`: emits canonical `ModFilterParams` + 1-action state delta.
    FinalizeModFilterOverlayAction {
        layer_id_hex: String,
        authority_pk_hex: String,
        target_point_id_hex: String,
        note: String,
        declared_ts: u64,
        actor_pk_hex: String,
        sig_hex: String,
    },
    /// Step 1 of delegate-signed `RaidPowEpoch` for `LayerContract v0.2` (`UPDATE`).
    PrepareRaidPowEpoch {
        layer_id_hex: String,
        pow_epoch: u64,
        pow_epoch_nonce_hex: String,
        elevated_point_pow_q8: u16,
        owner_pk_hex: String,
    },
    /// Step 2 of delegate-signed `RaidPowEpoch`: verifies owner sig and emits a `LayerState` delta with `raid_pow_epoch`.
    FinalizeLayerRaidUpdate {
        layer_id_hex: String,
        pow_epoch: u64,
        pow_epoch_nonce_hex: String,
        elevated_point_pow_q8: u16,
        min_floor_q8: u16,
        owner_pk_hex: String,
        sig_hex: String,
        #[serde(default)]
        succession_snapshot_cbor_hex: Option<String>,
    },
    /// Decode a 0.05° point shard cell u64 back to its approximate `(lat, lon)` center for viewport-driven lazy sync.
    DecodePointCellCenter {
        cell_u64: String,
    },
    /// Step 1 of delegate-signed `PresidioEpochAdvance` for `LayerContract v0.2` (`UPDATE`).
    PreparePresidioAdvance {
        layer_id_hex: String,
        presidio_epoch: u64,
        signer_pk_hex: String,
    },
    /// Step 2 of delegate-signed `PresidioEpochAdvance`: verifies owner sig and emits a `LayerState` delta.
    FinalizeLayerPresidioAdvance {
        layer_id_hex: String,
        presidio_epoch: u64,
        signer_pk_hex: String,
        sig_hex: String,
        #[serde(default)]
        succession_snapshot_cbor_hex: Option<String>,
    },
    /// Step 1 of delegate-signed `OverlayAction::RedactPoint` for `ModFilterContract v0.2`.
    PrepareRedactAction {
        layer_id_hex: String,
        target_point_id_hex: String,
        phrases: Vec<String>,
        declared_ts: u64,
        actor_pk_hex: String,
    },
    /// Step 2 of delegate-signed `OverlayAction::RedactPoint`: emits canonical `ModFilterParams` + 1-action delta.
    FinalizeModFilterRedactAction {
        layer_id_hex: String,
        authority_pk_hex: String,
        target_point_id_hex: String,
        phrases: Vec<String>,
        declared_ts: u64,
        actor_pk_hex: String,
        sig_hex: String,
    },
    /// Deterministically derive a layer's public `SignalContract` address (`Report` / `Countersign` / `Dispute`).
    DeriveSignalContract {
        #[serde(default)]
        signal_wasm_hex: String,
        #[serde(default)]
        code_hash_hex: Option<String>,
        layer_id_hex: String,
    },
    /// Step 1 of delegate-signed + PoW `SignalRecord` for `SignalContract`.
    PrepareSignalRecord {
        layer_id_hex: String,
        kind: String,
        target_id_hex: String,
        author_pk_hex: String,
        seq: u64,
        declared_day: u32,
        reason_code: u16,
        #[serde(default)]
        payload_hash_hex: Option<String>,
        #[serde(default)]
        pow_nonce: Option<u64>,
    },
    /// Step 2 of delegate-signed + PoW `SignalRecord`: verifies PoW + Ed25519 sig and emits `SignalContract` delta.
    FinalizeSignalRecord {
        layer_id_hex: String,
        kind: String,
        target_id_hex: String,
        author_pk_hex: String,
        seq: u64,
        declared_day: u32,
        reason_code: u16,
        #[serde(default)]
        payload_hash_hex: Option<String>,
        pow_nonce: u64,
        sig_hex: String,
    },
    /// Decode live `SignalContract` CBOR state into reports & countersigns.
    DecodeSignalState {
        state_hex: String,
    },
    /// Step 1 of delegate-signed `SafetyModDelegation` for `LayerContract v0.2`.
    PrepareSafetyModDelegation {
        layer_id_hex: String,
        owner_pk_hex: String,
        mod_pk_hex: String,
        delegated_seq: u64,
    },
    /// Step 2 of delegate-signed `SafetyModDelegation`: emits a `LayerState` delta with `safety_mod_delegations`.
    FinalizeLayerSafetyModDelegation {
        layer_id_hex: String,
        owner_pk_hex: String,
        mod_pk_hex: String,
        delegated_seq: u64,
        sig_hex: String,
        #[serde(default)]
        succession_snapshot_cbor_hex: Option<String>,
    },
    /// Step 1 of delegate-signed `SafetyModRevocation` for `LayerContract v0.2`.
    PrepareSafetyModRevocation {
        layer_id_hex: String,
        target_delegation_id_hex: String,
        owner_pk_hex: String,
    },
    /// Step 2 of delegate-signed `SafetyModRevocation`: emits a `LayerState` delta with `safety_mod_revocations`.
    FinalizeLayerSafetyModRevocation {
        layer_id_hex: String,
        target_delegation_id_hex: String,
        owner_pk_hex: String,
        sig_hex: String,
        #[serde(default)]
        succession_snapshot_cbor_hex: Option<String>,
    },
    /// Deterministically derive a parent layer's public `OpenWithPow` `JoinContract` address for Hard Fork discovery.
    DeriveJoinContract {
        #[serde(default)]
        join_wasm_hex: String,
        #[serde(default)]
        code_hash_hex: Option<String>,
        parent_layer_id_hex: String,
    },
    /// Step 1 of delegate-signed + PoW `ForkNoticeRecord` for `JoinContract`.
    PrepareForkNotice {
        parent_layer_id_hex: String,
        fork_genesis_cbor_hex: String,
        fork_genesis_ts: u64,
        #[serde(default)]
        declared_day: Option<u32>,
        #[serde(default)]
        pow_nonce: Option<u64>,
    },
    /// Step 2 of delegate-signed + PoW `ForkNoticeRecord`: verifies self and emits `JoinParams` + 1-notice `JoinState` delta.
    FinalizeJoinForkNotice {
        parent_layer_id_hex: String,
        fork_genesis_cbor_hex: String,
        fork_genesis_ts: u64,
        #[serde(default)]
        declared_day: Option<u32>,
        pow_nonce: u64,
        sig_hex: String,
    },
    /// Decode a `JoinState` CBOR from Freenet `GetResponse` or `UpdateNotification` into discovered `fork_notices`.
    DecodeJoinState {
        state_hex: String,
        #[serde(default)]
        layer_wasm_hex: Option<String>,
        #[serde(default)]
        layer_code_hash_hex: Option<String>,
    },
    /// Compute canonical deterministic `SuccessionSnapshot::claim_id()` for a succession proposal.
    ComputeSuccessionClaimId {
        layer_id_hex: String,
        depth: u8,
        prev_owner_pk_hex: String,
        last_canary_seq: u64,
        last_canary_ts: u64,
        candidate_pk_hex: String,
    },
    /// Step 1 of delegate-signed + 12-bit PoW `SignalKind::AbandonAck` for live multi-user succession co-signing on `SignalContract`.
    PrepareSuccessionAck {
        layer_id_hex: String,
        claim_id_hex: String,
        candidate_pk_hex: String,
        depth: u8,
        acker_pk_hex: String,
        seq: u64,
        declared_day: u32,
        #[serde(default)]
        pow_nonce: Option<u64>,
    },
    /// Step 2 of delegate-signed + 12-bit PoW `SignalKind::AbandonAck`: verifies self and emits `SignalContract` delta.
    FinalizeSuccessionAck {
        layer_id_hex: String,
        claim_id_hex: String,
        candidate_pk_hex: String,
        depth: u8,
        acker_pk_hex: String,
        seq: u64,
        declared_day: u32,
        pow_nonce: u64,
        sig_hex: String,
    },
    /// Step 1 of delegate-signed `WeightedAck` for `SuccessionSnapshot`: filters contributor's eligible `PointHeader`s and returns signing bytes.
    PrepareWeightedAck {
        claim_id_hex: String,
        layer_id_hex: String,
        observed_canary_seq: u64,
        last_canary_ts: u64,
        acker_pk_hex: String,
        evidence_headers_cbor_hex: Vec<String>,
        declared_day: u32,
        min_point_pow_q8: u16,
    },
    /// Step 2 of delegate-signed `WeightedAck`: attaches signature, verifies offline, and emits canonical `WeightedAck` CBOR.
    AssembleWeightedAck {
        claim_id_hex: String,
        layer_id_hex: String,
        observed_canary_seq: u64,
        last_canary_ts: u64,
        acker_pk_hex: String,
        evidence_headers_cbor_hex: Vec<String>,
        declared_day: u32,
        min_point_pow_q8: u16,
        sig_hex: String,
    },
    /// Assemble & verify a `SuccessionSnapshot` from collected `WeightedAck` CBORs and emit a `LayerState` delta for `LayerContract v0.2` if quorum is met.
    AssembleSuccessionSnapshot {
        layer_id_hex: String,
        depth: u8,
        prev_owner_pk_hex: String,
        last_canary_seq: u64,
        last_canary_ts: u64,
        new_owner_pk_hex: String,
        weighted_acks_cbor_hex: Vec<String>,
        min_point_pow_q8: u16,
        q_succession_min: u32,
    },
    /// Deterministically derive a recipient's hybrid PQ public bundle (`ML-KEM-768 + X25519`) from a 32-byte seed.
    DerivePqPublicBundle {
        seed_hex: String,
    },
    /// Seal EXIF metadata JSON to a recipient's `PqPublicKeyBundle` using `ML-KEM-768 + X25519 + XChaCha20-Poly1305`.
    SealPqExifEnvelope {
        recipient_bundle_cbor_hex: String,
        plaintext_json: String,
        entropy_hex: String,
        #[serde(default)]
        blob_hash_hex: Option<String>,
    },
    /// Open a `PqExifEnvelope` CBOR using the recipient's 32-byte master seed.
    OpenPqExifEnvelope {
        recipient_seed_hex: String,
        envelope_cbor_hex: String,
    },
    /// Heavy Step 1: validate `PointImmutable` up to `MAX_HEAVY_POINT_BYTES` (64 KiB) + media policy (`is_event`) and return PoW challenge & signing bytes.
    PrepareHeavyPointForDelegate {
        layer_id_hex: String,
        vocab_id_hex: String,
        vocab_code: u16,
        author_pk_hex: String,
        lat_e7: i32,
        lon_e7: i32,
        #[serde(default)]
        geometry: Option<GeometryRpcInput>,
        created_ts: u64,
        provenance: u8,
        body_text: String,
        secondary_tags: Vec<String>,
        dag_parents_hex: Vec<String>,
        #[serde(default)]
        media: Vec<MediaRefRpcInput>,
        #[serde(default)]
        is_event: bool,
        #[serde(default)]
        pow_nonce: Option<u64>,
    },
    /// Heavy Step 2: verify signed `PointImmutable`, emit `PointHeavyContract` params/state/contract_id AND `TilePointSummary` signing bytes.
    PrepareHeavyTileSummary {
        point_heavy_wasm_hex: String,
        layer_id_hex: String,
        layer_owner_pk_hex: String,
        vocab_id_hex: String,
        vocab_code: u16,
        author_pk_hex: String,
        lat_e7: i32,
        lon_e7: i32,
        #[serde(default)]
        geometry: Option<GeometryRpcInput>,
        created_ts: u64,
        provenance: u8,
        body_text: String,
        secondary_tags: Vec<String>,
        dag_parents_hex: Vec<String>,
        #[serde(default)]
        media: Vec<MediaRefRpcInput>,
        #[serde(default)]
        is_event: bool,
        floor_q8: u16,
        pow_nonce: u64,
        author_sig_hex: String,
    },
    /// Heavy Step 3: attach `index_sig` to `TilePointSummary`, verify offline, and emit `TileIndexContract` params + 1-point delta state.
    FinalizeTileIndexDelta {
        tile_index_wasm_hex: String,
        layer_id_hex: String,
        h3_cell_u64: String,
        epoch: u32,
        floor_q8: u16,
        header_cbor_hex: String,
        centroid_lat_e7: i32,
        centroid_lon_e7: i32,
        geom_bit: u8,
        media_count: u8,
        has_video: bool,
        #[serde(default)]
        cover_hash_hex: Option<String>,
        index_sig_hex: String,
    },
    /// Deterministically derive `TileIndexContract` ID for a Heavy layer shard `(layer_id, h3_cell, epoch, floor)`.
    DeriveTileIndexContract {
        #[serde(default)]
        tile_index_wasm_hex: String,
        #[serde(default)]
        code_hash_hex: Option<String>,
        layer_id_hex: String,
        h3_cell_u64: String,
        epoch: u32,
        floor_q8: u16,
    },
    /// Deterministically derive `PointHeavyContract` ID for `(layer_id, point_id, owner_pk, is_event, floor)`.
    DerivePointHeavyContract {
        #[serde(default)]
        point_heavy_wasm_hex: String,
        #[serde(default)]
        code_hash_hex: Option<String>,
        layer_id_hex: String,
        point_id_hex: String,
        layer_owner_pk_hex: String,
        is_event: bool,
        floor_q8: u16,
    },
    /// Decode `TileIndexState` CBOR into lightweight pin summaries for map view.
    DecodeTileIndexState {
        state_hex: String,
    },
    /// Decode `PointHeavyState` CBOR into full point geometry/body/media/revisions on tap.
    DecodePointHeavyState {
        state_hex: String,
    },
    /// Multi-chunk MediaManifest Step 1: compute canonical `blob_hash`, PoW challenge, and signing bytes for up to 64 × 512 KiB chunks (32 MiB).
    PrepareMediaManifest {
        kind: u8,
        mime_id: u16,
        total_size_bytes: u32,
        chunk_hashes_hex: Vec<String>,
        chunk_sizes: Vec<u32>,
        #[serde(default)]
        cover_hash_hex: Option<String>,
        #[serde(default)]
        capture_day_utc: Option<u32>,
        #[serde(default)]
        duration_ms: Option<u32>,
        uploader_pk_hex: String,
        #[serde(default)]
        pow_nonce: Option<u64>,
    },
    /// Multi-chunk MediaManifest Step 2: verify `MediaManifestRecord` and emit `MediaManifestContract` params/state/contract_id.
    FinalizeMediaManifest {
        media_manifest_wasm_hex: String,
        kind: u8,
        mime_id: u16,
        total_size_bytes: u32,
        chunk_hashes_hex: Vec<String>,
        chunk_sizes: Vec<u32>,
        #[serde(default)]
        cover_hash_hex: Option<String>,
        #[serde(default)]
        capture_day_utc: Option<u32>,
        #[serde(default)]
        duration_ms: Option<u32>,
        uploader_pk_hex: String,
        pow_nonce: u64,
        sig_hex: String,
    },
    /// Deterministically derive `MediaManifestContract` ID from `blob_hash`.
    DeriveMediaManifestContract {
        #[serde(default)]
        media_manifest_wasm_hex: String,
        #[serde(default)]
        code_hash_hex: Option<String>,
        blob_hash_hex: String,
    },
    /// Decode `MediaManifestState` CBOR into ordered chunk hashes & metadata.
    DecodeMediaManifestState {
        state_hex: String,
    },
    /// Append-only `PointRevision` Step 1 on `PointHeavyContract` (author updates body text).
    PreparePointRevision {
        layer_id_hex: String,
        target_point_id_hex: String,
        revision_seq: u64,
        author_pk_hex: String,
        created_ts: u64,
        vocab_id_hex: String,
        new_body_text: String,
        #[serde(default)]
        secondary_tags: Vec<String>,
        #[serde(default)]
        pow_nonce: Option<u64>,
    },
    /// Append-only `PointRevision` Step 2: verify & merge into `PointHeavyState` for `UPDATE` on `PointHeavyContract`.
    FinalizePointRevision {
        existing_state_hex: String,
        layer_id_hex: String,
        target_point_id_hex: String,
        layer_owner_pk_hex: String,
        revision_seq: u64,
        author_pk_hex: String,
        created_ts: u64,
        vocab_id_hex: String,
        new_body_text: String,
        #[serde(default)]
        secondary_tags: Vec<String>,
        floor_q8: u16,
        pow_nonce: u64,
        sig_hex: String,
    },
    /// Append-only `AudioTranscriptRecord` Step 1 on `PointHeavyContract` (12-bit PoW + Ed25519 signature).
    PrepareAudioTranscript {
        layer_id_hex: String,
        point_id_hex: String,
        audio_blob_hash_hex: String,
        lang: String,
        text: String,
        declared_day: u32,
        author_pk_hex: String,
        #[serde(default)]
        pow_nonce: Option<u64>,
    },
    /// Append-only `AudioTranscriptRecord` Step 2: verify & merge into `PointHeavyState` for `UPDATE`.
    FinalizeAudioTranscript {
        existing_state_hex: String,
        layer_id_hex: String,
        point_id_hex: String,
        audio_blob_hash_hex: String,
        lang: String,
        text: String,
        declared_day: u32,
        author_pk_hex: String,
        pow_nonce: u64,
        sig_hex: String,
    },
}

#[derive(Clone, Debug, Deserialize)]
pub struct MediaRefRpcInput {
    pub blob_hash_hex: String,
    pub mime_id: u16,
    pub size_bytes: u32,
    #[serde(default)]
    pub kind: u8,
    #[serde(default)]
    pub capture_day_utc: Option<u32>,
    #[serde(default)]
    pub exif_encrypted_hash_hex: Option<String>,
    #[serde(default)]
    pub c2pa_sidecar_hash_hex: Option<String>,
    #[serde(default)]
    pub cover_hash_hex: Option<String>,
    #[serde(default)]
    pub duration_ms: Option<u32>,
}

#[derive(Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum RpcResponse {
    Ok { result: serde_json::Value },
    Err { message: String },
}

fn parse_hash32(hex: &str) -> Result<Hash32, String> {
    let bytes = decode_hex(hex).map_err(|e| e.to_string())?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "expected 32-byte hex".to_string())?;
    Ok(Hash32(arr))
}

fn parse_tier(t: u8) -> Result<LdiTier, String> {
    match t {
        0 => Ok(LdiTier::Global),
        1 => Ok(LdiTier::Res0),
        2 => Ok(LdiTier::Res1),
        3 => Ok(LdiTier::Res2),
        _ => Err("tier must be 0..=3".into()),
    }
}

fn parse_provenance(p: u8) -> Result<ProvenanceTier, String> {
    match p {
        0 => Ok(ProvenanceTier::UnverifiedClaim),
        1 => Ok(ProvenanceTier::SecondarySource),
        2 => Ok(ProvenanceTier::DirectObservation),
        3 => Ok(ProvenanceTier::DocumentaryRecord),
        4 => Ok(ProvenanceTier::HardwareAttested),
        _ => Err("provenance must be 0..=4".into()),
    }
}

fn parse_pubkey(hex: &str) -> Result<PubKey, String> {
    let bytes = decode_hex(hex).map_err(|e| e.to_string())?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "expected 32-byte pubkey hex".to_string())?;
    Ok(PubKey(arr))
}

fn parse_sig64(hex: &str) -> Result<Sig64, String> {
    let bytes = decode_hex(hex).map_err(|e| e.to_string())?;
    let arr: [u8; 64] = bytes
        .try_into()
        .map_err(|_| "expected 64-byte sig hex".to_string())?;
    Ok(Sig64(arr))
}

/// Deterministically derive a unique non-zero 64-bit `GeoCell` ID from `(lat_e7, lon_e7, tier)`
/// (`0` for `LdiTier::Global`). Note: this is GeoLattice's deterministic lat/lon grid cell encoding
/// (not Uber H3 icosahedral projection), using clean resolution tags (`Res0=0, Res1=1, Res2=2`).
fn derive_geo_cell(lat_e7: i32, lon_e7: i32, tier: LdiTier) -> u64 {
    if tier == LdiTier::Global {
        return 0;
    }
    let (step_e7, res_tag): (i64, u64) = match tier {
        LdiTier::Global => (1, 0),
        LdiTier::Res0 => (100_000_000, 0), // 10 deg (~1100 km)
        LdiTier::Res1 => (20_000_000, 1),  // 2 deg (~220 km)
        LdiTier::Res2 => (5_000_000, 2),   // 0.5 deg (~55 km)
    };
    let lat_bin = (((lat_e7 as i64) + 900_000_000).max(0) / step_e7) as u64;
    let lon_bin = (((lon_e7 as i64) + 1_800_000_000).max(0) / step_e7) as u64;
    0x8000_0000_0000_0000u64
        | (res_tag << 52)
        | ((lat_bin & 0x03ff_ffff) << 26)
        | (lon_bin & 0x03ff_ffff)
}

/// Derive a fine-grained per-point `SpatialBucket` shard cell (~0.05 deg ≈ 5.5 km)
/// so points across different neighborhoods/cities shard across independent 360-point buckets
/// instead of saturating a single layer-wide bucket.
fn derive_point_bucket_cell(lat_e7: i32, lon_e7: i32) -> u64 {
    let step_e7: i64 = 500_000; // 0.05 deg (~5.5 km)
    let lat_bin = (((lat_e7 as i64) + 900_000_000).max(0) / step_e7) as u64;
    let lon_bin = (((lon_e7 as i64) + 1_800_000_000).max(0) / step_e7) as u64;
    let res_tag: u64 = 7; // fine bucket grid
    0x8000_0000_0000_0000u64
        | (res_tag << 52)
        | ((lat_bin & 0x03ff_ffff) << 26)
        | (lon_bin & 0x03ff_ffff)
}

fn parse_media_refs(
    inputs: &[MediaRefRpcInput],
    coarse_cell: u64,
) -> Result<Vec<MediaRef>, String> {
    let mut out = Vec::with_capacity(inputs.len());
    for m in inputs {
        let bh = parse_hash32(&m.blob_hash_hex)?;
        let kind = match m.kind {
            0 => MediaKind::Image,
            1 => MediaKind::Audio,
            2 => MediaKind::Video,
            _ => MediaKind::Document,
        };
        let exif_encrypted_hash = m
            .exif_encrypted_hash_hex
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(parse_hash32)
            .transpose()?;
        let c2pa_sidecar_hash = m
            .c2pa_sidecar_hash_hex
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(parse_hash32)
            .transpose()?;
        let cover_hash = m
            .cover_hash_hex
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(parse_hash32)
            .transpose()?;
        out.push(MediaRef {
            blob_hash: bh,
            original_hash: bh,
            mime_id: m.mime_id,
            size_bytes: m.size_bytes,
            kind,
            cover_hash,
            exif_public: m.capture_day_utc.map(|day| SanitizedExif {
                capture_day_utc: Some(day),
                orientation: 1,
                coarse_cell: Some(coarse_cell),
            }),
            exif_encrypted_hash,
            c2pa_sidecar_hash,
            perceptual_hash: None,
            duration_ms: m.duration_ms,
            claimed_first_appearance: false,
        });
    }
    Ok(out)
}

fn parse_mod_action(s: &str) -> Result<ModAction, String> {
    match s {
        "Hide" => Ok(ModAction::Hide),
        "Unhide" => Ok(ModAction::Unhide),
        "PermanentIllegalMedia" => Ok(ModAction::PermanentIllegalMedia),
        other => Err(format!("unsupported ModAction: {other}")),
    }
}

fn keep_first_n_map<K: Ord + Clone, V>(map: &mut BTreeMap<K, V>, max_len: usize) {
    while map.len() > max_len {
        if let Some(last_key) = map.keys().next_back().cloned() {
            map.remove(&last_key);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_layer_genesis_draft(
    creator_pk: PubKey,
    cell: u64,
    area_km2_e2: u64,
    ldi_tier: LdiTier,
    weight_class: &str,
    vocab_id: Hash32,
    point_pow_floor_q8: u16,
    parent_layer_id: Option<Hash32>,
    parent_snapshot_tips: Vec<Hash32>,
    pow_nonce: u64,
    creator_sig: Sig64,
) -> LayerGenesis {
    let wc = if weight_class.eq_ignore_ascii_case("heavy") {
        WeightClass::Heavy
    } else {
        WeightClass::Light
    };
    LayerGenesis {
        version: 1,
        creator_pk,
        zone_cells: BTreeSet::from([cell]),
        area_km2_e2,
        ldi_tier,
        weight_class: wc,
        vocab_id,
        point_pow_floor_q8,
        co_mod_activation_points: 50,
        abandonment_grace_days: 30,
        parent_layer_id,
        parent_snapshot_tips,
        inherited_filter_ref: None,
        creation_pow: PowProof {
            algo: POW_ALGO_BLAKE3,
            nonce: pow_nonce,
        },
        sig_algo: SIG_ALGO_ED25519,
        creator_sig,
    }
}

#[derive(Clone, Debug, Deserialize)]
pub struct CoordRpcInput {
    pub lat_e7: i32,
    pub lon_e7: i32,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "kind")]
pub enum GeometryRpcInput {
    Point {
        coord: CoordRpcInput,
    },
    LineString {
        vertices: Vec<CoordRpcInput>,
        #[serde(default)]
        directed: bool,
    },
    Polygon {
        outer: Vec<CoordRpcInput>,
    },
}

fn parse_geometry_rpc(
    geom_opt: Option<GeometryRpcInput>,
    fallback_lat_e7: i32,
    fallback_lon_e7: i32,
) -> Result<(Geometry, i32, i32), String> {
    let geom = match geom_opt {
        None => {
            let c = Coord {
                lat_e7: fallback_lat_e7,
                lon_e7: fallback_lon_e7,
            };
            if !c.is_valid() {
                return Err("invalid WGS84 coordinate".into());
            }
            Geometry::Point(c)
        }
        Some(GeometryRpcInput::Point { coord }) => {
            let c = Coord {
                lat_e7: coord.lat_e7,
                lon_e7: coord.lon_e7,
            };
            if !c.is_valid() {
                return Err("invalid WGS84 coordinate".into());
            }
            Geometry::Point(c)
        }
        Some(GeometryRpcInput::LineString { vertices, directed }) => {
            if vertices.len() < 2 || vertices.len() > 256 {
                return Err("LineString requires between 2 and 256 vertices".into());
            }
            let mut out = Vec::with_capacity(vertices.len());
            for v in vertices {
                let c = Coord {
                    lat_e7: v.lat_e7,
                    lon_e7: v.lon_e7,
                };
                if !c.is_valid() {
                    return Err("invalid LineString vertex coordinate".into());
                }
                out.push(c);
            }
            Geometry::LineString {
                vertices: out,
                directed,
                vertex_ts: None,
            }
        }
        Some(GeometryRpcInput::Polygon { outer }) => {
            if outer.len() < 3 || outer.len() > 256 {
                return Err("Polygon requires between 3 and 256 vertices".into());
            }
            let mut out = Vec::with_capacity(outer.len());
            for v in outer {
                let c = Coord {
                    lat_e7: v.lat_e7,
                    lon_e7: v.lon_e7,
                };
                if !c.is_valid() {
                    return Err("invalid Polygon vertex coordinate".into());
                }
                out.push(c);
            }
            Geometry::Polygon {
                outer: out,
                holes: Vec::new(),
            }
        }
    };
    let (clat, clon) = geometry_centroid_e7(&geom);
    Ok((geom, clat, clon))
}

fn geometry_centroid_e7(geom: &Geometry) -> (i32, i32) {
    match geom {
        Geometry::Point(c) => (c.lat_e7, c.lon_e7),
        Geometry::LineString { vertices, .. } => {
            if vertices.is_empty() {
                return (0, 0);
            }
            let (slat, slon) = vertices
                .iter()
                .fold((0i64, 0i64), |(a, b), c| (a + c.lat_e7 as i64, b + c.lon_e7 as i64));
            ((slat / vertices.len() as i64) as i32, (slon / vertices.len() as i64) as i32)
        }
        Geometry::Polygon { outer, .. } => {
            if outer.is_empty() {
                return (0, 0);
            }
            let (slat, slon) = outer
                .iter()
                .fold((0i64, 0i64), |(a, b), c| (a + c.lat_e7 as i64, b + c.lon_e7 as i64));
            ((slat / outer.len() as i64) as i32, (slon / outer.len() as i64) as i32)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_point_draft(
    layer_id: Hash32,
    vocab_id: Hash32,
    vocab_code: u16,
    author_pk: PubKey,
    geom: Geometry,
    created_ts: u64,
    provenance: u8,
    body_text: String,
    secondary_tags: Vec<String>,
    dag_parents: Vec<Hash32>,
    media: Vec<MediaRef>,
    pow_nonce: u64,
    author_sig: Sig64,
) -> Result<PointImmutable, String> {
    let body = PointBody {
        body_text,
        secondary_tags,
        media,
        entity_refs: Vec::new(),
    };
    let header = PointHeader {
        layer_id,
        vocab_id,
        vocab_code,
        author_pk,
        created_ts,
        provenance: parse_provenance(provenance)?,
        initial_state_code: 0,
        dag_parents,
        geom_hash: geom.canonical_hash(),
        body_hash: body.canonical_hash(),
        pow: PowProof {
            algo: POW_ALGO_BLAKE3,
            nonce: pow_nonce,
        },
        sig_algo: SIG_ALGO_ED25519,
        author_sig,
    };
    Ok(PointImmutable { header, geom, body })
}

pub fn dispatch_rpc_str(input: &str) -> String {
    let req: RpcRequest = match serde_json::from_str(input) {
        Ok(r) => r,
        Err(e) => {
            return serde_json::to_string(&RpcResponse::Err {
                message: format!("invalid rpc json: {e}"),
            })
            .unwrap();
        }
    };
    let resp = match handle_rpc(req) {
        Ok(result) => RpcResponse::Ok { result },
        Err(message) => RpcResponse::Err { message },
    };
    serde_json::to_string(&resp).unwrap()
}

fn handle_rpc(req: RpcRequest) -> Result<serde_json::Value, String> {
    match req {
        RpcRequest::Blake3Hex { data_hex } => {
            let bytes = decode_hex(&data_hex).map_err(|e| e.to_string())?;
            let digest = blake3::hash(&bytes);
            Ok(serde_json::json!({ "hash_hex": digest.to_hex().to_string() }))
        }
        RpcRequest::LayerTargetQ8 { area_km2_e2, tier } => {
            let t = parse_tier(tier)?;
            let cfg = PowCurveConfig::default();
            let target_q8 = layer_creation_target_q8(area_km2_e2, t, &cfg);
            let bits = (target_q8 as f64) / 256.0;
            let expected_hashes = 2.0_f64.powf(bits);
            Ok(serde_json::json!({
                "target_q8": target_q8,
                "bits": bits,
                "expected_hashes": expected_hashes,
            }))
        }
        RpcRequest::PowSolveStep {
            challenge_hex,
            target_q8,
            start_nonce,
            max_iters,
        } => {
            let ch = parse_hash32(&challenge_hex)?;
            let capped = max_iters.min(500_000);
            match solve_pow(&ch, target_q8, start_nonce, capped) {
                Some(proof) => Ok(serde_json::json!({
                    "found": true,
                    "algo": proof.algo,
                    "nonce": proof.nonce,
                    "checked": proof.nonce.wrapping_sub(start_nonce).saturating_add(1),
                })),
                None => Ok(serde_json::json!({
                    "found": false,
                    "next_nonce": start_nonce.wrapping_add(capped),
                    "checked": capped,
                })),
            }
        }
        RpcRequest::PowVerify {
            challenge_hex,
            nonce,
            target_q8,
        } => {
            let ch = parse_hash32(&challenge_hex)?;
            let valid = verify_pow(
                &ch,
                &PowProof {
                    algo: POW_ALGO_BLAKE3,
                    nonce,
                },
                target_q8,
            );
            Ok(serde_json::json!({ "valid": valid }))
        }
        RpcRequest::RankingScore {
            effective_points_total,
            effective_points_viewport,
            distinct_contributors,
            effective_area_km2,
            last_activity_ts,
            now_local_ts,
            recent_arrivals,
        } => {
            let rcfg = RankingConstants::default();
            let gcfg = GovernanceThresholds::default();
            let score = compute_layer_score(
                &LayerScoreInput {
                    effective_points_total,
                    effective_points_viewport,
                    distinct_contributors,
                    effective_area_km2,
                    last_activity_ts,
                    now_local_ts,
                },
                &rcfg,
            );
            let delta_days = asymmetric_delta_days(last_activity_ts, now_local_ts, &rcfg);
            let arrival_mult = stage1_arrival_multiplier(recent_arrivals, &gcfg);
            Ok(serde_json::json!({
                "score": score,
                "delta_days": delta_days,
                "stage1_arrival_multiplier": arrival_mult,
                "stage1_adjusted_score": score * arrival_mult,
            }))
        }
        RpcRequest::EvaluateForkPromotion {
            s_post_fork,
            s_parent,
            active_shards,
            empty_dag_parents_ratio,
        } => {
            let gcfg = GovernanceThresholds::default();
            let dec = evaluate_fork_notice_promotion(
                s_post_fork,
                s_parent,
                active_shards,
                empty_dag_parents_ratio,
                &gcfg,
            );
            let (code, detail) = match dec {
                ForkNoticeDecision::PromotedByScore => ("promoted_by_score", ""),
                ForkNoticeDecision::NotPromoted => ("not_promoted", ""),
                ForkNoticeDecision::DivertedToQNotice(reason) => ("diverted_to_q_notice", reason),
            };
            Ok(serde_json::json!({ "decision": code, "reason": detail }))
        }
        RpcRequest::EvaluateQuorum {
            normative_weight,
            client_effective_weight,
            w_active,
            kind,
        } => {
            let gcfg = GovernanceThresholds::default();
            let (q_min, alpha) = match kind.as_str() {
                "notice" => (gcfg.q_notice_min, gcfg.alpha_notice),
                "succession" => (gcfg.q_succession_min, gcfg.alpha_succession),
                "fork" => (gcfg.q_fork_min, gcfg.alpha_fork),
                _ => return Err("kind must be notice|succession|fork".into()),
            };
            let verdict = evaluate_quorum(
                normative_weight,
                client_effective_weight,
                w_active,
                q_min,
                alpha,
            );
            let code = match verdict {
                QuorumVerdict::Passed => "passed",
                QuorumVerdict::RejectedNormative => "rejected_normative",
                QuorumVerdict::ContestedAdvisoryFailed => "contested_advisory_failed",
            };
            Ok(serde_json::json!({
                "verdict": code,
                "q_min": q_min,
                "alpha": alpha,
            }))
        }
        RpcRequest::SanitizeExif {
            capture_ts_utc,
            lat_e7,
            lon_e7,
            orientation,
            camera_make,
            camera_model,
            coarse_cell,
        } => {
            let exact_coord = match (lat_e7, lon_e7) {
                (Some(lat), Some(lon)) => Some(Coord {
                    lat_e7: lat,
                    lon_e7: lon,
                }),
                _ => None,
            };
            let full = FullExifMetadata {
                capture_ts_utc,
                exact_coord,
                orientation,
                camera_make,
                camera_model,
                software: None,
            };
            let pub_exif = sanitize_exif(&full, coarse_cell);
            Ok(serde_json::json!({
                "capture_day_utc": pub_exif.capture_day_utc,
                "orientation": pub_exif.orientation,
                "coarse_cell": pub_exif.coarse_cell,
            }))
        }
        RpcRequest::PqSelfTest {
            plaintext,
            seed_hex,
            entropy_hex,
        } => {
            let seed = parse_hash32(&seed_hex)?.0;
            let entropy = parse_hash32(&entropy_hex)?.0;
            let bundle = pq_derive_public_bundle(&seed);
            let blob_hash = Hash32(*blake3::hash(plaintext.as_bytes()).as_bytes());
            let env = pq_seal_exif(&bundle, blob_hash, plaintext.as_bytes(), &entropy)
                .map_err(|e| e.to_string())?;
            let opened = pq_open_exif(&seed, &env).map_err(|e| e.to_string())?;
            let roundtrip_ok = opened == plaintext.as_bytes();
            let env_cbor = cbor_encode_canonical(&env)?;
            Ok(serde_json::json!({
                "roundtrip_ok": roundtrip_ok,
                "bundle_hash_hex": bundle.bundle_hash().to_hex(),
                "envelope_hash_hex": env.envelope_hash().to_hex(),
                "mlkem768_ek_bytes": bundle.mlkem768_ek.len(),
                "mlkem768_ct_bytes": env.mlkem768_ct.len(),
                "envelope_cbor_bytes": env_cbor.len(),
            }))
        }
        RpcRequest::CreateSignedPointCbor {
            layer_id_hex,
            vocab_id_hex,
            vocab_code,
            author_seed_hex,
            lat_e7,
            lon_e7,
            geometry,
            created_ts,
            provenance,
            body_text,
            secondary_tags,
            dag_parents_hex,
            target_q8,
        } => {
            let layer_id = parse_hash32(&layer_id_hex)?;
            let vocab_id = parse_hash32(&vocab_id_hex)?;
            let seed = parse_hash32(&author_seed_hex)?.0;
            let prov = parse_provenance(provenance)?;
            let mut dag_parents = Vec::with_capacity(dag_parents_hex.len());
            for h in &dag_parents_hex {
                dag_parents.push(parse_hash32(h)?);
            }
            let (geom, _, _) = parse_geometry_rpc(geometry, lat_e7, lon_e7)?;
            let body = PointBody {
                secondary_tags,
                body_text,
                media: Vec::new(),
                entity_refs: Vec::new(),
            };
            let mut header = PointHeader {
                layer_id,
                author_pk: public_key_from_seed(&seed),
                created_ts,
                dag_parents,
                vocab_id,
                vocab_code,
                provenance: prov,
                initial_state_code: 0,
                geom_hash: geom.canonical_hash(),
                body_hash: body.canonical_hash(),
                pow: PowProof::default(),
                sig_algo: SIG_ALGO_ED25519,
                author_sig: Sig64::ZERO,
            };
            let challenge = header.pow_challenge();
            header.pow = solve_pow(&challenge, target_q8, 0, 2_000_000)
                .ok_or_else(|| "PoW did not finish within 2M iterations".to_string())?;
            header.author_sig = sign_ed25519(&seed, &header.signing_bytes()).1;
            let pt = PointImmutable { header, geom, body };
            pt.verify_complete(target_q8).map_err(|e| e.to_string())?;
            let cbor = cbor_encode_canonical(&pt)?;
            Ok(serde_json::json!({
                "point_id_hex": pt.header.header_hash().to_hex(),
                "author_pk_hex": pt.header.author_pk.to_hex(),
                "pow_nonce": pt.header.pow.nonce,
                "cbor_bytes": cbor.len(),
                "cbor_hex": encode_hex(&cbor),
            }))
        }
        RpcRequest::FreenetEncodePutContract {
            wasm_hex,
            params_hex,
            state_hex,
            subscribe,
        } => {
            let wasm = decode_hex(&wasm_hex).map_err(|e| e.to_string())?;
            let params = decode_hex(&params_hex).map_err(|e| e.to_string())?;
            let state = decode_hex(&state_hex).map_err(|e| e.to_string())?;
            let container = ContractContainer::from(ContractWasmAPIVersion::V1(WrappedContract::new(
                std::sync::Arc::new(ContractCode::from(wasm)),
                Parameters::from(params),
            )));
            let key: ContractKey = container.key();
            let contract_id = key.id().to_string();
            let contract_key_bytes = bincode::serialize(&key).map_err(|e| e.to_string())?;
            let req = ClientRequest::ContractOp(ContractRequest::Put {
                contract: container,
                state: WrappedState::new(state),
                related_contracts: Default::default(),
                subscribe,
                blocking_subscribe: false,
            });
            let frame = bincode::serialize(&req).map_err(|e| e.to_string())?;
            Ok(serde_json::json!({
                "contract_id": contract_id,
                "contract_key_hex": encode_hex(&contract_key_bytes),
                "frame_hex": encode_hex(&frame),
                "frame_bytes": frame.len(),
            }))
        }
        RpcRequest::FreenetEncodeGetContract {
            contract_id,
            subscribe,
        } => {
            let cid = ContractInstanceId::from_str(&contract_id).map_err(|e| e.to_string())?;
            let req = ClientRequest::ContractOp(ContractRequest::Get {
                key: cid,
                return_contract_code: false,
                subscribe,
                blocking_subscribe: false,
            });
            let frame = bincode::serialize(&req).map_err(|e| e.to_string())?;
            Ok(serde_json::json!({
                "contract_id": contract_id,
                "frame_hex": encode_hex(&frame),
            }))
        }
        RpcRequest::FreenetEncodeUpdateContract {
            contract_key_hex,
            state_hex,
        } => {
            let key_bytes = decode_hex(&contract_key_hex).map_err(|e| e.to_string())?;
            let key: ContractKey = bincode::deserialize(&key_bytes).map_err(|e| e.to_string())?;
            let contract_id = key.id().to_string();
            let state = decode_hex(&state_hex).map_err(|e| e.to_string())?;
            let req = ClientRequest::ContractOp(ContractRequest::Update {
                key,
                data: UpdateData::State(State::from(state)),
            });
            let frame = bincode::serialize(&req).map_err(|e| e.to_string())?;
            Ok(serde_json::json!({
                "contract_id": contract_id,
                "frame_hex": encode_hex(&frame),
            }))
        }
        RpcRequest::FreenetEncodeUnsubscribeContract { contract_id } => {
            let cid = ContractInstanceId::from_str(&contract_id).map_err(|e| e.to_string())?;
            let req = ClientRequest::ContractOp(ContractRequest::Unsubscribe { key: cid });
            let frame = bincode::serialize(&req).map_err(|e| e.to_string())?;
            Ok(serde_json::json!({
                "contract_id": contract_id,
                "frame_hex": encode_hex(&frame),
            }))
        }
        RpcRequest::FreenetDeriveDelegateKey {
            wasm_hex,
            webapp_id,
        } => {
            let wasm = decode_hex(&wasm_hex).map_err(|e| e.to_string())?;
            let cid = ContractInstanceId::from_str(&webapp_id).map_err(|e| e.to_string())?;
            let params_bytes = cid.as_bytes().to_vec();
            let delegate = DelegateContainer::Wasm(DelegateWasmAPIVersion::V1(Delegate::from((
                &DelegateCode::from(wasm),
                &Parameters::from(params_bytes.clone()),
            ))));
            let key_bincode = bincode::serialize(delegate.key()).map_err(|e| e.to_string())?;
            Ok(serde_json::json!({
                "delegate_key_bincode_hex": encode_hex(&key_bincode),
                "delegate_id_hex": encode_hex(delegate.key().bytes()),
                "webapp_params_hex": encode_hex(&params_bytes),
            }))
        }
        RpcRequest::FreenetEncodeRegisterDelegate {
            wasm_hex,
            webapp_id,
        } => {
            let wasm = decode_hex(&wasm_hex).map_err(|e| e.to_string())?;
            let cid = ContractInstanceId::from_str(&webapp_id).map_err(|e| e.to_string())?;
            let params_bytes = cid.as_bytes().to_vec();
            let delegate = DelegateContainer::Wasm(DelegateWasmAPIVersion::V1(Delegate::from((
                &DelegateCode::from(wasm),
                &Parameters::from(params_bytes),
            ))));
            let key_bincode = bincode::serialize(delegate.key()).map_err(|e| e.to_string())?;
            let key_id_hex = encode_hex(delegate.key().bytes());
            let req = ClientRequest::DelegateOp(DelegateRequest::RegisterDelegate {
                delegate,
                cipher: [0u8; 32],
                nonce: [0u8; 24],
            });
            let frame = bincode::serialize(&req).map_err(|e| e.to_string())?;
            Ok(serde_json::json!({
                "delegate_key_bincode_hex": encode_hex(&key_bincode),
                "delegate_id_hex": key_id_hex,
                "frame_hex": encode_hex(&frame),
                "frame_bytes": frame.len(),
            }))
        }
        RpcRequest::FreenetEncodeDelegateCmd {
            delegate_key_bincode_hex,
            webapp_id,
            cmd_op,
            alias,
            seed_hex,
            payload_hex,
            slot,
            data_hex,
            overwrite,
        } => {
            let dk_bytes = decode_hex(&delegate_key_bincode_hex).map_err(|e| e.to_string())?;
            let dkey: DelegateKey = bincode::deserialize(&dk_bytes)
                .map_err(|e| format!("invalid delegate key bincode: {e}"))?;
            let cid = ContractInstanceId::from_str(&webapp_id).map_err(|e| e.to_string())?;
            let params_bytes = cid.as_bytes().to_vec();
            let cmd = match cmd_op.as_str() {
                "create_key" => {
                    let seed_bytes = decode_hex(seed_hex.as_deref().unwrap_or(""))
                        .map_err(|e| e.to_string())?;
                    let seed: [u8; 32] = seed_bytes
                        .try_into()
                        .map_err(|_| "seed_hex must be 32 bytes".to_string())?;
                    DelegateCommand::CreateKey {
                        alias: alias.unwrap_or_else(|| "default".into()),
                        seed_entropy: seed,
                    }
                }
                "import_key" => {
                    let seed_bytes = decode_hex(seed_hex.as_deref().unwrap_or(""))
                        .map_err(|e| e.to_string())?;
                    let seed: [u8; 32] = seed_bytes
                        .try_into()
                        .map_err(|_| "seed_hex must be 32 bytes".to_string())?;
                    DelegateCommand::ImportKey {
                        alias: alias.unwrap_or_else(|| "default".into()),
                        secret_seed: seed,
                        overwrite: overwrite.unwrap_or(true),
                    }
                }
                "list_keys" => DelegateCommand::ListKeys,
                "sign_payload" => {
                    let payload = decode_hex(payload_hex.as_deref().unwrap_or(""))
                        .map_err(|e| e.to_string())?;
                    DelegateCommand::SignPayload {
                        alias: alias.unwrap_or_else(|| "default".into()),
                        payload,
                    }
                }
                "put_app_state" => {
                    let data = decode_hex(data_hex.as_deref().unwrap_or(""))
                        .map_err(|e| e.to_string())?;
                    DelegateCommand::PutAppState {
                        slot: slot.unwrap_or_else(|| "workspace".into()),
                        data,
                    }
                }
                "get_app_state" => DelegateCommand::GetAppState {
                    slot: slot.unwrap_or_else(|| "workspace".into()),
                },
                "export_key_seed" => DelegateCommand::ExportKeySeed {
                    alias: alias.unwrap_or_else(|| "default".into()),
                },
                other => return Err(format!("unsupported delegate cmd_op: {other}")),
            };
            let cmd_cbor = cbor_encode_canonical(&cmd)?;
            let req = ClientRequest::DelegateOp(DelegateRequest::ApplicationMessages {
                key: dkey,
                params: Parameters::from(params_bytes),
                inbound: vec![InboundDelegateMsg::ApplicationMessage(
                    freenet_stdlib::prelude::ApplicationMessage::new(cmd_cbor),
                )],
            });
            let frame = bincode::serialize(&req).map_err(|e| e.to_string())?;
            Ok(serde_json::json!({
                "frame_hex": encode_hex(&frame),
            }))
        }
        RpcRequest::FreenetDecodeHostResponse { frame_hex } => {
            let bytes = decode_hex(&frame_hex).map_err(|e| e.to_string())?;
            let decoded: Result<HostResponse, ClientError> =
                bincode::deserialize(&bytes).map_err(|e| format!("bincode decode failed: {e}"))?;
            match decoded {
                Err(err) => Ok(serde_json::json!({
                    "kind": "error",
                    "message": err.to_string(),
                })),
                Ok(HostResponse::Ok) => Ok(serde_json::json!({ "kind": "ok" })),
                Ok(HostResponse::ContractResponse(cr)) => match cr {
                    ContractResponse::PutResponse { key } => Ok(serde_json::json!({
                        "kind": "put_response",
                        "contract_id": key.id().to_string(),
                    })),
                    ContractResponse::UpdateResponse { key, .. } => Ok(serde_json::json!({
                        "kind": "update_response",
                        "contract_id": key.id().to_string(),
                    })),
                    ContractResponse::GetResponse { key, state, .. } => Ok(serde_json::json!({
                        "kind": "get_response",
                        "contract_id": key.id().to_string(),
                        "state_hex": encode_hex(state.as_ref()),
                        "state_bytes": state.as_ref().len(),
                    })),
                    ContractResponse::UpdateNotification { key, update } => {
                        let raw = match update {
                            UpdateData::State(s) => s.into_bytes(),
                            UpdateData::Delta(d) => d.into_bytes(),
                            UpdateData::StateAndDelta { state, .. } => state.into_bytes(),
                            _ => Vec::new(),
                        };
                        Ok(serde_json::json!({
                            "kind": "update_notification",
                            "contract_id": key.id().to_string(),
                            "state_hex": encode_hex(&raw),
                            "state_bytes": raw.len(),
                        }))
                    }
                    ContractResponse::SubscribeResponse { key, subscribed } => Ok(serde_json::json!({
                        "kind": "subscribe_response",
                        "contract_id": key.id().to_string(),
                        "subscribed": subscribed,
                    })),
                    ContractResponse::UnsubscribeResponse {
                        instance_id,
                        was_subscribed,
                    } => Ok(serde_json::json!({
                        "kind": "unsubscribe_response",
                        "contract_id": instance_id.to_string(),
                        "was_subscribed": was_subscribed,
                    })),
                    other => Ok(serde_json::json!({
                        "kind": "contract_other",
                        "detail": format!("{other:?}"),
                    })),
                },
                Ok(HostResponse::DelegateResponse { key, values }) => {
                    let key_bincode = bincode::serialize(&key).unwrap_or_default();
                    let mut replies = Vec::new();
                    for msg in values {
                        if let OutboundDelegateMsg::ApplicationMessage(app_msg) = msg {
                            if let Ok(rep) = cbor_decode_strict::<DelegateReply>(&app_msg.payload) {
                                let json_rep = match rep {
                                    DelegateReply::PublicKey(pk) => serde_json::json!({
                                        "type": "PublicKey",
                                        "public_key_hex": pk.to_hex(),
                                    }),
                                    DelegateReply::MaybePublicKey(opt) => serde_json::json!({
                                        "type": "MaybePublicKey",
                                        "public_key_hex": opt.map(|p| p.to_hex()),
                                    }),
                                    DelegateReply::Keys(ks) => serde_json::json!({
                                        "type": "Keys",
                                        "keys": ks.into_iter().map(|k| serde_json::json!({
                                            "alias": k.alias,
                                            "public_key_hex": k.public_key.to_hex(),
                                        })).collect::<Vec<_>>(),
                                    }),
                                    DelegateReply::Signature { public_key, signature } => serde_json::json!({
                                        "type": "Signature",
                                        "public_key_hex": public_key.to_hex(),
                                        "signature_hex": encode_hex(signature.as_bytes()),
                                    }),
                                    DelegateReply::AppStateStored { slot, bytes } => serde_json::json!({
                                        "type": "AppStateStored",
                                        "slot": slot,
                                        "bytes": bytes,
                                    }),
                                    DelegateReply::AppState { slot, data } => serde_json::json!({
                                        "type": "AppState",
                                        "slot": slot,
                                        "data_hex": data.map(|d| encode_hex(&d)),
                                    }),
                                    DelegateReply::ExportedKeySeed { alias, secret_seed } => serde_json::json!({
                                        "type": "ExportedKeySeed",
                                        "alias": alias,
                                        "seed_hex": encode_hex(&secret_seed),
                                    }),
                                    DelegateReply::Error(e) => serde_json::json!({
                                        "type": "Error",
                                        "message": e,
                                    }),
                                    other => serde_json::to_value(&other).unwrap_or_default(),
                                };
                                replies.push(json_rep);
                            } else {
                                replies.push(serde_json::json!({
                                    "type": "Raw",
                                    "raw_hex": encode_hex(&app_msg.payload),
                                }));
                            }
                        }
                    }
                    Ok(serde_json::json!({
                        "kind": "delegate_response",
                        "delegate_key_bincode_hex": encode_hex(&key_bincode),
                        "delegate_id_hex": encode_hex(key.bytes()),
                        "replies": replies,
                    }))
                }
                Ok(other) => Ok(serde_json::json!({
                    "kind": "other",
                    "detail": format!("{other:?}"),
                })),
            }
        }
        RpcRequest::PrepareLayerGenesis {
            creator_pk_hex,
            center_lat_e7,
            center_lon_e7,
            area_km2_e2,
            tier,
            weight_class,
            vocab_id_hex,
            point_pow_floor_q8,
            parent_layer_id_hex,
            parent_snapshot_tips_hex,
            pow_nonce,
        } => {
            let creator_pk = parse_pubkey(&creator_pk_hex)?;
            let ldi_tier = parse_tier(tier)?;
            let cell = derive_geo_cell(center_lat_e7, center_lon_e7, ldi_tier);
            let g = build_layer_genesis_draft(
                creator_pk,
                cell,
                area_km2_e2,
                ldi_tier,
                &weight_class,
                parse_hash32(&vocab_id_hex)?,
                point_pow_floor_q8,
                parent_layer_id_hex.as_deref().map(parse_hash32).transpose()?,
                parent_snapshot_tips_hex
                    .iter()
                    .map(|h| parse_hash32(h))
                    .collect::<Result<Vec<_>, _>>()?,
                pow_nonce.unwrap_or(0),
                Sig64::ZERO,
            );
            Ok(serde_json::json!({
                "h3_cell_u64": cell.to_string(),
                "pow_challenge_hex": g.pow_challenge().to_hex(),
                "signing_bytes_hex": encode_hex(&g.signing_bytes()),
            }))
        }
        RpcRequest::FinalizeLayerContract {
            creator_pk_hex,
            center_lat_e7,
            center_lon_e7,
            area_km2_e2,
            tier,
            weight_class,
            vocab_id_hex,
            point_pow_floor_q8,
            min_creation_pow_q8,
            parent_layer_id_hex,
            parent_snapshot_tips_hex,
            pow_nonce,
            creator_sig_hex,
        } => {
            let creator_pk = parse_pubkey(&creator_pk_hex)?;
            let ldi_tier = parse_tier(tier)?;
            let cell = derive_geo_cell(center_lat_e7, center_lon_e7, ldi_tier);
            let sig = parse_sig64(&creator_sig_hex)?;
            let g = build_layer_genesis_draft(
                creator_pk,
                cell,
                area_km2_e2,
                ldi_tier,
                &weight_class,
                parse_hash32(&vocab_id_hex)?,
                point_pow_floor_q8,
                parent_layer_id_hex.as_deref().map(parse_hash32).transpose()?,
                parent_snapshot_tips_hex
                    .iter()
                    .map(|h| parse_hash32(h))
                    .collect::<Result<Vec<_>, _>>()?,
                pow_nonce,
                sig,
            );
            g.verify_self(min_creation_pow_q8).map_err(|e| e.to_string())?;
            let lid = g.layer_id();

            #[derive(Serialize)]
            struct LayerParamsWire {
                genesis: LayerGenesis,
                min_creation_pow_q8: u16,
                point_ratchet_ceiling_q8: u16,
                q_succession_min: u32,
            }
            let genesis_cbor = cbor_encode_canonical(&g)?;
            let params = LayerParamsWire {
                genesis: g,
                min_creation_pow_q8,
                point_ratchet_ceiling_q8: point_pow_floor_q8.max(21 * 256),
                q_succession_min: 32,
            };
            #[derive(Serialize)]
            struct LayerStateWire {
                canaries: BTreeMap<PubKey, SignedOwnerCanary>,
                co_mod_certs: BTreeMap<Hash32, ()>,
                co_mod_revocations: BTreeMap<Hash32, ()>,
                pow_ratchets: BTreeMap<u32, ()>,
                successions: BTreeMap<Hash32, ()>,
            }
            let state = LayerStateWire {
                canaries: BTreeMap::new(),
                co_mod_certs: BTreeMap::new(),
                co_mod_revocations: BTreeMap::new(),
                pow_ratchets: BTreeMap::new(),
                successions: BTreeMap::new(),
            };
            let params_cbor = cbor_encode_canonical(&params)?;
            let state_cbor = cbor_encode_canonical(&state)?;
            Ok(serde_json::json!({
                "layer_id_hex": lid.to_hex(),
                "h3_cell_u64": cell.to_string(),
                "genesis_cbor_hex": encode_hex(&genesis_cbor),
                "params_hex": encode_hex(&params_cbor),
                "state_hex": encode_hex(&state_cbor),
            }))
        }
        RpcRequest::PreparePointForDelegate {
            layer_id_hex,
            vocab_id_hex,
            vocab_code,
            author_pk_hex,
            lat_e7,
            lon_e7,
            geometry,
            created_ts,
            provenance,
            body_text,
            secondary_tags,
            dag_parents_hex,
            media,
            pow_nonce,
        } => {
            let author_pk = parse_pubkey(&author_pk_hex)?;
            let (geom, clat_e7, clon_e7) = parse_geometry_rpc(geometry, lat_e7, lon_e7)?;
            let point_cell = derive_point_bucket_cell(clat_e7, clon_e7);
            let media_refs = parse_media_refs(&media, point_cell)?;
            let pt = build_point_draft(
                parse_hash32(&layer_id_hex)?,
                parse_hash32(&vocab_id_hex)?,
                vocab_code,
                author_pk,
                geom,
                created_ts,
                provenance,
                body_text,
                secondary_tags,
                dag_parents_hex
                    .iter()
                    .map(|h| parse_hash32(h))
                    .collect::<Result<Vec<_>, _>>()?,
                media_refs,
                pow_nonce.unwrap_or(0),
                Sig64::ZERO,
            )?;
            // Enforce MAX_LIGHT_POINT_BYTES (4096 B) BEFORE wasting any PoW work!
            let est_bytes = cbor_encode_canonical(&pt)?.len();
            if est_bytes > MAX_LIGHT_POINT_BYTES {
                return Err(format!(
                    "Point CBOR ({est_bytes} B) exceeds MAX_LIGHT_POINT_BYTES ({MAX_LIGHT_POINT_BYTES} B). Shorten text or tags."
                ));
            }
            Ok(serde_json::json!({
                "pow_challenge_hex": pt.header.pow_challenge().to_hex(),
                "signing_bytes_hex": encode_hex(&pt.header.signing_bytes()),
                "point_cell_u64": point_cell.to_string(),
                "estimated_cbor_bytes": est_bytes,
            }))
        }
        RpcRequest::FinalizePointAndBucket {
            layer_id_hex,
            vocab_id_hex,
            vocab_code,
            author_pk_hex,
            layer_owner_pk_hex,
            h3_cell_u64,
            epoch,
            lat_e7,
            lon_e7,
            geometry,
            created_ts,
            provenance,
            body_text,
            secondary_tags,
            dag_parents_hex,
            media,
            floor_q8,
            pow_nonce,
            author_sig_hex,
            existing_bucket_state_hex,
        } => {
            let layer_id = parse_hash32(&layer_id_hex)?;
            let author_pk = parse_pubkey(&author_pk_hex)?;
            let owner_pk = parse_pubkey(&layer_owner_pk_hex)?;
            let (geom, clat_e7, clon_e7) = parse_geometry_rpc(geometry, lat_e7, lon_e7)?;
            let cell: u64 = match h3_cell_u64 {
                Some(ref s) if !s.is_empty() => {
                    s.parse().map_err(|_| "invalid h3_cell_u64".to_string())?
                }
                _ => derive_point_bucket_cell(clat_e7, clon_e7),
            };
            let media_refs = parse_media_refs(&media, cell)?;
            let sig = parse_sig64(&author_sig_hex)?;
            let pt = build_point_draft(
                layer_id,
                parse_hash32(&vocab_id_hex)?,
                vocab_code,
                author_pk,
                geom,
                created_ts,
                provenance,
                body_text,
                secondary_tags,
                dag_parents_hex
                    .iter()
                    .map(|h| parse_hash32(h))
                    .collect::<Result<Vec<_>, _>>()?,
                media_refs,
                pow_nonce,
                sig,
            )?;
            let pt_cbor_len = cbor_encode_canonical(&pt)?.len();
            if pt_cbor_len > MAX_LIGHT_POINT_BYTES {
                return Err(format!(
                    "Point CBOR ({pt_cbor_len} B) exceeds MAX_LIGHT_POINT_BYTES ({MAX_LIGHT_POINT_BYTES} B)"
                ));
            }
            pt.verify_complete(floor_q8).map_err(|e| e.to_string())?;
            let pid = pt.header.header_hash();

            const MAX_BUCKET_POINTS: u32 = 360;
            #[derive(Serialize)]
            struct SpatialBucketParamsWire {
                layer_id: Hash32,
                h3_cell: u64,
                epoch: u32,
                floor_q8: u16,
                min_created_ts: u64,
                owner_set_snapshot: BTreeSet<PubKey>,
                max_points: u32,
                max_revisions: u32,
            }
            let mut owners = BTreeSet::new();
            owners.insert(owner_pk);
            let b_params = SpatialBucketParamsWire {
                layer_id,
                h3_cell: cell,
                epoch,
                floor_q8,
                min_created_ts: 0,
                owner_set_snapshot: owners,
                max_points: MAX_BUCKET_POINTS,
                max_revisions: 180,
            };

            #[derive(Default, Serialize, Deserialize)]
            struct SpatialBucketStateWire {
                points: BTreeMap<Hash32, PointImmutable>,
                revisions: BTreeMap<Hash32, geolattice_common::types::PointRevision>,
            }
            // 1-point delta for UPDATE: always has len == 1 <= max_points (NEVER hits 361-point wall!)
            let mut delta_state = SpatialBucketStateWire::default();
            delta_state.points.insert(pid, pt.clone());

            let mut b_state: SpatialBucketStateWire = match existing_bucket_state_hex {
                Some(ref h) if !h.is_empty() => {
                    let raw = decode_hex(h).map_err(|e| e.to_string())?;
                    cbor_decode_strict(&raw).map_err(|e| e.to_string())?
                }
                _ => SpatialBucketStateWire::default(),
            };
            b_state.points.insert(pid, pt);
            // Enforce exact contract `keep_first_n(360)` cap even on full-state PUT!
            keep_first_n_map(&mut b_state.points, MAX_BUCKET_POINTS as usize);

            let params_cbor = cbor_encode_canonical(&b_params)?;
            let state_cbor = cbor_encode_canonical(&b_state)?;
            let delta_cbor = cbor_encode_canonical(&delta_state)?;
            Ok(serde_json::json!({
                "point_id_hex": pid.to_hex(),
                "point_cell_u64": cell.to_string(),
                "cbor_bytes": pt_cbor_len,
                "bucket_params_hex": encode_hex(&params_cbor),
                "bucket_state_hex": encode_hex(&state_cbor),
                "bucket_delta_hex": encode_hex(&delta_cbor),
                "point_count": b_state.points.len(),
            }))
        }
        RpcRequest::DecodeSpatialBucketState { state_hex } => {
            #[derive(Serialize, Deserialize)]
            struct SpatialBucketStateWire {
                points: BTreeMap<Hash32, PointImmutable>,
                #[serde(default)]
                revisions: BTreeMap<Hash32, geolattice_common::types::PointRevision>,
            }
            let raw = decode_hex(&state_hex).map_err(|e| e.to_string())?;
            let decoded: SpatialBucketStateWire =
                cbor_decode_strict(&raw).map_err(|e| format!("bucket decode failed: {e}"))?;
            let mut pts = Vec::with_capacity(decoded.points.len());
            for (pid, pt) in decoded.points {
                let (clat_e7, clon_e7) = geometry_centroid_e7(&pt.geom);
                let lat = clat_e7 as f64 / 1e7;
                let lon = clon_e7 as f64 / 1e7;
                let geometry_json = match &pt.geom {
                    Geometry::Point(c) => serde_json::json!({
                        "kind": "Point",
                        "coord": { "lat": c.lat_e7 as f64 / 1e7, "lon": c.lon_e7 as f64 / 1e7 },
                    }),
                    Geometry::LineString { vertices, directed, .. } => serde_json::json!({
                        "kind": "LineString",
                        "directed": directed,
                        "vertices": vertices.iter().map(|c| serde_json::json!({
                            "lat": c.lat_e7 as f64 / 1e7,
                            "lon": c.lon_e7 as f64 / 1e7,
                        })).collect::<Vec<_>>(),
                    }),
                    Geometry::Polygon { outer, .. } => serde_json::json!({
                        "kind": "Polygon",
                        "outer": outer.iter().map(|c| serde_json::json!({
                            "lat": c.lat_e7 as f64 / 1e7,
                            "lon": c.lon_e7 as f64 / 1e7,
                        })).collect::<Vec<_>>(),
                    }),
                };
                let media_json: Vec<_> = pt
                    .body
                    .media
                    .iter()
                    .map(|m| {
                        serde_json::json!({
                            "blob_hash_hex": m.blob_hash.to_hex(),
                            "mime_id": m.mime_id,
                            "size_bytes": m.size_bytes,
                            "kind": m.kind as u8,
                            "capture_day_utc": m.exif_public.and_then(|e| e.capture_day_utc),
                            "exif_encrypted_hash_hex": m.exif_encrypted_hash.map(|h| h.to_hex()),
                            "c2pa_sidecar_hash_hex": m.c2pa_sidecar_hash.map(|h| h.to_hex()),
                        })
                    })
                    .collect();
                let header_cbor_hex = encode_hex(&cbor_encode_canonical(&pt.header)?);
                pts.push(serde_json::json!({
                    "point_id_hex": pid.to_hex(),
                    "layer_id_hex": pt.header.layer_id.to_hex(),
                    "author_pk_hex": pt.header.author_pk.to_hex(),
                    "created_ts": pt.header.created_ts,
                    "vocab_code": pt.header.vocab_code,
                    "provenance": pt.header.provenance as u8,
                    "lat": lat,
                    "lon": lon,
                    "geometry": geometry_json,
                    "body_text": pt.body.body_text,
                    "tags": pt.body.secondary_tags,
                    "dag_parents": pt.header.dag_parents.iter().map(|h| h.to_hex()).collect::<Vec<_>>(),
                    "media": media_json,
                    "header_cbor_hex": header_cbor_hex,
                }));
            }
            Ok(serde_json::json!({
                "points": pts,
                "revision_count": decoded.revisions.len(),
            }))
        }
        RpcRequest::DecodeLayerState { state_hex } => {
            #[derive(Serialize, Deserialize)]
            struct LayerStateDec {
                canaries: BTreeMap<PubKey, SignedOwnerCanary>,
                co_mod_certs: BTreeMap<Hash32, CoModCert>,
                co_mod_revocations: BTreeMap<Hash32, CoModRevocation>,
                pow_ratchets: BTreeMap<u32, PowRatchetUpdate>,
                successions: BTreeMap<Hash32, SuccessionSnapshot>,
                #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
                safety_mod_delegations: BTreeMap<Hash32, SafetyModDelegation>,
                #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
                safety_mod_revocations: BTreeMap<Hash32, SafetyModRevocation>,
                #[serde(default, skip_serializing_if = "Option::is_none")]
                presidio_policy: Option<PresidioPolicy>,
                #[serde(default, skip_serializing_if = "Option::is_none")]
                presidio_advance: Option<PresidioEpochAdvance>,
                #[serde(default, skip_serializing_if = "Option::is_none")]
                raid_pow_epoch: Option<RaidPowEpoch>,
            }
            let raw = decode_hex(&state_hex).map_err(|e| e.to_string())?;
            let decoded: LayerStateDec =
                cbor_decode_strict(&raw).map_err(|e| format!("layer decode failed: {e}"))?;
            let canaries: Vec<_> = decoded
                .canaries
                .values()
                .map(|c| {
                    serde_json::json!({
                        "owner_pk_hex": c.owner_pk.to_hex(),
                        "seq": c.seq,
                        "declared_ts": c.declared_ts,
                        "cadence_days": c.cadence_days,
                    })
                })
                .collect();
            let raid_json = decoded.raid_pow_epoch.map(|r| {
                serde_json::json!({
                    "pow_epoch": r.pow_epoch,
                    "elevated_point_pow_q8": r.elevated_point_pow_q8,
                })
            });
            let presidio_epoch = decoded.presidio_advance.as_ref().map(|a| a.presidio_epoch);
            let revoked_ids: BTreeSet<Hash32> = decoded
                .safety_mod_revocations
                .values()
                .map(|r| r.target_delegation_id)
                .collect();
            let safety_mods: Vec<_> = decoded
                .safety_mod_delegations
                .iter()
                .filter_map(|(did, del)| {
                    let del_cbor = cbor_encode_canonical(del).ok()?;
                    Some(serde_json::json!({
                        "delegation_id_hex": did.to_hex(),
                        "owner_pk_hex": del.owner_pk.to_hex(),
                        "mod_pk_hex": del.mod_pk.to_hex(),
                        "delegated_seq": del.delegated_seq,
                        "revoked": revoked_ids.contains(did),
                        "delegation_cbor_hex": encode_hex(&del_cbor),
                    }))
                })
                .collect();
            let successions: Vec<_> = decoded
                .successions
                .iter()
                .filter_map(|(cid, snap)| {
                    let snap_cbor = cbor_encode_canonical(snap).ok()?;
                    let total_weight: u32 = snap.acks.values().map(|a| a.base_weight()).sum();
                    let ack_pks: Vec<String> = snap.acks.keys().map(|pk| pk.to_hex()).collect();
                    Some(serde_json::json!({
                        "claim_id_hex": cid.to_hex(),
                        "prev_owner_pk_hex": snap.prev_owner_pk.to_hex(),
                        "candidate_pk_hex": snap.new_owner_pk.to_hex(),
                        "depth": snap.depth,
                        "last_canary_seq": snap.last_canary_seq,
                        "last_canary_ts": snap.last_canary_ts,
                        "ack_count": ack_pks.len(),
                        "total_weight": total_weight,
                        "ack_pks": ack_pks,
                        "snapshot_cbor_hex": encode_hex(&snap_cbor),
                    }))
                })
                .collect();
            Ok(serde_json::json!({
                "canaries": canaries,
                "co_mod_count": decoded.co_mod_certs.len(),
                "raid_pow_epoch": raid_json,
                "presidio_epoch": presidio_epoch,
                "safety_mods": safety_mods,
                "successions": successions,
            }))
        }
        RpcRequest::PrepareOwnerCanary {
            layer_id_hex,
            owner_pk_hex,
            seq,
            declared_ts,
            cadence_days,
            anchor0_hex,
            anchor1_hex,
        } => {
            let canary = SignedOwnerCanary {
                layer_id: parse_hash32(&layer_id_hex)?,
                owner_pk: parse_pubkey(&owner_pk_hex)?,
                seq,
                declared_ts,
                cadence_days,
                status_flags: 0,
                freshness_anchors: [parse_hash32(&anchor0_hex)?, parse_hash32(&anchor1_hex)?],
                sig_algo: SIG_ALGO_ED25519,
                sig: Sig64::ZERO,
            };
            Ok(serde_json::json!({
                "signing_bytes_hex": encode_hex(&canary.signing_bytes()),
            }))
        }
        RpcRequest::FinalizeLayerCanaryUpdate {
            layer_id_hex,
            owner_pk_hex,
            seq,
            declared_ts,
            cadence_days,
            anchor0_hex,
            anchor1_hex,
            sig_hex,
            succession_snapshot_cbor_hex,
        } => {
            let layer_id = parse_hash32(&layer_id_hex)?;
            let owner_pk = parse_pubkey(&owner_pk_hex)?;
            let canary = SignedOwnerCanary {
                layer_id,
                owner_pk,
                seq,
                declared_ts,
                cadence_days,
                status_flags: 0,
                freshness_anchors: [parse_hash32(&anchor0_hex)?, parse_hash32(&anchor1_hex)?],
                sig_algo: SIG_ALGO_ED25519,
                sig: parse_sig64(&sig_hex)?,
            };
            canary.verify_self(&layer_id).map_err(|e| e.to_string())?;
            let cid = canary.canary_id();
            let successions = parse_optional_succession_map(succession_snapshot_cbor_hex.as_deref())?;

            #[derive(Serialize)]
            struct LayerStateDeltaWire {
                canaries: BTreeMap<PubKey, SignedOwnerCanary>,
                co_mod_certs: BTreeMap<Hash32, ()>,
                co_mod_revocations: BTreeMap<Hash32, ()>,
                pow_ratchets: BTreeMap<u32, ()>,
                successions: BTreeMap<Hash32, SuccessionSnapshot>,
            }
            let mut canaries = BTreeMap::new();
            canaries.insert(owner_pk, canary);
            let state = LayerStateDeltaWire {
                canaries,
                co_mod_certs: BTreeMap::new(),
                co_mod_revocations: BTreeMap::new(),
                pow_ratchets: BTreeMap::new(),
                successions,
            };
            let state_cbor = cbor_encode_canonical(&state)?;
            Ok(serde_json::json!({
                "canary_id_hex": cid.to_hex(),
                "state_hex": encode_hex(&state_cbor),
            }))
        }
        RpcRequest::PrepareModFilterEvent {
            layer_id_hex,
            authority_pk_hex,
            rev,
            declared_ts,
            target_point_id_hex,
            target_media_hash_hex,
            action,
            reason_code,
        } => {
            let ev = ModFilterEvent {
                layer_id: parse_hash32(&layer_id_hex)?,
                authority_pk: parse_pubkey(&authority_pk_hex)?,
                rev,
                declared_ts,
                target_point_id: parse_hash32(&target_point_id_hex)?,
                target_media_hash: target_media_hash_hex
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .map(parse_hash32)
                    .transpose()?,
                action: parse_mod_action(&action)?,
                reason_code,
                sig_algo: SIG_ALGO_ED25519,
                sig: Sig64::ZERO,
            };
            Ok(serde_json::json!({
                "signing_bytes_hex": encode_hex(&ev.signing_bytes()),
            }))
        }
        RpcRequest::FinalizeModFilterContract {
            layer_id_hex,
            authority_pk_hex,
            rev,
            declared_ts,
            target_point_id_hex,
            target_media_hash_hex,
            action,
            reason_code,
            sig_hex,
        } => {
            let layer_id = parse_hash32(&layer_id_hex)?;
            let authority_pk = parse_pubkey(&authority_pk_hex)?;
            let act = parse_mod_action(&action)?;
            let media_hash = target_media_hash_hex
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(parse_hash32)
                .transpose()?;
            let ev = ModFilterEvent {
                layer_id,
                authority_pk,
                rev,
                declared_ts,
                target_point_id: parse_hash32(&target_point_id_hex)?,
                target_media_hash: media_hash,
                action: act,
                reason_code,
                sig_algo: SIG_ALGO_ED25519,
                sig: parse_sig64(&sig_hex)?,
            };
            ev.verify_self(&layer_id).map_err(|e| e.to_string())?;
            let eid = ev.event_id();

            #[derive(Serialize)]
            struct ModFilterParamsWire {
                layer_id: Hash32,
                authority_pk: PubKey,
                max_events: u32,
            }
            #[derive(Serialize)]
            struct ModFilterStateDeltaWire {
                events: BTreeMap<u64, ModFilterEvent>,
                permanent_illegal: BTreeMap<Hash32, ModFilterEvent>,
            }
            let params = ModFilterParamsWire {
                layer_id,
                authority_pk,
                max_events: 4_096,
            };
            let mut events = BTreeMap::new();
            let mut permanent_illegal = BTreeMap::new();
            events.insert(rev, ev.clone());
            if act == ModAction::PermanentIllegalMedia {
                if let Some(mh) = media_hash {
                    permanent_illegal.insert(mh, ev);
                }
            }
            let state = ModFilterStateDeltaWire {
                events,
                permanent_illegal,
            };
            let params_cbor = cbor_encode_canonical(&params)?;
            let state_cbor = cbor_encode_canonical(&state)?;
            Ok(serde_json::json!({
                "event_id_hex": eid.to_hex(),
                "params_hex": encode_hex(&params_cbor),
                "state_delta_hex": encode_hex(&state_cbor),
            }))
        }
        RpcRequest::DecodeModFilterState { state_hex } => {
            #[derive(Serialize, Deserialize)]
            struct ModFilterStateDec {
                events: BTreeMap<u64, ModFilterEvent>,
                permanent_illegal: BTreeMap<Hash32, ModFilterEvent>,
                #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
                co_mods: BTreeMap<PubKey, OverlayCoModCert>,
                #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
                overlay_actions: BTreeMap<Hash32, OverlayAction>,
            }
            let raw = decode_hex(&state_hex).map_err(|e| e.to_string())?;
            let decoded: ModFilterStateDec =
                cbor_decode_strict(&raw).map_err(|e| format!("mod-filter decode failed: {e}"))?;
            let events: Vec<_> = decoded
                .events
                .values()
                .map(|ev| {
                    let act_str = match ev.action {
                        ModAction::Hide => "Hide",
                        ModAction::Unhide => "Unhide",
                        ModAction::PermanentIllegalMedia => "PermanentIllegalMedia",
                    };
                    serde_json::json!({
                        "rev": ev.rev,
                        "declared_ts": ev.declared_ts,
                        "action": act_str,
                        "target_point_id": ev.target_point_id.to_hex(),
                        "target_media_hash": ev.target_media_hash.map(|h| h.to_hex()),
                        "reason_code": ev.reason_code,
                    })
                })
                .collect();
            let perm: Vec<_> = decoded
                .permanent_illegal
                .keys()
                .map(|h| h.to_hex())
                .collect();
            let overlay_notes: Vec<_> = decoded
                .overlay_actions
                .values()
                .filter_map(|act| match &act.kind {
                    OverlayActionKind::ModNote(note) => Some(serde_json::json!({
                        "target_point_id": act.target_point_id.to_hex(),
                        "note": note,
                        "actor_pk_hex": act.actor_pk.to_hex(),
                        "declared_ts": act.declared_ts,
                    })),
                    _ => None,
                })
                .collect();
            let overlay_redactions: Vec<_> = decoded
                .overlay_actions
                .values()
                .filter_map(|act| match &act.kind {
                    OverlayActionKind::RedactPoint(rule) => Some(serde_json::json!({
                        "target_point_id": act.target_point_id.to_hex(),
                        "phrases": rule.phrases,
                        "actor_pk_hex": act.actor_pk.to_hex(),
                        "declared_ts": act.declared_ts,
                    })),
                    _ => None,
                })
                .collect();
            Ok(serde_json::json!({
                "events": events,
                "permanent_illegal_hashes": perm,
                "overlay_notes": overlay_notes,
                "overlay_redactions": overlay_redactions,
            }))
        }
        RpcRequest::BuildMediaChunkContract {
            data_hex,
            layer_id_hex,
            layer_owner_pk_hex,
            safety_mod_quorum,
        } => {
            let data = decode_hex(&data_hex).map_err(|e| e.to_string())?;
            if data.is_empty() || data.len() > MAX_MEDIA_CHUNK_BYTES {
                return Err(format!(
                    "Media chunk size {} B out of 1..={MAX_MEDIA_CHUNK_BYTES} B range",
                    data.len()
                ));
            }
            let quorum = safety_mod_quorum.unwrap_or(1);
            if quorum == 0 || quorum > MAX_SAFETY_MOD_QUORUM {
                return Err("safety_mod_quorum out of range".into());
            }
            let blob_hash = Hash32(*blake3::hash(&data).as_bytes());
            let retirement_authority = if layer_id_hex.is_empty() && layer_owner_pk_hex.is_empty() {
                None
            } else {
                let layer_id = parse_hash32(&layer_id_hex)?;
                let layer_owner_pk = parse_pubkey(&layer_owner_pk_hex)?;
                Some((layer_id, layer_owner_pk))
            };

            #[derive(Serialize)]
            struct LayerRetirementBindingWire {
                layer_id: Hash32,
                layer_owner_pk: PubKey,
                safety_mod_quorum: u8,
            }
            #[derive(Serialize)]
            struct MediaChunkParamsWire {
                expected_hash: Hash32,
                kind: MediaChunkKind,
                #[serde(skip_serializing_if = "Option::is_none")]
                retirement_authority: Option<LayerRetirementBindingWire>,
            }
            #[derive(Serialize)]
            struct MediaChunkStateWire {
                #[serde(with = "opt_byte_vec_wire")]
                data: Option<Vec<u8>>,
                #[serde(skip_serializing_if = "Option::is_none")]
                retired: Option<MediaRetirement>,
            }
            let params = MediaChunkParamsWire {
                expected_hash: blob_hash,
                kind: MediaChunkKind::DataChunk,
                retirement_authority: retirement_authority.map(|(layer_id, layer_owner_pk)| {
                    LayerRetirementBindingWire {
                        layer_id,
                        layer_owner_pk,
                        safety_mod_quorum: quorum,
                    }
                }),
            };
            let state = MediaChunkStateWire {
                data: Some(data.clone()),
                retired: None,
            };
            let params_cbor = cbor_encode_canonical(&params)?;
            let state_cbor = cbor_encode_canonical(&state)?;
            Ok(serde_json::json!({
                "blob_hash_hex": blob_hash.to_hex(),
                "size_bytes": data.len(),
                "params_hex": encode_hex(&params_cbor),
                "state_hex": encode_hex(&state_cbor),
            }))
        }
        RpcRequest::DecodeMediaChunkState { state_hex } => {
            #[derive(Serialize, Deserialize)]
            struct MediaChunkStateDec {
                #[serde(with = "opt_byte_vec_wire")]
                data: Option<Vec<u8>>,
                #[serde(default, skip_serializing_if = "Option::is_none")]
                retired: Option<MediaRetirement>,
            }
            let raw = decode_hex(&state_hex).map_err(|e| e.to_string())?;
            let decoded: MediaChunkStateDec =
                cbor_decode_strict(&raw).map_err(|e| format!("media-chunk decode failed: {e}"))?;
            let (data_hex, size_bytes, blake3_hex) = match decoded.data {
                Some(b) => {
                    let len = b.len();
                    let digest = encode_hex(blake3::hash(&b).as_bytes());
                    (Some(encode_hex(&b)), len, Some(digest))
                }
                None => (None, 0, None),
            };
            Ok(serde_json::json!({
                "retired": decoded.retired.is_some(),
                "retirement_reason": decoded.retired.map(|r| r.reason),
                "data_hex": data_hex,
                "size_bytes": size_bytes,
                "blake3_hex": blake3_hex,
            }))
        }
        RpcRequest::PrepareMediaRetirement {
            layer_id_hex,
            chunk_hash_hex,
            reason,
        } => {
            let ret = MediaRetirement {
                layer_id: parse_hash32(&layer_id_hex)?,
                chunk_hash: parse_hash32(&chunk_hash_hex)?,
                reason,
                sig_algo: SIG_ALGO_ED25519,
                signatures: BTreeMap::new(),
                delegations: Vec::new(),
            };
            Ok(serde_json::json!({
                "signing_bytes_hex": encode_hex(&ret.signing_bytes()),
            }))
        }
        RpcRequest::FinalizeMediaRetirementUpdate {
            layer_id_hex,
            chunk_hash_hex,
            reason,
            owner_pk_hex,
            owner_sig_hex,
            layer_owner_pk_hex,
            delegations_cbor_hex,
        } => {
            let layer_id = parse_hash32(&layer_id_hex)?;
            let chunk_hash = parse_hash32(&chunk_hash_hex)?;
            let signer_pk = parse_pubkey(&owner_pk_hex)?;
            let signer_sig = parse_sig64(&owner_sig_hex)?;
            let mut signatures = BTreeMap::new();
            signatures.insert(signer_pk, signer_sig);
            let mut delegations = Vec::with_capacity(delegations_cbor_hex.len());
            for d_hex in &delegations_cbor_hex {
                let d_bytes = decode_hex(d_hex).map_err(|e| e.to_string())?;
                let del: SafetyModDelegation =
                    cbor_decode_strict(&d_bytes).map_err(|e| format!("bad delegation CBOR: {e}"))?;
                delegations.push(del);
            }
            let verify_owner_pk = if !delegations.is_empty() {
                match layer_owner_pk_hex {
                    Some(ref h) if !h.is_empty() => parse_pubkey(h)?,
                    _ => delegations[0].owner_pk,
                }
            } else {
                signer_pk
            };
            let ret = MediaRetirement {
                layer_id,
                chunk_hash,
                reason,
                sig_algo: SIG_ALGO_ED25519,
                signatures,
                delegations,
            };
            ret.verify_offline(&layer_id, &chunk_hash, &verify_owner_pk, 1)
                .map_err(|e| e.to_string())?;
            let rid = ret.retirement_id();

            #[derive(Serialize)]
            struct MediaChunkRetiredWire {
                #[serde(with = "opt_byte_vec_wire")]
                data: Option<Vec<u8>>,
                retired: Option<MediaRetirement>,
            }
            let state = MediaChunkRetiredWire {
                data: None,
                retired: Some(ret),
            };
            let state_cbor = cbor_encode_canonical(&state)?;
            Ok(serde_json::json!({
                "retirement_id_hex": rid.to_hex(),
                "state_hex": encode_hex(&state_cbor),
            }))
        }
        RpcRequest::DeriveMediaChunkContract {
            media_chunk_wasm_hex,
            code_hash_hex,
            blob_hash_hex,
            layer_id_hex,
            layer_owner_pk_hex,
            safety_mod_quorum,
        } => {
            let quorum = safety_mod_quorum.unwrap_or(1);
            #[derive(Serialize)]
            struct LayerRetirementBindingWire {
                layer_id: Hash32,
                layer_owner_pk: PubKey,
                safety_mod_quorum: u8,
            }
            #[derive(Serialize)]
            struct MediaChunkParamsWire {
                expected_hash: Hash32,
                kind: MediaChunkKind,
                #[serde(skip_serializing_if = "Option::is_none")]
                retirement_authority: Option<LayerRetirementBindingWire>,
            }
            let retirement_authority = if layer_id_hex.is_empty() && layer_owner_pk_hex.is_empty() {
                None
            } else {
                Some(LayerRetirementBindingWire {
                    layer_id: parse_hash32(&layer_id_hex)?,
                    layer_owner_pk: parse_pubkey(&layer_owner_pk_hex)?,
                    safety_mod_quorum: quorum,
                })
            };
            let params = MediaChunkParamsWire {
                expected_hash: parse_hash32(&blob_hash_hex)?,
                kind: MediaChunkKind::DataChunk,
                retirement_authority,
            };
            let params_cbor = cbor_encode_canonical(&params)?;
            let (cid, key_hex) = derive_from_wasm_or_code_hash(
                code_hash_hex.as_deref(),
                &media_chunk_wasm_hex,
                &params_cbor,
            )?;
            Ok(serde_json::json!({
                "contract_id": cid,
                "contract_key_hex": key_hex,
                "params_hex": encode_hex(&params_cbor),
            }))
        }
        RpcRequest::DeriveSpatialBucketContract {
            spatial_bucket_wasm_hex,
            code_hash_hex,
            layer_id_hex,
            h3_cell_u64,
            epoch,
            floor_q8,
            layer_owner_pk_hex,
        } => {
            let cell: u64 = h3_cell_u64
                .parse()
                .map_err(|_| "invalid h3_cell_u64".to_string())?;
            let mut owners = BTreeSet::new();
            owners.insert(parse_pubkey(&layer_owner_pk_hex)?);
            #[derive(Serialize)]
            struct SpatialBucketParamsWire {
                layer_id: Hash32,
                h3_cell: u64,
                epoch: u32,
                floor_q8: u16,
                min_created_ts: u64,
                owner_set_snapshot: BTreeSet<PubKey>,
                max_points: u32,
                max_revisions: u32,
            }
            let params = SpatialBucketParamsWire {
                layer_id: parse_hash32(&layer_id_hex)?,
                h3_cell: cell,
                epoch,
                floor_q8,
                min_created_ts: 0,
                owner_set_snapshot: owners,
                max_points: 360,
                max_revisions: 180,
            };
            let params_cbor = cbor_encode_canonical(&params)?;
            let (cid, key_hex) = derive_from_wasm_or_code_hash(
                code_hash_hex.as_deref(),
                &spatial_bucket_wasm_hex,
                &params_cbor,
            )?;
            Ok(serde_json::json!({
                "contract_id": cid,
                "contract_key_hex": key_hex,
                "params_hex": encode_hex(&params_cbor),
            }))
        }
        RpcRequest::DeriveShardManifestContract {
            shard_manifest_wasm_hex,
            code_hash_hex,
            layer_id_hex,
        } => {
            let params_cbor = encode_shard_manifest_params(parse_hash32(&layer_id_hex)?)?;
            let (cid, key_hex) = derive_from_wasm_or_code_hash(
                code_hash_hex.as_deref(),
                &shard_manifest_wasm_hex,
                &params_cbor,
            )?;
            Ok(serde_json::json!({
                "contract_id": cid,
                "contract_key_hex": key_hex,
                "params_hex": encode_hex(&params_cbor),
            }))
        }
        RpcRequest::PrepareActiveShardEntry {
            layer_id_hex,
            cell_u64,
            epoch,
            floor_q8,
            declarer_pk_hex,
            owner_pk_hex,
            pow_nonce,
        } => {
            let owner_pk = match owner_pk_hex {
                Some(ref h) if !h.is_empty() => Some(parse_pubkey(h)?),
                _ => None,
            };
            let entry = ActiveShardEntry {
                layer_id: parse_hash32(&layer_id_hex)?,
                cell: cell_u64.parse().map_err(|_| "invalid cell_u64".to_string())?,
                epoch,
                floor_q8,
                declarer_pk: parse_pubkey(&declarer_pk_hex)?,
                owner_pk,
                pow: PowProof {
                    algo: POW_ALGO_BLAKE3,
                    nonce: pow_nonce.unwrap_or(0),
                },
                sig_algo: SIG_ALGO_ED25519,
                sig: Sig64::ZERO,
            };
            Ok(serde_json::json!({
                "pow_challenge_hex": entry.pow_challenge().to_hex(),
                "signing_bytes_hex": encode_hex(&entry.signing_bytes()),
                "min_pow_q8": 16u16 * 256,
            }))
        }
        RpcRequest::FinalizeActiveShardManifest {
            layer_id_hex,
            cell_u64,
            epoch,
            floor_q8,
            declarer_pk_hex,
            owner_pk_hex,
            pow_nonce,
            sig_hex,
        } => {
            let layer_id = parse_hash32(&layer_id_hex)?;
            let cell: u64 = cell_u64.parse().map_err(|_| "invalid cell_u64".to_string())?;
            let owner_pk = match owner_pk_hex {
                Some(ref h) if !h.is_empty() => Some(parse_pubkey(h)?),
                _ => None,
            };
            let entry = ActiveShardEntry {
                layer_id,
                cell,
                epoch,
                floor_q8,
                declarer_pk: parse_pubkey(&declarer_pk_hex)?,
                owner_pk,
                pow: PowProof {
                    algo: POW_ALGO_BLAKE3,
                    nonce: pow_nonce,
                },
                sig_algo: SIG_ALGO_ED25519,
                sig: parse_sig64(&sig_hex)?,
            };
            entry.verify_self(&layer_id, 16 * 256).map_err(|e| e.to_string())?;
            let eid = entry.entry_id();
            let params_cbor = encode_shard_manifest_params(layer_id)?;
            #[derive(Serialize)]
            struct ShardManifestStateDeltaWire {
                compactions: BTreeMap<Hash32, ()>,
                attestations: BTreeMap<Hash32, ()>,
                overflows: BTreeMap<u32, ()>,
                splits: BTreeMap<u32, ()>,
                active_shards: BTreeMap<(u64, u32), ActiveShardEntry>,
            }
            let mut active_shards = BTreeMap::new();
            active_shards.insert((cell, epoch), entry);
            let state = ShardManifestStateDeltaWire {
                compactions: BTreeMap::new(),
                attestations: BTreeMap::new(),
                overflows: BTreeMap::new(),
                splits: BTreeMap::new(),
                active_shards,
            };
            let state_cbor = cbor_encode_canonical(&state)?;
            Ok(serde_json::json!({
                "entry_id_hex": eid.to_hex(),
                "params_hex": encode_hex(&params_cbor),
                "state_delta_hex": encode_hex(&state_cbor),
            }))
        }
        RpcRequest::DecodeShardManifestState { state_hex } => {
            #[derive(Serialize, Deserialize)]
            struct ShardManifestStateDec {
                compactions: BTreeMap<Hash32, CompactionRecord>,
                attestations: BTreeMap<Hash32, CompactionAttestation>,
                overflows: BTreeMap<u32, OverflowEpochPointer>,
                splits: BTreeMap<u32, SplitRecord>,
                #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
                active_shards: BTreeMap<(u64, u32), ActiveShardEntry>,
            }
            let raw = decode_hex(&state_hex).map_err(|e| e.to_string())?;
            let decoded: ShardManifestStateDec =
                cbor_decode_strict(&raw).map_err(|e| format!("shard-manifest decode failed: {e}"))?;
            let shards: Vec<_> = decoded
                .active_shards
                .values()
                .map(|s| {
                    serde_json::json!({
                        "cell_u64": s.cell.to_string(),
                        "epoch": s.epoch,
                        "floor_q8": s.floor_q8,
                        "declarer_pk_hex": s.declarer_pk.to_hex(),
                        "owner_pk_hex": s.owner_pk.map(|pk| pk.to_hex()),
                    })
                })
                .collect();
            Ok(serde_json::json!({
                "active_shards": shards,
            }))
        }
        RpcRequest::DeriveLdiAnnounceContract {
            ldi_wasm_hex,
            code_hash_hex,
            tier,
            center_lat_e7,
            center_lon_e7,
            cell_u64_override,
            epoch,
        } => {
            let ldi_tier = parse_tier(tier)?;
            let cell = match cell_u64_override {
                Some(ref s) if !s.is_empty() => s.parse().map_err(|_| "invalid cell_u64".to_string())?,
                _ => derive_geo_cell(center_lat_e7, center_lon_e7, ldi_tier),
            };
            let min_announce_pow_q8 = ldi_tier_floor_q8(ldi_tier);
            let params_cbor = encode_ldi_announce_params(ldi_tier, cell, epoch, min_announce_pow_q8)?;
            let (cid, key_hex) = match code_hash_hex {
                Some(ref ch) if !ch.is_empty() => {
                    let ch_bytes = decode_hex(ch).map_err(|e| e.to_string())?;
                    let ch32: [u8; 32] = ch_bytes
                        .try_into()
                        .map_err(|_| "code_hash_hex must be 32 bytes".to_string())?;
                    derive_contract_id_and_key_from_code_hash(ch32, &params_cbor)?
                }
                _ => {
                    let wasm = decode_hex(&ldi_wasm_hex).map_err(|e| e.to_string())?;
                    derive_contract_id_and_key(&wasm, &params_cbor)?
                }
            };
            Ok(serde_json::json!({
                "contract_id": cid,
                "contract_key_hex": key_hex,
                "params_hex": encode_hex(&params_cbor),
                "cell_u64": cell.to_string(),
                "min_announce_pow_q8": min_announce_pow_q8,
                "min_update_pow_q8": 12u16 * 256,
            }))
        }
        RpcRequest::PrepareLdiAnnounce {
            genesis_cbor_hex,
            epoch,
            seq,
            signer_pk_hex,
            declared_day,
            pt_bucket,
            contrib_bucket,
            entry_sig_hex,
            succession_snapshot_cbor_hex,
            status,
        } => {
            let g_bytes = decode_hex(&genesis_cbor_hex).map_err(|e| e.to_string())?;
            let genesis: LayerGenesis = cbor_decode_strict(&g_bytes).map_err(|e| e.to_string())?;
            let cell = if genesis.ldi_tier == LdiTier::Global {
                0
            } else {
                *genesis
                    .zone_cells
                    .iter()
                    .next()
                    .ok_or("genesis has empty zone_cells")?
            };
            let ann_status = match status.unwrap_or(0) {
                1 => AnnounceStatus::Delisted,
                2 => AnnounceStatus::Superseded,
                _ => AnnounceStatus::Active,
            };
            let authority = match succession_snapshot_cbor_hex {
                Some(ref h) if !h.is_empty() => {
                    let s_bytes = decode_hex(h).map_err(|e| e.to_string())?;
                    let snap: SuccessionSnapshot = cbor_decode_strict(&s_bytes)
                        .map_err(|e| format!("invalid SuccessionSnapshot CBOR: {e}"))?;
                    AnnounceAuthority::Successor(snap)
                }
                _ => AnnounceAuthority::Creator,
            };
            let entry = AnnounceEntry {
                tier: genesis.ldi_tier,
                cell,
                epoch,
                layer_id: genesis.layer_id(),
                weight_class: genesis.weight_class,
                vocab_root: genesis.vocab_id,
                seq,
                status: ann_status,
                superseded_by: None,
                claim: if ann_status == AnnounceStatus::Active {
                    Some(RankClaim {
                        pt_bucket,
                        contrib_bucket,
                        last_activity_day: declared_day,
                        claimed_at_day: declared_day,
                    })
                } else {
                    None
                },
                signer_pk: parse_pubkey(&signer_pk_hex)?,
                sig_algo: SIG_ALGO_ED25519,
                sig: match entry_sig_hex {
                    Some(ref s) if !s.is_empty() => parse_sig64(s)?,
                    _ => Sig64::ZERO,
                },
            };
            let signing_bytes_hex = encode_hex(&entry.signing_bytes());
            let rec = AnnounceRecord {
                entry,
                genesis,
                authority,
                update_pow: PowProof {
                    algo: POW_ALGO_BLAKE3,
                    nonce: 0,
                },
            };
            Ok(serde_json::json!({
                "signing_bytes_hex": signing_bytes_hex,
                "update_pow_challenge_hex": rec.update_pow_challenge().to_hex(),
                "min_update_pow_q8": 12u16 * 256,
                "cell_u64": cell.to_string(),
            }))
        }
        RpcRequest::FinalizeLdiAnnounce {
            genesis_cbor_hex,
            epoch,
            seq,
            signer_pk_hex,
            declared_day,
            pt_bucket,
            contrib_bucket,
            entry_sig_hex,
            update_pow_nonce,
            succession_snapshot_cbor_hex,
            status,
        } => {
            let g_bytes = decode_hex(&genesis_cbor_hex).map_err(|e| e.to_string())?;
            let genesis: LayerGenesis = cbor_decode_strict(&g_bytes).map_err(|e| e.to_string())?;
            let lid = genesis.layer_id();
            let tier = genesis.ldi_tier;
            let cell = if tier == LdiTier::Global {
                0
            } else {
                *genesis
                    .zone_cells
                    .iter()
                    .next()
                    .ok_or("genesis has empty zone_cells")?
            };
            let ann_status = match status.unwrap_or(0) {
                1 => AnnounceStatus::Delisted,
                2 => AnnounceStatus::Superseded,
                _ => AnnounceStatus::Active,
            };
            let authority = match succession_snapshot_cbor_hex {
                Some(ref h) if !h.is_empty() => {
                    let s_bytes = decode_hex(h).map_err(|e| e.to_string())?;
                    let snap: SuccessionSnapshot = cbor_decode_strict(&s_bytes)
                        .map_err(|e| format!("invalid SuccessionSnapshot CBOR: {e}"))?;
                    AnnounceAuthority::Successor(snap)
                }
                _ => AnnounceAuthority::Creator,
            };
            let min_announce_pow_q8 = ldi_tier_floor_q8(tier);
            let entry = AnnounceEntry {
                tier,
                cell,
                epoch,
                layer_id: lid,
                weight_class: genesis.weight_class,
                vocab_root: genesis.vocab_id,
                seq,
                status: ann_status,
                superseded_by: None,
                claim: if ann_status == AnnounceStatus::Active {
                    Some(RankClaim {
                        pt_bucket,
                        contrib_bucket,
                        last_activity_day: declared_day,
                        claimed_at_day: declared_day,
                    })
                } else {
                    None
                },
                signer_pk: parse_pubkey(&signer_pk_hex)?,
                sig_algo: SIG_ALGO_ED25519,
                sig: parse_sig64(&entry_sig_hex)?,
            };
            let rec = AnnounceRecord {
                entry,
                genesis,
                authority,
                update_pow: PowProof {
                    algo: POW_ALGO_BLAKE3,
                    nonce: update_pow_nonce,
                },
            };
            rec.verify_self(
                tier,
                cell,
                epoch,
                0,
                1,
                min_announce_pow_q8,
                12 * 256,
                32,
                32,
            )
            .map_err(|e| e.to_string())?;
            let rec_cbor = cbor_encode_canonical(&rec)?;
            let params_cbor = encode_ldi_announce_params(tier, cell, epoch, min_announce_pow_q8)?;
            #[derive(Serialize)]
            struct LdiAnnounceStateDeltaWire {
                entries: BTreeMap<Hash32, AnnounceRecord>,
                counter_claims: BTreeMap<(Hash32, PubKey), CounterClaim>,
            }
            let mut entries = BTreeMap::new();
            entries.insert(lid, rec);
            let state = LdiAnnounceStateDeltaWire {
                entries,
                counter_claims: BTreeMap::new(),
            };
            let state_cbor = cbor_encode_canonical(&state)?;
            Ok(serde_json::json!({
                "layer_id_hex": lid.to_hex(),
                "record_cbor_hex": encode_hex(&rec_cbor),
                "params_hex": encode_hex(&params_cbor),
                "state_delta_hex": encode_hex(&state_cbor),
            }))
        }
        RpcRequest::DecodeLdiAnnounceState {
            state_hex,
            layer_wasm_hex,
            layer_code_hash_hex,
        } => {
            #[derive(Serialize, Deserialize)]
            struct LdiAnnounceStateDec {
                entries: BTreeMap<Hash32, AnnounceRecord>,
                counter_claims: BTreeMap<(Hash32, PubKey), CounterClaim>,
                #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
                vitality_pings: BTreeMap<(u32, Hash32, [u8; 16]), VitalityPing>,
            }
            let raw = decode_hex(&state_hex).map_err(|e| e.to_string())?;
            let decoded: LdiAnnounceStateDec =
                cbor_decode_strict(&raw).map_err(|e| format!("ldi-announce decode failed: {e}"))?;
            let layer_code_hash = resolve_optional_code_hash(
                layer_code_hash_hex.as_deref(),
                layer_wasm_hex.as_deref(),
            )?;
            let mut vitality_totals: BTreeMap<Hash32, u32> = BTreeMap::new();
            for ((_, ping_lid, _), vp) in &decoded.vitality_pings {
                let acc = vitality_totals.entry(*ping_lid).or_insert(0);
                *acc = acc.saturating_add(vp.kind.weight());
            }
            let cfg = PowCurveConfig::default();
            let mut out_entries = Vec::with_capacity(decoded.entries.len());
            for (lid, rec) in &decoded.entries {
                let vitality_score = vitality_totals.get(lid).copied().unwrap_or(0);
                let cell = rec.entry.cell;
                let (center_lat, center_lon) = decode_geo_cell_center(cell, rec.genesis.ldi_tier);
                let rec_cbor = cbor_encode_canonical(rec)?;
                let mut layer_contract_id: Option<String> = None;
                let mut layer_contract_key_hex: Option<String> = None;
                if let Some(ch) = layer_code_hash {
                    #[derive(Serialize)]
                    struct LayerParamsWire {
                        genesis: LayerGenesis,
                        min_creation_pow_q8: u16,
                        point_ratchet_ceiling_q8: u16,
                        q_succession_min: u32,
                    }
                    let min_pow =
                        layer_creation_target_q8(rec.genesis.area_km2_e2, rec.genesis.ldi_tier, &cfg);
                    let lp = LayerParamsWire {
                        genesis: rec.genesis.clone(),
                        min_creation_pow_q8: min_pow,
                        point_ratchet_ceiling_q8: rec.genesis.point_pow_floor_q8.max(21 * 256),
                        q_succession_min: 32,
                    };
                    if let Ok(lp_cbor) = cbor_encode_canonical(&lp) {
                        if let Ok((cid, khex)) =
                            derive_contract_id_and_key_from_code_hash(ch, &lp_cbor)
                        {
                            layer_contract_id = Some(cid);
                            layer_contract_key_hex = Some(khex);
                        }
                    }
                }
                let active_owner_pk = match &rec.authority {
                    AnnounceAuthority::Successor(snap) => snap.new_owner_pk,
                    _ => rec.genesis.creator_pk,
                };
                let genesis_cbor_hex = cbor_encode_canonical(&rec.genesis)
                    .map(|b| encode_hex(&b))
                    .unwrap_or_default();
                let last_activity_day = rec
                    .entry
                    .claim
                    .as_ref()
                    .map(|c| c.last_activity_day)
                    .unwrap_or(0);
                let genesis_pow_digest =
                    pow_digest(&rec.genesis.pow_challenge(), rec.genesis.creation_pow.nonce);
                let genesis_pow_bits = leading_zero_bits(genesis_pow_digest.as_bytes());
                let protected_slot = genesis_pow_bits >= LDI_PROTECTED_POW_BITS;
                out_entries.push(serde_json::json!({
                    "layer_id_hex": lid.to_hex(),
                    "creator_pk_hex": rec.genesis.creator_pk.to_hex(),
                    "active_owner_pk_hex": active_owner_pk.to_hex(),
                    "tier": rec.genesis.ldi_tier as u8,
                    "cell_u64": cell.to_string(),
                    "area_km2": (rec.genesis.area_km2_e2 as f64) / 100.0,
                    "weight_class": match rec.genesis.weight_class {
                        WeightClass::Light => "Light",
                        WeightClass::Heavy => "Heavy",
                    },
                    "point_pow_floor_q8": rec.genesis.point_pow_floor_q8,
                    "genesis_pow_bits": genesis_pow_bits,
                    "protected_slot": protected_slot,
                    "seq": rec.entry.seq,
                    "status": rec.entry.status as u8,
                    "last_activity_day": last_activity_day,
                    "vitality_score": vitality_score,
                    "center_lat": center_lat,
                    "center_lon": center_lon,
                    "genesis_cbor_hex": genesis_cbor_hex,
                    "record_cbor_hex": encode_hex(&rec_cbor),
                    "layer_contract_id": layer_contract_id,
                    "layer_contract_key_hex": layer_contract_key_hex,
                }));
            }
            Ok(serde_json::json!({
                "entries": out_entries,
                "vitality_ping_count": decoded.vitality_pings.len(),
            }))
        }
        RpcRequest::BuildLdiVitalityPing {
            record_cbor_hex,
            layer_id_hex,
            epoch_72h,
            kind,
            author_tag_hex,
            pow_nonce,
        } => {
            let layer_id = parse_hash32(&layer_id_hex)?;
            let tag_bytes = decode_hex(&author_tag_hex).map_err(|e| e.to_string())?;
            let author_tag: [u8; 16] = tag_bytes
                .try_into()
                .map_err(|_| "author_tag_hex must be 16 bytes".to_string())?;
            let vkind = match kind {
                1 => VitalityKind::LayerVote,
                2 => VitalityKind::PointStillValid,
                _ => VitalityKind::FavoritePing,
            };
            let ping = VitalityPing {
                layer_id,
                epoch_72h,
                kind: vkind,
                author_tag,
                pow: PowProof {
                    algo: POW_ALGO_BLAKE3,
                    nonce: pow_nonce.unwrap_or(0),
                },
            };
            let challenge_hex = ping.pow_challenge().to_hex();
            let min_pow_q8 = vkind.min_pow_q8();
            if pow_nonce.is_none() {
                return Ok(serde_json::json!({
                    "pow_challenge_hex": challenge_hex,
                    "min_pow_q8": min_pow_q8,
                }));
            }
            ping.verify_self().map_err(|e| e.to_string())?;
            let rec_bytes = decode_hex(&record_cbor_hex).map_err(|e| e.to_string())?;
            let rec: AnnounceRecord = cbor_decode_strict(&rec_bytes).map_err(|e| e.to_string())?;
            #[derive(Serialize)]
            struct LdiVitalityDeltaWire {
                entries: BTreeMap<Hash32, AnnounceRecord>,
                counter_claims: BTreeMap<(Hash32, PubKey), CounterClaim>,
                vitality_pings: BTreeMap<(u32, Hash32, [u8; 16]), VitalityPing>,
            }
            let mut entries = BTreeMap::new();
            entries.insert(layer_id, rec);
            let mut vitality_pings = BTreeMap::new();
            vitality_pings.insert((epoch_72h, layer_id, author_tag), ping);
            let state = LdiVitalityDeltaWire {
                entries,
                counter_claims: BTreeMap::new(),
                vitality_pings,
            };
            let state_cbor = cbor_encode_canonical(&state)?;
            Ok(serde_json::json!({
                "state_delta_hex": encode_hex(&state_cbor),
                "weight": vkind.weight(),
            }))
        }
        RpcRequest::DerivePowSignalContract {
            pow_signal_wasm_hex,
            code_hash_hex,
            epoch_72h,
        } => {
            let params = PowSignalParams {
                scope: PowSignalScope::LdiLayer,
                epoch_72h,
                salt: *b"geolattice-sigv1",
            };
            let params_cbor = cbor_encode_canonical(&params)?;
            let (cid, key_hex) = derive_from_wasm_or_code_hash(
                code_hash_hex.as_deref(),
                &pow_signal_wasm_hex,
                &params_cbor,
            )?;
            Ok(serde_json::json!({
                "contract_id": cid,
                "contract_key_hex": key_hex,
                "params_hex": encode_hex(&params_cbor),
            }))
        }
        RpcRequest::BuildPowSignalBallot {
            epoch_72h,
            target_layer_id_hex,
            direction,
            ballot_salt,
            pow_nonce,
            btc_anchor_height,
            btc_anchor_hash_prefix_hex,
        } => {
            let params = PowSignalParams {
                scope: PowSignalScope::LdiLayer,
                epoch_72h,
                salt: *b"geolattice-sigv1",
            };
            let target_id = parse_hash32(&target_layer_id_hex)?;
            let dir = if direction == 1 {
                PowSignalDirection::Deboost
            } else {
                PowSignalDirection::Defend
            };
            let btc_anchor = match (btc_anchor_height, btc_anchor_hash_prefix_hex) {
                (Some(h), Some(ref hex_str)) if h > 0 && !hex_str.is_empty() => {
                    let bytes = decode_hex(hex_str).map_err(|e| e.to_string())?;
                    let prefix: [u8; 8] = bytes
                        .try_into()
                        .map_err(|_| "btc_anchor_hash_prefix_hex must be 8 bytes".to_string())?;
                    let a = BtcBlockAnchor { height: h, hash_prefix: prefix };
                    if !a.is_valid() {
                        return Err("invalid btc_anchor".to_string());
                    }
                    Some(a)
                }
                _ => None,
            };
            let ballot = PowSignalBallot {
                target_id,
                direction: dir,
                ballot_salt,
                pow: PowProof {
                    algo: POW_ALGO_BLAKE3,
                    nonce: pow_nonce.unwrap_or(0),
                },
                btc_anchor,
            };
            let challenge_hex = ballot.challenge(&params).to_hex();
            if pow_nonce.is_none() {
                return Ok(serde_json::json!({
                    "pow_challenge_hex": challenge_hex,
                    "min_pow_q8": 18u16 * 256,
                }));
            }
            ballot.verify_self(&params).map_err(|e| e.to_string())?;
            let bid = ballot.ballot_id(&params);
            let wu = ballot.work_units(&params);
            #[derive(Default, Serialize)]
            struct TargetBallotsWire {
                deboost: BTreeMap<Hash32, PowSignalBallot>,
                defend: BTreeMap<Hash32, PowSignalBallot>,
            }
            #[derive(Serialize)]
            struct PowSignalStateWire {
                targets: BTreeMap<Hash32, TargetBallotsWire>,
            }
            let mut tb = TargetBallotsWire::default();
            match dir {
                PowSignalDirection::Deboost => {
                    tb.deboost.insert(bid, ballot);
                }
                PowSignalDirection::Defend => {
                    tb.defend.insert(bid, ballot);
                }
            }
            let mut targets = BTreeMap::new();
            targets.insert(target_id, tb);
            let state_cbor = cbor_encode_canonical(&PowSignalStateWire { targets })?;
            let params_cbor = cbor_encode_canonical(&params)?;
            Ok(serde_json::json!({
                "ballot_id_hex": bid.to_hex(),
                "work_units": wu,
                "params_hex": encode_hex(&params_cbor),
                "state_delta_hex": encode_hex(&state_cbor),
            }))
        }
        RpcRequest::DecodePowSignalState {
            state_hex,
            epoch_72h,
            verified_btc_anchors,
        } => {
            let params = PowSignalParams {
                scope: PowSignalScope::LdiLayer,
                epoch_72h,
                salt: *b"geolattice-sigv1",
            };
            #[derive(Serialize, Deserialize)]
            struct TargetBallotsDec {
                deboost: BTreeMap<Hash32, PowSignalBallot>,
                defend: BTreeMap<Hash32, PowSignalBallot>,
            }
            #[derive(Serialize, Deserialize)]
            struct PowSignalStateDec {
                targets: BTreeMap<Hash32, TargetBallotsDec>,
            }
            let mut verified_set: BTreeSet<(u32, [u8; 8])> = BTreeSet::new();
            for item in &verified_btc_anchors {
                if let Ok(b) = decode_hex(&item.hash_prefix_hex) {
                    if let Ok(arr) = <[u8; 8]>::try_from(b.as_slice()) {
                        verified_set.insert((item.height, arr));
                    }
                }
            }
            let raw = decode_hex(&state_hex).map_err(|e| e.to_string())?;
            let decoded: PowSignalStateDec =
                cbor_decode_strict(&raw).map_err(|e| format!("pow-signal decode failed: {e}"))?;
            let is_anchored = |b: &PowSignalBallot| -> bool {
                match b.btc_anchor {
                    Some(a) if a.is_valid() => {
                        // Fail-closed for BTC-only subtotals when oracle cache has no verified headers:
                        // unverified/fabricated anchors must never pass the explicit BTC-only filter.
                        !verified_set.is_empty() && verified_set.contains(&(a.height, a.hash_prefix))
                    }
                    _ => false,
                }
            };
            let targets: Vec<_> = decoded
                .targets
                .iter()
                .map(|(tid, tb)| {
                    let deboost: u64 = tb.deboost.values().map(|b| b.work_units(&params)).sum();
                    let defend: u64 = tb.defend.values().map(|b| b.work_units(&params)).sum();
                    let btc_deboost: u64 = tb
                        .deboost
                        .values()
                        .filter(|b| is_anchored(b))
                        .map(|b| b.work_units(&params))
                        .sum();
                    let btc_defend: u64 = tb
                        .defend
                        .values()
                        .filter(|b| is_anchored(b))
                        .map(|b| b.work_units(&params))
                        .sum();
                    let btc_ballots = tb.deboost.values().filter(|b| is_anchored(b)).count()
                        + tb.defend.values().filter(|b| is_anchored(b)).count();
                    serde_json::json!({
                        "target_id_hex": tid.to_hex(),
                        "deboost_units": deboost,
                        "defend_units": defend,
                        "btc_anchored_deboost_units": btc_deboost,
                        "btc_anchored_defend_units": btc_defend,
                        "btc_anchored_ballots": btc_ballots,
                    })
                })
                .collect();
            Ok(serde_json::json!({ "targets": targets }))
        }
        RpcRequest::DeriveStreetIndexContract {
            street_index_wasm_hex,
            code_hash_hex,
            z10_x,
            z10_y,
        } => {
            #[derive(Serialize)]
            struct StreetIndexParamsWire {
                z10_x: u16,
                z10_y: u16,
                salt: [u8; 16],
            }
            let params_cbor = cbor_encode_canonical(&StreetIndexParamsWire {
                z10_x,
                z10_y,
                salt: *b"geolattice-stix1",
            })?;
            let (cid, key_hex) = derive_from_wasm_or_code_hash(
                code_hash_hex.as_deref(),
                &street_index_wasm_hex,
                &params_cbor,
            )?;
            Ok(serde_json::json!({
                "contract_id": cid,
                "contract_key_hex": key_hex,
                "params_hex": encode_hex(&params_cbor),
            }))
        }
        RpcRequest::BuildStreetTileEntryState {
            z10_x,
            z10_y,
            zoom,
            x,
            y,
            chunk_blake3_hex,
            chunk_contract_id,
            publisher_pk_hex,
            created_day,
            road_count,
            size_bytes,
            detail_level,
            pow_nonce,
            sig_hex,
        } => {
            #[derive(Serialize)]
            struct StreetIndexParamsWire {
                z10_x: u16,
                z10_y: u16,
                salt: [u8; 16],
            }
            #[derive(Clone, Copy, Ord, PartialOrd, Eq, PartialEq, Serialize)]
            struct StreetTileKeyWire {
                zoom: u8,
                x: u32,
                y: u32,
            }
            #[derive(Serialize)]
            struct StreetTileEntryWire {
                key: StreetTileKeyWire,
                chunk_blake3: Hash32,
                chunk_contract_id: String,
                publisher_pk: PubKey,
                created_day: u32,
                road_count: u32,
                size_bytes: u32,
                detail_level: u8,
                pow_nonce: u64,
                signature: Sig64,
            }
            #[derive(Serialize)]
            struct StreetIndexStateWire {
                tiles: BTreeMap<StreetTileKeyWire, BTreeMap<PubKey, StreetTileEntryWire>>,
            }
            let chunk_blake3 = parse_hash32(&chunk_blake3_hex)?;
            let publisher_pk = parse_pubkey(&publisher_pk_hex)?;
            let params_cbor = cbor_encode_canonical(&StreetIndexParamsWire {
                z10_x,
                z10_y,
                salt: *b"geolattice-stix1",
            })?;
            let mut sw = CanonicalWriter::with_domain(b"geolattice:street-tile:v1");
            sw.write_u16(z10_x);
            sw.write_u16(z10_y);
            sw.write_u8(zoom);
            sw.write_u32(x);
            sw.write_u32(y);
            sw.write_fixed(chunk_blake3.as_bytes());
            sw.write_bytes(chunk_contract_id.as_bytes());
            sw.write_fixed(publisher_pk.as_bytes());
            sw.write_u32(created_day);
            sw.write_u32(road_count);
            sw.write_u32(size_bytes);
            sw.write_u8(detail_level);
            let signing_payload = sw.into_bytes();

            let mut pw = CanonicalWriter::with_domain(b"geolattice:street-tile-pow:v1");
            pw.write_u16(z10_x);
            pw.write_u16(z10_y);
            pw.write_u8(zoom);
            pw.write_u32(x);
            pw.write_u32(y);
            pw.write_fixed(chunk_blake3.as_bytes());
            pw.write_bytes(chunk_contract_id.as_bytes());
            pw.write_fixed(publisher_pk.as_bytes());
            pw.write_u32(created_day);
            pw.write_u32(road_count);
            pw.write_u32(size_bytes);
            pw.write_u8(detail_level);
            let pow_challenge = pw.hash_blake3();

            let (Some(nonce), Some(sig_s)) = (pow_nonce, sig_hex) else {
                return Ok(serde_json::json!({
                    "signing_payload_hex": encode_hex(&signing_payload),
                    "pow_challenge_hex": pow_challenge.to_hex(),
                    "params_hex": encode_hex(&params_cbor),
                }));
            };
            let signature = parse_sig64(&sig_s)?;
            let pow_bits = leading_zero_bits(
                geolattice_common::pow::pow_digest(&pow_challenge, nonce).as_bytes(),
            );
            let tk = StreetTileKeyWire { zoom, x, y };
            let entry = StreetTileEntryWire {
                key: tk,
                chunk_blake3,
                chunk_contract_id,
                publisher_pk,
                created_day,
                road_count,
                size_bytes,
                detail_level,
                pow_nonce: nonce,
                signature,
            };
            let mut pubs = BTreeMap::new();
            pubs.insert(publisher_pk, entry);
            let mut tiles = BTreeMap::new();
            tiles.insert(tk, pubs);
            let state_cbor = cbor_encode_canonical(&StreetIndexStateWire { tiles })?;
            Ok(serde_json::json!({
                "state_hex": encode_hex(&state_cbor),
                "params_hex": encode_hex(&params_cbor),
                "pow_bits": pow_bits,
            }))
        }
        RpcRequest::BuildStreetVoteState {
            z10_x,
            z10_y,
            epoch_72h,
            zoom,
            x,
            y,
            chunk_blake3_hex,
            author_tag_hex,
            kind,
            pow_nonce,
        } => {
            #[derive(Serialize)]
            struct StreetIndexParamsWire {
                z10_x: u16,
                z10_y: u16,
                salt: [u8; 16],
            }
            #[derive(Clone, Copy, Ord, PartialOrd, Eq, PartialEq, Serialize)]
            struct StreetTileKeyWire {
                zoom: u8,
                x: u32,
                y: u32,
            }
            #[derive(Clone, Copy, Serialize)]
            enum StreetVoteKindWire {
                Endorse = 1,
                Contest = 2,
            }
            #[derive(Serialize)]
            struct StreetVoteWire {
                epoch_72h: u32,
                tile_key: StreetTileKeyWire,
                chunk_blake3: Hash32,
                author_tag: [u8; 16],
                kind: StreetVoteKindWire,
                pow_nonce: u64,
            }
            #[derive(Serialize)]
            struct StreetIndexVoteStateWire {
                tiles: BTreeMap<StreetTileKeyWire, BTreeMap<PubKey, u8>>,
                votes: BTreeMap<(u32, StreetTileKeyWire, Hash32, [u8; 16]), StreetVoteWire>,
            }
            let chunk_blake3 = parse_hash32(&chunk_blake3_hex)?;
            let tag_vec = decode_hex(&author_tag_hex).map_err(|e| e.to_string())?;
            let author_tag: [u8; 16] = tag_vec
                .try_into()
                .map_err(|_| "author_tag_hex must be 16 bytes (32 hex chars)".to_string())?;
            let vote_kind = if kind == 2 {
                StreetVoteKindWire::Contest
            } else {
                StreetVoteKindWire::Endorse
            };
            let params_cbor = cbor_encode_canonical(&StreetIndexParamsWire {
                z10_x,
                z10_y,
                salt: *b"geolattice-stix1",
            })?;
            let mut pw = CanonicalWriter::with_domain(b"geolattice:street-vote-pow:v1");
            pw.write_u16(z10_x);
            pw.write_u16(z10_y);
            pw.write_u32(epoch_72h);
            pw.write_u8(zoom);
            pw.write_u32(x);
            pw.write_u32(y);
            pw.write_fixed(chunk_blake3.as_bytes());
            pw.write_fixed(&author_tag);
            pw.write_u8(vote_kind as u8);
            let pow_challenge = pw.hash_blake3();

            let Some(nonce) = pow_nonce else {
                return Ok(serde_json::json!({
                    "pow_challenge_hex": pow_challenge.to_hex(),
                    "params_hex": encode_hex(&params_cbor),
                }));
            };
            let pow_bits = leading_zero_bits(
                geolattice_common::pow::pow_digest(&pow_challenge, nonce).as_bytes(),
            );
            let tk = StreetTileKeyWire { zoom, x, y };
            let vote = StreetVoteWire {
                epoch_72h,
                tile_key: tk,
                chunk_blake3,
                author_tag,
                kind: vote_kind,
                pow_nonce: nonce,
            };
            let mut votes = BTreeMap::new();
            votes.insert((epoch_72h, tk, chunk_blake3, author_tag), vote);
            let state_cbor = cbor_encode_canonical(&StreetIndexVoteStateWire {
                tiles: BTreeMap::new(),
                votes,
            })?;
            Ok(serde_json::json!({
                "state_hex": encode_hex(&state_cbor),
                "params_hex": encode_hex(&params_cbor),
                "pow_bits": pow_bits,
            }))
        }
        RpcRequest::DecodeStreetIndexState {
            state_hex,
            z10_x,
            z10_y,
            now_epoch_72h,
        } => {
            #[derive(Clone, Copy, Ord, PartialOrd, Eq, PartialEq, Serialize, Deserialize)]
            struct StreetTileKeyDec {
                zoom: u8,
                x: u32,
                y: u32,
            }
            #[derive(Serialize, Deserialize)]
            struct StreetTileEntryDec {
                key: StreetTileKeyDec,
                chunk_blake3: Hash32,
                chunk_contract_id: String,
                publisher_pk: PubKey,
                created_day: u32,
                road_count: u32,
                size_bytes: u32,
                detail_level: u8,
                pow_nonce: u64,
                #[allow(dead_code)]
                signature: Sig64,
            }
            #[derive(Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
            enum StreetVoteKindDec {
                Endorse = 1,
                Contest = 2,
            }
            #[derive(Serialize, Deserialize)]
            struct StreetVoteDec {
                epoch_72h: u32,
                tile_key: StreetTileKeyDec,
                chunk_blake3: Hash32,
                #[allow(dead_code)]
                author_tag: [u8; 16],
                kind: StreetVoteKindDec,
                #[allow(dead_code)]
                pow_nonce: u64,
            }
            #[derive(Serialize, Deserialize)]
            struct StreetIndexStateDec {
                tiles: BTreeMap<StreetTileKeyDec, BTreeMap<PubKey, StreetTileEntryDec>>,
                #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
                votes: BTreeMap<(u32, StreetTileKeyDec, Hash32, [u8; 16]), StreetVoteDec>,
            }
            let raw = decode_hex(&state_hex).map_err(|e| e.to_string())?;
            let decoded: StreetIndexStateDec =
                cbor_decode_strict(&raw).map_err(|e| format!("street-index decode failed: {e}"))?;

            // Aggregate endorse/contest counts with gentle age decay over 72h epochs
            let mut tally: BTreeMap<(StreetTileKeyDec, Hash32), (u32, u32, f64)> = BTreeMap::new();
            for vote in decoded.votes.values() {
                let rec = tally.entry((vote.tile_key, vote.chunk_blake3)).or_insert((0, 0, 0.0));
                let decay = match now_epoch_72h {
                    Some(cur) if cur > vote.epoch_72h => {
                        let age_epochs = cur - vote.epoch_72h;
                        // Half-life ~120 days (40 epochs of 72h)
                        0.5_f64.powf(age_epochs as f64 / 40.0)
                    }
                    _ => 1.0,
                };
                match vote.kind {
                    StreetVoteKindDec::Endorse => {
                        rec.0 += 1;
                        rec.2 += decay;
                    }
                    StreetVoteKindDec::Contest => {
                        rec.1 += 1;
                        rec.2 -= 2.0 * decay;
                    }
                }
            }

            let mut out_tiles = Vec::with_capacity(decoded.tiles.len());
            for (tk, pubs) in decoded.tiles {
                let mut entries_json = Vec::with_capacity(pubs.len());
                for (_, e) in pubs {
                    let mut pw = CanonicalWriter::with_domain(b"geolattice:street-tile-pow:v1");
                    pw.write_u16(z10_x);
                    pw.write_u16(z10_y);
                    pw.write_u8(e.key.zoom);
                    pw.write_u32(e.key.x);
                    pw.write_u32(e.key.y);
                    pw.write_fixed(e.chunk_blake3.as_bytes());
                    pw.write_bytes(e.chunk_contract_id.as_bytes());
                    pw.write_fixed(e.publisher_pk.as_bytes());
                    pw.write_u32(e.created_day);
                    pw.write_u32(e.road_count);
                    pw.write_u32(e.size_bytes);
                    pw.write_u8(e.detail_level);
                    let ch = pw.hash_blake3();
                    let pow_bits = leading_zero_bits(
                        geolattice_common::pow::pow_digest(&ch, e.pow_nonce).as_bytes(),
                    );
                    let (endorse_count, contest_count, weighted_votes) =
                        tally.get(&(tk, e.chunk_blake3)).copied().unwrap_or((0, 0, 0.0));
                    entries_json.push(serde_json::json!({
                        "zoom": e.key.zoom,
                        "x": e.key.x,
                        "y": e.key.y,
                        "chunk_blake3_hex": e.chunk_blake3.to_hex(),
                        "chunk_contract_id": e.chunk_contract_id,
                        "publisher_pk_hex": e.publisher_pk.to_hex(),
                        "created_day": e.created_day,
                        "road_count": e.road_count,
                        "size_bytes": e.size_bytes,
                        "detail_level": e.detail_level,
                        "pow_bits": pow_bits,
                        "is_protected": pow_bits >= 22,
                        "endorse_count": endorse_count,
                        "contest_count": contest_count,
                        "weighted_votes": (weighted_votes * 100.0).round() / 100.0,
                    }));
                }
                out_tiles.push(serde_json::json!({
                    "zoom": tk.zoom,
                    "x": tk.x,
                    "y": tk.y,
                    "entries": entries_json,
                }));
            }
            Ok(serde_json::json!({
                "z10_x": z10_x,
                "z10_y": z10_y,
                "tiles": out_tiles,
                "vote_count": decoded.votes.len(),
            }))
        }
        RpcRequest::DeriveFreenetBitcoinPointer { bridge_vk_b58 } => {
            let bridge_vk = decode_bs58_32(&bridge_vk_b58)?;
            let pointer_code = decode_bs58_32(FREENET_POINTER_CODE_HASH_B58)?;
            let params = build_freenet_bitcoin_pointer_params(&bridge_vk);
            let (cid, key_hex) = derive_contract_id_and_key_from_code_hash(pointer_code, &params)?;
            Ok(serde_json::json!({
                "pointer_contract_id": cid,
                "pointer_contract_key_hex": key_hex,
                "bridge_vk_hex": encode_hex(&bridge_vk),
            }))
        }
        RpcRequest::ResolveFreenetBitcoinTipContract {
            pointer_state_hex,
            bridge_vk_b58,
            network,
        } => {
            let bridge_vk = decode_bs58_32(&bridge_vk_b58)?;
            let state = decode_hex(&pointer_state_hex).map_err(|e| e.to_string())?;
            let (version, tip_code_hash) = verify_freenet_pointer_record(&state, &bridge_vk)?;
            let tip_params = encode_bitcoin_tip_params(&bridge_vk, network.as_deref().unwrap_or("bitcoin"))?;
            let (cid, key_hex) = derive_contract_id_and_key_from_code_hash(tip_code_hash, &tip_params)?;
            Ok(serde_json::json!({
                "pointer_version": version,
                "tip_code_hash_hex": encode_hex(&tip_code_hash),
                "tip_contract_id": cid,
                "tip_contract_key_hex": key_hex,
            }))
        }
        RpcRequest::DecodeFreenetBitcoinTipState {
            state_hex,
            bridge_vk_b58,
            network,
        } => {
            let bridge_vk = decode_bs58_32(&bridge_vk_b58)?;
            let raw = decode_hex(&state_hex).map_err(|e| e.to_string())?;
            decode_verified_bitcoin_tip_state(&raw, &bridge_vk, network.as_deref().unwrap_or("bitcoin"))
        }
        RpcRequest::ExtractExifCaptureDay { image_hex } => {
            let bytes = decode_hex(&image_hex).map_err(|e| e.to_string())?;
            match extract_jpeg_exif_datetime_original(&bytes) {
                Some((day_utc, raw_dt)) => Ok(serde_json::json!({
                    "capture_day_utc": day_utc,
                    "raw_exif_datetime": raw_dt,
                    "source": "exif_datetime_original",
                })),
                None => Ok(serde_json::json!({
                    "capture_day_utc": null,
                    "raw_exif_datetime": null,
                    "source": "none",
                })),
            }
        }
        RpcRequest::InspectC2paManifest { data_hex } => {
            let bytes = decode_hex(&data_hex).map_err(|e| e.to_string())?;
            Ok(inspect_c2pa_bytes(&bytes))
        }
        RpcRequest::DeriveModFilterContract {
            mod_filter_wasm_hex,
            code_hash_hex,
            layer_id_hex,
            authority_pk_hex,
        } => {
            #[derive(Serialize)]
            struct ModFilterParamsWire {
                layer_id: Hash32,
                authority_pk: PubKey,
                max_events: u32,
            }
            let params_cbor = cbor_encode_canonical(&ModFilterParamsWire {
                layer_id: parse_hash32(&layer_id_hex)?,
                authority_pk: parse_pubkey(&authority_pk_hex)?,
                max_events: 4_096,
            })?;
            let (cid, key_hex) = derive_from_wasm_or_code_hash(
                code_hash_hex.as_deref(),
                &mod_filter_wasm_hex,
                &params_cbor,
            )?;
            Ok(serde_json::json!({
                "contract_id": cid,
                "contract_key_hex": key_hex,
                "params_hex": encode_hex(&params_cbor),
            }))
        }
        RpcRequest::PrepareModNoteAction {
            layer_id_hex,
            target_point_id_hex,
            note,
            declared_ts,
            actor_pk_hex,
        } => {
            let act = OverlayAction {
                layer_id: parse_hash32(&layer_id_hex)?,
                target_point_id: parse_hash32(&target_point_id_hex)?,
                kind: OverlayActionKind::ModNote(note),
                declared_ts,
                actor_pk: parse_pubkey(&actor_pk_hex)?,
                sig_algo: SIG_ALGO_ED25519,
                sig: Sig64::ZERO,
            };
            Ok(serde_json::json!({
                "signing_bytes_hex": encode_hex(&act.signing_bytes()),
            }))
        }
        RpcRequest::FinalizeModFilterOverlayAction {
            layer_id_hex,
            authority_pk_hex,
            target_point_id_hex,
            note,
            declared_ts,
            actor_pk_hex,
            sig_hex,
        } => {
            let layer_id = parse_hash32(&layer_id_hex)?;
            let authority_pk = parse_pubkey(&authority_pk_hex)?;
            let actor_pk = parse_pubkey(&actor_pk_hex)?;
            let act = OverlayAction {
                layer_id,
                target_point_id: parse_hash32(&target_point_id_hex)?,
                kind: OverlayActionKind::ModNote(note),
                declared_ts,
                actor_pk,
                sig_algo: SIG_ALGO_ED25519,
                sig: parse_sig64(&sig_hex)?,
            };
            let mut allowed = BTreeSet::new();
            allowed.insert(authority_pk);
            act.verify_self(&layer_id, &allowed)
                .map_err(|e| e.to_string())?;
            let aid = act.action_id();

            #[derive(Serialize)]
            struct ModFilterParamsWire {
                layer_id: Hash32,
                authority_pk: PubKey,
                max_events: u32,
            }
            #[derive(Serialize)]
            struct ModFilterOverlayDeltaWire {
                events: BTreeMap<u64, ModFilterEvent>,
                permanent_illegal: BTreeMap<Hash32, ModFilterEvent>,
                overlay_actions: BTreeMap<Hash32, OverlayAction>,
            }
            let params_cbor = cbor_encode_canonical(&ModFilterParamsWire {
                layer_id,
                authority_pk,
                max_events: 4_096,
            })?;
            let mut overlay_actions = BTreeMap::new();
            overlay_actions.insert(aid, act);
            let state_cbor = cbor_encode_canonical(&ModFilterOverlayDeltaWire {
                events: BTreeMap::new(),
                permanent_illegal: BTreeMap::new(),
                overlay_actions,
            })?;
            Ok(serde_json::json!({
                "action_id_hex": aid.to_hex(),
                "params_hex": encode_hex(&params_cbor),
                "state_delta_hex": encode_hex(&state_cbor),
            }))
        }
        RpcRequest::PrepareRaidPowEpoch {
            layer_id_hex,
            pow_epoch,
            pow_epoch_nonce_hex,
            elevated_point_pow_q8,
            owner_pk_hex,
        } => {
            let nonce_bytes = decode_hex(&pow_epoch_nonce_hex).map_err(|e| e.to_string())?;
            let pow_epoch_nonce: [u8; 16] = nonce_bytes
                .try_into()
                .map_err(|_| "pow_epoch_nonce_hex must be 16 bytes".to_string())?;
            let raid = RaidPowEpoch {
                layer_id: parse_hash32(&layer_id_hex)?,
                pow_epoch,
                pow_epoch_nonce,
                elevated_point_pow_q8,
                grandfathered_prefixes: BTreeSet::new(),
                owner_pk: parse_pubkey(&owner_pk_hex)?,
                sig_algo: SIG_ALGO_ED25519,
                sig: Sig64::ZERO,
            };
            Ok(serde_json::json!({
                "signing_bytes_hex": encode_hex(&raid.signing_bytes()),
            }))
        }
        RpcRequest::FinalizeLayerRaidUpdate {
            layer_id_hex,
            pow_epoch,
            pow_epoch_nonce_hex,
            elevated_point_pow_q8,
            min_floor_q8,
            owner_pk_hex,
            sig_hex,
            succession_snapshot_cbor_hex,
        } => {
            let layer_id = parse_hash32(&layer_id_hex)?;
            let owner_pk = parse_pubkey(&owner_pk_hex)?;
            let nonce_bytes = decode_hex(&pow_epoch_nonce_hex).map_err(|e| e.to_string())?;
            let pow_epoch_nonce: [u8; 16] = nonce_bytes
                .try_into()
                .map_err(|_| "pow_epoch_nonce_hex must be 16 bytes".to_string())?;
            let raid = RaidPowEpoch {
                layer_id,
                pow_epoch,
                pow_epoch_nonce,
                elevated_point_pow_q8,
                grandfathered_prefixes: BTreeSet::new(),
                owner_pk,
                sig_algo: SIG_ALGO_ED25519,
                sig: parse_sig64(&sig_hex)?,
            };
            let ceiling = min_floor_q8.max(21 * 256);
            raid.verify_self(&layer_id, min_floor_q8, ceiling)
                .map_err(|e| e.to_string())?;
            let eid = raid.epoch_id();
            let successions = parse_optional_succession_map(succession_snapshot_cbor_hex.as_deref())?;

            #[derive(Serialize)]
            struct LayerStateRaidDeltaWire {
                canaries: BTreeMap<PubKey, SignedOwnerCanary>,
                co_mod_certs: BTreeMap<Hash32, ()>,
                co_mod_revocations: BTreeMap<Hash32, ()>,
                pow_ratchets: BTreeMap<u32, ()>,
                successions: BTreeMap<Hash32, SuccessionSnapshot>,
                raid_pow_epoch: Option<RaidPowEpoch>,
            }
            let state_cbor = cbor_encode_canonical(&LayerStateRaidDeltaWire {
                canaries: BTreeMap::new(),
                co_mod_certs: BTreeMap::new(),
                co_mod_revocations: BTreeMap::new(),
                pow_ratchets: BTreeMap::new(),
                successions,
                raid_pow_epoch: Some(raid),
            })?;
            Ok(serde_json::json!({
                "epoch_id_hex": eid.to_hex(),
                "state_hex": encode_hex(&state_cbor),
            }))
        }
        RpcRequest::DecodePointCellCenter { cell_u64 } => {
            let cell: u64 = cell_u64.parse().map_err(|_| "invalid cell_u64".to_string())?;
            let step_e7: i64 = 500_000;
            let lat_bin = ((cell >> 26) & 0x03ff_ffff) as i64;
            let lon_bin = (cell & 0x03ff_ffff) as i64;
            let lat = ((lat_bin * step_e7 + step_e7 / 2) - 900_000_000) as f64 / 1e7;
            let lon = ((lon_bin * step_e7 + step_e7 / 2) - 1_800_000_000) as f64 / 1e7;
            Ok(serde_json::json!({
                "lat": lat.clamp(-85.0, 85.0),
                "lon": lon.clamp(-180.0, 180.0),
            }))
        }
        RpcRequest::PreparePresidioAdvance {
            layer_id_hex,
            presidio_epoch,
            signer_pk_hex,
        } => {
            let adv = PresidioEpochAdvance {
                layer_id: parse_hash32(&layer_id_hex)?,
                presidio_epoch,
                signer_pk: parse_pubkey(&signer_pk_hex)?,
                delegation: None,
                sig_algo: SIG_ALGO_ED25519,
                sig: Sig64::ZERO,
            };
            Ok(serde_json::json!({
                "signing_bytes_hex": encode_hex(&adv.signing_bytes()),
            }))
        }
        RpcRequest::FinalizeLayerPresidioAdvance {
            layer_id_hex,
            presidio_epoch,
            signer_pk_hex,
            sig_hex,
            succession_snapshot_cbor_hex,
        } => {
            let layer_id = parse_hash32(&layer_id_hex)?;
            let signer_pk = parse_pubkey(&signer_pk_hex)?;
            let adv = PresidioEpochAdvance {
                layer_id,
                presidio_epoch,
                signer_pk,
                delegation: None,
                sig_algo: SIG_ALGO_ED25519,
                sig: parse_sig64(&sig_hex)?,
            };
            let mut owners = BTreeSet::new();
            owners.insert(signer_pk);
            adv.verify_against_owners(&layer_id, &owners)
                .map_err(|e| e.to_string())?;
            let aid = adv.advance_id();
            let successions = parse_optional_succession_map(succession_snapshot_cbor_hex.as_deref())?;
            #[derive(Serialize)]
            struct LayerStatePresidioDeltaWire {
                canaries: BTreeMap<PubKey, SignedOwnerCanary>,
                co_mod_certs: BTreeMap<Hash32, ()>,
                co_mod_revocations: BTreeMap<Hash32, ()>,
                pow_ratchets: BTreeMap<u32, ()>,
                successions: BTreeMap<Hash32, SuccessionSnapshot>,
                presidio_advance: Option<PresidioEpochAdvance>,
            }
            let state_cbor = cbor_encode_canonical(&LayerStatePresidioDeltaWire {
                canaries: BTreeMap::new(),
                co_mod_certs: BTreeMap::new(),
                co_mod_revocations: BTreeMap::new(),
                pow_ratchets: BTreeMap::new(),
                successions,
                presidio_advance: Some(adv),
            })?;
            Ok(serde_json::json!({
                "advance_id_hex": aid.to_hex(),
                "state_hex": encode_hex(&state_cbor),
            }))
        }
        RpcRequest::PrepareRedactAction {
            layer_id_hex,
            target_point_id_hex,
            phrases,
            declared_ts,
            actor_pk_hex,
        } => {
            let rule = RedactionRule {
                spans: Vec::new(),
                phrases,
                content_hash: None,
            };
            rule.verify().map_err(|e| e.to_string())?;
            let act = OverlayAction {
                layer_id: parse_hash32(&layer_id_hex)?,
                target_point_id: parse_hash32(&target_point_id_hex)?,
                kind: OverlayActionKind::RedactPoint(rule),
                declared_ts,
                actor_pk: parse_pubkey(&actor_pk_hex)?,
                sig_algo: SIG_ALGO_ED25519,
                sig: Sig64::ZERO,
            };
            Ok(serde_json::json!({
                "signing_bytes_hex": encode_hex(&act.signing_bytes()),
            }))
        }
        RpcRequest::FinalizeModFilterRedactAction {
            layer_id_hex,
            authority_pk_hex,
            target_point_id_hex,
            phrases,
            declared_ts,
            actor_pk_hex,
            sig_hex,
        } => {
            let layer_id = parse_hash32(&layer_id_hex)?;
            let authority_pk = parse_pubkey(&authority_pk_hex)?;
            let actor_pk = parse_pubkey(&actor_pk_hex)?;
            let rule = RedactionRule {
                spans: Vec::new(),
                phrases,
                content_hash: None,
            };
            let act = OverlayAction {
                layer_id,
                target_point_id: parse_hash32(&target_point_id_hex)?,
                kind: OverlayActionKind::RedactPoint(rule),
                declared_ts,
                actor_pk,
                sig_algo: SIG_ALGO_ED25519,
                sig: parse_sig64(&sig_hex)?,
            };
            let mut allowed = BTreeSet::new();
            allowed.insert(authority_pk);
            act.verify_self(&layer_id, &allowed)
                .map_err(|e| e.to_string())?;
            let aid = act.action_id();

            #[derive(Serialize)]
            struct ModFilterParamsWire {
                layer_id: Hash32,
                authority_pk: PubKey,
                max_events: u32,
            }
            #[derive(Serialize)]
            struct ModFilterOverlayDeltaWire {
                events: BTreeMap<u64, ModFilterEvent>,
                permanent_illegal: BTreeMap<Hash32, ModFilterEvent>,
                overlay_actions: BTreeMap<Hash32, OverlayAction>,
            }
            let params_cbor = cbor_encode_canonical(&ModFilterParamsWire {
                layer_id,
                authority_pk,
                max_events: 4_096,
            })?;
            let mut overlay_actions = BTreeMap::new();
            overlay_actions.insert(aid, act);
            let state_cbor = cbor_encode_canonical(&ModFilterOverlayDeltaWire {
                events: BTreeMap::new(),
                permanent_illegal: BTreeMap::new(),
                overlay_actions,
            })?;
            Ok(serde_json::json!({
                "action_id_hex": aid.to_hex(),
                "params_hex": encode_hex(&params_cbor),
                "state_delta_hex": encode_hex(&state_cbor),
            }))
        }
        RpcRequest::DeriveSignalContract {
            signal_wasm_hex,
            code_hash_hex,
            layer_id_hex,
        } => {
            let params_cbor = encode_signal_params(parse_hash32(&layer_id_hex)?)?;
            let (cid, key_hex) = derive_from_wasm_or_code_hash(
                code_hash_hex.as_deref(),
                &signal_wasm_hex,
                &params_cbor,
            )?;
            Ok(serde_json::json!({
                "contract_id": cid,
                "contract_key_hex": key_hex,
                "params_hex": encode_hex(&params_cbor),
            }))
        }
        RpcRequest::PrepareSignalRecord {
            layer_id_hex,
            kind,
            target_id_hex,
            author_pk_hex,
            seq,
            declared_day,
            reason_code,
            payload_hash_hex,
            pow_nonce,
        } => {
            let sk = parse_signal_kind(&kind)?;
            let min_pow_q8: u16 = if sk == SignalKind::Report {
                14 * 256
            } else {
                12 * 256
            };
            let payload_hash = payload_hash_hex
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(parse_hash32)
                .transpose()?;
            let rec = SignalRecord {
                layer_id: parse_hash32(&layer_id_hex)?,
                kind: sk,
                target_id: parse_hash32(&target_id_hex)?,
                author_pk: parse_pubkey(&author_pk_hex)?,
                seq,
                declared_day,
                reason_code,
                payload_hash,
                pow: PowProof {
                    algo: POW_ALGO_BLAKE3,
                    nonce: pow_nonce.unwrap_or(0),
                },
                sig_algo: SIG_ALGO_ED25519,
                sig: Sig64::ZERO,
            };
            Ok(serde_json::json!({
                "pow_challenge_hex": rec.pow_challenge().to_hex(),
                "signing_bytes_hex": encode_hex(&rec.signing_bytes()),
                "min_pow_q8": min_pow_q8,
            }))
        }
        RpcRequest::FinalizeSignalRecord {
            layer_id_hex,
            kind,
            target_id_hex,
            author_pk_hex,
            seq,
            declared_day,
            reason_code,
            payload_hash_hex,
            pow_nonce,
            sig_hex,
        } => {
            let layer_id = parse_hash32(&layer_id_hex)?;
            let sk = parse_signal_kind(&kind)?;
            let payload_hash = payload_hash_hex
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(parse_hash32)
                .transpose()?;
            let rec = SignalRecord {
                layer_id,
                kind: sk,
                target_id: parse_hash32(&target_id_hex)?,
                author_pk: parse_pubkey(&author_pk_hex)?,
                seq,
                declared_day,
                reason_code,
                payload_hash,
                pow: PowProof {
                    algo: POW_ALGO_BLAKE3,
                    nonce: pow_nonce,
                },
                sig_algo: SIG_ALGO_ED25519,
                sig: parse_sig64(&sig_hex)?,
            };
            rec.verify_self(&layer_id, 12 * 256, 14 * 256)
                .map_err(|e| e.to_string())?;
            let sid = rec.signal_id();
            let params_cbor = encode_signal_params(layer_id)?;
            #[derive(Serialize)]
            struct SignalStateDeltaWire {
                signals: BTreeMap<(u8, Hash32, PubKey), SignalRecord>,
            }
            let mut signals = BTreeMap::new();
            signals.insert(rec.slot_key(), rec);
            let state_cbor = cbor_encode_canonical(&SignalStateDeltaWire { signals })?;
            Ok(serde_json::json!({
                "signal_id_hex": sid.to_hex(),
                "params_hex": encode_hex(&params_cbor),
                "state_delta_hex": encode_hex(&state_cbor),
            }))
        }
        RpcRequest::DecodeSignalState { state_hex } => {
            #[derive(Serialize, Deserialize)]
            struct SignalStateDec {
                signals: BTreeMap<(u8, Hash32, PubKey), SignalRecord>,
            }
            #[derive(Default)]
            struct SuccessionSignalAcc {
                candidate_pk_hex: Option<String>,
                depth: u8,
                ack_pks: BTreeSet<String>,
                max_declared_day: u32,
            }
            let raw = decode_hex(&state_hex).map_err(|e| e.to_string())?;
            let decoded: SignalStateDec =
                cbor_decode_strict(&raw).map_err(|e| format!("signal decode failed: {e}"))?;
            let mut reports = Vec::new();
            let mut countersign_counts: BTreeMap<String, u32> = BTreeMap::new();
            let mut dispute_counts: BTreeMap<String, u32> = BTreeMap::new();
            let mut succession_map: BTreeMap<Hash32, SuccessionSignalAcc> = BTreeMap::new();
            for rec in decoded.signals.values() {
                let tid = rec.target_id.to_hex();
                match rec.kind {
                    SignalKind::Report => {
                        reports.push(serde_json::json!({
                            "signal_id_hex": rec.signal_id().to_hex(),
                            "target_id_hex": tid,
                            "author_pk_hex": rec.author_pk.to_hex(),
                            "reason_code": rec.reason_code,
                            "declared_day": rec.declared_day,
                            "seq": rec.seq,
                        }));
                    }
                    SignalKind::Countersign => {
                        *countersign_counts.entry(tid).or_insert(0) += 1;
                    }
                    SignalKind::Dispute => {
                        *dispute_counts.entry(tid).or_insert(0) += 1;
                    }
                    SignalKind::AbandonAck => {
                        let entry = succession_map.entry(rec.target_id).or_default();
                        if entry.candidate_pk_hex.is_none() {
                            entry.candidate_pk_hex = rec.payload_hash.map(|h| h.to_hex());
                        }
                        if entry.depth == 0 {
                            entry.depth = (rec.reason_code.clamp(1, MAX_SUCCESSION_DEPTH as u16)) as u8;
                        }
                        entry.ack_pks.insert(rec.author_pk.to_hex());
                        entry.max_declared_day = entry.max_declared_day.max(rec.declared_day);
                    }
                    _ => {}
                }
            }
            let successions: Vec<_> = succession_map
                .into_iter()
                .map(|(cid, acc)| {
                    let ack_pks: Vec<String> = acc.ack_pks.into_iter().collect();
                    serde_json::json!({
                        "claim_id_hex": cid.to_hex(),
                        "candidate_pk_hex": acc.candidate_pk_hex.unwrap_or_default(),
                        "depth": if acc.depth == 0 { 1 } else { acc.depth },
                        "ack_count": ack_pks.len(),
                        "ack_pks": ack_pks,
                        "max_declared_day": acc.max_declared_day,
                    })
                })
                .collect();
            Ok(serde_json::json!({
                "reports": reports,
                "countersign_counts": countersign_counts,
                "dispute_counts": dispute_counts,
                "successions": successions,
                "total_signals": decoded.signals.len(),
            }))
        }
        RpcRequest::PrepareSafetyModDelegation {
            layer_id_hex,
            owner_pk_hex,
            mod_pk_hex,
            delegated_seq,
        } => {
            let del = SafetyModDelegation {
                layer_id: parse_hash32(&layer_id_hex)?,
                owner_pk: parse_pubkey(&owner_pk_hex)?,
                mod_pk: parse_pubkey(&mod_pk_hex)?,
                delegated_seq,
                sig_algo: SIG_ALGO_ED25519,
                sig: Sig64::ZERO,
            };
            Ok(serde_json::json!({
                "signing_bytes_hex": encode_hex(&del.signing_bytes()),
            }))
        }
        RpcRequest::FinalizeLayerSafetyModDelegation {
            layer_id_hex,
            owner_pk_hex,
            mod_pk_hex,
            delegated_seq,
            sig_hex,
            succession_snapshot_cbor_hex,
        } => {
            let layer_id = parse_hash32(&layer_id_hex)?;
            let del = SafetyModDelegation {
                layer_id,
                owner_pk: parse_pubkey(&owner_pk_hex)?,
                mod_pk: parse_pubkey(&mod_pk_hex)?,
                delegated_seq,
                sig_algo: SIG_ALGO_ED25519,
                sig: parse_sig64(&sig_hex)?,
            };
            del.verify_self(&layer_id).map_err(|e| e.to_string())?;
            let did = del.delegation_id();
            let del_cbor = cbor_encode_canonical(&del)?;
            let successions = parse_optional_succession_map(succession_snapshot_cbor_hex.as_deref())?;
            #[derive(Serialize)]
            struct LayerStateSafetyModDeltaWire {
                canaries: BTreeMap<PubKey, SignedOwnerCanary>,
                co_mod_certs: BTreeMap<Hash32, ()>,
                co_mod_revocations: BTreeMap<Hash32, ()>,
                pow_ratchets: BTreeMap<u32, ()>,
                successions: BTreeMap<Hash32, SuccessionSnapshot>,
                safety_mod_delegations: BTreeMap<Hash32, SafetyModDelegation>,
            }
            let mut safety_mod_delegations = BTreeMap::new();
            safety_mod_delegations.insert(did, del);
            let state_cbor = cbor_encode_canonical(&LayerStateSafetyModDeltaWire {
                canaries: BTreeMap::new(),
                co_mod_certs: BTreeMap::new(),
                co_mod_revocations: BTreeMap::new(),
                pow_ratchets: BTreeMap::new(),
                successions,
                safety_mod_delegations,
            })?;
            Ok(serde_json::json!({
                "delegation_id_hex": did.to_hex(),
                "delegation_cbor_hex": encode_hex(&del_cbor),
                "state_hex": encode_hex(&state_cbor),
            }))
        }
        RpcRequest::PrepareSafetyModRevocation {
            layer_id_hex,
            target_delegation_id_hex,
            owner_pk_hex,
        } => {
            let rev = SafetyModRevocation {
                layer_id: parse_hash32(&layer_id_hex)?,
                target_delegation_id: parse_hash32(&target_delegation_id_hex)?,
                owner_pk: parse_pubkey(&owner_pk_hex)?,
                sig_algo: SIG_ALGO_ED25519,
                sig: Sig64::ZERO,
            };
            Ok(serde_json::json!({
                "signing_bytes_hex": encode_hex(&rev.signing_bytes()),
            }))
        }
        RpcRequest::FinalizeLayerSafetyModRevocation {
            layer_id_hex,
            target_delegation_id_hex,
            owner_pk_hex,
            sig_hex,
            succession_snapshot_cbor_hex,
        } => {
            let layer_id = parse_hash32(&layer_id_hex)?;
            let rev = SafetyModRevocation {
                layer_id,
                target_delegation_id: parse_hash32(&target_delegation_id_hex)?,
                owner_pk: parse_pubkey(&owner_pk_hex)?,
                sig_algo: SIG_ALGO_ED25519,
                sig: parse_sig64(&sig_hex)?,
            };
            rev.verify_self(&layer_id).map_err(|e| e.to_string())?;
            let rid = rev.revocation_id();
            let successions = parse_optional_succession_map(succession_snapshot_cbor_hex.as_deref())?;
            #[derive(Serialize)]
            struct LayerStateSafetyModRevokeDeltaWire {
                canaries: BTreeMap<PubKey, SignedOwnerCanary>,
                co_mod_certs: BTreeMap<Hash32, ()>,
                co_mod_revocations: BTreeMap<Hash32, ()>,
                pow_ratchets: BTreeMap<u32, ()>,
                successions: BTreeMap<Hash32, SuccessionSnapshot>,
                safety_mod_revocations: BTreeMap<Hash32, SafetyModRevocation>,
            }
            let mut safety_mod_revocations = BTreeMap::new();
            safety_mod_revocations.insert(rid, rev);
            let state_cbor = cbor_encode_canonical(&LayerStateSafetyModRevokeDeltaWire {
                canaries: BTreeMap::new(),
                co_mod_certs: BTreeMap::new(),
                co_mod_revocations: BTreeMap::new(),
                pow_ratchets: BTreeMap::new(),
                successions,
                safety_mod_revocations,
            })?;
            Ok(serde_json::json!({
                "revocation_id_hex": rid.to_hex(),
                "state_hex": encode_hex(&state_cbor),
            }))
        }
        RpcRequest::DeriveJoinContract {
            join_wasm_hex,
            code_hash_hex,
            parent_layer_id_hex,
        } => {
            let parent_layer_id = parse_hash32(&parent_layer_id_hex)?;
            let (params, join_id) = canonical_fork_join_params(parent_layer_id);
            let params_cbor = cbor_encode_canonical(&params)?;
            let (cid, key_hex) = derive_from_wasm_or_code_hash(
                code_hash_hex.as_deref(),
                &join_wasm_hex,
                &params_cbor,
            )?;
            Ok(serde_json::json!({
                "contract_id": cid,
                "contract_key_hex": key_hex,
                "params_hex": encode_hex(&params_cbor),
                "join_id_hex": join_id.to_hex(),
                "min_proposal_pow_q8": params.min_proposal_pow_q8,
                "min_genesis_pow_q8": params.min_genesis_pow_q8,
            }))
        }
        RpcRequest::PrepareForkNotice {
            parent_layer_id_hex,
            fork_genesis_cbor_hex,
            fork_genesis_ts,
            declared_day,
            pow_nonce,
        } => {
            let parent_layer_id = parse_hash32(&parent_layer_id_hex)?;
            let g_bytes = decode_hex(&fork_genesis_cbor_hex).map_err(|e| e.to_string())?;
            let fork_genesis: LayerGenesis = cbor_decode_strict(&g_bytes)
                .map_err(|e| format!("invalid fork_genesis CBOR: {e}"))?;
            let fork_layer_id = fork_genesis.layer_id();
            if fork_genesis.parent_layer_id != Some(parent_layer_id) {
                return Err("fork_genesis.parent_layer_id does not match parent_layer_id_hex".into());
            }
            if parent_layer_id == fork_layer_id {
                return Err("fork_layer_id must differ from parent_layer_id".into());
            }
            let (params, join_id) = canonical_fork_join_params(parent_layer_id);
            let day = declared_day.unwrap_or_else(|| (fork_genesis_ts / 86_400) as u32);
            let signer_pk = fork_genesis.creator_pk;
            let notice = ForkNoticeRecord {
                join_id,
                parent_layer_id,
                fork_layer_id,
                fork_genesis,
                fork_genesis_ts,
                quorum_fallback: None,
                declared_day: day,
                signer_pk,
                pow: PowProof {
                    algo: POW_ALGO_BLAKE3,
                    nonce: pow_nonce.unwrap_or(0),
                },
                sig_algo: SIG_ALGO_ED25519,
                sig: Sig64::ZERO,
            };
            Ok(serde_json::json!({
                "join_id_hex": join_id.to_hex(),
                "parent_layer_id_hex": parent_layer_id.to_hex(),
                "fork_layer_id_hex": fork_layer_id.to_hex(),
                "signer_pk_hex": signer_pk.to_hex(),
                "declared_day": day,
                "pow_challenge_hex": notice.pow_challenge().to_hex(),
                "signing_bytes_hex": encode_hex(&notice.signing_bytes()),
                "min_pow_q8": params.min_proposal_pow_q8,
            }))
        }
        RpcRequest::FinalizeJoinForkNotice {
            parent_layer_id_hex,
            fork_genesis_cbor_hex,
            fork_genesis_ts,
            declared_day,
            pow_nonce,
            sig_hex,
        } => {
            let parent_layer_id = parse_hash32(&parent_layer_id_hex)?;
            let g_bytes = decode_hex(&fork_genesis_cbor_hex).map_err(|e| e.to_string())?;
            let fork_genesis: LayerGenesis = cbor_decode_strict(&g_bytes)
                .map_err(|e| format!("invalid fork_genesis CBOR: {e}"))?;
            let fork_layer_id = fork_genesis.layer_id();
            let signer_pk = fork_genesis.creator_pk;
            let (params, join_id) = canonical_fork_join_params(parent_layer_id);
            let day = declared_day.unwrap_or_else(|| (fork_genesis_ts / 86_400) as u32);
            let notice = ForkNoticeRecord {
                join_id,
                parent_layer_id,
                fork_layer_id,
                fork_genesis,
                fork_genesis_ts,
                quorum_fallback: None,
                declared_day: day,
                signer_pk,
                pow: PowProof {
                    algo: POW_ALGO_BLAKE3,
                    nonce: pow_nonce,
                },
                sig_algo: SIG_ALGO_ED25519,
                sig: parse_sig64(&sig_hex)?,
            };
            notice
                .verify_self(
                    &join_id,
                    params.min_proposal_pow_q8,
                    params.min_genesis_pow_q8,
                    params.q_notice_min,
                )
                .map_err(|e| e.to_string())?;
            let nid = notice.notice_id();
            let params_cbor = cbor_encode_canonical(&params)?;

            #[derive(Serialize)]
            struct JoinStateDeltaWire {
                members: BTreeMap<Hash32, JoinMemberEntry>,
                fork_notices: BTreeMap<(Hash32, Hash32), ForkNoticeRecord>,
            }
            let mut fork_notices = BTreeMap::new();
            fork_notices.insert((parent_layer_id, fork_layer_id), notice);
            let state_cbor = cbor_encode_canonical(&JoinStateDeltaWire {
                members: BTreeMap::new(),
                fork_notices,
            })?;
            Ok(serde_json::json!({
                "notice_id_hex": nid.to_hex(),
                "join_id_hex": join_id.to_hex(),
                "parent_layer_id_hex": parent_layer_id.to_hex(),
                "fork_layer_id_hex": fork_layer_id.to_hex(),
                "params_hex": encode_hex(&params_cbor),
                "state_delta_hex": encode_hex(&state_cbor),
            }))
        }
        RpcRequest::DecodeJoinState {
            state_hex,
            layer_wasm_hex,
            layer_code_hash_hex,
        } => {
            #[derive(Serialize, Deserialize)]
            struct JoinStateDec {
                members: BTreeMap<Hash32, JoinMemberEntry>,
                fork_notices: BTreeMap<(Hash32, Hash32), ForkNoticeRecord>,
            }
            let raw = decode_hex(&state_hex).map_err(|e| e.to_string())?;
            let decoded: JoinStateDec =
                cbor_decode_strict(&raw).map_err(|e| format!("join decode failed: {e}"))?;
            let layer_code_hash = resolve_optional_code_hash(
                layer_code_hash_hex.as_deref(),
                layer_wasm_hex.as_deref(),
            )?;
            let cfg = PowCurveConfig::default();
            let mut notices = Vec::with_capacity(decoded.fork_notices.len());
            for notice in decoded.fork_notices.values() {
                let cell = if notice.fork_genesis.ldi_tier == LdiTier::Global {
                    0
                } else {
                    *notice.fork_genesis.zone_cells.iter().next().unwrap_or(&0)
                };
                let (center_lat, center_lon) =
                    decode_geo_cell_center(cell, notice.fork_genesis.ldi_tier);
                let g_cbor = cbor_encode_canonical(&notice.fork_genesis)?;
                let mut fork_layer_contract_id: Option<String> = None;
                let mut fork_layer_contract_key_hex: Option<String> = None;
                if let Some(ch) = layer_code_hash {
                    #[derive(Serialize)]
                    struct LayerParamsWire {
                        genesis: LayerGenesis,
                        min_creation_pow_q8: u16,
                        point_ratchet_ceiling_q8: u16,
                        q_succession_min: u32,
                    }
                    let min_pow = layer_creation_target_q8(
                        notice.fork_genesis.area_km2_e2,
                        notice.fork_genesis.ldi_tier,
                        &cfg,
                    );
                    let lp = LayerParamsWire {
                        genesis: notice.fork_genesis.clone(),
                        min_creation_pow_q8: min_pow,
                        point_ratchet_ceiling_q8: notice
                            .fork_genesis
                            .point_pow_floor_q8
                            .max(21 * 256),
                        q_succession_min: 32,
                    };
                    if let Ok(lp_cbor) = cbor_encode_canonical(&lp) {
                        if let Ok((cid, khex)) =
                            derive_contract_id_and_key_from_code_hash(ch, &lp_cbor)
                        {
                            fork_layer_contract_id = Some(cid);
                            fork_layer_contract_key_hex = Some(khex);
                        }
                    }
                }
                notices.push(serde_json::json!({
                    "notice_id_hex": notice.notice_id().to_hex(),
                    "parent_layer_id_hex": notice.parent_layer_id.to_hex(),
                    "fork_layer_id_hex": notice.fork_layer_id.to_hex(),
                    "signer_pk_hex": notice.signer_pk.to_hex(),
                    "fork_genesis_ts": notice.fork_genesis_ts,
                    "declared_day": notice.declared_day,
                    "parent_snapshot_tips_hex": notice
                        .fork_genesis
                        .parent_snapshot_tips
                        .iter()
                        .map(|h| h.to_hex())
                        .collect::<Vec<_>>(),
                    "has_quorum_fallback": notice.quorum_fallback.is_some(),
                    "tier": notice.fork_genesis.ldi_tier as u8,
                    "area_km2": (notice.fork_genesis.area_km2_e2 as f64) / 100.0,
                    "center_lat": center_lat,
                    "center_lon": center_lon,
                    "fork_genesis_cbor_hex": encode_hex(&g_cbor),
                    "fork_layer_contract_id": fork_layer_contract_id,
                    "fork_layer_contract_key_hex": fork_layer_contract_key_hex,
                }));
            }
            Ok(serde_json::json!({
                "fork_notices": notices,
                "member_count": decoded.members.len(),
            }))
        }
        RpcRequest::ComputeSuccessionClaimId {
            layer_id_hex,
            depth,
            prev_owner_pk_hex,
            last_canary_seq,
            last_canary_ts,
            candidate_pk_hex,
        } => {
            if depth == 0 || depth > MAX_SUCCESSION_DEPTH {
                return Err("succession depth must be in 1..=3".into());
            }
            let prev_owner_pk = parse_pubkey(&prev_owner_pk_hex)?;
            let new_owner_pk = parse_pubkey(&candidate_pk_hex)?;
            let snap = SuccessionSnapshot {
                layer_id: parse_hash32(&layer_id_hex)?,
                depth,
                prev_owner_pk,
                last_canary_seq,
                last_canary_ts,
                new_owner_pk,
                acks: BTreeMap::new(),
            };
            Ok(serde_json::json!({
                "claim_id_hex": snap.claim_id().to_hex(),
                "depth": depth,
                "prev_owner_pk_hex": prev_owner_pk.to_hex(),
                "candidate_pk_hex": new_owner_pk.to_hex(),
            }))
        }
        RpcRequest::PrepareSuccessionAck {
            layer_id_hex,
            claim_id_hex,
            candidate_pk_hex,
            depth,
            acker_pk_hex,
            seq,
            declared_day,
            pow_nonce,
        } => {
            if depth == 0 || depth > MAX_SUCCESSION_DEPTH {
                return Err("succession depth must be in 1..=3".into());
            }
            let candidate_pk = parse_pubkey(&candidate_pk_hex)?;
            let rec = SignalRecord {
                layer_id: parse_hash32(&layer_id_hex)?,
                kind: SignalKind::AbandonAck,
                target_id: parse_hash32(&claim_id_hex)?,
                author_pk: parse_pubkey(&acker_pk_hex)?,
                seq,
                declared_day,
                reason_code: depth as u16,
                payload_hash: Some(Hash32(candidate_pk.0)),
                pow: PowProof {
                    algo: POW_ALGO_BLAKE3,
                    nonce: pow_nonce.unwrap_or(0),
                },
                sig_algo: SIG_ALGO_ED25519,
                sig: Sig64::ZERO,
            };
            Ok(serde_json::json!({
                "pow_challenge_hex": rec.pow_challenge().to_hex(),
                "signing_bytes_hex": encode_hex(&rec.signing_bytes()),
                "min_pow_q8": 12u16 * 256,
            }))
        }
        RpcRequest::FinalizeSuccessionAck {
            layer_id_hex,
            claim_id_hex,
            candidate_pk_hex,
            depth,
            acker_pk_hex,
            seq,
            declared_day,
            pow_nonce,
            sig_hex,
        } => {
            if depth == 0 || depth > MAX_SUCCESSION_DEPTH {
                return Err("succession depth must be in 1..=3".into());
            }
            let layer_id = parse_hash32(&layer_id_hex)?;
            let claim_id = parse_hash32(&claim_id_hex)?;
            let candidate_pk = parse_pubkey(&candidate_pk_hex)?;
            let rec = SignalRecord {
                layer_id,
                kind: SignalKind::AbandonAck,
                target_id: claim_id,
                author_pk: parse_pubkey(&acker_pk_hex)?,
                seq,
                declared_day,
                reason_code: depth as u16,
                payload_hash: Some(Hash32(candidate_pk.0)),
                pow: PowProof {
                    algo: POW_ALGO_BLAKE3,
                    nonce: pow_nonce,
                },
                sig_algo: SIG_ALGO_ED25519,
                sig: parse_sig64(&sig_hex)?,
            };
            rec.verify_self(&layer_id, 12 * 256, 14 * 256)
                .map_err(|e| e.to_string())?;
            let sid = rec.signal_id();
            let params_cbor = encode_signal_params(layer_id)?;
            #[derive(Serialize)]
            struct SignalStateDeltaWire {
                signals: BTreeMap<(u8, Hash32, PubKey), SignalRecord>,
            }
            let mut signals = BTreeMap::new();
            signals.insert(rec.slot_key(), rec);
            let state_cbor = cbor_encode_canonical(&SignalStateDeltaWire { signals })?;
            Ok(serde_json::json!({
                "signal_id_hex": sid.to_hex(),
                "claim_id_hex": claim_id.to_hex(),
                "params_hex": encode_hex(&params_cbor),
                "state_delta_hex": encode_hex(&state_cbor),
            }))
        }
        RpcRequest::PrepareWeightedAck {
            claim_id_hex,
            layer_id_hex,
            observed_canary_seq,
            last_canary_ts,
            acker_pk_hex,
            evidence_headers_cbor_hex,
            declared_day,
            min_point_pow_q8,
        } => {
            let claim_id = parse_hash32(&claim_id_hex)?;
            let layer_id = parse_hash32(&layer_id_hex)?;
            let acker_pk = parse_pubkey(&acker_pk_hex)?;
            let mut eligible: Vec<PointHeader> = Vec::new();
            let mut seen_hashes = BTreeSet::new();
            let mut seen_days = BTreeSet::new();
            for h_hex in &evidence_headers_cbor_hex {
                let raw = decode_hex(h_hex).map_err(|e| e.to_string())?;
                let h: PointHeader = cbor_decode_strict(&raw)
                    .map_err(|e| format!("invalid PointHeader CBOR: {e}"))?;
                if h.layer_id != layer_id || h.author_pk != acker_pk || h.created_ts > last_canary_ts {
                    continue;
                }
                if h.verify_offline(min_point_pow_q8).is_err() {
                    continue;
                }
                if seen_hashes.insert(h.header_hash()) {
                    seen_days.insert(h.created_ts / 86_400);
                    eligible.push(h);
                    if eligible.len() >= 16 {
                        break;
                    }
                }
            }
            if eligible.len() < 4 || seen_days.len() < 2 {
                return Err(format!(
                    "Need >= 4 valid PointHeaders across >= 2 distinct UTC days before last_canary_ts (found {} header(s) across {} day(s))",
                    eligible.len(),
                    seen_days.len()
                ));
            }
            let ack = WeightedAck {
                claim_id,
                layer_id,
                observed_canary_seq,
                acker_pk,
                evidence_headers: eligible.clone(),
                declared_day,
                pow: PowProof {
                    algo: POW_ALGO_BLAKE3,
                    nonce: 0,
                },
                sig_algo: SIG_ALGO_ED25519,
                sig: Sig64::ZERO,
            };
            let selected_hex: Vec<String> = eligible
                .iter()
                .map(|h| cbor_encode_canonical(h).map(|b| encode_hex(&b)))
                .collect::<Result<_, _>>()?;
            Ok(serde_json::json!({
                "signing_bytes_hex": encode_hex(&ack.signing_bytes()),
                "base_weight": ack.base_weight(),
                "header_count": eligible.len(),
                "distinct_days": seen_days.len(),
                "selected_headers_cbor_hex": selected_hex,
            }))
        }
        RpcRequest::AssembleWeightedAck {
            claim_id_hex,
            layer_id_hex,
            observed_canary_seq,
            last_canary_ts,
            acker_pk_hex,
            evidence_headers_cbor_hex,
            declared_day,
            min_point_pow_q8,
            sig_hex,
        } => {
            let claim_id = parse_hash32(&claim_id_hex)?;
            let layer_id = parse_hash32(&layer_id_hex)?;
            let acker_pk = parse_pubkey(&acker_pk_hex)?;
            let sig = parse_sig64(&sig_hex)?;
            let mut headers: Vec<PointHeader> = Vec::with_capacity(evidence_headers_cbor_hex.len());
            for h_hex in &evidence_headers_cbor_hex {
                let raw = decode_hex(h_hex).map_err(|e| e.to_string())?;
                let h: PointHeader = cbor_decode_strict(&raw)
                    .map_err(|e| format!("invalid PointHeader CBOR: {e}"))?;
                headers.push(h);
            }
            let ack = WeightedAck {
                claim_id,
                layer_id,
                observed_canary_seq,
                acker_pk,
                evidence_headers: headers,
                declared_day,
                pow: PowProof {
                    algo: POW_ALGO_BLAKE3,
                    nonce: 0,
                },
                sig_algo: SIG_ALGO_ED25519,
                sig,
            };
            let w = ack
                .verify_offline(&layer_id, last_canary_ts, min_point_pow_q8)
                .map_err(|e| e.to_string())?;
            let ack_cbor = cbor_encode_canonical(&ack)?;
            Ok(serde_json::json!({
                "ack_cbor_hex": encode_hex(&ack_cbor),
                "acker_pk_hex": acker_pk.to_hex(),
                "claim_id_hex": claim_id.to_hex(),
                "base_weight": w,
            }))
        }
        RpcRequest::AssembleSuccessionSnapshot {
            layer_id_hex,
            depth,
            prev_owner_pk_hex,
            last_canary_seq,
            last_canary_ts,
            new_owner_pk_hex,
            weighted_acks_cbor_hex,
            min_point_pow_q8,
            q_succession_min,
        } => {
            if depth == 0 || depth > MAX_SUCCESSION_DEPTH {
                return Err(format!("succession depth {depth} out of 1..={MAX_SUCCESSION_DEPTH}"));
            }
            let layer_id = parse_hash32(&layer_id_hex)?;
            let prev_owner_pk = parse_pubkey(&prev_owner_pk_hex)?;
            let new_owner_pk = parse_pubkey(&new_owner_pk_hex)?;
            let mut snap = SuccessionSnapshot {
                layer_id,
                depth,
                prev_owner_pk,
                last_canary_seq,
                last_canary_ts,
                new_owner_pk,
                acks: BTreeMap::new(),
            };
            let cid = snap.claim_id();
            let mut total_weight = 0u32;
            for ack_hex in &weighted_acks_cbor_hex {
                let raw = decode_hex(ack_hex).map_err(|e| e.to_string())?;
                let ack: WeightedAck = cbor_decode_strict(&raw)
                    .map_err(|e| format!("invalid WeightedAck CBOR: {e}"))?;
                if ack.claim_id != cid || ack.observed_canary_seq != last_canary_seq {
                    return Err("WeightedAck claim_id or observed_canary_seq mismatch".into());
                }
                let w = ack
                    .verify_offline(&layer_id, last_canary_ts, min_point_pow_q8)
                    .map_err(|e| e.to_string())?;
                if !snap.acks.contains_key(&ack.acker_pk) {
                    total_weight = total_weight.saturating_add(w);
                    snap.acks.insert(ack.acker_pk, ack);
                }
            }
            let snap_cbor = cbor_encode_canonical(&snap)?;
            let quorum_met = total_weight >= q_succession_min;
            let state_hex = if quorum_met {
                snap.verify_offline(&layer_id, min_point_pow_q8, q_succession_min)
                    .map_err(|e| e.to_string())?;
                #[derive(Serialize)]
                struct LayerStateSuccessionDeltaWire {
                    canaries: BTreeMap<PubKey, SignedOwnerCanary>,
                    co_mod_certs: BTreeMap<Hash32, ()>,
                    co_mod_revocations: BTreeMap<Hash32, ()>,
                    pow_ratchets: BTreeMap<u32, ()>,
                    successions: BTreeMap<Hash32, SuccessionSnapshot>,
                }
                let mut successions = BTreeMap::new();
                successions.insert(cid, snap.clone());
                let state_cbor = cbor_encode_canonical(&LayerStateSuccessionDeltaWire {
                    canaries: BTreeMap::new(),
                    co_mod_certs: BTreeMap::new(),
                    co_mod_revocations: BTreeMap::new(),
                    pow_ratchets: BTreeMap::new(),
                    successions,
                })?;
                Some(encode_hex(&state_cbor))
            } else {
                None
            };
            Ok(serde_json::json!({
                "claim_id_hex": cid.to_hex(),
                "ack_count": snap.acks.len(),
                "total_weight": total_weight,
                "q_succession_min": q_succession_min,
                "quorum_met": quorum_met,
                "snapshot_cbor_hex": encode_hex(&snap_cbor),
                "state_hex": state_hex,
            }))
        }
        RpcRequest::DerivePqPublicBundle { seed_hex } => {
            let seed = parse_hash32(&seed_hex)?.0;
            let bundle = pq_derive_public_bundle(&seed);
            let bundle_cbor = cbor_encode_canonical(&bundle)?;
            Ok(serde_json::json!({
                "bundle_cbor_hex": encode_hex(&bundle_cbor),
                "bundle_hash_hex": bundle.bundle_hash().to_hex(),
                "x25519_pk_hex": encode_hex(&bundle.x25519_pk),
                "mlkem768_ek_bytes": bundle.mlkem768_ek.len(),
            }))
        }
        RpcRequest::SealPqExifEnvelope {
            recipient_bundle_cbor_hex,
            plaintext_json,
            entropy_hex,
            blob_hash_hex,
        } => {
            let b_bytes = decode_hex(&recipient_bundle_cbor_hex).map_err(|e| e.to_string())?;
            let recipient: PqPublicKeyBundle = cbor_decode_strict(&b_bytes)
                .map_err(|e| format!("invalid PqPublicKeyBundle CBOR: {e}"))?;
            let entropy = parse_hash32(&entropy_hex)?.0;
            let blob_hash = match blob_hash_hex {
                Some(ref h) if !h.is_empty() => parse_hash32(h)?,
                _ => Hash32(*blake3::hash(plaintext_json.as_bytes()).as_bytes()),
            };
            let env = pq_seal_exif(&recipient, blob_hash, plaintext_json.as_bytes(), &entropy)
                .map_err(|e| e.to_string())?;
            let env_cbor = cbor_encode_canonical(&env)?;
            Ok(serde_json::json!({
                "envelope_cbor_hex": encode_hex(&env_cbor),
                "envelope_hash_hex": env.envelope_hash().to_hex(),
                "blob_hash_hex": env.blob_hash.to_hex(),
                "recipient_bundle_hash_hex": env.recipient_bundle_hash.to_hex(),
                "mlkem768_ct_bytes": env.mlkem768_ct.len(),
                "envelope_bytes": env_cbor.len(),
            }))
        }
        RpcRequest::OpenPqExifEnvelope {
            recipient_seed_hex,
            envelope_cbor_hex,
        } => {
            let seed = parse_hash32(&recipient_seed_hex)?.0;
            let e_bytes = decode_hex(&envelope_cbor_hex).map_err(|e| e.to_string())?;
            let env: PqExifEnvelope = cbor_decode_strict(&e_bytes)
                .map_err(|e| format!("invalid PqExifEnvelope CBOR: {e}"))?;
            let opened = pq_open_exif(&seed, &env).map_err(|e| e.to_string())?;
            let plaintext_json = String::from_utf8(opened)
                .map_err(|_| "decrypted PQ EXIF payload is not valid UTF-8".to_string())?;
            Ok(serde_json::json!({
                "plaintext_json": plaintext_json,
                "blob_hash_hex": env.blob_hash.to_hex(),
                "envelope_hash_hex": env.envelope_hash().to_hex(),
            }))
        }
        RpcRequest::PrepareHeavyPointForDelegate {
            layer_id_hex,
            vocab_id_hex,
            vocab_code,
            author_pk_hex,
            lat_e7,
            lon_e7,
            geometry,
            created_ts,
            provenance,
            body_text,
            secondary_tags,
            dag_parents_hex,
            media,
            is_event,
            pow_nonce,
        } => {
            const MAX_HEAVY_POINT_BYTES_LOCAL: usize = 65_536;
            let (geom, clat, clon) = parse_geometry_rpc(geometry, lat_e7, lon_e7)?;
            let point_cell = derive_point_bucket_cell(clat, clon);
            let media_refs = parse_media_refs(&media, point_cell)?;
            for m in &media_refs {
                validate_media_ref_policy(m, is_event).map_err(|e| e.to_string())?;
            }
            let pt = build_point_draft(
                parse_hash32(&layer_id_hex)?,
                parse_hash32(&vocab_id_hex)?,
                vocab_code,
                parse_pubkey(&author_pk_hex)?,
                geom,
                created_ts,
                provenance,
                body_text,
                secondary_tags,
                dag_parents_hex
                    .iter()
                    .map(|h| parse_hash32(h))
                    .collect::<Result<Vec<_>, _>>()?,
                media_refs,
                pow_nonce.unwrap_or(0),
                Sig64::ZERO,
            )?;
            let est_bytes = cbor_encode_canonical(&pt)?.len();
            if est_bytes > MAX_HEAVY_POINT_BYTES_LOCAL {
                return Err(format!(
                    "Heavy point CBOR ({est_bytes} B) exceeds MAX_HEAVY_POINT_BYTES ({MAX_HEAVY_POINT_BYTES_LOCAL} B)"
                ));
            }
            Ok(serde_json::json!({
                "point_cell_u64": point_cell.to_string(),
                "pow_challenge_hex": pt.header.pow_challenge().to_hex(),
                "signing_bytes_hex": encode_hex(&pt.header.signing_bytes()),
                "estimated_cbor_bytes": est_bytes,
            }))
        }
        RpcRequest::PrepareHeavyTileSummary {
            point_heavy_wasm_hex,
            layer_id_hex,
            layer_owner_pk_hex,
            vocab_id_hex,
            vocab_code,
            author_pk_hex,
            lat_e7,
            lon_e7,
            geometry,
            created_ts,
            provenance,
            body_text,
            secondary_tags,
            dag_parents_hex,
            media,
            is_event,
            floor_q8,
            pow_nonce,
            author_sig_hex,
        } => {
            const MAX_HEAVY_POINT_BYTES_LOCAL: usize = 65_536;
            let (geom, clat, clon) = parse_geometry_rpc(geometry, lat_e7, lon_e7)?;
            let point_cell = derive_point_bucket_cell(clat, clon);
            let geom_bit: u8 = match &geom {
                Geometry::Point(_) => 1,
                Geometry::LineString { .. } => 2,
                Geometry::Polygon { .. } => 4,
            };
            let media_refs = parse_media_refs(&media, point_cell)?;
            for m in &media_refs {
                validate_media_ref_policy(m, is_event).map_err(|e| e.to_string())?;
            }
            let has_video = media_refs.iter().any(|m| m.kind == MediaKind::Video);
            let cover_hash = media_refs.iter().find_map(|m| m.cover_hash);
            let media_count = media_refs.len().min(255) as u8;
            let layer_id = parse_hash32(&layer_id_hex)?;
            let layer_owner_pk = parse_pubkey(&layer_owner_pk_hex)?;
            let pt = build_point_draft(
                layer_id,
                parse_hash32(&vocab_id_hex)?,
                vocab_code,
                parse_pubkey(&author_pk_hex)?,
                geom,
                created_ts,
                provenance,
                body_text,
                secondary_tags,
                dag_parents_hex
                    .iter()
                    .map(|h| parse_hash32(h))
                    .collect::<Result<Vec<_>, _>>()?,
                media_refs,
                pow_nonce,
                parse_sig64(&author_sig_hex)?,
            )?;
            let pt_cbor = cbor_encode_canonical(&pt)?;
            if pt_cbor.len() > MAX_HEAVY_POINT_BYTES_LOCAL {
                return Err(format!(
                    "Heavy point CBOR ({} B) exceeds MAX_HEAVY_POINT_BYTES ({MAX_HEAVY_POINT_BYTES_LOCAL} B)",
                    pt_cbor.len()
                ));
            }
            pt.verify_complete(floor_q8).map_err(|e| e.to_string())?;
            let pid = pt.header.header_hash();

            #[derive(Serialize)]
            struct PointHeavyParamsWire {
                layer_id: Hash32,
                point_id: Hash32,
                layer_owner_pk: PubKey,
                is_event: bool,
                min_point_pow_q8: u16,
                min_transcript_pow_q8: u16,
                max_revisions: u32,
                max_transcripts: u32,
            }
            #[derive(Serialize)]
            struct PointHeavyStateWire {
                point: Option<PointImmutable>,
                revisions: BTreeMap<Hash32, PointRevision>,
                transcripts: BTreeMap<Hash32, AudioTranscriptRecord>,
            }
            let ph_params = PointHeavyParamsWire {
                layer_id,
                point_id: pid,
                layer_owner_pk,
                is_event,
                min_point_pow_q8: floor_q8,
                min_transcript_pow_q8: 12 * 256,
                max_revisions: 32,
                max_transcripts: 16,
            };
            let ph_params_cbor = cbor_encode_canonical(&ph_params)?;
            let ph_state_cbor = cbor_encode_canonical(&PointHeavyStateWire {
                point: Some(pt.clone()),
                revisions: BTreeMap::new(),
                transcripts: BTreeMap::new(),
            })?;
            let ph_wasm = decode_hex(&point_heavy_wasm_hex).map_err(|e| e.to_string())?;
            let ph_code = ContractCode::from(ph_wasm);
            let ph_key = ContractKey::from_params_and_code(
                Parameters::from(ph_params_cbor.clone()),
                &ph_code,
            );
            let ph_key_bincode = bincode::serialize(&ph_key).map_err(|e| e.to_string())?;

            let summary_draft = TilePointSummary {
                header: pt.header.clone(),
                centroid: Coord {
                    lat_e7: clat,
                    lon_e7: clon,
                },
                geom_bit,
                media_count,
                has_video,
                cover_hash,
                sig_algo: SIG_ALGO_ED25519,
                index_sig: Sig64::ZERO,
            };
            let header_cbor = cbor_encode_canonical(&pt.header)?;
            Ok(serde_json::json!({
                "point_id_hex": pid.to_hex(),
                "point_cell_u64": point_cell.to_string(),
                "centroid_lat_e7": clat,
                "centroid_lon_e7": clon,
                "geom_bit": geom_bit,
                "media_count": media_count,
                "has_video": has_video,
                "cover_hash_hex": cover_hash.map(|h| h.to_hex()),
                "header_cbor_hex": encode_hex(&header_cbor),
                "tile_signing_bytes_hex": encode_hex(&summary_draft.signing_bytes()),
                "point_heavy_params_hex": encode_hex(&ph_params_cbor),
                "point_heavy_state_hex": encode_hex(&ph_state_cbor),
                "point_heavy_contract_id": ph_key.id().to_string(),
                "point_heavy_contract_key_hex": encode_hex(&ph_key_bincode),
                "cbor_bytes": pt_cbor.len(),
            }))
        }
        RpcRequest::FinalizeTileIndexDelta {
            tile_index_wasm_hex,
            layer_id_hex,
            h3_cell_u64,
            epoch,
            floor_q8,
            header_cbor_hex,
            centroid_lat_e7,
            centroid_lon_e7,
            geom_bit,
            media_count,
            has_video,
            cover_hash_hex,
            index_sig_hex,
        } => {
            let layer_id = parse_hash32(&layer_id_hex)?;
            let h3_cell: u64 = h3_cell_u64
                .parse()
                .map_err(|_| "invalid h3_cell_u64".to_string())?;
            let h_bytes = decode_hex(&header_cbor_hex).map_err(|e| e.to_string())?;
            let header: PointHeader = cbor_decode_strict(&h_bytes)
                .map_err(|e| format!("invalid PointHeader CBOR: {e}"))?;
            let cover_hash = cover_hash_hex
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(parse_hash32)
                .transpose()?;
            let summary = TilePointSummary {
                header,
                centroid: Coord {
                    lat_e7: centroid_lat_e7,
                    lon_e7: centroid_lon_e7,
                },
                geom_bit,
                media_count,
                has_video,
                cover_hash,
                sig_algo: SIG_ALGO_ED25519,
                index_sig: parse_sig64(&index_sig_hex)?,
            };
            summary
                .verify_self(&layer_id, floor_q8)
                .map_err(|e| e.to_string())?;
            let pid = summary.point_id();

            #[derive(Serialize)]
            struct TileIndexParamsWire {
                layer_id: Hash32,
                h3_cell: u64,
                epoch: u32,
                min_point_pow_q8: u16,
                max_points: u32,
            }
            #[derive(Serialize)]
            struct TileIndexStateWire {
                points: BTreeMap<Hash32, TilePointSummary>,
            }
            let params = TileIndexParamsWire {
                layer_id,
                h3_cell,
                epoch,
                min_point_pow_q8: floor_q8,
                max_points: 1024,
            };
            let params_cbor = cbor_encode_canonical(&params)?;
            let mut pts = BTreeMap::new();
            pts.insert(pid, summary);
            let delta_cbor = cbor_encode_canonical(&TileIndexStateWire { points: pts })?;
            let ti_wasm = decode_hex(&tile_index_wasm_hex).map_err(|e| e.to_string())?;
            let ti_code = ContractCode::from(ti_wasm);
            let ti_key = ContractKey::from_params_and_code(
                Parameters::from(params_cbor.clone()),
                &ti_code,
            );
            let ti_key_bincode = bincode::serialize(&ti_key).map_err(|e| e.to_string())?;
            Ok(serde_json::json!({
                "point_id_hex": pid.to_hex(),
                "tile_params_hex": encode_hex(&params_cbor),
                "tile_delta_hex": encode_hex(&delta_cbor),
                "tile_contract_id": ti_key.id().to_string(),
                "tile_contract_key_hex": encode_hex(&ti_key_bincode),
            }))
        }
        RpcRequest::DeriveTileIndexContract {
            tile_index_wasm_hex,
            code_hash_hex,
            layer_id_hex,
            h3_cell_u64,
            epoch,
            floor_q8,
        } => {
            #[derive(Serialize)]
            struct TileIndexParamsWire {
                layer_id: Hash32,
                h3_cell: u64,
                epoch: u32,
                min_point_pow_q8: u16,
                max_points: u32,
            }
            let params = TileIndexParamsWire {
                layer_id: parse_hash32(&layer_id_hex)?,
                h3_cell: h3_cell_u64
                    .parse()
                    .map_err(|_| "invalid h3_cell_u64".to_string())?,
                epoch,
                min_point_pow_q8: floor_q8,
                max_points: 1024,
            };
            let params_cbor = cbor_encode_canonical(&params)?;
            let (cid, key_hex) = derive_from_wasm_or_code_hash(
                code_hash_hex.as_deref(),
                &tile_index_wasm_hex,
                &params_cbor,
            )?;
            Ok(serde_json::json!({
                "contract_id": cid,
                "contract_key_hex": key_hex,
            }))
        }
        RpcRequest::DerivePointHeavyContract {
            point_heavy_wasm_hex,
            code_hash_hex,
            layer_id_hex,
            point_id_hex,
            layer_owner_pk_hex,
            is_event,
            floor_q8,
        } => {
            #[derive(Serialize)]
            struct PointHeavyParamsWire {
                layer_id: Hash32,
                point_id: Hash32,
                layer_owner_pk: PubKey,
                is_event: bool,
                min_point_pow_q8: u16,
                min_transcript_pow_q8: u16,
                max_revisions: u32,
                max_transcripts: u32,
            }
            let params = PointHeavyParamsWire {
                layer_id: parse_hash32(&layer_id_hex)?,
                point_id: parse_hash32(&point_id_hex)?,
                layer_owner_pk: parse_pubkey(&layer_owner_pk_hex)?,
                is_event,
                min_point_pow_q8: floor_q8,
                min_transcript_pow_q8: 12 * 256,
                max_revisions: 32,
                max_transcripts: 16,
            };
            let params_cbor = cbor_encode_canonical(&params)?;
            let (cid, key_hex) = derive_from_wasm_or_code_hash(
                code_hash_hex.as_deref(),
                &point_heavy_wasm_hex,
                &params_cbor,
            )?;
            Ok(serde_json::json!({
                "contract_id": cid,
                "contract_key_hex": key_hex,
            }))
        }
        RpcRequest::DecodeTileIndexState { state_hex } => {
            #[derive(Serialize, Deserialize)]
            struct TileIndexStateWire {
                points: BTreeMap<Hash32, TilePointSummary>,
            }
            let raw = decode_hex(&state_hex).map_err(|e| e.to_string())?;
            let decoded: TileIndexStateWire = cbor_decode_strict(&raw)
                .map_err(|e| format!("tile index decode failed: {e}"))?;
            let mut items = Vec::with_capacity(decoded.points.len());
            for (pid, s) in decoded.points {
                let header_cbor_hex = encode_hex(&cbor_encode_canonical(&s.header)?);
                items.push(serde_json::json!({
                    "point_id_hex": pid.to_hex(),
                    "layer_id_hex": s.header.layer_id.to_hex(),
                    "author_pk_hex": s.header.author_pk.to_hex(),
                    "created_ts": s.header.created_ts,
                    "vocab_code": s.header.vocab_code,
                    "provenance": s.header.provenance as u8,
                    "lat": s.centroid.lat_e7 as f64 / 1e7,
                    "lon": s.centroid.lon_e7 as f64 / 1e7,
                    "geom_bit": s.geom_bit,
                    "media_count": s.media_count,
                    "has_video": s.has_video,
                    "cover_hash_hex": s.cover_hash.map(|h| h.to_hex()),
                    "dag_parents": s.header.dag_parents.iter().map(|h| h.to_hex()).collect::<Vec<_>>(),
                    "header_cbor_hex": header_cbor_hex,
                }));
            }
            Ok(serde_json::json!({ "points": items }))
        }
        RpcRequest::DecodePointHeavyState { state_hex } => {
            #[derive(Serialize, Deserialize)]
            struct PointHeavyStateWire {
                point: Option<PointImmutable>,
                #[serde(default)]
                revisions: BTreeMap<Hash32, PointRevision>,
                #[serde(default)]
                transcripts: BTreeMap<Hash32, AudioTranscriptRecord>,
            }
            let raw = decode_hex(&state_hex).map_err(|e| e.to_string())?;
            let decoded: PointHeavyStateWire = cbor_decode_strict(&raw)
                .map_err(|e| format!("point-heavy decode failed: {e}"))?;
            let pt_json = if let Some(pt) = decoded.point {
                let pid = pt.header.header_hash();
                let (clat_e7, clon_e7) = geometry_centroid_e7(&pt.geom);
                let geometry_json = match &pt.geom {
                    Geometry::Point(c) => serde_json::json!({
                        "kind": "Point",
                        "coord": { "lat": c.lat_e7 as f64 / 1e7, "lon": c.lon_e7 as f64 / 1e7 },
                    }),
                    Geometry::LineString { vertices, directed, .. } => serde_json::json!({
                        "kind": "LineString",
                        "directed": directed,
                        "vertices": vertices.iter().map(|c| serde_json::json!({
                            "lat": c.lat_e7 as f64 / 1e7,
                            "lon": c.lon_e7 as f64 / 1e7,
                        })).collect::<Vec<_>>(),
                    }),
                    Geometry::Polygon { outer, .. } => serde_json::json!({
                        "kind": "Polygon",
                        "outer": outer.iter().map(|c| serde_json::json!({
                            "lat": c.lat_e7 as f64 / 1e7,
                            "lon": c.lon_e7 as f64 / 1e7,
                        })).collect::<Vec<_>>(),
                    }),
                };
                let media_json: Vec<_> = pt
                    .body
                    .media
                    .iter()
                    .map(|m| {
                        serde_json::json!({
                            "blob_hash_hex": m.blob_hash.to_hex(),
                            "mime_id": m.mime_id,
                            "size_bytes": m.size_bytes,
                            "kind": m.kind as u8,
                            "capture_day_utc": m.exif_public.and_then(|e| e.capture_day_utc),
                            "exif_encrypted_hash_hex": m.exif_encrypted_hash.map(|h| h.to_hex()),
                            "c2pa_sidecar_hash_hex": m.c2pa_sidecar_hash.map(|h| h.to_hex()),
                            "cover_hash_hex": m.cover_hash.map(|h| h.to_hex()),
                            "duration_ms": m.duration_ms,
                        })
                    })
                    .collect();
                let header_cbor_hex = encode_hex(&cbor_encode_canonical(&pt.header)?);
                Some(serde_json::json!({
                    "point_id_hex": pid.to_hex(),
                    "layer_id_hex": pt.header.layer_id.to_hex(),
                    "author_pk_hex": pt.header.author_pk.to_hex(),
                    "created_ts": pt.header.created_ts,
                    "vocab_code": pt.header.vocab_code,
                    "provenance": pt.header.provenance as u8,
                    "lat": clat_e7 as f64 / 1e7,
                    "lon": clon_e7 as f64 / 1e7,
                    "geometry": geometry_json,
                    "body_text": pt.body.body_text,
                    "tags": pt.body.secondary_tags,
                    "dag_parents": pt.header.dag_parents.iter().map(|h| h.to_hex()).collect::<Vec<_>>(),
                    "media": media_json,
                    "header_cbor_hex": header_cbor_hex,
                }))
            } else {
                None
            };
            let mut revs: Vec<_> = decoded
                .revisions
                .into_iter()
                .map(|(rid, r)| {
                    serde_json::json!({
                        "revision_id_hex": rid.to_hex(),
                        "revision_seq": r.revision_seq,
                        "author_pk_hex": r.author_pk.to_hex(),
                        "created_ts": r.created_ts,
                        "new_body_text": r.new_body.as_ref().map(|b| b.body_text.clone()),
                        "new_tags": r.new_body.as_ref().map(|b| b.secondary_tags.clone()),
                    })
                })
                .collect();
            revs.sort_by_key(|v| v["revision_seq"].as_u64().unwrap_or(0));
            let transcripts: Vec<_> = decoded
                .transcripts
                .into_iter()
                .map(|(tid, tr)| {
                    let lang_str = std::str::from_utf8(&tr.lang.0).unwrap_or("en").to_string();
                    serde_json::json!({
                        "transcript_id_hex": tid.to_hex(),
                        "audio_blob_hash_hex": tr.audio_blob_hash.to_hex(),
                        "lang": lang_str,
                        "source": match tr.source {
                            TranscriptSource::Manual => "Manual",
                            TranscriptSource::OnDeviceModel => "OnDeviceModel",
                        },
                        "text": tr.text,
                        "declared_day": tr.declared_day,
                        "author_pk_hex": tr.author_pk.to_hex(),
                    })
                })
                .collect();
            Ok(serde_json::json!({
                "point": pt_json,
                "revisions": revs,
                "transcript_count": transcripts.len(),
                "transcripts": transcripts,
            }))
        }
        RpcRequest::PrepareMediaManifest {
            kind,
            mime_id,
            total_size_bytes,
            chunk_hashes_hex,
            chunk_sizes,
            cover_hash_hex,
            capture_day_utc,
            duration_ms,
            uploader_pk_hex,
            pow_nonce,
        } => {
            let chunk_hashes: Vec<Hash32> = chunk_hashes_hex
                .iter()
                .map(|h| parse_hash32(h))
                .collect::<Result<_, _>>()?;
            let blob_hash = compute_manifest_blob_hash(&chunk_hashes);
            let media_kind = match kind {
                0 => MediaKind::Image,
                1 => MediaKind::Audio,
                2 => MediaKind::Video,
                _ => MediaKind::Document,
            };
            let cover_hash = cover_hash_hex
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(parse_hash32)
                .transpose()?;
            let rec = MediaManifestRecord {
                blob_hash,
                original_hash: blob_hash,
                kind: media_kind,
                mime_id,
                total_size_bytes,
                chunk_hashes,
                chunk_sizes,
                cover_hash,
                exif_public: capture_day_utc.map(|day| SanitizedExif {
                    capture_day_utc: Some(day),
                    orientation: 1,
                    coarse_cell: None,
                }),
                exif_encrypted: None,
                c2pa_sidecar_hash: None,
                duration_ms,
                uploader_pk: parse_pubkey(&uploader_pk_hex)?,
                pow: PowProof {
                    algo: POW_ALGO_BLAKE3,
                    nonce: pow_nonce.unwrap_or(0),
                },
                sig_algo: SIG_ALGO_ED25519,
                sig: Sig64::ZERO,
            };
            Ok(serde_json::json!({
                "blob_hash_hex": blob_hash.to_hex(),
                "min_pow_q8": 12 * 256,
                "pow_challenge_hex": rec.pow_challenge().to_hex(),
                "signing_bytes_hex": encode_hex(&rec.signing_bytes()),
            }))
        }
        RpcRequest::FinalizeMediaManifest {
            media_manifest_wasm_hex,
            kind,
            mime_id,
            total_size_bytes,
            chunk_hashes_hex,
            chunk_sizes,
            cover_hash_hex,
            capture_day_utc,
            duration_ms,
            uploader_pk_hex,
            pow_nonce,
            sig_hex,
        } => {
            const MANIFEST_MIN_POW_Q8: u16 = 12 * 256;
            let chunk_hashes: Vec<Hash32> = chunk_hashes_hex
                .iter()
                .map(|h| parse_hash32(h))
                .collect::<Result<_, _>>()?;
            let blob_hash = compute_manifest_blob_hash(&chunk_hashes);
            let media_kind = match kind {
                0 => MediaKind::Image,
                1 => MediaKind::Audio,
                2 => MediaKind::Video,
                _ => MediaKind::Document,
            };
            let cover_hash = cover_hash_hex
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(parse_hash32)
                .transpose()?;
            let rec = MediaManifestRecord {
                blob_hash,
                original_hash: blob_hash,
                kind: media_kind,
                mime_id,
                total_size_bytes,
                chunk_hashes,
                chunk_sizes,
                cover_hash,
                exif_public: capture_day_utc.map(|day| SanitizedExif {
                    capture_day_utc: Some(day),
                    orientation: 1,
                    coarse_cell: None,
                }),
                exif_encrypted: None,
                c2pa_sidecar_hash: None,
                duration_ms,
                uploader_pk: parse_pubkey(&uploader_pk_hex)?,
                pow: PowProof {
                    algo: POW_ALGO_BLAKE3,
                    nonce: pow_nonce,
                },
                sig_algo: SIG_ALGO_ED25519,
                sig: parse_sig64(&sig_hex)?,
            };
            rec.verify_self(&blob_hash, MANIFEST_MIN_POW_Q8)
                .map_err(|e| e.to_string())?;

            #[derive(Serialize)]
            struct MediaManifestParamsWire {
                expected_blob_hash: Hash32,
                min_pow_q8: u16,
            }
            #[derive(Serialize)]
            struct MediaManifestStateWire {
                manifest: Option<MediaManifestRecord>,
            }
            let params_cbor = cbor_encode_canonical(&MediaManifestParamsWire {
                expected_blob_hash: blob_hash,
                min_pow_q8: MANIFEST_MIN_POW_Q8,
            })?;
            let state_cbor = cbor_encode_canonical(&MediaManifestStateWire {
                manifest: Some(rec),
            })?;
            let mm_wasm = decode_hex(&media_manifest_wasm_hex).map_err(|e| e.to_string())?;
            let mm_code = ContractCode::from(mm_wasm);
            let mm_key = ContractKey::from_params_and_code(
                Parameters::from(params_cbor.clone()),
                &mm_code,
            );
            let mm_key_bincode = bincode::serialize(&mm_key).map_err(|e| e.to_string())?;
            Ok(serde_json::json!({
                "blob_hash_hex": blob_hash.to_hex(),
                "params_hex": encode_hex(&params_cbor),
                "state_hex": encode_hex(&state_cbor),
                "contract_id": mm_key.id().to_string(),
                "contract_key_hex": encode_hex(&mm_key_bincode),
            }))
        }
        RpcRequest::DeriveMediaManifestContract {
            media_manifest_wasm_hex,
            code_hash_hex,
            blob_hash_hex,
        } => {
            #[derive(Serialize)]
            struct MediaManifestParamsWire {
                expected_blob_hash: Hash32,
                min_pow_q8: u16,
            }
            let params_cbor = cbor_encode_canonical(&MediaManifestParamsWire {
                expected_blob_hash: parse_hash32(&blob_hash_hex)?,
                min_pow_q8: 12 * 256,
            })?;
            let (cid, key_hex) = derive_from_wasm_or_code_hash(
                code_hash_hex.as_deref(),
                &media_manifest_wasm_hex,
                &params_cbor,
            )?;
            Ok(serde_json::json!({
                "contract_id": cid,
                "contract_key_hex": key_hex,
            }))
        }
        RpcRequest::DecodeMediaManifestState { state_hex } => {
            #[derive(Serialize, Deserialize)]
            struct MediaManifestStateWire {
                manifest: Option<MediaManifestRecord>,
            }
            let raw = decode_hex(&state_hex).map_err(|e| e.to_string())?;
            let decoded: MediaManifestStateWire = cbor_decode_strict(&raw)
                .map_err(|e| format!("media-manifest decode failed: {e}"))?;
            let Some(m) = decoded.manifest else {
                return Err("empty MediaManifestState".into());
            };
            Ok(serde_json::json!({
                "blob_hash_hex": m.blob_hash.to_hex(),
                "kind": m.kind as u8,
                "mime_id": m.mime_id,
                "total_size_bytes": m.total_size_bytes,
                "chunk_hashes_hex": m.chunk_hashes.iter().map(|h| h.to_hex()).collect::<Vec<_>>(),
                "chunk_sizes": m.chunk_sizes,
                "cover_hash_hex": m.cover_hash.map(|h| h.to_hex()),
                "duration_ms": m.duration_ms,
                "uploader_pk_hex": m.uploader_pk.to_hex(),
            }))
        }
        RpcRequest::PreparePointRevision {
            layer_id_hex,
            target_point_id_hex,
            revision_seq,
            author_pk_hex,
            created_ts,
            vocab_id_hex,
            new_body_text,
            secondary_tags,
            pow_nonce,
        } => {
            let rev = PointRevision {
                layer_id: parse_hash32(&layer_id_hex)?,
                target_point_id: parse_hash32(&target_point_id_hex)?,
                revision_seq,
                author_pk: parse_pubkey(&author_pk_hex)?,
                co_mod_cert: None,
                created_ts,
                vocab_id: parse_hash32(&vocab_id_hex)?,
                new_state_code: 0,
                new_geom: None,
                new_body: Some(PointBody {
                    body_text: new_body_text,
                    secondary_tags,
                    media: Vec::new(),
                    entity_refs: Vec::new(),
                }),
                pow: PowProof {
                    algo: POW_ALGO_BLAKE3,
                    nonce: pow_nonce.unwrap_or(0),
                },
                sig_algo: SIG_ALGO_ED25519,
                author_sig: Sig64::ZERO,
            };
            Ok(serde_json::json!({
                "pow_challenge_hex": rev.pow_challenge().to_hex(),
                "signing_bytes_hex": encode_hex(&rev.signing_bytes()),
            }))
        }
        RpcRequest::FinalizePointRevision {
            existing_state_hex,
            layer_id_hex,
            target_point_id_hex,
            layer_owner_pk_hex,
            revision_seq,
            author_pk_hex,
            created_ts,
            vocab_id_hex,
            new_body_text,
            secondary_tags,
            floor_q8,
            pow_nonce,
            sig_hex,
        } => {
            #[derive(Serialize, Deserialize)]
            struct PointHeavyStateFullWire {
                point: Option<PointImmutable>,
                #[serde(default)]
                revisions: BTreeMap<Hash32, PointRevision>,
                #[serde(default)]
                transcripts: BTreeMap<Hash32, AudioTranscriptRecord>,
            }
            let raw_existing = decode_hex(&existing_state_hex).map_err(|e| e.to_string())?;
            let full_state: PointHeavyStateFullWire = cbor_decode_strict(&raw_existing)
                .map_err(|e| format!("invalid existing PointHeavyState CBOR: {e}"))?;
            let Some(ref target_pt) = full_state.point else {
                return Err("existing PointHeavyState has no base point".into());
            };
            let rev = PointRevision {
                layer_id: parse_hash32(&layer_id_hex)?,
                target_point_id: parse_hash32(&target_point_id_hex)?,
                revision_seq,
                author_pk: parse_pubkey(&author_pk_hex)?,
                co_mod_cert: None,
                created_ts,
                vocab_id: parse_hash32(&vocab_id_hex)?,
                new_state_code: 0,
                new_geom: None,
                new_body: Some(PointBody {
                    body_text: new_body_text,
                    secondary_tags,
                    media: Vec::new(),
                    entity_refs: Vec::new(),
                }),
                pow: PowProof {
                    algo: POW_ALGO_BLAKE3,
                    nonce: pow_nonce,
                },
                sig_algo: SIG_ALGO_ED25519,
                author_sig: parse_sig64(&sig_hex)?,
            };
            let mut owner_set = BTreeSet::new();
            owner_set.insert(parse_pubkey(&layer_owner_pk_hex)?);
            rev.verify_against(&target_pt.header, &owner_set, floor_q8)
                .map_err(|e| e.to_string())?;
            let rev_id = rev.revision_id();
            // Emit a minimal 1-revision delta so updates never hit the 32-revision cap before merge_in_place prunes.
            let mut delta_revs = BTreeMap::new();
            delta_revs.insert(rev_id, rev);
            let delta_state = PointHeavyStateFullWire {
                point: Some(target_pt.clone()),
                revisions: delta_revs,
                transcripts: BTreeMap::new(),
            };
            let state_cbor = cbor_encode_canonical(&delta_state)?;
            Ok(serde_json::json!({
                "revision_id_hex": rev_id.to_hex(),
                "state_delta_hex": encode_hex(&state_cbor),
            }))
        }
        RpcRequest::PrepareAudioTranscript {
            layer_id_hex,
            point_id_hex,
            audio_blob_hash_hex,
            lang,
            text,
            declared_day,
            author_pk_hex,
            pow_nonce,
        } => {
            let lb = lang.trim().to_ascii_lowercase();
            let lang_bytes = lb.as_bytes();
            if lang_bytes.len() != 2 || !lang_bytes.iter().all(|b| b.is_ascii_lowercase()) {
                return Err("lang must be a 2-letter ASCII ISO-639-1 code (e.g. en, it, fr)".into());
            }
            let tr = AudioTranscriptRecord {
                layer_id: parse_hash32(&layer_id_hex)?,
                point_id: parse_hash32(&point_id_hex)?,
                audio_blob_hash: parse_hash32(&audio_blob_hash_hex)?,
                lang: LangCode([lang_bytes[0], lang_bytes[1]]),
                source: TranscriptSource::Manual,
                model_manifest_hash: None,
                text,
                declared_day,
                author_pk: parse_pubkey(&author_pk_hex)?,
                pow: PowProof {
                    algo: POW_ALGO_BLAKE3,
                    nonce: pow_nonce.unwrap_or(0),
                },
                sig_algo: SIG_ALGO_ED25519,
                sig: Sig64::ZERO,
            };
            Ok(serde_json::json!({
                "min_pow_q8": 12 * 256,
                "pow_challenge_hex": tr.pow_challenge().to_hex(),
                "signing_bytes_hex": encode_hex(&tr.signing_bytes()),
            }))
        }
        RpcRequest::FinalizeAudioTranscript {
            existing_state_hex,
            layer_id_hex,
            point_id_hex,
            audio_blob_hash_hex,
            lang,
            text,
            declared_day,
            author_pk_hex,
            pow_nonce,
            sig_hex,
        } => {
            const TRANSCRIPT_MIN_POW_Q8: u16 = 12 * 256;
            #[derive(Serialize, Deserialize)]
            struct PointHeavyStateFullWire {
                point: Option<PointImmutable>,
                #[serde(default)]
                revisions: BTreeMap<Hash32, PointRevision>,
                #[serde(default)]
                transcripts: BTreeMap<Hash32, AudioTranscriptRecord>,
            }
            let raw_existing = decode_hex(&existing_state_hex).map_err(|e| e.to_string())?;
            let full_state: PointHeavyStateFullWire = cbor_decode_strict(&raw_existing)
                .map_err(|e| format!("invalid existing PointHeavyState CBOR: {e}"))?;
            let Some(ref target_pt) = full_state.point else {
                return Err("existing PointHeavyState has no base point".into());
            };
            let lid = parse_hash32(&layer_id_hex)?;
            let pid = parse_hash32(&point_id_hex)?;
            let audio_hash = parse_hash32(&audio_blob_hash_hex)?;
            if !target_pt
                .body
                .media
                .iter()
                .any(|m| m.kind == MediaKind::Audio && m.blob_hash == audio_hash)
            {
                return Err("audio_blob_hash does not match any Audio attachment on this Heavy point".into());
            }
            let lb = lang.trim().to_ascii_lowercase();
            let lang_bytes = lb.as_bytes();
            if lang_bytes.len() != 2 || !lang_bytes.iter().all(|b| b.is_ascii_lowercase()) {
                return Err("lang must be a 2-letter ASCII ISO-639-1 code (e.g. en, it, fr)".into());
            }
            let tr = AudioTranscriptRecord {
                layer_id: lid,
                point_id: pid,
                audio_blob_hash: audio_hash,
                lang: LangCode([lang_bytes[0], lang_bytes[1]]),
                source: TranscriptSource::Manual,
                model_manifest_hash: None,
                text,
                declared_day,
                author_pk: parse_pubkey(&author_pk_hex)?,
                pow: PowProof {
                    algo: POW_ALGO_BLAKE3,
                    nonce: pow_nonce,
                },
                sig_algo: SIG_ALGO_ED25519,
                sig: parse_sig64(&sig_hex)?,
            };
            tr.verify_self(&lid, &pid, TRANSCRIPT_MIN_POW_Q8)
                .map_err(|e| e.to_string())?;
            let tid = tr.transcript_id();
            // Emit a minimal 1-transcript delta so updates never hit the 16-transcript cap before merge_in_place prunes.
            let mut delta_tr = BTreeMap::new();
            delta_tr.insert(tid, tr);
            let delta_state = PointHeavyStateFullWire {
                point: Some(target_pt.clone()),
                revisions: BTreeMap::new(),
                transcripts: delta_tr,
            };
            let state_cbor = cbor_encode_canonical(&delta_state)?;
            Ok(serde_json::json!({
                "transcript_id_hex": tid.to_hex(),
                "state_delta_hex": encode_hex(&state_cbor),
            }))
        }
    }
}

#[derive(Serialize)]
struct JoinParamsWire {
    curator_pk: PubKey,
    title_hash: Hash32,
    mode: JoinMode,
    min_proposal_pow_q8: u16,
    min_genesis_pow_q8: u16,
    q_notice_min: u32,
    max_members: u32,
    max_fork_notices: u32,
}

fn canonical_fork_join_params(parent_layer_id: Hash32) -> (JoinParamsWire, Hash32) {
    let curator_pk = PubKey(blake3::derive_key(
        "geolattice:fork-join-curator:v1",
        parent_layer_id.as_bytes(),
    ));
    let title_hash = Hash32(blake3::derive_key(
        "geolattice:fork-join-title:v1",
        parent_layer_id.as_bytes(),
    ));
    let mode = JoinMode::OpenWithPow;
    let mut w = CanonicalWriter::with_domain(b"geolattice:join-id:v1");
    w.write_fixed(curator_pk.as_bytes());
    w.write_fixed(title_hash.as_bytes());
    w.write_u8(mode as u8);
    let join_id = w.hash_blake3();
    let params = JoinParamsWire {
        curator_pk,
        title_hash,
        mode,
        min_proposal_pow_q8: 12 * 256,
        min_genesis_pow_q8: 18 * 256,
        q_notice_min: 16,
        max_members: 1_024,
        max_fork_notices: 256,
    };
    (params, join_id)
}

fn parse_signal_kind(s: &str) -> Result<SignalKind, String> {
    match s {
        "Countersign" => Ok(SignalKind::Countersign),
        "Dispute" => Ok(SignalKind::Dispute),
        "Report" => Ok(SignalKind::Report),
        "VoteUp" => Ok(SignalKind::VoteUp),
        "VoteDown" => Ok(SignalKind::VoteDown),
        "AbandonAck" => Ok(SignalKind::AbandonAck),
        "ForkMigrationAck" => Ok(SignalKind::ForkMigrationAck),
        _ => Err(format!("unsupported signal kind: {s}")),
    }
}

fn encode_signal_params(layer_id: Hash32) -> Result<Vec<u8>, String> {
    #[derive(Serialize)]
    struct SignalParamsWire {
        layer_id: Hash32,
        signal_pow_q8: u16,
        report_pow_q8: u16,
        max_signals: u32,
    }
    cbor_encode_canonical(&SignalParamsWire {
        layer_id,
        signal_pow_q8: 12 * 256,
        report_pow_q8: 14 * 256,
        max_signals: 4_096,
    })
}

fn derive_contract_id_and_key(wasm: &[u8], params_cbor: &[u8]) -> Result<(String, String), String> {
    let container = ContractContainer::Wasm(ContractWasmAPIVersion::V1(WrappedContract::new(
        ContractCode::from(wasm.to_vec()).into(),
        Parameters::from(params_cbor.to_vec()),
    )));
    let key = container.key();
    let key_bincode = bincode::serialize(&key).map_err(|e| e.to_string())?;
    Ok((key.id().to_string(), encode_hex(&key_bincode)))
}

fn derive_contract_id_and_key_from_code_hash(
    code_hash: [u8; 32],
    params: &[u8],
) -> Result<(String, String), String> {
    let ch = CodeHash::new(code_hash);
    let key = ContractKey::from_params(ch.encode(), Parameters::from(params.to_vec()))
        .map_err(|e| format!("from_params failed: {e}"))?;
    let key_bincode = bincode::serialize(&key).map_err(|e| e.to_string())?;
    Ok((key.id().to_string(), encode_hex(&key_bincode)))
}

fn derive_from_wasm_or_code_hash(
    code_hash_hex: Option<&str>,
    wasm_hex: &str,
    params_cbor: &[u8],
) -> Result<(String, String), String> {
    if let Some(ch_hex) = code_hash_hex.filter(|s| !s.is_empty()) {
        let ch = parse_hash32(ch_hex)?;
        return derive_contract_id_and_key_from_code_hash(ch.0, params_cbor);
    }
    let wasm = decode_hex(wasm_hex).map_err(|e| e.to_string())?;
    derive_contract_id_and_key(&wasm, params_cbor)
}

fn resolve_optional_code_hash(
    code_hash_hex: Option<&str>,
    wasm_hex: Option<&str>,
) -> Result<Option<[u8; 32]>, String> {
    if let Some(ch_hex) = code_hash_hex.filter(|s| !s.is_empty()) {
        return Ok(Some(parse_hash32(ch_hex)?.0));
    }
    if let Some(wh) = wasm_hex.filter(|s| !s.is_empty()) {
        let wasm = decode_hex(wh).map_err(|e| e.to_string())?;
        return Ok(Some(*blake3::hash(&wasm).as_bytes()));
    }
    Ok(None)
}

fn parse_optional_succession_map(
    snapshot_cbor_hex: Option<&str>,
) -> Result<BTreeMap<Hash32, SuccessionSnapshot>, String> {
    let mut map = BTreeMap::new();
    if let Some(hex_str) = snapshot_cbor_hex.filter(|s| !s.is_empty()) {
        let raw = decode_hex(hex_str).map_err(|e| e.to_string())?;
        let snap: SuccessionSnapshot = cbor_decode_strict(&raw)
            .map_err(|e| format!("invalid succession_snapshot_cbor_hex: {e}"))?;
        map.insert(snap.claim_id(), snap);
    }
    Ok(map)
}

/// Frozen `freenet-migrate` pointer contract code hash (never moves).
const FREENET_POINTER_CODE_HASH_B58: &str = "8wnAPaSRY1oYZCz723fdwK6BgzL6q8ozP3buVovXnt6v";
const FREENET_BITCOIN_TIP_APP_ID: &[u8] = b"freenet-bitcoin.tip";
const FREENET_POINTER_SIG_DOMAIN: &[u8] = b"freenet-pointer/state-v1";
const FREENET_BITCOIN_TIP_DOMAIN: &[u8] = b"freenet-bitcoin/tip/v1\0";

fn decode_bs58_32(input: &str) -> Result<[u8; 32], String> {
    const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut bytes = vec![0u8; 32];
    for ch in input.bytes() {
        let val = ALPHABET
            .iter()
            .position(|&b| b == ch)
            .ok_or_else(|| format!("invalid base58 char: {}", ch as char))? as u32;
        let mut carry = val;
        for slot in bytes.iter_mut().rev() {
            carry += (*slot as u32) * 58;
            *slot = (carry & 0xff) as u8;
            carry >>= 8;
        }
        if carry != 0 {
            return Err("base58 value overflows 32 bytes".to_string());
        }
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn build_freenet_bitcoin_pointer_params(bridge_vk: &[u8; 32]) -> Vec<u8> {
    let mut params = Vec::with_capacity(32 + FREENET_BITCOIN_TIP_APP_ID.len());
    params.extend_from_slice(bridge_vk);
    params.extend_from_slice(FREENET_BITCOIN_TIP_APP_ID);
    params
}

fn verify_freenet_pointer_record(state: &[u8], bridge_vk: &[u8; 32]) -> Result<(u32, [u8; 32]), String> {
    if state.len() != 100 {
        return Err(format!("pointer state must be 100 bytes, got {}", state.len()));
    }
    let version = u32::from_be_bytes([state[0], state[1], state[2], state[3]]);
    let mut code_hash = [0u8; 32];
    code_hash.copy_from_slice(&state[4..36]);
    if code_hash == [0u8; 32] {
        return Err("pointer withdrawn (zero code_hash)".to_string());
    }
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&state[36..100]);
    let params = build_freenet_bitcoin_pointer_params(bridge_vk);
    let mut msg = Vec::with_capacity(FREENET_POINTER_SIG_DOMAIN.len() + params.len() + 36);
    msg.extend_from_slice(FREENET_POINTER_SIG_DOMAIN);
    msg.extend_from_slice(&params);
    msg.extend_from_slice(&state[0..36]);
    verify_signature(SIG_ALGO_ED25519, &PubKey(*bridge_vk), &msg, &Sig64(sig_arr))
        .map_err(|_| "invalid freenet-pointer Ed25519 signature".to_string())?;
    Ok((version, code_hash))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum FreenetBtcNetworkWire {
    Bitcoin,
    Testnet4,
    Signet,
    Regtest,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct BtcBytes32Wire([u8; 32]);

impl Serialize for BtcBytes32Wire {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(&self.0)
    }
}

impl<'de> Deserialize<'de> for BtcBytes32Wire {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = [u8; 32];
            fn expecting(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
                f.write_str("32 bytes")
            }
            fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<[u8; 32], E> {
                <[u8; 32]>::try_from(v).map_err(|_| E::invalid_length(v.len(), &"32 bytes"))
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<[u8; 32], A::Error> {
                let mut out = [0u8; 32];
                for (i, slot) in out.iter_mut().enumerate() {
                    *slot = seq
                        .next_element::<u8>()?
                        .ok_or_else(|| serde::de::Error::invalid_length(i, &"32 bytes"))?;
                }
                Ok(out)
            }
        }
        d.deserialize_bytes(V).map(Self)
    }
}

fn parse_btc_network(net: &str) -> FreenetBtcNetworkWire {
    match net.to_ascii_lowercase().as_str() {
        "signet" => FreenetBtcNetworkWire::Signet,
        "testnet4" | "testnet" => FreenetBtcNetworkWire::Testnet4,
        "regtest" => FreenetBtcNetworkWire::Regtest,
        _ => FreenetBtcNetworkWire::Bitcoin,
    }
}

fn encode_bitcoin_tip_params(bridge_vk: &[u8; 32], network: &str) -> Result<Vec<u8>, String> {
    #[derive(Serialize)]
    struct BitcoinTipParamsWire {
        network: FreenetBtcNetworkWire,
        trusted_bridges: Vec<BtcBytes32Wire>,
    }
    let p = BitcoinTipParamsWire {
        network: parse_btc_network(network),
        trusted_bridges: vec![BtcBytes32Wire(*bridge_vk)],
    };
    let mut buf = Vec::new();
    ciborium::ser::into_writer(&p, &mut buf).map_err(|e| format!("cbor encode failed: {e}"))?;
    Ok(buf)
}

fn decode_verified_bitcoin_tip_state(
    raw: &[u8],
    bridge_vk: &[u8; 32],
    network: &str,
) -> Result<serde_json::Value, String> {
    #[derive(Deserialize)]
    struct BlockAnchorWire {
        height: u32,
        hash: BtcBytes32Wire,
    }
    #[derive(Deserialize)]
    struct TipEntryBodyWire {
        network: FreenetBtcNetworkWire,
        anchor: BlockAnchorWire,
        #[allow(dead_code)]
        prev_hash: BtcBytes32Wire,
        block_time: u32,
        #[allow(dead_code)]
        tx_count: u32,
        #[allow(dead_code)]
        median_time: u32,
    }
    #[derive(Deserialize)]
    struct SignedTipEntryWire {
        body_cbor: Vec<u8>,
        bridge: BtcBytes32Wire,
        signature: Vec<u8>,
    }
    #[derive(Deserialize)]
    struct BlockSummariesWire {
        blocks: BTreeMap<u32, SignedTipEntryWire>,
    }
    #[derive(Deserialize)]
    struct BitcoinTipStateWire {
        blocks: BlockSummariesWire,
    }
    let expected_net = parse_btc_network(network);
    let state: BitcoinTipStateWire =
        ciborium::de::from_reader(raw).map_err(|e| format!("tip state cbor decode failed: {e}"))?;
    let mut verified: Vec<(u32, [u8; 8], u32)> = Vec::new();
    for (height_key, entry) in &state.blocks.blocks {
        if &entry.bridge.0 != bridge_vk {
            continue;
        }
        let Ok(sig_arr) = <[u8; 64]>::try_from(entry.signature.as_slice()) else {
            continue;
        };
        let mut msg = Vec::with_capacity(FREENET_BITCOIN_TIP_DOMAIN.len() + entry.body_cbor.len());
        msg.extend_from_slice(FREENET_BITCOIN_TIP_DOMAIN);
        msg.extend_from_slice(&entry.body_cbor);
        if verify_signature(SIG_ALGO_ED25519, &PubKey(*bridge_vk), &msg, &Sig64(sig_arr)).is_err() {
            continue;
        }
        let Ok(body) = ciborium::de::from_reader::<TipEntryBodyWire, _>(entry.body_cbor.as_slice()) else {
            continue;
        };
        if body.network != expected_net || body.anchor.height != *height_key {
            continue;
        }
        let mut prefix = [0u8; 8];
        prefix.copy_from_slice(&body.anchor.hash.0[..8]);
        if prefix == [0u8; 8] {
            continue;
        }
        verified.push((body.anchor.height, prefix, body.block_time));
    }
    verified.sort_by_key(|(h, _, _)| *h);
    let tip_height = verified.last().map(|(h, _, _)| *h);
    // Select `tip - 2` (2 confirmations deep) for reorg-safe anti-premining anchor
    let anchor = if verified.len() >= 3 {
        Some(verified[verified.len() - 3])
    } else {
        verified.last().copied()
    };
    let blocks_json: Vec<_> = verified
        .iter()
        .map(|(h, p, t)| {
            serde_json::json!({
                "height": h,
                "hash_prefix_hex": encode_hex(p),
                "block_time": t,
            })
        })
        .collect();
    Ok(serde_json::json!({
        "tip_height": tip_height,
        "anchor": anchor.map(|(h, p, t)| serde_json::json!({
            "height": h,
            "hash_prefix_hex": encode_hex(&p),
            "block_time": t,
        })),
        "verified_blocks": blocks_json,
    }))
}

fn encode_shard_manifest_params(layer_id: Hash32) -> Result<Vec<u8>, String> {
    #[derive(Serialize)]
    struct ShardManifestParamsWire {
        layer_id: Hash32,
        shard_key: u64,
        min_pow_q8: u16,
        k_verify: u32,
    }
    cbor_encode_canonical(&ShardManifestParamsWire {
        layer_id,
        shard_key: 0,
        min_pow_q8: 16 * 256,
        k_verify: 3,
    })
}

fn ldi_tier_floor_q8(tier: LdiTier) -> u16 {
    match tier {
        LdiTier::Global => 23 * 256,
        LdiTier::Res0 => 21 * 256 + 128,
        LdiTier::Res1 => 20 * 256,
        LdiTier::Res2 => 18 * 256,
    }
}

fn encode_ldi_announce_params(
    tier: LdiTier,
    cell: u64,
    epoch: u32,
    min_announce_pow_q8: u16,
) -> Result<Vec<u8>, String> {
    #[derive(Serialize)]
    struct LdiAnnounceParamsWire {
        tier: LdiTier,
        cell: u64,
        epoch: u32,
        shard_id: u8,
        shard_count: u8,
        min_announce_pow_q8: u16,
        min_update_pow_q8: u16,
        min_counter_claim_pow_q8: u16,
        q_succession_min: u32,
        q_fork_min: u32,
        max_entries: u32,
        max_counter_claims: u32,
    }
    cbor_encode_canonical(&LdiAnnounceParamsWire {
        tier,
        cell,
        epoch,
        shard_id: 0,
        shard_count: 1,
        min_announce_pow_q8,
        min_update_pow_q8: 12 * 256,
        min_counter_claim_pow_q8: 14 * 256,
        q_succession_min: 32,
        q_fork_min: 32,
        max_entries: 1024,
        max_counter_claims: 1024,
    })
}

fn decode_geo_cell_center(cell: u64, tier: LdiTier) -> (f64, f64) {
    if tier == LdiTier::Global || cell == 0 {
        return (20.0, 0.0);
    }
    let step_e7: i64 = match tier {
        LdiTier::Global => 1,
        LdiTier::Res0 => 100_000_000,
        LdiTier::Res1 => 20_000_000,
        LdiTier::Res2 => 5_000_000,
    };
    let lat_bin = ((cell >> 26) & 0x03ff_ffff) as i64;
    let lon_bin = (cell & 0x03ff_ffff) as i64;
    let lat = ((lat_bin * step_e7 + step_e7 / 2) - 900_000_000) as f64 / 1e7;
    let lon = ((lon_bin * step_e7 + step_e7 / 2) - 1_800_000_000) as f64 / 1e7;
    (lat.clamp(-85.0, 85.0), lon.clamp(-180.0, 180.0))
}

/// Pure-Rust JPEG EXIF APP1 parser extracting `DateTimeOriginal` (0x9003) / `DateTimeDigitized` (0x9004) / `DateTime` (0x0132).
fn extract_jpeg_exif_datetime_original(bytes: &[u8]) -> Option<(u32, String)> {
    if bytes.len() < 12 || bytes[0] != 0xFF || bytes[1] != 0xD8 {
        return None;
    }
    let mut pos = 2usize;
    while pos + 4 <= bytes.len() {
        if bytes[pos] != 0xFF {
            break;
        }
        let marker = bytes[pos + 1];
        if marker == 0xDA || marker == 0xD9 {
            break; // SOS or EOI
        }
        let seg_len = u16::from_be_bytes([bytes[pos + 2], bytes[pos + 3]]) as usize;
        if seg_len < 2 || pos + 2 + seg_len > bytes.len() {
            break;
        }
        if marker == 0xE1 && seg_len >= 16 && &bytes[pos + 4..pos + 10] == b"Exif\0\0" {
            let tiff = &bytes[pos + 10..pos + 2 + seg_len];
            if let Some(dt) = parse_tiff_exif_datetime(tiff) {
                if let Some(day) = parse_exif_date_to_utc_day(&dt) {
                    return Some((day, dt));
                }
            }
        }
        pos += 2 + seg_len;
    }
    None
}

fn parse_tiff_exif_datetime(tiff: &[u8]) -> Option<String> {
    if tiff.len() < 8 {
        return None;
    }
    let le = match &tiff[0..2] {
        b"II" => true,
        b"MM" => false,
        _ => return None,
    };
    let read_u16 = |off: usize| -> Option<u16> {
        let end = off.checked_add(2)?;
        let s = tiff.get(off..end)?;
        Some(if le {
            u16::from_le_bytes([s[0], s[1]])
        } else {
            u16::from_be_bytes([s[0], s[1]])
        })
    };
    let read_u32 = |off: usize| -> Option<u32> {
        let end = off.checked_add(4)?;
        let s = tiff.get(off..end)?;
        Some(if le {
            u32::from_le_bytes([s[0], s[1], s[2], s[3]])
        } else {
            u32::from_be_bytes([s[0], s[1], s[2], s[3]])
        })
    };
    if read_u16(2)? != 42 {
        return None;
    }
    let ifd0_off = read_u32(4)? as usize;
    let read_ifd_ascii = |ifd_off: usize, target_tag: u16| -> Option<String> {
        let count = read_u16(ifd_off)? as usize;
        for i in 0..count {
            let ent = ifd_off.checked_add(2)?.checked_add(i.checked_mul(12)?)?;
            if ent.checked_add(12).map_or(true, |e| e > tiff.len()) {
                break;
            }
            let tag = read_u16(ent)?;
            let typ = read_u16(ent.checked_add(2)?)?;
            let len = read_u32(ent.checked_add(4)?)? as usize;
            if tag == target_tag && typ == 2 && len >= 10 {
                let data_off = if len <= 4 {
                    ent.checked_add(8)?
                } else {
                    read_u32(ent.checked_add(8)?)? as usize
                };
                let data_end = data_off.checked_add(len)?;
                let slice = tiff.get(data_off..data_end)?;
                let trimmed = slice.split(|&b| b == 0).next().unwrap_or(slice);
                return std::str::from_utf8(trimmed).ok().map(|s| s.trim().to_string());
            }
        }
        None
    };
    // Find ExifIFD pointer (tag 0x8769) in IFD0
    let count0 = read_u16(ifd0_off)? as usize;
    let mut exif_ifd_off: Option<usize> = None;
    for i in 0..count0 {
        let ent = ifd0_off.checked_add(2)?.checked_add(i.checked_mul(12)?)?;
        if ent.checked_add(12).map_or(true, |e| e > tiff.len()) {
            break;
        }
        if read_u16(ent)? == 0x8769 {
            exif_ifd_off = Some(read_u32(ent.checked_add(8)?)? as usize);
            break;
        }
    }
    if let Some(ex_off) = exif_ifd_off {
        if let Some(dt) = read_ifd_ascii(ex_off, 0x9003) {
            return Some(dt);
        }
        if let Some(dt) = read_ifd_ascii(ex_off, 0x9004) {
            return Some(dt);
        }
    }
    read_ifd_ascii(ifd0_off, 0x0132)
}

/// Convert `"YYYY:MM:DD..."` to UTC days since 1970-01-01 (Howard Hinnant's exact civil-to-days algorithm).
fn parse_exif_date_to_utc_day(s: &str) -> Option<u32> {
    let b = s.as_bytes();
    if b.len() < 10 || b[4] != b':' || b[7] != b':' {
        return None;
    }
    let y: i64 = std::str::from_utf8(&b[0..4]).ok()?.parse().ok()?;
    let m: i64 = std::str::from_utf8(&b[5..7]).ok()?.parse().ok()?;
    let d: i64 = std::str::from_utf8(&b[8..10]).ok()?.parse().ok()?;
    if !(1970..=2200).contains(&y) || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    let y_adj = y - if m <= 2 { 1 } else { 0 };
    let era = if y_adj >= 0 { y_adj } else { y_adj - 399 } / 400;
    let yoe = (y_adj - era * 400) as u64;
    let mp = (m + if m > 2 { -3 } else { 9 }) as u64;
    let doy = (153 * mp + 2) / 5 + (d as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + (doe as i64) - 719468;
    u32::try_from(days).ok()
}

mod opt_byte_vec_wire {
    use serde::{Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
        match v {
            None => s.serialize_none(),
            Some(b) => s.serialize_some(&ByteSlice(b)),
        }
    }

    struct ByteSlice<'a>(&'a [u8]);
    impl serde::Serialize for ByteSlice<'_> {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.serialize_bytes(self.0)
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<u8>>, D::Error> {
        struct OptVisitor;
        impl<'de> serde::de::Visitor<'de> for OptVisitor {
            type Value = Option<Vec<u8>>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "optional byte string")
            }
            fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(None)
            }
            fn visit_some<De: Deserializer<'de>>(
                self,
                deserializer: De,
            ) -> Result<Self::Value, De::Error> {
                struct BytesVisitor;
                impl<'de> serde::de::Visitor<'de> for BytesVisitor {
                    type Value = Vec<u8>;
                    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                        write!(f, "byte string")
                    }
                    fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                        Ok(v.to_vec())
                    }
                    fn visit_byte_buf<E: serde::de::Error>(
                        self,
                        v: Vec<u8>,
                    ) -> Result<Self::Value, E> {
                        Ok(v)
                    }
                }
                deserializer.deserialize_byte_buf(BytesVisitor).map(Some)
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(None)
            }
        }
        d.deserialize_option(OptVisitor)
    }
}

// ============================================================================
// Raw C-ABI exports for zero-`wasm-bindgen` browser instantiation
// ============================================================================

#[no_mangle]
pub extern "C" fn gl_alloc(len: usize) -> *mut u8 {
    if len == 0 {
        return std::ptr::null_mut();
    }
    let boxed: Box<[u8]> = vec![0u8; len].into_boxed_slice();
    Box::into_raw(boxed) as *mut u8
}

/// # Safety
/// Must only be called with a pointer and exact byte length returned by `gl_alloc` or `gl_rpc`.
#[no_mangle]
pub unsafe extern "C" fn gl_dealloc(ptr: *mut u8, len: usize) {
    if !ptr.is_null() && len > 0 {
        let raw_slice = std::ptr::slice_from_raw_parts_mut(ptr, len);
        drop(Box::from_raw(raw_slice));
    }
}

/// Execute a UTF-8 JSON RPC request in WASM memory and return `(out_ptr << 32) | out_len`.
///
/// # Safety
/// `ptr..ptr+len` must be valid UTF-8 bytes allocated with `gl_alloc`.
#[no_mangle]
pub unsafe extern "C" fn gl_rpc(ptr: *const u8, len: usize) -> u64 {
    let slice = if ptr.is_null() || len == 0 {
        &[]
    } else {
        std::slice::from_raw_parts(ptr, len)
    };
    let req_str = match std::str::from_utf8(slice) {
        Ok(s) => s,
        Err(_) => r#"{"op":"invalid"}"#,
    };
    let boxed: Box<[u8]> = dispatch_rpc_str(req_str).into_bytes().into_boxed_slice();
    let out_len = boxed.len() as u64;
    let out_ptr = Box::into_raw(boxed) as *mut u8 as u64;
    (out_ptr << 32) | out_len
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rpc_smoke_ranking_pow_pq_and_signed_point() {
        let r1 = dispatch_rpc_str(r#"{"op":"layer_target_q8","area_km2_e2":51000000000,"tier":0}"#);
        assert!(r1.contains(r#""target_q8":5888"#), "{r1}");

        let r2 = dispatch_rpc_str(
            r#"{"op":"pq_self_test","plaintext":"EXIF:41.90,12.49","seed_hex":"1111111111111111111111111111111111111111111111111111111111111111","entropy_hex":"2222222222222222222222222222222222222222222222222222222222222222"}"#,
        );
        assert!(r2.contains(r#""roundtrip_ok":true"#), "{r2}");
        assert!(r2.contains(r#""mlkem768_ct_bytes":1088"#), "{r2}");

        let r3 = dispatch_rpc_str(
            r#"{"op":"create_signed_point_cbor","layer_id_hex":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","vocab_id_hex":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","vocab_code":1,"author_seed_hex":"1111111111111111111111111111111111111111111111111111111111111111","lat_e7":419027835,"lon_e7":124963655,"created_ts":1800000000,"provenance":2,"body_text":"Browser WASM point","secondary_tags":["civic"],"dag_parents_hex":[],"target_q8":1536}"#,
        );
        assert!(r3.contains(r#""status":"ok""#), "{r3}");
        assert!(r3.contains(r#""point_id_hex""#), "{r3}");
    }

    fn rpc_ok(req: serde_json::Value) -> serde_json::Value {
        let raw = dispatch_rpc_str(&req.to_string());
        let parsed: serde_json::Value = serde_json::from_str(&raw).expect("valid json");
        assert_eq!(parsed["status"], "ok", "rpc failed: {raw}");
        parsed["result"].clone()
    }

    #[test]
    fn rpc_fork_notice_join_contract_roundtrip() {
        let parent_id = Hash32([0xaa; 32]);
        let forker_seed = [0x33u8; 32];
        let forker_pk = public_key_from_seed(&forker_seed);

        // Build a valid 18-bit PoW fork LayerGenesis referencing parent_id
        let mut fork_g = LayerGenesis {
            version: 1,
            creator_pk: forker_pk,
            zone_cells: BTreeSet::from([derive_geo_cell(515_074_000, -1_278_000, LdiTier::Res2)]),
            area_km2_e2: 2_500,
            ldi_tier: LdiTier::Res2,
            weight_class: WeightClass::Light,
            vocab_id: Hash32([0xbb; 32]),
            point_pow_floor_q8: 17 * 256,
            co_mod_activation_points: 50,
            abandonment_grace_days: 30,
            parent_layer_id: Some(parent_id),
            parent_snapshot_tips: vec![Hash32([0x99; 32])],
            inherited_filter_ref: None,
            creation_pow: PowProof::default(),
            sig_algo: SIG_ALGO_ED25519,
            creator_sig: Sig64::ZERO,
        };
        fork_g.creation_pow =
            solve_pow(&fork_g.pow_challenge(), 18 * 256, 0, 5_000_000).expect("18-bit genesis PoW");
        fork_g.creator_sig = sign_ed25519(&forker_seed, &fork_g.signing_bytes()).1;
        let fork_genesis_cbor_hex = encode_hex(&cbor_encode_canonical(&fork_g).unwrap());

        // DeriveJoinContract is deterministic across independent calls
        let d1 = rpc_ok(serde_json::json!({
            "op": "derive_join_contract",
            "join_wasm_hex": "0061736d01000000",
            "parent_layer_id_hex": parent_id.to_hex(),
        }));
        let d2 = rpc_ok(serde_json::json!({
            "op": "derive_join_contract",
            "join_wasm_hex": "0061736d01000000",
            "parent_layer_id_hex": parent_id.to_hex(),
        }));
        assert_eq!(d1["contract_id"], d2["contract_id"]);
        assert_eq!(d1["join_id_hex"], d2["join_id_hex"]);
        assert_eq!(d1["min_proposal_pow_q8"], 12 * 256);

        // PrepareForkNotice step 1 -> solve 12-bit PoW -> step 2 -> sign -> FinalizeJoinForkNotice
        let prep1 = rpc_ok(serde_json::json!({
            "op": "prepare_fork_notice",
            "parent_layer_id_hex": parent_id.to_hex(),
            "fork_genesis_cbor_hex": fork_genesis_cbor_hex,
            "fork_genesis_ts": 1_800_100_000u64,
        }));
        let ch = parse_hash32(prep1["pow_challenge_hex"].as_str().unwrap()).unwrap();
        let min_pow = prep1["min_pow_q8"].as_u64().unwrap() as u16;
        let proof = solve_pow(&ch, min_pow, 0, 500_000).expect("12-bit fork notice PoW");

        let prep2 = rpc_ok(serde_json::json!({
            "op": "prepare_fork_notice",
            "parent_layer_id_hex": parent_id.to_hex(),
            "fork_genesis_cbor_hex": fork_genesis_cbor_hex,
            "fork_genesis_ts": 1_800_100_000u64,
            "pow_nonce": proof.nonce,
        }));
        let sign_bytes = decode_hex(prep2["signing_bytes_hex"].as_str().unwrap()).unwrap();
        let sig = sign_ed25519(&forker_seed, &sign_bytes).1;

        let fin = rpc_ok(serde_json::json!({
            "op": "finalize_join_fork_notice",
            "parent_layer_id_hex": parent_id.to_hex(),
            "fork_genesis_cbor_hex": fork_genesis_cbor_hex,
            "fork_genesis_ts": 1_800_100_000u64,
            "pow_nonce": proof.nonce,
            "sig_hex": encode_hex(sig.as_bytes()),
        }));
        assert_eq!(fin["params_hex"], d1["params_hex"]);
        assert_eq!(fin["fork_layer_id_hex"], fork_g.layer_id().to_hex());

        let dec = rpc_ok(serde_json::json!({
            "op": "decode_join_state",
            "state_hex": fin["state_delta_hex"],
            "layer_wasm_hex": "0061736d01000000",
        }));
        let notices = dec["fork_notices"].as_array().unwrap();
        assert_eq!(notices.len(), 1);
        assert_eq!(notices[0]["parent_layer_id_hex"], parent_id.to_hex());
        assert_eq!(notices[0]["fork_layer_id_hex"], fork_g.layer_id().to_hex());
        assert_eq!(notices[0]["signer_pk_hex"], forker_pk.to_hex());
        assert!(notices[0]["fork_layer_contract_id"].as_str().is_some());
    }

    #[test]
    fn rpc_succession_signal_acks_and_layer_snapshot() {
        let layer_id = Hash32([0xcc; 32]);
        let owner_seed = [0x11u8; 32];
        let cand_seed = [0x22u8; 32];
        let acker_b_seed = [0x44u8; 32];
        let owner_pk = public_key_from_seed(&owner_seed);
        let cand_pk = public_key_from_seed(&cand_seed);
        let acker_b_pk = public_key_from_seed(&acker_b_seed);

        let cid_res = rpc_ok(serde_json::json!({
            "op": "compute_succession_claim_id",
            "layer_id_hex": layer_id.to_hex(),
            "depth": 1,
            "prev_owner_pk_hex": owner_pk.to_hex(),
            "last_canary_seq": 1,
            "last_canary_ts": 1_800_000_000u64,
            "candidate_pk_hex": cand_pk.to_hex(),
        }));
        let claim_id_hex = cid_res["claim_id_hex"].as_str().unwrap().to_string();

        // Two users (cand_seed and acker_b_seed) co-sign AbandonAck on SignalContract
        #[derive(Serialize, Deserialize)]
        struct SignalStateWire {
            signals: BTreeMap<(u8, Hash32, PubKey), SignalRecord>,
        }
        let mut merged = SignalStateWire {
            signals: BTreeMap::new(),
        };
        for (seed, pk) in [(&cand_seed, cand_pk), (&acker_b_seed, acker_b_pk)] {
            let p1 = rpc_ok(serde_json::json!({
                "op": "prepare_succession_ack",
                "layer_id_hex": layer_id.to_hex(),
                "claim_id_hex": claim_id_hex,
                "candidate_pk_hex": cand_pk.to_hex(),
                "depth": 1,
                "acker_pk_hex": pk.to_hex(),
                "seq": 1,
                "declared_day": 20_840,
            }));
            let ch = parse_hash32(p1["pow_challenge_hex"].as_str().unwrap()).unwrap();
            let proof = solve_pow(&ch, p1["min_pow_q8"].as_u64().unwrap() as u16, 0, 500_000)
                .expect("12-bit ack PoW");
            let p2 = rpc_ok(serde_json::json!({
                "op": "prepare_succession_ack",
                "layer_id_hex": layer_id.to_hex(),
                "claim_id_hex": claim_id_hex,
                "candidate_pk_hex": cand_pk.to_hex(),
                "depth": 1,
                "acker_pk_hex": pk.to_hex(),
                "seq": 1,
                "declared_day": 20_840,
                "pow_nonce": proof.nonce,
            }));
            let sbytes = decode_hex(p2["signing_bytes_hex"].as_str().unwrap()).unwrap();
            let sig = sign_ed25519(seed, &sbytes).1;
            let fin = rpc_ok(serde_json::json!({
                "op": "finalize_succession_ack",
                "layer_id_hex": layer_id.to_hex(),
                "claim_id_hex": claim_id_hex,
                "candidate_pk_hex": cand_pk.to_hex(),
                "depth": 1,
                "acker_pk_hex": pk.to_hex(),
                "seq": 1,
                "declared_day": 20_840,
                "pow_nonce": proof.nonce,
                "sig_hex": encode_hex(sig.as_bytes()),
            }));
            let delta_raw = decode_hex(fin["state_delta_hex"].as_str().unwrap()).unwrap();
            let delta: SignalStateWire = cbor_decode_strict(&delta_raw).unwrap();
            for (k, v) in delta.signals {
                merged.signals.insert(k, v);
            }
        }
        let merged_hex = encode_hex(&cbor_encode_canonical(&merged).unwrap());
        let dec_sig = rpc_ok(serde_json::json!({
            "op": "decode_signal_state",
            "state_hex": merged_hex,
        }));
        let succs = dec_sig["successions"].as_array().unwrap();
        assert_eq!(succs.len(), 1);
        assert_eq!(succs[0]["claim_id_hex"], claim_id_hex);
        assert_eq!(succs[0]["candidate_pk_hex"], cand_pk.to_hex());
        assert_eq!(succs[0]["ack_count"], 2);

        // Also test full-quorum SuccessionSnapshot -> FinalizeLayerSuccessionUpdate -> DecodeLayerState
        use geolattice_common::types::WeightedAck;
        let snap = SuccessionSnapshot {
            layer_id,
            depth: 1,
            prev_owner_pk: owner_pk,
            last_canary_seq: 1,
            last_canary_ts: 1_800_000_000,
            new_owner_pk: cand_pk,
            acks: BTreeMap::new(),
        };
        let cid = snap.claim_id();
        assert_eq!(cid.to_hex(), claim_id_hex);
        let headers: Vec<PointHeader> = (0..7u64)
            .map(|i| {
                let mut h = PointHeader {
                    layer_id,
                    author_pk: acker_b_pk,
                    created_ts: 1_799_000_000 + i * 50_000,
                    dag_parents: Vec::new(),
                    vocab_id: Hash32([0xaa; 32]),
                    vocab_code: 1,
                    provenance: ProvenanceTier::DirectObservation,
                    initial_state_code: 0,
                    geom_hash: Hash32([0x10; 32]),
                    body_hash: Hash32([0x20; 32]),
                    pow: PowProof::default(),
                    sig_algo: SIG_ALGO_ED25519,
                    author_sig: Sig64::ZERO,
                };
                h.pow = solve_pow(&h.pow_challenge(), 6 * 256, 0, 50_000).unwrap();
                h.author_sig = sign_ed25519(&acker_b_seed, &h.signing_bytes()).1;
                h
            })
            .collect();
        let mut wack = WeightedAck {
            claim_id: cid,
            layer_id,
            observed_canary_seq: 1,
            acker_pk: acker_b_pk,
            evidence_headers: headers,
            declared_day: 20_840,
            pow: PowProof::default(),
            sig_algo: SIG_ALGO_ED25519,
            sig: Sig64::ZERO,
        };
        wack.sig = sign_ed25519(&acker_b_seed, &wack.signing_bytes()).1;
        let wack_hex = encode_hex(&cbor_encode_canonical(&wack).unwrap());

        let fin_layer = rpc_ok(serde_json::json!({
            "op": "assemble_succession_snapshot",
            "layer_id_hex": layer_id.to_hex(),
            "depth": 1,
            "prev_owner_pk_hex": owner_pk.to_hex(),
            "last_canary_seq": 1,
            "last_canary_ts": 1_800_000_000u64,
            "new_owner_pk_hex": cand_pk.to_hex(),
            "weighted_acks_cbor_hex": [wack_hex],
            "min_point_pow_q8": 6 * 256,
            "q_succession_min": 4,
        }));
        assert_eq!(fin_layer["total_weight"], 4);

        let dec_layer = rpc_ok(serde_json::json!({
            "op": "decode_layer_state",
            "state_hex": fin_layer["state_hex"],
        }));
        let lsucc = dec_layer["successions"].as_array().unwrap();
        assert_eq!(lsucc.len(), 1);
        assert_eq!(lsucc[0]["claim_id_hex"], claim_id_hex);
        assert_eq!(lsucc[0]["candidate_pk_hex"], cand_pk.to_hex());
        assert_eq!(lsucc[0]["ack_count"], 1);
        assert_eq!(lsucc[0]["total_weight"], 4);
    }

    #[test]
    fn rpc_pq_exif_derive_seal_open_roundtrip() {
        let seed_hex = "11".repeat(32);
        let wrong_seed_hex = "99".repeat(32);
        let entropy_hex = "22".repeat(32);
        let blob_hash_hex = "33".repeat(32);
        let plaintext = r#"{"date":"2026:11:20 14:30:00","camera":"Pixel","lat":51.5074,"lon":-0.1278}"#;

        let pub_b = rpc_ok(serde_json::json!({
            "op": "derive_pq_public_bundle",
            "seed_hex": seed_hex,
        }));
        assert_eq!(pub_b["mlkem768_ek_bytes"], 1184);

        let sealed = rpc_ok(serde_json::json!({
            "op": "seal_pq_exif_envelope",
            "recipient_bundle_cbor_hex": pub_b["bundle_cbor_hex"],
            "plaintext_json": plaintext,
            "entropy_hex": entropy_hex,
            "blob_hash_hex": blob_hash_hex,
        }));
        assert_eq!(sealed["mlkem768_ct_bytes"], 1088);
        assert_eq!(sealed["blob_hash_hex"], blob_hash_hex);

        let opened = rpc_ok(serde_json::json!({
            "op": "open_pq_exif_envelope",
            "recipient_seed_hex": seed_hex,
            "envelope_cbor_hex": sealed["envelope_cbor_hex"],
        }));
        assert_eq!(opened["plaintext_json"], plaintext);
        assert_eq!(opened["blob_hash_hex"], blob_hash_hex);

        // Wrong seed MUST fail cleanly
        let bad_raw = dispatch_rpc_str(
            &serde_json::json!({
                "op": "open_pq_exif_envelope",
                "recipient_seed_hex": wrong_seed_hex,
                "envelope_cbor_hex": sealed["envelope_cbor_hex"],
            })
            .to_string(),
        );
        assert!(bad_raw.contains(r#""status":"err""#), "{bad_raw}");
    }

    #[test]
    fn rpc_c2pa_jpeg_and_sidecar_inspection() {
        fn make_box(btype: &[u8; 4], payload: &[u8]) -> Vec<u8> {
            let total = (8 + payload.len()) as u32;
            let mut out = Vec::with_capacity(total as usize);
            out.extend_from_slice(&total.to_be_bytes());
            out.extend_from_slice(btype);
            out.extend_from_slice(payload);
            out
        }
        fn make_jumd(uuid: &[u8; 16], label: &str) -> Vec<u8> {
            let mut p = Vec::new();
            p.extend_from_slice(uuid);
            p.push(0x03); // toggles: requestable + label present
            p.extend_from_slice(label.as_bytes());
            p.push(0x00);
            make_box(b"jumd", &p)
        }
        // Build CBOR claim (`c2cl`) with `claim_generator` & `dc:title`
        let claim_val = ciborium::value::Value::Map(vec![
            (
                ciborium::value::Value::Text("claim_generator".into()),
                ciborium::value::Value::Text("GeoLattice-Camera/1.0".into()),
            ),
            (
                ciborium::value::Value::Text("dc:title".into()),
                ciborium::value::Value::Text("Civic Proof Photo".into()),
            ),
        ]);
        let mut claim_cbor = Vec::new();
        ciborium::ser::into_writer(&claim_val, &mut claim_cbor).unwrap();
        let mut c2cl_body = make_jumd(&C2PA_UUID_CLAIM, "c2pa.claim");
        c2cl_body.extend_from_slice(&make_box(b"cbor", &claim_cbor));
        let c2cl_box = make_box(b"jumb", &c2cl_body);

        // Build COSE_Sign1 (`c2cs`) with protected header { 1: -7 (ES256) }
        let prot_map = ciborium::value::Value::Map(vec![(
            ciborium::value::Value::Integer(1.into()),
            ciborium::value::Value::Integer((-7).into()),
        )]);
        let mut prot_bytes = Vec::new();
        ciborium::ser::into_writer(&prot_map, &mut prot_bytes).unwrap();
        let cose_arr = ciborium::value::Value::Array(vec![
            ciborium::value::Value::Bytes(prot_bytes),
            ciborium::value::Value::Map(vec![]),
            ciborium::value::Value::Null,
            ciborium::value::Value::Bytes(vec![0xab; 64]),
        ]);
        let mut cose_cbor = Vec::new();
        ciborium::ser::into_writer(&cose_arr, &mut cose_cbor).unwrap();
        let mut c2cs_body = make_jumd(&C2PA_UUID_SIGNATURE, "c2pa.signature");
        c2cs_body.extend_from_slice(&make_box(b"cbor", &cose_cbor));
        let c2cs_box = make_box(b"jumb", &c2cs_body);

        // Hard-binding data hash assertion label
        let mut hash_body = make_jumd(&C2PA_UUID_ASSERTION, "c2pa.hash.data");
        hash_body.extend_from_slice(&make_box(b"cbor", &[0xa0]));
        let hash_box = make_box(b"jumb", &hash_body);

        // Manifest store (`c2pa`)
        let mut store_body = make_jumd(&C2PA_UUID_MANIFEST_STORE, "c2pa");
        store_body.extend_from_slice(&c2cl_box);
        store_body.extend_from_slice(&c2cs_box);
        store_body.extend_from_slice(&hash_box);
        let jumb = make_box(b"jumb", &store_body);

        // Wrap inside JPEG SOI + APP11 (JP, en=1, z=1) + EOI
        let mut jpeg = vec![0xff, 0xd8, 0xff, 0xeb];
        let seg_len = (2 + 2 + 2 + 4 + jumb.len()) as u16;
        jpeg.extend_from_slice(&seg_len.to_be_bytes());
        jpeg.extend_from_slice(b"JP");
        jpeg.extend_from_slice(&1u16.to_be_bytes());
        jpeg.extend_from_slice(&1u32.to_be_bytes());
        jpeg.extend_from_slice(&jumb);
        jpeg.extend_from_slice(&[0xff, 0xd9]);

        let res = rpc_ok(serde_json::json!({
            "op": "inspect_c2pa_manifest",
            "data_hex": encode_hex(&jpeg),
        }));
        assert_eq!(res["present"], true);
        assert_eq!(res["status"], "c2pa_cose_signed");
        assert_eq!(res["claim_generator"], "GeoLattice-Camera/1.0");
        assert_eq!(res["title"], "Civic Proof Photo");
        assert_eq!(res["signing_alg"], "ES256");
        assert_eq!(res["has_cose_signature"], true);
        assert_eq!(res["has_data_hash_assertion"], true);

        // Inspecting the extracted raw JUMBF sidecar directly must produce the EXACT same manifest_hash_hex!
        let sidecar_hex = res["manifest_jumb_hex"].as_str().unwrap();
        let res2 = rpc_ok(serde_json::json!({
            "op": "inspect_c2pa_manifest",
            "data_hex": sidecar_hex,
        }));
        assert_eq!(res2["present"], true);
        assert_eq!(res2["manifest_hash_hex"], res["manifest_hash_hex"]);
        assert_eq!(res2["signing_alg"], "ES256");

        // Plain non-C2PA JPEG -> present = false, status = "none"
        let plain = rpc_ok(serde_json::json!({
            "op": "inspect_c2pa_manifest",
            "data_hex": "ffd8ffd9",
        }));
        assert_eq!(plain["present"], false);
        assert_eq!(plain["status"], "none");
    }
}

// ============================================================================
// Pure-Rust C2PA Content Credentials (JUMBF / CBOR / COSE_Sign1) Inspector
// ============================================================================

const C2PA_UUID_MANIFEST_STORE: [u8; 16] = [
    0xd8, 0xfe, 0xc3, 0xd6, 0x1b, 0x0e, 0x48, 0x3c, 0x92, 0x97, 0x58, 0x28, 0x87, 0x7e, 0xc4, 0x81,
];
const C2PA_UUID_CLAIM: [u8; 16] = [
    0x63, 0x32, 0x63, 0x6c, 0x00, 0x11, 0x00, 0x10, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71,
];
const C2PA_UUID_SIGNATURE: [u8; 16] = [
    0x63, 0x32, 0x63, 0x73, 0x00, 0x11, 0x00, 0x10, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71,
];
#[cfg(test)]
const C2PA_UUID_ASSERTION: [u8; 16] = [
    0x63, 0x62, 0x6f, 0x72, 0x00, 0x11, 0x00, 0x10, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71,
];

fn extract_c2pa_jumbf(data: &[u8]) -> Option<Vec<u8>> {
    // 1. Standalone JUMBF box starting with [len:4]["jumb"]
    if data.len() >= 28 && &data[4..8] == b"jumb" && find_subslice(data, &C2PA_UUID_MANIFEST_STORE).is_some() {
        return Some(data.to_vec());
    }
    // 2. JPEG APP11 (0xFF 0xEB) segments with Common Identifier "JP" (ISO/IEC 19566-5)
    if data.len() >= 4 && data[0] == 0xff && data[1] == 0xd8 {
        let mut i = 2usize;
        let mut groups: BTreeMap<u16, Vec<(u32, Vec<u8>)>> = BTreeMap::new();
        while i + 4 <= data.len() {
            if data[i] != 0xff {
                break;
            }
            while i < data.len() && data[i] == 0xff {
                i += 1;
            }
            if i >= data.len() {
                break;
            }
            let marker = data[i];
            i += 1;
            if marker == 0xd9 || marker == 0xda {
                break;
            }
            if (0xd0..=0xd7).contains(&marker) || marker == 0x01 {
                continue;
            }
            if i + 2 > data.len() {
                break;
            }
            let seg_len = u16::from_be_bytes([data[i], data[i + 1]]) as usize;
            if seg_len < 2 || i + seg_len > data.len() {
                break;
            }
            let payload = &data[i + 2..i + seg_len];
            // APP11 (0xEB): CI="JP" (2B), En (2B), Z (4B), JUMBF payload
            if marker == 0xeb && payload.len() >= 8 && &payload[0..2] == b"JP" {
                let en = u16::from_be_bytes([payload[2], payload[3]]);
                let z = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);
                let chunk = if z == 1 {
                    payload[8..].to_vec()
                } else if payload.len() > 16 && &payload[12..16] == b"jumb" {
                    // Continuation packets repeat 8-byte box header (LBox + TBox) per ISO 19566-5
                    payload[16..].to_vec()
                } else {
                    payload[8..].to_vec()
                };
                groups.entry(en).or_default().push((z, chunk));
            }
            i += seg_len;
        }
        for (_, mut parts) in groups {
            parts.sort_by_key(|(z, _)| *z);
            let mut merged = Vec::new();
            for (_, p) in parts {
                merged.extend_from_slice(&p);
            }
            if merged.len() >= 28
                && &merged[4..8] == b"jumb"
                && find_subslice(&merged, &C2PA_UUID_MANIFEST_STORE).is_some()
            {
                return Some(merged);
            }
        }
    }
    // 3. PNG `caBX` ancillary chunk
    if data.len() >= 16 && &data[0..8] == b"\x89PNG\r\n\x1a\n" {
        let mut i = 8usize;
        while i.checked_add(12).map_or(false, |e| e <= data.len()) {
            let clen = u32::from_be_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]]) as usize;
            let ctype = &data[i + 4..i + 8];
            let start = i + 8;
            let Some(end) = start.checked_add(clen) else {
                break;
            };
            let Some(next_i) = end.checked_add(4) else {
                break;
            };
            if next_i > data.len() {
                break;
            }
            if ctype == b"caBX" && clen >= 28 && &data[start + 4..start + 8] == b"jumb" {
                return Some(data[start..end].to_vec());
            }
            i = next_i;
        }
    }
    None
}

fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > hay.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

#[derive(Default)]
struct C2paParsedSummary {
    claim_generator: Option<String>,
    title: Option<String>,
    signing_alg: Option<String>,
    has_cose_signature: bool,
    has_data_hash_assertion: bool,
    labels: Vec<String>,
}

fn cose_alg_name(alg: i128) -> Option<&'static str> {
    match alg {
        -7 => Some("ES256"),
        -35 => Some("ES384"),
        -36 => Some("ES512"),
        -37 => Some("PS256"),
        -38 => Some("PS384"),
        -39 => Some("PS512"),
        -8 => Some("Ed25519"),
        _ => None,
    }
}

fn parse_cose_sign1_alg(raw: &[u8]) -> (bool, Option<String>) {
    let val: ciborium::value::Value = match ciborium::de::from_reader(raw) {
        Ok(v) => v,
        Err(_) => return (false, None),
    };
    // Unwrap optional CBOR Tag(18) for COSE_Sign1
    let inner = match val {
        ciborium::value::Value::Tag(18, boxed) => *boxed,
        other => other,
    };
    let arr = match inner {
        ciborium::value::Value::Array(a) if a.len() == 4 => a,
        _ => return (false, None),
    };
    let sig_ok = matches!(&arr[3], ciborium::value::Value::Bytes(b) if b.len() >= 32);
    if !sig_ok {
        return (false, None);
    }
    let mut alg_name: Option<String> = None;
    if let ciborium::value::Value::Bytes(prot) = &arr[0] {
        if let Ok(ciborium::value::Value::Map(entries)) = ciborium::de::from_reader::<ciborium::value::Value, _>(prot.as_slice()) {
            for (k, v) in entries {
                if let (ciborium::value::Value::Integer(ki), ciborium::value::Value::Integer(vi)) = (k, v) {
                    if i128::from(ki) == 1 {
                        if let Some(name) = cose_alg_name(i128::from(vi)) {
                            alg_name = Some(name.to_string());
                        }
                    }
                }
            }
        }
    }
    (true, alg_name)
}

fn parse_c2pa_claim_cbor(raw: &[u8], out: &mut C2paParsedSummary) {
    let Ok(ciborium::value::Value::Map(entries)) = ciborium::de::from_reader::<ciborium::value::Value, _>(raw) else {
        return;
    };
    for (k, v) in entries {
        if let ciborium::value::Value::Text(key) = k {
            match key.as_str() {
                "claim_generator" => {
                    if let ciborium::value::Value::Text(s) = v {
                        out.claim_generator = Some(s.chars().take(120).collect());
                    }
                }
                "dc:title" => {
                    if let ciborium::value::Value::Text(s) = v {
                        out.title = Some(s.chars().take(120).collect());
                    }
                }
                "alg" => {
                    if out.signing_alg.is_none() {
                        if let ciborium::value::Value::Text(s) = v {
                            out.signing_alg = Some(s.chars().take(24).collect());
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

fn walk_jumbf_boxes(slice: &[u8], depth: u8, out: &mut C2paParsedSummary) {
    if depth > 8 {
        return;
    }
    let mut i = 0usize;
    let mut current_uuid: Option<[u8; 16]> = None;
    let mut current_label: Option<String> = None;

    while i.checked_add(8).map_or(false, |e| e <= slice.len()) {
        let len32 = u32::from_be_bytes([slice[i], slice[i + 1], slice[i + 2], slice[i + 3]]) as usize;
        let btype = &slice[i + 4..i + 8];
        let (hdr_len, box_len) = if len32 == 1 {
            if i.checked_add(16).map_or(true, |e| e > slice.len()) {
                break;
            }
            let len64 = u64::from_be_bytes([
                slice[i + 8],
                slice[i + 9],
                slice[i + 10],
                slice[i + 11],
                slice[i + 12],
                slice[i + 13],
                slice[i + 14],
                slice[i + 15],
            ]);
            let Ok(len_usize) = usize::try_from(len64) else {
                break;
            };
            (16usize, len_usize)
        } else if len32 == 0 {
            (8usize, slice.len() - i)
        } else {
            (8usize, len32)
        };
        let Some(box_end) = i.checked_add(box_len) else {
            break;
        };
        if box_len < hdr_len || box_end > slice.len() {
            break;
        }
        let body = &slice[i + hdr_len..box_end];

        if btype == b"jumb" {
            walk_jumbf_boxes(body, depth + 1, out);
        } else if btype == b"jumd" && body.len() >= 17 {
            let mut uuid = [0u8; 16];
            uuid.copy_from_slice(&body[0..16]);
            current_uuid = Some(uuid);
            let toggles = body[16];
            if (toggles & 0x02) != 0 && body.len() > 17 {
                let lbl_bytes = &body[17..];
                let nul = lbl_bytes.iter().position(|&b| b == 0).unwrap_or(lbl_bytes.len());
                if let Ok(lbl) = std::str::from_utf8(&lbl_bytes[..nul]) {
                    if !lbl.is_empty() {
                        current_label = Some(lbl.to_string());
                        if out.labels.len() < 16 {
                            out.labels.push(lbl.to_string());
                        }
                        if lbl.contains("c2pa.hash.data") {
                            out.has_data_hash_assertion = true;
                        }
                    }
                }
            }
        } else if btype == b"cbor" || btype == b"bfdb" || btype == b"json" {
            let is_sig = current_uuid == Some(C2PA_UUID_SIGNATURE)
                || current_label.as_deref().map(|l| l.contains("c2pa.signature")).unwrap_or(false);
            let is_claim = current_uuid == Some(C2PA_UUID_CLAIM)
                || current_label.as_deref().map(|l| l.contains("c2pa.claim")).unwrap_or(false);
            if is_sig {
                let (ok, alg) = parse_cose_sign1_alg(body);
                if ok {
                    out.has_cose_signature = true;
                    if alg.is_some() {
                        out.signing_alg = alg;
                    }
                }
            } else if is_claim {
                parse_c2pa_claim_cbor(body, out);
            }
        }

        i += box_len;
    }
}

fn inspect_c2pa_bytes(data: &[u8]) -> serde_json::Value {
    let Some(jumb) = extract_c2pa_jumbf(data) else {
        return serde_json::json!({
            "present": false,
            "status": "none",
            "manifest_hash_hex": null,
            "manifest_jumb_hex": null,
            "manifest_bytes": 0,
            "claim_generator": null,
            "title": null,
            "signing_alg": null,
            "has_cose_signature": false,
            "has_data_hash_assertion": false,
            "labels": [],
        });
    };
    let mut parsed = C2paParsedSummary::default();
    walk_jumbf_boxes(&jumb, 0, &mut parsed);
    let hash_hex = Hash32(*blake3::hash(&jumb).as_bytes()).to_hex();
    let status = if parsed.has_cose_signature {
        "c2pa_cose_signed"
    } else if parsed.claim_generator.is_some() || !parsed.labels.is_empty() {
        "c2pa_unsigned"
    } else {
        "invalid"
    };
    // Only return raw JUMBF hex when within MediaChunkContract's 256 KiB C2paSidecar limit
    let jumb_hex = if jumb.len() <= 256 * 1024 {
        Some(encode_hex(&jumb))
    } else {
        None
    };
    serde_json::json!({
        "present": true,
        "status": status,
        "manifest_hash_hex": hash_hex,
        "manifest_jumb_hex": jumb_hex,
        "manifest_bytes": jumb.len(),
        "claim_generator": parsed.claim_generator,
        "title": parsed.title,
        "signing_alg": parsed.signing_alg,
        "has_cose_signature": parsed.has_cose_signature,
        "has_data_hash_assertion": parsed.has_data_hash_assertion,
        "labels": parsed.labels,
    })
}
