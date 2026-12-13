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
    ContractCode, ContractContainer, ContractInstanceId, ContractKey, ContractWasmAPIVersion,
    Delegate, DelegateCode, DelegateContainer, DelegateKey, DelegateWasmAPIVersion,
    InboundDelegateMsg, OutboundDelegateMsg, Parameters, State, UpdateData, WrappedContract,
    WrappedState,
};
use geolattice_common::canonical::{
    cbor_decode_strict, cbor_encode_canonical, decode_hex, encode_hex, Hash32, PubKey, Sig64,
};
use geolattice_common::crypto::{public_key_from_seed, sign_ed25519, SIG_ALGO_ED25519};
use geolattice_common::delegate_protocol::{DelegateCommand, DelegateReply};
use geolattice_common::media::{sanitize_exif, FullExifMetadata};
use geolattice_common::pow::{
    layer_creation_target_q8, solve_pow, verify_pow, LdiTier, PowCurveConfig, PowProof,
    POW_ALGO_BLAKE3,
};
use geolattice_common::pq_exif::{pq_derive_public_bundle, pq_open_exif, pq_seal_exif};
use geolattice_common::ranking::{
    asymmetric_delta_days, compute_layer_score, evaluate_fork_notice_promotion, evaluate_quorum,
    stage1_arrival_multiplier, ForkNoticeDecision, GovernanceThresholds, LayerScoreInput,
    QuorumVerdict, RankingConstants,
};
use geolattice_common::types::{
    Coord, Geometry, LayerGenesis, PointBody, PointHeader, PointImmutable, ProvenanceTier,
    SignedOwnerCanary, WeightClass,
};
use serde::{Deserialize, Serialize};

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
    /// Encode a native `ContractRequest::Subscribe` frame.
    FreenetEncodeSubscribeContract {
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
    /// Step 1 of delegate-signed PointImmutable: returns PoW challenge & canonical signing bytes for `user-delegate::SignPayload`.
    PreparePointForDelegate {
        layer_id_hex: String,
        vocab_id_hex: String,
        vocab_code: u16,
        author_pk_hex: String,
        lat_e7: i32,
        lon_e7: i32,
        created_ts: u64,
        provenance: u8,
        body_text: String,
        secondary_tags: Vec<String>,
        dag_parents_hex: Vec<String>,
        #[serde(default)]
        pow_nonce: Option<u64>,
    },
    /// Step 2 of delegate-signed PointImmutable: verifies PoW + delegate signature and builds/merges `SpatialBucketContract` params & CBOR state.
    FinalizePointAndBucket {
        layer_id_hex: String,
        vocab_id_hex: String,
        vocab_code: u16,
        author_pk_hex: String,
        layer_owner_pk_hex: String,
        h3_cell_u64: String,
        lat_e7: i32,
        lon_e7: i32,
        created_ts: u64,
        provenance: u8,
        body_text: String,
        secondary_tags: Vec<String>,
        dag_parents_hex: Vec<String>,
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

/// Deterministically derive a unique non-zero 64-bit geographic cell ID from `(lat_e7, lon_e7, tier)`
/// (`0` for `LdiTier::Global`). Never uses a hardcoded dummy cell!
fn derive_geo_cell(lat_e7: i32, lon_e7: i32, tier: LdiTier) -> u64 {
    if tier == LdiTier::Global {
        return 0;
    }
    let step_e7: i64 = match tier {
        LdiTier::Global => 1,
        LdiTier::Res0 => 100_000_000, // 10 deg (~1100 km)
        LdiTier::Res1 => 20_000_000,  // 2 deg (~220 km)
        LdiTier::Res2 => 5_000_000,   // 0.5 deg (~55 km)
    };
    let lat_bin = (((lat_e7 as i64) + 900_000_000).max(0) / step_e7) as u64;
    let lon_bin = (((lon_e7 as i64) + 1_800_000_000).max(0) / step_e7) as u64;
    let res_tag = (tier as u64) & 0x0f;
    0x8000_0000_0000_0000u64
        | (res_tag << 56)
        | ((lat_bin & 0x0fff_ffff) << 28)
        | (lon_bin & 0x0fff_ffff)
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

#[allow(clippy::too_many_arguments)]
fn build_point_draft(
    layer_id: Hash32,
    vocab_id: Hash32,
    vocab_code: u16,
    author_pk: PubKey,
    lat_e7: i32,
    lon_e7: i32,
    created_ts: u64,
    provenance: u8,
    body_text: String,
    secondary_tags: Vec<String>,
    dag_parents: Vec<Hash32>,
    pow_nonce: u64,
    author_sig: Sig64,
) -> Result<PointImmutable, String> {
    let coord = Coord { lat_e7, lon_e7 };
    if !coord.is_valid() {
        return Err("invalid WGS84 coordinate".into());
    }
    let geom = Geometry::Point(coord);
    let body = PointBody {
        body_text,
        secondary_tags,
        media: Vec::new(),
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
            let coord = Coord { lat_e7, lon_e7 };
            if !coord.is_valid() {
                return Err("invalid WGS84 coordinate".into());
            }
            let geom = Geometry::Point(coord);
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
        RpcRequest::FreenetEncodeSubscribeContract { contract_id } => {
            let cid = ContractInstanceId::from_str(&contract_id).map_err(|e| e.to_string())?;
            let req = ClientRequest::ContractOp(ContractRequest::Subscribe {
                key: cid,
                summary: None,
            });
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
                "get_public_key" => DelegateCommand::GetPublicKey {
                    alias: alias.unwrap_or_else(|| "default".into()),
                },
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
                "create_pq_key" => {
                    let seed_bytes = decode_hex(seed_hex.as_deref().unwrap_or(""))
                        .map_err(|e| e.to_string())?;
                    let seed: [u8; 32] = seed_bytes
                        .try_into()
                        .map_err(|_| "seed_hex must be 32 bytes".to_string())?;
                    DelegateCommand::CreatePqKey {
                        alias: alias.unwrap_or_else(|| "default".into()),
                        seed_entropy: seed,
                    }
                }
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
            created_ts,
            provenance,
            body_text,
            secondary_tags,
            dag_parents_hex,
            pow_nonce,
        } => {
            let author_pk = parse_pubkey(&author_pk_hex)?;
            let pt = build_point_draft(
                parse_hash32(&layer_id_hex)?,
                parse_hash32(&vocab_id_hex)?,
                vocab_code,
                author_pk,
                lat_e7,
                lon_e7,
                created_ts,
                provenance,
                body_text,
                secondary_tags,
                dag_parents_hex
                    .iter()
                    .map(|h| parse_hash32(h))
                    .collect::<Result<Vec<_>, _>>()?,
                pow_nonce.unwrap_or(0),
                Sig64::ZERO,
            )?;
            Ok(serde_json::json!({
                "pow_challenge_hex": pt.header.pow_challenge().to_hex(),
                "signing_bytes_hex": encode_hex(&pt.header.signing_bytes()),
            }))
        }
        RpcRequest::FinalizePointAndBucket {
            layer_id_hex,
            vocab_id_hex,
            vocab_code,
            author_pk_hex,
            layer_owner_pk_hex,
            h3_cell_u64,
            lat_e7,
            lon_e7,
            created_ts,
            provenance,
            body_text,
            secondary_tags,
            dag_parents_hex,
            floor_q8,
            pow_nonce,
            author_sig_hex,
            existing_bucket_state_hex,
        } => {
            let layer_id = parse_hash32(&layer_id_hex)?;
            let author_pk = parse_pubkey(&author_pk_hex)?;
            let owner_pk = parse_pubkey(&layer_owner_pk_hex)?;
            let cell: u64 = h3_cell_u64
                .parse()
                .map_err(|_| "invalid h3_cell_u64".to_string())?;
            let sig = parse_sig64(&author_sig_hex)?;
            let pt = build_point_draft(
                layer_id,
                parse_hash32(&vocab_id_hex)?,
                vocab_code,
                author_pk,
                lat_e7,
                lon_e7,
                created_ts,
                provenance,
                body_text,
                secondary_tags,
                dag_parents_hex
                    .iter()
                    .map(|h| parse_hash32(h))
                    .collect::<Result<Vec<_>, _>>()?,
                pow_nonce,
                sig,
            )?;
            pt.verify_complete(floor_q8).map_err(|e| e.to_string())?;
            let pid = pt.header.header_hash();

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
                epoch: 0,
                floor_q8,
                min_created_ts: 0,
                owner_set_snapshot: owners,
                max_points: 360,
                max_revisions: 180,
            };

            #[derive(Default, Serialize, Deserialize)]
            struct SpatialBucketStateWire {
                points: BTreeMap<Hash32, PointImmutable>,
                revisions: BTreeMap<Hash32, geolattice_common::types::PointRevision>,
            }
            let mut b_state: SpatialBucketStateWire = match existing_bucket_state_hex {
                Some(ref h) if !h.is_empty() => {
                    let raw = decode_hex(h).map_err(|e| e.to_string())?;
                    cbor_decode_strict(&raw).map_err(|e| e.to_string())?
                }
                _ => SpatialBucketStateWire::default(),
            };
            b_state.points.insert(pid, pt);

            let params_cbor = cbor_encode_canonical(&b_params)?;
            let state_cbor = cbor_encode_canonical(&b_state)?;
            Ok(serde_json::json!({
                "point_id_hex": pid.to_hex(),
                "bucket_params_hex": encode_hex(&params_cbor),
                "bucket_state_hex": encode_hex(&state_cbor),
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
                let (lat, lon) = match &pt.geom {
                    Geometry::Point(c) => (c.lat_e7 as f64 / 1e7, c.lon_e7 as f64 / 1e7),
                    Geometry::LineString { vertices, .. } => vertices
                        .first()
                        .map(|c| (c.lat_e7 as f64 / 1e7, c.lon_e7 as f64 / 1e7))
                        .unwrap_or((0.0, 0.0)),
                    Geometry::Polygon { outer, .. } => outer
                        .first()
                        .map(|c| (c.lat_e7 as f64 / 1e7, c.lon_e7 as f64 / 1e7))
                        .unwrap_or((0.0, 0.0)),
                };
                pts.push(serde_json::json!({
                    "point_id_hex": pid.to_hex(),
                    "layer_id_hex": pt.header.layer_id.to_hex(),
                    "author_pk_hex": pt.header.author_pk.to_hex(),
                    "created_ts": pt.header.created_ts,
                    "vocab_code": pt.header.vocab_code,
                    "provenance": pt.header.provenance as u8,
                    "lat": lat,
                    "lon": lon,
                    "body_text": pt.body.body_text,
                    "tags": pt.body.secondary_tags,
                    "dag_parents": pt.header.dag_parents.iter().map(|h| h.to_hex()).collect::<Vec<_>>(),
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
                #[serde(default)]
                co_mod_certs: BTreeMap<Hash32, serde_json::Value>,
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
            Ok(serde_json::json!({
                "canaries": canaries,
                "co_mod_count": decoded.co_mod_certs.len(),
            }))
        }
    }
}

// ============================================================================
// Raw C-ABI exports for zero-`wasm-bindgen` browser instantiation
// ============================================================================

#[no_mangle]
pub extern "C" fn gl_alloc(len: usize) -> *mut u8 {
    let mut buf = Vec::<u8>::with_capacity(len);
    let ptr = buf.as_mut_ptr();
    std::mem::forget(buf);
    ptr
}

/// # Safety
/// Must only be called with a pointer and capacity returned by `gl_alloc` or `gl_rpc`.
#[no_mangle]
pub unsafe extern "C" fn gl_dealloc(ptr: *mut u8, len: usize) {
    if !ptr.is_null() && len > 0 {
        drop(Vec::from_raw_parts(ptr, len, len));
    }
}

/// Execute a UTF-8 JSON RPC request in WASM memory and return `(out_ptr << 32) | out_len`.
///
/// # Safety
/// `ptr..ptr+len` must be valid UTF-8 bytes allocated with `gl_alloc`.
#[no_mangle]
pub unsafe extern "C" fn gl_rpc(ptr: *const u8, len: usize) -> u64 {
    let slice = std::slice::from_raw_parts(ptr, len);
    let req_str = match std::str::from_utf8(slice) {
        Ok(s) => s,
        Err(_) => r#"{"op":"invalid"}"#,
    };
    let mut out = dispatch_rpc_str(req_str).into_bytes();
    out.shrink_to_fit();
    let out_ptr = out.as_mut_ptr() as u64;
    let out_len = out.len() as u64;
    std::mem::forget(out);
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
}
