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
    /// Encode a native `DelegateRequest::RegisterDelegate` frame for `user-delegate v0.3`.
    FreenetEncodeRegisterDelegate {
        wasm_hex: String,
        params_hex: String,
    },
    /// Encode a `DelegateCommand` CBOR inside `DelegateRequest::ApplicationMessages`.
    FreenetEncodeDelegateCmd {
        delegate_key: String,
        cmd_op: String,
        alias: Option<String>,
        seed_hex: Option<String>,
        payload_hex: Option<String>,
    },
    /// Decode a binary WebSocket frame (`Result<HostResponse, ClientError>`) from Freenet.
    FreenetDecodeHostResponse {
        frame_hex: String,
    },
    /// Build canonical CBOR `(params_hex, initial_state_hex, layer_id_hex)` for `LayerContract v0.2`.
    EncodeLayerContractState {
        creator_seed_hex: String,
        area_km2_e2: u64,
        tier: u8,
        weight_class: String,
        vocab_id_hex: String,
        point_pow_floor_q8: u16,
        min_creation_pow_q8: u16,
        canary_seq: u64,
        canary_ts: u64,
        canary_cadence_days: u16,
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
        RpcRequest::FreenetEncodeRegisterDelegate {
            wasm_hex,
            params_hex,
        } => {
            let wasm = decode_hex(&wasm_hex).map_err(|e| e.to_string())?;
            let params = decode_hex(&params_hex).map_err(|e| e.to_string())?;
            let delegate = DelegateContainer::Wasm(DelegateWasmAPIVersion::V1(Delegate::from((
                &DelegateCode::from(wasm),
                &Parameters::from(params),
            ))));
            let key_bytes = bincode::serialize(delegate.key()).map_err(|e| e.to_string())?;
            let key_id_hex = encode_hex(delegate.key().bytes());
            let req = ClientRequest::DelegateOp(DelegateRequest::RegisterDelegate {
                delegate,
                cipher: [0u8; 32],
                nonce: [0u8; 24],
            });
            let frame = bincode::serialize(&req).map_err(|e| e.to_string())?;
            Ok(serde_json::json!({
                "delegate_key_hex": encode_hex(&key_bytes),
                "delegate_id_hex": key_id_hex,
                "frame_hex": encode_hex(&frame),
                "frame_bytes": frame.len(),
            }))
        }
        RpcRequest::FreenetEncodeDelegateCmd {
            delegate_key,
            cmd_op,
            alias,
            seed_hex,
            payload_hex,
        } => {
            let dk_bytes = decode_hex(&delegate_key).map_err(|e| e.to_string())?;
            let dkey: DelegateKey = bincode::deserialize(&dk_bytes)
                .map_err(|e| format!("invalid delegate key bincode: {e}"))?;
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
                params: Parameters::from(Vec::new()),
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
                    let mut replies = Vec::new();
                    for msg in values {
                        if let OutboundDelegateMsg::ApplicationMessage(app_msg) = msg {
                            if let Ok(rep) = cbor_decode_strict::<DelegateReply>(&app_msg.payload) {
                                replies.push(serde_json::to_value(&rep).unwrap_or_default());
                            } else {
                                replies.push(serde_json::json!({
                                    "raw_hex": encode_hex(&app_msg.payload),
                                }));
                            }
                        }
                    }
                    Ok(serde_json::json!({
                        "kind": "delegate_response",
                        "delegate_key_hex": encode_hex(key.bytes()),
                        "replies": replies,
                    }))
                }
                Ok(other) => Ok(serde_json::json!({
                    "kind": "other",
                    "detail": format!("{other:?}"),
                })),
            }
        }
        RpcRequest::EncodeLayerContractState {
            creator_seed_hex,
            area_km2_e2,
            tier,
            weight_class,
            vocab_id_hex,
            point_pow_floor_q8,
            min_creation_pow_q8,
            canary_seq,
            canary_ts,
            canary_cadence_days,
        } => {
            let seed_bytes = decode_hex(&creator_seed_hex).map_err(|e| e.to_string())?;
            let seed: [u8; 32] = seed_bytes
                .try_into()
                .map_err(|_| "creator_seed_hex must be 32 bytes".to_string())?;
            let creator_pk = public_key_from_seed(&seed);
            let ldi_tier = parse_tier(tier)?;
            let wc = if weight_class.eq_ignore_ascii_case("heavy") {
                WeightClass::Heavy
            } else {
                WeightClass::Light
            };
            let mut g = LayerGenesis {
                version: 1,
                creator_pk,
                zone_cells: if ldi_tier == LdiTier::Global {
                    BTreeSet::from([0u64])
                } else {
                    BTreeSet::from([0x821e_a7ff_ffff_ffffu64])
                },
                area_km2_e2,
                ldi_tier,
                weight_class: wc,
                vocab_id: parse_hash32(&vocab_id_hex)?,
                point_pow_floor_q8,
                co_mod_activation_points: 50,
                abandonment_grace_days: 30,
                parent_layer_id: None,
                parent_snapshot_tips: Vec::new(),
                inherited_filter_ref: None,
                creation_pow: PowProof::default(),
                sig_algo: SIG_ALGO_ED25519,
                creator_sig: Sig64::ZERO,
            };
            g.creation_pow = solve_pow(&g.pow_challenge(), min_creation_pow_q8, 0, 2_000_000)
                .ok_or_else(|| "genesis PoW did not finish within 2M iterations".to_string())?;
            g.creator_sig = sign_ed25519(&seed, &g.signing_bytes()).1;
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

            let mut canaries = BTreeMap::<PubKey, SignedOwnerCanary>::new();
            if canary_seq > 0 {
                let anchor = Hash32(*blake3::hash(&canary_ts.to_le_bytes()).as_bytes());
                let mut c = SignedOwnerCanary {
                    layer_id: lid,
                    owner_pk: creator_pk,
                    seq: canary_seq,
                    declared_ts: canary_ts,
                    cadence_days: canary_cadence_days,
                    freshness_anchors: [anchor, anchor],
                    status_flags: 0,
                    sig_algo: SIG_ALGO_ED25519,
                    sig: Sig64::ZERO,
                };
                c.sig = sign_ed25519(&seed, &c.signing_bytes()).1;
                canaries.insert(creator_pk, c);
            }

            #[derive(Serialize)]
            struct LayerStateWire {
                canaries: BTreeMap<PubKey, SignedOwnerCanary>,
                co_mod_certs: BTreeMap<Hash32, ()>,
                co_mod_revocations: BTreeMap<Hash32, ()>,
                pow_ratchets: BTreeMap<u32, ()>,
                successions: BTreeMap<Hash32, ()>,
            }
            let state = LayerStateWire {
                canaries,
                co_mod_certs: BTreeMap::new(),
                co_mod_revocations: BTreeMap::new(),
                pow_ratchets: BTreeMap::new(),
                successions: BTreeMap::new(),
            };
            let params_cbor = cbor_encode_canonical(&params)?;
            let state_cbor = cbor_encode_canonical(&state)?;
            Ok(serde_json::json!({
                "layer_id_hex": lid.to_hex(),
                "creator_pk_hex": creator_pk.to_hex(),
                "params_hex": encode_hex(&params_cbor),
                "state_hex": encode_hex(&state_cbor),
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
