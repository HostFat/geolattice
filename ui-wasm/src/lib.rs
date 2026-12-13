//! Zero-`wasm-bindgen` browser WASM bridge exposing `geolattice-common`
//! (BLAKE3 `target_q8` PoW, unified ranking `S`, governance quorums,
//! EXIF sanitization, hybrid PQ `ML-KEM-768 + X25519 + XChaCha20-Poly1305`,
//! and canonical CBOR point/fork helpers) over a minimal C-ABI JSON RPC.

use geolattice_common::canonical::{
    cbor_encode_canonical, decode_hex, encode_hex, Hash32, Sig64,
};
use geolattice_common::crypto::{public_key_from_seed, sign_ed25519, SIG_ALGO_ED25519};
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
    Coord, Geometry, PointBody, PointHeader, PointImmutable, ProvenanceTier,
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
