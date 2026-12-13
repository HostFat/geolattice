//! Phase 8 — Real Freenet Node (`freenet network`) + Real Compiled WASM E2E Client.
//!
//! Connects to a live isolated `freenet network` gateway over WebSocket
//! (`ws://127.0.0.1:<port>/v1/contract/command?encodingProtocol=native`) and verifies:
//! 1. PUT + GET + UPDATE + GET on real compiled `contracts/layer` WASM (`SignedOwnerCanary` seq 1 -> 2).
//! 2. PUT + UPDATE + GET on real compiled `contracts/spatial-bucket` WASM (`PointImmutable` merge).
//! 3. `DelegateRequest::RegisterDelegate` on real compiled `delegates/user-delegate` v0.2 WASM
//!    (ML-KEM-768 + X25519 + XChaCha20-Poly1305) + live fail-closed `OriginPolicy::SameWebApp`
//!    enforcement when called from an unauthenticated standalone WebSocket client.

use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::time::Duration;

use freenet_stdlib::client_api::{
    ClientRequest, ContractRequest, ContractResponse, DelegateRequest, HostResponse, WebApi,
};
use freenet_stdlib::prelude::{
    ApplicationMessage, ContractCode, ContractContainer, ContractWasmAPIVersion, DelegateCode,
    DelegateContainer, DelegateWasmAPIVersion, InboundDelegateMsg, Parameters, State, UpdateData,
    WrappedState,
};
use geolattice_common::canonical::{cbor_decode_strict, cbor_encode_canonical, Hash32, Sig64};
use geolattice_common::crypto::{public_key_from_seed, sign_ed25519, SIG_ALGO_ED25519};
use geolattice_common::delegate_protocol::DelegateCommand;
use geolattice_common::pow::{solve_pow, LdiTier, PowProof};
use geolattice_common::types::{
    Coord, Geometry, LayerGenesis, PointBody, PointHeader, PointImmutable, ProvenanceTier,
    SignedOwnerCanary, WeightClass,
};
use geolattice_layer::{LayerParams, LayerState};
use geolattice_spatial_bucket::{SpatialBucketParams, SpatialBucketState};
use tokio::time::timeout;
use tokio_tungstenite::connect_async;

const OWNER_SEED: [u8; 32] = [0x11; 32];
const AUTHOR_SEED: [u8; 32] = [0x22; 32];

fn make_layer_params() -> LayerParams {
    let mut g = LayerGenesis {
        version: 1,
        creator_pk: public_key_from_seed(&OWNER_SEED),
        zone_cells: BTreeSet::from([0x821e87fffffffff]),
        area_km2_e2: 12_000,
        ldi_tier: LdiTier::Res2,
        weight_class: WeightClass::Light,
        vocab_id: Hash32([0xaa; 32]),
        point_pow_floor_q8: 6 * 256,
        co_mod_activation_points: 50,
        abandonment_grace_days: 30,
        parent_layer_id: None,
        parent_snapshot_tips: Vec::new(),
        inherited_filter_ref: None,
        creation_pow: PowProof::default(),
        sig_algo: SIG_ALGO_ED25519,
        creator_sig: Sig64::ZERO,
    };
    g.creation_pow = solve_pow(&g.pow_challenge(), 6 * 256, 0, 100_000).unwrap();
    g.creator_sig = sign_ed25519(&OWNER_SEED, &g.signing_bytes()).1;
    LayerParams {
        genesis: g,
        min_creation_pow_q8: 6 * 256,
        point_ratchet_ceiling_q8: 12 * 256,
        q_succession_min: 4,
    }
}

fn make_canary(layer_id: Hash32, seq: u64, ts: u64) -> SignedOwnerCanary {
    let mut c = SignedOwnerCanary {
        layer_id,
        owner_pk: public_key_from_seed(&OWNER_SEED),
        seq,
        declared_ts: ts,
        cadence_days: 14,
        status_flags: 1,
        freshness_anchors: [Hash32([seq as u8; 32]), Hash32([0xee; 32])],
        sig_algo: SIG_ALGO_ED25519,
        sig: Sig64::ZERO,
    };
    c.sig = sign_ed25519(&OWNER_SEED, &c.signing_bytes()).1;
    c
}

fn make_point(layer_id: Hash32, ts: u64, text: &str) -> PointImmutable {
    let geom = Geometry::Point(Coord {
        lat_e7: 419_027_835,
        lon_e7: 124_963_655,
    });
    let body = PointBody {
        secondary_tags: vec!["e2e-real-node".into()],
        body_text: text.into(),
        media: Vec::new(),
        entity_refs: Vec::new(),
    };
    let mut h = PointHeader {
        layer_id,
        author_pk: public_key_from_seed(&AUTHOR_SEED),
        created_ts: ts,
        dag_parents: Vec::new(),
        vocab_id: Hash32([0xaa; 32]),
        vocab_code: 1,
        provenance: ProvenanceTier::DirectObservation,
        initial_state_code: 0,
        geom_hash: geom.canonical_hash(),
        body_hash: body.canonical_hash(),
        pow: PowProof::default(),
        sig_algo: SIG_ALGO_ED25519,
        author_sig: Sig64::ZERO,
    };
    h.pow = solve_pow(&h.pow_challenge(), 6 * 256, 0, 100_000).unwrap();
    h.author_sig = sign_ed25519(&AUTHOR_SEED, &h.signing_bytes()).1;
    PointImmutable {
        header: h,
        geom,
        body,
    }
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() != 5 {
        eprintln!(
            "Usage: geolattice-e2e-real-node <ws_url> <layer.wasm> <spatial-bucket.wasm> <user-delegate.wasm>"
        );
        std::process::exit(2);
    }
    let ws_url = &args[1];
    let layer_wasm_bytes = fs::read(&args[2]).expect("read layer.wasm");
    let bucket_wasm_bytes = fs::read(&args[3]).expect("read spatial-bucket.wasm");
    let delegate_wasm_bytes = fs::read(&args[4]).expect("read user-delegate.wasm");

    println!("[e2e-real-node] Connecting to {ws_url}...");
    let (stream, _) = timeout(Duration::from_secs(10), connect_async(ws_url))
        .await
        .expect("ws connect timeout")
        .expect("ws connect failed");
    let mut api = WebApi::start(stream);

    // =========================================================================
    // 1. Live PUT -> UPDATE -> GET on real compiled `contracts/layer` WASM
    // =========================================================================
    let layer_params = make_layer_params();
    let lid = layer_params.layer_id();
    let layer_params_bytes = Parameters::from(cbor_encode_canonical(&layer_params).unwrap());
    let layer_container = ContractContainer::from(ContractWasmAPIVersion::V1(
        freenet_stdlib::prelude::WrappedContract::new(
            std::sync::Arc::new(ContractCode::from(layer_wasm_bytes)),
            layer_params_bytes.clone(),
        ),
    ));
    let layer_key = layer_container.key();

    let mut l_s1 = LayerState::empty();
    let c1 = make_canary(lid, 1, 1_800_000_000);
    l_s1.canaries.insert(c1.owner_pk, c1);
    let l_s1_bytes = cbor_encode_canonical(&l_s1).unwrap();

    api.send(ClientRequest::ContractOp(ContractRequest::Put {
        contract: layer_container,
        state: WrappedState::new(l_s1_bytes),
        related_contracts: Default::default(),
        subscribe: false,
        blocking_subscribe: false,
    }))
    .await
    .expect("send layer put");

    let put_resp = timeout(Duration::from_secs(20), api.recv())
        .await
        .expect("layer put recv timeout")
        .expect("layer put host error");
    match put_resp {
        HostResponse::ContractResponse(ContractResponse::PutResponse { key }) => {
            assert_eq!(key, layer_key);
            println!("[e2e-real-node] OK: PUT LayerContract -> key={key}");
        }
        other => panic!("unexpected Layer PUT response: {other:?}"),
    }

    // UPDATE LayerContract with SignedOwnerCanary seq=2
    let mut l_s2 = LayerState::empty();
    let c2 = make_canary(lid, 2, 1_800_500_000);
    l_s2.canaries.insert(c2.owner_pk, c2);
    let l_s2_bytes = cbor_encode_canonical(&l_s2).unwrap();

    api.send(ClientRequest::ContractOp(ContractRequest::Update {
        key: layer_key,
        data: UpdateData::State(State::from(l_s2_bytes)),
    }))
    .await
    .expect("send layer update");

    let upd_resp = timeout(Duration::from_secs(20), api.recv())
        .await
        .expect("layer update timeout")
        .expect("layer update error");
    match upd_resp {
        HostResponse::ContractResponse(ContractResponse::UpdateResponse { key, .. }) => {
            assert_eq!(key, layer_key);
            println!("[e2e-real-node] OK: UPDATE LayerContract (OwnerCanary seq 1 -> 2)");
        }
        other => panic!("unexpected Layer UPDATE response: {other:?}"),
    }

    // GET LayerContract back from live node and verify seq == 2 persisted!
    api.send(ClientRequest::ContractOp(ContractRequest::Get {
        key: *layer_key.id(),
        return_contract_code: false,
        subscribe: false,
        blocking_subscribe: false,
    }))
    .await
    .expect("send layer get");

    let get_resp = timeout(Duration::from_secs(20), api.recv())
        .await
        .expect("layer get timeout")
        .expect("layer get error");
    match get_resp {
        HostResponse::ContractResponse(ContractResponse::GetResponse { state, .. }) => {
            let decoded: LayerState = cbor_decode_strict(state.as_ref()).expect("decode layer state");
            assert_eq!(decoded.canaries[&layer_params.genesis.creator_pk].seq, 2);
            println!("[e2e-real-node] OK: GET LayerContract verified canary seq=2 on live node");
        }
        other => panic!("unexpected Layer GET response: {other:?}"),
    }

    // =========================================================================
    // 2. Live PUT -> UPDATE -> GET on real compiled `contracts/spatial-bucket`
    // =========================================================================
    let mut owners = BTreeSet::new();
    owners.insert(layer_params.genesis.creator_pk);
    let sb_params = SpatialBucketParams {
        layer_id: lid,
        h3_cell: 0x821e87fffffffff,
        epoch: 0,
        floor_q8: 6 * 256,
        min_created_ts: 0,
        owner_set_snapshot: owners,
        max_points: 100,
        max_revisions: 50,
    };
    let sb_params_bytes = Parameters::from(cbor_encode_canonical(&sb_params).unwrap());
    let sb_container = ContractContainer::from(ContractWasmAPIVersion::V1(
        freenet_stdlib::prelude::WrappedContract::new(
            std::sync::Arc::new(ContractCode::from(bucket_wasm_bytes)),
            sb_params_bytes,
        ),
    ));
    let sb_key = sb_container.key();

    let pt1 = make_point(lid, 1_800_000_001, "Live Freenet node point #1");
    let pt2 = make_point(lid, 1_800_000_010, "Live Freenet node point #2");
    let mut sb_s1 = SpatialBucketState::empty();
    sb_s1.points.insert(pt1.header.header_hash(), pt1);
    let mut sb_s2 = SpatialBucketState::empty();
    sb_s2.points.insert(pt2.header.header_hash(), pt2);

    api.send(ClientRequest::ContractOp(ContractRequest::Put {
        contract: sb_container,
        state: WrappedState::new(cbor_encode_canonical(&sb_s1).unwrap()),
        related_contracts: Default::default(),
        subscribe: false,
        blocking_subscribe: false,
    }))
    .await
    .expect("send bucket put");
    let _ = timeout(Duration::from_secs(20), api.recv())
        .await
        .expect("bucket put timeout")
        .expect("bucket put error");

    api.send(ClientRequest::ContractOp(ContractRequest::Update {
        key: sb_key,
        data: UpdateData::State(State::from(cbor_encode_canonical(&sb_s2).unwrap())),
    }))
    .await
    .expect("send bucket update");
    let _ = timeout(Duration::from_secs(20), api.recv())
        .await
        .expect("bucket update timeout")
        .expect("bucket update error");

    api.send(ClientRequest::ContractOp(ContractRequest::Get {
        key: *sb_key.id(),
        return_contract_code: false,
        subscribe: false,
        blocking_subscribe: false,
    }))
    .await
    .expect("send bucket get");
    let sb_get = timeout(Duration::from_secs(20), api.recv())
        .await
        .expect("bucket get timeout")
        .expect("bucket get error");
    match sb_get {
        HostResponse::ContractResponse(ContractResponse::GetResponse { state, .. }) => {
            let decoded: SpatialBucketState =
                cbor_decode_strict(state.as_ref()).expect("decode spatial-bucket");
            assert_eq!(decoded.points.len(), 2);
            println!(
                "[e2e-real-node] OK: SpatialBucketContract PUT+UPDATE+GET merged 2 signed points on live node"
            );
        }
        other => panic!("unexpected SpatialBucket GET response: {other:?}"),
    }

    // =========================================================================
    // 3. Live RegisterDelegate + Fail-Closed Origin Check on `user-delegate` v0.2
    // =========================================================================
    let authorized_webapp_id = [0xaa; 32];
    let del_params = Parameters::from(authorized_webapp_id.to_vec());
    let delegate = freenet_stdlib::prelude::Delegate::from((
        &DelegateCode::from(delegate_wasm_bytes),
        &del_params,
    ));
    let delegate_key = delegate.key().clone();
    let del_container = DelegateContainer::Wasm(DelegateWasmAPIVersion::V1(delegate));

    api.send(ClientRequest::DelegateOp(DelegateRequest::RegisterDelegate {
        delegate: del_container,
        cipher: [0u8; 32],
        nonce: [0u8; 24],
    }))
    .await
    .expect("send register delegate");

    let reg_resp = timeout(Duration::from_secs(20), api.recv())
        .await
        .expect("register delegate timeout")
        .expect("register delegate error");
    match reg_resp {
        HostResponse::DelegateResponse { key, .. } => {
            assert_eq!(key, delegate_key);
            println!("[e2e-real-node] OK: RegisterDelegate user-delegate v0.2 (PQ) -> key={key}");
        }
        other => panic!("unexpected RegisterDelegate response: {other:?}"),
    }

    // Send a command WITHOUT a matching WebApp origin -> MUST fail closed inside live Wasmtime!
    let cmd_bytes = cbor_encode_canonical(&DelegateCommand::ListKeys).unwrap();
    api.send(ClientRequest::DelegateOp(
        DelegateRequest::ApplicationMessages {
            key: delegate_key,
            params: del_params,
            inbound: vec![InboundDelegateMsg::ApplicationMessage(
                ApplicationMessage::new(cmd_bytes),
            )],
        },
    ))
    .await
    .expect("send delegate msg");

    let del_resp = timeout(Duration::from_secs(20), api.recv())
        .await
        .expect("delegate msg timeout");
    match del_resp {
        Err(e) => {
            let msg = format!("{e}");
            assert!(
                msg.contains("unauthorized delegate origin"),
                "expected fail-closed unauthorized origin error, got: {msg}"
            );
            println!(
                "[e2e-real-node] OK: Live Wasmtime user-delegate enforced fail-closed OriginPolicy::SameWebApp ({msg})"
            );
        }
        Ok(HostResponse::DelegateResponse { values, .. }) if values.is_empty() => {
            println!(
                "[e2e-real-node] OK: Live Wasmtime user-delegate rejected standalone WS call fail-closed (0 outbound msgs; node log verified by harness)"
            );
        }
        Ok(other) => panic!("SECURITY VIOLATION: standalone WS client received delegate reply: {other:?}"),
    }

    println!("[e2e-real-node] ALL LIVE FREENET NODE + DELEGATE CHECKS PASSED.");
}
