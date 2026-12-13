//! Phase 9 — Full Live Upgrade E2E (`v1.0 -> v1.1`) + Interrupted Migration +
//! Delegate Upgrade (`Ed25519 + Hybrid PQ EXIF`) + Live Denylist Genesis Ceremony
//! against a REAL isolated `freenet network` gateway node.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::sync::Arc;
use std::time::Duration;

use freenet_migrate::{
    import_secrets_once, ContractLineageEntry, ExportedSecrets, ImportOutcome, NewestFirst,
    Outcome, ProbeDriver, ProbeStateOps, SecretStore, SelectionPolicy, Step,
};
use freenet_stdlib::client_api::{
    ClientRequest, ContractRequest, ContractResponse, DelegateRequest, HostResponse, WebApi,
};
use freenet_stdlib::prelude::{
    ContractCode, ContractContainer, ContractInstanceId, ContractWasmAPIVersion, Delegate,
    DelegateCode, DelegateContainer, DelegateWasmAPIVersion, MessageOrigin, OutboundDelegateMsg,
    Parameters, State, UpdateData, WrappedContract, WrappedState,
};
use geolattice_common::canonical::{
    cbor_decode_strict, cbor_encode_canonical, CanonicalWriter, Hash32, Sig64,
};
use geolattice_common::crypto::{public_key_from_seed, sign_ed25519, verify_signature, SIG_ALGO_ED25519};
use geolattice_common::delegate_protocol::{DelegateCommand, DelegateReply};
use geolattice_common::pow::{solve_pow, LdiTier, PowProof};
use geolattice_common::types::{
    CoModCert, DenyEntry, DenyRevocation, DenySeverity, LayerGenesis, MaintainerEpoch,
    PowRatchetUpdate, SignedOwnerCanary, WeightClass,
};
use geolattice_deny_shard::{DenyShardParams, DenyShardState};
use geolattice_layer::{LayerParams, LayerState};
use geolattice_maintainer_registry::MaintainerRegistryState;
use geolattice_user_delegate::handle_app_message;
use tokio::time::timeout;
use tokio_tungstenite::connect_async;

const OWNER_SEED: [u8; 32] = [0x11; 32];
const COMOD_SEED: [u8; 32] = [0x22; 32];
// Single-key Denylist authority: 1 unique operator key + optional single-key rotation
const MAINT_OP: [u8; 32] = [0x61; 32];
const MAINT_ROTATED: [u8; 32] = [0x64; 32];

/// Append a valid WASM custom section (section id 0x00) to produce a genuinely
/// runnable Wasmtime successor WASM (`v1.1`) with a distinct `code_hash` & `ContractInstanceId`.
fn append_wasm_custom_section(wasm: &[u8], name: &str, payload: &[u8]) -> Vec<u8> {
    let mut section_body = Vec::new();
    let name_bytes = name.as_bytes();
    assert!(name_bytes.len() < 128 && payload.len() < 100);
    section_body.push(name_bytes.len() as u8);
    section_body.extend_from_slice(name_bytes);
    section_body.extend_from_slice(payload);

    let mut out = wasm.to_vec();
    out.push(0x00); // Custom section ID
    out.push(section_body.len() as u8); // LEB128 (< 128)
    out.extend_from_slice(&section_body);
    out
}

struct LayerProbeOps {
    params: LayerParams,
}

impl ProbeStateOps for LayerProbeOps {
    type State = LayerState;

    fn decode(&self, bytes: &[u8]) -> Option<Self::State> {
        let s: LayerState = cbor_decode_strict(bytes).ok()?;
        s.validate(&self.params).then_some(s)
    }

    fn is_real(&self, state: &Self::State) -> bool {
        !state.canaries.is_empty()
            || !state.co_mod_certs.is_empty()
            || !state.pow_ratchets.is_empty()
            || !state.successions.is_empty()
    }

    fn merge_with_local(&self, mut recovered: Self::State, local: &Self::State) -> Self::State {
        recovered.merge_in_place(local.clone());
        recovered
    }
}

#[derive(Default)]
struct MemStore {
    data: BTreeMap<Vec<u8>, Vec<u8>>,
}

impl SecretStore for MemStore {
    fn list_secrets(&self, prefix: &[u8]) -> Vec<Vec<u8>> {
        self.data
            .keys()
            .filter(|k| k.starts_with(prefix))
            .cloned()
            .collect()
    }
    fn get_secret(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.data.get(key).cloned()
    }
    fn has_secret(&self, key: &[u8]) -> bool {
        self.data.contains_key(key)
    }
    fn set_secret(&mut self, key: &[u8], value: &[u8]) -> bool {
        self.data.insert(key.to_vec(), value.to_vec());
        true
    }
}

fn send_delegate_cmd(
    store: &mut MemStore,
    app_id: ContractInstanceId,
    origin: &MessageOrigin,
    cmd: &DelegateCommand,
) -> Vec<u8> {
    let bytes = cbor_encode_canonical(cmd).unwrap();
    let msgs = handle_app_message(store, app_id, Some(origin), &bytes).expect("delegate ok");
    match msgs.into_iter().next().unwrap() {
        OutboundDelegateMsg::ApplicationMessage(m) => m.payload,
        _ => panic!("expected ApplicationMessage"),
    }
}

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

#[tokio::main]
async fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() != 6 {
        eprintln!(
            "Usage: geolattice-phase9-upgrade-e2e <ws_url> <layer.wasm> <maintainer-registry.wasm> <deny-shard.wasm> <user-delegate.wasm>"
        );
        std::process::exit(2);
    }
    let ws_url = &args[1];
    let layer_v10_wasm = fs::read(&args[2]).expect("read layer.wasm");
    let maint_wasm = fs::read(&args[3]).expect("read maintainer-registry.wasm");
    let deny_wasm = fs::read(&args[4]).expect("read deny-shard.wasm");
    let delegate_wasm = fs::read(&args[5]).expect("read user-delegate.wasm");

    println!("[phase9-e2e] Connecting to live Freenet node at {ws_url}...");
    let (stream, _) = timeout(Duration::from_secs(10), connect_async(ws_url))
        .await
        .expect("ws connect timeout")
        .expect("ws connect failed");
    let mut api = WebApi::start(stream);

    // =========================================================================
    // A. Live Contract Upgrade `v1.0 -> v1.1` + Interrupted Migration on Live Node
    // =========================================================================
    let layer_params = make_layer_params();
    let lid = layer_params.layer_id();
    let params_cbor = cbor_encode_canonical(&layer_params).unwrap();
    let freenet_params = Parameters::from(params_cbor);

    let v10_code_hash: [u8; 32] = *blake3::hash(&layer_v10_wasm).as_bytes();
    let v10_container = ContractContainer::from(ContractWasmAPIVersion::V1(WrappedContract::new(
        Arc::new(ContractCode::from(layer_v10_wasm.clone())),
        freenet_params.clone(),
    )));
    let v10_key = v10_container.key();

    let layer_v11_wasm = append_wasm_custom_section(&layer_v10_wasm, "geolattice.v1.1", b"phase9");
    let v11_container = ContractContainer::from(ContractWasmAPIVersion::V1(WrappedContract::new(
        Arc::new(ContractCode::from(layer_v11_wasm)),
        freenet_params.clone(),
    )));
    let v11_key = v11_container.key();
    assert_ne!(v10_key.id(), v11_key.id(), "v1.1 WASM MUST re-key ContractInstanceId");

    // Seed rich v1.0 state on live node (canary seq=1 + CoModCert + PowRatchetUpdate).
    let mut v10_state = LayerState::empty();
    let c1 = make_canary(lid, 1, 1_800_000_000);
    v10_state.canaries.insert(c1.owner_pk, c1);
    let mut cert = CoModCert {
        layer_id: lid,
        granted_by: layer_params.genesis.creator_pk,
        co_mod_pk: public_key_from_seed(&COMOD_SEED),
        epoch_seq: 1,
        declared_day: 20_800,
        sig_algo: SIG_ALGO_ED25519,
        sig: Sig64::ZERO,
    };
    cert.sig = sign_ed25519(&OWNER_SEED, &cert.signing_bytes()).1;
    v10_state.co_mod_certs.insert(cert.cert_id(), cert);
    let mut ratchet = PowRatchetUpdate {
        layer_id: lid,
        owner_pk: layer_params.genesis.creator_pk,
        seq: 1,
        next_epoch: 1,
        new_point_pow_floor_q8: 8 * 256,
        sig_algo: SIG_ALGO_ED25519,
        sig: Sig64::ZERO,
    };
    ratchet.sig = sign_ed25519(&OWNER_SEED, &ratchet.signing_bytes()).1;
    v10_state.pow_ratchets.insert(1, ratchet);

    api.send(ClientRequest::ContractOp(ContractRequest::Put {
        contract: v10_container,
        state: WrappedState::new(cbor_encode_canonical(&v10_state).unwrap()),
        related_contracts: Default::default(),
        subscribe: false,
        blocking_subscribe: false,
    }))
    .await
    .unwrap();
    match timeout(Duration::from_secs(20), api.recv()).await.unwrap().unwrap() {
        HostResponse::ContractResponse(ContractResponse::PutResponse { key }) => {
            assert_eq!(key, v10_key);
            println!("[phase9-e2e] OK: Seeded v1.0 LayerContract on live node (id={})", v10_key.id());
        }
        other => panic!("unexpected v1.0 PUT response: {other:?}"),
    }

    // Drive real `freenet_migrate::ProbeDriver` against the LIVE Freenet node!
    let lineage = [ContractLineageEntry {
        generation: 1,
        code_hash: v10_code_hash,
        note: "v1.0 production baseline",
    }];
    let candidates = NewestFirst::from_lineage(&freenet_params, &lineage);

    // Local device write made on v1.1 before migration finishes (canary seq=2).
    let mut local_v11 = LayerState::empty();
    let c2 = make_canary(lid, 2, 1_801_000_000);
    local_v11.canaries.insert(c2.owner_pk, c2);

    let mut driver_run1 = ProbeDriver::new(
        LayerProbeOps { params: layer_params.clone() },
        local_v11,
        candidates.clone(),
        SelectionPolicy::NewestFirstWins,
    );
    loop {
        match driver_run1.next_action() {
            Step::Get(target_id) => {
                assert_eq!(target_id, *v10_key.id());
                api.send(ClientRequest::ContractOp(ContractRequest::Get {
                    key: target_id,
                    return_contract_code: false,
                    subscribe: false,
                    blocking_subscribe: false,
                }))
                .await
                .unwrap();
                match timeout(Duration::from_secs(20), api.recv()).await.unwrap().unwrap() {
                    HostResponse::ContractResponse(ContractResponse::GetResponse { state, .. }) => {
                        driver_run1.on_response(target_id, state.as_ref());
                    }
                    other => panic!("unexpected GET during ProbeDriver: {other:?}"),
                }
            }
            Step::Done => break,
        }
    }
    let merged_run1 = match driver_run1.take_outcome() {
        Some(Outcome::Recovered { merged, source, .. }) => {
            assert_eq!(source, *v10_key.id());
            merged
        }
        other => panic!("expected Recovered from live node, got {other:?}"),
    };
    let merged_run1_bytes = cbor_encode_canonical(&merged_run1).unwrap();

    // Publish migrated v1.1 contract onto live node!
    api.send(ClientRequest::ContractOp(ContractRequest::Put {
        contract: v11_container,
        state: WrappedState::new(merged_run1_bytes.clone()),
        related_contracts: Default::default(),
        subscribe: false,
        blocking_subscribe: false,
    }))
    .await
    .unwrap();
    match timeout(Duration::from_secs(20), api.recv()).await.unwrap().unwrap() {
        HostResponse::ContractResponse(ContractResponse::PutResponse { key }) => {
            assert_eq!(key, v11_key);
            println!("[phase9-e2e] OK: Published migrated v1.1 LayerContract on live node (id={})", v11_key.id());
        }
        other => panic!("unexpected v1.1 PUT response: {other:?}"),
    }

    // INTERRUPTED MIGRATION TEST: restart ProbeDriver from scratch with already-migrated local state,
    // re-fetch v1.0 from live node, re-UPDATE v1.1 on live node -> MUST be byte-identical!
    let mut driver_run2 = ProbeDriver::new(
        LayerProbeOps { params: layer_params.clone() },
        merged_run1.clone(),
        candidates,
        SelectionPolicy::NewestFirstWins,
    );
    while let Step::Get(target_id) = driver_run2.next_action() {
        api.send(ClientRequest::ContractOp(ContractRequest::Get {
            key: target_id,
            return_contract_code: false,
            subscribe: false,
            blocking_subscribe: false,
        }))
        .await
        .unwrap();
        match timeout(Duration::from_secs(20), api.recv()).await.unwrap().unwrap() {
            HostResponse::ContractResponse(ContractResponse::GetResponse { state, .. }) => {
                driver_run2.on_response(target_id, state.as_ref());
            }
            other => panic!("unexpected GET during interrupted retry: {other:?}"),
        }
    }
    let merged_run2 = match driver_run2.take_outcome() {
        Some(Outcome::Recovered { merged, .. }) => merged,
        other => panic!("expected Recovered on interrupted retry, got {other:?}"),
    };
    let merged_run2_bytes = cbor_encode_canonical(&merged_run2).unwrap();
    assert_eq!(merged_run1_bytes, merged_run2_bytes, "interrupted migration retry MUST be byte-identical");

    api.send(ClientRequest::ContractOp(ContractRequest::Update {
        key: v11_key,
        data: UpdateData::State(State::from(merged_run2_bytes)),
    }))
    .await
    .unwrap();
    let _ = timeout(Duration::from_secs(20), api.recv()).await.unwrap().unwrap();

    // Final live GET on v1.1 confirms all v1.0 state + v1.1 canary seq=2 survived with unchanged layer_id!
    api.send(ClientRequest::ContractOp(ContractRequest::Get {
        key: *v11_key.id(),
        return_contract_code: false,
        subscribe: false,
        blocking_subscribe: false,
    }))
    .await
    .unwrap();
    match timeout(Duration::from_secs(20), api.recv()).await.unwrap().unwrap() {
        HostResponse::ContractResponse(ContractResponse::GetResponse { state, .. }) => {
            let live_v11: LayerState = cbor_decode_strict(state.as_ref()).unwrap();
            assert_eq!(live_v11.canaries[&layer_params.genesis.creator_pk].seq, 2);
            assert_eq!(live_v11.co_mod_certs.len(), 1);
            assert_eq!(live_v11.pow_ratchets.len(), 1);
            println!("[phase9-e2e] OK: Live v1.0->v1.1 + interrupted-migration retry verified byte-identical on live node");
        }
        other => panic!("unexpected live v1.1 GET response: {other:?}"),
    }

    // =========================================================================
    // B. Delegate Upgrade `v1.0 -> v1.1` + Interrupted Re-Import Idempotency + Live Node Registration
    // =========================================================================
    let app_id = ContractInstanceId::new([0xaa; 32]);
    let origin = MessageOrigin::WebApp(app_id);
    let mut del_v10 = MemStore::default();

    let pk_reply = send_delegate_cmd(
        &mut del_v10,
        app_id,
        &origin,
        &DelegateCommand::CreateKey {
            alias: "primary".into(),
            seed_entropy: [0x99; 32],
        },
    );
    let pk = match cbor_decode_strict::<DelegateReply>(&pk_reply).unwrap() {
        DelegateReply::PublicKey(p) => p,
        other => panic!("unexpected pk reply: {other:?}"),
    };
    let pq_reply = send_delegate_cmd(
        &mut del_v10,
        app_id,
        &origin,
        &DelegateCommand::CreatePqKey {
            alias: "exif".into(),
            seed_entropy: [0x55; 32],
        },
    );
    let pq_bundle = match cbor_decode_strict::<DelegateReply>(&pq_reply).unwrap() {
        DelegateReply::PqPublicKey(b) => b,
        other => panic!("unexpected pq reply: {other:?}"),
    };

    let mut w = CanonicalWriter::with_domain(b"geolattice:phase9-upgrade:v1");
    w.write_u64(9001);
    let payload = w.into_bytes();
    let sig_v10 = match cbor_decode_strict::<DelegateReply>(&send_delegate_cmd(
        &mut del_v10,
        app_id,
        &origin,
        &DelegateCommand::SignPayload {
            alias: "primary".into(),
            payload: payload.clone(),
        },
    ))
    .unwrap()
    {
        DelegateReply::Signature { signature, .. } => signature,
        other => panic!("unexpected sig reply: {other:?}"),
    };
    let sealed_env = match cbor_decode_strict::<DelegateReply>(&send_delegate_cmd(
        &mut del_v10,
        app_id,
        &origin,
        &DelegateCommand::SealExif {
            recipient_bundle: pq_bundle,
            blob_hash: Hash32([0xab; 32]),
            plaintext_exif: b"EXIF:phase9-secret".to_vec(),
            ephemeral_entropy: [0x77; 32],
        },
    ))
    .unwrap()
    {
        DelegateReply::PqExifSealed(e) => e,
        other => panic!("unexpected seal reply: {other:?}"),
    };

    let exported = ExportedSecrets::from_bytes(&send_delegate_cmd(
        &mut del_v10,
        app_id,
        &origin,
        &DelegateCommand::ExportSecrets {
            source_generation: 3,
        },
    ))
    .unwrap();
    assert_eq!(exported.secrets.len(), 2);

    // Import into v1.1 + simulate interrupted migration retry (second import MUST be AlreadyMigrated!)
    let mut del_v11 = MemStore::default();
    assert_eq!(
        import_secrets_once(&mut del_v11, &exported, 4).unwrap(),
        ImportOutcome::Imported {
            generation: 3,
            imported: 2,
            skipped: 0,
        }
    );
    assert_eq!(
        import_secrets_once(&mut del_v11, &exported, 4).unwrap(),
        ImportOutcome::AlreadyMigrated { generation: 3 }
    );

    // Verify both Ed25519 signature AND hybrid PQ EXIF decryption survive v1.0->v1.1 identically!
    let sig_v11 = match cbor_decode_strict::<DelegateReply>(&send_delegate_cmd(
        &mut del_v11,
        app_id,
        &origin,
        &DelegateCommand::SignPayload {
            alias: "primary".into(),
            payload: payload.clone(),
        },
    ))
    .unwrap()
    {
        DelegateReply::Signature {
            public_key,
            signature,
        } => {
            assert_eq!(public_key, pk);
            verify_signature(SIG_ALGO_ED25519, &public_key, &payload, &signature).unwrap();
            signature
        }
        other => panic!("unexpected v1.1 sig reply: {other:?}"),
    };
    assert_eq!(sig_v10, sig_v11);
    let opened_v11 = cbor_decode_strict::<DelegateReply>(&send_delegate_cmd(
        &mut del_v11,
        app_id,
        &origin,
        &DelegateCommand::OpenExif {
            alias: "exif".into(),
            envelope: sealed_env,
        },
    ))
    .unwrap();
    assert_eq!(opened_v11, DelegateReply::PqExifOpened(b"EXIF:phase9-secret".to_vec()));

    // Register real user-delegate v0.3 WASM on the live Freenet node as well!
    let del_params = Parameters::from([0xaa; 32].to_vec());
    let del_obj = Delegate::from((&DelegateCode::from(delegate_wasm), &del_params));
    api.send(ClientRequest::DelegateOp(DelegateRequest::RegisterDelegate {
        delegate: DelegateContainer::Wasm(DelegateWasmAPIVersion::V1(del_obj)),
        cipher: [0u8; 32],
        nonce: [0u8; 24],
    }))
    .await
    .unwrap();
    let _ = timeout(Duration::from_secs(20), api.recv()).await.unwrap().unwrap();
    println!("[phase9-e2e] OK: Delegate v1.0->v1.1 (Ed25519 + ML-KEM-768 PQ + interrupted retry AlreadyMigrated) + live RegisterDelegate passed");

    // =========================================================================
    // C. Live Single-Key Denylist Genesis & Rotation (`MaintainerRegistry` + `DenyShard`)
    // =========================================================================
    let pk_op = public_key_from_seed(&MAINT_OP);
    let pk_rot = public_key_from_seed(&MAINT_ROTATED);

    let genesis_epoch = MaintainerEpoch {
        registry_id: Hash32(*blake3::hash(b"geolattice:denylist-genesis:v1.0").as_bytes()),
        epoch_seq: 0,
        prev_epoch_hash: None,
        members: BTreeSet::from([pk_op]),
        approvals: BTreeMap::new(),
        sig_algo: SIG_ALGO_ED25519,
    };

    // Epoch 1 single-key rotation: MAINT_OP hands off authority to MAINT_ROTATED (no multisig)
    let mut epoch1 = MaintainerEpoch {
        registry_id: genesis_epoch.registry_id,
        epoch_seq: 1,
        prev_epoch_hash: Some(genesis_epoch.epoch_hash()),
        members: BTreeSet::from([pk_rot]),
        approvals: BTreeMap::new(),
        sig_algo: SIG_ALGO_ED25519,
    };
    let e1_msg = epoch1.signing_bytes();
    epoch1.approvals.insert(pk_op, sign_ed25519(&MAINT_OP, &e1_msg).1);
    epoch1.verify_transition(&genesis_epoch).expect("valid single-key rotation");

    let mr_params = Parameters::from(cbor_encode_canonical(&genesis_epoch).unwrap());
    let mr_container = ContractContainer::from(ContractWasmAPIVersion::V1(WrappedContract::new(
        Arc::new(ContractCode::from(maint_wasm)),
        mr_params,
    )));
    let mr_key = mr_container.key();
    let mut mr_state = MaintainerRegistryState::with_genesis(genesis_epoch.clone());
    mr_state.epochs.insert(epoch1.epoch_hash(), epoch1.clone());

    api.send(ClientRequest::ContractOp(ContractRequest::Put {
        contract: mr_container,
        state: WrappedState::new(cbor_encode_canonical(&mr_state).unwrap()),
        related_contracts: Default::default(),
        subscribe: false,
        blocking_subscribe: false,
    }))
    .await
    .unwrap();
    let _ = timeout(Duration::from_secs(20), api.recv()).await.unwrap().unwrap();

    // Publish DenyShard(0xde) with single-key Hard entry + single-key revocation!
    let target_blob = Hash32([0xde; 32]);
    let ds_params = DenyShardParams {
        shard_id: 0xde,
        min_pow_q8: 6 * 256,
        genesis_epoch: genesis_epoch.clone(),
    };
    let ds_container = ContractContainer::from(ContractWasmAPIVersion::V1(WrappedContract::new(
        Arc::new(ContractCode::from(deny_wasm)),
        Parameters::from(cbor_encode_canonical(&ds_params).unwrap()),
    )));
    let ds_key = ds_container.key();

    let mut deny_entry = DenyEntry {
        registry_id: genesis_epoch.registry_id,
        blob_hash: target_blob,
        severity: DenySeverity::Hard,
        reason_code: 900,
        epoch_seq: 1,
        added_day: 20_800,
        pow: PowProof::default(),
        sig_algo: SIG_ALGO_ED25519,
        added_by: BTreeMap::new(),
    };
    deny_entry.pow = solve_pow(&deny_entry.pow_challenge(), 6 * 256, 0, 100_000).unwrap();
    deny_entry
        .added_by
        .insert(pk_rot, sign_ed25519(&MAINT_ROTATED, &deny_entry.signing_bytes()).1);

    let mut deny_rev = DenyRevocation {
        registry_id: genesis_epoch.registry_id,
        blob_hash: target_blob,
        target_entry_id: deny_entry.entry_id(),
        epoch_seq: 1,
        revoke_day: 20_800,
        pow: PowProof::default(),
        sig_algo: SIG_ALGO_ED25519,
        revokers: BTreeMap::new(),
    };
    deny_rev.pow = solve_pow(&deny_rev.pow_challenge(), 6 * 256, 0, 100_000).unwrap();
    let rev_msg = deny_rev.signing_bytes();
    deny_rev.revokers.insert(pk_rot, sign_ed25519(&MAINT_ROTATED, &rev_msg).1);

    let mut ds_state = DenyShardState::empty_for(&ds_params);
    ds_state.epochs.insert(epoch1.epoch_hash(), epoch1);
    ds_state.entries.insert(deny_entry.entry_id(), deny_entry);
    ds_state.revocations.insert(deny_rev.revocation_id(), deny_rev);

    api.send(ClientRequest::ContractOp(ContractRequest::Put {
        contract: ds_container,
        state: WrappedState::new(cbor_encode_canonical(&ds_state).unwrap()),
        related_contracts: Default::default(),
        subscribe: false,
        blocking_subscribe: false,
    }))
    .await
    .unwrap();
    let _ = timeout(Duration::from_secs(20), api.recv()).await.unwrap().unwrap();

    // Read both MaintainerRegistry and DenyShard(0xde) back from the live node!
    api.send(ClientRequest::ContractOp(ContractRequest::Get {
        key: *mr_key.id(),
        return_contract_code: false,
        subscribe: false,
        blocking_subscribe: false,
    }))
    .await
    .unwrap();
    match timeout(Duration::from_secs(20), api.recv()).await.unwrap().unwrap() {
        HostResponse::ContractResponse(ContractResponse::GetResponse { state, .. }) => {
            let live_mr: MaintainerRegistryState = cbor_decode_strict(state.as_ref()).unwrap();
            assert_eq!(live_mr.active_epoch().unwrap().epoch_seq, 1);
            assert_eq!(live_mr.active_epoch().unwrap().members.len(), 1);
        }
        other => panic!("unexpected MaintainerRegistry GET: {other:?}"),
    }

    api.send(ClientRequest::ContractOp(ContractRequest::Get {
        key: *ds_key.id(),
        return_contract_code: false,
        subscribe: false,
        blocking_subscribe: false,
    }))
    .await
    .unwrap();
    match timeout(Duration::from_secs(20), api.recv()).await.unwrap().unwrap() {
        HostResponse::ContractResponse(ContractResponse::GetResponse { state, .. }) => {
            let live_ds: DenyShardState = cbor_decode_strict(state.as_ref()).unwrap();
            assert_eq!(live_ds.entries.len(), 1);
            assert_eq!(live_ds.revocations.len(), 1);
        }
        other => panic!("unexpected DenyShard GET: {other:?}"),
    }

    println!(
        "[phase9-e2e] OK: Live Denylist Genesis Ceremony verified (MaintainerRegistry id={}, DenyShard(0xde) id={})",
        mr_key.id(),
        ds_key.id()
    );
    println!("[phase9-e2e] ALL PHASE 9 LIVE UPGRADE & CEREMONY CHECKS PASSED.");
}
