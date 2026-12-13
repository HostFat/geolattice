use std::collections::{BTreeMap, BTreeSet};

use freenet_stdlib::prelude::*;
use geolattice_common::canonical::{cbor_encode_canonical, Hash32, Sig64};
use geolattice_common::crypto::{public_key_from_seed, sign_ed25519, SIG_ALGO_ED25519};
use geolattice_common::pow::{solve_pow, LdiTier, PowProof};
use geolattice_common::types::{
    LayerGenesis, PointHeader, ProvenanceTier, SuccessionSnapshot, WeightClass, WeightedAck,
};
use geolattice_layer::{LayerContract, LayerParams, LayerState};

const OWNER_SEED: [u8; 32] = [0x11; 32];
const NEW_OWNER_SEED: [u8; 32] = [0x33; 32];

fn make_params() -> LayerParams {
    let mut g = LayerGenesis {
        version: 1,
        creator_pk: public_key_from_seed(&OWNER_SEED),
        zone_cells: BTreeSet::from([0x821e87fffffffff]),
        area_km2_e2: 1_000,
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
        q_succession_min: 32,
    }
}

fn make_header(layer_id: Hash32, seed: &[u8; 32], ts: u64) -> PointHeader {
    let geom = Hash32([0x10; 32]);
    let body = Hash32([0x20; 32]);
    let mut h = PointHeader {
        layer_id,
        author_pk: public_key_from_seed(seed),
        created_ts: ts,
        dag_parents: Vec::new(),
        vocab_id: Hash32([0xaa; 32]),
        vocab_code: 1,
        provenance: ProvenanceTier::DirectObservation,
        initial_state_code: 0,
        geom_hash: geom,
        body_hash: body,
        pow: PowProof::default(),
        sig_algo: SIG_ALGO_ED25519,
        author_sig: Sig64::ZERO,
    };
    h.pow = solve_pow(&h.pow_challenge(), 6 * 256, 0, 100_000).unwrap();
    h.author_sig = sign_ed25519(seed, &h.signing_bytes()).1;
    h
}

#[test]
fn succession_without_any_canary_and_with_future_cutoff_is_accepted_by_contract() {
    let params = make_params();
    let lid = params.layer_id();

    let mut snap = SuccessionSnapshot {
        layer_id: lid,
        depth: 1,
        prev_owner_pk: params.genesis.creator_pk,
        // no canary ever existed: seq 0, and a cutoff far in the future
        last_canary_seq: 0,
        last_canary_ts: 1_910_000_000,
        new_owner_pk: public_key_from_seed(&NEW_OWNER_SEED),
        acks: BTreeMap::new(),
    };
    let cid = snap.claim_id();
    for (i, seed) in [[0x21u8; 32], [0x22u8; 32], [0x23u8; 32]].iter().enumerate() {
        // 16 self-made headers, 2 days: base weight 13 each -> 39 >= 32
        let headers: Vec<PointHeader> = (0..16u64)
            .map(|k| make_header(lid, seed, 1_899_000_000 + i as u64 * 10_000 + k * 90_000))
            .collect();
        let mut ack = WeightedAck {
            claim_id: cid,
            layer_id: lid,
            observed_canary_seq: 0,
            acker_pk: public_key_from_seed(seed),
            evidence_headers: headers,
            declared_day: 20_900,
            pow: PowProof::default(),
            sig_algo: SIG_ALGO_ED25519,
            sig: Sig64::ZERO,
        };
        ack.sig = sign_ed25519(seed, &ack.signing_bytes()).1;
        snap.acks.insert(ack.acker_pk, ack);
    }

    let mut st = LayerState::empty();
    st.successions.insert(cid, snap);

    // No canary at all, and the "last canary" timestamp is in the future.
    assert!(st.canaries.is_empty());
    assert!(st.validate(&params));

    let owners = st.authorized_owners(&params).unwrap();
    // New owner is added, old owner is never removed.
    assert!(owners.contains(&params.genesis.creator_pk));
    assert!(owners.contains(&public_key_from_seed(&NEW_OWNER_SEED)));

    let p_bytes = Parameters::from(cbor_encode_canonical(&params).unwrap());
    let st_bytes = State::from(cbor_encode_canonical(&st).unwrap());
    assert!(matches!(
        LayerContract::validate_state(p_bytes, st_bytes, RelatedContracts::default()).unwrap(),
        ValidateResult::Valid
    ));
}
