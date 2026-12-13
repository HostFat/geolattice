use std::collections::{BTreeMap, BTreeSet};

use geolattice_common::canonical::{Hash32, Sig64};
use geolattice_common::crypto::{public_key_from_seed, sign_ed25519, SIG_ALGO_ED25519};
use geolattice_common::pow::{solve_pow, LdiTier, PowProof};
use geolattice_common::types::{
    AnnounceAuthority, AnnounceEntry, AnnounceRecord, AnnounceStatus, ForkQuorumSnapshot,
    LayerGenesis, PointHeader, ProvenanceTier, RankClaim, WeightClass, WeightedAck,
};
use geolattice_ldi_announce::{LdiAnnounceParams, LdiAnnounceState};

const OWNER_A: [u8; 32] = [0x11; 32];
const ACKER_1: [u8; 32] = [0x44; 32];

fn make_params() -> LdiAnnounceParams {
    LdiAnnounceParams {
        tier: LdiTier::Global,
        cell: 0,
        epoch: 0,
        shard_id: 0,
        shard_count: 1,
        min_announce_pow_q8: 6 * 256,
        min_update_pow_q8: 4 * 256,
        min_counter_claim_pow_q8: 6 * 256,
        q_succession_min: 4,
        q_fork_min: 4,
        max_entries: 16,
        max_counter_claims: 16,
    }
}

fn make_genesis(seed: &[u8; 32]) -> LayerGenesis {
    let mut g = LayerGenesis {
        version: 1,
        creator_pk: public_key_from_seed(seed),
        zone_cells: BTreeSet::from([0x821e87fffffffff]),
        area_km2_e2: 51_000_000_000,
        ldi_tier: LdiTier::Global,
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
    g.creator_sig = sign_ed25519(seed, &g.signing_bytes()).1;
    g
}

fn make_creator_record(g: &LayerGenesis, seq: u64) -> AnnounceRecord {
    let mut entry = AnnounceEntry {
        tier: LdiTier::Global,
        cell: 0,
        epoch: 0,
        layer_id: g.layer_id(),
        weight_class: g.weight_class,
        vocab_root: g.vocab_id,
        seq,
        status: AnnounceStatus::Active,
        superseded_by: None,
        claim: Some(RankClaim {
            pt_bucket: 3,
            contrib_bucket: 2,
            last_activity_day: 20_800,
            claimed_at_day: 20_800,
        }),
        signer_pk: g.creator_pk,
        sig_algo: SIG_ALGO_ED25519,
        sig: Sig64::ZERO,
    };
    entry.sig = sign_ed25519(&OWNER_A, &entry.signing_bytes()).1;
    let mut rec = AnnounceRecord {
        entry,
        genesis: g.clone(),
        authority: AnnounceAuthority::Creator,
        update_pow: PowProof::default(),
    };
    rec.update_pow = solve_pow(&rec.update_pow_challenge(), 4 * 256, 0, 100_000).unwrap();
    rec
}

fn make_header(layer_id: Hash32, ts: u64) -> PointHeader {
    let mut h = PointHeader {
        layer_id,
        author_pk: public_key_from_seed(&ACKER_1),
        created_ts: ts,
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
    h.pow = solve_pow(&h.pow_challenge(), 6 * 256, 0, 100_000).unwrap();
    h.author_sig = sign_ed25519(&ACKER_1, &h.signing_bytes()).1;
    h
}

fn make_fork_quorum_record(g: &LayerGenesis, fork_id: Hash32, seq: u64) -> AnnounceRecord {
    let lid = g.layer_id();
    let mut fq = ForkQuorumSnapshot {
        parent_layer_id: lid,
        fork_layer_id: fork_id,
        last_canary_seq: 1,
        last_canary_ts: 1_910_000_000,
        min_point_pow_q8: g.point_pow_floor_q8,
        acks: BTreeMap::new(),
    };
    let cid = fq.claim_id();
    let headers: Vec<PointHeader> = (0..16u64)
        .map(|i| make_header(lid, 1_900_000_000 + i * 90_000))
        .collect();
    let mut ack = WeightedAck {
        claim_id: cid,
        layer_id: lid,
        observed_canary_seq: 1,
        acker_pk: public_key_from_seed(&ACKER_1),
        evidence_headers: headers,
        declared_day: 20_840,
        pow: PowProof::default(),
        sig_algo: SIG_ALGO_ED25519,
        sig: Sig64::ZERO,
    };
    ack.sig = sign_ed25519(&ACKER_1, &ack.signing_bytes()).1;
    fq.acks.insert(ack.acker_pk, ack);

    let mut entry = AnnounceEntry {
        tier: LdiTier::Global,
        cell: 0,
        epoch: 0,
        layer_id: lid,
        weight_class: g.weight_class,
        vocab_root: g.vocab_id,
        seq,
        status: AnnounceStatus::Superseded,
        superseded_by: Some(fork_id),
        claim: None,
        signer_pk: public_key_from_seed(&ACKER_1),
        sig_algo: SIG_ALGO_ED25519,
        sig: Sig64::ZERO,
    };
    entry.sig = sign_ed25519(&ACKER_1, &entry.signing_bytes()).1;
    let mut rec = AnnounceRecord {
        entry,
        genesis: g.clone(),
        authority: AnnounceAuthority::ForkQuorum(fq),
        update_pow: PowProof::default(),
    };
    rec.update_pow = solve_pow(&rec.update_pow_challenge(), 4 * 256, 0, 100_000).unwrap();
    rec
}

#[test]
fn owner_seq_u64_max_blocks_fork_quorum_forever() {
    let params = make_params();
    let g = make_genesis(&OWNER_A);
    let lid = g.layer_id();
    let fork_id = Hash32([0xf0; 32]);

    let owner_max = make_creator_record(&g, u64::MAX);
    let fork_max = make_fork_quorum_record(&g, fork_id, u64::MAX);

    let mut a = LdiAnnounceState::empty();
    a.entries.insert(lid, owner_max);
    let mut b = LdiAnnounceState::empty();
    b.entries.insert(lid, fork_max);

    let mut ab = a.clone();
    ab.merge_in_place(b.clone(), &params);
    let mut ba = b.clone();
    ba.merge_in_place(a.clone(), &params);
    assert_eq!(ab, ba);
    // Owner veto holds even at the same maximum seq: the fork is never promoted.
    assert_eq!(ab.entries[&lid].entry.status, AnnounceStatus::Active);
    assert!(ab.validate(&params));

    // Control: with a normal seq the quorum wins at a higher seq.
    let owner_1 = make_creator_record(&g, 1_000);
    let fork_1k = make_fork_quorum_record(&g, fork_id, 1_001);
    let mut c = LdiAnnounceState::empty();
    c.entries.insert(lid, owner_1);
    c.merge_in_place(
        {
            let mut d = LdiAnnounceState::empty();
            d.entries.insert(lid, fork_1k);
            d
        },
        &params,
    );
    assert_eq!(c.entries[&lid].entry.status, AnnounceStatus::Superseded);
}
