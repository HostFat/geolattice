//! Hardcoded wire-format golden vectors, byte-by-byte signature tamper tests,
//! cross-context replay tests, PoW `target_q8` tests, and ranking tests.

use std::collections::{BTreeMap, BTreeSet};

use geolattice_common::canonical::{
    cbor_decode_strict, cbor_encode_canonical, encode_hex, Hash32, LangCode, Sig64,
};
use geolattice_common::crypto::{public_key_from_seed, sign_ed25519, SIG_ALGO_ED25519};
use geolattice_common::pow::{
    digest_meets_target_q8, frac_multiplier_q16, layer_creation_target_q8, pow_digest, solve_pow,
    verify_pow, LdiTier, PowCurveConfig, PowFloorsConfig, PowProof, POW_ALGO_BLAKE3,
};
use geolattice_common::ranking::{
    asymmetric_delta_days, client_ack_effective_weight, compaction_omission_rate,
    compute_layer_score, evaluate_fork_notice_promotion, evaluate_quorum, is_compactor_distrusted,
    stage1_arrival_multiplier, ForkNoticeDecision, GovernanceThresholds, LayerScoreInput,
    QuorumVerdict, RankingConstants,
};
use geolattice_common::summary::BucketSummary;
use geolattice_common::types::{
    required_revocation_weight, verify_vocab_chain, AnnounceEntry, AnnounceStatus, Coord,
    DenyEntry, DenyRevocation, DenySeverity, Geometry, LayerGenesis, MaintainerEpoch, MediaKind,
    MediaRef, ModAction, ModFilterEvent, PointBody, PointHeader, PointImmutable, ProvenanceTier,
    RankClaim, SanitizedExif, SignedOwnerCanary, SplitParams, VocabChainVerdict, VocabEntry,
    VocabSnapshot, WeightClass, WeightedAck,
};

const SEED_ALICE: [u8; 32] = [0x11; 32];
const SEED_BOB: [u8; 32] = [0x22; 32];
const SEED_CAROL: [u8; 32] = [0x33; 32];
const SEED_DAVE: [u8; 32] = [0x44; 32];

fn build_golden_vocab() -> VocabSnapshot {
    let mut allowed_states = BTreeSet::new();
    allowed_states.insert(0);
    allowed_states.insert(1);

    let mut aliases = BTreeMap::new();
    aliases.insert(LangCode(*b"en"), "Incident".to_string());
    aliases.insert(LangCode(*b"it"), "Evento".to_string());

    let mut entries = BTreeMap::new();
    entries.insert(
        1,
        VocabEntry {
            code: 1,
            is_event: true,
            allowed_geom_mask: 0x07,
            allowed_states,
            aliases,
            parent_code_map: None,
        },
    );

    let author_pk = public_key_from_seed(&SEED_ALICE);
    let mut snap = VocabSnapshot {
        version: 1,
        parent_vocab_id: None,
        ancestors: Vec::new(),
        author_pk,
        entries,
        sig_algo: SIG_ALGO_ED25519,
        sig: Sig64::ZERO,
    };
    let (_, sig) = sign_ed25519(&SEED_ALICE, &snap.signing_bytes());
    snap.sig = sig;
    snap
}

fn build_golden_point(layer_id: Hash32, vocab_id: Hash32, created_ts: u64, seed: &[u8; 32]) -> PointImmutable {
    let geom = Geometry::Point(Coord {
        lat_e7: 419_027_835,
        lon_e7: 124_963_655,
    });
    let body = PointBody {
        secondary_tags: vec!["civic".to_string()],
        body_text: "Verified ground observation".to_string(),
        media: vec![MediaRef {
            blob_hash: Hash32([0xaa; 32]),
            original_hash: Hash32([0xbb; 32]),
            mime_id: 1,
            size_bytes: 12_345,
            kind: MediaKind::Image,
            cover_hash: None,
            exif_public: Some(SanitizedExif {
                capture_day_utc: Some(20261212),
                orientation: 1,
                coarse_cell: Some(0x861e804fffffff),
            }),
            exif_encrypted_hash: None,
            c2pa_sidecar_hash: None,
            perceptual_hash: None,
            duration_ms: None,
            claimed_first_appearance: true,
        }],
        entity_refs: Vec::new(),
    };

    let author_pk = public_key_from_seed(seed);
    let mut header = PointHeader {
        layer_id,
        author_pk,
        created_ts,
        dag_parents: Vec::new(),
        vocab_id,
        vocab_code: 1,
        provenance: ProvenanceTier::DirectObservation,
        initial_state_code: 0,
        geom_hash: geom.canonical_hash(),
        body_hash: body.canonical_hash(),
        pow: PowProof::default(),
        sig_algo: SIG_ALGO_ED25519,
        author_sig: Sig64::ZERO,
    };
    // Solve small deterministic 8-bit PoW (2048 Q8).
    header.pow = solve_pow(&header.pow_challenge(), 8 * 256, 0, 100_000).expect("solve pow");
    let (_, sig) = sign_ed25519(seed, &header.signing_bytes());
    header.author_sig = sig;

    PointImmutable { header, geom, body }
}

fn build_golden_maintainer_genesis() -> MaintainerEpoch {
    let mut members = BTreeSet::new();
    members.insert(public_key_from_seed(&SEED_ALICE));

    MaintainerEpoch {
        registry_id: Hash32([0x55; 32]),
        epoch_seq: 0,
        prev_epoch_hash: None,
        members,
        approvals: BTreeMap::new(),
        sig_algo: SIG_ALGO_ED25519,
    }
}

#[test]
fn golden_vocab_roundtrip_and_tamper() {
    let vocab = build_golden_vocab();
    vocab.verify_self().expect("valid golden vocab");

    let cbor = cbor_encode_canonical(&vocab).unwrap();
    let decoded: VocabSnapshot = cbor_decode_strict(&cbor).unwrap();
    assert_eq!(decoded, vocab);

    // Pin exact canonical signing hash, vocab_id, and CBOR hex length.
    let sig_hash_hex = geolattice_common::blake3_hash(&vocab.signing_bytes()).to_hex();
    let vocab_id_hex = vocab.vocab_id().to_hex();
    let cbor_hash_hex = geolattice_common::blake3_hash(&cbor).to_hex();
    assert_eq!(
        sig_hash_hex,
        "8bf3a2e6cb3a85f89255e79deb94ee4964677d4ebf28068048966ddc07a67e9e"
    );
    assert_eq!(
        vocab_id_hex,
        "0696776b182811d30a36e05a75be6df7bed512c339f9934dd856f8fe985b27fd"
    );
    assert_eq!(
        cbor_hash_hex,
        "85038d1b16113fd387b1dbc864932b547bc79936c9c4b1628615e5ffdc6e58fc"
    );
    assert_eq!(cbor.len(), 274);

    // Tampering with any signed field must fail verification.
    let mut bad_ver = vocab.clone();
    bad_ver.version = 2;
    assert!(bad_ver.verify_self().is_err());

    let mut bad_event = vocab.clone();
    bad_event.entries.get_mut(&1).unwrap().is_event = false;
    assert!(bad_event.verify_self().is_err());

    let mut bad_alias = vocab.clone();
    bad_alias
        .entries
        .get_mut(&1)
        .unwrap()
        .aliases
        .insert(LangCode(*b"en"), "Tampered".to_string());
    assert!(bad_alias.verify_self().is_err());

    // Trailing garbage in CBOR must fail strict decoding.
    let mut trailing = cbor.clone();
    trailing.push(0x00);
    assert!(cbor_decode_strict::<VocabSnapshot>(&trailing).is_err());
}

#[test]
fn golden_vocab_chain_depth_hint_and_missing_ancestors() {
    let root = build_golden_vocab();
    let root_id = root.vocab_id();
    let mut store = BTreeMap::new();
    store.insert(root_id, root.clone());

    // Build a valid chain of depth 8 (max allowed).
    let mut chain = vec![root];
    for step in 1u16..=8 {
        let prev = chain.last().unwrap();
        let prev_id = prev.vocab_id();
        let mut ancestors = prev.ancestors.clone();
        ancestors.push(prev_id);

        let mut next = prev.clone();
        next.version = step + 1;
        next.parent_vocab_id = Some(prev_id);
        next.ancestors = ancestors;
        let (_, sig) = sign_ed25519(&SEED_ALICE, &next.signing_bytes());
        next.sig = sig;
        store.insert(next.vocab_id(), next.clone());
        chain.push(next);
    }

    let depth8 = &chain[8];
    assert_eq!(
        verify_vocab_chain(depth8, &root_id, &store),
        VocabChainVerdict::Valid
    );

    // Missing ancestor -> returns MissingAncestors (maps to RequestRelated, never Invalid).
    let mut partial = store.clone();
    let removed_id = chain[4].vocab_id();
    partial.remove(&removed_id);
    assert_eq!(
        verify_vocab_chain(depth8, &root_id, &partial),
        VocabChainVerdict::MissingAncestors(vec![removed_id])
    );

    // Depth 9 -> rejected.
    let mut depth9 = depth8.clone();
    depth9.version = 10;
    depth9.parent_vocab_id = Some(depth8.vocab_id());
    depth9.ancestors.push(depth8.vocab_id());
    let (_, sig9) = sign_ed25519(&SEED_ALICE, &depth9.signing_bytes());
    depth9.sig = sig9;
    assert!(matches!(
        verify_vocab_chain(&depth9, &root_id, &store),
        VocabChainVerdict::Invalid(_)
    ));

    // Forged `ancestors` hint (claiming a different root) -> rejected!
    let mut forged = chain[2].clone();
    forged.ancestors[0] = Hash32([0xff; 32]);
    let (_, sigf) = sign_ed25519(&SEED_ALICE, &forged.signing_bytes());
    forged.sig = sigf;
    let mut store_with_fake = store.clone();
    store_with_fake.insert(Hash32([0xff; 32]), chain[0].clone());
    assert!(matches!(
        verify_vocab_chain(&forged, &root_id, &store_with_fake),
        VocabChainVerdict::Invalid(_)
    ));

    // Detached vocab (unrelated genesis) -> rejected.
    let other_genesis = Hash32([0xee; 32]);
    assert!(matches!(
        verify_vocab_chain(&chain[0], &other_genesis, &store),
        VocabChainVerdict::Invalid(_)
    ));
}

#[test]
fn golden_point_header_and_cross_context_replay() {
    let vocab = build_golden_vocab();
    let layer_a = Hash32([0x01; 32]);
    let layer_b = Hash32([0x02; 32]);
    let pt = build_golden_point(layer_a, vocab.vocab_id(), 1_797_000_000, &SEED_ALICE);

    pt.verify_complete(8 * 256).expect("valid golden point");

    let cbor = cbor_encode_canonical(&pt).unwrap();
    let decoded: PointImmutable = cbor_decode_strict(&cbor).unwrap();
    assert_eq!(decoded, pt);

    let pt_id_hex = pt.header.header_hash().to_hex();
    let cbor_hash_hex = geolattice_common::blake3_hash(&cbor).to_hex();
    assert_eq!(pt.header.pow.nonce, 738);
    assert_eq!(
        pt_id_hex,
        "a8415b9553fa8e658b2a64f4952c158878bb472415fd1baf444c460ba4a0599c"
    );
    assert_eq!(
        cbor_hash_hex,
        "10af6e5727bb131c1dc798624b698e9851972336cdc66385bb3c81782305bf69"
    );

    // Cross-context replay against a different layer_id must fail!
    let mut replayed = pt.clone();
    replayed.header.layer_id = layer_b;
    assert!(replayed.verify_complete(8 * 256).is_err());

    // Body tampering must fail body_hash check.
    let mut bad_body = pt.clone();
    bad_body.body.body_text.push('!');
    assert!(bad_body.verify_complete(8 * 256).is_err());

    // Geometry tampering must fail geom_hash check.
    let mut bad_geom = pt.clone();
    bad_geom.geom = Geometry::Point(Coord {
        lat_e7: 0,
        lon_e7: 0,
    });
    assert!(bad_geom.verify_complete(8 * 256).is_err());

    // Timestamp tampering must fail PoW + signature.
    let mut bad_ts = pt.clone();
    bad_ts.header.created_ts += 1;
    assert!(bad_ts.verify_complete(8 * 256).is_err());
}

#[test]
fn golden_denylist_and_maintainer_epoch_rules() {
    let ep0 = build_golden_maintainer_genesis();
    let dave_pk = public_key_from_seed(&SEED_DAVE);

    // Epoch 1: single-key rotation from Alice -> Dave (signed by Alice).
    let mut ep1 = MaintainerEpoch {
        registry_id: ep0.registry_id,
        epoch_seq: 1,
        prev_epoch_hash: Some(ep0.epoch_hash()),
        members: BTreeSet::from([dave_pk]),
        approvals: BTreeMap::new(),
        sig_algo: SIG_ALGO_ED25519,
    };
    let msg1 = ep1.signing_bytes();
    // Unauthorized non-member signer (Bob) must be rejected!
    let (pk_b, sig_b) = sign_ed25519(&SEED_BOB, &msg1);
    ep1.approvals.insert(pk_b, sig_b);
    assert!(ep1.verify_transition(&ep0).is_err());

    // Valid single-key signature from Alice rotates authority to Dave.
    ep1.approvals.clear();
    let (pk_a, sig_a) = sign_ed25519(&SEED_ALICE, &msg1);
    ep1.approvals.insert(pk_a, sig_a);
    ep1.verify_transition(&ep0).expect("Alice rotates single key to Dave");

    // Multisig (2 members) must be rejected under single-key policy!
    let mut bad_multi = ep1.clone();
    bad_multi.members.insert(public_key_from_seed(&SEED_CAROL));
    let mmsg = bad_multi.signing_bytes();
    bad_multi.approvals = BTreeMap::from([sign_ed25519(&SEED_ALICE, &mmsg)]);
    assert!(bad_multi.verify_transition(&ep0).is_err());

    assert_eq!(required_revocation_weight(1, 1), 1);

    // Active single key (Dave) adds a Hard DenyEntry at epoch 1.
    let blob_hash = Hash32([0xfe; 32]);
    let mut entry = DenyEntry {
        registry_id: ep1.registry_id,
        blob_hash,
        severity: DenySeverity::Hard,
        reason_code: 900,
        epoch_seq: 1,
        added_day: 20_800,
        pow: PowProof::default(),
        sig_algo: SIG_ALGO_ED25519,
        added_by: BTreeMap::new(),
    };
    assert_eq!(entry.shard_id(), 0xfe);
    entry.pow = solve_pow(&entry.pow_challenge(), 6 * 256, 0, 50_000).unwrap();
    let (pk_d, sig_e) = sign_ed25519(&SEED_DAVE, &entry.signing_bytes());
    entry.added_by.insert(pk_d, sig_e);
    entry.verify(&ep1, 6 * 256).expect("valid single-key hard entry");

    // Active single key (Dave) revokes it at epoch 1.
    let mut rev = DenyRevocation {
        registry_id: ep1.registry_id,
        blob_hash,
        target_entry_id: entry.entry_id(),
        epoch_seq: 1,
        revoke_day: 20_800,
        pow: PowProof::default(),
        sig_algo: SIG_ALGO_ED25519,
        revokers: BTreeMap::new(),
    };
    rev.pow = solve_pow(&rev.pow_challenge(), 6 * 256, 0, 50_000).unwrap();
    let rmsg = rev.signing_bytes();
    let (pk_d, sig_rd) = sign_ed25519(&SEED_DAVE, &rmsg);
    rev.revokers.insert(pk_d, sig_rd);
    rev.verify_against(&entry, &ep1, 6 * 256)
        .expect("single active key revokes entry");

    // Anti-downgrade: revoking an epoch-1 entry under epoch-0 must fail!
    let mut downgraded = rev.clone();
    downgraded.epoch_seq = 0;
    assert!(downgraded.verify_against(&entry, &ep0, 6 * 256).is_err());
}

#[test]
fn weighted_ack_enforces_bounds_days_and_pre_canary_cutoff() {
    let vocab = build_golden_vocab();
    let layer_id = Hash32([0x77; 32]);
    let last_canary_ts = 1_797_500_000;

    // 4 distinct points across 2 distinct days, all <= last_canary_ts.
    let headers: Vec<PointHeader> = [
        last_canary_ts - 200_000,
        last_canary_ts - 190_000,
        last_canary_ts - 50_000,
        last_canary_ts - 10_000,
    ]
    .into_iter()
    .map(|ts| build_golden_point(layer_id, vocab.vocab_id(), ts, &SEED_BOB).header)
    .collect();

    let mut ack = WeightedAck {
        claim_id: Hash32([0x88; 32]),
        layer_id,
        observed_canary_seq: 5,
        acker_pk: public_key_from_seed(&SEED_BOB),
        evidence_headers: headers,
        declared_day: 20_810,
        pow: PowProof::default(),
        sig_algo: SIG_ALGO_ED25519,
        sig: Sig64::ZERO,
    };
    let (_, sig) = sign_ed25519(&SEED_BOB, &ack.signing_bytes());
    ack.sig = sig;

    let weight = ack
        .verify_offline(&layer_id, last_canary_ts, 8 * 256)
        .expect("valid ack");
    assert_eq!(weight, 1); // 4 - 3 = 1

    // Post-canary header must be rejected!
    let mut post_canary = ack.clone();
    post_canary.evidence_headers[0] =
        build_golden_point(layer_id, vocab.vocab_id(), last_canary_ts + 10, &SEED_BOB).header;
    let (_, sig2) = sign_ed25519(&SEED_BOB, &post_canary.signing_bytes());
    post_canary.sig = sig2;
    assert!(post_canary
        .verify_offline(&layer_id, last_canary_ts, 8 * 256)
        .is_err());

    // Only 3 headers -> weight 0 and rejected.
    let mut too_few = ack.clone();
    too_few.evidence_headers.pop();
    assert_eq!(too_few.base_weight(), 0);
    assert!(too_few
        .verify_offline(&layer_id, last_canary_ts, 8 * 256)
        .is_err());
}

#[test]
fn pow_target_q8_monotonicity_and_layer_curve() {
    // Fractional Q16 table must be strictly decreasing over 0..=255.
    let mut prev = u32::MAX;
    for f in 0u8..=255 {
        let m = frac_multiplier_q16(f);
        assert!(m < prev, "non-monotonic at frac={f}: {m} >= {prev}");
        prev = m;
    }

    // Exact whole-bit check: 8 bits = hash[0] == 0x00.
    let mut h_pass = Hash32([0xff; 32]);
    h_pass.0[0] = 0x00;
    assert!(digest_meets_target_q8(&h_pass, 8 * 256));
    let mut h_fail = Hash32([0x00; 32]);
    h_fail.0[0] = 0x01;
    assert!(!digest_meets_target_q8(&h_fail, 8 * 256));

    // Fractional 8.5 bits must be strictly stricter than 8.0 and looser than 9.0.
    let mut h_mid = Hash32([0x00; 32]);
    h_mid.0[0] = 0x00;
    h_mid.0[1] = 0x90; // 0x90 < 0xb5 (2^-0.5), >= 0x80 (2^-1.0)
    assert!(digest_meets_target_q8(&h_mid, 8 * 256));
    assert!(digest_meets_target_q8(&h_mid, 8 * 256 + 128));
    assert!(!digest_meets_target_q8(&h_mid, 9 * 256));

    // Solve & verify round-trip + wrong algo rejected.
    let ch = Hash32([0x3c; 32]);
    let proof = solve_pow(&ch, 10 * 256 + 64, 0, 200_000).expect("solve 10.25-bit pow");
    assert!(verify_pow(&ch, &proof, 10 * 256 + 64));
    assert!(!verify_pow(
        &ch,
        &PowProof {
            algo: 1,
            nonce: proof.nonce
        },
        10 * 256 + 64
    ));
    let _ = pow_digest(&ch, proof.nonce);

    // Layer creation curve: max(curve(area), tier_floor(tier)).
    let cfg = PowCurveConfig::default();
    let neighborhood = layer_creation_target_q8(100, LdiTier::Res2, &cfg); // 1 km²
    let city = layer_creation_target_q8(10_000, LdiTier::Res2, &cfg); // 100 km²
    let country = layer_creation_target_q8(30_000_000, LdiTier::Res1, &cfg); // 300k km²
    let global = layer_creation_target_q8(51_000_000_000, LdiTier::Global, &cfg);
    assert!(neighborhood < city);
    assert!(city < country);
    assert!(country < global);
}

#[test]
fn ranking_continuous_asymmetric_delta_and_omission_rate() {
    let cfg = RankingConstants::default();
    let now = 1_800_000_000u64;

    // Within 1h honest clock skew -> Δd == 0.
    assert_eq!(asymmetric_delta_days(now + 1800, now, &cfg), 0);
    assert_eq!(asymmetric_delta_days(now + 3600, now, &cfg), 0);
    // Just past 1h -> smooth 4-day penalty, NOT a 365-day cliff!
    assert_eq!(asymmetric_delta_days(now + 3601, now, &cfg), 4);
    // Year 2099 -> capped at 365 (not 0!).
    assert_eq!(asymmetric_delta_days(now + 2_000_000_000, now, &cfg), 365);

    // Spammer (1000 pts, 1 author, 1 km²) vs Community (500 pts, 500 authors, 100 km²).
    let spammer = compute_layer_score(
        &LayerScoreInput {
            effective_points_total: 1_000,
            effective_points_viewport: 1_000,
            distinct_contributors: 1,
            effective_area_km2: 1.0,
            last_activity_ts: now,
            now_local_ts: now,
        },
        &cfg,
    );
    let community = compute_layer_score(
        &LayerScoreInput {
            effective_points_total: 500,
            effective_points_viewport: 500,
            distinct_contributors: 500,
            effective_area_km2: 100.0,
            last_activity_ts: now,
            now_local_ts: now,
        },
        &cfg,
    );
    assert!(community > spammer * 100.0, "community={community} spammer={spammer}");

    // Omission rate uses actual E_new entries, requires > 1% AND >= 2 compactions.
    assert!((compaction_omission_rate(2, 100) - 0.02).abs() < 1e-9);
    assert!(!is_compactor_distrusted(&[(5, 100)])); // only 1 compaction
    assert!(!is_compactor_distrusted(&[(1, 200), (1, 200)])); // 0.5% <= 1%
    assert!(is_compactor_distrusted(&[(3, 100), (2, 100)])); // 2.5% > 1% on 2 compactions
}

#[test]
fn bucket_summary_and_wire_helpers_sanity() {
    let k1 = Hash32([0x01; 32]);
    let k2 = Hash32([0x02; 32]);
    let s1 = BucketSummary::from_sorted_digests([(&k1, b"a".as_slice()), (&k2, b"b".as_slice())]);
    let s2 = BucketSummary::from_bytes(&s1.to_bytes()).unwrap();
    assert_eq!(s1.diff_mask(&s2), 0);

    let hex = encode_hex(&[0xde, 0xad, 0xbe, 0xef]);
    assert_eq!(hex, "deadbeef");

    // Pentagon (6) and hexagon (7) split params valid; 5 or 8 invalid.
    assert!(SplitParams {
        parent_cell: 1,
        children: vec![1, 2, 3, 4, 5, 6],
        split_epoch: 1,
        split_ts: 100,
    }
    .is_valid_child_count());
    assert!(SplitParams {
        parent_cell: 1,
        children: vec![1, 2, 3, 4, 5, 6, 7],
        split_epoch: 1,
        split_ts: 100,
    }
    .is_valid_child_count());
    assert!(!SplitParams {
        parent_cell: 1,
        children: vec![1, 2, 3, 4, 5],
        split_epoch: 1,
        split_ts: 100,
    }
    .is_valid_child_count());

    // Compile-check signing_bytes of LayerGenesis, OwnerCanary, ModFilterEvent, AnnounceEntry.
    let genesis = LayerGenesis {
        version: 1,
        creator_pk: public_key_from_seed(&SEED_ALICE),
        zone_cells: BTreeSet::from([0x821e87fffffffff]),
        area_km2_e2: 100,
        ldi_tier: LdiTier::Res2,
        weight_class: WeightClass::Light,
        vocab_id: Hash32([0x10; 32]),
        point_pow_floor_q8: 18 * 256,
        co_mod_activation_points: 50,
        abandonment_grace_days: 30,
        parent_layer_id: None,
        parent_snapshot_tips: Vec::new(),
        inherited_filter_ref: None,
        creation_pow: PowProof {
            algo: POW_ALGO_BLAKE3,
            nonce: 0,
        },
        sig_algo: SIG_ALGO_ED25519,
        creator_sig: Sig64::ZERO,
    };
    let lid = genesis.layer_id();
    let canary = SignedOwnerCanary {
        layer_id: lid,
        owner_pk: genesis.creator_pk,
        seq: 1,
        declared_ts: 1_800_000_000,
        cadence_days: 14,
        status_flags: 0x03,
        freshness_anchors: [Hash32::ZERO, Hash32::ZERO],
        sig_algo: SIG_ALGO_ED25519,
        sig: Sig64::ZERO,
    };
    assert!(!canary.signing_bytes().is_empty());

    let ev = ModFilterEvent {
        layer_id: lid,
        authority_pk: genesis.creator_pk,
        rev: 1,
        declared_ts: 1_800_000_000,
        target_point_id: Hash32([0x20; 32]),
        target_media_hash: None,
        action: ModAction::Hide,
        reason_code: 1,
        sig_algo: SIG_ALGO_ED25519,
        sig: Sig64::ZERO,
    };
    assert!(!ev.signing_bytes().is_empty());

    let ann = AnnounceEntry {
        tier: LdiTier::Res2,
        cell: 0x821e87fffffffff,
        epoch: 0,
        layer_id: lid,
        weight_class: WeightClass::Light,
        vocab_root: Hash32([0x10; 32]),
        seq: 0,
        status: AnnounceStatus::Active,
        superseded_by: None,
        claim: Some(RankClaim {
            pt_bucket: 0,
            contrib_bucket: 0,
            last_activity_day: 20_800,
            claimed_at_day: 20_800,
        }),
        signer_pk: genesis.creator_pk,
        sig_algo: SIG_ALGO_ED25519,
        sig: Sig64::ZERO,
    };
    assert!(!ann.signing_bytes().is_empty());
}

#[test]
fn provisional_phase3_governance_and_pow_floors_sanity() {
    let gcfg = GovernanceThresholds::default();
    let pcfg = PowCurveConfig::default();
    let fcfg = PowFloorsConfig::default();

    // Global layer creation stays mobile-equitable at 23.0 bits (5888 Q8).
    assert_eq!(layer_creation_target_q8(51_000_000_000, LdiTier::Global, &pcfg), 23 * 256);
    assert!(fcfg.signal_q8 < fcfg.point_default_q8);
    assert!(fcfg.point_default_q8 < fcfg.report_or_counter_claim_q8);

    // Stage-1 arrival penalty
    assert_eq!(stage1_arrival_multiplier(1, &gcfg), 1.0);
    assert!(stage1_arrival_multiplier(40, &gcfg) < 0.05);

    // Client ack quality weighting: 0.5 un-countersigned vs 2.0 countersigned
    assert_eq!(client_ack_effective_weight(3, 3, 2), 0.0);
    assert_eq!(client_ack_effective_weight(4, 0, 1), 0.0);
    assert!((client_ack_effective_weight(4, 0, 2) - 0.5).abs() < 1e-9);
    assert!((client_ack_effective_weight(16, 16, 4) - 26.0).abs() < 1e-9);

    // Fork notice promotion & diversion
    assert_eq!(
        evaluate_fork_notice_promotion(0.0, 0.0, 2, 0.0, &gcfg),
        ForkNoticeDecision::NotPromoted
    );
    assert_eq!(
        evaluate_fork_notice_promotion(60.0, 20.0, 4, 0.0, &gcfg),
        ForkNoticeDecision::PromotedByScore
    );
    assert_eq!(
        evaluate_fork_notice_promotion(60.0, 20.0, 33, 0.0, &gcfg),
        ForkNoticeDecision::DivertedToQNotice("active_shards>32")
    );
    assert_eq!(
        evaluate_fork_notice_promotion(60.0, 20.0, 4, 0.35, &gcfg),
        ForkNoticeDecision::DivertedToQNotice("empty_dag_parents_ratio")
    );

    // Quorum verdicts: normative pass + advisory fail -> ContestedAdvisoryFailed
    assert_eq!(
        evaluate_quorum(26, 52.0, 60.0, gcfg.q_succession_min, gcfg.alpha_succession),
        QuorumVerdict::RejectedNormative
    );
    assert_eq!(
        evaluate_quorum(35, 17.5, 200.0, gcfg.q_succession_min, gcfg.alpha_succession),
        QuorumVerdict::ContestedAdvisoryFailed
    );
    assert_eq!(
        evaluate_quorum(60, 90.0, 200.0, gcfg.q_succession_min, gcfg.alpha_succession),
        QuorumVerdict::Passed
    );
}

#[test]
fn exif_sanitization_and_video_policy_enforcement() {
    use geolattice_common::media::{
        sanitize_exif, validate_media_ref_policy, FullExifMetadata, MAX_VIDEO_DURATION_MS,
    };

    let full = FullExifMetadata {
        capture_ts_utc: Some(1_800_050_123),
        exact_coord: Some(Coord {
            lat_e7: 419_027_835,
            lon_e7: 124_963_655,
        }),
        orientation: 6,
        camera_make: Some("Fairphone".into()),
        camera_model: Some("FP5".into()),
        software: Some("OpenCamera".into()),
    };
    let pub_exif = sanitize_exif(&full, Some(0x861e804fffffff));
    assert_eq!(pub_exif.capture_day_utc, Some((1_800_050_123 / 86_400) as u32));
    assert_eq!(pub_exif.orientation, 6);
    assert_eq!(pub_exif.coarse_cell, Some(0x861e804fffffff));

    let mut vid = MediaRef {
        blob_hash: Hash32([0xaa; 32]),
        original_hash: Hash32([0xbb; 32]),
        mime_id: 20,
        size_bytes: 2_000_000,
        kind: MediaKind::Video,
        cover_hash: Some(Hash32([0xcc; 32])),
        exif_public: Some(pub_exif),
        exif_encrypted_hash: None,
        c2pa_sidecar_hash: None,
        perceptual_hash: None,
        duration_ms: Some(45_000),
        claimed_first_appearance: true,
    };
    // Video MUST be rejected on non-event points!
    assert!(validate_media_ref_policy(&vid, false).is_err());
    // Allowed on is_event == true with cover and <= 60s duration!
    validate_media_ref_policy(&vid, true).expect("valid event video");
    // Missing cover -> rejected!
    vid.cover_hash = None;
    assert!(validate_media_ref_policy(&vid, true).is_err());
    // > 60s -> rejected!
    vid.cover_hash = Some(Hash32([0xcc; 32]));
    vid.duration_ms = Some(MAX_VIDEO_DURATION_MS + 1);
    assert!(validate_media_ref_policy(&vid, true).is_err());
}

#[cfg(feature = "pq-crypto")]
#[test]
fn hybrid_pq_exif_mlkem768_x25519_xchacha20_roundtrip_and_tamper() {
    use geolattice_common::media::{FullExifMetadata, MLKEM768_CT_LEN, MLKEM768_EK_LEN};
    use geolattice_common::pq_exif::{pq_derive_public_bundle, pq_open_exif, pq_seal_exif};

    let recip_seed = [0x42u8; 32];
    let wrong_seed = [0x43u8; 32];
    let eph_entropy = [0x77u8; 32];
    let blob_hash = Hash32([0xab; 32]);

    let bundle = pq_derive_public_bundle(&recip_seed);
    assert_eq!(bundle.mlkem768_ek.len(), MLKEM768_EK_LEN);

    let full = FullExifMetadata {
        capture_ts_utc: Some(1_800_050_123),
        exact_coord: Some(Coord {
            lat_e7: 419_027_835,
            lon_e7: 124_963_655,
        }),
        orientation: 1,
        camera_make: Some("Pixel".into()),
        camera_model: Some("9a".into()),
        software: None,
    };
    let pt_bytes = cbor_encode_canonical(&full).unwrap();

    let env = pq_seal_exif(&bundle, blob_hash, &pt_bytes, &eph_entropy).expect("seal");
    assert_eq!(env.mlkem768_ct.len(), MLKEM768_CT_LEN);

    let opened = pq_open_exif(&recip_seed, &env).expect("open");
    assert_eq!(opened, pt_bytes);

    // Wrong recipient key -> rejected!
    assert!(pq_open_exif(&wrong_seed, &env).is_err());

    // Tampered ciphertext -> AEAD tag fails!
    let mut bad_ct = env.clone();
    bad_ct.ciphertext[0] ^= 0xff;
    assert!(pq_open_exif(&recip_seed, &bad_ct).is_err());

    // Tampered ML-KEM ciphertext -> implicit rejection yields wrong key -> AEAD fails!
    let mut bad_mlkem = env.clone();
    bad_mlkem.mlkem768_ct[0] ^= 0x01;
    assert!(pq_open_exif(&recip_seed, &bad_mlkem).is_err());

    // Tampered blob_hash (AAD) -> AEAD fails!
    let mut bad_blob = env.clone();
    bad_blob.blob_hash = Hash32([0xcd; 32]);
    assert!(pq_open_exif(&recip_seed, &bad_blob).is_err());
}
