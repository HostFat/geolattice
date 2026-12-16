//! Verification helper for Phase 0+ CI gates:
//! - `hash <file>`: print canonical BLAKE3 hex and byte length.
//! - `check-wasm <wasm> <forbidden>...`: fail if any forbidden machine path
//!   substring appears inside the compiled WASM binary.
//! - `gen-smoke-corpus <out_dir>`: emit deterministic params, states, and
//!   observed `(BASE, RESULT)` transitions for `fdev verify-merge`.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::Path;
use std::process::ExitCode;

use std::time::Instant;

use geolattice_common::canonical::{
    cbor_encode_canonical, CanonicalWriter, Hash32, LangCode, PubKey, Sig64,
};
use geolattice_common::crypto::{public_key_from_seed, sign_ed25519, SIG_ALGO_ED25519};
use geolattice_common::media::{
    compute_manifest_blob_hash, sanitize_exif, AudioTranscriptRecord, FullExifMetadata,
    MediaChunkKind, MediaManifestRecord, TilePointSummary, TranscriptSource,
};
use geolattice_common::pow::{solve_pow, LdiTier, PowProof};
use geolattice_common::pq_exif::{pq_derive_public_bundle, pq_seal_exif};
use geolattice_common::summary::BucketSummary;
use geolattice_common::types::{
    ldi_layer_shard, AnnounceAuthority, AnnounceEntry, AnnounceRecord, AnnounceStatus, CoModCert,
    CoModRevocation, CompactionAttestation, CompactionRecord, Coord, CounterClaim, DenyEntry,
    DenyRevocation, DenySeverity, ForkNoticeRecord, ForkQuorumSnapshot, Geometry, H3Cell,
    JoinMemberEntry, JoinMemberStatus, JoinMode, LayerGenesis, MaintainerEpoch, MediaKind,
    MediaRef, ModAction, ModFilterEvent, OverflowEpochPointer, PointBody, PointHeader,
    PointImmutable, PointRevision, PowRatchetUpdate, ProvenanceTier, RankClaim, RefineEntry,
    SanitizedExif, SignalKind, SignalRecord, SignedOwnerCanary, SplitParams, SplitRecord,
    SuccessionSnapshot, VocabEntry, VocabSnapshot, WeightClass, WeightedAck,
};
use serde::{Serialize, Serializer};

#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
struct EntryId([u8; 32]);

impl Serialize for EntryId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(&self.0)
    }
}

#[derive(Default, Serialize)]
struct SmokeState {
    entries: BTreeSet<EntryId>,
}

fn encode_cbor(state: &SmokeState) -> Vec<u8> {
    let mut buf = Vec::new();
    ciborium::into_writer(state, &mut buf).expect("cbor encode");
    buf
}

fn entry(seed: &[u8]) -> EntryId {
    EntryId(geolattice_common::blake3_hash(seed).0)
}

fn cmd_hash(path: &str) -> ExitCode {
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("error reading {path}: {e}");
            return ExitCode::FAILURE;
        }
    };
    let digest = blake3::hash(&bytes);
    println!("{}  {}  ({} bytes)", digest.to_hex(), path, bytes.len());
    ExitCode::SUCCESS
}


fn cmd_check_wasm(wasm_path: &str, forbidden: &[String]) -> ExitCode {
    let bytes = match fs::read(wasm_path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("error reading {wasm_path}: {e}");
            return ExitCode::FAILURE;
        }
    };

    // Search both exact ASCII bytes and lowercase ASCII (Windows paths vary in case).
    let lower_bytes: Vec<u8> = bytes.iter().map(|b| b.to_ascii_lowercase()).collect();
    let mut leaked = Vec::new();

    for pattern in forbidden {
        if pattern.is_empty() {
            continue;
        }
        let needle = pattern.to_ascii_lowercase();
        let needle_bytes = needle.as_bytes();
        if lower_bytes
            .windows(needle_bytes.len())
            .any(|w| w == needle_bytes)
        {
            leaked.push(pattern.clone());
        }
    }

    if !leaked.is_empty() {
        eprintln!(
            "FAIL: leaked machine path(s) found in {wasm_path}: {:?}",
            leaked
        );
        return ExitCode::FAILURE;
    }

    let digest = blake3::hash(&bytes);
    println!(
        "OK: zero machine path leaks in {} ({} bytes, blake3={})",
        wasm_path,
        bytes.len(),
        digest.to_hex()
    );
    ExitCode::SUCCESS
}


fn cmd_gen_smoke_corpus(out_dir: &str) -> ExitCode {
    let dir = Path::new(out_dir);
    if let Err(e) = fs::create_dir_all(dir) {
        eprintln!("error creating {out_dir}: {e}");
        return ExitCode::FAILURE;
    }

    // 16-byte non-empty namespace params.
    let params = *b"geolattice-smoke";
    fs::write(dir.join("params.bin"), params).expect("write params");

    let s0 = SmokeState::default();

    let mut s1 = SmokeState::default();
    for i in 0u8..8 {
        s1.entries.insert(entry(&[b'a', i]));
    }

    let mut s2 = SmokeState::default();
    for i in 4u8..12 {
        s2.entries.insert(entry(&[b'a', i]));
    }
    for i in 0u8..4 {
        s2.entries.insert(entry(&[b'b', i]));
    }

    let mut s3 = SmokeState::default();
    for i in 0u8..6 {
        s3.entries.insert(entry(&[b'c', i]));
    }

    let mut s12 = SmokeState::default();
    s12.entries.extend(s1.entries.iter().copied());
    s12.entries.extend(s2.entries.iter().copied());

    let mut s123 = SmokeState::default();
    s123.entries.extend(s12.entries.iter().copied());
    s123.entries.extend(s3.entries.iter().copied());

    for (name, st) in [
        ("s0.bin", &s0),
        ("s1.bin", &s1),
        ("s2.bin", &s2),
        ("s3.bin", &s3),
        ("s12.bin", &s12),
        ("s123.bin", &s123),
    ] {
        fs::write(dir.join(name), encode_cbor(st)).expect("write state");
    }

    println!("Generated smoke corpus in {}", dir.display());
    ExitCode::SUCCESS
}


#[derive(Serialize)]
struct RegistryStateMirror {
    epochs: BTreeMap<Hash32, MaintainerEpoch>,
}

#[derive(Serialize)]
struct DenyShardParamsMirror {
    shard_id: u8,
    min_pow_q8: u16,
    genesis_epoch: MaintainerEpoch,
}

#[derive(Serialize)]
struct DenyShardStateMirror {
    epochs: BTreeMap<Hash32, MaintainerEpoch>,
    entries: BTreeMap<Hash32, DenyEntry>,
    revocations: BTreeMap<Hash32, DenyRevocation>,
}

fn cmd_gen_phase2_corpora(out_dir: &str) -> ExitCode {
    const S1: [u8; 32] = [0x11; 32];
    const S2: [u8; 32] = [0x22; 32];
    const S3: [u8; 32] = [0x33; 32];
    const S4: [u8; 32] = [0x44; 32];
    const S5: [u8; 32] = [0x55; 32];

    let root = Path::new(out_dir);

    // 1. Vocab corpus
    let vocab_dir = root.join("vocab");
    fs::create_dir_all(&vocab_dir).expect("mkdir vocab");
    let mut entries = BTreeMap::new();
    entries.insert(
        1,
        VocabEntry {
            code: 1,
            is_event: true,
            allowed_geom_mask: 0x07,
            allowed_states: BTreeSet::from([0, 1]),
            aliases: BTreeMap::from([
                (LangCode(*b"en"), "Incident".to_string()),
                (LangCode(*b"it"), "Evento".to_string()),
            ]),
            parent_code_map: None,
        },
    );
    let mut vocab = VocabSnapshot {
        version: 1,
        parent_vocab_id: None,
        ancestors: Vec::new(),
        author_pk: public_key_from_seed(&S1),
        entries,
        sig_algo: SIG_ALGO_ED25519,
        sig: Sig64::ZERO,
    };
    let (_, sig) = sign_ed25519(&S1, &vocab.signing_bytes());
    vocab.sig = sig;
    let vocab_bytes = cbor_encode_canonical(&vocab).unwrap();
    fs::write(vocab_dir.join("params.bin"), vocab.vocab_id().0).expect("write vocab params");
    fs::write(vocab_dir.join("s0.bin"), &vocab_bytes).expect("write vocab s0");

    // 2. MaintainerRegistry corpus (single-key genesis + single-key rotations ep1_a, ep1_b + ep2)
    let reg_dir = root.join("maintainer-registry");
    fs::create_dir_all(&reg_dir).expect("mkdir reg");
    let genesis = MaintainerEpoch {
        registry_id: Hash32([0x99; 32]),
        epoch_seq: 0,
        prev_epoch_hash: None,
        members: BTreeSet::from([public_key_from_seed(&S1)]),
        approvals: BTreeMap::new(),
        sig_algo: SIG_ALGO_ED25519,
    };
    let rotate = |prev: &MaintainerEpoch, new_seed: &[u8; 32], signer: &[u8; 32]| {
        let mut next = MaintainerEpoch {
            registry_id: prev.registry_id,
            epoch_seq: prev.epoch_seq + 1,
            prev_epoch_hash: Some(prev.epoch_hash()),
            members: BTreeSet::from([public_key_from_seed(new_seed)]),
            approvals: BTreeMap::new(),
            sig_algo: SIG_ALGO_ED25519,
        };
        let msg = next.signing_bytes();
        let (pk, sig) = sign_ed25519(signer, &msg);
        next.approvals.insert(pk, sig);
        next
    };

    let ep1_a = rotate(&genesis, &S4, &S1);
    let ep1_b = rotate(&genesis, &S5, &S1);
    let ep2_a = rotate(&ep1_a, &S2, &S4);

    let r0 = RegistryStateMirror {
        epochs: BTreeMap::from([(genesis.epoch_hash(), genesis.clone())]),
    };
    let mut r1a = RegistryStateMirror {
        epochs: r0.epochs.clone(),
    };
    r1a.epochs.insert(ep1_a.epoch_hash(), ep1_a.clone());
    let mut r1b = RegistryStateMirror {
        epochs: r0.epochs.clone(),
    };
    r1b.epochs.insert(ep1_b.epoch_hash(), ep1_b.clone());
    let mut r1ab = RegistryStateMirror {
        epochs: r1a.epochs.clone(),
    };
    r1ab.epochs.insert(ep1_b.epoch_hash(), ep1_b.clone());
    let mut r2 = RegistryStateMirror {
        epochs: r1ab.epochs.clone(),
    };
    r2.epochs.insert(ep2_a.epoch_hash(), ep2_a.clone());

    fs::write(reg_dir.join("params.bin"), cbor_encode_canonical(&genesis).unwrap()).unwrap();
    for (name, st) in [
        ("s0.bin", &r0),
        ("s1a.bin", &r1a),
        ("s1b.bin", &r1b),
        ("s1ab.bin", &r1ab),
        ("s2.bin", &r2),
    ] {
        fs::write(reg_dir.join(name), cbor_encode_canonical(st).unwrap()).unwrap();
    }

    // 3. DenyShard corpus (shard 0xab: empty, 1-sig entry, co-signed entry, revoked entry, merged)
    let deny_dir = root.join("deny-shard");
    fs::create_dir_all(&deny_dir).expect("mkdir deny");
    let shard_params = DenyShardParamsMirror {
        shard_id: 0xab,
        min_pow_q8: 4 * 256,
        genesis_epoch: genesis.clone(),
    };
    fs::write(
        deny_dir.join("params.bin"),
        cbor_encode_canonical(&shard_params).unwrap(),
    )
    .unwrap();

    let blob_a = Hash32([0xab; 32]);
    let mut blob_b = Hash32([0xab; 32]);
    blob_b.0[31] = 0xcd;

    let mut e1 = DenyEntry {
        registry_id: genesis.registry_id,
        blob_hash: blob_a,
        severity: DenySeverity::Hard,
        reason_code: 901,
        epoch_seq: 0,
        added_day: 20_800,
        pow: PowProof::default(),
        sig_algo: SIG_ALGO_ED25519,
        added_by: BTreeMap::new(),
    };
    e1.pow = solve_pow(&e1.pow_challenge(), shard_params.min_pow_q8, 0, 50_000).unwrap();
    let e1_msg = e1.signing_bytes();
    let (pk1, sig1) = sign_ed25519(&S1, &e1_msg);
    e1.added_by.insert(pk1, sig1);

    let e1_cosigned = e1.clone();
    let _ = S3;

    let mut e2 = DenyEntry {
        registry_id: genesis.registry_id,
        blob_hash: blob_b,
        severity: DenySeverity::Soft,
        reason_code: 202,
        epoch_seq: 1,
        added_day: 20_801,
        pow: PowProof::default(),
        sig_algo: SIG_ALGO_ED25519,
        added_by: BTreeMap::new(),
    };
    e2.pow = solve_pow(&e2.pow_challenge(), shard_params.min_pow_q8, 0, 50_000).unwrap();
    let (pk4, sig4) = sign_ed25519(&S4, &e2.signing_bytes());
    e2.added_by.insert(pk4, sig4);

    let mut rev1 = DenyRevocation {
        registry_id: genesis.registry_id,
        blob_hash: blob_a,
        target_entry_id: e1.entry_id(),
        epoch_seq: 0,
        revoke_day: 20_800,
        pow: PowProof::default(),
        sig_algo: SIG_ALGO_ED25519,
        revokers: BTreeMap::new(),
    };
    rev1.pow = solve_pow(&rev1.pow_challenge(), shard_params.min_pow_q8, 0, 50_000).unwrap();
    let r1_msg = rev1.signing_bytes();
    let (pk1, r1_s1) = sign_ed25519(&S1, &r1_msg);
    rev1.revokers.insert(pk1, r1_s1);

    let d0 = DenyShardStateMirror {
        epochs: BTreeMap::from([(genesis.epoch_hash(), genesis.clone())]),
        entries: BTreeMap::new(),
        revocations: BTreeMap::new(),
    };
    let d1 = DenyShardStateMirror {
        epochs: d0.epochs.clone(),
        entries: BTreeMap::from([(e1.entry_id(), e1.clone())]),
        revocations: BTreeMap::new(),
    };
    let d_rev = DenyShardStateMirror {
        epochs: d0.epochs.clone(),
        entries: BTreeMap::from([(e1.entry_id(), e1.clone())]),
        revocations: BTreeMap::from([(rev1.revocation_id(), rev1.clone())]),
    };
    let d_cosign = DenyShardStateMirror {
        epochs: d0.epochs.clone(),
        entries: BTreeMap::from([(e1_cosigned.entry_id(), e1_cosigned.clone())]),
        revocations: BTreeMap::new(),
    };
    let d_ep1 = DenyShardStateMirror {
        epochs: BTreeMap::from([
            (genesis.epoch_hash(), genesis.clone()),
            (ep1_a.epoch_hash(), ep1_a.clone()),
        ]),
        entries: BTreeMap::from([(e2.entry_id(), e2.clone())]),
        revocations: BTreeMap::new(),
    };
    let d_all = DenyShardStateMirror {
        epochs: BTreeMap::from([
            (genesis.epoch_hash(), genesis.clone()),
            (ep1_a.epoch_hash(), ep1_a.clone()),
        ]),
        entries: BTreeMap::from([
            (e1_cosigned.entry_id(), e1_cosigned.clone()),
            (e2.entry_id(), e2.clone()),
        ]),
        revocations: BTreeMap::from([(rev1.revocation_id(), rev1.clone())]),
    };

    for (name, st) in [
        ("s0.bin", &d0),
        ("s1.bin", &d1),
        ("s_rev.bin", &d_rev),
        ("s_cosign.bin", &d_cosign),
        ("s_ep1.bin", &d_ep1),
        ("s_all.bin", &d_all),
    ] {
        fs::write(deny_dir.join(name), cbor_encode_canonical(st).unwrap()).unwrap();
    }

    println!("Generated Phase 2 corpora in {}", root.display());
    ExitCode::SUCCESS
}


#[derive(Serialize)]
struct LayerParamsMirror {
    genesis: LayerGenesis,
    min_creation_pow_q8: u16,
    point_ratchet_ceiling_q8: u16,
    q_succession_min: u32,
}

#[derive(Default, Clone, Serialize)]
struct LayerStateMirror {
    canaries: BTreeMap<PubKey, SignedOwnerCanary>,
    co_mod_certs: BTreeMap<Hash32, CoModCert>,
    co_mod_revocations: BTreeMap<Hash32, CoModRevocation>,
    pow_ratchets: BTreeMap<u32, PowRatchetUpdate>,
    successions: BTreeMap<Hash32, SuccessionSnapshot>,
}

#[derive(Serialize)]
struct SpatialBucketParamsMirror {
    layer_id: Hash32,
    h3_cell: H3Cell,
    epoch: u32,
    floor_q8: u16,
    min_created_ts: u64,
    owner_set_snapshot: BTreeSet<PubKey>,
    max_points: u32,
    max_revisions: u32,
}

#[derive(Default, Clone, Serialize)]
struct SpatialBucketStateMirror {
    points: BTreeMap<Hash32, PointImmutable>,
    revisions: BTreeMap<Hash32, PointRevision>,
}

#[derive(Serialize)]
struct ShardManifestParamsMirror {
    layer_id: Hash32,
    shard_key: H3Cell,
    min_pow_q8: u16,
    k_verify: u32,
}

#[derive(Default, Clone, Serialize)]
struct ShardManifestStateMirror {
    compactions: BTreeMap<Hash32, CompactionRecord>,
    attestations: BTreeMap<Hash32, CompactionAttestation>,
    overflows: BTreeMap<u32, OverflowEpochPointer>,
    splits: BTreeMap<u32, SplitRecord>,
}

#[derive(Serialize)]
struct ModFilterParamsMirror {
    layer_id: Hash32,
    authority_pk: PubKey,
    max_events: u32,
}

#[derive(Default, Clone, Serialize)]
struct ModFilterStateMirror {
    events: BTreeMap<u64, ModFilterEvent>,
    permanent_illegal: BTreeMap<Hash32, ModFilterEvent>,
}

#[derive(Serialize)]
struct SignalParamsMirror {
    layer_id: Hash32,
    signal_pow_q8: u16,
    report_pow_q8: u16,
    max_signals: u32,
}

#[derive(Default, Clone, Serialize)]
struct SignalStateMirror {
    signals: BTreeMap<(u8, Hash32, PubKey), SignalRecord>,
}

fn make_p4_point(layer_id: Hash32, seed: &[u8; 32], ts: u64, text: &str, with_media: bool) -> PointImmutable {
    let geom = Geometry::Point(Coord {
        lat_e7: 419_027_835,
        lon_e7: 124_963_655,
    });
    let media = if with_media {
        vec![MediaRef {
            blob_hash: Hash32([0xaa; 32]),
            original_hash: Hash32([0xbb; 32]),
            mime_id: 1,
            size_bytes: 185_000,
            kind: MediaKind::Image,
            cover_hash: Some(Hash32([0xcc; 32])),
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
        }]
    } else {
        Vec::new()
    };
    let body = PointBody {
        secondary_tags: vec!["civic".to_string(), "road".to_string()],
        body_text: text.to_string(),
        media,
        entity_refs: Vec::new(),
    };
    let mut header = PointHeader {
        layer_id,
        author_pk: public_key_from_seed(seed),
        created_ts: ts,
        dag_parents: Vec::new(),
        vocab_id: Hash32([0x10; 32]),
        vocab_code: 1,
        provenance: ProvenanceTier::DirectObservation,
        initial_state_code: 0,
        geom_hash: geom.canonical_hash(),
        body_hash: body.canonical_hash(),
        pow: PowProof::default(),
        sig_algo: SIG_ALGO_ED25519,
        author_sig: Sig64::ZERO,
    };
    header.pow = solve_pow(&header.pow_challenge(), 6 * 256, 0, 50_000).unwrap();
    header.author_sig = sign_ed25519(seed, &header.signing_bytes()).1;
    PointImmutable { header, geom, body }
}

fn cmd_gen_phase4_corpora(out_dir: &str) -> ExitCode {
    let root = Path::new(out_dir);
    let alice = [0x11u8; 32];
    let bob = [0x22u8; 32];
    let carol = [0x33u8; 32];
    let dave = [0x44u8; 32];

    let pk_a = public_key_from_seed(&alice);
    let pk_b = public_key_from_seed(&bob);
    let pk_c = public_key_from_seed(&carol);

    // ---- 1. layer ----
    let layer_dir = root.join("layer");
    fs::create_dir_all(&layer_dir).unwrap();
    let mut genesis = LayerGenesis {
        version: 1,
        creator_pk: pk_a,
        zone_cells: BTreeSet::from([0x821e87fffffffff]),
        area_km2_e2: 10_000,
        ldi_tier: LdiTier::Res2,
        weight_class: WeightClass::Light,
        vocab_id: Hash32([0x10; 32]),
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
    genesis.creation_pow = solve_pow(&genesis.pow_challenge(), 6 * 256, 0, 50_000).unwrap();
    genesis.creator_sig = sign_ed25519(&alice, &genesis.signing_bytes()).1;
    let lid = genesis.layer_id();

    let lparams = LayerParamsMirror {
        genesis: genesis.clone(),
        min_creation_pow_q8: 6 * 256,
        point_ratchet_ceiling_q8: 12 * 256,
        q_succession_min: 4,
    };
    fs::write(layer_dir.join("params.bin"), cbor_encode_canonical(&lparams).unwrap()).unwrap();

    let mut canary1 = SignedOwnerCanary {
        layer_id: lid,
        owner_pk: pk_a,
        seq: 1,
        declared_ts: 1_800_000_000,
        cadence_days: 14,
        status_flags: 1,
        freshness_anchors: [Hash32([0x01; 32]), Hash32([0x02; 32])],
        sig_algo: SIG_ALGO_ED25519,
        sig: Sig64::ZERO,
    };
    canary1.sig = sign_ed25519(&alice, &canary1.signing_bytes()).1;

    let mut canary2 = canary1.clone();
    canary2.seq = 2;
    canary2.declared_ts = 1_801_000_000;
    canary2.sig = sign_ed25519(&alice, &canary2.signing_bytes()).1;

    let mut cert = CoModCert {
        layer_id: lid,
        granted_by: pk_a,
        co_mod_pk: pk_b,
        epoch_seq: 1,
        declared_day: 20_800,
        sig_algo: SIG_ALGO_ED25519,
        sig: Sig64::ZERO,
    };
    cert.sig = sign_ed25519(&alice, &cert.signing_bytes()).1;

    let mut ratchet = PowRatchetUpdate {
        layer_id: lid,
        owner_pk: pk_a,
        seq: 1,
        next_epoch: 1,
        new_point_pow_floor_q8: 8 * 256,
        sig_algo: SIG_ALGO_ED25519,
        sig: Sig64::ZERO,
    };
    ratchet.sig = sign_ed25519(&alice, &ratchet.signing_bytes()).1;

    let mut succ = SuccessionSnapshot {
        layer_id: lid,
        depth: 1,
        prev_owner_pk: pk_a,
        last_canary_seq: 1,
        last_canary_ts: 1_800_000_000,
        new_owner_pk: pk_c,
        acks: BTreeMap::new(),
    };
    let scid = succ.claim_id();
    let hdrs: Vec<PointHeader> = (0..7u64)
        .map(|i| make_p4_point(lid, &bob, 1_799_000_000 + i * 50_000, "ack", false).header)
        .collect();
    let mut ack_b = WeightedAck {
        claim_id: scid,
        layer_id: lid,
        observed_canary_seq: 1,
        acker_pk: pk_b,
        evidence_headers: hdrs,
        declared_day: 20_840,
        pow: PowProof::default(),
        sig_algo: SIG_ALGO_ED25519,
        sig: Sig64::ZERO,
    };
    ack_b.sig = sign_ed25519(&bob, &ack_b.signing_bytes()).1;
    succ.acks.insert(pk_b, ack_b);

    let l0 = LayerStateMirror::default();
    let mut l1 = l0.clone();
    l1.canaries.insert(pk_a, canary1.clone());
    l1.co_mod_certs.insert(cert.cert_id(), cert.clone());
    let mut l2 = l0.clone();
    l2.canaries.insert(pk_a, canary2.clone());
    l2.pow_ratchets.insert(1, ratchet.clone());
    let mut l3 = l0.clone();
    l3.successions.insert(scid, succ.clone());
    let mut l_all = l1.clone();
    l_all.canaries.insert(pk_a, canary2.clone());
    l_all.pow_ratchets.insert(1, ratchet);
    l_all.successions.insert(scid, succ);

    for (name, st) in [
        ("s0.bin", &l0),
        ("s1.bin", &l1),
        ("s2.bin", &l2),
        ("s3.bin", &l3),
        ("s_all.bin", &l_all),
    ] {
        fs::write(layer_dir.join(name), cbor_encode_canonical(st).unwrap()).unwrap();
    }

    // ---- 2. spatial-bucket ----
    let sb_dir = root.join("spatial-bucket");
    fs::create_dir_all(&sb_dir).unwrap();
    let sb_params = SpatialBucketParamsMirror {
        layer_id: lid,
        h3_cell: 0x861e804fffffff,
        epoch: 0,
        floor_q8: 6 * 256,
        min_created_ts: 1_790_000_000,
        owner_set_snapshot: BTreeSet::from([pk_a]),
        max_points: 3, // small cap in corpus so verify-merge exercises saturation associativity too!
        max_revisions: 6,
    };
    fs::write(sb_dir.join("params.bin"), cbor_encode_canonical(&sb_params).unwrap()).unwrap();

    let pt1 = make_p4_point(lid, &bob, 1_800_000_001, "Broken streetlight near plaza", true);
    let pt2 = make_p4_point(lid, &carol, 1_800_000_010, "Bike lane flooded after rain", false);
    let pt3 = make_p4_point(lid, &dave, 1_800_000_020, "Crosswalk markings faded", false);
    let pt4 = make_p4_point(lid, &alice, 1_800_000_030, "Temporary construction barrier", false);

    let mut rev1 = PointRevision {
        layer_id: lid,
        target_point_id: pt1.header.header_hash(),
        revision_seq: 1,
        author_pk: pk_b,
        co_mod_cert: Some(cert.clone()),
        created_ts: 1_800_001_000,
        vocab_id: Hash32([0x10; 32]),
        new_state_code: 2,
        new_geom: None,
        new_body: None,
        pow: PowProof::default(),
        sig_algo: SIG_ALGO_ED25519,
        author_sig: Sig64::ZERO,
    };
    rev1.pow = solve_pow(&rev1.pow_challenge(), 6 * 256, 0, 50_000).unwrap();
    rev1.author_sig = sign_ed25519(&bob, &rev1.signing_bytes()).1;

    let sb0 = SpatialBucketStateMirror::default();
    let mut sb1 = sb0.clone();
    sb1.points.insert(pt1.header.header_hash(), pt1.clone());
    sb1.revisions.insert(rev1.revision_id(), rev1.clone());
    let mut sb2 = sb0.clone();
    sb2.points.insert(pt2.header.header_hash(), pt2.clone());
    let mut sb3 = sb0.clone();
    sb3.points.insert(pt3.header.header_hash(), pt3.clone());
    sb3.points.insert(pt4.header.header_hash(), pt4.clone());

    let mut sb12 = sb1.clone();
    sb12.points.insert(pt2.header.header_hash(), pt2.clone());

    for (name, st) in [
        ("s0.bin", &sb0),
        ("s1.bin", &sb1),
        ("s2.bin", &sb2),
        ("s3.bin", &sb3),
        ("s12.bin", &sb12),
    ] {
        fs::write(sb_dir.join(name), cbor_encode_canonical(st).unwrap()).unwrap();
    }

    // ---- 3. shard-manifest ----
    let sm_dir = root.join("shard-manifest");
    fs::create_dir_all(&sm_dir).unwrap();
    let sm_params = ShardManifestParamsMirror {
        layer_id: lid,
        shard_key: 0x821e87fffffffff,
        min_pow_q8: 6 * 256,
        k_verify: 3,
    };
    fs::write(sm_dir.join("params.bin"), cbor_encode_canonical(&sm_params).unwrap()).unwrap();

    let mut comp = CompactionRecord {
        layer_id: lid,
        shard_key: sm_params.shard_key,
        supersedes_root: Hash32([0xee; 32]),
        superseded_epochs: vec![0, 1],
        new_epoch: 2,
        initial_bytes: 1_250_000,
        entry_count: 140,
        compactor_pk: pk_a,
        pow: PowProof::default(),
        sig_algo: SIG_ALGO_ED25519,
        sig: Sig64::ZERO,
    };
    comp.pow = solve_pow(&comp.pow_challenge(), 6 * 256, 0, 50_000).unwrap();
    comp.sig = sign_ed25519(&alice, &comp.signing_bytes()).1;
    let cid = comp.compaction_id();

    let mut att1 = CompactionAttestation {
        layer_id: lid,
        shard_key: sm_params.shard_key,
        compaction_id: cid,
        verified_entry_count: 140,
        missing_count: 0,
        attester_pk: pk_b,
        pow: PowProof::default(),
        sig_algo: SIG_ALGO_ED25519,
        sig: Sig64::ZERO,
    };
    att1.pow = solve_pow(&att1.pow_challenge(), 6 * 256, 0, 50_000).unwrap();
    att1.sig = sign_ed25519(&bob, &att1.signing_bytes()).1;

    let mut ov = OverflowEpochPointer {
        layer_id: lid,
        shard_key: sm_params.shard_key,
        saturated_epoch: 2,
        overflow_epoch: 3,
        declared_bytes: 1_810_000,
        declarer_pk: pk_c,
        pow: PowProof::default(),
        sig_algo: SIG_ALGO_ED25519,
        sig: Sig64::ZERO,
    };
    ov.pow = solve_pow(&ov.pow_challenge(), 6 * 256, 0, 50_000).unwrap();
    ov.sig = sign_ed25519(&carol, &ov.signing_bytes()).1;

    let mut sp = SplitRecord {
        layer_id: lid,
        split: SplitParams {
            parent_cell: sm_params.shard_key,
            children: vec![1, 2, 3, 4, 5, 6],
            split_epoch: 3,
            split_ts: 1_800_005_000,
        },
        depth: 1,
        declarer_pk: pk_b,
        pow: PowProof::default(),
        sig_algo: SIG_ALGO_ED25519,
        sig: Sig64::ZERO,
    };
    sp.pow = solve_pow(&sp.pow_challenge(), 6 * 256, 0, 50_000).unwrap();
    sp.sig = sign_ed25519(&bob, &sp.signing_bytes()).1;

    let sm0 = ShardManifestStateMirror::default();
    let mut sm1 = sm0.clone();
    sm1.compactions.insert(cid, comp.clone());
    let mut sm2 = sm1.clone();
    sm2.attestations.insert(att1.attestation_id(), att1.clone());
    let mut sm3 = sm0.clone();
    sm3.overflows.insert(2, ov.clone());
    sm3.splits.insert(3, sp.clone());
    let mut sm_all = sm2.clone();
    sm_all.overflows.insert(2, ov);
    sm_all.splits.insert(3, sp);

    for (name, st) in [
        ("s0.bin", &sm0),
        ("s1.bin", &sm1),
        ("s2.bin", &sm2),
        ("s3.bin", &sm3),
        ("s_all.bin", &sm_all),
    ] {
        fs::write(sm_dir.join(name), cbor_encode_canonical(st).unwrap()).unwrap();
    }

    // ---- 4. mod-filter ----
    let mf_dir = root.join("mod-filter");
    fs::create_dir_all(&mf_dir).unwrap();
    let mf_params = ModFilterParamsMirror {
        layer_id: lid,
        authority_pk: pk_a,
        max_events: 100,
    };
    fs::write(mf_dir.join("params.bin"), cbor_encode_canonical(&mf_params).unwrap()).unwrap();

    let mut ev1 = ModFilterEvent {
        layer_id: lid,
        authority_pk: pk_a,
        rev: 1,
        declared_ts: 1_800_000_100,
        target_point_id: pt1.header.header_hash(),
        target_media_hash: None,
        action: ModAction::Hide,
        reason_code: 1,
        sig_algo: SIG_ALGO_ED25519,
        sig: Sig64::ZERO,
    };
    ev1.sig = sign_ed25519(&alice, &ev1.signing_bytes()).1;

    let mut ev2 = ev1.clone();
    ev2.rev = 2;
    ev2.declared_ts = 1_800_000_200;
    ev2.action = ModAction::Unhide;
    ev2.sig = sign_ed25519(&alice, &ev2.signing_bytes()).1;

    let bad_media = Hash32([0xfe; 32]);
    let mut ev3 = ModFilterEvent {
        layer_id: lid,
        authority_pk: pk_a,
        rev: 3,
        declared_ts: 1_800_000_300,
        target_point_id: pt2.header.header_hash(),
        target_media_hash: Some(bad_media),
        action: ModAction::PermanentIllegalMedia,
        reason_code: 99,
        sig_algo: SIG_ALGO_ED25519,
        sig: Sig64::ZERO,
    };
    ev3.sig = sign_ed25519(&alice, &ev3.signing_bytes()).1;

    let mf0 = ModFilterStateMirror::default();
    let mut mf1 = mf0.clone();
    mf1.events.insert(1, ev1.clone());
    let mut mf2 = mf0.clone();
    mf2.events.insert(2, ev2.clone());
    mf2.permanent_illegal.insert(bad_media, ev3.clone());
    let mut mf_all = mf1.clone();
    mf_all.events.insert(2, ev2);
    mf_all.permanent_illegal.insert(bad_media, ev3);

    for (name, st) in [
        ("s0.bin", &mf0),
        ("s1.bin", &mf1),
        ("s2.bin", &mf2),
        ("s_all.bin", &mf_all),
    ] {
        fs::write(mf_dir.join(name), cbor_encode_canonical(st).unwrap()).unwrap();
    }

    // ---- 5. signal ----
    let sg_dir = root.join("signal");
    fs::create_dir_all(&sg_dir).unwrap();
    let sg_params = SignalParamsMirror {
        layer_id: lid,
        signal_pow_q8: 5 * 256,
        report_pow_q8: 7 * 256,
        max_signals: 100,
    };
    fs::write(sg_dir.join("params.bin"), cbor_encode_canonical(&sg_params).unwrap()).unwrap();

    let mk_sig = |kind: SignalKind, seed: &[u8; 32], seq: u64, pow_q8: u16| -> SignalRecord {
        let mut r = SignalRecord {
            layer_id: lid,
            kind,
            target_id: pt1.header.header_hash(),
            author_pk: public_key_from_seed(seed),
            seq,
            declared_day: 20_800,
            reason_code: 1,
            payload_hash: None,
            pow: PowProof::default(),
            sig_algo: SIG_ALGO_ED25519,
            sig: Sig64::ZERO,
        };
        r.pow = solve_pow(&r.pow_challenge(), pow_q8, 0, 50_000).unwrap();
        r.sig = sign_ed25519(seed, &r.signing_bytes()).1;
        r
    };

    let cs1 = mk_sig(SignalKind::Countersign, &bob, 1, 5 * 256);
    let cs2 = mk_sig(SignalKind::Countersign, &bob, 2, 5 * 256);
    let rep = mk_sig(SignalKind::Report, &carol, 1, 7 * 256);

    let sg0 = SignalStateMirror::default();
    let mut sg1 = sg0.clone();
    sg1.signals.insert(cs1.slot_key(), cs1);
    let mut sg2 = sg0.clone();
    sg2.signals.insert(cs2.slot_key(), cs2.clone());
    let mut sg3 = sg0.clone();
    sg3.signals.insert(rep.slot_key(), rep.clone());
    let mut sg_all = sg2.clone();
    sg_all.signals.insert(rep.slot_key(), rep);

    for (name, st) in [
        ("s0.bin", &sg0),
        ("s1.bin", &sg1),
        ("s2.bin", &sg2),
        ("s3.bin", &sg3),
        ("s_all.bin", &sg_all),
    ] {
        fs::write(sg_dir.join(name), cbor_encode_canonical(st).unwrap()).unwrap();
    }

    // Print real CBOR byte measurements for Phase 4 re-calibration!
    let pt_media_bytes = cbor_encode_canonical(&pt1).unwrap().len();
    let pt_text_bytes = cbor_encode_canonical(&pt2).unwrap().len();
    let rev_bytes = cbor_encode_canonical(&rev1).unwrap().len();
    let layer_all_bytes = cbor_encode_canonical(&l_all).unwrap().len();
    let sm_all_bytes = cbor_encode_canonical(&sm_all).unwrap().len();
    let mf_ev_bytes = cbor_encode_canonical(&ev1).unwrap().len();
    let sig_rec_bytes = cbor_encode_canonical(&cs2).unwrap().len();

    println!("Generated Phase 4 corpora in {}", root.display());
    println!(
        "CBOR_METRICS point_with_media={pt_media_bytes} point_text_only={pt_text_bytes} point_revision={rev_bytes} layer_state_full={layer_all_bytes} shard_manifest_sample={sm_all_bytes} mod_filter_event={mf_ev_bytes} signal_record={sig_rec_bytes}"
    );
    ExitCode::SUCCESS
}


// ============================================================================
// Phase 5 — LDI (`ldi-announce`, `ldi-refine`) & `join` corpora + Global hotspot load test
// ============================================================================

#[derive(Serialize)]
struct LdiAnnounceParamsMirror {
    tier: LdiTier,
    cell: H3Cell,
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

#[derive(Clone, Default, Serialize)]
struct LdiAnnounceStateMirror {
    entries: BTreeMap<Hash32, AnnounceRecord>,
    counter_claims: BTreeMap<(Hash32, PubKey), CounterClaim>,
}

impl LdiAnnounceStateMirror {
    fn summary(&self) -> BucketSummary {
        let mut items: Vec<(Hash32, [u8; 32])> =
            Vec::with_capacity(self.entries.len() + self.counter_claims.len());
        for (lid, rec) in &self.entries {
            let mut h = blake3::Hasher::new();
            h.update(b"e");
            h.update(&cbor_encode_canonical(rec).unwrap_or_default());
            items.push((*lid, *h.finalize().as_bytes()));
        }
        for ((lid, pk), cc) in &self.counter_claims {
            let mut h = blake3::Hasher::new();
            h.update(b"c");
            h.update(pk.as_bytes());
            h.update(&cbor_encode_canonical(cc).unwrap_or_default());
            items.push((*lid, *h.finalize().as_bytes()));
        }
        items.sort_unstable();
        BucketSummary::from_sorted_digests(items.iter().map(|(k, d)| (k, d.as_slice())))
    }

    fn delta_for_mask(&self, mask: u16) -> Option<Self> {
        if mask == 0 {
            return None;
        }
        let mut delta = Self::default();
        for (lid, rec) in &self.entries {
            if (mask & (1u16 << BucketSummary::bucket_of(lid))) != 0 {
                delta.entries.insert(*lid, rec.clone());
            }
        }
        for ((lid, pk), cc) in &self.counter_claims {
            if (mask & (1u16 << BucketSummary::bucket_of(lid))) != 0 {
                delta.counter_claims.insert((*lid, *pk), cc.clone());
            }
        }
        if delta.entries.is_empty() && delta.counter_claims.is_empty() {
            None
        } else {
            Some(delta)
        }
    }
}

#[derive(Serialize)]
struct LdiRefineParamsMirror {
    cell_r3: H3Cell,
    epoch: u32,
    min_pow_q8: u16,
    min_genesis_pow_q8: u16,
    max_entries: u32,
}

#[derive(Clone, Default, Serialize)]
struct LdiRefineStateMirror {
    entries: BTreeMap<Hash32, RefineEntry>,
}

#[derive(Serialize)]
struct JoinParamsMirror {
    curator_pk: PubKey,
    title_hash: Hash32,
    mode: JoinMode,
    min_proposal_pow_q8: u16,
    min_genesis_pow_q8: u16,
    q_notice_min: u32,
    max_members: u32,
    max_fork_notices: u32,
}

impl JoinParamsMirror {
    fn join_id(&self) -> Hash32 {
        let mut w = CanonicalWriter::with_domain(b"geolattice:join-id:v1");
        w.write_fixed(self.curator_pk.as_bytes());
        w.write_fixed(self.title_hash.as_bytes());
        w.write_u8(self.mode as u8);
        w.hash_blake3()
    }
}

#[derive(Clone, Default, Serialize)]
struct JoinStateMirror {
    members: BTreeMap<Hash32, JoinMemberEntry>,
    fork_notices: BTreeMap<(Hash32, Hash32), ForkNoticeRecord>,
}

fn make_p5_genesis(
    seed: &[u8; 32],
    tier: LdiTier,
    cell: H3Cell,
    vocab_seed: u32,
    parent: Option<Hash32>,
    pow_q8: u16,
) -> LayerGenesis {
    let vocab_hash = Hash32(*blake3::hash(&vocab_seed.to_le_bytes()).as_bytes());
    let mut g = LayerGenesis {
        version: 1,
        creator_pk: public_key_from_seed(seed),
        zone_cells: BTreeSet::from([cell]),
        area_km2_e2: if tier == LdiTier::Global {
            51_000_000_000
        } else {
            10_000
        },
        ldi_tier: tier,
        weight_class: WeightClass::Light,
        vocab_id: vocab_hash,
        point_pow_floor_q8: pow_q8,
        co_mod_activation_points: 50,
        abandonment_grace_days: 30,
        parent_layer_id: parent,
        parent_snapshot_tips: if parent.is_some() {
            vec![Hash32([0x99; 32])]
        } else {
            Vec::new()
        },
        inherited_filter_ref: None,
        creation_pow: PowProof::default(),
        sig_algo: SIG_ALGO_ED25519,
        creator_sig: Sig64::ZERO,
    };
    g.creation_pow = solve_pow(&g.pow_challenge(), pow_q8, 0, 200_000).unwrap();
    g.creator_sig = sign_ed25519(seed, &g.signing_bytes()).1;
    g
}

fn make_p5_announce(
    seed: &[u8; 32],
    g: &LayerGenesis,
    tier: LdiTier,
    cell: H3Cell,
    seq: u64,
    status: AnnounceStatus,
    superseded_by: Option<Hash32>,
    update_pow_q8: u16,
) -> AnnounceRecord {
    let mut entry = AnnounceEntry {
        tier,
        cell,
        epoch: 0,
        layer_id: g.layer_id(),
        weight_class: g.weight_class,
        vocab_root: g.vocab_id,
        seq,
        status,
        superseded_by,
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
    entry.sig = sign_ed25519(seed, &entry.signing_bytes()).1;
    let mut rec = AnnounceRecord {
        entry,
        genesis: g.clone(),
        authority: AnnounceAuthority::Creator,
        update_pow: PowProof::default(),
    };
    rec.update_pow = solve_pow(&rec.update_pow_challenge(), update_pow_q8, 0, 200_000).unwrap();
    rec
}

fn make_p5_counter_claim(seed: &[u8; 32], layer_id: Hash32, target_seq: u64, pow_q8: u16) -> CounterClaim {
    let mut cc = CounterClaim {
        layer_id,
        target_seq,
        challenger_pk: public_key_from_seed(seed),
        observed_pt_bucket: 0,
        observed_contrib_bucket: 0,
        observed_last_activity_day: 20_750,
        observed_at_day: 20_805,
        evidence_epoch: 0,
        pow: PowProof::default(),
        sig_algo: SIG_ALGO_ED25519,
        sig: Sig64::ZERO,
    };
    cc.pow = solve_pow(&cc.pow_challenge(), pow_q8, 0, 200_000).unwrap();
    cc.sig = sign_ed25519(seed, &cc.signing_bytes()).1;
    cc
}

fn cmd_gen_phase5_corpora(out_dir: &str) -> ExitCode {
    let root = Path::new(out_dir);
    let alice = [0x11u8; 32];
    let bob = [0x22u8; 32];
    let carol = [0x33u8; 32];
    let dave = [0x44u8; 32];

    let cell_r2: H3Cell = 0x821e87fffffffff;
    let cell_r3: H3Cell = 0x831e84fffffffff;

    // ---- 1. ldi-announce (Global, max_entries=3 to exercise saturation + counter-claims + ForkQuorum + veto) ----
    let la_dir = root.join("ldi-announce");
    fs::create_dir_all(&la_dir).unwrap();
    let la_params = LdiAnnounceParamsMirror {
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
        max_entries: 3,
        max_counter_claims: 16,
    };
    fs::write(la_dir.join("params.bin"), cbor_encode_canonical(&la_params).unwrap()).unwrap();

    let g1 = make_p5_genesis(&alice, LdiTier::Global, cell_r2, 1, None, 6 * 256);
    let g2 = make_p5_genesis(&bob, LdiTier::Global, cell_r2, 2, None, 6 * 256);
    let g3 = make_p5_genesis(&carol, LdiTier::Global, cell_r2, 3, None, 6 * 256);
    let g4 = make_p5_genesis(&dave, LdiTier::Global, cell_r2, 4, None, 6 * 256);

    let r1_s1 = make_p5_announce(&alice, &g1, LdiTier::Global, 0, 1, AnnounceStatus::Active, None, 4 * 256);
    let r1_veto_s2 = make_p5_announce(&alice, &g1, LdiTier::Global, 0, 2, AnnounceStatus::Active, None, 4 * 256);
    let r2_s1 = make_p5_announce(&bob, &g2, LdiTier::Global, 0, 1, AnnounceStatus::Active, None, 4 * 256);
    let r3_s1 = make_p5_announce(&carol, &g3, LdiTier::Global, 0, 1, AnnounceStatus::Active, None, 4 * 256);
    let r4_s1 = make_p5_announce(&dave, &g4, LdiTier::Global, 0, 1, AnnounceStatus::Active, None, 4 * 256);

    // ForkQuorum superseding g1 at seq=2 (competes with r1_veto_s2 at equal seq=2).
    let fork_id = g2.layer_id();
    let mut fq = ForkQuorumSnapshot {
        parent_layer_id: g1.layer_id(),
        fork_layer_id: fork_id,
        last_canary_seq: 1,
        last_canary_ts: 1_800_000_000,
        min_point_pow_q8: 6 * 256,
        acks: BTreeMap::new(),
    };
    let fq_cid = fq.claim_id();
    let headers: Vec<PointHeader> = (0..7u64)
        .map(|i| make_p4_point(g1.layer_id(), &dave, 1_799_000_000 + i * 50_000, "ack", false).header)
        .collect();
    let mut ack = WeightedAck {
        claim_id: fq_cid,
        layer_id: g1.layer_id(),
        observed_canary_seq: 1,
        acker_pk: public_key_from_seed(&dave),
        evidence_headers: headers,
        declared_day: 20_840,
        pow: PowProof::default(),
        sig_algo: SIG_ALGO_ED25519,
        sig: Sig64::ZERO,
    };
    ack.sig = sign_ed25519(&dave, &ack.signing_bytes()).1;
    fq.acks.insert(ack.acker_pk, ack);

    let mut fq_entry = AnnounceEntry {
        tier: LdiTier::Global,
        cell: 0,
        epoch: 0,
        layer_id: g1.layer_id(),
        weight_class: g1.weight_class,
        vocab_root: g1.vocab_id,
        seq: 2,
        status: AnnounceStatus::Superseded,
        superseded_by: Some(fork_id),
        claim: None,
        signer_pk: public_key_from_seed(&dave),
        sig_algo: SIG_ALGO_ED25519,
        sig: Sig64::ZERO,
    };
    fq_entry.sig = sign_ed25519(&dave, &fq_entry.signing_bytes()).1;
    let mut r1_fq_s2 = AnnounceRecord {
        entry: fq_entry,
        genesis: g1.clone(),
        authority: AnnounceAuthority::ForkQuorum(fq.clone()),
        update_pow: PowProof::default(),
    };
    r1_fq_s2.update_pow = solve_pow(&r1_fq_s2.update_pow_challenge(), 4 * 256, 0, 200_000).unwrap();

    let cc1 = make_p5_counter_claim(&carol, g1.layer_id(), 1, 6 * 256);

    let la0 = LdiAnnounceStateMirror::default();
    let mut la1 = la0.clone();
    la1.entries.insert(g1.layer_id(), r1_s1.clone());
    la1.counter_claims.insert((g1.layer_id(), cc1.challenger_pk), cc1.clone());

    let mut la2 = la0.clone();
    la2.entries.insert(g1.layer_id(), r1_fq_s2.clone());
    la2.entries.insert(g2.layer_id(), r2_s1.clone());

    let mut la3 = la0.clone();
    la3.entries.insert(g1.layer_id(), r1_veto_s2.clone());
    la3.entries.insert(g3.layer_id(), r3_s1.clone());

    let mut la4 = la0.clone();
    la4.entries.insert(g4.layer_id(), r4_s1.clone());

    let mut la12 = la1.clone();
    la12.entries.insert(g1.layer_id(), r1_fq_s2.clone());
    la12.entries.insert(g2.layer_id(), r2_s1.clone());

    for (name, st) in [
        ("s0.bin", &la0),
        ("s1.bin", &la1),
        ("s2.bin", &la2),
        ("s3.bin", &la3),
        ("s4.bin", &la4),
        ("s12.bin", &la12),
    ] {
        fs::write(la_dir.join(name), cbor_encode_canonical(st).unwrap()).unwrap();
    }

    // ---- 2. ldi-refine (r3, max_entries=2 to exercise saturation + LWW) ----
    let lr_dir = root.join("ldi-refine");
    fs::create_dir_all(&lr_dir).unwrap();
    let lr_params = LdiRefineParamsMirror {
        cell_r3,
        epoch: 0,
        min_pow_q8: 4 * 256,
        min_genesis_pow_q8: 6 * 256,
        max_entries: 2,
    };
    fs::write(lr_dir.join("params.bin"), cbor_encode_canonical(&lr_params).unwrap()).unwrap();

    let gr1 = make_p5_genesis(&alice, LdiTier::Res2, cell_r2, 11, None, 6 * 256);
    let gr2 = make_p5_genesis(&bob, LdiTier::Res2, cell_r2, 12, None, 6 * 256);
    let gr3 = make_p5_genesis(&carol, LdiTier::Res2, cell_r2, 13, None, 6 * 256);

    let mk_ref = |seed: &[u8; 32], g: &LayerGenesis, seq: u64, st: AnnounceStatus| -> RefineEntry {
        let mut e = RefineEntry {
            cell_r3,
            epoch: 0,
            layer_id: g.layer_id(),
            coarse_tier: LdiTier::Res2,
            coarse_cell: cell_r2,
            seq,
            status: st,
            r3_point_bucket: 3,
            updated_day: 20_800,
            signer_pk: g.creator_pk,
            genesis: g.clone(),
            pow: PowProof::default(),
            sig_algo: SIG_ALGO_ED25519,
            sig: Sig64::ZERO,
        };
        e.pow = solve_pow(&e.pow_challenge(), 4 * 256, 0, 200_000).unwrap();
        e.sig = sign_ed25519(seed, &e.signing_bytes()).1;
        e
    };

    let ref1_s1 = mk_ref(&alice, &gr1, 1, AnnounceStatus::Active);
    let ref1_s2 = mk_ref(&alice, &gr1, 2, AnnounceStatus::Delisted);
    let ref2_s1 = mk_ref(&bob, &gr2, 1, AnnounceStatus::Active);
    let ref3_s1 = mk_ref(&carol, &gr3, 1, AnnounceStatus::Active);

    let lr0 = LdiRefineStateMirror::default();
    let mut lr1 = lr0.clone();
    lr1.entries.insert(gr1.layer_id(), ref1_s1.clone());
    let mut lr2 = lr0.clone();
    lr2.entries.insert(gr1.layer_id(), ref1_s2.clone());
    lr2.entries.insert(gr2.layer_id(), ref2_s1.clone());
    let mut lr3 = lr0.clone();
    lr3.entries.insert(gr3.layer_id(), ref3_s1.clone());

    for (name, st) in [
        ("s0.bin", &lr0),
        ("s1.bin", &lr1),
        ("s2.bin", &lr2),
        ("s3.bin", &lr3),
    ] {
        fs::write(lr_dir.join(name), cbor_encode_canonical(st).unwrap()).unwrap();
    }

    // ---- 3. join (OpenWithPow + curator override + fork notice quorum upgrade) ----
    let jn_dir = root.join("join");
    fs::create_dir_all(&jn_dir).unwrap();
    let jn_params = JoinParamsMirror {
        curator_pk: public_key_from_seed(&alice),
        title_hash: Hash32([0x55; 32]),
        mode: JoinMode::OpenWithPow,
        min_proposal_pow_q8: 4 * 256,
        min_genesis_pow_q8: 6 * 256,
        q_notice_min: 4,
        max_members: 16,
        max_fork_notices: 16,
    };
    let jid = jn_params.join_id();
    fs::write(jn_dir.join("params.bin"), cbor_encode_canonical(&jn_params).unwrap()).unwrap();

    let fork_g = make_p5_genesis(&carol, LdiTier::Res2, cell_r2, 21, Some(gr1.layer_id()), 6 * 256);

    let mut jm_owner = JoinMemberEntry {
        join_id: jid,
        layer_id: gr2.layer_id(),
        seq: 1,
        status: JoinMemberStatus::Active,
        role_code: 0,
        declared_day: 20_800,
        signer_pk: gr2.creator_pk,
        layer_genesis: Some(gr2.clone()),
        pow: PowProof::default(),
        sig_algo: SIG_ALGO_ED25519,
        sig: Sig64::ZERO,
    };
    jm_owner.pow = solve_pow(&jm_owner.pow_challenge(), 4 * 256, 0, 200_000).unwrap();
    jm_owner.sig = sign_ed25519(&bob, &jm_owner.signing_bytes()).1;

    let mut jm_cur = JoinMemberEntry {
        join_id: jid,
        layer_id: gr2.layer_id(),
        seq: 1,
        status: JoinMemberStatus::Removed,
        role_code: 0,
        declared_day: 20_800,
        signer_pk: jn_params.curator_pk,
        layer_genesis: None,
        pow: PowProof::default(),
        sig_algo: SIG_ALGO_ED25519,
        sig: Sig64::ZERO,
    };
    jm_cur.sig = sign_ed25519(&alice, &jm_cur.signing_bytes()).1;

    let mut fn_plain = ForkNoticeRecord {
        join_id: jid,
        parent_layer_id: gr1.layer_id(),
        fork_layer_id: fork_g.layer_id(),
        fork_genesis: fork_g.clone(),
        fork_genesis_ts: 1_800_100_000,
        quorum_fallback: None,
        declared_day: 20_801,
        signer_pk: fork_g.creator_pk,
        pow: PowProof::default(),
        sig_algo: SIG_ALGO_ED25519,
        sig: Sig64::ZERO,
    };
    fn_plain.pow = solve_pow(&fn_plain.pow_challenge(), 4 * 256, 0, 200_000).unwrap();
    fn_plain.sig = sign_ed25519(&carol, &fn_plain.signing_bytes()).1;

    let mut fq_notice = ForkQuorumSnapshot {
        parent_layer_id: gr1.layer_id(),
        fork_layer_id: fork_g.layer_id(),
        last_canary_seq: 1,
        last_canary_ts: 1_800_000_000,
        min_point_pow_q8: 6 * 256,
        acks: BTreeMap::new(),
    };
    let fqn_cid = fq_notice.claim_id();
    let fqn_headers: Vec<PointHeader> = (0..7u64)
        .map(|i| make_p4_point(gr1.layer_id(), &dave, 1_799_000_000 + i * 50_000, "ack2", false).header)
        .collect();
    let mut fqn_ack = WeightedAck {
        claim_id: fqn_cid,
        layer_id: gr1.layer_id(),
        observed_canary_seq: 1,
        acker_pk: public_key_from_seed(&dave),
        evidence_headers: fqn_headers,
        declared_day: 20_840,
        pow: PowProof::default(),
        sig_algo: SIG_ALGO_ED25519,
        sig: Sig64::ZERO,
    };
    fqn_ack.sig = sign_ed25519(&dave, &fqn_ack.signing_bytes()).1;
    fq_notice.acks.insert(fqn_ack.acker_pk, fqn_ack);

    let mut fn_quorum = fn_plain.clone();
    fn_quorum.quorum_fallback = Some(fq_notice);
    fn_quorum.pow = solve_pow(&fn_quorum.pow_challenge(), 4 * 256, 0, 200_000).unwrap();
    fn_quorum.sig = sign_ed25519(&carol, &fn_quorum.signing_bytes()).1;

    let jn0 = JoinStateMirror::default();
    let mut jn1 = jn0.clone();
    jn1.members.insert(gr2.layer_id(), jm_owner.clone());
    jn1.fork_notices.insert((gr1.layer_id(), fork_g.layer_id()), fn_plain.clone());
    let mut jn2 = jn0.clone();
    jn2.members.insert(gr2.layer_id(), jm_cur.clone());
    let mut jn3 = jn0.clone();
    jn3.fork_notices.insert((gr1.layer_id(), fork_g.layer_id()), fn_quorum.clone());
    let mut jn_all = jn2.clone();
    jn_all.fork_notices.insert((gr1.layer_id(), fork_g.layer_id()), fn_quorum.clone());

    for (name, st) in [
        ("s0.bin", &jn0),
        ("s1.bin", &jn1),
        ("s2.bin", &jn2),
        ("s3.bin", &jn3),
        ("s_all.bin", &jn_all),
    ] {
        fs::write(jn_dir.join(name), cbor_encode_canonical(st).unwrap()).unwrap();
    }

    println!("Generated Phase 5 corpora in {}", root.display());
    println!(
        "CBOR_P5 announce_creator={} announce_fork_quorum={} counter_claim={} refine_entry={} join_member_open={} join_member_curated={} fork_notice_plain={} fork_notice_quorum={}",
        cbor_encode_canonical(&r1_s1).unwrap().len(),
        cbor_encode_canonical(&r1_fq_s2).unwrap().len(),
        cbor_encode_canonical(&cc1).unwrap().len(),
        cbor_encode_canonical(&ref1_s1).unwrap().len(),
        cbor_encode_canonical(&jm_owner).unwrap().len(),
        cbor_encode_canonical(&jm_cur).unwrap().len(),
        cbor_encode_canonical(&fn_plain).unwrap().len(),
        cbor_encode_canonical(&fn_quorum).unwrap().len(),
    );
    ExitCode::SUCCESS
}


fn cmd_ldi_hotspot(max_n_arg: &str) -> ExitCode {
    let max_n: usize = max_n_arg.parse().unwrap_or(4_096);
    let cell_r2: H3Cell = 0x821e87fffffffff;
    let challenger = [0x99u8; 32];

    println!("# Phase 5 — LDI Global Hotspot Load Test (up to N={max_n} signed AnnounceRecords + 10% CounterClaims)");
    println!("Generating {max_n} distinct signed Global AnnounceRecords + CounterClaims...");

    let t_gen = Instant::now();
    let mut all_records: Vec<(Hash32, AnnounceRecord)> = Vec::with_capacity(max_n);
    let mut all_ccs: Vec<((Hash32, PubKey), CounterClaim)> = Vec::with_capacity(max_n / 10 + 1);

    for i in 0..max_n {
        let mut seed = [0u8; 32];
        let b = (i as u32).to_le_bytes();
        seed[0..4].copy_from_slice(&b);
        seed[4] = 0x5a;
        let g = make_p5_genesis(&seed, LdiTier::Global, cell_r2, i as u32, None, 2 * 256);
        let rec = make_p5_announce(
            &seed,
            &g,
            LdiTier::Global,
            0,
            1,
            AnnounceStatus::Active,
            None,
            2 * 256,
        );
        let lid = g.layer_id();
        if i % 10 == 0 {
            let cc = make_p5_counter_claim(&challenger, lid, 1, 2 * 256);
            all_ccs.push(((lid, cc.challenger_pk), cc));
        }
        all_records.push((lid, rec));
    }
    println!(
        "Generated {} records + {} counter-claims in {:.2}s\n",
        all_records.len(),
        all_ccs.len(),
        t_gen.elapsed().as_secs_f64()
    );

    println!("| N (Global) | Unsharded CBOR | mod8 avg/max shard CBOR | mod8 entries min/max | Δ=1 unsharded | Δ=1 mod8(1 shard) | Δ=8 unsharded | Δ=8 mod8(sum) | Δ=64 unsharded | Unsharded verify+sum ms |");
    println!("|---:|---:|---:|---|---:|---:|---:|---:|---:|---:|");

    for &n in &[64usize, 256, 512, 1_024, 2_048, 4_096] {
        if n > max_n {
            break;
        }
        let mut unsharded = LdiAnnounceStateMirror::default();
        let mut shards: Vec<LdiAnnounceStateMirror> = (0..8)
            .map(|_| LdiAnnounceStateMirror::default())
            .collect();

        for (lid, rec) in all_records.iter().take(n) {
            unsharded.entries.insert(*lid, rec.clone());
            let sid = ldi_layer_shard(lid, 8) as usize;
            shards[sid].entries.insert(*lid, rec.clone());
        }
        for ((lid, pk), cc) in all_ccs.iter().filter(|((lid, _), _)| unsharded.entries.contains_key(lid)) {
            unsharded.counter_claims.insert((*lid, *pk), cc.clone());
            let sid = ldi_layer_shard(lid, 8) as usize;
            shards[sid].counter_claims.insert((*lid, *pk), cc.clone());
        }

        let unsharded_bytes = cbor_encode_canonical(&unsharded).unwrap().len();
        let shard_sizes: Vec<usize> = shards
            .iter()
            .map(|s| cbor_encode_canonical(s).unwrap().len())
            .collect();
        let shard_counts: Vec<usize> = shards.iter().map(|s| s.entries.len()).collect();
        let avg_shard_bytes = shard_sizes.iter().sum::<usize>() / 8;
        let max_shard_bytes = *shard_sizes.iter().max().unwrap();
        let min_entries = *shard_counts.iter().min().unwrap();
        let max_entries = *shard_counts.iter().max().unwrap();

        // Measure BucketSummary delta sizes when Δ = 1, 8, 64 entries are missing on a syncing peer.
        let measure_delta = |drop_k: usize| -> (usize, usize) {
            let mut peer_u = unsharded.clone();
            let mut peer_s = shards.clone();
            for (lid, _) in all_records.iter().take(n).rev().take(drop_k) {
                peer_u.entries.remove(lid);
                peer_u.counter_claims.retain(|(l, _), _| l != lid);
                let sid = ldi_layer_shard(lid, 8) as usize;
                peer_s[sid].entries.remove(lid);
                peer_s[sid].counter_claims.retain(|(l, _), _| l != lid);
            }
            let mask_u = unsharded.summary().diff_mask(&peer_u.summary());
            let du_bytes = unsharded
                .delta_for_mask(mask_u)
                .map(|d| cbor_encode_canonical(&d).unwrap().len())
                .unwrap_or(0);
            let mut ds_total = 0usize;
            for sid in 0..8 {
                let mask_s = shards[sid].summary().diff_mask(&peer_s[sid].summary());
                ds_total += shards[sid]
                    .delta_for_mask(mask_s)
                    .map(|d| cbor_encode_canonical(&d).unwrap().len())
                    .unwrap_or(0);
            }
            (du_bytes, ds_total)
        };

        let (d1_u, d1_s) = measure_delta(1);
        let (d8_u, d8_s) = measure_delta(8);
        let (d64_u, _) = measure_delta(64);

        let t_ver = Instant::now();
        for rec in unsharded.entries.values() {
            rec.verify_self(LdiTier::Global, 0, 0, 0, 1, 2 * 256, 2 * 256, 4, 4)
                .unwrap();
        }
        for cc in unsharded.counter_claims.values() {
            cc.verify_self(2 * 256).unwrap();
        }
        let _ = unsharded.summary();
        let ver_ms = t_ver.elapsed().as_secs_f64() * 1000.0;

        println!(
            "| {n} | {} B ({:.1} KB) | {:.1} / {:.1} KB | {min_entries}..{max_entries} | {:.1} KB | {:.1} KB | {:.1} KB | {:.1} KB | {:.1} KB | {:.1} ms |",
            unsharded_bytes,
            unsharded_bytes as f64 / 1024.0,
            avg_shard_bytes as f64 / 1024.0,
            max_shard_bytes as f64 / 1024.0,
            d1_u as f64 / 1024.0,
            d1_s as f64 / 1024.0,
            d8_u as f64 / 1024.0,
            d8_s as f64 / 1024.0,
            d64_u as f64 / 1024.0,
            ver_ms
        );
    }

    ExitCode::SUCCESS
}

// ============================================================================
// Phase 6 — Heavy contracts (`point-heavy`, `tile-index`, `media-manifest`, `media-chunk`)
// ============================================================================

#[derive(Serialize)]
struct PointHeavyParamsMirror {
    layer_id: Hash32,
    point_id: Hash32,
    layer_owner_pk: PubKey,
    is_event: bool,
    min_point_pow_q8: u16,
    min_transcript_pow_q8: u16,
    max_revisions: u32,
    max_transcripts: u32,
}

#[derive(Clone, Default, Serialize)]
struct PointHeavyStateMirror {
    point: Option<PointImmutable>,
    revisions: BTreeMap<Hash32, PointRevision>,
    transcripts: BTreeMap<Hash32, AudioTranscriptRecord>,
}

#[derive(Serialize)]
struct TileIndexParamsMirror {
    layer_id: Hash32,
    h3_cell: H3Cell,
    epoch: u32,
    min_point_pow_q8: u16,
    max_points: u32,
}

#[derive(Clone, Default, Serialize)]
struct TileIndexStateMirror {
    points: BTreeMap<Hash32, TilePointSummary>,
}

#[derive(Serialize)]
struct MediaManifestParamsMirror {
    expected_blob_hash: Hash32,
    min_pow_q8: u16,
}

#[derive(Clone, Default, Serialize)]
struct MediaManifestStateMirror {
    manifest: Option<MediaManifestRecord>,
}

#[derive(Serialize)]
struct MediaChunkParamsMirror {
    expected_hash: Hash32,
    kind: MediaChunkKind,
}

struct ByteSliceSer<'a>(&'a [u8]);
impl Serialize for ByteSliceSer<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(self.0)
    }
}

#[derive(Clone, Default)]
struct MediaChunkStateMirror {
    data: Option<Vec<u8>>,
}

impl Serialize for MediaChunkStateMirror {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut st = serializer.serialize_struct("MediaChunkState", 1)?;
        match &self.data {
            None => st.serialize_field("data", &Option::<ByteSliceSer<'_>>::None)?,
            Some(b) => st.serialize_field("data", &Some(ByteSliceSer(b)))?,
        }
        st.end()
    }
}

fn cmd_gen_phase6_corpora(out_dir: &str) -> ExitCode {
    let root = Path::new(out_dir);
    let owner = [0x11u8; 32];
    let author = [0x22u8; 32];
    let comod = [0x33u8; 32];
    let lid = Hash32([0x5a; 32]);
    let audio_hash = Hash32([0xaa; 32]);
    let cover_bytes = vec![0x7fu8; 16_384]; // 16 KiB CoverFrame <= 64 KiB
    let cover_hash = Hash32(*blake3::hash(&cover_bytes).as_bytes());

    // Build real PQ EXIF envelope (`ML-KEM-768 + X25519 + XChaCha20-Poly1305`)
    let pq_bundle = pq_derive_public_bundle(&owner);
    let full_exif = FullExifMetadata {
        capture_ts_utc: Some(1_800_050_123),
        exact_coord: Some(Coord {
            lat_e7: 419_027_835,
            lon_e7: 124_963_655,
        }),
        orientation: 1,
        camera_make: Some("Fairphone".into()),
        camera_model: Some("FP5".into()),
        software: Some("OpenCamera".into()),
    };
    let pub_exif = sanitize_exif(&full_exif, Some(0x861e804fffffff));
    let chunk_hashes = vec![Hash32([0x01; 32]), Hash32([0x02; 32])];
    let chunk_sizes = vec![524_288u32, 180_000u32];
    let video_blob_hash = compute_manifest_blob_hash(&chunk_hashes);
    let pq_env = pq_seal_exif(
        &pq_bundle,
        video_blob_hash,
        &cbor_encode_canonical(&full_exif).unwrap(),
        &[0x88; 32],
    )
    .unwrap();

    // ---- 1. point-heavy ----
    let ph_dir = root.join("point-heavy");
    fs::create_dir_all(&ph_dir).unwrap();

    let geom = Geometry::Point(Coord {
        lat_e7: 419_027_835,
        lon_e7: 124_963_655,
    });
    let body = PointBody {
        secondary_tags: vec!["event".into(), "verified".into()],
        body_text: "Heavy event point with 45s video cover + PQ EXIF + audio note".into(),
        media: vec![
            MediaRef {
                blob_hash: video_blob_hash,
                original_hash: Hash32([0x99; 32]),
                mime_id: 20,
                size_bytes: chunk_sizes.iter().sum(),
                kind: MediaKind::Video,
                cover_hash: Some(cover_hash),
                exif_public: Some(pub_exif),
                exif_encrypted_hash: Some(pq_env.envelope_hash()),
                c2pa_sidecar_hash: Some(Hash32([0xee; 32])),
                perceptual_hash: None,
                duration_ms: Some(45_000),
                claimed_first_appearance: true,
            },
            MediaRef {
                blob_hash: audio_hash,
                original_hash: audio_hash,
                mime_id: 10,
                size_bytes: 210_000,
                kind: MediaKind::Audio,
                cover_hash: None,
                exif_public: None,
                exif_encrypted_hash: None,
                c2pa_sidecar_hash: None,
                perceptual_hash: None,
                duration_ms: Some(18_000),
                claimed_first_appearance: true,
            },
        ],
        entity_refs: Vec::new(),
    };
    let mut header = PointHeader {
        layer_id: lid,
        author_pk: public_key_from_seed(&author),
        created_ts: 1_800_000_000,
        dag_parents: Vec::new(),
        vocab_id: Hash32([0x10; 32]),
        vocab_code: 1,
        provenance: ProvenanceTier::DirectObservation,
        initial_state_code: 0,
        geom_hash: geom.canonical_hash(),
        body_hash: body.canonical_hash(),
        pow: PowProof::default(),
        sig_algo: SIG_ALGO_ED25519,
        author_sig: Sig64::ZERO,
    };
    header.pow = solve_pow(&header.pow_challenge(), 6 * 256, 0, 100_000).unwrap();
    header.author_sig = sign_ed25519(&author, &header.signing_bytes()).1;
    let pt = PointImmutable { header, geom, body };
    let pid = pt.header.header_hash();

    let ph_params = PointHeavyParamsMirror {
        layer_id: lid,
        point_id: pid,
        layer_owner_pk: public_key_from_seed(&owner),
        is_event: true,
        min_point_pow_q8: 6 * 256,
        min_transcript_pow_q8: 4 * 256,
        max_revisions: 16,
        max_transcripts: 8,
    };
    fs::write(ph_dir.join("params.bin"), cbor_encode_canonical(&ph_params).unwrap()).unwrap();

    let mut cert = CoModCert {
        layer_id: lid,
        granted_by: public_key_from_seed(&owner),
        co_mod_pk: public_key_from_seed(&comod),
        epoch_seq: 1,
        declared_day: 20_800,
        sig_algo: SIG_ALGO_ED25519,
        sig: Sig64::ZERO,
    };
    cert.sig = sign_ed25519(&owner, &cert.signing_bytes()).1;

    let mut rev = PointRevision {
        layer_id: lid,
        target_point_id: pid,
        revision_seq: 1,
        author_pk: public_key_from_seed(&comod),
        co_mod_cert: Some(cert),
        created_ts: 1_800_001_000,
        vocab_id: Hash32([0x10; 32]),
        new_state_code: 2,
        new_geom: None,
        new_body: None,
        pow: PowProof::default(),
        sig_algo: SIG_ALGO_ED25519,
        author_sig: Sig64::ZERO,
    };
    rev.pow = solve_pow(&rev.pow_challenge(), 6 * 256, 0, 100_000).unwrap();
    rev.author_sig = sign_ed25519(&comod, &rev.signing_bytes()).1;

    let mut tr = AudioTranscriptRecord {
        layer_id: lid,
        point_id: pid,
        audio_blob_hash: audio_hash,
        lang: LangCode(*b"it"),
        source: TranscriptSource::OnDeviceModel,
        model_manifest_hash: Some(Hash32([0x77; 32])),
        text: "Trascrizione locale on-device da ModelChunk".into(),
        declared_day: 20_800,
        author_pk: public_key_from_seed(&author),
        pow: PowProof::default(),
        sig_algo: SIG_ALGO_ED25519,
        sig: Sig64::ZERO,
    };
    tr.pow = solve_pow(&tr.pow_challenge(), 4 * 256, 0, 100_000).unwrap();
    tr.sig = sign_ed25519(&author, &tr.signing_bytes()).1;

    let ph0 = PointHeavyStateMirror::default();
    let mut ph1 = ph0.clone();
    ph1.point = Some(pt.clone());
    let mut ph2 = ph1.clone();
    ph2.revisions.insert(rev.revision_id(), rev.clone());
    let mut ph3 = ph1.clone();
    ph3.transcripts.insert(tr.transcript_id(), tr.clone());
    let mut ph_all = ph2.clone();
    ph_all.transcripts.insert(tr.transcript_id(), tr.clone());

    for (name, st) in [
        ("s0.bin", &ph0),
        ("s1.bin", &ph1),
        ("s2.bin", &ph2),
        ("s3.bin", &ph3),
        ("s_all.bin", &ph_all),
    ] {
        fs::write(ph_dir.join(name), cbor_encode_canonical(st).unwrap()).unwrap();
    }

    // ---- 2. tile-index (max_points=2 for saturation + associativity) ----
    let ti_dir = root.join("tile-index");
    fs::create_dir_all(&ti_dir).unwrap();
    let ti_params = TileIndexParamsMirror {
        layer_id: lid,
        h3_cell: 0x861e804fffffff,
        epoch: 0,
        min_point_pow_q8: 6 * 256,
        max_points: 2,
    };
    fs::write(ti_dir.join("params.bin"), cbor_encode_canonical(&ti_params).unwrap()).unwrap();

    let mk_tile = |seed: &[u8; 32], ts: u64, has_video: bool| -> TilePointSummary {
        let p = make_p4_point(lid, seed, ts, "tile", false);
        let mut s = TilePointSummary {
            header: p.header,
            centroid: Coord {
                lat_e7: 419_027_835,
                lon_e7: 124_963_655,
            },
            geom_bit: 1,
            media_count: 1,
            has_video,
            cover_hash: if has_video { Some(cover_hash) } else { None },
            sig_algo: SIG_ALGO_ED25519,
            index_sig: Sig64::ZERO,
        };
        s.index_sig = sign_ed25519(seed, &s.signing_bytes()).1;
        s
    };
    let ts1 = mk_tile(&owner, 1_800_000_001, true);
    let ts2 = mk_tile(&author, 1_800_000_002, false);
    let ts3 = mk_tile(&comod, 1_800_000_003, false);

    let ti0 = TileIndexStateMirror::default();
    let mut ti1 = ti0.clone();
    ti1.points.insert(ts1.point_id(), ts1.clone());
    let mut ti2 = ti0.clone();
    ti2.points.insert(ts2.point_id(), ts2.clone());
    let mut ti3 = ti0.clone();
    ti3.points.insert(ts3.point_id(), ts3.clone());
    let mut ti12 = ti1.clone();
    ti12.points.insert(ts2.point_id(), ts2.clone());

    for (name, st) in [
        ("s0.bin", &ti0),
        ("s1.bin", &ti1),
        ("s2.bin", &ti2),
        ("s3.bin", &ti3),
        ("s12.bin", &ti12),
    ] {
        fs::write(ti_dir.join(name), cbor_encode_canonical(st).unwrap()).unwrap();
    }

    // ---- 3. media-manifest (with real ML-KEM-768+X25519+XChaCha20 PqExifEnvelope) ----
    let mm_dir = root.join("media-manifest");
    fs::create_dir_all(&mm_dir).unwrap();
    let mm_params = MediaManifestParamsMirror {
        expected_blob_hash: video_blob_hash,
        min_pow_q8: 4 * 256,
    };
    fs::write(mm_dir.join("params.bin"), cbor_encode_canonical(&mm_params).unwrap()).unwrap();

    let mk_mm = |seed: &[u8; 32]| -> MediaManifestRecord {
        let mut m = MediaManifestRecord {
            blob_hash: video_blob_hash,
            original_hash: Hash32([0x99; 32]),
            kind: MediaKind::Video,
            mime_id: 20,
            total_size_bytes: chunk_sizes.iter().sum(),
            chunk_hashes: chunk_hashes.clone(),
            chunk_sizes: chunk_sizes.clone(),
            cover_hash: Some(cover_hash),
            exif_public: Some(pub_exif),
            exif_encrypted: Some(pq_env.clone()),
            c2pa_sidecar_hash: Some(Hash32([0xee; 32])),
            duration_ms: Some(45_000),
            uploader_pk: public_key_from_seed(seed),
            pow: PowProof::default(),
            sig_algo: SIG_ALGO_ED25519,
            sig: Sig64::ZERO,
        };
        m.pow = solve_pow(&m.pow_challenge(), 4 * 256, 0, 100_000).unwrap();
        m.sig = sign_ed25519(seed, &m.signing_bytes()).1;
        m
    };
    let mm_rec_a = mk_mm(&author);
    let mm_rec_b = mk_mm(&owner);

    let mm0 = MediaManifestStateMirror::default();
    let mm1 = MediaManifestStateMirror { manifest: Some(mm_rec_a.clone()) };
    let mm2 = MediaManifestStateMirror { manifest: Some(mm_rec_b.clone()) };

    for (name, st) in [("s0.bin", &mm0), ("s1.bin", &mm1), ("s2.bin", &mm2)] {
        fs::write(mm_dir.join(name), cbor_encode_canonical(st).unwrap()).unwrap();
    }

    // ---- 4. media-chunk (CoverFrame <= 64 KiB) ----
    let mc_dir = root.join("media-chunk");
    fs::create_dir_all(&mc_dir).unwrap();
    let mc_params = MediaChunkParamsMirror {
        expected_hash: cover_hash,
        kind: MediaChunkKind::CoverFrame,
    };
    fs::write(mc_dir.join("params.bin"), cbor_encode_canonical(&mc_params).unwrap()).unwrap();

    let mc0 = MediaChunkStateMirror { data: None };
    let mc1 = MediaChunkStateMirror { data: Some(cover_bytes) };
    for (name, st) in [("s0.bin", &mc0), ("s1.bin", &mc1)] {
        fs::write(mc_dir.join(name), cbor_encode_canonical(st).unwrap()).unwrap();
    }

    println!("Generated Phase 6 corpora in {}", root.display());
    println!(
        "CBOR_P6 point_heavy_full={} tile_point_summary={} media_manifest_with_pq_exif={} pq_exif_envelope={} audio_transcript={}",
        cbor_encode_canonical(&ph_all).unwrap().len(),
        cbor_encode_canonical(&ts1).unwrap().len(),
        cbor_encode_canonical(&mm_rec_a).unwrap().len(),
        cbor_encode_canonical(&pq_env).unwrap().len(),
        cbor_encode_canonical(&tr).unwrap().len(),
    );
    ExitCode::SUCCESS
}

fn cmd_gen_zero_creator_corpora(out_dir: &str) -> ExitCode {
    use geolattice_common::fora_gov::{
        BtcBlockAnchor, MediaRetirement, OverlayAction, OverlayActionKind, OverlayCoModCert,
        PowSignalBallot,
        PowSignalDirection, PowSignalParams, PowSignalScope, PresidioEpochAdvance, PresidioPolicy,
        RaidPowEpoch, RedactionRule, SafetyModDelegation, VitalityKind, VitalityPing,
        MIN_SIGNAL_POW_BITS,
    };
    use geolattice_common::pow::POW_ALGO_BLAKE3;

    fn write_cbor<T: Serialize>(path: &Path, val: &T) {
        if let Some(p) = path.parent() {
            fs::create_dir_all(p).unwrap();
        }
        fs::write(path, cbor_encode_canonical(val).unwrap()).unwrap();
    }

    let root = Path::new(out_dir);
    let owner_seed = [0x11; 32];
    let owner_pk = public_key_from_seed(&owner_seed);
    let mod1_seed = [0x22; 32];
    let mod1_pk = public_key_from_seed(&mod1_seed);
    let mod2_seed = [0x33; 32];
    let mod2_pk = public_key_from_seed(&mod2_seed);
    let layer_id = Hash32([0x5a; 32]);

    // 1. pow-signal corpus
    let ps_dir = root.join("pow-signal");
    let ps_params = PowSignalParams {
        scope: PowSignalScope::LdiLayer,
        epoch_72h: 7001,
        salt: *b"geolattice-sig01",
    };
    #[derive(Clone, Default, Serialize)]
    struct TargetBallotsM {
        deboost: BTreeMap<Hash32, PowSignalBallot>,
        defend: BTreeMap<Hash32, PowSignalBallot>,
    }
    #[derive(Clone, Default, Serialize)]
    struct PowSignalStateM {
        targets: BTreeMap<Hash32, TargetBallotsM>,
    }
    let mine_sig = |salt: u64, dir: PowSignalDirection, bits: u8, btc_anchor: Option<BtcBlockAnchor>| -> PowSignalBallot {
        let mut b = PowSignalBallot {
            target_id: layer_id,
            direction: dir,
            ballot_salt: salt,
            pow: PowProof { algo: POW_ALGO_BLAKE3, nonce: 0 },
            btc_anchor,
        };
        b.pow = solve_pow(&b.challenge(&ps_params), (bits as u16) * 256, 0, 5_000_000).unwrap();
        b
    };
    let ps0 = PowSignalStateM::default();
    let mut ps1 = ps0.clone();
    let b1 = mine_sig(1, PowSignalDirection::Deboost, MIN_SIGNAL_POW_BITS, None);
    ps1.targets.entry(layer_id).or_default().deboost.insert(b1.ballot_id(&ps_params), b1);
    let mut ps2 = ps0.clone();
    let b2 = mine_sig(
        2,
        PowSignalDirection::Defend,
        MIN_SIGNAL_POW_BITS,
        Some(BtcBlockAnchor { height: 912_345, hash_prefix: [0x00, 0x00, 0xaa, 0xbb, 0x11, 0x22, 0x33, 0x44] }),
    );
    ps2.targets.entry(layer_id).or_default().defend.insert(b2.ballot_id(&ps_params), b2);
    let mut ps12 = ps1.clone();
    for (k, v) in ps2.targets[&layer_id].defend.clone() {
        ps12.targets.entry(layer_id).or_default().defend.insert(k, v);
    }
    write_cbor(&ps_dir.join("params.bin"), &ps_params);
    write_cbor(&ps_dir.join("s0.bin"), &ps0);
    write_cbor(&ps_dir.join("s1.bin"), &ps1);
    write_cbor(&ps_dir.join("s2.bin"), &ps2);
    write_cbor(&ps_dir.join("s12.bin"), &ps12);

    // 2. media-chunk v0.2 corpus (Empty -> Live -> Retired tombstone dominating Live!)
    let mc_dir = root.join("media-chunk");
    let raw_bytes = vec![0xab; 1024];
    let chunk_hash = Hash32(*blake3::hash(&raw_bytes).as_bytes());
    #[derive(Serialize)]
    struct BindingM {
        layer_id: Hash32,
        layer_owner_pk: PubKey,
        safety_mod_quorum: u8,
    }
    #[derive(Serialize)]
    struct MediaChunkParamsV2M {
        expected_hash: Hash32,
        kind: geolattice_common::media::MediaChunkKind,
        retirement_authority: Option<BindingM>,
    }
    struct MediaChunkStateV2M {
        data: Option<Vec<u8>>,
        retired: Option<MediaRetirement>,
    }
    impl Serialize for MediaChunkStateV2M {
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            use serde::ser::SerializeStruct;
            let count = if self.retired.is_some() { 2 } else { 1 };
            let mut st = s.serialize_struct("MediaChunkState", count)?;
            match &self.data {
                None => st.serialize_field("data", &None::<()>) ?,
                Some(b) => st.serialize_field("data", &Some(ByteSliceSer(b)))?,
            }
            if let Some(r) = &self.retired {
                st.serialize_field("retired", r)?;
            }
            st.end()
        }
    }
    let mc_params = MediaChunkParamsV2M {
        expected_hash: chunk_hash,
        kind: geolattice_common::media::MediaChunkKind::CoverFrame,
        retirement_authority: Some(BindingM {
            layer_id,
            layer_owner_pk: owner_pk,
            safety_mod_quorum: 1,
        }),
    };
    let del1 = SafetyModDelegation::sign(layer_id, owner_pk, mod1_pk, 1, &owner_seed);
    let ret_mod = MediaRetirement::sign_as_safety_mods(
        layer_id,
        chunk_hash,
        "safety mod removal".into(),
        vec![del1.clone()],
        &[(mod1_pk, mod1_seed)],
    );
    let ret_owner = MediaRetirement::sign_as_owner(
        layer_id,
        chunk_hash,
        "owner removal".into(),
        owner_pk,
        &owner_seed,
    );
    let ret_win = if ret_mod.retirement_id() < ret_owner.retirement_id() {
        ret_mod.clone()
    } else {
        ret_owner.clone()
    };
    write_cbor(&mc_dir.join("params.bin"), &mc_params);
    write_cbor(&mc_dir.join("s_empty.bin"), &MediaChunkStateV2M { data: None, retired: None });
    write_cbor(&mc_dir.join("s_live.bin"), &MediaChunkStateV2M { data: Some(raw_bytes), retired: None });
    write_cbor(&mc_dir.join("s_ret_mod.bin"), &MediaChunkStateV2M { data: None, retired: Some(ret_mod) });
    write_cbor(&mc_dir.join("s_ret_owner.bin"), &MediaChunkStateV2M { data: None, retired: Some(ret_owner) });
    write_cbor(&mc_dir.join("s_ret_win.bin"), &MediaChunkStateV2M { data: None, retired: Some(ret_win) });

    // 3. layer v0.2 corpus (SafetyMod + PresidioPolicy + PresidioAdvance + RaidPowEpoch)
    let ly_dir = root.join("layer");
    let genesis = make_p5_genesis(&owner_seed, LdiTier::Global, 0, 1, None, 3_072);
    let lid = genesis.layer_id();
    let ly_params = LayerParamsMirror {
        genesis: genesis.clone(),
        min_creation_pow_q8: 3_072,
        point_ratchet_ceiling_q8: 5_120,
        q_succession_min: 16,
    };
    #[derive(Clone, Default, Serialize)]
    struct LayerStateV2M {
        canaries: BTreeMap<PubKey, SignedOwnerCanary>,
        co_mod_certs: BTreeMap<Hash32, CoModCert>,
        co_mod_revocations: BTreeMap<Hash32, CoModRevocation>,
        pow_ratchets: BTreeMap<u32, PowRatchetUpdate>,
        successions: BTreeMap<Hash32, SuccessionSnapshot>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        safety_mod_delegations: BTreeMap<Hash32, SafetyModDelegation>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        safety_mod_revocations: BTreeMap<Hash32, geolattice_common::fora_gov::SafetyModRevocation>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        presidio_policy: Option<PresidioPolicy>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        presidio_advance: Option<PresidioEpochAdvance>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        raid_pow_epoch: Option<RaidPowEpoch>,
    }
    let l0 = LayerStateV2M::default();
    let mut l1 = l0.clone();
    let ldel = SafetyModDelegation::sign(lid, owner_pk, mod1_pk, 1, &owner_seed);
    l1.safety_mod_delegations.insert(ldel.delegation_id(), ldel.clone());
    l1.presidio_policy = Some(PresidioPolicy::sign(lid, 1, 10, 25, 1, owner_pk, &owner_seed));
    let mut l2 = l0.clone();
    l2.presidio_advance = Some(PresidioEpochAdvance::sign(lid, 1, mod1_pk, Some(ldel.clone()), &mod1_seed));
    let mut gf = BTreeSet::new();
    gf.insert([0x01; 8]);
    l2.raid_pow_epoch = Some(RaidPowEpoch::sign(lid, 1, [0x77; 16], 4_096, gf, owner_pk, &owner_seed));
    let mut l12 = l1.clone();
    l12.presidio_advance = l2.presidio_advance.clone();
    l12.raid_pow_epoch = l2.raid_pow_epoch.clone();
    write_cbor(&ly_dir.join("params.bin"), &ly_params);
    write_cbor(&ly_dir.join("s0.bin"), &l0);
    write_cbor(&ly_dir.join("s1.bin"), &l1);
    write_cbor(&ly_dir.join("s2.bin"), &l2);
    write_cbor(&ly_dir.join("s12.bin"), &l12);

    // 4. mod-filter v0.2 corpus (OverlayCoModCert + RedactPoint + ModNote)
    let mf_dir = root.join("mod-filter");
    let mf_params = ModFilterParamsMirror {
        layer_id,
        authority_pk: owner_pk,
        max_events: 64,
    };
    #[derive(Clone, Default, Serialize)]
    struct ModFilterStateV2M {
        events: BTreeMap<u64, ModFilterEvent>,
        permanent_illegal: BTreeMap<Hash32, ModFilterEvent>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        co_mods: BTreeMap<PubKey, OverlayCoModCert>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        overlay_actions: BTreeMap<Hash32, OverlayAction>,
    }
    let mf0 = ModFilterStateV2M::default();
    let cm_cert = OverlayCoModCert::sign(layer_id, owner_pk, mod2_pk, 1, &owner_seed);
    let act1 = OverlayAction::sign(
        layer_id,
        Hash32([0xaa; 32]),
        OverlayActionKind::RedactPoint(RedactionRule {
            spans: vec![(0, 5)],
            phrases: vec!["555-0199".into()],
            content_hash: None,
        }),
        1_700_001_000,
        owner_pk,
        &owner_seed,
    );
    let act2 = OverlayAction::sign(
        layer_id,
        Hash32([0xbb; 32]),
        OverlayActionKind::ModNote("Verified against municipal survey".into()),
        1_700_002_000,
        mod2_pk,
        &mod2_seed,
    );
    let mut mf1 = mf0.clone();
    mf1.overlay_actions.insert(act1.action_id(), act1.clone());
    let mut mf2 = mf0.clone();
    mf2.co_mods.insert(mod2_pk, cm_cert.clone());
    mf2.overlay_actions.insert(act2.action_id(), act2.clone());
    let mut mf12 = mf1.clone();
    mf12.co_mods.insert(mod2_pk, cm_cert);
    mf12.overlay_actions.insert(act2.action_id(), act2);
    write_cbor(&mf_dir.join("params.bin"), &mf_params);
    write_cbor(&mf_dir.join("s0.bin"), &mf0);
    write_cbor(&mf_dir.join("s1.bin"), &mf1);
    write_cbor(&mf_dir.join("s2.bin"), &mf2);
    write_cbor(&mf_dir.join("s12.bin"), &mf12);

    // 5. ldi-announce v0.2 corpus (AnnounceRecord + Evergreen VitalityPings)
    let ld_dir = root.join("ldi-announce");
    let ld_params = LdiAnnounceParamsMirror {
        tier: LdiTier::Global,
        cell: 0,
        epoch: 0,
        shard_id: 0,
        shard_count: 1,
        min_announce_pow_q8: 3_072,
        min_update_pow_q8: 3_072,
        min_counter_claim_pow_q8: 3_072,
        q_succession_min: 16,
        q_fork_min: 16,
        max_entries: 64,
        max_counter_claims: 64,
    };
    #[derive(Clone, Default, Serialize)]
    struct LdiAnnounceStateV2M {
        entries: BTreeMap<Hash32, AnnounceRecord>,
        counter_claims: BTreeMap<(Hash32, PubKey), CounterClaim>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        vitality_pings: BTreeMap<(u32, Hash32, [u8; 16]), VitalityPing>,
    }
    let rec = make_p5_announce(
        &owner_seed,
        &genesis,
        LdiTier::Global,
        0,
        1,
        AnnounceStatus::Active,
        None,
        3_072,
    );
    let mut vp1 = VitalityPing {
        layer_id: lid,
        epoch_72h: 7001,
        kind: VitalityKind::FavoritePing,
        author_tag: [0x1a; 16],
        pow: PowProof { algo: POW_ALGO_BLAKE3, nonce: 0 },
    };
    vp1.pow = solve_pow(&vp1.pow_challenge(), vp1.kind.min_pow_q8(), 0, 5_000_000).unwrap();
    let mut vp2 = VitalityPing {
        layer_id: lid,
        epoch_72h: 7001,
        kind: VitalityKind::PointStillValid,
        author_tag: [0x2b; 16],
        pow: PowProof { algo: POW_ALGO_BLAKE3, nonce: 0 },
    };
    vp2.pow = solve_pow(&vp2.pow_challenge(), vp2.kind.min_pow_q8(), 0, 5_000_000).unwrap();
    let ld0 = LdiAnnounceStateV2M::default();
    let mut ld1 = ld0.clone();
    ld1.entries.insert(lid, rec.clone());
    ld1.vitality_pings.insert((7001, lid, vp1.author_tag), vp1.clone());
    let mut ld2 = ld0.clone();
    ld2.entries.insert(lid, rec.clone());
    ld2.vitality_pings.insert((7001, lid, vp2.author_tag), vp2.clone());
    let mut ld12 = ld1.clone();
    ld12.vitality_pings.insert((7001, lid, vp2.author_tag), vp2);
    write_cbor(&ld_dir.join("params.bin"), &ld_params);
    write_cbor(&ld_dir.join("s0.bin"), &ld0);
    write_cbor(&ld_dir.join("s1.bin"), &ld1);
    write_cbor(&ld_dir.join("s2.bin"), &ld2);
    write_cbor(&ld_dir.join("s12.bin"), &ld12);

    println!("Generated zero-creator-power v0.2 corpora in {}", root.display());
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() < 3 {
        eprintln!("usage: verify-gate <hash|check-wasm|gen-phase2-corpora|gen-phase4-corpora|gen-phase5-corpora|gen-phase6-corpora|gen-zero-creator-corpora|ldi-hotspot> ...");
        return ExitCode::FAILURE;
    }
    match args[1].as_str() {
        "hash" => cmd_hash(&args[2]),
        "check-wasm" => cmd_check_wasm(&args[2], &args[3..]),
        "gen-smoke-corpus" => cmd_gen_smoke_corpus(&args[2]),
        "gen-phase2-corpora" => cmd_gen_phase2_corpora(&args[2]),
        "gen-phase4-corpora" => cmd_gen_phase4_corpora(&args[2]),
        "gen-phase5-corpora" => cmd_gen_phase5_corpora(&args[2]),
        "gen-phase6-corpora" => cmd_gen_phase6_corpora(&args[2]),
        "gen-zero-creator-corpora" => cmd_gen_zero_creator_corpora(&args[2]),
        "ldi-hotspot" => cmd_ldi_hotspot(&args[2]),
        other => {
            eprintln!("unknown subcommand: {other}");
            ExitCode::FAILURE
        }
    }
}
