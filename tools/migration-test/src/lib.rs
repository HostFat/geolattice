//! Phase 4 — Early real contract migration test (`v0.1 -> v0.2`) using
//! `freenet-migrate = 0.8.0` (`ContractLineageEntry`, `NewestFirst`,
//! `ProbeDriver`, `ProbeStateOps`, `Outcome`) against the real `LayerContract`.

use freenet_migrate::ProbeStateOps;
use geolattice_common::canonical::{cbor_decode_strict, decode_hex};
use geolattice_layer::{LayerParams, LayerState};

/// Exact v0.1 reproducible WASM BLAKE3 code_hash recorded in `migrations/registry.toml`.
pub const LAYER_V01_CODE_HASH_HEX: &str =
    "0a8465dba67a511e2c5ff3f8296bdd2c26b7f585f7e9636713e5a1fbd8edb8fd";

pub struct LayerProbeOps {
    pub params: LayerParams,
}

impl ProbeStateOps for LayerProbeOps {
    type State = LayerState;

    fn decode(&self, bytes: &[u8]) -> Option<Self::State> {
        let decoded: LayerState = cbor_decode_strict(bytes).ok()?;
        // Fail-closed: reject any cryptographically invalid predecessor state!
        if decoded.validate(&self.params) {
            Some(decoded)
        } else {
            None
        }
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

pub fn decode_hash32(hex: &str) -> [u8; 32] {
    let bytes = decode_hex(hex).expect("valid hex");
    bytes.try_into().expect("32 bytes")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};

    use freenet_migrate::{
        contract_id_from_code_hash, ContractLineageEntry, NewestFirst, Outcome, ProbeDriver,
        SelectionPolicy, Step,
    };
    use freenet_stdlib::prelude::{
        ContractCode, ContractInstanceId, ContractInterface, Parameters, RelatedContracts, State,
        ValidateResult,
    };
    use geolattice_common::canonical::{cbor_encode_canonical, Hash32, Sig64};
    use geolattice_common::crypto::{public_key_from_seed, sign_ed25519, SIG_ALGO_ED25519};
    use geolattice_common::pow::{solve_pow, LdiTier, PowProof};
    use geolattice_common::types::{
        CoModCert, LayerGenesis, PointHeader, PowRatchetUpdate, ProvenanceTier, SignedOwnerCanary,
        SuccessionSnapshot, WeightClass, WeightedAck,
    };
    use geolattice_layer::LayerContract;

    const OWNER: [u8; 32] = [0x11; 32];
    const COMOD: [u8; 32] = [0x22; 32];
    const SUCCESSOR_OWNER: [u8; 32] = [0x33; 32];

    fn make_params() -> LayerParams {
        let mut g = LayerGenesis {
            version: 1,
            creator_pk: public_key_from_seed(&OWNER),
            zone_cells: BTreeSet::from([0x821e87fffffffff]),
            area_km2_e2: 10_000,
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
        g.creation_pow = solve_pow(&g.pow_challenge(), 6 * 256, 0, 50_000).unwrap();
        g.creator_sig = sign_ed25519(&OWNER, &g.signing_bytes()).1;
        LayerParams {
            genesis: g,
            min_creation_pow_q8: 6 * 256,
            point_ratchet_ceiling_q8: 12 * 256,
            q_succession_min: 4,
        }
    }

    fn make_header(layer_id: Hash32, seed: &[u8; 32], ts: u64) -> PointHeader {
        let mut h = PointHeader {
            layer_id,
            author_pk: public_key_from_seed(seed),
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
        h.pow = solve_pow(&h.pow_challenge(), 6 * 256, 0, 50_000).unwrap();
        h.author_sig = sign_ed25519(seed, &h.signing_bytes()).1;
        h
    }

    fn make_v01_state(params: &LayerParams) -> LayerState {
        let lid = params.layer_id();
        let mut st = LayerState::empty();

        let mut canary = SignedOwnerCanary {
            layer_id: lid,
            owner_pk: params.genesis.creator_pk,
            seq: 1,
            declared_ts: 1_800_000_000,
            cadence_days: 14,
            status_flags: 1,
            freshness_anchors: [Hash32([0x01; 32]), Hash32([0x02; 32])],
            sig_algo: SIG_ALGO_ED25519,
            sig: Sig64::ZERO,
        };
        canary.sig = sign_ed25519(&OWNER, &canary.signing_bytes()).1;
        st.canaries.insert(canary.owner_pk, canary);

        let mut cert = CoModCert {
            layer_id: lid,
            granted_by: params.genesis.creator_pk,
            co_mod_pk: public_key_from_seed(&COMOD),
            epoch_seq: 1,
            declared_day: 20_800,
            sig_algo: SIG_ALGO_ED25519,
            sig: Sig64::ZERO,
        };
        cert.sig = sign_ed25519(&OWNER, &cert.signing_bytes()).1;
        st.co_mod_certs.insert(cert.cert_id(), cert);

        let mut ratchet = PowRatchetUpdate {
            layer_id: lid,
            owner_pk: params.genesis.creator_pk,
            seq: 1,
            next_epoch: 1,
            new_point_pow_floor_q8: 8 * 256,
            sig_algo: SIG_ALGO_ED25519,
            sig: Sig64::ZERO,
        };
        ratchet.sig = sign_ed25519(&OWNER, &ratchet.signing_bytes()).1;
        st.pow_ratchets.insert(1, ratchet);

        let mut snap = SuccessionSnapshot {
            layer_id: lid,
            depth: 1,
            prev_owner_pk: params.genesis.creator_pk,
            last_canary_seq: 1,
            last_canary_ts: 1_800_000_000,
            new_owner_pk: public_key_from_seed(&SUCCESSOR_OWNER),
            acks: BTreeMap::new(),
        };
        let cid = snap.claim_id();
        let headers: Vec<PointHeader> = (0..7u64)
            .map(|i| make_header(lid, &COMOD, 1_799_000_000 + i * 50_000))
            .collect();
        let mut ack = WeightedAck {
            claim_id: cid,
            layer_id: lid,
            observed_canary_seq: 1,
            acker_pk: public_key_from_seed(&COMOD),
            evidence_headers: headers,
            declared_day: 20_840,
            pow: PowProof::default(),
            sig_algo: SIG_ALGO_ED25519,
            sig: Sig64::ZERO,
        };
        ack.sig = sign_ed25519(&COMOD, &ack.signing_bytes()).1;
        snap.acks.insert(ack.acker_pk, ack);
        st.successions.insert(cid, snap);
        assert!(st.validate(params));
        st
    }

    #[test]
    fn v01_to_v02_carry_forward_preserves_layer_id_and_is_idempotent() {
        let params = make_params();
        let params_cbor = cbor_encode_canonical(&params).unwrap();
        let freenet_params = Parameters::from(params_cbor.clone());

        // Real v0.1 code hash from `migrations/registry.toml` vs simulated re-keyed v0.2 WASM.
        let v01_code_hash = decode_hash32(LAYER_V01_CODE_HASH_HEX);
        let v02_code = ContractCode::from(b"geolattice-layer-v0.2-rekeyed-wasm".to_vec());
        let v01_id = contract_id_from_code_hash(&v01_code_hash, &freenet_params);
        let v02_id = ContractInstanceId::from_params_and_code(&freenet_params, &v02_code);
        assert_ne!(v01_id, v02_id, "WASM re-key MUST rotate ContractInstanceId");

        // Lineage registry lists predecessor v0.1 only.
        let lineage = [ContractLineageEntry {
            generation: 1,
            code_hash: v01_code_hash,
            note: "Phase 4 v0.1 baseline",
        }];
        let candidates = NewestFirst::from_lineage(&freenet_params, &lineage);
        assert_eq!(candidates.len(), 1);

        // Build v0.1 network state and a v0.2 device-local write (canary seq=2).
        let v01_state = make_v01_state(&params);
        let v01_bytes = cbor_encode_canonical(&v01_state).unwrap();

        let mut local_v02 = LayerState::empty();
        let mut canary2 = SignedOwnerCanary {
            layer_id: params.layer_id(),
            owner_pk: params.genesis.creator_pk,
            seq: 2,
            declared_ts: 1_801_000_000,
            cadence_days: 14,
            status_flags: 1,
            freshness_anchors: [Hash32([0x03; 32]), Hash32([0x04; 32])],
            sig_algo: SIG_ALGO_ED25519,
            sig: Sig64::ZERO,
        };
        canary2.sig = sign_ed25519(&OWNER, &canary2.signing_bytes()).1;
        local_v02.canaries.insert(canary2.owner_pk, canary2);

        // Run real `freenet_migrate::ProbeDriver` (run #1).
        let mut driver = ProbeDriver::new(
            LayerProbeOps { params: params.clone() },
            local_v02.clone(),
            candidates.clone(),
            SelectionPolicy::NewestFirstWins,
        );
        assert_eq!(driver.next_action(), Step::Get(v01_id));
        driver.on_response(v01_id, &v01_bytes);
        assert_eq!(driver.next_action(), Step::Done);

        let merged_1 = match driver.take_outcome() {
            Some(Outcome::Recovered { merged, source, .. }) => {
                assert_eq!(source, v01_id);
                merged
            }
            other => panic!("expected Some(Recovered), got {other:?}"),
        };

        // Migrated state MUST pass the real LayerContract::validate_state under v0.2!
        let merged_bytes = cbor_encode_canonical(&merged_1).unwrap();
        let verdict = LayerContract::validate_state(
            Parameters::from(params_cbor.clone()),
            State::from(merged_bytes.clone()),
            RelatedContracts::default(),
        )
        .unwrap();
        assert_eq!(verdict, ValidateResult::Valid);
        // Verify v0.1 data + v0.2 local write both survived and `layer_id` is unchanged.
        assert_eq!(merged_1.canaries[&params.genesis.creator_pk].seq, 2);
        assert_eq!(merged_1.co_mod_certs.len(), 1);
        assert_eq!(merged_1.pow_ratchets.len(), 1);
        assert_eq!(merged_1.successions.len(), 1);
        assert_eq!(
            merged_1.canonical_active_owner(&params),
            public_key_from_seed(&SUCCESSOR_OWNER)
        );

        // Interrupted-migration re-run (run #2 with already-merged local state) MUST be byte-identical!
        let mut driver2 = ProbeDriver::new(
            LayerProbeOps { params },
            merged_1.clone(),
            candidates,
            SelectionPolicy::NewestFirstWins,
        );
        assert_eq!(driver2.next_action(), Step::Get(v01_id));
        driver2.on_response(v01_id, &v01_bytes);
        assert_eq!(driver2.next_action(), Step::Done);
        let merged_2 = match driver2.take_outcome() {
            Some(Outcome::Recovered { merged, .. }) => merged,
            other => panic!("expected Some(Recovered) on idempotent retry, got {other:?}"),
        };
        assert_eq!(cbor_encode_canonical(&merged_2).unwrap(), merged_bytes);
    }

    #[test]
    fn tampered_v01_state_is_rejected_fail_closed() {
        let params = make_params();
        let freenet_params = Parameters::from(cbor_encode_canonical(&params).unwrap());
        let v01_code_hash = decode_hash32(LAYER_V01_CODE_HASH_HEX);
        let v01_id = contract_id_from_code_hash(&v01_code_hash, &freenet_params);
        let lineage = [ContractLineageEntry {
            generation: 1,
            code_hash: v01_code_hash,
            note: "v0.1",
        }];
        let candidates = NewestFirst::from_lineage(&freenet_params, &lineage);

        // Tamper with a signature inside v0.1 state -> decode() MUST return None (fail-closed).
        let mut tampered = make_v01_state(&params);
        tampered
            .canaries
            .get_mut(&params.genesis.creator_pk)
            .unwrap()
            .seq = 999;
        let tampered_bytes = cbor_encode_canonical(&tampered).unwrap();

        let mut driver = ProbeDriver::new(
            LayerProbeOps { params },
            LayerState::empty(),
            candidates,
            SelectionPolicy::NewestFirstWins,
        );
        assert_eq!(driver.next_action(), Step::Get(v01_id));
        driver.on_response(v01_id, &tampered_bytes);
        assert_eq!(driver.next_action(), Step::Done);

        match driver.take_outcome() {
            Some(Outcome::SeedLocal { local }) => assert_eq!(local, LayerState::empty()),
            other => panic!("tampered predecessor must NOT be adopted, got {other:?}"),
        }
    }

    #[test]
    fn timeout_on_newer_generation_halts_with_indeterminate_anti_rollback() {
        let params = make_params();
        let freenet_params = Parameters::from(cbor_encode_canonical(&params).unwrap());
        let v01_hash = decode_hash32(LAYER_V01_CODE_HASH_HEX);
        let v02_hash = *blake3::hash(b"geolattice-layer-v0.2-wasm").as_bytes();
        let v02_id = contract_id_from_code_hash(&v02_hash, &freenet_params);

        // Two predecessors (gen 1 = v0.1, gen 2 = v0.2); migrating to v0.3.
        let lineage = [
            ContractLineageEntry {
                generation: 1,
                code_hash: v01_hash,
                note: "v0.1",
            },
            ContractLineageEntry {
                generation: 2,
                code_hash: v02_hash,
                note: "v0.2",
            },
        ];
        let candidates = NewestFirst::from_lineage(&freenet_params, &lineage);

        let mut driver = ProbeDriver::new(
            LayerProbeOps { params },
            LayerState::empty(),
            candidates,
            SelectionPolicy::NewestFirstWins,
        );
        // Driver MUST probe v0.2 (gen 2) first, NEVER v0.1 first!
        assert_eq!(driver.next_action(), Step::Get(v02_id));
        // Simulate timeout / network drop on v0.2:
        driver.on_unknown(v02_id);
        // Anti-rollback: MUST stop with Outcome::Indeterminate, never silently adopt v0.1!
        assert_eq!(driver.next_action(), Step::Done);
        match driver.take_outcome() {
            Some(Outcome::Indeterminate { unresolved, .. }) => {
                assert!(unresolved.contains(&v02_id))
            }
            other => panic!("expected Some(Indeterminate) anti-rollback halt, got {other:?}"),
        }
    }
}
