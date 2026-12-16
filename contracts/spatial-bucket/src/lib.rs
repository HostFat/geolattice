//! `SpatialBucketContract(layer_id, h3_cell, epoch, floor)` — `Light` layer
//! inline point + revision CRDT bucket.
//!
//! Merge law compliance:
//! - `points` merges by key union and enforces `keep_first_n(max_points)` by
//!   canonical `Hash32` (`point_id`). Because `keep_first_n` on a totally ordered
//!   set is a join-semilattice, `(A ∪ B) ∪ C == A ∪ (B ∪ C)` holds even under
//!   saturation.
//! - `revisions` merges by key union, drops any revision whose target point was
//!   pruned by `keep_first_n(points)`, and applies `keep_first_n(max_revisions)`.
//!   Since `keep_N(P_A ∪ P_B) ⊇ keep_N(P_A ∪ P_B ∪ P_C) ∩ (P_A ∪ P_B)`, no
//!   revision whose target survives the final merge is ever pruned early.

use std::collections::{BTreeMap, BTreeSet};

use freenet_stdlib::prelude::*;
use geolattice_common::canonical::{cbor_decode_strict, cbor_encode_canonical, Hash32, PubKey};
use geolattice_common::summary::BucketSummary;
use geolattice_common::types::{
    H3Cell, PointImmutable, PointRevision, BUCKET_HARD_CAP_BYTES, COMPACTION_INITIAL_MAX_BYTES,
    MAX_LIGHT_POINT_BYTES, MAX_LIGHT_REVISION_BYTES,
};
use serde::{Deserialize, Serialize};

/// Default worst-case cap: `360 * 4 KB + 180 * 2 KB = 1.80 MB` hard cap.
pub const DEFAULT_MAX_BUCKET_POINTS: u32 = 360;
pub const DEFAULT_MAX_BUCKET_REVISIONS: u32 = 180;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SpatialBucketParams {
    pub layer_id: Hash32,
    pub h3_cell: H3Cell,
    pub epoch: u32,
    pub floor_q8: u16,
    pub min_created_ts: u64,
    /// Immutable witness of authorized layer owners for offline `CoModCert`
    /// verification inside `validate_state` (revocations filtered client-side).
    pub owner_set_snapshot: BTreeSet<PubKey>,
    pub max_points: u32,
    pub max_revisions: u32,
}

impl SpatialBucketParams {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ContractError> {
        let params: Self = cbor_decode_strict(bytes).map_err(|_| ContractError::InvalidState)?;
        if params.owner_set_snapshot.is_empty()
            || params.max_points == 0
            || params.max_points > 1_024
            || params.max_revisions > 1_024
        {
            return Err(ContractError::InvalidState);
        }
        Ok(params)
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct SpatialBucketState {
    pub points: BTreeMap<Hash32, PointImmutable>,
    pub revisions: BTreeMap<Hash32, PointRevision>,
}

fn keep_first_n<K: Ord + Clone, V>(map: &mut BTreeMap<K, V>, max_len: usize) {
    while map.len() > max_len {
        if let Some(last_key) = map.keys().next_back().cloned() {
            map.remove(&last_key);
        }
    }
}

impl SpatialBucketState {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn encoded_len(&self) -> usize {
        cbor_encode_canonical(self).map(|b| b.len()).unwrap_or(usize::MAX)
    }

    pub fn needs_compaction_or_overflow(&self) -> bool {
        self.encoded_len() as u32 >= COMPACTION_INITIAL_MAX_BYTES
    }

    pub fn is_hard_saturated(&self, params: &SpatialBucketParams) -> bool {
        self.points.len() >= params.max_points as usize
            || self.revisions.len() >= params.max_revisions as usize
            || self.encoded_len() as u32 >= BUCKET_HARD_CAP_BYTES
    }

    pub fn validate(&self, params: &SpatialBucketParams) -> bool {
        if self.points.len() > params.max_points as usize
            || self.revisions.len() > params.max_revisions as usize
        {
            return false;
        }

        for (pid, pt) in &self.points {
            if &pt.header.header_hash() != pid
                || pt.header.layer_id != params.layer_id
                || pt.header.created_ts < params.min_created_ts
            {
                return false;
            }
            let Ok(pt_bytes) = cbor_encode_canonical(pt) else {
                return false;
            };
            if pt_bytes.len() > MAX_LIGHT_POINT_BYTES {
                return false;
            }
            if pt.verify_complete(params.floor_q8).is_err() {
                return false;
            }
        }

        for (rid, rev) in &self.revisions {
            if &rev.revision_id() != rid {
                return false;
            }
            let Some(target) = self.points.get(&rev.target_point_id) else {
                return false;
            };
            let Ok(rev_bytes) = cbor_encode_canonical(rev) else {
                return false;
            };
            if rev_bytes.len() > MAX_LIGHT_REVISION_BYTES {
                return false;
            }
            if rev
                .verify_against(&target.header, &params.owner_set_snapshot, params.floor_q8)
                .is_err()
            {
                return false;
            }
        }

        true
    }

    /// Incremental validation for `#[contract(update_validates)]`:
    /// `existing` is already trusted (validated when stored by the node). Only records
    /// whose exact full value (key + signed fields + PoW + signature) is not already
    /// present in `existing` undergo Ed25519 + BLAKE3 verification.
    pub fn validate_incremental(&self, existing: &Self, params: &SpatialBucketParams) -> bool {
        if self.points.len() > params.max_points as usize
            || self.revisions.len() > params.max_revisions as usize
        {
            return false;
        }

        for (pid, pt) in &self.points {
            if existing.points.get(pid) == Some(pt) {
                continue;
            }
            if &pt.header.header_hash() != pid
                || pt.header.layer_id != params.layer_id
                || pt.header.created_ts < params.min_created_ts
            {
                return false;
            }
            let Ok(pt_bytes) = cbor_encode_canonical(pt) else {
                return false;
            };
            if pt_bytes.len() > MAX_LIGHT_POINT_BYTES {
                return false;
            }
            if pt.verify_complete(params.floor_q8).is_err() {
                return false;
            }
        }

        for (rid, rev) in &self.revisions {
            if existing.revisions.get(rid) == Some(rev) {
                continue;
            }
            if &rev.revision_id() != rid {
                return false;
            }
            let Some(target) = self
                .points
                .get(&rev.target_point_id)
                .or_else(|| existing.points.get(&rev.target_point_id))
            else {
                return false;
            };
            let Ok(rev_bytes) = cbor_encode_canonical(rev) else {
                return false;
            };
            if rev_bytes.len() > MAX_LIGHT_REVISION_BYTES {
                return false;
            }
            if rev
                .verify_against(&target.header, &params.owner_set_snapshot, params.floor_q8)
                .is_err()
            {
                return false;
            }
        }

        true
    }

    pub fn merge_in_place(&mut self, other: Self, params: &SpatialBucketParams) {
        for (pid, pt) in other.points {
            self.points.entry(pid).or_insert(pt);
        }
        keep_first_n(&mut self.points, params.max_points as usize);

        for (rid, rev) in other.revisions {
            self.revisions.entry(rid).or_insert(rev);
        }
        self.revisions
            .retain(|_, rev| self.points.contains_key(&rev.target_point_id));
        keep_first_n(&mut self.revisions, params.max_revisions as usize);
    }

    pub fn summary(&self) -> BucketSummary {
        let mut items: Vec<(Hash32, Vec<u8>)> =
            Vec::with_capacity(self.points.len() + self.revisions.len());
        for (pid, pt) in &self.points {
            let val = cbor_encode_canonical(pt).unwrap_or_default();
            items.push((*pid, val));
        }
        for (rid, rev) in &self.revisions {
            let val = cbor_encode_canonical(rev).unwrap_or_default();
            items.push((*rid, val));
        }
        items.sort_by(|a, b| a.0.cmp(&b.0));
        BucketSummary::from_sorted_digests(items.iter().map(|(k, v)| (k, v.as_slice())))
    }

    pub fn delta_for_mask(&self, mask: u16) -> Self {
        let mut delta = Self::empty();
        if mask == 0 {
            return delta;
        }
        for (pid, pt) in &self.points {
            if (mask & (1u16 << BucketSummary::bucket_of(pid))) != 0 {
                delta.points.insert(*pid, pt.clone());
            }
        }
        // Include target points for any revision shipped in the delta so the
        // delta itself is self-contained and passes `validate_state`!
        for (rid, rev) in &self.revisions {
            if (mask & (1u16 << BucketSummary::bucket_of(rid))) != 0 {
                if let Some(target) = self.points.get(&rev.target_point_id) {
                    delta.points.entry(rev.target_point_id).or_insert_with(|| target.clone());
                    delta.revisions.insert(*rid, rev.clone());
                }
            }
        }
        delta
    }
}

pub struct SpatialBucketContract;

#[contract(update_validates)]
impl ContractInterface for SpatialBucketContract {
    fn validate_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        _related: RelatedContracts<'static>,
    ) -> Result<ValidateResult, ContractError> {
        let params = SpatialBucketParams::from_bytes(parameters.as_ref())?;
        let decoded: SpatialBucketState =
            cbor_decode_strict(state.as_ref()).map_err(|_| ContractError::InvalidState)?;
        if decoded.validate(&params) {
            Ok(ValidateResult::Valid)
        } else {
            Ok(ValidateResult::Invalid)
        }
    }

    fn update_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        data: Vec<UpdateData<'static>>,
    ) -> Result<UpdateModification<'static>, ContractError> {
        let params = SpatialBucketParams::from_bytes(parameters.as_ref())?;
        let mut current: SpatialBucketState =
            cbor_decode_strict(state.as_ref()).map_err(|_| ContractError::InvalidState)?;

        let before = current.clone();
        for item in data {
            let chunks: [&[u8]; 2] = match &item {
                UpdateData::State(s) => [s.as_ref(), &[]],
                UpdateData::Delta(d) => [d.as_ref(), &[]],
                UpdateData::StateAndDelta { state, delta } => [state.as_ref(), delta.as_ref()],
                _ => continue,
            };
            for bytes in chunks {
                if bytes.is_empty() {
                    continue;
                }
                let incoming: SpatialBucketState =
                    cbor_decode_strict(bytes).map_err(|_| ContractError::InvalidUpdate)?;
                if !incoming.validate_incremental(&current, &params) {
                    return Err(ContractError::InvalidUpdate);
                }
                current.merge_in_place(incoming, &params);
            }
        }

        if current == before {
            Ok(UpdateModification::valid(state))
        } else {
            let encoded =
                cbor_encode_canonical(&current).map_err(|_| ContractError::InvalidState)?;
            Ok(UpdateModification::valid(State::from(encoded)))
        }
    }

    fn summarize_state(
        parameters: Parameters<'static>,
        state: State<'static>,
    ) -> Result<StateSummary<'static>, ContractError> {
        let params = SpatialBucketParams::from_bytes(parameters.as_ref())?;
        let decoded: SpatialBucketState =
            cbor_decode_strict(state.as_ref()).map_err(|_| ContractError::InvalidState)?;
        if !decoded.validate(&params) {
            return Err(ContractError::InvalidState);
        }
        Ok(StateSummary::from(decoded.summary().to_bytes().to_vec()))
    }

    fn get_state_delta(
        parameters: Parameters<'static>,
        state: State<'static>,
        summary: StateSummary<'static>,
    ) -> Result<StateDelta<'static>, ContractError> {
        let params = SpatialBucketParams::from_bytes(parameters.as_ref())?;
        let decoded: SpatialBucketState =
            cbor_decode_strict(state.as_ref()).map_err(|_| ContractError::InvalidState)?;
        if !decoded.validate(&params) {
            return Err(ContractError::InvalidState);
        }
        let remote = BucketSummary::from_bytes(summary.as_ref())
            .ok_or(ContractError::InvalidState)?;
        let mask = decoded.summary().diff_mask(&remote);
        if mask == 0 {
            return Ok(StateDelta::from(Vec::new()));
        }
        let delta = decoded.delta_for_mask(mask);
        let encoded = cbor_encode_canonical(&delta).map_err(|_| ContractError::InvalidState)?;
        Ok(StateDelta::from(encoded))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use geolattice_common::canonical::Sig64;
    use geolattice_common::crypto::{public_key_from_seed, sign_ed25519, SIG_ALGO_ED25519};
    use geolattice_common::pow::{solve_pow, PowProof};
    use geolattice_common::types::{
        CoModCert, Coord, Geometry, PointBody, PointHeader, ProvenanceTier,
    };

    const OWNER_SEED: [u8; 32] = [0x11; 32];
    const AUTHOR_SEED: [u8; 32] = [0x22; 32];
    const COMOD_SEED: [u8; 32] = [0x33; 32];
    const INTRUDER_SEED: [u8; 32] = [0x44; 32];

    fn make_params(max_points: u32) -> SpatialBucketParams {
        SpatialBucketParams {
            layer_id: Hash32([0x99; 32]),
            h3_cell: 0x861e804fffffff,
            epoch: 0,
            floor_q8: 6 * 256,
            min_created_ts: 1_790_000_000,
            owner_set_snapshot: BTreeSet::from([public_key_from_seed(&OWNER_SEED)]),
            max_points,
            max_revisions: 10,
        }
    }

    fn make_point(layer_id: Hash32, seed: &[u8; 32], ts: u64, text: &str) -> PointImmutable {
        let geom = Geometry::Point(Coord {
            lat_e7: 419_027_835,
            lon_e7: 124_963_655,
        });
        let body = PointBody {
            secondary_tags: vec!["civic".to_string()],
            body_text: text.to_string(),
            media: Vec::new(),
            entity_refs: Vec::new(),
        };
        let mut header = PointHeader {
            layer_id,
            author_pk: public_key_from_seed(seed),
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
        header.pow = solve_pow(&header.pow_challenge(), 6 * 256, 0, 50_000).unwrap();
        header.author_sig = sign_ed25519(seed, &header.signing_bytes()).1;
        PointImmutable { header, geom, body }
    }

    #[test]
    fn bucket_author_and_comod_revisions_and_saturation_associativity() {
        let params = make_params(2);
        let p1 = make_point(params.layer_id, &AUTHOR_SEED, 1_800_000_000, "Point A");
        let p2 = make_point(params.layer_id, &AUTHOR_SEED, 1_800_000_010, "Point B");
        let p3 = make_point(params.layer_id, &AUTHOR_SEED, 1_800_000_020, "Point C");

        // Co-mod cert issued by owner in snapshot
        let mut cert = CoModCert {
            layer_id: params.layer_id,
            granted_by: public_key_from_seed(&OWNER_SEED),
            co_mod_pk: public_key_from_seed(&COMOD_SEED),
            epoch_seq: 0,
            declared_day: 20_800,
            sig_algo: SIG_ALGO_ED25519,
            sig: Sig64::ZERO,
        };
        cert.sig = sign_ed25519(&OWNER_SEED, &cert.signing_bytes()).1;

        // Valid CoMod revision on p1
        let mut rev_ok = PointRevision {
            layer_id: params.layer_id,
            target_point_id: p1.header.header_hash(),
            revision_seq: 1,
            author_pk: public_key_from_seed(&COMOD_SEED),
            co_mod_cert: Some(cert),
            created_ts: 1_800_000_100,
            vocab_id: Hash32([0xaa; 32]),
            new_state_code: 2,
            new_geom: None,
            new_body: None,
            pow: PowProof::default(),
            sig_algo: SIG_ALGO_ED25519,
            author_sig: Sig64::ZERO,
        };
        rev_ok.pow = solve_pow(&rev_ok.pow_challenge(), 6 * 256, 0, 50_000).unwrap();
        rev_ok.author_sig = sign_ed25519(&COMOD_SEED, &rev_ok.signing_bytes()).1;

        let mut sa = SpatialBucketState::empty();
        sa.points.insert(p1.header.header_hash(), p1.clone());
        sa.revisions.insert(rev_ok.revision_id(), rev_ok);
        assert!(sa.validate(&params));

        // Intruder without CoModCert must be rejected!
        let mut bad_rev = PointRevision {
            layer_id: params.layer_id,
            target_point_id: p1.header.header_hash(),
            revision_seq: 1,
            author_pk: public_key_from_seed(&INTRUDER_SEED),
            co_mod_cert: None,
            created_ts: 1_800_000_100,
            vocab_id: Hash32([0xaa; 32]),
            new_state_code: 3,
            new_geom: None,
            new_body: None,
            pow: PowProof::default(),
            sig_algo: SIG_ALGO_ED25519,
            author_sig: Sig64::ZERO,
        };
        bad_rev.pow = solve_pow(&bad_rev.pow_challenge(), 6 * 256, 0, 50_000).unwrap();
        bad_rev.author_sig = sign_ed25519(&INTRUDER_SEED, &bad_rev.signing_bytes()).1;
        let mut s_bad = sa.clone();
        s_bad.revisions.insert(bad_rev.revision_id(), bad_rev);
        assert!(!s_bad.validate(&params));

        // Associativity under saturation cap max_points=2 with 3 distinct points:
        let mut sb = SpatialBucketState::empty();
        sb.points.insert(p2.header.header_hash(), p2);
        let mut sc = SpatialBucketState::empty();
        sc.points.insert(p3.header.header_hash(), p3);

        let mut left = sa.clone();
        left.merge_in_place(sb.clone(), &params);
        left.merge_in_place(sc.clone(), &params);

        let mut bc = sb.clone();
        bc.merge_in_place(sc.clone(), &params);
        let mut right = sa.clone();
        right.merge_in_place(bc, &params);

        assert_eq!(left, right);
        assert_eq!(left.points.len(), 2);
        assert!(left.validate(&params));
    }

    #[test]
    fn update_validates_rejects_corrupted_sig_reusing_existing_id() {
        let params = SpatialBucketParams {
            layer_id: Hash32([0x12; 32]),
            h3_cell: 0x861e804fffffff,
            epoch: 0,
            floor_q8: 6 * 256,
            owner_set_snapshot: [public_key_from_seed(&OWNER_SEED)].into_iter().collect(),
            min_created_ts: 1_700_000_000,
            max_points: 10,
            max_revisions: 10,
        };
        let p1 = make_point(params.layer_id, &AUTHOR_SEED, 1_800_000_001, "valid-1");
        let p2 = make_point(params.layer_id, &AUTHOR_SEED, 1_800_000_002, "valid-2");
        let pid1 = p1.header.header_hash();

        let mut base = SpatialBucketState::empty();
        base.points.insert(pid1, p1.clone());
        let p_bytes = Parameters::from(cbor_encode_canonical(&params).unwrap());
        let s_base = State::from(cbor_encode_canonical(&base).unwrap());

        // 1. Valid incremental update merges cleanly & passes full validate_state
        let mut delta_ok = SpatialBucketState::empty();
        delta_ok.points.insert(p2.header.header_hash(), p2);
        let d_ok = UpdateData::Delta(StateDelta::from(cbor_encode_canonical(&delta_ok).unwrap()));
        let merged = SpatialBucketContract::update_state(p_bytes.clone(), s_base.clone(), vec![d_ok])
            .expect("valid incremental delta must succeed");
        let merged_state = merged.new_state.expect("merged state expected");
        assert_eq!(
            SpatialBucketContract::validate_state(p_bytes.clone(), merged_state.clone(), RelatedContracts::default())
                .unwrap(),
            ValidateResult::Valid
        );

        // 2. Forged record reusing existing `pid1` with corrupted signature MUST be rejected!
        let mut forged = p1;
        forged.header.author_sig.0[0] ^= 0xff;
        let mut bad_delta = SpatialBucketState::empty();
        bad_delta.points.insert(pid1, forged);
        let d_bad = UpdateData::Delta(StateDelta::from(cbor_encode_canonical(&bad_delta).unwrap()));
        assert!(
            SpatialBucketContract::update_state(p_bytes, merged_state, vec![d_bad]).is_err(),
            "corrupted signature reusing existing ID must fail incremental validation!"
        );
    }
}
