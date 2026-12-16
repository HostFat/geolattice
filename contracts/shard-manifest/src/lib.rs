//! `ShardManifestContract` — Compaction (`initial_bytes <= 1.5 MB`),
//! independent subscriber attestations (`K_verify = 3`), deterministic
//! `overflow_epoch` saturation pointers (`> 1.8 MB`), and H3 spatial splits
//! (`6` children for pentagons, `7` for hexagons, depth `1..=8`).

use std::collections::{BTreeMap, BTreeSet};

use freenet_stdlib::prelude::*;
use geolattice_common::canonical::{cbor_decode_strict, cbor_encode_canonical, Hash32, PubKey};
use geolattice_common::summary::BucketSummary;
use geolattice_common::types::{
    ActiveShardEntry, CompactionAttestation, CompactionRecord, H3Cell, OverflowEpochPointer,
    SplitRecord,
};
use serde::{Deserialize, Serialize};

pub const MAX_COMPACTIONS: usize = 256;
pub const MAX_ATTESTATIONS: usize = 1_024;
pub const MAX_OVERFLOWS: usize = 256;
pub const MAX_SPLITS: usize = 64;
pub const MAX_ACTIVE_SHARDS: usize = 512;
pub const MAX_ACTIVE_SHARDS_PER_DECLARER: usize = 64;
pub const MIN_ACTIVE_SHARD_POW_Q8: u16 = 16 * 256;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ShardManifestParams {
    pub layer_id: Hash32,
    pub shard_key: H3Cell,
    pub min_pow_q8: u16,
    pub k_verify: u32,
}

impl ShardManifestParams {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ContractError> {
        let params: Self = cbor_decode_strict(bytes).map_err(|_| ContractError::InvalidState)?;
        if params.k_verify == 0 || params.k_verify > 16 {
            return Err(ContractError::InvalidState);
        }
        Ok(params)
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ShardManifestState {
    pub compactions: BTreeMap<Hash32, CompactionRecord>,
    pub attestations: BTreeMap<Hash32, CompactionAttestation>,
    /// Deterministic saturation spill pointer per `saturated_epoch` (tie-break `pointer_id` min).
    pub overflows: BTreeMap<u32, OverflowEpochPointer>,
    /// Deterministic H3 split descriptor per `split_epoch` (tie-break `split_id` min).
    pub splits: BTreeMap<u32, SplitRecord>,
    /// Public directory of active `(cell, epoch)` SpatialBucket shards for multi-user discovery
    /// (tie-break `entry_id` min, `keep_first_n(MAX_ACTIVE_SHARDS)` -> exact join-semilattice).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub active_shards: BTreeMap<(H3Cell, u32), ActiveShardEntry>,
}

fn keep_first_n<K: Ord + Clone, V>(map: &mut BTreeMap<K, V>, max_len: usize) {
    while map.len() > max_len {
        if let Some(last_key) = map.keys().next_back().cloned() {
            map.remove(&last_key);
        }
    }
}

/// Deterministic tie-break on `(cell, epoch)` collision:
/// 1. Higher `floor_q8` ALWAYS wins (defeats `floor_q8 = 0` shadowing attacks).
/// 2. Explicit `owner_pk` snapshot preferred over `None` on equal floor.
/// 3. Lowest `entry_id` breaks any remaining tie (strict total order -> join-semilattice).
fn active_shard_beats(candidate: &ActiveShardEntry, existing: &ActiveShardEntry) -> bool {
    if candidate.floor_q8 != existing.floor_q8 {
        return candidate.floor_q8 > existing.floor_q8;
    }
    if candidate.owner_pk.is_some() != existing.owner_pk.is_some() {
        return candidate.owner_pk.is_some();
    }
    candidate.entry_id() < existing.entry_id()
}

/// Deterministic per-declarer cap so a single key can never fill all 512 manifest slots.
fn cap_active_shards_per_declarer(
    map: &mut BTreeMap<(H3Cell, u32), ActiveShardEntry>,
    max_per_declarer: usize,
) {
    let mut counts: BTreeMap<PubKey, usize> = BTreeMap::new();
    let mut to_remove: Vec<(H3Cell, u32)> = Vec::new();
    for (&k, entry) in map.iter() {
        let c = counts.entry(entry.declarer_pk).or_insert(0);
        if *c >= max_per_declarer {
            to_remove.push(k);
        } else {
            *c += 1;
        }
    }
    for k in to_remove {
        map.remove(&k);
    }
}

impl ShardManifestState {
    pub fn empty() -> Self {
        Self::default()
    }

    /// Count distinct non-compactor attesters who reported zero omissions for `compaction_id`.
    pub fn clean_attestation_count(&self, compaction_id: &Hash32) -> u32 {
        let mut attesters = BTreeSet::<PubKey>::new();
        for att in self.attestations.values() {
            if &att.compaction_id == compaction_id && att.missing_count == 0 {
                attesters.insert(att.attester_pk);
            }
        }
        attesters.len() as u32
    }

    pub fn is_compaction_verified(&self, compaction_id: &Hash32, k_verify: u32) -> bool {
        self.clean_attestation_count(compaction_id) >= k_verify
    }

    pub fn validate(&self, params: &ShardManifestParams) -> bool {
        if self.compactions.len() > MAX_COMPACTIONS
            || self.attestations.len() > MAX_ATTESTATIONS
            || self.overflows.len() > MAX_OVERFLOWS
            || self.splits.len() > MAX_SPLITS
            || self.active_shards.len() > MAX_ACTIVE_SHARDS
        {
            return false;
        }

        for (cid, comp) in &self.compactions {
            if &comp.compaction_id() != cid {
                return false;
            }
            if comp
                .verify_self(&params.layer_id, params.shard_key, params.min_pow_q8)
                .is_err()
            {
                return false;
            }
        }

        for (aid, att) in &self.attestations {
            if &att.attestation_id() != aid {
                return false;
            }
            let Some(comp) = self.compactions.get(&att.compaction_id) else {
                return false;
            };
            if att.verify_against(comp, params.min_pow_q8).is_err() {
                return false;
            }
        }

        for (&ep, ov) in &self.overflows {
            if ov.saturated_epoch != ep {
                return false;
            }
            if ov
                .verify_self(&params.layer_id, params.shard_key, params.min_pow_q8)
                .is_err()
            {
                return false;
            }
        }

        for (&ep, sp) in &self.splits {
            if sp.split.split_epoch != ep {
                return false;
            }
            if sp
                .verify_self(&params.layer_id, params.shard_key, params.min_pow_q8)
                .is_err()
            {
                return false;
            }
        }

        let effective_shard_pow = params.min_pow_q8.max(MIN_ACTIVE_SHARD_POW_Q8);
        let mut declarer_counts: BTreeMap<PubKey, usize> = BTreeMap::new();
        for (&(cell, epoch), entry) in &self.active_shards {
            if entry.cell != cell || entry.epoch != epoch {
                return false;
            }
            if entry
                .verify_self(&params.layer_id, effective_shard_pow)
                .is_err()
            {
                return false;
            }
            let c = declarer_counts.entry(entry.declarer_pk).or_insert(0);
            *c += 1;
            if *c > MAX_ACTIVE_SHARDS_PER_DECLARER {
                return false;
            }
        }

        true
    }

    /// Incremental validation for `#[contract(update_validates)]`: verifies only
    /// incoming manifest records whose exact full value is not already in trusted `existing`.
    pub fn validate_incremental(&self, existing: &Self, params: &ShardManifestParams) -> bool {
        if self.compactions.len() > MAX_COMPACTIONS
            || self.attestations.len() > MAX_ATTESTATIONS
            || self.overflows.len() > MAX_OVERFLOWS
            || self.splits.len() > MAX_SPLITS
            || self.active_shards.len() > MAX_ACTIVE_SHARDS
        {
            return false;
        }

        for (cid, comp) in &self.compactions {
            if existing.compactions.get(cid) == Some(comp) {
                continue;
            }
            if &comp.compaction_id() != cid {
                return false;
            }
            if comp
                .verify_self(&params.layer_id, params.shard_key, params.min_pow_q8)
                .is_err()
            {
                return false;
            }
        }

        for (aid, att) in &self.attestations {
            if existing.attestations.get(aid) == Some(att) {
                continue;
            }
            if &att.attestation_id() != aid {
                return false;
            }
            let Some(comp) = self
                .compactions
                .get(&att.compaction_id)
                .or_else(|| existing.compactions.get(&att.compaction_id))
            else {
                return false;
            };
            if att.verify_against(comp, params.min_pow_q8).is_err() {
                return false;
            }
        }

        for (&ep, ov) in &self.overflows {
            if existing.overflows.get(&ep) == Some(ov) {
                continue;
            }
            if ov.saturated_epoch != ep {
                return false;
            }
            if ov
                .verify_self(&params.layer_id, params.shard_key, params.min_pow_q8)
                .is_err()
            {
                return false;
            }
        }

        for (&ep, sp) in &self.splits {
            if existing.splits.get(&ep) == Some(sp) {
                continue;
            }
            if sp.split.split_epoch != ep {
                return false;
            }
            if sp
                .verify_self(&params.layer_id, params.shard_key, params.min_pow_q8)
                .is_err()
            {
                return false;
            }
        }

        let effective_shard_pow = params.min_pow_q8.max(MIN_ACTIVE_SHARD_POW_Q8);
        let mut declarer_counts: BTreeMap<PubKey, usize> = BTreeMap::new();
        for (&(cell, epoch), entry) in &self.active_shards {
            let c = declarer_counts.entry(entry.declarer_pk).or_insert(0);
            *c += 1;
            if *c > MAX_ACTIVE_SHARDS_PER_DECLARER {
                return false;
            }
            if existing.active_shards.get(&(cell, epoch)) == Some(entry) {
                continue;
            }
            if entry.cell != cell || entry.epoch != epoch {
                return false;
            }
            if entry
                .verify_self(&params.layer_id, effective_shard_pow)
                .is_err()
            {
                return false;
            }
        }

        true
    }

    pub fn merge_in_place(&mut self, other: Self) {
        for (cid, comp) in other.compactions {
            self.compactions.entry(cid).or_insert(comp);
        }
        keep_first_n(&mut self.compactions, MAX_COMPACTIONS);

        for (aid, att) in other.attestations {
            self.attestations.entry(aid).or_insert(att);
        }
        self.attestations
            .retain(|_, att| self.compactions.contains_key(&att.compaction_id));
        keep_first_n(&mut self.attestations, MAX_ATTESTATIONS);

        for (ep, ov) in other.overflows {
            match self.overflows.get(&ep) {
                Some(existing) if ov.pointer_id() >= existing.pointer_id() => {}
                _ => {
                    self.overflows.insert(ep, ov);
                }
            }
        }
        keep_first_n(&mut self.overflows, MAX_OVERFLOWS);

        for (ep, sp) in other.splits {
            match self.splits.get(&ep) {
                Some(existing) if sp.split_id() >= existing.split_id() => {}
                _ => {
                    self.splits.insert(ep, sp);
                }
            }
        }
        keep_first_n(&mut self.splits, MAX_SPLITS);

        for (k, entry) in other.active_shards {
            match self.active_shards.get(&k) {
                Some(existing) if !active_shard_beats(&entry, existing) => {}
                _ => {
                    self.active_shards.insert(k, entry);
                }
            }
        }
        cap_active_shards_per_declarer(&mut self.active_shards, MAX_ACTIVE_SHARDS_PER_DECLARER);
        keep_first_n(&mut self.active_shards, MAX_ACTIVE_SHARDS);
    }

    pub fn summary(&self) -> BucketSummary {
        let mut items: Vec<(Hash32, Vec<u8>)> = Vec::new();
        for (cid, c) in &self.compactions {
            items.push((*cid, cbor_encode_canonical(c).unwrap_or_default()));
        }
        for (aid, a) in &self.attestations {
            items.push((*aid, cbor_encode_canonical(a).unwrap_or_default()));
        }
        for (&ep, o) in &self.overflows {
            let mut k = [0u8; 32];
            k[0] = 0x55;
            k[1..5].copy_from_slice(&ep.to_le_bytes());
            items.push((Hash32(k), cbor_encode_canonical(o).unwrap_or_default()));
        }
        for (&ep, s) in &self.splits {
            let mut k = [0u8; 32];
            k[0] = 0x66;
            k[1..5].copy_from_slice(&ep.to_le_bytes());
            items.push((Hash32(k), cbor_encode_canonical(s).unwrap_or_default()));
        }
        for (&(cell, epoch), e) in &self.active_shards {
            let mut k = [0u8; 32];
            k[0] = 0x77;
            k[1..9].copy_from_slice(&cell.to_le_bytes());
            k[9..13].copy_from_slice(&epoch.to_le_bytes());
            items.push((Hash32(k), cbor_encode_canonical(e).unwrap_or_default()));
        }
        items.sort_by(|a, b| a.0.cmp(&b.0));
        BucketSummary::from_sorted_digests(items.iter().map(|(k, v)| (k, v.as_slice())))
    }

    pub fn delta_for_mask(&self, mask: u16) -> Self {
        let mut delta = Self::empty();
        if mask == 0 {
            return delta;
        }
        for (cid, c) in &self.compactions {
            if (mask & (1u16 << BucketSummary::bucket_of(cid))) != 0 {
                delta.compactions.insert(*cid, c.clone());
            }
        }
        for (aid, a) in &self.attestations {
            if (mask & (1u16 << BucketSummary::bucket_of(aid))) != 0 {
                if let Some(comp) = self.compactions.get(&a.compaction_id) {
                    delta.compactions.entry(a.compaction_id).or_insert_with(|| comp.clone());
                    delta.attestations.insert(*aid, a.clone());
                }
            }
        }
        for (&ep, o) in &self.overflows {
            let mut k = [0u8; 32];
            k[0] = 0x55;
            k[1..5].copy_from_slice(&ep.to_le_bytes());
            if (mask & (1u16 << BucketSummary::bucket_of(&Hash32(k)))) != 0 {
                delta.overflows.insert(ep, o.clone());
            }
        }
        for (&ep, s) in &self.splits {
            let mut k = [0u8; 32];
            k[0] = 0x66;
            k[1..5].copy_from_slice(&ep.to_le_bytes());
            if (mask & (1u16 << BucketSummary::bucket_of(&Hash32(k)))) != 0 {
                delta.splits.insert(ep, s.clone());
            }
        }
        for (&(cell, epoch), e) in &self.active_shards {
            let mut k = [0u8; 32];
            k[0] = 0x77;
            k[1..9].copy_from_slice(&cell.to_le_bytes());
            k[9..13].copy_from_slice(&epoch.to_le_bytes());
            if (mask & (1u16 << BucketSummary::bucket_of(&Hash32(k)))) != 0 {
                delta.active_shards.insert((cell, epoch), e.clone());
            }
        }
        delta
    }
}

pub struct ShardManifestContract;

#[contract(update_validates)]
impl ContractInterface for ShardManifestContract {
    fn validate_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        _related: RelatedContracts<'static>,
    ) -> Result<ValidateResult, ContractError> {
        let params = ShardManifestParams::from_bytes(parameters.as_ref())?;
        let decoded: ShardManifestState =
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
        let params = ShardManifestParams::from_bytes(parameters.as_ref())?;
        let mut current: ShardManifestState =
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
                let incoming: ShardManifestState =
                    cbor_decode_strict(bytes).map_err(|_| ContractError::InvalidUpdate)?;
                if !incoming.validate_incremental(&current, &params) {
                    return Err(ContractError::InvalidUpdate);
                }
                current.merge_in_place(incoming);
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
        let params = ShardManifestParams::from_bytes(parameters.as_ref())?;
        let decoded: ShardManifestState =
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
        let params = ShardManifestParams::from_bytes(parameters.as_ref())?;
        let decoded: ShardManifestState =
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
    use geolattice_common::types::SplitParams;

    const COMPACTOR: [u8; 32] = [0x11; 32];
    const ATT1: [u8; 32] = [0x22; 32];
    const ATT2: [u8; 32] = [0x33; 32];
    const ATT3: [u8; 32] = [0x44; 32];

    #[test]
    fn manifest_compaction_k_verify_pentagon_split_and_self_attest_rejection() {
        let params = ShardManifestParams {
            layer_id: Hash32([0xaa; 32]),
            shard_key: 0x821e87fffffffff,
            min_pow_q8: 6 * 256,
            k_verify: 3,
        };

        let mut comp = CompactionRecord {
            layer_id: params.layer_id,
            shard_key: params.shard_key,
            supersedes_root: Hash32([0xbb; 32]),
            superseded_epochs: vec![0, 1],
            new_epoch: 2,
            initial_bytes: 1_200_000,
            entry_count: 150,
            compactor_pk: public_key_from_seed(&COMPACTOR),
            pow: PowProof::default(),
            sig_algo: SIG_ALGO_ED25519,
            sig: Sig64::ZERO,
        };
        comp.pow = solve_pow(&comp.pow_challenge(), 6 * 256, 0, 50_000).unwrap();
        comp.sig = sign_ed25519(&COMPACTOR, &comp.signing_bytes()).1;
        let cid = comp.compaction_id();

        let mut st = ShardManifestState::empty();
        st.compactions.insert(cid, comp.clone());
        assert!(st.validate(&params));
        assert!(!st.is_compaction_verified(&cid, 3));

        // Self-attestation by compactor must fail!
        let mut self_att = CompactionAttestation {
            layer_id: params.layer_id,
            shard_key: params.shard_key,
            compaction_id: cid,
            verified_entry_count: 150,
            missing_count: 0,
            attester_pk: public_key_from_seed(&COMPACTOR),
            pow: PowProof::default(),
            sig_algo: SIG_ALGO_ED25519,
            sig: Sig64::ZERO,
        };
        self_att.pow = solve_pow(&self_att.pow_challenge(), 6 * 256, 0, 50_000).unwrap();
        self_att.sig = sign_ed25519(&COMPACTOR, &self_att.signing_bytes()).1;
        let mut bad = st.clone();
        bad.attestations.insert(self_att.attestation_id(), self_att);
        assert!(!bad.validate(&params));

        // 3 independent attesters verify compaction -> K_verify = 3 reached!
        for seed in [&ATT1, &ATT2, &ATT3] {
            let mut att = CompactionAttestation {
                layer_id: params.layer_id,
                shard_key: params.shard_key,
                compaction_id: cid,
                verified_entry_count: 150,
                missing_count: 0,
                attester_pk: public_key_from_seed(seed),
                pow: PowProof::default(),
                sig_algo: SIG_ALGO_ED25519,
                sig: Sig64::ZERO,
            };
            att.pow = solve_pow(&att.pow_challenge(), 6 * 256, 0, 50_000).unwrap();
            att.sig = sign_ed25519(seed, &att.signing_bytes()).1;
            st.attestations.insert(att.attestation_id(), att);
        }
        assert!(st.validate(&params));
        assert!(st.is_compaction_verified(&cid, 3));

        // Pentagon H3 split (6 children) must be valid!
        let mut sp = SplitRecord {
            layer_id: params.layer_id,
            split: SplitParams {
                parent_cell: params.shard_key,
                children: vec![11, 12, 13, 14, 15, 16],
                split_epoch: 2,
                split_ts: 1_800_000_000,
            },
            depth: 1,
            declarer_pk: public_key_from_seed(&ATT1),
            pow: PowProof::default(),
            sig_algo: SIG_ALGO_ED25519,
            sig: Sig64::ZERO,
        };
        sp.pow = solve_pow(&sp.pow_challenge(), 6 * 256, 0, 50_000).unwrap();
        sp.sig = sign_ed25519(&ATT1, &sp.signing_bytes()).1;
        st.splits.insert(2, sp);
        assert!(st.validate(&params));
    }

    fn make_active_shard(
        layer_id: Hash32,
        cell: H3Cell,
        epoch: u32,
        floor_q8: u16,
        declarer_seed: &[u8; 32],
        owner_pk: Option<PubKey>,
        pow_q8: u16,
    ) -> ActiveShardEntry {
        let mut entry = ActiveShardEntry {
            layer_id,
            cell,
            epoch,
            floor_q8,
            declarer_pk: public_key_from_seed(declarer_seed),
            owner_pk,
            pow: PowProof::default(),
            sig_algo: SIG_ALGO_ED25519,
            sig: Sig64::ZERO,
        };
        entry.pow = solve_pow(&entry.pow_challenge(), pow_q8, 0, 5_000_000).unwrap();
        entry.sig = sign_ed25519(declarer_seed, &entry.signing_bytes()).1;
        entry
    }

    #[test]
    fn active_shards_enforce_16bit_pow_higher_floor_wins_and_per_declarer_cap() {
        let layer_id = Hash32([0xcc; 32]);
        let params = ShardManifestParams {
            layer_id,
            shard_key: 0,
            min_pow_q8: 12 * 256, // Even if params say 12b, contract enforces 16b floor!
            k_verify: 3,
        };
        let owner_pk = public_key_from_seed(&COMPACTOR);

        // 1. Sub-16-bit PoW (12-bit) must be rejected by validate()
        let weak = make_active_shard(layer_id, 100, 0, 17 * 256, &ATT1, Some(owner_pk), 12 * 256);
        let weak_meets_16 =
            geolattice_common::pow::verify_pow(&weak.pow_challenge(), &weak.pow, MIN_ACTIVE_SHARD_POW_Q8);
        if !weak_meets_16 {
            let mut st_weak = ShardManifestState::empty();
            st_weak.active_shards.insert((100, 0), weak);
            assert!(!st_weak.validate(&params));
        }

        // 2. Higher floor_q8 ALWAYS beats floor_q8=0 shadowing attacker regardless of merge order!
        let attacker_zero = make_active_shard(layer_id, 200, 0, 0, &ATT2, None, MIN_ACTIVE_SHARD_POW_Q8);
        let honest_real =
            make_active_shard(layer_id, 200, 0, 17 * 256, &ATT1, Some(owner_pk), MIN_ACTIVE_SHARD_POW_Q8);

        let mut st_a = ShardManifestState::empty();
        st_a.active_shards.insert((200, 0), attacker_zero.clone());
        let mut st_b = ShardManifestState::empty();
        st_b.active_shards.insert((200, 0), honest_real.clone());

        let mut ab = st_a.clone();
        ab.merge_in_place(st_b.clone());
        let mut ba = st_b.clone();
        ba.merge_in_place(st_a.clone());

        assert_eq!(ab, ba, "merge must be commutative");
        assert_eq!(ab.active_shards.get(&(200, 0)).unwrap().floor_q8, 17 * 256);
        assert_eq!(ab.active_shards.get(&(200, 0)).unwrap().owner_pk, Some(owner_pk));
        assert!(ab.validate(&params));

        // 3. Per-declarer cap prevents a single declarer from exceeding MAX_ACTIVE_SHARDS_PER_DECLARER (64)
        let mut st_flood = ShardManifestState::empty();
        for c in 1u64..=(MAX_ACTIVE_SHARDS_PER_DECLARER as u64 + 5) {
            let e = make_active_shard(layer_id, c, 0, 17 * 256, &ATT3, Some(owner_pk), MIN_ACTIVE_SHARD_POW_Q8);
            st_flood.active_shards.insert((c, 0), e);
        }
        assert!(!st_flood.validate(&params), "69 entries from one declarer must fail validate");
        let mut merged = ShardManifestState::empty();
        merged.merge_in_place(st_flood);
        assert_eq!(merged.active_shards.len(), MAX_ACTIVE_SHARDS_PER_DECLARER);
        assert!(merged.validate(&params));
    }
}
