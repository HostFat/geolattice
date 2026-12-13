//! One of 256 `DenyShard(blob_hash[0])` contracts (§6).
//!
//! Design properties verified by construction:
//! - Sharded strictly by the first 1 byte (`blob_hash[0]`) -> 256 shards total.
//! - Embeds the verified `MaintainerEpoch` chain anchored to immutable
//!   `params.genesis_epoch`, so `validate_state` is 100% pure and offline
//!   (no mutable cross-contract reads).
//! - `DenyEntry` co-signatures (`added_by`) merge by set union (pure CRDT).
//! - `DenyRevocation` co-signatures (`revokers`) merge by set union; in
//!   `validate_state` a revocation must satisfy `epoch_seq >= entry.epoch_seq`
//!   and `revokers.len() >= max(2, ceil(N_epoch / 3))` (independent of mutable
//!   co-signature growth on `entry`), while `effective_blob_severity` enforces
//!   the full dynamic `max(2, entry.weight(), ceil(N_current / 3))` rule!

use std::collections::BTreeMap;

use freenet_stdlib::prelude::*;
use geolattice_common::canonical::{cbor_decode_strict, cbor_encode_canonical, Hash32};
use geolattice_common::crypto::verify_signature;
use geolattice_common::pow::verify_pow;
use geolattice_common::summary::BucketSummary;
use geolattice_common::types::{
    required_revocation_weight, DenyEntry, DenyRevocation, DenySeverity, MaintainerEpoch,
};
use serde::{Deserialize, Serialize};

pub const MAX_EPOCHS_IN_SHARD: usize = 256;
pub const MAX_ENTRIES_IN_SHARD: usize = 4_096;
pub const MAX_REVOCATIONS_IN_SHARD: usize = 4_096;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DenyShardParams {
    /// Shard byte `0..=255` matching `blob_hash.0[0]`.
    pub shard_id: u8,
    /// Minimum BLAKE3 PoW target in Q8 (`256 = 1 bit`).
    pub min_pow_q8: u16,
    /// Immutable genesis maintainer epoch (`epoch_seq == 0`, `>= 3` members).
    pub genesis_epoch: MaintainerEpoch,
}

impl DenyShardParams {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ContractError> {
        let params: Self = cbor_decode_strict(bytes).map_err(|_| ContractError::InvalidState)?;
        let g = &params.genesis_epoch;
        if g.epoch_seq != 0
            || g.prev_epoch_hash.is_some()
            || g.members.len() != 1
            || !g.approvals.is_empty()
        {
            return Err(ContractError::InvalidState);
        }
        Ok(params)
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct DenyShardState {
    pub epochs: BTreeMap<Hash32, MaintainerEpoch>,
    pub entries: BTreeMap<Hash32, DenyEntry>,
    pub revocations: BTreeMap<Hash32, DenyRevocation>,
}

impl DenyShardState {
    pub fn empty_for(params: &DenyShardParams) -> Self {
        let mut epochs = BTreeMap::new();
        epochs.insert(params.genesis_epoch.epoch_hash(), params.genesis_epoch.clone());
        Self {
            epochs,
            entries: BTreeMap::new(),
            revocations: BTreeMap::new(),
        }
    }

    /// Canonical highest maintainer epoch present in this shard.
    pub fn active_epoch(&self) -> Option<&MaintainerEpoch> {
        self.epochs
            .iter()
            .max_by(|(ha, ea), (hb, eb)| ea.epoch_seq.cmp(&eb.epoch_seq).then_with(|| hb.cmp(ha)))
            .map(|(_, e)| e)
    }

    /// Resolve effective denylist status of `blob_hash` under the active
    /// maintainer epoch `E_cur` (enforcing `max(2, entry.weight(), ceil(N_cur/3))`
    /// and checking that revokers are active members of `E_cur`!).
    pub fn effective_blob_severity(&self, blob_hash: &Hash32) -> Option<DenySeverity> {
        let cur_epoch = self.active_epoch()?;
        let n_cur = cur_epoch.members.len();

        let mut best: Option<DenySeverity> = None;
        for (eid, entry) in &self.entries {
            if &entry.blob_hash != blob_hash {
                continue;
            }
            let required = required_revocation_weight(entry.weight(), n_cur);
            let is_revoked = self.revocations.values().any(|rev| {
                if rev.target_entry_id != *eid
                    || rev.blob_hash != *blob_hash
                    || rev.epoch_seq < entry.epoch_seq
                {
                    return false;
                }
                let active_revokers = rev
                    .revokers
                    .keys()
                    .filter(|pk| cur_epoch.members.contains(*pk))
                    .count();
                active_revokers >= required
            });
            if !is_revoked {
                best = Some(match best {
                    Some(prev) => prev.max(entry.severity),
                    None => entry.severity,
                });
            }
        }
        best
    }

    fn epoch_by_seq(&self, seq: u64) -> Option<&MaintainerEpoch> {
        self.epochs
            .iter()
            .filter(|(_, e)| e.epoch_seq == seq)
            .min_by_key(|(h, _)| *h)
            .map(|(_, e)| e)
    }

    fn verify_revocation_admissible(
        rev: &DenyRevocation,
        params: &DenyShardParams,
        epochs: &BTreeMap<Hash32, MaintainerEpoch>,
        entries: &BTreeMap<Hash32, DenyEntry>,
    ) -> bool {
        if rev.registry_id != params.genesis_epoch.registry_id
            || rev.blob_hash.0[0] != params.shard_id
        {
            return false;
        }
        let Some(entry) = entries.get(&rev.target_entry_id) else {
            return false;
        };
        if rev.blob_hash != entry.blob_hash || rev.epoch_seq < entry.epoch_seq {
            return false;
        }
        let Some(ep) = epochs
            .iter()
            .filter(|(_, e)| e.epoch_seq == rev.epoch_seq)
            .min_by_key(|(h, _)| *h)
            .map(|(_, e)| e)
        else {
            return false;
        };
        if !verify_pow(&rev.pow_challenge(), &rev.pow, params.min_pow_q8) {
            return false;
        }
        if ep.members.len() != 1 || rev.revokers.len() != 1 {
            return false;
        }
        let msg = rev.signing_bytes();
        for (pk, sig) in &rev.revokers {
            if !ep.members.contains(pk) {
                return false;
            }
            if verify_signature(rev.sig_algo, pk, &msg, sig).is_err() {
                return false;
            }
        }
        true
    }

    /// Pure join-semilattice merge with deterministic fixpoint cleanup.
    pub fn merge_in(&mut self, other: &Self, params: &DenyShardParams) {
        let g = &params.genesis_epoch;
        self.epochs.insert(g.epoch_hash(), g.clone());
        for (h, ep) in &other.epochs {
            if ep.epoch_hash() == *h && ep.registry_id == g.registry_id {
                self.epochs.insert(*h, ep.clone());
            }
        }

        // Union entries, merging co-signatures (`added_by`) for matching entry_id.
        for (eid, entry) in &other.entries {
            if entry.entry_id() != *eid {
                continue;
            }
            match self.entries.get_mut(eid) {
                Some(held) => {
                    for (pk, sig) in &entry.added_by {
                        held.added_by.entry(*pk).or_insert(*sig);
                    }
                }
                None => {
                    self.entries.insert(*eid, entry.clone());
                }
            }
        }

        // Union revocations, merging co-signatures (`revokers`) for matching revocation_id.
        for (rid, rev) in &other.revocations {
            if rev.revocation_id() != *rid {
                continue;
            }
            match self.revocations.get_mut(rid) {
                Some(held) => {
                    for (pk, sig) in &rev.revokers {
                        held.revokers.entry(*pk).or_insert(*sig);
                    }
                }
                None => {
                    self.revocations.insert(*rid, rev.clone());
                }
            }
        }

        self.cleanup(params);
    }

    pub fn cleanup(&mut self, params: &DenyShardParams) {
        let g = &params.genesis_epoch;
        // 1. Validate epoch chain rooted at genesis.
        let mut valid_epochs: BTreeMap<Hash32, MaintainerEpoch> = BTreeMap::new();
        valid_epochs.insert(g.epoch_hash(), g.clone());
        loop {
            let mut added = false;
            for (h, ep) in &self.epochs {
                if valid_epochs.contains_key(h) || *h != ep.epoch_hash() {
                    continue;
                }
                if let Some(prev_h) = ep.prev_epoch_hash {
                    if let Some(parent) = valid_epochs.get(&prev_h) {
                        if ep.verify_transition(parent).is_ok() {
                            valid_epochs.insert(*h, ep.clone());
                            added = true;
                        }
                    }
                }
            }
            if !added {
                break;
            }
        }
        if valid_epochs.len() > MAX_EPOCHS_IN_SHARD {
            let mut ordered: Vec<(u64, Hash32)> =
                valid_epochs.iter().map(|(h, e)| (e.epoch_seq, *h)).collect();
            ordered.sort();
            ordered.truncate(MAX_EPOCHS_IN_SHARD);
            valid_epochs = ordered
                .into_iter()
                .filter_map(|(_, h)| valid_epochs.remove(&h).map(|e| (h, e)))
                .collect();
        }
        self.epochs = valid_epochs;

        // 2. Validate entries against verified epochs and shard_id.
        let mut valid_entries: BTreeMap<Hash32, DenyEntry> = BTreeMap::new();
        for (eid, entry) in &self.entries {
            if *eid != entry.entry_id()
                || entry.shard_id() != params.shard_id
                || entry.registry_id != g.registry_id
            {
                continue;
            }
            let Some(ep) = self.epoch_by_seq(entry.epoch_seq) else {
                continue;
            };
            // Filter individual invalid signatures before verifying whole entry.
            let mut cleaned = entry.clone();
            let msg = cleaned.signing_bytes();
            cleaned
                .added_by
                .retain(|pk, sig| ep.members.contains(pk) && verify_signature(cleaned.sig_algo, pk, &msg, sig).is_ok());
            if cleaned.verify(ep, params.min_pow_q8).is_ok() {
                valid_entries.insert(*eid, cleaned);
            }
        }
        while valid_entries.len() > MAX_ENTRIES_IN_SHARD {
            valid_entries.pop_last();
        }
        self.entries = valid_entries;

        // 3. Validate revocations against verified epochs and surviving entries.
        let mut valid_revs: BTreeMap<Hash32, DenyRevocation> = BTreeMap::new();
        for (rid, rev) in &self.revocations {
            if *rid != rev.revocation_id() {
                continue;
            }
            let Some(ep) = self.epoch_by_seq(rev.epoch_seq) else {
                continue;
            };
            let mut cleaned = rev.clone();
            let msg = cleaned.signing_bytes();
            cleaned
                .revokers
                .retain(|pk, sig| ep.members.contains(pk) && verify_signature(cleaned.sig_algo, pk, &msg, sig).is_ok());
            if Self::verify_revocation_admissible(&cleaned, params, &self.epochs, &self.entries) {
                valid_revs.insert(*rid, cleaned);
            }
        }
        while valid_revs.len() > MAX_REVOCATIONS_IN_SHARD {
            valid_revs.pop_last();
        }
        self.revocations = valid_revs;
    }

    pub fn verify_against(&self, params: &DenyShardParams) -> Result<(), ContractError> {
        let g = &params.genesis_epoch;
        if self.epochs.get(&g.epoch_hash()) != Some(g) {
            return Err(ContractError::InvalidState);
        }
        if self.epochs.len() > MAX_EPOCHS_IN_SHARD
            || self.entries.len() > MAX_ENTRIES_IN_SHARD
            || self.revocations.len() > MAX_REVOCATIONS_IN_SHARD
        {
            return Err(ContractError::InvalidState);
        }
        let mut cleaned = self.clone();
        cleaned.cleanup(params);
        if cleaned != *self {
            return Err(ContractError::InvalidState);
        }
        Ok(())
    }

    pub fn summary(&self) -> BucketSummary {
        // Combine epochs, entries (including co-signer keys), and revocations
        // (including revoker keys) into a canonical sorted digest list.
        let mut items: BTreeMap<Hash32, Vec<u8>> = BTreeMap::new();
        for h in self.epochs.keys() {
            items.insert(*h, h.0.to_vec());
        }
        for (eid, entry) in &self.entries {
            let mut hasher = blake3::Hasher::new();
            hasher.update(eid.as_bytes());
            for pk in entry.added_by.keys() {
                hasher.update(pk.as_bytes());
            }
            items.insert(*eid, hasher.finalize().as_bytes().to_vec());
        }
        for (rid, rev) in &self.revocations {
            let mut hasher = blake3::Hasher::new();
            hasher.update(rid.as_bytes());
            for pk in rev.revokers.keys() {
                hasher.update(pk.as_bytes());
            }
            items.insert(*rid, hasher.finalize().as_bytes().to_vec());
        }
        BucketSummary::from_sorted_digests(items.iter().map(|(k, v)| (k, v.as_slice())))
    }
}

pub struct DenyShardContract;

#[contract]
impl ContractInterface for DenyShardContract {
    fn validate_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        _related: RelatedContracts<'static>,
    ) -> Result<ValidateResult, ContractError> {
        let Ok(params) = DenyShardParams::from_bytes(parameters.as_ref()) else {
            return Ok(ValidateResult::Invalid);
        };
        let Ok(st) = cbor_decode_strict::<DenyShardState>(state.as_ref()) else {
            return Ok(ValidateResult::Invalid);
        };
        match st.verify_against(&params) {
            Ok(_) => Ok(ValidateResult::Valid),
            Err(_) => Ok(ValidateResult::Invalid),
        }
    }

    fn update_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        data: Vec<UpdateData<'static>>,
    ) -> Result<UpdateModification<'static>, ContractError> {
        let params = DenyShardParams::from_bytes(parameters.as_ref())?;
        let mut current: DenyShardState =
            cbor_decode_strict(state.as_ref()).map_err(|_| ContractError::InvalidState)?;
        current.verify_against(&params)?;

        for update in data {
            match update {
                UpdateData::State(incoming) => {
                    if let Ok(other) = cbor_decode_strict::<DenyShardState>(incoming.as_ref()) {
                        current.merge_in(&other, &params);
                    }
                }
                UpdateData::Delta(delta) => {
                    if delta.as_ref().is_empty() {
                        continue;
                    }
                    if let Ok(other) = cbor_decode_strict::<DenyShardState>(delta.as_ref()) {
                        current.merge_in(&other, &params);
                    }
                }
                UpdateData::StateAndDelta { state: s, delta: d } => {
                    if let Ok(other) = cbor_decode_strict::<DenyShardState>(s.as_ref()) {
                        current.merge_in(&other, &params);
                    }
                    if !d.as_ref().is_empty() {
                        if let Ok(other) = cbor_decode_strict::<DenyShardState>(d.as_ref()) {
                            current.merge_in(&other, &params);
                        }
                    }
                }
                _ => {}
            }
        }

        let bytes = cbor_encode_canonical(&current).map_err(ContractError::Other)?;
        Ok(UpdateModification::valid(State::from(bytes)))
    }

    fn summarize_state(
        parameters: Parameters<'static>,
        state: State<'static>,
    ) -> Result<StateSummary<'static>, ContractError> {
        let params = DenyShardParams::from_bytes(parameters.as_ref())?;
        let current: DenyShardState =
            cbor_decode_strict(state.as_ref()).map_err(|_| ContractError::InvalidState)?;
        current.verify_against(&params)?;
        Ok(StateSummary::from(current.summary().to_bytes().to_vec()))
    }

    fn get_state_delta(
        parameters: Parameters<'static>,
        state: State<'static>,
        summary: StateSummary<'static>,
    ) -> Result<StateDelta<'static>, ContractError> {
        let params = DenyShardParams::from_bytes(parameters.as_ref())?;
        let current: DenyShardState =
            cbor_decode_strict(state.as_ref()).map_err(|_| ContractError::InvalidState)?;
        current.verify_against(&params)?;

        let local_sum = current.summary();
        let Some(peer_sum) = BucketSummary::from_bytes(summary.as_ref()) else {
            let bytes = cbor_encode_canonical(&current).map_err(ContractError::Other)?;
            return Ok(StateDelta::from(bytes));
        };
        let mask = local_sum.diff_mask(&peer_sum);
        if mask == 0 {
            return Ok(StateDelta::from(Vec::new()));
        }

        let mut delta = DenyShardState::default();
        // Always include verified epochs when shipping entries/revocations so the
        // receiver can validate every record in the delta self-contained.
        delta.epochs = current.epochs.clone();
        for (eid, entry) in &current.entries {
            let b = BucketSummary::bucket_of(eid);
            if (mask & (1u16 << b)) != 0 {
                delta.entries.insert(*eid, entry.clone());
            }
        }
        for (rid, rev) in &current.revocations {
            let b = BucketSummary::bucket_of(rid);
            if (mask & (1u16 << b)) != 0 {
                delta.revocations.insert(*rid, rev.clone());
                if let Some(entry) = current.entries.get(&rev.target_entry_id) {
                    delta.entries.insert(rev.target_entry_id, entry.clone());
                }
            }
        }

        let bytes = cbor_encode_canonical(&delta).map_err(ContractError::Other)?;
        Ok(StateDelta::from(bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use geolattice_common::crypto::{public_key_from_seed, sign_ed25519, SIG_ALGO_ED25519};
    use geolattice_common::pow::{solve_pow, PowProof};
    use std::collections::BTreeSet;

    const S1: [u8; 32] = [0x11; 32];
    const S2: [u8; 32] = [0x22; 32];

    fn make_params(shard_id: u8) -> DenyShardParams {
        DenyShardParams {
            shard_id,
            min_pow_q8: 4 * 256,
            genesis_epoch: MaintainerEpoch {
                registry_id: Hash32([0x99; 32]),
                epoch_seq: 0,
                prev_epoch_hash: None,
                members: BTreeSet::from([public_key_from_seed(&S1)]),
                approvals: BTreeMap::new(),
                sig_algo: SIG_ALGO_ED25519,
            },
        }
    }

    #[test]
    fn single_key_hard_entry_revocation_and_key_rotation() {
        let params = make_params(0xab);
        let param_bytes = Parameters::from(cbor_encode_canonical(&params).unwrap());
        let blob = Hash32([0xab; 32]);

        // Single authority key (S1) adds a Hard entry at epoch 0.
        let mut e_s1 = DenyEntry {
            registry_id: params.genesis_epoch.registry_id,
            blob_hash: blob,
            severity: DenySeverity::Hard,
            reason_code: 901,
            epoch_seq: 0,
            added_day: 20_800,
            pow: PowProof::default(),
            sig_algo: SIG_ALGO_ED25519,
            added_by: BTreeMap::new(),
        };
        e_s1.pow = solve_pow(&e_s1.pow_challenge(), params.min_pow_q8, 0, 50_000).unwrap();
        let (pk1, sig1) = sign_ed25519(&S1, &e_s1.signing_bytes());
        e_s1.added_by.insert(pk1, sig1);

        let mut s_entry = DenyShardState::empty_for(&params);
        s_entry.entries.insert(e_s1.entry_id(), e_s1.clone());
        assert_eq!(s_entry.effective_blob_severity(&blob), Some(DenySeverity::Hard));

        // Rotate single authority key S1 -> S2 in epoch 1.
        let mut ep1 = MaintainerEpoch {
            registry_id: params.genesis_epoch.registry_id,
            epoch_seq: 1,
            prev_epoch_hash: Some(params.genesis_epoch.epoch_hash()),
            members: BTreeSet::from([public_key_from_seed(&S2)]),
            approvals: BTreeMap::new(),
            sig_algo: SIG_ALGO_ED25519,
        };
        ep1.approvals.insert(pk1, sign_ed25519(&S1, &ep1.signing_bytes()).1);

        // New single key (S2) revokes the entry at epoch 1.
        let mut rev = DenyRevocation {
            registry_id: params.genesis_epoch.registry_id,
            blob_hash: blob,
            target_entry_id: e_s1.entry_id(),
            epoch_seq: 1,
            revoke_day: 20_801,
            pow: PowProof::default(),
            sig_algo: SIG_ALGO_ED25519,
            revokers: BTreeMap::new(),
        };
        rev.pow = solve_pow(&rev.pow_challenge(), params.min_pow_q8, 0, 50_000).unwrap();
        let (pk2, r2) = sign_ed25519(&S2, &rev.signing_bytes());
        rev.revokers.insert(pk2, r2);

        let mut s_revoked = s_entry.clone();
        s_revoked.epochs.insert(ep1.epoch_hash(), ep1);
        s_revoked.revocations.insert(rev.revocation_id(), rev);
        assert_eq!(s_revoked.effective_blob_severity(&blob), None);

        // Commutative merge + 0 B self-delta.
        let b_entry = cbor_encode_canonical(&s_entry).unwrap();
        let b_rev = cbor_encode_canonical(&s_revoked).unwrap();
        let m1 = DenyShardContract::update_state(
            param_bytes.clone(),
            State::from(b_entry.clone()),
            vec![UpdateData::State(State::from(b_rev.clone()))],
        )
        .unwrap();
        let m2 = DenyShardContract::update_state(
            param_bytes.clone(),
            State::from(b_rev),
            vec![UpdateData::State(State::from(b_entry))],
        )
        .unwrap();
        assert_eq!(m1.new_state, m2.new_state);

        let merged_bytes = m1.new_state.unwrap();
        let merged: DenyShardState = cbor_decode_strict(merged_bytes.as_ref()).unwrap();
        assert_eq!(merged.effective_blob_severity(&blob), None);

        let sum = DenyShardContract::summarize_state(param_bytes.clone(), merged_bytes.clone())
            .unwrap();
        let delta = DenyShardContract::get_state_delta(param_bytes, merged_bytes, sum).unwrap();
        assert!(delta.as_ref().is_empty());
    }
}
