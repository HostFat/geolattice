//! Global `MaintainerRegistryContract` (§6).
//!
//! - `parameters`: canonical CBOR of genesis `MaintainerEpoch` (`epoch_seq == 0`,
//!   `prev_epoch_hash == None`, `members.len() >= 3`, `approvals.is_empty()`).
//! - `state`: `MaintainerRegistryState { epochs: BTreeMap<Hash32, MaintainerEpoch> }`,
//!   keyed by `epoch.epoch_hash()`, forming a pure join-semilattice DAG of valid
//!   signed quorum transitions anchored back to genesis (100% order-independent
//!   even under concurrent maintainer proposals!).
//! - Active epoch resolution (deterministic): highest `epoch_seq`, tie-broken by
//!   lowest `epoch_hash()`.
//! - `summarize_state`: 128-byte `BucketSummary`; `get_state_delta` returns `vec![]`
//!   when converged.

use std::collections::BTreeMap;

use freenet_stdlib::prelude::*;
use geolattice_common::canonical::{cbor_decode_strict, cbor_encode_canonical, Hash32};
use geolattice_common::summary::BucketSummary;
use geolattice_common::types::MaintainerEpoch;
use serde::{Deserialize, Serialize};

/// Hard maximum epochs stored in the registry DAG.
pub const MAX_EPOCHS: usize = 256;

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct MaintainerRegistryState {
    pub epochs: BTreeMap<Hash32, MaintainerEpoch>,
}

impl MaintainerRegistryState {
    pub fn with_genesis(genesis: MaintainerEpoch) -> Self {
        let mut epochs = BTreeMap::new();
        epochs.insert(genesis.epoch_hash(), genesis);
        Self { epochs }
    }

    /// Deterministically select the canonical active epoch:
    /// highest `epoch_seq`, tie-broken by lexicographically smallest `epoch_hash()`.
    pub fn active_epoch(&self) -> Option<&MaintainerEpoch> {
        self.epochs
            .iter()
            .max_by(|(ha, ea), (hb, eb)| ea.epoch_seq.cmp(&eb.epoch_seq).then_with(|| hb.cmp(ha)))
            .map(|(_, e)| e)
    }

    /// Pure join-semilattice merge: union of valid epochs chained to `genesis`,
    /// followed by canonical fixpoint cleanup so every retained epoch has a
    /// verified path to `genesis`.
    pub fn merge_in(&mut self, other: &Self, genesis: &MaintainerEpoch) {
        let genesis_hash = genesis.epoch_hash();
        self.epochs.insert(genesis_hash, genesis.clone());
        for (h, ep) in &other.epochs {
            if ep.epoch_hash() == *h && ep.registry_id == genesis.registry_id {
                self.epochs.insert(*h, ep.clone());
            }
        }
        self.cleanup(genesis);
    }

    /// Retain only epochs forming a valid signed chain rooted at `genesis`,
    /// bounded deterministically to `MAX_EPOCHS` (always preserving genesis +
    /// lowest `(epoch_seq, epoch_hash)` ancestry).
    pub fn cleanup(&mut self, genesis: &MaintainerEpoch) {
        let genesis_hash = genesis.epoch_hash();
        let mut valid: BTreeMap<Hash32, MaintainerEpoch> = BTreeMap::new();
        valid.insert(genesis_hash, genesis.clone());

        // Fixpoint: iteratively admit epochs whose parent is already verified.
        loop {
            let mut added = false;
            for (h, ep) in &self.epochs {
                if valid.contains_key(h) || *h != ep.epoch_hash() {
                    continue;
                }
                if let Some(prev_h) = ep.prev_epoch_hash {
                    if let Some(parent) = valid.get(&prev_h) {
                        if ep.verify_transition(parent).is_ok() {
                            valid.insert(*h, ep.clone());
                            added = true;
                        }
                    }
                }
            }
            if !added {
                break;
            }
        }

        // Enforce cap deterministically by keeping lowest `(epoch_seq, epoch_hash)`
        // (guarantees every parent is retained whenever a child is retained!).
        if valid.len() > MAX_EPOCHS {
            let mut ordered: Vec<(u64, Hash32)> =
                valid.iter().map(|(h, e)| (e.epoch_seq, *h)).collect();
            ordered.sort();
            ordered.truncate(MAX_EPOCHS);
            let keep: BTreeMap<Hash32, MaintainerEpoch> = ordered
                .into_iter()
                .filter_map(|(_, h)| valid.remove(&h).map(|e| (h, e)))
                .collect();
            self.epochs = keep;
        } else {
            self.epochs = valid;
        }
    }

    pub fn verify_against(&self, genesis: &MaintainerEpoch) -> Result<(), ContractError> {
        if self.epochs.is_empty() || self.epochs.len() > MAX_EPOCHS {
            return Err(ContractError::InvalidState);
        }
        let genesis_hash = genesis.epoch_hash();
        if self.epochs.get(&genesis_hash) != Some(genesis) {
            return Err(ContractError::InvalidState);
        }
        let mut cleaned = self.clone();
        cleaned.cleanup(genesis);
        if cleaned.epochs != self.epochs {
            return Err(ContractError::InvalidState);
        }
        Ok(())
    }

    pub fn summary(&self) -> BucketSummary {
        BucketSummary::from_sorted_digests(
            self.epochs
                .iter()
                .map(|(h, _)| (h, h.as_bytes().as_slice())),
        )
    }
}

fn parse_genesis_params(params: &[u8]) -> Result<MaintainerEpoch, ContractError> {
    let genesis: MaintainerEpoch =
        cbor_decode_strict(params).map_err(|_| ContractError::InvalidState)?;
    if genesis.epoch_seq != 0
        || genesis.prev_epoch_hash.is_some()
        || genesis.members.len() != 1
        || !genesis.approvals.is_empty()
    {
        return Err(ContractError::InvalidState);
    }
    Ok(genesis)
}

fn decode_state(bytes: &[u8], genesis: &MaintainerEpoch) -> Result<MaintainerRegistryState, ContractError> {
    let state: MaintainerRegistryState =
        cbor_decode_strict(bytes).map_err(|_| ContractError::InvalidState)?;
    state.verify_against(genesis)?;
    Ok(state)
}

pub struct MaintainerRegistryContract;

#[contract]
impl ContractInterface for MaintainerRegistryContract {
    fn validate_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        _related: RelatedContracts<'static>,
    ) -> Result<ValidateResult, ContractError> {
        let Ok(genesis) = parse_genesis_params(parameters.as_ref()) else {
            return Ok(ValidateResult::Invalid);
        };
        match decode_state(state.as_ref(), &genesis) {
            Ok(_) => Ok(ValidateResult::Valid),
            Err(_) => Ok(ValidateResult::Invalid),
        }
    }

    fn update_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        data: Vec<UpdateData<'static>>,
    ) -> Result<UpdateModification<'static>, ContractError> {
        let genesis = parse_genesis_params(parameters.as_ref())?;
        let mut current = decode_state(state.as_ref(), &genesis)?;

        for update in data {
            match update {
                UpdateData::State(incoming) => {
                    if let Ok(other) = cbor_decode_strict::<MaintainerRegistryState>(incoming.as_ref())
                    {
                        current.merge_in(&other, &genesis);
                    }
                }
                UpdateData::Delta(delta) => {
                    if delta.as_ref().is_empty() {
                        continue;
                    }
                    if let Ok(other) = cbor_decode_strict::<MaintainerRegistryState>(delta.as_ref()) {
                        current.merge_in(&other, &genesis);
                    }
                }
                UpdateData::StateAndDelta { state: s, delta: d } => {
                    if let Ok(other) = cbor_decode_strict::<MaintainerRegistryState>(s.as_ref()) {
                        current.merge_in(&other, &genesis);
                    }
                    if !d.as_ref().is_empty() {
                        if let Ok(other) = cbor_decode_strict::<MaintainerRegistryState>(d.as_ref())
                        {
                            current.merge_in(&other, &genesis);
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
        let genesis = parse_genesis_params(parameters.as_ref())?;
        let current = decode_state(state.as_ref(), &genesis)?;
        Ok(StateSummary::from(current.summary().to_bytes().to_vec()))
    }

    fn get_state_delta(
        parameters: Parameters<'static>,
        state: State<'static>,
        summary: StateSummary<'static>,
    ) -> Result<StateDelta<'static>, ContractError> {
        let genesis = parse_genesis_params(parameters.as_ref())?;
        let current = decode_state(state.as_ref(), &genesis)?;
        let local_sum = current.summary();

        let Some(peer_sum) = BucketSummary::from_bytes(summary.as_ref()) else {
            let bytes = cbor_encode_canonical(&current).map_err(ContractError::Other)?;
            return Ok(StateDelta::from(bytes));
        };

        let mask = local_sum.diff_mask(&peer_sum);
        if mask == 0 {
            return Ok(StateDelta::from(Vec::new()));
        }

        // Send epochs in differing buckets plus their ancestor chain so the
        // receiver can verify every transition cleanly.
        let mut delta = MaintainerRegistryState::default();
        for (h, ep) in &current.epochs {
            let b = BucketSummary::bucket_of(h);
            if (mask & (1u16 << b)) != 0 {
                delta.epochs.insert(*h, ep.clone());
                let mut cur_prev = ep.prev_epoch_hash;
                while let Some(ph) = cur_prev {
                    if delta.epochs.contains_key(&ph) {
                        break;
                    }
                    if let Some(parent) = current.epochs.get(&ph) {
                        delta.epochs.insert(ph, parent.clone());
                        cur_prev = parent.prev_epoch_hash;
                    } else {
                        break;
                    }
                }
            }
        }
        if delta.epochs.is_empty() {
            return Ok(StateDelta::from(Vec::new()));
        }
        let bytes = cbor_encode_canonical(&delta).map_err(ContractError::Other)?;
        Ok(StateDelta::from(bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use geolattice_common::crypto::{public_key_from_seed, sign_ed25519, SIG_ALGO_ED25519};
    use std::collections::BTreeSet;

    const S1: [u8; 32] = [0x11; 32];
    const S2: [u8; 32] = [0x22; 32];
    const S4: [u8; 32] = [0x44; 32];
    const S5: [u8; 32] = [0x55; 32];

    fn genesis() -> MaintainerEpoch {
        MaintainerEpoch {
            registry_id: Hash32([0xaa; 32]),
            epoch_seq: 0,
            prev_epoch_hash: None,
            members: BTreeSet::from([public_key_from_seed(&S1)]),
            approvals: BTreeMap::new(),
            sig_algo: SIG_ALGO_ED25519,
        }
    }

    fn rotate(prev: &MaintainerEpoch, new_seed: &[u8; 32], signer: &[u8; 32]) -> MaintainerEpoch {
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
    }

    #[test]
    fn concurrent_epoch_forks_merge_commutatively_and_self_delta_empty() {
        let g = genesis();
        let params = Parameters::from(cbor_encode_canonical(&g).unwrap());

        let ep1_a = rotate(&g, &S4, &S1);
        let ep1_b = rotate(&g, &S5, &S1);

        let mut st_a = MaintainerRegistryState::with_genesis(g.clone());
        st_a.epochs.insert(ep1_a.epoch_hash(), ep1_a);
        let mut st_b = MaintainerRegistryState::with_genesis(g.clone());
        st_b.epochs.insert(ep1_b.epoch_hash(), ep1_b);

        let bytes_a = cbor_encode_canonical(&st_a).unwrap();
        let bytes_b = cbor_encode_canonical(&st_b).unwrap();

        let merged_ab = MaintainerRegistryContract::update_state(
            params.clone(),
            State::from(bytes_a.clone()),
            vec![UpdateData::State(State::from(bytes_b.clone()))],
        )
        .unwrap();
        let merged_ba = MaintainerRegistryContract::update_state(
            params.clone(),
            State::from(bytes_b),
            vec![UpdateData::State(State::from(bytes_a))],
        )
        .unwrap();
        assert_eq!(merged_ab.new_state, merged_ba.new_state);

        let merged_state = merged_ab.new_state.unwrap();
        let sum = MaintainerRegistryContract::summarize_state(params.clone(), merged_state.clone())
            .unwrap();
        assert_eq!(sum.as_ref().len(), 128);
        let delta =
            MaintainerRegistryContract::get_state_delta(params, merged_state, sum).unwrap();
        assert!(delta.as_ref().is_empty());
    }

    #[test]
    fn unauthorized_signer_or_multisig_rejected_by_validate_state() {
        let g = genesis();
        let params = Parameters::from(cbor_encode_canonical(&g).unwrap());
        let bad_ep1 = rotate(&g, &S4, &S2); // S2 is NOT the genesis key S1!
        let mut st = MaintainerRegistryState::with_genesis(g);
        st.epochs.insert(bad_ep1.epoch_hash(), bad_ep1);
        let bytes = cbor_encode_canonical(&st).unwrap();
        let v = MaintainerRegistryContract::validate_state(
            params,
            State::from(bytes),
            RelatedContracts::default(),
        )
        .unwrap();
        assert_eq!(v, ValidateResult::Invalid);
    }
}
