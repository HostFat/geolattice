//! `PowSignalContract` — Ownerless 72-hour epoch `Deboost / Defend` PoW signal
//! contract (inspired by Fora's `fora-pow-signal-contract`).
//!
//! Guarantees:
//! - Zero global creator authority and zero wall-clock inside `validate_state`.
//! - Time is sharded via immutable `PowSignalParams { scope, epoch_72h, salt }`.
//! - Exact join-semilattice CRDT:
//!   * Per-target ballots pruned by intrinsic `(work_units DESC, ballot_id ASC)` -> strictly associative!
//!   * Target map capped at `MAX_TARGETS_PER_SHARD` by intrinsic `target_id` min -> strictly associative!
//! - 128 B `BucketSummary`, 0 B self-delta.

use std::collections::BTreeMap;

use freenet_stdlib::prelude::*;
use geolattice_common::canonical::{cbor_decode_strict, cbor_encode_canonical, Hash32};
use geolattice_common::fora_gov::{PowSignalBallot, PowSignalDirection, PowSignalParams};
use geolattice_common::summary::BucketSummary;
use serde::{Deserialize, Serialize};

pub const MAX_TARGETS_PER_SHARD: usize = 256;
pub const MAX_BALLOTS_PER_SIDE: usize = 48;

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct TargetBallots {
    pub deboost: BTreeMap<Hash32, PowSignalBallot>,
    pub defend: BTreeMap<Hash32, PowSignalBallot>,
}

fn keep_top_ballots(map: &mut BTreeMap<Hash32, PowSignalBallot>, params: &PowSignalParams) {
    if map.len() <= MAX_BALLOTS_PER_SIDE {
        return;
    }
    let mut ranked: Vec<(u64, Hash32)> = map
        .iter()
        .map(|(bid, b)| (b.work_units(params), *bid))
        .collect();
    ranked.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    let keep: std::collections::BTreeSet<Hash32> = ranked
        .into_iter()
        .take(MAX_BALLOTS_PER_SIDE)
        .map(|(_, bid)| bid)
        .collect();
    map.retain(|bid, _| keep.contains(bid));
}

fn keep_first_n<K: Ord + Clone, V>(map: &mut BTreeMap<K, V>, max_len: usize) {
    while map.len() > max_len {
        if let Some(last) = map.keys().next_back().cloned() {
            map.remove(&last);
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct PowSignalState {
    pub targets: BTreeMap<Hash32, TargetBallots>,
}

impl PowSignalState {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn insert_ballot(&mut self, ballot: PowSignalBallot, params: &PowSignalParams) -> bool {
        if ballot.verify_self(params).is_err() {
            return false;
        }
        let bid = ballot.ballot_id(params);
        let entry = self.targets.entry(ballot.target_id).or_default();
        match ballot.direction {
            PowSignalDirection::Deboost => {
                entry.deboost.insert(bid, ballot);
                keep_top_ballots(&mut entry.deboost, params);
            }
            PowSignalDirection::Defend => {
                entry.defend.insert(bid, ballot);
                keep_top_ballots(&mut entry.defend, params);
            }
        }
        keep_first_n(&mut self.targets, MAX_TARGETS_PER_SHARD);
        true
    }

    pub fn totals_for(&self, target_id: &Hash32, params: &PowSignalParams) -> (u64, u64) {
        match self.targets.get(target_id) {
            None => (0, 0),
            Some(tb) => (
                tb.deboost.values().map(|b| b.work_units(params)).sum(),
                tb.defend.values().map(|b| b.work_units(params)).sum(),
            ),
        }
    }

    pub fn validate(&self, params: &PowSignalParams) -> bool {
        if params.verify().is_err() || self.targets.len() > MAX_TARGETS_PER_SHARD {
            return false;
        }
        for (tid, tb) in &self.targets {
            if tb.deboost.is_empty() && tb.defend.is_empty() {
                return false;
            }
            if tb.deboost.len() > MAX_BALLOTS_PER_SIDE || tb.defend.len() > MAX_BALLOTS_PER_SIDE {
                return false;
            }
            for (bid, b) in &tb.deboost {
                if &b.target_id != tid
                    || b.direction != PowSignalDirection::Deboost
                    || &b.ballot_id(params) != bid
                    || b.verify_self(params).is_err()
                {
                    return false;
                }
            }
            for (bid, b) in &tb.defend {
                if &b.target_id != tid
                    || b.direction != PowSignalDirection::Defend
                    || &b.ballot_id(params) != bid
                    || b.verify_self(params).is_err()
                {
                    return false;
                }
            }
        }
        true
    }

    pub fn validate_incremental(&self, existing: &Self, params: &PowSignalParams) -> bool {
        if params.verify().is_err() || self.targets.len() > MAX_TARGETS_PER_SHARD {
            return false;
        }
        for (tid, tb) in &self.targets {
            if tb.deboost.is_empty() && tb.defend.is_empty() {
                return false;
            }
            if tb.deboost.len() > MAX_BALLOTS_PER_SIDE || tb.defend.len() > MAX_BALLOTS_PER_SIDE {
                return false;
            }
            let ex_tb = existing.targets.get(tid);
            for (bid, b) in &tb.deboost {
                if ex_tb.and_then(|e| e.deboost.get(bid)) == Some(b) {
                    continue;
                }
                if &b.target_id != tid
                    || b.direction != PowSignalDirection::Deboost
                    || &b.ballot_id(params) != bid
                    || b.verify_self(params).is_err()
                {
                    return false;
                }
            }
            for (bid, b) in &tb.defend {
                if ex_tb.and_then(|e| e.defend.get(bid)) == Some(b) {
                    continue;
                }
                if &b.target_id != tid
                    || b.direction != PowSignalDirection::Defend
                    || &b.ballot_id(params) != bid
                    || b.verify_self(params).is_err()
                {
                    return false;
                }
            }
        }
        true
    }

    pub fn merge_in_place(&mut self, other: Self, params: &PowSignalParams) -> bool {
        let mut changed = false;
        for (tid, tb) in other.targets {
            let entry = self.targets.entry(tid).or_default();
            for (bid, b) in tb.deboost {
                if let std::collections::btree_map::Entry::Vacant(v) = entry.deboost.entry(bid) {
                    v.insert(b);
                    changed = true;
                }
            }
            for (bid, b) in tb.defend {
                if let std::collections::btree_map::Entry::Vacant(v) = entry.defend.entry(bid) {
                    v.insert(b);
                    changed = true;
                }
            }
            keep_top_ballots(&mut entry.deboost, params);
            keep_top_ballots(&mut entry.defend, params);
        }
        let targets_before = self.targets.len();
        self.targets
            .retain(|_, tb| !tb.deboost.is_empty() || !tb.defend.is_empty());
        if self.targets.len() != targets_before {
            changed = true;
        }
        keep_first_n(&mut self.targets, MAX_TARGETS_PER_SHARD);
        changed
    }

    pub fn summary(&self) -> BucketSummary {
        let mut items: Vec<(Hash32, [u8; 32])> = Vec::with_capacity(self.targets.len());
        for (tid, tb) in &self.targets {
            let enc = cbor_encode_canonical(tb).unwrap_or_default();
            items.push((*tid, *blake3::hash(&enc).as_bytes()));
        }
        items.sort_unstable();
        BucketSummary::from_sorted_digests(items.iter().map(|(k, d)| (k, d.as_slice())))
    }

    pub fn delta_for_mask(&self, mask: u16) -> Option<Self> {
        if mask == 0 {
            return None;
        }
        let mut delta = Self::empty();
        for (tid, tb) in &self.targets {
            if (mask & (1u16 << BucketSummary::bucket_of(tid))) != 0 {
                delta.targets.insert(*tid, tb.clone());
            }
        }
        if delta.targets.is_empty() {
            None
        } else {
            Some(delta)
        }
    }
}

pub struct PowSignalContract;

#[contract(update_validates)]
impl ContractInterface for PowSignalContract {
    fn validate_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        _related: RelatedContracts<'static>,
    ) -> Result<ValidateResult, ContractError> {
        let params: PowSignalParams =
            cbor_decode_strict(parameters.as_ref()).map_err(|_| ContractError::InvalidState)?;
        let decoded: PowSignalState = match cbor_decode_strict(state.as_ref()) {
            Ok(s) => s,
            Err(_) => return Ok(ValidateResult::Invalid),
        };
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
        let params: PowSignalParams =
            cbor_decode_strict(parameters.as_ref()).map_err(|_| ContractError::InvalidState)?;
        let mut current: PowSignalState =
            cbor_decode_strict(state.as_ref()).map_err(|_| ContractError::InvalidState)?;
        let mut changed = false;
        for item in data {
            let chunks: [&[u8]; 2] = match &item {
                UpdateData::State(s) => [s.as_ref(), &[]],
                UpdateData::Delta(d) => [d.as_ref(), &[]],
                UpdateData::StateAndDelta { state, delta } => [state.as_ref(), delta.as_ref()],
                _ => continue,
            };
            for raw in chunks {
                if raw.is_empty() {
                    continue;
                }
                let incoming: PowSignalState =
                    cbor_decode_strict(raw).map_err(|_| ContractError::InvalidUpdate)?;
                if !incoming.validate_incremental(&current, &params) {
                    return Err(ContractError::InvalidUpdate);
                }
                if current.merge_in_place(incoming, &params) {
                    changed = true;
                }
            }
        }
        if !changed {
            Ok(UpdateModification::valid(state))
        } else {
            let encoded =
                cbor_encode_canonical(&current).map_err(|_| ContractError::InvalidUpdate)?;
            Ok(UpdateModification::valid(State::from(encoded)))
        }
    }

    fn summarize_state(
        _parameters: Parameters<'static>,
        state: State<'static>,
    ) -> Result<StateSummary<'static>, ContractError> {
        let decoded: PowSignalState =
            cbor_decode_strict(state.as_ref()).map_err(|_| ContractError::InvalidState)?;
        Ok(StateSummary::from(decoded.summary().to_bytes().to_vec()))
    }

    fn get_state_delta(
        _parameters: Parameters<'static>,
        state: State<'static>,
        summary: StateSummary<'static>,
    ) -> Result<StateDelta<'static>, ContractError> {
        let decoded: PowSignalState =
            cbor_decode_strict(state.as_ref()).map_err(|_| ContractError::InvalidState)?;
        let remote =
            BucketSummary::from_bytes(summary.as_ref()).ok_or(ContractError::InvalidState)?;
        let mask = decoded.summary().diff_mask(&remote);
        match decoded.delta_for_mask(mask) {
            None => Ok(StateDelta::from(Vec::new())),
            Some(delta) => {
                let bytes =
                    cbor_encode_canonical(&delta).map_err(|_| ContractError::InvalidState)?;
                Ok(StateDelta::from(bytes))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use geolattice_common::fora_gov::{
        evaluate_signal_status, BtcBlockAnchor, PowSignalScope, SignalStatus, MIN_SIGNAL_POW_BITS,
    };
    use geolattice_common::pow::solve_pow;

    fn mine_ballot(
        params: &PowSignalParams,
        target_id: Hash32,
        direction: PowSignalDirection,
        ballot_salt: u64,
        bits: u8,
        btc_anchor: Option<BtcBlockAnchor>,
    ) -> PowSignalBallot {
        let mut b = PowSignalBallot {
            target_id,
            direction,
            ballot_salt,
            pow: geolattice_common::pow::PowProof {
                algo: geolattice_common::pow::POW_ALGO_BLAKE3,
                nonce: 0,
            },
            btc_anchor,
        };
        let ch = b.challenge(params);
        b.pow = solve_pow(&ch, (bits as u16) * 256, 0, 5_000_000).expect("pow found");
        b
    }

    #[test]
    fn pow_signal_merge_laws_and_two_epoch_limbo() {
        let params = PowSignalParams {
            scope: PowSignalScope::LdiLayer,
            epoch_72h: 7000,
            salt: *b"geolattice-sig01",
        };
        let target = Hash32([0x42; 32]);
        let mut s1 = PowSignalState::empty();
        let mut s2 = PowSignalState::empty();

        // Three 19-bit Deboost ballots = 6 work units >= BASE_CONTEST_FLOOR_UNITS (6)
        for salt in 1u64..=3 {
            let b = mine_ballot(&params, target, PowSignalDirection::Deboost, salt, MIN_SIGNAL_POW_BITS + 1, None);
            assert!(s1.insert_ballot(b, &params));
        }
        let anchor = BtcBlockAnchor {
            height: 912_345,
            hash_prefix: [0x00, 0x00, 0xab, 0xcd, 0x12, 0x34, 0x56, 0x78],
        };
        let def = mine_ballot(&params, target, PowSignalDirection::Defend, 99, MIN_SIGNAL_POW_BITS, Some(anchor));
        assert!(s2.insert_ballot(def.clone(), &params));

        // Tampering with btc_anchor after mining must fail verification!
        let mut tampered = def.clone();
        tampered.btc_anchor = Some(BtcBlockAnchor { height: 912_346, hash_prefix: anchor.hash_prefix });
        assert!(tampered.verify_self(&params).is_err());

        // Invalid zero btc_anchor must fail verification!
        let mut bad_anchor = def;
        bad_anchor.btc_anchor = Some(BtcBlockAnchor { height: 0, hash_prefix: [0u8; 8] });
        assert!(bad_anchor.verify_self(&params).is_err());

        let mut ab = s1.clone();
        ab.merge_in_place(s2.clone(), &params);
        let mut ba = s2.clone();
        ba.merge_in_place(s1.clone(), &params);
        assert_eq!(ab, ba, "merge must be commutative");
        assert!(ab.validate(&params));

        let (deb, def_w) = ab.totals_for(&target, &params);
        assert!(deb >= 6 && def_w >= 1);
        assert_eq!(evaluate_signal_status(deb, def_w, 0, 0), SignalStatus::Contested);
        assert_eq!(evaluate_signal_status(deb, def_w, deb, def_w), SignalStatus::Deboosted);
        assert_eq!(evaluate_signal_status(deb, deb, deb, deb), SignalStatus::Normal);
    }
}
