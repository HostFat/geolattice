//! `SignalContract` — Unified civic & governance signal CRDT contract
//! (`Countersign`, `Dispute`, `Report`, `VoteUp`, `VoteDown`, `AbandonAck`,
//! `ForkMigrationAck`).
//!
//! Each `(kind, target_id, author_pk)` slot stores at most one active signal
//! merged by LWW `(seq, signal_id_min)`, with differentiated BLAKE3 `target_q8`
//! PoW floors (`report_pow_q8` for `Report`, `signal_pow_q8` for others).

use std::collections::BTreeMap;

use freenet_stdlib::prelude::*;
use geolattice_common::canonical::{
    cbor_decode_strict, cbor_encode_canonical, CanonicalWriter, Hash32, PubKey,
};
use geolattice_common::summary::BucketSummary;
use geolattice_common::types::SignalRecord;
use serde::{Deserialize, Serialize};

pub const DEFAULT_MAX_SIGNALS: u32 = 4_096;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SignalParams {
    pub layer_id: Hash32,
    pub signal_pow_q8: u16,
    pub report_pow_q8: u16,
    pub max_signals: u32,
}

impl SignalParams {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ContractError> {
        let params: Self = cbor_decode_strict(bytes).map_err(|_| ContractError::InvalidState)?;
        if params.max_signals == 0 || params.max_signals > 8_192 {
            return Err(ContractError::InvalidState);
        }
        Ok(params)
    }
}

pub type SignalSlotKey = (u8, Hash32, PubKey);

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct SignalState {
    pub signals: BTreeMap<SignalSlotKey, SignalRecord>,
}

fn keep_first_n<K: Ord + Clone, V>(map: &mut BTreeMap<K, V>, max_len: usize) {
    while map.len() > max_len {
        if let Some(last_key) = map.keys().next_back().cloned() {
            map.remove(&last_key);
        }
    }
}

fn slot_digest_key(slot: &SignalSlotKey) -> Hash32 {
    let mut w = CanonicalWriter::with_domain(b"geolattice:signal-slot:v1");
    w.write_u8(slot.0);
    w.write_fixed(slot.1.as_bytes());
    w.write_fixed(slot.2.as_bytes());
    w.hash_blake3()
}

fn signal_better(candidate: &SignalRecord, existing: &SignalRecord) -> bool {
    candidate.seq > existing.seq
        || (candidate.seq == existing.seq && candidate.signal_id() < existing.signal_id())
}

impl SignalState {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn validate(&self, params: &SignalParams) -> bool {
        if self.signals.len() > params.max_signals as usize {
            return false;
        }
        for (slot, sig) in &self.signals {
            if &sig.slot_key() != slot {
                return false;
            }
            if sig
                .verify_self(&params.layer_id, params.signal_pow_q8, params.report_pow_q8)
                .is_err()
            {
                return false;
            }
        }
        true
    }

    /// Incremental validation for `#[contract(update_validates)]`: verifies only
    /// incoming signals whose exact full value is not already in trusted `existing`.
    pub fn validate_incremental(&self, existing: &Self, params: &SignalParams) -> bool {
        if self.signals.len() > params.max_signals as usize {
            return false;
        }
        for (slot, sig) in &self.signals {
            if existing.signals.get(slot) == Some(sig) {
                continue;
            }
            if &sig.slot_key() != slot {
                return false;
            }
            if sig
                .verify_self(&params.layer_id, params.signal_pow_q8, params.report_pow_q8)
                .is_err()
            {
                return false;
            }
        }
        true
    }

    pub fn merge_in_place(&mut self, other: Self, params: &SignalParams) {
        for (slot, sig) in other.signals {
            match self.signals.get(&slot) {
                Some(existing) if !signal_better(&sig, existing) => {}
                _ => {
                    self.signals.insert(slot, sig);
                }
            }
        }
        keep_first_n(&mut self.signals, params.max_signals as usize);
    }

    pub fn summary(&self) -> BucketSummary {
        let mut items: Vec<(Hash32, Vec<u8>)> = Vec::with_capacity(self.signals.len());
        for (slot, sig) in &self.signals {
            items.push((
                slot_digest_key(slot),
                cbor_encode_canonical(sig).unwrap_or_default(),
            ));
        }
        items.sort_by(|a, b| a.0.cmp(&b.0));
        BucketSummary::from_sorted_digests(items.iter().map(|(k, v)| (k, v.as_slice())))
    }

    pub fn delta_for_mask(&self, mask: u16) -> Self {
        let mut delta = Self::empty();
        if mask == 0 {
            return delta;
        }
        for (slot, sig) in &self.signals {
            let dk = slot_digest_key(slot);
            if (mask & (1u16 << BucketSummary::bucket_of(&dk))) != 0 {
                delta.signals.insert(*slot, sig.clone());
            }
        }
        delta
    }
}

pub struct SignalContract;

#[contract(update_validates)]
impl ContractInterface for SignalContract {
    fn validate_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        _related: RelatedContracts<'static>,
    ) -> Result<ValidateResult, ContractError> {
        let params = SignalParams::from_bytes(parameters.as_ref())?;
        let decoded: SignalState =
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
        let params = SignalParams::from_bytes(parameters.as_ref())?;
        let mut current: SignalState =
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
                let incoming: SignalState =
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
        let params = SignalParams::from_bytes(parameters.as_ref())?;
        let decoded: SignalState =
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
        let params = SignalParams::from_bytes(parameters.as_ref())?;
        let decoded: SignalState =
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
    use geolattice_common::types::SignalKind;

    const ALICE: [u8; 32] = [0x11; 32];

    fn make_sig(
        layer_id: Hash32,
        kind: SignalKind,
        target: Hash32,
        seed: &[u8; 32],
        seq: u64,
        pow_q8: u16,
    ) -> SignalRecord {
        let mut rec = SignalRecord {
            layer_id,
            kind,
            target_id: target,
            author_pk: public_key_from_seed(seed),
            seq,
            declared_day: 20_800,
            reason_code: 1,
            payload_hash: None,
            pow: PowProof::default(),
            sig_algo: SIG_ALGO_ED25519,
            sig: Sig64::ZERO,
        };
        rec.pow = solve_pow(&rec.pow_challenge(), pow_q8, 0, 50_000).unwrap();
        rec.sig = sign_ed25519(seed, &rec.signing_bytes()).1;
        rec
    }

    #[test]
    fn signal_differentiated_report_pow_and_lww_merge() {
        let params = SignalParams {
            layer_id: Hash32([0xaa; 32]),
            signal_pow_q8: 5 * 256,
            report_pow_q8: 8 * 256,
            max_signals: 100,
        };
        let target = Hash32([0xbb; 32]);

        // Countersign passes at 5 bits
        let cs1 = make_sig(params.layer_id, SignalKind::Countersign, target, &ALICE, 1, 5 * 256);
        let cs2 = make_sig(params.layer_id, SignalKind::Countersign, target, &ALICE, 2, 5 * 256);

        let mut s1 = SignalState::empty();
        s1.signals.insert(cs1.slot_key(), cs1);
        assert!(s1.validate(&params));

        let mut s2 = SignalState::empty();
        s2.signals.insert(cs2.slot_key(), cs2.clone());
        assert!(s2.validate(&params));

        let mut m12 = s1.clone();
        m12.merge_in_place(s2.clone(), &params);
        let mut m21 = s2.clone();
        m21.merge_in_place(s1.clone(), &params);
        assert_eq!(m12, m21);
        assert_eq!(m12.signals.get(&cs2.slot_key()).unwrap().seq, 2);

        // Report with only 5-bit PoW must fail when report_pow_q8 = 8 bits!
        let weak_rep = make_sig(params.layer_id, SignalKind::Report, target, &ALICE, 1, 5 * 256);
        let mut s_weak = SignalState::empty();
        s_weak.signals.insert(weak_rep.slot_key(), weak_rep);
        // Only assert if the solved nonce did not accidentally hit 8 bits
        if !geolattice_common::pow::verify_pow(
            &s_weak.signals.values().next().unwrap().pow_challenge(),
            &s_weak.signals.values().next().unwrap().pow,
            8 * 256,
        ) {
            assert!(!s_weak.validate(&params));
        }

        // Report with 8-bit PoW passes!
        let strong_rep = make_sig(params.layer_id, SignalKind::Report, target, &ALICE, 1, 8 * 256);
        let mut s_ok = SignalState::empty();
        s_ok.signals.insert(strong_rep.slot_key(), strong_rep);
        assert!(s_ok.validate(&params));
    }
}
