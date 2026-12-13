//! Minimal deterministic join-semilattice contract for Phase 0 build
//! reproducibility and `fdev verify-merge` CI gate verification.
//!
//! Laws demonstrated and verified:
//! - Non-empty parameters (`16`-byte namespace) required by `--params`.
//! - Canonical `BTreeSet` state with manual byte-string CBOR encoding.
//! - Constant-size (`K = 16` buckets, 128-byte digest) `StateSummary`.
//! - Literally empty `StateDelta` (`vec![]`) for converged peers.
//! - Order-independent union merge with deterministic `Ord` cap.

use std::collections::BTreeSet;
use std::io::Cursor;

use freenet_stdlib::prelude::*;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Hard maximum entries per smoke contract instance.
pub const MAX_ENTRIES: usize = 256;
/// Fixed number of summary buckets (`entry[0] & 0x0f`).
pub const SUMMARY_BUCKETS: usize = 16;

/// Fixed 32-byte entry identifier encoded as a CBOR byte string (not an array).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct EntryId(pub [u8; 32]);

impl Serialize for EntryId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(&self.0)
    }
}

impl<'de> Deserialize<'de> for EntryId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = EntryId;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "a 32-byte entry id")
            }

            fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                let arr: [u8; 32] = v
                    .try_into()
                    .map_err(|_| E::invalid_length(v.len(), &self))?;
                Ok(EntryId(arr))
            }
        }
        deserializer.deserialize_bytes(Visitor)
    }
}

/// 16-byte immutable namespace parameter.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SmokeParams {
    pub namespace: [u8; 16],
}

impl SmokeParams {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ContractError> {
        let namespace: [u8; 16] = bytes
            .try_into()
            .map_err(|_| ContractError::InvalidState)?;
        Ok(Self { namespace })
    }
}

/// Canonical contract state: sorted set of 32-byte entry IDs.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct SmokeState {
    pub entries: BTreeSet<EntryId>,
}

impl SmokeState {
    pub fn to_bytes(&self) -> Result<Vec<u8>, ContractError> {
        let mut out = Vec::new();
        ciborium::into_writer(self, &mut out)
            .map_err(|e| ContractError::Other(format!("cbor encode: {e}")))?;
        Ok(out)
    }

    pub fn from_bytes_strict(bytes: &[u8]) -> Result<Self, ContractError> {
        if bytes.is_empty() {
            return Err(ContractError::InvalidState);
        }
        let mut cursor = Cursor::new(bytes);
        let state: Self = ciborium::from_reader(&mut cursor)
            .map_err(|_| ContractError::InvalidState)?;
        if (cursor.position() as usize) != bytes.len() {
            return Err(ContractError::InvalidState);
        }
        if state.entries.len() > MAX_ENTRIES {
            return Err(ContractError::InvalidState);
        }
        // Reject non-canonical encodings so merge(S, S) never rewrites valid bytes.
        let canonical = state.to_bytes()?;
        if canonical != bytes {
            return Err(ContractError::InvalidState);
        }
        Ok(state)
    }

    /// Join-semilattice merge: set union, deterministically capped to the
    /// lowest `MAX_ENTRIES` by `Ord` (associative, commutative, idempotent).
    pub fn merge_in(&mut self, other: &Self) {
        self.entries.extend(other.entries.iter().copied());
        while self.entries.len() > MAX_ENTRIES {
            self.entries.pop_last();
        }
    }

    /// Compute 16 fixed 8-byte bucket digests (128 bytes total).
    pub fn bucket_digests(&self) -> [[u8; 8]; SUMMARY_BUCKETS] {
        let mut hashers: [Option<blake3::Hasher>; SUMMARY_BUCKETS] = [const { None }; SUMMARY_BUCKETS];
        for id in &self.entries {
            let b = (id.0[0] & 0x0f) as usize;
            let h = hashers[b].get_or_insert_with(blake3::Hasher::new);
            h.update(&id.0);
        }
        let mut digests = [[0u8; 8]; SUMMARY_BUCKETS];
        for (idx, h_opt) in hashers.into_iter().enumerate() {
            if let Some(h) = h_opt {
                let hash = h.finalize();
                digests[idx].copy_from_slice(&hash.as_bytes()[..8]);
            }
        }
        digests
    }
}

pub struct NoopSmokeContract;

#[contract]
impl ContractInterface for NoopSmokeContract {
    fn validate_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        _related: RelatedContracts<'static>,
    ) -> Result<ValidateResult, ContractError> {
        if SmokeParams::from_bytes(parameters.as_ref()).is_err() {
            return Ok(ValidateResult::Invalid);
        }
        match SmokeState::from_bytes_strict(state.as_ref()) {
            Ok(_) => Ok(ValidateResult::Valid),
            Err(_) => Ok(ValidateResult::Invalid),
        }
    }

    fn update_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        data: Vec<UpdateData<'static>>,
    ) -> Result<UpdateModification<'static>, ContractError> {
        let _params = SmokeParams::from_bytes(parameters.as_ref())?;
        let mut current = SmokeState::from_bytes_strict(state.as_ref())?;

        for update in data {
            match update {
                UpdateData::State(incoming) => {
                    if let Ok(other) = SmokeState::from_bytes_strict(incoming.as_ref()) {
                        current.merge_in(&other);
                    }
                }
                UpdateData::Delta(delta) => {
                    if delta.as_ref().is_empty() {
                        continue;
                    }
                    if let Ok(other) = SmokeState::from_bytes_strict(delta.as_ref()) {
                        current.merge_in(&other);
                    }
                }
                UpdateData::StateAndDelta { state: s, delta: d } => {
                    if let Ok(other) = SmokeState::from_bytes_strict(s.as_ref()) {
                        current.merge_in(&other);
                    }
                    if !d.as_ref().is_empty() {
                        if let Ok(other) = SmokeState::from_bytes_strict(d.as_ref()) {
                            current.merge_in(&other);
                        }
                    }
                }
                _ => {}
            }
        }

        let new_bytes = current.to_bytes()?;
        Ok(UpdateModification::valid(State::from(new_bytes)))
    }

    fn summarize_state(
        parameters: Parameters<'static>,
        state: State<'static>,
    ) -> Result<StateSummary<'static>, ContractError> {
        let _params = SmokeParams::from_bytes(parameters.as_ref())?;
        let current = SmokeState::from_bytes_strict(state.as_ref())?;
        let digests = current.bucket_digests();
        let mut flat = Vec::with_capacity(SUMMARY_BUCKETS * 8);
        for d in digests {
            flat.extend_from_slice(&d);
        }
        Ok(StateSummary::from(flat))
    }

    fn get_state_delta(
        parameters: Parameters<'static>,
        state: State<'static>,
        summary: StateSummary<'static>,
    ) -> Result<StateDelta<'static>, ContractError> {
        let _params = SmokeParams::from_bytes(parameters.as_ref())?;
        let current = SmokeState::from_bytes_strict(state.as_ref())?;
        let local_digests = current.bucket_digests();

        let peer_bytes = summary.as_ref();
        if peer_bytes.len() != SUMMARY_BUCKETS * 8 {
            // Unknown/malformed summary: send full state if non-empty, else empty delta.
            if current.entries.is_empty() {
                return Ok(StateDelta::from(Vec::new()));
            }
            return Ok(StateDelta::from(current.to_bytes()?));
        }

        let mut diff_buckets = [false; SUMMARY_BUCKETS];
        let mut any_diff = false;
        for b in 0..SUMMARY_BUCKETS {
            let peer_slice = &peer_bytes[b * 8..(b + 1) * 8];
            if local_digests[b].as_slice() != peer_slice {
                diff_buckets[b] = true;
                any_diff = true;
            }
        }

        if !any_diff {
            return Ok(StateDelta::from(Vec::new()));
        }

        let mut delta = SmokeState::default();
        for id in &current.entries {
            let b = (id.0[0] & 0x0f) as usize;
            if diff_buckets[b] {
                delta.entries.insert(*id);
            }
        }

        if delta.entries.is_empty() {
            return Ok(StateDelta::from(Vec::new()));
        }

        Ok(StateDelta::from(delta.to_bytes()?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_params() -> Parameters<'static> {
        Parameters::from(vec![0x42u8; 16])
    }

    fn make_id(seed: u8) -> EntryId {
        EntryId(*blake3::hash(&[seed]).as_bytes())
    }

    #[test]
    fn self_delta_is_literally_empty() {
        let mut s = SmokeState::default();
        for i in 0u8..40 {
            s.entries.insert(make_id(i));
        }
        let bytes = s.to_bytes().unwrap();
        let summary =
            NoopSmokeContract::summarize_state(test_params(), State::from(bytes.clone())).unwrap();
        assert_eq!(summary.as_ref().len(), 128);
        assert!(summary.as_ref().len() < bytes.len());

        let delta =
            NoopSmokeContract::get_state_delta(test_params(), State::from(bytes), summary).unwrap();
        assert!(delta.as_ref().is_empty());
    }

    #[test]
    fn merge_is_commutative_associative_idempotent() {
        let mut a = SmokeState::default();
        let mut b = SmokeState::default();
        let mut c = SmokeState::default();
        for i in 0u8..10 {
            a.entries.insert(make_id(i));
        }
        for i in 5u8..15 {
            b.entries.insert(make_id(i));
        }
        for i in 12u8..20 {
            c.entries.insert(make_id(i));
        }

        let mut ab = a.clone();
        ab.merge_in(&b);
        let mut ba = b.clone();
        ba.merge_in(&a);
        assert_eq!(ab.to_bytes().unwrap(), ba.to_bytes().unwrap());

        let mut ab_c = ab.clone();
        ab_c.merge_in(&c);
        let mut bc = b.clone();
        bc.merge_in(&c);
        let mut a_bc = a.clone();
        a_bc.merge_in(&bc);
        assert_eq!(ab_c.to_bytes().unwrap(), a_bc.to_bytes().unwrap());

        let mut aa = a.clone();
        aa.merge_in(&a);
        assert_eq!(aa.to_bytes().unwrap(), a.to_bytes().unwrap());
    }
}
