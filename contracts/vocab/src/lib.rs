//! Immutable content-addressed `VocabContract` (§2).
//!
//! - `parameters`: exact 32-byte `expected_vocab_id`.
//! - `state`: canonical CBOR of `VocabSnapshot` whose `vocab_id() == expected_vocab_id`.
//! - Strictly immutable: every valid state for a given `parameters` is byte-identical,
//!   making `update_state` trivially associative, commutative, and idempotent.
//! - `summarize_state`: 32-byte `vocab_id`; `get_state_delta` returns `vec![]` when matched.

use freenet_stdlib::prelude::*;
use geolattice_common::canonical::{cbor_decode_strict, cbor_encode_canonical, Hash32};
use geolattice_common::types::VocabSnapshot;

/// Maximum serialized `VocabSnapshot` contract size (128 KB budget).
pub const MAX_VOCAB_STATE_BYTES: usize = 128 * 1024;

fn parse_expected_vocab_id(params: &[u8]) -> Result<Hash32, ContractError> {
    let arr: [u8; 32] = params.try_into().map_err(|_| ContractError::InvalidState)?;
    Ok(Hash32(arr))
}

fn decode_and_verify(expected_id: Hash32, state_bytes: &[u8]) -> Result<VocabSnapshot, ContractError> {
    if state_bytes.len() > MAX_VOCAB_STATE_BYTES {
        return Err(ContractError::InvalidState);
    }
    let vocab: VocabSnapshot =
        cbor_decode_strict(state_bytes).map_err(|_| ContractError::InvalidState)?;
    vocab.verify_self().map_err(|_| ContractError::InvalidState)?;
    if vocab.vocab_id() != expected_id {
        return Err(ContractError::InvalidState);
    }
    Ok(vocab)
}

pub struct VocabContract;

#[contract]
impl ContractInterface for VocabContract {
    fn validate_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        _related: RelatedContracts<'static>,
    ) -> Result<ValidateResult, ContractError> {
        let Ok(expected_id) = parse_expected_vocab_id(parameters.as_ref()) else {
            return Ok(ValidateResult::Invalid);
        };
        match decode_and_verify(expected_id, state.as_ref()) {
            Ok(_) => Ok(ValidateResult::Valid),
            Err(_) => Ok(ValidateResult::Invalid),
        }
    }

    fn update_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        data: Vec<UpdateData<'static>>,
    ) -> Result<UpdateModification<'static>, ContractError> {
        let expected_id = parse_expected_vocab_id(parameters.as_ref())?;
        let current = decode_and_verify(expected_id, state.as_ref())?;

        // Immutable content-addressed snapshot: validate any incoming state/delta,
        // ignoring malformed updates so one bad entry never breaks convergence.
        for update in data {
            match update {
                UpdateData::State(incoming) => {
                    let _ = decode_and_verify(expected_id, incoming.as_ref());
                }
                UpdateData::Delta(delta) => {
                    if !delta.as_ref().is_empty() {
                        let _ = decode_and_verify(expected_id, delta.as_ref());
                    }
                }
                UpdateData::StateAndDelta { state: s, delta: d } => {
                    let _ = decode_and_verify(expected_id, s.as_ref());
                    if !d.as_ref().is_empty() {
                        let _ = decode_and_verify(expected_id, d.as_ref());
                    }
                }
                _ => {}
            }
        }

        let canonical = cbor_encode_canonical(&current).map_err(ContractError::Other)?;
        Ok(UpdateModification::valid(State::from(canonical)))
    }

    fn summarize_state(
        parameters: Parameters<'static>,
        state: State<'static>,
    ) -> Result<StateSummary<'static>, ContractError> {
        let expected_id = parse_expected_vocab_id(parameters.as_ref())?;
        let vocab = decode_and_verify(expected_id, state.as_ref())?;
        Ok(StateSummary::from(vocab.vocab_id().0.to_vec()))
    }

    fn get_state_delta(
        parameters: Parameters<'static>,
        state: State<'static>,
        summary: StateSummary<'static>,
    ) -> Result<StateDelta<'static>, ContractError> {
        let expected_id = parse_expected_vocab_id(parameters.as_ref())?;
        let vocab = decode_and_verify(expected_id, state.as_ref())?;
        if summary.as_ref() == vocab.vocab_id().as_bytes() {
            return Ok(StateDelta::from(Vec::new()));
        }
        let canonical = cbor_encode_canonical(&vocab).map_err(ContractError::Other)?;
        Ok(StateDelta::from(canonical))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use geolattice_common::canonical::{LangCode, Sig64};
    use geolattice_common::crypto::{public_key_from_seed, sign_ed25519, SIG_ALGO_ED25519};
    use geolattice_common::types::VocabEntry;
    use std::collections::{BTreeMap, BTreeSet};

    fn sample_vocab() -> VocabSnapshot {
        let seed = [0x11u8; 32];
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
        let mut v = VocabSnapshot {
            version: 1,
            parent_vocab_id: None,
            ancestors: Vec::new(),
            author_pk: public_key_from_seed(&seed),
            entries,
            sig_algo: SIG_ALGO_ED25519,
            sig: Sig64::ZERO,
        };
        let (_, sig) = sign_ed25519(&seed, &v.signing_bytes());
        v.sig = sig;
        v
    }

    #[test]
    fn valid_vocab_passes_and_self_delta_is_empty() {
        let v = sample_vocab();
        let params = Parameters::from(v.vocab_id().0.to_vec());
        let bytes = cbor_encode_canonical(&v).unwrap();

        let res = VocabContract::validate_state(
            params.clone(),
            State::from(bytes.clone()),
            RelatedContracts::default(),
        )
        .unwrap();
        assert_eq!(res, ValidateResult::Valid);

        let summary =
            VocabContract::summarize_state(params.clone(), State::from(bytes.clone())).unwrap();
        assert_eq!(summary.as_ref().len(), 32);

        let delta =
            VocabContract::get_state_delta(params.clone(), State::from(bytes.clone()), summary)
                .unwrap();
        assert!(delta.as_ref().is_empty());

        // Wrong params must fail validation.
        let wrong_params = Parameters::from(vec![0xffu8; 32]);
        let bad = VocabContract::validate_state(
            wrong_params,
            State::from(bytes),
            RelatedContracts::default(),
        )
        .unwrap();
        assert_eq!(bad, ValidateResult::Invalid);
    }
}
