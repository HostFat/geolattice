//! `LdiRefineContract` — Resolution-3 spatial refinement index (Refine-gating).
//!
//! Allows clients zoomed into an H3 r3 cell to filter coarse LDI candidates
//! before fetching layer contracts or spatial buckets. Pure offline validation,
//! monotonic `seq` LWW per `layer_id`, exact associative saturation cap, 128 B
//! `BucketSummary`, and 0 B self-delta.

use std::collections::BTreeMap;

use freenet_stdlib::prelude::*;
use geolattice_common::canonical::{cbor_decode_strict, cbor_encode_canonical, Hash32};
use geolattice_common::summary::BucketSummary;
use geolattice_common::types::{H3Cell, RefineEntry};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct LdiRefineParams {
    pub cell_r3: H3Cell,
    pub epoch: u32,
    pub min_pow_q8: u16,
    pub min_genesis_pow_q8: u16,
    pub max_entries: u32,
}

impl LdiRefineParams {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ContractError> {
        let p: Self = cbor_decode_strict(bytes).map_err(|_| ContractError::InvalidState)?;
        if p.cell_r3 == 0 || p.max_entries == 0 {
            return Err(ContractError::InvalidState);
        }
        Ok(p)
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct LdiRefineState {
    pub entries: BTreeMap<Hash32, RefineEntry>,
}

fn keep_first_n<K: Ord + Clone, V>(map: &mut BTreeMap<K, V>, max_len: usize) {
    while map.len() > max_len {
        if let Some(last_key) = map.keys().next_back().cloned() {
            map.remove(&last_key);
        }
    }
}

fn refine_better(candidate: &RefineEntry, existing: &RefineEntry) -> bool {
    if candidate.seq != existing.seq {
        return candidate.seq > existing.seq;
    }
    candidate.entry_id() < existing.entry_id()
}

impl LdiRefineState {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn validate(&self, params: &LdiRefineParams) -> bool {
        if self.entries.len() > params.max_entries as usize {
            return false;
        }
        for (layer_id, entry) in &self.entries {
            if &entry.layer_id != layer_id {
                return false;
            }
            if entry
                .verify_self(
                    params.cell_r3,
                    params.epoch,
                    params.min_pow_q8,
                    params.min_genesis_pow_q8,
                )
                .is_err()
            {
                return false;
            }
        }
        true
    }

    pub fn merge_in_place(&mut self, other: Self, params: &LdiRefineParams) {
        for (lid, entry) in other.entries {
            match self.entries.get(&lid) {
                Some(existing) if !refine_better(&entry, existing) => {}
                _ => {
                    self.entries.insert(lid, entry);
                }
            }
        }
        keep_first_n(&mut self.entries, params.max_entries as usize);
    }

    pub fn summary(&self) -> BucketSummary {
        let mut items: Vec<(Hash32, [u8; 32])> = Vec::with_capacity(self.entries.len());
        for (lid, entry) in &self.entries {
            let bytes = cbor_encode_canonical(entry).unwrap_or_default();
            items.push((*lid, *blake3::hash(&bytes).as_bytes()));
        }
        items.sort_unstable();
        BucketSummary::from_sorted_digests(items.iter().map(|(k, d)| (k, d.as_slice())))
    }

    pub fn delta_for_mask(&self, mask: u16) -> Option<Self> {
        if mask == 0 {
            return None;
        }
        let mut delta = Self::empty();
        for (lid, entry) in &self.entries {
            if (mask & (1u16 << BucketSummary::bucket_of(lid))) != 0 {
                delta.entries.insert(*lid, entry.clone());
            }
        }
        if delta.entries.is_empty() {
            None
        } else {
            Some(delta)
        }
    }
}

pub struct LdiRefineContract;

#[contract]
impl ContractInterface for LdiRefineContract {
    fn validate_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        _related: RelatedContracts<'static>,
    ) -> Result<ValidateResult, ContractError> {
        let params = LdiRefineParams::from_bytes(parameters.as_ref())?;
        let decoded: LdiRefineState = match cbor_decode_strict(state.as_ref()) {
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
        let params = LdiRefineParams::from_bytes(parameters.as_ref())?;
        let mut current: LdiRefineState =
            cbor_decode_strict(state.as_ref()).map_err(|_| ContractError::InvalidState)?;
        if !current.validate(&params) {
            return Err(ContractError::InvalidState);
        }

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
                let incoming: LdiRefineState =
                    cbor_decode_strict(raw).map_err(|_| ContractError::InvalidUpdate)?;
                if !incoming.validate(&params) {
                    return Err(ContractError::InvalidUpdate);
                }
                current.merge_in_place(incoming, &params);
            }
        }

        let encoded =
            cbor_encode_canonical(&current).map_err(|_| ContractError::InvalidUpdate)?;
        Ok(UpdateModification::valid(State::from(encoded)))
    }

    fn summarize_state(
        parameters: Parameters<'static>,
        state: State<'static>,
    ) -> Result<StateSummary<'static>, ContractError> {
        let _ = LdiRefineParams::from_bytes(parameters.as_ref())?;
        let decoded: LdiRefineState =
            cbor_decode_strict(state.as_ref()).map_err(|_| ContractError::InvalidState)?;
        Ok(StateSummary::from(decoded.summary().to_bytes().to_vec()))
    }

    fn get_state_delta(
        parameters: Parameters<'static>,
        state: State<'static>,
        summary: StateSummary<'static>,
    ) -> Result<StateDelta<'static>, ContractError> {
        let _ = LdiRefineParams::from_bytes(parameters.as_ref())?;
        let decoded: LdiRefineState =
            cbor_decode_strict(state.as_ref()).map_err(|_| ContractError::InvalidState)?;
        let remote = BucketSummary::from_bytes(summary.as_ref())
            .ok_or(ContractError::InvalidState)?;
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
    use std::collections::BTreeSet;

    use geolattice_common::canonical::Sig64;
    use geolattice_common::crypto::{public_key_from_seed, sign_ed25519, SIG_ALGO_ED25519};
    use geolattice_common::pow::{solve_pow, LdiTier, PowProof};
    use geolattice_common::types::{AnnounceStatus, LayerGenesis, WeightClass};

    const OWNER_A: [u8; 32] = [0x11; 32];
    const OWNER_B: [u8; 32] = [0x22; 32];
    const CELL_R2: H3Cell = 0x821e87fffffffff;
    const CELL_R3: H3Cell = 0x831e84fffffffff;

    fn make_genesis(seed: &[u8; 32], vocab_byte: u8) -> LayerGenesis {
        let mut g = LayerGenesis {
            version: 1,
            creator_pk: public_key_from_seed(seed),
            zone_cells: BTreeSet::from([CELL_R2]),
            area_km2_e2: 20_000,
            ldi_tier: LdiTier::Res2,
            weight_class: WeightClass::Light,
            vocab_id: Hash32([vocab_byte; 32]),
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
        g.creator_sig = sign_ed25519(seed, &g.signing_bytes()).1;
        g
    }

    fn make_refine(seed: &[u8; 32], g: &LayerGenesis, seq: u64, status: AnnounceStatus) -> RefineEntry {
        let mut e = RefineEntry {
            cell_r3: CELL_R3,
            epoch: 0,
            layer_id: g.layer_id(),
            coarse_tier: LdiTier::Res2,
            coarse_cell: CELL_R2,
            seq,
            status,
            r3_point_bucket: 4,
            updated_day: 20_800,
            signer_pk: g.creator_pk,
            genesis: g.clone(),
            pow: PowProof::default(),
            sig_algo: SIG_ALGO_ED25519,
            sig: Sig64::ZERO,
        };
        e.pow = solve_pow(&e.pow_challenge(), 4 * 256, 0, 50_000).unwrap();
        e.sig = sign_ed25519(seed, &e.signing_bytes()).1;
        e
    }

    #[test]
    fn refine_lww_saturation_and_zero_self_delta() {
        let params = LdiRefineParams {
            cell_r3: CELL_R3,
            epoch: 0,
            min_pow_q8: 4 * 256,
            min_genesis_pow_q8: 6 * 256,
            max_entries: 2,
        };
        let g1 = make_genesis(&OWNER_A, 0x01);
        let g2 = make_genesis(&OWNER_B, 0x02);
        let g3 = make_genesis(&OWNER_A, 0x03);

        let mut s1 = LdiRefineState::empty();
        s1.entries
            .insert(g1.layer_id(), make_refine(&OWNER_A, &g1, 1, AnnounceStatus::Active));
        let mut s2 = LdiRefineState::empty();
        s2.entries
            .insert(g1.layer_id(), make_refine(&OWNER_A, &g1, 2, AnnounceStatus::Delisted));
        s2.entries
            .insert(g2.layer_id(), make_refine(&OWNER_B, &g2, 1, AnnounceStatus::Active));
        let mut s3 = LdiRefineState::empty();
        s3.entries
            .insert(g3.layer_id(), make_refine(&OWNER_A, &g3, 1, AnnounceStatus::Active));

        let mut ab_c = s1.clone();
        ab_c.merge_in_place(s2.clone(), &params);
        ab_c.merge_in_place(s3.clone(), &params);

        let mut bc = s2.clone();
        bc.merge_in_place(s3.clone(), &params);
        let mut a_bc = s1.clone();
        a_bc.merge_in_place(bc, &params);

        assert_eq!(ab_c, a_bc);
        assert_eq!(ab_c.entries.len(), 2);
        assert!(ab_c.validate(&params));

        let p_bytes = Parameters::from(cbor_encode_canonical(&params).unwrap());
        let st_bytes = State::from(cbor_encode_canonical(&ab_c).unwrap());
        let sum = LdiRefineContract::summarize_state(p_bytes.clone(), st_bytes.clone()).unwrap();
        assert_eq!(sum.as_ref().len(), 128);
        let delta = LdiRefineContract::get_state_delta(p_bytes, st_bytes, sum).unwrap();
        assert!(delta.as_ref().is_empty());
    }
}
