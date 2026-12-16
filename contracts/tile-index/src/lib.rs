//! `TileIndexContract` — Compact spatial index for `Heavy` GeoLattice layers
//! (`TileIndexContract(layer_id, h3_cell, epoch, floor)`).
//!
//! Stores only `TilePointSummary` records (~300 B each) so map view never fetches
//! heavy bodies or video blobs; video frames remain strictly behind cover hashes
//! until a user opens a point detail panel.

use std::collections::BTreeMap;

use freenet_stdlib::prelude::*;
use geolattice_common::canonical::{cbor_decode_strict, cbor_encode_canonical, Hash32};
use geolattice_common::media::TilePointSummary;
use geolattice_common::summary::BucketSummary;
use geolattice_common::types::H3Cell;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TileIndexParams {
    pub layer_id: Hash32,
    pub h3_cell: H3Cell,
    pub epoch: u32,
    pub min_point_pow_q8: u16,
    pub max_points: u32,
}

impl TileIndexParams {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ContractError> {
        let p: Self = cbor_decode_strict(bytes).map_err(|_| ContractError::InvalidState)?;
        if p.h3_cell == 0 || p.max_points == 0 {
            return Err(ContractError::InvalidState);
        }
        Ok(p)
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct TileIndexState {
    pub points: BTreeMap<Hash32, TilePointSummary>,
}

fn keep_first_n<K: Ord + Clone, V>(map: &mut BTreeMap<K, V>, max_len: usize) {
    while map.len() > max_len {
        if let Some(last_key) = map.keys().next_back().cloned() {
            map.remove(&last_key);
        }
    }
}

fn cbor_hash(s: &TilePointSummary) -> Hash32 {
    Hash32(*blake3::hash(&cbor_encode_canonical(s).unwrap_or_default()).as_bytes())
}

impl TileIndexState {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn validate(&self, params: &TileIndexParams) -> bool {
        if self.points.len() > params.max_points as usize {
            return false;
        }
        for (pid, entry) in &self.points {
            if &entry.point_id() != pid {
                return false;
            }
            if entry
                .verify_self(&params.layer_id, params.min_point_pow_q8)
                .is_err()
            {
                return false;
            }
        }
        true
    }

    /// Incremental validation for `#[contract(update_validates)]`: verifies only
    /// incoming Heavy point summaries not already identical in trusted `existing`.
    pub fn validate_incremental(&self, existing: &Self, params: &TileIndexParams) -> bool {
        if self.points.len() > params.max_points as usize {
            return false;
        }
        for (pid, entry) in &self.points {
            if existing.points.get(pid) == Some(entry) {
                continue;
            }
            if &entry.point_id() != pid {
                return false;
            }
            if entry
                .verify_self(&params.layer_id, params.min_point_pow_q8)
                .is_err()
            {
                return false;
            }
        }
        true
    }

    pub fn merge_in_place(&mut self, other: Self, params: &TileIndexParams) -> bool {
        let mut changed = false;
        for (pid, entry) in other.points {
            match self.points.get(&pid) {
                Some(existing) if cbor_hash(&entry) >= cbor_hash(existing) => {}
                _ => {
                    self.points.insert(pid, entry);
                    changed = true;
                }
            }
        }
        keep_first_n(&mut self.points, params.max_points as usize);
        changed
    }

    pub fn summary(&self) -> BucketSummary {
        let mut items: Vec<(Hash32, [u8; 32])> = Vec::with_capacity(self.points.len());
        for (pid, entry) in &self.points {
            items.push((*pid, cbor_hash(entry).0));
        }
        items.sort_unstable();
        BucketSummary::from_sorted_digests(items.iter().map(|(k, d)| (k, d.as_slice())))
    }

    pub fn delta_for_mask(&self, mask: u16) -> Option<Self> {
        if mask == 0 {
            return None;
        }
        let mut delta = Self::empty();
        for (pid, entry) in &self.points {
            if (mask & (1u16 << BucketSummary::bucket_of(pid))) != 0 {
                delta.points.insert(*pid, entry.clone());
            }
        }
        if delta.points.is_empty() {
            None
        } else {
            Some(delta)
        }
    }
}

pub struct TileIndexContract;

#[contract(update_validates)]
impl ContractInterface for TileIndexContract {
    fn validate_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        _related: RelatedContracts<'static>,
    ) -> Result<ValidateResult, ContractError> {
        let params = TileIndexParams::from_bytes(parameters.as_ref())?;
        let decoded: TileIndexState = match cbor_decode_strict(state.as_ref()) {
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
        let params = TileIndexParams::from_bytes(parameters.as_ref())?;
        let mut current: TileIndexState =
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
                let incoming: TileIndexState =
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
        parameters: Parameters<'static>,
        state: State<'static>,
    ) -> Result<StateSummary<'static>, ContractError> {
        let _ = TileIndexParams::from_bytes(parameters.as_ref())?;
        let decoded: TileIndexState =
            cbor_decode_strict(state.as_ref()).map_err(|_| ContractError::InvalidState)?;
        Ok(StateSummary::from(decoded.summary().to_bytes().to_vec()))
    }

    fn get_state_delta(
        parameters: Parameters<'static>,
        state: State<'static>,
        summary: StateSummary<'static>,
    ) -> Result<StateDelta<'static>, ContractError> {
        let _ = TileIndexParams::from_bytes(parameters.as_ref())?;
        let decoded: TileIndexState =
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
    use geolattice_common::canonical::Sig64;
    use geolattice_common::crypto::{public_key_from_seed, sign_ed25519, SIG_ALGO_ED25519};
    use geolattice_common::pow::{solve_pow, PowProof};
    use geolattice_common::types::{Coord, PointHeader, ProvenanceTier};

    fn make_entry(layer_id: Hash32, seed: &[u8; 32], ts: u64, has_video: bool) -> TilePointSummary {
        let mut h = PointHeader {
            layer_id,
            author_pk: public_key_from_seed(seed),
            created_ts: ts,
            dag_parents: Vec::new(),
            vocab_id: Hash32([0x10; 32]),
            vocab_code: 1,
            provenance: ProvenanceTier::DirectObservation,
            initial_state_code: 0,
            geom_hash: Hash32([0x11; 32]),
            body_hash: Hash32([0x22; 32]),
            pow: PowProof::default(),
            sig_algo: SIG_ALGO_ED25519,
            author_sig: Sig64::ZERO,
        };
        h.pow = solve_pow(&h.pow_challenge(), 6 * 256, 0, 50_000).unwrap();
        h.author_sig = sign_ed25519(seed, &h.signing_bytes()).1;
        let mut s = TilePointSummary {
            header: h,
            centroid: Coord {
                lat_e7: 419_027_835,
                lon_e7: 124_963_655,
            },
            geom_bit: 1,
            media_count: 1,
            has_video,
            cover_hash: if has_video { Some(Hash32([0xcc; 32])) } else { None },
            sig_algo: SIG_ALGO_ED25519,
            index_sig: Sig64::ZERO,
        };
        s.index_sig = sign_ed25519(seed, &s.signing_bytes()).1;
        s
    }

    #[test]
    fn tile_index_saturation_associativity_and_zero_delta() {
        let lid = Hash32([0x01; 32]);
        let params = TileIndexParams {
            layer_id: lid,
            h3_cell: 0x861e804fffffff,
            epoch: 0,
            min_point_pow_q8: 6 * 256,
            max_points: 2,
        };
        let e1 = make_entry(lid, &[0x11; 32], 1_800_000_001, true);
        let e2 = make_entry(lid, &[0x22; 32], 1_800_000_002, false);
        let e3 = make_entry(lid, &[0x33; 32], 1_800_000_003, false);

        let mut a = TileIndexState::empty();
        a.points.insert(e1.point_id(), e1);
        let mut b = TileIndexState::empty();
        b.points.insert(e2.point_id(), e2);
        let mut c = TileIndexState::empty();
        c.points.insert(e3.point_id(), e3);

        let mut ab_c = a.clone();
        ab_c.merge_in_place(b.clone(), &params);
        ab_c.merge_in_place(c.clone(), &params);

        let mut bc = b.clone();
        bc.merge_in_place(c.clone(), &params);
        let mut a_bc = a.clone();
        a_bc.merge_in_place(bc, &params);

        assert_eq!(ab_c, a_bc);
        assert_eq!(ab_c.points.len(), 2);
        assert!(ab_c.validate(&params));

        let p_bytes = Parameters::from(cbor_encode_canonical(&params).unwrap());
        let st_bytes = State::from(cbor_encode_canonical(&ab_c).unwrap());
        let sum = TileIndexContract::summarize_state(p_bytes.clone(), st_bytes.clone()).unwrap();
        assert_eq!(sum.as_ref().len(), 128);
        let delta = TileIndexContract::get_state_delta(p_bytes, st_bytes, sum).unwrap();
        assert!(delta.as_ref().is_empty());
    }
}
