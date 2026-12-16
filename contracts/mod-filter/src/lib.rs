//! `ModFilterContract` (Fora-inspired User-Chosen Mod Filters + Time Machine).
//!
//! Stores an append-only per-authority log of `ModFilterEvent`s (`Hide`,
//! `Unhide`, `PermanentIllegalMedia`):
//! - `events` keyed by `rev >= 1` (tie-break `event_id` min; `keep_last_n`
//!   cap is an exact join-semilattice).
//! - `permanent_illegal` keyed by `target_media_hash` (grow-only, never
//!   evicted by `max_events`, and enforced even backward in time under the
//!   Time Machine!).

use std::collections::{BTreeMap, BTreeSet};

use freenet_stdlib::prelude::*;
use geolattice_common::canonical::{cbor_decode_strict, cbor_encode_canonical, Hash32, PubKey};
use geolattice_common::fora_gov::{OverlayAction, OverlayCoModCert, MAX_OVERLAY_COMODS};
use geolattice_common::summary::BucketSummary;
use geolattice_common::types::{ModAction, ModFilterEvent};
use serde::{Deserialize, Serialize};

pub const DEFAULT_MAX_FILTER_EVENTS: u32 = 4_096;
pub const MAX_PERMANENT_ILLEGAL: usize = 4_096;
pub const MAX_OVERLAY_ACTIONS: usize = 512;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ModFilterParams {
    pub layer_id: Hash32,
    pub authority_pk: PubKey,
    pub max_events: u32,
}

impl ModFilterParams {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ContractError> {
        let params: Self = cbor_decode_strict(bytes).map_err(|_| ContractError::InvalidState)?;
        if params.max_events == 0 || params.max_events > 8_192 {
            return Err(ContractError::InvalidState);
        }
        Ok(params)
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ModFilterState {
    /// Hide/Unhide log keyed by `rev` (`keep_last_n(max_events)` on saturation).
    pub events: BTreeMap<u64, ModFilterEvent>,
    /// Grow-only permanent illegal media denylist keyed by `target_media_hash`.
    /// Always enforced even when scrubbing backward with Time Machine.
    pub permanent_illegal: BTreeMap<Hash32, ModFilterEvent>,
    /// Optional overlay co-moderator delegations (up to 15, signed by `params.authority_pk`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub co_mods: BTreeMap<PubKey, OverlayCoModCert>,
    /// Community soft moderation overlay actions (`RedactPoint`, `ModNote`, `MuteAuthor`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub overlay_actions: BTreeMap<Hash32, OverlayAction>,
}

fn keep_last_n<K: Ord + Clone, V>(map: &mut BTreeMap<K, V>, max_len: usize) {
    while map.len() > max_len {
        if let Some(first_key) = map.keys().next().cloned() {
            map.remove(&first_key);
        }
    }
}

fn keep_first_n<K: Ord + Clone, V>(map: &mut BTreeMap<K, V>, max_len: usize) {
    while map.len() > max_len {
        if let Some(last_key) = map.keys().next_back().cloned() {
            map.remove(&last_key);
        }
    }
}

impl ModFilterState {
    pub fn empty() -> Self {
        Self::default()
    }

    /// Time Machine evaluation: whether `point_id` was hidden at timestamp `at_ts`.
    pub fn is_point_hidden_at(&self, point_id: &Hash32, at_ts: u64) -> bool {
        let mut hidden = false;
        for ev in self.events.values() {
            if &ev.target_point_id != point_id || ev.declared_ts > at_ts {
                continue;
            }
            match ev.action {
                ModAction::Hide | ModAction::PermanentIllegalMedia => hidden = true,
                ModAction::Unhide => hidden = false,
            }
        }
        hidden
    }

    /// Permanent media denylist check (ignores Time Machine timestamp!).
    pub fn is_media_permanently_banned(&self, media_hash: &Hash32) -> bool {
        self.permanent_illegal.contains_key(media_hash)
    }

    pub fn validate(&self, params: &ModFilterParams) -> bool {
        if self.events.len() > params.max_events as usize
            || self.permanent_illegal.len() > MAX_PERMANENT_ILLEGAL
            || self.co_mods.len() > MAX_OVERLAY_COMODS
            || self.overlay_actions.len() > MAX_OVERLAY_ACTIONS
        {
            return false;
        }

        let mut allowed_actors = BTreeSet::new();
        allowed_actors.insert(params.authority_pk);
        for (pk, cert) in &self.co_mods {
            if &cert.co_mod_pk != pk
                || cert.verify_self(&params.layer_id, &params.authority_pk).is_err()
            {
                return false;
            }
            allowed_actors.insert(*pk);
        }

        for (&rev, ev) in &self.events {
            if ev.rev != rev || ev.authority_pk != params.authority_pk {
                return false;
            }
            if ev.verify_self(&params.layer_id).is_err() {
                return false;
            }
        }

        for (media_hash, ev) in &self.permanent_illegal {
            if ev.authority_pk != params.authority_pk
                || ev.action != ModAction::PermanentIllegalMedia
                || ev.target_media_hash != Some(*media_hash)
            {
                return false;
            }
            if ev.verify_self(&params.layer_id).is_err() {
                return false;
            }
        }

        for (aid, act) in &self.overlay_actions {
            if &act.action_id() != aid
                || act.verify_self(&params.layer_id, &allowed_actors).is_err()
            {
                return false;
            }
        }

        true
    }

    /// Incremental validation for `#[contract(update_validates)]`: verifies only
    /// incoming records whose exact full value is not already in trusted `existing`.
    pub fn validate_incremental(&self, existing: &Self, params: &ModFilterParams) -> bool {
        if self.events.len() > params.max_events as usize
            || self.permanent_illegal.len() > MAX_PERMANENT_ILLEGAL
            || self.co_mods.len() > MAX_OVERLAY_COMODS
            || self.overlay_actions.len() > MAX_OVERLAY_ACTIONS
        {
            return false;
        }

        let mut allowed_actors = BTreeSet::new();
        allowed_actors.insert(params.authority_pk);
        for pk in existing.co_mods.keys() {
            allowed_actors.insert(*pk);
        }
        for (pk, cert) in &self.co_mods {
            if existing.co_mods.get(pk) != Some(cert) {
                if &cert.co_mod_pk != pk
                    || cert.verify_self(&params.layer_id, &params.authority_pk).is_err()
                {
                    return false;
                }
            }
            allowed_actors.insert(*pk);
        }

        for (&rev, ev) in &self.events {
            if existing.events.get(&rev) == Some(ev) {
                continue;
            }
            if ev.rev != rev || ev.authority_pk != params.authority_pk {
                return false;
            }
            if ev.verify_self(&params.layer_id).is_err() {
                return false;
            }
        }

        for (media_hash, ev) in &self.permanent_illegal {
            if existing.permanent_illegal.get(media_hash) == Some(ev) {
                continue;
            }
            if ev.authority_pk != params.authority_pk
                || ev.action != ModAction::PermanentIllegalMedia
                || ev.target_media_hash != Some(*media_hash)
            {
                return false;
            }
            if ev.verify_self(&params.layer_id).is_err() {
                return false;
            }
        }

        for (aid, act) in &self.overlay_actions {
            if existing.overlay_actions.get(aid) == Some(act) {
                continue;
            }
            if &act.action_id() != aid
                || act.verify_self(&params.layer_id, &allowed_actors).is_err()
            {
                return false;
            }
        }

        true
    }

    pub fn merge_in_place(&mut self, other: Self, params: &ModFilterParams) -> bool {
        let mut changed = false;
        for (rev, ev) in other.events {
            match self.events.get(&rev) {
                Some(existing) if ev.event_id() >= existing.event_id() => {}
                _ => {
                    self.events.insert(rev, ev);
                    changed = true;
                }
            }
        }
        keep_last_n(&mut self.events, params.max_events as usize);

        for (mh, ev) in other.permanent_illegal {
            match self.permanent_illegal.get(&mh) {
                Some(existing) if ev.event_id() >= existing.event_id() => {}
                _ => {
                    self.permanent_illegal.insert(mh, ev);
                    changed = true;
                }
            }
        }
        keep_first_n(&mut self.permanent_illegal, MAX_PERMANENT_ILLEGAL);

        for (pk, cert) in other.co_mods {
            match self.co_mods.get(&pk) {
                Some(existing)
                    if cert.seq < existing.seq
                        || (cert.seq == existing.seq && cert.sig.0 >= existing.sig.0) => {}
                _ => {
                    self.co_mods.insert(pk, cert);
                    changed = true;
                }
            }
        }
        keep_first_n(&mut self.co_mods, MAX_OVERLAY_COMODS);

        let mut allowed_actors = BTreeSet::new();
        allowed_actors.insert(params.authority_pk);
        for pk in self.co_mods.keys() {
            allowed_actors.insert(*pk);
        }
        for (aid, act) in other.overlay_actions {
            if let std::collections::btree_map::Entry::Vacant(v) = self.overlay_actions.entry(aid) {
                v.insert(act);
                changed = true;
            }
        }
        let act_before = self.overlay_actions.len();
        self.overlay_actions
            .retain(|_, act| allowed_actors.contains(&act.actor_pk));
        if self.overlay_actions.len() != act_before {
            changed = true;
        }
        keep_first_n(&mut self.overlay_actions, MAX_OVERLAY_ACTIONS);
        changed
    }

    pub fn summary(&self) -> BucketSummary {
        let mut items: Vec<(Hash32, Vec<u8>)> = Vec::with_capacity(
            self.events.len()
                + self.permanent_illegal.len()
                + self.co_mods.len()
                + self.overlay_actions.len(),
        );
        for (&rev, ev) in &self.events {
            let mut k = [0u8; 32];
            k[0] = 0x77;
            k[1..9].copy_from_slice(&rev.to_le_bytes());
            items.push((Hash32(k), cbor_encode_canonical(ev).unwrap_or_default()));
        }
        for (mh, ev) in &self.permanent_illegal {
            items.push((*mh, cbor_encode_canonical(ev).unwrap_or_default()));
        }
        for (pk, cert) in &self.co_mods {
            let mut k = *pk.as_bytes();
            k[0] ^= 0x55;
            items.push((Hash32(k), cbor_encode_canonical(cert).unwrap_or_default()));
        }
        for (aid, act) in &self.overlay_actions {
            items.push((*aid, cbor_encode_canonical(act).unwrap_or_default()));
        }
        items.sort_by(|a, b| a.0.cmp(&b.0));
        BucketSummary::from_sorted_digests(items.iter().map(|(k, v)| (k, v.as_slice())))
    }

    pub fn delta_for_mask(&self, mask: u16) -> Self {
        let mut delta = Self::empty();
        if mask == 0 {
            return delta;
        }
        for (&rev, ev) in &self.events {
            let mut k = [0u8; 32];
            k[0] = 0x77;
            k[1..9].copy_from_slice(&rev.to_le_bytes());
            if (mask & (1u16 << BucketSummary::bucket_of(&Hash32(k)))) != 0 {
                delta.events.insert(rev, ev.clone());
            }
        }
        for (mh, ev) in &self.permanent_illegal {
            if (mask & (1u16 << BucketSummary::bucket_of(mh))) != 0 {
                delta.permanent_illegal.insert(*mh, ev.clone());
            }
        }
        for (pk, cert) in &self.co_mods {
            let mut k = *pk.as_bytes();
            k[0] ^= 0x55;
            if (mask & (1u16 << BucketSummary::bucket_of(&Hash32(k)))) != 0 {
                delta.co_mods.insert(*pk, cert.clone());
            }
        }
        for (aid, act) in &self.overlay_actions {
            if (mask & (1u16 << BucketSummary::bucket_of(aid))) != 0 {
                delta.overlay_actions.insert(*aid, act.clone());
                // Include co-mod cert so delta is self-validating!
                if let Some(cert) = self.co_mods.get(&act.actor_pk) {
                    delta.co_mods.insert(act.actor_pk, cert.clone());
                }
            }
        }
        delta
    }
}

pub struct ModFilterContract;

#[contract(update_validates)]
impl ContractInterface for ModFilterContract {
    fn validate_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        _related: RelatedContracts<'static>,
    ) -> Result<ValidateResult, ContractError> {
        let params = ModFilterParams::from_bytes(parameters.as_ref())?;
        let decoded: ModFilterState =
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
        let params = ModFilterParams::from_bytes(parameters.as_ref())?;
        let mut current: ModFilterState =
            cbor_decode_strict(state.as_ref()).map_err(|_| ContractError::InvalidState)?;

        let mut changed = false;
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
                let incoming: ModFilterState =
                    cbor_decode_strict(bytes).map_err(|_| ContractError::InvalidUpdate)?;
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
                cbor_encode_canonical(&current).map_err(|_| ContractError::InvalidState)?;
            Ok(UpdateModification::valid(State::from(encoded)))
        }
    }

    fn summarize_state(
        parameters: Parameters<'static>,
        state: State<'static>,
    ) -> Result<StateSummary<'static>, ContractError> {
        let _ = ModFilterParams::from_bytes(parameters.as_ref())?;
        let decoded: ModFilterState =
            cbor_decode_strict(state.as_ref()).map_err(|_| ContractError::InvalidState)?;
        Ok(StateSummary::from(decoded.summary().to_bytes().to_vec()))
    }

    fn get_state_delta(
        parameters: Parameters<'static>,
        state: State<'static>,
        summary: StateSummary<'static>,
    ) -> Result<StateDelta<'static>, ContractError> {
        let _ = ModFilterParams::from_bytes(parameters.as_ref())?;
        let decoded: ModFilterState =
            cbor_decode_strict(state.as_ref()).map_err(|_| ContractError::InvalidState)?;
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

    const MOD_SEED: [u8; 32] = [0x55; 32];

    fn make_event(
        layer_id: Hash32,
        rev: u64,
        ts: u64,
        pt: Hash32,
        media: Option<Hash32>,
        action: ModAction,
    ) -> ModFilterEvent {
        let mut ev = ModFilterEvent {
            layer_id,
            authority_pk: public_key_from_seed(&MOD_SEED),
            rev,
            declared_ts: ts,
            target_point_id: pt,
            target_media_hash: media,
            action,
            reason_code: 1,
            sig_algo: SIG_ALGO_ED25519,
            sig: Sig64::ZERO,
        };
        ev.sig = sign_ed25519(&MOD_SEED, &ev.signing_bytes()).1;
        ev
    }

    #[test]
    fn mod_filter_time_machine_and_permanent_media_denylist() {
        let params = ModFilterParams {
            layer_id: Hash32([0x12; 32]),
            authority_pk: public_key_from_seed(&MOD_SEED),
            max_events: 100,
        };
        let pt = Hash32([0x34; 32]);
        let bad_media = Hash32([0xfe; 32]);

        let mut st = ModFilterState::empty();
        st.events
            .insert(1, make_event(params.layer_id, 1, 1_000, pt, None, ModAction::Hide));
        st.events
            .insert(2, make_event(params.layer_id, 2, 2_000, pt, None, ModAction::Unhide));
        let perm = make_event(
            params.layer_id,
            3,
            3_000,
            pt,
            Some(bad_media),
            ModAction::PermanentIllegalMedia,
        );
        st.permanent_illegal.insert(bad_media, perm);
        assert!(st.validate(&params));

        // Time Machine: visible before t=1000, hidden at t=1500, visible again at t=2500.
        assert!(!st.is_point_hidden_at(&pt, 900));
        assert!(st.is_point_hidden_at(&pt, 1_500));
        assert!(!st.is_point_hidden_at(&pt, 2_500));
        // Permanent illegal media stays banned regardless of Time Machine!
        assert!(st.is_media_permanently_banned(&bad_media));
    }
}
