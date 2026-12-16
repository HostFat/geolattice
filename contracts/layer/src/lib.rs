//! `LayerContract` — Root governance contract for a GeoLattice layer.
//!
//! Holds:
//! - Immutable `LayerGenesis` in `LayerParams` (never re-keyed by state changes)
//! - Per-owner `SignedOwnerCanary` (LWW by `(seq, canary_id_min)`) with freshness anchors
//! - `CoModCert` and `CoModRevocation` (grow-only CRDT sets)
//! - `PowRatchetUpdate` per future spatial epoch (monotonic floor band)
//! - Offline-verifiable `SuccessionSnapshot` (`WeightedAck` union merge, normative `Q_succession_min`)

use std::collections::{BTreeMap, BTreeSet};

use freenet_stdlib::prelude::*;
use geolattice_common::canonical::{cbor_decode_strict, cbor_encode_canonical, Hash32, PubKey};
use geolattice_common::fora_gov::{
    PresidioEpochAdvance, PresidioPolicy, RaidPowEpoch, SafetyModDelegation, SafetyModRevocation,
};
use geolattice_common::summary::BucketSummary;
use geolattice_common::types::{
    CoModCert, CoModRevocation, LayerGenesis, PowRatchetUpdate, SignedOwnerCanary,
    SuccessionSnapshot, MAX_SUCCESSION_DEPTH,
};
use serde::{Deserialize, Serialize};

pub const MAX_ACKS_PER_SUCCESSION: usize = 64;
pub const MAX_SUCCESSION_CLAIMS: usize = 32;
pub const MAX_COMOD_CERTS: usize = 512;
pub const MAX_COMOD_REVOCATIONS: usize = 512;
pub const MAX_RATCHET_UPDATES: usize = 256;
pub const MAX_SAFETY_MOD_DELEGATIONS: usize = 64;
pub const MAX_SAFETY_MOD_REVOCATIONS: usize = 64;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct LayerParams {
    pub genesis: LayerGenesis,
    pub min_creation_pow_q8: u16,
    pub point_ratchet_ceiling_q8: u16,
    pub q_succession_min: u32,
}

impl LayerParams {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ContractError> {
        let params: Self = cbor_decode_strict(bytes).map_err(|_| ContractError::InvalidState)?;
        params
            .genesis
            .verify_self(params.min_creation_pow_q8)
            .map_err(|_| ContractError::InvalidState)?;
        if params.point_ratchet_ceiling_q8 < params.genesis.point_pow_floor_q8
            || params.q_succession_min == 0
        {
            return Err(ContractError::InvalidState);
        }
        Ok(params)
    }

    pub fn layer_id(&self) -> Hash32 {
        self.genesis.layer_id()
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct LayerState {
    /// Latest `SignedOwnerCanary` per authorized owner (`LWW` by `seq`, tie-break `canary_id` min).
    pub canaries: BTreeMap<PubKey, SignedOwnerCanary>,
    /// Grow-only co-moderator certificates keyed by `cert_id()`.
    pub co_mod_certs: BTreeMap<Hash32, CoModCert>,
    /// Grow-only co-moderator revocations keyed by `revocation_id()`.
    pub co_mod_revocations: BTreeMap<Hash32, CoModRevocation>,
    /// Monotonic PoW floor ratchets keyed by `next_epoch` (`LWW` by `seq`, tie-break `update_id` min).
    pub pow_ratchets: BTreeMap<u32, PowRatchetUpdate>,
    /// Offline-verifiable succession snapshots keyed by `claim_id()`.
    pub successions: BTreeMap<Hash32, SuccessionSnapshot>,
    /// Delegated per-layer Safety Mods (grow-only, revocable; also valid for MediaChunk retirement).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub safety_mod_delegations: BTreeMap<Hash32, SafetyModDelegation>,
    /// Revocations of Safety Mod delegations.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub safety_mod_revocations: BTreeMap<Hash32, SafetyModRevocation>,
    /// Latest Presidio Epoch policy (auto-quarantine / hard media freeze thresholds).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub presidio_policy: Option<PresidioPolicy>,
    /// Latest Presidio Epoch advance (resets epoch media counter after review).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub presidio_advance: Option<PresidioEpochAdvance>,
    /// Latest Raid Mode PoW elevation epoch with grandfathered post prefixes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raid_pow_epoch: Option<RaidPowEpoch>,
}

fn keep_first_n<K: Ord + Clone, V>(map: &mut BTreeMap<K, V>, max_len: usize) {
    while map.len() > max_len {
        if let Some(last_key) = map.keys().next_back().cloned() {
            map.remove(&last_key);
        }
    }
}

fn canary_better(candidate: &SignedOwnerCanary, existing: &SignedOwnerCanary) -> bool {
    candidate.seq > existing.seq
        || (candidate.seq == existing.seq && candidate.canary_id() < existing.canary_id())
}

fn ratchet_better(candidate: &PowRatchetUpdate, existing: &PowRatchetUpdate) -> bool {
    candidate.seq > existing.seq
        || (candidate.seq == existing.seq && candidate.update_id() < existing.update_id())
}

impl LayerState {
    pub fn empty() -> Self {
        Self::default()
    }

    /// Compute the monotonically growing set of cryptographically authorized
    /// owners (`creator_pk` + all valid offline-verified succession targets up
    /// to `MAX_SUCCESSION_DEPTH = 3`).
    pub fn authorized_owners(&self, params: &LayerParams) -> Result<BTreeSet<PubKey>, ()> {
        let lid = params.layer_id();
        let mut owners = BTreeSet::new();
        owners.insert(params.genesis.creator_pk);

        for depth in 1u8..=MAX_SUCCESSION_DEPTH {
            let mut next_owners = Vec::new();
            for (cid, snap) in &self.successions {
                if snap.depth != depth {
                    continue;
                }
                if &snap.claim_id() != cid || snap.acks.len() > MAX_ACKS_PER_SUCCESSION {
                    return Err(());
                }
                if !owners.contains(&snap.prev_owner_pk) {
                    return Err(());
                }
                snap.verify_offline(&lid, params.genesis.point_pow_floor_q8, params.q_succession_min)
                    .map_err(|_| ())?;
                next_owners.push(snap.new_owner_pk);
            }
            for pk in next_owners {
                owners.insert(pk);
            }
        }
        Ok(owners)
    }

    /// Canonical highest-depth succession owner (deterministic tie-break:
    /// highest depth, highest normative weight, smallest `claim_id`), or
    /// `genesis.creator_pk` if no succession occurred.
    pub fn canonical_active_owner(&self, params: &LayerParams) -> PubKey {
        self.successions
            .iter()
            .max_by(|(ca, sa), (cb, sb)| {
                let wa: u32 = sa.acks.values().map(|a| a.base_weight()).sum();
                let wb: u32 = sb.acks.values().map(|a| a.base_weight()).sum();
                sa.depth
                    .cmp(&sb.depth)
                    .then_with(|| wa.cmp(&wb))
                    .then_with(|| cb.cmp(ca))
            })
            .map(|(_, s)| s.new_owner_pk)
            .unwrap_or(params.genesis.creator_pk)
    }

    pub fn validate(&self, params: &LayerParams) -> bool {
        if self.successions.len() > MAX_SUCCESSION_CLAIMS
            || self.co_mod_certs.len() > MAX_COMOD_CERTS
            || self.co_mod_revocations.len() > MAX_COMOD_REVOCATIONS
            || self.pow_ratchets.len() > MAX_RATCHET_UPDATES
        {
            return false;
        }
        let lid = params.layer_id();

        // Check every succession has depth 1..=MAX_SUCCESSION_DEPTH and chains from creator_pk.
        for snap in self.successions.values() {
            if snap.depth == 0 || snap.depth > MAX_SUCCESSION_DEPTH {
                return false;
            }
        }
        let Ok(owners) = self.authorized_owners(params) else {
            return false;
        };

        for (pk, canary) in &self.canaries {
            if &canary.owner_pk != pk || !owners.contains(pk) {
                return false;
            }
            if canary.verify_self(&lid).is_err() {
                return false;
            }
        }

        for (cid, cert) in &self.co_mod_certs {
            if &cert.cert_id() != cid || !owners.contains(&cert.granted_by) {
                return false;
            }
            if cert.verify_self(&lid).is_err() {
                return false;
            }
        }

        for (rid, rev) in &self.co_mod_revocations {
            if &rev.revocation_id() != rid || !owners.contains(&rev.revoked_by) {
                return false;
            }
            if rev.verify_self(&lid).is_err() {
                return false;
            }
        }

        for (&ep, ratchet) in &self.pow_ratchets {
            if ratchet.next_epoch != ep || !owners.contains(&ratchet.owner_pk) {
                return false;
            }
            if ratchet
                .verify_self(
                    &lid,
                    params.genesis.point_pow_floor_q8,
                    params.point_ratchet_ceiling_q8,
                )
                .is_err()
            {
                return false;
            }
        }

        if self.safety_mod_delegations.len() > MAX_SAFETY_MOD_DELEGATIONS
            || self.safety_mod_revocations.len() > MAX_SAFETY_MOD_REVOCATIONS
        {
            return false;
        }
        for (did, del) in &self.safety_mod_delegations {
            if &del.delegation_id() != did
                || !owners.contains(&del.owner_pk)
                || del.verify_self(&lid).is_err()
            {
                return false;
            }
        }
        for (rid, rev) in &self.safety_mod_revocations {
            if &rev.revocation_id() != rid
                || !owners.contains(&rev.owner_pk)
                || rev.verify_self(&lid).is_err()
            {
                return false;
            }
        }
        if let Some(pol) = &self.presidio_policy {
            if !owners.contains(&pol.owner_pk) || pol.verify_self(&lid).is_err() {
                return false;
            }
        }
        if let Some(adv) = &self.presidio_advance {
            if adv.verify_against_owners(&lid, &owners).is_err() {
                return false;
            }
        }
        if let Some(raid) = &self.raid_pow_epoch {
            if !owners.contains(&raid.owner_pk)
                || raid
                    .verify_self(
                        &lid,
                        params.genesis.point_pow_floor_q8,
                        params.point_ratchet_ceiling_q8,
                    )
                    .is_err()
            {
                return false;
            }
        }

        true
    }

    pub fn merge_in_place(&mut self, other: Self) -> bool {
        let mut changed = false;
        // 1. Merge successions by claim_id; union acks for identical claim_id.
        for (cid, mut snap) in other.successions {
            match self.successions.get_mut(&cid) {
                Some(existing) => {
                    for (pk, ack) in snap.acks {
                        if let std::collections::btree_map::Entry::Vacant(v) =
                            existing.acks.entry(pk)
                        {
                            v.insert(ack);
                            changed = true;
                        }
                    }
                    keep_first_n(&mut existing.acks, MAX_ACKS_PER_SUCCESSION);
                }
                None => {
                    keep_first_n(&mut snap.acks, MAX_ACKS_PER_SUCCESSION);
                    self.successions.insert(cid, snap);
                    changed = true;
                }
            }
        }
        keep_first_n(&mut self.successions, MAX_SUCCESSION_CLAIMS);

        // 2. Merge canaries LWW per owner.
        for (pk, canary) in other.canaries {
            match self.canaries.get(&pk) {
                Some(existing) if !canary_better(&canary, existing) => {}
                _ => {
                    self.canaries.insert(pk, canary);
                    changed = true;
                }
            }
        }

        // 3. Merge co-mod certs & revocations (grow-only, deterministic cap).
        for (cid, cert) in other.co_mod_certs {
            if let std::collections::btree_map::Entry::Vacant(v) = self.co_mod_certs.entry(cid) {
                v.insert(cert);
                changed = true;
            }
        }
        keep_first_n(&mut self.co_mod_certs, MAX_COMOD_CERTS);

        for (rid, rev) in other.co_mod_revocations {
            if let std::collections::btree_map::Entry::Vacant(v) =
                self.co_mod_revocations.entry(rid)
            {
                v.insert(rev);
                changed = true;
            }
        }
        keep_first_n(&mut self.co_mod_revocations, MAX_COMOD_REVOCATIONS);

        // 4. Merge PoW ratchets LWW per next_epoch.
        for (ep, ratchet) in other.pow_ratchets {
            match self.pow_ratchets.get(&ep) {
                Some(existing) if !ratchet_better(&ratchet, existing) => {}
                _ => {
                    self.pow_ratchets.insert(ep, ratchet);
                    changed = true;
                }
            }
        }
        keep_first_n(&mut self.pow_ratchets, MAX_RATCHET_UPDATES);

        // 5. Merge Safety Mods, Presidio Epochs & Raid Mode (exact semilattice).
        for (did, del) in other.safety_mod_delegations {
            if let std::collections::btree_map::Entry::Vacant(v) =
                self.safety_mod_delegations.entry(did)
            {
                v.insert(del);
                changed = true;
            }
        }
        keep_first_n(&mut self.safety_mod_delegations, MAX_SAFETY_MOD_DELEGATIONS);

        for (rid, rev) in other.safety_mod_revocations {
            if let std::collections::btree_map::Entry::Vacant(v) =
                self.safety_mod_revocations.entry(rid)
            {
                v.insert(rev);
                changed = true;
            }
        }
        keep_first_n(&mut self.safety_mod_revocations, MAX_SAFETY_MOD_REVOCATIONS);

        if let Some(inc) = other.presidio_policy {
            let take = match &self.presidio_policy {
                None => true,
                Some(cur) => {
                    inc.seq > cur.seq
                        || (inc.seq == cur.seq && inc.policy_id() < cur.policy_id())
                }
            };
            if take {
                self.presidio_policy = Some(inc);
                changed = true;
            }
        }
        if let Some(inc) = other.presidio_advance {
            let take = match &self.presidio_advance {
                None => true,
                Some(cur) => {
                    inc.presidio_epoch > cur.presidio_epoch
                        || (inc.presidio_epoch == cur.presidio_epoch
                            && inc.advance_id() < cur.advance_id())
                }
            };
            if take {
                self.presidio_advance = Some(inc);
                changed = true;
            }
        }
        if let Some(inc) = other.raid_pow_epoch {
            let take = match &self.raid_pow_epoch {
                None => true,
                Some(cur) => {
                    inc.pow_epoch > cur.pow_epoch
                        || (inc.pow_epoch == cur.pow_epoch && inc.epoch_id() < cur.epoch_id())
                }
            };
            if take {
                self.raid_pow_epoch = Some(inc);
                changed = true;
            }
        }
        changed
    }

    /// Prune any records signed by owners evicted when `successions` hits `MAX_SUCCESSION_CLAIMS`.
    pub fn prune_orphaned_owner_records(&mut self, params: &LayerParams) -> bool {
        let lid = params.layer_id();
        let mut owners = BTreeSet::new();
        owners.insert(params.genesis.creator_pk);
        for depth in 1u8..=MAX_SUCCESSION_DEPTH {
            let mut next_owners = Vec::new();
            for snap in self.successions.values() {
                if snap.depth == depth && owners.contains(&snap.prev_owner_pk) {
                    next_owners.push(snap.new_owner_pk);
                }
            }
            for pk in next_owners {
                owners.insert(pk);
            }
        }
        let mut pruned = false;
        let len_before = self.successions.len();
        self.successions
            .retain(|_, s| owners.contains(&s.prev_owner_pk) && owners.contains(&s.new_owner_pk));
        pruned |= self.successions.len() != len_before;

        let len_before = self.canaries.len();
        self.canaries.retain(|pk, _| owners.contains(pk));
        pruned |= self.canaries.len() != len_before;

        let len_before = self.co_mod_certs.len();
        self.co_mod_certs.retain(|_, c| owners.contains(&c.granted_by));
        pruned |= self.co_mod_certs.len() != len_before;

        let len_before = self.co_mod_revocations.len();
        self.co_mod_revocations.retain(|_, r| owners.contains(&r.revoked_by));
        pruned |= self.co_mod_revocations.len() != len_before;

        let len_before = self.pow_ratchets.len();
        self.pow_ratchets.retain(|_, r| owners.contains(&r.owner_pk));
        pruned |= self.pow_ratchets.len() != len_before;

        let len_before = self.safety_mod_delegations.len();
        self.safety_mod_delegations.retain(|_, d| owners.contains(&d.owner_pk));
        pruned |= self.safety_mod_delegations.len() != len_before;

        let len_before = self.safety_mod_revocations.len();
        self.safety_mod_revocations.retain(|_, r| owners.contains(&r.owner_pk));
        pruned |= self.safety_mod_revocations.len() != len_before;

        if let Some(pol) = &self.presidio_policy {
            if !owners.contains(&pol.owner_pk) {
                self.presidio_policy = None;
                pruned = true;
            }
        }
        if let Some(adv) = &self.presidio_advance {
            if adv.verify_against_owners(&lid, &owners).is_err() {
                self.presidio_advance = None;
                pruned = true;
            }
        }
        if let Some(raid) = &self.raid_pow_epoch {
            if !owners.contains(&raid.owner_pk) {
                self.raid_pow_epoch = None;
                pruned = true;
            }
        }
        pruned
    }

    pub fn summary(&self) -> BucketSummary {
        let mut items: Vec<(Hash32, Vec<u8>)> = Vec::new();
        for (pk, c) in &self.canaries {
            let mut key = [0u8; 32];
            key.copy_from_slice(pk.as_bytes());
            key[0] ^= 0x11;
            let val = cbor_encode_canonical(c).unwrap_or_default();
            items.push((Hash32(key), val));
        }
        for (cid, cert) in &self.co_mod_certs {
            let val = cbor_encode_canonical(cert).unwrap_or_default();
            items.push((*cid, val));
        }
        for (rid, rev) in &self.co_mod_revocations {
            let val = cbor_encode_canonical(rev).unwrap_or_default();
            items.push((*rid, val));
        }
        for (&ep, r) in &self.pow_ratchets {
            let mut k = [0u8; 32];
            k[0] = 0x44;
            k[1..5].copy_from_slice(&ep.to_le_bytes());
            let val = cbor_encode_canonical(r).unwrap_or_default();
            items.push((Hash32(k), val));
        }
        for (cid, s) in &self.successions {
            let val = cbor_encode_canonical(s).unwrap_or_default();
            items.push((*cid, val));
        }
        for (did, del) in &self.safety_mod_delegations {
            items.push((*did, cbor_encode_canonical(del).unwrap_or_default()));
        }
        for (rid, rev) in &self.safety_mod_revocations {
            items.push((*rid, cbor_encode_canonical(rev).unwrap_or_default()));
        }
        if let Some(pol) = &self.presidio_policy {
            items.push((Hash32([0x91; 32]), cbor_encode_canonical(pol).unwrap_or_default()));
        }
        if let Some(adv) = &self.presidio_advance {
            items.push((Hash32([0x92; 32]), cbor_encode_canonical(adv).unwrap_or_default()));
        }
        if let Some(raid) = &self.raid_pow_epoch {
            items.push((Hash32([0x93; 32]), cbor_encode_canonical(raid).unwrap_or_default()));
        }
        items.sort_by(|a, b| a.0.cmp(&b.0));
        BucketSummary::from_sorted_digests(items.iter().map(|(k, v)| (k, v.as_slice())))
    }

    pub fn delta_for_mask(&self, mask: u16) -> Self {
        let mut delta = Self::empty();
        if mask == 0 {
            return delta;
        }
        for (pk, c) in &self.canaries {
            let mut key = [0u8; 32];
            key.copy_from_slice(pk.as_bytes());
            key[0] ^= 0x11;
            if (mask & (1u16 << BucketSummary::bucket_of(&Hash32(key)))) != 0 {
                delta.canaries.insert(*pk, c.clone());
            }
        }
        for (cid, cert) in &self.co_mod_certs {
            if (mask & (1u16 << BucketSummary::bucket_of(cid))) != 0 {
                delta.co_mod_certs.insert(*cid, cert.clone());
            }
        }
        for (rid, rev) in &self.co_mod_revocations {
            if (mask & (1u16 << BucketSummary::bucket_of(rid))) != 0 {
                delta.co_mod_revocations.insert(*rid, rev.clone());
            }
        }
        for (&ep, r) in &self.pow_ratchets {
            let mut k = [0u8; 32];
            k[0] = 0x44;
            k[1..5].copy_from_slice(&ep.to_le_bytes());
            if (mask & (1u16 << BucketSummary::bucket_of(&Hash32(k)))) != 0 {
                delta.pow_ratchets.insert(ep, r.clone());
            }
        }
        for (cid, s) in &self.successions {
            if (mask & (1u16 << BucketSummary::bucket_of(cid))) != 0 {
                delta.successions.insert(*cid, s.clone());
            }
        }
        for (did, del) in &self.safety_mod_delegations {
            if (mask & (1u16 << BucketSummary::bucket_of(did))) != 0 {
                delta.safety_mod_delegations.insert(*did, del.clone());
            }
        }
        for (rid, rev) in &self.safety_mod_revocations {
            if (mask & (1u16 << BucketSummary::bucket_of(rid))) != 0 {
                delta.safety_mod_revocations.insert(*rid, rev.clone());
            }
        }
        if let Some(pol) = &self.presidio_policy {
            if (mask & (1u16 << BucketSummary::bucket_of(&Hash32([0x91; 32])))) != 0 {
                delta.presidio_policy = Some(pol.clone());
            }
        }
        if let Some(adv) = &self.presidio_advance {
            if (mask & (1u16 << BucketSummary::bucket_of(&Hash32([0x92; 32])))) != 0 {
                delta.presidio_advance = Some(adv.clone());
            }
        }
        if let Some(raid) = &self.raid_pow_epoch {
            if (mask & (1u16 << BucketSummary::bucket_of(&Hash32([0x93; 32])))) != 0 {
                delta.raid_pow_epoch = Some(raid.clone());
            }
        }
        // Include successions if any successor-signed record is in delta so delta self-validates!
        if !delta.canaries.is_empty()
            || !delta.co_mod_certs.is_empty()
            || !delta.co_mod_revocations.is_empty()
            || !delta.pow_ratchets.is_empty()
            || !delta.safety_mod_delegations.is_empty()
            || !delta.safety_mod_revocations.is_empty()
            || delta.presidio_policy.is_some()
            || delta.presidio_advance.is_some()
            || delta.raid_pow_epoch.is_some()
        {
            for (cid, s) in &self.successions {
                delta.successions.insert(*cid, s.clone());
            }
        }
        delta
    }
}

pub struct LayerContract;

#[contract]
impl ContractInterface for LayerContract {
    fn validate_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        _related: RelatedContracts<'static>,
    ) -> Result<ValidateResult, ContractError> {
        let params = LayerParams::from_bytes(parameters.as_ref())?;
        let decoded: LayerState =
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
        let params = LayerParams::from_bytes(parameters.as_ref())?;
        let mut current: LayerState =
            cbor_decode_strict(state.as_ref()).map_err(|_| ContractError::InvalidState)?;
        if !current.validate(&params) {
            return Err(ContractError::InvalidState);
        }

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
                let incoming: LayerState =
                    cbor_decode_strict(bytes).map_err(|_| ContractError::InvalidUpdate)?;
                if !incoming.validate(&params) {
                    return Err(ContractError::InvalidUpdate);
                }
                if current.merge_in_place(incoming) {
                    changed = true;
                }
            }
        }

        if current.prune_orphaned_owner_records(&params) {
            changed = true;
        }
        if !current.validate(&params) {
            return Err(ContractError::InvalidUpdate);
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
        let _ = LayerParams::from_bytes(parameters.as_ref())?;
        let decoded: LayerState =
            cbor_decode_strict(state.as_ref()).map_err(|_| ContractError::InvalidState)?;
        Ok(StateSummary::from(decoded.summary().to_bytes().to_vec()))
    }

    fn get_state_delta(
        parameters: Parameters<'static>,
        state: State<'static>,
        summary: StateSummary<'static>,
    ) -> Result<StateDelta<'static>, ContractError> {
        let _ = LayerParams::from_bytes(parameters.as_ref())?;
        let decoded: LayerState =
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
    use geolattice_common::pow::{solve_pow, LdiTier, PowProof};
    use geolattice_common::types::{PointHeader, ProvenanceTier, WeightClass, WeightedAck};

    const OWNER_SEED: [u8; 32] = [0x11; 32];
    const COMOD_SEED: [u8; 32] = [0x22; 32];
    const NEW_OWNER_SEED: [u8; 32] = [0x33; 32];

    fn make_params() -> LayerParams {
        let mut g = LayerGenesis {
            version: 1,
            creator_pk: public_key_from_seed(&OWNER_SEED),
            zone_cells: BTreeSet::from([0x821e87fffffffff]),
            area_km2_e2: 1_000,
            ldi_tier: LdiTier::Res2,
            weight_class: WeightClass::Light,
            vocab_id: Hash32([0xaa; 32]),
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
        g.creator_sig = sign_ed25519(&OWNER_SEED, &g.signing_bytes()).1;
        LayerParams {
            genesis: g,
            min_creation_pow_q8: 6 * 256,
            point_ratchet_ceiling_q8: 12 * 256,
            q_succession_min: 4, // small unit-test quorum
        }
    }

    fn make_header(layer_id: Hash32, seed: &[u8; 32], ts: u64) -> PointHeader {
        let mut h = PointHeader {
            layer_id,
            author_pk: public_key_from_seed(seed),
            created_ts: ts,
            dag_parents: Vec::new(),
            vocab_id: Hash32([0xaa; 32]),
            vocab_code: 1,
            provenance: ProvenanceTier::DirectObservation,
            initial_state_code: 0,
            geom_hash: Hash32([0x10; 32]),
            body_hash: Hash32([0x20; 32]),
            pow: PowProof::default(),
            sig_algo: SIG_ALGO_ED25519,
            author_sig: Sig64::ZERO,
        };
        h.pow = solve_pow(&h.pow_challenge(), 6 * 256, 0, 50_000).unwrap();
        h.author_sig = sign_ed25519(seed, &h.signing_bytes()).1;
        h
    }

    #[test]
    fn layer_canary_comod_ratchet_and_succession_merge_laws() {
        let params = make_params();
        let lid = params.layer_id();

        let mut s1 = LayerState::empty();
        let mut canary = SignedOwnerCanary {
            layer_id: lid,
            owner_pk: params.genesis.creator_pk,
            seq: 1,
            declared_ts: 1_800_000_000,
            cadence_days: 14,
            status_flags: 1,
            freshness_anchors: [Hash32([0x01; 32]), Hash32([0x02; 32])],
            sig_algo: SIG_ALGO_ED25519,
            sig: Sig64::ZERO,
        };
        canary.sig = sign_ed25519(&OWNER_SEED, &canary.signing_bytes()).1;
        s1.canaries.insert(canary.owner_pk, canary.clone());

        let mut cert = CoModCert {
            layer_id: lid,
            granted_by: params.genesis.creator_pk,
            co_mod_pk: public_key_from_seed(&COMOD_SEED),
            epoch_seq: 1,
            declared_day: 20_800,
            sig_algo: SIG_ALGO_ED25519,
            sig: Sig64::ZERO,
        };
        cert.sig = sign_ed25519(&OWNER_SEED, &cert.signing_bytes()).1;
        s1.co_mod_certs.insert(cert.cert_id(), cert.clone());
        assert!(s1.validate(&params));

        // Build valid succession snapshot with 1 veteran acker (7 headers -> weight 4 >= q_min=4).
        let mut s2 = LayerState::empty();
        let mut snap = SuccessionSnapshot {
            layer_id: lid,
            depth: 1,
            prev_owner_pk: params.genesis.creator_pk,
            last_canary_seq: 1,
            last_canary_ts: 1_800_000_000,
            new_owner_pk: public_key_from_seed(&NEW_OWNER_SEED),
            acks: BTreeMap::new(),
        };
        let cid = snap.claim_id();
        let headers: Vec<PointHeader> = (0..7u64)
            .map(|i| make_header(lid, &COMOD_SEED, 1_799_000_000 + i * 50_000))
            .collect();
        let mut ack = WeightedAck {
            claim_id: cid,
            layer_id: lid,
            observed_canary_seq: 1,
            acker_pk: public_key_from_seed(&COMOD_SEED),
            evidence_headers: headers,
            declared_day: 20_840,
            pow: PowProof::default(),
            sig_algo: SIG_ALGO_ED25519,
            sig: Sig64::ZERO,
        };
        ack.sig = sign_ed25519(&COMOD_SEED, &ack.signing_bytes()).1;
        snap.acks.insert(ack.acker_pk, ack);
        s2.successions.insert(cid, snap);
        assert!(s2.validate(&params));

        // Commutativity: merge(s1, s2) == merge(s2, s1)
        let mut m12 = s1.clone();
        m12.merge_in_place(s2.clone());
        let mut m21 = s2.clone();
        m21.merge_in_place(s1.clone());
        assert_eq!(m12, m21);
        assert!(m12.validate(&params));
        assert_eq!(m12.canonical_active_owner(&params), public_key_from_seed(&NEW_OWNER_SEED));

        // Self-delta must be 0 bytes.
        let p_bytes = Parameters::from(cbor_encode_canonical(&params).unwrap());
        let st_bytes = State::from(cbor_encode_canonical(&m12).unwrap());
        let sum = LayerContract::summarize_state(p_bytes.clone(), st_bytes.clone()).unwrap();
        let delta = LayerContract::get_state_delta(p_bytes, st_bytes, sum).unwrap();
        assert!(delta.as_ref().is_empty());
    }
}
