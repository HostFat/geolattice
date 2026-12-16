//! `LdiAnnounceContract` — Ownerless Strada A Layer Discovery Index (LDI) across
//! the 4 coarse announcement tiers (`Global`, `Res0`, `Res1`, `Res2`).
//!
//! Guarantees:
//! - 100% ownerless Strada A: static mobile-equitable `min_announce_pow_q8` in
//!   immutable `LdiAnnounceParams`; permissionless epoch rollover; optional
//!   deterministic `BLAKE3(layer_id)[0] % shard_count` sharding (`shard_count = 1`
//!   or `8` for `Global` hotspot relief).
//! - Monotonic `seq` LWW per `layer_id` with dual-authority `Superseded`:
//!   owner (`Creator` / offline-verified `Successor`) OR `ForkQuorumSnapshot`
//!   (`>= q_fork_min`), with owner precedence on equal `seq` (veto).
//! - Separate `counter_claims` map keyed by `(layer_id, challenger_pk)` with
//!   independent anti-spam PoW (`min_counter_claim_pow_q8`), retained strictly
//!   against surviving `entries` so saturation remains an exact join-semilattice.
//! - Pure offline `validate_state`, 128 B `BucketSummary`, 0 B self-delta.

use std::collections::{BTreeMap, BTreeSet};

use freenet_stdlib::prelude::*;
use geolattice_common::canonical::{cbor_decode_strict, cbor_encode_canonical, Hash32, PubKey};
use geolattice_common::fora_gov::{leading_zero_bits, VitalityPing, LDI_PROTECTED_POW_BITS};
use geolattice_common::pow::{pow_digest, LdiTier};
use geolattice_common::summary::BucketSummary;
use geolattice_common::types::{AnnounceRecord, AnnounceStatus, CounterClaim, H3Cell};
use serde::{Deserialize, Serialize};

pub const MAX_SHARD_COUNT: u8 = 64;
pub const MAX_VITALITY_PINGS: usize = 2_048;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct LdiAnnounceParams {
    pub tier: LdiTier,
    pub cell: H3Cell,
    pub epoch: u32,
    pub shard_id: u8,
    pub shard_count: u8,
    pub min_announce_pow_q8: u16,
    pub min_update_pow_q8: u16,
    pub min_counter_claim_pow_q8: u16,
    pub q_succession_min: u32,
    pub q_fork_min: u32,
    pub max_entries: u32,
    pub max_counter_claims: u32,
}

impl LdiAnnounceParams {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ContractError> {
        let p: Self = cbor_decode_strict(bytes).map_err(|_| ContractError::InvalidState)?;
        if p.shard_count == 0
            || p.shard_count > MAX_SHARD_COUNT
            || p.shard_id >= p.shard_count
            || p.max_entries == 0
            || p.max_counter_claims == 0
            || p.q_succession_min == 0
            || p.q_fork_min == 0
        {
            return Err(ContractError::InvalidState);
        }
        if p.tier == LdiTier::Global && p.cell != 0 {
            return Err(ContractError::InvalidState);
        }
        if p.tier != LdiTier::Global && p.cell == 0 {
            return Err(ContractError::InvalidState);
        }
        Ok(p)
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct LdiAnnounceState {
    pub entries: BTreeMap<Hash32, AnnounceRecord>,
    pub counter_claims: BTreeMap<(Hash32, PubKey), CounterClaim>,
    /// Lightweight PoW vitality pings (`LayerVote`, `PointStillValid`, opt-in `FavoritePing`)
    /// keyed by `(epoch_72h, layer_id, author_tag)` so completed Evergreen layers stay discoverable
    /// without synthetic edits (`keep_last_n(MAX_VITALITY_PINGS)` -> exact semilattice).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub vitality_pings: BTreeMap<(u32, Hash32, [u8; 16]), VitalityPing>,
}

/// Intrinsic, immutable genesis creation PoW leading-zero bits for an `AnnounceRecord`.
/// Because `genesis` is fixed forever per `layer_id`, ranking by `(pow_bits DESC, layer_id ASC)`
/// inside disjoint Protected/Open buckets is strictly associative, commutative, and idempotent!
pub fn record_genesis_pow_bits(rec: &AnnounceRecord) -> u8 {
    let digest = pow_digest(&rec.genesis.pow_challenge(), rec.genesis.creation_pow.nonce);
    leading_zero_bits(digest.as_bytes())
}

pub fn is_protected_record(rec: &AnnounceRecord) -> bool {
    record_genesis_pow_bits(rec) >= LDI_PROTECTED_POW_BITS
}

/// Disjoint 2-bucket anti-Sybil caps (Fora pattern):
/// - Protected bucket (`>= 22-bit` creation PoW): `max_entries / 2` slots.
/// - Open bucket (`< 22-bit` creation PoW): `max_entries - protected_cap` slots.
/// When `max_entries == 1`, falls back to `(1, 1)` single-slot mode.
pub fn ldi_bucket_caps(max_entries: usize) -> (usize, usize) {
    if max_entries <= 1 {
        return (max_entries, max_entries);
    }
    let protected_cap = max_entries / 2;
    let open_cap = max_entries - protected_cap;
    (protected_cap, open_cap)
}

fn retain_two_bucket_entries(entries: &mut BTreeMap<Hash32, AnnounceRecord>, max_entries: usize) {
    if max_entries == 0 {
        entries.clear();
        return;
    }
    let (protected_cap, open_cap) = ldi_bucket_caps(max_entries);
    if max_entries == 1 {
        if entries.len() <= 1 {
            return;
        }
        let mut all: Vec<(u8, Hash32)> = entries
            .iter()
            .map(|(lid, rec)| (record_genesis_pow_bits(rec), *lid))
            .collect();
        all.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        let keep = all[0].1;
        entries.retain(|lid, _| *lid == keep);
        return;
    }

    let mut protected_keys: Vec<(u8, Hash32)> = Vec::new();
    let mut open_keys: Vec<(u8, Hash32)> = Vec::new();
    for (lid, rec) in entries.iter() {
        let bits = record_genesis_pow_bits(rec);
        if bits >= LDI_PROTECTED_POW_BITS {
            protected_keys.push((bits, *lid));
        } else {
            open_keys.push((bits, *lid));
        }
    }
    if protected_keys.len() <= protected_cap && open_keys.len() <= open_cap {
        return;
    }
    protected_keys.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    open_keys.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    let mut keep = BTreeSet::new();
    for (_, lid) in protected_keys.into_iter().take(protected_cap) {
        keep.insert(lid);
    }
    for (_, lid) in open_keys.into_iter().take(open_cap) {
        keep.insert(lid);
    }
    entries.retain(|lid, _| keep.contains(lid));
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

fn record_cbor_hash(rec: &AnnounceRecord) -> Hash32 {
    let bytes = cbor_encode_canonical(rec).unwrap_or_default();
    Hash32(*blake3::hash(&bytes).as_bytes())
}

fn announce_better(candidate: &AnnounceRecord, existing: &AnnounceRecord) -> bool {
    if candidate.entry.seq != existing.entry.seq {
        return candidate.entry.seq > existing.entry.seq;
    }
    let c_rank = candidate.authority.precedence_rank();
    let e_rank = existing.authority.precedence_rank();
    if c_rank != e_rank {
        return c_rank > e_rank;
    }
    let c_id = candidate.entry.entry_id();
    let e_id = existing.entry.entry_id();
    if c_id != e_id {
        return c_id < e_id;
    }
    record_cbor_hash(candidate) < record_cbor_hash(existing)
}

fn counter_claim_better(candidate: &CounterClaim, existing: &CounterClaim) -> bool {
    if candidate.target_seq != existing.target_seq {
        return candidate.target_seq > existing.target_seq;
    }
    if candidate.observed_at_day != existing.observed_at_day {
        return candidate.observed_at_day > existing.observed_at_day;
    }
    candidate.claim_id() < existing.claim_id()
}

impl LdiAnnounceState {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn validate(&self, params: &LdiAnnounceParams) -> bool {
        let max_entries = params.max_entries as usize;
        if self.entries.len() > max_entries
            || self.counter_claims.len() > params.max_counter_claims as usize
            || self.vitality_pings.len() > MAX_VITALITY_PINGS
        {
            return false;
        }
        let (protected_cap, open_cap) = ldi_bucket_caps(max_entries);
        let mut protected_count = 0usize;
        let mut open_count = 0usize;
        for (layer_id, rec) in &self.entries {
            if &rec.entry.layer_id != layer_id {
                return false;
            }
            // Anti-censorship invariant: once announced publicly on LDI, not even the owner
            // (or a coerced key) can delist the layer from public discovery.
            if rec.entry.status == AnnounceStatus::Delisted {
                return false;
            }
            if rec
                .verify_self(
                    params.tier,
                    params.cell,
                    params.epoch,
                    params.shard_id,
                    params.shard_count,
                    params.min_announce_pow_q8,
                    params.min_update_pow_q8,
                    params.q_succession_min,
                    params.q_fork_min,
                )
                .is_err()
            {
                return false;
            }
            if is_protected_record(rec) {
                protected_count += 1;
            } else {
                open_count += 1;
            }
        }
        if max_entries > 1 && (protected_count > protected_cap || open_count > open_cap) {
            return false;
        }
        for ((layer_id, challenger_pk), cc) in &self.counter_claims {
            if &cc.layer_id != layer_id || &cc.challenger_pk != challenger_pk {
                return false;
            }
            if !self.entries.contains_key(layer_id) {
                return false;
            }
            if cc.verify_self(params.min_counter_claim_pow_q8).is_err() {
                return false;
            }
        }
        for ((epoch_72h, layer_id, author_tag), vp) in &self.vitality_pings {
            if vp.epoch_72h != *epoch_72h
                || &vp.layer_id != layer_id
                || &vp.author_tag != author_tag
                || !self.entries.contains_key(layer_id)
                || vp.verify_self().is_err()
            {
                return false;
            }
        }
        true
    }

    /// Incremental validation for `#[contract(update_validates)]`: verifies only
    /// incoming entries, counter-claims, and vitality pings not already identical in `existing`.
    pub fn validate_incremental(&self, existing: &Self, params: &LdiAnnounceParams) -> bool {
        let max_entries = params.max_entries as usize;
        if self.entries.len() > max_entries
            || self.counter_claims.len() > params.max_counter_claims as usize
            || self.vitality_pings.len() > MAX_VITALITY_PINGS
        {
            return false;
        }
        let (protected_cap, open_cap) = ldi_bucket_caps(max_entries);
        let mut protected_count = 0usize;
        let mut open_count = 0usize;
        for (layer_id, rec) in &self.entries {
            if is_protected_record(rec) {
                protected_count += 1;
            } else {
                open_count += 1;
            }
            if existing.entries.get(layer_id) == Some(rec) {
                continue;
            }
            if &rec.entry.layer_id != layer_id {
                return false;
            }
            if rec.entry.status == AnnounceStatus::Delisted {
                return false;
            }
            if rec
                .verify_self(
                    params.tier,
                    params.cell,
                    params.epoch,
                    params.shard_id,
                    params.shard_count,
                    params.min_announce_pow_q8,
                    params.min_update_pow_q8,
                    params.q_succession_min,
                    params.q_fork_min,
                )
                .is_err()
            {
                return false;
            }
        }
        if max_entries > 1 && (protected_count > protected_cap || open_count > open_cap) {
            return false;
        }
        for ((layer_id, challenger_pk), cc) in &self.counter_claims {
            if existing.counter_claims.get(&(*layer_id, *challenger_pk)) == Some(cc) {
                continue;
            }
            if &cc.layer_id != layer_id || &cc.challenger_pk != challenger_pk {
                return false;
            }
            if !self.entries.contains_key(layer_id) && !existing.entries.contains_key(layer_id) {
                return false;
            }
            if cc.verify_self(params.min_counter_claim_pow_q8).is_err() {
                return false;
            }
        }
        for ((epoch_72h, layer_id, author_tag), vp) in &self.vitality_pings {
            if existing.vitality_pings.get(&(*epoch_72h, *layer_id, *author_tag)) == Some(vp) {
                continue;
            }
            if vp.epoch_72h != *epoch_72h
                || &vp.layer_id != layer_id
                || &vp.author_tag != author_tag
                || (!self.entries.contains_key(layer_id) && !existing.entries.contains_key(layer_id))
                || vp.verify_self().is_err()
            {
                return false;
            }
        }
        true
    }

    pub fn merge_in_place(&mut self, other: Self, params: &LdiAnnounceParams) -> bool {
        let mut changed = false;
        for (lid, rec) in other.entries {
            if rec.entry.status == AnnounceStatus::Delisted {
                continue;
            }
            match self.entries.get(&lid) {
                Some(existing) if !announce_better(&rec, existing) => {}
                _ => {
                    self.entries.insert(lid, rec);
                    changed = true;
                }
            }
        }
        retain_two_bucket_entries(&mut self.entries, params.max_entries as usize);

        for (key, cc) in other.counter_claims {
            match self.counter_claims.get(&key) {
                Some(existing) if !counter_claim_better(&cc, existing) => {}
                _ => {
                    self.counter_claims.insert(key, cc);
                    changed = true;
                }
            }
        }
        let cc_before = self.counter_claims.len();
        self.counter_claims
            .retain(|(lid, _), _| self.entries.contains_key(lid));
        if self.counter_claims.len() != cc_before {
            changed = true;
        }
        keep_first_n(&mut self.counter_claims, params.max_counter_claims as usize);

        for (key, vp) in other.vitality_pings {
            match self.vitality_pings.get(&key) {
                Some(existing)
                    if vp.kind.weight() < existing.kind.weight()
                        || (vp.kind.weight() == existing.kind.weight()
                            && vp.ping_id() >= existing.ping_id()) => {}
                _ => {
                    self.vitality_pings.insert(key, vp);
                    changed = true;
                }
            }
        }
        let vp_before = self.vitality_pings.len();
        self.vitality_pings
            .retain(|(_, lid, _), _| self.entries.contains_key(lid));
        if self.vitality_pings.len() != vp_before {
            changed = true;
        }
        keep_last_n(&mut self.vitality_pings, MAX_VITALITY_PINGS);
        changed
    }

    pub fn summary(&self) -> BucketSummary {
        let mut items: Vec<(Hash32, [u8; 32])> = Vec::with_capacity(
            self.entries.len() + self.counter_claims.len() + self.vitality_pings.len(),
        );
        for (lid, rec) in &self.entries {
            let mut h = blake3::Hasher::new();
            h.update(b"e");
            h.update(&cbor_encode_canonical(rec).unwrap_or_default());
            items.push((*lid, *h.finalize().as_bytes()));
        }
        for ((lid, pk), cc) in &self.counter_claims {
            let mut h = blake3::Hasher::new();
            h.update(b"c");
            h.update(pk.as_bytes());
            h.update(&cbor_encode_canonical(cc).unwrap_or_default());
            items.push((*lid, *h.finalize().as_bytes()));
        }
        for ((ep, lid, tag), vp) in &self.vitality_pings {
            let mut h = blake3::Hasher::new();
            h.update(b"v");
            h.update(&ep.to_le_bytes());
            h.update(tag);
            h.update(&cbor_encode_canonical(vp).unwrap_or_default());
            items.push((*lid, *h.finalize().as_bytes()));
        }
        items.sort_unstable();
        BucketSummary::from_sorted_digests(items.iter().map(|(k, d)| (k, d.as_slice())))
    }

    pub fn delta_for_mask(&self, mask: u16) -> Option<Self> {
        if mask == 0 {
            return None;
        }
        let mut delta = Self::empty();
        for (lid, rec) in &self.entries {
            if (mask & (1u16 << BucketSummary::bucket_of(lid))) != 0 {
                delta.entries.insert(*lid, rec.clone());
            }
        }
        for ((lid, pk), cc) in &self.counter_claims {
            if (mask & (1u16 << BucketSummary::bucket_of(lid))) != 0 {
                delta.counter_claims.insert((*lid, *pk), cc.clone());
            }
        }
        for ((ep, lid, tag), vp) in &self.vitality_pings {
            if (mask & (1u16 << BucketSummary::bucket_of(lid))) != 0 {
                delta.vitality_pings.insert((*ep, *lid, *tag), vp.clone());
                if let Some(rec) = self.entries.get(lid) {
                    delta.entries.insert(*lid, rec.clone());
                }
            }
        }
        if delta.entries.is_empty()
            && delta.counter_claims.is_empty()
            && delta.vitality_pings.is_empty()
        {
            None
        } else {
            Some(delta)
        }
    }
}

pub struct LdiAnnounceContract;

#[contract(update_validates)]
impl ContractInterface for LdiAnnounceContract {
    fn validate_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        _related: RelatedContracts<'static>,
    ) -> Result<ValidateResult, ContractError> {
        let params = LdiAnnounceParams::from_bytes(parameters.as_ref())?;
        let decoded: LdiAnnounceState = match cbor_decode_strict(state.as_ref()) {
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
        let params = LdiAnnounceParams::from_bytes(parameters.as_ref())?;
        let mut current: LdiAnnounceState =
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
                let incoming: LdiAnnounceState =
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
        let _ = LdiAnnounceParams::from_bytes(parameters.as_ref())?;
        let decoded: LdiAnnounceState =
            cbor_decode_strict(state.as_ref()).map_err(|_| ContractError::InvalidState)?;
        Ok(StateSummary::from(decoded.summary().to_bytes().to_vec()))
    }

    fn get_state_delta(
        parameters: Parameters<'static>,
        state: State<'static>,
        summary: StateSummary<'static>,
    ) -> Result<StateDelta<'static>, ContractError> {
        let _ = LdiAnnounceParams::from_bytes(parameters.as_ref())?;
        let decoded: LdiAnnounceState =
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
    use geolattice_common::pow::{solve_pow, PowProof};
    use geolattice_common::types::{
        ldi_layer_shard, AnnounceAuthority, AnnounceEntry, AnnounceStatus, ForkQuorumSnapshot,
        LayerGenesis, PointHeader, ProvenanceTier, RankClaim, WeightClass, WeightedAck,
    };

    const OWNER_A: [u8; 32] = [0x11; 32];
    const OWNER_B: [u8; 32] = [0x22; 32];
    const CHALLENGER: [u8; 32] = [0x33; 32];
    const ACKER_1: [u8; 32] = [0x44; 32];

    fn make_params(shard_id: u8, shard_count: u8, max_entries: u32) -> LdiAnnounceParams {
        LdiAnnounceParams {
            tier: LdiTier::Global,
            cell: 0,
            epoch: 0,
            shard_id,
            shard_count,
            min_announce_pow_q8: 6 * 256,
            min_update_pow_q8: 4 * 256,
            min_counter_claim_pow_q8: 6 * 256,
            q_succession_min: 4,
            q_fork_min: 4,
            max_entries,
            max_counter_claims: 16,
        }
    }

    fn make_genesis(seed: &[u8; 32], vocab_byte: u8) -> LayerGenesis {
        let mut g = LayerGenesis {
            version: 1,
            creator_pk: public_key_from_seed(seed),
            zone_cells: BTreeSet::from([0x821e87fffffffff]),
            area_km2_e2: 51_000_000_000,
            ldi_tier: LdiTier::Global,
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

    fn make_creator_record(
        seed: &[u8; 32],
        genesis: &LayerGenesis,
        seq: u64,
        status: AnnounceStatus,
        superseded_by: Option<Hash32>,
    ) -> AnnounceRecord {
        let mut entry = AnnounceEntry {
            tier: LdiTier::Global,
            cell: 0,
            epoch: 0,
            layer_id: genesis.layer_id(),
            weight_class: genesis.weight_class,
            vocab_root: genesis.vocab_id,
            seq,
            status,
            superseded_by,
            claim: Some(RankClaim {
                pt_bucket: 3,
                contrib_bucket: 2,
                last_activity_day: 20_800,
                claimed_at_day: 20_800,
            }),
            signer_pk: genesis.creator_pk,
            sig_algo: SIG_ALGO_ED25519,
            sig: Sig64::ZERO,
        };
        entry.sig = sign_ed25519(seed, &entry.signing_bytes()).1;
        let mut rec = AnnounceRecord {
            entry,
            genesis: genesis.clone(),
            authority: AnnounceAuthority::Creator,
            update_pow: PowProof::default(),
        };
        rec.update_pow = solve_pow(&rec.update_pow_challenge(), 4 * 256, 0, 50_000).unwrap();
        rec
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

    fn make_fork_quorum_record(
        genesis: &LayerGenesis,
        fork_layer_id: Hash32,
        seq: u64,
    ) -> AnnounceRecord {
        let lid = genesis.layer_id();
        let mut fq = ForkQuorumSnapshot {
            parent_layer_id: lid,
            fork_layer_id,
            last_canary_seq: 1,
            last_canary_ts: 1_800_000_000,
            min_point_pow_q8: genesis.point_pow_floor_q8,
            acks: BTreeMap::new(),
        };
        let cid = fq.claim_id();
        let headers: Vec<PointHeader> = (0..7u64)
            .map(|i| make_header(lid, &ACKER_1, 1_799_000_000 + i * 50_000))
            .collect();
        let mut ack = WeightedAck {
            claim_id: cid,
            layer_id: lid,
            observed_canary_seq: 1,
            acker_pk: public_key_from_seed(&ACKER_1),
            evidence_headers: headers,
            declared_day: 20_840,
            pow: PowProof::default(),
            sig_algo: SIG_ALGO_ED25519,
            sig: Sig64::ZERO,
        };
        ack.sig = sign_ed25519(&ACKER_1, &ack.signing_bytes()).1;
        fq.acks.insert(ack.acker_pk, ack);

        let mut entry = AnnounceEntry {
            tier: LdiTier::Global,
            cell: 0,
            epoch: 0,
            layer_id: lid,
            weight_class: genesis.weight_class,
            vocab_root: genesis.vocab_id,
            seq,
            status: AnnounceStatus::Superseded,
            superseded_by: Some(fork_layer_id),
            claim: None,
            signer_pk: public_key_from_seed(&ACKER_1),
            sig_algo: SIG_ALGO_ED25519,
            sig: Sig64::ZERO,
        };
        entry.sig = sign_ed25519(&ACKER_1, &entry.signing_bytes()).1;
        let mut rec = AnnounceRecord {
            entry,
            genesis: genesis.clone(),
            authority: AnnounceAuthority::ForkQuorum(fq),
            update_pow: PowProof::default(),
        };
        rec.update_pow = solve_pow(&rec.update_pow_challenge(), 4 * 256, 0, 50_000).unwrap();
        rec
    }

    fn make_counter_claim(layer_id: Hash32, target_seq: u64) -> CounterClaim {
        let mut cc = CounterClaim {
            layer_id,
            target_seq,
            challenger_pk: public_key_from_seed(&CHALLENGER),
            observed_pt_bucket: 0,
            observed_contrib_bucket: 0,
            observed_last_activity_day: 20_700,
            observed_at_day: 20_801,
            evidence_epoch: 0,
            pow: PowProof::default(),
            sig_algo: SIG_ALGO_ED25519,
            sig: Sig64::ZERO,
        };
        cc.pow = solve_pow(&cc.pow_challenge(), 6 * 256, 0, 50_000).unwrap();
        cc.sig = sign_ed25519(&CHALLENGER, &cc.signing_bytes()).1;
        cc
    }

    #[test]
    fn dual_authority_superseded_owner_veto_and_counter_claims() {
        let params = make_params(0, 1, 16);
        let g = make_genesis(&OWNER_A, 0xaa);
        let lid = g.layer_id();
        let fork_id = Hash32([0xf0; 32]);

        let rec_seq1 = make_creator_record(&OWNER_A, &g, 1, AnnounceStatus::Active, None);
        let rec_fq_seq2 = make_fork_quorum_record(&g, fork_id, 2);
        let rec_owner_veto_seq2 =
            make_creator_record(&OWNER_A, &g, 2, AnnounceStatus::Active, None);
        let cc = make_counter_claim(lid, 1);

        let mut s_fq = LdiAnnounceState::empty();
        s_fq.entries.insert(lid, rec_fq_seq2.clone());
        s_fq.counter_claims.insert((lid, cc.challenger_pk), cc.clone());
        assert!(s_fq.validate(&params));

        // ForkQuorum at seq=2 beats Creator at seq=1.
        let mut s_base = LdiAnnounceState::empty();
        s_base.entries.insert(lid, rec_seq1);
        s_base.merge_in_place(s_fq.clone(), &params);
        assert_eq!(s_base.entries[&lid].entry.status, AnnounceStatus::Superseded);
        assert_eq!(s_base.counter_claims.len(), 1);

        // Owner veto at equal seq=2 beats ForkQuorum (commutatively!).
        let mut s_veto = LdiAnnounceState::empty();
        s_veto.entries.insert(lid, rec_owner_veto_seq2);

        let mut ab = s_base.clone();
        ab.merge_in_place(s_veto.clone(), &params);
        let mut ba = s_veto.clone();
        ba.merge_in_place(s_base.clone(), &params);
        assert_eq!(ab, ba);
        assert_eq!(ab.entries[&lid].entry.status, AnnounceStatus::Active);

        // Zero self-delta check via ContractInterface.
        let p_bytes = Parameters::from(cbor_encode_canonical(&params).unwrap());
        let st_bytes = State::from(cbor_encode_canonical(&ab).unwrap());
        let sum = LdiAnnounceContract::summarize_state(p_bytes.clone(), st_bytes.clone()).unwrap();
        assert_eq!(sum.as_ref().len(), 128);
        let delta = LdiAnnounceContract::get_state_delta(p_bytes, st_bytes, sum).unwrap();
        assert!(delta.as_ref().is_empty());
    }

    #[test]
    fn mod8_shard_assignment_and_saturation_associativity() {
        let g1 = make_genesis(&OWNER_A, 0x01);
        let g2 = make_genesis(&OWNER_B, 0x02);
        let g3 = make_genesis(&OWNER_A, 0x03);

        // Verify mod 8 shard enforcement rejects mismatched layer_id.
        let shard1 = ldi_layer_shard(&g1.layer_id(), 8);
        let wrong_shard = (shard1 + 1) % 8;
        let p_right = make_params(shard1, 8, 16);
        let p_wrong = make_params(wrong_shard, 8, 16);
        let mut s_shard = LdiAnnounceState::empty();
        s_shard.entries.insert(
            g1.layer_id(),
            make_creator_record(&OWNER_A, &g1, 1, AnnounceStatus::Active, None),
        );
        assert!(s_shard.validate(&p_right));
        assert!(!s_shard.validate(&p_wrong));

        // Saturation associativity with max_entries = 4 (2 open + 2 protected) + counter_claims retention!
        let p_sat = make_params(0, 1, 4);
        let mut a = LdiAnnounceState::empty();
        a.entries.insert(
            g1.layer_id(),
            make_creator_record(&OWNER_A, &g1, 1, AnnounceStatus::Active, None),
        );
        let cc1 = make_counter_claim(g1.layer_id(), 1);
        a.counter_claims.insert((g1.layer_id(), cc1.challenger_pk), cc1);

        let mut b = LdiAnnounceState::empty();
        b.entries.insert(
            g2.layer_id(),
            make_creator_record(&OWNER_B, &g2, 1, AnnounceStatus::Active, None),
        );
        let cc2 = make_counter_claim(g2.layer_id(), 1);
        b.counter_claims.insert((g2.layer_id(), cc2.challenger_pk), cc2);

        let mut c = LdiAnnounceState::empty();
        c.entries.insert(
            g3.layer_id(),
            make_creator_record(&OWNER_A, &g3, 1, AnnounceStatus::Active, None),
        );
        let cc3 = make_counter_claim(g3.layer_id(), 1);
        c.counter_claims.insert((g3.layer_id(), cc3.challenger_pk), cc3);

        let mut ab_c = a.clone();
        ab_c.merge_in_place(b.clone(), &p_sat);
        ab_c.merge_in_place(c.clone(), &p_sat);

        let mut a_bc = b.clone();
        a_bc.merge_in_place(c.clone(), &p_sat);
        let mut a_bc_final = a.clone();
        a_bc_final.merge_in_place(a_bc, &p_sat);

        assert_eq!(ab_c, a_bc_final);
        assert_eq!(ab_c.entries.len(), 2);
        assert!(ab_c.validate(&p_sat));
    }

    #[test]
    fn delisted_rejected_and_protected_22bit_bucket_survives_low_pow_flood() {
        let params = make_params(0, 1, 4); // 2 protected + 2 open

        // 1. Delisted is strictly rejected even when signed by the legitimate owner!
        let g_del = make_genesis(&OWNER_A, 0x77);
        let rec_del = make_creator_record(&OWNER_A, &g_del, 2, AnnounceStatus::Delisted, None);
        let mut s_del = LdiAnnounceState::empty();
        s_del.entries.insert(g_del.layer_id(), rec_del);
        assert!(!s_del.validate(&params), "Delisted must be rejected by LdiAnnounceContract v0.3");

        // 2. A Protected (>= 22-bit) layer survives an open-bucket flood of low-PoW layers!
        let mut g_prot = make_genesis(&OWNER_B, 0x99);
        g_prot.creation_pow =
            solve_pow(&g_prot.pow_challenge(), (LDI_PROTECTED_POW_BITS as u16) * 256, 0, 50_000_000)
                .expect("22-bit protected pow");
        g_prot.creator_sig = sign_ed25519(&OWNER_B, &g_prot.signing_bytes()).1;
        let rec_prot = make_creator_record(&OWNER_B, &g_prot, 1, AnnounceStatus::Active, None);
        assert!(is_protected_record(&rec_prot));

        let mut state = LdiAnnounceState::empty();
        state.entries.insert(g_prot.layer_id(), rec_prot);
        for v in 10u8..16 {
            let g_spam = make_genesis(&OWNER_A, v);
            let rec_spam = make_creator_record(&OWNER_A, &g_spam, 1, AnnounceStatus::Active, None);
            let mut inc = LdiAnnounceState::empty();
            inc.entries.insert(g_spam.layer_id(), rec_spam);
            state.merge_in_place(inc, &params);
        }
        assert!(state.entries.contains_key(&g_prot.layer_id()), "Protected 22-bit layer must never be evicted by low-PoW flood");
        assert_eq!(state.entries.len(), 3, "1 protected + 2 open slots");
        assert!(state.validate(&params));
    }
}
