//! `StreetIndexContract` — Ownerless CRDT P2P index for canonical Tier C urban
//! street tiles (`z14` full streets ~2.4 km & `z12` major arteries ~9.6 km),
//! sharded deterministically per `z10` macro-cell (~28-39 km).
//!
//! Guarantees:
//! - 100% ownerless, deterministic addressing by `(z10_x, z10_y, salt)`.
//! - Zero wall-clock inside `validate_state`.
//! - Every tile entry is Ed25519-signed by its contributor and gated by
//!   BLAKE3 PoW (`>= 18` bits baseline; `>= 22` bits earns the Protected slot).
//! - Same-publisher natural updates replace older entries from the same `publisher_pk`.
//! - Up to `MAX_ENTRIES_PER_TILE (3)` competing publishers survive per tile via
//!   strictly associative/commutative/idempotent 3-slot pruning (1 Protected
//!   `>= 22`-bit + 1 Newest + top intrinsic PoW/freshness).
//! - Anonymous 72-hour epoch `Endorse` / `Contest` PoW votes (`>= 16` bits)
//!   keyed by rotating `author_tag` (1 vote per user per tile per 72h).
//! - 128 B `BucketSummary`, 0 B self-delta, incremental `#[contract(update_validates)]`.

use std::collections::{BTreeMap, BTreeSet};

use freenet_stdlib::prelude::*;
use geolattice_common::canonical::{
    cbor_decode_strict, cbor_encode_canonical, CanonicalWriter, Hash32, PubKey, Sig64,
};
use geolattice_common::crypto::{verify_signature, SIG_ALGO_ED25519};
use geolattice_common::fora_gov::leading_zero_bits;
use geolattice_common::summary::BucketSummary;
use serde::{Deserialize, Serialize};

pub const STREET_INDEX_SALT: [u8; 16] = *b"geolattice-stix1";
pub const MAX_TILES_PER_INDEX: usize = 320;
pub const MAX_ENTRIES_PER_TILE: usize = 3;
pub const MAX_VOTES_PER_INDEX: usize = 2_048;
pub const MAX_CHUNK_BYTES: u32 = 384 * 1024;
pub const STREET_TILE_MIN_POW_BITS: u8 = 18;
pub const STREET_TILE_PROTECTED_POW_BITS: u8 = 22;
pub const STREET_VOTE_MIN_POW_BITS: u8 = 16;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct StreetIndexParams {
    pub z10_x: u16,
    pub z10_y: u16,
    pub salt: [u8; 16],
}

impl StreetIndexParams {
    pub fn new(z10_x: u16, z10_y: u16) -> Self {
        Self {
            z10_x,
            z10_y,
            salt: STREET_INDEX_SALT,
        }
    }

    pub fn verify(&self) -> Result<(), &'static str> {
        if self.z10_x >= 1024 || self.z10_y >= 1024 {
            return Err("z10 coords out of range 0..1024");
        }
        if self.salt != STREET_INDEX_SALT {
            return Err("invalid street-index salt");
        }
        Ok(())
    }

    pub fn contains_tile(&self, key: &StreetTileKey) -> bool {
        if key.zoom != 12 && key.zoom != 14 {
            return false;
        }
        let max_coord = 1u32 << key.zoom;
        if key.x >= max_coord || key.y >= max_coord {
            return false;
        }
        let shift = key.zoom - 10;
        (key.x >> shift) == (self.z10_x as u32) && (key.y >> shift) == (self.z10_y as u32)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub struct StreetTileKey {
    pub zoom: u8,
    pub x: u32,
    pub y: u32,
}

impl StreetTileKey {
    pub fn summary_key_hash(&self) -> Hash32 {
        let mut w = CanonicalWriter::with_domain(b"geolattice:street-tile-key:v1");
        w.write_u8(self.zoom);
        w.write_u32(self.x);
        w.write_u32(self.y);
        w.hash_blake3()
    }
}

fn is_valid_contract_id_str(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() < 32 || b.len() > 64 {
        return false;
    }
    b.iter().all(|c| {
        matches!(
            c,
            b'1'..=b'9' | b'A'..=b'H' | b'J'..=b'N' | b'P'..=b'Z' | b'a'..=b'k' | b'm'..=b'z'
        )
    })
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct StreetTileEntry {
    pub key: StreetTileKey,
    pub chunk_blake3: Hash32,
    pub chunk_contract_id: String,
    pub publisher_pk: PubKey,
    pub created_day: u32,
    pub road_count: u32,
    pub size_bytes: u32,
    pub detail_level: u8, // 1 = Arteries (z12), 2 = Full Streets (z14)
    pub pow_nonce: u64,
    pub signature: Sig64,
}

impl StreetTileEntry {
    pub fn signing_payload(&self, params: &StreetIndexParams) -> Vec<u8> {
        let mut w = CanonicalWriter::with_domain(b"geolattice:street-tile:v1");
        w.write_u16(params.z10_x);
        w.write_u16(params.z10_y);
        w.write_u8(self.key.zoom);
        w.write_u32(self.key.x);
        w.write_u32(self.key.y);
        w.write_fixed(self.chunk_blake3.as_bytes());
        w.write_bytes(self.chunk_contract_id.as_bytes());
        w.write_fixed(self.publisher_pk.as_bytes());
        w.write_u32(self.created_day);
        w.write_u32(self.road_count);
        w.write_u32(self.size_bytes);
        w.write_u8(self.detail_level);
        w.into_bytes()
    }

    pub fn pow_challenge(&self, params: &StreetIndexParams) -> Hash32 {
        let mut w = CanonicalWriter::with_domain(b"geolattice:street-tile-pow:v1");
        w.write_u16(params.z10_x);
        w.write_u16(params.z10_y);
        w.write_u8(self.key.zoom);
        w.write_u32(self.key.x);
        w.write_u32(self.key.y);
        w.write_fixed(self.chunk_blake3.as_bytes());
        w.write_bytes(self.chunk_contract_id.as_bytes());
        w.write_fixed(self.publisher_pk.as_bytes());
        w.write_u32(self.created_day);
        w.write_u32(self.road_count);
        w.write_u32(self.size_bytes);
        w.write_u8(self.detail_level);
        w.hash_blake3()
    }

    pub fn pow_bits(&self, params: &StreetIndexParams) -> u8 {
        let ch = self.pow_challenge(params);
        let digest = geolattice_common::pow::pow_digest(&ch, self.pow_nonce);
        leading_zero_bits(digest.as_bytes())
    }

    pub fn is_protected(&self, params: &StreetIndexParams) -> bool {
        self.pow_bits(params) >= STREET_TILE_PROTECTED_POW_BITS
    }

    pub fn verify_self(&self, params: &StreetIndexParams) -> Result<(), &'static str> {
        params.verify()?;
        if !params.contains_tile(&self.key) {
            return Err("tile key outside z10 index bounds");
        }
        if !is_valid_contract_id_str(&self.chunk_contract_id) {
            return Err("invalid chunk_contract_id");
        }
        if self.road_count == 0 {
            return Err("road_count must be > 0");
        }
        if self.size_bytes == 0 || self.size_bytes > MAX_CHUNK_BYTES {
            return Err("size_bytes out of bounds (1..=384 KiB)");
        }
        if self.detail_level != 1 && self.detail_level != 2 {
            return Err("detail_level must be 1 (Arteries) or 2 (Full)");
        }
        if self.created_day == 0 {
            return Err("created_day must be > 0");
        }
        if self.pow_bits(params) < STREET_TILE_MIN_POW_BITS {
            return Err("insufficient street tile PoW (< 18 bits)");
        }
        let msg = self.signing_payload(params);
        verify_signature(SIG_ALGO_ED25519, &self.publisher_pk, &msg, &self.signature)
            .map_err(|_| "invalid Ed25519 publisher signature")?;
        Ok(())
    }

    /// Strict total order for same-publisher LWW replacement (`true` if `self` supersedes `other`).
    pub fn supersedes_same_publisher(&self, other: &Self, params: &StreetIndexParams) -> bool {
        (
            self.created_day,
            self.pow_bits(params),
            self.road_count,
            self.chunk_blake3,
        ) > (
            other.created_day,
            other.pow_bits(params),
            other.road_count,
            other.chunk_blake3,
        )
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub enum StreetVoteKind {
    Endorse = 1,
    Contest = 2,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct StreetVote {
    pub epoch_72h: u32,
    pub tile_key: StreetTileKey,
    pub chunk_blake3: Hash32,
    pub author_tag: [u8; 16],
    pub kind: StreetVoteKind,
    pub pow_nonce: u64,
}

pub type StreetVoteKey = (u32, StreetTileKey, Hash32, [u8; 16]);

impl StreetVote {
    pub fn vote_key(&self) -> StreetVoteKey {
        (
            self.epoch_72h,
            self.tile_key,
            self.chunk_blake3,
            self.author_tag,
        )
    }

    pub fn pow_challenge(&self, params: &StreetIndexParams) -> Hash32 {
        let mut w = CanonicalWriter::with_domain(b"geolattice:street-vote-pow:v1");
        w.write_u16(params.z10_x);
        w.write_u16(params.z10_y);
        w.write_u32(self.epoch_72h);
        w.write_u8(self.tile_key.zoom);
        w.write_u32(self.tile_key.x);
        w.write_u32(self.tile_key.y);
        w.write_fixed(self.chunk_blake3.as_bytes());
        w.write_fixed(&self.author_tag);
        w.write_u8(self.kind as u8);
        w.hash_blake3()
    }

    pub fn pow_bits(&self, params: &StreetIndexParams) -> u8 {
        let ch = self.pow_challenge(params);
        let digest = geolattice_common::pow::pow_digest(&ch, self.pow_nonce);
        leading_zero_bits(digest.as_bytes())
    }

    pub fn verify_self(&self, params: &StreetIndexParams) -> Result<(), &'static str> {
        params.verify()?;
        if !params.contains_tile(&self.tile_key) {
            return Err("vote tile key outside z10 bounds");
        }
        if self.epoch_72h == 0 {
            return Err("vote epoch_72h must be > 0");
        }
        if self.pow_bits(params) < STREET_VOTE_MIN_POW_BITS {
            return Err("insufficient street vote PoW (< 16 bits)");
        }
        Ok(())
    }
}

/// Associative, commutative, idempotent 3-slot pruning per canonical tile:
/// - Slot 1: top Protected (`pow_bits >= 22`) entry (anti-Sybil)
/// - Slot 2: newest (`created_day DESC`) entry (fresh OSM updates)
/// - Remaining slots up to `MAX_ENTRIES_PER_TILE (3)`: highest `(pow_bits DESC, created_day DESC, road_count DESC, publisher_pk ASC)`.
fn prune_tile_entries(map: &mut BTreeMap<PubKey, StreetTileEntry>, params: &StreetIndexParams) {
    if map.len() <= MAX_ENTRIES_PER_TILE {
        return;
    }
    let mut keep: BTreeSet<PubKey> = BTreeSet::new();

    // 1. Top Protected (>= 22-bit PoW)
    if let Some((pk, _)) = map
        .iter()
        .filter(|(_, e)| e.is_protected(params))
        .max_by(|(pk_a, a), (pk_b, b)| {
            (a.pow_bits(params), a.created_day, a.road_count)
                .cmp(&(b.pow_bits(params), b.created_day, b.road_count))
                .then_with(|| pk_b.cmp(pk_a))
        })
    {
        keep.insert(*pk);
    }

    // 2. Top Newest (created_day DESC)
    if let Some((pk, _)) = map.iter().max_by(|(pk_a, a), (pk_b, b)| {
        (a.created_day, a.pow_bits(params), a.road_count)
            .cmp(&(b.created_day, b.pow_bits(params), b.road_count))
            .then_with(|| pk_b.cmp(pk_a))
    }) {
        keep.insert(*pk);
    }

    // 3. Fill remaining slots by highest (pow_bits DESC, created_day DESC, road_count DESC, pk ASC)
    let mut ranked: Vec<(u8, u32, u32, PubKey)> = map
        .iter()
        .map(|(pk, e)| (e.pow_bits(params), e.created_day, e.road_count, *pk))
        .collect();
    ranked.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| b.2.cmp(&a.2))
            .then_with(|| a.3.cmp(&b.3))
    });
    for (_, _, _, pk) in ranked {
        if keep.len() >= MAX_ENTRIES_PER_TILE {
            break;
        }
        keep.insert(pk);
    }

    map.retain(|pk, _| keep.contains(pk));
}

fn keep_first_n<K: Ord + Clone, V>(map: &mut BTreeMap<K, V>, max_len: usize) {
    while map.len() > max_len {
        if let Some(last) = map.keys().next_back().cloned() {
            map.remove(&last);
        }
    }
}

fn keep_last_n<K: Ord + Clone, V>(map: &mut BTreeMap<K, V>, max_len: usize) {
    while map.len() > max_len {
        if let Some(first) = map.keys().next().cloned() {
            map.remove(&first);
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct StreetIndexState {
    pub tiles: BTreeMap<StreetTileKey, BTreeMap<PubKey, StreetTileEntry>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub votes: BTreeMap<StreetVoteKey, StreetVote>,
}

impl StreetIndexState {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn insert_entry(&mut self, entry: StreetTileEntry, params: &StreetIndexParams) -> bool {
        if entry.verify_self(params).is_err() {
            return false;
        }
        let tile_map = self.tiles.entry(entry.key).or_default();
        let pk = entry.publisher_pk;
        let replaced = match tile_map.get(&pk) {
            None => {
                tile_map.insert(pk, entry);
                true
            }
            Some(prev) => {
                if entry.supersedes_same_publisher(prev, params) {
                    tile_map.insert(pk, entry);
                    true
                } else {
                    false
                }
            }
        };
        prune_tile_entries(tile_map, params);
        keep_first_n(&mut self.tiles, MAX_TILES_PER_INDEX);
        replaced
    }

    pub fn insert_vote(&mut self, vote: StreetVote, params: &StreetIndexParams) -> bool {
        if vote.verify_self(params).is_err() {
            return false;
        }
        let k = vote.vote_key();
        let changed = match self.votes.get(&k) {
            None => {
                self.votes.insert(k, vote);
                true
            }
            Some(prev) => {
                // Deterministic tie-break if same tag votes differently in same 72h epoch
                if (vote.pow_bits(params), vote.kind, vote.pow_nonce)
                    > (prev.pow_bits(params), prev.kind, prev.pow_nonce)
                {
                    self.votes.insert(k, vote);
                    true
                } else {
                    false
                }
            }
        };
        keep_last_n(&mut self.votes, MAX_VOTES_PER_INDEX);
        changed
    }

    pub fn validate(&self, params: &StreetIndexParams) -> bool {
        if params.verify().is_err()
            || self.tiles.len() > MAX_TILES_PER_INDEX
            || self.votes.len() > MAX_VOTES_PER_INDEX
        {
            return false;
        }
        for (tk, pubs) in &self.tiles {
            if !params.contains_tile(tk) || pubs.is_empty() || pubs.len() > MAX_ENTRIES_PER_TILE {
                return false;
            }
            for (pk, entry) in pubs {
                if &entry.key != tk || &entry.publisher_pk != pk || entry.verify_self(params).is_err()
                {
                    return false;
                }
            }
        }
        for (vk, vote) in &self.votes {
            if &vote.vote_key() != vk || vote.verify_self(params).is_err() {
                return false;
            }
        }
        true
    }

    pub fn validate_incremental(&self, existing: &Self, params: &StreetIndexParams) -> bool {
        if params.verify().is_err()
            || self.tiles.len() > MAX_TILES_PER_INDEX
            || self.votes.len() > MAX_VOTES_PER_INDEX
        {
            return false;
        }
        for (tk, pubs) in &self.tiles {
            if !params.contains_tile(tk) || pubs.is_empty() || pubs.len() > MAX_ENTRIES_PER_TILE {
                return false;
            }
            let ex_pubs = existing.tiles.get(tk);
            for (pk, entry) in pubs {
                if ex_pubs.and_then(|m| m.get(pk)) == Some(entry) {
                    continue;
                }
                if &entry.key != tk || &entry.publisher_pk != pk || entry.verify_self(params).is_err()
                {
                    return false;
                }
            }
        }
        for (vk, vote) in &self.votes {
            if existing.votes.get(vk) == Some(vote) {
                continue;
            }
            if &vote.vote_key() != vk || vote.verify_self(params).is_err() {
                return false;
            }
        }
        true
    }

    pub fn merge_in_place(&mut self, other: Self, params: &StreetIndexParams) -> bool {
        let mut changed = false;
        for (tk, pubs) in other.tiles {
            let dst = self.tiles.entry(tk).or_default();
            for (pk, entry) in pubs {
                match dst.get(&pk) {
                    None => {
                        dst.insert(pk, entry);
                        changed = true;
                    }
                    Some(prev) => {
                        if entry.supersedes_same_publisher(prev, params) {
                            dst.insert(pk, entry);
                            changed = true;
                        }
                    }
                }
            }
            let before_prune = dst.clone();
            prune_tile_entries(dst, params);
            if *dst != before_prune {
                changed = true;
            }
        }
        let tiles_before = self.tiles.len();
        self.tiles.retain(|_, pubs| !pubs.is_empty());
        if self.tiles.len() != tiles_before {
            changed = true;
        }
        let before_cap = self.tiles.len();
        keep_first_n(&mut self.tiles, MAX_TILES_PER_INDEX);
        if self.tiles.len() != before_cap {
            changed = true;
        }

        for (vk, vote) in other.votes {
            match self.votes.get(&vk) {
                None => {
                    self.votes.insert(vk, vote);
                    changed = true;
                }
                Some(prev) => {
                    if (vote.pow_bits(params), vote.kind, vote.pow_nonce)
                        > (prev.pow_bits(params), prev.kind, prev.pow_nonce)
                    {
                        self.votes.insert(vk, vote);
                        changed = true;
                    }
                }
            }
        }
        let votes_before = self.votes.len();
        keep_last_n(&mut self.votes, MAX_VOTES_PER_INDEX);
        if self.votes.len() != votes_before {
            changed = true;
        }
        changed
    }

    pub fn summary(&self) -> BucketSummary {
        let mut items: Vec<(Hash32, [u8; 32])> =
            Vec::with_capacity(self.tiles.len() + self.votes.len());
        for (tk, pubs) in &self.tiles {
            let enc = cbor_encode_canonical(pubs).unwrap_or_default();
            items.push((tk.summary_key_hash(), *blake3::hash(&enc).as_bytes()));
        }
        for (vk, vote) in &self.votes {
            let enc_k = cbor_encode_canonical(vk).unwrap_or_default();
            let enc_v = cbor_encode_canonical(vote).unwrap_or_default();
            items.push((
                Hash32(*blake3::hash(&enc_k).as_bytes()),
                *blake3::hash(&enc_v).as_bytes(),
            ));
        }
        items.sort_unstable();
        BucketSummary::from_sorted_digests(items.iter().map(|(k, d)| (k, d.as_slice())))
    }

    pub fn delta_for_mask(&self, mask: u16) -> Option<Self> {
        if mask == 0 {
            return None;
        }
        let mut delta = Self::empty();
        for (tk, pubs) in &self.tiles {
            let kh = tk.summary_key_hash();
            if (mask & (1u16 << BucketSummary::bucket_of(&kh))) != 0 {
                delta.tiles.insert(*tk, pubs.clone());
            }
        }
        for (vk, vote) in &self.votes {
            let enc_k = cbor_encode_canonical(vk).unwrap_or_default();
            let kh = Hash32(*blake3::hash(&enc_k).as_bytes());
            if (mask & (1u16 << BucketSummary::bucket_of(&kh))) != 0 {
                delta.votes.insert(*vk, vote.clone());
            }
        }
        if delta.tiles.is_empty() && delta.votes.is_empty() {
            None
        } else {
            Some(delta)
        }
    }
}

pub struct StreetIndexContract;

#[contract(update_validates)]
impl ContractInterface for StreetIndexContract {
    fn validate_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        _related: RelatedContracts<'static>,
    ) -> Result<ValidateResult, ContractError> {
        let params: StreetIndexParams =
            cbor_decode_strict(parameters.as_ref()).map_err(|_| ContractError::InvalidState)?;
        let decoded: StreetIndexState = match cbor_decode_strict(state.as_ref()) {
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
        let params: StreetIndexParams =
            cbor_decode_strict(parameters.as_ref()).map_err(|_| ContractError::InvalidState)?;
        let mut current: StreetIndexState =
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
                let incoming: StreetIndexState =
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
            return Ok(UpdateModification::valid(state));
        }
        let encoded = cbor_encode_canonical(&current).map_err(|_| ContractError::InvalidUpdate)?;
        Ok(UpdateModification::valid(encoded.into()))
    }

    fn summarize_state(
        _parameters: Parameters<'static>,
        state: State<'static>,
    ) -> Result<StateSummary<'static>, ContractError> {
        let decoded: StreetIndexState =
            cbor_decode_strict(state.as_ref()).map_err(|_| ContractError::InvalidState)?;
        Ok(decoded.summary().to_bytes().to_vec().into())
    }

    fn get_state_delta(
        _parameters: Parameters<'static>,
        state: State<'static>,
        summary: StateSummary<'static>,
    ) -> Result<StateDelta<'static>, ContractError> {
        let decoded: StreetIndexState =
            cbor_decode_strict(state.as_ref()).map_err(|_| ContractError::InvalidState)?;
        let remote =
            BucketSummary::from_bytes(summary.as_ref()).ok_or(ContractError::InvalidState)?;
        let mask = decoded.summary().diff_mask(&remote);
        match decoded.delta_for_mask(mask) {
            None => Ok(StateDelta::from(Vec::new())),
            Some(delta) => {
                let bytes =
                    cbor_encode_canonical(&delta).map_err(|_| ContractError::InvalidState)?;
                Ok(bytes.into())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use geolattice_common::crypto::sign_ed25519;

    fn mine_entry(
        seed: &[u8; 32],
        params: &StreetIndexParams,
        key: StreetTileKey,
        created_day: u32,
        road_count: u32,
        min_bits: u8,
        chunk_tag: u8,
    ) -> StreetTileEntry {
        let chunk_blake3 = Hash32(*blake3::hash(&[chunk_tag, 0xAB, 0xCD]).as_bytes());
        let chunk_contract_id = format!("757fEs3yQBnuP6bceyair8KWigV7dvyKMh4u2ceuYnB{}", chunk_tag % 9 + 1);
        let (pk, _) = sign_ed25519(seed, b"probe");
        let mut entry = StreetTileEntry {
            key,
            chunk_blake3,
            chunk_contract_id,
            publisher_pk: pk,
            created_day,
            road_count,
            size_bytes: 12_345,
            detail_level: if key.zoom == 14 { 2 } else { 1 },
            pow_nonce: 0,
            signature: Sig64::ZERO,
        };
        let msg = entry.signing_payload(params);
        let (_, sig) = sign_ed25519(seed, &msg);
        entry.signature = sig;
        let ch = entry.pow_challenge(params);
        for nonce in 0..u64::MAX {
            let digest = geolattice_common::pow::pow_digest(&ch, nonce);
            if leading_zero_bits(digest.as_bytes()) >= min_bits {
                entry.pow_nonce = nonce;
                break;
            }
        }
        entry
    }

    fn mine_vote(
        params: &StreetIndexParams,
        tile_key: StreetTileKey,
        chunk_blake3: Hash32,
        epoch_72h: u32,
        tag_byte: u8,
        kind: StreetVoteKind,
    ) -> StreetVote {
        let mut vote = StreetVote {
            epoch_72h,
            tile_key,
            chunk_blake3,
            author_tag: [tag_byte; 16],
            kind,
            pow_nonce: 0,
        };
        let ch = vote.pow_challenge(params);
        for nonce in 0..u64::MAX {
            let digest = geolattice_common::pow::pow_digest(&ch, nonce);
            if leading_zero_bits(digest.as_bytes()) >= STREET_VOTE_MIN_POW_BITS {
                vote.pow_nonce = nonce;
                break;
            }
        }
        vote
    }

    #[test]
    fn validates_and_rejects_bad_bounds_and_empty_roads() {
        let params = StreetIndexParams::new(512, 340);
        let good_key = StreetTileKey {
            zoom: 14,
            x: 512 << 4,
            y: 340 << 4,
        };
        let seed = [7u8; 32];
        let mut e = mine_entry(&seed, &params, good_key, 20_500, 120, 18, 1);
        assert!(e.verify_self(&params).is_ok());

        // Reject empty roads
        e.road_count = 0;
        assert!(e.verify_self(&params).is_err());

        // Reject tile outside z10 cell
        let bad_key = StreetTileKey {
            zoom: 14,
            x: (513 << 4),
            y: 340 << 4,
        };
        let bad = mine_entry(&seed, &params, bad_key, 20_500, 50, 18, 2);
        assert!(bad.verify_self(&params).is_err());
    }

    #[test]
    fn semilattice_merge_is_associative_commutative_and_preserves_protected_and_newest() {
        let params = StreetIndexParams::new(348, 588); // Asuncion z10 cell
        let tile = StreetTileKey {
            zoom: 14,
            x: (348 << 4) + 3,
            y: (588 << 4) + 5,
        };
        // 4 distinct publishers competing for 3 slots:
        // pub 1: 22-bit protected (older)
        // pub 2: 18-bit newest (day 20_999)
        // pub 3: 19-bit middle
        // pub 4: 18-bit old (should be evicted!)
        let e1 = mine_entry(&[1u8; 32], &params, tile, 20_100, 400, 22, 1);
        let e2 = mine_entry(&[2u8; 32], &params, tile, 20_999, 350, 18, 2);
        let e3 = mine_entry(&[3u8; 32], &params, tile, 20_200, 300, 19, 3);
        let e4 = mine_entry(&[4u8; 32], &params, tile, 20_050, 250, 18, 4);

        let mut s_a = StreetIndexState::empty();
        assert!(s_a.insert_entry(e1.clone(), &params));
        assert!(s_a.insert_entry(e4.clone(), &params));

        let mut s_b = StreetIndexState::empty();
        assert!(s_b.insert_entry(e2.clone(), &params));

        let mut s_c = StreetIndexState::empty();
        assert!(s_c.insert_entry(e3.clone(), &params));

        // (A U B) U C
        let mut ab_c = s_a.clone();
        ab_c.merge_in_place(s_b.clone(), &params);
        ab_c.merge_in_place(s_c.clone(), &params);

        // A U (B U C)
        let mut bc = s_b.clone();
        bc.merge_in_place(s_c.clone(), &params);
        let mut a_bc = s_a.clone();
        a_bc.merge_in_place(bc, &params);

        // C U (B U A)
        let mut ba = s_b.clone();
        ba.merge_in_place(s_a.clone(), &params);
        let mut c_ba = s_c.clone();
        c_ba.merge_in_place(ba, &params);

        assert_eq!(ab_c, a_bc);
        assert_eq!(ab_c, c_ba);
        assert!(ab_c.validate(&params));

        let survivors = ab_c.tiles.get(&tile).unwrap();
        assert_eq!(survivors.len(), MAX_ENTRIES_PER_TILE);
        assert!(survivors.contains_key(&e1.publisher_pk), "protected 22-bit must survive");
        assert!(survivors.contains_key(&e2.publisher_pk), "newest day must survive");
        assert!(survivors.contains_key(&e3.publisher_pk), "higher PoW must beat old 18-bit");
        assert!(!survivors.contains_key(&e4.publisher_pk), "oldest low-PoW must be evicted");

        // Same-publisher newer update supersedes older entry seamlessly
        let e1_updated = mine_entry(&[1u8; 32], &params, tile, 20_888, 450, 22, 9);
        assert!(ab_c.insert_entry(e1_updated.clone(), &params));
        assert_eq!(
            ab_c.tiles.get(&tile).unwrap().get(&e1.publisher_pk).unwrap().created_day,
            20_888
        );
    }

    #[test]
    fn votes_and_self_delta_zero_bytes() {
        let params = StreetIndexParams::new(512, 340);
        let tile = StreetTileKey {
            zoom: 12,
            x: 512 << 2,
            y: 340 << 2,
        };
        let e = mine_entry(&[9u8; 32], &params, tile, 20_500, 80, 18, 5);
        let v1 = mine_vote(&params, tile, e.chunk_blake3, 600, 1, StreetVoteKind::Endorse);
        let v2 = mine_vote(&params, tile, e.chunk_blake3, 600, 2, StreetVoteKind::Contest);

        let mut st = StreetIndexState::empty();
        assert!(st.insert_entry(e, &params));
        assert!(st.insert_vote(v1, &params));
        assert!(st.insert_vote(v2, &params));
        assert!(st.validate(&params));
        assert_eq!(st.votes.len(), 2);

        let sum = st.summary();
        assert_eq!(sum.diff_mask(&sum), 0);
        assert!(st.delta_for_mask(0).is_none());
    }
}
