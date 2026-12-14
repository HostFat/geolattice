//! Frozen v1.0 wire-format types, manual canonical signing layouts, and
//! stateless cryptographic verification helpers.
//!
//! Every signed struct binds a domain tag and a stable anchor (never a
//! Freenet `ContractInstanceId`).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::canonical::{CanonicalWriter, Hash32, LangCode, PerceptualHash, PubKey, Sig64};
use crate::crypto::{verify_signature, CryptoError};
use crate::pow::{verify_pow, LdiTier, PowProof};

/// H3 64-bit spatial cell index.
pub type H3Cell = u64;

/// Maximum vocabulary ancestry depth (`v_0 -> ... -> v_8`).
pub const MAX_VOCAB_ANCESTOR_DEPTH: usize = 8;
/// Maximum `parent_snapshot_tips` embedded in `LayerGenesis` for a Hard Fork.
pub const MAX_FORK_SNAPSHOT_TIPS: usize = 32;
/// Minimum and maximum distinct `PointHeader`s per `AbandonAck` / `ForkMigrationAck`.
pub const MIN_ACK_EVIDENCE_HEADERS: usize = 4;
pub const MAX_ACK_EVIDENCE_HEADERS: usize = 16;
/// Maximum succession chain depth before requiring a fresh snapshot.
pub const MAX_SUCCESSION_DEPTH: u8 = 3;
/// Minimum distinct calendar days across `evidence_headers` in an ack.
pub const MIN_ACK_DISTINCT_DAYS: usize = 2;
/// Maximum initial byte size of a freshly compacted bucket (`1.5 MB`, leaving 300 KB CRDT healing headroom).
pub const COMPACTION_INITIAL_MAX_BYTES: u32 = 1_500_000;
/// Hard byte saturation threshold for a spatial bucket (`1.8 MB`).
pub const BUCKET_HARD_CAP_BYTES: u32 = 1_800_000;
/// Maximum H3 spatial split depth.
pub const MAX_SPLIT_DEPTH: u8 = 8;
/// Maximum serialized byte size for a single `Light` point (`4 KB`).
pub const MAX_LIGHT_POINT_BYTES: usize = 4_096;
/// Maximum serialized byte size for a single `PointRevision` (`2 KB`).
pub const MAX_LIGHT_REVISION_BYTES: usize = 2_048;
/// Maximum `zone_cells` allowed in a single `LayerGenesis` announcement tier.
pub const MAX_ANNOUNCE_ZONE_CELLS: usize = 16;
/// Maximum `WeightedAck` records embedded in a `ForkQuorumSnapshot`.
pub const MAX_FORK_QUORUM_ACKS: usize = 64;
/// Default max entries per LDI announce shard (`Global`, r0, r1, r2).
pub const DEFAULT_LDI_ANNOUNCE_MAX_ENTRIES: u32 = 4_096;
/// Default max counter-claims per LDI announce shard.
pub const DEFAULT_LDI_MAX_COUNTER_CLAIMS: u32 = 2_048;
/// Default max entries per LDI r3 refine shard.
pub const DEFAULT_LDI_REFINE_MAX_ENTRIES: u32 = 2_048;
/// Default max member layers in a `JoinContract`.
pub const DEFAULT_JOIN_MAX_MEMBERS: u32 = 1_024;
/// Default max fork notices in a `JoinContract`.
pub const DEFAULT_JOIN_MAX_FORK_NOTICES: u32 = 256;

/// Deterministic integer WGS84 coordinate (`1e-7` degrees ≈ 1.1 cm).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub struct Coord {
    pub lat_e7: i32,
    pub lon_e7: i32,
}

impl Coord {
    pub fn is_valid(&self) -> bool {
        (-900_000_000..=900_000_000).contains(&self.lat_e7)
            && (-1_800_000_000..=1_800_000_000).contains(&self.lon_e7)
    }

    pub fn write_canonical(&self, w: &mut CanonicalWriter) {
        w.write_i32(self.lat_e7);
        w.write_i32(self.lon_e7);
    }
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub enum WeightClass {
    Light = 0,
    Heavy = 1,
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub enum ProvenanceTier {
    UnverifiedClaim = 0,
    SecondarySource = 1,
    DirectObservation = 2,
    DocumentaryRecord = 3,
    HardwareAttested = 4,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub enum Geometry {
    Point(Coord),
    LineString {
        vertices: Vec<Coord>,
        directed: bool,
        vertex_ts: Option<Vec<u64>>,
    },
    Polygon {
        outer: Vec<Coord>,
        holes: Vec<Vec<Coord>>,
    },
}

impl Geometry {
    pub fn geom_bit(&self) -> u8 {
        match self {
            Self::Point(_) => 1 << 0,
            Self::LineString { .. } => 1 << 1,
            Self::Polygon { .. } => 1 << 2,
        }
    }

    pub fn canonical_hash(&self) -> Hash32 {
        let mut w = CanonicalWriter::with_domain(b"geolattice:geom:v1");
        match self {
            Self::Point(c) => {
                w.write_u8(0);
                c.write_canonical(&mut w);
            }
            Self::LineString {
                vertices,
                directed,
                vertex_ts,
            } => {
                w.write_u8(1);
                w.write_bool(*directed);
                w.write_u32(vertices.len() as u32);
                for v in vertices {
                    v.write_canonical(&mut w);
                }
                match vertex_ts {
                    None => w.write_u8(0),
                    Some(ts_list) => {
                        w.write_u8(1);
                        w.write_u32(ts_list.len() as u32);
                        for &ts in ts_list {
                            w.write_u64(ts);
                        }
                    }
                }
            }
            Self::Polygon { outer, holes } => {
                w.write_u8(2);
                w.write_u32(outer.len() as u32);
                for v in outer {
                    v.write_canonical(&mut w);
                }
                w.write_u32(holes.len() as u32);
                for ring in holes {
                    w.write_u32(ring.len() as u32);
                    for v in ring {
                        v.write_canonical(&mut w);
                    }
                }
            }
        }
        w.hash_blake3()
    }
}

/// 3 sanitized public EXIF fields (Q4); full EXIF lives only in an optional
/// PQ-encrypted sidecar blob.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub struct SanitizedExif {
    pub capture_day_utc: Option<u32>,
    pub orientation: u8,
    pub coarse_cell: Option<H3Cell>,
}

impl SanitizedExif {
    pub fn write_canonical(&self, w: &mut CanonicalWriter) {
        w.write_opt_u32(self.capture_day_utc);
        w.write_u8(self.orientation);
        w.write_opt_u64(self.coarse_cell);
    }
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub enum MediaKind {
    Image = 0,
    Audio = 1,
    Video = 2,
    Document = 3,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub struct MediaRef {
    pub blob_hash: Hash32,
    pub original_hash: Hash32,
    pub mime_id: u16,
    pub size_bytes: u32,
    pub kind: MediaKind,
    pub cover_hash: Option<Hash32>,
    pub exif_public: Option<SanitizedExif>,
    pub exif_encrypted_hash: Option<Hash32>,
    pub c2pa_sidecar_hash: Option<Hash32>,
    pub perceptual_hash: Option<PerceptualHash>,
    pub duration_ms: Option<u32>,
    pub claimed_first_appearance: bool,
}

impl MediaRef {
    pub fn write_canonical(&self, w: &mut CanonicalWriter) {
        w.write_fixed(self.blob_hash.as_bytes());
        w.write_fixed(self.original_hash.as_bytes());
        w.write_u16(self.mime_id);
        w.write_u32(self.size_bytes);
        w.write_u8(self.kind as u8);
        w.write_opt_fixed(self.cover_hash.as_ref().map(|h| h.as_bytes()));
        match &self.exif_public {
            None => w.write_u8(0),
            Some(ex) => {
                w.write_u8(1);
                ex.write_canonical(w);
            }
        }
        w.write_opt_fixed(self.exif_encrypted_hash.as_ref().map(|h| h.as_bytes()));
        w.write_opt_fixed(self.c2pa_sidecar_hash.as_ref().map(|h| h.as_bytes()));
        w.write_opt_fixed(self.perceptual_hash.as_ref().map(|h| h.as_bytes()));
        w.write_opt_u32(self.duration_ms);
        w.write_bool(self.claimed_first_appearance);
    }
}

// ============================================================================
// §2 — VocabContract (immutable versioned vocabulary per layer)
// ============================================================================

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VocabEntry {
    pub code: u16,
    pub is_event: bool,
    pub allowed_geom_mask: u8,
    pub allowed_states: BTreeSet<u16>,
    pub aliases: BTreeMap<LangCode, String>,
    pub parent_code_map: Option<u16>,
}

impl VocabEntry {
    pub fn write_canonical(&self, w: &mut CanonicalWriter) {
        w.write_u16(self.code);
        w.write_bool(self.is_event);
        w.write_u8(self.allowed_geom_mask);
        w.write_u32(self.allowed_states.len() as u32);
        for &st in &self.allowed_states {
            w.write_u16(st);
        }
        w.write_u32(self.aliases.len() as u32);
        for (lang, label) in &self.aliases {
            w.write_fixed(lang.as_bytes());
            w.write_str(label);
        }
        w.write_opt_u16(self.parent_code_map);
    }
}

/// Immutable vocabulary snapshot.
///
/// `ancestors` is strictly a non-authoritative fetch hint (`root ..= parent`,
/// length `<= 8`) allowing `validate_state` to batch all `RequestRelated`
/// keys in one round-trip; every link is cryptographically re-verified against
/// `parent_vocab_id` once related contracts arrive.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VocabSnapshot {
    pub version: u16,
    pub parent_vocab_id: Option<Hash32>,
    pub ancestors: Vec<Hash32>,
    pub author_pk: PubKey,
    pub entries: BTreeMap<u16, VocabEntry>,
    pub sig_algo: u8,
    pub sig: Sig64,
}

impl VocabSnapshot {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut w = CanonicalWriter::with_domain(b"geolattice:vocab:v1");
        w.write_u16(self.version);
        w.write_opt_fixed(self.parent_vocab_id.as_ref().map(|h| h.as_bytes()));
        w.write_u32(self.ancestors.len() as u32);
        for a in &self.ancestors {
            w.write_fixed(a.as_bytes());
        }
        w.write_fixed(self.author_pk.as_bytes());
        w.write_u32(self.entries.len() as u32);
        for (code, entry) in &self.entries {
            w.write_u16(*code);
            entry.write_canonical(&mut w);
        }
        w.write_u8(self.sig_algo);
        w.into_bytes()
    }

    /// Stable content-addressed identifier (`BLAKE3` of signed payload + sig).
    pub fn vocab_id(&self) -> Hash32 {
        let mut w = CanonicalWriter::with_domain(b"geolattice:vocab-id:v1");
        w.write_bytes(&self.signing_bytes());
        w.write_fixed(self.sig.as_bytes());
        w.hash_blake3()
    }

    /// Pure structural + signature check (does not walk `related` ancestors).
    pub fn verify_self(&self) -> Result<(), &'static str> {
        if self.ancestors.len() > MAX_VOCAB_ANCESTOR_DEPTH {
            return Err("vocab ancestor chain exceeds max depth 8");
        }
        match self.parent_vocab_id {
            None => {
                if !self.ancestors.is_empty() {
                    return Err("root vocab must have empty ancestors");
                }
            }
            Some(parent) => {
                if self.ancestors.last() != Some(&parent) {
                    return Err("ancestors hint must end with parent_vocab_id");
                }
            }
        }
        if self.entries.is_empty() {
            return Err("vocab must contain at least one entry");
        }
        for (&key_code, entry) in &self.entries {
            if key_code != entry.code {
                return Err("vocab map key mismatch with entry.code");
            }
            if entry.allowed_geom_mask == 0 || (entry.allowed_geom_mask & !0x07) != 0 {
                return Err("invalid allowed_geom_mask");
            }
            if entry.aliases.is_empty() {
                return Err("vocab entry requires at least one multilingual alias");
            }
            for label in entry.aliases.values() {
                if label.is_empty() || label.len() > 64 {
                    return Err("invalid alias length");
                }
            }
        }
        verify_signature(self.sig_algo, &self.author_pk, &self.signing_bytes(), &self.sig)
            .map_err(|_| "invalid vocab signature")
    }
}

/// Outcome of verifying a `VocabSnapshot` chain back to `genesis_vocab_id`.
///
/// Maps directly to Freenet's `ValidateResult`:
/// - `Valid` -> `ValidateResult::Valid`
/// - `Invalid(_)` -> `ValidateResult::Invalid`
/// - `MissingAncestors(ids)` -> `ValidateResult::RequestRelated(...)` (single round-trip!)
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VocabChainVerdict {
    Valid,
    Invalid(&'static str),
    MissingAncestors(Vec<Hash32>),
}

/// Verify that `leaf` is either `expected_genesis_vocab_id` itself or reaches
/// `expected_genesis_vocab_id` via cryptographically verified `parent_vocab_id`
/// links of depth `<= MAX_VOCAB_ANCESTOR_DEPTH` (8).
///
/// `leaf.ancestors` is treated strictly as an untrusted fetch hint: every link
/// is re-verified against each fetched snapshot's `vocab_id()` and `parent_vocab_id`.
pub fn verify_vocab_chain(
    leaf: &VocabSnapshot,
    expected_genesis_vocab_id: &Hash32,
    known_ancestors: &BTreeMap<Hash32, VocabSnapshot>,
) -> VocabChainVerdict {
    if let Err(e) = leaf.verify_self() {
        return VocabChainVerdict::Invalid(e);
    }

    let leaf_id = leaf.vocab_id();
    if &leaf_id == expected_genesis_vocab_id {
        return VocabChainVerdict::Valid;
    }

    if leaf.ancestors.is_empty() {
        return VocabChainVerdict::Invalid("vocab is detached from layer genesis vocab");
    }

    // Batch-check missing hinted ancestors so callers can issue a single RequestRelated round-trip.
    let missing: Vec<Hash32> = leaf
        .ancestors
        .iter()
        .copied()
        .filter(|id| !known_ancestors.contains_key(id))
        .collect();
    if !missing.is_empty() {
        return VocabChainVerdict::MissingAncestors(missing);
    }

    // Cryptographically walk parent_vocab_id links without trusting the hint blindly.
    let mut cur_parent = leaf.parent_vocab_id;
    let mut walked = Vec::with_capacity(leaf.ancestors.len());
    let mut steps = 0usize;

    while let Some(pid) = cur_parent {
        steps += 1;
        if steps > MAX_VOCAB_ANCESTOR_DEPTH {
            return VocabChainVerdict::Invalid("vocab chain exceeds max depth 8");
        }
        let Some(anc) = known_ancestors.get(&pid) else {
            // Ancestor was omitted from the untrusted `ancestors` hint!
            return VocabChainVerdict::Invalid("ancestors hint omits real parent_vocab_id");
        };
        if let Err(e) = anc.verify_self() {
            return VocabChainVerdict::Invalid(e);
        }
        if anc.vocab_id() != pid {
            return VocabChainVerdict::Invalid("ancestor vocab_id hash mismatch");
        }
        walked.push(pid);
        if &pid == expected_genesis_vocab_id {
            // Verify the hint list exactly matches the verified root..=parent chain.
            walked.reverse();
            if walked != leaf.ancestors {
                return VocabChainVerdict::Invalid("ancestors hint does not match verified chain");
            }
            return VocabChainVerdict::Valid;
        }
        cur_parent = anc.parent_vocab_id;
    }

    VocabChainVerdict::Invalid("vocab chain does not terminate at layer genesis vocab")
}

// ============================================================================
// §6 — MaintainerRegistryContract & 256 DenyShard(blob_hash[0])
// ============================================================================

/// Immutable membership snapshot for a specific `epoch_seq`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MaintainerEpoch {
    pub registry_id: Hash32,
    pub epoch_seq: u64,
    pub prev_epoch_hash: Option<Hash32>,
    pub members: BTreeSet<PubKey>,
    /// Quorum signatures from `epoch_seq - 1` members (empty only at genesis `epoch_seq == 0`).
    pub approvals: BTreeMap<PubKey, Sig64>,
    pub sig_algo: u8,
}

impl MaintainerEpoch {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut w = CanonicalWriter::with_domain(b"geolattice:maintainer-epoch:v1");
        w.write_fixed(self.registry_id.as_bytes());
        w.write_u64(self.epoch_seq);
        w.write_opt_fixed(self.prev_epoch_hash.as_ref().map(|h| h.as_bytes()));
        w.write_u32(self.members.len() as u32);
        for m in &self.members {
            w.write_fixed(m.as_bytes());
        }
        w.write_u8(self.sig_algo);
        w.into_bytes()
    }

    pub fn epoch_hash(&self) -> Hash32 {
        let mut w = CanonicalWriter::with_domain(b"geolattice:maintainer-epoch-hash:v1");
        w.write_bytes(&self.signing_bytes());
        w.write_u32(self.approvals.len() as u32);
        for (pk, sig) in &self.approvals {
            w.write_fixed(pk.as_bytes());
            w.write_fixed(sig.as_bytes());
        }
        w.hash_blake3()
    }

    /// Single-key authority rotation: `prev` and `self` each hold exactly 1
    /// active maintainer key (no multisig), and `self` is signed by the
    /// previous epoch's single key (`approvals.len() == 1`).
    pub fn verify_transition(&self, prev: &MaintainerEpoch) -> Result<(), &'static str> {
        if self.registry_id != prev.registry_id {
            return Err("registry_id mismatch");
        }
        if self.epoch_seq != prev.epoch_seq.saturating_add(1) {
            return Err("non-sequential maintainer epoch");
        }
        if self.prev_epoch_hash != Some(prev.epoch_hash()) {
            return Err("prev_epoch_hash mismatch");
        }
        if prev.members.len() != 1 || self.members.len() != 1 {
            return Err("single-key maintainer epoch requires exactly 1 member");
        }
        if self.approvals.len() != 1 {
            return Err("single-key rotation requires exactly 1 signature from previous key");
        }
        let msg = self.signing_bytes();
        for (signer, sig) in &self.approvals {
            if !prev.members.contains(signer) {
                return Err("approval from non-member of previous epoch");
            }
            verify_signature(self.sig_algo, signer, &msg, sig)
                .map_err(|_| "invalid maintainer transition signature")?;
        }
        Ok(())
    }
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub enum DenySeverity {
    Soft = 0,
    Hard = 1,
}

/// Global denylist entry stored in `DenyShard(blob_hash[0])`.
/// Supports co-signatures (`added_by`) so entry weight = `added_by.len()`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DenyEntry {
    pub registry_id: Hash32,
    pub blob_hash: Hash32,
    pub severity: DenySeverity,
    pub reason_code: u16,
    pub epoch_seq: u64,
    pub added_day: u32,
    pub pow: PowProof,
    pub sig_algo: u8,
    pub added_by: BTreeMap<PubKey, Sig64>,
}

impl DenyEntry {
    /// Shard index `0..=255` = first 1 byte of `blob_hash`.
    pub fn shard_id(&self) -> u8 {
        self.blob_hash.0[0]
    }

    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut w = CanonicalWriter::with_domain(b"geolattice:deny-entry:v1");
        w.write_fixed(self.registry_id.as_bytes());
        w.write_fixed(self.blob_hash.as_bytes());
        w.write_u8(self.severity as u8);
        w.write_u16(self.reason_code);
        w.write_u64(self.epoch_seq);
        w.write_u32(self.added_day);
        self.pow.write_canonical(&mut w);
        w.write_u8(self.sig_algo);
        w.into_bytes()
    }

    pub fn pow_challenge(&self) -> Hash32 {
        let mut w = CanonicalWriter::with_domain(b"geolattice:deny-entry-pow:v1");
        w.write_fixed(self.registry_id.as_bytes());
        w.write_fixed(self.blob_hash.as_bytes());
        w.write_u8(self.severity as u8);
        w.write_u16(self.reason_code);
        w.write_u64(self.epoch_seq);
        w.write_u32(self.added_day);
        w.hash_blake3()
    }

    pub fn entry_id(&self) -> Hash32 {
        let mut w = CanonicalWriter::with_domain(b"geolattice:deny-entry-id:v1");
        w.write_bytes(&self.signing_bytes());
        w.hash_blake3()
    }

    pub fn weight(&self) -> usize {
        self.added_by.len()
    }

    pub fn verify(&self, epoch: &MaintainerEpoch, min_pow_q8: u16) -> Result<(), &'static str> {
        if self.registry_id != epoch.registry_id || self.epoch_seq != epoch.epoch_seq {
            return Err("deny entry epoch mismatch");
        }
        if epoch.members.len() != 1 || self.added_by.len() != 1 {
            return Err("deny entry requires single active maintainer signature");
        }
        if !verify_pow(&self.pow_challenge(), &self.pow, min_pow_q8) {
            return Err("insufficient deny entry PoW");
        }
        let msg = self.signing_bytes();
        for (pk, sig) in &self.added_by {
            if !epoch.members.contains(pk) {
                return Err("deny entry signer not in maintainer epoch");
            }
            verify_signature(self.sig_algo, pk, &msg, sig)
                .map_err(|_| "invalid deny entry signature")?;
        }
        Ok(())
    }
}

/// Required revocation signature count under single-key denylist authority (`1`).
pub fn required_revocation_weight(_entry_weight: usize, _total_maintainers: usize) -> usize {
    1
}

/// Weighted revocation of a `DenyEntry`.
///
/// Original signers (`entry.added_by`) are explicitly permitted among
/// `revokers` so an operational mistake (`weight = 1`) can be corrected with
/// `1 operational key + 1 cold key = 2`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DenyRevocation {
    pub registry_id: Hash32,
    pub blob_hash: Hash32,
    pub target_entry_id: Hash32,
    pub epoch_seq: u64,
    pub revoke_day: u32,
    pub pow: PowProof,
    pub sig_algo: u8,
    pub revokers: BTreeMap<PubKey, Sig64>,
}

impl DenyRevocation {
    /// Deterministic key identifying this revocation proposal (independent of
    /// co-signers so partial/full co-signature sets merge by union).
    pub fn revocation_id(&self) -> Hash32 {
        let mut w = CanonicalWriter::with_domain(b"geolattice:deny-revocation-id:v1");
        w.write_bytes(&self.signing_bytes());
        w.hash_blake3()
    }

    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut w = CanonicalWriter::with_domain(b"geolattice:deny-revocation:v1");
        w.write_fixed(self.registry_id.as_bytes());
        w.write_fixed(self.blob_hash.as_bytes());
        w.write_fixed(self.target_entry_id.as_bytes());
        w.write_u64(self.epoch_seq);
        w.write_u32(self.revoke_day);
        self.pow.write_canonical(&mut w);
        w.write_u8(self.sig_algo);
        w.into_bytes()
    }

    pub fn pow_challenge(&self) -> Hash32 {
        let mut w = CanonicalWriter::with_domain(b"geolattice:deny-revocation-pow:v1");
        w.write_fixed(self.registry_id.as_bytes());
        w.write_fixed(self.blob_hash.as_bytes());
        w.write_fixed(self.target_entry_id.as_bytes());
        w.write_u64(self.epoch_seq);
        w.write_u32(self.revoke_day);
        w.hash_blake3()
    }

    pub fn verify_against(
        &self,
        entry: &DenyEntry,
        epoch: &MaintainerEpoch,
        min_pow_q8: u16,
    ) -> Result<(), &'static str> {
        if self.registry_id != entry.registry_id
            || self.blob_hash != entry.blob_hash
            || self.target_entry_id != entry.entry_id()
        {
            return Err("revocation target mismatch");
        }
        // Anti-downgrade: revocation cannot cite an epoch older than the entry.
        if self.epoch_seq < entry.epoch_seq || self.epoch_seq != epoch.epoch_seq {
            return Err("revocation epoch downgrade or mismatch");
        }
        if !verify_pow(&self.pow_challenge(), &self.pow, min_pow_q8) {
            return Err("insufficient revocation PoW");
        }
        if epoch.members.len() != 1 || self.revokers.len() != 1 {
            return Err("revocation requires single active maintainer signature");
        }
        let msg = self.signing_bytes();
        for (pk, sig) in &self.revokers {
            if !epoch.members.contains(pk) {
                return Err("revoker not in maintainer epoch");
            }
            verify_signature(self.sig_algo, pk, &msg, sig)
                .map_err(|_| "invalid revocation signature")?;
        }
        Ok(())
    }
}

// ============================================================================
// Core Point, Layer, Governance, LDI & Compaction Wire Types
// ============================================================================

/// Compact offline-verifiable point header (~160 B).
///
/// Embedded inside `PointImmutable` AND reused directly inside
/// `AbandonAck.evidence_headers` so `LayerContract.validate_state` verifies
/// contributor authorship & PoW with zero `related` contract reads.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub struct PointHeader {
    pub layer_id: Hash32,
    pub author_pk: PubKey,
    pub created_ts: u64,
    pub dag_parents: Vec<Hash32>,
    pub vocab_id: Hash32,
    pub vocab_code: u16,
    pub provenance: ProvenanceTier,
    pub initial_state_code: u16,
    pub geom_hash: Hash32,
    pub body_hash: Hash32,
    pub pow: PowProof,
    pub sig_algo: u8,
    pub author_sig: Sig64,
}

impl PointHeader {
    pub fn pow_challenge(&self) -> Hash32 {
        let mut w = CanonicalWriter::with_domain(b"geolattice:point-pow:v1");
        w.write_fixed(self.layer_id.as_bytes());
        w.write_fixed(self.author_pk.as_bytes());
        w.write_u64(self.created_ts);
        w.write_u32(self.dag_parents.len() as u32);
        for p in &self.dag_parents {
            w.write_fixed(p.as_bytes());
        }
        w.write_fixed(self.vocab_id.as_bytes());
        w.write_u16(self.vocab_code);
        w.write_u8(self.provenance as u8);
        w.write_u16(self.initial_state_code);
        w.write_fixed(self.geom_hash.as_bytes());
        w.write_fixed(self.body_hash.as_bytes());
        w.hash_blake3()
    }

    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut w = CanonicalWriter::with_domain(b"geolattice:point-header:v1");
        w.write_fixed(self.layer_id.as_bytes());
        w.write_fixed(self.author_pk.as_bytes());
        w.write_u64(self.created_ts);
        w.write_u32(self.dag_parents.len() as u32);
        for p in &self.dag_parents {
            w.write_fixed(p.as_bytes());
        }
        w.write_fixed(self.vocab_id.as_bytes());
        w.write_u16(self.vocab_code);
        w.write_u8(self.provenance as u8);
        w.write_u16(self.initial_state_code);
        w.write_fixed(self.geom_hash.as_bytes());
        w.write_fixed(self.body_hash.as_bytes());
        self.pow.write_canonical(&mut w);
        w.write_u8(self.sig_algo);
        w.into_bytes()
    }

    pub fn header_hash(&self) -> Hash32 {
        let mut w = CanonicalWriter::with_domain(b"geolattice:point-id:v1");
        w.write_bytes(&self.signing_bytes());
        w.write_fixed(self.author_sig.as_bytes());
        w.hash_blake3()
    }

    pub fn verify_offline(&self, min_pow_q8: u16) -> Result<(), &'static str> {
        if self.dag_parents.len() > 2 {
            return Err("point exceeds max 2 dag_parents");
        }
        if !verify_pow(&self.pow_challenge(), &self.pow, min_pow_q8) {
            return Err("insufficient point PoW");
        }
        verify_signature(
            self.sig_algo,
            &self.author_pk,
            &self.signing_bytes(),
            &self.author_sig,
        )
        .map_err(|_| "invalid point header signature")
    }
}

/// Full immutable point payload (`header.body_hash` commits to body fields).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PointBody {
    pub secondary_tags: Vec<String>,
    pub body_text: String,
    pub media: Vec<MediaRef>,
    pub entity_refs: Vec<Hash32>,
}

impl PointBody {
    pub fn canonical_hash(&self) -> Hash32 {
        let mut w = CanonicalWriter::with_domain(b"geolattice:point-body:v1");
        w.write_u32(self.secondary_tags.len() as u32);
        for tag in &self.secondary_tags {
            w.write_str(tag);
        }
        w.write_str(&self.body_text);
        w.write_u32(self.media.len() as u32);
        for m in &self.media {
            m.write_canonical(&mut w);
        }
        w.write_u32(self.entity_refs.len() as u32);
        for e in &self.entity_refs {
            w.write_fixed(e.as_bytes());
        }
        w.hash_blake3()
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PointImmutable {
    pub header: PointHeader,
    pub geom: Geometry,
    pub body: PointBody,
}

impl PointImmutable {
    pub fn verify_complete(&self, min_pow_q8: u16) -> Result<(), &'static str> {
        if self.geom.canonical_hash() != self.header.geom_hash {
            return Err("geom_hash mismatch");
        }
        if self.body.canonical_hash() != self.header.body_hash {
            return Err("body_hash mismatch");
        }
        self.header.verify_offline(min_pow_q8)
    }
}

/// Immutable genesis parameters of a `LayerContract`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct LayerGenesis {
    pub version: u16,
    pub creator_pk: PubKey,
    pub zone_cells: BTreeSet<H3Cell>,
    pub area_km2_e2: u64,
    pub ldi_tier: LdiTier,
    pub weight_class: WeightClass,
    pub vocab_id: Hash32,
    pub point_pow_floor_q8: u16,
    pub co_mod_activation_points: u32,
    pub abandonment_grace_days: u16,
    pub parent_layer_id: Option<Hash32>,
    /// Up to 32 DAG tips of `parent_layer_id` captured before Hard Fork creation.
    pub parent_snapshot_tips: Vec<Hash32>,
    pub inherited_filter_ref: Option<(PubKey, u64)>,
    pub creation_pow: PowProof,
    pub sig_algo: u8,
    pub creator_sig: Sig64,
}

impl LayerGenesis {
    pub fn pow_challenge(&self) -> Hash32 {
        let mut w = CanonicalWriter::with_domain(b"geolattice:layer-pow:v1");
        w.write_u16(self.version);
        w.write_fixed(self.creator_pk.as_bytes());
        w.write_u32(self.zone_cells.len() as u32);
        for &c in &self.zone_cells {
            w.write_u64(c);
        }
        w.write_u64(self.area_km2_e2);
        w.write_u8(self.ldi_tier as u8);
        w.write_u8(self.weight_class as u8);
        w.write_fixed(self.vocab_id.as_bytes());
        w.write_u16(self.point_pow_floor_q8);
        w.write_u32(self.co_mod_activation_points);
        w.write_u16(self.abandonment_grace_days);
        w.write_opt_fixed(self.parent_layer_id.as_ref().map(|h| h.as_bytes()));
        w.write_u32(self.parent_snapshot_tips.len() as u32);
        for t in &self.parent_snapshot_tips {
            w.write_fixed(t.as_bytes());
        }
        match &self.inherited_filter_ref {
            None => w.write_u8(0),
            Some((pk, rev)) => {
                w.write_u8(1);
                w.write_fixed(pk.as_bytes());
                w.write_u64(*rev);
            }
        }
        w.hash_blake3()
    }

    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut w = CanonicalWriter::with_domain(b"geolattice:layer-genesis:v1");
        w.write_fixed(self.pow_challenge().as_bytes());
        self.creation_pow.write_canonical(&mut w);
        w.write_u8(self.sig_algo);
        w.into_bytes()
    }

    pub fn layer_id(&self) -> Hash32 {
        let mut w = CanonicalWriter::with_domain(b"geolattice:layer-id:v1");
        w.write_bytes(&self.signing_bytes());
        w.write_fixed(self.creator_sig.as_bytes());
        w.hash_blake3()
    }

    pub fn verify_self(&self, min_creation_pow_q8: u16) -> Result<(), &'static str> {
        if self.zone_cells.is_empty() || self.zone_cells.len() > 16 {
            return Err("zone_cells must contain 1..=16 cells");
        }
        if self.area_km2_e2 == 0 {
            return Err("area_km2_e2 must be > 0");
        }
        if self.parent_snapshot_tips.len() > MAX_FORK_SNAPSHOT_TIPS {
            return Err("parent_snapshot_tips exceeds max 32");
        }
        if self.parent_layer_id.is_none() && !self.parent_snapshot_tips.is_empty() {
            return Err("non-fork layer cannot carry parent_snapshot_tips");
        }
        if !verify_pow(&self.pow_challenge(), &self.creation_pow, min_creation_pow_q8) {
            return Err("insufficient layer creation PoW");
        }
        verify_signature(
            self.sig_algo,
            &self.creator_pk,
            &self.signing_bytes(),
            &self.creator_sig,
        )
        .map_err(|_| "invalid layer genesis signature")
    }
}

/// Co-moderator delegation certificate issued by an authorized layer owner.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub struct CoModCert {
    pub layer_id: Hash32,
    pub granted_by: PubKey,
    pub co_mod_pk: PubKey,
    pub epoch_seq: u64,
    pub declared_day: u32,
    pub sig_algo: u8,
    pub sig: Sig64,
}

impl CoModCert {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut w = CanonicalWriter::with_domain(b"geolattice:comod-cert:v1");
        w.write_fixed(self.layer_id.as_bytes());
        w.write_fixed(self.granted_by.as_bytes());
        w.write_fixed(self.co_mod_pk.as_bytes());
        w.write_u64(self.epoch_seq);
        w.write_u32(self.declared_day);
        w.write_u8(self.sig_algo);
        w.into_bytes()
    }

    pub fn cert_id(&self) -> Hash32 {
        let mut w = CanonicalWriter::with_domain(b"geolattice:comod-cert-id:v1");
        w.write_bytes(&self.signing_bytes());
        w.write_fixed(self.sig.as_bytes());
        w.hash_blake3()
    }

    pub fn verify_self(&self, expected_layer_id: &Hash32) -> Result<(), &'static str> {
        if &self.layer_id != expected_layer_id {
            return Err("comod cert layer_id mismatch");
        }
        verify_signature(self.sig_algo, &self.granted_by, &self.signing_bytes(), &self.sig)
            .map_err(|_| "invalid comod cert signature")
    }
}

/// Revocation of a `CoModCert` signed by an authorized layer owner.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CoModRevocation {
    pub layer_id: Hash32,
    pub revoked_by: PubKey,
    pub target_cert_id: Hash32,
    pub declared_day: u32,
    pub sig_algo: u8,
    pub sig: Sig64,
}

impl CoModRevocation {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut w = CanonicalWriter::with_domain(b"geolattice:comod-revocation:v1");
        w.write_fixed(self.layer_id.as_bytes());
        w.write_fixed(self.revoked_by.as_bytes());
        w.write_fixed(self.target_cert_id.as_bytes());
        w.write_u32(self.declared_day);
        w.write_u8(self.sig_algo);
        w.into_bytes()
    }

    pub fn revocation_id(&self) -> Hash32 {
        let mut w = CanonicalWriter::with_domain(b"geolattice:comod-revocation-id:v1");
        w.write_bytes(&self.signing_bytes());
        w.write_fixed(self.sig.as_bytes());
        w.hash_blake3()
    }

    pub fn verify_self(&self, expected_layer_id: &Hash32) -> Result<(), &'static str> {
        if &self.layer_id != expected_layer_id {
            return Err("comod revocation layer_id mismatch");
        }
        verify_signature(self.sig_algo, &self.revoked_by, &self.signing_bytes(), &self.sig)
            .map_err(|_| "invalid comod revocation signature")
    }
}

/// Monotonic PoW floor ratchet signed by an active layer owner, applying ONLY
/// to future spatial epochs (`next_epoch`) so historical states stay valid.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PowRatchetUpdate {
    pub layer_id: Hash32,
    pub owner_pk: PubKey,
    pub seq: u64,
    pub next_epoch: u32,
    pub new_point_pow_floor_q8: u16,
    pub sig_algo: u8,
    pub sig: Sig64,
}

impl PowRatchetUpdate {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut w = CanonicalWriter::with_domain(b"geolattice:pow-ratchet:v1");
        w.write_fixed(self.layer_id.as_bytes());
        w.write_fixed(self.owner_pk.as_bytes());
        w.write_u64(self.seq);
        w.write_u32(self.next_epoch);
        w.write_u16(self.new_point_pow_floor_q8);
        w.write_u8(self.sig_algo);
        w.into_bytes()
    }

    pub fn update_id(&self) -> Hash32 {
        let mut w = CanonicalWriter::with_domain(b"geolattice:pow-ratchet-id:v1");
        w.write_bytes(&self.signing_bytes());
        w.write_fixed(self.sig.as_bytes());
        w.hash_blake3()
    }

    pub fn verify_self(
        &self,
        expected_layer_id: &Hash32,
        min_floor_q8: u16,
        max_ceiling_q8: u16,
    ) -> Result<(), &'static str> {
        if &self.layer_id != expected_layer_id {
            return Err("ratchet layer_id mismatch");
        }
        if self.new_point_pow_floor_q8 < min_floor_q8
            || self.new_point_pow_floor_q8 > max_ceiling_q8
        {
            return Err("ratchet floor out of allowed [genesis_floor, ceiling] band");
        }
        verify_signature(self.sig_algo, &self.owner_pk, &self.signing_bytes(), &self.sig)
            .map_err(|_| "invalid ratchet signature")
    }
}

/// Offline-verifiable abandoned-layer succession snapshot (`depth in 1..=3`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SuccessionSnapshot {
    pub layer_id: Hash32,
    pub depth: u8,
    pub prev_owner_pk: PubKey,
    pub last_canary_seq: u64,
    pub last_canary_ts: u64,
    pub new_owner_pk: PubKey,
    pub acks: BTreeMap<PubKey, WeightedAck>,
}

impl SuccessionSnapshot {
    /// Deterministic proposal identifier (independent of `acks` so partial ack
    /// sets for the same succession claim merge cleanly by key union).
    pub fn claim_id(&self) -> Hash32 {
        let mut w = CanonicalWriter::with_domain(b"geolattice:succession-claim:v1");
        w.write_fixed(self.layer_id.as_bytes());
        w.write_u8(self.depth);
        w.write_fixed(self.prev_owner_pk.as_bytes());
        w.write_u64(self.last_canary_seq);
        w.write_u64(self.last_canary_ts);
        w.write_fixed(self.new_owner_pk.as_bytes());
        w.hash_blake3()
    }

    pub fn verify_offline(
        &self,
        expected_layer_id: &Hash32,
        min_point_pow_q8: u16,
        q_succession_min: u32,
    ) -> Result<u32, &'static str> {
        if &self.layer_id != expected_layer_id {
            return Err("succession layer_id mismatch");
        }
        if self.depth == 0 || self.depth > MAX_SUCCESSION_DEPTH {
            return Err("succession depth out of 1..=3 bounds");
        }
        let cid = self.claim_id();
        let mut total_weight = 0u32;
        for (pk, ack) in &self.acks {
            if &ack.acker_pk != pk {
                return Err("ack map key mismatch with acker_pk");
            }
            if ack.claim_id != cid || ack.observed_canary_seq != self.last_canary_seq {
                return Err("ack claim_id or canary_seq mismatch");
            }
            let w = ack.verify_offline(expected_layer_id, self.last_canary_ts, min_point_pow_q8)?;
            total_weight = total_weight.saturating_add(w);
        }
        if total_weight < q_succession_min {
            return Err("insufficient normative succession quorum weight");
        }
        Ok(total_weight)
    }
}

/// Mutable state/geometry/body revision of an existing point, authorized by the
/// original point author OR an offline-verifiable `CoModCert` (Q2).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PointRevision {
    pub layer_id: Hash32,
    pub target_point_id: Hash32,
    pub revision_seq: u64,
    pub author_pk: PubKey,
    pub co_mod_cert: Option<CoModCert>,
    pub created_ts: u64,
    pub vocab_id: Hash32,
    pub new_state_code: u16,
    pub new_geom: Option<Geometry>,
    pub new_body: Option<PointBody>,
    pub pow: PowProof,
    pub sig_algo: u8,
    pub author_sig: Sig64,
}

impl PointRevision {
    pub fn pow_challenge(&self) -> Hash32 {
        let mut w = CanonicalWriter::with_domain(b"geolattice:point-rev-pow:v1");
        w.write_fixed(self.layer_id.as_bytes());
        w.write_fixed(self.target_point_id.as_bytes());
        w.write_u64(self.revision_seq);
        w.write_fixed(self.author_pk.as_bytes());
        w.write_opt_fixed(self.co_mod_cert.as_ref().map(|c| c.cert_id()).as_ref().map(|h| h.as_bytes()));
        w.write_u64(self.created_ts);
        w.write_fixed(self.vocab_id.as_bytes());
        w.write_u16(self.new_state_code);
        w.write_opt_fixed(self.new_geom.as_ref().map(|g| g.canonical_hash()).as_ref().map(|h| h.as_bytes()));
        w.write_opt_fixed(self.new_body.as_ref().map(|b| b.canonical_hash()).as_ref().map(|h| h.as_bytes()));
        w.hash_blake3()
    }

    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut w = CanonicalWriter::with_domain(b"geolattice:point-rev:v1");
        w.write_fixed(self.pow_challenge().as_bytes());
        self.pow.write_canonical(&mut w);
        w.write_u8(self.sig_algo);
        w.into_bytes()
    }

    pub fn revision_id(&self) -> Hash32 {
        let mut w = CanonicalWriter::with_domain(b"geolattice:point-rev-id:v1");
        w.write_bytes(&self.signing_bytes());
        w.write_fixed(self.author_sig.as_bytes());
        w.hash_blake3()
    }

    pub fn verify_against(
        &self,
        target: &PointHeader,
        owner_set_snapshot: &BTreeSet<PubKey>,
        min_pow_q8: u16,
    ) -> Result<(), &'static str> {
        if self.layer_id != target.layer_id || self.target_point_id != target.header_hash() {
            return Err("revision target mismatch");
        }
        if self.revision_seq == 0 {
            return Err("revision_seq must be >= 1");
        }
        // Authorization: original point author OR valid CoModCert from owner_set_snapshot.
        if self.author_pk != target.author_pk {
            let Some(cert) = &self.co_mod_cert else {
                return Err("non-author revision requires CoModCert");
            };
            if cert.co_mod_pk != self.author_pk || !owner_set_snapshot.contains(&cert.granted_by) {
                return Err("CoModCert grantor not in owner_set_snapshot or co_mod mismatch");
            }
            cert.verify_self(&self.layer_id)?;
        }
        if !verify_pow(&self.pow_challenge(), &self.pow, min_pow_q8) {
            return Err("insufficient revision PoW");
        }
        verify_signature(self.sig_algo, &self.author_pk, &self.signing_bytes(), &self.author_sig)
            .map_err(|_| "invalid revision signature")
    }
}

/// Compaction record identified by `(shard_key, Compact, supersedes_root)`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CompactionRecord {
    pub layer_id: Hash32,
    pub shard_key: H3Cell,
    pub supersedes_root: Hash32,
    pub superseded_epochs: Vec<u32>,
    pub new_epoch: u32,
    pub initial_bytes: u32,
    pub entry_count: u32,
    pub compactor_pk: PubKey,
    pub pow: PowProof,
    pub sig_algo: u8,
    pub sig: Sig64,
}

impl CompactionRecord {
    pub fn pow_challenge(&self) -> Hash32 {
        let mut w = CanonicalWriter::with_domain(b"geolattice:compact-pow:v1");
        w.write_fixed(self.layer_id.as_bytes());
        w.write_u64(self.shard_key);
        w.write_fixed(self.supersedes_root.as_bytes());
        w.write_u32(self.superseded_epochs.len() as u32);
        for &ep in &self.superseded_epochs {
            w.write_u32(ep);
        }
        w.write_u32(self.new_epoch);
        w.write_u32(self.initial_bytes);
        w.write_u32(self.entry_count);
        w.write_fixed(self.compactor_pk.as_bytes());
        w.hash_blake3()
    }

    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut w = CanonicalWriter::with_domain(b"geolattice:compact:v1");
        w.write_fixed(self.pow_challenge().as_bytes());
        self.pow.write_canonical(&mut w);
        w.write_u8(self.sig_algo);
        w.into_bytes()
    }

    pub fn compaction_id(&self) -> Hash32 {
        let mut w = CanonicalWriter::with_domain(b"geolattice:compact-id:v1");
        w.write_bytes(&self.signing_bytes());
        w.write_fixed(self.sig.as_bytes());
        w.hash_blake3()
    }

    pub fn verify_self(
        &self,
        expected_layer_id: &Hash32,
        expected_shard: H3Cell,
        min_pow_q8: u16,
    ) -> Result<(), &'static str> {
        if &self.layer_id != expected_layer_id || self.shard_key != expected_shard {
            return Err("compaction shard/layer mismatch");
        }
        if self.superseded_epochs.is_empty() || self.superseded_epochs.len() > 32 {
            return Err("superseded_epochs must contain 1..=32 entries");
        }
        if self.superseded_epochs.iter().any(|&ep| ep >= self.new_epoch) {
            return Err("new_epoch must be strictly greater than all superseded epochs");
        }
        if self.initial_bytes > COMPACTION_INITIAL_MAX_BYTES {
            return Err("compaction initial_bytes exceeds 1.5 MB headroom budget");
        }
        if !verify_pow(&self.pow_challenge(), &self.pow, min_pow_q8) {
            return Err("insufficient compaction PoW");
        }
        verify_signature(self.sig_algo, &self.compactor_pk, &self.signing_bytes(), &self.sig)
            .map_err(|_| "invalid compaction signature")
    }
}

/// Independent subscriber attestation verifying a `CompactionRecord` (`K_verify = 3`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CompactionAttestation {
    pub layer_id: Hash32,
    pub shard_key: H3Cell,
    pub compaction_id: Hash32,
    pub verified_entry_count: u32,
    pub missing_count: u32,
    pub attester_pk: PubKey,
    pub pow: PowProof,
    pub sig_algo: u8,
    pub sig: Sig64,
}

impl CompactionAttestation {
    pub fn pow_challenge(&self) -> Hash32 {
        let mut w = CanonicalWriter::with_domain(b"geolattice:compact-att-pow:v1");
        w.write_fixed(self.layer_id.as_bytes());
        w.write_u64(self.shard_key);
        w.write_fixed(self.compaction_id.as_bytes());
        w.write_u32(self.verified_entry_count);
        w.write_u32(self.missing_count);
        w.write_fixed(self.attester_pk.as_bytes());
        w.hash_blake3()
    }

    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut w = CanonicalWriter::with_domain(b"geolattice:compact-att:v1");
        w.write_fixed(self.pow_challenge().as_bytes());
        self.pow.write_canonical(&mut w);
        w.write_u8(self.sig_algo);
        w.into_bytes()
    }

    pub fn attestation_id(&self) -> Hash32 {
        let mut w = CanonicalWriter::with_domain(b"geolattice:compact-att-id:v1");
        w.write_bytes(&self.signing_bytes());
        w.write_fixed(self.sig.as_bytes());
        w.hash_blake3()
    }

    pub fn verify_against(
        &self,
        comp: &CompactionRecord,
        min_pow_q8: u16,
    ) -> Result<(), &'static str> {
        if self.layer_id != comp.layer_id
            || self.shard_key != comp.shard_key
            || self.compaction_id != comp.compaction_id()
        {
            return Err("attestation target compaction mismatch");
        }
        if self.attester_pk == comp.compactor_pk {
            return Err("compactor cannot self-attest");
        }
        if !verify_pow(&self.pow_challenge(), &self.pow, min_pow_q8) {
            return Err("insufficient attestation PoW");
        }
        verify_signature(self.sig_algo, &self.attester_pk, &self.signing_bytes(), &self.sig)
            .map_err(|_| "invalid attestation signature")
    }
}

/// Deterministic saturation spill pointer (`> 1.8 MB` -> `overflow_epoch`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct OverflowEpochPointer {
    pub layer_id: Hash32,
    pub shard_key: H3Cell,
    pub saturated_epoch: u32,
    pub overflow_epoch: u32,
    pub declared_bytes: u32,
    pub declarer_pk: PubKey,
    pub pow: PowProof,
    pub sig_algo: u8,
    pub sig: Sig64,
}

impl OverflowEpochPointer {
    pub fn pow_challenge(&self) -> Hash32 {
        let mut w = CanonicalWriter::with_domain(b"geolattice:overflow-pow:v1");
        w.write_fixed(self.layer_id.as_bytes());
        w.write_u64(self.shard_key);
        w.write_u32(self.saturated_epoch);
        w.write_u32(self.overflow_epoch);
        w.write_u32(self.declared_bytes);
        w.write_fixed(self.declarer_pk.as_bytes());
        w.hash_blake3()
    }

    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut w = CanonicalWriter::with_domain(b"geolattice:overflow:v1");
        w.write_fixed(self.pow_challenge().as_bytes());
        self.pow.write_canonical(&mut w);
        w.write_u8(self.sig_algo);
        w.into_bytes()
    }

    pub fn pointer_id(&self) -> Hash32 {
        let mut w = CanonicalWriter::with_domain(b"geolattice:overflow-id:v1");
        w.write_bytes(&self.signing_bytes());
        w.write_fixed(self.sig.as_bytes());
        w.hash_blake3()
    }

    pub fn verify_self(
        &self,
        expected_layer_id: &Hash32,
        expected_shard: H3Cell,
        min_pow_q8: u16,
    ) -> Result<(), &'static str> {
        if &self.layer_id != expected_layer_id || self.shard_key != expected_shard {
            return Err("overflow shard/layer mismatch");
        }
        if self.overflow_epoch != self.saturated_epoch.saturating_add(1) {
            return Err("overflow_epoch must equal saturated_epoch + 1");
        }
        if self.declared_bytes <= COMPACTION_INITIAL_MAX_BYTES {
            return Err("overflow pointer requires declared_bytes > 1.5 MB");
        }
        if !verify_pow(&self.pow_challenge(), &self.pow, min_pow_q8) {
            return Err("insufficient overflow pointer PoW");
        }
        verify_signature(self.sig_algo, &self.declarer_pk, &self.signing_bytes(), &self.sig)
            .map_err(|_| "invalid overflow pointer signature")
    }
}

/// Signed H3 spatial split record (6 children for pentagon, 7 for hexagon, depth 1..=8).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SplitRecord {
    pub layer_id: Hash32,
    pub split: SplitParams,
    pub depth: u8,
    pub declarer_pk: PubKey,
    pub pow: PowProof,
    pub sig_algo: u8,
    pub sig: Sig64,
}

impl SplitRecord {
    pub fn pow_challenge(&self) -> Hash32 {
        let mut w = CanonicalWriter::with_domain(b"geolattice:split-pow:v1");
        w.write_fixed(self.layer_id.as_bytes());
        w.write_u64(self.split.parent_cell);
        w.write_u32(self.split.children.len() as u32);
        for &c in &self.split.children {
            w.write_u64(c);
        }
        w.write_u32(self.split.split_epoch);
        w.write_u64(self.split.split_ts);
        w.write_u8(self.depth);
        w.write_fixed(self.declarer_pk.as_bytes());
        w.hash_blake3()
    }

    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut w = CanonicalWriter::with_domain(b"geolattice:split:v1");
        w.write_fixed(self.pow_challenge().as_bytes());
        self.pow.write_canonical(&mut w);
        w.write_u8(self.sig_algo);
        w.into_bytes()
    }

    pub fn split_id(&self) -> Hash32 {
        let mut w = CanonicalWriter::with_domain(b"geolattice:split-id:v1");
        w.write_bytes(&self.signing_bytes());
        w.write_fixed(self.sig.as_bytes());
        w.hash_blake3()
    }

    pub fn verify_self(
        &self,
        expected_layer_id: &Hash32,
        expected_parent: H3Cell,
        min_pow_q8: u16,
    ) -> Result<(), &'static str> {
        if &self.layer_id != expected_layer_id || self.split.parent_cell != expected_parent {
            return Err("split layer/parent_cell mismatch");
        }
        if !self.split.is_valid_child_count() {
            return Err("H3 split must have 6 (pentagon) or 7 (hexagon) children");
        }
        if self.depth == 0 || self.depth > MAX_SPLIT_DEPTH {
            return Err("split depth out of 1..=8 bounds");
        }
        let uniq: BTreeSet<H3Cell> = self.split.children.iter().copied().collect();
        if uniq.len() != self.split.children.len() || uniq.contains(&self.split.parent_cell) {
            return Err("duplicate or self-referential split children");
        }
        if !verify_pow(&self.pow_challenge(), &self.pow, min_pow_q8) {
            return Err("insufficient split PoW");
        }
        verify_signature(self.sig_algo, &self.declarer_pk, &self.signing_bytes(), &self.sig)
            .map_err(|_| "invalid split signature")
    }
}

/// Unified civic & governance signal kind stored in `SignalContract`.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub enum SignalKind {
    Countersign = 0,
    Dispute = 1,
    Report = 2,
    VoteUp = 3,
    VoteDown = 4,
    AbandonAck = 5,
    ForkMigrationAck = 6,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SignalRecord {
    pub layer_id: Hash32,
    pub kind: SignalKind,
    pub target_id: Hash32,
    pub author_pk: PubKey,
    pub seq: u64,
    pub declared_day: u32,
    pub reason_code: u16,
    pub payload_hash: Option<Hash32>,
    pub pow: PowProof,
    pub sig_algo: u8,
    pub sig: Sig64,
}

impl SignalRecord {
    pub fn pow_challenge(&self) -> Hash32 {
        let mut w = CanonicalWriter::with_domain(b"geolattice:signal-pow:v1");
        w.write_fixed(self.layer_id.as_bytes());
        w.write_u8(self.kind as u8);
        w.write_fixed(self.target_id.as_bytes());
        w.write_fixed(self.author_pk.as_bytes());
        w.write_u64(self.seq);
        w.write_u32(self.declared_day);
        w.write_u16(self.reason_code);
        w.write_opt_fixed(self.payload_hash.as_ref().map(|h| h.as_bytes()));
        w.hash_blake3()
    }

    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut w = CanonicalWriter::with_domain(b"geolattice:signal:v1");
        w.write_fixed(self.pow_challenge().as_bytes());
        self.pow.write_canonical(&mut w);
        w.write_u8(self.sig_algo);
        w.into_bytes()
    }

    pub fn signal_id(&self) -> Hash32 {
        let mut w = CanonicalWriter::with_domain(b"geolattice:signal-id:v1");
        w.write_bytes(&self.signing_bytes());
        w.write_fixed(self.sig.as_bytes());
        w.hash_blake3()
    }

    /// Canonical CRDT key: one active signal per `(kind, target_id, author_pk)`.
    pub fn slot_key(&self) -> (u8, Hash32, PubKey) {
        (self.kind as u8, self.target_id, self.author_pk)
    }

    pub fn verify_self(
        &self,
        expected_layer_id: &Hash32,
        signal_pow_q8: u16,
        report_pow_q8: u16,
    ) -> Result<(), &'static str> {
        if &self.layer_id != expected_layer_id {
            return Err("signal layer_id mismatch");
        }
        let required_pow = match self.kind {
            SignalKind::Report => report_pow_q8,
            _ => signal_pow_q8,
        };
        if !verify_pow(&self.pow_challenge(), &self.pow, required_pow) {
            return Err("insufficient signal PoW");
        }
        verify_signature(self.sig_algo, &self.author_pk, &self.signing_bytes(), &self.sig)
            .map_err(|_| "invalid signal signature")
    }
}

/// Fora-inspired Owner Canary with causal freshness anchors.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SignedOwnerCanary {
    pub layer_id: Hash32,
    pub owner_pk: PubKey,
    pub seq: u64,
    pub declared_ts: u64,
    pub cadence_days: u16,
    pub status_flags: u16,
    pub freshness_anchors: [Hash32; 2],
    pub sig_algo: u8,
    pub sig: Sig64,
}

impl SignedOwnerCanary {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut w = CanonicalWriter::with_domain(b"geolattice:owner-canary:v1");
        w.write_fixed(self.layer_id.as_bytes());
        w.write_fixed(self.owner_pk.as_bytes());
        w.write_u64(self.seq);
        w.write_u64(self.declared_ts);
        w.write_u16(self.cadence_days);
        w.write_u16(self.status_flags);
        w.write_fixed(self.freshness_anchors[0].as_bytes());
        w.write_fixed(self.freshness_anchors[1].as_bytes());
        w.write_u8(self.sig_algo);
        w.into_bytes()
    }

    pub fn canary_id(&self) -> Hash32 {
        let mut w = CanonicalWriter::with_domain(b"geolattice:owner-canary-id:v1");
        w.write_bytes(&self.signing_bytes());
        w.write_fixed(self.sig.as_bytes());
        w.hash_blake3()
    }

    pub fn verify_self(&self, expected_layer_id: &Hash32) -> Result<(), &'static str> {
        if &self.layer_id != expected_layer_id {
            return Err("canary layer_id mismatch");
        }
        if self.cadence_days == 0 || self.cadence_days > 365 {
            return Err("canary cadence_days out of 1..=365 bounds");
        }
        verify_signature(self.sig_algo, &self.owner_pk, &self.signing_bytes(), &self.sig)
            .map_err(|_| "invalid canary signature")
    }
}

/// Weighted abandonment/fork-quorum acknowledgement backed by offline-verifiable
/// `PointHeader`s (`4..=16` distinct headers, `>= 2` distinct days, `created_ts <= cutoff`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct WeightedAck {
    pub claim_id: Hash32,
    pub layer_id: Hash32,
    pub observed_canary_seq: u64,
    pub acker_pk: PubKey,
    pub evidence_headers: Vec<PointHeader>,
    pub declared_day: u32,
    pub pow: PowProof,
    pub sig_algo: u8,
    pub sig: Sig64,
}

impl WeightedAck {
    /// Normative contract-level weight: `0` if `n < 4`, else `n - 3` (`1..=13`).
    pub fn base_weight(&self) -> u32 {
        let n = self.evidence_headers.len();
        if n < MIN_ACK_EVIDENCE_HEADERS {
            0
        } else {
            (n.min(MAX_ACK_EVIDENCE_HEADERS) - (MIN_ACK_EVIDENCE_HEADERS - 1)) as u32
        }
    }

    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut w = CanonicalWriter::with_domain(b"geolattice:weighted-ack:v1");
        w.write_fixed(self.claim_id.as_bytes());
        w.write_fixed(self.layer_id.as_bytes());
        w.write_u64(self.observed_canary_seq);
        w.write_fixed(self.acker_pk.as_bytes());
        w.write_u32(self.evidence_headers.len() as u32);
        for h in &self.evidence_headers {
            w.write_fixed(h.header_hash().as_bytes());
        }
        w.write_u32(self.declared_day);
        self.pow.write_canonical(&mut w);
        w.write_u8(self.sig_algo);
        w.into_bytes()
    }

    /// Pure offline validation (zero `related` reads).
    pub fn verify_offline(
        &self,
        expected_layer_id: &Hash32,
        last_canary_ts: u64,
        min_point_pow_q8: u16,
    ) -> Result<u32, &'static str> {
        if &self.layer_id != expected_layer_id {
            return Err("ack layer_id mismatch");
        }
        let n = self.evidence_headers.len();
        if !(MIN_ACK_EVIDENCE_HEADERS..=MAX_ACK_EVIDENCE_HEADERS).contains(&n) {
            return Err("evidence_headers count out of 4..=16 bounds");
        }
        let mut seen_hashes = BTreeSet::new();
        let mut seen_days = BTreeSet::new();
        for h in &self.evidence_headers {
            if h.layer_id != *expected_layer_id || h.author_pk != self.acker_pk {
                return Err("evidence header author/layer mismatch");
            }
            if h.created_ts > last_canary_ts {
                return Err("evidence header created after last_canary_ts");
            }
            h.verify_offline(min_point_pow_q8)?;
            if !seen_hashes.insert(h.header_hash()) {
                return Err("duplicate evidence header in ack");
            }
            seen_days.insert(h.created_ts / 86_400);
        }
        if seen_days.len() < MIN_ACK_DISTINCT_DAYS {
            return Err("evidence headers must span >= 2 distinct days");
        }
        verify_signature(self.sig_algo, &self.acker_pk, &self.signing_bytes(), &self.sig)
            .map_err(|_| "invalid ack signature")?;
        Ok(self.base_weight())
    }
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub enum ModAction {
    Hide = 0,
    Unhide = 1,
    PermanentIllegalMedia = 2,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ModFilterEvent {
    pub layer_id: Hash32,
    pub authority_pk: PubKey,
    pub rev: u64,
    pub declared_ts: u64,
    pub target_point_id: Hash32,
    pub target_media_hash: Option<Hash32>,
    pub action: ModAction,
    pub reason_code: u16,
    pub sig_algo: u8,
    pub sig: Sig64,
}

impl ModFilterEvent {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut w = CanonicalWriter::with_domain(b"geolattice:mod-filter-event:v1");
        w.write_fixed(self.layer_id.as_bytes());
        w.write_fixed(self.authority_pk.as_bytes());
        w.write_u64(self.rev);
        w.write_u64(self.declared_ts);
        w.write_fixed(self.target_point_id.as_bytes());
        w.write_opt_fixed(self.target_media_hash.as_ref().map(|h| h.as_bytes()));
        w.write_u8(self.action as u8);
        w.write_u16(self.reason_code);
        w.write_u8(self.sig_algo);
        w.into_bytes()
    }

    pub fn event_id(&self) -> Hash32 {
        let mut w = CanonicalWriter::with_domain(b"geolattice:mod-filter-event-id:v1");
        w.write_bytes(&self.signing_bytes());
        w.write_fixed(self.sig.as_bytes());
        w.hash_blake3()
    }

    pub fn verify_self(&self, expected_layer_id: &Hash32) -> Result<(), &'static str> {
        if &self.layer_id != expected_layer_id {
            return Err("mod-filter event layer_id mismatch");
        }
        if self.rev == 0 {
            return Err("mod-filter rev must be >= 1");
        }
        if self.action == ModAction::PermanentIllegalMedia && self.target_media_hash.is_none() {
            return Err("PermanentIllegalMedia requires target_media_hash");
        }
        verify_signature(self.sig_algo, &self.authority_pk, &self.signing_bytes(), &self.sig)
            .map_err(|_| "invalid mod-filter event signature")
    }
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub enum AnnounceStatus {
    Active = 0,
    Delisted = 1,
    Superseded = 2,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RankClaim {
    pub pt_bucket: u8,
    pub contrib_bucket: u8,
    pub last_activity_day: u32,
    pub claimed_at_day: u32,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AnnounceEntry {
    pub tier: LdiTier,
    pub cell: H3Cell,
    pub epoch: u32,
    pub layer_id: Hash32,
    pub weight_class: WeightClass,
    pub vocab_root: Hash32,
    pub seq: u64,
    pub status: AnnounceStatus,
    pub superseded_by: Option<Hash32>,
    pub claim: Option<RankClaim>,
    pub signer_pk: PubKey,
    pub sig_algo: u8,
    pub sig: Sig64,
}

impl AnnounceEntry {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut w = CanonicalWriter::with_domain(b"geolattice:ldi-announce:v1");
        w.write_u8(self.tier as u8);
        w.write_u64(self.cell);
        w.write_u32(self.epoch);
        w.write_fixed(self.layer_id.as_bytes());
        w.write_u8(self.weight_class as u8);
        w.write_fixed(self.vocab_root.as_bytes());
        w.write_u64(self.seq);
        w.write_u8(self.status as u8);
        w.write_opt_fixed(self.superseded_by.as_ref().map(|h| h.as_bytes()));
        match &self.claim {
            None => w.write_u8(0),
            Some(c) => {
                w.write_u8(1);
                w.write_u8(c.pt_bucket);
                w.write_u8(c.contrib_bucket);
                w.write_u32(c.last_activity_day);
                w.write_u32(c.claimed_at_day);
            }
        }
        w.write_fixed(self.signer_pk.as_bytes());
        w.write_u8(self.sig_algo);
        w.into_bytes()
    }

    pub fn entry_id(&self) -> Hash32 {
        let mut w = CanonicalWriter::with_domain(b"geolattice:ldi-announce-id:v1");
        w.write_bytes(&self.signing_bytes());
        w.write_fixed(self.sig.as_bytes());
        w.hash_blake3()
    }

    pub fn verify_signature_self(
        &self,
        expected_tier: LdiTier,
        expected_cell: H3Cell,
        expected_epoch: u32,
    ) -> Result<(), &'static str> {
        if self.tier != expected_tier || self.cell != expected_cell || self.epoch != expected_epoch
        {
            return Err("announce tier/cell/epoch mismatch");
        }
        match self.status {
            AnnounceStatus::Superseded => {
                let target = self
                    .superseded_by
                    .ok_or("Superseded entry requires superseded_by")?;
                if target == self.layer_id {
                    return Err("layer cannot supersede itself");
                }
            }
            AnnounceStatus::Active | AnnounceStatus::Delisted => {
                if self.superseded_by.is_some() {
                    return Err("non-Superseded entry must not set superseded_by");
                }
            }
        }
        verify_signature(
            self.sig_algo,
            &self.signer_pk,
            &self.signing_bytes(),
            &self.sig,
        )
        .map_err(|_| "invalid announce signature")
    }
}

/// Deterministic shard assignment for `Global` LDI hotspot sharding:
/// `BLAKE3(layer_id)[0] % shard_count`.
pub fn ldi_layer_shard(layer_id: &Hash32, shard_count: u8) -> u8 {
    if shard_count <= 1 {
        return 0;
    }
    let h = blake3::hash(layer_id.as_bytes());
    h.as_bytes()[0] % shard_count
}

/// Offline-verifiable fork migration quorum snapshot (used both for dual-authority
/// `Superseded` in `LdiAnnounceContract` and for `Q_notice` fallback in `JoinContract`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ForkQuorumSnapshot {
    pub parent_layer_id: Hash32,
    pub fork_layer_id: Hash32,
    pub last_canary_seq: u64,
    pub last_canary_ts: u64,
    pub min_point_pow_q8: u16,
    pub acks: BTreeMap<PubKey, WeightedAck>,
}

impl ForkQuorumSnapshot {
    pub fn claim_id(&self) -> Hash32 {
        let mut w = CanonicalWriter::with_domain(b"geolattice:fork-quorum:v1");
        w.write_fixed(self.parent_layer_id.as_bytes());
        w.write_fixed(self.fork_layer_id.as_bytes());
        w.write_u64(self.last_canary_seq);
        w.write_u64(self.last_canary_ts);
        w.write_u16(self.min_point_pow_q8);
        w.hash_blake3()
    }

    /// Pure offline verification (zero `related` reads). Returns total normative base weight.
    pub fn verify_offline(&self, min_quorum_weight: u32) -> Result<u32, &'static str> {
        if self.parent_layer_id == self.fork_layer_id {
            return Err("fork_layer_id must differ from parent_layer_id");
        }
        if self.acks.is_empty() || self.acks.len() > MAX_FORK_QUORUM_ACKS {
            return Err("fork quorum acks count out of 1..=64 bounds");
        }
        let cid = self.claim_id();
        let mut total_weight = 0u32;
        for (pk, ack) in &self.acks {
            if &ack.acker_pk != pk
                || ack.claim_id != cid
                || ack.observed_canary_seq != self.last_canary_seq
            {
                return Err("fork quorum ack binding mismatch");
            }
            let w = ack.verify_offline(
                &self.parent_layer_id,
                self.last_canary_ts,
                self.min_point_pow_q8,
            )?;
            total_weight = total_weight.saturating_add(w);
        }
        if total_weight < min_quorum_weight {
            return Err("fork quorum below normative minimum");
        }
        Ok(total_weight)
    }
}

/// Cryptographic authority backing an `AnnounceRecord` inside `LdiAnnounceContract`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum AnnounceAuthority {
    /// Signed directly by `genesis.creator_pk`.
    Creator,
    /// Signed by an offline-verified succession owner (`depth == 1`, `prev_owner_pk == creator_pk`).
    Successor(SuccessionSnapshot),
    /// Dual-authority `Superseded` backed by `ForkQuorumSnapshot` (never valid for Active/Delisted).
    ForkQuorum(ForkQuorumSnapshot),
}

impl AnnounceAuthority {
    /// Owner authority (`Creator`/`Successor`) outranks `ForkQuorum` on equal `seq` (owner veto).
    pub fn precedence_rank(&self) -> u8 {
        match self {
            Self::Creator | Self::Successor(_) => 1,
            Self::ForkQuorum(_) => 0,
        }
    }
}

/// Complete self-verifying record stored per `layer_id` in `LdiAnnounceState`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AnnounceRecord {
    pub entry: AnnounceEntry,
    pub genesis: LayerGenesis,
    pub authority: AnnounceAuthority,
    /// Low-friction anti-spam PoW bound to `(entry_id, seq)` (`min_update_pow_q8`).
    pub update_pow: PowProof,
}

impl AnnounceRecord {
    pub fn update_pow_challenge(&self) -> Hash32 {
        let mut w = CanonicalWriter::with_domain(b"geolattice:ldi-announce-update-pow:v1");
        w.write_fixed(self.entry.entry_id().as_bytes());
        w.write_u64(self.entry.seq);
        w.hash_blake3()
    }

    pub fn verify_self(
        &self,
        expected_tier: LdiTier,
        expected_cell: H3Cell,
        expected_epoch: u32,
        shard_id: u8,
        shard_count: u8,
        min_announce_pow_q8: u16,
        min_update_pow_q8: u16,
        q_succession_min: u32,
        q_fork_min: u32,
    ) -> Result<(), &'static str> {
        self.entry
            .verify_signature_self(expected_tier, expected_cell, expected_epoch)?;
        if self.genesis.layer_id() != self.entry.layer_id {
            return Err("announce genesis layer_id mismatch");
        }
        if self.genesis.ldi_tier != expected_tier {
            return Err("announce genesis tier mismatch");
        }
        if self.genesis.weight_class != self.entry.weight_class
            || self.genesis.vocab_id != self.entry.vocab_root
        {
            return Err("announce genesis weight_class/vocab_root mismatch");
        }
        if self.genesis.zone_cells.len() > MAX_ANNOUNCE_ZONE_CELLS {
            return Err("announce genesis exceeds 16 zone_cells");
        }
        if expected_tier != LdiTier::Global && !self.genesis.zone_cells.contains(&expected_cell) {
            return Err("announce cell not in genesis zone_cells");
        }
        if expected_tier == LdiTier::Global && expected_cell != 0 {
            return Err("Global tier requires cell == 0");
        }
        if ldi_layer_shard(&self.entry.layer_id, shard_count) != shard_id {
            return Err("layer_id does not belong to this LDI shard");
        }
        // Static tier floor + area curve verified offline against genesis creation PoW.
        self.genesis.verify_self(min_announce_pow_q8)?;
        if !verify_pow(
            &self.update_pow_challenge(),
            &self.update_pow,
            min_update_pow_q8,
        ) {
            return Err("insufficient announce update PoW");
        }

        match &self.authority {
            AnnounceAuthority::Creator => {
                if self.entry.signer_pk != self.genesis.creator_pk {
                    return Err("Creator authority requires signer_pk == genesis.creator_pk");
                }
            }
            AnnounceAuthority::Successor(snap) => {
                if snap.layer_id != self.entry.layer_id
                    || snap.depth != 1
                    || snap.prev_owner_pk != self.genesis.creator_pk
                    || snap.new_owner_pk != self.entry.signer_pk
                {
                    return Err("Successor snapshot binding mismatch");
                }
                if snap.acks.is_empty() || snap.acks.len() > MAX_FORK_QUORUM_ACKS {
                    return Err("Successor acks count out of bounds");
                }
                let cid = snap.claim_id();
                let mut total_w = 0u32;
                for (pk, ack) in &snap.acks {
                    if &ack.acker_pk != pk
                        || ack.claim_id != cid
                        || ack.observed_canary_seq != snap.last_canary_seq
                    {
                        return Err("Successor ack binding mismatch");
                    }
                    let w = ack.verify_offline(
                        &self.entry.layer_id,
                        snap.last_canary_ts,
                        self.genesis.point_pow_floor_q8,
                    )?;
                    total_w = total_w.saturating_add(w);
                }
                if total_w < q_succession_min {
                    return Err("Successor quorum below Q_succession_min");
                }
            }
            AnnounceAuthority::ForkQuorum(fq) => {
                if self.entry.status != AnnounceStatus::Superseded {
                    return Err("ForkQuorum authority is only valid for Superseded status");
                }
                if self.entry.superseded_by != Some(fq.fork_layer_id)
                    || fq.parent_layer_id != self.entry.layer_id
                {
                    return Err("ForkQuorum target/parent mismatch");
                }
                if fq.min_point_pow_q8 < self.genesis.point_pow_floor_q8 {
                    return Err("ForkQuorum min_point_pow_q8 below genesis floor");
                }
                if !fq.acks.contains_key(&self.entry.signer_pk) {
                    return Err("ForkQuorum announce must be signed by a quorum acker");
                }
                fq.verify_offline(q_fork_min)?;
            }
        }
        Ok(())
    }
}

/// Separate per-challenger counter-claim in `AnnounceIndexState` (never stored
/// as an unsigned `challenged` boolean inside `AnnounceEntry`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CounterClaim {
    pub layer_id: Hash32,
    pub target_seq: u64,
    pub challenger_pk: PubKey,
    pub observed_pt_bucket: u8,
    pub observed_contrib_bucket: u8,
    pub observed_last_activity_day: u32,
    pub observed_at_day: u32,
    pub evidence_epoch: u32,
    pub pow: PowProof,
    pub sig_algo: u8,
    pub sig: Sig64,
}

impl CounterClaim {
    pub fn pow_challenge(&self) -> Hash32 {
        let mut w = CanonicalWriter::with_domain(b"geolattice:counter-claim-pow:v1");
        w.write_fixed(self.layer_id.as_bytes());
        w.write_u64(self.target_seq);
        w.write_fixed(self.challenger_pk.as_bytes());
        w.write_u8(self.observed_pt_bucket);
        w.write_u8(self.observed_contrib_bucket);
        w.write_u32(self.observed_last_activity_day);
        w.write_u32(self.observed_at_day);
        w.write_u32(self.evidence_epoch);
        w.hash_blake3()
    }

    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut w = CanonicalWriter::with_domain(b"geolattice:counter-claim:v1");
        w.write_fixed(self.pow_challenge().as_bytes());
        self.pow.write_canonical(&mut w);
        w.write_u8(self.sig_algo);
        w.into_bytes()
    }

    pub fn claim_id(&self) -> Hash32 {
        let mut w = CanonicalWriter::with_domain(b"geolattice:counter-claim-id:v1");
        w.write_bytes(&self.signing_bytes());
        w.write_fixed(self.sig.as_bytes());
        w.hash_blake3()
    }

    pub fn verify_self(&self, min_pow_q8: u16) -> Result<(), &'static str> {
        if !verify_pow(&self.pow_challenge(), &self.pow, min_pow_q8) {
            return Err("insufficient counter-claim PoW");
        }
        verify_signature(
            self.sig_algo,
            &self.challenger_pk,
            &self.signing_bytes(),
            &self.sig,
        )
        .map_err(|_| "invalid counter-claim signature")
    }
}

/// Resolution-3 spatial refinement entry stored in `LdiRefineContract` (Refine-gating).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RefineEntry {
    pub cell_r3: H3Cell,
    pub epoch: u32,
    pub layer_id: Hash32,
    pub coarse_tier: LdiTier,
    pub coarse_cell: H3Cell,
    pub seq: u64,
    pub status: AnnounceStatus,
    pub r3_point_bucket: u8,
    pub updated_day: u32,
    pub signer_pk: PubKey,
    pub genesis: LayerGenesis,
    pub pow: PowProof,
    pub sig_algo: u8,
    pub sig: Sig64,
}

impl RefineEntry {
    pub fn pow_challenge(&self) -> Hash32 {
        let mut w = CanonicalWriter::with_domain(b"geolattice:ldi-refine-pow:v1");
        w.write_u64(self.cell_r3);
        w.write_u32(self.epoch);
        w.write_fixed(self.layer_id.as_bytes());
        w.write_u8(self.coarse_tier as u8);
        w.write_u64(self.coarse_cell);
        w.write_u64(self.seq);
        w.write_u8(self.status as u8);
        w.write_u8(self.r3_point_bucket);
        w.write_u32(self.updated_day);
        w.write_fixed(self.signer_pk.as_bytes());
        w.hash_blake3()
    }

    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut w = CanonicalWriter::with_domain(b"geolattice:ldi-refine:v1");
        w.write_fixed(self.pow_challenge().as_bytes());
        self.pow.write_canonical(&mut w);
        w.write_u8(self.sig_algo);
        w.into_bytes()
    }

    pub fn entry_id(&self) -> Hash32 {
        let mut w = CanonicalWriter::with_domain(b"geolattice:ldi-refine-id:v1");
        w.write_bytes(&self.signing_bytes());
        w.write_fixed(self.sig.as_bytes());
        w.hash_blake3()
    }

    pub fn verify_self(
        &self,
        expected_cell_r3: H3Cell,
        expected_epoch: u32,
        min_pow_q8: u16,
        min_genesis_pow_q8: u16,
    ) -> Result<(), &'static str> {
        if self.cell_r3 != expected_cell_r3 || self.epoch != expected_epoch {
            return Err("refine cell_r3/epoch mismatch");
        }
        if self.status == AnnounceStatus::Superseded {
            return Err("refine entry only uses Active or Delisted");
        }
        if self.genesis.layer_id() != self.layer_id {
            return Err("refine genesis layer_id mismatch");
        }
        if self.signer_pk != self.genesis.creator_pk {
            return Err("refine signer must match genesis.creator_pk");
        }
        if self.genesis.ldi_tier != self.coarse_tier {
            return Err("refine coarse_tier mismatch");
        }
        if self.coarse_tier != LdiTier::Global && !self.genesis.zone_cells.contains(&self.coarse_cell)
        {
            return Err("refine coarse_cell not in genesis zone_cells");
        }
        self.genesis.verify_self(min_genesis_pow_q8)?;
        if !verify_pow(&self.pow_challenge(), &self.pow, min_pow_q8) {
            return Err("insufficient refine PoW");
        }
        verify_signature(
            self.sig_algo,
            &self.signer_pk,
            &self.signing_bytes(),
            &self.sig,
        )
        .map_err(|_| "invalid refine signature")
    }
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub enum JoinMode {
    Curated = 0,
    OpenWithPow = 1,
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub enum JoinMemberStatus {
    Active = 0,
    Removed = 1,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct JoinMemberEntry {
    pub join_id: Hash32,
    pub layer_id: Hash32,
    pub seq: u64,
    pub status: JoinMemberStatus,
    pub role_code: u8,
    pub declared_day: u32,
    pub signer_pk: PubKey,
    /// Required in `OpenWithPow` mode when submitted by a non-curator (proves layer ownership).
    pub layer_genesis: Option<LayerGenesis>,
    pub pow: PowProof,
    pub sig_algo: u8,
    pub sig: Sig64,
}

impl JoinMemberEntry {
    pub fn pow_challenge(&self) -> Hash32 {
        let mut w = CanonicalWriter::with_domain(b"geolattice:join-member-pow:v1");
        w.write_fixed(self.join_id.as_bytes());
        w.write_fixed(self.layer_id.as_bytes());
        w.write_u64(self.seq);
        w.write_u8(self.status as u8);
        w.write_u8(self.role_code);
        w.write_u32(self.declared_day);
        w.write_fixed(self.signer_pk.as_bytes());
        w.hash_blake3()
    }

    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut w = CanonicalWriter::with_domain(b"geolattice:join-member:v1");
        w.write_fixed(self.pow_challenge().as_bytes());
        self.pow.write_canonical(&mut w);
        w.write_u8(self.sig_algo);
        w.into_bytes()
    }

    pub fn entry_id(&self) -> Hash32 {
        let mut w = CanonicalWriter::with_domain(b"geolattice:join-member-id:v1");
        w.write_bytes(&self.signing_bytes());
        w.write_fixed(self.sig.as_bytes());
        w.hash_blake3()
    }

    pub fn verify_self(
        &self,
        expected_join_id: &Hash32,
        curator_pk: &PubKey,
        mode: JoinMode,
        min_proposal_pow_q8: u16,
        min_genesis_pow_q8: u16,
    ) -> Result<(), &'static str> {
        if &self.join_id != expected_join_id {
            return Err("join member join_id mismatch");
        }
        let is_curator = &self.signer_pk == curator_pk;
        match mode {
            JoinMode::Curated => {
                if !is_curator {
                    return Err("Curated join accepts only curator_pk");
                }
            }
            JoinMode::OpenWithPow => {
                if !is_curator {
                    let g = self
                        .layer_genesis
                        .as_ref()
                        .ok_or("OpenWithPow non-curator entry requires layer_genesis")?;
                    if g.layer_id() != self.layer_id || g.creator_pk != self.signer_pk {
                        return Err("OpenWithPow signer must own layer_genesis");
                    }
                    g.verify_self(min_genesis_pow_q8)?;
                    if !verify_pow(&self.pow_challenge(), &self.pow, min_proposal_pow_q8) {
                        return Err("insufficient join proposal PoW");
                    }
                }
            }
        }
        verify_signature(
            self.sig_algo,
            &self.signer_pk,
            &self.signing_bytes(),
            &self.sig,
        )
        .map_err(|_| "invalid join member signature")
    }
}

/// Signed notice advertising a Hard Fork (`parent_layer_id -> fork_layer_id`) inside a `JoinContract`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ForkNoticeRecord {
    pub join_id: Hash32,
    pub parent_layer_id: Hash32,
    pub fork_layer_id: Hash32,
    pub fork_genesis: LayerGenesis,
    pub fork_genesis_ts: u64,
    /// Optional `Q_notice` fallback quorum (used when active_shards > 32 or empty dag_parents > 30%).
    pub quorum_fallback: Option<ForkQuorumSnapshot>,
    pub declared_day: u32,
    pub signer_pk: PubKey,
    pub pow: PowProof,
    pub sig_algo: u8,
    pub sig: Sig64,
}

impl ForkNoticeRecord {
    pub fn pow_challenge(&self) -> Hash32 {
        let mut w = CanonicalWriter::with_domain(b"geolattice:fork-notice-pow:v1");
        w.write_fixed(self.join_id.as_bytes());
        w.write_fixed(self.parent_layer_id.as_bytes());
        w.write_fixed(self.fork_layer_id.as_bytes());
        w.write_u64(self.fork_genesis_ts);
        w.write_opt_fixed(
            self.quorum_fallback
                .as_ref()
                .map(|q| q.claim_id().0)
                .as_ref(),
        );
        w.write_u32(self.declared_day);
        w.write_fixed(self.signer_pk.as_bytes());
        w.hash_blake3()
    }

    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut w = CanonicalWriter::with_domain(b"geolattice:fork-notice:v1");
        w.write_fixed(self.pow_challenge().as_bytes());
        self.pow.write_canonical(&mut w);
        w.write_u8(self.sig_algo);
        w.into_bytes()
    }

    pub fn notice_id(&self) -> Hash32 {
        let mut w = CanonicalWriter::with_domain(b"geolattice:fork-notice-id:v1");
        w.write_bytes(&self.signing_bytes());
        w.write_fixed(self.sig.as_bytes());
        w.hash_blake3()
    }

    pub fn verify_self(
        &self,
        expected_join_id: &Hash32,
        min_proposal_pow_q8: u16,
        min_fork_creation_pow_q8: u16,
        q_notice_min: u32,
    ) -> Result<(), &'static str> {
        if &self.join_id != expected_join_id {
            return Err("fork notice join_id mismatch");
        }
        if self.parent_layer_id == self.fork_layer_id {
            return Err("fork notice parent == fork");
        }
        if self.fork_genesis.layer_id() != self.fork_layer_id
            || self.fork_genesis.parent_layer_id != Some(self.parent_layer_id)
        {
            return Err("fork_genesis does not declare parent_layer_id -> fork_layer_id");
        }
        if self.fork_genesis.parent_snapshot_tips.len() > MAX_FORK_SNAPSHOT_TIPS {
            return Err("fork_genesis parent_snapshot_tips exceeds 32");
        }
        if self.signer_pk != self.fork_genesis.creator_pk {
            return Err("fork notice signer must equal fork_genesis.creator_pk");
        }
        self.fork_genesis.verify_self(min_fork_creation_pow_q8)?;
        if let Some(q) = &self.quorum_fallback {
            if q.parent_layer_id != self.parent_layer_id || q.fork_layer_id != self.fork_layer_id {
                return Err("fork notice quorum_fallback layer mismatch");
            }
            q.verify_offline(q_notice_min)?;
        }
        if !verify_pow(&self.pow_challenge(), &self.pow, min_proposal_pow_q8) {
            return Err("insufficient fork notice PoW");
        }
        verify_signature(
            self.sig_algo,
            &self.signer_pk,
            &self.signing_bytes(),
            &self.sig,
        )
        .map_err(|_| "invalid fork notice signature")
    }
}

/// Spatial split descriptor supporting both H3 hexagons (7 children) and
/// pentagons (6 children).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SplitParams {
    pub parent_cell: H3Cell,
    pub children: Vec<H3Cell>,
    pub split_epoch: u32,
    pub split_ts: u64,
}

impl SplitParams {
    pub fn is_valid_child_count(&self) -> bool {
        matches!(self.children.len(), 6 | 7)
    }
}

pub fn verify_crypto_error_check(e: CryptoError) -> &'static str {
    match e {
        CryptoError::UnsupportedSigAlgo(_) => "unsupported sig_algo",
        CryptoError::InvalidPublicKey => "invalid public key",
        CryptoError::InvalidSignature => "invalid signature",
    }
}

/// Public permissionless registration of an active `(cell, epoch)` SpatialBucket shard
/// inside `ShardManifestContract` v0.3.0 so any third-party reader with `layer_id` can
/// discover all geographic buckets created by any author without private workspace state.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ActiveShardEntry {
    pub layer_id: Hash32,
    pub cell: H3Cell,
    pub epoch: u32,
    pub floor_q8: u16,
    pub declarer_pk: PubKey,
    /// Owner public key snapshot used in this shard's `SpatialBucketParams` / `TileIndexParams`
    /// so pre-succession and post-succession shards both remain permanently derivable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_pk: Option<PubKey>,
    pub pow: PowProof,
    pub sig_algo: u8,
    pub sig: Sig64,
}

impl ActiveShardEntry {
    pub fn pow_challenge(&self) -> Hash32 {
        let mut w = CanonicalWriter::with_domain(b"geolattice:active-shard-pow:v1");
        w.write_fixed(self.layer_id.as_bytes());
        w.write_u64(self.cell);
        w.write_u32(self.epoch);
        w.write_u16(self.floor_q8);
        w.write_fixed(self.declarer_pk.as_bytes());
        if let Some(ref owner) = self.owner_pk {
            w.write_fixed(owner.as_bytes());
        }
        w.hash_blake3()
    }

    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut w = CanonicalWriter::with_domain(b"geolattice:active-shard:v1");
        w.write_fixed(self.pow_challenge().as_bytes());
        self.pow.write_canonical(&mut w);
        w.write_u8(self.sig_algo);
        w.into_bytes()
    }

    pub fn entry_id(&self) -> Hash32 {
        let mut w = CanonicalWriter::with_domain(b"geolattice:active-shard-id:v1");
        w.write_bytes(&self.signing_bytes());
        w.write_fixed(self.sig.as_bytes());
        w.hash_blake3()
    }

    pub fn verify_self(
        &self,
        expected_layer_id: &Hash32,
        min_pow_q8: u16,
    ) -> Result<(), &'static str> {
        if &self.layer_id != expected_layer_id {
            return Err("active shard layer_id mismatch");
        }
        if !verify_pow(&self.pow_challenge(), &self.pow, min_pow_q8) {
            return Err("insufficient active shard PoW");
        }
        verify_signature(
            self.sig_algo,
            &self.declarer_pk,
            &self.signing_bytes(),
            &self.sig,
        )
        .map_err(|_| "invalid active shard signature")
    }
}
