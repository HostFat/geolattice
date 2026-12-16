//! Zero-Creator-Power Governance & Discovery primitives (inspired by Fora Forums & Imageboards).
//!
//! Replaces global platform-creator moderation authority with five permissionless,
//! pure-CRDT mechanisms:
//! 1. **Per-Layer `SafetyModDelegation` + Physical `MediaRetirement`** (`media-chunk` v0.2):
//!    Layer owners delegate Safety Mods (`1-of-N` or `k-of-N`) who can physically erase
//!    illegal media bytes from Freenet chunks, even if appointed *after* upload.
//! 2. **Presidio Epochs & Raid Mode** (`layer` v0.2):
//!    Automatic media visual quarantine (`quarantine_after_media`), hard upload freeze
//!    (`freeze_after_media`), owner/SafetyMod `PresidioEpochAdvance`, and anti-raid
//!    `RaidPowEpoch` with grandfathered post prefixes.
//! 3. **Community Soft Moderation Overlays** (`mod-filter` v0.2):
//!    User-subscribable overlays (solo or co-mod team) supporting partial text redaction
//!    (`RedactionRule`) and context notes (`ModNote`) with zero privileged creator key.
//! 4. **LDI Multi-Bucket Discovery (`Active` / `Evergreen` / `New`) + `VitalityPing`** (`ldi-announce` v0.2):
//!    Completed static layers remain discoverable forever via lightweight PoW
//!    `LayerVote`, `PointStillValid`, and opt-in `FavoritePing` records (rotating
//!    unlinkable `author_tag`, zero decay penalty for old edit timestamps).
//! 5. **72-Hour Epoch `PowSignal` (`Deboost` / `Defend`)** (`pow-signal` v0.1):
//!    Ownerless community anti-spam / contested-layer signaling with zero wall-clock
//!    dependency inside `validate_state`.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::canonical::{CanonicalWriter, Hash32, PubKey, Sig64};
use crate::crypto::{blake3_hash, sign_ed25519, verify_signature, SIG_ALGO_ED25519};
use crate::pow::{pow_digest, verify_pow, PowProof, POW_ALGO_BLAKE3};

fn check_sig(sig_algo: u8, pk: &PubKey, msg: &[u8], sig: &Sig64) -> Result<(), &'static str> {
    verify_signature(sig_algo, pk, msg, sig).map_err(|_| "invalid signature")
}

fn writer_with_anchor<const N: usize>(domain: &[u8], anchor: &[u8; N]) -> CanonicalWriter {
    let mut w = CanonicalWriter::with_domain(domain);
    w.write_fixed(anchor);
    w
}

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

pub const MAX_SAFETY_MOD_QUORUM: u8 = 5;
pub const MAX_RETIRE_REASON_BYTES: usize = 200;
pub const MAX_GRANDFATHERED_PREFIXES: usize = 1024;
pub const MAX_REDACTION_SPANS: usize = 16;
pub const MAX_REDACTION_PHRASES: usize = 16;
pub const MAX_REDACTION_PHRASE_BYTES: usize = 160;
pub const MAX_MOD_NOTE_BYTES: usize = 400;
pub const MAX_OVERLAY_COMODS: usize = 15;

/// Fixed 72-hour UTC epoch duration in seconds (used by clients to derive `epoch_72h`).
pub const EPOCH_72H_SECS: u64 = 72 * 3600;

/// Minimum BLAKE3 PoW leading zero bits for a `PowSignalBallot` (~262k hashes, ~1s mobile).
pub const MIN_SIGNAL_POW_BITS: u8 = 18;
/// Maximum effective leading zero bits credited to a single `PowSignalBallot`.
pub const MAX_SIGNAL_EFFECTIVE_BITS: u8 = 30;
/// Minimum work units (6 = three 19-bit clicks) required to mark a target `Contested`.
pub const BASE_CONTEST_FLOOR_UNITS: u64 = 6;

/// Minimum `target_q8` for a `FavoritePing` (16 bits = 4096 q8, ~0.2s mobile).
pub const MIN_FAVORITE_PING_POW_Q8: u16 = 16 * 256;
/// Minimum `target_q8` for a `LayerVote` or `PointStillValid` confirmation (17 bits = 4352 q8).
pub const MIN_VITALITY_VOTE_POW_Q8: u16 = 17 * 256;

const DOMAIN_SAFETY_MOD_DELEGATION: &[u8] = b"geolattice:safety-mod-delegation:v1";
const DOMAIN_SAFETY_MOD_REVOKE: &[u8] = b"geolattice:safety-mod-revoke:v1";
const DOMAIN_PRESIDIO_POLICY: &[u8] = b"geolattice:presidio-policy:v1";
const DOMAIN_PRESIDIO_ADVANCE: &[u8] = b"geolattice:presidio-advance:v1";
const DOMAIN_RAID_POW_EPOCH: &[u8] = b"geolattice:raid-pow-epoch:v1";
const DOMAIN_MEDIA_RETIRE: &[u8] = b"geolattice:media-retire:v1";
const DOMAIN_OVERLAY_COMOD: &[u8] = b"geolattice:overlay-comod:v1";
const DOMAIN_OVERLAY_ACTION: &[u8] = b"geolattice:overlay-action:v1";
const DOMAIN_VITALITY_PING: &[u8] = b"geolattice:vitality-ping:v1";
const DOMAIN_POW_SIGNAL: &[u8] = b"geolattice:pow-signal:v1";

// ---------------------------------------------------------------------------
// 1. Per-Layer Safety Mods & Physical Media Retirement
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SafetyModDelegation {
    pub layer_id: Hash32,
    pub owner_pk: PubKey,
    pub mod_pk: PubKey,
    pub delegated_seq: u64,
    pub sig_algo: u8,
    pub sig: Sig64,
}

impl SafetyModDelegation {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut w = writer_with_anchor(DOMAIN_SAFETY_MOD_DELEGATION, self.layer_id.as_bytes());
        w.write_fixed(self.owner_pk.as_bytes());
        w.write_fixed(self.mod_pk.as_bytes());
        w.write_u64(self.delegated_seq);
        w.write_u8(self.sig_algo);
        w.into_bytes()
    }

    pub fn delegation_id(&self) -> Hash32 {
        let mut bytes = self.signing_bytes();
        bytes.extend_from_slice(self.sig.as_bytes());
        blake3_hash(&bytes)
    }

    pub fn sign(
        layer_id: Hash32,
        owner_pk: PubKey,
        mod_pk: PubKey,
        delegated_seq: u64,
        owner_seed: &[u8; 32],
    ) -> Self {
        let mut d = Self {
            layer_id,
            owner_pk,
            mod_pk,
            delegated_seq,
            sig_algo: SIG_ALGO_ED25519,
            sig: Sig64([0u8; 64]),
        };
        d.sig = sign_ed25519(owner_seed, &d.signing_bytes()).1;
        d
    }

    pub fn verify_self(&self, expected_layer_id: &Hash32) -> Result<(), &'static str> {
        if &self.layer_id != expected_layer_id {
            return Err("safety mod layer_id mismatch");
        }
        check_sig(self.sig_algo, &self.owner_pk, &self.signing_bytes(), &self.sig)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SafetyModRevocation {
    pub layer_id: Hash32,
    pub target_delegation_id: Hash32,
    pub owner_pk: PubKey,
    pub sig_algo: u8,
    pub sig: Sig64,
}

impl SafetyModRevocation {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut w = writer_with_anchor(DOMAIN_SAFETY_MOD_REVOKE, self.layer_id.as_bytes());
        w.write_fixed(self.target_delegation_id.as_bytes());
        w.write_fixed(self.owner_pk.as_bytes());
        w.write_u8(self.sig_algo);
        w.into_bytes()
    }

    pub fn revocation_id(&self) -> Hash32 {
        let mut bytes = self.signing_bytes();
        bytes.extend_from_slice(self.sig.as_bytes());
        blake3_hash(&bytes)
    }

    pub fn sign(
        layer_id: Hash32,
        target_delegation_id: Hash32,
        owner_pk: PubKey,
        owner_seed: &[u8; 32],
    ) -> Self {
        let mut r = Self {
            layer_id,
            target_delegation_id,
            owner_pk,
            sig_algo: SIG_ALGO_ED25519,
            sig: Sig64([0u8; 64]),
        };
        r.sig = sign_ed25519(owner_seed, &r.signing_bytes()).1;
        r
    }

    pub fn verify_self(&self, expected_layer_id: &Hash32) -> Result<(), &'static str> {
        if &self.layer_id != expected_layer_id {
            return Err("safety mod revoke layer_id mismatch");
        }
        check_sig(self.sig_algo, &self.owner_pk, &self.signing_bytes(), &self.sig)
    }
}

/// Signed physical retirement tombstone for a `MediaChunk`.
/// Verified offline against `(layer_id, layer_owner_pk, min_quorum)`:
/// valid if signed by `layer_owner_pk` directly OR by `>= min_quorum` distinct
/// Safety Mods carrying valid `SafetyModDelegation` certificates from `layer_owner_pk`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MediaRetirement {
    pub layer_id: Hash32,
    pub chunk_hash: Hash32,
    pub reason: String,
    pub sig_algo: u8,
    pub signatures: BTreeMap<PubKey, Sig64>,
    pub delegations: Vec<SafetyModDelegation>,
}

impl MediaRetirement {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut w = writer_with_anchor(DOMAIN_MEDIA_RETIRE, self.layer_id.as_bytes());
        w.write_fixed(self.chunk_hash.as_bytes());
        w.write_str(&self.reason);
        w.write_u8(self.sig_algo);
        w.into_bytes()
    }

    pub fn retirement_id(&self) -> Hash32 {
        let mut bytes = self.signing_bytes();
        for (pk, sig) in &self.signatures {
            bytes.extend_from_slice(pk.as_bytes());
            bytes.extend_from_slice(sig.as_bytes());
        }
        blake3_hash(&bytes)
    }

    pub fn sign_as_owner(
        layer_id: Hash32,
        chunk_hash: Hash32,
        reason: String,
        owner_pk: PubKey,
        owner_seed: &[u8; 32],
    ) -> Self {
        let mut r = Self {
            layer_id,
            chunk_hash,
            reason,
            sig_algo: SIG_ALGO_ED25519,
            signatures: BTreeMap::new(),
            delegations: Vec::new(),
        };
        let sig = sign_ed25519(owner_seed, &r.signing_bytes()).1;
        r.signatures.insert(owner_pk, sig);
        r
    }

    pub fn sign_as_safety_mods(
        layer_id: Hash32,
        chunk_hash: Hash32,
        reason: String,
        delegations: Vec<SafetyModDelegation>,
        mod_signers: &[(PubKey, [u8; 32])],
    ) -> Self {
        let mut r = Self {
            layer_id,
            chunk_hash,
            reason,
            sig_algo: SIG_ALGO_ED25519,
            signatures: BTreeMap::new(),
            delegations,
        };
        let msg = r.signing_bytes();
        for (pk, seed) in mod_signers {
            r.signatures.insert(*pk, sign_ed25519(seed, &msg).1);
        }
        r
    }

    pub fn verify_offline(
        &self,
        expected_layer_id: &Hash32,
        expected_chunk_hash: &Hash32,
        layer_owner_pk: &PubKey,
        min_quorum: u8,
    ) -> Result<(), &'static str> {
        if &self.layer_id != expected_layer_id || &self.chunk_hash != expected_chunk_hash {
            return Err("retirement target mismatch");
        }
        if self.reason.len() > MAX_RETIRE_REASON_BYTES {
            return Err("retirement reason too long");
        }
        if self.signatures.is_empty() || self.delegations.len() > 16 {
            return Err("invalid retirement signatures/delegations");
        }
        let msg = self.signing_bytes();
        let mut valid_mods = BTreeSet::new();
        for del in &self.delegations {
            if &del.owner_pk != layer_owner_pk {
                return Err("delegation owner mismatch");
            }
            del.verify_self(expected_layer_id)?;
            valid_mods.insert(del.mod_pk);
        }

        let mut owner_signed = false;
        let mut mod_sig_count = 0usize;
        for (pk, sig) in &self.signatures {
            check_sig(self.sig_algo, pk, &msg, sig)?;
            if pk == layer_owner_pk {
                owner_signed = true;
            } else if valid_mods.contains(pk) {
                mod_sig_count += 1;
            } else {
                return Err("unauthorized retirement signer");
            }
        }

        let needed = (min_quorum.clamp(1, MAX_SAFETY_MOD_QUORUM)) as usize;
        if owner_signed || mod_sig_count >= needed {
            Ok(())
        } else {
            Err("insufficient safety mod retirement quorum")
        }
    }
}

// ---------------------------------------------------------------------------
// 2. Presidio Epochs & Raid Mode (Imageboard-inspired layer self-protection)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PresidioPolicy {
    pub layer_id: Hash32,
    pub seq: u64,
    /// Media uploads in the current epoch above this count enter visual quarantine.
    pub quarantine_after_media: u16,
    /// Hard cap: once `media_in_epoch >= freeze_after_media`, new uploads freeze until epoch advance.
    pub freeze_after_media: u16,
    /// Safety mod quorum (`1..=5`) for physical media retirement.
    pub safety_mod_quorum: u8,
    pub owner_pk: PubKey,
    pub sig_algo: u8,
    pub sig: Sig64,
}

impl PresidioPolicy {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut w = writer_with_anchor(DOMAIN_PRESIDIO_POLICY, self.layer_id.as_bytes());
        w.write_u64(self.seq);
        w.write_u16(self.quarantine_after_media);
        w.write_u16(self.freeze_after_media);
        w.write_u8(self.safety_mod_quorum);
        w.write_fixed(self.owner_pk.as_bytes());
        w.write_u8(self.sig_algo);
        w.into_bytes()
    }

    pub fn policy_id(&self) -> Hash32 {
        let mut b = self.signing_bytes();
        b.extend_from_slice(self.sig.as_bytes());
        blake3_hash(&b)
    }

    pub fn sign(
        layer_id: Hash32,
        seq: u64,
        quarantine_after_media: u16,
        freeze_after_media: u16,
        safety_mod_quorum: u8,
        owner_pk: PubKey,
        owner_seed: &[u8; 32],
    ) -> Self {
        let mut p = Self {
            layer_id,
            seq,
            quarantine_after_media,
            freeze_after_media,
            safety_mod_quorum,
            owner_pk,
            sig_algo: SIG_ALGO_ED25519,
            sig: Sig64([0u8; 64]),
        };
        p.sig = sign_ed25519(owner_seed, &p.signing_bytes()).1;
        p
    }

    pub fn verify_self(&self, expected_layer_id: &Hash32) -> Result<(), &'static str> {
        if &self.layer_id != expected_layer_id {
            return Err("presidio policy layer_id mismatch");
        }
        if self.freeze_after_media == 0
            || self.quarantine_after_media > self.freeze_after_media
            || self.safety_mod_quorum == 0
            || self.safety_mod_quorum > MAX_SAFETY_MOD_QUORUM
        {
            return Err("invalid presidio thresholds");
        }
        check_sig(self.sig_algo, &self.owner_pk, &self.signing_bytes(), &self.sig)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PresidioEpochAdvance {
    pub layer_id: Hash32,
    pub presidio_epoch: u64,
    pub signer_pk: PubKey,
    pub delegation: Option<SafetyModDelegation>,
    pub sig_algo: u8,
    pub sig: Sig64,
}

impl PresidioEpochAdvance {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut w = writer_with_anchor(DOMAIN_PRESIDIO_ADVANCE, self.layer_id.as_bytes());
        w.write_u64(self.presidio_epoch);
        w.write_fixed(self.signer_pk.as_bytes());
        w.write_u8(self.sig_algo);
        w.into_bytes()
    }

    pub fn advance_id(&self) -> Hash32 {
        let mut b = self.signing_bytes();
        b.extend_from_slice(self.sig.as_bytes());
        blake3_hash(&b)
    }

    pub fn sign(
        layer_id: Hash32,
        presidio_epoch: u64,
        signer_pk: PubKey,
        delegation: Option<SafetyModDelegation>,
        signer_seed: &[u8; 32],
    ) -> Self {
        let mut a = Self {
            layer_id,
            presidio_epoch,
            signer_pk,
            delegation,
            sig_algo: SIG_ALGO_ED25519,
            sig: Sig64([0u8; 64]),
        };
        a.sig = sign_ed25519(signer_seed, &a.signing_bytes()).1;
        a
    }

    pub fn verify_against_owners(
        &self,
        expected_layer_id: &Hash32,
        authorized_owners: &BTreeSet<PubKey>,
    ) -> Result<(), &'static str> {
        if &self.layer_id != expected_layer_id || self.presidio_epoch == 0 {
            return Err("invalid presidio advance");
        }
        check_sig(self.sig_algo, &self.signer_pk, &self.signing_bytes(), &self.sig)?;
        if authorized_owners.contains(&self.signer_pk) {
            return Ok(());
        }
        if let Some(del) = &self.delegation {
            if del.mod_pk != self.signer_pk || !authorized_owners.contains(&del.owner_pk) {
                return Err("invalid presidio delegation");
            }
            del.verify_self(expected_layer_id)?;
            return Ok(());
        }
        Err("unauthorized presidio advance signer")
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RaidPowEpoch {
    pub layer_id: Hash32,
    pub pow_epoch: u64,
    pub pow_epoch_nonce: [u8; 16],
    pub elevated_point_pow_q8: u16,
    pub grandfathered_prefixes: BTreeSet<[u8; 8]>,
    pub owner_pk: PubKey,
    pub sig_algo: u8,
    pub sig: Sig64,
}

impl RaidPowEpoch {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut w = writer_with_anchor(DOMAIN_RAID_POW_EPOCH, self.layer_id.as_bytes());
        w.write_u64(self.pow_epoch);
        w.write_fixed(&self.pow_epoch_nonce);
        w.write_u16(self.elevated_point_pow_q8);
        w.write_u32(self.grandfathered_prefixes.len() as u32);
        for pfx in &self.grandfathered_prefixes {
            w.write_fixed(pfx);
        }
        w.write_fixed(self.owner_pk.as_bytes());
        w.write_u8(self.sig_algo);
        w.into_bytes()
    }

    pub fn epoch_id(&self) -> Hash32 {
        let mut b = self.signing_bytes();
        b.extend_from_slice(self.sig.as_bytes());
        blake3_hash(&b)
    }

    pub fn sign(
        layer_id: Hash32,
        pow_epoch: u64,
        pow_epoch_nonce: [u8; 16],
        elevated_point_pow_q8: u16,
        grandfathered_prefixes: BTreeSet<[u8; 8]>,
        owner_pk: PubKey,
        owner_seed: &[u8; 32],
    ) -> Self {
        let mut e = Self {
            layer_id,
            pow_epoch,
            pow_epoch_nonce,
            elevated_point_pow_q8,
            grandfathered_prefixes,
            owner_pk,
            sig_algo: SIG_ALGO_ED25519,
            sig: Sig64([0u8; 64]),
        };
        e.sig = sign_ed25519(owner_seed, &e.signing_bytes()).1;
        e
    }

    pub fn verify_self(
        &self,
        expected_layer_id: &Hash32,
        min_floor_q8: u16,
        max_ceiling_q8: u16,
    ) -> Result<(), &'static str> {
        if &self.layer_id != expected_layer_id
            || self.pow_epoch == 0
            || self.grandfathered_prefixes.len() > MAX_GRANDFATHERED_PREFIXES
            || self.elevated_point_pow_q8 < min_floor_q8
            || self.elevated_point_pow_q8 > max_ceiling_q8
        {
            return Err("invalid raid pow epoch");
        }
        check_sig(self.sig_algo, &self.owner_pk, &self.signing_bytes(), &self.sig)
    }
}

// ---------------------------------------------------------------------------
// 3. Community Soft Moderation Overlays (RedactionRule + ModNote + CoMod Team)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RedactionRule {
    pub spans: Vec<(u32, u32)>,
    pub phrases: Vec<String>,
    pub content_hash: Option<Hash32>,
}

impl RedactionRule {
    pub fn verify(&self) -> Result<(), &'static str> {
        if self.spans.is_empty() && self.phrases.is_empty() {
            return Err("empty redaction rule");
        }
        if self.spans.len() > MAX_REDACTION_SPANS || self.phrases.len() > MAX_REDACTION_PHRASES {
            return Err("too many redaction rules");
        }
        for &(s, e) in &self.spans {
            if s >= e {
                return Err("invalid redaction span");
            }
        }
        for p in &self.phrases {
            if p.is_empty() || p.len() > MAX_REDACTION_PHRASE_BYTES {
                return Err("invalid redaction phrase");
            }
        }
        Ok(())
    }
}

/// Apply non-destructive partial redaction to a text string (UTF-8 safe).
pub fn apply_redaction(text: &str, rule: &RedactionRule) -> String {
    let mut out = text.to_string();
    let hash_matches = rule
        .content_hash
        .map(|h| h == blake3_hash(text.as_bytes()))
        .unwrap_or(true);
    if hash_matches && !rule.spans.is_empty() {
        let chars: Vec<char> = out.chars().collect();
        let mut mask = vec![false; chars.len()];
        for &(s, e) in &rule.spans {
            let start = (s as usize).min(chars.len());
            let end = (e as usize).min(chars.len());
            for m in &mut mask[start..end] {
                *m = true;
            }
        }
        let mut rebuilt = String::with_capacity(out.len());
        let mut in_redacted = false;
        for (i, ch) in chars.into_iter().enumerate() {
            if mask[i] {
                if !in_redacted {
                    rebuilt.push_str("[redacted]");
                    in_redacted = true;
                }
            } else {
                in_redacted = false;
                rebuilt.push(ch);
            }
        }
        out = rebuilt;
    }
    for phrase in &rule.phrases {
        if !phrase.is_empty() {
            out = out.replace(phrase, "[redacted]");
        }
    }
    out
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct OverlayCoModCert {
    pub layer_id: Hash32,
    pub founder_pk: PubKey,
    pub co_mod_pk: PubKey,
    pub seq: u64,
    pub sig_algo: u8,
    pub sig: Sig64,
}

impl OverlayCoModCert {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut w = writer_with_anchor(DOMAIN_OVERLAY_COMOD, self.layer_id.as_bytes());
        w.write_fixed(self.founder_pk.as_bytes());
        w.write_fixed(self.co_mod_pk.as_bytes());
        w.write_u64(self.seq);
        w.write_u8(self.sig_algo);
        w.into_bytes()
    }

    pub fn sign(
        layer_id: Hash32,
        founder_pk: PubKey,
        co_mod_pk: PubKey,
        seq: u64,
        founder_seed: &[u8; 32],
    ) -> Self {
        let mut c = Self {
            layer_id,
            founder_pk,
            co_mod_pk,
            seq,
            sig_algo: SIG_ALGO_ED25519,
            sig: Sig64([0u8; 64]),
        };
        c.sig = sign_ed25519(founder_seed, &c.signing_bytes()).1;
        c
    }

    pub fn verify_self(&self, expected_layer_id: &Hash32, expected_founder: &PubKey) -> Result<(), &'static str> {
        if &self.layer_id != expected_layer_id || &self.founder_pk != expected_founder {
            return Err("overlay co-mod mismatch");
        }
        check_sig(self.sig_algo, &self.founder_pk, &self.signing_bytes(), &self.sig)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum OverlayActionKind {
    RedactPoint(RedactionRule),
    ModNote(String),
    MuteAuthor(PubKey),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct OverlayAction {
    pub layer_id: Hash32,
    pub target_point_id: Hash32,
    pub kind: OverlayActionKind,
    pub declared_ts: u64,
    pub actor_pk: PubKey,
    pub sig_algo: u8,
    pub sig: Sig64,
}

impl OverlayAction {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut w = writer_with_anchor(DOMAIN_OVERLAY_ACTION, self.layer_id.as_bytes());
        w.write_fixed(self.target_point_id.as_bytes());
        match &self.kind {
            OverlayActionKind::RedactPoint(rule) => {
                w.write_u8(1);
                w.write_u32(rule.spans.len() as u32);
                for &(s, e) in &rule.spans {
                    w.write_u32(s);
                    w.write_u32(e);
                }
                w.write_u32(rule.phrases.len() as u32);
                for p in &rule.phrases {
                    w.write_str(p);
                }
                w.write_opt_fixed(rule.content_hash.as_ref().map(|h| h.as_bytes()));
            }
            OverlayActionKind::ModNote(note) => {
                w.write_u8(2);
                w.write_str(note);
            }
            OverlayActionKind::MuteAuthor(pk) => {
                w.write_u8(3);
                w.write_fixed(pk.as_bytes());
            }
        }
        w.write_u64(self.declared_ts);
        w.write_fixed(self.actor_pk.as_bytes());
        w.write_u8(self.sig_algo);
        w.into_bytes()
    }

    pub fn action_id(&self) -> Hash32 {
        let mut b = self.signing_bytes();
        b.extend_from_slice(self.sig.as_bytes());
        blake3_hash(&b)
    }

    pub fn sign(
        layer_id: Hash32,
        target_point_id: Hash32,
        kind: OverlayActionKind,
        declared_ts: u64,
        actor_pk: PubKey,
        actor_seed: &[u8; 32],
    ) -> Self {
        let mut a = Self {
            layer_id,
            target_point_id,
            kind,
            declared_ts,
            actor_pk,
            sig_algo: SIG_ALGO_ED25519,
            sig: Sig64([0u8; 64]),
        };
        a.sig = sign_ed25519(actor_seed, &a.signing_bytes()).1;
        a
    }

    pub fn verify_self(
        &self,
        expected_layer_id: &Hash32,
        allowed_actors: &BTreeSet<PubKey>,
    ) -> Result<(), &'static str> {
        if &self.layer_id != expected_layer_id || !allowed_actors.contains(&self.actor_pk) {
            return Err("unauthorized overlay actor");
        }
        match &self.kind {
            OverlayActionKind::RedactPoint(rule) => rule.verify()?,
            OverlayActionKind::ModNote(note) => {
                if note.trim().is_empty() || note.len() > MAX_MOD_NOTE_BYTES {
                    return Err("invalid mod note length");
                }
            }
            OverlayActionKind::MuteAuthor(_) => {}
        }
        check_sig(self.sig_algo, &self.actor_pk, &self.signing_bytes(), &self.sig)
    }
}

// ---------------------------------------------------------------------------
// 4. LDI Evergreen Vitality Pings (LayerVote / PointStillValid / FavoritePing)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[repr(u8)]
pub enum VitalityKind {
    LayerVote = 1,
    PointStillValid = 2,
    FavoritePing = 3,
}

impl VitalityKind {
    pub fn min_pow_q8(self) -> u16 {
        match self {
            Self::FavoritePing => MIN_FAVORITE_PING_POW_Q8,
            Self::LayerVote | Self::PointStillValid => MIN_VITALITY_VOTE_POW_Q8,
        }
    }

    pub fn weight(self) -> u32 {
        match self {
            Self::FavoritePing => 1,
            Self::LayerVote => 2,
            Self::PointStillValid => 3,
        }
    }
}

/// Lightweight, privacy-preserving PoW vitality ping keeping completed ("Evergreen")
/// layers discoverable without requiring synthetic new point edits.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VitalityPing {
    pub layer_id: Hash32,
    pub epoch_72h: u32,
    pub kind: VitalityKind,
    /// Unlinkable rotating tag `BLAKE3(user_secret || layer_id || epoch_72h)[..16]`.
    pub author_tag: [u8; 16],
    pub pow: PowProof,
}

impl VitalityPing {
    pub fn pow_challenge(&self) -> Hash32 {
        let mut w = writer_with_anchor(DOMAIN_VITALITY_PING, self.layer_id.as_bytes());
        w.write_u32(self.epoch_72h);
        w.write_u8(self.kind as u8);
        w.write_fixed(&self.author_tag);
        blake3_hash(&w.into_bytes())
    }

    pub fn ping_id(&self) -> Hash32 {
        pow_digest(&self.pow_challenge(), self.pow.nonce)
    }

    pub fn verify_self(&self) -> Result<(), &'static str> {
        if self.pow.algo != POW_ALGO_BLAKE3 {
            return Err("unsupported vitality pow algo");
        }
        if !verify_pow(&self.pow_challenge(), &self.pow, self.kind.min_pow_q8()) {
            return Err("insufficient vitality ping PoW");
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// 5. 72-Hour Epoch PowSignal (`Deboost` / `Defend`)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[repr(u8)]
pub enum PowSignalScope {
    LdiLayer = 1,
    MediaHash = 2,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[repr(u8)]
pub enum PowSignalDirection {
    Deboost = 1,
    Defend = 2,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PowSignalParams {
    pub scope: PowSignalScope,
    pub epoch_72h: u32,
    pub salt: [u8; 16],
}

impl PowSignalParams {
    pub fn verify(&self) -> Result<(), &'static str> {
        if self.salt == [0u8; 16] {
            return Err("pow-signal salt cannot be zero");
        }
        Ok(())
    }
}

pub fn leading_zero_bits(digest: &[u8; 32]) -> u8 {
    let mut bits = 0u8;
    for &b in digest {
        if b == 0 {
            bits = bits.saturating_add(8);
        } else {
            bits = bits.saturating_add(b.leading_zeros() as u8);
            break;
        }
    }
    bits
}

pub const fn signal_work_units(pow_bits: u8) -> u64 {
    if pow_bits < MIN_SIGNAL_POW_BITS {
        return 0;
    }
    let clamped = if pow_bits > MAX_SIGNAL_EFFECTIVE_BITS {
        MAX_SIGNAL_EFFECTIVE_BITS
    } else {
        pow_bits
    };
    1u64 << (clamped - MIN_SIGNAL_POW_BITS)
}

/// Minimum BLAKE3 leading zero bits on `LayerGenesis.creation_pow` for LDI Protected anti-Sybil slots (Fora pattern: 22 bits).
pub const LDI_PROTECTED_POW_BITS: u8 = 22;

/// Compact cryptographic commitment to a recent Bitcoin block (`tip - 2`)
/// observed from the public `freenet-bitcoin` `BitcoinTipContract` (fail-open anti-premining).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub struct BtcBlockAnchor {
    pub height: u32,
    /// First 8 bytes of the signed Bitcoin block hash.
    pub hash_prefix: [u8; 8],
}

impl BtcBlockAnchor {
    pub fn is_valid(&self) -> bool {
        self.height > 0 && self.hash_prefix != [0u8; 8]
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PowSignalBallot {
    pub target_id: Hash32,
    pub direction: PowSignalDirection,
    pub ballot_salt: u64,
    pub pow: PowProof,
    /// Optional anti-premining commitment to a recent Bitcoin block (`tip - 2`).
    /// Hashed directly into `challenge()` so pre-mined ballots cannot attach a fresh block.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub btc_anchor: Option<BtcBlockAnchor>,
}

impl PowSignalBallot {
    pub fn challenge(&self, params: &PowSignalParams) -> Hash32 {
        let mut w = writer_with_anchor(DOMAIN_POW_SIGNAL, &params.salt);
        w.write_u8(params.scope as u8);
        w.write_u32(params.epoch_72h);
        w.write_fixed(self.target_id.as_bytes());
        w.write_u8(self.direction as u8);
        w.write_u64(self.ballot_salt);
        if let Some(a) = &self.btc_anchor {
            w.write_u8(1);
            w.write_u32(a.height);
            w.write_fixed(&a.hash_prefix);
        }
        blake3_hash(&w.into_bytes())
    }

    pub fn ballot_id(&self, params: &PowSignalParams) -> Hash32 {
        pow_digest(&self.challenge(params), self.pow.nonce)
    }

    pub fn pow_bits(&self, params: &PowSignalParams) -> u8 {
        if self.pow.algo != POW_ALGO_BLAKE3 {
            return 0;
        }
        leading_zero_bits(self.ballot_id(params).as_bytes())
    }

    pub fn work_units(&self, params: &PowSignalParams) -> u64 {
        signal_work_units(self.pow_bits(params))
    }

    pub fn verify_self(&self, params: &PowSignalParams) -> Result<(), &'static str> {
        params.verify()?;
        if let Some(a) = &self.btc_anchor {
            if !a.is_valid() {
                return Err("invalid btc_anchor");
            }
        }
        if self.pow.algo != POW_ALGO_BLAKE3 {
            return Err("unsupported signal pow algo");
        }
        if self.work_units(params) == 0 {
            return Err("ballot below MIN_SIGNAL_POW_BITS");
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum SignalStatus {
    Normal,
    Contested,
    Deboosted,
}

/// Client-side 2-epoch limbo evaluation (inspired by Fora `pow-signal-core`).
pub fn evaluate_signal_status(
    deboost_cur: u64,
    defend_cur: u64,
    deboost_prev: u64,
    defend_prev: u64,
) -> SignalStatus {
    let cur_exceeds =
        deboost_cur >= BASE_CONTEST_FLOOR_UNITS && deboost_cur >= defend_cur.saturating_mul(2);
    let prev_exceeds =
        deboost_prev >= BASE_CONTEST_FLOOR_UNITS && deboost_prev >= defend_prev.saturating_mul(2);
    if cur_exceeds && prev_exceeds {
        SignalStatus::Deboosted
    } else if cur_exceeds || prev_exceeds {
        SignalStatus::Contested
    } else {
        SignalStatus::Normal
    }
}
