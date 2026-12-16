//! BLAKE3-only Proof-of-Work with fixed-point `target_q8: u16` (`256 = 1 bit`).
//!
//! v1.0 is deliberately BLAKE3-only (`POW_ALGO_BLAKE3 = 0`); pure integer
//! arithmetic ensures bit-identical verification across all WASM runtimes.

use serde::{Deserialize, Serialize};

use crate::canonical::{CanonicalWriter, Hash32};

/// Only supported PoW algorithm in v1.0.
pub const POW_ALGO_BLAKE3: u8 = 0;

/// Maximum representable difficulty in Q8 (`64` whole bits).
pub const MAX_TARGET_Q8: u16 = 64 * 256;

/// Fixed-point PoW proof attached to rate-limited records.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub struct PowProof {
    pub algo: u8,
    pub nonce: u64,
}

impl PowProof {
    pub fn write_canonical(&self, w: &mut CanonicalWriter) {
        w.write_u8(self.algo);
        w.write_u64(self.nonce);
    }
}

/// LDI tier classification (from coarsest to finest).
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub enum LdiTier {
    Global = 0,
    Res0 = 1,
    Res1 = 2,
    Res2 = 3,
}

/// Provisional PoW curve constants (calibrated on synthetic corpus in Phase 3,
/// re-calibrated and frozen on real compiled contracts at the end of Phase 4).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PowCurveConfig {
    /// Minimum Q8 target for a 1 km² zone (`18 * 256 = 4608`, ~1.3s on 90 EUR phone).
    pub b_min_q8: u16,
    /// Concave area slope in Q8 bits per log2(1 + area_km2) (`44` ≈ 0.172 bit/doubling;
    /// maps 1 km² -> 18.17 bits up to 510M km² Global -> 23.00 bits).
    pub slope_q8: u16,
    /// Static mobile-equitable per-tier floors in Q8 (`[Global, Res0, Res1, Res2]`).
    /// Explicitly calibrated as a 90 EUR phone equity floor, NOT a GPU wall.
    pub tier_floors_q8: [u16; 4],
}

impl Default for PowCurveConfig {
    fn default() -> Self {
        Self {
            b_min_q8: 18 * 256,
            slope_q8: 44,
            // Global (23.0b) > Res0 (21.5b) > Res1 (20.0b) > Res2 (18.0b) — PROVISIONAL (Phase 3).
            tier_floors_q8: [23 * 256, 21 * 256 + 128, 20 * 256, 18 * 256],
        }
    }
}

/// Provisional per-operation BLAKE3 `target_q8` floors (Phase 3; frozen end of Phase 4).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PowFloorsConfig {
    /// Low-friction civic signals (`Countersign`, `Dispute`, `VoteUp`, `VoteDown`): `15.0 bits`.
    pub signal_q8: u16,
    /// Maintainer-signature-gated denylist entries & revocations: `16.0 bits`.
    pub deny_op_q8: u16,
    /// Default layer point creation floor (`point_pow_floor_q8`): `17.0 bits`.
    pub point_default_q8: u16,
    /// Abuse `Report` and LDI `CounterClaim` floor (higher than point creation): `18.0 bits`.
    pub report_or_counter_claim_q8: u16,
    /// Maximum mobile-equitable ratchet ceiling under active spam attack: `21.0 bits`.
    pub point_ratchet_ceiling_q8: u16,
}

impl Default for PowFloorsConfig {
    fn default() -> Self {
        Self {
            signal_q8: 15 * 256,
            deny_op_q8: 16 * 256,
            point_default_q8: 17 * 256,
            report_or_counter_claim_q8: 18 * 256,
            point_ratchet_ceiling_q8: 21 * 256,
        }
    }
}

/// Exact Q16 knots for `floor(65536 * 2^(-k/16))` for `k = 0..=16`.
/// Strictly monotonic decreasing; max linear-interpolation error < 0.01%.
const KNOTS_Q16: [u32; 17] = [
    65536, 62757, 60097, 57549, 55109, 52773, 50535, 48393, 46341, 44376, 42495, 40693, 38968,
    37316, 35734, 34219, 32768,
];

/// Compute fixed-point Q16 multiplier for fractional bits `frac / 256` (`frac in 0..=255`).
pub fn frac_multiplier_q16(frac: u8) -> u32 {
    let idx = (frac >> 4) as usize; // 0..=15
    let rem = (frac & 0x0f) as u32; // 0..=15
    let v0 = KNOTS_Q16[idx];
    let v1 = KNOTS_Q16[idx + 1];
    v0 - ((v0 - v1) * rem) / 16
}

/// Compute the BLAKE3 PoW digest for `(challenge, nonce)`.
pub fn pow_digest(challenge: &Hash32, nonce: u64) -> Hash32 {
    let mut buf = [0u8; 64];
    buf[0..24].copy_from_slice(b"geolattice:pow:blake3:v1");
    buf[24..56].copy_from_slice(challenge.as_bytes());
    buf[56..64].copy_from_slice(&nonce.to_le_bytes());
    Hash32(*blake3::hash(&buf).as_bytes())
}

/// Precompute the top-128-bit digest threshold for `target_q8` (`None` if `target_q8 > MAX_TARGET_Q8`).
#[inline]
pub fn target_q8_threshold(target_q8: u16) -> Option<u128> {
    if target_q8 == 0 {
        return Some(u128::MAX);
    }
    if target_q8 > MAX_TARGET_Q8 {
        return None;
    }
    let whole_bits = (target_q8 >> 8) as u32; // 0..=64
    let frac = (target_q8 & 0xff) as u8; // 0..=255
    let m = frac_multiplier_q16(frac) as u128; // in [32769..=65536]

    let threshold = if whole_bits == 0 {
        // frac >= 1 guarantees m < 65536, so (m << 112) < 2^128 without overflow.
        (m << 112) - 1
    } else {
        (m << (112 - whole_bits)) - 1
    };
    Some(threshold)
}

/// Check whether `digest` satisfies `target_q8` (`256 = 1` leading zero bit).
///
/// Pure integer math on the top 128 bits of `digest`:
/// - `target_q8 == 0` always passes.
/// - `target_q8 > MAX_TARGET_Q8` always fails.
/// - Otherwise checks `u128::from_be_bytes(digest[0..16]) <= threshold(target_q8)`.
pub fn digest_meets_target_q8(digest: &Hash32, target_q8: u16) -> bool {
    let Some(threshold) = target_q8_threshold(target_q8) else {
        return false;
    };
    let hi = u128::from_be_bytes(digest.0[0..16].try_into().expect("16 bytes"));
    hi <= threshold
}

/// Verify a `PowProof` against `challenge` and `min_target_q8`.
pub fn verify_pow(challenge: &Hash32, proof: &PowProof, min_target_q8: u16) -> bool {
    if proof.algo != POW_ALGO_BLAKE3 {
        return false;
    }
    let digest = pow_digest(challenge, proof.nonce);
    digest_meets_target_q8(&digest, min_target_q8)
}

/// Deterministic, resumable PoW solver (pass updated `start_nonce` across pauses).
/// Precomputes the threshold and reuses a single 64-byte BLAKE3 block buffer across iterations.
pub fn solve_pow(
    challenge: &Hash32,
    min_target_q8: u16,
    start_nonce: u64,
    max_iters: u64,
) -> Option<PowProof> {
    let threshold = target_q8_threshold(min_target_q8)?;
    let mut buf = [0u8; 64];
    buf[0..24].copy_from_slice(b"geolattice:pow:blake3:v1");
    buf[24..56].copy_from_slice(challenge.as_bytes());
    for offset in 0..max_iters {
        let nonce = start_nonce.wrapping_add(offset);
        buf[56..64].copy_from_slice(&nonce.to_le_bytes());
        let hash = blake3::hash(&buf);
        let hi = u128::from_be_bytes(hash.as_bytes()[0..16].try_into().expect("16 bytes"));
        if hi <= threshold {
            return Some(PowProof {
                algo: POW_ALGO_BLAKE3,
                nonce,
            });
        }
    }
    None
}

/// Pure integer approximation of `floor(256 * log2(x))` for `x >= 1` (`0` for `x == 0`).
pub fn ilog2_q8(x: u64) -> u32 {
    if x <= 1 {
        return 0;
    }
    let whole = 63 - x.leading_zeros(); // integer floor(log2(x))
    // Extract top 8 fractional bits after the leading 1.
    let shifted = if whole >= 8 {
        (x >> (whole - 8)) & 0xff
    } else {
        (x << (8 - whole)) & 0xff
    };
    (whole << 8) | (shifted as u32)
}

/// Compute required `target_q8` for creating a layer:
/// `max(curve_q8(area_km2_e2), tier_floor_q8(tier))`.
///
/// `area_km2_e2` is area in `0.01 km²` units (`100` = `1.00 km²`).
pub fn layer_creation_target_q8(area_km2_e2: u64, tier: LdiTier, cfg: &PowCurveConfig) -> u16 {
    // 1 + A / A_0 where A_0 = 1 km² (= 100 units of 0.01 km²) -> (100 + area_km2_e2) / 100
    let scaled = 1u64.saturating_add(area_km2_e2 / 100);
    let log2_q8 = ilog2_q8(scaled) as u64;
    let delta_q8 = (log2_q8 * (cfg.slope_q8 as u64)) >> 8;
    let curve_q8 = (cfg.b_min_q8 as u64).saturating_add(delta_q8).min(MAX_TARGET_Q8 as u64) as u16;
    let tier_floor = cfg.tier_floors_q8[tier as usize];
    curve_q8.max(tier_floor)
}
