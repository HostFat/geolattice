//! Constant-size `K = 16` bucketed state summary (128 bytes) reusable across
//! all GeoLattice collection contracts.
//!
//! Guarantees O(1) summary bandwidth and literally empty (`0 B`) deltas for
//! converged peers, while preserving idempotent superset deltas on mismatch.

use crate::canonical::Hash32;

pub const SUMMARY_BUCKETS: usize = 16;
pub const BUCKET_DIGEST_LEN: usize = 8;
pub const SUMMARY_BYTE_LEN: usize = SUMMARY_BUCKETS * BUCKET_DIGEST_LEN;

/// Fixed 16-bucket × 8-byte digest summary (128 bytes flat).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BucketSummary {
    pub buckets: [[u8; BUCKET_DIGEST_LEN]; SUMMARY_BUCKETS],
}

impl BucketSummary {
    /// Compute bucket index `0..16` from the leading nibble of a key.
    #[inline]
    pub fn bucket_of(key: &Hash32) -> usize {
        (key.0[0] & 0x0f) as usize
    }

    /// Build a canonical summary from an iterator of `(key, record_digest)`
    /// yielded in strictly sorted key order (e.g., from a `BTreeMap`/`BTreeSet`).
    pub fn from_sorted_digests<'a, I>(items: I) -> Self
    where
        I: IntoIterator<Item = (&'a Hash32, &'a [u8])>,
    {
        let mut hashers: [Option<blake3::Hasher>; SUMMARY_BUCKETS] =
            [const { None }; SUMMARY_BUCKETS];
        for (key, payload) in items {
            let b = Self::bucket_of(key);
            let h = hashers[b].get_or_insert_with(blake3::Hasher::new);
            h.update(key.as_bytes());
            h.update(&(payload.len() as u32).to_le_bytes());
            h.update(payload);
        }
        let mut buckets = [[0u8; BUCKET_DIGEST_LEN]; SUMMARY_BUCKETS];
        for (idx, h_opt) in hashers.into_iter().enumerate() {
            if let Some(h) = h_opt {
                let digest = h.finalize();
                buckets[idx].copy_from_slice(&digest.as_bytes()[..BUCKET_DIGEST_LEN]);
            }
        }
        Self { buckets }
    }

    pub fn to_bytes(&self) -> [u8; SUMMARY_BYTE_LEN] {
        let mut out = [0u8; SUMMARY_BYTE_LEN];
        for (i, b) in self.buckets.iter().enumerate() {
            out[i * BUCKET_DIGEST_LEN..(i + 1) * BUCKET_DIGEST_LEN].copy_from_slice(b);
        }
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != SUMMARY_BYTE_LEN {
            return None;
        }
        let mut buckets = [[0u8; BUCKET_DIGEST_LEN]; SUMMARY_BUCKETS];
        for (i, b) in buckets.iter_mut().enumerate() {
            b.copy_from_slice(&bytes[i * BUCKET_DIGEST_LEN..(i + 1) * BUCKET_DIGEST_LEN]);
        }
        Some(Self { buckets })
    }

    /// Return a bitmask of buckets where `self` differs from `peer`.
    /// `0` means converged (delta must collapse to literally `vec![]`).
    pub fn diff_mask(&self, peer: &Self) -> u16 {
        let mut mask = 0u16;
        for b in 0..SUMMARY_BUCKETS {
            if self.buckets[b] != peer.buckets[b] {
                mask |= 1u16 << b;
            }
        }
        mask
    }
}
