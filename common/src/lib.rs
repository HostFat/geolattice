//! GeoLattice v1.0 shared deterministic wire types, canonical signing layouts,
//! BLAKE3 `target_q8` Proof-of-Work, O(1) bucketed state summaries, ranking
//! formulas, and user-delegate protocol.

pub mod canonical;
pub mod crypto;
pub mod delegate_protocol;
pub mod fora_gov;
pub mod media;
pub mod pow;
#[cfg(feature = "pq-crypto")]
pub mod pq_exif;
pub mod ranking;
pub mod summary;
pub mod types;

pub use canonical::{
    cbor_decode_strict, cbor_encode_canonical, decode_hex, encode_hex, CanonicalWriter, Hash32,
    LangCode, PerceptualHash, PubKey, Sig64,
};
pub use crypto::{
    blake3_hash, derive_freenet_key, public_key_from_seed, sign_ed25519, verify_signature,
    CryptoError, SIG_ALGO_ED25519,
};
pub use pow::{
    digest_meets_target_q8, layer_creation_target_q8, pow_digest, solve_pow, verify_pow, LdiTier,
    PowCurveConfig, PowFloorsConfig, PowProof, MAX_TARGET_Q8, POW_ALGO_BLAKE3,
};
pub use ranking::{
    asymmetric_delta_days, client_ack_effective_weight, compaction_omission_rate,
    compute_layer_score, evaluate_fork_notice_promotion, evaluate_quorum, is_compactor_distrusted,
    stage1_arrival_multiplier, ForkNoticeDecision, GovernanceThresholds, LayerScoreInput,
    QuorumVerdict, RankingConstants,
};
pub use summary::{BucketSummary, BUCKET_DIGEST_LEN, SUMMARY_BUCKETS, SUMMARY_BYTE_LEN};
