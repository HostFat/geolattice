//! Client-side unified ranking formula `S`, continuous asymmetric `Δd`,
//! and local-proximity compactor `omission_rate`.
//!
//! These functions run strictly on the client (never inside `validate_state`).

/// Provisional ranking constants calibrated on synthetic corpus in Phase 3
/// and frozen at the end of Phase 4.
#[derive(Clone, Copy, Debug)]
pub struct RankingConstants {
    /// Per-contributor mass cap (`min(P, k * C)`).
    pub k_mass_cap: f64,
    /// Recency decay rate (`1/90` in base 2 -> exact 90-day half-life).
    pub lambda_decay: f64,
    /// Honest clock-skew grace window in seconds (`1 hour`).
    pub future_grace_secs: u64,
    /// Steepness multiplier for future-dated timestamps beyond grace (`4x`).
    pub future_slope_mult: u32,
    /// Maximum age / future penalty cap in days (`365`).
    pub max_delta_days: u32,
    /// Cutoff beyond which future-dated points are excluded from `S_post_fork` (`24h`).
    pub post_fork_future_cutoff_secs: u64,
}

impl Default for RankingConstants {
    fn default() -> Self {
        Self {
            k_mass_cap: 8.0,
            lambda_decay: 1.0 / 90.0,
            future_grace_secs: 3_600,
            future_slope_mult: 4,
            max_delta_days: 365,
            post_fork_future_cutoff_secs: 86_400,
        }
    }
}

/// Continuous asymmetric `Δd` in `[0, 365]`:
/// - `ts <= now + 3600`: `clamp(floor(max(0, now - ts) / 86400), 0, 365)`
/// - `ts > now + 3600`:  `min(365, 4 * ceil((ts - now - 3600) / 86400))`
pub fn asymmetric_delta_days(ts: u64, now_local: u64, cfg: &RankingConstants) -> u32 {
    let grace_limit = now_local.saturating_add(cfg.future_grace_secs);
    if ts <= grace_limit {
        let past_secs = now_local.saturating_sub(ts);
        let days = (past_secs / 86_400) as u32;
        days.min(cfg.max_delta_days)
    } else {
        let excess = ts - grace_limit;
        let ceil_days = excess.div_ceil(86_400) as u32;
        ceil_days
            .saturating_mul(cfg.future_slope_mult)
            .min(cfg.max_delta_days)
    }
}

/// Inputs for computing Stage-2 layer score `S` in a viewport.
#[derive(Clone, Copy, Debug)]
pub struct LayerScoreInput {
    pub effective_points_total: u64,
    pub effective_points_viewport: u64,
    pub distinct_contributors: u64,
    pub effective_area_km2: f64,
    pub last_activity_ts: u64,
    pub now_local_ts: u64,
}

/// Unified Stage-2 score:
/// `S = [min(P, k*C) * log2(1 + C) / log2(2 + A_eff)] * 2^(-lambda * Δd) * L`
pub fn compute_layer_score(input: &LayerScoreInput, cfg: &RankingConstants) -> f64 {
    if input.effective_points_total == 0 || input.distinct_contributors == 0 {
        return 0.0;
    }
    let p = input.effective_points_total as f64;
    let c = input.distinct_contributors as f64;
    let a_eff = input.effective_area_km2.max(0.01);

    let mass = p.min(cfg.k_mass_cap * c);
    let diversity = (1.0 + c).log2();
    let density_denom = (2.0 + a_eff).log2();

    let delta_d = asymmetric_delta_days(input.last_activity_ts, input.now_local_ts, cfg) as f64;
    let recency = 2.0_f64.powf(-cfg.lambda_decay * delta_d);

    let l_min = 1.0 / p.max(1.0);
    let locality = ((input.effective_points_viewport as f64) / p).clamp(l_min, 1.0);

    (mass * diversity / density_denom) * recency * locality
}

/// Compactor omission rate on a single compaction `c`, using actual verified
/// entries in `E_new` as denominator (never the compactor's self-declared count).
pub fn compaction_omission_rate(confirmed_omissions: u64, actual_entries_in_compaction: u64) -> f64 {
    let denom = actual_entries_in_compaction.max(1) as f64;
    (confirmed_omissions as f64) / denom
}

/// Local-proximity compactor distrust check over the last `M = 10` observed
/// compactions: distrust iff weighted omission rate `> 1%` AND omissions
/// confirmed on `>= 2` distinct compactions.
pub fn is_compactor_distrusted(recent_compactions: &[(u64, u64)]) -> bool {
    let mut total_omissions = 0u64;
    let mut total_entries = 0u64;
    let mut compactions_with_omission = 0usize;

    for &(omissions, actual_entries) in recent_compactions.iter().take(10) {
        total_omissions = total_omissions.saturating_add(omissions);
        total_entries = total_entries.saturating_add(actual_entries.max(1));
        if omissions > 0 {
            compactions_with_omission += 1;
        }
    }

    if compactions_with_omission < 2 || total_entries == 0 {
        return false;
    }
    ((total_omissions as f64) / (total_entries as f64)) > 0.01
}

/// Provisional governance, fork-promotion, compaction, and Stage-1 ordering
/// thresholds calibrated on synthetic corpus in Phase 3 (re-calibrated and
/// frozen on real compiled contracts at the end of Phase 4).
#[derive(Clone, Copy, Debug)]
pub struct GovernanceThresholds {
    /// Normative contract floor for `fork_notices` fallback quorum (`>= 3` ackers since `2*13=26<28`).
    pub q_notice_min: u32,
    /// Normative contract floor for abandoned-layer succession (`>= 3` ackers).
    pub q_succession_min: u32,
    /// Normative contract floor for ownerless LDI `Superseded` fork quorum (`>= 4` ackers since `3*13=39<40`).
    pub q_fork_min: u32,
    /// Client advisory fraction of `W_active(L)` for fork notice quorum.
    pub alpha_notice: f64,
    /// Client advisory fraction of `W_active(L)` for succession (triggers "Successione contestata" if unmet).
    pub alpha_succession: f64,
    /// Client advisory fraction of `W_active(L)` for ownerless LDI `Superseded`.
    pub alpha_fork: f64,
    /// Fork notice score ratio (`S_own(fork) >= max(s_min_floor, tau_promo * S_post_fork(parent))`).
    pub tau_promo: f64,
    /// Minimum `S_own(fork)` floor preventing empty/spam forks from promoting against dead parents.
    pub s_min_floor: f64,
    /// Empty-`dag_parents` post-fork point ratio in parent above which promotion diverts to `Q_notice`.
    pub dag_parents_empty_fallback_ratio: f64,
    /// Required independent `CompactionAttestation` count before subscribers drop old epochs (`S`).
    pub k_verify_attestations: u32,
    /// Non-normative client Stage-1 arrival-rate penalty window (`1 hour`).
    pub stage1_arrival_window_secs: u64,
    /// Non-normative client Stage-1 arrival-rate soft cap (`layers / window`).
    pub stage1_arrival_soft_cap: u32,
}

impl Default for GovernanceThresholds {
    fn default() -> Self {
        Self {
            q_notice_min: 28,
            q_succession_min: 32,
            q_fork_min: 40,
            alpha_notice: 0.15,
            alpha_succession: 0.30,
            alpha_fork: 0.33,
            tau_promo: 0.50,
            s_min_floor: 25.0,
            dag_parents_empty_fallback_ratio: 0.30,
            k_verify_attestations: 3,
            stage1_arrival_window_secs: 3_600,
            stage1_arrival_soft_cap: 8,
        }
    }
}

/// Non-normative client-side Stage-1 arrival-rate penalty multiplier in `(0, 1]`.
///
/// Never affects `validate_state` admission; demotes burst squatter arrivals
/// in local Stage-1 ordering. May temporarily diverge across clients observing
/// different arrival rates.
pub fn stage1_arrival_multiplier(arrivals_in_window: u32, cfg: &GovernanceThresholds) -> f64 {
    let cap = cfg.stage1_arrival_soft_cap.max(1);
    if arrivals_in_window <= cap {
        1.0
    } else {
        let excess = (arrivals_in_window - cap) as f64;
        1.0 / (1.0 + excess / (cap as f64)).powi(2)
    }
}

/// Client-side quality-weighted `WeightedAck` score.
///
/// Caller must first zero out ghost, hidden (`ModFilter`), and disputed headers
/// before passing `valid_headers` and `countersigned_headers`:
/// - `< 4` valid headers or `< 2` distinct calendar days -> `0.0`
/// - Un-countersigned header quality = `0.5`
/// - Countersigned header quality = `2.0`
pub fn client_ack_effective_weight(
    valid_headers: usize,
    countersigned_headers: usize,
    distinct_days: usize,
) -> f64 {
    if valid_headers < crate::types::MIN_ACK_EVIDENCE_HEADERS
        || distinct_days < crate::types::MIN_ACK_DISTINCT_DAYS
    {
        return 0.0;
    }
    let capped = valid_headers.min(crate::types::MAX_ACK_EVIDENCE_HEADERS);
    let cs = countersigned_headers.min(capped);
    let un_cs = capped - cs;
    let avg_quality = ((cs as f64) * 2.0 + (un_cs as f64) * 0.5) / (capped as f64);
    ((capped - (crate::types::MIN_ACK_EVIDENCE_HEADERS - 1)) as f64) * avg_quality
}

/// Verdict of client-side fork notice promotion evaluation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ForkNoticeDecision {
    PromotedByScore,
    NotPromoted,
    /// Explicitly diverts to `Q_notice` quorum (never blocks promotion).
    DivertedToQNotice(&'static str),
}

/// Evaluate whether a Hard Fork's notice promotes automatically by score or
/// diverts cleanly to `Q_notice` fallback.
pub fn evaluate_fork_notice_promotion(
    s_own_fork: f64,
    s_post_fork_parent: f64,
    parent_active_shards: usize,
    parent_empty_dag_ratio: f64,
    cfg: &GovernanceThresholds,
) -> ForkNoticeDecision {
    if parent_active_shards > crate::types::MAX_FORK_SNAPSHOT_TIPS {
        return ForkNoticeDecision::DivertedToQNotice("active_shards>32");
    }
    if parent_empty_dag_ratio > cfg.dag_parents_empty_fallback_ratio {
        return ForkNoticeDecision::DivertedToQNotice("empty_dag_parents_ratio");
    }
    let threshold = cfg.s_min_floor.max(cfg.tau_promo * s_post_fork_parent);
    if s_own_fork >= threshold {
        ForkNoticeDecision::PromotedByScore
    } else {
        ForkNoticeDecision::NotPromoted
    }
}

/// Combined verdict of normative contract floor (`Q_*_min`) and client
/// advisory fraction (`α_* · W_active(L)`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QuorumVerdict {
    /// Both normative contract floor and client advisory threshold met.
    Passed,
    /// Normative contract floor met, but client advisory threshold NOT met.
    /// UI MUST display explicit "Successione contestata" (never silent choice).
    ContestedAdvisoryFailed,
    /// Normative contract floor not met (rejected by `validate_state`).
    RejectedNormative,
}

pub fn evaluate_quorum(
    normative_weight_sum: u32,
    client_weight_sum: f64,
    w_active_client: f64,
    q_min: u32,
    alpha: f64,
) -> QuorumVerdict {
    if normative_weight_sum < q_min {
        return QuorumVerdict::RejectedNormative;
    }
    if client_weight_sum < alpha * w_active_client {
        return QuorumVerdict::ContestedAdvisoryFailed;
    }
    QuorumVerdict::Passed
}
