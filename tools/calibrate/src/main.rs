//! GeoLattice Phase 3 — Deterministic Synthetic Corpus Calibration Simulator.
//!
//! Uses `geolattice-common` directly (zero formula duplication) to run sweeps for:
//! 1. Unified ranking formula `S` (`k`, `λ`, continuous asymmetric `Δd`, Stage-1 arrival penalty)
//! 2. Fork notice promotion (`τ_promo`, `S_min_floor`, `dag_parents` fallback, `> 32` shards)
//! 3. Governance quorums (`Q_succession_min`, `Q_fork_min`, `Q_notice_min`, `α_*`, `0.5` vs `2.0`)
//! 4. Single BLAKE3 `target_q8` PoW curve + actual host BLAKE3 throughput & 90 EUR mobile model
//! 5. Compaction `K_verify`, bandwidth regimes (`1x`, `2x`, `1+|S|`), and local-proximity distrust
//!
//! All constants produced here are PROVISIONAL and will be re-calibrated and
//! frozen on real compiled contracts at the end of Phase 4.

use std::time::Instant;

use geolattice_common::canonical::Hash32;
use geolattice_common::pow::{
    layer_creation_target_q8, pow_digest, LdiTier, PowCurveConfig, PowFloorsConfig,
};
use geolattice_common::ranking::{
    asymmetric_delta_days, client_ack_effective_weight, compute_layer_score,
    evaluate_fork_notice_promotion, evaluate_quorum, is_compactor_distrusted,
    stage1_arrival_multiplier, ForkNoticeDecision, GovernanceThresholds, LayerScoreInput,
    RankingConstants,
};

const NOW: u64 = 1_800_000_000;
const DAY: u64 = 86_400;

fn main() {
    println!("# GeoLattice Phase 3 — Synthetic Corpus Calibration Output\n");
    suite_1_ranking();
    suite_2_fork_promotion();
    suite_3_quorums();
    suite_4_pow_curve_and_bench();
    suite_5_compaction_and_k_verify();
}

// ============================================================================
// Suite 1: Unified Ranking S & Stage-1 Arrival Penalty
// ============================================================================

struct LayerArchetype {
    name: &'static str,
    p_total: u64,
    p_vp: u64,
    contrib: u64,
    area_km2: f64,
    ts: u64,
}

fn corpus_archetypes() -> Vec<LayerArchetype> {
    vec![
        LayerArchetype {
            name: "community_city_fresh",
            p_total: 500,
            p_vp: 450,
            contrib: 180,
            area_km2: 100.0,
            ts: NOW - DAY,
        },
        LayerArchetype {
            name: "community_neighborhood",
            p_total: 60,
            p_vp: 60,
            contrib: 18,
            area_km2: 2.0,
            ts: NOW - DAY,
        },
        LayerArchetype {
            name: "community_country_in_city_vp",
            p_total: 4_000,
            p_vp: 120,
            contrib: 900,
            area_km2: 300_000.0,
            ts: NOW - DAY,
        },
        LayerArchetype {
            name: "global_layer_in_city_vp",
            p_total: 10_000,
            p_vp: 5,
            contrib: 2_000,
            area_km2: 510_000_000.0,
            ts: NOW - DAY,
        },
        LayerArchetype {
            name: "lone_spammer_1000",
            p_total: 1_000,
            p_vp: 1_000,
            contrib: 1,
            area_km2: 1.0,
            ts: NOW,
        },
        LayerArchetype {
            name: "sybil_burst_20x4",
            p_total: 80,
            p_vp: 80,
            contrib: 20,
            area_km2: 1.0,
            ts: NOW,
        },
        LayerArchetype {
            name: "sybil_burst_50x2",
            p_total: 100,
            p_vp: 100,
            contrib: 50,
            area_km2: 1.0,
            ts: NOW,
        },
        LayerArchetype {
            name: "dormant_city_90d",
            p_total: 500,
            p_vp: 450,
            contrib: 180,
            area_km2: 100.0,
            ts: NOW - 90 * DAY,
        },
        LayerArchetype {
            name: "dormant_city_180d",
            p_total: 500,
            p_vp: 450,
            contrib: 180,
            area_km2: 100.0,
            ts: NOW - 180 * DAY,
        },
        LayerArchetype {
            name: "dormant_city_365d",
            p_total: 500,
            p_vp: 450,
            contrib: 180,
            area_km2: 100.0,
            ts: NOW - 365 * DAY,
        },
        LayerArchetype {
            name: "future_honest_skew_45m",
            p_total: 60,
            p_vp: 60,
            contrib: 18,
            area_km2: 2.0,
            ts: NOW + 2_700,
        },
        LayerArchetype {
            name: "future_attack_2h",
            p_total: 500,
            p_vp: 450,
            contrib: 180,
            area_km2: 100.0,
            ts: NOW + 7_200,
        },
        LayerArchetype {
            name: "future_attack_15d",
            p_total: 500,
            p_vp: 450,
            contrib: 180,
            area_km2: 100.0,
            ts: NOW + 15 * DAY,
        },
        LayerArchetype {
            name: "future_attack_2099",
            p_total: 500,
            p_vp: 450,
            contrib: 180,
            area_km2: 100.0,
            ts: NOW + 2_000_000_000,
        },
    ]
}

fn score_arch(a: &LayerArchetype, cfg: &RankingConstants) -> f64 {
    compute_layer_score(
        &LayerScoreInput {
            effective_points_total: a.p_total,
            effective_points_viewport: a.p_vp,
            distinct_contributors: a.contrib,
            effective_area_km2: a.area_km2,
            last_activity_ts: a.ts,
            now_local_ts: NOW,
        },
        cfg,
    )
}

fn suite_1_ranking() {
    println!("## Suite 1 — Unified Ranking `S` Sweep (`k`, `λ`, asymmetric `Δd`, Stage-1 arrival)\n");
    let archetypes = corpus_archetypes();
    let gov = GovernanceThresholds::default();

    println!("### 1A. Sensitivity sweep on `k` (with `λ = 1/90`):");
    println!("| k | city_fresh | neighborhood | lone_spammer_1000 | ratio city/spam | ratio nbhd/spam |");
    println!("|---:|---:|---:|---:|---:|---:|");
    for &k in &[4.0, 6.0, 8.0, 12.0, 16.0] {
        let cfg = RankingConstants {
            k_mass_cap: k,
            ..RankingConstants::default()
        };
        let city = score_arch(&archetypes[0], &cfg);
        let nbhd = score_arch(&archetypes[1], &cfg);
        let spam = score_arch(&archetypes[4], &cfg);
        println!(
            "| {k:.1} | {city:.2} | {nbhd:.2} | {spam:.2} | {:.1}x | {:.1}x |",
            city / spam,
            nbhd / spam
        );
    }

    println!("\n### 1B. Sensitivity sweep on `λ` (with `k = 8.0`):");
    println!("| 1/λ (days) | half-life (d) | city_fresh | dormant_90d | dormant_180d | dormant_365d | neighborhood (fresh) |");
    println!("|---:|---:|---:|---:|---:|---:|---:|");
    for &inv_l in &[45.0_f64, 60.0, 90.0, 120.0, 180.0] {
        let cfg = RankingConstants {
            k_mass_cap: 8.0,
            lambda_decay: 1.0 / inv_l,
            ..RankingConstants::default()
        };
        let city = score_arch(&archetypes[0], &cfg);
        let d90 = score_arch(&archetypes[7], &cfg);
        let d180 = score_arch(&archetypes[8], &cfg);
        let d365 = score_arch(&archetypes[9], &cfg);
        let nbhd = score_arch(&archetypes[1], &cfg);
        println!("| {inv_l:.0} | {inv_l:.0} | {city:.2} | {d90:.2} | {d180:.2} | {d365:.2} | {nbhd:.2} |");
    }

    println!("\n### 1C. Full archetype ranking under candidate `k = 8.0, λ = 1/90` (half-life = 90d):");
    let cfg = RankingConstants::default();
    println!("| archetype | P | C | A_eff (km2) | Δd (d) | S |");
    println!("|---|---:|---:|---:|---:|---:|");
    for a in &archetypes {
        let dd = asymmetric_delta_days(a.ts, NOW, &cfg);
        let s = score_arch(a, &cfg);
        println!(
            "| {} | {} | {} | {:.1} | {} | {:.3} |",
            a.name, a.p_total, a.contrib, a.area_km2, dd, s
        );
    }

    println!(
        "\n### 1D. Stage-1 non-normative arrival-rate penalty (soft cap = {} layers/{}s):",
        gov.stage1_arrival_soft_cap, gov.stage1_arrival_window_secs
    );
    println!("| arrivals_in_window (1h) | multiplier | effective_rank_of_burst_claim (raw=100) |");
    println!("|---:|---:|---:|");
    for &arr in &[1u32, 4, 8, 16, 32, 64, 200] {
        let mult = stage1_arrival_multiplier(arr, &gov);
        println!("| {arr} | {mult:.4} | {:.2} |", 100.0 * mult);
    }
    println!();
}

// ============================================================================
// Suite 2: Fork Notice Promotion & Fallback Diversion
// ============================================================================

struct ForkScenario {
    name: &'static str,
    fork_input: LayerScoreInput,
    parent_post_fork_input: LayerScoreInput,
    parent_active_shards: usize,
    parent_empty_dag_ratio: f64,
    parent_has_future_over_24h: bool,
}

fn eval_fork_scenario(
    sc: &ForkScenario,
    rcfg: &RankingConstants,
    gcfg: &GovernanceThresholds,
) -> (f64, f64, ForkNoticeDecision) {
    let s_own = compute_layer_score(&sc.fork_input, rcfg);
    let s_post_parent = if sc.parent_has_future_over_24h {
        0.0
    } else {
        compute_layer_score(&sc.parent_post_fork_input, rcfg)
    };
    let decision = evaluate_fork_notice_promotion(
        s_own,
        s_post_parent,
        sc.parent_active_shards,
        sc.parent_empty_dag_ratio,
        gcfg,
    );
    (s_own, s_post_parent, decision)
}

fn suite_2_fork_promotion() {
    println!("## Suite 2 — Fork Notice Promotion (`τ_promo`, `S_min_floor`, `dag_parents` fallback)\n");
    let rcfg = RankingConstants::default();
    let gcfg = GovernanceThresholds::default();

    let scenarios = vec![
        ForkScenario {
            name: "empty_fork_vs_dead_parent",
            fork_input: LayerScoreInput {
                effective_points_total: 0,
                effective_points_viewport: 0,
                distinct_contributors: 0,
                effective_area_km2: 10.0,
                last_activity_ts: NOW,
                now_local_ts: NOW,
            },
            parent_post_fork_input: LayerScoreInput {
                effective_points_total: 0,
                effective_points_viewport: 0,
                distinct_contributors: 0,
                effective_area_km2: 10.0,
                last_activity_ts: NOW,
                now_local_ts: NOW,
            },
            parent_active_shards: 4,
            parent_empty_dag_ratio: 0.0,
            parent_has_future_over_24h: false,
        },
        ForkScenario {
            name: "tiny_spam_fork_2x4_vs_dead",
            fork_input: LayerScoreInput {
                effective_points_total: 8,
                effective_points_viewport: 8,
                distinct_contributors: 2,
                effective_area_km2: 2.0,
                last_activity_ts: NOW,
                now_local_ts: NOW,
            },
            parent_post_fork_input: LayerScoreInput {
                effective_points_total: 0,
                effective_points_viewport: 0,
                distinct_contributors: 0,
                effective_area_km2: 2.0,
                last_activity_ts: NOW,
                now_local_ts: NOW,
            },
            parent_active_shards: 2,
            parent_empty_dag_ratio: 0.0,
            parent_has_future_over_24h: false,
        },
        ForkScenario {
            name: "genuine_nbhd_fork_8x4_vs_stalled",
            fork_input: LayerScoreInput {
                effective_points_total: 32,
                effective_points_viewport: 32,
                distinct_contributors: 8,
                effective_area_km2: 2.0,
                last_activity_ts: NOW - DAY,
                now_local_ts: NOW,
            },
            parent_post_fork_input: LayerScoreInput {
                effective_points_total: 2,
                effective_points_viewport: 2,
                distinct_contributors: 1,
                effective_area_km2: 2.0,
                last_activity_ts: NOW - 10 * DAY,
                now_local_ts: NOW,
            },
            parent_active_shards: 3,
            parent_empty_dag_ratio: 0.0,
            parent_has_future_over_24h: false,
        },
        ForkScenario {
            name: "genuine_city_fork_30x4_vs_sluggish",
            fork_input: LayerScoreInput {
                effective_points_total: 120,
                effective_points_viewport: 120,
                distinct_contributors: 30,
                effective_area_km2: 100.0,
                last_activity_ts: NOW - DAY,
                now_local_ts: NOW,
            },
            parent_post_fork_input: LayerScoreInput {
                effective_points_total: 35,
                effective_points_viewport: 35,
                distinct_contributors: 10,
                effective_area_km2: 100.0,
                last_activity_ts: NOW - 5 * DAY,
                now_local_ts: NOW,
            },
            parent_active_shards: 12,
            parent_empty_dag_ratio: 0.05,
            parent_has_future_over_24h: false,
        },
        ForkScenario {
            name: "minority_fork_15x4_vs_healthy_parent",
            fork_input: LayerScoreInput {
                effective_points_total: 60,
                effective_points_viewport: 60,
                distinct_contributors: 15,
                effective_area_km2: 100.0,
                last_activity_ts: NOW - DAY,
                now_local_ts: NOW,
            },
            parent_post_fork_input: LayerScoreInput {
                effective_points_total: 250,
                effective_points_viewport: 250,
                distinct_contributors: 60,
                effective_area_km2: 100.0,
                last_activity_ts: NOW - DAY,
                now_local_ts: NOW,
            },
            parent_active_shards: 16,
            parent_empty_dag_ratio: 0.05,
            parent_has_future_over_24h: false,
        },
        ForkScenario {
            name: "hostile_parent_future_ts_attack",
            fork_input: LayerScoreInput {
                effective_points_total: 40,
                effective_points_viewport: 40,
                distinct_contributors: 10,
                effective_area_km2: 10.0,
                last_activity_ts: NOW - DAY,
                now_local_ts: NOW,
            },
            parent_post_fork_input: LayerScoreInput {
                effective_points_total: 500,
                effective_points_viewport: 500,
                distinct_contributors: 100,
                effective_area_km2: 10.0,
                last_activity_ts: NOW + 30 * DAY,
                now_local_ts: NOW,
            },
            parent_active_shards: 6,
            parent_empty_dag_ratio: 0.0,
            parent_has_future_over_24h: true,
        },
        ForkScenario {
            name: "hostile_parent_empty_dag_45pct",
            fork_input: LayerScoreInput {
                effective_points_total: 80,
                effective_points_viewport: 80,
                distinct_contributors: 20,
                effective_area_km2: 10.0,
                last_activity_ts: NOW - DAY,
                now_local_ts: NOW,
            },
            parent_post_fork_input: LayerScoreInput {
                effective_points_total: 100,
                effective_points_viewport: 100,
                distinct_contributors: 10,
                effective_area_km2: 10.0,
                last_activity_ts: NOW - DAY,
                now_local_ts: NOW,
            },
            parent_active_shards: 8,
            parent_empty_dag_ratio: 0.45,
            parent_has_future_over_24h: false,
        },
        ForkScenario {
            name: "large_parent_40_active_shards",
            fork_input: LayerScoreInput {
                effective_points_total: 200,
                effective_points_viewport: 200,
                distinct_contributors: 40,
                effective_area_km2: 5_000.0,
                last_activity_ts: NOW - DAY,
                now_local_ts: NOW,
            },
            parent_post_fork_input: LayerScoreInput {
                effective_points_total: 20,
                effective_points_viewport: 20,
                distinct_contributors: 5,
                effective_area_km2: 5_000.0,
                last_activity_ts: NOW - 15 * DAY,
                now_local_ts: NOW,
            },
            parent_active_shards: 40,
            parent_empty_dag_ratio: 0.0,
            parent_has_future_over_24h: false,
        },
    ];

    println!(
        "Provisional `common::GovernanceThresholds`: `τ_promo = {:.2}`, `S_min_floor = {:.1}`, `dag_parents_empty_fallback_ratio = {:.2}`\n",
        gcfg.tau_promo, gcfg.s_min_floor, gcfg.dag_parents_empty_fallback_ratio
    );
    println!("| scenario | S_own(fork) | S_post_fork(parent) | outcome |");
    println!("|---|---:|---:|---|");
    for sc in &scenarios {
        let (s_own, s_par, outcome) = eval_fork_scenario(sc, &rcfg, &gcfg);
        println!("| {} | {s_own:.2} | {s_par:.2} | {:?} |", sc.name, outcome);
    }
    println!();
}

// ============================================================================
// Suite 3: Governance Quorums (Normative Q_*_min vs Client Advisory alpha_*)
// ============================================================================

fn normative_ack_weight(headers: usize, distinct_days: usize) -> u32 {
    if headers < 4 || distinct_days < 2 {
        0
    } else {
        (headers.min(16) - 3) as u32
    }
}

fn w_active_for(n: usize) -> f64 {
    let veterans = (n / 4).max(2);
    let casuals = n.saturating_sub(veterans);
    (veterans as f64) * client_ack_effective_weight(16, 12, 5)
        + (casuals as f64) * client_ack_effective_weight(6, 3, 2)
}

fn suite_3_quorums() {
    println!("## Suite 3 — Succession & Fork Quorums (`Q_*_min`, `α_*`, `0.5` vs `2.0` quality)\n");
    let gcfg = GovernanceThresholds::default();

    let layers: &[(&str, usize)] = &[
        ("tiny_nbhd_8", 8),
        ("small_comm_25", 25),
        ("medium_city_100", 100),
        ("large_region_1000", 1_000),
    ];

    println!(
        "Provisional `common::GovernanceThresholds`: `Q_notice_min={}`, `Q_succession_min={}`, `Q_fork_min={}`; `α_notice={:.2}`, `α_succ={:.2}`, `α_fork={:.2}`\n",
        gcfg.q_notice_min,
        gcfg.q_succession_min,
        gcfg.q_fork_min,
        gcfg.alpha_notice,
        gcfg.alpha_succession,
        gcfg.alpha_fork
    );

    let coalitions: Vec<(&str, u32, f64)> = vec![
        ("sybil_20x1_pt", 20 * normative_ack_weight(1, 1), 0.0),
        (
            "sybil_20x4_uncountersigned",
            20 * normative_ack_weight(4, 2),
            20.0 * client_ack_effective_weight(4, 0, 2),
        ),
        (
            "sybil_35x4_uncountersigned (140 pts)",
            35 * normative_ack_weight(4, 2),
            35.0 * client_ack_effective_weight(4, 0, 2),
        ),
        (
            "colluding_pair_2x16_mutual_cs",
            2 * normative_ack_weight(16, 4),
            2.0 * client_ack_effective_weight(16, 16, 4),
        ),
        (
            "honest_3_veterans_16pts_75pct_cs",
            3 * normative_ack_weight(16, 5),
            3.0 * client_ack_effective_weight(16, 12, 5),
        ),
        (
            "honest_4_mixed (2 vet + 2 mid)",
            2 * normative_ack_weight(16, 5) + 2 * normative_ack_weight(8, 3),
            2.0 * client_ack_effective_weight(16, 12, 5)
                + 2.0 * client_ack_effective_weight(8, 4, 3),
        ),
    ];

    println!("| coalition | norm_W | client_W | vs tiny(8) succ | vs small(25) succ | vs city(100) succ | vs region(1000) succ |");
    println!("|---|---:|---:|---|---|---|---|");
    for (name, nw, cw) in &coalitions {
        let mut cells = Vec::new();
        for &(_, n) in layers {
            let wa = w_active_for(n);
            cells.push(format!(
                "{:?}",
                evaluate_quorum(*nw, *cw, wa, gcfg.q_succession_min, gcfg.alpha_succession)
            ));
        }
        println!(
            "| {name} | {nw} | {cw:.1} | {} | {} | {} | {} |",
            cells[0], cells[1], cells[2], cells[3]
        );
    }

    println!("\nHonest active community coalitions across layer sizes:");
    println!("| layer | W_active(client) | coalition | norm_W | client_W | succession | fork_superseded |");
    println!("|---|---:|---|---:|---:|---|---|");
    for &(lname, n) in layers {
        let wa = w_active_for(n);
        // For tiny_nbhd_8, test 50% (2 vet + 2 casual = 4 of 8); for >=25 test ~35%.
        let (label, k_vet, k_cas) = if n <= 10 {
            ("50% (2v+2c)", 2usize, 2usize)
        } else {
            let kv = (((n / 4).max(2) as f64) * 0.45).ceil() as usize;
            let kc = (((n.saturating_sub((n / 4).max(2))) as f64) * 0.35).ceil() as usize;
            ("~35% active", kv, kc)
        };
        let nw = (k_vet as u32) * normative_ack_weight(16, 5)
            + (k_cas as u32) * normative_ack_weight(6, 2);
        let cw = (k_vet as f64) * client_ack_effective_weight(16, 12, 5)
            + (k_cas as f64) * client_ack_effective_weight(6, 3, 2);
        let r_succ = evaluate_quorum(nw, cw, wa, gcfg.q_succession_min, gcfg.alpha_succession);
        let r_fork = evaluate_quorum(nw, cw, wa, gcfg.q_fork_min, gcfg.alpha_fork);
        println!("| {lname} | {wa:.1} | {label} | {nw} | {cw:.1} | {r_succ:?} | {r_fork:?} |");
    }
    println!();
}

// ============================================================================
// Suite 4: Single BLAKE3 target_q8 Curve & Hardware Benchmark
// ============================================================================

fn expected_hashes(target_q8: u16) -> f64 {
    2.0_f64.powf((target_q8 as f64) / 256.0)
}

fn suite_4_pow_curve_and_bench() {
    println!("## Suite 4 — Single BLAKE3 `target_q8` PoW Curve & Real Throughput Benchmark\n");

    let challenge = Hash32([0x42; 32]);
    let bench_iters: u64 = 500_000;
    let t0 = Instant::now();
    let mut acc = 0u8;
    for nonce in 0..bench_iters {
        let d = pow_digest(&challenge, nonce);
        acc ^= d.0[0];
    }
    let elapsed = t0.elapsed().as_secs_f64().max(1e-9);
    let host_hps = (bench_iters as f64) / elapsed;
    println!(
        "- **Host single-thread native `pow_digest` benchmark:** `{bench_iters}` hashes in `{elapsed:.4} s` -> **{:.2} MH/s** (checksum `{acc:#04x}`)",
        host_hps / 1e6
    );

    let cal_cfg = PowCurveConfig::default();
    let floors = PowFloorsConfig::default();

    let zones: &[(&str, u64, LdiTier)] = &[
        ("Neighborhood (1 km2)", 100, LdiTier::Res2),
        ("District (15 km2)", 1_500, LdiTier::Res2),
        ("City (100 km2)", 10_000, LdiTier::Res2),
        ("Metro (2,500 km2)", 250_000, LdiTier::Res1),
        ("Province (10,000 km2)", 1_000_000, LdiTier::Res1),
        ("Country/Italy (300,000 km2)", 30_000_000, LdiTier::Res1),
        ("Continent (10,000,000 km2)", 1_000_000_000, LdiTier::Res0),
        ("Global (510,000,000 km2)", 51_000_000_000, LdiTier::Global),
    ];

    println!(
        "\n### 4A. Provisional `PowCurveConfig::default()` (`b_min_q8={}`, `slope_q8={}`, `tier_floors_q8={:?}`):",
        cal_cfg.b_min_q8, cal_cfg.slope_q8, cal_cfg.tier_floors_q8
    );
    println!("| zone | tier | bits | target_q8 | 90EUR 200kH/s (E / p95) | 90EUR 350kH/s (E) | Desktop WASM (3MH/s) | GPU 4GH/s |");
    println!("|---|---|---:|---:|---:|---:|---:|---:|");
    for &(label, area_e2, tier) in zones {
        let q8 = layer_creation_target_q8(area_e2, tier, &cal_cfg);
        let h = expected_hashes(q8);
        let t200 = h / 200_000.0;
        let t350 = h / 350_000.0;
        let tdesk = h / 3_000_000.0;
        let gpu = 4_000_000_000.0 / h;
        println!(
            "| {label} | {tier:?} | {:.2} | {q8} | {:.1}s / {:.1}s | {:.1}s | {:.2}s | {:.0}/s |",
            (q8 as f64) / 256.0,
            t200,
            t200 * 2.996,
            t350,
            tdesk,
            gpu
        );
    }

    println!("\n### 4B. Provisional `PowFloorsConfig::default()`:");
    let ops: &[(&str, u16)] = &[
        ("Signal (Countersign/Dispute/Vote)", floors.signal_q8),
        ("DenyEntry / DenyRevocation", floors.deny_op_q8),
        ("PointImmutable default floor", floors.point_default_q8),
        ("Report / LDI CounterClaim", floors.report_or_counter_claim_q8),
        ("Point ratchet ceiling", floors.point_ratchet_ceiling_q8),
    ];
    println!("| operation | bits | target_q8 | 90EUR 200kH/s (E / p95) | 90EUR 350kH/s (E) |");
    println!("|---|---:|---:|---:|---:|");
    for &(op, q8) in ops {
        let h = expected_hashes(q8);
        let t200 = h / 200_000.0;
        let t350 = h / 350_000.0;
        println!(
            "| {op} | {:.2} | {q8} | {:.2}s / {:.2}s | {:.2}s |",
            (q8 as f64) / 256.0,
            t200,
            t200 * 2.996,
            t350
        );
    }
    println!();
}

// ============================================================================
// Suite 5: Compaction K_verify, Bandwidth & Local-Proximity Distrust
// ============================================================================

fn binom_at_least(n: u32, k: u32, p: f64) -> f64 {
    let mut sum = 0.0;
    for i in k..=n {
        let mut c = 1.0_f64;
        for j in 0..i {
            c = c * ((n - j) as f64) / ((j + 1) as f64);
        }
        sum += c * p.powi(i as i32) * (1.0 - p).powi((n - i) as i32);
    }
    sum
}

fn suite_5_compaction_and_k_verify() {
    let gcfg = GovernanceThresholds::default();
    println!(
        "## Suite 5 — Compaction `K_verify = {}`, Bandwidth Multipliers & Local-Proximity Distrust\n",
        gcfg.k_verify_attestations
    );
    println!("| K_verify | P(all K collude, f=10%) | P(all K collude, f=25%) | P(>=K online of 8, p=0.7) | P(>=K online of 5, p=0.7) |");
    println!("|---:|---:|---:|---:|---:|");
    for k in 1u32..=5 {
        println!(
            "| {k} | {:.4}% | {:.3}% | {:.2}% | {:.2}% |",
            0.10_f64.powi(k as i32) * 100.0,
            0.25_f64.powi(k as i32) * 100.0,
            binom_at_least(8, k, 0.70) * 100.0,
            binom_at_least(5, k, 0.70) * 100.0
        );
    }

    let cases: &[(&str, &[(u64, u64)])] = &[
        ("honest_healed_late_writes", &[(0, 200), (0, 250), (0, 180)]),
        ("single_bug_one_compaction_3pct", &[(6, 200), (0, 200), (0, 200)]),
        ("sub_threshold_noise_0.5pct_on_2", &[(1, 200), (1, 200)]),
        ("chronic_mild_omission_1.5pct_on_3", &[(3, 200), (3, 200), (3, 200)]),
        ("selective_censorship_5pct_on_2", &[(10, 200), (10, 200)]),
    ];
    println!("\n| compactor case | distrusted? |");
    println!("|---|---|");
    for &(name, history) in cases {
        println!("| {name} | {} |", is_compactor_distrusted(history));
    }
    println!();
}

#[cfg(test)]
mod tests {
    use super::*;
    use geolattice_common::ranking::QuorumVerdict;

    #[test]
    fn phase3_provisional_calibration_invariants_hold() {
        let rcfg = RankingConstants::default();
        let gcfg = GovernanceThresholds::default();
        let archs = corpus_archetypes();

        // 1. Ranking separation & asymmetric future penalty
        let city = score_arch(&archs[0], &rcfg);
        let nbhd = score_arch(&archs[1], &rcfg);
        let global_in_city = score_arch(&archs[3], &rcfg);
        let spam = score_arch(&archs[4], &rcfg);
        let future_2099 = score_arch(&archs[13], &rcfg);
        assert!(city > spam * 50.0);
        assert!(nbhd > spam * 20.0);
        assert!(city > global_in_city * 200.0);
        assert!(future_2099 < city * 0.10);

        // 2. Stage-1 arrival penalty leaves organic untouched and suppresses bursts
        assert_eq!(stage1_arrival_multiplier(gcfg.stage1_arrival_soft_cap, &gcfg), 1.0);
        assert!(stage1_arrival_multiplier(64, &gcfg) < 0.02);

        // 3. Fork notice promotion & diversion (never blocks)
        assert_eq!(
            evaluate_fork_notice_promotion(0.0, 0.0, 2, 0.0, &gcfg),
            ForkNoticeDecision::NotPromoted
        );
        assert_eq!(
            evaluate_fork_notice_promotion(50.0, 1.0, 4, 0.0, &gcfg),
            ForkNoticeDecision::PromotedByScore
        );
        assert_eq!(
            evaluate_fork_notice_promotion(90.0, 50.0, 8, 0.45, &gcfg),
            ForkNoticeDecision::DivertedToQNotice("empty_dag_parents_ratio")
        );
        assert_eq!(
            evaluate_fork_notice_promotion(90.0, 1.0, 40, 0.0, &gcfg),
            ForkNoticeDecision::DivertedToQNotice("active_shards>32")
        );

        // 4. Quorums: colluding pair blocked normatively; 35x4 un-countersigned Sybils contested even on tiny_nbhd_8
        let pair_norm = 2 * normative_ack_weight(16, 4);
        assert!(pair_norm < gcfg.q_notice_min);
        assert!(pair_norm < gcfg.q_succession_min);
        assert!(pair_norm < gcfg.q_fork_min);

        let sybil35_norm = 35 * normative_ack_weight(4, 2);
        let sybil35_client = 35.0 * client_ack_effective_weight(4, 0, 2);
        for &n in &[8usize, 25, 100, 1_000] {
            assert_eq!(
                evaluate_quorum(
                    sybil35_norm,
                    sybil35_client,
                    w_active_for(n),
                    gcfg.q_succession_min,
                    gcfg.alpha_succession
                ),
                QuorumVerdict::ContestedAdvisoryFailed,
                "35x4 un-countersigned Sybils must be Contested on layer size {n}"
            );
        }

        // Honest coalitions pass across all layer sizes (50% on tiny_nbhd_8, ~35% on 25/100/1000)
        let tiny_honest_norm = 2 * normative_ack_weight(16, 5) + 2 * normative_ack_weight(6, 2);
        let tiny_honest_client =
            2.0 * client_ack_effective_weight(16, 12, 5) + 2.0 * client_ack_effective_weight(6, 3, 2);
        assert_eq!(
            evaluate_quorum(
                tiny_honest_norm,
                tiny_honest_client,
                w_active_for(8),
                gcfg.q_succession_min,
                gcfg.alpha_succession
            ),
            QuorumVerdict::Passed
        );
        for &n in &[25usize, 100, 1_000] {
            let kv = (((n / 4).max(2) as f64) * 0.45).ceil() as usize;
            let kc = (((n.saturating_sub((n / 4).max(2))) as f64) * 0.35).ceil() as usize;
            let nw = (kv as u32) * normative_ack_weight(16, 5)
                + (kc as u32) * normative_ack_weight(6, 2);
            let cw = (kv as f64) * client_ack_effective_weight(16, 12, 5)
                + (kc as f64) * client_ack_effective_weight(6, 3, 2);
            assert_eq!(
                evaluate_quorum(nw, cw, w_active_for(n), gcfg.q_succession_min, gcfg.alpha_succession),
                QuorumVerdict::Passed
            );
            assert_eq!(
                evaluate_quorum(nw, cw, w_active_for(n), gcfg.q_fork_min, gcfg.alpha_fork),
                QuorumVerdict::Passed
            );
        }

        // 5. Calibrated BLAKE3 PoW curve stays mobile-equitable (<= 23.0 bits at Global)
        let pcfg = PowCurveConfig::default();
        let nbhd_q8 = layer_creation_target_q8(100, LdiTier::Res2, &pcfg);
        let city_q8 = layer_creation_target_q8(10_000, LdiTier::Res2, &pcfg);
        let country_q8 = layer_creation_target_q8(30_000_000, LdiTier::Res1, &pcfg);
        let global_q8 = layer_creation_target_q8(51_000_000_000, LdiTier::Global, &pcfg);
        assert!(nbhd_q8 < city_q8);
        assert!(city_q8 < country_q8);
        assert!(country_q8 < global_q8);
        assert_eq!(global_q8, 23 * 256);

        let floors = PowFloorsConfig::default();
        assert!(floors.signal_q8 < floors.point_default_q8);
        assert!(floors.point_default_q8 < floors.report_or_counter_claim_q8);
        assert!(floors.report_or_counter_claim_q8 < floors.point_ratchet_ceiling_q8);
    }
}
