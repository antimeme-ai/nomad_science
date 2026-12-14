//! Wave 3 M4b Direct Oracles:
//! Exact `GRIM`, `GRIMMER` (incl. SE-mode `i128 -> BigInt` auto-promotion), `DEBIT`,
//! `BRIM`/`BRIMMER`/`BRIMMEST` (analytic demotion decomposition & canonical top-zone phantom),
//! Cronbach's alpha Gini-envelope SD floor, budgeted `CLOSURE`, deterministic `SPRITE`,
//! exact monotonic SEM `CR`/`AVE`, abstention guards, and table-global
//! `SoftwareAwareToleranceExpander`.

use std::collections::HashSet;
use std::time::Instant;

use ns_audit::stat::exact_int::{ExactInt, ExactRoundingMode, JitterPolicy, pow10_exact};
use ns_audit::stat::expander::{
    SoftwareAwareToleranceExpander, SoftwareProfile, TOOL_MASK_PYTHON_SCIPY, TableExpanderConfig,
    TableExpanderOutcome, TableRowSpec, tool_profile_bit, translate_binding_estimator_flags,
};
use ns_audit::stat::granularity::{
    BrimmestConfig, ClosureConfig, ClosureResult, DETAIL_SEARCH_BUDGET_EXHAUSTED, DispersionKind,
    ESTIMATOR_ADJUSTED_LSMEAN, ESTIMATOR_IMPUTED, ESTIMATOR_NONE, ESTIMATOR_PRORATED_OR_IRT,
    ESTIMATOR_WEIGHTED, GranularityCheckKind, GranularityConfig, GranularityKind, ScoreScaleMode,
    SpriteConfig, SpriteResult, check_alpha_gini_floor, check_brim, check_brimmer, check_brimmest,
    check_debit, check_grim, check_grimmer, check_sem_cr_ave, closure_reconstruct,
    sprite_find_witness,
};
use ns_audit::stat::guards::DdofMode;
use ns_core::flags::{
    ABSENT_BLOCK_ID, ABSENT_NUM_ID, ABSENT_SCALE_BOUND, CONF_Q16_MAX, DISP_KIND_SD,
    EST_FLAG_ADJUSTED_LSMEAN, EST_FLAG_IMPUTED, EST_FLAG_IRT_FACTOR, EST_FLAG_PRORATED,
    EST_FLAG_WEIGHTED, GRANULARITY_CONTINUOUS, GRANULARITY_INTEGER, GRANULARITY_LIKERT_MEAN,
};
use ns_core::ids::{DetectorId, DocId, RunId, ToolProfileId};
use ns_core::number::{
    Comparator, NUM_FLAG_DUAL_CHANNEL_CONFLICT, NUM_FLAG_IS_PERCENT, PROSE_CELL_ID, ReportedNumber,
    SourceChannel,
};
use ns_core::slab::{MethodsMetaRec, TableBindingRec, TableRec};
use ns_core::verdict::{EpistemicClass, UndecidableReason, VerdictKind};

fn num(mantissa: i128, scale: i16, precision_exp: i16) -> ReportedNumber {
    ReportedNumber::new(
        1,
        0,
        PROSE_CELL_ID,
        0,
        0,
        mantissa,
        scale,
        precision_exp,
        0,
        Comparator::Exact,
        SourceChannel::TextBuf,
        0,
    )
}

fn num_with_id(id: u32, mantissa: i128, scale: i16, precision_exp: i16) -> ReportedNumber {
    ReportedNumber::new(
        id,
        0,
        PROSE_CELL_ID,
        0,
        0,
        mantissa,
        scale,
        precision_exp,
        0,
        Comparator::Exact,
        SourceChannel::TextBuf,
        0,
    )
}

/// Exact rational forward rounding of `p / q` (`q > 0`) to `dp` decimal places under `mode`.
fn forward_round_rational(p: i128, q: i128, dp: u32, mode: ExactRoundingMode) -> ReportedNumber {
    assert!(q > 0);
    let scale10 = 10_i128.pow(dp);
    let scaled_num = p * scale10;
    let quot = scaled_num.div_euclid(q);
    let rem = scaled_num.rem_euclid(q);
    // scaled_num / q = quot + rem / q with 0 <= rem < q
    let two_rem = rem * 2;
    let mantissa = match mode {
        ExactRoundingMode::Floor => quot,
        ExactRoundingMode::Ceiling => {
            if rem == 0 {
                quot
            } else {
                quot + 1
            }
        }
        ExactRoundingMode::TruncateTowardZero => {
            if scaled_num >= 0 || rem == 0 {
                quot
            } else {
                quot + 1
            }
        }
        ExactRoundingMode::RoundHalfUp => {
            if two_rem >= q {
                quot + 1
            } else {
                quot
            }
        }
        ExactRoundingMode::RoundHalfDown => {
            if two_rem > q {
                quot + 1
            } else {
                quot
            }
        }
        ExactRoundingMode::RoundHalfEven => match two_rem.cmp(&q) {
            std::cmp::Ordering::Greater => quot + 1,
            std::cmp::Ordering::Less => quot,
            std::cmp::Ordering::Equal => {
                if (quot & 1) == 0 {
                    quot
                } else {
                    quot + 1
                }
            }
        },
        ExactRoundingMode::RoundHalfOdd => match two_rem.cmp(&q) {
            std::cmp::Ordering::Greater => quot + 1,
            std::cmp::Ordering::Less => quot,
            std::cmp::Ordering::Equal => {
                if (quot & 1) != 0 {
                    quot
                } else {
                    quot + 1
                }
            }
        },
        ExactRoundingMode::RoundHalfAwayFromZero | ExactRoundingMode::UpOrDown => {
            if scaled_num >= 0 {
                if two_rem >= q { quot + 1 } else { quot }
            } else if two_rem > q {
                quot + 1
            } else {
                quot
            }
        }
    };
    let s = -(dp as i16);
    num(mantissa, s, s)
}

/// Forward-rounds an exact non-negative `sqrt(num / den)` to `dp` decimal places under `mode`
/// using exact integer comparison (zero `f64` boundary drift).
fn forward_round_sqrt_rational(
    num_sq: u128,
    den_sq: u128,
    dp: u32,
    mode: ExactRoundingMode,
) -> ReportedNumber {
    assert!(den_sq > 0);
    let scale10 = 10_u128.pow(dp);
    // Compute exact integer floor k = floor(sqrt(num_sq * scale10^2 / den_sq))
    // Use ExactInt to avoid u128 overflow.
    let s10 = pow10_exact(dp);
    let s10_sq = &s10 * &s10;
    let a = &ExactInt::from_u128(num_sq) * &s10_sq;
    let b = ExactInt::from_u128(den_sq);
    // Initial guess from f64
    let approx = ((num_sq as f64 / den_sq as f64).sqrt() * (scale10 as f64)).floor();
    let mut k = ExactInt::from_u128(approx.max(0.0) as u128);
    let one = ExactInt::from_i64(1);
    while &(&(&k + &one) * &(&k + &one)) * &b <= a {
        k = &k + &one;
    }
    while &(&k * &k) * &b > a {
        k = &k - &one;
    }
    let exact_hit = &(&k * &k) * &b == a;
    // Compare true value with k + 1/2: sqrt(a/b) vs (2k + 1)/2 <=> 4*a vs (2k + 1)^2 * b
    let two_k_plus_1 = &(&k * &ExactInt::from_i64(2)) + &one;
    let lhs4 = &a * &ExactInt::from_i64(4);
    let rhs4 = &(&two_k_plus_1 * &two_k_plus_1) * &b;
    let cmp_half = lhs4.cmp(&rhs4);

    let rounded = match mode {
        ExactRoundingMode::Floor | ExactRoundingMode::TruncateTowardZero => k,
        ExactRoundingMode::Ceiling => {
            if exact_hit {
                k
            } else {
                &k + &one
            }
        }
        ExactRoundingMode::RoundHalfUp
        | ExactRoundingMode::RoundHalfAwayFromZero
        | ExactRoundingMode::UpOrDown => {
            if cmp_half != std::cmp::Ordering::Less {
                &k + &one
            } else {
                k
            }
        }
        ExactRoundingMode::RoundHalfDown => {
            if cmp_half == std::cmp::Ordering::Greater {
                &k + &one
            } else {
                k
            }
        }
        ExactRoundingMode::RoundHalfEven => match cmp_half {
            std::cmp::Ordering::Greater => &k + &one,
            std::cmp::Ordering::Less => k,
            std::cmp::Ordering::Equal => {
                if k.is_even() {
                    k
                } else {
                    &k + &one
                }
            }
        },
        ExactRoundingMode::RoundHalfOdd => match cmp_half {
            std::cmp::Ordering::Greater => &k + &one,
            std::cmp::Ordering::Less => k,
            std::cmp::Ordering::Equal => {
                if !k.is_even() {
                    k
                } else {
                    &k + &one
                }
            }
        },
    };
    let mant = rounded.to_i128().unwrap_or(0);
    let s = -(dp as i16);
    num(mant, s, s)
}

/// Forward-rounds an `f64` perturbed by `±1 ULP` to simulate IEEE-754 binary64 computation drift.
fn forward_round_f64_with_ulp_jitter(
    val: f64,
    dp: u32,
    mode: ExactRoundingMode,
    ulp_delta: i32,
) -> ReportedNumber {
    let jittered = if ulp_delta == 0 {
        val
    } else if ulp_delta > 0 {
        let mut x = val;
        for _ in 0..ulp_delta {
            x = ns_audit::stat::exact_int::next_up_f64(x);
        }
        x
    } else {
        let mut x = val;
        for _ in 0..(-ulp_delta) {
            x = ns_audit::stat::exact_int::next_down_f64(x);
        }
        x
    };
    let scale10 = 10.0_f64.powi(dp as i32);
    let scaled = jittered * scale10;
    let mant = match mode {
        ExactRoundingMode::Floor => scaled.floor() as i128,
        ExactRoundingMode::Ceiling => scaled.ceil() as i128,
        ExactRoundingMode::TruncateTowardZero => scaled.trunc() as i128,
        ExactRoundingMode::RoundHalfAwayFromZero | ExactRoundingMode::UpOrDown => {
            scaled.round() as i128
        }
        ExactRoundingMode::RoundHalfEven => scaled.round_ties_even() as i128,
        ExactRoundingMode::RoundHalfUp => (scaled + 0.5).floor() as i128,
        ExactRoundingMode::RoundHalfDown => (scaled - 0.5).ceil() as i128,
        ExactRoundingMode::RoundHalfOdd => {
            let f = scaled.floor();
            let frac = scaled - f;
            if (frac - 0.5).abs() == 0.0 {
                let fi = f as i128;
                if (fi & 1) != 0 { fi } else { fi + 1 }
            } else {
                scaled.round() as i128
            }
        }
    };
    let s = -(dp as i16);
    num(mant, s, s)
}

fn exact_ss_and_sum(sample: &[i64]) -> (i128, u128) {
    let n = sample.len() as i128;
    let s: i128 = sample.iter().map(|&v| i128::from(v)).sum();
    let q: i128 = sample.iter().map(|&v| i128::from(v) * i128::from(v)).sum();
    // n * SS = n * Q - S^2 >= 0
    let n_ss = (n * q - s * s) as u128;
    (s, n_ss)
}

// ============================================================================
// 1. 15+ Mode Forward-Rounding Model Oracle (GRIM + GRIMMER SD/SE/Variance)
// ============================================================================

#[test]
fn oracle_15_mode_forward_rounding_grim_and_grimmer_zero_fp_and_detection() {
    let modes = [
        ExactRoundingMode::RoundHalfUp,
        ExactRoundingMode::RoundHalfDown,
        ExactRoundingMode::RoundHalfEven,
        ExactRoundingMode::RoundHalfOdd,
        ExactRoundingMode::RoundHalfAwayFromZero,
        ExactRoundingMode::TruncateTowardZero,
        ExactRoundingMode::Floor,
        ExactRoundingMode::Ceiling,
    ];

    // Diverse real integer multisets including ties (.x5), small-N (N=3, 4), and Likert scales
    let samples: &[&[i64]] = &[
        &[1, 2, 3, 4, 5, 6, 7, 2],                         // N = 8 (exact .75 / .5 ties!)
        &[1, 1, 2, 3, 4, 5, 6, 7, 7, 4],                   // N = 10
        &[1, 2, 2, 3, 3, 4, 5, 6, 7, 7, 5, 2],             // N = 12
        &[2, 2, 3, 4, 5, 6, 7, 7, 1, 1, 4, 5, 6, 3, 2],    // N = 15
        &[1, 4, 7],                                        // N = 3 (Loeschian check)
        &[1, 2, 5, 7],                                     // N = 4 (Legendre 3-square check)
        &[1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 5, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7], // N = 25 (4.52 IEEE-754 trap!)
    ];

    // Part A: 0% false rejections across ALL 8 exact modes (JitterPolicy::None)
    //         + ALL 8 modes with ±1 ULP binary64 jitter (16 total configurations!)
    for &mode in &modes {
        for &jitter in &[JitterPolicy::None, JitterPolicy::Binary64Ulps(1)] {
            let cfg = GranularityConfig {
                rounding: mode,
                jitter,
                ddof: DdofMode::Sample,
                require_min_n_5: false,
                check_dual_channel_conflict: true,
            };

            for sample in samples {
                let n = sample.len() as u64;
                let (s, n_ss) = exact_ss_and_sum(sample);

                for dp in [2u32, 3u32] {
                    let mean_rep = match jitter {
                        JitterPolicy::None => forward_round_rational(s, n as i128, dp, mode),
                        JitterPolicy::Binary64Ulps(_) => {
                            forward_round_f64_with_ulp_jitter(s as f64 / n as f64, dp, mode, 1)
                        }
                    };

                    // GRIM must NEVER falsely reject valid data
                    let grim_v = check_grim(
                        &mean_rep,
                        Some(n),
                        Some(1),
                        GranularityKind::Integer,
                        ESTIMATOR_NONE,
                        cfg,
                    );
                    assert_eq!(
                        grim_v.verdict,
                        VerdictKind::Consistent,
                        "GRIM false positive on mode={mode:?}, jitter={jitter:?}, n={n}, dp={dp}, sample={sample:?}"
                    );
                    let sum_range = grim_v
                        .feasible_sums
                        .as_ref()
                        .expect("GRIM must return feasible_sums");
                    assert!(
                        ExactInt::from_i128(s) >= sum_range.s_min
                            && ExactInt::from_i128(s) <= sum_range.s_max,
                        "True sum {s} outside GRIM feasible_sums {sum_range:?}"
                    );

                    // Sample SD: s^2 = n_ss / (n * (n - 1))
                    let sd_den = (n as u128) * ((n - 1) as u128);
                    let sd_rep = match jitter {
                        JitterPolicy::None => forward_round_sqrt_rational(n_ss, sd_den, dp, mode),
                        JitterPolicy::Binary64Ulps(_) => forward_round_f64_with_ulp_jitter(
                            (n_ss as f64 / sd_den as f64).sqrt(),
                            dp,
                            mode,
                            -1,
                        ),
                    };
                    let grimmer_sd = check_grimmer(
                        &mean_rep,
                        &sd_rep,
                        Some(n),
                        Some(1),
                        GranularityKind::Integer,
                        DispersionKind::Sd,
                        ESTIMATOR_NONE,
                        cfg,
                    );
                    assert_eq!(
                        grimmer_sd.verdict,
                        VerdictKind::Consistent,
                        "GRIMMER(SD) false positive on mode={mode:?}, jitter={jitter:?}, n={n}, dp={dp}"
                    );

                    // Sample SE: se^2 = n_ss / (n^2 * (n - 1))
                    let se_den = (n as u128) * (n as u128) * ((n - 1) as u128);
                    let se_rep = match jitter {
                        JitterPolicy::None => forward_round_sqrt_rational(n_ss, se_den, dp, mode),
                        JitterPolicy::Binary64Ulps(_) => forward_round_f64_with_ulp_jitter(
                            (n_ss as f64 / se_den as f64).sqrt(),
                            dp,
                            mode,
                            1,
                        ),
                    };
                    let grimmer_se = check_grimmer(
                        &mean_rep,
                        &se_rep,
                        Some(n),
                        Some(1),
                        GranularityKind::Integer,
                        DispersionKind::Se,
                        ESTIMATOR_NONE,
                        cfg,
                    );
                    assert_eq!(
                        grimmer_se.verdict,
                        VerdictKind::Consistent,
                        "GRIMMER(SE) false positive on mode={mode:?}, jitter={jitter:?}, n={n}, dp={dp}"
                    );

                    // Sample Variance: var = n_ss / (n * (n - 1))
                    let var_rep = match jitter {
                        JitterPolicy::None => {
                            forward_round_rational(n_ss as i128, sd_den as i128, dp, mode)
                        }
                        JitterPolicy::Binary64Ulps(_) => forward_round_f64_with_ulp_jitter(
                            n_ss as f64 / sd_den as f64,
                            dp,
                            mode,
                            1,
                        ),
                    };
                    let grimmer_var = check_grimmer(
                        &mean_rep,
                        &var_rep,
                        Some(n),
                        Some(1),
                        GranularityKind::Integer,
                        DispersionKind::Variance,
                        ESTIMATOR_NONE,
                        cfg,
                    );
                    assert_eq!(
                        grimmer_var.verdict,
                        VerdictKind::Consistent,
                        "GRIMMER(Var) false positive on mode={mode:?}, jitter={jitter:?}, n={n}, dp={dp}"
                    );
                }
            }
        }
    }

    // Part B: 100% detection on perturbed impossible means & SDs across all 8 rounding modes!
    // For N = 12, possible 2-dp means are multiples of 1/12 = 0.0833..., so 3.04 is impossible!
    // Wait: for Floor/Ceiling/Truncate, 3.04 has width 0.01 ([3.04, 3.05)), still misses 3.00 and 3.0833!
    let impossible_mean = num(304, -2, -2);
    for &mode in &modes {
        let cfg = GranularityConfig {
            rounding: mode,
            jitter: JitterPolicy::Binary64Ulps(1),
            ddof: DdofMode::Sample,
            require_min_n_5: false,
            check_dual_channel_conflict: true,
        };
        let v = check_grim(
            &impossible_mean,
            Some(12),
            Some(1),
            GranularityKind::Integer,
            ESTIMATOR_NONE,
            cfg,
        );
        assert_eq!(
            v.verdict,
            VerdictKind::Inconsistent,
            "GRIM failed to catch impossible mean 3.04 (N=12) under {mode:?}"
        );
        assert_eq!(v.epistemic_class, EpistemicClass::ExactMathImpossibility);
    }

    // Allard (2018) floor-miss case: x = 3.6, sd = 0.2, n = 11 -> S = 40 requires Q >= 148,
    // which gives SD >= sqrt((148 - 1600/11)/10) = 0.5045 >> 0.2! Impossible under all modes.
    let allard_mean = num(36, -1, -1);
    let allard_sd = num(2, -1, -1);
    for &mode in &modes {
        let cfg = GranularityConfig {
            rounding: mode,
            jitter: JitterPolicy::None,
            ddof: DdofMode::Sample,
            require_min_n_5: false,
            check_dual_channel_conflict: true,
        };
        // Note: N = 11 >= 10^1 so GRIM is vacuous, yet GRIMMER still proves SD = 0.2 impossible!
        let v = check_grimmer(
            &allard_mean,
            &allard_sd,
            Some(11),
            Some(1),
            GranularityKind::Integer,
            DispersionKind::Sd,
            ESTIMATOR_NONE,
            cfg,
        );
        assert_eq!(
            v.verdict,
            VerdictKind::Inconsistent,
            "GRIMMER failed to catch Allard floor impossibility (3.6, 0.2, N=11) under {mode:?}"
        );
        assert_eq!(v.epistemic_class, EpistemicClass::ExactMathImpossibility);
    }

    // GRIMMER parity violation: N = 10, M = 3.10 (S = 31, odd), SD = 0.30 (exact 2 dp).
    // Wait: S = 31 -> q = 3, r = 1, Q_min_shifted = 1 -> s_min = sqrt((1 - 0.1)/9) = 0.3162...
    // For parity specifically: N = 5, M = 3.00 (S = 15, odd), SD = 0.50 ->
    // s^2 * 4 in [4*0.495^2, 4*0.505^2] = [0.9801, 1.0201] -> only Q_shifted = 1!
    // Wait: r = 0 (even), so Q_shifted MUST be even, yet only Q_shifted = 1 fits! Parity impossible!
    let parity_mean = num(300, -2, -2);
    let parity_sd = num(50, -2, -2);
    let parity_v = check_grimmer(
        &parity_mean,
        &parity_sd,
        Some(5),
        Some(1),
        GranularityKind::Integer,
        DispersionKind::Sd,
        ESTIMATOR_NONE,
        GranularityConfig::default(),
    );
    assert_eq!(parity_v.verdict, VerdictKind::Inconsistent);
    assert_eq!(parity_v.epistemic_class, EpistemicClass::ExactMathImpossibility);
}

// ============================================================================
// 2. Exhaustive Small-(N, W) Multiset Oracle vs BRIMMEST & CLOSURE +
//    Canonical Top-Zone Phantom (1..=7, N = 25, M = 4.00, SD = 2.94)
// ============================================================================

fn enumerate_multisets(n: usize, lo: i64, hi: i64, cur: &mut Vec<i64>, out: &mut Vec<Vec<i64>>) {
    if cur.len() == n {
        out.push(cur.clone());
        return;
    }
    let start = cur.last().copied().unwrap_or(lo);
    for v in start..=hi {
        cur.push(v);
        enumerate_multisets(n, lo, hi, cur, out);
        cur.pop();
    }
}

#[test]
fn oracle_exhaustive_small_nw_brimmest_and_closure_plus_canonical_phantom() {
    // Part A: Exhaustive enumeration of ALL integer multisets for N = 6 on scale 1..=5
    // C(6 + 4, 4) = 210 distinct multisets.
    let n = 6u64;
    let lo = 1i64;
    let hi = 5i64;
    let mut all_multisets = Vec::new();
    enumerate_multisets(n as usize, lo, hi, &mut Vec::new(), &mut all_multisets);
    assert_eq!(all_multisets.len(), 210);

    let mode = ExactRoundingMode::RoundHalfEven;
    let cfg = GranularityConfig {
        rounding: mode,
        jitter: JitterPolicy::None,
        ddof: DdofMode::Sample,
        require_min_n_5: false,
        check_dual_channel_conflict: true,
    };

    let mut attainable_pairs: HashSet<(i128, i128)> = HashSet::new();
    for ms in &all_multisets {
        let (s, n_ss) = exact_ss_and_sum(ms);
        let m_rep = forward_round_rational(s, n as i128, 2, mode);
        let sd_rep = forward_round_sqrt_rational(n_ss, (n as u128) * ((n - 1) as u128), 2, mode);
        attainable_pairs.insert((m_rep.mantissa_i128(), sd_rep.mantissa_i128()));

        // BRIMMEST must have 0% FP on every single real multiset!
        let bv = check_brimmest(
            &m_rep,
            &sd_rep,
            Some(n),
            lo,
            hi,
            Some(1),
            DispersionKind::Sd,
            ESTIMATOR_NONE,
            BrimmestConfig {
                granularity: cfg,
                ..BrimmestConfig::default()
            },
        );
        assert_eq!(
            bv.verdict,
            VerdictKind::Consistent,
            "BRIMMEST falsely rejected attainable multiset {ms:?} -> M={}, SD={}",
            m_rep.mantissa_i128(),
            sd_rep.mantissa_i128()
        );
    }

    // Differential check: sweep all grid SD values around M = 3.00 (S = 18) for N = 6, 1..=5,
    // verifying BRIMMEST matches exact exhaustive ground truth 100% AND CLOSURE agrees 100%!
    let m300 = num(300, -2, -2);
    for sd_cents in 0..=250_i128 {
        let sd_rep = num(sd_cents, -2, -2);
        let truth_possible = attainable_pairs.contains(&(300, sd_cents));
        let bv = check_brimmest(
            &m300,
            &sd_rep,
            Some(n),
            lo,
            hi,
            Some(1),
            DispersionKind::Sd,
            ESTIMATOR_NONE,
            BrimmestConfig {
                granularity: cfg,
                ..BrimmestConfig::default()
            },
        );
        let expected_verdict = if truth_possible {
            VerdictKind::Consistent
        } else {
            VerdictKind::Inconsistent
        };
        assert_eq!(
            bv.verdict, expected_verdict,
            "BRIMMEST disagreed with exhaustive truth at N=6, 1..=5, M=3.00, SD={sd_cents}/100"
        );

        let cr = closure_reconstruct(
            &m300,
            &sd_rep,
            n,
            lo,
            hi,
            1,
            DispersionKind::Sd,
            cfg,
            ClosureConfig {
                max_nodes: 50_000,
                max_solutions: 4,
            },
        );
        if truth_possible {
            assert!(
                matches!(cr, ClosureResult::Feasible { ref witnesses, .. } if !witnesses.is_empty()),
                "CLOSURE missed attainable witness at SD={sd_cents}/100: {cr:?}"
            );
        } else {
            assert!(
                matches!(cr, ClosureResult::InfeasibleProven { .. }),
                "CLOSURE failed to prove infeasibility at SD={sd_cents}/100: {cr:?}"
            );
        }
    }

    // Part B: Canonical top-zone phantom: 1..=7, N = 25, M = 4.00, SD = 2.94!
    // Must PASS GRIM, PASS GRIMMER, PASS BRIM (Popoviciu/Structure-S), PASS BRIMMER,
    // yet FAIL BRIMMEST with ExactMathImpossibility!
    let m_phantom = num(400, -2, -2);
    let sd_phantom = num(294, -2, -2);
    let cfg_exact = GranularityConfig {
        rounding: ExactRoundingMode::UpOrDown,
        jitter: JitterPolicy::None,
        ddof: DdofMode::Sample,
        require_min_n_5: false,
        check_dual_channel_conflict: true,
    };

    assert_eq!(
        check_grim(
            &m_phantom,
            Some(25),
            Some(1),
            GranularityKind::Integer,
            ESTIMATOR_NONE,
            cfg_exact
        )
        .verdict,
        VerdictKind::Consistent,
        "Phantom must pass GRIM"
    );
    assert_eq!(
        check_grimmer(
            &m_phantom,
            &sd_phantom,
            Some(25),
            Some(1),
            GranularityKind::Integer,
            DispersionKind::Sd,
            ESTIMATOR_NONE,
            cfg_exact
        )
        .verdict,
        VerdictKind::Consistent,
        "Phantom must pass GRIMMER"
    );
    assert_eq!(
        check_brim(
            &m_phantom,
            &sd_phantom,
            Some(25),
            1,
            7,
            DispersionKind::Sd,
            ESTIMATOR_NONE,
            cfg_exact
        )
        .verdict,
        VerdictKind::Consistent,
        "Phantom must pass continuous BRIM / Structure-S"
    );
    assert_eq!(
        check_brimmer(
            &m_phantom,
            &sd_phantom,
            Some(25),
            1,
            7,
            Some(1),
            DispersionKind::Sd,
            ESTIMATOR_NONE,
            cfg_exact
        )
        .verdict,
        VerdictKind::Consistent,
        "Phantom must pass BRIMMER (Q_min/Q_max + parity)"
    );

    let brimmest_phantom = check_brimmest(
        &m_phantom,
        &sd_phantom,
        Some(25),
        1,
        7,
        Some(1),
        DispersionKind::Sd,
        ESTIMATOR_NONE,
        BrimmestConfig {
            granularity: cfg_exact,
            ..BrimmestConfig::default()
        },
    );
    assert_eq!(
        brimmest_phantom.verdict,
        VerdictKind::Inconsistent,
        "BRIMMEST MUST prove canonical top-zone phantom (1..=7, N=25, M=4.00, SD=2.94) impossible!"
    );
    assert_eq!(
        brimmest_phantom.epistemic_class,
        EpistemicClass::ExactMathImpossibility
    );
    assert_eq!(brimmest_phantom.check_kind, GranularityCheckKind::Brimmest);

    // Neighboring values SD = 2.93 and SD = 3.00 MUST PASS BRIMMEST!
    for sd_ok in [num(293, -2, -2), num(300, -2, -2)] {
        let v_ok = check_brimmest(
            &m_phantom,
            &sd_ok,
            Some(25),
            1,
            7,
            Some(1),
            DispersionKind::Sd,
            ESTIMATOR_NONE,
            BrimmestConfig {
                granularity: cfg_exact,
                ..BrimmestConfig::default()
            },
        );
        assert_eq!(
            v_ok.verdict,
            VerdictKind::Consistent,
            "Valid neighbor SD={} must pass BRIMMEST",
            sd_ok.mantissa_i128()
        );
    }
}

// ============================================================================
// 3. Exact DEBIT Oracle (Binary {0, 1})
// ============================================================================

#[test]
fn oracle_debit_binary_consistency_and_detection() {
    let n = 10u64;
    let cfg = GranularityConfig {
        rounding: ExactRoundingMode::RoundHalfEven,
        jitter: JitterPolicy::None,
        ddof: DdofMode::Sample,
        require_min_n_5: false,
        check_dual_channel_conflict: true,
    };

    // Every valid (k/N, sample_sd(k, N)) for k = 0..=10 MUST pass!
    for k in 0..=n {
        let m_rep = forward_round_rational(k as i128, n as i128, 2, ExactRoundingMode::RoundHalfEven);
        let spread = (k as u128) * ((n - k) as u128);
        let den = (n as u128) * ((n - 1) as u128);
        let sd_rep = forward_round_sqrt_rational(spread, den, 2, ExactRoundingMode::RoundHalfEven);

        let v = check_debit(&m_rep, &sd_rep, Some(n), DispersionKind::Sd, ESTIMATOR_NONE, cfg);
        assert_eq!(
            v.verdict,
            VerdictKind::Consistent,
            "DEBIT falsely rejected valid binary (k={k}, N={n})"
        );
    }

    // Impossible binary pair: N = 10, M = 0.50 (k = 5 -> exact sample SD = sqrt(25/90) = 0.5270...),
    // reported SD = 0.40 is strictly impossible!
    let v_bad = check_debit(
        &num(50, -2, -2),
        &num(40, -2, -2),
        Some(10),
        DispersionKind::Sd,
        ESTIMATOR_NONE,
        GranularityConfig::default(),
    );
    assert_eq!(v_bad.verdict, VerdictKind::Inconsistent);
    assert_eq!(v_bad.epistemic_class, EpistemicClass::ExactMathImpossibility);
    assert_eq!(v_bad.check_kind, GranularityCheckKind::Debit);

    // Population ddof=0 check: for k = 5, N = 10, pop SD = 0.50 exactly!
    let cfg_pop = GranularityConfig {
        ddof: DdofMode::Population,
        ..cfg
    };
    assert_eq!(
        check_debit(
            &num(50, -2, -2),
            &num(50, -2, -2),
            Some(10),
            DispersionKind::Sd,
            ESTIMATOR_NONE,
            cfg_pop
        )
        .verdict,
        VerdictKind::Consistent
    );
    // Same (0.50, 0.50) at N = 10 MUST fail under Sample ddof=1 (since sample SD = 0.527)!
    assert_eq!(
        check_debit(
            &num(50, -2, -2),
            &num(50, -2, -2),
            Some(10),
            DispersionKind::Sd,
            ESTIMATOR_NONE,
            cfg
        )
        .verdict,
        VerdictKind::Inconsistent
    );
}

// ============================================================================
// 4. SE-Mode i128 Overflow Auto-Promotion Oracle (ExactInt::Big)
// ============================================================================

#[test]
fn oracle_grimmer_se_mode_i128_overflow_auto_promotes_cleanly() {
    // Choose large N = 1_000_000 and precision_exp = -10 in SE mode:
    // D = N * (N - 1) ~ 10^12, den^2 = (2 * 10^10)^2 = 4 * 10^20,
    // N * D * (num^2) easily exceeds i128::MAX (~1.7 * 10^38)!
    let n = 1_000_000u64;
    // Exact synthetic integer sample: 500_000 zeros and 500_000 ones ->
    // mean = 0.5000000000, variance = 500000^2 / (1000000 * 999999) = 250000 / 999999
    // SE = sqrt(250000 / (1000000 * 999999)) = 0.0005000002500001875...
    let mean_rep = num(5_000_000_000, -10, -10);
    let se_valid = num(5_000_003, -10, -10); // 0.0005000003 (within 0.5e-10 of 0.000500000250...)
    let cfg = GranularityConfig {
        rounding: ExactRoundingMode::UpOrDown,
        jitter: JitterPolicy::None,
        ddof: DdofMode::Sample,
        require_min_n_5: false,
        check_dual_channel_conflict: true,
    };

    let v_ok = check_grimmer(
        &mean_rep,
        &se_valid,
        Some(n),
        Some(1),
        GranularityKind::Integer,
        DispersionKind::Se,
        ESTIMATOR_NONE,
        cfg,
    );
    assert_eq!(
        v_ok.verdict,
        VerdictKind::Consistent,
        "Valid high-precision SE with BigInt promotion must pass cleanly: {v_ok:?}"
    );

    // Impossible tiny SE for mean = 0.5000000000 (S = 500_000, r = 500_000):
    // Minimum integer SS is r - r^2/N = 250_000, so SE_min >= 0.00050000025...
    // Reporting SE = 0.0001000000 is strictly below the integer floor!
    let se_impossible = num(1_000_000, -10, -10);
    let v_bad = check_grimmer(
        &mean_rep,
        &se_impossible,
        Some(n),
        Some(1),
        GranularityKind::Integer,
        DispersionKind::Se,
        ESTIMATOR_NONE,
        cfg,
    );
    assert_eq!(
        v_bad.verdict,
        VerdictKind::Inconsistent,
        "High-precision SE below integer floor must be caught via BigInt auto-promotion: {v_bad:?}"
    );
    assert_eq!(v_bad.epistemic_class, EpistemicClass::ExactMathImpossibility);
}

// ============================================================================
// 5. Cronbach's Alpha Gini-Envelope Floor & Deterministic SPRITE / Budgeted CLOSURE
// ============================================================================

#[test]
fn oracle_cronbach_alpha_gini_floor_and_deterministic_sprite_and_budget() {
    // Part A: Cronbach's alpha Gini-envelope SD floor.
    // 3-item 1-5 scale (sum score in [3, 15]), N = 20, whole-number sum-score mean = 9.00,
    // reported Cronbach's alpha = 0.90 -> design factor m = 1 / (1 - (2/3)*0.90) = 2.5!
    // Unbounded GRIMMER allows SD = 0.00 at whole-number mean 9.00,
    // yet alpha = 0.90 strictly requires SD >> 0.10!
    let mean_sum = num(900, -2, -2);
    let sd_too_low = num(10, -2, -2); // SD = 0.10 (impossible with alpha = 0.90!)
    let alpha_high = num(90, -2, -2);

    let v_alpha_bad = check_alpha_gini_floor(
        &mean_sum,
        &sd_too_low,
        &alpha_high,
        Some(20),
        3,
        1,
        5,
        ScoreScaleMode::SumScore,
        ESTIMATOR_NONE,
        GranularityConfig::default(),
        200_000,
    );
    assert_eq!(
        v_alpha_bad.verdict,
        VerdictKind::Inconsistent,
        "Alpha Gini floor must catch impossibly low SD=0.10 at alpha=0.90: {v_alpha_bad:?}"
    );
    assert_eq!(
        v_alpha_bad.epistemic_class,
        EpistemicClass::ExactMathImpossibility
    );

    // Valid high SD = 3.50 with alpha = 0.90 MUST pass!
    let sd_valid = num(350, -2, -2);
    let v_alpha_ok = check_alpha_gini_floor(
        &mean_sum,
        &sd_valid,
        &alpha_high,
        Some(20),
        3,
        1,
        5,
        ScoreScaleMode::SumScore,
        ESTIMATOR_NONE,
        GranularityConfig::default(),
        200_000,
    );
    assert_eq!(
        v_alpha_ok.verdict,
        VerdictKind::Consistent,
        "Valid SD=3.50 at alpha=0.90 must pass: {v_alpha_ok:?}"
    );

    // Part B: Deterministic SPRITE witness finder (identical witness across repeated runs!)
    // Note: For N = 30, M = 4.00 (S_z = 90, even), Q_z = 336 (SS = 66) gives SD = sqrt(66/29) = 1.5086 -> 1.51!
    // (Whereas SD = 1.50 forces Q_z = 335, which is parity-impossible!)
    let m_target = num(400, -2, -2);
    let sd_target = num(151, -2, -2);
    let cfg = GranularityConfig {
        rounding: ExactRoundingMode::UpOrDown,
        jitter: JitterPolicy::None,
        ddof: DdofMode::Sample,
        require_min_n_5: false,
        check_dual_channel_conflict: true,
    };
    let sprite_cfg = SpriteConfig {
        max_steps: 50_000,
        max_restarts: 32,
    };
    let r1 = sprite_find_witness(&m_target, &sd_target, 30, 1, 7, 1, DispersionKind::Sd, cfg, sprite_cfg);
    let r2 = sprite_find_witness(&m_target, &sd_target, 30, 1, 7, 1, DispersionKind::Sd, cfg, sprite_cfg);
    assert_eq!(r1, r2, "SPRITE witness finder must be 100% deterministic");
    match &r1 {
        SpriteResult::Found { witness, .. } => {
            assert_eq!(witness.len(), 30);
            assert!(witness.iter().all(|&x| (1..=7).contains(&x)));
            let mean = witness.iter().sum::<i64>() as f64 / 30.0;
            let var = witness.iter().map(|&x| (x as f64 - mean).powi(2)).sum::<f64>() / 29.0;
            let sd = var.sqrt();
            assert!((mean - 4.00).abs() <= 0.005 + 1e-12);
            assert!((sd - 1.51).abs() <= 0.005 + 1e-12);
        }
        other => panic!("Expected SPRITE witness to be found, got {other:?}"),
    }

    // SPRITE budget exhaustion on an impossible target MUST return BudgetExhausted -> Undecidable
    // (NEVER ExactMathImpossibility from a stochastic heuristic!)
    let r_exhaust = sprite_find_witness(
        &num(400, -2, -2),
        &num(294, -2, -2),
        25,
        1,
        7,
        1,
        DispersionKind::Sd,
        cfg,
        SpriteConfig {
            max_steps: 200,
            max_restarts: 2,
        },
    );
    assert!(matches!(r_exhaust, SpriteResult::BudgetExhausted { .. }));
    let v_sprite_exhaust = r_exhaust.to_verdict();
    assert_eq!(v_sprite_exhaust.verdict, VerdictKind::Undecidable);
    assert_eq!(v_sprite_exhaust.epistemic_class, EpistemicClass::AdvisoryReview);

    // CLOSURE tiny budget exhaustion MUST return BudgetExhausted -> Undecidable (NEVER Inconsistent!)
    let c_exhaust = closure_reconstruct(
        &num(400, -2, -2),
        &num(150, -2, -2),
        40,
        1,
        7,
        1,
        DispersionKind::Sd,
        cfg,
        ClosureConfig {
            max_nodes: 3,
            max_solutions: 1,
        },
    );
    assert!(
        matches!(c_exhaust, ClosureResult::BudgetExhausted { .. }),
        "Expected CLOSURE BudgetExhausted with max_nodes=3, got {c_exhaust:?}"
    );
    let v_closure_exhaust = c_exhaust.to_verdict();
    assert_eq!(v_closure_exhaust.verdict, VerdictKind::Undecidable);
    assert_eq!(
        v_closure_exhaust.epistemic_class,
        EpistemicClass::AdvisoryReview
    );
}

// ============================================================================
// 6. Abstention Oracles (NonLatticeEstimator, MissingGranularity, Automatic n < 5, Coarse)
// ============================================================================

#[test]
fn oracle_abstention_guards_emit_undecidable_zero_violations() {
    let bad_mean = num(304, -2, -2); // Would fail GRIM if not abstained!
    let bad_sd = num(10, -2, -2);

    // 1. NonLatticeEstimator (weighted / imputed / adjusted LS-mean) -> Undecidable(NonLatticeEstimator)
    for flags in [ESTIMATOR_WEIGHTED, ESTIMATOR_IMPUTED, ESTIMATOR_ADJUSTED_LSMEAN] {
        let v = check_grim(
            &bad_mean,
            Some(12),
            Some(1),
            GranularityKind::Integer,
            flags,
            GranularityConfig::default(),
        );
        assert_eq!(v.verdict, VerdictKind::Undecidable);
        assert_eq!(v.undecidable_reason, UndecidableReason::NonLatticeEstimator);
        assert_eq!(v.epistemic_class, EpistemicClass::AdvisoryReview);

        let vg = check_grimmer(
            &bad_mean,
            &bad_sd,
            Some(12),
            Some(1),
            GranularityKind::Integer,
            DispersionKind::Sd,
            flags,
            GranularityConfig::default(),
        );
        assert_eq!(vg.verdict, VerdictKind::Undecidable);
        assert_eq!(vg.undecidable_reason, UndecidableReason::NonLatticeEstimator);
    }

    // 2. MissingGranularity (unknown N, unknown items, or Unknown granularity)
    let v_no_n = check_grim(
        &bad_mean,
        None,
        Some(1),
        GranularityKind::Integer,
        ESTIMATOR_NONE,
        GranularityConfig::default(),
    );
    assert_eq!(v_no_n.verdict, VerdictKind::Undecidable);
    assert_eq!(v_no_n.undecidable_reason, UndecidableReason::MissingGranularity);

    let v_no_items = check_grim(
        &bad_mean,
        Some(12),
        None,
        GranularityKind::Integer,
        ESTIMATOR_NONE,
        GranularityConfig::default(),
    );
    assert_eq!(v_no_items.verdict, VerdictKind::Undecidable);
    assert_eq!(
        v_no_items.undecidable_reason,
        UndecidableReason::MissingGranularity
    );

    let v_unknown_gran = check_grim(
        &bad_mean,
        Some(12),
        Some(1),
        GranularityKind::Unknown,
        ESTIMATOR_NONE,
        GranularityConfig::default(),
    );
    assert_eq!(v_unknown_gran.verdict, VerdictKind::Undecidable);
    assert_eq!(
        v_unknown_gran.undecidable_reason,
        UndecidableReason::MissingGranularity
    );

    // 3. Automatic table mode `require_min_n_5 = true` with n = 4 -> Undecidable (0 violations),
    //    whereas explicit direct call `require_min_n_5 = false` still tests n = 4!
    let auto_cfg = GranularityConfig {
        require_min_n_5: true,
        ..GranularityConfig::default()
    };
    let v_auto_small = check_grim(
        &num(310, -2, -2), // impossible for N=4 (multiples of 0.25 only)
        Some(4),
        Some(1),
        GranularityKind::Integer,
        ESTIMATOR_NONE,
        auto_cfg,
    );
    assert_eq!(v_auto_small.verdict, VerdictKind::Undecidable);
    assert_eq!(v_auto_small.epistemic_class, EpistemicClass::AdvisoryReview);

    let v_direct_small = check_grim(
        &num(310, -2, -2),
        Some(4),
        Some(1),
        GranularityKind::Integer,
        ESTIMATOR_NONE,
        GranularityConfig::default(),
    );
    assert_eq!(v_direct_small.verdict, VerdictKind::Inconsistent);

    // 4. Vacuous / insufficient granularity: N * k >= 10^(-p) (N = 120, k = 1, p = -2)
    let v_coarse = check_grim(
        &num(345, -2, -2),
        Some(120),
        Some(1),
        GranularityKind::Integer,
        ESTIMATOR_NONE,
        GranularityConfig::default(),
    );
    assert_eq!(v_coarse.verdict, VerdictKind::Undecidable);
    assert_eq!(v_coarse.undecidable_reason, UndecidableReason::CoarseLatticeDigits);

    // 5. Dual-channel digit conflict -> Undecidable(DualChannelDigitConflict)
    let mut conflict_num = bad_mean;
    conflict_num.num_flags |= NUM_FLAG_DUAL_CHANNEL_CONFLICT;
    let v_conflict = check_grim(
        &conflict_num,
        Some(12),
        Some(1),
        GranularityKind::Integer,
        ESTIMATOR_NONE,
        GranularityConfig::default(),
    );
    assert_eq!(v_conflict.verdict, VerdictKind::Undecidable);
    assert_eq!(
        v_conflict.undecidable_reason,
        UndecidableReason::DualChannelDigitConflict
    );
}

// ============================================================================
// 7. Exact Monotonic SEM Measurement-Model CR / AVE Oracle
// ============================================================================

#[test]
fn oracle_sem_cr_ave_exact_monotonic_bounds() {
    // Standardized loadings: 0.72, 0.81, 0.78, 0.85
    // Exact: sum(l) = 3.16, sum(l)^2 = 9.9856, sum(l^2) = 2.5054, sum(1 - l^2) = 1.4946
    // CR = 9.9856 / (9.9856 + 1.4946) = 0.8698106... -> 0.87
    // AVE = 2.5054 / 4 = 0.62635 -> 0.63
    let loadings = [
        num(72, -2, -2),
        num(81, -2, -2),
        num(78, -2, -2),
        num(85, -2, -2),
    ];

    let ok = check_sem_cr_ave(
        &loadings,
        Some(&num(87, -2, -2)),
        Some(&num(63, -2, -2)),
        ExactRoundingMode::UpOrDown,
        JitterPolicy::Binary64Ulps(1),
    );
    assert_eq!(ok.verdict, VerdictKind::Consistent);
    assert_eq!(ok.cr_consistent, Some(true));
    assert_eq!(ok.ave_consistent, Some(true));

    // Tampered CR = 0.95 -> ExactMathImpossibility!
    let bad_cr = check_sem_cr_ave(
        &loadings,
        Some(&num(95, -2, -2)),
        Some(&num(63, -2, -2)),
        ExactRoundingMode::UpOrDown,
        JitterPolicy::Binary64Ulps(1),
    );
    assert_eq!(bad_cr.verdict, VerdictKind::Inconsistent);
    assert_eq!(bad_cr.epistemic_class, EpistemicClass::ExactMathImpossibility);
    assert_eq!(bad_cr.cr_consistent, Some(false));
    assert_eq!(bad_cr.ave_consistent, Some(true));

    // Tampered AVE = 0.80 -> ExactMathImpossibility!
    let bad_ave = check_sem_cr_ave(
        &loadings,
        Some(&num(87, -2, -2)),
        Some(&num(80, -2, -2)),
        ExactRoundingMode::UpOrDown,
        JitterPolicy::Binary64Ulps(1),
    );
    assert_eq!(bad_ave.verdict, VerdictKind::Inconsistent);
    assert_eq!(
        bad_ave.epistemic_class,
        EpistemicClass::ExactMathImpossibility
    );
    assert_eq!(bad_ave.cr_consistent, Some(true));
    assert_eq!(bad_ave.ave_consistent, Some(false));

    // Too few loadings (k = 1) -> Undecidable!
    let too_few = check_sem_cr_ave(
        &[num(80, -2, -2)],
        Some(&num(80, -2, -2)),
        None,
        ExactRoundingMode::UpOrDown,
        JitterPolicy::None,
    );
    assert_eq!(too_few.verdict, VerdictKind::Undecidable);
}

// ============================================================================
// 8. Table-Global SoftwareAwareToleranceExpander Oracles
// ============================================================================

fn binary_row(row_idx: u32, n: u64, k_ones: u64, ddof: DdofMode, mode: ExactRoundingMode) -> TableRowSpec {
    let mean = forward_round_rational(k_ones as i128, n as i128, 2, mode);
    let spread = (k_ones as u128) * ((n - k_ones) as u128);
    let den = match ddof {
        DdofMode::Population => (n as u128) * (n as u128),
        DdofMode::Sample | DdofMode::Either => (n as u128) * ((n - 1) as u128),
    };
    let sd = forward_round_sqrt_rational(spread, den, 2, mode);
    TableRowSpec {
        row_idx,
        mean,
        dispersion: Some(sd),
        n: Some(n),
        items: Some(1),
        granularity: GranularityKind::Binary,
        disp_kind: DispersionKind::Sd,
        scale_bounds: Some((0, 1)),
        estimator_flags: ESTIMATOR_NONE,
    }
}

#[test]
fn oracle_table_global_expander_silent_default_bug_vs_cross_row_vs_universal() {
    let expander = SoftwareAwareToleranceExpander::new(TableExpanderConfig::default());

    // Case 1: ALL rows in the table uniformly use NumPy ddof=0 (N = 10, binary k = 5 -> pop SD = 0.50,
    // N = 8, binary k = 4 -> pop SD = 0.50, N = 12, binary k = 6 -> pop SD = 0.50).
    // All fail standard ddof=1 (which requires 0.53, 0.53, 0.52), YET all pass uniformly under NumPy ddof=0!
    // Must emit `SilentDefaultBug` (`AdvisoryReview`), NOT `ExactMathImpossibility`!
    let uniform_numpy_rows = vec![
        binary_row(0, 10, 5, DdofMode::Population, ExactRoundingMode::RoundHalfEven),
        binary_row(1, 8, 4, DdofMode::Population, ExactRoundingMode::RoundHalfEven),
        binary_row(2, 12, 6, DdofMode::Population, ExactRoundingMode::RoundHalfEven),
    ];
    let spss_claimed = MethodsMetaRec {
        claimed_tools_mask: tool_profile_bit(ToolProfileId::SpssModern),
        ..MethodsMetaRec::default()
    };
    let eval_silent = expander.evaluate_rows(1, &uniform_numpy_rows, &spss_claimed, None);
    assert_eq!(eval_silent.epistemic_class, EpistemicClass::AdvisoryReview);
    assert_ne!(
        eval_silent.epistemic_class,
        EpistemicClass::ExactMathImpossibility,
        "Uniform NumPy ddof=0 table MUST NOT emit ExactMathImpossibility!"
    );
    match eval_silent.outcome {
        TableExpanderOutcome::SilentDefaultBug {
            inferred_profile, ..
        } => {
            assert_eq!(inferred_profile.ddof, DdofMode::Population);
        }
        other => panic!("Expected SilentDefaultBug, got {other:?}"),
    }

    // Case 2: Row 0 ONLY passes under NumPy ddof=0 (N=10, M=0.50, SD=0.50),
    //         Row 1 ONLY passes under SPSS ddof=1 (N=10, M=0.50, SD=0.53)!
    // Global profile intersection is EMPTY -> must emit `CrossRowSoftwareInconsistency`!
    let mixed_rows = vec![
        binary_row(0, 10, 5, DdofMode::Population, ExactRoundingMode::RoundHalfEven),
        binary_row(1, 10, 5, DdofMode::Sample, ExactRoundingMode::RoundHalfAwayFromZero),
    ];
    let eval_cross = expander.evaluate_rows(2, &mixed_rows, &MethodsMetaRec::default(), None);
    assert_eq!(eval_cross.verdict, VerdictKind::Inconsistent);
    assert!(
        matches!(
            eval_cross.outcome,
            TableExpanderOutcome::CrossRowSoftwareInconsistency { .. }
        ),
        "Expected CrossRowSoftwareInconsistency, got {:?}",
        eval_cross.outcome
    );
    assert!(
        eval_cross.epistemic_class == EpistemicClass::DeterministicViolation
            || eval_cross.epistemic_class == EpistemicClass::ExactMathImpossibility
    );

    // Case 3: Row 2 fails ALL valid software profiles (N=10, binary M=0.50, SD=0.35 -> impossible under
    // every ddof and every rounding mode!) -> must emit `ExactMathImpossibility`!
    let mut rows_with_universal = mixed_rows.clone();
    rows_with_universal.push(TableRowSpec {
        row_idx: 2,
        mean: num(50, -2, -2),
        dispersion: Some(num(35, -2, -2)),
        n: Some(10),
        items: Some(1),
        granularity: GranularityKind::Binary,
        disp_kind: DispersionKind::Sd,
        scale_bounds: Some((0, 1)),
        estimator_flags: ESTIMATOR_NONE,
    });
    let eval_univ = expander.evaluate_rows(3, &rows_with_universal, &MethodsMetaRec::default(), None);
    assert_eq!(eval_univ.verdict, VerdictKind::Inconsistent);
    assert_eq!(eval_univ.epistemic_class, EpistemicClass::ExactMathImpossibility);
    assert!(
        eval_univ.impossible_rows.contains(&2),
        "Row 2 must be identified as universally impossible across all profiles"
    );
    assert!(
        eval_univ.has_cross_row_inconsistency,
        "Rows 0 and 1 should still be flagged for cross-row inconsistency"
    );

    // Case 4: Clean table where all rows pass standard SPSS ddof=1 -> Consistent!
    let clean_rows = vec![
        binary_row(0, 10, 5, DdofMode::Sample, ExactRoundingMode::RoundHalfAwayFromZero),
        binary_row(1, 8, 4, DdofMode::Sample, ExactRoundingMode::RoundHalfAwayFromZero),
    ];
    let eval_clean = expander.evaluate_rows(4, &clean_rows, &spss_claimed, None);
    assert_eq!(eval_clean.verdict, VerdictKind::Consistent);
    assert!(matches!(
        eval_clean.outcome,
        TableExpanderOutcome::Consistent { .. }
    ));

    // Case 5: Slab integration (`TableRec` + `TableBindingRec` + `ReportedNumber` + `FindingRecord`)
    let numbers = vec![
        num_with_id(0, 50, -2, -2), // mean = 0.50
        num_with_id(1, 35, -2, -2), // impossible binary SD = 0.35
        num_with_id(2, 10, 0, 0),   // N = 10
    ];
    let table_rec = TableRec {
        table_id: 7,
        page_idx: 2,
        cell_start: 0,
        cell_end: 0,
        caption_block_id: u32::MAX,
        footnote_block_id: u32::MAX,
        bbox: [0.0, 0.0, 100.0, 50.0],
        row_count: 1,
        col_count: 3,
        slot_conf_q16: 65_535,
    };
    let binding = TableBindingRec {
        binding_id: 0,
        table_id: 7,
        row: 0,
        mean_num_id: 0,
        disp_num_id: 1,
        n_num_id: 2,
        p_num_id: u32::MAX,
        caption_block_id: u32::MAX,
        footnote_block_id: u32::MAX,
        scale_lo: 0,
        scale_hi: 1,
        items_averaged: 1,
        estimator_flags: 0,
        binding_conf_q16: 65_535,
        disp_kind: DispersionKind::Sd as u8,
        granularity: GranularityKind::Binary as u8,
    };
    let slab_eval = expander.evaluate_table_rec(
        &table_rec,
        &[binding],
        &numbers,
        &MethodsMetaRec::default(),
        None,
    );
    assert_eq!(slab_eval.verdict, VerdictKind::Inconsistent);
    assert_eq!(slab_eval.epistemic_class, EpistemicClass::ExactMathImpossibility);
    let rec = slab_eval
        .to_finding_record(DocId(42), RunId(1), DetectorId(402), &table_rec)
        .expect("FindingRecord must validate cleanly");
    assert_eq!(rec.verdict, VerdictKind::Inconsistent);
    assert_eq!(rec.epistemic_class, EpistemicClass::ExactMathImpossibility);
    assert!(rec.is_public_eligible());
    assert!(!rec.witness_blob.is_empty());

    // Sanity check `SoftwareProfile::from_tool_profile` reuses `ToolProfileId::stat_defaults()`
    let r_prof = SoftwareProfile::from_tool_profile(ToolProfileId::RBasePdf, JitterPolicy::Binary64Ulps(1));
    assert_eq!(r_prof.ddof, DdofMode::Sample);
    assert_eq!(r_prof.rounding, ExactRoundingMode::RoundHalfEven);
    let np_prof = SoftwareProfile::from_tool_profile(ToolProfileId::MatplotlibV2_3, JitterPolicy::Binary64Ulps(1));
    assert_eq!(np_prof.ddof, DdofMode::Population);
    assert_eq!(np_prof.rounding, ExactRoundingMode::RoundHalfEven);
}

// ============================================================================
// 9. Multi-Item Lattice (k > 1), Small-N Loeschian/Legendre, & FindingRecord
// ============================================================================

#[test]
fn oracle_multi_item_lattice_small_n_number_theory_and_finding_record() {
    let cfg = GranularityConfig {
        rounding: ExactRoundingMode::UpOrDown,
        jitter: JitterPolicy::None,
        ddof: DdofMode::Sample,
        require_min_n_5: false,
        check_dual_channel_conflict: true,
    };

    // Multi-item lattice: N = 7, k = 3 items averaged -> lattice step = 1/21.
    // 25 / 21 = 1.19047... -> 1.19 passes; 1.17 -> [24.465, 24.675] has NO integer!
    assert_eq!(
        check_grim(
            &num(119, -2, -2),
            Some(7),
            Some(3),
            GranularityKind::Integer,
            ESTIMATOR_NONE,
            cfg
        )
        .verdict,
        VerdictKind::Consistent
    );
    let v_multi_bad = check_grim(
        &num(117, -2, -2),
        Some(7),
        Some(3),
        GranularityKind::Integer,
        ESTIMATOR_NONE,
        cfg,
    );
    assert_eq!(v_multi_bad.verdict, VerdictKind::Inconsistent);
    assert_eq!(v_multi_bad.epistemic_class, EpistemicClass::ExactMathImpossibility);

    // Small-N exact number theory in GRIMMER:
    // N = 3, r = 0 (M = 3.00 -> S = 9): excess E = 2 * h where h must be Loeschian!
    // h = 2 (E = 4, SD = sqrt(4/2) = sqrt(2) = 1.41421 -> 1.414) is NOT Loeschian (2 == 2 mod 3, odd exp)!
    // h = 3 (E = 6, SD = sqrt(6/2) = sqrt(3) = 1.73205 -> 1.732) IS Loeschian (1^2+1*1+1^2=3: {2,3,4} -> SS=2? Wait: {1,3,5}->SS=8,h=4; {2,2,5}->SS=6,h=3)!
    assert_eq!(
        check_grimmer(
            &num(3000, -3, -3),
            &num(1414, -3, -3),
            Some(3),
            Some(1),
            GranularityKind::Integer,
            DispersionKind::Sd,
            ESTIMATOR_NONE,
            cfg
        )
        .verdict,
        VerdictKind::Inconsistent,
        "N=3, r=0, h=2 (non-Loeschian) must be caught by GRIMMER"
    );
    assert_eq!(
        check_grimmer(
            &num(3000, -3, -3),
            &num(1732, -3, -3),
            Some(3),
            Some(1),
            GranularityKind::Integer,
            DispersionKind::Sd,
            ESTIMATOR_NONE,
            cfg
        )
        .verdict,
        VerdictKind::Consistent,
        "N=3, r=0, h=3 (Loeschian, witness [2,2,5]) must pass GRIMMER"
    );

    // N = 4, r = 0 (M = 5.00 -> S = 20): Legendre 3-square theorem forbids E = 28 = 4*(8*0 + 7)!
    // SD = sqrt(28 / 3) = 3.05505 -> 3.055 (4-dp or 3-dp tight window isolates E = 28).
    // Wait: at 3 dp, 3 * [3.0545^2, 3.0555^2] = [27.9899, 28.0082] -> ONLY even integer is E = 28!
    assert_eq!(
        check_grimmer(
            &num(5000, -3, -3),
            &num(3055, -3, -3),
            Some(4),
            Some(1),
            GranularityKind::Integer,
            DispersionKind::Sd,
            ESTIMATOR_NONE,
            cfg
        )
        .verdict,
        VerdictKind::Inconsistent,
        "N=4, r=0, E=28 (forbidden by Legendre 3-square theorem) must be caught by GRIMMER"
    );

    // FindingRecord serialization check
    let rec = v_multi_bad
        .to_finding_record(
            DocId(77),
            RunId(3),
            DetectorId(401),
            ns_core::ids::AnchorKind::Cell,
            99,
            1,
            0,
            [0.0, 0.0, 10.0, 10.0],
            SourceChannel::TextBuf,
            0,
            4,
        )
        .expect("GranularityVerdict FindingRecord must validate");
    assert!(rec.is_public_eligible());
    assert!(!rec.witness_blob.is_empty());
}

// ============================================================================
// 10. Metamorphic Monotonicity & Shift-Invariance + Uniform Banker's Rounding
// ============================================================================

#[test]
fn oracle_metamorphic_monotonicity_shift_invariance_and_bankers_silent_bug() {
    // Part A: Shift invariance (adding constant c = 100 to all values leaves GRIMMER & BRIMMEST identical)
    let cfg = GranularityConfig {
        rounding: ExactRoundingMode::UpOrDown,
        jitter: JitterPolicy::None,
        ddof: DdofMode::Sample,
        require_min_n_5: false,
        check_dual_channel_conflict: true,
    };
    let shifted_phantom = check_brimmest(
        &num(10400, -2, -2), // 104.00 on 101..=107
        &num(294, -2, -2),
        Some(25),
        101,
        107,
        Some(1),
        DispersionKind::Sd,
        ESTIMATOR_NONE,
        BrimmestConfig {
            granularity: cfg,
            ..BrimmestConfig::default()
        },
    );
    assert_eq!(shifted_phantom.verdict, VerdictKind::Inconsistent);

    // Part B: Monotonicity under precision relaxation (3 dp -> 2 dp) and rounding relaxation (HalfEven -> UpOrDown)
    let sample = [1i64, 2, 3, 4, 5, 6, 7, 7, 5, 2, 3, 4];
    let n = sample.len() as u64;
    let (s, n_ss) = exact_ss_and_sum(&sample);
    let m3 = forward_round_rational(s, n as i128, 3, ExactRoundingMode::RoundHalfEven);
    let m2 = forward_round_rational(s, n as i128, 2, ExactRoundingMode::RoundHalfEven);
    let sd3 = forward_round_sqrt_rational(n_ss, (n as u128) * ((n - 1) as u128), 3, ExactRoundingMode::RoundHalfEven);
    let sd2 = forward_round_sqrt_rational(n_ss, (n as u128) * ((n - 1) as u128), 2, ExactRoundingMode::RoundHalfEven);

    for (m, sd, mode) in [
        (m3, sd3, ExactRoundingMode::RoundHalfEven),
        (m2, sd2, ExactRoundingMode::RoundHalfEven),
        (m3, sd3, ExactRoundingMode::UpOrDown),
        (m2, sd2, ExactRoundingMode::UpOrDown),
    ] {
        let c = GranularityConfig {
            rounding: mode,
            ..cfg
        };
        assert_eq!(
            check_brimmest(
                &m,
                &sd,
                Some(n),
                1,
                7,
                Some(1),
                DispersionKind::Sd,
                ESTIMATOR_NONE,
                BrimmestConfig {
                    granularity: c,
                    ..BrimmestConfig::default()
                },
            )
            .verdict,
            VerdictKind::Consistent
        );
    }

    // Part C: Uniform banker's rounding (`RoundHalfEven`) when paper explicitly claims SPSS
    // (`RoundHalfAwayFromZero`): N = 8, S = 10 -> exact mean = 1.25 -> at 1 dp:
    //   SPSS (`RoundHalfAwayFromZero`) rounds 1.25 -> 1.3 (NOT 1.2!)
    //   R/Python (`RoundHalfEven`) rounds 1.25 -> 1.2!
    // With JitterPolicy::None, a table of exact .x5 even-ties rounded via banker's rounding
    // fails SPSS yet passes uniformly under RBasePdf (`RoundHalfEven`) -> `SilentDefaultBug`!
    let mut cfg_no_jitter = TableExpanderConfig {
        jitter: JitterPolicy::None,
        ..TableExpanderConfig::default()
    };
    for p in &mut cfg_no_jitter.candidate_profiles {
        p.jitter = JitterPolicy::None;
    }
    let expander = SoftwareAwareToleranceExpander::new(cfg_no_jitter);
    let bankers_rows = vec![
        TableRowSpec {
            row_idx: 0,
            mean: num(12, -1, -1), // 1.2 (exact 10/8 = 1.25, banker's rounds to 1.2, SPSS to 1.3)
            dispersion: None,
            n: Some(8),
            items: Some(1),
            granularity: GranularityKind::Integer,
            disp_kind: DispersionKind::Unknown,
            scale_bounds: None,
            estimator_flags: ESTIMATOR_NONE,
        },
        TableRowSpec {
            row_idx: 1,
            mean: num(32, -1, -1), // 3.2 (exact 26/8 = 3.25, banker's rounds to 3.2, SPSS to 3.3)
            dispersion: None,
            n: Some(8),
            items: Some(1),
            granularity: GranularityKind::Integer,
            disp_kind: DispersionKind::Unknown,
            scale_bounds: None,
            estimator_flags: ESTIMATOR_NONE,
        },
    ];
    let spss_meta = MethodsMetaRec {
        claimed_tools_mask: tool_profile_bit(ToolProfileId::SpssModern),
        ..MethodsMetaRec::default()
    };
    let eval_bankers = expander.evaluate_rows(9, &bankers_rows, &spss_meta, None);
    assert_eq!(eval_bankers.epistemic_class, EpistemicClass::AdvisoryReview);
    match eval_bankers.outcome {
        TableExpanderOutcome::SilentDefaultBug {
            inferred_profile, ..
        } => {
            assert_eq!(inferred_profile.rounding, ExactRoundingMode::RoundHalfEven);
            assert_eq!(inferred_profile.ddof, DdofMode::Sample);
        }
        other => panic!("Expected SilentDefaultBug(RoundHalfEven), got {other:?}"),
    }
}

// ============================================================================
// 11. Adversarial Review Regressions (P0-3, P1-2, P1-3, P1-4, P1-5, P1-10, P3)
// ============================================================================

#[test]
fn regression_p0_3_brim_interior_structure_s_knot_no_false_positive() {
    // Concrete sample: [0,0,0,0,0,0,0,10,10,10] on [0, 10], N = 10.
    // Exact mean = 3 (precision_exp = 0 -> [2.5, 3.5]), exact sample SD = sqrt(210/9) = 4.8304589 -> 4.83.
    // Endpoints e=2.5 (SS=187.5) and e=3.5 (SS=207.5) both lie strictly below the interior knot
    // e_3 = 3*10/10 = 3.0 (SS=210.0)! BRIM MUST evaluate the clamped interior knot and PASS.
    let mean_3 = num(3, 0, 0);
    let sd_483 = num(483, -2, -2);
    let cfg = GranularityConfig {
        rounding: ExactRoundingMode::RoundHalfEven,
        jitter: JitterPolicy::None,
        ddof: DdofMode::Sample,
        require_min_n_5: false,
        check_dual_channel_conflict: true,
    };
    let v_ok = check_brim(
        &mean_3,
        &sd_483,
        Some(10),
        0,
        10,
        DispersionKind::Sd,
        ESTIMATOR_NONE,
        cfg,
    );
    assert_eq!(
        v_ok.verdict,
        VerdictKind::Consistent,
        "BRIM falsely rejected valid interior-knot sample [0^7, 10^3] (M=3, SD=4.83): {v_ok:?}"
    );

    // Negative control: SD = 5.10 exceeds max Structure-S SS on [2.5, 3.5] (SS_max = 210 -> SD_max = 4.8305)
    let v_bad = check_brim(
        &mean_3,
        &num(510, -2, -2),
        Some(10),
        0,
        10,
        DispersionKind::Sd,
        ESTIMATOR_NONE,
        cfg,
    );
    assert_eq!(v_bad.verdict, VerdictKind::Inconsistent);
    assert_eq!(v_bad.epistemic_class, EpistemicClass::ExactMathImpossibility);
}

#[test]
fn regression_p1_2_budgeted_brimmest_brimmer_grimmer_fast_undecidable_no_dos() {
    let cfg = GranularityConfig {
        rounding: ExactRoundingMode::UpOrDown,
        jitter: JitterPolicy::None,
        ddof: DdofMode::Sample,
        require_min_n_5: false,
        check_dual_channel_conflict: true,
    };

    // Case A: Wide scale 0..=1000, N = 50, M = 500.00, SD = 200.00 with greedy bypassed
    // forces hit_deficit_u128 directly -> must hit budget fast (< 50ms) and return Undecidable!
    let t0 = Instant::now();
    let v_wide = check_brimmest(
        &num(50000, -2, -2),
        &num(20000, -2, -2),
        Some(50),
        0,
        1000,
        Some(1),
        DispersionKind::Sd,
        ESTIMATOR_NONE,
        BrimmestConfig {
            granularity: cfg,
            greedy_witness_budget: 0,
            max_memo_entries: 50_000,
            max_deficit_steps: 20_000,
            max_s_candidates: 10_000,
        },
    );
    let elapsed_wide = t0.elapsed();
    assert!(
        elapsed_wide.as_millis() < 50,
        "Wide-scale BRIMMEST took too long: {elapsed_wide:?}"
    );
    assert_eq!(
        v_wide.verdict,
        VerdictKind::Undecidable,
        "Budget-exhausted wide-scale BRIMMEST must return Undecidable (never false Inconsistent): {v_wide:?}"
    );
    assert_eq!(v_wide.detail_code, DETAIL_SEARCH_BUDGET_EXHAUSTED);

    // Case B: Huge N = 10_000_000 with wide feasible sum range (M = 500.00 -> 100,001 candidate S values)
    // and impossible-looking narrow SD at s_lo -> must hit max_s_candidates fast (< 50ms) with Undecidable!
    let t1 = Instant::now();
    let v_huge_n = check_brimmest(
        &num(50000, -2, -2),
        &num(20000, -2, -2),
        Some(10_000_000),
        0,
        1000,
        Some(1),
        DispersionKind::Sd,
        ESTIMATOR_NONE,
        BrimmestConfig {
            granularity: cfg,
            greedy_witness_budget: 0,
            max_memo_entries: 50_000,
            max_deficit_steps: 5_000,
            max_s_candidates: 1_000,
        },
    );
    let elapsed_huge = t1.elapsed();
    assert!(
        elapsed_huge.as_millis() < 50,
        "Huge-N BRIMMEST took too long: {elapsed_huge:?}"
    );
    assert_ne!(
        v_huge_n.verdict,
        VerdictKind::Inconsistent,
        "Budgeted huge-N BRIMMEST must never falsely claim Inconsistent: {v_huge_n:?}"
    );
    assert_eq!(v_huge_n.verdict, VerdictKind::Undecidable);
    assert_eq!(v_huge_n.detail_code, DETAIL_SEARCH_BUDGET_EXHAUSTED);

    // Case C: Huge N = 10_000_000 in check_brimmer & check_grimmer -> terminates fast (< 50ms), never hangs!
    let t2 = Instant::now();
    let v_brimmer_huge = check_brimmer(
        &num(50000, -2, -2),
        &num(1, -6, -6), // tiny SD forcing impossible Q for initial s values until budget hits
        Some(10_000_000),
        0,
        1000,
        Some(1),
        DispersionKind::Sd,
        ESTIMATOR_NONE,
        cfg,
    );
    let elapsed_brimmer = t2.elapsed();
    assert!(
        elapsed_brimmer.as_millis() < 50,
        "Huge-N BRIMMER took too long: {elapsed_brimmer:?}"
    );
    assert_eq!(v_brimmer_huge.verdict, VerdictKind::Undecidable);
    assert_eq!(v_brimmer_huge.detail_code, DETAIL_SEARCH_BUDGET_EXHAUSTED);

    let t3 = Instant::now();
    let v_grimmer_huge = check_grimmer(
        &num(50000, -2, -2),
        &num(20000, -2, -2),
        Some(10_000_000),
        Some(1),
        GranularityKind::Integer,
        DispersionKind::Sd,
        ESTIMATOR_NONE,
        cfg,
    );
    let elapsed_grimmer = t3.elapsed();
    assert!(
        elapsed_grimmer.as_millis() < 50,
        "Huge-N GRIMMER took too long: {elapsed_grimmer:?}"
    );
    assert_ne!(v_grimmer_huge.verdict, VerdictKind::Inconsistent);
}

#[test]
fn regression_p1_3_and_p1_4_table_binding_items_default_and_estimator_flag_translation() {
    // Verify explicit bit translation EST_FLAG_* -> ESTIMATOR_*
    assert_eq!(translate_binding_estimator_flags(0), ESTIMATOR_NONE);
    assert_eq!(
        translate_binding_estimator_flags(EST_FLAG_WEIGHTED),
        ESTIMATOR_WEIGHTED
    );
    assert_eq!(
        translate_binding_estimator_flags(EST_FLAG_PRORATED),
        ESTIMATOR_PRORATED_OR_IRT
    );
    assert_eq!(
        translate_binding_estimator_flags(EST_FLAG_IRT_FACTOR),
        ESTIMATOR_PRORATED_OR_IRT
    );
    assert_eq!(
        translate_binding_estimator_flags(EST_FLAG_ADJUSTED_LSMEAN),
        ESTIMATOR_ADJUSTED_LSMEAN
    );
    assert_eq!(
        translate_binding_estimator_flags(EST_FLAG_IMPUTED),
        ESTIMATOR_IMPUTED
    );

    let expander = SoftwareAwareToleranceExpander::new(TableExpanderConfig::default());
    let table = TableRec {
        table_id: 11,
        page_idx: 0,
        cell_start: 0,
        cell_end: 0,
        caption_block_id: ABSENT_BLOCK_ID,
        footnote_block_id: ABSENT_BLOCK_ID,
        bbox: [0.0, 0.0, 100.0, 50.0],
        row_count: 1,
        col_count: 3,
        slot_conf_q16: CONF_Q16_MAX,
    };

    // P1-3a: GRANULARITY_INTEGER with items_averaged == 0 MUST default items = Some(1) and actually
    // run GRIM/GRIMMER (catching impossible M = 3.04 for N = 12 instead of abstaining!)
    let nums_int = vec![
        num_with_id(0, 304, -2, -2), // impossible mean for N=12
        num_with_id(1, 12, 0, 0),    // N = 12
    ];
    let binding_int_zero_items = TableBindingRec {
        binding_id: 0,
        table_id: 11,
        row: 0,
        mean_num_id: 0,
        disp_num_id: ABSENT_NUM_ID,
        n_num_id: 1,
        p_num_id: ABSENT_NUM_ID,
        caption_block_id: ABSENT_BLOCK_ID,
        footnote_block_id: ABSENT_BLOCK_ID,
        scale_lo: ABSENT_SCALE_BOUND,
        scale_hi: ABSENT_SCALE_BOUND,
        items_averaged: 0,
        estimator_flags: 0,
        binding_conf_q16: CONF_Q16_MAX,
        disp_kind: 0,
        granularity: GRANULARITY_INTEGER,
    };
    let eval_int = expander.evaluate_table_rec(
        &table,
        &[binding_int_zero_items],
        &nums_int,
        &MethodsMetaRec::default(),
        None,
    );
    assert_eq!(
        eval_int.verdict,
        VerdictKind::Inconsistent,
        "GRANULARITY_INTEGER with items_averaged=0 must run GRIM, not abstain: {eval_int:?}"
    );
    assert_eq!(eval_int.epistemic_class, EpistemicClass::ExactMathImpossibility);

    // P1-3b: GRANULARITY_LIKERT_MEAN with items_averaged == 0 MUST still abstain with MissingGranularity!
    let mut binding_likert_zero_items = binding_int_zero_items;
    binding_likert_zero_items.granularity = GRANULARITY_LIKERT_MEAN;
    let eval_likert = expander.evaluate_table_rec(
        &table,
        &[binding_likert_zero_items],
        &nums_int,
        &MethodsMetaRec::default(),
        None,
    );
    assert_eq!(eval_likert.verdict, VerdictKind::Undecidable);
    assert_eq!(
        eval_likert.undecidable_reason,
        UndecidableReason::MissingGranularity
    );

    // P1-4: TableBindingRec with EST_FLAG_IMPUTED / EST_FLAG_ADJUSTED_LSMEAN (including
    // GRANULARITY_CONTINUOUS with scale bounds -> check_brim!) MUST abstain with NonLatticeEstimator!
    let nums_cont = vec![
        num_with_id(0, 500, -2, -2), // mean = 5.00
        num_with_id(1, 900, -2, -2), // absurd SD = 9.00 on [1, 7] (would fail BRIM if not abstained!)
        num_with_id(2, 20, 0, 0),    // N = 20
    ];
    for flag in [EST_FLAG_IMPUTED, EST_FLAG_ADJUSTED_LSMEAN] {
        let binding_cont = TableBindingRec {
            binding_id: 1,
            table_id: 11,
            row: 0,
            mean_num_id: 0,
            disp_num_id: 1,
            n_num_id: 2,
            p_num_id: ABSENT_NUM_ID,
            caption_block_id: ABSENT_BLOCK_ID,
            footnote_block_id: ABSENT_BLOCK_ID,
            scale_lo: 1,
            scale_hi: 7,
            items_averaged: 0,
            estimator_flags: flag,
            binding_conf_q16: CONF_Q16_MAX,
            disp_kind: DISP_KIND_SD,
            granularity: GRANULARITY_CONTINUOUS,
        };
        let eval_cont = expander.evaluate_table_rec(
            &table,
            &[binding_cont],
            &nums_cont,
            &MethodsMetaRec::default(),
            None,
        );
        assert_eq!(
            eval_cont.verdict,
            VerdictKind::Undecidable,
            "Continuous binding with flag={flag} must abstain, not fail BRIM: {eval_cont:?}"
        );
        assert_eq!(
            eval_cont.undecidable_reason,
            UndecidableReason::NonLatticeEstimator
        );
    }
}

#[test]
fn regression_p1_5_clean_pandas_scipy_ddof1_table_not_silent_default_bug() {
    // Paper claims Python/SciPy/pandas (TOOL_MASK_PYTHON_SCIPY) and computes standard ddof=1 SDs
    // with Python banker's rounding (RoundHalfEven). Must be Consistent, NEVER SilentDefaultBug!
    let expander = SoftwareAwareToleranceExpander::new(TableExpanderConfig::default());
    let pandas_rows = vec![
        binary_row(0, 10, 5, DdofMode::Sample, ExactRoundingMode::RoundHalfEven),
        binary_row(1, 8, 4, DdofMode::Sample, ExactRoundingMode::RoundHalfEven),
        binary_row(2, 12, 6, DdofMode::Sample, ExactRoundingMode::RoundHalfEven),
    ];
    let python_meta = MethodsMetaRec {
        claimed_tools_mask: TOOL_MASK_PYTHON_SCIPY,
        ..MethodsMetaRec::default()
    };
    let eval = expander.evaluate_rows(20, &pandas_rows, &python_meta, None);
    assert_eq!(
        eval.verdict,
        VerdictKind::Consistent,
        "Clean pandas/SciPy ddof=1 table must be Consistent (0 SilentDefaultBug): {eval:?}"
    );
    assert!(matches!(eval.outcome, TableExpanderOutcome::Consistent { .. }));
}

#[test]
fn regression_p1_10_and_p3_percent_dispersion_alpha_overflow_and_sem_negative_lo() {
    // P1-10: Binary percent N = 10, M = 50.0%, SD = 52.7% (both NUM_FLAG_IS_PERCENT) -> Consistent!
    let mut mean_pct = num(500, -1, -1);
    mean_pct.num_flags |= NUM_FLAG_IS_PERCENT;
    let mut sd_pct = num(527, -1, -1);
    sd_pct.num_flags |= NUM_FLAG_IS_PERCENT;

    let v_pct_ok = check_debit(
        &mean_pct,
        &sd_pct,
        Some(10),
        DispersionKind::Sd,
        ESTIMATOR_NONE,
        GranularityConfig::default(),
    );
    assert_eq!(
        v_pct_ok.verdict,
        VerdictKind::Consistent,
        "Binary percent N=10, M=50.0%, SD=52.7% must pass DEBIT: {v_pct_ok:?}"
    );

    // Tampered SD = 35.0% -> Inconsistent!
    let mut sd_pct_bad = num(350, -1, -1);
    sd_pct_bad.num_flags |= NUM_FLAG_IS_PERCENT;
    let v_pct_bad = check_debit(
        &mean_pct,
        &sd_pct_bad,
        Some(10),
        DispersionKind::Sd,
        ESTIMATOR_NONE,
        GranularityConfig::default(),
    );
    assert_eq!(v_pct_bad.verdict, VerdictKind::Inconsistent);

    // P3-1: Overflow-safe check_alpha_gini_floor on extreme item bounds / huge N (zero panic!)
    let v_ovf = check_alpha_gini_floor(
        &num(900, -2, -2),
        &num(350, -2, -2),
        &num(80, -2, -2),
        Some(2_000_000_000),
        u64::MAX,
        0,
        i64::MAX,
        ScoreScaleMode::SumScore,
        ESTIMATOR_NONE,
        GranularityConfig::default(),
        10_000,
    );
    assert_eq!(v_ovf.verdict, VerdictKind::Undecidable);
    assert_eq!(v_ovf.undecidable_reason, UndecidableReason::NumericOverflow);

    // P3-2: SEM loading straddling zero (0.00 -> [-0.005, +0.005]) must abstain cleanly rather than
    // silently clamping negative iv.lo to 0.0!
    let sem_zero = check_sem_cr_ave(
        &[num(0, -2, -2), num(80, -2, -2), num(85, -2, -2)],
        Some(&num(70, -2, -2)),
        None,
        ExactRoundingMode::UpOrDown,
        JitterPolicy::None,
    );
    assert_eq!(sem_zero.verdict, VerdictKind::Undecidable);
}
