//! Wave 2 M4a Direct Oracles: `ExactInt`, Special Functions (`mpmath` 500-point golden),
//! Tier-0 / Popoviciu / 11 `Skepthical` / SE-SD / SPSS `p = 0.000` Guards, and Per-Family NHST
//! (including every Judge 2 mathematical trap from `docs/TRIBUNAL_REVIEW.md`).

use std::error::Error;
use std::path::PathBuf;

use ns_audit::stat::exact_int::{
    ExactDecimalInterval, ExactInt, ExactIntError, ExactRational, ExactRoundingMode, JitterPolicy,
    pow10_exact,
};
use ns_audit::stat::guards::{
    DdofMode, GuardKind, SeSdDirection, check_ci_width_from_se, check_correlation_range,
    check_cv_from_sd_mean, check_diff, check_iqr_from_quartiles, check_mean_sd_within_min_max,
    check_non_negative, check_p_value_range, check_parts_sum_to_total, check_pct_of_total,
    check_popoviciu_sd_ceiling, check_quantile_ordering, check_r_squared_range,
    check_range_from_min_max, check_range_guard, check_ratio, check_se_from_sd_n,
    check_sum_from_n_mean, check_var_from_sd, detect_se_sd_confusion, spss_p_interval,
};
use ns_audit::stat::nhst::{
    ABSENT_NUM_ID, DfPrecisionMode, NHST_CTX_CORRUPTED_OP, NHST_CTX_EXACT_OR_PERMUTATION,
    NHST_CTX_HAS_EXPR_OR_FRACTION, NHST_CTX_MALFORMED_TOKEN, NHST_CTX_MULTIPLE_RESULTS,
    NHST_CTX_MULTIPLICITY_ADJUSTED, NHST_CTX_N_INSTEAD_OF_DF, NHST_CTX_ONE_TAILED,
    NHST_CTX_PATHWAY_ACTIVATION_Z, NHST_CTX_POSTHOC_PAIRWISE, NHST_CTX_SPEARMAN_OR_KENDALL,
    NHST_CTX_VARIANCE_EQUALITY_F, NhstClaimInput, NhstConfig, NhstOutcome, NhstStatKind,
    evaluate_nhst, evaluate_nhst_claim_rec, f_sf_interval,
};
use ns_audit::stat::special::{
    chi2_sf, f_sf, log_chi2_sf, log_f_sf, log_normal_sf_two_tailed, log_reg_incomplete_beta,
    log_student_t_sf, normal_sf_two_tailed, reg_incomplete_beta, student_t_sf_two_tailed,
};
use ns_core::ids::{DetectorId, DocId, RoundingMode, RunId};
use ns_core::number::{
    Comparator, NUM_FLAG_PRECISION_OVERFLOW, NUM_FLAG_SCI_NOTATION, PROSE_CELL_ID, ReportedNumber,
    SourceChannel, UNKNOWN_PRECISION_EXP,
};
use ns_core::slab::NhstClaimRec;
use ns_core::verdict::{EpistemicClass, UndecidableReason, VerdictKind};
use ns_ingest::nhst_ast::parse_nhst_claims;
use spec_math::{Beta, Chi2Dist, FDist};
use statrs::distribution::{ChiSquared, ContinuousCDF, FisherSnedecor, Normal, StudentsT};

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

fn num_cmp(mantissa: i128, scale: i16, precision_exp: i16, cmp: Comparator) -> ReportedNumber {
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
        cmp,
        SourceChannel::TextBuf,
        0,
    )
}

fn fixture_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("special_mpmath.tsv")
}

// ============================================================================
// 1. 500-Point mpmath Golden Oracle (relative error < 1e-12 down to p = 1e-300)
// ============================================================================

#[test]
fn oracle_special_functions_500_point_mpmath() -> Result<(), Box<dyn Error>> {
    let raw = std::fs::read_to_string(fixture_path())?;
    let mut lines = raw.lines();
    let header = lines.next().ok_or("missing TSV header")?;
    assert_eq!(header, "family\tstat\tdf1\tdf2\tp_exact\tlog_p_exact");

    let mut count = 0usize;
    let mut max_rel_err_normal = 0.0_f64;
    let mut max_rel_err_t = 0.0_f64;
    let mut max_rel_err_chi2 = 0.0_f64;
    let mut max_rel_err_f = 0.0_f64;
    let mut max_log_abs_err = 0.0_f64;

    for (line_idx, line) in lines.enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        assert_eq!(cols.len(), 6, "malformed row {}", line_idx + 2);
        let family = cols[0];
        let stat: f64 = cols[1].parse()?;
        let df1: f64 = cols[2].parse()?;
        let df2: f64 = cols[3].parse()?;
        let p_exact: f64 = cols[4].parse()?;
        let log_p_exact: f64 = cols[5].parse()?;

        let (p_got, log_p_got) = match family {
            "normal" => (normal_sf_two_tailed(stat), log_normal_sf_two_tailed(stat)),
            "student_t" => (student_t_sf_two_tailed(stat, df1), log_student_t_sf(stat, df1)),
            "chi2" => (chi2_sf(stat, df1), log_chi2_sf(stat, df1)),
            "f" => (f_sf(stat, df1, df2), log_f_sf(stat, df1, df2)),
            other => return Err(format!("unexpected family {other}").into()),
        };

        assert!(
            p_got.is_finite() && (0.0..=1.0).contains(&p_got),
            "invalid p={p_got} on row {} ({family} stat={stat} df1={df1} df2={df2})",
            line_idx + 2
        );
        assert!(
            log_p_got.is_finite() && log_p_got <= 1e-15,
            "invalid log_p={log_p_got} on row {} ({family} stat={stat} df1={df1} df2={df2})",
            line_idx + 2
        );

        let rel_err = if p_exact > 0.0 {
            (p_got - p_exact).abs() / p_exact
        } else {
            p_got.abs()
        };

        assert!(
            rel_err < 1e-12,
            "row {} ({family} stat={stat} df1={df1} df2={df2}): p_got={p_got:e} vs p_exact={p_exact:e} (rel_err={rel_err:e})",
            line_idx + 2
        );

        // Log-p continuity check: relative error on |log_p| when |log_p| > 1, abs err otherwise
        let log_err = if log_p_exact.abs() > 1.0 {
            (log_p_got - log_p_exact).abs() / log_p_exact.abs()
        } else {
            (log_p_got - log_p_exact).abs()
        };
        assert!(
            log_err < 1e-12,
            "row {} ({family} stat={stat} df1={df1} df2={df2}): log_p_got={log_p_got:e} vs log_p_exact={log_p_exact:e} (err={log_err:e})",
            line_idx + 2
        );
        if log_err > max_log_abs_err {
            max_log_abs_err = log_err;
        }

        match family {
            "normal" => max_rel_err_normal = max_rel_err_normal.max(rel_err),
            "student_t" => max_rel_err_t = max_rel_err_t.max(rel_err),
            "chi2" => max_rel_err_chi2 = max_rel_err_chi2.max(rel_err),
            "f" => max_rel_err_f = max_rel_err_f.max(rel_err),
            _ => {}
        }

        count += 1;
    }

    assert_eq!(count, 500, "fixture must contain exactly 500 points");
    assert!(max_rel_err_normal < 1e-12);
    assert!(max_rel_err_t < 1e-12);
    assert!(max_rel_err_chi2 < 1e-12);
    assert!(max_rel_err_f < 1e-12);
    assert!(max_log_abs_err < 1e-12);

    eprintln!(
        "ns-audit::stat::special 500-point mpmath max rel_err: normal={max_rel_err_normal:.3e}, student_t={max_rel_err_t:.3e}, chi2={max_rel_err_chi2:.3e}, f={max_rel_err_f:.3e}, max_log_err={max_log_abs_err:.3e}"
    );

    // Subnormal / extreme-tail log-p continuity check well below f64::MIN_POSITIVE (~2.22e-308)
    let lp_z50 = log_normal_sf_two_tailed(50.0);
    assert!(
        lp_z50.is_finite()
            && ((lp_z50 - (-1_254.138_213_958_86)).abs() / 1_254.138_213_958_86) < 1e-12,
        "lp_z50={lp_z50}"
    );
    let lp_chi2_extreme = log_chi2_sf(2000.0, 10.0);
    assert!(
        lp_chi2_extreme.is_finite()
            && ((lp_chi2_extreme - (-975.543_028_717_102_1)).abs() / 975.543_028_717_102_1) < 1e-12,
        "lp_chi2_extreme={lp_chi2_extreme}"
    );
    let lp_t_extreme = log_student_t_sf(1e5, 50.0);
    assert!(
        lp_t_extreme.is_finite()
            && ((lp_t_extreme - (-480.032_500_757_589_2)).abs() / 480.032_500_757_589_2) < 1e-12,
        "lp_t_extreme={lp_t_extreme}"
    );
    let lp_f_extreme = log_f_sf(1e10, 5.0, 50.0);
    assert!(
        lp_f_extreme.is_finite()
            && ((lp_f_extreme - (-513.464_943_214_679_5)).abs() / 513.464_943_214_679_5) < 1e-12,
        "lp_f_extreme={lp_f_extreme}"
    );

    Ok(())
}

#[test]
fn oracle_benchmark_permissive_crates_vs_mpmath() -> Result<(), Box<dyn Error>> {
    let raw = std::fs::read_to_string(fixture_path())?;
    let mut lines = raw.lines();
    let _header = lines.next().ok_or("missing header")?;

    let mut statrs_sf_max = [0.0_f64; 4];
    let mut statrs_1mcdf_max = [0.0_f64; 4];
    let mut spec_math_max = [0.0_f64; 4];
    let mut libm_norm_max = 0.0_f64;
    let mut our_max = [0.0_f64; 4];

    let mut statrs_sf_fail = [0usize; 4];
    let mut statrs_1mcdf_fail = [0usize; 4];
    let mut spec_math_fail = [0usize; 4];
    let mut libm_norm_fail = 0usize;

    let std_norm = Normal::new(0.0, 1.0)?;

    for line in lines {
        if line.trim().is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        let fam = cols[0];
        let stat: f64 = cols[1].parse()?;
        let df1: f64 = cols[2].parse()?;
        let df2: f64 = cols[3].parse()?;
        let p_exact: f64 = cols[4].parse()?;

        let rel = |got: f64| -> f64 {
            if !got.is_finite() {
                return f64::INFINITY;
            }
            if p_exact > 0.0 {
                (got - p_exact).abs() / p_exact
            } else {
                got.abs()
            }
        };

        let (idx, p_our, p_statrs_sf, p_statrs_1mcdf, p_spec) = match fam {
            "normal" => {
                let az = stat.abs();
                let lm = libm::erfc(az * core::f64::consts::FRAC_1_SQRT_2);
                let r_lm = rel(lm);
                libm_norm_max = libm_norm_max.max(r_lm);
                if r_lm >= 1e-12 {
                    libm_norm_fail += 1;
                }
                (
                    0,
                    normal_sf_two_tailed(stat),
                    2.0 * std_norm.sf(az),
                    2.0 * (1.0 - std_norm.cdf(az)),
                    spec_math::Erf::erfc(&(az * core::f64::consts::FRAC_1_SQRT_2)),
                )
            }
            "student_t" => {
                let at = stat.abs();
                let dist = StudentsT::new(0.0, 1.0, df1)?;
                let x = df1 / (df1 + at * at);
                (
                    1,
                    student_t_sf_two_tailed(stat, df1),
                    2.0 * dist.sf(at),
                    2.0 * (1.0 - dist.cdf(at)),
                    if at == 0.0 { 1.0 } else { x.ibeta(0.5 * df1, 0.5) },
                )
            }
            "chi2" => {
                let dist = ChiSquared::new(df1)?;
                (
                    2,
                    chi2_sf(stat, df1),
                    dist.sf(stat),
                    1.0 - dist.cdf(stat),
                    if stat <= 0.0 { 1.0 } else { stat.chi2_cdfc(df1) },
                )
            }
            "f" => {
                let dist = FisherSnedecor::new(df1, df2)?;
                (
                    3,
                    f_sf(stat, df1, df2),
                    dist.sf(stat),
                    1.0 - dist.cdf(stat),
                    if stat <= 0.0 { 1.0 } else { stat.f_cdfc(df1, df2) },
                )
            }
            other => return Err(format!("unknown family {other}").into()),
        };

        let r_our = rel(p_our);
        let r_sf = rel(p_statrs_sf);
        let r_1m = rel(p_statrs_1mcdf);
        let r_sp = rel(p_spec);

        our_max[idx] = our_max[idx].max(r_our);
        statrs_sf_max[idx] = statrs_sf_max[idx].max(r_sf);
        statrs_1mcdf_max[idx] = statrs_1mcdf_max[idx].max(r_1m);
        spec_math_max[idx] = spec_math_max[idx].max(r_sp);

        if r_sf >= 1e-12 {
            statrs_sf_fail[idx] += 1;
        }
        if r_1m >= 1e-12 {
            statrs_1mcdf_fail[idx] += 1;
        }
        if r_sp >= 1e-12 {
            spec_math_fail[idx] += 1;
        }
    }

    let names = ["normal", "student_t", "chi2", "f"];
    eprintln!("=== 500-Point mpmath Benchmark (fail = rel_err >= 1e-12) ===");
    eprintln!("libm::erfc (normal): max_rel={libm_norm_max:.3e}, fails={libm_norm_fail}");
    for i in 0..4 {
        eprintln!(
            "{:10} | ours={:.3e} | spec_math={:.3e} (fails={:3}) | statrs::sf={:.3e} (fails={:3}) | statrs 1-cdf={:.3e} (fails={:3})",
            names[i],
            our_max[i],
            spec_math_max[i],
            spec_math_fail[i],
            statrs_sf_max[i],
            statrs_sf_fail[i],
            statrs_1mcdf_max[i],
            statrs_1mcdf_fail[i],
        );
    }

    // Our implementation must achieve < 1e-12 across all 4 families (0 failures out of 500)
    for m in our_max {
        assert!(m < 1e-12);
    }
    // Confirm Judge 2 finding empirically: naive `1.0 - cdf(x)` fails catastrophically on tails
    assert!(statrs_1mcdf_fail.iter().sum::<usize>() > 100);

    Ok(())
}

// ============================================================================
// 2. ExactInt Overflow Auto-Promotion & 6 Rounding Modes + binary64 Jitter
// ============================================================================

#[test]
fn oracle_exact_int_overflow_promotion_and_rounding() -> Result<(), Box<dyn Error>> {
    let max_i128 = ExactInt::from_i128(i128::MAX);
    let sq = &max_i128 * &max_i128;
    assert!(sq.is_big(), "i128::MAX * i128::MAX must auto-promote to Big");
    assert!(sq > max_i128);

    // Exact subtraction back to zero after promotion
    let back = &sq - &sq;
    assert!(back.is_zero());
    assert_eq!(back, ExactInt::from_i128(0));

    // Addition overflow promotion: i128::MAX + 1 -> Big
    let plus_one = &max_i128 + &ExactInt::from_i128(1);
    assert!(plus_one.is_big());
    assert_eq!(&plus_one - &ExactInt::from_i128(1), max_i128);

    // Negation of i128::MIN -> Big (never panics!)
    let neg_min = -ExactInt::from_i128(i128::MIN);
    assert!(neg_min.is_big());
    assert!(neg_min > max_i128);

    // Exact powers of 10 past i128 capacity (10^38 fits i128, 10^40 promotes to Big)
    let p38 = pow10_exact(38);
    assert!(!p38.is_big());
    let p45 = pow10_exact(45);
    assert!(p45.is_big());
    assert_eq!(&p45 / &p38, Ok(pow10_exact(7)));

    // Verify all 6 rounding modes on x = 1.40 (even last digit) and x = 1.41 (odd last digit)
    let n_even = num(140, -2, -2);
    let n_odd = num(141, -2, -2);
    let tie_lo_even = ExactRational::new(ExactInt::from_i128(1395), ExactInt::from_i128(1000))?;
    let tie_hi_even = ExactRational::new(ExactInt::from_i128(1405), ExactInt::from_i128(1000))?;
    let tie_lo_odd = ExactRational::new(ExactInt::from_i128(1405), ExactInt::from_i128(1000))?;
    let tie_hi_odd = ExactRational::new(ExactInt::from_i128(1415), ExactInt::from_i128(1000))?;

    // RoundHalfUp: [x - h, x + h)
    let iv = ExactDecimalInterval::from_reported(
        &n_even,
        ExactRoundingMode::RoundHalfUp,
        JitterPolicy::None,
    )?;
    assert!(iv.contains_rational(&tie_lo_even));
    assert!(!iv.contains_rational(&tie_hi_even));

    // RoundHalfDown: (x - h, x + h]
    let iv = ExactDecimalInterval::from_reported(
        &n_even,
        ExactRoundingMode::RoundHalfDown,
        JitterPolicy::None,
    )?;
    assert!(!iv.contains_rational(&tie_lo_even));
    assert!(iv.contains_rational(&tie_hi_even));

    // RoundHalfEven: even digit closed on both sides, odd digit open on both sides
    let iv_e = ExactDecimalInterval::from_reported(
        &n_even,
        ExactRoundingMode::RoundHalfEven,
        JitterPolicy::None,
    )?;
    assert!(iv_e.contains_rational(&tie_lo_even));
    assert!(iv_e.contains_rational(&tie_hi_even));
    let iv_o = ExactDecimalInterval::from_reported(
        &n_odd,
        ExactRoundingMode::RoundHalfEven,
        JitterPolicy::None,
    )?;
    assert!(!iv_o.contains_rational(&tie_lo_odd));
    assert!(!iv_o.contains_rational(&tie_hi_odd));

    // RoundHalfOdd: odd digit closed on both sides, even digit open on both sides
    let iv_e = ExactDecimalInterval::from_reported(
        &n_even,
        ExactRoundingMode::RoundHalfOdd,
        JitterPolicy::None,
    )?;
    assert!(!iv_e.contains_rational(&tie_lo_even));
    assert!(!iv_e.contains_rational(&tie_hi_even));
    let iv_o = ExactDecimalInterval::from_reported(
        &n_odd,
        ExactRoundingMode::RoundHalfOdd,
        JitterPolicy::None,
    )?;
    assert!(iv_o.contains_rational(&tie_lo_odd));
    assert!(iv_o.contains_rational(&tie_hi_odd));

    // RoundHalfAwayFromZero: positive [x - h, x + h), negative (x - h, x + h], zero (-h, +h)
    let iv_pos = ExactDecimalInterval::from_reported(
        &n_even,
        ExactRoundingMode::RoundHalfAwayFromZero,
        JitterPolicy::None,
    )?;
    assert!(iv_pos.contains_rational(&tie_lo_even));
    assert!(!iv_pos.contains_rational(&tie_hi_even));
    let n_neg = num(-140, -2, -2);
    let iv_neg = ExactDecimalInterval::from_reported(
        &n_neg,
        ExactRoundingMode::RoundHalfAwayFromZero,
        JitterPolicy::None,
    )?;
    let neg_tie_lo = ExactRational::new(ExactInt::from_i128(-1405), ExactInt::from_i128(1000))?;
    let neg_tie_hi = ExactRational::new(ExactInt::from_i128(-1395), ExactInt::from_i128(1000))?;
    assert!(!iv_neg.contains_rational(&neg_tie_lo));
    assert!(iv_neg.contains_rational(&neg_tie_hi));

    // TruncateTowardZero: positive [1.40, 1.41), negative (-1.41, -1.40]
    let iv_tr = ExactDecimalInterval::from_reported(
        &n_even,
        ExactRoundingMode::TruncateTowardZero,
        JitterPolicy::None,
    )?;
    let exact_140 = ExactRational::new(ExactInt::from_i128(140), ExactInt::from_i128(100))?;
    let exact_141 = ExactRational::new(ExactInt::from_i128(141), ExactInt::from_i128(100))?;
    assert!(iv_tr.contains_rational(&exact_140));
    assert!(!iv_tr.contains_rational(&exact_141));
    assert!(!iv_tr.contains_rational(&tie_lo_even));

    // IEEE-754 binary64 jitter widens an open tie boundary to absorb ±1 ULP float error
    let iv_jitter = ExactDecimalInterval::from_reported(
        &n_odd,
        ExactRoundingMode::RoundHalfEven,
        JitterPolicy::Binary64Ulps(2),
    )?;
    assert!(
        iv_jitter.contains_rational(&tie_lo_odd) && iv_jitter.contains_rational(&tie_hi_odd),
        "binary64 jitter must absorb tie-boundary ULP representation noise"
    );

    // PRECISION_OVERFLOW flag & UNKNOWN_PRECISION_EXP cleanly return typed errors
    let overflow_num = ReportedNumber::new(
        1,
        0,
        PROSE_CELL_ID,
        0,
        0,
        0,
        0,
        0,
        0,
        Comparator::Exact,
        SourceChannel::TextBuf,
        NUM_FLAG_PRECISION_OVERFLOW,
    );
    assert_eq!(
        ExactDecimalInterval::from_reported(
            &overflow_num,
            ExactRoundingMode::UpOrDown,
            JitterPolicy::None
        ),
        Err(ExactIntError::PrecisionOverflow)
    );

    let unknown_prec = num(140, -2, UNKNOWN_PRECISION_EXP);
    assert_eq!(
        ExactDecimalInterval::from_reported(
            &unknown_prec,
            ExactRoundingMode::UpOrDown,
            JitterPolicy::None
        ),
        Err(ExactIntError::UnknownPrecision)
    );

    Ok(())
}

// ============================================================================
// 3. Judge 2 Traps: Non-Monotone F, Welch t(5)=2.57, Popoviciu N=2/N=3,
//    SPSS p=0.000, r(20)=0.44 RNVsDfAmbiguity, Spearman, Multiplicity, One-Tail
// ============================================================================

#[test]
fn oracle_judge2_trap_welch_t5_257_df_rounding() -> Result<(), Box<dyn Error>> {
    // t(5) = 2.57 with precision_exp = 0 on df => df in [4.5, 5.5]
    // True p(2.575, 5.5) ~= 0.045511, p(2.565, 4.5) ~= 0.055611.
    // Both p = 0.046 and p = 0.055 MUST pass cleanly under Welch df rounding!
    let cfg = NhstConfig::default();

    let eval_low = evaluate_nhst(
        &NhstClaimInput {
            stat_kind: NhstStatKind::T,
            stat: num(257, -2, -2),
            df1: Some(num(5, 0, 0)),
            df2: None,
            p_reported: num(46, -3, -3),
            context_flags: 0,
        },
        &cfg,
    );
    assert_eq!(eval_low.verdict, VerdictKind::Consistent);
    assert!(eval_low.p_interval.0 < 0.0456 && eval_low.p_interval.0 > 0.0454);
    assert!(eval_low.p_interval.1 > 0.0555 && eval_low.p_interval.1 < 0.0557);

    let eval_high = evaluate_nhst(
        &NhstClaimInput {
            stat_kind: NhstStatKind::T,
            stat: num(257, -2, -2),
            df1: Some(num(5, 0, 0)),
            df2: None,
            p_reported: num(55, -3, -3),
            context_flags: 0,
        },
        &cfg,
    );
    assert_eq!(eval_high.verdict, VerdictKind::Consistent);

    // Zero-crossing t(20) = 0.0, p = 1.0 (statcheck abs(low_stat) bug regression)
    let eval_zero = evaluate_nhst(
        &NhstClaimInput {
            stat_kind: NhstStatKind::T,
            stat: num(0, -1, -1),
            df1: Some(num(20, 0, 0)),
            df2: None,
            p_reported: num(10, -1, -1),
            context_flags: 0,
        },
        &cfg,
    );
    assert_eq!(eval_zero.verdict, VerdictKind::Consistent);
    assert!((eval_zero.p_interval.1 - 1.0).abs() < 1e-12);

    Ok(())
}

#[test]
fn oracle_judge2_trap_non_monotone_f_interior_extrema() -> Result<(), Box<dyn Error>> {
    // Trap A: F(d1, 9.95) = 1.995 with d1 in [1.25, 1.35] has a STRICT interior maximum in d1!
    let p_d1_lo = f_sf(1.995, 1.25, 9.95);
    let p_d1_hi = f_sf(1.995, 1.35, 9.95);
    let p_d1_mid = f_sf(1.995, 1.30, 9.95);
    assert!(p_d1_mid > p_d1_lo && p_d1_mid > p_d1_hi);

    let (p_min_a, p_max_a) = f_sf_interval((1.995, 1.995), (1.25, 1.35), (9.95, 9.95));
    let corner_max_a = p_d1_lo.max(p_d1_hi);
    assert!(
        p_max_a > corner_max_a + 1e-6,
        "F interval must find strict interior max in d1: got p_max={p_max_a}, corner_max={corner_max_a}"
    );
    assert!(p_max_a >= p_d1_mid - 1e-12);
    assert!(p_min_a <= p_d1_lo.min(p_d1_hi) + 1e-12);

    // Trap B: F(10, d2) = 0.70 with d2 in [3.0, 7.0] has a STRICT interior minimum in d2!
    let p_d2_lo = f_sf(0.70, 10.0, 3.0);
    let p_d2_hi = f_sf(0.70, 10.0, 7.0);
    let p_d2_mid = f_sf(0.70, 10.0, 5.0);
    assert!(p_d2_mid < p_d2_lo && p_d2_mid < p_d2_hi);

    let (p_min_b, p_max_b) = f_sf_interval((0.70, 0.70), (10.0, 10.0), (3.0, 7.0));
    let corner_min_b = p_d2_lo.min(p_d2_hi);
    assert!(
        p_min_b < corner_min_b - 1e-4,
        "F interval must find strict interior min in d2: got p_min={p_min_b}, corner_min={corner_min_b}"
    );
    assert!(p_min_b <= p_d2_mid + 1e-12);
    assert!(p_max_b >= p_d2_lo.max(p_d2_hi) - 1e-12);

    // Also test full 2D box over (d1, d2) with non-degenerate width in both axes
    let (p_min_2d, p_max_2d) = f_sf_interval((1.9945, 1.9955), (1.25, 1.35), (9.945, 9.955));
    assert!(p_max_2d > f_sf(1.9945, 1.25, 9.945).max(f_sf(1.9945, 1.35, 9.955)));
    assert!(p_min_2d < p_max_2d);

    Ok(())
}

#[test]
fn oracle_judge2_trap_popoviciu_even_odd_and_bhatia_davis() -> Result<(), Box<dyn Error>> {
    let zero = ExactRational::from_i64(0);
    let one = ExactRational::from_i64(1);

    // N = 2 on {0, 1}: s_max = sqrt(0.5) ~= 0.70710678.
    // Reported SD = 0.71 (2 dp -> [0.705, 0.715]) MUST PASS (0 FPs!).
    let res_pass = check_popoviciu_sd_ceiling(
        &num(71, -2, -2),
        2,
        &zero,
        &one,
        None,
        DdofMode::Sample,
        ExactRoundingMode::UpOrDown,
        JitterPolicy::Binary64Ulps(1),
    );
    assert_eq!(res_pass.verdict, VerdictKind::Consistent);

    // Reported SD = 0.72 (2 dp -> [0.715, 0.725], 0.715^2 = 0.511225 > 0.5) MUST FAIL!
    let res_fail = check_popoviciu_sd_ceiling(
        &num(72, -2, -2),
        2,
        &zero,
        &one,
        None,
        DdofMode::Sample,
        ExactRoundingMode::UpOrDown,
        JitterPolicy::Binary64Ulps(1),
    );
    assert_eq!(res_fail.verdict, VerdictKind::Inconsistent);
    assert_eq!(res_fail.epistemic_class, EpistemicClass::ExactMathImpossibility);
    assert_eq!(res_fail.guard_kind, GuardKind::PopoviciuSdCeiling);

    // Odd N = 3 on {0, 1}: s^2_max = (3+1)/(4*3) = 1/3, s_max ~= 0.57735027.
    // Reported SD = 0.58 ([0.575, 0.585]) PASSES; SD = 0.59 ([0.585, 0.595]) FAILS!
    let res_odd_pass = check_popoviciu_sd_ceiling(
        &num(58, -2, -2),
        3,
        &zero,
        &one,
        None,
        DdofMode::Sample,
        ExactRoundingMode::UpOrDown,
        JitterPolicy::Binary64Ulps(1),
    );
    assert_eq!(res_odd_pass.verdict, VerdictKind::Consistent);

    let res_odd_fail = check_popoviciu_sd_ceiling(
        &num(59, -2, -2),
        3,
        &zero,
        &one,
        None,
        DdofMode::Sample,
        ExactRoundingMode::UpOrDown,
        JitterPolicy::Binary64Ulps(1),
    );
    assert_eq!(res_odd_fail.verdict, VerdictKind::Inconsistent);
    assert_eq!(res_odd_fail.epistemic_class, EpistemicClass::ExactMathImpossibility);

    // Bhatia-Davis tightening when reported mean is close to boundary:
    // N = 10 on [0, 10], reported mean = 9.50 (sd_max_BD = sqrt((10/9) * 0.55 * 9.45) ~= 2.403).
    // SD = 4.00 passes mean-agnostic Popoviciu (5.27), MUST FAIL Bhatia-Davis with mean = 9.50!
    let ten = ExactRational::from_i64(10);
    let bd_fail = check_popoviciu_sd_ceiling(
        &num(400, -2, -2),
        10,
        &zero,
        &ten,
        Some(&num(950, -2, -2)),
        DdofMode::Sample,
        ExactRoundingMode::UpOrDown,
        JitterPolicy::Binary64Ulps(1),
    );
    assert_eq!(bd_fail.verdict, VerdictKind::Inconsistent);
    assert_eq!(bd_fail.epistemic_class, EpistemicClass::ExactMathImpossibility);

    Ok(())
}

#[test]
fn oracle_judge2_trap_spss_zero_p_value() -> Result<(), Box<dyn Error>> {
    // Tier-0 guard: p = 0.000 MUST NOT emit ExactMathImpossibility!
    let p_zero = num(0, -3, -3);
    let g = check_p_value_range(&p_zero, ExactRoundingMode::UpOrDown, JitterPolicy::Binary64Ulps(1));
    assert_ne!(g.epistemic_class, EpistemicClass::ExactMathImpossibility);
    assert_eq!(g.verdict, VerdictKind::Consistent);
    assert_eq!(g.guard_kind, GuardKind::SpssZeroPrintedPValue);

    let (iv, is_zero_adv) =
        spss_p_interval(&p_zero, ExactRoundingMode::UpOrDown, JitterPolicy::None)?;
    assert!(is_zero_adv);
    let (lo, hi) = iv.to_f64_bounds();
    assert!((lo - 0.0).abs() < 1e-15);
    assert!((hi - 0.0005).abs() < 1e-12);

    // NHST: t(50) = 6.20, p = 0.000 -> consistent with [0, 0.0005], emits AdvisoryReview only!
    let cfg = NhstConfig::default();
    let eval = evaluate_nhst(
        &NhstClaimInput {
            stat_kind: NhstStatKind::T,
            stat: num(620, -2, -2),
            df1: Some(num(50, 0, 0)),
            df2: None,
            p_reported: p_zero,
            context_flags: 0,
        },
        &cfg,
    );
    assert_eq!(eval.verdict, VerdictKind::Consistent);
    assert_eq!(eval.epistemic_class, EpistemicClass::AdvisoryReview);
    assert_eq!(eval.outcome, NhstOutcome::SpssZeroPAdvisory);

    // Out-of-range p = -0.05 and p = 1.05 MUST still fail!
    let p_neg = check_p_value_range(
        &num(-5, -2, -2),
        ExactRoundingMode::UpOrDown,
        JitterPolicy::Binary64Ulps(1),
    );
    assert_eq!(p_neg.verdict, VerdictKind::Inconsistent);
    assert_eq!(p_neg.epistemic_class, EpistemicClass::ExactMathImpossibility);

    let p_over = check_p_value_range(
        &num(105, -2, -2),
        ExactRoundingMode::UpOrDown,
        JitterPolicy::Binary64Ulps(1),
    );
    assert_eq!(p_over.verdict, VerdictKind::Inconsistent);
    assert_eq!(p_over.epistemic_class, EpistemicClass::ExactMathImpossibility);

    Ok(())
}

#[test]
fn oracle_judge2_trap_r_n_vs_df_ambiguity_and_spearman() -> Result<(), Box<dyn Error>> {
    let cfg = NhstConfig::default();

    // r(20) = 0.44, p = .052:
    // At df = 20 -> p in [0.0380, 0.0430] (disagrees); at df = N - 2 = 18 -> p in [0.0493, 0.0553] (MATCHES!).
    // MUST emit RNVsDfAmbiguity (AdvisoryReview / Undecidable, NEVER ExactMathImpossibility!).
    let eval = evaluate_nhst(
        &NhstClaimInput {
            stat_kind: NhstStatKind::R,
            stat: num(44, -2, -2),
            df1: Some(num(20, 0, 0)),
            df2: None,
            p_reported: num(52, -3, -3),
            context_flags: 0,
        },
        &cfg,
    );
    assert_eq!(eval.outcome, NhstOutcome::RNVsDfAmbiguity);
    assert_eq!(eval.epistemic_class, EpistemicClass::AdvisoryReview);
    assert_eq!(eval.verdict, VerdictKind::Undecidable);
    assert_ne!(eval.undecidable_reason, UndecidableReason::None);

    // Spearman / Kendall rank-correlation suppression: r_s(20) = 0.44, p = .010 MUST NOT be evaluated as Pearson!
    let eval_sp = evaluate_nhst(
        &NhstClaimInput {
            stat_kind: NhstStatKind::R,
            stat: num(44, -2, -2),
            df1: Some(num(20, 0, 0)),
            df2: None,
            p_reported: num(10, -3, -3),
            context_flags: NHST_CTX_SPEARMAN_OR_KENDALL,
        },
        &cfg,
    );
    assert_eq!(eval_sp.outcome, NhstOutcome::SpearmanSuppressed);
    assert_eq!(eval_sp.verdict, VerdictKind::Undecidable);
    assert_eq!(eval_sp.epistemic_class, EpistemicClass::AdvisoryReview);

    Ok(())
}

#[test]
fn oracle_judge2_trap_multiplicity_and_one_tailed_gates() -> Result<(), Box<dyn Error>> {
    let cfg = NhstConfig::default();

    // Local Bonferroni / Holm / FDR adjustment: t(30) = 3.10 (raw p ~= 0.0042), adjusted p = 0.042.
    // Upward adjustment MUST be suppressed (0 FPs!).
    let eval_adj = evaluate_nhst(
        &NhstClaimInput {
            stat_kind: NhstStatKind::T,
            stat: num(310, -2, -2),
            df1: Some(num(30, 0, 0)),
            df2: None,
            p_reported: num(42, -3, -3),
            context_flags: NHST_CTX_MULTIPLICITY_ADJUSTED,
        },
        &cfg,
    );
    assert_eq!(eval_adj.outcome, NhstOutcome::MultiplicitySuppressed);
    assert_eq!(eval_adj.verdict, VerdictKind::Undecidable);
    assert_eq!(eval_adj.undecidable_reason, UndecidableReason::AdjustedPValueDetected);
    assert_eq!(eval_adj.epistemic_class, EpistemicClass::AdvisoryReview);

    // Downward impossible p under multiplicity adjustment (p_rep = 0.001 < raw p_min = 0.0041)
    // STILL caught unless exact/permutation flag is set!
    let eval_adj_down = evaluate_nhst(
        &NhstClaimInput {
            stat_kind: NhstStatKind::T,
            stat: num(310, -2, -2),
            df1: Some(num(30, 0, 0)),
            df2: None,
            p_reported: num(1, -3, -3),
            context_flags: NHST_CTX_MULTIPLICITY_ADJUSTED,
        },
        &cfg,
    );
    assert_eq!(eval_adj_down.verdict, VerdictKind::Inconsistent);
    assert_eq!(eval_adj_down.epistemic_class, EpistemicClass::ExactMathImpossibility);

    // If exact/permutation flag is ALSO set, downward mismatch is suppressed too
    let eval_perm = evaluate_nhst(
        &NhstClaimInput {
            stat_kind: NhstStatKind::T,
            stat: num(310, -2, -2),
            df1: Some(num(30, 0, 0)),
            df2: None,
            p_reported: num(1, -3, -3),
            context_flags: NHST_CTX_MULTIPLICITY_ADJUSTED | NHST_CTX_EXACT_OR_PERMUTATION,
        },
        &cfg,
    );
    assert_eq!(eval_perm.verdict, VerdictKind::Undecidable);

    // Local one-tailed gate: t(30) = 1.70 has two-tailed p ~= 0.0995, one-tailed p ~= 0.0497.
    // Reporting p = 0.050 with NHST_CTX_ONE_TAILED downgrades to AdvisoryReview(OneTailedAmbiguity).
    let eval_1t = evaluate_nhst(
        &NhstClaimInput {
            stat_kind: NhstStatKind::T,
            stat: num(170, -2, -2),
            df1: Some(num(30, 0, 0)),
            df2: None,
            p_reported: num(50, -3, -3),
            context_flags: NHST_CTX_ONE_TAILED,
        },
        &cfg,
    );
    assert_eq!(eval_1t.outcome, NhstOutcome::OneTailedAmbiguity);
    assert_eq!(eval_1t.epistemic_class, EpistemicClass::AdvisoryReview);
    assert_eq!(eval_1t.verdict, VerdictKind::Undecidable);
    assert_eq!(eval_1t.undecidable_reason, UndecidableReason::LocalOneTailedAmbiguity);

    Ok(())
}

// ============================================================================
// 4. Planted Genuine NHST Decision Errors & Slab Adapter (`NhstClaimRec`)
// ============================================================================

#[test]
fn oracle_planted_nhst_decision_errors_and_inequalities() -> Result<(), Box<dyn Error>> {
    let cfg = NhstConfig::default();

    // 1. t(28) = 1.45, p = .012 (true p ~= 0.158 > 0.05 -> DecisionError!)
    let e_t = evaluate_nhst(
        &NhstClaimInput {
            stat_kind: NhstStatKind::T,
            stat: num(145, -2, -2),
            df1: Some(num(28, 0, 0)),
            df2: None,
            p_reported: num(12, -3, -3),
            context_flags: 0,
        },
        &cfg,
    );
    assert_eq!(e_t.verdict, VerdictKind::Inconsistent);
    assert_eq!(e_t.outcome, NhstOutcome::DecisionError);
    assert!(e_t.is_decision_error);
    assert_eq!(e_t.epistemic_class, EpistemicClass::ExactMathImpossibility);

    // 2. F(2, 40) = 0.85, p = .003 (true p ~= 0.435 > 0.05 -> DecisionError!)
    let e_f = evaluate_nhst(
        &NhstClaimInput {
            stat_kind: NhstStatKind::F,
            stat: num(85, -2, -2),
            df1: Some(num(2, 0, 0)),
            df2: Some(num(40, 0, 0)),
            p_reported: num(3, -3, -3),
            context_flags: 0,
        },
        &cfg,
    );
    assert_eq!(e_f.verdict, VerdictKind::Inconsistent);
    assert_eq!(e_f.outcome, NhstOutcome::DecisionError);
    assert!(e_f.is_decision_error);
    assert_eq!(e_f.epistemic_class, EpistemicClass::ExactMathImpossibility);

    // 3. chi2(2) = 1.10, p = .009 (true p ~= 0.577 > 0.05 -> DecisionError!)
    let e_chi = evaluate_nhst(
        &NhstClaimInput {
            stat_kind: NhstStatKind::Chi2,
            stat: num(110, -2, -2),
            df1: Some(num(2, 0, 0)),
            df2: None,
            p_reported: num(9, -3, -3),
            context_flags: 0,
        },
        &cfg,
    );
    assert_eq!(e_chi.verdict, VerdictKind::Inconsistent);
    assert_eq!(e_chi.outcome, NhstOutcome::DecisionError);
    assert!(e_chi.is_decision_error);
    assert_eq!(e_chi.epistemic_class, EpistemicClass::ExactMathImpossibility);

    // 4. Z = 0.90, p = .001 (true p ~= 0.368 > 0.05 -> DecisionError!)
    let e_z = evaluate_nhst(
        &NhstClaimInput {
            stat_kind: NhstStatKind::Z,
            stat: num(90, -2, -2),
            df1: None,
            df2: None,
            p_reported: num(1, -3, -3),
            context_flags: 0,
        },
        &cfg,
    );
    assert_eq!(e_z.verdict, VerdictKind::Inconsistent);
    assert_eq!(e_z.outcome, NhstOutcome::DecisionError);
    assert!(e_z.is_decision_error);
    assert_eq!(e_z.epistemic_class, EpistemicClass::ExactMathImpossibility);

    // 5. Q(3) = 1.00, p < .05 (true p ~= 0.801 -> inequality DecisionError!)
    let e_q = evaluate_nhst(
        &NhstClaimInput {
            stat_kind: NhstStatKind::Q,
            stat: num(100, -2, -2),
            df1: Some(num(3, 0, 0)),
            df2: None,
            p_reported: num_cmp(5, -2, -2, Comparator::Lt),
            context_flags: 0,
        },
        &cfg,
    );
    assert_eq!(e_q.verdict, VerdictKind::Inconsistent);
    assert_eq!(e_q.outcome, NhstOutcome::DecisionError);

    // 6. Valid inequality: Z = 3.50, p < .001 (true p ~= 0.000465 -> Consistent!)
    let e_ok_lt = evaluate_nhst(
        &NhstClaimInput {
            stat_kind: NhstStatKind::Z,
            stat: num(350, -2, -2),
            df1: None,
            df2: None,
            p_reported: num_cmp(1, -3, -3, Comparator::Lt),
            context_flags: 0,
        },
        &cfg,
    );
    assert_eq!(e_ok_lt.verdict, VerdictKind::Consistent);

    // 7. Valid inequality: t(20) = 1.10, p = ns (true p ~= 0.284 > 0.05 -> Consistent!)
    let e_ok_ns = evaluate_nhst(
        &NhstClaimInput {
            stat_kind: NhstStatKind::T,
            stat: num(110, -2, -2),
            df1: Some(num(20, 0, 0)),
            df2: None,
            p_reported: num_cmp(5, -2, -2, Comparator::Ns),
            context_flags: 0,
        },
        &cfg,
    );
    assert_eq!(e_ok_ns.verdict, VerdictKind::Consistent);

    // 8. Slab adapter (`NhstClaimRec` -> `FindingRecord`) produces valid deterministic `FindingRecord`
    let numbers = vec![num(145, -2, -2), num(28, 0, 0), num(12, -3, -3)];
    let rec = NhstClaimRec {
        claim_id: 7,
        span_id: 3,
        stat_num_id: 0,
        df1_num_id: 1,
        df2_num_id: u32::MAX,
        p_num_id: 2,
        context_flags: 0,
        stat_kind: NhstStatKind::T as u8,
        _reserved: [0; 3],
    };
    let eval_rec = evaluate_nhst_claim_rec(&rec, &numbers, &NhstConfig {
        df_precision: DfPrecisionMode::FromReportedPrecision,
        ..NhstConfig::default()
    });
    assert_eq!(eval_rec.outcome, NhstOutcome::DecisionError);
    let finding = eval_rec.to_finding_record(
        DocId(42),
        RunId(1),
        DetectorId(101),
        rec.claim_id,
        0,
        [0.0, 0.0, 10.0, 10.0],
        SourceChannel::TextBuf,
        0,
        16,
    )?;
    finding.validate()?;
    assert!(finding.is_public_eligible());

    Ok(())
}

// ============================================================================
// 5. All 11 Skepthical Half-ULP Predicates, Range/Quantile Guards & SE/SD Screen
// ============================================================================

#[test]
fn oracle_all_11_skepthical_predicates_and_guards() -> Result<(), Box<dyn Error>> {
    let mode = ExactRoundingMode::UpOrDown;
    let jit = JitterPolicy::Binary64Ulps(1);

    // Range guards
    assert_eq!(check_correlation_range(&num(100, -2, -2), mode, jit).verdict, VerdictKind::Consistent);
    assert_eq!(check_correlation_range(&num(105, -2, -2), mode, jit).verdict, VerdictKind::Inconsistent);
    assert_eq!(check_r_squared_range(&num(-5, -2, -2), mode, jit).verdict, VerdictKind::Inconsistent);
    assert_eq!(check_non_negative(&num(-1, -1, -1), mode, jit).verdict, VerdictKind::Inconsistent);
    assert_eq!(
        check_range_guard(
            &num(705, -2, -2),
            &ExactRational::from_i64(1),
            &ExactRational::from_i64(7),
            mode,
            jit
        )
        .verdict,
        VerdictKind::Inconsistent
    );

    // Pairwise interval quantile ordering
    // Clean with overlapping rounding boundaries: min=1.0, Q1=1.0, med=2.5, Q3=4.0, max=4.0
    let q_ok = check_quantile_ordering(
        [
            Some(&num(10, -1, -1)),
            Some(&num(10, -1, -1)),
            Some(&num(25, -1, -1)),
            Some(&num(40, -1, -1)),
            Some(&num(40, -1, -1)),
        ],
        mode,
        jit,
    );
    assert_eq!(q_ok.verdict, VerdictKind::Consistent);

    // Strict pairwise inversion with missing Q1: min=3.0 > median=2.0
    let q_bad = check_quantile_ordering(
        [
            Some(&num(30, -1, -1)),
            None,
            Some(&num(20, -1, -1)),
            Some(&num(40, -1, -1)),
            Some(&num(50, -1, -1)),
        ],
        mode,
        jit,
    );
    assert_eq!(q_bad.verdict, VerdictKind::Inconsistent);
    assert_eq!(q_bad.guard_kind, GuardKind::QuantileOrdering);

    // Predicate 1: n / N = %  (15 / 47 = 31.91489% -> 31.9% passes, 33.0% fails)
    assert_eq!(check_pct_of_total(&num(15, 0, 0), &num(47, 0, 0), &num(319, -1, -1), mode, jit).verdict, VerdictKind::Consistent);
    assert_eq!(check_pct_of_total(&num(15, 0, 0), &num(47, 0, 0), &num(330, -1, -1), mode, jit).verdict, VerdictKind::Inconsistent);

    // Predicate 2: SE = SD / sqrt(N)  (SD = 10.0, N = 25 => SE = 2.00 passes, 3.00 fails)
    assert_eq!(check_se_from_sd_n(&num(100, -1, -1), 25, &num(200, -2, -2), mode, jit).verdict, VerdictKind::Consistent);
    assert_eq!(check_se_from_sd_n(&num(100, -1, -1), 25, &num(300, -2, -2), mode, jit).verdict, VerdictKind::Inconsistent);

    // Predicate 3: CI width = 2 * crit * SE (SE = 2.0, z = 1.96 => [6.08, 13.92] passes, [8.00, 12.00] fails)
    assert_eq!(check_ci_width_from_se(&num(608, -2, -2), &num(1392, -2, -2), &num(200, -2, -2), 1.959_963_984_5, mode, jit).verdict, VerdictKind::Consistent);
    assert_eq!(check_ci_width_from_se(&num(800, -2, -2), &num(1200, -2, -2), &num(200, -2, -2), 1.959_963_984_5, mode, jit).verdict, VerdictKind::Inconsistent);

    // Predicate 4: mean & SD vs [min, max] (min=1, max=7, N=25, mean=4.00, SD=1.50 passes; mean=7.50 fails; SD=0.10 fails 2-pin floor 6/sqrt(48)=0.866)
    assert_eq!(check_mean_sd_within_min_max(&num(400, -2, -2), &num(150, -2, -2), &num(100, -2, -2), &num(700, -2, -2), 25, DdofMode::Sample, mode, jit).verdict, VerdictKind::Consistent);
    assert_eq!(check_mean_sd_within_min_max(&num(750, -2, -2), &num(150, -2, -2), &num(100, -2, -2), &num(700, -2, -2), 25, DdofMode::Sample, mode, jit).verdict, VerdictKind::Inconsistent);
    assert_eq!(check_mean_sd_within_min_max(&num(400, -2, -2), &num(10, -2, -2), &num(100, -2, -2), &num(700, -2, -2), 25, DdofMode::Sample, mode, jit).verdict, VerdictKind::Inconsistent);

    // Predicate 5: IQR = Q3 - Q1 (Q1=10.2, Q3=15.7 => IQR=5.5 passes, 6.2 fails)
    assert_eq!(check_iqr_from_quartiles(&num(102, -1, -1), &num(157, -1, -1), &num(55, -1, -1), mode, jit).verdict, VerdictKind::Consistent);
    assert_eq!(check_iqr_from_quartiles(&num(102, -1, -1), &num(157, -1, -1), &num(62, -1, -1), mode, jit).verdict, VerdictKind::Inconsistent);

    // Predicate 6: range = max - min
    assert_eq!(check_range_from_min_max(&num(12, -1, -1), &num(87, -1, -1), &num(75, -1, -1), mode, jit).verdict, VerdictKind::Consistent);
    assert_eq!(check_range_from_min_max(&num(12, -1, -1), &num(87, -1, -1), &num(85, -1, -1), mode, jit).verdict, VerdictKind::Inconsistent);

    // Predicate 7: var = SD^2 (SD=2.30 -> 5.29 passes, 6.00 fails)
    assert_eq!(check_var_from_sd(&num(230, -2, -2), &num(529, -2, -2), mode, jit).verdict, VerdictKind::Consistent);
    assert_eq!(check_var_from_sd(&num(230, -2, -2), &num(600, -2, -2), mode, jit).verdict, VerdictKind::Inconsistent);

    // Predicate 8: CV = SD / |mean| (SD=3.0, mean=15.0 -> CV=0.20 passes, 0.35 fails)
    assert_eq!(check_cv_from_sd_mean(&num(30, -1, -1), &num(150, -1, -1), &num(20, -2, -2), false, mode, jit).verdict, VerdictKind::Consistent);
    assert_eq!(check_cv_from_sd_mean(&num(30, -1, -1), &num(150, -1, -1), &num(35, -2, -2), false, mode, jit).verdict, VerdictKind::Inconsistent);

    // Predicate 9: ratio = a / b (a=12.0, b=4.0 -> 3.00 passes, 3.50 fails)
    assert_eq!(check_ratio(&num(120, -1, -1), &num(40, -1, -1), &num(300, -2, -2), mode, jit).verdict, VerdictKind::Consistent);
    assert_eq!(check_ratio(&num(120, -1, -1), &num(40, -1, -1), &num(350, -2, -2), mode, jit).verdict, VerdictKind::Inconsistent);

    // Predicate 10: sum = n * mean (+ parts sum to total)
    assert_eq!(check_sum_from_n_mean(10, &num(425, -2, -2), &num(425, -1, -1), mode, jit).verdict, VerdictKind::Consistent);
    assert_eq!(check_sum_from_n_mean(10, &num(425, -2, -2), &num(450, -1, -1), mode, jit).verdict, VerdictKind::Inconsistent);
    assert_eq!(
        check_parts_sum_to_total(&[num(12, 0, 0), num(18, 0, 0), num(20, 0, 0)], &num(50, 0, 0), mode, jit).verdict,
        VerdictKind::Consistent
    );
    assert_eq!(
        check_parts_sum_to_total(&[num(12, 0, 0), num(18, 0, 0), num(20, 0, 0)], &num(55, 0, 0), mode, jit).verdict,
        VerdictKind::Inconsistent
    );

    // Predicate 11: diff = m1 - m2 (10.4 - 6.1 = 4.3 passes, 4.8 fails)
    assert_eq!(check_diff(&num(104, -1, -1), &num(61, -1, -1), &num(43, -1, -1), mode, jit).verdict, VerdictKind::Consistent);
    assert_eq!(check_diff(&num(104, -1, -1), &num(61, -1, -1), &num(48, -1, -1), mode, jit).verdict, VerdictKind::Inconsistent);

    // SE/SD Confusion Pre-Screen:
    // Suppose true SD = 12.0, N = 100, so true SE = 1.20.
    // Paper mislabels SE = 1.20 as "SD", while also reporting IQR = 16.2 (Wan/Luo implied SD ~= 12.0).
    let screen = detect_se_sd_confusion(
        &num(120, -2, -2), // reported dispersion labeled SD, actually SE
        100,
        Some(&num(162, -1, -1)), // IQR
        None,
        None,
        None,
        mode,
        jit,
    );
    assert!(screen.is_confusion_candidate);
    assert_eq!(screen.direction, Some(SeSdDirection::SeMislabeledAsSd));
    assert_eq!(screen.recommended_class, EpistemicClass::AdvisoryReview);

    Ok(())
}

// ============================================================================
// 6. Adversarial Review Permanent Regression Oracles (P0-1..P3-21)
// ============================================================================

#[test]
fn oracle_regression_p0_4_positive_exponents_and_floor_ceil() -> Result<(), Box<dyn Error>> {
    // P0-4: Positive-exponent scientific notation `1.2e3` (mantissa=12, scale=2, prec=2) => [1150, 1250]
    let n_12e3 = ReportedNumber::new(
        1,
        0,
        PROSE_CELL_ID,
        0,
        0,
        12,
        2,
        2,
        2,
        Comparator::Exact,
        SourceChannel::TextBuf,
        NUM_FLAG_SCI_NOTATION,
    );
    let iv_12e3 = ExactDecimalInterval::from_reported(
        &n_12e3,
        ExactRoundingMode::UpOrDown,
        JitterPolicy::None,
    )?;
    assert_eq!(iv_12e3.lo, ExactRational::from_i64(1_150));
    assert_eq!(iv_12e3.hi, ExactRational::from_i64(1_250));

    // `5e6` (mantissa=5, scale=6, prec=6) => [4_500_000, 5_500_000]
    let n_5e6 = ReportedNumber::new(
        1,
        0,
        PROSE_CELL_ID,
        0,
        0,
        5,
        6,
        6,
        1,
        Comparator::Exact,
        SourceChannel::TextBuf,
        NUM_FLAG_SCI_NOTATION,
    );
    let iv_5e6 = ExactDecimalInterval::from_reported(
        &n_5e6,
        ExactRoundingMode::UpOrDown,
        JitterPolicy::None,
    )?;
    assert_eq!(iv_5e6.lo, ExactRational::from_i64(4_500_000));
    assert_eq!(iv_5e6.hi, ExactRational::from_i64(5_500_000));

    // P2-13: Floor `[x, x + U)` and Ceiling `(x - U, x]` across positive, zero, and negative signs
    assert_eq!(ExactRoundingMode::from(RoundingMode::Floor), ExactRoundingMode::Floor);
    assert_eq!(ExactRoundingMode::from(RoundingMode::Ceiling), ExactRoundingMode::Ceiling);

    let neg_2 = num(-2, 0, 0);
    let iv_floor =
        ExactDecimalInterval::from_reported(&neg_2, ExactRoundingMode::Floor, JitterPolicy::None)?;
    assert_eq!(iv_floor.lo, ExactRational::from_i64(-2));
    assert_eq!(iv_floor.hi, ExactRational::from_i64(-1));
    assert!(iv_floor.contains_rational(&ExactRational::from_i64(-2)));
    assert!(!iv_floor.contains_rational(&ExactRational::from_i64(-1)));

    let iv_ceil = ExactDecimalInterval::from_reported(
        &neg_2,
        ExactRoundingMode::Ceiling,
        JitterPolicy::None,
    )?;
    assert_eq!(iv_ceil.lo, ExactRational::from_i64(-3));
    assert_eq!(iv_ceil.hi, ExactRational::from_i64(-2));
    assert!(!iv_ceil.contains_rational(&ExactRational::from_i64(-3)));
    assert!(iv_ceil.contains_rational(&ExactRational::from_i64(-2)));

    // P2-14 & P3-20: ExactRational::to_f64 underflow/overflow & outward to_f64_bounds
    let tiny_pos = ExactRational::new(ExactInt::from_i64(1), pow10_exact(400))?;
    assert_eq!(tiny_pos.to_f64(), 0.0);
    assert_eq!(tiny_pos.to_f64_floor(), 0.0);
    assert_eq!(tiny_pos.to_f64_ceil(), f64::from_bits(1));

    let huge_pos = ExactRational::from_exact_int(pow10_exact(400));
    assert_eq!(huge_pos.to_f64(), f64::INFINITY);
    assert_eq!(huge_pos.to_f64_floor(), f64::MAX);
    assert_eq!(huge_pos.to_f64_ceil(), f64::INFINITY);

    // Subnormal ldexp accuracy past -1074 shift (1 / 10^315 ~= 1e-315, subnormal f64)
    let subnorm = ExactRational::new(ExactInt::from_i64(1), pow10_exact(315))?;
    let sf = subnorm.to_f64();
    assert!(sf > 0.0 && ((sf - 1e-315).abs() / 1e-315) < 1e-6);

    // Outward bounds on non-dyadic rational [0.1, 0.3]: lo_f64 <= 0.1 and hi_f64 >= 0.3
    let iv_dec = ExactDecimalInterval::from_reported(
        &num(2, -1, -1),
        ExactRoundingMode::UpOrDown,
        JitterPolicy::None,
    )?;
    let (lo_f, hi_f) = iv_dec.to_f64_bounds();
    assert!(lo_f <= 0.15 && hi_f >= 0.25);

    Ok(())
}

#[test]
fn oracle_regression_p1_6_special_huge_df_inf_and_nan() -> Result<(), Box<dyn Error>> {
    // P3-19: Invalid a <= 0 or b <= 0 or NaN must return NaN BEFORE x <= 0 / x >= 1 short-circuit
    assert!(reg_incomplete_beta(0.0, 1.0, 0.0).is_nan());
    assert!(reg_incomplete_beta(-1.0, 1.0, 1.0).is_nan());
    assert!(reg_incomplete_beta(1.0, 0.0, 1.0).is_nan());
    assert!(reg_incomplete_beta(f64::NAN, 1.0, 0.0).is_nan());
    assert!(log_reg_incomplete_beta(0.0, 1.0, 0.0).is_nan());
    assert!(log_reg_incomplete_beta(-2.0, 3.0, 1.0).is_nan());

    // Infinite df limits
    let p_norm_10 = normal_sf_two_tailed(10.0);
    assert!((student_t_sf_two_tailed(10.0, f64::INFINITY) - p_norm_10).abs() == 0.0);
    assert!(
        (log_student_t_sf(10.0, f64::INFINITY) - log_normal_sf_two_tailed(10.0)).abs() == 0.0
    );
    assert!(chi2_sf(10.0, f64::INFINITY).is_nan());
    assert!(log_chi2_sf(10.0, f64::INFINITY).is_nan());

    // F(d1, inf) -> chi2_sf(d1 * f, d1)
    assert!((f_sf(2.5, 5.0, f64::INFINITY) - chi2_sf(12.5, 5.0)).abs() < 1e-15);
    // F(inf, d2) -> lower chi2(d2) at d2 / f
    let f_inf_d2 = f_sf(2.0, f64::INFINITY, 10.0);
    let expected_lower = 1.0 - chi2_sf(5.0, 10.0);
    assert!((f_inf_d2 - expected_lower).abs() < 1e-14);
    assert!((f_sf(1.0, f64::INFINITY, f64::INFINITY) - 0.5).abs() == 0.0);

    // Huge df Student-t: student_t(10.0, 1e20) ~= 1.523970604832105e-23 (NOT 0.999999766!)
    let t_huge = student_t_sf_two_tailed(10.0, 1e20);
    assert!(
        ((t_huge - p_norm_10).abs() / p_norm_10) < 1e-12,
        "t(10, 1e20)={t_huge:e} vs normal={p_norm_10:e}"
    );
    let t_1e14 = student_t_sf_two_tailed(10.0, 1e14);
    assert!(
        ((t_1e14 - p_norm_10).abs() / p_norm_10) < 1e-9,
        "t(10, 1e14)={t_1e14:e}"
    );

    // Huge df chi2_sf near mean (Temme asymptotic — no series truncation!)
    let c_1e8 = chi2_sf(1e8, 1e8);
    assert!(
        (c_1e8 - 0.499_981_193_680_546_3).abs() < 1e-12,
        "chi2_sf(1e8, 1e8)={c_1e8}"
    );
    let c_1e12 = chi2_sf(1e12, 1e12);
    assert!(
        (c_1e12 - 0.499_999_811_936_805_5).abs() < 1e-12,
        "chi2_sf(1e12, 1e12)={c_1e12}"
    );

    // Huge (d1, d2) F near 1.0 (Temme/Lugannani-Rice — no CF truncation!)
    let f_1e12 = f_sf(1.0, 1e12, 1e12);
    assert!((f_1e12 - 0.5).abs() < 1e-12, "f_sf(1.0, 1e12, 1e12)={f_1e12}");

    // Non-finite overflow in evaluate_nhst must return UndecidableInput(NumericOverflow), NEVER ExactMathImpossibility!
    let huge_stat = ReportedNumber::new(
        1,
        0,
        PROSE_CELL_ID,
        0,
        0,
        1,
        400,
        400,
        1,
        Comparator::Exact,
        SourceChannel::TextBuf,
        NUM_FLAG_SCI_NOTATION,
    );
    let eval_ovf = evaluate_nhst(
        &NhstClaimInput {
            stat_kind: NhstStatKind::T,
            stat: huge_stat,
            df1: Some(num(20, 0, 0)),
            df2: None,
            p_reported: num(5, -2, -2),
            context_flags: 0,
        },
        &NhstConfig::default(),
    );
    assert_eq!(eval_ovf.verdict, VerdictKind::Undecidable);
    assert_eq!(eval_ovf.outcome, NhstOutcome::UndecidableInput);
    assert_eq!(eval_ovf.undecidable_reason, UndecidableReason::NumericOverflow);
    assert_ne!(eval_ovf.epistemic_class, EpistemicClass::ExactMathImpossibility);

    Ok(())
}

#[test]
fn oracle_regression_p1_7_p1_8_p1_12_p3_21_nhst_hardening() -> Result<(), Box<dyn Error>> {
    let cfg = NhstConfig::default();

    // P1-7: Inequality test statistics
    // F(2, 40) < 1.00, p > .50 -> Consistent (F in [0, 1.0] => p in [0.377, 1.0])
    let f_lt_ok = evaluate_nhst(
        &NhstClaimInput {
            stat_kind: NhstStatKind::F,
            stat: num_cmp(100, -2, -2, Comparator::Lt),
            df1: Some(num(2, 0, 0)),
            df2: Some(num(40, 0, 0)),
            p_reported: num_cmp(50, -2, -2, Comparator::Gt),
            context_flags: 0,
        },
        &cfg,
    );
    assert_eq!(f_lt_ok.verdict, VerdictKind::Consistent);
    assert!((f_lt_ok.p_interval.1 - 1.0).abs() < 1e-12);

    // F(2, 40) < 1.00, p < .01 -> DecisionError (p_min ~= 0.377 >= 0.01)
    let f_lt_bad = evaluate_nhst(
        &NhstClaimInput {
            stat_kind: NhstStatKind::F,
            stat: num_cmp(100, -2, -2, Comparator::Lt),
            df1: Some(num(2, 0, 0)),
            df2: Some(num(40, 0, 0)),
            p_reported: num_cmp(1, -2, -2, Comparator::Lt),
            context_flags: 0,
        },
        &cfg,
    );
    assert_eq!(f_lt_bad.verdict, VerdictKind::Inconsistent);
    assert_eq!(f_lt_bad.outcome, NhstOutcome::DecisionError);

    // t(20) > 3.50, p < .001 -> Consistent (t in [3.50, +inf) => p_min = 0.0)
    let t_gt_ok = evaluate_nhst(
        &NhstClaimInput {
            stat_kind: NhstStatKind::T,
            stat: num_cmp(350, -2, -2, Comparator::Gt),
            df1: Some(num(20, 0, 0)),
            df2: None,
            p_reported: num_cmp(1, -3, -3, Comparator::Lt),
            context_flags: 0,
        },
        &cfg,
    );
    assert_eq!(t_gt_ok.verdict, VerdictKind::Consistent);
    assert_eq!(t_gt_ok.p_interval.0, 0.0);

    // t(20) > 3.50, p > .05 -> DecisionError (p_max ~= 0.0023 <= 0.05)
    let t_gt_bad = evaluate_nhst(
        &NhstClaimInput {
            stat_kind: NhstStatKind::T,
            stat: num_cmp(350, -2, -2, Comparator::Gt),
            df1: Some(num(20, 0, 0)),
            df2: None,
            p_reported: num_cmp(5, -2, -2, Comparator::Gt),
            context_flags: 0,
        },
        &cfg,
    );
    assert_eq!(t_gt_bad.verdict, VerdictKind::Inconsistent);
    assert_eq!(t_gt_bad.outcome, NhstOutcome::DecisionError);

    // t(20) < -3.50, p > .05 -> DecisionError (signed negative bound)
    let t_neg_lt_bad = evaluate_nhst(
        &NhstClaimInput {
            stat_kind: NhstStatKind::T,
            stat: num_cmp(-350, -2, -2, Comparator::Lt),
            df1: Some(num(20, 0, 0)),
            df2: None,
            p_reported: num_cmp(5, -2, -2, Comparator::Gt),
            context_flags: 0,
        },
        &cfg,
    );
    assert_eq!(t_neg_lt_bad.verdict, VerdictKind::Inconsistent);
    assert_eq!(t_neg_lt_bad.outcome, NhstOutcome::DecisionError);

    // P1-8: `t(20) = 8.50, p = n.s.` with mantissa = 0 MUST classify as DecisionError!
    let t_ns_bad = evaluate_nhst(
        &NhstClaimInput {
            stat_kind: NhstStatKind::T,
            stat: num(850, -2, -2),
            df1: Some(num(20, 0, 0)),
            df2: None,
            p_reported: num_cmp(0, 0, 0, Comparator::Ns),
            context_flags: 0,
        },
        &cfg,
    );
    assert_eq!(t_ns_bad.verdict, VerdictKind::Inconsistent);
    assert_eq!(t_ns_bad.outcome, NhstOutcome::DecisionError);
    assert!(t_ns_bad.is_decision_error);

    // P1-12: FindingId must remain invariant across outcome changes for the same claim
    let f1 = f_lt_ok.to_finding_record(
        DocId(99),
        RunId(1),
        DetectorId(7),
        42,
        0,
        [0.0; 4],
        SourceChannel::TextBuf,
        0,
        10,
    )?;
    let f2 = f_lt_bad.to_finding_record(
        DocId(99),
        RunId(2),
        DetectorId(7),
        42,
        0,
        [0.0; 4],
        SourceChannel::TextBuf,
        0,
        10,
    )?;
    assert_eq!(f1.finding_id, f2.finding_id);

    // P3-21: r(3) = 0.99, p = 0.090 -> df=3 gives p ~= 0.0012, df=N-2=1 gives p ~= 0.0901 -> RNVsDfAmbiguity!
    let r3 = evaluate_nhst(
        &NhstClaimInput {
            stat_kind: NhstStatKind::R,
            stat: num(99, -2, -2),
            df1: Some(num(3, 0, 0)),
            df2: None,
            p_reported: num(90, -3, -3),
            context_flags: 0,
        },
        &cfg,
    );
    assert_eq!(r3.outcome, NhstOutcome::RNVsDfAmbiguity);
    assert_eq!(r3.verdict, VerdictKind::Undecidable);
    assert_eq!(r3.epistemic_class, EpistemicClass::AdvisoryReview);

    // P0-1 & P0-2: Canonical stat kinds & new downgrade context flags
    let sp_rec = NhstClaimRec {
        claim_id: 1,
        span_id: 0,
        stat_num_id: 0,
        df1_num_id: 1,
        df2_num_id: ABSENT_NUM_ID,
        p_num_id: 2,
        context_flags: 0,
        stat_kind: NhstStatKind::SpearmanRho as u8,
        _reserved: [0; 3],
    };
    let nums = vec![num(44, -2, -2), num(20, 0, 0), num(10, -3, -3)];
    let eval_sp = evaluate_nhst_claim_rec(&sp_rec, &nums, &cfg);
    assert_eq!(eval_sp.outcome, NhstOutcome::SpearmanSuppressed);
    assert_eq!(eval_sp.verdict, VerdictKind::Undecidable);

    for kind in [
        NhstStatKind::Unknown,
        NhstStatKind::MannWhitneyU,
        NhstStatKind::KruskalH,
        NhstStatKind::WilcoxonW,
        NhstStatKind::BetaSe,
        NhstStatKind::POnly,
    ] {
        let ev = evaluate_nhst(
            &NhstClaimInput {
                stat_kind: kind,
                stat: num(145, -2, -2),
                df1: Some(num(28, 0, 0)),
                df2: None,
                p_reported: num(12, -3, -3),
                context_flags: 0,
            },
            &cfg,
        );
        assert_eq!(ev.verdict, VerdictKind::Undecidable);
        assert_eq!(ev.outcome, NhstOutcome::UndecidableInput);
    }

    for flag in [
        NHST_CTX_MULTIPLE_RESULTS,
        NHST_CTX_HAS_EXPR_OR_FRACTION,
        NHST_CTX_MALFORMED_TOKEN,
        NHST_CTX_CORRUPTED_OP,
        NHST_CTX_VARIANCE_EQUALITY_F,
        NHST_CTX_PATHWAY_ACTIVATION_Z,
        NHST_CTX_POSTHOC_PAIRWISE,
    ] {
        let ev = evaluate_nhst(
            &NhstClaimInput {
                stat_kind: NhstStatKind::T,
                stat: num(145, -2, -2),
                df1: Some(num(28, 0, 0)),
                df2: None,
                p_reported: num(12, -3, -3),
                context_flags: flag,
            },
            &cfg,
        );
        assert_eq!(ev.verdict, VerdictKind::Undecidable);
        assert_eq!(ev.epistemic_class, EpistemicClass::AdvisoryReview);
    }

    // NHST_CTX_N_INSTEAD_OF_DF on R: r = 0.44, n = 20, p = 0.052 -> Consistent directly at df = 18!
    let r_with_n = evaluate_nhst(
        &NhstClaimInput {
            stat_kind: NhstStatKind::R,
            stat: num(44, -2, -2),
            df1: Some(num(20, 0, 0)),
            df2: None,
            p_reported: num(52, -3, -3),
            context_flags: NHST_CTX_N_INSTEAD_OF_DF,
        },
        &cfg,
    );
    assert_eq!(r_with_n.verdict, VerdictKind::Consistent);

    // NHST_CTX_N_INSTEAD_OF_DF with n = 2 -> InvalidParameterDomain (df = n - 2 = 0)
    let r_bad_n = evaluate_nhst(
        &NhstClaimInput {
            stat_kind: NhstStatKind::R,
            stat: num(44, -2, -2),
            df1: Some(num(2, 0, 0)),
            df2: None,
            p_reported: num(50, -2, -2),
            context_flags: NHST_CTX_N_INSTEAD_OF_DF,
        },
        &cfg,
    );
    assert_eq!(r_bad_n.verdict, VerdictKind::Inconsistent);
    assert_eq!(r_bad_n.outcome, NhstOutcome::InvalidParameterDomain);

    Ok(())
}

#[test]
fn oracle_regression_p2_15_guards_hardening() -> Result<(), Box<dyn Error>> {
    let mode = ExactRoundingMode::UpOrDown;
    let jit = JitterPolicy::Binary64Ulps(1);

    // 1. Popoviciu clamped-zero: sd = 0.0 under TruncateTowardZero on degenerate [5, 5] must pass
    let five = ExactRational::from_i64(5);
    let pop_zero = check_popoviciu_sd_ceiling(
        &num(0, -1, -1),
        5,
        &five,
        &five,
        None,
        DdofMode::Sample,
        ExactRoundingMode::TruncateTowardZero,
        JitterPolicy::None,
    );
    assert_eq!(pop_zero.verdict, VerdictKind::Consistent);

    // 2. check_cv_from_sd_mean: reject negative SD; accept both unsigned and signed CV for negative mean
    let cv_neg_sd = check_cv_from_sd_mean(&num(-10, -1, -1), &num(100, -1, -1), &num(10, -2, -2), false, mode, jit);
    assert_eq!(cv_neg_sd.verdict, VerdictKind::Inconsistent);

    let cv_neg_mean_unsigned =
        check_cv_from_sd_mean(&num(20, -1, -1), &num(-100, -1, -1), &num(20, -2, -2), false, mode, jit);
    assert_eq!(cv_neg_mean_unsigned.verdict, VerdictKind::Consistent);
    let cv_neg_mean_signed =
        check_cv_from_sd_mean(&num(20, -1, -1), &num(-100, -1, -1), &num(-20, -2, -2), false, mode, jit);
    assert_eq!(cv_neg_mean_signed.verdict, VerdictKind::Consistent);
    let cv_neg_mean_wrong =
        check_cv_from_sd_mean(&num(20, -1, -1), &num(-100, -1, -1), &num(50, -2, -2), false, mode, jit);
    assert_eq!(cv_neg_mean_wrong.verdict, VerdictKind::Inconsistent);

    // 3. check_mean_sd_within_min_max propagates Undecidable for n = 1 (no NaN witness in Consistent)
    let mm_n1 = check_mean_sd_within_min_max(
        &num(50, -1, -1),
        &num(0, -1, -1),
        &num(50, -1, -1),
        &num(50, -1, -1),
        1,
        DdofMode::Sample,
        mode,
        jit,
    );
    assert_eq!(mm_n1.verdict, VerdictKind::Undecidable);

    // 4. check_ci_width_from_se returns Undecidable(NumericOverflow) on non-finite f64 conversion
    let huge = ReportedNumber::new(
        1,
        0,
        PROSE_CELL_ID,
        0,
        0,
        1,
        400,
        400,
        1,
        Comparator::Exact,
        SourceChannel::TextBuf,
        NUM_FLAG_SCI_NOTATION,
    );
    let ci_ovf = check_ci_width_from_se(&num(0, 0, 0), &huge, &num(10, -1, -1), 1.96, mode, jit);
    assert_eq!(ci_ovf.verdict, VerdictKind::Undecidable);
    assert_eq!(ci_ovf.undecidable_reason, UndecidableReason::NumericOverflow);

    // 5. Scientific-notation count `1.2e3` uses rounding interval [1150, 1250], not exact point 1200
    let sci_12e3 = ReportedNumber::new(
        1,
        0,
        PROSE_CELL_ID,
        0,
        0,
        12,
        2,
        2,
        2,
        Comparator::Exact,
        SourceChannel::TextBuf,
        NUM_FLAG_SCI_NOTATION,
    );
    let sci_24e3 = ReportedNumber::new(
        2,
        0,
        PROSE_CELL_ID,
        0,
        0,
        24,
        2,
        2,
        2,
        Comparator::Exact,
        SourceChannel::TextBuf,
        NUM_FLAG_SCI_NOTATION,
    );
    // 1240 / 2360 = 52.54% -> inside [1150, 1250] / [2350, 2450], would fail if treated as exact 1200/2400 = 50%
    let pct_sci = check_pct_of_total(&sci_12e3, &sci_24e3, &num(520, -1, -1), mode, jit);
    assert_eq!(pct_sci.verdict, VerdictKind::Consistent);
    let sum_sci = check_parts_sum_to_total(&[sci_12e3, sci_12e3], &num(2500, 0, 0), mode, jit);
    assert_eq!(sum_sci.verdict, VerdictKind::Consistent);

    Ok(())
}

#[test]
fn oracle_cross_crate_ns_ingest_to_ns_audit_nhst() -> Result<(), Box<dyn Error>> {
    let cfg = NhstConfig::default();

    // Clean claims across all 6 parametric families parsed directly via ns_ingest::nhst_ast
    let clean_cases = [
        ("Z = 1.96, p = .050", NhstStatKind::Z, VerdictKind::Consistent),
        ("t(28) = 2.05, p = .050", NhstStatKind::T, VerdictKind::Consistent),
        ("r(28) = .36, p = .051", NhstStatKind::R, VerdictKind::Consistent),
        ("chi2(2) = 5.99, p = .050", NhstStatKind::Chi2, VerdictKind::Consistent),
        ("Q(3) = 7.81, p = .050", NhstStatKind::Q, VerdictKind::Consistent),
        ("F(2, 40) = 3.23, p = .050", NhstStatKind::F, VerdictKind::Consistent),
        // Inequality statistic: F(2, 40) < 1.00, p > .50
        ("F(2, 40) < 1.00, p > .50", NhstStatKind::F, VerdictKind::Consistent),
        // Explicit sample size r = .45, n = 30 (df = 28 -> p ~= 0.0126)
        ("r = .45, n = 30, p = .013", NhstStatKind::R, VerdictKind::Consistent),
    ];

    for (snippet, expected_kind, expected_verdict) in clean_cases {
        let ext = parse_nhst_claims(snippet, SourceChannel::TextBuf as u8);
        assert!(
            !ext.claims.is_empty(),
            "ns-ingest failed to parse clean claim: {snippet}"
        );
        let claim = &ext.claims[0];
        assert_eq!(
            NhstStatKind::from_u8(claim.stat_kind),
            Some(expected_kind),
            "stat_kind mismatch for `{snippet}`"
        );
        let ev = evaluate_nhst_claim_rec(claim, &ext.numbers, &cfg);
        assert_eq!(
            ev.verdict, expected_verdict,
            "unexpected verdict for `{snippet}`: {ev:?}"
        );
    }

    // Planted decision error with `p = n.s.` parsed end-to-end
    let ext_ns = parse_nhst_claims("t(20) = 8.50, p = n.s.", SourceChannel::TextBuf as u8);
    assert!(!ext_ns.claims.is_empty(), "failed to parse `p = n.s.`");
    let ev_ns = evaluate_nhst_claim_rec(&ext_ns.claims[0], &ext_ns.numbers, &cfg);
    assert_eq!(ev_ns.verdict, VerdictKind::Inconsistent);
    assert_eq!(ev_ns.outcome, NhstOutcome::DecisionError);

    // Spearman rank correlation parsed end-to-end -> suppressed (never ExactMathImpossibility)
    let ext_sp = parse_nhst_claims(
        "Spearman rho = 0.44, n = 20, p = .010",
        SourceChannel::TextBuf as u8,
    );
    assert!(!ext_sp.claims.is_empty(), "failed to parse Spearman claim");
    let ev_sp = evaluate_nhst_claim_rec(&ext_sp.claims[0], &ext_sp.numbers, &cfg);
    assert_eq!(ev_sp.verdict, VerdictKind::Undecidable);
    assert_eq!(ev_sp.outcome, NhstOutcome::SpearmanSuppressed);

    // Prism variance-equality F test beside t-test -> downgraded to Undecidable (AdvisoryReview)
    let ext_var_f = parse_nhst_claims(
        "F test to compare variances: F(9, 9) = 1.45, p = .012",
        SourceChannel::TextBuf as u8,
    );
    assert!(!ext_var_f.claims.is_empty(), "failed to parse Prism variance F");
    let ev_var_f = evaluate_nhst_claim_rec(&ext_var_f.claims[0], &ext_var_f.numbers, &cfg);
    assert_eq!(ev_var_f.verdict, VerdictKind::Undecidable);
    assert_eq!(ev_var_f.epistemic_class, EpistemicClass::AdvisoryReview);

    Ok(())
}

#[test]
fn oracle_undisclosed_one_tailed_skarlinski_downgraded_to_advisory_review()
-> Result<(), Box<dyn Error>> {
    let cfg = NhstConfig::default();

    // 1. Skarlinski 2024 undisclosed one-tailed positive t:
    //    t(8.6) = 3.49 has two-tailed p ~= 0.00729, one-tailed p ~= 0.00365 -> reported p = 0.0036.
    //    Without local NHST_CTX_ONE_TAILED cue, MUST emit OneTailedAmbiguity strictly capped at
    //    EpistemicClass::AdvisoryReview (NEVER auto-public Class 1 ExactMathImpossibility!).
    let ev_pos_1t = evaluate_nhst(
        &NhstClaimInput {
            stat_kind: NhstStatKind::T,
            stat: num(349, -2, -2),
            df1: Some(num(86, -1, -1)),
            df2: None,
            p_reported: num(36, -4, -4),
            context_flags: 0,
        },
        &cfg,
    );
    assert_eq!(ev_pos_1t.verdict, VerdictKind::Inconsistent);
    assert_eq!(ev_pos_1t.outcome, NhstOutcome::OneTailedAmbiguity);
    assert_eq!(ev_pos_1t.epistemic_class, EpistemicClass::AdvisoryReview);
    assert_eq!(ev_pos_1t.undecidable_reason, UndecidableReason::None);
    let rec_pos = ev_pos_1t.to_finding_record(
        DocId(901),
        RunId(1),
        DetectorId(400),
        1,
        0,
        [0.0; 4],
        SourceChannel::TextBuf,
        0,
        10,
    )?;
    assert!(!rec_pos.is_public_eligible());

    // 2. Skarlinski 2024 undisclosed one-tailed negative t under `alternative = 'greater'`:
    //    t(8.5) = -0.42 has two-tailed p ~= 0.6848, upper-tail P(T >= -0.42) = 1 - p/2 ~= 0.6576 -> p = 0.66.
    //    MUST downgrade to AdvisoryReview(OneTailedAmbiguity) and NEVER auto-public!
    let ev_neg_1t = evaluate_nhst(
        &NhstClaimInput {
            stat_kind: NhstStatKind::T,
            stat: num(-42, -2, -2),
            df1: Some(num(85, -1, -1)),
            df2: None,
            p_reported: num(66, -2, -2),
            context_flags: 0,
        },
        &cfg,
    );
    assert_eq!(ev_neg_1t.verdict, VerdictKind::Inconsistent);
    assert_eq!(ev_neg_1t.outcome, NhstOutcome::OneTailedAmbiguity);
    assert_eq!(ev_neg_1t.epistemic_class, EpistemicClass::AdvisoryReview);
    assert_eq!(ev_neg_1t.undecidable_reason, UndecidableReason::None);
    let rec_neg = ev_neg_1t.to_finding_record(
        DocId(902),
        RunId(1),
        DetectorId(400),
        2,
        0,
        [0.0; 4],
        SourceChannel::TextBuf,
        0,
        10,
    )?;
    assert!(!rec_neg.is_public_eligible());

    // 3. Genuine impossibility failing BOTH two-tailed (0.158) AND one-tailed (0.079):
    //    t(28) = 1.45, p = 0.012 MUST remain Class 1 ExactMathImpossibility (public-eligible!).
    let ev_genuine = evaluate_nhst(
        &NhstClaimInput {
            stat_kind: NhstStatKind::T,
            stat: num(145, -2, -2),
            df1: Some(num(28, 0, 0)),
            df2: None,
            p_reported: num(12, -3, -3),
            context_flags: 0,
        },
        &cfg,
    );
    assert_eq!(ev_genuine.verdict, VerdictKind::Inconsistent);
    assert_eq!(ev_genuine.outcome, NhstOutcome::DecisionError);
    assert_eq!(
        ev_genuine.epistemic_class,
        EpistemicClass::ExactMathImpossibility
    );
    let rec_gen = ev_genuine.to_finding_record(
        DocId(903),
        RunId(1),
        DetectorId(400),
        3,
        0,
        [0.0; 4],
        SourceChannel::TextBuf,
        0,
        10,
    )?;
    assert!(rec_gen.is_public_eligible());

    Ok(())
}
