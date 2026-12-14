//! Direct-oracle test suite for Wave 4 Milestone M4c (`ns-audit::stat` extended):
//! - `PORT` correlation-matrix SDP dual certificate (`faer`)
//! - Interval equal-variance & Welch summary-ANOVA (Judge 2 overlap-band & 10,000x non-monotonicity)
//! - Deterministic BLAKE3-seeded Studentized weighted-F Carlisle-Stouffer baseline test
//! - Lattice-gated terminal-digit uniformity chi-square

use core::f64::consts::PI;

use faer::{Mat, Side};
use ns_audit::stat::carlisle::{
    CarlisleArmSummary, CarlisleBaselineVar, CarlisleConfig, CarlisleInput, CarlisleOutcome,
    DESIGN_FLAG_CLUSTER_RCT, DESIGN_FLAG_NON_RANDOMIZED, DESIGN_FLAG_STRATIFIED_OR_MINIMIZED,
    DETECTOR_STAT_CARLISLE_STOUFFER, DETECTOR_STAT_TERMINAL_DIGIT_CHI2, TerminalDigitConfig,
    TerminalDigitInput, TerminalDigitOutcome, check_terminal_digits, evaluate_carlisle_baseline,
};
use ns_audit::stat::granularity::GranularityKind;
use ns_audit::stat::matrix_anova::{
    AnovaGroupSummary, AnovaMethod, CORR_FLAG_DIAGONAL_RELIABILITY, CORR_FLAG_NONE,
    CORR_FLAG_PAIRWISE_MISSING, CORR_FLAG_POLYCHORIC_OR_TETRACHORIC, CORR_FLAG_SPLIT_TRIANGLE,
    CorrMatrixInput,
    DETECTOR_STAT_PORT_CORR_MATRIX, DETECTOR_STAT_SUMMARY_ANOVA, MAX_ANOVA_GROUPS, PortConfig,
    PortOutcome, SdpDualCertificate, SummaryAnovaConfig, SummaryAnovaInput, SummaryAnovaOutcome,
    check_correlation_matrix_port, check_summary_anova, check_summary_anova_equal_var,
    check_summary_anova_welch, exact_weighted_ssb_bounds, verify_sdp_dual_certificate,
};
use ns_core::ids::{DocId, RunId};
use ns_core::number::{
    Comparator, NUM_FLAG_DUAL_CHANNEL_CONFLICT, NUM_FLAG_UNRELIABLE_OCR, PROSE_CELL_ID,
    ReportedNumber, SourceChannel,
};
use ns_core::slab::MethodsMetaRec;
use ns_core::verdict::{EpistemicClass, UndecidableReason, VerdictKind};

fn num(mantissa: i128, scale: i16, prec: i16) -> ReportedNumber {
    ReportedNumber::new(
        1,
        0,
        PROSE_CELL_ID,
        0,
        4,
        mantissa,
        scale,
        prec,
        3,
        Comparator::Exact,
        SourceChannel::TextBuf,
        0,
    )
}

fn num_cmp(mantissa: i128, scale: i16, prec: i16, cmp: Comparator) -> ReportedNumber {
    ReportedNumber::new(
        1,
        0,
        PROSE_CELL_ID,
        0,
        4,
        mantissa,
        scale,
        prec,
        3,
        cmp,
        SourceChannel::TextBuf,
        0,
    )
}

fn round_dp(v: f64, dp: i32) -> f64 {
    let f = 10.0_f64.powi(dp);
    (v * f).round() / f
}

fn raw_min_eig(dim: usize, entries: &[f64]) -> Result<f64, String> {
    let m = Mat::<f64>::from_fn(dim, dim, |i, j| entries[i * dim + j]);
    let eigs = m
        .self_adjoint_eigenvalues(Side::Lower)
        .map_err(|e| format!("symmetric eigen failed: {e:?}"))?;
    eigs.first()
        .copied()
        .ok_or_else(|| "empty eigenvalues".to_owned())
}

// ============================================================================
// 1. PORT Correlation-Matrix SDP Dual Certificate Oracles (`faer`)
// ============================================================================

#[test]
fn port_judge2_valid_20x20_rank2_2dp_matrix_returns_consistent_zero_fp() -> Result<(), String> {
    // Judge 2 counterexample: a genuine 20x20 rank-2 correlation matrix R_true = U U^T
    // (100% PSD!) rounded to 2 decimal places acquires raw lambda_min < -0.020!
    let dim = 20usize;
    let thetas: Vec<f64> = (0..dim).map(|i| ((i as f64) * 1.11 + 0.13) % PI).collect();
    let mut entries = vec![0.0_f64; dim * dim];
    for i in 0..dim {
        for j in 0..dim {
            entries[i * dim + j] = if i == j {
                1.0
            } else {
                round_dp((thetas[i] - thetas[j]).cos(), 2)
            };
        }
    }

    // Confirm raw matrix really is strictly indefinite (lambda_min < -0.020)
    let lmin = raw_min_eig(dim, &entries)?;
    assert!(
        lmin < -0.020,
        "expected raw 20x20 rank-2 2-dp matrix to have lambda_min < -0.020, got {lmin}"
    );

    let input = CorrMatrixInput::from_f64_uniform_dp(dim, entries, -2, CORR_FLAG_NONE);
    let verdict = check_correlation_matrix_port(&input, &PortConfig::default());

    assert_eq!(verdict.verdict, VerdictKind::Consistent);
    assert_eq!(verdict.undecidable_reason, UndecidableReason::None);
    assert_eq!(verdict.outcome, PortOutcome::ConsistentInRoundingBox);
    assert!(verdict.dual_certificate.is_none());
    assert!(verdict.raw_lambda_min < -0.020);
    let witness = verdict
        .primal_witness
        .ok_or_else(|| "should return feasible PSD primal witness".to_owned())?;
    let witness_min_eig = raw_min_eig(dim, &witness)?;
    assert!(
        witness_min_eig >= -1e-9,
        "primal witness must be PSD, got lambda_min={witness_min_eig}"
    );
    // Every off-diagonal entry of primal witness must lie inside [R_ij - 0.005, R_ij + 0.005]
    for i in 0..dim {
        assert!((witness[i * dim + i] - 1.0).abs() <= 1e-9);
        for j in 0..dim {
            if i != j {
                let diff = (witness[i * dim + j] - input.entries[i * dim + j]).abs();
                assert!(
                    diff <= input.half_widths[i * dim + j] + 1e-11,
                    "primal witness ({i},{j}) violated rounding box: diff={diff}"
                );
            }
        }
    }
    Ok(())
}

#[test]
fn port_tampered_3x3_and_5x5_impossible_matrices_emit_verified_sdp_dual_certificates()
-> Result<(), String> {
    // 3x3 impossible: r12 = 0.90, r13 = 0.90, r23 = -0.50 at 2 dp (minimum valid r23 is 0.90^2 - (1-0.90^2) = 0.62!)
    let r3 = vec![
        1.00, 0.90, 0.90, //
        0.90, 1.00, -0.50, //
        0.90, -0.50, 1.00,
    ];
    let in3 = CorrMatrixInput::from_f64_uniform_dp(3, r3, -2, CORR_FLAG_NONE);
    let v3 = check_correlation_matrix_port(&in3, &PortConfig::default());

    assert_eq!(v3.verdict, VerdictKind::Inconsistent);
    assert_eq!(v3.epistemic_class, EpistemicClass::ExactMathImpossibility);
    assert_eq!(v3.undecidable_reason, UndecidableReason::None);
    assert_eq!(v3.outcome, PortOutcome::ImpossibleDualCertified);

    let cert3 = v3
        .dual_certificate
        .as_ref()
        .ok_or_else(|| "must emit verified SDP dual certificate".to_owned())?;
    assert!(cert3.lambda_min_y > 0.0, "dual Y must be strictly PD");
    assert!(
        cert3.dual_objective < -1e-9,
        "dual objective must be strictly negative"
    );
    assert!(verify_sdp_dual_certificate(&in3, cert3, 1e-9));

    // Independent raw faer check inside the oracle test itself
    let y_min_eig = raw_min_eig(3, &cert3.dual_matrix)?;
    assert!(y_min_eig > 0.0);
    let mut dual_val = 0.0;
    for i in 0..3 {
        for j in 0..3 {
            let yij = cert3.dual_matrix[i * 3 + j];
            dual_val += yij * in3.entries[i * 3 + j];
            if i != j {
                dual_val += yij.abs() * in3.half_widths[i * 3 + j];
            }
        }
    }
    assert!(
        dual_val < -1e-9,
        "independently computed dual objective must be < -1e-9, got {dual_val}"
    );

    // 5x5 impossible matrix: embed an impossible principal triangle inside a 5x5 matrix
    // with subtle non-Weyl-trivial violation (still strictly impossible at 2 dp).
    let r5 = vec![
        1.00, 0.85, 0.85, 0.20, 0.10, //
        0.85, 1.00, 0.15, 0.20, 0.10, //
        0.85, 0.15, 1.00, 0.20, 0.10, //
        0.20, 0.20, 0.20, 1.00, 0.30, //
        0.10, 0.10, 0.10, 0.30, 1.00,
    ];
    let in5 = CorrMatrixInput::from_f64_uniform_dp(5, r5, -2, CORR_FLAG_NONE);
    let v5 = check_correlation_matrix_port(&in5, &PortConfig::default());
    assert_eq!(v5.verdict, VerdictKind::Inconsistent);
    assert_eq!(v5.epistemic_class, EpistemicClass::ExactMathImpossibility);
    let cert5 = v5
        .dual_certificate
        .as_ref()
        .ok_or_else(|| "5x5 must emit verified SDP dual certificate".to_owned())?;
    assert!(cert5.lambda_min_y > 0.0);
    assert!(cert5.dual_objective < -1e-9);
    assert!(verify_sdp_dual_certificate(&in5, cert5, 1e-9));

    // Verify FindingRecord serialization & public eligibility
    let rec = v5
        .to_finding_record(
            DocId(77),
            RunId(1),
            DETECTOR_STAT_PORT_CORR_MATRIX,
            3,
            0,
            [0.0, 0.0, 100.0, 100.0],
        )
        .map_err(|e| e.to_string())?;
    assert!(rec.is_public_eligible());
    assert!(!rec.witness_blob.is_empty());
    Ok(())
}

#[test]
fn port_suppression_gates_polychoric_pairwise_split_triangle_and_nonsymmetric_zero_fp() {
    let impossible = vec![
        1.00, 0.90, 0.90, //
        0.90, 1.00, -0.50, //
        0.90, -0.50, 1.00,
    ];

    // Polychoric / tetrachoric
    let in_poly = CorrMatrixInput::from_f64_uniform_dp(
        3,
        impossible.clone(),
        -2,
        CORR_FLAG_POLYCHORIC_OR_TETRACHORIC,
    );
    let v_poly = check_correlation_matrix_port(&in_poly, &PortConfig::default());
    assert_eq!(v_poly.verdict, VerdictKind::Undecidable);
    assert_eq!(
        v_poly.undecidable_reason,
        UndecidableReason::NonLatticeEstimator
    );
    assert_eq!(v_poly.outcome, PortOutcome::SuppressedPolychoricOrPairwise);

    // Pairwise missingness
    let in_pair =
        CorrMatrixInput::from_f64_uniform_dp(3, impossible.clone(), -2, CORR_FLAG_PAIRWISE_MISSING);
    let v_pair = check_correlation_matrix_port(&in_pair, &PortConfig::default());
    assert_eq!(v_pair.verdict, VerdictKind::Undecidable);
    assert_eq!(
        v_pair.undecidable_reason,
        UndecidableReason::NonLatticeEstimator
    );

    // Explicit split-triangle flag
    let in_split =
        CorrMatrixInput::from_f64_uniform_dp(3, impossible, -2, CORR_FLAG_SPLIT_TRIANGLE);
    let v_split = check_correlation_matrix_port(&in_split, &PortConfig::default());
    assert_eq!(v_split.verdict, VerdictKind::Undecidable);
    assert_eq!(v_split.outcome, PortOutcome::SuppressedSplitTriangle);

    // Implicit non-symmetric matrix (upper = Group A, lower = Group B without explicit flag)
    let asym = vec![
        1.00, 0.90, 0.90, //
        0.10, 1.00, -0.50, //
        0.20, 0.30, 1.00,
    ];
    let in_asym = CorrMatrixInput::from_f64_uniform_dp(3, asym, -2, CORR_FLAG_NONE);
    let v_asym = check_correlation_matrix_port(&in_asym, &PortConfig::default());
    assert_eq!(v_asym.verdict, VerdictKind::Undecidable);
    assert_eq!(
        v_asym.undecidable_reason,
        UndecidableReason::NonLatticeEstimator
    );
    assert_eq!(v_asym.outcome, PortOutcome::SuppressedNonSymmetric);
}

#[test]
fn port_diagonal_reliability_cronbach_alpha_flag_returns_undecidable_zero_fp() {
    // Even if off-diagonals are impossible or diagonal holds Cronbach's alpha instead of 1.0,
    // CORR_FLAG_DIAGONAL_RELIABILITY must abstain immediately as Undecidable/NonLatticeEstimator.
    let alpha_diag = vec![
        0.84, 0.90, 0.90, //
        0.90, 0.87, -0.50, //
        0.90, -0.50, 0.81,
    ];
    let in_alpha = CorrMatrixInput::from_f64_uniform_dp(
        3,
        alpha_diag,
        -2,
        CORR_FLAG_DIAGONAL_RELIABILITY,
    );
    let v_alpha = check_correlation_matrix_port(&in_alpha, &PortConfig::default());
    assert_eq!(v_alpha.verdict, VerdictKind::Undecidable);
    assert_eq!(v_alpha.epistemic_class, EpistemicClass::AdvisoryReview);
    assert_eq!(
        v_alpha.undecidable_reason,
        UndecidableReason::NonLatticeEstimator
    );
    assert_eq!(v_alpha.outcome, PortOutcome::SuppressedOtherNonPsd);
    assert!(v_alpha.dual_certificate.is_none());

    // Also verify when diagonal was normalized to 1.0 by a parser before passing to PORT
    let normalized_diag = vec![
        1.00, 0.90, 0.90, //
        0.90, 1.00, -0.50, //
        0.90, -0.50, 1.00,
    ];
    let in_norm = CorrMatrixInput::from_f64_uniform_dp(
        3,
        normalized_diag,
        -2,
        CORR_FLAG_DIAGONAL_RELIABILITY,
    );
    let v_norm = check_correlation_matrix_port(&in_norm, &PortConfig::default());
    assert_eq!(v_norm.verdict, VerdictKind::Undecidable);
    assert_eq!(v_norm.epistemic_class, EpistemicClass::AdvisoryReview);
    assert_eq!(
        v_norm.undecidable_reason,
        UndecidableReason::NonLatticeEstimator
    );
    assert!(v_norm.dual_certificate.is_none());
}

#[test]
fn port_direct_psd_clean_matrix_passes_immediately() {
    let clean = vec![
        1.00, 0.45, 0.30, //
        0.45, 1.00, 0.50, //
        0.30, 0.50, 1.00,
    ];
    let input = CorrMatrixInput::from_f64_uniform_dp(3, clean, -2, CORR_FLAG_NONE);
    let v = check_correlation_matrix_port(&input, &PortConfig::default());
    assert_eq!(v.verdict, VerdictKind::Consistent);
    assert_eq!(v.outcome, PortOutcome::ConsistentDirectPsd);
}

// ============================================================================
// 2. Interval Equal-Variance & Welch Summary-ANOVA Oracles
// ============================================================================

#[test]
fn anova_equal_var_overlap_band_ssb_max_matches_bruteforce_enumeration() -> Result<(), String> {
    // Judge 2 overlap-band trap: K=5 groups with overlapping mean intervals
    // (so SSB_min == 0.0 exactly!) and asymmetric sample sizes where naive
    // midpoint thresholding misses the true vertex SSB_max!
    let weights = [50.0, 5.0, 20.0, 8.0, 35.0];
    let m_lo = [9.5, 9.6, 9.7, 9.8, 9.9];
    let m_hi = [10.5, 10.6, 10.4, 10.8, 10.3];

    let (ssb_min, ssb_max) = exact_weighted_ssb_bounds(&weights, &m_lo, &m_hi)
        .ok_or_else(|| "exact bounds".to_owned())?;

    // Intervals all overlap around [9.9, 10.3], so SSB_min MUST be 0.0
    assert!(
        ssb_min.abs() <= 1e-12,
        "overlapping intervals must yield SSB_min == 0, got {ssb_min}"
    );

    // Brute-force check all 2^5 = 32 vertices
    let w_sum: f64 = weights.iter().sum();
    let mut bf_max = 0.0_f64;
    for mask in 0..(1u32 << weights.len()) {
        let mut m = [0.0_f64; 5];
        let mut wm = 0.0;
        for i in 0..5 {
            m[i] = if (mask & (1 << i)) != 0 {
                m_hi[i]
            } else {
                m_lo[i]
            };
            wm += weights[i] * m[i];
        }
        let mu = wm / w_sum;
        let ssb: f64 = (0..5).map(|i| weights[i] * (m[i] - mu).powi(2)).sum();
        if ssb > bf_max {
            bf_max = ssb;
        }
    }
    assert!(
        (ssb_max - bf_max).abs() <= 1e-10 * bf_max.max(1.0),
        "exact SSB_max ({ssb_max}) must match brute-force vertex max ({bf_max})"
    );
    assert!(ssb_max > 1.0, "SSB_max must be strictly non-zero");

    // Also test non-overlapping intervals where SSB_min > 0
    let m_lo2 = [1.0, 5.0, 10.0];
    let m_hi2 = [2.0, 6.0, 11.0];
    let w2 = [10.0, 15.0, 20.0];
    let (smin2, smax2) =
        exact_weighted_ssb_bounds(&w2, &m_lo2, &m_hi2).ok_or_else(|| "bounds".to_owned())?;
    let mu_expected: f64 = (10.0 * 2.0 + 15.0 * 6.0 + 20.0 * 10.0) / 45.0;
    let smin_expected = 10.0 * (2.0 - mu_expected).powi(2)
        + 15.0 * (6.0 - mu_expected).powi(2)
        + 20.0 * (10.0 - mu_expected).powi(2);
    assert!((smin2 - smin_expected).abs() <= 1e-10);
    assert!(smax2 > smin2);
    Ok(())
}

#[test]
fn anova_welch_judge2_s2_050_to_1050_10000x_non_monotone_counterexample() -> Result<(), String> {
    // Part A (K=2 Welch): n1=2, m1=0.00, s1=1.00; n2=100, m2=20.00, s2 in [0.50, 10.50]
    let g1 = AnovaGroupSummary {
        n: 2,
        mean: num(0, -2, -2),
        sd: num(100, -2, -2),
    };
    let g2 = AnovaGroupSummary {
        n: 100,
        mean: num(2000, -2, -2),
        sd: num(55, -1, 1),
    };
    let input_k2 = SummaryAnovaInput {
        groups: vec![g1, g2],
        reported_f: None,
        reported_p: Some(num(1, -5, -5)),
        reported_t: None,
        estimator_flags: 0,
    };
    let v_k2 = check_summary_anova_welch(&input_k2, &SummaryAnovaConfig::default());
    assert_eq!(
        v_k2.verdict,
        VerdictKind::Consistent,
        "Welch interval optimizer must capture non-monotone p drop as s2: 0.50 -> 10.50"
    );
    let b2 = v_k2
        .welch_bounds
        .ok_or_else(|| "welch bounds".to_owned())?;
    assert!(
        b2.p_lo < 1e-7 && b2.p_hi > 1e-2,
        "expected >10,000x Welch p-range across s2 in [0.50, 10.50], got [{}, {}]",
        b2.p_lo,
        b2.p_hi
    );
    assert!(
        b2.p_hi / b2.p_lo > 10_000.0,
        "ratio p_hi / p_lo must exceed 10,000x, got {}",
        b2.p_hi / b2.p_lo
    );

    // Part B (K=3 Welch): non-monotone BOTH in F_W (increasing F_W with s2) AND in p_W!
    let input_k3 = SummaryAnovaInput {
        groups: vec![
            AnovaGroupSummary {
                n: 2,
                mean: num(0, -2, -2),
                sd: num(100, -2, -2),
            },
            AnovaGroupSummary {
                n: 100,
                mean: num(500, -2, -2),
                sd: num(55, -1, 1),
            },
            AnovaGroupSummary {
                n: 2,
                mean: num(1000, -2, -2),
                sd: num(100, -2, -2),
            },
        ],
        reported_f: Some(num(424, -1, -1)),
        reported_p: Some(num(26, -4, -4)),
        reported_t: None,
        estimator_flags: 0,
    };
    let v_k3 = check_summary_anova_welch(&input_k3, &SummaryAnovaConfig::default());
    assert_eq!(
        v_k3.verdict,
        VerdictKind::Consistent,
        "K=3 Welch must find F=42.4 & p=0.0026 feasible at large s2"
    );
    let b3 = v_k3
        .welch_bounds
        .ok_or_else(|| "K=3 welch bounds".to_owned())?;
    assert!(b3.f_hi >= 42.4 && b3.f_lo <= 33.5);
    assert!(b3.p_lo <= 0.0027 && b3.p_hi >= 0.07);

    // Part C (K=3 Welch strict interior maximum in s2):
    let input_interior = SummaryAnovaInput {
        groups: vec![
            AnovaGroupSummary {
                n: 10,
                mean: num(0, -2, -2),
                sd: num(100, -2, -2),
            },
            AnovaGroupSummary {
                n: 10,
                mean: num(500, -2, -2),
                sd: num(55, -1, 1),
            },
            AnovaGroupSummary {
                n: 10,
                mean: num(1000, -2, -2),
                sd: num(100, -2, -2),
            },
        ],
        reported_f: Some(num(24107, -2, -2)),
        reported_p: None,
        reported_t: None,
        estimator_flags: 0,
    };
    let v_int = check_summary_anova_welch(&input_interior, &SummaryAnovaConfig::default());
    assert_eq!(
        v_int.verdict,
        VerdictKind::Consistent,
        "K=3 Welch interior optimizer must capture strict interior maximum F=241.07 at s2=1.00"
    );
    let bi = v_int
        .welch_bounds
        .ok_or_else(|| "interior welch bounds".to_owned())?;
    assert!(
        bi.f_hi >= 241.07,
        "expected f_hi >= 241.07 at interior s2=1.00, got {}",
        bi.f_hi
    );
    Ok(())
}

#[test]
fn anova_planted_mismatch_caught_and_clean_equal_var_and_welch_tables_pass() -> Result<(), String> {
    let groups = vec![
        AnovaGroupSummary {
            n: 20,
            mean: num(1000, -2, -2),
            sd: num(200, -2, -2),
        },
        AnovaGroupSummary {
            n: 20,
            mean: num(1100, -2, -2),
            sd: num(200, -2, -2),
        },
        AnovaGroupSummary {
            n: 20,
            mean: num(1200, -2, -2),
            sd: num(200, -2, -2),
        },
    ];

    let clean_in = SummaryAnovaInput {
        groups: groups.clone(),
        reported_f: Some(num(500, -2, -2)),
        reported_p: Some(num(10, -3, -3)),
        reported_t: None,
        estimator_flags: 0,
    };
    let clean_v = check_summary_anova_equal_var(&clean_in, &SummaryAnovaConfig::default());
    assert_eq!(clean_v.verdict, VerdictKind::Consistent);
    assert_eq!(clean_v.outcome, SummaryAnovaOutcome::Consistent);

    let bad_in = SummaryAnovaInput {
        groups: groups.clone(),
        reported_f: Some(num(1850, -2, -2)),
        reported_p: Some(num_cmp(1, -3, -3, Comparator::Lt)),
        reported_t: None,
        estimator_flags: 0,
    };
    let bad_eq = check_summary_anova_equal_var(&bad_in, &SummaryAnovaConfig::default());
    assert_eq!(bad_eq.verdict, VerdictKind::Inconsistent);
    assert_eq!(
        bad_eq.epistemic_class,
        EpistemicClass::ExactMathImpossibility
    );

    let bad_unspec = check_summary_anova(
        &bad_in,
        AnovaMethod::Unspecified,
        &SummaryAnovaConfig::default(),
    );
    assert_eq!(bad_unspec.verdict, VerdictKind::Inconsistent);
    assert_eq!(
        bad_unspec.epistemic_class,
        EpistemicClass::ExactMathImpossibility
    );
    assert_eq!(bad_unspec.outcome, SummaryAnovaOutcome::BothMethodsInconsistent);

    let rec = bad_unspec
        .to_finding_record(
            DocId(88),
            RunId(1),
            DETECTOR_STAT_SUMMARY_ANOVA,
            1,
            2,
            [0.0, 0.0, 50.0, 20.0],
        )
        .map_err(|e| e.to_string())?;
    assert!(rec.is_public_eligible());

    let hetero_groups = vec![
        AnovaGroupSummary {
            n: 10,
            mean: num(1000, -2, -2),
            sd: num(100, -2, -2),
        },
        AnovaGroupSummary {
            n: 10,
            mean: num(1200, -2, -2),
            sd: num(100, -2, -2),
        },
        AnovaGroupSummary {
            n: 50,
            mean: num(1100, -2, -2),
            sd: num(800, -2, -2),
        },
    ];
    let probe = check_summary_anova_welch(
        &SummaryAnovaInput {
            groups: hetero_groups.clone(),
            reported_f: None,
            reported_p: None,
            reported_t: None,
            estimator_flags: 0,
        },
        &SummaryAnovaConfig::default(),
    );
    let wb = probe
        .welch_bounds
        .ok_or_else(|| "welch bounds".to_owned())?;
    let mid_fw_x100 = (0.5 * (wb.f_lo + wb.f_hi) * 100.0).round() as i128;
    let hetero_in = SummaryAnovaInput {
        groups: hetero_groups,
        reported_f: Some(num(mid_fw_x100, -2, -2)),
        reported_p: None,
        reported_t: None,
        estimator_flags: 0,
    };
    let eq_only = check_summary_anova_equal_var(&hetero_in, &SummaryAnovaConfig::default());
    assert_eq!(
        eq_only.verdict,
        VerdictKind::Inconsistent,
        "equal-var alone should reject Welch F on strongly heteroscedastic groups"
    );
    let unspec_ok = check_summary_anova(
        &hetero_in,
        AnovaMethod::Unspecified,
        &SummaryAnovaConfig::default(),
    );
    assert_eq!(
        unspec_ok.verdict,
        VerdictKind::Consistent,
        "Unspecified method must accept table explained by Welch ANOVA (zero FP)"
    );
    Ok(())
}

// ============================================================================
// 3. Studentized Weighted-F Carlisle-Stouffer Oracles
// ============================================================================

fn fabricated_identical_vars(count: usize) -> Vec<CarlisleBaselineVar> {
    // 12 baseline variables across 2 arms (n=40 each) with suspiciously near-identical means
    (0..count)
        .map(|j| CarlisleBaselineVar {
            var_idx: j as u32,
            arms: vec![
                CarlisleArmSummary {
                    n: 40,
                    mean: num(5000 + (j as i128) * 100, -2, -2),
                    sd: num(1000, -2, -2),
                },
                CarlisleArmSummary {
                    n: 40,
                    mean: num(5001 + (j as i128) * 100, -2, -2), // delta = 0.01 vs SE = 2.24!
                    sd: num(1000, -2, -2),
                },
            ],
            is_categorical: false,
            is_bounded_discrete: false,
            is_stratified_covariate: false,
            panel_group: None,
        })
        .collect()
}

#[test]
fn carlisle_cluster_rct_stratified_and_non_randomized_abstain_with_zero_alerts() {
    let vars = fabricated_identical_vars(12);
    for (label, flag) in [
        ("ClusterRCT", DESIGN_FLAG_CLUSTER_RCT),
        ("StratifiedOrMinimized", DESIGN_FLAG_STRATIFIED_OR_MINIMIZED),
        ("NonRandomized", DESIGN_FLAG_NON_RANDOMIZED),
    ] {
        let meta = MethodsMetaRec {
            design_flags: flag,
            ..MethodsMetaRec::default()
        };
        let input = CarlisleInput {
            doc_id: DocId(101),
            table_id: 1,
            design_flags: 0,
            variables: vars.clone(),
        }
        .with_methods_meta(&meta);
        let verdict = evaluate_carlisle_baseline(&input, &CarlisleConfig::default());
        assert_eq!(
            verdict.verdict,
            VerdictKind::Undecidable,
            "{label} must abstain"
        );
        assert_eq!(
            verdict.undecidable_reason,
            UndecidableReason::NonLatticeEstimator
        );
        assert_eq!(verdict.outcome, CarlisleOutcome::SuppressedClusterOrStratified);
        assert_eq!(verdict.epistemic_class, EpistemicClass::AdvisoryReview);
    }
}

#[test]
fn carlisle_deterministic_blake3_studentized_weighted_f_and_strict_advisory_cap()
-> Result<(), String> {
    let input = CarlisleInput {
        doc_id: DocId(0xDEAD_BEEF_CAFE_0042),
        table_id: 2,
        design_flags: 0,
        variables: fabricated_identical_vars(12),
    };
    let cfg = CarlisleConfig::default();

    let v1 = evaluate_carlisle_baseline(&input, &cfg);
    let v2 = evaluate_carlisle_baseline(&input, &cfg);

    assert_eq!(v1.stouffer_z.to_bits(), v2.stouffer_z.to_bits());
    assert_eq!(
        v1.combined_p_two_tailed.to_bits(),
        v2.combined_p_two_tailed.to_bits()
    );
    assert_eq!(v1.var_results.len(), 12);
    assert_eq!(v1.vars_used, 12);

    assert_eq!(v1.verdict, VerdictKind::Inconsistent);
    assert_eq!(v1.outcome, CarlisleOutcome::SuspiciouslySimilar);
    assert_eq!(v1.epistemic_class, EpistemicClass::AdvisoryReview);
    assert!(v1.stouffer_z < -5.0);
    assert!(v1.combined_p_two_tailed < 1e-6);

    let f1 = v1
        .to_finding_record(
            RunId(1),
            DETECTOR_STAT_CARLISLE_STOUFFER,
            2,
            [10.0, 20.0, 300.0, 400.0],
        )
        .map_err(|e| e.to_string())?;
    let f2 = v2
        .to_finding_record(
            RunId(1),
            DETECTOR_STAT_CARLISLE_STOUFFER,
            2,
            [10.0, 20.0, 300.0, 400.0],
        )
        .map_err(|e| e.to_string())?;
    assert_eq!(f1.finding_id, f2.finding_id);
    assert_eq!(f1.epistemic_class, EpistemicClass::AdvisoryReview);
    assert!(
        !f1.is_public_eligible(),
        "single-trial Carlisle MUST NEVER be public-eligible!"
    );

    let too_few = CarlisleInput {
        doc_id: DocId(99),
        table_id: 1,
        design_flags: 0,
        variables: fabricated_identical_vars(2),
    };
    let v_few = evaluate_carlisle_baseline(&too_few, &cfg);
    assert_eq!(v_few.verdict, VerdictKind::Undecidable);
    assert_eq!(
        v_few.undecidable_reason,
        UndecidableReason::InsufficientLengthOrPrecision
    );

    let mut dup_panel = fabricated_identical_vars(6);
    for v in &mut dup_panel {
        v.panel_group = Some(1);
    }
    let v_dup = evaluate_carlisle_baseline(
        &CarlisleInput {
            doc_id: DocId(100),
            table_id: 1,
            design_flags: 0,
            variables: dup_panel,
        },
        &cfg,
    );
    assert_eq!(v_dup.verdict, VerdictKind::Undecidable);
    assert_eq!(v_dup.vars_used, 1);
    Ok(())
}

#[test]
fn carlisle_clean_small_n_rct_does_not_false_flag() {
    // Clean simulated RCT at small n=8 per arm (where naive fixed-sigma Carlisle had 5.2x FPR blowup!)
    // Use realistic balanced draws around mean=50, sd=10 (t-scores roughly in [-1.4, 1.4]).
    let arm_pairs: [(f64, f64, f64, f64); 8] = [
        (48.20, 9.80, 51.90, 10.40),
        (52.10, 11.20, 49.40, 8.90),
        (49.50, 9.50, 50.80, 10.10),
        (54.30, 12.10, 47.90, 9.60),
        (50.10, 8.70, 53.20, 10.80),
        (47.60, 10.30, 51.10, 9.20),
        (51.40, 9.90, 48.80, 11.50),
        (49.80, 10.60, 52.70, 9.40),
    ];
    let vars: Vec<CarlisleBaselineVar> = arm_pairs
        .iter()
        .enumerate()
        .map(|(j, &(m1, s1, m2, s2))| CarlisleBaselineVar {
            var_idx: j as u32,
            arms: vec![
                CarlisleArmSummary {
                    n: 8,
                    mean: num((m1 * 100.0).round() as i128, -2, -2),
                    sd: num((s1 * 100.0).round() as i128, -2, -2),
                },
                CarlisleArmSummary {
                    n: 8,
                    mean: num((m2 * 100.0).round() as i128, -2, -2),
                    sd: num((s2 * 100.0).round() as i128, -2, -2),
                },
            ],
            is_categorical: false,
            is_bounded_discrete: false,
            is_stratified_covariate: false,
            panel_group: None,
        })
        .collect();
    let v = evaluate_carlisle_baseline(
        &CarlisleInput {
            doc_id: DocId(555),
            table_id: 1,
            design_flags: 0,
            variables: vars,
        },
        &CarlisleConfig::default(),
    );
    assert_eq!(v.verdict, VerdictKind::Consistent);
    assert_eq!(v.outcome, CarlisleOutcome::Consistent);
    assert!(v.combined_p_two_tailed > 0.05);
}

// ============================================================================
// 4. Lattice-Gated Terminal-Digit Uniformity Chi-Square Oracles
// ============================================================================

#[test]
fn terminal_digits_abstains_on_n5_and_n20_integer_mean_lattices_zero_fp() {
    // Judge 2 J2-11: N = 5 integer means at 1 dp ONLY produce terminal digits {0, 2, 4, 6, 8}!
    let n5_vals: Vec<ReportedNumber> = (0..50)
        .map(|i| {
            let sum = 10 + (i as i128);
            // sum / 5 = (sum * 2) * 10^-1
            num(sum * 2, -1, -1)
        })
        .collect();
    let v_n5 = check_terminal_digits(
        &TerminalDigitInput {
            doc_id: DocId(201),
            table_id: 1,
            col_idx: 1,
            values: n5_vals,
            granularity: GranularityKind::Integer,
            sample_n: Some(5),
            items_averaged: 1,
            reported_sd: None,
        },
        &TerminalDigitConfig::default(),
    );
    assert_eq!(v_n5.verdict, VerdictKind::Undecidable);
    assert_eq!(v_n5.undecidable_reason, UndecidableReason::CoarseLatticeDigits);
    assert_eq!(v_n5.outcome, TerminalDigitOutcome::SuppressedLatticeArtifact);

    // Judge 2 J2-11: N = 20 integer means at 2 dp ONLY produce terminal digits {0, 5}!
    let n20_vals: Vec<ReportedNumber> = (0..50)
        .map(|i| {
            let sum = 100 + (i as i128);
            // sum / 20 = (sum * 5) * 10^-2
            num(sum * 5, -2, -2)
        })
        .collect();
    let v_n20 = check_terminal_digits(
        &TerminalDigitInput {
            doc_id: DocId(202),
            table_id: 1,
            col_idx: 2,
            values: n20_vals,
            granularity: GranularityKind::Integer,
            sample_n: Some(20),
            items_averaged: 1,
            reported_sd: None,
        },
        &TerminalDigitConfig::default(),
    );
    assert_eq!(v_n20.verdict, VerdictKind::Undecidable);
    assert_eq!(
        v_n20.undecidable_reason,
        UndecidableReason::CoarseLatticeDigits
    );
    assert_eq!(
        v_n20.outcome,
        TerminalDigitOutcome::SuppressedLatticeArtifact
    );
}

#[test]
fn terminal_digits_catches_fabricated_0_5_continuous_column_as_advisory_only() -> Result<(), String> {
    // Non-grid continuous measurements (irregular quadratic/cubic gaps, NOT an arithmetic sweep)
    // whose terminal digits were fabricated to alternate strictly between {0, 5}!
    let fabricated: Vec<ReportedNumber> = (0..50)
        .map(|i| {
            let k = i as i128;
            let irregular_tens = 100 + k * k * 3 + k * 7 + (k % 5) * 11;
            let last_digit = if i % 2 == 0 { 0 } else { 5 };
            num(irregular_tens * 10 + last_digit, -2, -2)
        })
        .collect();
    let v = check_terminal_digits(
        &TerminalDigitInput {
            doc_id: DocId(203),
            table_id: 3,
            col_idx: 4,
            values: fabricated,
            granularity: GranularityKind::Continuous,
            sample_n: None,
            items_averaged: 1,
            reported_sd: Some(15.0),
        },
        &TerminalDigitConfig::default(),
    );
    assert_eq!(v.verdict, VerdictKind::Inconsistent);
    assert_eq!(v.epistemic_class, EpistemicClass::AdvisoryReview);
    assert_eq!(v.outcome, TerminalDigitOutcome::NonUniformAdvisory);
    assert_eq!(v.qualifying_count, 50);
    assert_eq!(v.digit_counts[0], 25);
    assert_eq!(v.digit_counts[5], 25);
    assert!(v.p_value < 1e-10);

    let rec = v
        .to_finding_record(
            DocId(203),
            RunId(1),
            DETECTOR_STAT_TERMINAL_DIGIT_CHI2,
            3,
            4,
            0,
            [0.0; 4],
        )
        .map_err(|e| e.to_string())?;
    assert_eq!(rec.epistemic_class, EpistemicClass::AdvisoryReview);
    assert!(!rec.is_public_eligible());

    let uniform: Vec<ReportedNumber> = (0..50)
        .map(|i| {
            let k = i as i128;
            let irregular_tens = 100 + k * k * 5 + k * 13 + (k % 7) * 19;
            num(irregular_tens * 10 + (k % 10), -2, -2)
        })
        .collect();
    let v_ok = check_terminal_digits(
        &TerminalDigitInput {
            doc_id: DocId(204),
            table_id: 3,
            col_idx: 5,
            values: uniform,
            granularity: GranularityKind::Continuous,
            sample_n: None,
            items_averaged: 1,
            reported_sd: Some(15.0),
        },
        &TerminalDigitConfig::default(),
    );
    assert_eq!(v_ok.verdict, VerdictKind::Consistent);
    assert_eq!(v_ok.outcome, TerminalDigitOutcome::Consistent);
    assert!((v_ok.chi2_stat - 0.0).abs() <= 1e-12);
    assert!((v_ok.p_value - 1.0).abs() <= 1e-12);

    let short: Vec<ReportedNumber> = (0..20).map(|i| num(1000 + i * 5, -2, -2)).collect();
    let v_short = check_terminal_digits(
        &TerminalDigitInput {
            doc_id: DocId(205),
            table_id: 3,
            col_idx: 6,
            values: short,
            granularity: GranularityKind::Continuous,
            sample_n: None,
            items_averaged: 1,
            reported_sd: Some(10.0),
        },
        &TerminalDigitConfig::default(),
    );
    assert_eq!(v_short.verdict, VerdictKind::Undecidable);
    assert_eq!(
        v_short.undecidable_reason,
        UndecidableReason::InsufficientLengthOrPrecision
    );
    Ok(())
}

#[test]
fn anova_large_k16_overlap_band_branch_and_bound_is_sound_and_exact() -> Result<(), String> {
    let k = 16usize;
    let weights: Vec<f64> = (0..k).map(|i| 5.0 + ((i * 7) % 19) as f64).collect();
    let m_lo: Vec<f64> = (0..k).map(|i| 10.0 + (i as f64) * 0.15).collect();
    let m_hi: Vec<f64> = (0..k).map(|i| 10.6 + (i as f64) * 0.15).collect();

    let (ssb_min, ssb_max) = exact_weighted_ssb_bounds(&weights, &m_lo, &m_hi)
        .ok_or_else(|| "K=16 bounds".to_owned())?;

    let w_sum: f64 = weights.iter().sum();
    let mut bf_max = 0.0_f64;
    for mask in 0..(1u32 << k) {
        let mut wm = 0.0;
        for i in 0..k {
            let v = if (mask & (1 << i)) != 0 {
                m_hi[i]
            } else {
                m_lo[i]
            };
            wm += weights[i] * v;
        }
        let mu = wm / w_sum;
        let mut ssb = 0.0;
        for i in 0..k {
            let v = if (mask & (1 << i)) != 0 {
                m_hi[i]
            } else {
                m_lo[i]
            };
            ssb += weights[i] * (v - mu) * (v - mu);
        }
        if ssb > bf_max {
            bf_max = ssb;
        }
    }
    assert!(
        ssb_max + 1e-9 >= bf_max,
        "K=16 B&B SSB_max ({ssb_max}) must soundly upper-bound brute-force max ({bf_max})"
    );
    assert!(
        (ssb_max - bf_max).abs() <= 1e-6 * bf_max.max(1.0),
        "K=16 B&B SSB_max ({ssb_max}) should closely match exact max ({bf_max})"
    );
    assert!(ssb_min > 0.0 && ssb_min < ssb_max);
    Ok(())
}

#[test]
fn port_subtle_non_weyl_trivial_impossible_matrix_certified_by_stage2_3_sdp_dual()
-> Result<(), String> {
    let entries = vec![
        1.00, 0.80, 0.80, 0.30, //
        0.80, 1.00, 0.25, 0.30, //
        0.80, 0.25, 1.00, 0.30, //
        0.30, 0.30, 0.30, 1.00,
    ];
    let half_widths = vec![
        0.000, 0.005, 0.005, 0.050, //
        0.005, 0.000, 0.005, 0.050, //
        0.005, 0.005, 0.000, 0.050, //
        0.050, 0.050, 0.050, 0.000,
    ];
    let input = CorrMatrixInput {
        dim: 4,
        entries,
        half_widths,
        flags: CORR_FLAG_NONE,
    };
    let v = check_correlation_matrix_port(&input, &PortConfig::default());
    assert_eq!(v.verdict, VerdictKind::Inconsistent);
    assert_eq!(v.epistemic_class, EpistemicClass::ExactMathImpossibility);
    let cert = v
        .dual_certificate
        .as_ref()
        .ok_or_else(|| "must emit verified SDP dual certificate".to_owned())?;
    assert!(cert.lambda_min_y > 0.0);
    assert!(cert.dual_objective < -1e-9);
    assert!(verify_sdp_dual_certificate(&input, cert, 1e-9));
    Ok(())
}

#[test]
fn carlisle_detects_suspiciously_dissimilar_and_handles_coarse_rounding_cleanly() {
    // 10 baseline variables with fabricated massive arm imbalance (e.g. non-random allocation)
    let imbalanced: Vec<CarlisleBaselineVar> = (0..10)
        .map(|j| CarlisleBaselineVar {
            var_idx: j as u32,
            arms: vec![
                CarlisleArmSummary {
                    n: 40,
                    mean: num(5000, -2, -2),
                    sd: num(1000, -2, -2),
                },
                CarlisleArmSummary {
                    n: 40,
                    mean: num(5900, -2, -2), // ~4 SE apart on EVERY baseline variable!
                    sd: num(1000, -2, -2),
                },
            ],
            is_categorical: false,
            is_bounded_discrete: false,
            is_stratified_covariate: false,
            panel_group: None,
        })
        .collect();
    let v_dis = evaluate_carlisle_baseline(
        &CarlisleInput {
            doc_id: DocId(707),
            table_id: 4,
            design_flags: 0,
            variables: imbalanced,
        },
        &CarlisleConfig::default(),
    );
    assert_eq!(v_dis.verdict, VerdictKind::Inconsistent);
    assert_eq!(v_dis.outcome, CarlisleOutcome::SuspiciouslyDissimilar);
    assert_eq!(v_dis.epistemic_class, EpistemicClass::AdvisoryReview);
    assert!(v_dis.stouffer_z > 5.0);
    assert!(v_dis.combined_p_two_tailed < 1e-6);

    // Coarse 0-dp rounded means with moderate SD (realistic clean trial with coarse rounding):
    // rounding-aware Studentized MC must NOT produce false alarms from identical rounded means!
    let coarse_clean: Vec<CarlisleBaselineVar> = [
        (50, 50, 2),
        (50, 51, 2),
        (51, 50, 2),
        (50, 50, 2),
        (50, 51, 2),
        (50, 50, 2),
    ]
    .iter()
    .enumerate()
    .map(|(j, &(m1, m2, s))| CarlisleBaselineVar {
        var_idx: j as u32,
        arms: vec![
            CarlisleArmSummary {
                n: 20,
                mean: num(m1, 0, 0),
                sd: num(s, 0, 0),
            },
            CarlisleArmSummary {
                n: 20,
                mean: num(m2, 0, 0),
                sd: num(s, 0, 0),
            },
        ],
        is_categorical: false,
        is_bounded_discrete: false,
        is_stratified_covariate: false,
        panel_group: None,
    })
    .collect();
    let v_coarse = evaluate_carlisle_baseline(
        &CarlisleInput {
            doc_id: DocId(708),
            table_id: 5,
            design_flags: 0,
            variables: coarse_clean,
        },
        &CarlisleConfig::default(),
    );
    assert_eq!(
        v_coarse.verdict,
        VerdictKind::Consistent,
        "rounding-aware Studentized MC must not false-flag clean 0-dp rounded baseline tables"
    );
}

#[test]
fn terminal_digits_edge_cases_trailing_zeros_binary_and_low_spread_gate() {
    // 1. Trailing-zero preservation: `12.30` stored as mantissa=123, scale=-1, precision_exp=-2
    // MUST extract terminal digit `0` (NOT `3`) on irregular non-grid continuous measurements!
    let trailing_zeros: Vec<ReportedNumber> = (0..40)
        .map(|i| {
            let k = i as i128;
            num(120 + k * k * 2 + k * 5 + (k % 5) * 7, -1, -2)
        })
        .collect();
    let v_tz = check_terminal_digits(
        &TerminalDigitInput {
            doc_id: DocId(301),
            table_id: 1,
            col_idx: 1,
            values: trailing_zeros,
            granularity: GranularityKind::Continuous,
            sample_n: None,
            items_averaged: 1,
            reported_sd: Some(10.0),
        },
        &TerminalDigitConfig::default(),
    );
    assert_eq!(v_tz.verdict, VerdictKind::Inconsistent);
    assert_eq!(v_tz.epistemic_class, EpistemicClass::AdvisoryReview);
    assert_eq!(v_tz.digit_counts[0], 40);

    // 2. Binary granularity MUST abstain
    let v_bin = check_terminal_digits(
        &TerminalDigitInput {
            doc_id: DocId(302),
            table_id: 1,
            col_idx: 2,
            values: (0..40).map(|i| num(50 + i, -2, -2)).collect(),
            granularity: GranularityKind::Binary,
            sample_n: Some(1000),
            items_averaged: 1,
            reported_sd: Some(0.5),
        },
        &TerminalDigitConfig::default(),
    );
    assert_eq!(v_bin.verdict, VerdictKind::Undecidable);
    assert_eq!(
        v_bin.undecidable_reason,
        UndecidableReason::CoarseLatticeDigits
    );

    // 3. Low-spread continuous column (SD = 0.02 < 5 * 0.01 = 0.05 at 2 dp) MUST abstain
    let v_narrow = check_terminal_digits(
        &TerminalDigitInput {
            doc_id: DocId(303),
            table_id: 1,
            col_idx: 3,
            values: (0..40).map(|_| num(100, -2, -2)).collect(),
            granularity: GranularityKind::Continuous,
            sample_n: None,
            items_averaged: 1,
            reported_sd: Some(0.02),
        },
        &TerminalDigitConfig::default(),
    );
    assert_eq!(v_narrow.verdict, VerdictKind::Undecidable);
    assert_eq!(
        v_narrow.undecidable_reason,
        UndecidableReason::CoarseLatticeDigits
    );
}

// ============================================================================
// 5. Wave 4 Adversarial Code-Review Regression Oracles (P0-3, P1-3, P2-1, P2-2, P3-1)
// ============================================================================

#[test]
fn port_p0_3_diagonal_tol_0_9999995_matrix_returns_consistent_zero_fp() {
    // Regression [P0-3]: [[0.9999995, 1.0], [1.0, 0.9999995]] lies within DIAG_TOL = 1e-6
    // of the valid PSD correlation matrix [[1.0, 1.0], [1.0, 1.0]]. Must NEVER falsely
    // certify ExactMathImpossibility!
    let input = CorrMatrixInput {
        dim: 2,
        entries: vec![0.999_999_5, 1.0, 1.0, 0.999_999_5],
        half_widths: vec![0.0, 0.0, 0.0, 0.0],
        flags: CORR_FLAG_NONE,
    };
    let v = check_correlation_matrix_port(&input, &PortConfig::default());
    assert_eq!(
        v.verdict,
        VerdictKind::Consistent,
        "diagonal within DIAG_TOL of PSD [[1, 1], [1, 1]] must return Consistent"
    );
    assert!(v.dual_certificate.is_none());

    // Even if a malicious caller feeds a hand-crafted Y to verify_sdp_dual_certificate, it must reject!
    let bogus_cert = SdpDualCertificate {
        dim: 2,
        dual_matrix: vec![0.500_001, -0.5, -0.5, 0.500_001],
        lambda_min_y: 1e-6,
        dual_objective: -5e-7,
    };
    assert!(
        !verify_sdp_dual_certificate(&input, &bogus_cert, 1e-9),
        "verify_sdp_dual_certificate must enclose diagonal=1.0 consistently with project_corr_box"
    );
}

#[test]
fn port_p0_3_verify_sdp_dual_rejects_negative_h_scaled_noise_and_overflow_dim() {
    // 1. Negative half-width must be rejected
    let neg_h_in = CorrMatrixInput {
        dim: 2,
        entries: vec![1.0, 0.5, 0.5, 1.0],
        half_widths: vec![0.0, -0.9, -0.9, 0.0],
        flags: CORR_FLAG_NONE,
    };
    let y_id = SdpDualCertificate {
        dim: 2,
        dual_matrix: vec![0.5, 0.4, 0.4, 0.5],
        lambda_min_y: 0.1,
        dual_objective: -0.1,
    };
    assert!(
        !verify_sdp_dual_certificate(&neg_h_in, &y_id, 1e-9),
        "verify_sdp_dual_certificate must reject negative half_widths"
    );

    // 2. 1e12-scaled Y with tiny floating-point noise must fail scale-aware margin & PD floor
    let psd_border = CorrMatrixInput {
        dim: 2,
        entries: vec![1.0, 1.0, 1.0, 1.0],
        half_widths: vec![0.0, 0.0, 0.0, 0.0],
        flags: CORR_FLAG_NONE,
    };
    let scale = 1e12_f64;
    let scaled_noise_cert = SdpDualCertificate {
        dim: 2,
        dual_matrix: vec![
            0.5 * scale + 1e-3,
            -0.5 * scale,
            -0.5 * scale,
            0.5 * scale + 1e-3,
        ],
        lambda_min_y: 1e-3,
        dual_objective: -1e-6,
    };
    assert!(
        !verify_sdp_dual_certificate(&psd_border, &scaled_noise_cert, 1e-9),
        "verify_sdp_dual_certificate must reject 1e12-scaled near-singular noise"
    );

    // 3. Overflow dim = usize::MAX must return false cleanly without panicking
    let overflow_in = CorrMatrixInput {
        dim: usize::MAX,
        entries: Vec::new(),
        half_widths: Vec::new(),
        flags: CORR_FLAG_NONE,
    };
    let overflow_cert = SdpDualCertificate {
        dim: usize::MAX,
        dual_matrix: Vec::new(),
        lambda_min_y: 1.0,
        dual_objective: -1.0,
    };
    assert!(!verify_sdp_dual_certificate(
        &overflow_in,
        &overflow_cert,
        1e-9
    ));
}

#[test]
fn anova_p1_3_extreme_sd_k65_cap_overlapping_zero_sd_and_comparators() -> Result<(), String> {
    // 1. s[i] = 1e200 overflows s^2 to +inf => MUST abstain with Undecidable(NumericOverflow),
    // NEVER output [INF, INF] -> ExactMathImpossibility!
    let huge_sd_in = SummaryAnovaInput {
        groups: vec![
            AnovaGroupSummary {
                n: 10,
                mean: num(100, -2, -2),
                sd: num(1, 200, 198), // 1e200
            },
            AnovaGroupSummary {
                n: 10,
                mean: num(200, -2, -2),
                sd: num(1, 200, 198), // 1e200
            },
        ],
        reported_f: Some(num(500, -2, -2)),
        reported_p: None,
        reported_t: None,
        estimator_flags: 0,
    };
    let v_eq_huge = check_summary_anova_equal_var(&huge_sd_in, &SummaryAnovaConfig::default());
    assert_eq!(v_eq_huge.verdict, VerdictKind::Undecidable);
    assert_eq!(
        v_eq_huge.undecidable_reason,
        UndecidableReason::NumericOverflow
    );
    let v_we_huge = check_summary_anova_welch(&huge_sd_in, &SummaryAnovaConfig::default());
    assert_eq!(v_we_huge.verdict, VerdictKind::Undecidable);
    assert_eq!(
        v_we_huge.undecidable_reason,
        UndecidableReason::NumericOverflow
    );

    // 2. K = 65 > MAX_ANOVA_GROUPS (64) abstains cleanly; K = 64 completes rapidly
    let groups_65: Vec<AnovaGroupSummary> = (0..(MAX_ANOVA_GROUPS + 1))
        .map(|i| AnovaGroupSummary {
            n: 10,
            mean: num(1000 + (i as i128) * 10, -2, -2),
            sd: num(200, -2, -2),
        })
        .collect();
    let v_65 = check_summary_anova_equal_var(
        &SummaryAnovaInput {
            groups: groups_65.clone(),
            reported_f: Some(num(200, -2, -2)),
            reported_p: None,
            reported_t: None,
            estimator_flags: 0,
        },
        &SummaryAnovaConfig::default(),
    );
    assert_eq!(v_65.verdict, VerdictKind::Undecidable);
    assert_eq!(
        v_65.undecidable_reason,
        UndecidableReason::InsufficientLengthOrPrecision
    );

    let v_64 = check_summary_anova_equal_var(
        &SummaryAnovaInput {
            groups: groups_65[..MAX_ANOVA_GROUPS].to_vec(),
            reported_f: None,
            reported_p: None,
            reported_t: None,
            estimator_flags: 0,
        },
        &SummaryAnovaConfig::default(),
    );
    assert_eq!(v_64.verdict, VerdictKind::Consistent);

    // 3. Overlapping zero-SD means `[9.95, 10.05]` and `[9.95, 10.05]` with `sd = 0.00` ([0, 0.005]):
    // non-identical means ARE achievable (`9.95` vs `10.05`) so Welch `f_hi = INF`, `p_lo = 0.0`!
    let zero_sd_overlap = SummaryAnovaInput {
        groups: vec![
            AnovaGroupSummary {
                n: 10,
                mean: num(100, -1, -1), // [9.95, 10.05]
                sd: num(0, -2, -2),     // [0.0, 0.005]
            },
            AnovaGroupSummary {
                n: 10,
                mean: num(100, -1, -1), // [9.95, 10.05]
                sd: num(0, -2, -2),     // [0.0, 0.005]
            },
        ],
        reported_f: Some(num(50000, -2, -2)),
        reported_p: Some(num_cmp(1, -3, -3, Comparator::Lt)),
        reported_t: None,
        estimator_flags: 0,
    };
    let v_zsd = check_summary_anova_welch(&zero_sd_overlap, &SummaryAnovaConfig::default());
    assert_eq!(
        v_zsd.verdict,
        VerdictKind::Consistent,
        "overlapping zero-SD intervals [9.95, 10.05] allow F_W -> +inf and p_W -> 0"
    );
    let b_zsd = v_zsd
        .welch_bounds
        .ok_or_else(|| "missing welch bounds".to_owned())?;
    assert!(b_zsd.f_hi.is_infinite());
    assert_eq!(b_zsd.p_lo, 0.0);

    // 4. `reported_t` with `Comparator::Lt` (t < 1.50 passes when true t ~= 0.71, fails when true t ~= 4.47)
    let small_t_groups = vec![
        AnovaGroupSummary {
            n: 20,
            mean: num(1000, -2, -2),
            sd: num(200, -2, -2),
        },
        AnovaGroupSummary {
            n: 20,
            mean: num(1045, -2, -2), // true t ~= 0.71 < 1.50
            sd: num(200, -2, -2),
        },
    ];
    let v_t_lt_ok = check_summary_anova_equal_var(
        &SummaryAnovaInput {
            groups: small_t_groups,
            reported_f: None,
            reported_p: None,
            reported_t: Some(num_cmp(150, -2, -2, Comparator::Lt)),
            estimator_flags: 0,
        },
        &SummaryAnovaConfig::default(),
    );
    assert_eq!(v_t_lt_ok.verdict, VerdictKind::Consistent);

    let big_t_groups = vec![
        AnovaGroupSummary {
            n: 20,
            mean: num(1000, -2, -2),
            sd: num(200, -2, -2),
        },
        AnovaGroupSummary {
            n: 20,
            mean: num(1300, -2, -2), // true t ~= 4.74 >> 1.50
            sd: num(200, -2, -2),
        },
    ];
    let v_t_lt_bad = check_summary_anova_equal_var(
        &SummaryAnovaInput {
            groups: big_t_groups.clone(),
            reported_f: None,
            reported_p: None,
            reported_t: Some(num_cmp(150, -2, -2, Comparator::Lt)),
            estimator_flags: 0,
        },
        &SummaryAnovaConfig::default(),
    );
    assert_eq!(v_t_lt_bad.verdict, VerdictKind::Inconsistent);
    assert_eq!(v_t_lt_bad.outcome, SummaryAnovaOutcome::TStatisticMismatch);

    // 5. `Comparator::Ns` on `reported_p` MUST NEVER emit ExactMathImpossibility
    // (e.g., Bonferroni alpha=0.01 trial legitimately reporting `n.s.` when p = 0.02!)
    let p02_groups = vec![
        AnovaGroupSummary {
            n: 20,
            mean: num(1000, -2, -2),
            sd: num(200, -2, -2),
        },
        AnovaGroupSummary {
            n: 20,
            mean: num(1152, -2, -2), // t ~= 2.40, p ~= 0.021
            sd: num(200, -2, -2),
        },
    ];
    let v_ns = check_summary_anova_equal_var(
        &SummaryAnovaInput {
            groups: p02_groups,
            reported_f: None,
            reported_p: Some(num_cmp(5, -2, -2, Comparator::Ns)),
            reported_t: None,
            estimator_flags: 0,
        },
        &SummaryAnovaConfig::default(),
    );
    assert_eq!(v_ns.verdict, VerdictKind::Undecidable);
    assert_eq!(
        v_ns.undecidable_reason,
        UndecidableReason::AdjustedPValueDetected
    );
    assert_eq!(v_ns.epistemic_class, EpistemicClass::AdvisoryReview);

    // 6. Dual-channel conflict on reported_f abstains cleanly
    let mut conflict_f = num(500, -2, -2);
    conflict_f.num_flags |= NUM_FLAG_DUAL_CHANNEL_CONFLICT;
    let v_conf = check_summary_anova_equal_var(
        &SummaryAnovaInput {
            groups: big_t_groups,
            reported_f: Some(conflict_f),
            reported_p: None,
            reported_t: None,
            estimator_flags: 0,
        },
        &SummaryAnovaConfig::default(),
    );
    assert_eq!(v_conf.verdict, VerdictKind::Undecidable);
    assert_eq!(
        v_conf.undecidable_reason,
        UndecidableReason::DualChannelDigitConflict
    );

    // 7. Heuristic Welch for K = 9 > 8 caps Inconsistent strictly at AdvisoryReview
    let groups_9: Vec<AnovaGroupSummary> = (0..9)
        .map(|i| AnovaGroupSummary {
            n: 20,
            mean: num(1000 + (i as i128) * 10, -2, -2),
            sd: num(200, -2, -2),
        })
        .collect();
    let v_k9_welch = check_summary_anova_welch(
        &SummaryAnovaInput {
            groups: groups_9,
            reported_f: Some(num(50000, -2, -2)),
            reported_p: None,
            reported_t: None,
            estimator_flags: 0,
        },
        &SummaryAnovaConfig::default(),
    );
    assert_eq!(v_k9_welch.verdict, VerdictKind::Inconsistent);
    assert_eq!(v_k9_welch.epistemic_class, EpistemicClass::AdvisoryReview);
    Ok(())
}

#[test]
fn carlisle_p2_2_seen_panels_after_disqualified_first_and_ocr_comparator_guards() {
    // Variable 0 in panel_group Some(7) is disqualified (Comparator::Lt / UNRELIABLE_OCR),
    // while Variable 1 in the SAME panel_group Some(7) is valid!
    // `seen_panels` MUST NOT consume panel 7 on Variable 0, so Variable 1 is retained (total = 3 vars)!
    let mut bad_ocr_mean = num(5000, -2, -2);
    bad_ocr_mean.num_flags |= NUM_FLAG_UNRELIABLE_OCR;

    let vars = vec![
        CarlisleBaselineVar {
            var_idx: 0,
            arms: vec![
                CarlisleArmSummary {
                    n: 40,
                    mean: bad_ocr_mean,
                    sd: num(1000, -2, -2),
                },
                CarlisleArmSummary {
                    n: 40,
                    mean: num(5001, -2, -2),
                    sd: num(1000, -2, -2),
                },
            ],
            is_categorical: false,
            is_bounded_discrete: false,
            is_stratified_covariate: false,
            panel_group: Some(7),
        },
        CarlisleBaselineVar {
            var_idx: 1,
            arms: vec![
                CarlisleArmSummary {
                    n: 40,
                    mean: num_cmp(5000, -2, -2, Comparator::Lt), // disqualified non-Exact comparator
                    sd: num(1000, -2, -2),
                },
                CarlisleArmSummary {
                    n: 40,
                    mean: num(5001, -2, -2),
                    sd: num(1000, -2, -2),
                },
            ],
            is_categorical: false,
            is_bounded_discrete: false,
            is_stratified_covariate: false,
            panel_group: Some(7),
        },
        CarlisleBaselineVar {
            var_idx: 2,
            arms: vec![
                CarlisleArmSummary {
                    n: 40,
                    mean: num(5000, -2, -2),
                    sd: num(1000, -2, -2),
                },
                CarlisleArmSummary {
                    n: 40,
                    mean: num(5200, -2, -2),
                    sd: num(1000, -2, -2),
                },
            ],
            is_categorical: false,
            is_bounded_discrete: false,
            is_stratified_covariate: false,
            panel_group: Some(7), // valid representative for panel 7!
        },
        CarlisleBaselineVar {
            var_idx: 3,
            arms: vec![
                CarlisleArmSummary {
                    n: 40,
                    mean: num(6000, -2, -2),
                    sd: num(1000, -2, -2),
                },
                CarlisleArmSummary {
                    n: 40,
                    mean: num(5900, -2, -2),
                    sd: num(1000, -2, -2),
                },
            ],
            is_categorical: false,
            is_bounded_discrete: false,
            is_stratified_covariate: false,
            panel_group: None,
        },
        CarlisleBaselineVar {
            var_idx: 4,
            arms: vec![
                CarlisleArmSummary {
                    n: 40,
                    mean: num(7000, -2, -2),
                    sd: num(1000, -2, -2),
                },
                CarlisleArmSummary {
                    n: 40,
                    mean: num(7150, -2, -2),
                    sd: num(1000, -2, -2),
                },
            ],
            is_categorical: false,
            is_bounded_discrete: false,
            is_stratified_covariate: false,
            panel_group: None,
        },
    ];
    let v = evaluate_carlisle_baseline(
        &CarlisleInput {
            doc_id: DocId(909),
            table_id: 1,
            design_flags: 0,
            variables: vars,
        },
        &CarlisleConfig::default(),
    );
    assert_eq!(v.verdict, VerdictKind::Consistent);
    assert_eq!(
        v.vars_used, 3,
        "valid variable in panel 7 must be used after earlier disqualified panel-7 vars"
    );
    assert_eq!(v.vars_skipped, 2);
}

#[test]
fn terminal_digits_p2_1_mixed_precision_spread_i16_min_scale_and_unknown_n_integer() {
    // 1. Mixed-precision spread gate: 49 entries at 1 dp + 1 entry at 4 dp, with SD = 0.10.
    // Coarsest precision is 1 dp (unit = 0.1), requiring SD >= 5 * 0.1 = 0.5 -> MUST abstain!
    let mut mixed: Vec<ReportedNumber> = (0..49)
        .map(|i| num(100 + (i % 2) * 2, -1, -1))
        .collect();
    mixed.push(num(100000, -4, -4));
    let v_mixed = check_terminal_digits(
        &TerminalDigitInput {
            doc_id: DocId(401),
            table_id: 1,
            col_idx: 1,
            values: mixed,
            granularity: GranularityKind::Continuous,
            sample_n: None,
            items_averaged: 1,
            reported_sd: Some(0.10),
        },
        &TerminalDigitConfig::default(),
    );
    assert_eq!(v_mixed.verdict, VerdictKind::Undecidable);
    assert_eq!(
        v_mixed.undecidable_reason,
        UndecidableReason::CoarseLatticeDigits
    );

    // 2. Hostile `scale = i16::MIN` (diff > 32,000) must finish in O(1) without BigInt DoS
    let extreme_scale: Vec<ReportedNumber> = (0..40)
        .map(|i| num(12345 + i, i16::MIN, -2))
        .collect();
    let v_ext = check_terminal_digits(
        &TerminalDigitInput {
            doc_id: DocId(402),
            table_id: 1,
            col_idx: 2,
            values: extreme_scale,
            granularity: GranularityKind::Continuous,
            sample_n: None,
            items_averaged: 1,
            reported_sd: Some(10.0),
        },
        &TerminalDigitConfig::default(),
    );
    assert_eq!(v_ext.verdict, VerdictKind::Undecidable);
    assert_eq!(
        v_ext.undecidable_reason,
        UndecidableReason::CoarseLatticeDigits
    );
    assert_eq!(v_ext.qualifying_count, 40);

    // 3. `GranularityKind::Integer` with `sample_n = None` MUST abstain (CoarseLatticeDigits)
    let int_unknown_n: Vec<ReportedNumber> = (0..50)
        .map(|i| num(1000 + (i as i128) * 15, -2, -2))
        .collect();
    let v_int_none = check_terminal_digits(
        &TerminalDigitInput {
            doc_id: DocId(403),
            table_id: 1,
            col_idx: 3,
            values: int_unknown_n,
            granularity: GranularityKind::Integer,
            sample_n: None,
            items_averaged: 1,
            reported_sd: Some(15.0),
        },
        &TerminalDigitConfig::default(),
    );
    assert_eq!(v_int_none.verdict, VerdictKind::Undecidable);
    assert_eq!(
        v_int_none.undecidable_reason,
        UndecidableReason::CoarseLatticeDigits
    );
    assert_eq!(
        v_int_none.outcome,
        TerminalDigitOutcome::SuppressedLatticeArtifact
    );
}

#[test]
fn terminal_digits_blocking_7d_uniform_experimental_sweep_grid_abstains_zero_fp() {
    // 1. Liang 2024 parameter sweep grid: `0.0%, 2.5%, 5.0%, 7.5%, ..., 25.0%` repeated 4x (44 entries,
    //    11 distinct grid levels). All terminal digits are {0, 5} solely from the experimental sweep!
    let mut repeated_sweep = Vec::with_capacity(44);
    for _rep in 0..4 {
        for step in 0..=10 {
            repeated_sweep.push(num(step * 25, -1, -1)); // 0.0, 2.5, 5.0, ..., 25.0
        }
    }
    let v_rep = check_terminal_digits(
        &TerminalDigitInput {
            doc_id: DocId(410),
            table_id: 1,
            col_idx: 1,
            values: repeated_sweep,
            granularity: GranularityKind::Continuous,
            sample_n: None,
            items_averaged: 1,
            reported_sd: Some(8.0),
        },
        &TerminalDigitConfig::default(),
    );
    assert_eq!(v_rep.verdict, VerdictKind::Undecidable);
    assert_eq!(
        v_rep.undecidable_reason,
        UndecidableReason::CoarseLatticeDigits
    );
    assert_eq!(
        v_rep.outcome,
        TerminalDigitOutcome::SuppressedLatticeArtifact
    );

    // 2. Non-repeated 40-level arithmetic sweep grid: `0.0, 2.5, 5.0, ..., 97.5` (40 distinct levels > 15,
    //    100% of adjacent diffs equal min_step = 2.5) -> MUST abstain via arithmetic grid check!
    let uniform_sweep: Vec<ReportedNumber> = (0..40).map(|i| num(i * 25, -1, -1)).collect();
    let v_unif_sweep = check_terminal_digits(
        &TerminalDigitInput {
            doc_id: DocId(411),
            table_id: 1,
            col_idx: 2,
            values: uniform_sweep,
            granularity: GranularityKind::Continuous,
            sample_n: None,
            items_averaged: 1,
            reported_sd: Some(25.0),
        },
        &TerminalDigitConfig::default(),
    );
    assert_eq!(v_unif_sweep.verdict, VerdictKind::Undecidable);
    assert_eq!(
        v_unif_sweep.undecidable_reason,
        UndecidableReason::CoarseLatticeDigits
    );
    assert_eq!(
        v_unif_sweep.outcome,
        TerminalDigitOutcome::SuppressedLatticeArtifact
    );
}
