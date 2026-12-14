//! Exact interval-sound per-family NHST recalculator (`Z`, `t`, `r`, `chi2`, `Q`, `F`).
//!
//! Enforces exact per-family monotonicity (`Z`, `t`/`r`, `chi2`/`Q`), 4-corner, 4-edge 1D Brent,
//! and bounded 2D interior search for non-monotone `F(d1, d2)`, `RNVsDfAmbiguity` downgrade,
//! Spearman/Kendall suppression, SPSS `p = 0.000` interval rule, local multiplicity/one-tail gates,
//! and strict decision-error separation across `alpha`.

pub use ns_core::flags::{
    ABSENT_NUM_ID, NHST_CTX_ALPHA_01, NHST_CTX_CORRUPTED_OP, NHST_CTX_EXACT_OR_PERM,
    NHST_CTX_HAS_EXPR_OR_FRACTION, NHST_CTX_HAS_SAMPLE_N, NHST_CTX_MALFORMED_TOKEN,
    NHST_CTX_MULTILINE_WRAP, NHST_CTX_MULTIPLE_RESULTS, NHST_CTX_MULTIPLICITY_ADJ,
    NHST_CTX_N_INSTEAD_OF_DF, NHST_CTX_ONE_TAILED, NHST_CTX_PATHWAY_ACTIVATION_Z,
    NHST_CTX_POSTHOC_PAIRWISE, NHST_CTX_SPEARMAN_OR_RANK, NHST_CTX_VARIANCE_EQUALITY_F,
    NhstStatKind,
};
use ns_core::ids::{AnchorKind, DetectorId, DocId, FindingId, RunId, ScopeKind};
use ns_core::number::{ReportedNumber, SourceChannel};
use ns_core::slab::NhstClaimRec;
use ns_core::verdict::{EpistemicClass, FindingRecord, UndecidableReason, VerdictError, VerdictKind};

use crate::stat::exact_int::{
    ExactDecimalInterval, ExactIntError, ExactRoundingMode, JitterPolicy,
};
use crate::stat::guards::spss_p_interval;
use crate::stat::special::{chi2_sf, f_sf, normal_sf_two_tailed, student_t_sf_two_tailed};

/// Backwards-compatible alias for [`NHST_CTX_MULTIPLICITY_ADJ`].
pub const NHST_CTX_MULTIPLICITY_ADJUSTED: u32 = NHST_CTX_MULTIPLICITY_ADJ;
/// Backwards-compatible alias for [`NHST_CTX_SPEARMAN_OR_RANK`].
pub const NHST_CTX_SPEARMAN_OR_KENDALL: u32 = NHST_CTX_SPEARMAN_OR_RANK;
/// Backwards-compatible alias for [`NHST_CTX_EXACT_OR_PERM`].
pub const NHST_CTX_EXACT_OR_PERMUTATION: u32 = NHST_CTX_EXACT_OR_PERM;

/// Context bitmask of structural/semantic flags that immediately downgrade an NHST claim
/// to `Undecidable` (`AdvisoryReview`, never `ExactMathImpossibility`).
pub const NHST_CTX_UNDECIDABLE_DOWNGRADE_MASK: u32 = NHST_CTX_MULTIPLE_RESULTS
    | NHST_CTX_HAS_EXPR_OR_FRACTION
    | NHST_CTX_MALFORMED_TOKEN
    | NHST_CTX_CORRUPTED_OP
    | NHST_CTX_VARIANCE_EQUALITY_F
    | NHST_CTX_PATHWAY_ACTIVATION_Z
    | NHST_CTX_POSTHOC_PAIRWISE;

/// Controls how reported degrees of freedom are expanded into uncertainty intervals.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum DfPrecisionMode {
    /// Expands `df` according to `precision_exp` for families that allow Welch/Satterthwaite/GG
    /// fractional `df` (`t`, `F`) and whenever `df.scale < 0`; keeps integer `df` exact for `r`, `chi2`, `Q`.
    FromReportedPrecision,
    /// Treats integer `df` (`scale >= 0`) as exact across all families; expands only fractional `df`.
    ExactIntegerDf,
    /// Always expands `df` using `ExactDecimalInterval` across all families.
    AlwaysRounded,
}

/// Configuration for the NHST recalculator.
#[derive(Copy, Clone, Debug, PartialEq)]
pub struct NhstConfig {
    pub alpha: f64,
    pub rounding: ExactRoundingMode,
    pub jitter: JitterPolicy,
    pub df_precision: DfPrecisionMode,
}

impl Default for NhstConfig {
    fn default() -> Self {
        Self {
            alpha: 0.05,
            rounding: ExactRoundingMode::UpOrDown,
            jitter: JitterPolicy::Binary64Ulps(1),
            df_precision: DfPrecisionMode::FromReportedPrecision,
        }
    }
}

/// Direct-call input tuple for an NHST claim.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NhstClaimInput {
    pub stat_kind: NhstStatKind,
    pub stat: ReportedNumber,
    pub df1: Option<ReportedNumber>,
    pub df2: Option<ReportedNumber>,
    pub p_reported: ReportedNumber,
    pub context_flags: u32,
}

/// Detailed forensic outcome of NHST recalculation.
#[repr(u16)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum NhstOutcome {
    Consistent = 0,
    DecisionError = 1,
    ComputationError = 2,
    SpssZeroPAdvisory = 3,
    RNVsDfAmbiguity = 4,
    OneTailedAmbiguity = 5,
    MultiplicitySuppressed = 6,
    SpearmanSuppressed = 7,
    ExactTestSuppressed = 8,
    InvalidParameterDomain = 9,
    UndecidableInput = 10,
}

/// Full structured evaluation result of an NHST claim.
#[derive(Clone, Debug, PartialEq)]
pub struct NhstEvaluation {
    pub verdict: VerdictKind,
    pub epistemic_class: EpistemicClass,
    pub undecidable_reason: UndecidableReason,
    pub outcome: NhstOutcome,
    pub p_interval: (f64, f64),
    pub p_reported_interval: (f64, f64),
    pub is_decision_error: bool,
}

impl NhstEvaluation {
    /// Builds a canonical `ns_core::verdict::FindingRecord` with binary witness payload.
    #[allow(clippy::too_many_arguments)]
    pub fn to_finding_record(
        &self,
        doc_id: DocId,
        run_id: RunId,
        detector_id: DetectorId,
        claim_id: u32,
        page_idx: u32,
        bbox: [f32; 4],
        source_channel: SourceChannel,
        byte_start: u32,
        byte_end: u32,
    ) -> Result<FindingRecord, VerdictError> {
        let finding_id = FindingId::derive(
            ScopeKind::Document,
            doc_id.0,
            detector_id,
            AnchorKind::NhstClaim,
            u64::from(claim_id),
            0,
        );
        let severity: u8 = match self.outcome {
            NhstOutcome::DecisionError | NhstOutcome::InvalidParameterDomain => 3,
            NhstOutcome::ComputationError => 2,
            NhstOutcome::SpssZeroPAdvisory
            | NhstOutcome::RNVsDfAmbiguity
            | NhstOutcome::OneTailedAmbiguity => 1,
            _ => 0,
        };
        let confidence_q16: u16 = match self.verdict {
            VerdictKind::Inconsistent => 65_535,
            VerdictKind::Consistent => 65_535,
            VerdictKind::Undecidable => 0,
        };

        // Binary witness payload (little-endian fixed fields, zero JSON):
        // [outcome: u16][is_decision_error: u8][pad: u8][p_min: f64][p_max: f64][rep_lo: f64][rep_hi: f64]
        let mut witness = Vec::with_capacity(36);
        witness.extend_from_slice(&(self.outcome as u16).to_le_bytes());
        witness.push(u8::from(self.is_decision_error));
        witness.push(0u8);
        witness.extend_from_slice(&self.p_interval.0.to_le_bytes());
        witness.extend_from_slice(&self.p_interval.1.to_le_bytes());
        witness.extend_from_slice(&self.p_reported_interval.0.to_le_bytes());
        witness.extend_from_slice(&self.p_reported_interval.1.to_le_bytes());

        FindingRecord::new(
            finding_id,
            run_id,
            ScopeKind::Document,
            doc_id.0,
            detector_id,
            self.epistemic_class,
            self.verdict,
            self.undecidable_reason,
            severity,
            confidence_q16,
            page_idx,
            bbox,
            source_channel,
            byte_start,
            byte_end,
            witness,
        )
    }
}

fn undecidable_eval(outcome: NhstOutcome, reason: UndecidableReason) -> NhstEvaluation {
    NhstEvaluation {
        verdict: VerdictKind::Undecidable,
        epistemic_class: EpistemicClass::AdvisoryReview,
        undecidable_reason: reason,
        outcome,
        p_interval: (f64::NAN, f64::NAN),
        p_reported_interval: (f64::NAN, f64::NAN),
        is_decision_error: false,
    }
}

fn map_exact_err(err: ExactIntError) -> UndecidableReason {
    match err {
        ExactIntError::PrecisionOverflow => UndecidableReason::NumericOverflow,
        ExactIntError::UnknownPrecision => UndecidableReason::UnknownPrecision,
        ExactIntError::DivisionByZero | ExactIntError::NegativeExponent => {
            UndecidableReason::InsufficientLengthOrPrecision
        }
    }
}

fn df_bounds_f64(
    num: &ReportedNumber,
    kind: NhstStatKind,
    cfg: &NhstConfig,
) -> Result<(f64, f64), ExactIntError> {
    let use_rounding = match cfg.df_precision {
        DfPrecisionMode::AlwaysRounded => true,
        DfPrecisionMode::ExactIntegerDf => num.scale < 0,
        DfPrecisionMode::FromReportedPrecision => {
            matches!(kind, NhstStatKind::T | NhstStatKind::F) || num.scale < 0
        }
    };
    if use_rounding {
        let iv = ExactDecimalInterval::from_reported(num, cfg.rounding, cfg.jitter)?;
        Ok(iv.to_f64_bounds())
    } else {
        let v = ExactDecimalInterval::exact_value(num)?.to_f64();
        Ok((v, v))
    }
}

// ============================================================================
// 1D Brent & Bounded 2D Optimization for Non-Monotone `F(d1, d2)`
// ============================================================================

/// Deterministic 1D Brent minimization on `[ax, bx]` returning `(x_best, f_best)`.
/// If `maximize` is true, minimizes `-f(x)` and returns the maximized `f(x)`.
fn brent_1d<F: Fn(f64) -> f64>(ax: f64, bx: f64, f: &F, maximize: bool) -> (f64, f64) {
    const CGOLD: f64 = 0.381_966_011_250_105_1; // (3 - sqrt(5)) / 2
    const TOL: f64 = 1e-12;
    const ZEPS: f64 = 1e-15;
    const MAX_ITER: usize = 64;

    if (bx - ax).abs() <= ZEPS {
        let mid = 0.5 * (ax + bx);
        return (mid, f(mid));
    }

    let eval = |x: f64| -> f64 {
        let v = f(x);
        if maximize { -v } else { v }
    };

    let mut a = ax.min(bx);
    let mut b = ax.max(bx);
    let mut x = a + CGOLD * (b - a);
    let mut w = x;
    let mut v = x;
    let mut fx = eval(x);
    let mut fw = fx;
    let mut fv = fx;
    let mut d = 0.0_f64;
    let mut e = 0.0_f64;

    for _ in 0..MAX_ITER {
        let xm = 0.5 * (a + b);
        let tol1 = TOL * x.abs() + ZEPS;
        let tol2 = 2.0 * tol1;
        if (x - xm).abs() <= (tol2 - 0.5 * (b - a)) {
            break;
        }
        let mut use_golden = true;
        if e.abs() > tol1 {
            let r = (x - w) * (fx - fv);
            let mut q = (x - v) * (fx - fw);
            let mut p = (x - v) * q - (x - w) * r;
            q = 2.0 * (q - r);
            if q > 0.0 {
                p = -p;
            }
            q = q.abs();
            let etemp = e;
            e = d;
            if p.abs() < (0.5 * q * etemp).abs() && p > q * (a - x) && p < q * (b - x) {
                d = p / q;
                let u = x + d;
                if (u - a) < tol2 || (b - u) < tol2 {
                    d = if xm >= x { tol1 } else { -tol1 };
                }
                use_golden = false;
            }
        }
        if use_golden {
            e = if x >= xm { a - x } else { b - x };
            d = CGOLD * e;
        }
        let u = if d.abs() >= tol1 {
            x + d
        } else if d > 0.0 {
            x + tol1
        } else {
            x - tol1
        };
        let fu = eval(u);
        if fu <= fx {
            if u >= x {
                a = x;
            } else {
                b = x;
            }
            v = w;
            fv = fw;
            w = x;
            fw = fx;
            x = u;
            fx = fu;
        } else {
            if u < x {
                a = u;
            } else {
                b = u;
            }
            if fu <= fw || w == x {
                v = w;
                fv = fw;
                w = u;
                fw = fu;
            } else if fu <= fv || v == x || v == w {
                v = u;
                fv = fu;
            }
        }
    }

    // Compare against exact endpoints to guarantee we never miss a boundary optimum
    let f_a = f(ax);
    let f_b = f(bx);
    let f_x = if maximize { -fx } else { fx };
    let mut best_x = x;
    let mut best_f = f_x;
    for (cx, cf) in [(ax, f_a), (bx, f_b)] {
        if (maximize && cf > best_f) || (!maximize && cf < best_f) {
            best_x = cx;
            best_f = cf;
        }
    }
    (best_x, best_f)
}

/// Optimizes `f_sf(f_fixed, d1, d2)` over `(d1, d2) in [d1_lo, d1_hi] x [d2_lo, d2_hi]`.
/// Runs 4 corners + 4 1D-Brent edges + 7x7 interior grid + coordinate-Brent polish.
fn optimize_f_box(f_fixed: f64, d1_lo: f64, d1_hi: f64, d2_lo: f64, d2_hi: f64, maximize: bool) -> f64 {
    if f_fixed <= 0.0 {
        return 1.0;
    }
    let d1_a = d1_lo.max(1e-12);
    let d1_b = d1_hi.max(d1_a);
    let d2_a = d2_lo.max(1e-12);
    let d2_b = d2_hi.max(d2_a);

    let deg_d1 = (d1_b - d1_a) <= 1e-15;
    let deg_d2 = (d2_b - d2_a) <= 1e-15;

    if deg_d1 && deg_d2 {
        return f_sf(f_fixed, d1_a, d2_a);
    }
    if deg_d1 {
        let (_, val) = brent_1d(d2_a, d2_b, &|d2| f_sf(f_fixed, d1_a, d2), maximize);
        return val;
    }
    if deg_d2 {
        let (_, val) = brent_1d(d1_a, d1_b, &|d1| f_sf(f_fixed, d1, d2_a), maximize);
        return val;
    }

    let is_better = |cand: f64, cur: f64| -> bool {
        if maximize { cand > cur } else { cand < cur }
    };

    // 1. Evaluate all 4 corners
    let mut best_d1 = d1_a;
    let mut best_d2 = d2_a;
    let mut best_val = f_sf(f_fixed, d1_a, d2_a);
    for &(c1, c2) in &[(d1_a, d2_b), (d1_b, d2_a), (d1_b, d2_b)] {
        let v = f_sf(f_fixed, c1, c2);
        if is_better(v, best_val) {
            best_d1 = c1;
            best_d2 = c2;
            best_val = v;
        }
    }

    // 2. Optimize all 4 box edges with 1D Brent
    let (e1_x, e1_v) = brent_1d(d1_a, d1_b, &|d1| f_sf(f_fixed, d1, d2_a), maximize);
    if is_better(e1_v, best_val) {
        best_d1 = e1_x;
        best_d2 = d2_a;
        best_val = e1_v;
    }
    let (e2_x, e2_v) = brent_1d(d1_a, d1_b, &|d1| f_sf(f_fixed, d1, d2_b), maximize);
    if is_better(e2_v, best_val) {
        best_d1 = e2_x;
        best_d2 = d2_b;
        best_val = e2_v;
    }
    let (e3_y, e3_v) = brent_1d(d2_a, d2_b, &|d2| f_sf(f_fixed, d1_a, d2), maximize);
    if is_better(e3_v, best_val) {
        best_d1 = d1_a;
        best_d2 = e3_y;
        best_val = e3_v;
    }
    let (e4_y, e4_v) = brent_1d(d2_a, d2_b, &|d2| f_sf(f_fixed, d1_b, d2), maximize);
    if is_better(e4_v, best_val) {
        best_d1 = d1_b;
        best_d2 = e4_y;
        best_val = e4_v;
    }

    // 3. Deterministic 7x7 interior coarse grid scan to seed interior optima
    const GRID: usize = 6;
    for i in 1..GRID {
        let t1 = (i as f64) / (GRID as f64);
        let g1 = d1_a + t1 * (d1_b - d1_a);
        for j in 1..GRID {
            let t2 = (j as f64) / (GRID as f64);
            let g2 = d2_a + t2 * (d2_b - d2_a);
            let v = f_sf(f_fixed, g1, g2);
            if is_better(v, best_val) {
                best_d1 = g1;
                best_d2 = g2;
                best_val = v;
            }
        }
    }

    // 4. Alternating coordinate-Brent polish from best point (3 sweeps)
    let mut cur_d1 = best_d1;
    let mut cur_d2 = best_d2;
    for sweep in 0..3 {
        if sweep == 0 {
            let (nd1, v1) = brent_1d(d1_a, d1_b, &|d1| f_sf(f_fixed, d1, cur_d2), maximize);
            if is_better(v1, best_val) {
                cur_d1 = nd1;
                best_val = v1;
            }
            let (nd2, v2) = brent_1d(d2_a, d2_b, &|d2| f_sf(f_fixed, cur_d1, d2), maximize);
            if is_better(v2, best_val) {
                cur_d2 = nd2;
                best_val = v2;
            }
        } else {
            let (nd1, v1) = brent_1d(d1_a, d1_b, &|d1| f_sf(f_fixed, d1, cur_d2), maximize);
            cur_d1 = nd1;
            if is_better(v1, best_val) {
                best_val = v1;
            }
            let (nd2, v2) = brent_1d(d2_a, d2_b, &|d2| f_sf(f_fixed, cur_d1, d2), maximize);
            cur_d2 = nd2;
            if is_better(v2, best_val) {
                best_val = v2;
            }
        }
    }

    best_val
}

/// Computes exact sound `[p_min, p_max]` for Snedecor `F(d1, d2)` over
/// `F in [f_lo, f_hi]`, `d1 in [d1_lo, d1_hi]`, `d2 in [d2_lo, d2_hi]`.
///
/// Accounts for strict monotonicity in `F` AND non-monotonicity (strict interior extrema)
/// in BOTH `d1` and `d2`.
#[must_use]
pub fn f_sf_interval(
    f_bounds: (f64, f64),
    d1_bounds: (f64, f64),
    d2_bounds: (f64, f64),
) -> (f64, f64) {
    let f_lo = f_bounds.0.max(0.0);
    let f_hi = f_bounds.1.max(f_lo);
    let p_min = optimize_f_box(f_hi, d1_bounds.0, d1_bounds.1, d2_bounds.0, d2_bounds.1, false);
    let p_max = if f_lo <= 0.0 {
        1.0
    } else {
        optimize_f_box(f_lo, d1_bounds.0, d1_bounds.1, d2_bounds.0, d2_bounds.1, true)
    };
    if p_min <= p_max {
        (p_min, p_max)
    } else {
        (p_max, p_min)
    }
}

/// Computes `[p_min, p_max]` for Pearson `r` with `df` bounds `[df_lo, df_hi]`.
fn r_sf_interval(abs_r_lo: f64, abs_r_hi: f64, df_lo: f64, df_hi: f64) -> (f64, f64) {
    let r_to_p = |r_mag: f64, df: f64| -> f64 {
        if r_mag <= 0.0 {
            return 1.0;
        }
        if r_mag >= 1.0 {
            return 0.0;
        }
        let denom = (1.0 - r_mag) * (1.0 + r_mag);
        if denom <= 0.0 {
            return 0.0;
        }
        let t = r_mag * (df / denom).sqrt();
        student_t_sf_two_tailed(t, df)
    };
    // |r| -> t is strictly increasing, and t two-tailed p(|t|, df) is strictly decreasing in both |t| and df
    let p_min = r_to_p(abs_r_hi.min(1.0), df_hi);
    let p_max = r_to_p(abs_r_lo.max(0.0), df_lo);
    if p_min <= p_max {
        (p_min, p_max)
    } else {
        (p_max, p_min)
    }
}

/// Checks whether reported `p` (with comparator `=`, `<`, `<=`, `>`, `>=`, `~`, `ns`)
/// is consistent with computed survival interval `[p_min, p_max]`.
fn matches_reported_p(
    comp_lo: f64,
    comp_hi: f64,
    rep_lo: f64,
    rep_hi: f64,
    comparator: u8,
    alpha: f64,
) -> (bool, bool /* is_upward_only: rep > comp_hi */) {
    let eps = 1e-14;
    match comparator {
        // Exact (=) or Approx (~)
        0 | 5 => {
            let overlaps = comp_lo <= rep_hi + eps && rep_lo <= comp_hi + eps;
            let upward = rep_lo > comp_hi + eps;
            (overlaps, upward)
        }
        // Lt (<): true p < reported threshold -> valid unless comp_lo >= rep_hi
        1 => {
            let ok = comp_lo < rep_hi + eps;
            (ok, false)
        }
        // Le (<=): true p <= reported threshold -> valid unless comp_lo > rep_hi
        2 => {
            let ok = comp_lo <= rep_hi + eps;
            (ok, false)
        }
        // Gt (>): true p > reported threshold -> valid unless comp_hi <= rep_lo
        3 => {
            let ok = comp_hi > rep_lo - eps;
            (ok, !ok)
        }
        // Ge (>=): true p >= reported threshold -> valid unless comp_hi < rep_lo
        4 => {
            let ok = comp_hi >= rep_lo - eps;
            (ok, !ok)
        }
        // Ns (non-significant: p > alpha)
        6 => {
            let thresh = if rep_lo > 0.0 && rep_lo < 1.0 {
                rep_lo.min(alpha)
            } else {
                alpha
            };
            let ok = comp_hi >= thresh - eps;
            (ok, !ok)
        }
        _ => (comp_lo <= rep_hi + eps && rep_lo <= comp_hi + eps, rep_lo > comp_hi + eps),
    }
}

/// Determines whether an inconsistent claim constitutes a strict Decision Error across `alpha`:
/// the entire computed `[p_min, p_max]` lies strictly on the opposite side of `alpha`
/// from the reported `p` claim.
fn is_strict_decision_error(
    comp_lo: f64,
    comp_hi: f64,
    rep_lo: f64,
    rep_hi: f64,
    comparator: u8,
    alpha: f64,
) -> bool {
    let eps = 1e-14;
    let rep_is_sig = match comparator {
        0 | 5 => rep_hi < alpha - eps,
        1 | 2 => rep_hi <= alpha + eps,
        3 | 4 | 6 => false,
        _ => false,
    };
    let rep_is_nonsig = match comparator {
        0 | 5 => rep_lo > alpha + eps,
        3 | 4 => rep_lo >= alpha - eps,
        6 => true,
        1 | 2 => false,
        _ => false,
    };
    let comp_is_sig = comp_hi < alpha - eps;
    let comp_is_nonsig = comp_lo > alpha + eps;

    (rep_is_sig && comp_is_nonsig) || (rep_is_nonsig && comp_is_sig)
}

/// Resolves bounds `(abs_lo, abs_hi)` for signed two-tailed statistics (`Z`, `t`, `r`)
/// respecting `stat.comparator` (`=`, `~`, `<`, `<=`, `>`, `>=`).
/// Returns `Ok(Some((abs_lo, abs_hi)))` (where `abs_hi` may be `+inf` for unbounded inequalities),
/// `Ok(None)` when comparator is invalid (`Ns`), or `Err(UndecidableReason)` on overflow/unknown precision.
fn signed_stat_abs_bounds(
    stat: &ReportedNumber,
    cfg: &NhstConfig,
) -> Result<Option<(f64, f64)>, UndecidableReason> {
    match stat.comparator {
        0 | 5 => {
            let iv = ExactDecimalInterval::from_reported(stat, cfg.rounding, cfg.jitter)
                .map_err(map_exact_err)?;
            let (lo, hi) = iv.to_f64_bounds();
            if !lo.is_finite() || !hi.is_finite() {
                return Err(UndecidableReason::NumericOverflow);
            }
            Ok(Some(iv.abs_bounds_f64()))
        }
        // stat > v or stat >= v => stat in [v, +inf)
        3 | 4 => {
            let v = ExactDecimalInterval::exact_value(stat)
                .map_err(map_exact_err)?
                .to_f64();
            if !v.is_finite() {
                return Err(UndecidableReason::NumericOverflow);
            }
            if v > 0.0 {
                Ok(Some((v, f64::INFINITY)))
            } else {
                // Crosses zero: |stat| spans [0, +inf)
                Ok(Some((0.0, f64::INFINITY)))
            }
        }
        // stat < v or stat <= v => stat in (-inf, v]
        1 | 2 => {
            let v = ExactDecimalInterval::exact_value(stat)
                .map_err(map_exact_err)?
                .to_f64();
            if !v.is_finite() {
                return Err(UndecidableReason::NumericOverflow);
            }
            if v < 0.0 {
                Ok(Some((v.abs(), f64::INFINITY)))
            } else {
                // Crosses zero: |stat| spans [0, +inf)
                Ok(Some((0.0, f64::INFINITY)))
            }
        }
        _ => Ok(None),
    }
}

/// Resolves bounds `(lo, hi)` for non-negative statistics (`Chi2`, `Q`, `F`)
/// respecting `stat.comparator` (`=`, `~`, `<`, `<=`, `>`, `>=`).
fn nonneg_stat_bounds(
    stat: &ReportedNumber,
    cfg: &NhstConfig,
) -> Result<Option<(f64, f64)>, UndecidableReason> {
    match stat.comparator {
        0 | 5 => {
            let iv = ExactDecimalInterval::from_reported(stat, cfg.rounding, cfg.jitter)
                .map_err(map_exact_err)?;
            let (lo, hi) = iv.to_f64_bounds();
            if !lo.is_finite() || !hi.is_finite() {
                return Err(UndecidableReason::NumericOverflow);
            }
            Ok(Some((lo, hi)))
        }
        // stat < v or stat <= v => stat in [0, v] (or hi < 0 if v < 0 -> InvalidParameterDomain)
        1 | 2 => {
            let v = ExactDecimalInterval::exact_value(stat)
                .map_err(map_exact_err)?
                .to_f64();
            if !v.is_finite() {
                return Err(UndecidableReason::NumericOverflow);
            }
            if v < 0.0 {
                Ok(Some((v, v)))
            } else {
                Ok(Some((0.0, v)))
            }
        }
        // stat > v or stat >= v => stat in [max(0, v), +inf)
        3 | 4 => {
            let v = ExactDecimalInterval::exact_value(stat)
                .map_err(map_exact_err)?
                .to_f64();
            if !v.is_finite() {
                return Err(UndecidableReason::NumericOverflow);
            }
            Ok(Some((v.max(0.0), f64::INFINITY)))
        }
        _ => Ok(None),
    }
}

/// Evaluates an inline or tabular NHST claim with sound interval bounds and all context gates.
#[must_use]
pub fn evaluate_nhst(input: &NhstClaimInput, cfg: &NhstConfig) -> NhstEvaluation {
    let alpha = if (input.context_flags & NHST_CTX_ALPHA_01) != 0 {
        0.01
    } else {
        cfg.alpha
    };

    // Gate 1: Spearman / Kendall rank correlation suppression (do NOT apply Pearson t-transform)
    if input.stat_kind == NhstStatKind::SpearmanRho
        || (input.stat_kind == NhstStatKind::R
            && (input.context_flags & NHST_CTX_SPEARMAN_OR_RANK) != 0)
    {
        return undecidable_eval(
            NhstOutcome::SpearmanSuppressed,
            UndecidableReason::NonLatticeEstimator,
        );
    }

    // Gate 1b: Non-parametric, unsupported, or unknown stat families -> UndecidableInput
    if !input.stat_kind.is_parametric_recomputable() {
        return undecidable_eval(
            NhstOutcome::UndecidableInput,
            UndecidableReason::NonLatticeEstimator,
        );
    }

    // Gate 1c: Structural / semantic parser context flags that invalidate raw parametric recomputation
    if (input.context_flags & NHST_CTX_UNDECIDABLE_DOWNGRADE_MASK) != 0 {
        let reason = if (input.context_flags & NHST_CTX_POSTHOC_PAIRWISE) != 0 {
            UndecidableReason::AdjustedPValueDetected
        } else if (input.context_flags & (NHST_CTX_MALFORMED_TOKEN | NHST_CTX_CORRUPTED_OP)) != 0 {
            UndecidableReason::StreamTruncatedOrCorrupt
        } else if (input.context_flags
            & (NHST_CTX_VARIANCE_EQUALITY_F | NHST_CTX_PATHWAY_ACTIVATION_Z))
            != 0
        {
            UndecidableReason::NonLatticeEstimator
        } else {
            UndecidableReason::InsufficientLengthOrPrecision
        };
        return undecidable_eval(NhstOutcome::UndecidableInput, reason);
    }

    // Parse reported p-value:
    // - For exact/approx (`=`, `~`), use SPSS-safe rounding interval `[p - 0.5*10^exp, p + 0.5*10^exp]`.
    // - For threshold inequalities (`<`, `<=`, `>`, `>=`, `ns`), use the exact declared cutoff value.
    let (rep_lo, rep_hi, is_spss_zero_p) = match input.p_reported.comparator {
        1..=4 | 6 => {
            let v = match ExactDecimalInterval::exact_value(&input.p_reported) {
                Ok(r) => r.to_f64(),
                Err(e) => return undecidable_eval(NhstOutcome::UndecidableInput, map_exact_err(e)),
            };
            (v, v, false)
        }
        _ => {
            let (p_iv, is_zero) =
                match spss_p_interval(&input.p_reported, cfg.rounding, cfg.jitter) {
                    Ok(v) => v,
                    Err(e) => {
                        return undecidable_eval(NhstOutcome::UndecidableInput, map_exact_err(e));
                    }
                };
            let (lo, hi) = p_iv.to_f64_bounds();
            (lo, hi, is_zero)
        }
    };
    if !rep_lo.is_finite() || !rep_hi.is_finite() {
        return undecidable_eval(
            NhstOutcome::UndecidableInput,
            UndecidableReason::NumericOverflow,
        );
    }
    if rep_hi < 0.0 || rep_lo > 1.0 {
        return NhstEvaluation {
            verdict: VerdictKind::Inconsistent,
            epistemic_class: EpistemicClass::ExactMathImpossibility,
            undecidable_reason: UndecidableReason::None,
            outcome: NhstOutcome::InvalidParameterDomain,
            p_interval: (f64::NAN, f64::NAN),
            p_reported_interval: (rep_lo, rep_hi),
            is_decision_error: false,
        };
    }

    // Compute exact per-family [p_min, p_max]
    let (p_min, p_max, r_df_for_ambiguity) = match input.stat_kind {
        NhstStatKind::Z => {
            let (abs_lo, abs_hi) = match signed_stat_abs_bounds(&input.stat, cfg) {
                Ok(Some(b)) => b,
                Ok(None) => {
                    return undecidable_eval(
                        NhstOutcome::UndecidableInput,
                        UndecidableReason::InsufficientLengthOrPrecision,
                    );
                }
                Err(r) => return undecidable_eval(NhstOutcome::UndecidableInput, r),
            };
            let lo = if abs_hi.is_infinite() {
                0.0
            } else {
                normal_sf_two_tailed(abs_hi)
            };
            let hi = normal_sf_two_tailed(abs_lo);
            (lo, hi, None)
        }
        NhstStatKind::T => {
            let (abs_lo, abs_hi) = match signed_stat_abs_bounds(&input.stat, cfg) {
                Ok(Some(b)) => b,
                Ok(None) => {
                    return undecidable_eval(
                        NhstOutcome::UndecidableInput,
                        UndecidableReason::InsufficientLengthOrPrecision,
                    );
                }
                Err(r) => return undecidable_eval(NhstOutcome::UndecidableInput, r),
            };
            let Some(df_num) = input.df1.as_ref() else {
                return undecidable_eval(
                    NhstOutcome::UndecidableInput,
                    UndecidableReason::InsufficientLengthOrPrecision,
                );
            };
            let (df_lo, df_hi) = match df_bounds_f64(df_num, NhstStatKind::T, cfg) {
                Ok(v) => v,
                Err(e) => return undecidable_eval(NhstOutcome::UndecidableInput, map_exact_err(e)),
            };
            if !df_lo.is_finite() || !df_hi.is_finite() {
                return undecidable_eval(
                    NhstOutcome::UndecidableInput,
                    UndecidableReason::NumericOverflow,
                );
            }
            if df_hi <= 0.0 {
                return NhstEvaluation {
                    verdict: VerdictKind::Inconsistent,
                    epistemic_class: EpistemicClass::ExactMathImpossibility,
                    undecidable_reason: UndecidableReason::None,
                    outcome: NhstOutcome::InvalidParameterDomain,
                    p_interval: (f64::NAN, f64::NAN),
                    p_reported_interval: (rep_lo, rep_hi),
                    is_decision_error: false,
                };
            }
            let df_lo_pos = df_lo.max(1e-12);
            // Student-t two-tailed p(|t|, df) is strictly decreasing in BOTH |t| and df
            let lo = if abs_hi.is_infinite() {
                0.0
            } else {
                student_t_sf_two_tailed(abs_hi, df_hi)
            };
            let hi = student_t_sf_two_tailed(abs_lo, df_lo_pos);
            (lo, hi, None)
        }
        NhstStatKind::R => {
            let (abs_lo, abs_hi) = match signed_stat_abs_bounds(&input.stat, cfg) {
                Ok(Some(b)) => b,
                Ok(None) => {
                    return undecidable_eval(
                        NhstOutcome::UndecidableInput,
                        UndecidableReason::InsufficientLengthOrPrecision,
                    );
                }
                Err(r) => return undecidable_eval(NhstOutcome::UndecidableInput, r),
            };
            if abs_lo > 1.0 {
                return NhstEvaluation {
                    verdict: VerdictKind::Inconsistent,
                    epistemic_class: EpistemicClass::ExactMathImpossibility,
                    undecidable_reason: UndecidableReason::None,
                    outcome: NhstOutcome::InvalidParameterDomain,
                    p_interval: (f64::NAN, f64::NAN),
                    p_reported_interval: (rep_lo, rep_hi),
                    is_decision_error: false,
                };
            }
            let Some(df_num) = input.df1.as_ref() else {
                return undecidable_eval(
                    NhstOutcome::UndecidableInput,
                    UndecidableReason::InsufficientLengthOrPrecision,
                );
            };
            let (raw_lo, raw_hi) = match df_bounds_f64(df_num, NhstStatKind::R, cfg) {
                Ok(v) => v,
                Err(e) => return undecidable_eval(NhstOutcome::UndecidableInput, map_exact_err(e)),
            };
            if !raw_lo.is_finite() || !raw_hi.is_finite() {
                return undecidable_eval(
                    NhstOutcome::UndecidableInput,
                    UndecidableReason::NumericOverflow,
                );
            }
            let is_n_instead_of_df = (input.context_flags & NHST_CTX_N_INSTEAD_OF_DF) != 0;
            let (df_lo, df_hi) = if is_n_instead_of_df {
                if raw_hi <= 2.0 {
                    return NhstEvaluation {
                        verdict: VerdictKind::Inconsistent,
                        epistemic_class: EpistemicClass::ExactMathImpossibility,
                        undecidable_reason: UndecidableReason::None,
                        outcome: NhstOutcome::InvalidParameterDomain,
                        p_interval: (f64::NAN, f64::NAN),
                        p_reported_interval: (rep_lo, rep_hi),
                        is_decision_error: false,
                    };
                }
                (raw_lo - 2.0, raw_hi - 2.0)
            } else {
                if raw_hi <= 0.0 {
                    return NhstEvaluation {
                        verdict: VerdictKind::Inconsistent,
                        epistemic_class: EpistemicClass::ExactMathImpossibility,
                        undecidable_reason: UndecidableReason::None,
                        outcome: NhstOutcome::InvalidParameterDomain,
                        p_interval: (f64::NAN, f64::NAN),
                        p_reported_interval: (rep_lo, rep_hi),
                        is_decision_error: false,
                    };
                }
                (raw_lo, raw_hi)
            };
            let clamped_hi = abs_hi.min(1.0);
            let (lo, hi) = r_sf_interval(abs_lo, clamped_hi, df_lo.max(1e-12), df_hi);
            let ambig = if is_n_instead_of_df {
                None
            } else {
                Some((abs_lo, clamped_hi, df_lo, df_hi))
            };
            (lo, hi, ambig)
        }
        NhstStatKind::Chi2 | NhstStatKind::Q => {
            let (t_lo, t_hi) = match nonneg_stat_bounds(&input.stat, cfg) {
                Ok(Some(b)) => b,
                Ok(None) => {
                    return undecidable_eval(
                        NhstOutcome::UndecidableInput,
                        UndecidableReason::InsufficientLengthOrPrecision,
                    );
                }
                Err(r) => return undecidable_eval(NhstOutcome::UndecidableInput, r),
            };
            if t_hi < 0.0 {
                return NhstEvaluation {
                    verdict: VerdictKind::Inconsistent,
                    epistemic_class: EpistemicClass::ExactMathImpossibility,
                    undecidable_reason: UndecidableReason::None,
                    outcome: NhstOutcome::InvalidParameterDomain,
                    p_interval: (f64::NAN, f64::NAN),
                    p_reported_interval: (rep_lo, rep_hi),
                    is_decision_error: false,
                };
            }
            let Some(df_num) = input.df1.as_ref() else {
                return undecidable_eval(
                    NhstOutcome::UndecidableInput,
                    UndecidableReason::InsufficientLengthOrPrecision,
                );
            };
            let (df_lo, df_hi) = match df_bounds_f64(df_num, input.stat_kind, cfg) {
                Ok(v) => v,
                Err(e) => return undecidable_eval(NhstOutcome::UndecidableInput, map_exact_err(e)),
            };
            if !df_lo.is_finite() || !df_hi.is_finite() {
                return undecidable_eval(
                    NhstOutcome::UndecidableInput,
                    UndecidableReason::NumericOverflow,
                );
            }
            if df_hi <= 0.0 {
                return NhstEvaluation {
                    verdict: VerdictKind::Inconsistent,
                    epistemic_class: EpistemicClass::ExactMathImpossibility,
                    undecidable_reason: UndecidableReason::None,
                    outcome: NhstOutcome::InvalidParameterDomain,
                    p_interval: (f64::NAN, f64::NAN),
                    p_reported_interval: (rep_lo, rep_hi),
                    is_decision_error: false,
                };
            }
            let df_lo_pos = df_lo.max(1e-12);
            // chi2 upper survival is strictly decreasing in T and strictly INCREASING in df
            let lo = if t_hi.is_infinite() {
                0.0
            } else {
                chi2_sf(t_hi.max(0.0), df_lo_pos)
            };
            let hi = chi2_sf(t_lo.max(0.0), df_hi);
            (lo, hi, None)
        }
        NhstStatKind::F => {
            let (f_lo, f_hi) = match nonneg_stat_bounds(&input.stat, cfg) {
                Ok(Some(b)) => b,
                Ok(None) => {
                    return undecidable_eval(
                        NhstOutcome::UndecidableInput,
                        UndecidableReason::InsufficientLengthOrPrecision,
                    );
                }
                Err(r) => return undecidable_eval(NhstOutcome::UndecidableInput, r),
            };
            if f_hi < 0.0 {
                return NhstEvaluation {
                    verdict: VerdictKind::Inconsistent,
                    epistemic_class: EpistemicClass::ExactMathImpossibility,
                    undecidable_reason: UndecidableReason::None,
                    outcome: NhstOutcome::InvalidParameterDomain,
                    p_interval: (f64::NAN, f64::NAN),
                    p_reported_interval: (rep_lo, rep_hi),
                    is_decision_error: false,
                };
            }
            let (Some(d1_num), Some(d2_num)) = (input.df1.as_ref(), input.df2.as_ref()) else {
                return undecidable_eval(
                    NhstOutcome::UndecidableInput,
                    UndecidableReason::InsufficientLengthOrPrecision,
                );
            };
            let (d1_lo, d1_hi) = match df_bounds_f64(d1_num, NhstStatKind::F, cfg) {
                Ok(v) => v,
                Err(e) => return undecidable_eval(NhstOutcome::UndecidableInput, map_exact_err(e)),
            };
            let (d2_lo, d2_hi) = match df_bounds_f64(d2_num, NhstStatKind::F, cfg) {
                Ok(v) => v,
                Err(e) => return undecidable_eval(NhstOutcome::UndecidableInput, map_exact_err(e)),
            };
            if !d1_lo.is_finite() || !d1_hi.is_finite() || !d2_lo.is_finite() || !d2_hi.is_finite() {
                return undecidable_eval(
                    NhstOutcome::UndecidableInput,
                    UndecidableReason::NumericOverflow,
                );
            }
            if d1_hi <= 0.0 || d2_hi <= 0.0 {
                return NhstEvaluation {
                    verdict: VerdictKind::Inconsistent,
                    epistemic_class: EpistemicClass::ExactMathImpossibility,
                    undecidable_reason: UndecidableReason::None,
                    outcome: NhstOutcome::InvalidParameterDomain,
                    p_interval: (f64::NAN, f64::NAN),
                    p_reported_interval: (rep_lo, rep_hi),
                    is_decision_error: false,
                };
            }
            let (lo, hi) = if f_hi.is_infinite() {
                let p_max = if f_lo <= 0.0 {
                    1.0
                } else {
                    optimize_f_box(f_lo, d1_lo, d1_hi, d2_lo, d2_hi, true)
                };
                (0.0, p_max)
            } else {
                f_sf_interval((f_lo, f_hi), (d1_lo, d1_hi), (d2_lo, d2_hi))
            };
            (lo, hi, None)
        }
        _ => {
            return undecidable_eval(
                NhstOutcome::UndecidableInput,
                UndecidableReason::NonLatticeEstimator,
            );
        }
    };

    // Guard against any non-finite / NaN survival evaluation — NEVER fall through to ExactMathImpossibility!
    if !p_min.is_finite() || !p_max.is_finite() {
        return undecidable_eval(
            NhstOutcome::UndecidableInput,
            UndecidableReason::NumericOverflow,
        );
    }

    let (p_min, p_max) = if p_min <= p_max {
        (p_min, p_max)
    } else {
        (p_max, p_min)
    };
    let cmp = input.p_reported.comparator;

    // Primary two-tailed (or one-sided F/chi2) consistency check
    let (matches_primary, is_upward_only) =
        matches_reported_p(p_min, p_max, rep_lo, rep_hi, cmp, alpha);
    if matches_primary {
        if is_spss_zero_p {
            return NhstEvaluation {
                verdict: VerdictKind::Consistent,
                epistemic_class: EpistemicClass::AdvisoryReview,
                undecidable_reason: UndecidableReason::None,
                outcome: NhstOutcome::SpssZeroPAdvisory,
                p_interval: (p_min, p_max),
                p_reported_interval: (rep_lo, rep_hi),
                is_decision_error: false,
            };
        }
        return NhstEvaluation {
            verdict: VerdictKind::Consistent,
            epistemic_class: EpistemicClass::ExactMathImpossibility,
            undecidable_reason: UndecidableReason::None,
            outcome: NhstOutcome::Consistent,
            p_interval: (p_min, p_max),
            p_reported_interval: (rep_lo, rep_hi),
            is_decision_error: false,
        };
    }

    // Gate 2: `r(k)` N-vs-df ambiguity check (`df = k - 2` for `k >= 3`, where `k = 3 => df = 1`)
    if let Some((abs_lo, abs_hi, df_lo, df_hi)) = r_df_for_ambiguity
        && df_lo >= 3.0
    {
        let (alt_lo, alt_hi) = r_sf_interval(abs_lo, abs_hi, (df_lo - 2.0).max(1.0), df_hi - 2.0);
        let (matches_alt, _) = matches_reported_p(alt_lo, alt_hi, rep_lo, rep_hi, cmp, alpha);
        if matches_alt {
            return NhstEvaluation {
                verdict: VerdictKind::Undecidable,
                epistemic_class: EpistemicClass::AdvisoryReview,
                undecidable_reason: UndecidableReason::UnknownPrecision,
                outcome: NhstOutcome::RNVsDfAmbiguity,
                p_interval: (p_min, p_max),
                p_reported_interval: (rep_lo, rep_hi),
                is_decision_error: false,
            };
        }
    }

    // Gate 3: One-tailed check (`[p_min / 2, p_max / 2]` for symmetric two-tailed Z/t/r,
    // plus one-sided `Chi2(df = 1)` e.g. R `prop.test(..., alternative="greater")` when
    // `NHST_CTX_ONE_TAILED` is set, and opposite-tail `[1 - p_max / 2, 1 - p_min / 2]` for
    // negative signed Z/t under `alternative = 'greater'`, e.g. `t(8.5) = -0.42, p = 0.66`).
    // - With local `NHST_CTX_ONE_TAILED` cue -> `Undecidable(LocalOneTailedAmbiguity)` (`AdvisoryReview`).
    // - Without local cue on `Z`/`T` -> `Inconsistent` (`OneTailedAmbiguity`, strictly `AdvisoryReview`,
    //   NEVER auto-public `ExactMathImpossibility`!).
    let has_one_tailed_ctx = (input.context_flags & NHST_CTX_ONE_TAILED) != 0;
    let is_chi2_df1 = input.stat_kind == NhstStatKind::Chi2
        && input
            .df1
            .as_ref()
            .and_then(|d| ExactDecimalInterval::exact_value(d).ok())
            .is_some_and(|v| (v.to_f64() - 1.0).abs() <= 1e-12);
    if (matches!(
        input.stat_kind,
        NhstStatKind::Z | NhstStatKind::T | NhstStatKind::R
    ) && (has_one_tailed_ctx || matches!(input.stat_kind, NhstStatKind::Z | NhstStatKind::T)))
        || (is_chi2_df1 && has_one_tailed_ctx)
    {
        let (matches_1t_same, _) =
            matches_reported_p(0.5 * p_min, 0.5 * p_max, rep_lo, rep_hi, cmp, alpha);
        let matches_1t_opp = matches!(input.stat_kind, NhstStatKind::Z | NhstStatKind::T)
            && input.stat.mantissa_i128() < 0
            && rep_hi > 0.5
            && matches_reported_p(
                (1.0 - 0.5 * p_max).clamp(0.0, 1.0),
                (1.0 - 0.5 * p_min).clamp(0.0, 1.0),
                rep_lo,
                rep_hi,
                cmp,
                alpha,
            )
            .0;
        if matches_1t_same || matches_1t_opp {
            if has_one_tailed_ctx {
                return NhstEvaluation {
                    verdict: VerdictKind::Undecidable,
                    epistemic_class: EpistemicClass::AdvisoryReview,
                    undecidable_reason: UndecidableReason::LocalOneTailedAmbiguity,
                    outcome: NhstOutcome::OneTailedAmbiguity,
                    p_interval: (p_min, p_max),
                    p_reported_interval: (rep_lo, rep_hi),
                    is_decision_error: false,
                };
            }
            return NhstEvaluation {
                verdict: VerdictKind::Inconsistent,
                epistemic_class: EpistemicClass::AdvisoryReview,
                undecidable_reason: UndecidableReason::None,
                outcome: NhstOutcome::OneTailedAmbiguity,
                p_interval: (p_min, p_max),
                p_reported_interval: (rep_lo, rep_hi),
                is_decision_error: false,
            };
        }
    }

    // Gate 4: Exact / permutation / bootstrap test suppression
    if (input.context_flags & NHST_CTX_EXACT_OR_PERM) != 0 {
        return NhstEvaluation {
            verdict: VerdictKind::Undecidable,
            epistemic_class: EpistemicClass::AdvisoryReview,
            undecidable_reason: UndecidableReason::AdjustedPValueDetected,
            outcome: NhstOutcome::ExactTestSuppressed,
            p_interval: (p_min, p_max),
            p_reported_interval: (rep_lo, rep_hi),
            is_decision_error: false,
        };
    }

    // Gate 5: Local multiplicity correction (suppress upward `p_rep > p_max`, still catch `p_rep < p_min`)
    if (input.context_flags & NHST_CTX_MULTIPLICITY_ADJ) != 0 && is_upward_only {
        return NhstEvaluation {
            verdict: VerdictKind::Undecidable,
            epistemic_class: EpistemicClass::AdvisoryReview,
            undecidable_reason: UndecidableReason::AdjustedPValueDetected,
            outcome: NhstOutcome::MultiplicitySuppressed,
            p_interval: (p_min, p_max),
            p_reported_interval: (rep_lo, rep_hi),
            is_decision_error: false,
        };
    }

    // Genuine mathematical inconsistency: classify DecisionError vs ComputationError
    let decision_err = is_strict_decision_error(p_min, p_max, rep_lo, rep_hi, cmp, alpha);
    NhstEvaluation {
        verdict: VerdictKind::Inconsistent,
        epistemic_class: EpistemicClass::ExactMathImpossibility,
        undecidable_reason: UndecidableReason::None,
        outcome: if decision_err {
            NhstOutcome::DecisionError
        } else {
            NhstOutcome::ComputationError
        },
        p_interval: (p_min, p_max),
        p_reported_interval: (rep_lo, rep_hi),
        is_decision_error: decision_err,
    }
}

/// Evaluates an `ns_core::slab::NhstClaimRec` directly against a document's `ReportedNumber` table.
#[must_use]
pub fn evaluate_nhst_claim_rec(
    rec: &NhstClaimRec,
    numbers: &[ReportedNumber],
    cfg: &NhstConfig,
) -> NhstEvaluation {
    let Some(stat_kind) = NhstStatKind::from_u8(rec.stat_kind) else {
        return undecidable_eval(
            NhstOutcome::UndecidableInput,
            UndecidableReason::InsufficientLengthOrPrecision,
        );
    };
    if stat_kind == NhstStatKind::SpearmanRho {
        return undecidable_eval(
            NhstOutcome::SpearmanSuppressed,
            UndecidableReason::NonLatticeEstimator,
        );
    }
    if !stat_kind.is_parametric_recomputable() {
        return undecidable_eval(
            NhstOutcome::UndecidableInput,
            UndecidableReason::NonLatticeEstimator,
        );
    }
    if rec.stat_num_id == ABSENT_NUM_ID || rec.p_num_id == ABSENT_NUM_ID {
        return undecidable_eval(
            NhstOutcome::UndecidableInput,
            UndecidableReason::InsufficientLengthOrPrecision,
        );
    }
    let Some(&stat) = numbers.get(rec.stat_num_id as usize) else {
        return undecidable_eval(
            NhstOutcome::UndecidableInput,
            UndecidableReason::InsufficientLengthOrPrecision,
        );
    };
    let Some(&p_reported) = numbers.get(rec.p_num_id as usize) else {
        return undecidable_eval(
            NhstOutcome::UndecidableInput,
            UndecidableReason::InsufficientLengthOrPrecision,
        );
    };
    let df1 = if rec.df1_num_id == ABSENT_NUM_ID {
        None
    } else {
        numbers.get(rec.df1_num_id as usize).copied()
    };
    let df2 = if rec.df2_num_id == ABSENT_NUM_ID {
        None
    } else {
        numbers.get(rec.df2_num_id as usize).copied()
    };
    let input = NhstClaimInput {
        stat_kind,
        stat,
        df1,
        df2,
        p_reported,
        context_flags: rec.context_flags,
    };
    evaluate_nhst(&input, cfg)
}

#[cfg(test)]
mod tests {
    use ns_core::number::{Comparator, ReportedNumber, SourceChannel};
    use ns_core::verdict::{EpistemicClass, UndecidableReason, VerdictKind};

    use crate::stat::nhst::{
        NHST_CTX_ONE_TAILED, NhstClaimInput, NhstConfig, NhstOutcome, NhstStatKind, evaluate_nhst,
    };

    fn num(mantissa: i128, scale: i16, precision_exp: i16) -> ReportedNumber {
        ReportedNumber::new(
            0,
            0,
            u32::MAX,
            0,
            0,
            mantissa,
            scale,
            precision_exp,
            4,
            Comparator::Exact,
            SourceChannel::TextBuf,
            0,
        )
    }

    #[test]
    fn one_sided_chi2_df1_accepts_half_p_with_one_tailed_context() {
        let cfg = NhstConfig::default();
        // chi2(1) = 3.834 -> two-tailed p ~= 0.05022, one-sided p ~= 0.02511 (matches p = 0.025).
        let eval_1t = evaluate_nhst(
            &NhstClaimInput {
                stat_kind: NhstStatKind::Chi2,
                stat: num(3834, -3, -3),
                df1: Some(num(1, 0, 0)),
                df2: None,
                p_reported: num(25, -3, -3),
                context_flags: NHST_CTX_ONE_TAILED,
            },
            &cfg,
        );
        assert_eq!(eval_1t.verdict, VerdictKind::Undecidable);
        assert_eq!(eval_1t.epistemic_class, EpistemicClass::AdvisoryReview);
        assert_eq!(eval_1t.outcome, NhstOutcome::OneTailedAmbiguity);
        assert_eq!(
            eval_1t.undecidable_reason,
            UndecidableReason::LocalOneTailedAmbiguity
        );
        assert!(!eval_1t.is_decision_error);

        // Without one-tailed context, chi2(1) = 3.834 with p = 0.025 remains a DecisionError.
        let eval_2t = evaluate_nhst(
            &NhstClaimInput {
                stat_kind: NhstStatKind::Chi2,
                stat: num(3834, -3, -3),
                df1: Some(num(1, 0, 0)),
                df2: None,
                p_reported: num(25, -3, -3),
                context_flags: 0,
            },
            &cfg,
        );
        assert_eq!(eval_2t.verdict, VerdictKind::Inconsistent);
        assert_eq!(
            eval_2t.epistemic_class,
            EpistemicClass::ExactMathImpossibility
        );
        assert_eq!(eval_2t.outcome, NhstOutcome::DecisionError);

        // Higher df (df = 2) with one-tailed context must NOT accept p / 2.
        let eval_df2 = evaluate_nhst(
            &NhstClaimInput {
                stat_kind: NhstStatKind::Chi2,
                stat: num(5991, -3, -3), // two-sided p(df=2) ~= 0.0500
                df1: Some(num(2, 0, 0)),
                df2: None,
                p_reported: num(25, -3, -3),
                context_flags: NHST_CTX_ONE_TAILED,
            },
            &cfg,
        );
        assert_eq!(eval_df2.verdict, VerdictKind::Inconsistent);
        assert_eq!(
            eval_df2.epistemic_class,
            EpistemicClass::ExactMathImpossibility
        );
    }
}
