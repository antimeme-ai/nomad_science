//! Deterministic Tier-0 range, pairwise quantile, rounding-inclusive Popoviciu/Bhatia-Davis,
//! 11 `Skepthical` half-ULP algebraic predicates, SE/SD confusion pre-screen, and SPSS `p = 0.000` guards.

use std::cmp::Ordering;

use ns_core::number::{Comparator, NUM_FLAG_SCI_NOTATION, ReportedNumber};
use ns_core::verdict::{EpistemicClass, UndecidableReason, VerdictKind};

use crate::stat::exact_int::{
    ExactDecimalInterval, ExactInt, ExactIntError, ExactRational, ExactRoundingMode, JitterPolicy,
};

/// Specific deterministic guard or algebraic predicate identifier.
#[repr(u16)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum GuardKind {
    RangeOutOfBounds = 1,
    SpssZeroPrintedPValue = 2,
    QuantileOrdering = 3,
    PopoviciuSdCeiling = 4,
    SkepthicalPctOfTotal = 5,
    SkepthicalSeFromSdN = 6,
    SkepthicalCiWidthFromSe = 7,
    SkepthicalMeanSdVsMinMax = 8,
    SkepthicalIqrFromQuartiles = 9,
    SkepthicalRangeFromMinMax = 10,
    SkepthicalVarFromSd = 11,
    SkepthicalCvFromSdMean = 12,
    SkepthicalRatio = 13,
    SkepthicalSumFromNMean = 14,
    SkepthicalPartsSumToTotal = 15,
    SkepthicalDiff = 16,
    SkepthicalPercentSumTo100 = 17,
    SeSdConfusion = 18,
}

/// Variance denominator convention (`ddof`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum DdofMode {
    /// Sample variance (`N - 1`, ddof = 1).
    Sample,
    /// Population variance (`N`, ddof = 0).
    Population,
    /// Conservative union accepting either `N - 1` or `N`.
    Either,
}

/// Compact typed numeric witness emitted alongside a `GuardVerdict`.
#[derive(Copy, Clone, Debug, PartialEq)]
pub struct GuardWitness {
    pub observed_lo: f64,
    pub observed_hi: f64,
    pub expected_lo: f64,
    pub expected_hi: f64,
}

impl Default for GuardWitness {
    fn default() -> Self {
        Self {
            observed_lo: f64::NAN,
            observed_hi: f64::NAN,
            expected_lo: f64::NAN,
            expected_hi: f64::NAN,
        }
    }
}

/// Outcome of a Tier-0 guard or half-ULP algebraic consistency check.
#[derive(Clone, Debug, PartialEq)]
pub struct GuardVerdict {
    pub verdict: VerdictKind,
    pub epistemic_class: EpistemicClass,
    pub undecidable_reason: UndecidableReason,
    pub guard_kind: GuardKind,
    pub detail_code: u16,
    pub witness: GuardWitness,
}

impl GuardVerdict {
    fn consistent(guard_kind: GuardKind, witness: GuardWitness) -> Self {
        Self {
            verdict: VerdictKind::Consistent,
            epistemic_class: EpistemicClass::ExactMathImpossibility,
            undecidable_reason: UndecidableReason::None,
            guard_kind,
            detail_code: 0,
            witness,
        }
    }

    fn impossible(guard_kind: GuardKind, detail_code: u16, witness: GuardWitness) -> Self {
        Self {
            verdict: VerdictKind::Inconsistent,
            epistemic_class: EpistemicClass::ExactMathImpossibility,
            undecidable_reason: UndecidableReason::None,
            guard_kind,
            detail_code,
            witness,
        }
    }

    fn undecidable(guard_kind: GuardKind, reason: UndecidableReason) -> Self {
        Self {
            verdict: VerdictKind::Undecidable,
            epistemic_class: EpistemicClass::AdvisoryReview,
            undecidable_reason: reason,
            guard_kind,
            detail_code: reason as u16,
            witness: GuardWitness::default(),
        }
    }

    fn from_exact_err(guard_kind: GuardKind, err: ExactIntError) -> Self {
        let reason = match err {
            ExactIntError::PrecisionOverflow => UndecidableReason::NumericOverflow,
            ExactIntError::UnknownPrecision => UndecidableReason::UnknownPrecision,
            ExactIntError::DivisionByZero | ExactIntError::NegativeExponent => {
                UndecidableReason::InsufficientLengthOrPrecision
            }
        };
        Self::undecidable(guard_kind, reason)
    }
}

fn interval_for_num(
    num: &ReportedNumber,
    mode: ExactRoundingMode,
    jitter: JitterPolicy,
) -> Result<ExactDecimalInterval, ExactIntError> {
    ExactDecimalInterval::from_reported(num, mode, jitter)
}

#[inline]
fn is_exact_integer_count(num: &ReportedNumber) -> bool {
    num.scale == 0
        && num.precision_exp == 0
        && num.comparator == Comparator::Exact as u8
        && (num.num_flags & NUM_FLAG_SCI_NOTATION) == 0
}

/// Uses an exact point interval only for unscaled decimal integer counts
/// (`scale == 0 && precision_exp == 0 && Exact && !SCI_NOTATION`),
/// and a full rounding interval for fractional, approximate, or scientific-notation numbers.
fn interval_for_count_or_num(
    num: &ReportedNumber,
    mode: ExactRoundingMode,
    jitter: JitterPolicy,
) -> Result<ExactDecimalInterval, ExactIntError> {
    if is_exact_integer_count(num) {
        let v = ExactDecimalInterval::exact_value(num)?;
        Ok(ExactDecimalInterval::point(v, num.precision_exp, num.scale))
    } else {
        ExactDecimalInterval::from_reported(num, mode, jitter)
    }
}

fn rational_interval_overlaps(
    a_lo: &ExactRational,
    a_hi: &ExactRational,
    b_lo: &ExactRational,
    b_hi: &ExactRational,
) -> bool {
    a_lo <= b_hi && b_lo <= a_hi
}

// ============================================================================
// 1. Range Guards & SPSS `p = 0.000` Interval Guard
// ============================================================================

/// Checks whether a `ReportedNumber`'s rounding interval overlaps `[min_bound, max_bound]`.
#[must_use]
pub fn check_range_guard(
    num: &ReportedNumber,
    min_bound: &ExactRational,
    max_bound: &ExactRational,
    mode: ExactRoundingMode,
    jitter: JitterPolicy,
) -> GuardVerdict {
    let iv = match interval_for_num(num, mode, jitter) {
        Ok(iv) => iv,
        Err(e) => return GuardVerdict::from_exact_err(GuardKind::RangeOutOfBounds, e),
    };
    let (obs_lo, obs_hi) = iv.to_f64_bounds();
    let witness = GuardWitness {
        observed_lo: obs_lo,
        observed_hi: obs_hi,
        expected_lo: min_bound.to_f64(),
        expected_hi: max_bound.to_f64(),
    };
    let below_min = match iv.hi.cmp(min_bound) {
        Ordering::Less => true,
        Ordering::Equal => !iv.incl_hi,
        Ordering::Greater => false,
    };
    let above_max = match iv.lo.cmp(max_bound) {
        Ordering::Greater => true,
        Ordering::Equal => !iv.incl_lo,
        Ordering::Less => false,
    };
    if below_min {
        GuardVerdict::impossible(GuardKind::RangeOutOfBounds, 1, witness)
    } else if above_max {
        GuardVerdict::impossible(GuardKind::RangeOutOfBounds, 2, witness)
    } else {
        GuardVerdict::consistent(GuardKind::RangeOutOfBounds, witness)
    }
}

/// Parses a reported `p`-value into its sound probability interval clamped to `[0, 1]`,
/// flagging SPSS/SAS/Stata-style printed `p = 0.000` as an advisory (`is_zero_printed = true`).
pub fn spss_p_interval(
    p: &ReportedNumber,
    mode: ExactRoundingMode,
    jitter: JitterPolicy,
) -> Result<(ExactDecimalInterval, bool), ExactIntError> {
    let mut iv = ExactDecimalInterval::from_reported(p, mode, jitter)?;
    let zero = ExactRational::from_i64(0);
    let one = ExactRational::from_i64(1);
    let is_zero_printed = p.mantissa_i128() == 0 && p.comparator == Comparator::Exact as u8;

    // Clamp only if the interval overlaps [0, 1]; leave completely out-of-range intervals intact.
    if iv.hi >= zero && iv.lo <= one {
        if iv.lo < zero {
            iv.lo = zero;
            iv.incl_lo = true;
        }
        if iv.hi > one {
            iv.hi = one;
            iv.incl_hi = true;
        }
    }
    Ok((iv, is_zero_printed))
}

/// Range guard for `p`-values enforcing the Judge 2 SPSS `p = 0.000` rule:
/// - `p < 0` or `p > 1` (entire interval outside `[0, 1]`) -> `ExactMathImpossibility`.
/// - `p = 0.000` -> NEVER `ExactMathImpossibility`; returns `Consistent` with `AdvisoryReview`
///   and `GuardKind::SpssZeroPrintedPValue`.
#[must_use]
pub fn check_p_value_range(
    p: &ReportedNumber,
    mode: ExactRoundingMode,
    jitter: JitterPolicy,
) -> GuardVerdict {
    let zero = ExactRational::from_i64(0);
    let one = ExactRational::from_i64(1);
    let (iv, is_zero_printed) = match spss_p_interval(p, mode, jitter) {
        Ok(res) => res,
        Err(e) => return GuardVerdict::from_exact_err(GuardKind::RangeOutOfBounds, e),
    };
    let (obs_lo, obs_hi) = iv.to_f64_bounds();
    let witness = GuardWitness {
        observed_lo: obs_lo,
        observed_hi: obs_hi,
        expected_lo: 0.0,
        expected_hi: 1.0,
    };
    if iv.hi < zero {
        return GuardVerdict::impossible(GuardKind::RangeOutOfBounds, 1, witness);
    }
    if iv.lo > one {
        return GuardVerdict::impossible(GuardKind::RangeOutOfBounds, 2, witness);
    }
    if is_zero_printed {
        return GuardVerdict {
            verdict: VerdictKind::Consistent,
            epistemic_class: EpistemicClass::AdvisoryReview,
            undecidable_reason: UndecidableReason::None,
            guard_kind: GuardKind::SpssZeroPrintedPValue,
            detail_code: 1,
            witness,
        };
    }
    GuardVerdict::consistent(GuardKind::RangeOutOfBounds, witness)
}

/// Correlation range guard: `r in [-1, 1]`.
#[must_use]
pub fn check_correlation_range(
    r: &ReportedNumber,
    mode: ExactRoundingMode,
    jitter: JitterPolicy,
) -> GuardVerdict {
    check_range_guard(
        r,
        &ExactRational::from_i64(-1),
        &ExactRational::from_i64(1),
        mode,
        jitter,
    )
}

/// Coefficient of determination range guard: `R^2 in [0, 1]`.
#[must_use]
pub fn check_r_squared_range(
    r2: &ReportedNumber,
    mode: ExactRoundingMode,
    jitter: JitterPolicy,
) -> GuardVerdict {
    check_range_guard(
        r2,
        &ExactRational::from_i64(0),
        &ExactRational::from_i64(1),
        mode,
        jitter,
    )
}

/// Non-negativity guard for SD, SE, variance, sample size, IQR, range (`v >= 0`).
#[must_use]
pub fn check_non_negative(
    val: &ReportedNumber,
    mode: ExactRoundingMode,
    jitter: JitterPolicy,
) -> GuardVerdict {
    let iv = match interval_for_num(val, mode, jitter) {
        Ok(iv) => iv,
        Err(e) => return GuardVerdict::from_exact_err(GuardKind::RangeOutOfBounds, e),
    };
    let zero = ExactRational::from_i64(0);
    let (obs_lo, obs_hi) = iv.to_f64_bounds();
    let witness = GuardWitness {
        observed_lo: obs_lo,
        observed_hi: obs_hi,
        expected_lo: 0.0,
        expected_hi: f64::INFINITY,
    };
    let strictly_neg = match iv.hi.cmp(&zero) {
        Ordering::Less => true,
        Ordering::Equal => !iv.incl_hi,
        Ordering::Greater => false,
    };
    if strictly_neg {
        GuardVerdict::impossible(GuardKind::RangeOutOfBounds, 3, witness)
    } else {
        GuardVerdict::consistent(GuardKind::RangeOutOfBounds, witness)
    }
}

// ============================================================================
// 2. Pairwise Interval Quantile Ordering Guard (min <= Q1 <= med <= Q3 <= max)
// ============================================================================

/// Checks pairwise ordering across `[min, Q1, median, Q3, max]` using exact rounding intervals.
/// Flags `ExactMathImpossibility` ONLY on strict non-overlapping inversions (`lo_i > hi_j` for `i < j`).
#[must_use]
pub fn check_quantile_ordering(
    slots: [Option<&ReportedNumber>; 5],
    mode: ExactRoundingMode,
    jitter: JitterPolicy,
) -> GuardVerdict {
    let mut intervals: Vec<(usize, ExactDecimalInterval)> = Vec::with_capacity(5);
    for (idx, opt_num) in slots.iter().enumerate() {
        if let Some(n) = opt_num {
            match interval_for_num(n, mode, jitter) {
                Ok(iv) => intervals.push((idx, iv)),
                Err(e) => return GuardVerdict::from_exact_err(GuardKind::QuantileOrdering, e),
            }
        }
    }
    for a in 0..intervals.len() {
        for b in (a + 1)..intervals.len() {
            let (idx_lo, ref iv_lo) = intervals[a];
            let (idx_hi, ref iv_hi) = intervals[b];
            if iv_lo.strictly_greater_than(iv_hi) {
                let (a_lo, a_hi) = iv_lo.to_f64_bounds();
                let (b_lo, b_hi) = iv_hi.to_f64_bounds();
                let detail = ((idx_lo as u16) << 4) | (idx_hi as u16);
                return GuardVerdict::impossible(
                    GuardKind::QuantileOrdering,
                    detail,
                    GuardWitness {
                        observed_lo: a_lo,
                        observed_hi: a_hi,
                        expected_lo: b_lo,
                        expected_hi: b_hi,
                    },
                );
            }
        }
    }
    GuardVerdict::consistent(GuardKind::QuantileOrdering, GuardWitness::default())
}

// ============================================================================
// 3. Rounding-Inclusive Exact Even/Odd Popoviciu + Bhatia-Davis SD Ceiling
// ============================================================================

/// Computes the exact rational maximum variance `s^2_max` on support width `W = b - a`
/// for sample size `n >= 2` and denominator mode `ddof`:
/// - `ddof = Sample` (`N - 1`):
///   - Even `N`: `N / (4 * (N - 1)) * W^2`
///   - Odd `N`: `(N + 1) / (4 * N) * W^2`
/// - `ddof = Population` (`N`):
///   - Even `N`: `1 / 4 * W^2`
///   - Odd `N`: `(N^2 - 1) / (4 * N^2) * W^2`
/// - `ddof = Either`: takes the larger (`Sample`) ceiling.
fn popoviciu_max_variance_exact(
    n: u64,
    width: &ExactRational,
    ddof: DdofMode,
) -> Result<ExactRational, ExactIntError> {
    let w2 = width.square();
    let n_ei = ExactInt::from_u64(n);
    let four = ExactInt::from_i64(4);
    let one = ExactInt::from_i64(1);
    let is_even = (n & 1) == 0;

    let factor = match ddof {
        DdofMode::Sample | DdofMode::Either => {
            if is_even {
                // N / (4 * (N - 1))
                ExactRational::new(n_ei.clone(), &four * &(&n_ei - &one))?
            } else {
                // (N + 1) / (4 * N)
                ExactRational::new(&n_ei + &one, &four * &n_ei)?
            }
        }
        DdofMode::Population => {
            if is_even {
                ExactRational::new(one, four)?
            } else {
                // (N^2 - 1) / (4 * N^2)
                let n2 = &n_ei * &n_ei;
                ExactRational::new(&n2 - &one, &four * &n2)?
            }
        }
    };
    Ok(w2.mul(&factor))
}

/// Rounding-inclusive exact even/odd Popoviciu + Bhatia-Davis SD ceiling guard.
///
/// Uses pure exact rational comparison (`sd_lo^2 > s^2_max`) so clean rounded edge cases
/// such as `N = 2` on `{0, 1}` with `SD = 0.71` (`sd_lo = 0.705`, `0.705^2 = 0.497025 <= 0.5`)
/// NEVER produce false positives.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn check_popoviciu_sd_ceiling(
    sd: &ReportedNumber,
    n: u64,
    scale_min: &ExactRational,
    scale_max: &ExactRational,
    mean_opt: Option<&ReportedNumber>,
    ddof: DdofMode,
    mode: ExactRoundingMode,
    jitter: JitterPolicy,
) -> GuardVerdict {
    if scale_max < scale_min {
        return GuardVerdict::undecidable(
            GuardKind::PopoviciuSdCeiling,
            UndecidableReason::InsufficientLengthOrPrecision,
        );
    }
    let sd_iv = match interval_for_num(sd, mode, jitter) {
        Ok(iv) => iv,
        Err(e) => return GuardVerdict::from_exact_err(GuardKind::PopoviciuSdCeiling, e),
    };
    let zero = ExactRational::from_i64(0);
    if sd_iv.hi < zero {
        let (obs_lo, obs_hi) = sd_iv.to_f64_bounds();
        return GuardVerdict::impossible(
            GuardKind::PopoviciuSdCeiling,
            1,
            GuardWitness {
                observed_lo: obs_lo,
                observed_hi: obs_hi,
                expected_lo: 0.0,
                expected_hi: 0.0,
            },
        );
    }
    if n < 2 {
        if n == 1 && sd_iv.lo > zero {
            let (obs_lo, obs_hi) = sd_iv.to_f64_bounds();
            return GuardVerdict::impossible(
                GuardKind::PopoviciuSdCeiling,
                2,
                GuardWitness {
                    observed_lo: obs_lo,
                    observed_hi: obs_hi,
                    expected_lo: 0.0,
                    expected_hi: 0.0,
                },
            );
        }
        return GuardVerdict::undecidable(
            GuardKind::PopoviciuSdCeiling,
            UndecidableReason::InsufficientLengthOrPrecision,
        );
    }

    let width = scale_max.sub(scale_min);
    let mut s2_max = match popoviciu_max_variance_exact(n, &width, ddof) {
        Ok(v) => v,
        Err(e) => return GuardVerdict::from_exact_err(GuardKind::PopoviciuSdCeiling, e),
    };

    // Tighten with exact Bhatia-Davis bound when reported mean is provided:
    // s^2 <= (N / (N - ddof)) * max_{mu in [m_lo, m_hi] cap [a, b]} (b - mu)(mu - a).
    if let Some(mean_num) = mean_opt {
        let m_iv = match interval_for_num(mean_num, mode, jitter) {
            Ok(iv) => iv,
            Err(e) => return GuardVerdict::from_exact_err(GuardKind::PopoviciuSdCeiling, e),
        };
        if m_iv.hi < *scale_min || m_iv.lo > *scale_max {
            let (m_lo, m_hi) = m_iv.to_f64_bounds();
            return GuardVerdict::impossible(
                GuardKind::PopoviciuSdCeiling,
                3,
                GuardWitness {
                    observed_lo: m_lo,
                    observed_hi: m_hi,
                    expected_lo: scale_min.to_f64(),
                    expected_hi: scale_max.to_f64(),
                },
            );
        }
        let eff_lo = if m_iv.lo > *scale_min {
            m_iv.lo.clone()
        } else {
            scale_min.clone()
        };
        let eff_hi = if m_iv.hi < *scale_max {
            m_iv.hi.clone()
        } else {
            scale_max.clone()
        };
        let two = ExactRational::from_i64(2);
        let mid = match scale_min.add(scale_max).div(&two) {
            Ok(v) => v,
            Err(e) => return GuardVerdict::from_exact_err(GuardKind::PopoviciuSdCeiling, e),
        };
        let mu_star = if mid < eff_lo {
            eff_lo
        } else if mid > eff_hi {
            eff_hi
        } else {
            mid
        };
        let bd_base = scale_max.sub(&mu_star).mul(&mu_star.sub(scale_min));
        let ddof_scale = match ddof {
            DdofMode::Sample | DdofMode::Either => {
                match ExactRational::new(ExactInt::from_u64(n), ExactInt::from_u64(n - 1)) {
                    Ok(v) => v,
                    Err(e) => {
                        return GuardVerdict::from_exact_err(GuardKind::PopoviciuSdCeiling, e);
                    }
                }
            }
            DdofMode::Population => ExactRational::from_i64(1),
        };
        let bd_max = bd_base.mul(&ddof_scale);
        if bd_max < s2_max {
            s2_max = bd_max;
        }
    }

    let (sd_lo_clamped, sd_lo_incl) = if sd_iv.lo < zero {
        (zero, true)
    } else {
        (sd_iv.lo.clone(), sd_iv.incl_lo)
    };
    let sd_lo_sq = sd_lo_clamped.square();
    let (obs_lo, obs_hi) = sd_iv.to_f64_bounds();
    let sd_max_f64 = s2_max.to_f64().max(0.0).sqrt();
    let witness = GuardWitness {
        observed_lo: obs_lo,
        observed_hi: obs_hi,
        expected_lo: 0.0,
        expected_hi: sd_max_f64,
    };

    let exceeds = match sd_lo_sq.cmp(&s2_max) {
        Ordering::Greater => true,
        Ordering::Equal => !sd_lo_incl,
        Ordering::Less => false,
    };
    if exceeds {
        GuardVerdict::impossible(GuardKind::PopoviciuSdCeiling, 4, witness)
    } else {
        GuardVerdict::consistent(GuardKind::PopoviciuSdCeiling, witness)
    }
}

// ============================================================================
// 4. All 11 `Skepthical` Half-ULP Algebraic Consistency Predicates
// ============================================================================

/// Predicate 1: `n / N = %` (`100 * count / total = pct`).
#[must_use]
pub fn check_pct_of_total(
    count: &ReportedNumber,
    total: &ReportedNumber,
    pct: &ReportedNumber,
    mode: ExactRoundingMode,
    jitter: JitterPolicy,
) -> GuardVerdict {
    let kind = GuardKind::SkepthicalPctOfTotal;
    let c_iv = match interval_for_count_or_num(count, mode, jitter) {
        Ok(v) => v,
        Err(e) => return GuardVerdict::from_exact_err(kind, e),
    };
    let t_iv = match interval_for_count_or_num(total, mode, jitter) {
        Ok(v) => v,
        Err(e) => return GuardVerdict::from_exact_err(kind, e),
    };
    let p_iv = match interval_for_num(pct, mode, jitter) {
        Ok(v) => v,
        Err(e) => return GuardVerdict::from_exact_err(kind, e),
    };
    let zero = ExactRational::from_i64(0);
    if t_iv.lo <= zero {
        return GuardVerdict::undecidable(kind, UndecidableReason::InsufficientLengthOrPrecision);
    }
    let hundred = ExactRational::from_i64(100);
    let lhs_lo = c_iv.lo.mul(&hundred);
    let lhs_hi = c_iv.hi.mul(&hundred);
    let (rhs_lo, rhs_hi) = product_bounds(&p_iv.lo, &p_iv.hi, &t_iv.lo, &t_iv.hi);

    let (p_lo_f, p_hi_f) = p_iv.to_f64_bounds();
    let exp_lo = (c_iv.lo.to_f64() * 100.0) / t_iv.hi.to_f64();
    let exp_hi = (c_iv.hi.to_f64() * 100.0) / t_iv.lo.to_f64();
    let witness = GuardWitness {
        observed_lo: p_lo_f,
        observed_hi: p_hi_f,
        expected_lo: exp_lo.min(exp_hi),
        expected_hi: exp_lo.max(exp_hi),
    };
    if rational_interval_overlaps(&lhs_lo, &lhs_hi, &rhs_lo, &rhs_hi) {
        GuardVerdict::consistent(kind, witness)
    } else {
        GuardVerdict::impossible(kind, 1, witness)
    }
}

/// Predicate 2: `SE = SD / sqrt(N)` checked via exact rational `N * SE^2 == SD^2`.
#[must_use]
pub fn check_se_from_sd_n(
    sd: &ReportedNumber,
    n: u64,
    se: &ReportedNumber,
    mode: ExactRoundingMode,
    jitter: JitterPolicy,
) -> GuardVerdict {
    let kind = GuardKind::SkepthicalSeFromSdN;
    if n == 0 {
        return GuardVerdict::undecidable(kind, UndecidableReason::InsufficientLengthOrPrecision);
    }
    let sd_iv = match interval_for_num(sd, mode, jitter) {
        Ok(v) => v,
        Err(e) => return GuardVerdict::from_exact_err(kind, e),
    };
    let se_iv = match interval_for_num(se, mode, jitter) {
        Ok(v) => v,
        Err(e) => return GuardVerdict::from_exact_err(kind, e),
    };
    let zero = ExactRational::from_i64(0);
    if sd_iv.hi < zero || se_iv.hi < zero {
        return GuardVerdict::impossible(kind, 2, GuardWitness::default());
    }
    let sd_lo = if sd_iv.lo < zero { zero.clone() } else { sd_iv.lo.clone() };
    let se_lo = if se_iv.lo < zero { zero } else { se_iv.lo.clone() };

    let n_rat = ExactRational::from_exact_int(ExactInt::from_u64(n));
    let lhs_lo = n_rat.mul(&se_lo.square());
    let lhs_hi = n_rat.mul(&se_iv.hi.square());
    let rhs_lo = sd_lo.square();
    let rhs_hi = sd_iv.hi.square();

    let sqrt_n = (n as f64).sqrt();
    let (se_lo_f, se_hi_f) = se_iv.to_f64_bounds();
    let witness = GuardWitness {
        observed_lo: se_lo_f,
        observed_hi: se_hi_f,
        expected_lo: sd_lo.to_f64() / sqrt_n,
        expected_hi: sd_iv.hi.to_f64() / sqrt_n,
    };
    if rational_interval_overlaps(&lhs_lo, &lhs_hi, &rhs_lo, &rhs_hi) {
        GuardVerdict::consistent(kind, witness)
    } else {
        GuardVerdict::impossible(kind, 1, witness)
    }
}

/// Predicate 3: `CI_width = 2 * crit * SE` (`(ci_hi - ci_lo) / 2 = crit * SE`).
#[must_use]
pub fn check_ci_width_from_se(
    ci_lo: &ReportedNumber,
    ci_hi: &ReportedNumber,
    se: &ReportedNumber,
    crit_z_or_t: f64,
    mode: ExactRoundingMode,
    jitter: JitterPolicy,
) -> GuardVerdict {
    let kind = GuardKind::SkepthicalCiWidthFromSe;
    if !crit_z_or_t.is_finite() || crit_z_or_t <= 0.0 {
        return GuardVerdict::undecidable(kind, UndecidableReason::InsufficientLengthOrPrecision);
    }
    let lo_iv = match interval_for_num(ci_lo, mode, jitter) {
        Ok(v) => v,
        Err(e) => return GuardVerdict::from_exact_err(kind, e),
    };
    let hi_iv = match interval_for_num(ci_hi, mode, jitter) {
        Ok(v) => v,
        Err(e) => return GuardVerdict::from_exact_err(kind, e),
    };
    let se_iv = match interval_for_num(se, mode, jitter) {
        Ok(v) => v,
        Err(e) => return GuardVerdict::from_exact_err(kind, e),
    };
    let (lo_a, lo_b) = lo_iv.to_f64_bounds();
    let (hi_a, hi_b) = hi_iv.to_f64_bounds();
    let (se_a, se_b) = se_iv.to_f64_bounds();
    if !lo_a.is_finite()
        || !lo_b.is_finite()
        || !hi_a.is_finite()
        || !hi_b.is_finite()
        || !se_a.is_finite()
        || !se_b.is_finite()
    {
        return GuardVerdict::undecidable(kind, UndecidableReason::NumericOverflow);
    }
    if hi_b < lo_a || se_b < 0.0 {
        return GuardVerdict::impossible(
            kind,
            2,
            GuardWitness {
                observed_lo: hi_a - lo_b,
                observed_hi: hi_b - lo_a,
                expected_lo: 0.0,
                expected_hi: 2.0 * crit_z_or_t * se_b.max(0.0),
            },
        );
    }
    let hw_lo = (0.5 * (hi_a - lo_b)).max(0.0);
    let hw_hi = 0.5 * (hi_b - lo_a);
    let eps = 1e-12 * crit_z_or_t * se_b.abs().max(1.0);
    let exp_lo = (crit_z_or_t * se_a.max(0.0) - eps).max(0.0);
    let exp_hi = crit_z_or_t * se_b + eps;
    if !hw_lo.is_finite()
        || !hw_hi.is_finite()
        || !exp_lo.is_finite()
        || !exp_hi.is_finite()
    {
        return GuardVerdict::undecidable(kind, UndecidableReason::NumericOverflow);
    }
    let witness = GuardWitness {
        observed_lo: hw_lo,
        observed_hi: hw_hi,
        expected_lo: exp_lo,
        expected_hi: exp_hi,
    };
    if hw_lo <= exp_hi && exp_lo <= hw_hi {
        GuardVerdict::consistent(kind, witness)
    } else {
        GuardVerdict::impossible(kind, 1, witness)
    }
}

/// Predicate 4: `mean` & `SD` consistency against observed `[min, max]` and `N`:
/// 1. `min <= mean <= max` (interval-inclusive),
/// 2. Rounding-inclusive Popoviciu + Bhatia-Davis SD ceiling on `[min_lo, max_hi]`,
/// 3. Attained two-pin variance lower bound `s^2 >= (max_lo - min_hi)^2 / (2 * denom)`.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn check_mean_sd_within_min_max(
    mean: &ReportedNumber,
    sd: &ReportedNumber,
    min_val: &ReportedNumber,
    max_val: &ReportedNumber,
    n: u64,
    ddof: DdofMode,
    mode: ExactRoundingMode,
    jitter: JitterPolicy,
) -> GuardVerdict {
    let kind = GuardKind::SkepthicalMeanSdVsMinMax;
    let m_iv = match interval_for_num(mean, mode, jitter) {
        Ok(v) => v,
        Err(e) => return GuardVerdict::from_exact_err(kind, e),
    };
    let sd_iv = match interval_for_num(sd, mode, jitter) {
        Ok(v) => v,
        Err(e) => return GuardVerdict::from_exact_err(kind, e),
    };
    let min_iv = match interval_for_num(min_val, mode, jitter) {
        Ok(v) => v,
        Err(e) => return GuardVerdict::from_exact_err(kind, e),
    };
    let max_iv = match interval_for_num(max_val, mode, jitter) {
        Ok(v) => v,
        Err(e) => return GuardVerdict::from_exact_err(kind, e),
    };

    if min_iv.strictly_greater_than(&max_iv)
        || m_iv.strictly_less_than(&min_iv)
        || m_iv.strictly_greater_than(&max_iv)
    {
        let (mlo, mhi) = m_iv.to_f64_bounds();
        return GuardVerdict::impossible(
            kind,
            1,
            GuardWitness {
                observed_lo: mlo,
                observed_hi: mhi,
                expected_lo: min_iv.lo.to_f64(),
                expected_hi: max_iv.hi.to_f64(),
            },
        );
    }

    // Popoviciu + Bhatia-Davis ceiling on widest plausible support [min.lo, max.hi]
    let pop = check_popoviciu_sd_ceiling(
        sd,
        n,
        &min_iv.lo,
        &max_iv.hi,
        Some(mean),
        ddof,
        mode,
        jitter,
    );
    if pop.verdict == VerdictKind::Inconsistent {
        return GuardVerdict::impossible(kind, 2, pop.witness);
    }
    if pop.verdict == VerdictKind::Undecidable {
        return GuardVerdict::undecidable(kind, pop.undecidable_reason);
    }

    // Attained two-pin lower bound: for N >= 2, SS >= (max_lo - min_hi)^2 / 2
    if n >= 2 && max_iv.lo > min_iv.hi {
        let w_min = max_iv.lo.sub(&min_iv.hi);
        let w_min_sq = w_min.square();
        let denom_n = match ddof {
            DdofMode::Sample => n - 1,
            DdofMode::Population | DdofMode::Either => n,
        };
        let two_denom = ExactRational::from_exact_int(
            &ExactInt::from_i64(2) * &ExactInt::from_u64(denom_n),
        );
        let var_floor = match w_min_sq.div(&two_denom) {
            Ok(v) => v,
            Err(e) => return GuardVerdict::from_exact_err(kind, e),
        };
        let zero = ExactRational::from_i64(0);
        if sd_iv.hi < zero || sd_iv.hi.square() < var_floor {
            let (obs_lo, obs_hi) = sd_iv.to_f64_bounds();
            return GuardVerdict::impossible(
                kind,
                3,
                GuardWitness {
                    observed_lo: obs_lo,
                    observed_hi: obs_hi,
                    expected_lo: var_floor.to_f64().max(0.0).sqrt(),
                    expected_hi: pop.witness.expected_hi,
                },
            );
        }
    }

    GuardVerdict::consistent(kind, pop.witness)
}

/// Predicate 5: `IQR = Q3 - Q1`.
#[must_use]
pub fn check_iqr_from_quartiles(
    q1: &ReportedNumber,
    q3: &ReportedNumber,
    iqr: &ReportedNumber,
    mode: ExactRoundingMode,
    jitter: JitterPolicy,
) -> GuardVerdict {
    check_binary_diff(q3, q1, iqr, GuardKind::SkepthicalIqrFromQuartiles, mode, jitter)
}

/// Predicate 6: `range = max - min`.
#[must_use]
pub fn check_range_from_min_max(
    min_val: &ReportedNumber,
    max_val: &ReportedNumber,
    range: &ReportedNumber,
    mode: ExactRoundingMode,
    jitter: JitterPolicy,
) -> GuardVerdict {
    check_binary_diff(max_val, min_val, range, GuardKind::SkepthicalRangeFromMinMax, mode, jitter)
}

/// Predicate 7: `var = SD^2`.
#[must_use]
pub fn check_var_from_sd(
    sd: &ReportedNumber,
    var: &ReportedNumber,
    mode: ExactRoundingMode,
    jitter: JitterPolicy,
) -> GuardVerdict {
    let kind = GuardKind::SkepthicalVarFromSd;
    let sd_iv = match interval_for_num(sd, mode, jitter) {
        Ok(v) => v,
        Err(e) => return GuardVerdict::from_exact_err(kind, e),
    };
    let var_iv = match interval_for_num(var, mode, jitter) {
        Ok(v) => v,
        Err(e) => return GuardVerdict::from_exact_err(kind, e),
    };
    let zero = ExactRational::from_i64(0);
    if sd_iv.hi < zero || var_iv.hi < zero {
        return GuardVerdict::impossible(kind, 2, GuardWitness::default());
    }
    let sd_lo = if sd_iv.lo < zero { zero } else { sd_iv.lo.clone() };
    let sq_lo = sd_lo.square();
    let sq_hi = sd_iv.hi.square();
    let (v_lo, v_hi) = var_iv.to_f64_bounds();
    let witness = GuardWitness {
        observed_lo: v_lo,
        observed_hi: v_hi,
        expected_lo: sq_lo.to_f64(),
        expected_hi: sq_hi.to_f64(),
    };
    if rational_interval_overlaps(&sq_lo, &sq_hi, &var_iv.lo, &var_iv.hi) {
        GuardVerdict::consistent(kind, witness)
    } else {
        GuardVerdict::impossible(kind, 1, witness)
    }
}

/// Predicate 8: `CV = SD / |mean|` (or `100 * SD / |mean|` when `cv_is_percent` is true).
#[must_use]
pub fn check_cv_from_sd_mean(
    sd: &ReportedNumber,
    mean: &ReportedNumber,
    cv: &ReportedNumber,
    cv_is_percent: bool,
    mode: ExactRoundingMode,
    jitter: JitterPolicy,
) -> GuardVerdict {
    let kind = GuardKind::SkepthicalCvFromSdMean;
    let sd_iv = match interval_for_num(sd, mode, jitter) {
        Ok(v) => v,
        Err(e) => return GuardVerdict::from_exact_err(kind, e),
    };
    let m_iv = match interval_for_num(mean, mode, jitter) {
        Ok(v) => v,
        Err(e) => return GuardVerdict::from_exact_err(kind, e),
    };
    let cv_iv = match interval_for_num(cv, mode, jitter) {
        Ok(v) => v,
        Err(e) => return GuardVerdict::from_exact_err(kind, e),
    };
    let zero = ExactRational::from_i64(0);
    if sd_iv.hi < zero {
        let (sd_lo_f, sd_hi_f) = sd_iv.to_f64_bounds();
        return GuardVerdict::impossible(
            kind,
            2,
            GuardWitness {
                observed_lo: sd_lo_f,
                observed_hi: sd_hi_f,
                expected_lo: 0.0,
                expected_hi: f64::INFINITY,
            },
        );
    }
    if m_iv.lo <= zero && m_iv.hi >= zero {
        return GuardVerdict::undecidable(kind, UndecidableReason::InsufficientLengthOrPrecision);
    }
    let sd_lo_clamped = if sd_iv.lo < zero { zero.clone() } else { sd_iv.lo.clone() };
    let mean_is_neg = m_iv.hi < zero;
    let (abs_m_lo, abs_m_hi) = if mean_is_neg {
        (m_iv.hi.neg(), m_iv.lo.neg())
    } else {
        (m_iv.lo.clone(), m_iv.hi.clone())
    };
    let scale = ExactRational::from_i64(if cv_is_percent { 100 } else { 1 });
    let lhs_lo = sd_lo_clamped.mul(&scale);
    let lhs_hi = sd_iv.hi.mul(&scale);
    let (rhs_unsigned_lo, rhs_unsigned_hi) =
        product_bounds(&cv_iv.lo, &cv_iv.hi, &abs_m_lo, &abs_m_hi);
    let matches_unsigned =
        rational_interval_overlaps(&lhs_lo, &lhs_hi, &rhs_unsigned_lo, &rhs_unsigned_hi);
    // When mean < 0, accept either unsigned `SD / |mean|` or signed `SD / mean`
    let matches_signed = if mean_is_neg {
        let (rhs_signed_lo, rhs_signed_hi) =
            product_bounds(&cv_iv.lo, &cv_iv.hi, &m_iv.lo, &m_iv.hi);
        rational_interval_overlaps(&lhs_lo, &lhs_hi, &rhs_signed_lo, &rhs_signed_hi)
    } else {
        false
    };

    let (cv_lo_f, cv_hi_f) = cv_iv.to_f64_bounds();
    let witness = GuardWitness {
        observed_lo: cv_lo_f,
        observed_hi: cv_hi_f,
        expected_lo: lhs_lo.to_f64() / abs_m_hi.to_f64(),
        expected_hi: lhs_hi.to_f64() / abs_m_lo.to_f64(),
    };
    if matches_unsigned || matches_signed {
        GuardVerdict::consistent(kind, witness)
    } else {
        GuardVerdict::impossible(kind, 1, witness)
    }
}

/// Predicate 9: `ratio = a / b` (returns `Undecidable` if `0 in [b_lo, b_hi]`).
#[must_use]
pub fn check_ratio(
    a: &ReportedNumber,
    b: &ReportedNumber,
    ratio: &ReportedNumber,
    mode: ExactRoundingMode,
    jitter: JitterPolicy,
) -> GuardVerdict {
    let kind = GuardKind::SkepthicalRatio;
    let a_iv = match interval_for_num(a, mode, jitter) {
        Ok(v) => v,
        Err(e) => return GuardVerdict::from_exact_err(kind, e),
    };
    let b_iv = match interval_for_num(b, mode, jitter) {
        Ok(v) => v,
        Err(e) => return GuardVerdict::from_exact_err(kind, e),
    };
    let r_iv = match interval_for_num(ratio, mode, jitter) {
        Ok(v) => v,
        Err(e) => return GuardVerdict::from_exact_err(kind, e),
    };
    let zero = ExactRational::from_i64(0);
    if b_iv.lo <= zero && b_iv.hi >= zero {
        return GuardVerdict::undecidable(kind, UndecidableReason::InsufficientLengthOrPrecision);
    }
    let (prod_lo, prod_hi) = product_bounds(&r_iv.lo, &r_iv.hi, &b_iv.lo, &b_iv.hi);
    let (r_lo_f, r_hi_f) = r_iv.to_f64_bounds();
    let (a_lo_f, a_hi_f) = a_iv.to_f64_bounds();
    let (b_lo_f, b_hi_f) = b_iv.to_f64_bounds();
    let q_corners = [a_lo_f / b_lo_f, a_lo_f / b_hi_f, a_hi_f / b_lo_f, a_hi_f / b_hi_f];
    let exp_lo = q_corners.iter().copied().fold(f64::INFINITY, f64::min);
    let exp_hi = q_corners.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    let witness = GuardWitness {
        observed_lo: r_lo_f,
        observed_hi: r_hi_f,
        expected_lo: exp_lo,
        expected_hi: exp_hi,
    };
    if rational_interval_overlaps(&a_iv.lo, &a_iv.hi, &prod_lo, &prod_hi) {
        GuardVerdict::consistent(kind, witness)
    } else {
        GuardVerdict::impossible(kind, 1, witness)
    }
}

/// Predicate 10a: `sum = n * mean`.
#[must_use]
pub fn check_sum_from_n_mean(
    n: u64,
    mean: &ReportedNumber,
    total_sum: &ReportedNumber,
    mode: ExactRoundingMode,
    jitter: JitterPolicy,
) -> GuardVerdict {
    let kind = GuardKind::SkepthicalSumFromNMean;
    let m_iv = match interval_for_num(mean, mode, jitter) {
        Ok(v) => v,
        Err(e) => return GuardVerdict::from_exact_err(kind, e),
    };
    let s_iv = match interval_for_num(total_sum, mode, jitter) {
        Ok(v) => v,
        Err(e) => return GuardVerdict::from_exact_err(kind, e),
    };
    let n_rat = ExactRational::from_exact_int(ExactInt::from_u64(n));
    let exp_lo = m_iv.lo.mul(&n_rat);
    let exp_hi = m_iv.hi.mul(&n_rat);
    let (s_lo_f, s_hi_f) = s_iv.to_f64_bounds();
    let witness = GuardWitness {
        observed_lo: s_lo_f,
        observed_hi: s_hi_f,
        expected_lo: exp_lo.to_f64(),
        expected_hi: exp_hi.to_f64(),
    };
    if rational_interval_overlaps(&exp_lo, &exp_hi, &s_iv.lo, &s_iv.hi) {
        GuardVerdict::consistent(kind, witness)
    } else {
        GuardVerdict::impossible(kind, 1, witness)
    }
}

/// Predicate 10b: table/margin sum `sum(parts) == total` (exact for integer counts,
/// interval-summed for rounded continuous parts).
#[must_use]
pub fn check_parts_sum_to_total(
    parts: &[ReportedNumber],
    total: &ReportedNumber,
    mode: ExactRoundingMode,
    jitter: JitterPolicy,
) -> GuardVerdict {
    let kind = GuardKind::SkepthicalPartsSumToTotal;
    if parts.is_empty() {
        return GuardVerdict::undecidable(kind, UndecidableReason::InsufficientLengthOrPrecision);
    }
    let all_exact_ints = parts
        .iter()
        .chain(core::iter::once(total))
        .all(is_exact_integer_count);

    let mut sum_lo = ExactRational::from_i64(0);
    let mut sum_hi = ExactRational::from_i64(0);
    for p in parts {
        let iv = if all_exact_ints {
            match interval_for_count_or_num(p, mode, jitter) {
                Ok(v) => v,
                Err(e) => return GuardVerdict::from_exact_err(kind, e),
            }
        } else {
            match interval_for_num(p, mode, jitter) {
                Ok(v) => v,
                Err(e) => return GuardVerdict::from_exact_err(kind, e),
            }
        };
        sum_lo = sum_lo.add(&iv.lo);
        sum_hi = sum_hi.add(&iv.hi);
    }
    let tot_iv = if all_exact_ints {
        match interval_for_count_or_num(total, mode, jitter) {
            Ok(v) => v,
            Err(e) => return GuardVerdict::from_exact_err(kind, e),
        }
    } else {
        match interval_for_num(total, mode, jitter) {
            Ok(v) => v,
            Err(e) => return GuardVerdict::from_exact_err(kind, e),
        }
    };
    let (t_lo_f, t_hi_f) = tot_iv.to_f64_bounds();
    let witness = GuardWitness {
        observed_lo: t_lo_f,
        observed_hi: t_hi_f,
        expected_lo: sum_lo.to_f64(),
        expected_hi: sum_hi.to_f64(),
    };
    if rational_interval_overlaps(&sum_lo, &sum_hi, &tot_iv.lo, &tot_iv.hi) {
        GuardVerdict::consistent(kind, witness)
    } else {
        GuardVerdict::impossible(kind, 1, witness)
    }
}

/// Predicate 11: `diff = m1 - m2`.
#[must_use]
pub fn check_diff(
    m1: &ReportedNumber,
    m2: &ReportedNumber,
    diff: &ReportedNumber,
    mode: ExactRoundingMode,
    jitter: JitterPolicy,
) -> GuardVerdict {
    check_binary_diff(m1, m2, diff, GuardKind::SkepthicalDiff, mode, jitter)
}

/// Bonus margin check: mutually exclusive percentages sum to `100%` within cumulative half-ULP bounds.
#[must_use]
pub fn check_percent_sum_to_100(
    pcts: &[ReportedNumber],
    mode: ExactRoundingMode,
    jitter: JitterPolicy,
) -> GuardVerdict {
    let kind = GuardKind::SkepthicalPercentSumTo100;
    if pcts.is_empty() {
        return GuardVerdict::undecidable(kind, UndecidableReason::InsufficientLengthOrPrecision);
    }
    let mut sum_lo = ExactRational::from_i64(0);
    let mut sum_hi = ExactRational::from_i64(0);
    for p in pcts {
        let iv = match interval_for_num(p, mode, jitter) {
            Ok(v) => v,
            Err(e) => return GuardVerdict::from_exact_err(kind, e),
        };
        sum_lo = sum_lo.add(&iv.lo);
        sum_hi = sum_hi.add(&iv.hi);
    }
    let hundred = ExactRational::from_i64(100);
    let witness = GuardWitness {
        observed_lo: sum_lo.to_f64(),
        observed_hi: sum_hi.to_f64(),
        expected_lo: 100.0,
        expected_hi: 100.0,
    };
    if sum_lo <= hundred && hundred <= sum_hi {
        GuardVerdict::consistent(kind, witness)
    } else {
        GuardVerdict::impossible(kind, 1, witness)
    }
}

fn check_binary_diff(
    a: &ReportedNumber,
    b: &ReportedNumber,
    diff: &ReportedNumber,
    kind: GuardKind,
    mode: ExactRoundingMode,
    jitter: JitterPolicy,
) -> GuardVerdict {
    let a_iv = match interval_for_num(a, mode, jitter) {
        Ok(v) => v,
        Err(e) => return GuardVerdict::from_exact_err(kind, e),
    };
    let b_iv = match interval_for_num(b, mode, jitter) {
        Ok(v) => v,
        Err(e) => return GuardVerdict::from_exact_err(kind, e),
    };
    let d_iv = match interval_for_num(diff, mode, jitter) {
        Ok(v) => v,
        Err(e) => return GuardVerdict::from_exact_err(kind, e),
    };
    let exp_lo = a_iv.lo.sub(&b_iv.hi);
    let exp_hi = a_iv.hi.sub(&b_iv.lo);
    let (d_lo_f, d_hi_f) = d_iv.to_f64_bounds();
    let witness = GuardWitness {
        observed_lo: d_lo_f,
        observed_hi: d_hi_f,
        expected_lo: exp_lo.to_f64(),
        expected_hi: exp_hi.to_f64(),
    };
    if rational_interval_overlaps(&exp_lo, &exp_hi, &d_iv.lo, &d_iv.hi) {
        GuardVerdict::consistent(kind, witness)
    } else {
        GuardVerdict::impossible(kind, 1, witness)
    }
}

fn product_bounds(
    a_lo: &ExactRational,
    a_hi: &ExactRational,
    b_lo: &ExactRational,
    b_hi: &ExactRational,
) -> (ExactRational, ExactRational) {
    let p1 = a_lo.mul(b_lo);
    let p2 = a_lo.mul(b_hi);
    let p3 = a_hi.mul(b_lo);
    let p4 = a_hi.mul(b_hi);
    let mut lo = p1.clone();
    let mut hi = p1;
    for p in [p2, p3, p4] {
        if p < lo {
            lo = p.clone();
        }
        if p > hi {
            hi = p;
        }
    }
    (lo, hi)
}

// ============================================================================
// 5. SE/SD Confusion Pre-Screen (Wan 2014 / Luo 2018 & sqrt(N) Resolution)
// ============================================================================

/// Direction of suspected SE/SD mislabeling.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum SeSdDirection {
    /// Reported "SD" is actually `SE = SD / sqrt(N)` (too small by ~sqrt(N)).
    SeMislabeledAsSd,
    /// Reported "SE" is actually `SD = SE * sqrt(N)` (too large by ~sqrt(N)).
    SdMislabeledAsSe,
}

/// Output of the SE/SD confusion pre-screen used to downgrade suspected reporting-label swaps
/// to `AdvisoryReview` rather than falsely claiming mathematical impossibility.
#[derive(Copy, Clone, Debug, PartialEq)]
pub struct SeSdScreenResult {
    pub is_confusion_candidate: bool,
    pub direction: Option<SeSdDirection>,
    pub recommended_class: EpistemicClass,
    pub implied_sd: Option<f64>,
    pub reported_disp: f64,
}

/// Acklam rational approximation for the standard normal quantile `Phi^{-1}(p)` (`0 < p < 1`).
fn normal_quantile(p: f64) -> f64 {
    const A: [f64; 6] = [
        -3.969_683_028_665_376e+01,
        2.209_460_984_245_205e+02,
        -2.759_285_104_469_687e+02,
        1.383_577_518_672_69e2,
        -3.066_479_806_614_716e+01,
        2.506_628_277_459_239e+00,
    ];
    const B: [f64; 5] = [
        -5.447_609_879_822_406e+01,
        1.615_858_368_580_409e+02,
        -1.556_989_798_598_866e+02,
        6.680_131_188_771_972e+01,
        -1.328_068_155_288_572e+01,
    ];
    const C: [f64; 6] = [
        -7.784_894_002_430_293e-03,
        -3.223_964_580_411_365e-01,
        -2.400_758_277_161_838e+00,
        -2.549_732_539_343_734e+00,
        4.374_664_141_464_968e+00,
        2.938_163_982_698_783e+00,
    ];
    const D: [f64; 4] = [
        7.784_695_709_041_462e-03,
        3.224_671_290_700_398e-01,
        2.445_134_137_142_996e+00,
        3.754_408_661_907_416e+00,
    ];
    let p_clamped = p.clamp(1e-15, 1.0 - 1e-15);
    let p_low = 0.02425;
    let p_high = 1.0 - p_low;
    if p_clamped < p_low {
        let q = (-2.0 * p_clamped.ln()).sqrt();
        (((((C[0] * q + C[1]) * q + C[2]) * q + C[3]) * q + C[4]) * q + C[5])
            / ((((D[0] * q + D[1]) * q + D[2]) * q + D[3]) * q + 1.0)
    } else if p_clamped <= p_high {
        let q = p_clamped - 0.5;
        let r = q * q;
        (((((A[0] * r + A[1]) * r + A[2]) * r + A[3]) * r + A[4]) * r + A[5]) * q
            / (((((B[0] * r + B[1]) * r + B[2]) * r + B[3]) * r + B[4]) * r + 1.0)
    } else {
        let q = (-2.0 * (1.0 - p_clamped).ln()).sqrt();
        -(((((C[0] * q + C[1]) * q + C[2]) * q + C[3]) * q + C[4]) * q + C[5])
            / ((((D[0] * q + D[1]) * q + D[2]) * q + D[3]) * q + 1.0)
    }
}

/// Wan et al. (2014) / Luo et al. (2018) SE/SD confusion pre-screen.
///
/// Checks whether an apparent dispersion discrepancy resolves cleanly under `reported * sqrt(N)`
/// (`SeMislabeledAsSd`) or `reported / sqrt(N)` (`SdMislabeledAsSe`) against co-reported IQR,
/// min–max range, or implied CI width.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn detect_se_sd_confusion(
    reported_disp: &ReportedNumber,
    n: u64,
    iqr_opt: Option<&ReportedNumber>,
    min_opt: Option<&ReportedNumber>,
    max_opt: Option<&ReportedNumber>,
    ci_half_width_opt: Option<f64>,
    mode: ExactRoundingMode,
    jitter: JitterPolicy,
) -> SeSdScreenResult {
    let disp_val = match interval_for_num(reported_disp, mode, jitter) {
        Ok(iv) => {
            let (lo, hi) = iv.to_f64_bounds();
            0.5 * (lo + hi)
        }
        Err(_) => {
            return SeSdScreenResult {
                is_confusion_candidate: false,
                direction: None,
                recommended_class: EpistemicClass::ExactMathImpossibility,
                implied_sd: None,
                reported_disp: f64::NAN,
            };
        }
    };

    if n < 4 || !disp_val.is_finite() || disp_val <= 0.0 {
        return SeSdScreenResult {
            is_confusion_candidate: false,
            direction: None,
            recommended_class: EpistemicClass::ExactMathImpossibility,
            implied_sd: None,
            reported_disp: disp_val,
        };
    }

    let nf = n as f64;
    let sqrt_n = nf.sqrt();

    // Derive Wan (2014) implied SD from IQR, min-max range, or 95% CI half-width
    let mut implied_sd_opt: Option<f64> = None;

    if let Some(iqr_num) = iqr_opt
        && let Ok(iv) = interval_for_num(iqr_num, mode, jitter)
    {
        let (lo, hi) = iv.to_f64_bounds();
        let iqr = 0.5 * (lo + hi);
        if iqr > 0.0 {
            let z = normal_quantile((0.75 * nf - 0.125) / (nf + 0.25));
            if z > 0.0 {
                implied_sd_opt = Some(iqr / (2.0 * z));
            }
        }
    }

    if implied_sd_opt.is_none()
        && let (Some(min_n), Some(max_n)) = (min_opt, max_opt)
        && let (Ok(min_iv), Ok(max_iv)) = (
            interval_for_num(min_n, mode, jitter),
            interval_for_num(max_n, mode, jitter),
        )
    {
        let range = 0.5 * (max_iv.to_f64_bounds().0 + max_iv.to_f64_bounds().1)
            - 0.5 * (min_iv.to_f64_bounds().0 + min_iv.to_f64_bounds().1);
        if range > 0.0 {
            let z = normal_quantile((nf - 0.375) / (nf + 0.25));
            if z > 0.0 {
                implied_sd_opt = Some(range / (2.0 * z));
            }
        }
    }

    if implied_sd_opt.is_none()
        && let Some(hw) = ci_half_width_opt
        && hw.is_finite()
        && hw > 0.0
    {
        // For 95% CI around mean, hw ~= 1.96 * SD / sqrt(N) => SD ~= hw * sqrt(N) / 1.96
        implied_sd_opt = Some(hw * sqrt_n / 1.959_963_984_5);
    }

    if let Some(implied_sd) = implied_sd_opt
        && implied_sd > 0.0
    {
        let ratio_raw = (disp_val / implied_sd).ln().abs();
        let ratio_as_se = ((disp_val * sqrt_n) / implied_sd).ln().abs();
        let ratio_as_sd_for_se = ((disp_val / sqrt_n) / implied_sd).ln().abs();

        // Scaling by sqrt(N) puts dispersion within ~[0.55, 1.8] of implied SD while raw is far off
        if ratio_as_se < 0.6 && ratio_raw > 0.7 && ratio_as_se + 0.35 < ratio_raw {
            return SeSdScreenResult {
                is_confusion_candidate: true,
                direction: Some(SeSdDirection::SeMislabeledAsSd),
                recommended_class: EpistemicClass::AdvisoryReview,
                implied_sd: Some(implied_sd),
                reported_disp: disp_val,
            };
        }
        if ratio_as_sd_for_se < 0.6 && ratio_raw > 0.7 && ratio_as_sd_for_se + 0.35 < ratio_raw {
            return SeSdScreenResult {
                is_confusion_candidate: true,
                direction: Some(SeSdDirection::SdMislabeledAsSe),
                recommended_class: EpistemicClass::AdvisoryReview,
                implied_sd: Some(implied_sd),
                reported_disp: disp_val,
            };
        }
    }

    SeSdScreenResult {
        is_confusion_candidate: false,
        direction: None,
        recommended_class: EpistemicClass::ExactMathImpossibility,
        implied_sd: implied_sd_opt,
        reported_disp: disp_val,
    }
}
