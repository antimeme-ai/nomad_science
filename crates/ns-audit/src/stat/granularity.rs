//! Exact symbolic granularity & reconstruction checks (`M4b`):
//! - `GRIM` (exact integer lattice feasibility in `ExactInt`, zero `f64` Dekker drift)
//! - `GRIMMER` (exact integer parity, `SS_min`, small-`N` Loeschian/Legendre attainability,
//!   `SD`/`SE`/`Variance`, `ddof=0/1/Either`, automatic `i128 -> BigInt` SE promotion)
//! - `DEBIT` (exact $O(\log N)$ binary `{0, 1}` mean–dispersion consistency)
//! - `BRIM` / `BRIMMER` / `BRIMMEST` (exact bounded-scale Structure-S bounds & analytic
//!   demotion decomposition catching bounded-integer top-zone phantoms)
//! - Cronbach's $\alpha$ Gini-envelope SD floor (exact Theorem H5 constrained enumeration +
//!   universal range-Gini analytic floor)
//! - Budgeted exhaustive `CLOSURE` multiset reconstruction & deterministic BLAKE3-seeded `SPRITE`
//! - Exact monotonic SEM measurement-model `CR` / `AVE` internal consistency

use std::cmp::Ordering;
use std::collections::HashMap;

use ns_core::ids::{AnchorKind, DetectorId, DocId, FindingId, RunId, ScopeKind};
use ns_core::number::{
    NUM_FLAG_DUAL_CHANNEL_CONFLICT, NUM_FLAG_IS_PERCENT, ReportedNumber, SourceChannel,
};
use ns_core::verdict::{
    EpistemicClass, FindingRecord, UndecidableReason, VerdictError, VerdictKind,
};
use num_bigint::BigInt;

use crate::stat::exact_int::{
    ExactDecimalInterval, ExactInt, ExactIntError, ExactRational, ExactRoundingMode, JitterPolicy,
    pow10_exact,
};
use crate::stat::guards::DdofMode;

// ============================================================================
// Public Constants & Core Types
// ============================================================================

/// Non-lattice estimator bitflags (matching `MethodsMetaRec::non_lattice_flags` & `TableBindingRec`).
pub const ESTIMATOR_NONE: u32 = 0;
pub const ESTIMATOR_WEIGHTED: u32 = 1 << 0;
pub const ESTIMATOR_IPW: u32 = 1 << 1;
pub const ESTIMATOR_IMPUTED: u32 = 1 << 2;
pub const ESTIMATOR_MIXED_OR_GEE: u32 = 1 << 3;
pub const ESTIMATOR_ADJUSTED_LSMEAN: u32 = 1 << 4;
pub const ESTIMATOR_ROBUST_OR_TRIMMED: u32 = 1 << 5;
pub const ESTIMATOR_BAYESIAN: u32 = 1 << 6;
pub const ESTIMATOR_PRORATED_OR_IRT: u32 = 1 << 7;

/// Detail code emitted when a budgeted search (`CLOSURE`, `SPRITE`, `GRIMMER`, `BRIMMER`, `BRIMMEST`)
/// exhausts its step budget.
pub const DETAIL_SEARCH_BUDGET_EXHAUSTED: u16 = 9001;
/// Detail code emitted when automatic table mode abstains on `n < 5`.
pub const DETAIL_AUTO_MIN_N_5: u16 = 9002;
/// Detail code emitted when GRIM lattice is vacuous (`N * k >= 10^(-p)`).
pub const DETAIL_VACUOUS_GRANULARITY: u16 = 9003;

/// Default hard recursion step cap for `BRIMMEST` demotion decomposition.
pub const DEFAULT_MAX_DEFICIT_STEPS: u64 = 25_000;
/// Default hard candidate-sum loop cap for `BRIMMER` / `BRIMMEST`.
pub const DEFAULT_MAX_S_CANDIDATES: u64 = 2_000;
/// Default hard residue-scan step cap for `GRIMMER`.
pub const DEFAULT_MAX_GRIMMER_R_STEPS: u64 = 5_000;
/// Maximum `N` allowed in `u128` Gini-envelope enumeration (prevents `u128` overflow).
const MAX_GINI_ENUM_N: u64 = 1_000_000_000;

/// Observation lattice granularity class (discriminants aligned with `ns_core::flags::GRANULARITY_*`).
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum GranularityKind {
    Unknown = ns_core::flags::GRANULARITY_UNKNOWN,
    Integer = ns_core::flags::GRANULARITY_INTEGER,
    Binary = ns_core::flags::GRANULARITY_BINARY,
    Continuous = ns_core::flags::GRANULARITY_CONTINUOUS,
}

impl GranularityKind {
    #[must_use]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            ns_core::flags::GRANULARITY_UNKNOWN => Some(Self::Unknown),
            ns_core::flags::GRANULARITY_INTEGER | ns_core::flags::GRANULARITY_LIKERT_MEAN => {
                Some(Self::Integer)
            }
            ns_core::flags::GRANULARITY_BINARY => Some(Self::Binary),
            ns_core::flags::GRANULARITY_CONTINUOUS => Some(Self::Continuous),
            _ => None,
        }
    }
}

/// Reported dispersion statistic kind (discriminants aligned with `ns_core::flags::DISP_KIND_*`).
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum DispersionKind {
    Unknown = ns_core::flags::DISP_KIND_UNKNOWN,
    Sd = ns_core::flags::DISP_KIND_SD,
    Se = ns_core::flags::DISP_KIND_SE,
    Variance = ns_core::flags::DISP_KIND_VARIANCE,
}

impl DispersionKind {
    #[must_use]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            ns_core::flags::DISP_KIND_UNKNOWN => Some(Self::Unknown),
            ns_core::flags::DISP_KIND_SD => Some(Self::Sd),
            ns_core::flags::DISP_KIND_SE => Some(Self::Se),
            ns_core::flags::DISP_KIND_VARIANCE => Some(Self::Variance),
            _ => None,
        }
    }
}

/// Whether a multi-item composite is reported as the sum of items or the mean of items.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum ScoreScaleMode {
    SumScore,
    MeanScore,
}

/// Specific granularity / reconstruction check identifier.
#[repr(u16)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum GranularityCheckKind {
    Grim = 1,
    Grimmer = 2,
    Debit = 3,
    Brim = 4,
    Brimmer = 5,
    Brimmest = 6,
    AlphaGiniFloor = 7,
    Closure = 8,
    Sprite = 9,
    SemCrAve = 10,
}

/// Configuration shared across granularity & reconstruction checks.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct GranularityConfig {
    pub rounding: ExactRoundingMode,
    pub jitter: JitterPolicy,
    pub ddof: DdofMode,
    /// When `true` (automatic table mode), abstains cleanly on `n < 5` per Handmer's rule;
    /// explicit direct calls default to `false` allowing arbitrary `n >= 2`.
    pub require_min_n_5: bool,
    /// When `true`, abstains with `DualChannelDigitConflict` if input has conflict flag set.
    pub check_dual_channel_conflict: bool,
}

impl Default for GranularityConfig {
    fn default() -> Self {
        Self {
            rounding: ExactRoundingMode::UpOrDown,
            jitter: JitterPolicy::Binary64Ulps(1),
            ddof: DdofMode::Sample,
            require_min_n_5: false,
            check_dual_channel_conflict: true,
        }
    }
}

/// Configuration for `check_brimmest`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct BrimmestConfig {
    pub granularity: GranularityConfig,
    /// Budget for greedy bottom-zone witness search before invoking exact demotion recursion.
    pub greedy_witness_budget: u32,
    /// Memoization table entry cap inside demotion recursion.
    pub max_memo_entries: usize,
    /// Hard recursion step budget for `hit_deficit` (prevents exponential DoS on wide scales).
    pub max_deficit_steps: u64,
    /// Hard candidate-sum loop cap for `while s <= s_hi`.
    pub max_s_candidates: u64,
}

impl Default for BrimmestConfig {
    fn default() -> Self {
        Self {
            granularity: GranularityConfig::default(),
            greedy_witness_budget: 4_000,
            max_memo_entries: 100_000,
            max_deficit_steps: DEFAULT_MAX_DEFICIT_STEPS,
            max_s_candidates: DEFAULT_MAX_S_CANDIDATES,
        }
    }
}

/// Budget configuration for exhaustive `CLOSURE` multiset reconstruction.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct ClosureConfig {
    pub max_nodes: u64,
    pub max_solutions: usize,
}

impl Default for ClosureConfig {
    fn default() -> Self {
        Self {
            max_nodes: 250_000,
            max_solutions: 64,
        }
    }
}

/// Budget configuration for deterministic `SPRITE` witness search.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct SpriteConfig {
    pub max_steps: u64,
    pub max_restarts: u32,
}

impl Default for SpriteConfig {
    fn default() -> Self {
        Self {
            max_steps: 50_000,
            max_restarts: 32,
        }
    }
}

/// Exact inclusive range `[s_min, s_max]` of integer sums `S = sum(y_i)` matching a reported mean.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FeasibleSumRange {
    pub s_min: ExactInt,
    pub s_max: ExactInt,
    pub n_eff: ExactInt,
}

impl FeasibleSumRange {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.s_min > self.s_max
    }

    #[must_use]
    pub fn count(&self) -> ExactInt {
        if self.s_min > self.s_max {
            ExactInt::from_i64(0)
        } else {
            &(&self.s_max - &self.s_min) + &ExactInt::from_i64(1)
        }
    }
}

/// Structured verdict returned by granularity & bounded-scale checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GranularityVerdict {
    pub verdict: VerdictKind,
    pub epistemic_class: EpistemicClass,
    pub undecidable_reason: UndecidableReason,
    pub check_kind: GranularityCheckKind,
    pub detail_code: u16,
    pub feasible_sums: Option<FeasibleSumRange>,
}

impl GranularityVerdict {
    fn consistent(check_kind: GranularityCheckKind, feasible_sums: Option<FeasibleSumRange>) -> Self {
        Self {
            verdict: VerdictKind::Consistent,
            epistemic_class: EpistemicClass::ExactMathImpossibility,
            undecidable_reason: UndecidableReason::None,
            check_kind,
            detail_code: 0,
            feasible_sums,
        }
    }

    fn impossible(
        check_kind: GranularityCheckKind,
        detail_code: u16,
        feasible_sums: Option<FeasibleSumRange>,
    ) -> Self {
        Self {
            verdict: VerdictKind::Inconsistent,
            epistemic_class: EpistemicClass::ExactMathImpossibility,
            undecidable_reason: UndecidableReason::None,
            check_kind,
            detail_code,
            feasible_sums,
        }
    }

    fn undecidable(
        check_kind: GranularityCheckKind,
        reason: UndecidableReason,
        detail_code: u16,
        feasible_sums: Option<FeasibleSumRange>,
    ) -> Self {
        Self {
            verdict: VerdictKind::Undecidable,
            epistemic_class: EpistemicClass::AdvisoryReview,
            undecidable_reason: reason,
            check_kind,
            detail_code,
            feasible_sums,
        }
    }

    fn from_exact_err(check_kind: GranularityCheckKind, err: ExactIntError) -> Self {
        let reason = match err {
            ExactIntError::PrecisionOverflow => UndecidableReason::NumericOverflow,
            ExactIntError::UnknownPrecision => UndecidableReason::UnknownPrecision,
            ExactIntError::DivisionByZero | ExactIntError::NegativeExponent => {
                UndecidableReason::InsufficientLengthOrPrecision
            }
        };
        Self::undecidable(check_kind, reason, reason as u16, None)
    }

    /// Serializes this verdict into a canonical binary-witness `FindingRecord`.
    #[allow(clippy::too_many_arguments)]
    pub fn to_finding_record(
        &self,
        doc_id: DocId,
        run_id: RunId,
        detector_id: DetectorId,
        anchor_kind: AnchorKind,
        primary_anchor_id: u64,
        sub_key: u64,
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
            anchor_kind,
            primary_anchor_id,
            sub_key,
        );
        let mut witness = Vec::with_capacity(40);
        witness.extend_from_slice(&[1u8, 0u8]); // witness version 1
        witness.extend_from_slice(&(self.check_kind as u16).to_le_bytes());
        witness.extend_from_slice(&self.detail_code.to_le_bytes());
        if let Some(ref sr) = self.feasible_sums {
            witness.push(1u8);
            witness.extend_from_slice(&sr.s_min.to_i128().unwrap_or(i128::MIN).to_le_bytes());
            witness.extend_from_slice(&sr.s_max.to_i128().unwrap_or(i128::MAX).to_le_bytes());
        } else {
            witness.push(0u8);
        }
        let severity = match (self.verdict, self.epistemic_class) {
            (VerdictKind::Inconsistent, EpistemicClass::ExactMathImpossibility) => 80,
            (VerdictKind::Inconsistent, _) => 40,
            _ => 0,
        };
        let confidence_q16 = match self.verdict {
            VerdictKind::Inconsistent | VerdictKind::Consistent => 65_535,
            VerdictKind::Undecidable => 0,
        };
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

/// Outcome of budgeted exhaustive `CLOSURE` multiset reconstruction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClosureResult {
    Feasible {
        witnesses: Vec<Vec<i64>>,
        exhausted: bool,
        nodes_visited: u64,
    },
    InfeasibleProven {
        nodes_visited: u64,
    },
    BudgetExhausted {
        nodes_visited: u64,
    },
}

impl ClosureResult {
    /// Converts a `CLOSURE` outcome into a 3-valued `GranularityVerdict`.
    /// Only exhaustive `InfeasibleProven` emits `ExactMathImpossibility`;
    /// `BudgetExhausted` strictly emits `Undecidable`.
    #[must_use]
    pub fn to_verdict(&self) -> GranularityVerdict {
        match self {
            Self::Feasible { .. } => GranularityVerdict::consistent(GranularityCheckKind::Closure, None),
            Self::InfeasibleProven { .. } => {
                GranularityVerdict::impossible(GranularityCheckKind::Closure, 1, None)
            }
            Self::BudgetExhausted { .. } => GranularityVerdict::undecidable(
                GranularityCheckKind::Closure,
                UndecidableReason::InsufficientLengthOrPrecision,
                DETAIL_SEARCH_BUDGET_EXHAUSTED,
                None,
            ),
        }
    }
}

/// Outcome of deterministic `SPRITE` stochastic witness search.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SpriteResult {
    Found { witness: Vec<i64>, steps: u64 },
    BudgetExhausted { steps: u64 },
}

impl SpriteResult {
    /// Converts a `SPRITE` outcome into a `GranularityVerdict`.
    /// Stochastic failure NEVER proves impossibility: `BudgetExhausted` always maps to `Undecidable`.
    #[must_use]
    pub fn to_verdict(&self) -> GranularityVerdict {
        match self {
            Self::Found { .. } => GranularityVerdict::consistent(GranularityCheckKind::Sprite, None),
            Self::BudgetExhausted { .. } => GranularityVerdict::undecidable(
                GranularityCheckKind::Sprite,
                UndecidableReason::InsufficientLengthOrPrecision,
                DETAIL_SEARCH_BUDGET_EXHAUSTED,
                None,
            ),
        }
    }
}

/// Result of exact monotonic SEM measurement-model `CR` / `AVE` verification.
#[derive(Clone, Debug, PartialEq)]
pub struct SemCheckResult {
    pub verdict: VerdictKind,
    pub epistemic_class: EpistemicClass,
    pub undecidable_reason: UndecidableReason,
    pub cr_consistent: Option<bool>,
    pub ave_consistent: Option<bool>,
    pub cr_bounds: (f64, f64),
    pub ave_bounds: (f64, f64),
}

// ============================================================================
// Exact Arithmetic Helpers
// ============================================================================

fn ceil_rational(r: &ExactRational) -> Result<ExactInt, ExactIntError> {
    r.num().div_ceil(r.den())
}

fn floor_rational(r: &ExactRational) -> Result<ExactInt, ExactIntError> {
    r.num().div_floor(r.den())
}

/// Returns inclusive integer bounds `(i_lo, i_hi)` of integers inside `(lo, hi)`
/// respecting `incl_lo` and `incl_hi`. Empty iff `i_lo > i_hi`.
fn integer_bounds_in_rational_interval(
    lo: &ExactRational,
    incl_lo: bool,
    hi: &ExactRational,
    incl_hi: bool,
) -> Result<(ExactInt, ExactInt), ExactIntError> {
    let one = ExactInt::from_i64(1);
    let i_lo = if incl_lo {
        ceil_rational(lo)?
    } else {
        &floor_rational(lo)? + &one
    };
    let i_hi = if incl_hi {
        floor_rational(hi)?
    } else {
        &ceil_rational(hi)? - &one
    };
    Ok((i_lo, i_hi))
}

/// Exact integer floor square root `floor(sqrt(m))` for `m >= 0`.
fn isqrt_floor(m: &ExactInt) -> ExactInt {
    if !m.is_positive() {
        return ExactInt::from_i64(0);
    }
    if let ExactInt::I128(v) = m {
        let vu = *v as u128;
        let mut x = (vu as f64).sqrt() as u128;
        if x == 0 {
            x = 1;
        }
        // Newton steps in u128 (guarded against overflow on x*x)
        loop {
            let next = (x + vu / x) >> 1;
            if next >= x {
                break;
            }
            x = next;
        }
        while x.checked_mul(x).is_none_or(|sq| sq > vu) {
            x -= 1;
        }
        while (x + 1).checked_mul(x + 1).is_some_and(|sq| sq <= vu) {
            x += 1;
        }
        return ExactInt::from_u128(x);
    }
    let b = m.to_bigint();
    ExactInt::from_bigint(b.sqrt())
}

/// Exact integer ceiling square root `ceil(sqrt(m))` for `m >= 0`.
fn isqrt_ceil(m: &ExactInt) -> ExactInt {
    if !m.is_positive() {
        return ExactInt::from_i64(0);
    }
    let r = isqrt_floor(m);
    if &(&r * &r) < m {
        &r + &ExactInt::from_i64(1)
    } else {
        r
    }
}

/// Parses a reported mean interval, dividing by 100 if `NUM_FLAG_IS_PERCENT` is set.
fn mean_interval_adjusted(
    mean: &ReportedNumber,
    mode: ExactRoundingMode,
    jitter: JitterPolicy,
) -> Result<(ExactDecimalInterval, i32), ExactIntError> {
    let mut iv = ExactDecimalInterval::from_reported(mean, mode, jitter)?;
    let mut p_eff = i32::from(mean.precision_exp);
    if (mean.num_flags & NUM_FLAG_IS_PERCENT) != 0 {
        let hundred = ExactRational::from_i64(100);
        iv.lo = iv.lo.div(&hundred)?;
        iv.hi = iv.hi.div(&hundred)?;
        p_eff -= 2;
    }
    Ok((iv, p_eff))
}

/// Computes the exact feasible integer sum range `[s_min, s_max]` for `S = sum(y_i)`
/// where `mean = S / (n * items)`.
pub fn grim_feasible_sums(
    mean: &ReportedNumber,
    n: u64,
    items: u64,
    mode: ExactRoundingMode,
    jitter: JitterPolicy,
) -> Result<FeasibleSumRange, ExactIntError> {
    if n == 0 || items == 0 {
        return Err(ExactIntError::DivisionByZero);
    }
    let (iv, _p_eff) = mean_interval_adjusted(mean, mode, jitter)?;
    let n_eff = &ExactInt::from_u64(n) * &ExactInt::from_u64(items);
    let n_eff_rat = ExactRational::from_exact_int(n_eff.clone());
    let lo_s = iv.lo.mul(&n_eff_rat);
    let hi_s = iv.hi.mul(&n_eff_rat);
    let (s_min, s_max) = integer_bounds_in_rational_interval(&lo_s, iv.incl_lo, &hi_s, iv.incl_hi)?;
    Ok(FeasibleSumRange { s_min, s_max, n_eff })
}

fn check_common_abstentions(
    check_kind: GranularityCheckKind,
    nums: &[&ReportedNumber],
    n: Option<u64>,
    items: Option<u64>,
    granularity: GranularityKind,
    estimator_flags: u32,
    cfg: GranularityConfig,
) -> Result<(u64, u64), GranularityVerdict> {
    if cfg.check_dual_channel_conflict
        && nums
            .iter()
            .any(|x| (x.num_flags & NUM_FLAG_DUAL_CHANNEL_CONFLICT) != 0)
    {
        return Err(GranularityVerdict::undecidable(
            check_kind,
            UndecidableReason::DualChannelDigitConflict,
            UndecidableReason::DualChannelDigitConflict as u16,
            None,
        ));
    }
    if estimator_flags != ESTIMATOR_NONE || granularity == GranularityKind::Continuous {
        return Err(GranularityVerdict::undecidable(
            check_kind,
            UndecidableReason::NonLatticeEstimator,
            UndecidableReason::NonLatticeEstimator as u16,
            None,
        ));
    }
    if granularity == GranularityKind::Unknown {
        return Err(GranularityVerdict::undecidable(
            check_kind,
            UndecidableReason::MissingGranularity,
            UndecidableReason::MissingGranularity as u16,
            None,
        ));
    }
    let Some(n_val) = n else {
        return Err(GranularityVerdict::undecidable(
            check_kind,
            UndecidableReason::MissingGranularity,
            UndecidableReason::MissingGranularity as u16,
            None,
        ));
    };
    let Some(k_val) = items.filter(|&k| k >= 1) else {
        return Err(GranularityVerdict::undecidable(
            check_kind,
            UndecidableReason::MissingGranularity,
            UndecidableReason::MissingGranularity as u16,
            None,
        ));
    };
    if n_val < 2 {
        return Err(GranularityVerdict::undecidable(
            check_kind,
            UndecidableReason::InsufficientLengthOrPrecision,
            UndecidableReason::InsufficientLengthOrPrecision as u16,
            None,
        ));
    }
    if cfg.require_min_n_5 && n_val < 5 {
        return Err(GranularityVerdict::undecidable(
            check_kind,
            UndecidableReason::InsufficientLengthOrPrecision,
            DETAIL_AUTO_MIN_N_5,
            None,
        ));
    }
    Ok((n_val, k_val))
}

/// Converts a reported dispersion (`SD`, `SE`, or `Variance`) into the exact rational
/// variance-numerator term interval `(term_lo, incl_lo, term_hi, incl_hi)` where:
/// `SS_y = sum(y_i^2) - S^2 / N = D * k^2 * v` (`v = d^2` for SD/SE, `v = d` for Variance).
/// Scales percent-flagged dispersions (`NUM_FLAG_IS_PERCENT`) by `1/100` (`SD`/`SE`) or
/// `1/10_000` (`Variance`) to match `mean_interval_adjusted`.
/// Returns `Ok(None)` if the dispersion interval lies strictly below `0` (impossible).
fn dispersion_term_interval(
    disp: &ReportedNumber,
    n: u64,
    items: u64,
    disp_kind: DispersionKind,
    ddof: DdofMode,
    mode: ExactRoundingMode,
    jitter: JitterPolicy,
) -> Result<Option<(ExactRational, bool, ExactRational, bool)>, ExactIntError> {
    let mut iv = ExactDecimalInterval::from_reported(disp, mode, jitter)?;
    if (disp.num_flags & NUM_FLAG_IS_PERCENT) != 0 {
        let pct_div = match disp_kind {
            DispersionKind::Sd | DispersionKind::Se => ExactRational::from_i64(100),
            DispersionKind::Variance => ExactRational::from_i64(10_000),
            DispersionKind::Unknown => return Err(ExactIntError::UnknownPrecision),
        };
        iv.lo = iv.lo.div(&pct_div)?;
        iv.hi = iv.hi.div(&pct_div)?;
    }
    let zero = ExactRational::from_i64(0);
    let neg_impossible = match iv.hi.cmp(&zero) {
        Ordering::Less => true,
        Ordering::Equal => !iv.incl_hi,
        Ordering::Greater => false,
    };
    if neg_impossible {
        return Ok(None);
    }
    let (d_lo, incl_lo) = if iv.lo < zero {
        (zero, true)
    } else {
        (iv.lo.clone(), iv.incl_lo)
    };
    let d_hi = iv.hi;
    let incl_hi = iv.incl_hi;

    let (v_lo, v_hi) = match disp_kind {
        DispersionKind::Sd | DispersionKind::Se => (d_lo.square(), d_hi.square()),
        DispersionKind::Variance => (d_lo, d_hi),
        DispersionKind::Unknown => return Err(ExactIntError::UnknownPrecision),
    };

    let n_ei = ExactInt::from_u64(n);
    let n_m1 = ExactInt::from_u64(n - 1);
    let d_factor = match (disp_kind, ddof) {
        (DispersionKind::Sd | DispersionKind::Variance, DdofMode::Sample | DdofMode::Either) => {
            n_m1
        }
        (DispersionKind::Sd | DispersionKind::Variance, DdofMode::Population) => n_ei,
        (DispersionKind::Se, DdofMode::Sample | DdofMode::Either) => &n_ei * &n_m1,
        (DispersionKind::Se, DdofMode::Population) => &n_ei * &n_ei,
        (DispersionKind::Unknown, _) => return Err(ExactIntError::UnknownPrecision),
    };
    let k_ei = ExactInt::from_u64(items);
    let k2 = &k_ei * &k_ei;
    let scale = ExactRational::from_exact_int(&d_factor * &k2);
    Ok(Some((v_lo.mul(&scale), incl_lo, v_hi.mul(&scale), incl_hi)))
}

// ============================================================================
// 1. Exact GRIM
// ============================================================================

/// Exact `GRIM` (Granularity-Related Inconsistency of Means) in `ExactInt`.
#[must_use]
pub fn check_grim(
    mean: &ReportedNumber,
    n: Option<u64>,
    items: Option<u64>,
    granularity: GranularityKind,
    estimator_flags: u32,
    cfg: GranularityConfig,
) -> GranularityVerdict {
    let kind = GranularityCheckKind::Grim;
    let (n_val, k_val) = match check_common_abstentions(
        kind,
        &[mean],
        n,
        items,
        granularity,
        estimator_flags,
        cfg,
    ) {
        Ok(v) => v,
        Err(verdict) => return verdict,
    };

    let (iv, p_eff) = match mean_interval_adjusted(mean, cfg.rounding, cfg.jitter) {
        Ok(v) => v,
        Err(e) => return GranularityVerdict::from_exact_err(kind, e),
    };

    let n_eff = &ExactInt::from_u64(n_val) * &ExactInt::from_u64(k_val);
    let n_eff_rat = ExactRational::from_exact_int(n_eff.clone());
    let lo_s = iv.lo.mul(&n_eff_rat);
    let hi_s = iv.hi.mul(&n_eff_rat);
    let (s_min, s_max) =
        match integer_bounds_in_rational_interval(&lo_s, iv.incl_lo, &hi_s, iv.incl_hi) {
            Ok(v) => v,
            Err(e) => return GranularityVerdict::from_exact_err(kind, e),
        };
    let sums = FeasibleSumRange {
        s_min: s_min.clone(),
        s_max: s_max.clone(),
        n_eff: n_eff.clone(),
    };

    // Short-circuit vacuous lattice: N * k >= 10^(-p_eff) (every d-decimal mean passes).
    let vacuous = if p_eff >= 0 {
        true
    } else {
        n_eff >= pow10_exact((-p_eff) as u32)
    };
    if vacuous {
        return GranularityVerdict::undecidable(
            kind,
            UndecidableReason::CoarseLatticeDigits,
            DETAIL_VACUOUS_GRANULARITY,
            Some(sums),
        );
    }

    if s_min <= s_max {
        GranularityVerdict::consistent(kind, Some(sums))
    } else {
        GranularityVerdict::impossible(kind, 1, Some(sums))
    }
}

// ============================================================================
// 2. Exact GRIMMER
// ============================================================================

/// Legendre's three-square theorem: returns `true` iff `m >= 0` is representable as `a^2 + b^2 + c^2`,
/// i.e. NOT of the form `4^a * (8b + 7)`.
fn is_sum_of_three_squares(m: &ExactInt) -> bool {
    if m.is_negative() {
        return false;
    }
    if m.is_zero() {
        return true;
    }
    if let ExactInt::I128(v) = m {
        let mut x = *v as u128;
        while (x & 3) == 0 {
            x >>= 2;
        }
        return (x & 7) != 7;
    }
    let mut b = m.to_bigint();
    let three = BigInt::from(3u8);
    let seven = BigInt::from(7u8);
    while (&b & &three) == BigInt::from(0u8) {
        b >>= 2;
    }
    (&b & &seven) != seven
}

/// Exact test whether `m >= 0` is a Loeschian number (`x^2 + xy + y^2`):
/// true iff every prime `p == 2 (mod 3)` dividing `m` occurs to an even exponent.
fn is_loeschian_u128(mut m: u128) -> bool {
    if m == 0 {
        return true;
    }
    // Factor out 2 (2 == 2 mod 3)
    let tz = m.trailing_zeros();
    if (tz & 1) != 0 {
        return false;
    }
    m >>= tz;
    // Factor out 3
    while m.is_multiple_of(3) {
        m /= 3;
    }
    let mut d = 5u128;
    while d.checked_mul(d).is_some_and(|sq| sq <= m) {
        // d = 6k - 1 (== 2 mod 3)
        if m.is_multiple_of(d) {
            let mut exp = 0u32;
            while m.is_multiple_of(d) {
                m /= d;
                exp += 1;
            }
            if (exp & 1) != 0 {
                return false;
            }
        }
        // d + 2 = 6k + 1 (== 1 mod 3)
        let d2 = d + 2;
        if m.is_multiple_of(d2) {
            while m.is_multiple_of(d2) {
                m /= d2;
            }
        }
        d += 6;
    }
    // Remaining prime factor m > 1: forbidden iff m == 2 (mod 3)
    !(m > 1 && m % 3 == 2)
}

/// Checks if any even excess `E in [e_lo, e_hi]` (with `e_lo, e_hi >= 0`, both even)
/// is attainable by `n` unbounded integers whose sum has reduced remainder `r_red = min(r, n - r)`.
fn excess_attainable_unbounded(n: u64, r_red: u64, e_lo: &ExactInt, e_hi: &ExactInt) -> bool {
    if e_lo > e_hi {
        return false;
    }
    if n >= 5 {
        return true;
    }
    let zero = ExactInt::from_i64(0);
    let one = ExactInt::from_i64(1);
    let two = ExactInt::from_i64(2);
    match n {
        1 => *e_lo == zero,
        2 => {
            if r_red == 0 {
                // E = 2 * e^2
                let half_lo = match e_lo.div_trunc(&two) {
                    Ok(v) => v,
                    Err(_) => return false,
                };
                let e = isqrt_ceil(&half_lo);
                let cand = &two * &(&e * &e);
                cand <= *e_hi
            } else {
                // 2E + 1 = m^2 (odd m)
                let target = &(&two * e_lo) + &one;
                let mut m = isqrt_ceil(&target);
                if m.is_even() {
                    m = &m + &one;
                }
                let cand = match (&(&m * &m) - &one).div_trunc(&two) {
                    Ok(v) => v,
                    Err(_) => return false,
                };
                cand <= *e_hi
            }
        }
        3 => {
            let h_lo = match e_lo.div_trunc(&two) {
                Ok(v) => v,
                Err(_) => return false,
            };
            let h_hi = match e_hi.div_trunc(&two) {
                Ok(v) => v,
                Err(_) => return false,
            };
            if r_red == 0 {
                // Any perfect square x^2 is Loeschian (y = 0)
                let root = isqrt_ceil(&h_lo);
                if (&root * &root) <= h_hi {
                    return true;
                }
                // Narrow window strictly between consecutive squares: scan exact Loeschian
                let mut cur = h_lo;
                let mut scanned = 0u64;
                while cur <= h_hi && scanned < 20_000 {
                    if let Some(u) = cur.to_i128().and_then(|v| u128::try_from(v).ok())
                        && is_loeschian_u128(u)
                    {
                        return true;
                    }
                    cur = &cur + &one;
                    scanned += 1;
                }
                // If window still unexhausted past 20k with BigInt, conservatively accept
                cur <= h_hi
            } else {
                // m = 3*h + 1 must be Loeschian; any square of (3t +/- 1) is == 1 mod 3 and Loeschian
                let three = ExactInt::from_i64(3);
                let m_lo = &(&three * &h_lo) + &one;
                let m_hi = &(&three * &h_hi) + &one;
                let mut root = isqrt_ceil(&m_lo);
                // If root is multiple of 3, root + 1 is not multiple of 3
                if let Ok((_, rem)) = root.div_rem_euclid(&three)
                    && rem.is_zero()
                {
                    root = &root + &one;
                }
                if (&root * &root) <= m_hi {
                    return true;
                }
                let mut cur = h_lo;
                let mut scanned = 0u64;
                while cur <= h_hi && scanned < 20_000 {
                    let m = &(&three * &cur) + &one;
                    if let Some(u) = m.to_i128().and_then(|v| u128::try_from(v).ok())
                        && is_loeschian_u128(u)
                    {
                        return true;
                    }
                    cur = &cur + &one;
                    scanned += 1;
                }
                cur <= h_hi
            }
        }
        4 => {
            if r_red == 1 {
                true
            } else if r_red == 2 {
                // E != 6 mod 8
                if &(e_lo + &two) <= e_hi {
                    true
                } else {
                    let eight = ExactInt::from_i64(8);
                    let six = ExactInt::from_i64(6);
                    match e_lo.div_rem_euclid(&eight) {
                        Ok((_, rem)) => rem != six,
                        Err(_) => true,
                    }
                }
            } else {
                // r_red == 0: E is sum of three squares
                if &(e_lo + &two) <= e_hi {
                    true
                } else {
                    is_sum_of_three_squares(e_lo)
                }
            }
        }
        _ => true,
    }
}

/// Checks if a single reduced residue `r_red in [0, n/2]` satisfies GRIMMER for `term_lo..=term_hi`.
fn grimmer_residue_feasible(
    n: u64,
    r_red: u64,
    term_lo: &ExactRational,
    incl_lo: bool,
    term_hi: &ExactRational,
    incl_hi: bool,
) -> Result<bool, ExactIntError> {
    let n_ei = ExactInt::from_u64(n);
    let r_ei = ExactInt::from_u64(r_red);
    let min_ss = ExactRational::new(&r_ei * &(&n_ei - &r_ei), n_ei)?;
    let e_lo_rat = term_lo.sub(&min_ss);
    let e_hi_rat = term_hi.sub(&min_ss);
    let (mut e_lo, mut e_hi) =
        integer_bounds_in_rational_interval(&e_lo_rat, incl_lo, &e_hi_rat, incl_hi)?;
    let zero = ExactInt::from_i64(0);
    let one = ExactInt::from_i64(1);
    if e_lo < zero {
        e_lo = zero;
    }
    if !e_lo.is_even() {
        e_lo = &e_lo + &one;
    }
    if !e_hi.is_even() {
        e_hi = &e_hi - &one;
    }
    if e_lo > e_hi {
        return Ok(false);
    }
    Ok(excess_attainable_unbounded(n, r_red, &e_lo, &e_hi))
}

/// Largest `r' in [0, floor(n/2)]` with `r' * (n - r') <= max_prod` via exact binary search.
fn max_reachable_r_red(n: u64, max_prod: &ExactInt) -> u64 {
    if max_prod.is_negative() {
        return 0;
    }
    let half = n / 2;
    let n_ei = ExactInt::from_u64(n);
    let half_ei = ExactInt::from_u64(half);
    if &(&half_ei * &(&n_ei - &half_ei)) <= max_prod {
        return half;
    }
    let mut lo = 0u64;
    let mut hi = half;
    while lo < hi {
        let mid = lo + (hi - lo).div_ceil(2);
        let m_ei = ExactInt::from_u64(mid);
        if &(&m_ei * &(&n_ei - &m_ei)) <= max_prod {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    lo
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum SearchOutcome {
    Feasible,
    Infeasible,
    BudgetExhausted,
}

#[allow(clippy::too_many_arguments)]
fn check_grimmer_single_ddof(
    sums: &FeasibleSumRange,
    disp: &ReportedNumber,
    n: u64,
    items: u64,
    disp_kind: DispersionKind,
    ddof: DdofMode,
    mode: ExactRoundingMode,
    jitter: JitterPolicy,
) -> Result<SearchOutcome, ExactIntError> {
    let Some((term_lo, incl_lo, term_hi, incl_hi)) =
        dispersion_term_interval(disp, n, items, disp_kind, ddof, mode, jitter)?
    else {
        return Ok(SearchOutcome::Infeasible);
    };

    let n_ei = ExactInt::from_u64(n);
    let max_prod_rat = term_hi.mul(&ExactRational::from_exact_int(n_ei.clone()));
    let max_prod = floor_rational(&max_prod_rat)?;
    if max_prod.is_negative() {
        return Ok(SearchOutcome::Infeasible);
    }
    let r_max = max_reachable_r_red(n, &max_prod);
    let mut r_steps = 0u64;

    // Check if the sum range covers a full residue system mod N
    let span = &sums.s_max - &sums.s_min;
    if span >= ExactInt::from_u64(n - 1) {
        // Every residue 0..=r_max is represented in [s_min, s_max]
        for r_red in 0..=r_max {
            r_steps += 1;
            if r_steps > DEFAULT_MAX_GRIMMER_R_STEPS {
                return Ok(SearchOutcome::BudgetExhausted);
            }
            if grimmer_residue_feasible(n, r_red, &term_lo, incl_lo, &term_hi, incl_hi)? {
                return Ok(SearchOutcome::Feasible);
            }
        }
        return Ok(SearchOutcome::Infeasible);
    }

    // Otherwise [s_min, s_max] spans strictly less than N consecutive integers:
    // project to 1 or 2 contiguous residue arcs in [0, n - 1] and intersect with reachable arcs
    // [0, r_max] U [n - r_max, n - 1].
    let (_, r_start_ei) = sums.s_min.div_rem_euclid(&n_ei)?;
    let (_, r_end_ei) = sums.s_max.div_rem_euclid(&n_ei)?;
    let r_start = r_start_ei.to_i128().unwrap_or(0) as u64;
    let r_end = r_end_ei.to_i128().unwrap_or(0) as u64;

    let arcs: [(u64, u64); 2] = if r_start <= r_end {
        [(r_start, r_end), (1, 0)]
    } else {
        [(r_start, n - 1), (0, r_end)]
    };

    let hi_arc_lo = n.saturating_sub(r_max);
    for (a_lo, a_hi) in arcs {
        if a_lo > a_hi {
            continue;
        }
        // Intersect with [0, r_max]
        let lo1 = a_lo;
        let hi1 = a_hi.min(r_max);
        if lo1 <= hi1 {
            for r in lo1..=hi1 {
                r_steps += 1;
                if r_steps > DEFAULT_MAX_GRIMMER_R_STEPS {
                    return Ok(SearchOutcome::BudgetExhausted);
                }
                if grimmer_residue_feasible(n, r, &term_lo, incl_lo, &term_hi, incl_hi)? {
                    return Ok(SearchOutcome::Feasible);
                }
            }
        }
        // Intersect with [max(r_max + 1, n - r_max), n - 1]
        let lo2 = a_lo.max(hi_arc_lo).max(r_max.saturating_add(1));
        let hi2 = a_hi.min(n - 1);
        if lo2 <= hi2 {
            for r in lo2..=hi2 {
                r_steps += 1;
                if r_steps > DEFAULT_MAX_GRIMMER_R_STEPS {
                    return Ok(SearchOutcome::BudgetExhausted);
                }
                let r_red = n - r;
                if grimmer_residue_feasible(n, r_red, &term_lo, incl_lo, &term_hi, incl_hi)? {
                    return Ok(SearchOutcome::Feasible);
                }
            }
        }
    }
    Ok(SearchOutcome::Infeasible)
}

/// Exact `GRIMMER` (Granularity-Related Inconsistency of Means Mapped to Error Repeats)
/// supporting `SD`, `SE`, and `Variance` with `ddof = Sample | Population | Either`,
/// parity invariant, `SS_min`, small-`N` number theory, and automatic `BigInt` promotion.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn check_grimmer(
    mean: &ReportedNumber,
    disp: &ReportedNumber,
    n: Option<u64>,
    items: Option<u64>,
    granularity: GranularityKind,
    disp_kind: DispersionKind,
    estimator_flags: u32,
    cfg: GranularityConfig,
) -> GranularityVerdict {
    let kind = GranularityCheckKind::Grimmer;
    let (n_val, k_val) = match check_common_abstentions(
        kind,
        &[mean, disp],
        n,
        items,
        granularity,
        estimator_flags,
        cfg,
    ) {
        Ok(v) => v,
        Err(verdict) => return verdict,
    };
    if disp_kind == DispersionKind::Unknown {
        return GranularityVerdict::undecidable(
            kind,
            UndecidableReason::MissingGranularity,
            UndecidableReason::MissingGranularity as u16,
            None,
        );
    }

    let sums = match grim_feasible_sums(mean, n_val, k_val, cfg.rounding, cfg.jitter) {
        Ok(s) => s,
        Err(e) => return GranularityVerdict::from_exact_err(kind, e),
    };
    if sums.is_empty() {
        return GranularityVerdict::impossible(kind, 1, Some(sums));
    }

    let ddofs: &[DdofMode] = match cfg.ddof {
        DdofMode::Sample => &[DdofMode::Sample],
        DdofMode::Population => &[DdofMode::Population],
        DdofMode::Either => &[DdofMode::Sample, DdofMode::Population],
    };

    let mut any_budget_exhausted = false;
    for &ddof in ddofs {
        match check_grimmer_single_ddof(
            &sums,
            disp,
            n_val,
            k_val,
            disp_kind,
            ddof,
            cfg.rounding,
            cfg.jitter,
        ) {
            Ok(SearchOutcome::Feasible) => return GranularityVerdict::consistent(kind, Some(sums)),
            Ok(SearchOutcome::Infeasible) => {}
            Ok(SearchOutcome::BudgetExhausted) => {
                any_budget_exhausted = true;
            }
            Err(e) => return GranularityVerdict::from_exact_err(kind, e),
        }
    }
    if any_budget_exhausted {
        GranularityVerdict::undecidable(
            kind,
            UndecidableReason::InsufficientLengthOrPrecision,
            DETAIL_SEARCH_BUDGET_EXHAUSTED,
            Some(sums),
        )
    } else {
        GranularityVerdict::impossible(kind, 2, Some(sums))
    }
}

// ============================================================================
// 3. Exact DEBIT (Binary {0, 1} Data Consistency)
// ============================================================================

#[allow(clippy::too_many_arguments)]
fn check_debit_single_ddof(
    j_lo: u64,
    j_hi: u64,
    disp: &ReportedNumber,
    n: u64,
    disp_kind: DispersionKind,
    ddof: DdofMode,
    mode: ExactRoundingMode,
    jitter: JitterPolicy,
) -> Result<bool, ExactIntError> {
    // Spread t = j * (N - j) = N * SS_y = N * D * v
    let Some((term_lo, incl_lo, term_hi, incl_hi)) =
        dispersion_term_interval(disp, n, 1, disp_kind, ddof, mode, jitter)?
    else {
        return Ok(false);
    };
    let n_rat = ExactRational::from_exact_int(ExactInt::from_u64(n));
    let t_lo_rat = term_lo.mul(&n_rat);
    let t_hi_rat = term_hi.mul(&n_rat);
    let (t_lo, t_hi) = integer_bounds_in_rational_interval(&t_lo_rat, incl_lo, &t_hi_rat, incl_hi)?;
    if t_lo > t_hi {
        return Ok(false);
    }

    let n_ei = ExactInt::from_u64(n);
    let spread = |j: u64| -> ExactInt {
        let j_ei = ExactInt::from_u64(j);
        &j_ei * &(&n_ei - &j_ei)
    };
    if spread(j_hi) < t_lo || spread(j_lo) > t_hi {
        return Ok(false);
    }
    // Binary search for smallest j in [j_lo, j_hi] with spread(j) >= t_lo
    let mut lo = j_lo;
    let mut hi = j_hi;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if spread(mid) >= t_lo {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    Ok(spread(lo) <= t_hi)
}

/// Exact `DEBIT` binary `{0, 1}` mean–dispersion consistency check in $O(\log N)$ `ExactInt` time.
#[must_use]
pub fn check_debit(
    mean: &ReportedNumber,
    disp: &ReportedNumber,
    n: Option<u64>,
    disp_kind: DispersionKind,
    estimator_flags: u32,
    cfg: GranularityConfig,
) -> GranularityVerdict {
    let kind = GranularityCheckKind::Debit;
    let (n_val, _k) = match check_common_abstentions(
        kind,
        &[mean, disp],
        n,
        Some(1),
        GranularityKind::Binary,
        estimator_flags,
        cfg,
    ) {
        Ok(v) => v,
        Err(verdict) => return verdict,
    };
    if disp_kind == DispersionKind::Unknown {
        return GranularityVerdict::undecidable(
            kind,
            UndecidableReason::MissingGranularity,
            UndecidableReason::MissingGranularity as u16,
            None,
        );
    }

    let sums = match grim_feasible_sums(mean, n_val, 1, cfg.rounding, cfg.jitter) {
        Ok(s) => s,
        Err(e) => return GranularityVerdict::from_exact_err(kind, e),
    };
    let zero = ExactInt::from_i64(0);
    let n_ei = ExactInt::from_u64(n_val);
    let k_min = sums.s_min.clone().max(zero);
    let k_max = sums.s_max.clone().min(n_ei);
    let clamped = FeasibleSumRange {
        s_min: k_min.clone(),
        s_max: k_max.clone(),
        n_eff: sums.n_eff.clone(),
    };
    if k_min > k_max {
        return GranularityVerdict::impossible(kind, 1, Some(clamped));
    }

    let k_lo_u = k_min.to_i128().unwrap_or(0) as u64;
    let k_hi_u = k_max.to_i128().unwrap_or(n_val as i128) as u64;
    let half = n_val / 2;
    let (j_lo, j_hi) = if k_lo_u <= half && k_hi_u >= half {
        (k_lo_u.min(n_val - k_hi_u), half)
    } else if k_hi_u < half {
        (k_lo_u, k_hi_u)
    } else {
        (n_val - k_hi_u, n_val - k_lo_u)
    };

    let ddofs: &[DdofMode] = match cfg.ddof {
        DdofMode::Sample => &[DdofMode::Sample],
        DdofMode::Population => &[DdofMode::Population],
        DdofMode::Either => &[DdofMode::Sample, DdofMode::Population],
    };
    for &ddof in ddofs {
        match check_debit_single_ddof(
            j_lo,
            j_hi,
            disp,
            n_val,
            disp_kind,
            ddof,
            cfg.rounding,
            cfg.jitter,
        ) {
            Ok(true) => return GranularityVerdict::consistent(kind, Some(clamped)),
            Ok(false) => {}
            Err(e) => return GranularityVerdict::from_exact_err(kind, e),
        }
    }
    GranularityVerdict::impossible(kind, 2, Some(clamped))
}

// ============================================================================
// 4. Exact BRIM / BRIMMER / BRIMMEST (Bounded Integer Analytic Certification)
// ============================================================================

/// Minimum sum of squares `Q_min(n, s)` of `n` integers summing to `s`.
#[must_use]
pub fn q_min_int_exact(s: &ExactInt, n: u64) -> ExactInt {
    let n_ei = ExactInt::from_u64(n);
    let Ok((q, r)) = s.div_rem_euclid(&n_ei) else {
        return ExactInt::from_i64(0);
    };
    let two = ExactInt::from_i64(2);
    let one = ExactInt::from_i64(1);
    &(&n_ei * &(&q * &q)) + &(&r * &(&(&two * &q) + &one))
}

/// Structure-S maximum sum of squares `Q_max(n, s, cap)` of `n` integers in `[0, cap]` summing to `s`.
/// Returns `None` iff `s < 0` or `s > n * cap`.
#[must_use]
pub fn q_max_cnt_exact(s: &ExactInt, cap: &ExactInt, n: u64) -> Option<ExactInt> {
    if s.is_negative() || cap.is_negative() {
        return None;
    }
    if cap.is_zero() {
        return if s.is_zero() {
            Some(ExactInt::from_i64(0))
        } else {
            None
        };
    }
    let (a, b) = s.div_rem_euclid(cap).ok()?;
    let n_ei = ExactInt::from_u64(n);
    if a > n_ei || (a == n_ei && !b.is_zero()) {
        return None;
    }
    Some(&(&a * &(cap * cap)) + &(&b * &b))
}

/// Fast `u128` version of `q_min_int` for non-negative `s` and `n > 0`.
#[inline]
fn q_min_u128(s: u128, n: u64) -> u128 {
    let n128 = u128::from(n);
    let q = s / n128;
    let r = s % n128;
    n128 * q * q + r * (2 * q + 1)
}

/// Fast `u128` version of `q_max_cnt` returning `None` if infeasible or overflow.
#[inline]
fn q_max_cnt_u128(s: u128, cap: u128, n: u64) -> Option<u128> {
    if cap == 0 {
        return if s == 0 { Some(0) } else { None };
    }
    let a = s / cap;
    let b = s % cap;
    let n128 = u128::from(n);
    if a > n128 || (a == n128 && b > 0) {
        return None;
    }
    let cap2 = cap.checked_mul(cap)?;
    let t1 = a.checked_mul(cap2)?;
    let t2 = b.checked_mul(b)?;
    t1.checked_add(t2)
}

/// Continuous Structure-S maximum SS on `[0, W]` at continuous mean `e = mean - scale_min in [0, W]`.
fn structure_s_max_ss_exact(e: &ExactRational, w: &ExactRational, n: u64) -> Result<ExactRational, ExactIntError> {
    let n_rat = ExactRational::from_exact_int(ExactInt::from_u64(n));
    let s_excess = e.mul(&n_rat);
    if w.is_zero() {
        return Ok(ExactRational::from_i64(0));
    }
    let ratio = s_excess.div(w)?;
    let n_u_int = floor_rational(&ratio)?.min(ExactInt::from_u64(n - 1)).max(ExactInt::from_i64(0));
    let n_l_int = &ExactInt::from_u64(n - 1) - &n_u_int;
    let n_u = ExactRational::from_exact_int(n_u_int);
    let n_l = ExactRational::from_exact_int(n_l_int);
    let rem = s_excess.sub(&n_u.mul(w)).sub(e);
    let w_minus_e = w.sub(e);
    let ss = n_l
        .mul(&e.square())
        .add(&rem.square())
        .add(&n_u.mul(&w_minus_e.square()));
    Ok(ss)
}

/// Exact continuous `BRIM`: verifies mean lies in `[scale_min, scale_max]` and reported dispersion
/// does not exceed the exact Structure-S ceiling over the mean's rounding interval.
/// Abstains with `Undecidable(NonLatticeEstimator)` when `estimator_flags != ESTIMATOR_NONE`.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn check_brim(
    mean: &ReportedNumber,
    disp: &ReportedNumber,
    n: Option<u64>,
    scale_min: i64,
    scale_max: i64,
    disp_kind: DispersionKind,
    estimator_flags: u32,
    cfg: GranularityConfig,
) -> GranularityVerdict {
    let kind = GranularityCheckKind::Brim;
    if cfg.check_dual_channel_conflict
        && ((mean.num_flags & NUM_FLAG_DUAL_CHANNEL_CONFLICT) != 0
            || (disp.num_flags & NUM_FLAG_DUAL_CHANNEL_CONFLICT) != 0)
    {
        return GranularityVerdict::undecidable(
            kind,
            UndecidableReason::DualChannelDigitConflict,
            UndecidableReason::DualChannelDigitConflict as u16,
            None,
        );
    }
    if estimator_flags != ESTIMATOR_NONE {
        return GranularityVerdict::undecidable(
            kind,
            UndecidableReason::NonLatticeEstimator,
            UndecidableReason::NonLatticeEstimator as u16,
            None,
        );
    }
    let Some(n_val) = n else {
        return GranularityVerdict::undecidable(
            kind,
            UndecidableReason::MissingGranularity,
            UndecidableReason::MissingGranularity as u16,
            None,
        );
    };
    if n_val < 2 || scale_max < scale_min {
        return GranularityVerdict::undecidable(
            kind,
            UndecidableReason::InsufficientLengthOrPrecision,
            UndecidableReason::InsufficientLengthOrPrecision as u16,
            None,
        );
    }
    if disp_kind == DispersionKind::Unknown {
        return GranularityVerdict::undecidable(
            kind,
            UndecidableReason::MissingGranularity,
            UndecidableReason::MissingGranularity as u16,
            None,
        );
    }
    let (m_iv, _) = match mean_interval_adjusted(mean, cfg.rounding, cfg.jitter) {
        Ok(v) => v,
        Err(e) => return GranularityVerdict::from_exact_err(kind, e),
    };
    let s_lo = ExactRational::from_i64(scale_min);
    let s_hi = ExactRational::from_i64(scale_max);
    // Mean must overlap [scale_min, scale_max]
    if m_iv.hi < s_lo || m_iv.lo > s_hi {
        return GranularityVerdict::impossible(kind, 1, None);
    }
    let eff_lo = if m_iv.lo > s_lo { m_iv.lo.clone() } else { s_lo.clone() };
    let eff_hi = if m_iv.hi < s_hi { m_iv.hi.clone() } else { s_hi.clone() };
    let w = s_hi.sub(&s_lo);

    // Exact maximum of Structure-S SS on [e_lo, e_hi]:
    // On each segment [k*W/n, (k+1)*W/n], SS''(e) = 2*n*(n-1) > 0 (strictly convex!),
    // so the global maximum over [e_lo, e_hi] MUST occur at an endpoint (e_lo, e_hi) OR at
    // an interior discrete knot e_k = k*W/n for k in [ceil(e_lo*n/W), floor(e_hi*n/W)].
    // Across knots, SS(e_k) = k*(n - k)/n * W^2 is concave and maximized by clamping
    // floor(n/2) and ceil(n/2) into [k_lo, k_hi].
    let e_lo = eff_lo.sub(&s_lo);
    let e_hi = eff_hi.sub(&s_lo);
    let mut candidates = vec![e_lo.clone(), e_hi.clone()];
    if w.is_positive() {
        let n_rat = ExactRational::from_exact_int(ExactInt::from_u64(n_val));
        if let (Ok(k_lo_rat), Ok(k_hi_rat)) = (e_lo.mul(&n_rat).div(&w), e_hi.mul(&n_rat).div(&w))
            && let (Ok(k_lo_int), Ok(k_hi_int)) = (ceil_rational(&k_lo_rat), floor_rational(&k_hi_rat))
            && k_lo_int <= k_hi_int
        {
            let k_lo_clamped = k_lo_int.max(ExactInt::from_i64(0));
            let k_hi_clamped = k_hi_int.min(ExactInt::from_u64(n_val));
            if k_lo_clamped <= k_hi_clamped {
                for target in [n_val / 2, n_val.div_ceil(2)] {
                    let k_star = ExactInt::from_u64(target)
                        .clamp(k_lo_clamped.clone(), k_hi_clamped.clone());
                    if let Ok(knot) = w
                        .mul(&ExactRational::from_exact_int(k_star))
                        .div(&n_rat)
                        && knot >= e_lo
                        && knot <= e_hi
                    {
                        candidates.push(knot);
                    }
                }
            }
        }
    }
    let mut max_ss = ExactRational::from_i64(0);
    for c in &candidates {
        match structure_s_max_ss_exact(c, &w, n_val) {
            Ok(ss) => {
                if ss > max_ss {
                    max_ss = ss;
                }
            }
            Err(e) => return GranularityVerdict::from_exact_err(kind, e),
        }
    }

    let ddofs: &[DdofMode] = match cfg.ddof {
        DdofMode::Sample => &[DdofMode::Sample],
        DdofMode::Population => &[DdofMode::Population],
        DdofMode::Either => &[DdofMode::Sample, DdofMode::Population],
    };
    for &ddof in ddofs {
        let Some((term_lo, incl_lo, _term_hi, _incl_hi)) = (match dispersion_term_interval(
            disp,
            n_val,
            1,
            disp_kind,
            ddof,
            cfg.rounding,
            cfg.jitter,
        ) {
            Ok(v) => v,
            Err(e) => return GranularityVerdict::from_exact_err(kind, e),
        }) else {
            return GranularityVerdict::impossible(kind, 2, None);
        };
        let exceeds = match term_lo.cmp(&max_ss) {
            Ordering::Greater => true,
            Ordering::Equal => !incl_lo,
            Ordering::Less => false,
        };
        if !exceeds {
            return GranularityVerdict::consistent(kind, None);
        }
    }
    GranularityVerdict::impossible(kind, 3, None)
}

/// Computes exact shifted feasible sum range `S_z in [0, N * W_eff]` for bounded integer data
/// on `[scale_min, scale_max]` with `items` averaged.
fn bounded_shifted_sum_range(
    mean: &ReportedNumber,
    n: u64,
    scale_min: i64,
    scale_max: i64,
    items: u64,
    mode: ExactRoundingMode,
    jitter: JitterPolicy,
) -> Result<(ExactInt, ExactInt, ExactInt), ExactIntError> {
    let raw = grim_feasible_sums(mean, n, items, mode, jitter)?;
    let n_eff = &ExactInt::from_u64(n) * &ExactInt::from_u64(items);
    let offset = &n_eff * &ExactInt::from_i64(scale_min);
    let w_eff = &ExactInt::from_u64(items) * &ExactInt::from_i128(i128::from(scale_max) - i128::from(scale_min));
    let max_sum = &ExactInt::from_u64(n) * &w_eff;
    let zero = ExactInt::from_i64(0);
    let s_lo = (&raw.s_min - &offset).max(zero);
    let s_hi = (&raw.s_max - &offset).min(max_sum);
    Ok((s_lo, s_hi, w_eff))
}

/// Exact integer `Q_z` window `[k_lo, k_hi]` for shifted sum `s_z`, clipped to `[Q_min, Q_max]`
/// and parity-aligned to `s_z mod 2`. Returns `Ok(None)` if empty.
#[allow(clippy::too_many_arguments)]
fn shifted_q_window_exact(
    s_z: &ExactInt,
    w_eff: &ExactInt,
    n: u64,
    term_lo: &ExactRational,
    incl_lo: bool,
    term_hi: &ExactRational,
    incl_hi: bool,
) -> Result<Option<(ExactInt, ExactInt, ExactInt, ExactInt)>, ExactIntError> {
    let Some(qx) = q_max_cnt_exact(s_z, w_eff, n) else {
        return Ok(None);
    };
    let qn = q_min_int_exact(s_z, n);
    let s2_over_n = ExactRational::new(s_z * s_z, ExactInt::from_u64(n))?;
    let q_lo_rat = s2_over_n.add(term_lo);
    let q_hi_rat = s2_over_n.add(term_hi);
    let (mut k_lo, mut k_hi) =
        integer_bounds_in_rational_interval(&q_lo_rat, incl_lo, &q_hi_rat, incl_hi)?;
    if k_lo < qn {
        k_lo = qn.clone();
    }
    if k_hi > qx {
        k_hi = qx.clone();
    }
    let one = ExactInt::from_i64(1);
    if !(&k_lo - s_z).is_even() {
        k_lo = &k_lo + &one;
    }
    if !(&k_hi - s_z).is_even() {
        k_hi = &k_hi - &one;
    }
    if k_lo > k_hi {
        return Ok(None);
    }
    Ok(Some((k_lo, k_hi, qn, qx)))
}

/// Exact `BRIMMER`: bounded-scale integer GRIM + GRIMMER (`[Q_min, Q_max]` + parity + small-`N`
/// attainability), without demotion gap certification.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn check_brimmer(
    mean: &ReportedNumber,
    disp: &ReportedNumber,
    n: Option<u64>,
    scale_min: i64,
    scale_max: i64,
    items: Option<u64>,
    disp_kind: DispersionKind,
    estimator_flags: u32,
    cfg: GranularityConfig,
) -> GranularityVerdict {
    let kind = GranularityCheckKind::Brimmer;
    let (n_val, k_val) = match check_common_abstentions(
        kind,
        &[mean, disp],
        n,
        items,
        GranularityKind::Integer,
        estimator_flags,
        cfg,
    ) {
        Ok(v) => v,
        Err(verdict) => return verdict,
    };
    if disp_kind == DispersionKind::Unknown {
        return GranularityVerdict::undecidable(
            kind,
            UndecidableReason::MissingGranularity,
            UndecidableReason::MissingGranularity as u16,
            None,
        );
    }
    if scale_max < scale_min {
        return GranularityVerdict::undecidable(
            kind,
            UndecidableReason::InsufficientLengthOrPrecision,
            UndecidableReason::InsufficientLengthOrPrecision as u16,
            None,
        );
    }

    let (s_lo, s_hi, w_eff) = match bounded_shifted_sum_range(
        mean,
        n_val,
        scale_min,
        scale_max,
        k_val,
        cfg.rounding,
        cfg.jitter,
    ) {
        Ok(v) => v,
        Err(e) => return GranularityVerdict::from_exact_err(kind, e),
    };
    let n_eff = &ExactInt::from_u64(n_val) * &ExactInt::from_u64(k_val);
    let offset = &n_eff * &ExactInt::from_i64(scale_min);
    let sums = FeasibleSumRange {
        s_min: &s_lo + &offset,
        s_max: &s_hi + &offset,
        n_eff,
    };
    if s_lo > s_hi {
        return GranularityVerdict::impossible(kind, 1, Some(sums));
    }

    let ddofs: &[DdofMode] = match cfg.ddof {
        DdofMode::Sample => &[DdofMode::Sample],
        DdofMode::Population => &[DdofMode::Population],
        DdofMode::Either => &[DdofMode::Sample, DdofMode::Population],
    };
    let one = ExactInt::from_i64(1);
    let mut any_budget_exhausted = false;
    for &ddof in ddofs {
        let Some((term_lo, incl_lo, term_hi, incl_hi)) = (match dispersion_term_interval(
            disp,
            n_val,
            k_val,
            disp_kind,
            ddof,
            cfg.rounding,
            cfg.jitter,
        ) {
            Ok(v) => v,
            Err(e) => return GranularityVerdict::from_exact_err(kind, e),
        }) else {
            continue;
        };
        let mut s = s_lo.clone();
        let mut s_checked = 0u64;
        while s <= s_hi {
            s_checked += 1;
            if s_checked > DEFAULT_MAX_S_CANDIDATES {
                any_budget_exhausted = true;
                break;
            }
            match shifted_q_window_exact(&s, &w_eff, n_val, &term_lo, incl_lo, &term_hi, incl_hi) {
                Ok(Some((k_lo, k_hi, qn, _qx))) => {
                    let e_lo = &k_lo - &qn;
                    let e_hi = &k_hi - &qn;
                    let n_ei = ExactInt::from_u64(n_val);
                    let r = s.div_rem_euclid(&n_ei).map(|(_, rem)| rem.to_i128().unwrap_or(0) as u64).unwrap_or(0);
                    let r_red = r.min(n_val - r);
                    if excess_attainable_unbounded(n_val, r_red, &e_lo, &e_hi) {
                        return GranularityVerdict::consistent(kind, Some(sums));
                    }
                }
                Ok(None) => {}
                Err(e) => return GranularityVerdict::from_exact_err(kind, e),
            }
            s = &s + &one;
        }
    }
    if any_budget_exhausted {
        GranularityVerdict::undecidable(
            kind,
            UndecidableReason::InsufficientLengthOrPrecision,
            DETAIL_SEARCH_BUDGET_EXHAUSTED,
            Some(sums),
        )
    } else {
        GranularityVerdict::impossible(kind, 2, Some(sums))
    }
}

/// Greedy constructive bottom-zone witness search starting from the clustered minimum
/// configuration (`r` copies of `q + 1`, `n - r` copies of `q`). Returns `true` iff a valid
/// integer multiset in `[0, w]^n` with sum `s` and sum-of-squares in `[k_lo, k_hi]` is found.
fn greedy_bottom_witness(
    w: u128,
    n: u64,
    s: u128,
    k_lo: u128,
    k_hi: u128,
    budget: u32,
) -> bool {
    if n < 2 || w == 0 || n > 10_000 {
        return false;
    }
    let n_us = n as usize;
    let q = s / u128::from(n);
    let r = (s % u128::from(n)) as usize;
    let mut vals = vec![q; n_us];
    for slot in vals.iter_mut().take(r) {
        *slot = q + 1;
    }
    let mut cur_q = q_min_u128(s, n);
    if cur_q >= k_lo && cur_q <= k_hi {
        return true;
    }
    // Keep counts by value if w is modest, or operate directly on sorted vals
    let mut pair_work = 0u64;
    const MAX_GREEDY_PAIR_WORK: u64 = 100_000;
    for _ in 0..budget {
        if cur_q >= k_lo && cur_q <= k_hi {
            return true;
        }
        if pair_work >= MAX_GREEDY_PAIR_WORK {
            break;
        }
        let mut best_move: Option<(usize, usize, u128)> = None;
        let mut best_dist = u128::MAX;
        if cur_q < k_lo {
            // Upward shift: (u, v) -> (u - 1, v + 1) with u > 0, v < w, u <= v
            // increases Q by 2 * (v - u + 1)
            'outer: for i in 0..n_us {
                let u = vals[i];
                if u == 0 {
                    continue;
                }
                if i > 0 && vals[i] == vals[i - 1] {
                    continue;
                }
                for j in (0..n_us).rev() {
                    pair_work += 1;
                    if pair_work > MAX_GREEDY_PAIR_WORK {
                        break 'outer;
                    }
                    if i == j {
                        continue;
                    }
                    let v = vals[j];
                    if v >= w || v < u {
                        continue;
                    }
                    if j + 1 < n_us && vals[j] == vals[j + 1] {
                        continue;
                    }
                    let delta = 2 * (v - u + 1);
                    let next_q = cur_q + delta;
                    if next_q >= k_lo && next_q <= k_hi {
                        return true;
                    }
                    if next_q <= k_hi {
                        let dist = k_lo.saturating_sub(next_q);
                        if dist < best_dist {
                            best_dist = dist;
                            best_move = Some((i, j, next_q));
                        }
                    }
                }
            }
            if let Some((i, j, next_q)) = best_move {
                vals[i] -= 1;
                vals[j] += 1;
                vals.sort_unstable();
                cur_q = next_q;
            } else {
                break;
            }
        } else {
            break;
        }
    }
    cur_q >= k_lo && cur_q <= k_hi
}

type DeficitMemoKey = (u128, u128, u64, u128, u128);
type DeficitBigMemoKey = (ExactInt, ExactInt, u64, ExactInt, ExactInt);

/// Exact Analytic Demotion Decomposition (`hit_deficit` in pure `u128` arithmetic):
/// decides whether ANY deficit in `[dlo, dhi]` below `q_max_cnt(s, cap, n)` is attainable
/// by `n` integers in `[0, cap]` summing to `s`, strictly budgeted by `max_steps`.
#[allow(clippy::too_many_arguments)]
fn hit_deficit_u128(
    s: u128,
    mut cap: u128,
    n: u64,
    dlo: u128,
    dhi: u128,
    memo: &mut HashMap<DeficitMemoKey, bool>,
    max_memo: usize,
    steps: &mut u64,
    max_steps: u64,
) -> SearchOutcome {
    *steps = steps.saturating_add(1);
    if *steps > max_steps {
        return SearchOutcome::BudgetExhausted;
    }
    if s == 0 {
        return if dlo == 0 {
            SearchOutcome::Feasible
        } else {
            SearchOutcome::Infeasible
        };
    }
    if cap == 0 || n == 0 {
        return SearchOutcome::Infeasible;
    }
    if cap > s {
        cap = s;
    }
    let Some(qx) = q_max_cnt_u128(s, cap, n) else {
        return SearchOutcome::Infeasible;
    };
    let qn = q_min_u128(s, n);
    if dlo > qx.saturating_sub(qn) {
        return SearchOutcome::Infeasible;
    }
    if dlo == 0 {
        return SearchOutcome::Feasible;
    }

    let key = (s, cap, n, dlo, dhi);
    if let Some(&cached) = memo.get(&key) {
        return if cached {
            SearchOutcome::Feasible
        } else {
            SearchOutcome::Infeasible
        };
    }

    let a = s / cap;
    let b = s % cap;
    for j in 0..=a {
        *steps = steps.saturating_add(1);
        if *steps > max_steps {
            return SearchOutcome::BudgetExhausted;
        }
        let ceiling_kept = a - j;
        if ceiling_kept >= u128::from(n) {
            continue;
        }
        let n_j = n - (ceiling_kept as u64);
        let s_j = j * cap + b;
        let Some(qx_sub) = q_max_cnt_u128(s_j, cap - 1, n_j) else {
            continue;
        };
        let Some(cap2) = cap.checked_mul(cap) else {
            return SearchOutcome::BudgetExhausted;
        };
        let Some(top_part) = j.checked_mul(cap2).and_then(|v| v.checked_add(b * b)) else {
            return SearchOutcome::BudgetExhausted;
        };
        let d_off = top_part.saturating_sub(qx_sub);
        if d_off > dhi {
            continue;
        }
        let next_dlo = dlo.saturating_sub(d_off);
        let next_dhi = dhi - d_off;
        match hit_deficit_u128(
            s_j,
            cap - 1,
            n_j,
            next_dlo,
            next_dhi,
            memo,
            max_memo,
            steps,
            max_steps,
        ) {
            SearchOutcome::Feasible => {
                if memo.len() < max_memo {
                    memo.insert(key, true);
                }
                return SearchOutcome::Feasible;
            }
            SearchOutcome::BudgetExhausted => return SearchOutcome::BudgetExhausted,
            SearchOutcome::Infeasible => {}
        }
    }

    if memo.len() < max_memo {
        memo.insert(key, false);
    }
    SearchOutcome::Infeasible
}

/// Budgeted + memoized `ExactInt` fallback for `hit_deficit` if values ever exceed `u128`.
#[allow(clippy::too_many_arguments)]
fn hit_deficit_big(
    s: &ExactInt,
    mut cap: ExactInt,
    n: u64,
    dlo: &ExactInt,
    dhi: &ExactInt,
    memo: &mut HashMap<DeficitBigMemoKey, bool>,
    max_memo: usize,
    steps: &mut u64,
    max_steps: u64,
) -> SearchOutcome {
    *steps = steps.saturating_add(1);
    if *steps > max_steps {
        return SearchOutcome::BudgetExhausted;
    }
    let zero = ExactInt::from_i64(0);
    if s.is_zero() {
        return if *dlo <= zero && zero <= *dhi {
            SearchOutcome::Feasible
        } else {
            SearchOutcome::Infeasible
        };
    }
    if !cap.is_positive() || n == 0 || dhi.is_negative() {
        return SearchOutcome::Infeasible;
    }
    if cap > *s {
        cap = s.clone();
    }
    let Some(qx) = q_max_cnt_exact(s, &cap, n) else {
        return SearchOutcome::Infeasible;
    };
    let qn = q_min_int_exact(s, n);
    if *dlo > &qx - &qn {
        return SearchOutcome::Infeasible;
    }
    if *dlo <= zero && zero <= *dhi {
        return SearchOutcome::Feasible;
    }

    let key = (s.clone(), cap.clone(), n, dlo.clone(), dhi.clone());
    if let Some(&cached) = memo.get(&key) {
        return if cached {
            SearchOutcome::Feasible
        } else {
            SearchOutcome::Infeasible
        };
    }

    let Ok((a, b)) = s.div_rem_euclid(&cap) else {
        return SearchOutcome::Infeasible;
    };
    let one = ExactInt::from_i64(1);
    let cap_m1 = &cap - &one;
    let cap2 = &cap * &cap;
    let b2 = &b * &b;
    let mut j = zero;
    let n_ei = ExactInt::from_u64(n);
    while j <= a {
        *steps = steps.saturating_add(1);
        if *steps > max_steps {
            return SearchOutcome::BudgetExhausted;
        }
        let kept = &a - &j;
        if kept < n_ei {
            let n_j_ei = &n_ei - &kept;
            if let Some(n_j_i) = n_j_ei.to_i128()
                && let Ok(n_j) = u64::try_from(n_j_i)
            {
                let s_j = &(&j * &cap) + &b;
                if let Some(qx_sub) = q_max_cnt_exact(&s_j, &cap_m1, n_j) {
                    let d_off = &(&(&j * &cap2) + &b2) - &qx_sub;
                    if d_off <= *dhi {
                        let next_dlo = dlo - &d_off;
                        let next_dhi = dhi - &d_off;
                        match hit_deficit_big(
                            &s_j,
                            cap_m1.clone(),
                            n_j,
                            &next_dlo,
                            &next_dhi,
                            memo,
                            max_memo,
                            steps,
                            max_steps,
                        ) {
                            SearchOutcome::Feasible => {
                                if memo.len() < max_memo {
                                    memo.insert(key, true);
                                }
                                return SearchOutcome::Feasible;
                            }
                            SearchOutcome::BudgetExhausted => {
                                return SearchOutcome::BudgetExhausted;
                            }
                            SearchOutcome::Infeasible => {}
                        }
                    }
                }
            }
        }
        j = &j + &one;
    }
    if memo.len() < max_memo {
        memo.insert(key, false);
    }
    SearchOutcome::Infeasible
}

/// Decides exact attainability of ANY integer `Q in [k_lo, k_hi]` (already clipped & parity-aligned)
/// by `n` integers in `[0, w]` summing to `s`, returning `BudgetExhausted` if step cap is reached.
#[allow(clippy::too_many_arguments)]
fn analytic_window_attainable(
    w: &ExactInt,
    n: u64,
    s: &ExactInt,
    k_lo: &ExactInt,
    k_hi: &ExactInt,
    cfg: BrimmestConfig,
    memo: &mut HashMap<DeficitMemoKey, bool>,
    big_memo: &mut HashMap<DeficitBigMemoKey, bool>,
    steps: &mut u64,
) -> SearchOutcome {
    let n_ei = ExactInt::from_u64(n);
    let nw = &n_ei * w;
    let two = ExactInt::from_i64(2);
    // Reflect to lower half `2 * s <= n * w`
    let (s_use, k_lo_use, k_hi_use) = if (&two * s) > nw {
        let shift = &(&n_ei * &(w * w)) - &(&(&two * w) * s);
        (&nw - s, k_lo + &shift, k_hi + &shift)
    } else {
        (s.clone(), k_lo.clone(), k_hi.clone())
    };

    let Some(qx) = q_max_cnt_exact(&s_use, w, n) else {
        return SearchOutcome::Infeasible;
    };
    let qn = q_min_int_exact(&s_use, n);
    let mut lo = k_lo_use.max(qn.clone());
    let mut hi = k_hi_use.min(qx.clone());
    let one = ExactInt::from_i64(1);
    if !(&lo - &s_use).is_even() {
        lo = &lo + &one;
    }
    if !(&hi - &s_use).is_even() {
        hi = &hi - &one;
    }
    if lo > hi {
        return SearchOutcome::Infeasible;
    }
    if hi == qx || lo == qn {
        return SearchOutcome::Feasible;
    }

    // Fast path in u128 when everything fits (handles virtually all bounded integer scales)
    if let (Some(w_u), Some(s_u), Some(lo_u), Some(hi_u), Some(qx_u), Some(qn_u)) = (
        w.to_i128().and_then(|v| u128::try_from(v).ok()),
        s_use.to_i128().and_then(|v| u128::try_from(v).ok()),
        lo.to_i128().and_then(|v| u128::try_from(v).ok()),
        hi.to_i128().and_then(|v| u128::try_from(v).ok()),
        qx.to_i128().and_then(|v| u128::try_from(v).ok()),
        qn.to_i128().and_then(|v| u128::try_from(v).ok()),
    ) {
        if lo_u.saturating_sub(qn_u) < qx_u.saturating_sub(hi_u)
            && greedy_bottom_witness(w_u, n, s_u, lo_u, hi_u, cfg.greedy_witness_budget)
        {
            return SearchOutcome::Feasible;
        }
        return hit_deficit_u128(
            s_u,
            w_u,
            n,
            qx_u - hi_u,
            qx_u - lo_u,
            memo,
            cfg.max_memo_entries,
            steps,
            cfg.max_deficit_steps,
        );
    }

    hit_deficit_big(
        &s_use,
        w.clone(),
        n,
        &(&qx - &hi),
        &(&qx - &lo),
        big_memo,
        cfg.max_memo_entries,
        steps,
        cfg.max_deficit_steps,
    )
}

/// Exact `BRIMMEST`: bounded-integer analytic certification via Demotion Decomposition.
/// Catches bounded-integer top-zone phantoms (e.g., `1..=7, N = 25, M = 4.00, SD = 2.94`)
/// with zero false positives and zero search-budget abstentions.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn check_brimmest(
    mean: &ReportedNumber,
    disp: &ReportedNumber,
    n: Option<u64>,
    scale_min: i64,
    scale_max: i64,
    items: Option<u64>,
    disp_kind: DispersionKind,
    estimator_flags: u32,
    cfg: BrimmestConfig,
) -> GranularityVerdict {
    let kind = GranularityCheckKind::Brimmest;
    let (n_val, k_val) = match check_common_abstentions(
        kind,
        &[mean, disp],
        n,
        items,
        GranularityKind::Integer,
        estimator_flags,
        cfg.granularity,
    ) {
        Ok(v) => v,
        Err(verdict) => return verdict,
    };
    if disp_kind == DispersionKind::Unknown {
        return GranularityVerdict::undecidable(
            kind,
            UndecidableReason::MissingGranularity,
            UndecidableReason::MissingGranularity as u16,
            None,
        );
    }
    if scale_max < scale_min {
        return GranularityVerdict::undecidable(
            kind,
            UndecidableReason::InsufficientLengthOrPrecision,
            UndecidableReason::InsufficientLengthOrPrecision as u16,
            None,
        );
    }

    let (s_lo, s_hi, w_eff) = match bounded_shifted_sum_range(
        mean,
        n_val,
        scale_min,
        scale_max,
        k_val,
        cfg.granularity.rounding,
        cfg.granularity.jitter,
    ) {
        Ok(v) => v,
        Err(e) => return GranularityVerdict::from_exact_err(kind, e),
    };
    let n_eff = &ExactInt::from_u64(n_val) * &ExactInt::from_u64(k_val);
    let offset = &n_eff * &ExactInt::from_i64(scale_min);
    let sums = FeasibleSumRange {
        s_min: &s_lo + &offset,
        s_max: &s_hi + &offset,
        n_eff,
    };
    if s_lo > s_hi {
        return GranularityVerdict::impossible(kind, 1, Some(sums));
    }

    let ddofs: &[DdofMode] = match cfg.granularity.ddof {
        DdofMode::Sample => &[DdofMode::Sample],
        DdofMode::Population => &[DdofMode::Population],
        DdofMode::Either => &[DdofMode::Sample, DdofMode::Population],
    };
    let one = ExactInt::from_i64(1);
    let mut memo: HashMap<DeficitMemoKey, bool> = HashMap::new();
    let mut big_memo: HashMap<DeficitBigMemoKey, bool> = HashMap::new();
    let mut any_budget_exhausted = false;
    for &ddof in ddofs {
        let Some((term_lo, incl_lo, term_hi, incl_hi)) = (match dispersion_term_interval(
            disp,
            n_val,
            k_val,
            disp_kind,
            ddof,
            cfg.granularity.rounding,
            cfg.granularity.jitter,
        ) {
            Ok(v) => v,
            Err(e) => return GranularityVerdict::from_exact_err(kind, e),
        }) else {
            continue;
        };
        let mut s = s_lo.clone();
        let mut s_checked = 0u64;
        let mut deficit_steps = 0u64;
        while s <= s_hi {
            s_checked += 1;
            if s_checked > cfg.max_s_candidates {
                any_budget_exhausted = true;
                break;
            }
            match shifted_q_window_exact(&s, &w_eff, n_val, &term_lo, incl_lo, &term_hi, incl_hi) {
                Ok(Some((k_lo, k_hi, _qn, _qx))) => {
                    match analytic_window_attainable(
                        &w_eff,
                        n_val,
                        &s,
                        &k_lo,
                        &k_hi,
                        cfg,
                        &mut memo,
                        &mut big_memo,
                        &mut deficit_steps,
                    ) {
                        SearchOutcome::Feasible => {
                            return GranularityVerdict::consistent(kind, Some(sums));
                        }
                        SearchOutcome::BudgetExhausted => {
                            any_budget_exhausted = true;
                            break;
                        }
                        SearchOutcome::Infeasible => {}
                    }
                }
                Ok(None) => {}
                Err(e) => return GranularityVerdict::from_exact_err(kind, e),
            }
            s = &s + &one;
        }
    }
    if any_budget_exhausted {
        GranularityVerdict::undecidable(
            kind,
            UndecidableReason::InsufficientLengthOrPrecision,
            DETAIL_SEARCH_BUDGET_EXHAUSTED,
            Some(sums),
        )
    } else {
        GranularityVerdict::impossible(kind, 2, Some(sums))
    }
}

// ============================================================================
// 5. Cronbach's Alpha Gini-Envelope SD Floor
// ============================================================================

struct GiniEnumState<'a> {
    n: u64,
    w: usize,
    target_sum: u64,
    m_lo_num: &'a ExactInt,
    m_lo_den: &'a ExactInt,
    counts: Vec<u64>,
    visited: usize,
    max_profiles: usize,
    budget_hit: bool,
    min_n_ss: Option<u128>,
}

impl GiniEnumState<'_> {
    fn dfs(&mut self, val: usize, rem_n: u64, rem_sum: u64, cur_q: u128) {
        if self.budget_hit {
            return;
        }
        self.visited += 1;
        if self.visited > self.max_profiles {
            self.budget_hit = true;
            return;
        }
        // Prune on remaining sum bounds
        let min_rem = rem_n.saturating_mul(val as u64);
        let max_rem = rem_n.saturating_mul(self.w as u64);
        if rem_sum < min_rem || rem_sum > max_rem {
            return;
        }
        if val == self.w {
            let c = rem_n;
            if c.saturating_mul(val as u64) != rem_sum {
                return;
            }
            self.counts[val] = c;
            let total_q = cur_q.saturating_add(u128::from(c).saturating_mul(u128::from((val * val) as u64)));
            let n128 = u128::from(self.n);
            let t128 = u128::from(self.target_sum);
            let n_ss = n128.saturating_mul(total_q).saturating_sub(t128.saturating_mul(t128));
            if n_ss > 0 {
                // Compute exact Gini double-sum G2 = sum_{a < b} c_a * c_b * (b - a)
                let mut g2 = 0u128;
                for a in 0..=self.w {
                    let ca = u128::from(self.counts[a]);
                    if ca == 0 {
                        continue;
                    }
                    for b in (a + 1)..=self.w {
                        let cb = u128::from(self.counts[b]);
                        if cb > 0 {
                            g2 += ca * cb * ((b - a) as u128);
                        }
                    }
                }
                if g2 > 0 {
                    // Check m_max = n_ss / g2 >= m_lo_num / m_lo_den
                    let lhs = &ExactInt::from_u128(n_ss) * self.m_lo_den;
                    let rhs = &ExactInt::from_u128(g2) * self.m_lo_num;
                    if lhs >= rhs {
                        self.min_n_ss = Some(match self.min_n_ss {
                            Some(prev) => prev.min(n_ss),
                            None => n_ss,
                        });
                    }
                }
            }
            self.counts[val] = 0;
            return;
        }

        // Branch on count c of `val`
        let max_c = if val == 0 {
            rem_n
        } else {
            rem_n.min(rem_sum / (val as u64))
        };
        let v_sq = u128::from((val * val) as u64);
        for c in 0..=max_c {
            let next_rem_n = rem_n - c;
            let next_rem_sum = rem_sum - c * (val as u64);
            // Quick feasibility check for next values [val + 1 ..= w]
            let next_min = next_rem_n.saturating_mul((val + 1) as u64);
            let next_max = next_rem_n.saturating_mul(self.w as u64);
            if next_rem_sum < next_min || next_rem_sum > next_max {
                continue;
            }
            // Branch-and-bound on already-found min_n_ss
            let next_q = cur_q + u128::from(c) * v_sq;
            if let Some(best_n_ss) = self.min_n_ss {
                let min_tail_q = if next_rem_n == 0 {
                    0
                } else {
                    q_min_u128(u128::from(next_rem_sum), next_rem_n)
                };
                let lb_q = next_q.saturating_add(min_tail_q);
                let n128 = u128::from(self.n);
                let t128 = u128::from(self.target_sum);
                if n128.saturating_mul(lb_q) >= t128.saturating_mul(t128).saturating_add(best_n_ss) {
                    continue;
                }
            }
            self.counts[val] = c;
            self.dfs(val + 1, next_rem_n, next_rem_sum, next_q);
            if self.budget_hit {
                break;
            }
        }
        self.counts[val] = 0;
    }
}

/// Cronbach's $\alpha$ Gini-envelope SD floor check (STRAIT Theorem H5 + universal range-Gini
/// lower bound).
///
/// For a `k_items >= 2` scale on integer items `[item_min, item_max]` with reported Cronbach's
/// `alpha in (0, 1)`, proves `ExactMathImpossibility` whenever the reported SD interval lies
/// strictly below the exact minimum composite SD required to support `alpha`.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn check_alpha_gini_floor(
    mean: &ReportedNumber,
    sd: &ReportedNumber,
    alpha: &ReportedNumber,
    n: Option<u64>,
    k_items: u64,
    item_min: i64,
    item_max: i64,
    scale_mode: ScoreScaleMode,
    estimator_flags: u32,
    cfg: GranularityConfig,
    max_profiles: usize,
) -> GranularityVerdict {
    let kind = GranularityCheckKind::AlphaGiniFloor;
    let (n_val, _) = match check_common_abstentions(
        kind,
        &[mean, sd, alpha],
        n,
        Some(1),
        GranularityKind::Integer,
        estimator_flags,
        cfg,
    ) {
        Ok(v) => v,
        Err(verdict) => return verdict,
    };
    if k_items < 2 || item_max <= item_min {
        return GranularityVerdict::undecidable(
            kind,
            UndecidableReason::InsufficientLengthOrPrecision,
            UndecidableReason::InsufficientLengthOrPrecision as u16,
            None,
        );
    }

    let alpha_iv = match ExactDecimalInterval::from_reported(alpha, cfg.rounding, cfg.jitter) {
        Ok(v) => v,
        Err(e) => return GranularityVerdict::from_exact_err(kind, e),
    };
    let zero = ExactRational::from_i64(0);
    let one = ExactRational::from_i64(1);
    if alpha_iv.lo > one {
        return GranularityVerdict::impossible(kind, 1, None);
    }
    if alpha_iv.lo <= zero {
        // alpha can be <= 0, so alpha imposes no positive Gini floor
        return GranularityVerdict::consistent(kind, None);
    }

    // Conservative lower bound on design factor m = 1 / (1 - ((k - 1) / k) * alpha_lo)
    let k_ei = ExactInt::from_u64(k_items);
    let c_rat = match ExactRational::new(ExactInt::from_u64(k_items - 1), k_ei) {
        Ok(v) => v,
        Err(e) => return GranularityVerdict::from_exact_err(kind, e),
    };
    let d_hi = one.sub(&c_rat.mul(&alpha_iv.lo));
    if !d_hi.is_positive() {
        return GranularityVerdict::impossible(kind, 2, None);
    }
    let m_lo = match one.div(&d_hi) {
        Ok(v) => v,
        Err(e) => return GranularityVerdict::from_exact_err(kind, e),
    };

    // Scale reported mean and SD to sum-score units
    let items_factor = match scale_mode {
        ScoreScaleMode::SumScore => 1u64,
        ScoreScaleMode::MeanScore => k_items,
    };
    let Some(sum_lo_bound) = i128::from(item_min).checked_mul(i128::from(k_items)) else {
        return GranularityVerdict::undecidable(
            kind,
            UndecidableReason::NumericOverflow,
            UndecidableReason::NumericOverflow as u16,
            None,
        );
    };
    let Some(sum_hi_bound) = i128::from(item_max).checked_mul(i128::from(k_items)) else {
        return GranularityVerdict::undecidable(
            kind,
            UndecidableReason::NumericOverflow,
            UndecidableReason::NumericOverflow as u16,
            None,
        );
    };
    let Some(w_sum) = sum_hi_bound
        .checked_sub(sum_lo_bound)
        .and_then(|d| u64::try_from(d).ok())
    else {
        return GranularityVerdict::undecidable(
            kind,
            UndecidableReason::NumericOverflow,
            UndecidableReason::NumericOverflow as u16,
            None,
        );
    };

    let (m_iv, _) = match mean_interval_adjusted(mean, cfg.rounding, cfg.jitter) {
        Ok(v) => v,
        Err(e) => return GranularityVerdict::from_exact_err(kind, e),
    };
    let factor_rat = ExactRational::from_exact_int(ExactInt::from_u64(items_factor));
    let mean_sum_lo = m_iv.lo.mul(&factor_rat);
    let mean_sum_hi = m_iv.hi.mul(&factor_rat);
    let n_rat = ExactRational::from_exact_int(ExactInt::from_u64(n_val));
    let t_lo_rat = mean_sum_lo.sub(&ExactRational::from_i128(sum_lo_bound)).mul(&n_rat);
    let t_hi_rat = mean_sum_hi.sub(&ExactRational::from_i128(sum_lo_bound)).mul(&n_rat);
    let (t_min_raw, t_max_raw) =
        match integer_bounds_in_rational_interval(&t_lo_rat, m_iv.incl_lo, &t_hi_rat, m_iv.incl_hi)
        {
            Ok(v) => v,
            Err(e) => return GranularityVerdict::from_exact_err(kind, e),
        };
    let t_min = t_min_raw.max(ExactInt::from_i64(0));
    let t_max = t_max_raw.min(&ExactInt::from_u64(n_val) * &ExactInt::from_u64(w_sum));
    if t_min > t_max {
        return GranularityVerdict::impossible(kind, 3, None);
    }

    // Universal proven analytic range-Gini lower bound:
    // Because N*SS = sum_{i<j}(v_j - v_i)^2 <= R * sum_{i<j}|v_j - v_i| = R * G2,
    // m_max = N*SS / G2 <= R = v_max - v_min, so integer range R >= ceil(m_lo).
    // And two-pin variance lower bound implies SS >= R_min^2 / 2!
    let r_min_int = match ceil_rational(&m_lo) {
        Ok(v) => v,
        Err(e) => return GranularityVerdict::from_exact_err(kind, e),
    };
    if r_min_int > ExactInt::from_u64(w_sum) {
        // Required integer span exceeds total possible composite scale width!
        return GranularityVerdict::impossible(kind, 4, None);
    }
    let analytic_min_ss = match ExactRational::new(&r_min_int * &r_min_int, ExactInt::from_i64(2)) {
        Ok(v) => v,
        Err(e) => return GranularityVerdict::from_exact_err(kind, e),
    };

    // Exact constrained Gini-envelope floor across all feasible integer sums T in [t_min, t_max]
    let mut exact_min_ss_opt: Option<ExactRational> = None;
    let mut exact_complete = true;
    if w_sum <= 64
        && n_val <= MAX_GINI_ENUM_N
        && max_profiles > 0
        && let (Some(tl), Some(th)) = (
            t_min.to_i128().and_then(|v| u64::try_from(v).ok()),
            t_max.to_i128().and_then(|v| u64::try_from(v).ok()),
        )
        && th.saturating_sub(tl) <= 256
    {
        let mut remaining_budget = max_profiles;
        let mut best_n_ss: Option<u128> = None;
        for t in tl..=th {
            let mut st = GiniEnumState {
                n: n_val,
                w: w_sum as usize,
                target_sum: t,
                m_lo_num: m_lo.num(),
                m_lo_den: m_lo.den(),
                counts: vec![0u64; (w_sum as usize) + 1],
                visited: 0,
                max_profiles: remaining_budget,
                budget_hit: false,
                min_n_ss: None,
            };
            st.dfs(0, n_val, t, 0);
            remaining_budget = remaining_budget.saturating_sub(st.visited);
            if st.budget_hit {
                exact_complete = false;
                break;
            }
            if let Some(n_ss) = st.min_n_ss {
                best_n_ss = Some(match best_n_ss {
                    Some(prev) => prev.min(n_ss),
                    None => n_ss,
                });
            }
        }
        if exact_complete {
            match best_n_ss {
                None => {
                    // Exhaustive enumeration proved ZERO integer profiles support alpha!
                    return GranularityVerdict::impossible(kind, 5, None);
                }
                Some(n_ss) => {
                    if let Ok(ss_rat) =
                        ExactRational::new(ExactInt::from_u128(n_ss), ExactInt::from_u64(n_val))
                    {
                        exact_min_ss_opt = Some(ss_rat);
                    }
                }
            }
        }
    }

    let floor_ss = match exact_min_ss_opt {
        Some(ref exact_ss) if exact_ss > &analytic_min_ss => exact_ss.clone(),
        _ => analytic_min_ss,
    };

    // Check whether reported SD (converted to sum-score SS = D * items_factor^2 * sd^2) can reach floor_ss
    let ddofs: &[DdofMode] = match cfg.ddof {
        DdofMode::Sample => &[DdofMode::Sample],
        DdofMode::Population => &[DdofMode::Population],
        DdofMode::Either => &[DdofMode::Sample, DdofMode::Population],
    };
    for &ddof in ddofs {
        let Some((_term_lo, _incl_lo, term_hi, incl_hi)) = (match dispersion_term_interval(
            sd,
            n_val,
            items_factor,
            DispersionKind::Sd,
            ddof,
            cfg.rounding,
            cfg.jitter,
        ) {
            Ok(v) => v,
            Err(e) => return GranularityVerdict::from_exact_err(kind, e),
        }) else {
            return GranularityVerdict::impossible(kind, 6, None);
        };
        let below_floor = match term_hi.cmp(&floor_ss) {
            Ordering::Less => true,
            Ordering::Equal => !incl_hi,
            Ordering::Greater => false,
        };
        if !below_floor {
            return GranularityVerdict::consistent(kind, None);
        }
    }
    GranularityVerdict::impossible(kind, 7, None)
}

// ============================================================================
// 6. Budgeted CLOSURE (Exhaustive Branch-and-Bound Multiset Reconstruction)
// ============================================================================

struct ClosureSearch {
    w: u64,
    scale_offset: i64,
    k_lo: u128,
    k_hi: u128,
    max_nodes: u64,
    max_solutions: usize,
    nodes_visited: u64,
    budget_hit: bool,
    counts: Vec<u64>,
    witnesses: Vec<Vec<i64>>,
}

impl ClosureSearch {
    fn dfs(&mut self, val: u64, rem_n: u64, rem_s: u128, cur_q: u128) {
        if self.budget_hit || self.witnesses.len() >= self.max_solutions {
            return;
        }
        self.nodes_visited += 1;
        if self.nodes_visited > self.max_nodes {
            self.budget_hit = true;
            return;
        }
        if rem_n == 0 {
            if rem_s == 0 && cur_q >= self.k_lo && cur_q <= self.k_hi {
                let mut vec = Vec::new();
                for (v, &c) in self.counts.iter().enumerate() {
                    let raw = self.scale_offset + (v as i64);
                    for _ in 0..c {
                        vec.push(raw);
                    }
                }
                self.witnesses.push(vec);
            }
            return;
        }

        // Exact sum bounds for rem_n values in [val, w]
        let val128 = u128::from(val);
        let w128 = u128::from(self.w);
        let min_s = u128::from(rem_n) * val128;
        let max_s = u128::from(rem_n) * w128;
        if rem_s < min_s || rem_s > max_s {
            return;
        }

        // Exact Q bounds for rem_n values in [val, w] summing to rem_s
        let rem_q_min = q_min_u128(rem_s, rem_n);
        let shifted_s = rem_s - min_s;
        let Some(sub_q_max) = q_max_cnt_u128(shifted_s, w128 - val128, rem_n) else {
            return;
        };
        let rem_q_max = u128::from(rem_n) * val128 * val128 + 2 * val128 * shifted_s + sub_q_max;
        if cur_q + rem_q_min > self.k_hi || cur_q + rem_q_max < self.k_lo {
            return;
        }

        if val == self.w {
            if rem_s == max_s {
                let total_q = cur_q + u128::from(rem_n) * w128 * w128;
                if total_q >= self.k_lo && total_q <= self.k_hi {
                    self.counts[val as usize] = rem_n;
                    let mut vec = Vec::new();
                    for (v, &c) in self.counts.iter().enumerate() {
                        let raw = self.scale_offset + (v as i64);
                        for _ in 0..c {
                            vec.push(raw);
                        }
                    }
                    self.witnesses.push(vec);
                    self.counts[val as usize] = 0;
                }
            }
            return;
        }

        // Tight bounds on count c of `val`:
        // Remaining (rem_n - c) elements are in [val + 1, w]:
        //   (rem_n - c) * (val + 1) <= rem_s - c * val <= (rem_n - c) * w
        // Lower bound on c: rem_s - c*val <= (rem_n - c)*w => c*(w - val) >= rem_n*w - rem_s
        // Upper bound on c: rem_s - c*val >= (rem_n - c)*(val + 1) => c <= rem_n*(val + 1) - rem_s?
        // Wait: (rem_n - c)*(val + 1) = rem_n*(val+1) - c*val - c <= rem_s - c*val => c >= rem_n*(val+1) - rem_s!
        // Let's re-verify:
        //   rem_s - c*val >= (rem_n - c)*(val + 1) = rem_n*(val+1) - c*val - c
        //   <=> c >= rem_n*(val+1) - rem_s!
        //   AND rem_s - c*val <= (rem_n - c)*w = rem_n*w - c*w
        //   <=> c*(w - val) <= rem_n*w - rem_s => c <= (rem_n*w - rem_s) / (w - val)!
        let c_min_num = u128::from(rem_n) * (val128 + 1);
        let c_min = if c_min_num > rem_s {
            (c_min_num - rem_s) as u64
        } else {
            0
        };
        let span = w128 - val128;
        let c_max = ((max_s - rem_s) / span).min(u128::from(rem_n)) as u64;

        let val_sq = val128 * val128;
        for c in c_min..=c_max {
            self.counts[val as usize] = c;
            self.dfs(
                val + 1,
                rem_n - c,
                rem_s - u128::from(c) * val128,
                cur_q + u128::from(c) * val_sq,
            );
            if self.budget_hit || self.witnesses.len() >= self.max_solutions {
                break;
            }
        }
        self.counts[val as usize] = 0;
    }
}

/// Budgeted exhaustive `CLOSURE` branch-and-bound multiset reconstructor.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn closure_reconstruct(
    mean: &ReportedNumber,
    disp: &ReportedNumber,
    n: u64,
    scale_min: i64,
    scale_max: i64,
    items: u64,
    disp_kind: DispersionKind,
    cfg: GranularityConfig,
    closure_cfg: ClosureConfig,
) -> ClosureResult {
    if n < 2 || items == 0 || scale_max < scale_min || closure_cfg.max_solutions == 0 {
        return ClosureResult::BudgetExhausted { nodes_visited: 0 };
    }
    let Ok((s_lo, s_hi, w_eff)) = bounded_shifted_sum_range(
        mean,
        n,
        scale_min,
        scale_max,
        items,
        cfg.rounding,
        cfg.jitter,
    ) else {
        return ClosureResult::BudgetExhausted { nodes_visited: 0 };
    };
    if s_lo > s_hi {
        return ClosureResult::InfeasibleProven { nodes_visited: 0 };
    }
    let Some(w_u64) = w_eff.to_i128().and_then(|v| u64::try_from(v).ok()) else {
        return ClosureResult::BudgetExhausted { nodes_visited: 0 };
    };
    if w_u64 > 4_096 {
        return ClosureResult::BudgetExhausted { nodes_visited: 0 };
    }
    let Some(scale_offset) = i64::try_from(i128::from(scale_min) * i128::from(items)).ok() else {
        return ClosureResult::BudgetExhausted { nodes_visited: 0 };
    };

    let ddofs: &[DdofMode] = match cfg.ddof {
        DdofMode::Sample => &[DdofMode::Sample],
        DdofMode::Population => &[DdofMode::Population],
        DdofMode::Either => &[DdofMode::Sample, DdofMode::Population],
    };

    let mut total_nodes = 0u64;
    let mut all_witnesses: Vec<Vec<i64>> = Vec::new();
    let mut any_truncated = false;
    let one = ExactInt::from_i64(1);

    for &ddof in ddofs {
        let Ok(Some((term_lo, incl_lo, term_hi, incl_hi))) =
            dispersion_term_interval(disp, n, items, disp_kind, ddof, cfg.rounding, cfg.jitter)
        else {
            continue;
        };
        let mut s = s_lo.clone();
        while s <= s_hi {
            if let Ok(Some((k_lo, k_hi, _qn, _qx))) =
                shifted_q_window_exact(&s, &w_eff, n, &term_lo, incl_lo, &term_hi, incl_hi)
            {
                let (Some(s_u), Some(klo_u), Some(khi_u)) = (
                    s.to_i128().and_then(|v| u128::try_from(v).ok()),
                    k_lo.to_i128().and_then(|v| u128::try_from(v).ok()),
                    k_hi.to_i128().and_then(|v| u128::try_from(v).ok()),
                ) else {
                    any_truncated = true;
                    break;
                };
                let rem_nodes = closure_cfg.max_nodes.saturating_sub(total_nodes);
                let rem_sols = closure_cfg.max_solutions.saturating_sub(all_witnesses.len());
                if rem_nodes == 0 {
                    any_truncated = true;
                    break;
                }
                if rem_sols == 0 {
                    any_truncated = true;
                    break;
                }
                let mut search = ClosureSearch {
                    w: w_u64,
                    scale_offset,
                    k_lo: klo_u,
                    k_hi: khi_u,
                    max_nodes: rem_nodes,
                    max_solutions: rem_sols,
                    nodes_visited: 0,
                    budget_hit: false,
                    counts: vec![0u64; (w_u64 as usize) + 1],
                    witnesses: Vec::new(),
                };
                search.dfs(0, n, s_u, 0);
                total_nodes = total_nodes.saturating_add(search.nodes_visited);
                all_witnesses.extend(search.witnesses);
                if search.budget_hit || all_witnesses.len() >= closure_cfg.max_solutions {
                    any_truncated = true;
                    break;
                }
            }
            s = &s + &one;
        }
        if any_truncated {
            break;
        }
    }

    if !all_witnesses.is_empty() {
        ClosureResult::Feasible {
            witnesses: all_witnesses,
            exhausted: !any_truncated,
            nodes_visited: total_nodes,
        }
    } else if any_truncated {
        ClosureResult::BudgetExhausted {
            nodes_visited: total_nodes,
        }
    } else {
        ClosureResult::InfeasibleProven {
            nodes_visited: total_nodes,
        }
    }
}

// ============================================================================
// 7. Deterministic BLAKE3-Seeded SPRITE Witness Finder
// ============================================================================

struct DetRng {
    s0: u64,
    s1: u64,
}

impl DetRng {
    fn from_blake3(seed_bytes: &[u8]) -> Self {
        let digest = blake3::hash(seed_bytes);
        let b = digest.as_bytes();
        let s0 = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]) | 1;
        let s1 = u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]) | 1;
        Self { s0, s1 }
    }

    #[inline]
    fn next_u64(&mut self) -> u64 {
        let mut x = self.s0;
        let y = self.s1;
        self.s0 = y;
        x ^= x << 23;
        self.s1 = x ^ y ^ (x >> 17) ^ (y >> 26);
        self.s1.wrapping_add(y)
    }

    #[inline]
    fn gen_range(&mut self, bound: usize) -> usize {
        if bound <= 1 {
            0
        } else {
            (self.next_u64() as usize) % bound
        }
    }
}

/// Deterministic BLAKE3-seeded `SPRITE` hill-climbing witness finder.
/// Finds a constructive integer multiset witness quickly for larger `N`, or returns
/// `SpriteResult::BudgetExhausted` (NEVER claiming impossibility!).
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn sprite_find_witness(
    mean: &ReportedNumber,
    disp: &ReportedNumber,
    n: u64,
    scale_min: i64,
    scale_max: i64,
    items: u64,
    disp_kind: DispersionKind,
    cfg: GranularityConfig,
    sprite_cfg: SpriteConfig,
) -> SpriteResult {
    if n < 2 || items == 0 || scale_max < scale_min || n > 100_000 {
        return SpriteResult::BudgetExhausted { steps: 0 };
    }
    let Ok((s_lo, s_hi, w_eff)) = bounded_shifted_sum_range(
        mean,
        n,
        scale_min,
        scale_max,
        items,
        cfg.rounding,
        cfg.jitter,
    ) else {
        return SpriteResult::BudgetExhausted { steps: 0 };
    };
    if s_lo > s_hi {
        return SpriteResult::BudgetExhausted { steps: 0 };
    }
    let Some(w_u) = w_eff.to_i128().and_then(|v| u64::try_from(v).ok()) else {
        return SpriteResult::BudgetExhausted { steps: 0 };
    };
    let Some(scale_offset) = i64::try_from(i128::from(scale_min) * i128::from(items)).ok() else {
        return SpriteResult::BudgetExhausted { steps: 0 };
    };

    // Collect feasible (S, k_lo, k_hi) targets (bounded so huge intervals don't hang)
    let ddofs: &[DdofMode] = match cfg.ddof {
        DdofMode::Sample => &[DdofMode::Sample],
        DdofMode::Population => &[DdofMode::Population],
        DdofMode::Either => &[DdofMode::Sample, DdofMode::Population],
    };
    let mut targets: Vec<(u128, u128, u128)> = Vec::new();
    let one = ExactInt::from_i64(1);
    for &ddof in ddofs {
        let Ok(Some((term_lo, incl_lo, term_hi, incl_hi))) =
            dispersion_term_interval(disp, n, items, disp_kind, ddof, cfg.rounding, cfg.jitter)
        else {
            continue;
        };
        let mut s = s_lo.clone();
        let mut checked = 0usize;
        while s <= s_hi && checked < 256 {
            checked += 1;
            if let Ok(Some((k_lo, k_hi, _qn, _qx))) =
                shifted_q_window_exact(&s, &w_eff, n, &term_lo, incl_lo, &term_hi, incl_hi)
                && let (Some(su), Some(kl), Some(kh)) = (
                    s.to_i128().and_then(|v| u128::try_from(v).ok()),
                    k_lo.to_i128().and_then(|v| u128::try_from(v).ok()),
                    k_hi.to_i128().and_then(|v| u128::try_from(v).ok()),
                )
            {
                targets.push((su, kl, kh));
            }
            s = &s + &one;
        }
    }
    if targets.is_empty() {
        return SpriteResult::BudgetExhausted { steps: 0 };
    }

    // Build deterministic BLAKE3 seed strictly from problem parameters
    let mut seed_buf = Vec::with_capacity(64);
    seed_buf.extend_from_slice(&n.to_le_bytes());
    seed_buf.extend_from_slice(&scale_min.to_le_bytes());
    seed_buf.extend_from_slice(&scale_max.to_le_bytes());
    seed_buf.extend_from_slice(&items.to_le_bytes());
    seed_buf.extend_from_slice(&targets[0].0.to_le_bytes());
    seed_buf.extend_from_slice(&targets[0].1.to_le_bytes());
    seed_buf.extend_from_slice(&targets[0].2.to_le_bytes());
    let mut rng = DetRng::from_blake3(&seed_buf);

    let n_us = n as usize;
    let mut steps = 0u64;
    let restarts = sprite_cfg.max_restarts.max(1);

    for restart in 0..restarts {
        if steps >= sprite_cfg.max_steps {
            break;
        }
        let (target_s, k_lo, k_hi) = targets[(restart as usize) % targets.len()];
        let q_base = (target_s / u128::from(n)) as u64;
        let r_rem = (target_s % u128::from(n)) as usize;
        let mut vals = vec![q_base; n_us];
        for slot in vals.iter_mut().take(r_rem) {
            *slot = q_base + 1;
        }
        let mut cur_q: u128 = vals.iter().map(|&v| u128::from(v) * u128::from(v)).sum();

        // On restarts > 0, apply deterministic random mean-preserving mixing moves
        if restart > 0 {
            let mix_moves = (n_us * 2).min(64);
            for _ in 0..mix_moves {
                let i = rng.gen_range(n_us);
                let j = rng.gen_range(n_us);
                if i != j && vals[i] > 0 && vals[j] < w_u {
                    let old_i = u128::from(vals[i]);
                    let old_j = u128::from(vals[j]);
                    vals[i] -= 1;
                    vals[j] += 1;
                    cur_q = cur_q + (old_j + 1) * (old_j + 1) + (old_i - 1) * (old_i - 1)
                        - old_i * old_i
                        - old_j * old_j;
                }
            }
        }

        let per_restart_cap = (sprite_cfg.max_steps / u64::from(restarts)).max(16);
        let mut local_steps = 0u64;
        while steps < sprite_cfg.max_steps && local_steps < per_restart_cap {
            if cur_q >= k_lo && cur_q <= k_hi {
                vals.sort_unstable();
                let witness = vals.into_iter().map(|v| scale_offset + (v as i64)).collect();
                return SpriteResult::Found { witness, steps };
            }
            steps += 1;
            local_steps += 1;

            let i = rng.gen_range(n_us);
            let mut j = rng.gen_range(n_us);
            if i == j {
                j = (j + 1) % n_us;
            }
            // Decide transfer direction: move 1 unit from `dec` to `inc`
            let (dec, inc) = if cur_q < k_lo {
                // Need to increase Q: decrement the smaller (if > 0) and increment the larger (if < w)
                if vals[i] <= vals[j] { (i, j) } else { (j, i) }
            } else {
                // Need to decrease Q: decrement the larger and increment the smaller
                if vals[i] >= vals[j] { (i, j) } else { (j, i) }
            };

            if vals[dec] == 0 || vals[inc] >= w_u {
                continue;
            }
            let a = u128::from(vals[dec]);
            let b = u128::from(vals[inc]);
            let new_q = cur_q + (b + 1) * (b + 1) + (a - 1) * (a - 1) - a * a - b * b;

            let cur_dist = if cur_q < k_lo {
                k_lo - cur_q
            } else {
                cur_q.saturating_sub(k_hi)
            };
            let new_dist = if new_q < k_lo {
                k_lo - new_q
            } else {
                new_q.saturating_sub(k_hi)
            };

            // Accept strictly improving moves, or rare 1/16 escape moves to avoid local minima
            if new_dist < cur_dist || (rng.next_u64() & 15) == 0 {
                vals[dec] -= 1;
                vals[inc] += 1;
                cur_q = new_q;
            }
        }
    }

    SpriteResult::BudgetExhausted { steps }
}

// ============================================================================
// 8. Exact Monotonic SEM Measurement-Model Internal Consistency (CR / AVE)
// ============================================================================

fn compute_cr_ave_exact(lambdas: &[ExactRational]) -> Result<(ExactRational, ExactRational), ExactIntError> {
    let mut sum_l = ExactRational::from_i64(0);
    let mut sum_l2 = ExactRational::from_i64(0);
    for l in lambdas {
        sum_l = sum_l.add(l);
        sum_l2 = sum_l2.add(&l.square());
    }
    let k_rat = ExactRational::from_exact_int(ExactInt::from_u64(lambdas.len() as u64));
    let ave = sum_l2.div(&k_rat)?;
    let sum_l_sq = sum_l.square();
    let err_var = k_rat.sub(&sum_l2);
    let denom = sum_l_sq.add(&err_var);
    let cr = if denom.is_zero() {
        ExactRational::from_i64(0)
    } else {
        sum_l_sq.div(&denom)?
    };
    Ok((cr, ave))
}

fn rational_interval_overlaps_reported(
    comp_lo: &ExactRational,
    comp_hi: &ExactRational,
    rep: &ExactDecimalInterval,
) -> bool {
    let rep_below = match rep.hi.cmp(comp_lo) {
        Ordering::Less => true,
        Ordering::Equal => !rep.incl_hi,
        Ordering::Greater => false,
    };
    let rep_above = match rep.lo.cmp(comp_hi) {
        Ordering::Greater => true,
        Ordering::Equal => !rep.incl_lo,
        Ordering::Less => false,
    };
    !rep_below && !rep_above
}

/// Exact monotonic SEM measurement-model internal consistency verifier for
/// Composite Reliability (`CR`) and Average Variance Extracted (`AVE`) given
/// standardized factor loadings `lambda_1 ..= lambda_k` (`k >= 2`, in `[0, 1]`).
#[must_use]
pub fn check_sem_cr_ave(
    loadings: &[ReportedNumber],
    reported_cr: Option<&ReportedNumber>,
    reported_ave: Option<&ReportedNumber>,
    mode: ExactRoundingMode,
    jitter: JitterPolicy,
) -> SemCheckResult {
    let undec = |reason: UndecidableReason| SemCheckResult {
        verdict: VerdictKind::Undecidable,
        epistemic_class: EpistemicClass::AdvisoryReview,
        undecidable_reason: reason,
        cr_consistent: None,
        ave_consistent: None,
        cr_bounds: (f64::NAN, f64::NAN),
        ave_bounds: (f64::NAN, f64::NAN),
    };

    if loadings.len() < 2 || (reported_cr.is_none() && reported_ave.is_none()) {
        return undec(UndecidableReason::InsufficientLengthOrPrecision);
    }

    let zero = ExactRational::from_i64(0);
    let one = ExactRational::from_i64(1);
    let mut lo_vec = Vec::with_capacity(loadings.len());
    let mut hi_vec = Vec::with_capacity(loadings.len());

    for l in loadings {
        if (l.num_flags & NUM_FLAG_DUAL_CHANNEL_CONFLICT) != 0 {
            return undec(UndecidableReason::DualChannelDigitConflict);
        }
        let iv = match ExactDecimalInterval::from_reported(l, mode, jitter) {
            Ok(v) => v,
            Err(ExactIntError::UnknownPrecision) => {
                return undec(UndecidableReason::UnknownPrecision);
            }
            Err(ExactIntError::PrecisionOverflow) => {
                return undec(UndecidableReason::NumericOverflow);
            }
            Err(_) => return undec(UndecidableReason::InsufficientLengthOrPrecision),
        };
        // Abstain on any loading whose uncertainty interval extends below 0 (reverse-coded or
        // zero-straddling where CR/AVE monotonicity breaks down) or lies strictly above 1 (Heywood).
        if iv.lo < zero || iv.lo > one {
            return undec(UndecidableReason::InsufficientLengthOrPrecision);
        }
        lo_vec.push(iv.lo);
        hi_vec.push(if iv.hi > one { one.clone() } else { iv.hi });
    }

    let (cr_lo, ave_lo) = match compute_cr_ave_exact(&lo_vec) {
        Ok(v) => v,
        Err(_) => return undec(UndecidableReason::NumericOverflow),
    };
    let (cr_hi, ave_hi) = match compute_cr_ave_exact(&hi_vec) {
        Ok(v) => v,
        Err(_) => return undec(UndecidableReason::NumericOverflow),
    };

    let cr_consistent = match reported_cr {
        Some(cr_num) => {
            if (cr_num.num_flags & NUM_FLAG_DUAL_CHANNEL_CONFLICT) != 0 {
                return undec(UndecidableReason::DualChannelDigitConflict);
            }
            let iv = match ExactDecimalInterval::from_reported(cr_num, mode, jitter) {
                Ok(v) => v,
                Err(ExactIntError::UnknownPrecision) => {
                    return undec(UndecidableReason::UnknownPrecision);
                }
                Err(ExactIntError::PrecisionOverflow) => {
                    return undec(UndecidableReason::NumericOverflow);
                }
                Err(_) => return undec(UndecidableReason::InsufficientLengthOrPrecision),
            };
            Some(rational_interval_overlaps_reported(&cr_lo, &cr_hi, &iv))
        }
        None => None,
    };

    let ave_consistent = match reported_ave {
        Some(ave_num) => {
            if (ave_num.num_flags & NUM_FLAG_DUAL_CHANNEL_CONFLICT) != 0 {
                return undec(UndecidableReason::DualChannelDigitConflict);
            }
            let iv = match ExactDecimalInterval::from_reported(ave_num, mode, jitter) {
                Ok(v) => v,
                Err(ExactIntError::UnknownPrecision) => {
                    return undec(UndecidableReason::UnknownPrecision);
                }
                Err(ExactIntError::PrecisionOverflow) => {
                    return undec(UndecidableReason::NumericOverflow);
                }
                Err(_) => return undec(UndecidableReason::InsufficientLengthOrPrecision),
            };
            Some(rational_interval_overlaps_reported(&ave_lo, &ave_hi, &iv))
        }
        None => None,
    };

    let inconsistent = cr_consistent == Some(false) || ave_consistent == Some(false);
    SemCheckResult {
        verdict: if inconsistent {
            VerdictKind::Inconsistent
        } else {
            VerdictKind::Consistent
        },
        epistemic_class: EpistemicClass::ExactMathImpossibility,
        undecidable_reason: UndecidableReason::None,
        cr_consistent,
        ave_consistent,
        cr_bounds: (cr_lo.to_f64_floor(), cr_hi.to_f64_ceil()),
        ave_bounds: (ave_lo.to_f64_floor(), ave_hi.to_f64_ceil()),
    }
}
