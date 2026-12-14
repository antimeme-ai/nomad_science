//! Pre-gated deterministic BLAKE3-seeded Studentized weighted-$F$ Carlisle-Stouffer
//! baseline randomization test & lattice-gated terminal-digit uniformity $\chi^2$ (M4c).
//!
//! # Hard Epistemic & Structural Invariants
//! - Single-trial Carlisle-Stouffer and terminal-digit uniformity are **STRICTLY**
//!   `EpistemicClass::AdvisoryReview` (`6`) — NEVER `ExactMathImpossibility` or
//!   `DeterministicViolation`, and NEVER auto-public eligible.
//! - `ClusterRCT`, stratified/minimized, or non-randomized trial designs **MUST** abstain
//!   cleanly (`VerdictKind::Undecidable(NonLatticeEstimator)`).
//! - All Monte Carlo sampling uses a deterministic `BLAKE3`-XOF stream keyed strictly by
//!   `(doc_id, table_id, var_idx, detector_id)` — 100% bit-reproducible across runs.
//! - Terminal-digit $\chi^2$ enforces the Judge 2 lattice gate: abstains (`CoarseLatticeDigits`)
//!   on binary/integer-count inputs, small-`N` discrete lattices (`N_eff <= 50` or
//!   `N_eff < 10^(d + 1)`, e.g. `N = 5` at 1 dp or `N = 20` at 2 dp), and low-spread
//!   continuous columns (`SD < 5 * 10^-d`).

use core::f64::consts::{FRAC_1_SQRT_2, PI, SQRT_2};
use std::collections::HashSet;

use ns_core::ids::{AnchorKind, DetectorId, DocId, FindingId, RunId, ScopeKind};
use ns_core::number::{
    Comparator, NUM_FLAG_DUAL_CHANNEL_CONFLICT, NUM_FLAG_PRECISION_OVERFLOW, NUM_FLAG_SCI_NOTATION,
    NUM_FLAG_UNRELIABLE_OCR, ReportedNumber, SourceChannel, UNKNOWN_PRECISION_EXP,
};
use ns_core::slab::MethodsMetaRec;
use ns_core::verdict::{
    EpistemicClass, FindingRecord, UndecidableReason, VerdictError, VerdictKind,
};

use crate::stat::exact_int::ExactDecimalInterval;
use crate::stat::granularity::GranularityKind;
use crate::stat::special::{chi2_sf, f_sf, normal_sf_two_tailed};

// ============================================================================
// Public Constants & Detector IDs
// ============================================================================

/// Canonical detector ID for Studentized weighted-$F$ Carlisle-Stouffer baseline tests.
pub const DETECTOR_STAT_CARLISLE_STOUFFER: DetectorId = DetectorId(412);
/// Canonical detector ID for lattice-gated terminal-digit uniformity $\chi^2$.
pub const DETECTOR_STAT_TERMINAL_DIGIT_CHI2: DetectorId = DetectorId(413);

/// `MethodsMetaRec::design_flags` bitmasks (aligned bit-for-bit with `ns-ingest::methods_meta`).
pub const DESIGN_FLAG_CLUSTER_RCT: u32 = 1 << 0;
pub const DESIGN_FLAG_STRATIFIED_OR_MINIMIZED: u32 = 1 << 1;
/// Explicit gate bit for non-randomized / observational cohort tables.
pub const DESIGN_FLAG_NON_RANDOMIZED: u32 = 1 << 9;

/// Combined trial-design suppression bitmask forcing Carlisle-Stouffer abstention.
pub const DESIGN_FLAG_CARLISLE_SUPPRESS_MASK: u32 =
    DESIGN_FLAG_CLUSTER_RCT | DESIGN_FLAG_STRATIFIED_OR_MINIMIZED | DESIGN_FLAG_NON_RANDOMIZED;

/// Hard caps preventing CPU/memory DoS on hostile tables.
pub const MAX_CARLISLE_VARIABLES: usize = 256;
pub const MAX_CARLISLE_ARMS: usize = 64;
pub const MAX_CARLISLE_MC_REPLICATES: usize = 100_000;

// ============================================================================
// Deterministic BLAKE3-XOF PRNG & High-Accuracy Inverse Normal CDF
// ============================================================================

#[derive(Debug)]
struct Blake3Prng {
    reader: blake3::OutputReader,
    spare_normal: Option<f64>,
}

impl Blake3Prng {
    fn new(doc_id: DocId, table_id: u32, var_idx: u32, detector_id: DetectorId) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"nomad_science:carlisle_studentized_f:v1");
        hasher.update(&doc_id.0.to_le_bytes());
        hasher.update(&table_id.to_le_bytes());
        hasher.update(&var_idx.to_le_bytes());
        hasher.update(&detector_id.0.to_le_bytes());
        Self {
            reader: hasher.finalize_xof(),
            spare_normal: None,
        }
    }

    #[inline]
    fn next_u64(&mut self) -> u64 {
        let mut buf = [0u8; 8];
        self.reader.fill(&mut buf);
        u64::from_le_bytes(buf)
    }

    /// Returns a strictly open-interval uniform `f64` in `(0, 1)`.
    #[inline]
    fn next_open01(&mut self) -> f64 {
        let top53 = self.next_u64() >> 11;
        ((top53 as f64) + 0.5) * (1.0 / ((1u64 << 53) as f64))
    }

    /// Draws an exact standard normal `N(0, 1)` variate via Box-Muller.
    fn next_normal(&mut self) -> f64 {
        if let Some(z) = self.spare_normal.take() {
            return z;
        }
        let u1 = self.next_open01();
        let u2 = self.next_open01();
        let r = (-2.0 * u1.ln()).sqrt();
        let theta = 2.0 * PI * u2;
        self.spare_normal = Some(r * theta.sin());
        r * theta.cos()
    }

    /// Draws `Gamma(shape, scale = 1)` via Marsaglia-Tsang (2000) with Ahrens-Dieter boost
    /// for `shape < 1` (covers `chi2(1)` where `shape = 0.5`).
    fn next_gamma(&mut self, shape: f64) -> f64 {
        if shape < 1.0 {
            let g = self.next_gamma(shape + 1.0);
            let u = self.next_open01();
            return g * u.powf(1.0 / shape);
        }
        let d = shape - (1.0 / 3.0);
        let c = 1.0 / (9.0 * d).sqrt();
        for _ in 0..256 {
            let x = self.next_normal();
            let v_root = 1.0 + c * x;
            if v_root <= 0.0 {
                continue;
            }
            let v = v_root * v_root * v_root;
            let u = self.next_open01();
            let x2 = x * x;
            if u < 1.0 - 0.0331 * x2 * x2 {
                return d * v;
            }
            if u.ln() < 0.5 * x2 + d * (1.0 - v + v.ln()) {
                return d * v;
            }
        }
        // Fallback mean (statistically unreachable in 256 trials since accept rate > 0.95)
        shape
    }

    /// Draws an exact `chi2(df)` variate for integer `df >= 1`.
    #[inline]
    fn next_chi2(&mut self, df: u64) -> f64 {
        if df == 1 {
            let z = self.next_normal();
            z * z
        } else if df == 2 {
            -2.0 * self.next_open01().ln()
        } else {
            2.0 * self.next_gamma(0.5 * (df as f64))
        }
    }
}

/// High-accuracy inverse standard normal CDF `Phi^-1(p)` for `p in (0, 1)`
/// using Acklam's rational approximation + 1 Halley refinement step (`< 1e-15` rel err).
fn normal_inv_cdf(p_raw: f64) -> f64 {
    let p = p_raw.clamp(1e-300, 1.0 - 1e-16);
    const A: [f64; 6] = [
        -3.969_683_028_665_376e1,
        2.209_460_984_245_205e2,
        -2.759_285_104_469_687e2,
        1.383_577_518_672_69e2,
        -3.066_479_806_614_716e1,
        2.506_628_277_459_239e0,
    ];
    const B: [f64; 5] = [
        -5.447_609_879_822_406e1,
        1.615_858_368_580_409e2,
        -1.556_989_798_598_866e2,
        6.680_131_188_771_972e1,
        -1.328_068_155_288_572e1,
    ];
    const C: [f64; 6] = [
        -7.784_894_002_430_293e-3,
        -3.223_964_580_411_365e-1,
        -2.400_758_277_161_838e0,
        -2.549_732_539_343_734e0,
        4.374_664_141_464_968e0,
        2.938_163_982_698_783e0,
    ];
    const D: [f64; 4] = [
        7.784_695_709_041_462e-3,
        3.224_671_290_700_398e-1,
        2.445_134_137_142_996e0,
        3.754_408_661_907_416e0,
    ];
    const P_LOW: f64 = 0.02425;
    const P_HIGH: f64 = 1.0 - P_LOW;

    let mut x = if p < P_LOW {
        let q = (-2.0 * p.ln()).sqrt();
        (((((C[0] * q + C[1]) * q + C[2]) * q + C[3]) * q + C[4]) * q + C[5])
            / ((((D[0] * q + D[1]) * q + D[2]) * q + D[3]) * q + 1.0)
    } else if p <= P_HIGH {
        let q = p - 0.5;
        let r = q * q;
        (((((A[0] * r + A[1]) * r + A[2]) * r + A[3]) * r + A[4]) * r + A[5]) * q
            / (((((B[0] * r + B[1]) * r + B[2]) * r + B[3]) * r + B[4]) * r + 1.0)
    } else {
        let q = (-2.0 * (1.0 - p).ln()).sqrt();
        -(((((C[0] * q + C[1]) * q + C[2]) * q + C[3]) * q + C[4]) * q + C[5])
            / ((((D[0] * q + D[1]) * q + D[2]) * q + D[3]) * q + 1.0)
    };

    // Single Halley refinement step using libm::erfc
    let err = 0.5 * libm::erfc(-x * FRAC_1_SQRT_2) - p;
    let pdf = (-0.5 * x * x).exp() / (SQRT_2 * PI.sqrt());
    if pdf > 1e-300 {
        let u = err / pdf;
        x -= u / (1.0 + 0.5 * x * u);
    }
    x
}

#[inline]
fn round_to_step(v: f64, step: f64) -> f64 {
    if step <= 0.0 || !step.is_finite() {
        v
    } else {
        (v / step).round() * step
    }
}

// ============================================================================
// 1. Studentized Weighted-F Carlisle-Stouffer Baseline Randomization Test
// ============================================================================

/// Summary statistics for one RCT arm on a single baseline variable.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CarlisleArmSummary {
    pub n: u64,
    pub mean: ReportedNumber,
    pub sd: ReportedNumber,
}

/// One baseline table variable across `K >= 2` randomized arms.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CarlisleBaselineVar {
    pub var_idx: u32,
    pub arms: Vec<CarlisleArmSummary>,
    pub is_categorical: bool,
    pub is_bounded_discrete: bool,
    pub is_stratified_covariate: bool,
    /// Optional correlated clinical panel identifier (e.g., lipid panel, BP panel):
    /// only the first qualifying variable per non-`None` panel group is retained.
    pub panel_group: Option<u16>,
}

/// Input to the Studentized weighted-$F$ Carlisle-Stouffer baseline randomization audit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CarlisleInput {
    pub doc_id: DocId,
    pub table_id: u32,
    pub design_flags: u32,
    pub variables: Vec<CarlisleBaselineVar>,
}

impl CarlisleInput {
    /// Merges `MethodsMetaRec::design_flags` into `self.design_flags`.
    #[must_use]
    pub const fn with_methods_meta(mut self, meta: &MethodsMetaRec) -> Self {
        self.design_flags |= meta.design_flags;
        self
    }
}

/// Configuration for the Studentized weighted-$F$ Carlisle-Stouffer evaluator.
#[derive(Copy, Clone, Debug, PartialEq)]
pub struct CarlisleConfig {
    /// Deterministic Studentized Monte Carlo replicates per baseline variable (default `2_000`).
    pub mc_replicates: usize,
    /// Minimum qualifying independent baseline variables required (default `3`).
    pub min_variables: usize,
    /// Two-tailed screening threshold for `AdvisoryReview` anomaly flagging (default `1e-4`).
    pub alpha_two_tailed: f64,
}

impl Default for CarlisleConfig {
    fn default() -> Self {
        Self {
            mc_replicates: 2_000,
            min_variables: 3,
            alpha_two_tailed: 1e-4,
        }
    }
}

/// Per-variable Studentized weighted-$F$ evaluation result.
#[derive(Copy, Clone, Debug, PartialEq)]
pub struct CarlisleVarResult {
    pub var_idx: u32,
    pub f_stat: f64,
    pub df1: f64,
    pub df2: f64,
    pub p_analytic: f64,
    pub p_mc: f64,
    pub z_score: f64,
}

/// Detailed classification of a Carlisle-Stouffer baseline test.
#[repr(u16)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum CarlisleOutcome {
    Consistent = 0,
    SuspiciouslySimilar = 1,
    SuspiciouslyDissimilar = 2,
    SuppressedClusterOrStratified = 3,
    UndecidableInsufficientVariables = 4,
}

/// Full structured outcome of a Studentized weighted-$F$ Carlisle-Stouffer evaluation.
///
/// Single-trial `epistemic_class` is **ALWAYS** `EpistemicClass::AdvisoryReview`.
#[derive(Clone, Debug, PartialEq)]
pub struct CarlisleVerdict {
    pub doc_id: DocId,
    pub table_id: u32,
    pub verdict: VerdictKind,
    pub epistemic_class: EpistemicClass,
    pub undecidable_reason: UndecidableReason,
    pub outcome: CarlisleOutcome,
    pub vars_used: usize,
    pub vars_skipped: usize,
    pub stouffer_z: f64,
    pub combined_p_two_tailed: f64,
    pub combined_p_similar: f64,
    pub combined_p_dissimilar: f64,
    pub var_results: Vec<CarlisleVarResult>,
}

impl CarlisleVerdict {
    /// Emits a canonical `FindingRecord` strictly capped at `EpistemicClass::AdvisoryReview`.
    #[allow(clippy::too_many_arguments)]
    pub fn to_finding_record(
        &self,
        run_id: RunId,
        detector_id: DetectorId,
        page_idx: u32,
        bbox: [f32; 4],
    ) -> Result<FindingRecord, VerdictError> {
        let finding_id = FindingId::derive(
            ScopeKind::Document,
            self.doc_id.0,
            detector_id,
            AnchorKind::Table,
            u64::from(self.table_id),
            u64::from(self.outcome as u16),
        );
        let mut witness = Vec::with_capacity(36);
        witness.extend_from_slice(&(self.outcome as u16).to_le_bytes());
        let vars_u16 = u16::try_from(self.vars_used).unwrap_or(u16::MAX);
        witness.extend_from_slice(&vars_u16.to_le_bytes());
        witness.extend_from_slice(&self.stouffer_z.to_le_bytes());
        witness.extend_from_slice(&self.combined_p_two_tailed.to_le_bytes());
        witness.extend_from_slice(&self.combined_p_similar.to_le_bytes());
        witness.extend_from_slice(&self.combined_p_dissimilar.to_le_bytes());

        let severity = if matches!(self.verdict, VerdictKind::Inconsistent) {
            50
        } else {
            0
        };
        let conf = if matches!(self.verdict, VerdictKind::Inconsistent) {
            32_768
        } else {
            0
        };
        FindingRecord::new(
            finding_id,
            run_id,
            ScopeKind::Document,
            self.doc_id.0,
            detector_id,
            EpistemicClass::AdvisoryReview,
            self.verdict,
            self.undecidable_reason,
            severity,
            conf,
            page_idx,
            bbox,
            SourceChannel::TextBuf,
            0,
            0,
            witness,
        )
    }
}

fn weighted_anova_f_from_slice(ns: &[f64], means: &[f64], sds: &[f64]) -> Option<(f64, f64, f64, f64)> {
    let k = ns.len();
    if k < 2 {
        return None;
    }
    let mut n_total = 0.0_f64;
    let mut weighted_m = 0.0_f64;
    let mut ssw = 0.0_f64;
    for i in 0..k {
        n_total += ns[i];
        weighted_m += ns[i] * means[i];
        ssw += (ns[i] - 1.0) * sds[i] * sds[i];
    }
    let df1 = (k - 1) as f64;
    let df2 = n_total - (k as f64);
    if df2 <= 0.0 {
        return None;
    }
    let grand_mean = weighted_m / n_total;
    let mut ssb = 0.0_f64;
    for i in 0..k {
        let d = means[i] - grand_mean;
        ssb += ns[i] * d * d;
    }
    let msb = ssb / df1;
    let msw = ssw / df2;
    let f_val = if msw <= 0.0 {
        if msb <= 0.0 { 0.0 } else { f64::INFINITY }
    } else {
        msb / msw
    };
    Some((f_val, msw, df1, df2))
}

fn evaluate_single_carlisle_var(
    doc_id: DocId,
    table_id: u32,
    var: &CarlisleBaselineVar,
    mc_replicates: usize,
) -> Option<CarlisleVarResult> {
    if var.arms.len() < 2 || var.arms.len() > MAX_CARLISLE_ARMS {
        return None;
    }
    let k = var.arms.len();
    let mut ns_u64 = Vec::with_capacity(k);
    let mut ns_f64 = Vec::with_capacity(k);
    let mut means = Vec::with_capacity(k);
    let mut sds = Vec::with_capacity(k);
    let mut step_m = Vec::with_capacity(k);
    let mut step_s = Vec::with_capacity(k);

    const DISQUALIFY_ARM_FLAGS: u32 =
        NUM_FLAG_DUAL_CHANNEL_CONFLICT | NUM_FLAG_PRECISION_OVERFLOW | NUM_FLAG_UNRELIABLE_OCR;

    for arm in &var.arms {
        if arm.n < 2 {
            return None;
        }
        if arm.mean.comparator != Comparator::Exact as u8
            || arm.sd.comparator != Comparator::Exact as u8
        {
            return None;
        }
        if arm.mean.precision_exp == UNKNOWN_PRECISION_EXP
            || arm.sd.precision_exp == UNKNOWN_PRECISION_EXP
            || (arm.mean.num_flags & DISQUALIFY_ARM_FLAGS) != 0
            || (arm.sd.num_flags & DISQUALIFY_ARM_FLAGS) != 0
        {
            return None;
        }
        let m_val = ExactDecimalInterval::exact_value(&arm.mean).ok()?.to_f64();
        let s_val = ExactDecimalInterval::exact_value(&arm.sd).ok()?.to_f64();
        if !m_val.is_finite() || !s_val.is_finite() || s_val <= 0.0 {
            return None;
        }
        ns_u64.push(arm.n);
        ns_f64.push(arm.n as f64);
        means.push(m_val);
        sds.push(s_val);
        step_m.push(10.0_f64.powi(i32::from(arm.mean.precision_exp)));
        step_s.push(10.0_f64.powi(i32::from(arm.sd.precision_exp)));
    }

    let (f_obs, s_p_sq, df1, df2) = weighted_anova_f_from_slice(&ns_f64, &means, &sds)?;
    if !f_obs.is_finite() || !s_p_sq.is_finite() || s_p_sq <= 0.0 {
        return None;
    }
    let s_p = s_p_sq.sqrt();
    let p_analytic = f_sf(f_obs, df1, df2).clamp(0.0, 1.0);

    // Deterministic BLAKE3-XOF Studentized weighted-F Monte Carlo with exact reported rounding
    let reps = mc_replicates.clamp(200, MAX_CARLISLE_MC_REPLICATES);
    let mut prng = Blake3Prng::new(doc_id, table_id, var.var_idx, DETECTOR_STAT_CARLISLE_STOUFFER);
    let n_total: f64 = ns_f64.iter().sum();
    let mu0: f64 = (0..k).map(|i| ns_f64[i] * means[i]).sum::<f64>() / n_total;

    let mut sim_m = vec![0.0_f64; k];
    let mut sim_s = vec![0.0_f64; k];
    let mut gt_count = 0usize;
    let mut eq_count = 0usize;
    let tie_tol = 1e-12 * (1.0 + f_obs);

    for _ in 0..reps {
        for i in 0..k {
            let z = prng.next_normal();
            let raw_m = mu0 + (s_p / ns_f64[i].sqrt()) * z;
            let chi2_draw = prng.next_chi2(ns_u64[i] - 1);
            let raw_s = s_p * (chi2_draw / ((ns_u64[i] - 1) as f64)).sqrt();
            sim_m[i] = round_to_step(raw_m, step_m[i]);
            sim_s[i] = round_to_step(raw_s, step_s[i]).max(0.0);
        }
        if let Some((f_sim, _, _, _)) = weighted_anova_f_from_slice(&ns_f64, &sim_m, &sim_s) {
            if (f_sim - f_obs).abs() <= tie_tol {
                eq_count += 1;
            } else if f_sim > f_obs {
                gt_count += 1;
            }
        }
    }

    // Mid-p empirical right-tail probability bounded strictly away from {0, 1}
    let p_mc = ((gt_count as f64) + 0.5 * (eq_count as f64) + 0.5) / ((reps as f64) + 1.0);
    // z > 0 => small p (dissimilar arms); z < 0 => large p ~ 1 (too-similar arms)
    let z_score = normal_inv_cdf(1.0 - p_mc);

    Some(CarlisleVarResult {
        var_idx: var.var_idx,
        f_stat: f_obs,
        df1,
        df2,
        p_analytic,
        p_mc,
        z_score,
    })
}

/// Evaluates a randomized trial's baseline summary table via pre-gated, deterministic
/// BLAKE3-seeded Studentized weighted-$F$ Carlisle-Stouffer analysis.
#[must_use]
pub fn evaluate_carlisle_baseline(
    input: &CarlisleInput,
    cfg: &CarlisleConfig,
) -> CarlisleVerdict {
    // Hard structural gate: abstain on ClusterRCT, stratified/minimized, or non-randomized trials
    if (input.design_flags & DESIGN_FLAG_CARLISLE_SUPPRESS_MASK) != 0 {
        return CarlisleVerdict {
            doc_id: input.doc_id,
            table_id: input.table_id,
            verdict: VerdictKind::Undecidable,
            epistemic_class: EpistemicClass::AdvisoryReview,
            undecidable_reason: UndecidableReason::NonLatticeEstimator,
            outcome: CarlisleOutcome::SuppressedClusterOrStratified,
            vars_used: 0,
            vars_skipped: input.variables.len(),
            stouffer_z: f64::NAN,
            combined_p_two_tailed: f64::NAN,
            combined_p_similar: f64::NAN,
            combined_p_dissimilar: f64::NAN,
            var_results: Vec::new(),
        };
    }

    if input.variables.len() > MAX_CARLISLE_VARIABLES {
        return CarlisleVerdict {
            doc_id: input.doc_id,
            table_id: input.table_id,
            verdict: VerdictKind::Undecidable,
            epistemic_class: EpistemicClass::AdvisoryReview,
            undecidable_reason: UndecidableReason::InsufficientLengthOrPrecision,
            outcome: CarlisleOutcome::UndecidableInsufficientVariables,
            vars_used: 0,
            vars_skipped: input.variables.len(),
            stouffer_z: f64::NAN,
            combined_p_two_tailed: f64::NAN,
            combined_p_similar: f64::NAN,
            combined_p_dissimilar: f64::NAN,
            var_results: Vec::new(),
        };
    }

    let mut seen_panels: HashSet<u16> = HashSet::new();
    let mut results = Vec::with_capacity(input.variables.len());
    let mut skipped = 0usize;

    for var in &input.variables {
        if var.is_categorical || var.is_bounded_discrete || var.is_stratified_covariate {
            skipped += 1;
            continue;
        }
        if let Some(pid) = var.panel_group
            && seen_panels.contains(&pid)
        {
            skipped += 1;
            continue;
        }
        match evaluate_single_carlisle_var(input.doc_id, input.table_id, var, cfg.mc_replicates) {
            Some(res) => {
                if let Some(pid) = var.panel_group {
                    seen_panels.insert(pid);
                }
                results.push(res);
            }
            None => skipped += 1,
        }
    }

    let min_vars = cfg.min_variables.max(3);
    if results.len() < min_vars {
        return CarlisleVerdict {
            doc_id: input.doc_id,
            table_id: input.table_id,
            verdict: VerdictKind::Undecidable,
            epistemic_class: EpistemicClass::AdvisoryReview,
            undecidable_reason: UndecidableReason::InsufficientLengthOrPrecision,
            outcome: CarlisleOutcome::UndecidableInsufficientVariables,
            vars_used: results.len(),
            vars_skipped: skipped,
            stouffer_z: f64::NAN,
            combined_p_two_tailed: f64::NAN,
            combined_p_similar: f64::NAN,
            combined_p_dissimilar: f64::NAN,
            var_results: results,
        };
    }

    let m = results.len() as f64;
    let z_sum: f64 = results.iter().map(|r| r.z_score).sum();
    let stouffer_z = z_sum / m.sqrt();

    let combined_p_two_tailed = normal_sf_two_tailed(stouffer_z).clamp(0.0, 1.0);
    let half_tail = 0.5 * combined_p_two_tailed;
    let (combined_p_dissimilar, combined_p_similar) = if stouffer_z >= 0.0 {
        (half_tail, (1.0 - half_tail).clamp(0.0, 1.0))
    } else {
        ((1.0 - half_tail).clamp(0.0, 1.0), half_tail)
    };

    let (verdict, outcome) = if combined_p_two_tailed < cfg.alpha_two_tailed {
        let out = if stouffer_z < 0.0 {
            CarlisleOutcome::SuspiciouslySimilar
        } else {
            CarlisleOutcome::SuspiciouslyDissimilar
        };
        (VerdictKind::Inconsistent, out)
    } else {
        (VerdictKind::Consistent, CarlisleOutcome::Consistent)
    };

    CarlisleVerdict {
        doc_id: input.doc_id,
        table_id: input.table_id,
        verdict,
        epistemic_class: EpistemicClass::AdvisoryReview,
        undecidable_reason: UndecidableReason::None,
        outcome,
        vars_used: results.len(),
        vars_skipped: skipped,
        stouffer_z,
        combined_p_two_tailed,
        combined_p_similar,
        combined_p_dissimilar,
        var_results: results,
    }
}

// ============================================================================
// 2. Lattice-Gated Terminal-Digit Uniformity Chi-Square
// ============================================================================

/// Input for lattice-gated terminal-digit uniformity $\chi^2$ screening.
#[derive(Clone, Debug, PartialEq)]
pub struct TerminalDigitInput {
    pub doc_id: DocId,
    pub table_id: u32,
    pub col_idx: u16,
    pub values: Vec<ReportedNumber>,
    pub granularity: GranularityKind,
    /// Optional sample size `N` behind each reported mean (enables the Judge 2 lattice gate).
    pub sample_n: Option<u64>,
    /// Number of averaged items per observation (`>= 1`, default `1`).
    pub items_averaged: u16,
    /// Optional reported column SD for the continuous spread gate (`SD >= 5 * 10^-d`).
    pub reported_sd: Option<f64>,
}

/// Configuration for lattice-gated terminal-digit uniformity $\chi^2$.
#[derive(Copy, Clone, Debug, PartialEq)]
pub struct TerminalDigitConfig {
    /// Minimum qualifying decimal entries required (default `30`).
    pub min_entries: usize,
    /// Significance threshold for `AdvisoryReview` anomaly flagging (default `0.001`).
    pub alpha: f64,
    /// Minimum continuous SD expressed in rounding units `10^-d` (default `5.0`, per DESIGN_SPEC).
    pub min_continuous_sd_units: f64,
}

impl Default for TerminalDigitConfig {
    fn default() -> Self {
        Self {
            min_entries: 30,
            alpha: 0.001,
            min_continuous_sd_units: 5.0,
        }
    }
}

/// Detailed classification of a terminal-digit uniformity check.
#[repr(u16)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum TerminalDigitOutcome {
    Consistent = 0,
    NonUniformAdvisory = 1,
    SuppressedLatticeArtifact = 2,
    UndecidableInsufficientEntries = 3,
}

/// Outcome of a lattice-gated terminal-digit uniformity $\chi^2(df = 9)$ check.
///
/// Strictly capped at `EpistemicClass::AdvisoryReview`.
#[derive(Clone, Debug, PartialEq)]
pub struct TerminalDigitVerdict {
    pub verdict: VerdictKind,
    pub epistemic_class: EpistemicClass,
    pub undecidable_reason: UndecidableReason,
    pub outcome: TerminalDigitOutcome,
    pub qualifying_count: usize,
    pub skipped_count: usize,
    pub digit_counts: [u64; 10],
    pub chi2_stat: f64,
    pub p_value: f64,
}

impl TerminalDigitVerdict {
    /// Emits a canonical `FindingRecord` strictly capped at `EpistemicClass::AdvisoryReview`.
    #[allow(clippy::too_many_arguments)]
    pub fn to_finding_record(
        &self,
        doc_id: DocId,
        run_id: RunId,
        detector_id: DetectorId,
        table_id: u32,
        col_idx: u16,
        page_idx: u32,
        bbox: [f32; 4],
    ) -> Result<FindingRecord, VerdictError> {
        let finding_id = FindingId::derive(
            ScopeKind::Document,
            doc_id.0,
            detector_id,
            AnchorKind::Column,
            u64::from(table_id),
            (u64::from(col_idx) << 16) | u64::from(self.outcome as u16),
        );
        let mut witness = Vec::with_capacity(64);
        witness.extend_from_slice(&(self.outcome as u16).to_le_bytes());
        let cnt_u32 = u32::try_from(self.qualifying_count).unwrap_or(u32::MAX);
        witness.extend_from_slice(&cnt_u32.to_le_bytes());
        witness.extend_from_slice(&self.chi2_stat.to_le_bytes());
        witness.extend_from_slice(&self.p_value.to_le_bytes());
        for &c in &self.digit_counts {
            let cu32 = u32::try_from(c).unwrap_or(u32::MAX);
            witness.extend_from_slice(&cu32.to_le_bytes());
        }
        let severity = if matches!(self.verdict, VerdictKind::Inconsistent) {
            40
        } else {
            0
        };
        let conf = if matches!(self.verdict, VerdictKind::Inconsistent) {
            32_768
        } else {
            0
        };
        FindingRecord::new(
            finding_id,
            run_id,
            ScopeKind::Document,
            doc_id.0,
            detector_id,
            EpistemicClass::AdvisoryReview,
            self.verdict,
            self.undecidable_reason,
            severity,
            conf,
            page_idx,
            bbox,
            SourceChannel::TextBuf,
            0,
            0,
            witness,
        )
    }
}

/// Extracts the exact trailing decimal digit `0..=9` at `10^precision_exp` without float rounding.
fn exact_terminal_digit(num: &ReportedNumber) -> Option<usize> {
    if num.precision_exp == UNKNOWN_PRECISION_EXP || num.precision_exp >= 0 {
        return None;
    }
    if num.comparator != Comparator::Exact as u8 {
        return None;
    }
    const DISQUALIFY_FLAGS: u32 = NUM_FLAG_PRECISION_OVERFLOW
        | NUM_FLAG_DUAL_CHANNEL_CONFLICT
        | NUM_FLAG_UNRELIABLE_OCR
        | NUM_FLAG_SCI_NOTATION;
    if (num.num_flags & DISQUALIFY_FLAGS) != 0 {
        return None;
    }
    let scale = i32::from(num.scale);
    let prec = i32::from(num.precision_exp);
    if scale > prec {
        // Trailing zeros after last nonzero mantissa digit (e.g. `12.30` stored as 123e-1, prec=-2)
        return Some(0);
    }
    let abs_m = num.mantissa_i128().unsigned_abs();
    if scale == prec {
        return Some((abs_m % 10) as usize);
    }
    // scale < prec: divide out excess digits below `precision_exp`.
    // Because `abs_m <= u128::MAX < 10^39`, any `diff >= 39` gives exact quotient `0` in O(1)
    // without allocating huge `BigInt`s (eliminates `scale = i16::MIN` DoS).
    let diff = (prec - scale) as u32;
    if diff >= 39 {
        return Some(0);
    }
    let q = abs_m / 10_u128.pow(diff);
    Some((q % 10) as usize)
}

fn empirical_sd(vals: &[f64]) -> f64 {
    if vals.len() < 2 {
        return 0.0;
    }
    let n = vals.len() as f64;
    let mean = vals.iter().sum::<f64>() / n;
    let ss: f64 = vals.iter().map(|&v| (v - mean) * (v - mean)).sum();
    (ss / (n - 1.0)).sqrt()
}

/// Returns `true` when extracted column values lie on a low-cardinality repeated grid
/// or a uniform arithmetic parameter sweep (`0.0, 2.5, 5.0, ..., 25.0`).
fn is_sweep_or_repeated_grid(vals: &[f64], qualifying_count: usize) -> bool {
    if vals.is_empty() {
        return true;
    }
    let mut sorted = vals.to_vec();
    sorted.sort_by(f64::total_cmp);

    let mut unique: Vec<f64> = Vec::with_capacity(sorted.len());
    for v in sorted {
        let is_dup = unique
            .last()
            .is_some_and(|&prev| (v - prev).abs() <= 1e-12 * (1.0 + prev.abs()));
        if !is_dup {
            unique.push(v);
        }
    }

    let distinct = unique.len();
    if distinct <= 15 || distinct.saturating_mul(4) < qualifying_count {
        return true;
    }

    let mut diffs: Vec<f64> = Vec::with_capacity(distinct - 1);
    let mut min_step = f64::INFINITY;
    for pair in unique.windows(2) {
        let d = pair[1] - pair[0];
        if d > 1e-12 * (1.0 + pair[0].abs()) && d.is_finite() {
            diffs.push(d);
            if d < min_step {
                min_step = d;
            }
        }
    }
    if diffs.is_empty() || !min_step.is_finite() || min_step <= 0.0 {
        return true;
    }

    let mut quantized = 0usize;
    for &d in &diffs {
        let ratio = d / min_step;
        let nearest = ratio.round();
        if (1.0..=10.0).contains(&nearest) && (d - nearest * min_step).abs() <= 1e-9 * (1.0 + d.abs())
        {
            quantized += 1;
        }
    }
    quantized.saturating_mul(100) >= diffs.len().saturating_mul(65)
}

/// Evaluates terminal-digit uniformity via exact Pearson $\chi^2(df = 9)$ behind hard
/// discrete-lattice and continuous-spread abstention gates.
#[must_use]
pub fn check_terminal_digits(
    input: &TerminalDigitInput,
    cfg: &TerminalDigitConfig,
) -> TerminalDigitVerdict {
    let abstain = |reason: UndecidableReason,
                   outcome: TerminalDigitOutcome,
                   qual: usize,
                   skip: usize| TerminalDigitVerdict {
        verdict: VerdictKind::Undecidable,
        epistemic_class: EpistemicClass::AdvisoryReview,
        undecidable_reason: reason,
        outcome,
        qualifying_count: qual,
        skipped_count: skip,
        digit_counts: [0u64; 10],
        chi2_stat: f64::NAN,
        p_value: f64::NAN,
    };

    // Binary variables NEVER have uniform decimal terminal digits, and integer-valued variables
    // without a known sample size N cannot be cleared by the lattice gate.
    if matches!(input.granularity, GranularityKind::Binary)
        || (matches!(input.granularity, GranularityKind::Integer) && input.sample_n.is_none())
    {
        return abstain(
            UndecidableReason::CoarseLatticeDigits,
            TerminalDigitOutcome::SuppressedLatticeArtifact,
            0,
            input.values.len(),
        );
    }

    let mut counts = [0u64; 10];
    let mut qualifying_f64 = Vec::with_capacity(input.values.len());
    let mut qualifying_count = 0usize;
    let mut skipped_count = 0usize;
    let mut max_dp: i32 = 0;
    let mut min_dp: i32 = i32::MAX;

    for num in &input.values {
        let Some(digit) = exact_terminal_digit(num) else {
            skipped_count += 1;
            continue;
        };
        let dp = -i32::from(num.precision_exp);
        if dp > max_dp {
            max_dp = dp;
        }
        if dp < min_dp {
            min_dp = dp;
        }
        if let Ok(r) = ExactDecimalInterval::exact_value(num) {
            let v = r.to_f64();
            if v.is_finite() {
                qualifying_f64.push(v);
            }
        }
        counts[digit] += 1;
        qualifying_count += 1;
    }

    if qualifying_count == 0 {
        return abstain(
            UndecidableReason::InsufficientLengthOrPrecision,
            TerminalDigitOutcome::UndecidableInsufficientEntries,
            0,
            skipped_count,
        );
    }

    // Hard Lattice Gate (Judge 2 J2-11):
    // 1. For integer-valued or unknown-granularity columns with known N:
    //    abstain if N_eff <= 50 OR N_eff < 10^(d + 1) (catches N=5 at 1dp, N=20 at 2dp, N=25 at 2dp, etc.).
    let items = u64::from(input.items_averaged.max(1));
    if !matches!(input.granularity, GranularityKind::Continuous)
        && let Some(n) = input.sample_n
    {
        let n_eff = n.saturating_mul(items);
        let exp = u32::try_from(max_dp.saturating_add(1)).unwrap_or(18).min(18);
        let lattice_threshold = 10_u64.saturating_pow(exp);
        if n == 0 || n_eff <= 50 || n_eff < lattice_threshold {
            return abstain(
                UndecidableReason::CoarseLatticeDigits,
                TerminalDigitOutcome::SuppressedLatticeArtifact,
                qualifying_count,
                skipped_count,
            );
        }
    }

    // 2. Continuous / empirical spread gate: use coarsest `min_dp` (clamped <= 15) so a single
    //    high-dp entry cannot weaken the spread gate for coarse-dp entries (`SD > 0` required).
    let spread_dp = min_dp.clamp(1, 15);
    let unit = 10.0_f64.powi(-spread_dp);
    let sd_est = input
        .reported_sd
        .filter(|v| v.is_finite() && *v >= 0.0)
        .unwrap_or_else(|| empirical_sd(&qualifying_f64));
    if !(sd_est > 0.0 && sd_est >= cfg.min_continuous_sd_units * unit) {
        return abstain(
            UndecidableReason::CoarseLatticeDigits,
            TerminalDigitOutcome::SuppressedLatticeArtifact,
            qualifying_count,
            skipped_count,
        );
    }

    // Minimum sample size gate (`>= 30` qualifying decimal entries)
    let min_n = cfg.min_entries.max(30);
    if qualifying_count < min_n {
        return abstain(
            UndecidableReason::InsufficientLengthOrPrecision,
            TerminalDigitOutcome::UndecidableInsufficientEntries,
            qualifying_count,
            skipped_count,
        );
    }

    // 3. Experimental sweep-grid & repeated-level gate (Blocking #7D):
    //    Abstain on uniform parameter sweep grids (e.g. `0.0%, 2.5%, 5.0%, ..., 25.0%`) where:
    //    (a) distinct value count is low (`distinct <= 15` or `distinct * 4 < qualifying_count`), OR
    //    (b) `>= 65%` of consecutive unique positive step differences are small integer multiples
    //        (`1..=10`) of the minimum positive step `delta` within `1e-9`.
    if is_sweep_or_repeated_grid(&qualifying_f64, qualifying_count) {
        return abstain(
            UndecidableReason::CoarseLatticeDigits,
            TerminalDigitOutcome::SuppressedLatticeArtifact,
            qualifying_count,
            skipped_count,
        );
    }

    // Exact Pearson chi-square(df = 9) against uniform expected = M / 10
    let expected = (qualifying_count as f64) / 10.0;
    let mut chi2_stat = 0.0_f64;
    for &obs in &counts {
        let diff = (obs as f64) - expected;
        chi2_stat += (diff * diff) / expected;
    }
    let p_value = chi2_sf(chi2_stat, 9.0).clamp(0.0, 1.0);

    let (verdict, outcome) = if p_value < cfg.alpha {
        (
            VerdictKind::Inconsistent,
            TerminalDigitOutcome::NonUniformAdvisory,
        )
    } else {
        (VerdictKind::Consistent, TerminalDigitOutcome::Consistent)
    };

    TerminalDigitVerdict {
        verdict,
        epistemic_class: EpistemicClass::AdvisoryReview,
        undecidable_reason: UndecidableReason::None,
        outcome,
        qualifying_count,
        skipped_count,
        digit_counts: counts,
        chi2_stat,
        p_value,
    }
}
