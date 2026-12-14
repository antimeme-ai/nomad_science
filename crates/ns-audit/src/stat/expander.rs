//! Table-global `SoftwareAwareToleranceExpander` (`M4b`).
//!
//! Evaluates all testable rows in a `TableRec` jointly across the candidate software
//! profile space `ToolProfileId x DdofMode x ExactRoundingMode x JitterPolicy`:
//! - **Consistent:** global intersection overlaps claimed / standard baseline profile.
//! - **`SilentDefaultBug` (`AdvisoryReview`):** all testable rows fail baseline/claimed
//!   profile yet pass uniformly under one coherent alternate profile (e.g., uniform NumPy `ddof=0`
//!   or uniform R/Python `RoundHalfEven`).
//! - **`CrossRowSoftwareInconsistency` (`ExactMathImpossibility`):** individual rows each pass
//!   at least one profile, yet the table-global profile intersection is empty.
//! - **`UniversalRowImpossibility` (`ExactMathImpossibility`):** at least one row fails EVERY
//!   valid `(ddof, rounding_mode, jitter)` profile.

use ns_core::flags::{
    ABSENT_NUM_ID, ABSENT_SCALE_BOUND, CONF_Q16_LOW_THRESHOLD, EST_FLAG_ADJUSTED_LSMEAN,
    EST_FLAG_IMPUTED, EST_FLAG_IRT_FACTOR, EST_FLAG_LOW_SLOT_CONFIDENCE, EST_FLAG_PRORATED,
    EST_FLAG_WEIGHTED, GRANULARITY_BINARY, GRANULARITY_INTEGER,
};
use ns_core::ids::{AnchorKind, DetectorId, DocId, FindingId, RunId, ScopeKind, ToolProfileId};
use ns_core::number::{ReportedNumber, SourceChannel};
use ns_core::slab::{MethodsMetaRec, TableBindingRec, TableRec};
use ns_core::verdict::{
    EpistemicClass, FindingRecord, UndecidableReason, VerdictError, VerdictKind,
};

use crate::stat::exact_int::{ExactRoundingMode, JitterPolicy};
use crate::stat::granularity::{
    BrimmestConfig, DispersionKind, ESTIMATOR_ADJUSTED_LSMEAN, ESTIMATOR_IMPUTED,
    ESTIMATOR_PRORATED_OR_IRT, ESTIMATOR_WEIGHTED, GranularityConfig, GranularityKind,
    GranularityVerdict, check_brim, check_brimmest, check_debit, check_grim, check_grimmer,
};
use crate::stat::guards::DdofMode;

/// Translates `TableBindingRec::estimator_flags` (`ns_core::flags::EST_FLAG_*`) into
/// `granularity::ESTIMATOR_*` (`MethodsMetaRec::non_lattice_flags`) bit positions.
#[must_use]
pub const fn translate_binding_estimator_flags(binding_flags: u16) -> u32 {
    let mut out = 0u32;
    if (binding_flags & EST_FLAG_WEIGHTED) != 0 {
        out |= ESTIMATOR_WEIGHTED;
    }
    if (binding_flags & (EST_FLAG_PRORATED | EST_FLAG_IRT_FACTOR)) != 0 {
        out |= ESTIMATOR_PRORATED_OR_IRT;
    }
    if (binding_flags & EST_FLAG_ADJUSTED_LSMEAN) != 0 {
        out |= ESTIMATOR_ADJUSTED_LSMEAN;
    }
    if (binding_flags & EST_FLAG_IMPUTED) != 0 {
        out |= ESTIMATOR_IMPUTED;
    }
    out
}

/// Converts a locked `ToolProfileId` into its bit position inside `MethodsMetaRec::claimed_tools_mask`.
#[must_use]
pub const fn tool_profile_bit(id: ToolProfileId) -> u32 {
    1u32 << (id as u32)
}

/// Additional `claimed_tools_mask` bits above `ToolProfileId` (matching `ns-ingest::methods_meta`).
pub const TOOL_MASK_PYTHON_SCIPY: u32 = 1 << 22;
pub const TOOL_MASK_SAS: u32 = 1 << 23;
pub const TOOL_MASK_JASP: u32 = 1 << 24;
pub const TOOL_MASK_JAMOVI: u32 = 1 << 25;
pub const TOOL_MASK_MINITAB: u32 = 1 << 26;

/// Concrete statistical software profile `(tool, ddof, rounding, jitter)`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct SoftwareProfile {
    pub tool: ToolProfileId,
    pub ddof: DdofMode,
    pub rounding: ExactRoundingMode,
    pub jitter: JitterPolicy,
}

impl SoftwareProfile {
    /// Builds a `SoftwareProfile` from `ToolProfileId::stat_defaults()`.
    #[must_use]
    pub fn from_tool_profile(tool: ToolProfileId, jitter: JitterPolicy) -> Self {
        let defs = tool.stat_defaults();
        let ddof = if defs.sd_ddof == 0 {
            DdofMode::Population
        } else {
            DdofMode::Sample
        };
        let rounding = ExactRoundingMode::from(defs.rounding);
        Self {
            tool,
            ddof,
            rounding,
            jitter,
        }
    }

    /// True when two profiles represent the same numerical `(ddof, rounding)` convention.
    #[must_use]
    pub const fn same_numeric_convention(self, other: Self) -> bool {
        matches!(
            (self.ddof, other.ddof),
            (DdofMode::Sample, DdofMode::Sample)
                | (DdofMode::Population, DdofMode::Population)
                | (DdofMode::Either, _)
                | (_, DdofMode::Either)
        ) && (self.rounding as u8) == (other.rounding as u8)
    }
}

/// Configuration for `SoftwareAwareToleranceExpander`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TableExpanderConfig {
    pub candidate_profiles: Vec<SoftwareProfile>,
    pub jitter: JitterPolicy,
    /// When `true` (automatic table mode), abstains on `n < 5` per Handmer's rule.
    pub require_min_n_5: bool,
    pub check_dual_channel_conflict: bool,
}

impl Default for TableExpanderConfig {
    fn default() -> Self {
        let jitter = JitterPolicy::Binary64Ulps(1);
        let candidate_profiles = vec![
            // Primary real-world software defaults (ranked first for SilentDefaultBug reporting)
            SoftwareProfile::from_tool_profile(ToolProfileId::SpssModern, jitter),
            SoftwareProfile::from_tool_profile(ToolProfileId::RBasePdf, jitter),
            SoftwareProfile::from_tool_profile(ToolProfileId::MatplotlibV2_3, jitter),
            // Population ddof=0 with half-away-from-zero (e.g., Excel STDEV.P / SPSS pop)
            SoftwareProfile {
                tool: ToolProfileId::Excel2013_2022,
                ddof: DdofMode::Population,
                rounding: ExactRoundingMode::RoundHalfAwayFromZero,
                jitter,
            },
            // Exhaustive tie-breaking & truncation conventions across Sample & Population
            SoftwareProfile {
                tool: ToolProfileId::Unknown,
                ddof: DdofMode::Sample,
                rounding: ExactRoundingMode::RoundHalfUp,
                jitter,
            },
            SoftwareProfile {
                tool: ToolProfileId::Unknown,
                ddof: DdofMode::Sample,
                rounding: ExactRoundingMode::RoundHalfDown,
                jitter,
            },
            SoftwareProfile {
                tool: ToolProfileId::Unknown,
                ddof: DdofMode::Sample,
                rounding: ExactRoundingMode::RoundHalfOdd,
                jitter,
            },
            SoftwareProfile {
                tool: ToolProfileId::Unknown,
                ddof: DdofMode::Sample,
                rounding: ExactRoundingMode::TruncateTowardZero,
                jitter,
            },
            SoftwareProfile {
                tool: ToolProfileId::Unknown,
                ddof: DdofMode::Sample,
                rounding: ExactRoundingMode::Floor,
                jitter,
            },
            SoftwareProfile {
                tool: ToolProfileId::Unknown,
                ddof: DdofMode::Sample,
                rounding: ExactRoundingMode::Ceiling,
                jitter,
            },
            SoftwareProfile {
                tool: ToolProfileId::Unknown,
                ddof: DdofMode::Population,
                rounding: ExactRoundingMode::RoundHalfUp,
                jitter,
            },
            SoftwareProfile {
                tool: ToolProfileId::Unknown,
                ddof: DdofMode::Population,
                rounding: ExactRoundingMode::RoundHalfDown,
                jitter,
            },
            SoftwareProfile {
                tool: ToolProfileId::Unknown,
                ddof: DdofMode::Population,
                rounding: ExactRoundingMode::RoundHalfOdd,
                jitter,
            },
            SoftwareProfile {
                tool: ToolProfileId::Unknown,
                ddof: DdofMode::Population,
                rounding: ExactRoundingMode::TruncateTowardZero,
                jitter,
            },
            SoftwareProfile {
                tool: ToolProfileId::Unknown,
                ddof: DdofMode::Population,
                rounding: ExactRoundingMode::Floor,
                jitter,
            },
            SoftwareProfile {
                tool: ToolProfileId::Unknown,
                ddof: DdofMode::Population,
                rounding: ExactRoundingMode::Ceiling,
                jitter,
            },
        ];
        Self {
            candidate_profiles,
            jitter,
            require_min_n_5: false,
            check_dual_channel_conflict: true,
        }
    }
}

/// Typed statistical row specification evaluated by `SoftwareAwareToleranceExpander`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TableRowSpec {
    pub row_idx: u32,
    pub mean: ReportedNumber,
    pub dispersion: Option<ReportedNumber>,
    pub n: Option<u64>,
    pub items: Option<u64>,
    pub granularity: GranularityKind,
    pub disp_kind: DispersionKind,
    pub scale_bounds: Option<(i64, i64)>,
    pub estimator_flags: u32,
}

/// Per-row profile-expansion result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RowExpansionResult {
    pub row_idx: u32,
    pub passing_profiles: Vec<SoftwareProfile>,
    pub undecidable_reason: Option<UndecidableReason>,
}

/// Table-global classification emitted by `SoftwareAwareToleranceExpander`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TableExpanderOutcome {
    Consistent {
        matched_profile: SoftwareProfile,
    },
    SilentDefaultBug {
        inferred_profile: SoftwareProfile,
        claimed_profile: Option<SoftwareProfile>,
    },
    CrossRowSoftwareInconsistency {
        conflicting_rows: Vec<(u32, Vec<SoftwareProfile>)>,
    },
    UniversalRowImpossibility {
        impossible_rows: Vec<u32>,
    },
    Undecidable {
        reason: UndecidableReason,
    },
}

/// Full structured table-global evaluation returned by `SoftwareAwareToleranceExpander`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TableExpanderEvaluation {
    pub table_id: u32,
    pub verdict: VerdictKind,
    pub epistemic_class: EpistemicClass,
    pub undecidable_reason: UndecidableReason,
    pub outcome: TableExpanderOutcome,
    pub global_intersection: Vec<SoftwareProfile>,
    pub impossible_rows: Vec<u32>,
    pub has_cross_row_inconsistency: bool,
    pub row_results: Vec<RowExpansionResult>,
}

impl TableExpanderEvaluation {
    /// Serializes this table evaluation into a canonical binary-witness `FindingRecord`.
    pub fn to_finding_record(
        &self,
        doc_id: DocId,
        run_id: RunId,
        detector_id: DetectorId,
        table: &TableRec,
    ) -> Result<FindingRecord, VerdictError> {
        let finding_id = FindingId::derive(
            ScopeKind::Document,
            doc_id.0,
            detector_id,
            AnchorKind::Table,
            u64::from(table.table_id),
            0,
        );
        let outcome_tag: u8 = match self.outcome {
            TableExpanderOutcome::Consistent { .. } => 0,
            TableExpanderOutcome::SilentDefaultBug { .. } => 1,
            TableExpanderOutcome::CrossRowSoftwareInconsistency { .. } => 2,
            TableExpanderOutcome::UniversalRowImpossibility { .. } => 3,
            TableExpanderOutcome::Undecidable { .. } => 4,
        };
        let mut witness = Vec::with_capacity(32 + self.impossible_rows.len() * 4);
        witness.extend_from_slice(&[1u8, outcome_tag]);
        witness.extend_from_slice(&table.table_id.to_le_bytes());
        witness.extend_from_slice(&(self.row_results.len() as u32).to_le_bytes());
        witness.extend_from_slice(&(self.impossible_rows.len() as u32).to_le_bytes());
        witness.push(u8::from(self.has_cross_row_inconsistency));
        if let TableExpanderOutcome::SilentDefaultBug { inferred_profile, .. } = self.outcome {
            witness.extend_from_slice(&(inferred_profile.tool as u16).to_le_bytes());
            witness.push(inferred_profile.ddof as u8);
            witness.push(inferred_profile.rounding as u8);
        }
        for &r in &self.impossible_rows {
            witness.extend_from_slice(&r.to_le_bytes());
        }
        let severity = match (self.verdict, self.epistemic_class) {
            (VerdictKind::Inconsistent, EpistemicClass::ExactMathImpossibility) => 85,
            (VerdictKind::Inconsistent, EpistemicClass::DeterministicViolation) => 85,
            (VerdictKind::Inconsistent, EpistemicClass::AdvisoryReview) => 35,
            _ => 0,
        };
        let confidence_q16 = match self.verdict {
            VerdictKind::Undecidable => 0,
            _ => table.slot_conf_q16,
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
            table.page_idx,
            table.bbox,
            SourceChannel::TextBuf,
            0,
            0,
            witness,
        )
    }
}

/// Table-global software-profile tolerance expander.
#[derive(Clone, Debug)]
pub struct SoftwareAwareToleranceExpander {
    config: TableExpanderConfig,
}

impl SoftwareAwareToleranceExpander {
    #[must_use]
    pub const fn new(config: TableExpanderConfig) -> Self {
        Self { config }
    }

    #[must_use]
    pub const fn config(&self) -> &TableExpanderConfig {
        &self.config
    }

    /// Derives the claimed/baseline software profiles from `MethodsMetaRec::claimed_tools_mask`
    /// and optional vector provenance `ToolProfileId`.
    #[must_use]
    pub fn baseline_profiles(
        &self,
        methods_meta: &MethodsMetaRec,
        vector_tool: Option<ToolProfileId>,
    ) -> Vec<SoftwareProfile> {
        let jitter = self.config.jitter;
        let mask = methods_meta.claimed_tools_mask;
        let mut claimed = Vec::new();

        let all_tools = [
            ToolProfileId::MatplotlibV1,
            ToolProfileId::MatplotlibV2_3,
            ToolProfileId::SeabornV0_12,
            ToolProfileId::PyCairo,
            ToolProfileId::RBasePdf,
            ToolProfileId::RGgplot2,
            ToolProfileId::PgfplotsTikz,
            ToolProfileId::MatlabPre2023b,
            ToolProfileId::MatlabGem2023b,
            ToolProfileId::GraphPadPrism,
            ToolProfileId::OriginPro,
            ToolProfileId::Excel2013_2022,
            ToolProfileId::Excel2023Aptos,
            ToolProfileId::StataS2Color,
            ToolProfileId::Stata18Stcolor,
            ToolProfileId::SpssModern,
            ToolProfileId::Plotly,
            ToolProfileId::AltairVegaLite,
            ToolProfileId::JuliaMakie,
            ToolProfileId::Gnuplot,
            ToolProfileId::BioRender,
        ];
        for tool in all_tools {
            if (mask & tool_profile_bit(tool)) != 0 {
                let p = SoftwareProfile::from_tool_profile(tool, jitter);
                if p.rounding != ExactRoundingMode::UpOrDown {
                    claimed.push(p);
                }
            }
        }
        if (mask & TOOL_MASK_PYTHON_SCIPY) != 0 {
            let np_profile =
                SoftwareProfile::from_tool_profile(ToolProfileId::MatplotlibV2_3, jitter);
            if !claimed.contains(&np_profile) {
                claimed.push(np_profile);
            }
            // pandas / SciPy / statsmodels default to ddof = 1 with Python RoundHalfEven
            let scipy_pandas_profile = SoftwareProfile {
                tool: ToolProfileId::MatplotlibV2_3,
                ddof: DdofMode::Sample,
                rounding: ExactRoundingMode::RoundHalfEven,
                jitter,
            };
            if !claimed.contains(&scipy_pandas_profile) {
                claimed.push(scipy_pandas_profile);
            }
        }
        if (mask & (TOOL_MASK_SAS | TOOL_MASK_JASP | TOOL_MASK_JAMOVI | TOOL_MASK_MINITAB)) != 0 {
            claimed.push(SoftwareProfile::from_tool_profile(
                ToolProfileId::SpssModern,
                jitter,
            ));
        }
        if let Some(vt) = vector_tool
            && vt != ToolProfileId::Unknown
        {
            let p = SoftwareProfile::from_tool_profile(vt, jitter);
            if p.rounding != ExactRoundingMode::UpOrDown && !claimed.contains(&p) {
                claimed.push(p);
            }
        }

        // If no software was explicitly claimed, default baseline is standard ddof=1
        // (SPSS/Excel/Stata half-away-from-zero or R banker's half-even).
        if claimed.is_empty() {
            claimed.push(SoftwareProfile::from_tool_profile(
                ToolProfileId::SpssModern,
                jitter,
            ));
            claimed.push(SoftwareProfile::from_tool_profile(
                ToolProfileId::RBasePdf,
                jitter,
            ));
        }
        claimed
    }

    fn evaluate_single_row_under_profile(
        &self,
        row: &TableRowSpec,
        profile: SoftwareProfile,
        doc_non_lattice_flags: u32,
    ) -> GranularityVerdict {
        let flags = row.estimator_flags | doc_non_lattice_flags;
        let cfg = GranularityConfig {
            rounding: profile.rounding,
            jitter: profile.jitter,
            ddof: profile.ddof,
            require_min_n_5: self.config.require_min_n_5,
            check_dual_channel_conflict: self.config.check_dual_channel_conflict,
        };
        match (row.granularity, row.dispersion.as_ref(), row.scale_bounds) {
            (GranularityKind::Binary, Some(disp), _) => {
                check_debit(&row.mean, disp, row.n, row.disp_kind, flags, cfg)
            }
            (GranularityKind::Integer, Some(disp), Some((lo, hi))) => check_brimmest(
                &row.mean,
                disp,
                row.n,
                lo,
                hi,
                row.items,
                row.disp_kind,
                flags,
                BrimmestConfig {
                    granularity: cfg,
                    ..BrimmestConfig::default()
                },
            ),
            (GranularityKind::Integer, Some(disp), None) => check_grimmer(
                &row.mean,
                disp,
                row.n,
                row.items,
                GranularityKind::Integer,
                row.disp_kind,
                flags,
                cfg,
            ),
            (GranularityKind::Integer | GranularityKind::Binary, None, _) => {
                check_grim(&row.mean, row.n, row.items, row.granularity, flags, cfg)
            }
            (GranularityKind::Continuous, Some(disp), Some((lo, hi))) => {
                check_brim(&row.mean, disp, row.n, lo, hi, row.disp_kind, flags, cfg)
            }
            (GranularityKind::Continuous, _, _) => {
                check_grim(&row.mean, row.n, row.items, GranularityKind::Continuous, flags, cfg)
            }
            (GranularityKind::Unknown, _, _) => {
                check_grim(&row.mean, row.n, row.items, GranularityKind::Unknown, flags, cfg)
            }
        }
    }

    /// Evaluates a slice of `TableRowSpec`s jointly across all candidate profiles.
    #[must_use]
    pub fn evaluate_rows(
        &self,
        table_id: u32,
        rows: &[TableRowSpec],
        methods_meta: &MethodsMetaRec,
        vector_tool: Option<ToolProfileId>,
    ) -> TableExpanderEvaluation {
        let baseline = self.baseline_profiles(methods_meta, vector_tool);
        let claimed_primary = if methods_meta.claimed_tools_mask != 0 || vector_tool.is_some() {
            baseline.first().copied()
        } else {
            None
        };

        let mut row_results = Vec::with_capacity(rows.len());
        let mut impossible_rows = Vec::new();
        let mut passable_rows: Vec<(u32, Vec<SoftwareProfile>)> = Vec::new();
        let mut first_undecidable: Option<UndecidableReason> = None;

        for row in rows {
            let mut passing = Vec::new();
            let mut undec_reason: Option<UndecidableReason> = None;
            let mut any_decided = false;

            for &profile in &self.config.candidate_profiles {
                let v = self.evaluate_single_row_under_profile(
                    row,
                    profile,
                    methods_meta.non_lattice_flags,
                );
                match v.verdict {
                    VerdictKind::Consistent => {
                        any_decided = true;
                        passing.push(profile);
                    }
                    VerdictKind::Inconsistent => {
                        any_decided = true;
                    }
                    VerdictKind::Undecidable => {
                        if undec_reason.is_none() {
                            undec_reason = Some(v.undecidable_reason);
                        }
                    }
                }
            }

            if !any_decided {
                let reason = undec_reason.unwrap_or(UndecidableReason::MissingGranularity);
                if first_undecidable.is_none() {
                    first_undecidable = Some(reason);
                }
                row_results.push(RowExpansionResult {
                    row_idx: row.row_idx,
                    passing_profiles: Vec::new(),
                    undecidable_reason: Some(reason),
                });
            } else if passing.is_empty() {
                impossible_rows.push(row.row_idx);
                row_results.push(RowExpansionResult {
                    row_idx: row.row_idx,
                    passing_profiles: Vec::new(),
                    undecidable_reason: None,
                });
            } else {
                passable_rows.push((row.row_idx, passing.clone()));
                row_results.push(RowExpansionResult {
                    row_idx: row.row_idx,
                    passing_profiles: passing,
                    undecidable_reason: None,
                });
            }
        }

        if impossible_rows.is_empty() && passable_rows.is_empty() {
            let reason = first_undecidable.unwrap_or(UndecidableReason::MissingGranularity);
            return TableExpanderEvaluation {
                table_id,
                verdict: VerdictKind::Undecidable,
                epistemic_class: EpistemicClass::AdvisoryReview,
                undecidable_reason: reason,
                outcome: TableExpanderOutcome::Undecidable { reason },
                global_intersection: Vec::new(),
                impossible_rows,
                has_cross_row_inconsistency: false,
                row_results,
            };
        }

        // Compute table-global profile intersection across all individually-passable rows
        let mut global_intersection: Vec<SoftwareProfile> =
            if let Some((_, first_set)) = passable_rows.first() {
                first_set.clone()
            } else {
                Vec::new()
            };
        for (_, row_set) in passable_rows.iter().skip(1) {
            global_intersection.retain(|p| row_set.contains(p));
        }

        let has_cross_row_inconsistency =
            passable_rows.len() >= 2 && global_intersection.is_empty();

        // Priority 1: Universal Row Impossibility (at least one row fails ALL valid profiles)
        if !impossible_rows.is_empty() {
            return TableExpanderEvaluation {
                table_id,
                verdict: VerdictKind::Inconsistent,
                epistemic_class: EpistemicClass::ExactMathImpossibility,
                undecidable_reason: UndecidableReason::None,
                outcome: TableExpanderOutcome::UniversalRowImpossibility {
                    impossible_rows: impossible_rows.clone(),
                },
                global_intersection,
                impossible_rows,
                has_cross_row_inconsistency,
                row_results,
            };
        }

        // Priority 2: Cross-Row Software Inconsistency (empty global intersection across rows)
        if has_cross_row_inconsistency {
            return TableExpanderEvaluation {
                table_id,
                verdict: VerdictKind::Inconsistent,
                epistemic_class: EpistemicClass::ExactMathImpossibility,
                undecidable_reason: UndecidableReason::None,
                outcome: TableExpanderOutcome::CrossRowSoftwareInconsistency {
                    conflicting_rows: passable_rows,
                },
                global_intersection,
                impossible_rows,
                has_cross_row_inconsistency: true,
                row_results,
            };
        }

        // Priority 3: Check if global intersection overlaps claimed / baseline profile
        if let Some(&matched) = global_intersection
            .iter()
            .find(|&&p| baseline.iter().any(|&b| p.same_numeric_convention(b)))
        {
            return TableExpanderEvaluation {
                table_id,
                verdict: VerdictKind::Consistent,
                epistemic_class: EpistemicClass::ExactMathImpossibility,
                undecidable_reason: UndecidableReason::None,
                outcome: TableExpanderOutcome::Consistent {
                    matched_profile: matched,
                },
                global_intersection,
                impossible_rows,
                has_cross_row_inconsistency: false,
                row_results,
            };
        }

        // Priority 4: Uniform Silent Default Bug (all rows fail baseline yet pass one coherent
        // alternate software profile — strictly `AdvisoryReview`, NOT `ExactMathImpossibility`!)
        let inferred_profile = global_intersection
            .first()
            .copied()
            .unwrap_or_else(|| SoftwareProfile::from_tool_profile(ToolProfileId::Unknown, self.config.jitter));
        TableExpanderEvaluation {
            table_id,
            verdict: VerdictKind::Inconsistent,
            epistemic_class: EpistemicClass::AdvisoryReview,
            undecidable_reason: UndecidableReason::None,
            outcome: TableExpanderOutcome::SilentDefaultBug {
                inferred_profile,
                claimed_profile: claimed_primary,
            },
            global_intersection,
            impossible_rows,
            has_cross_row_inconsistency: false,
            row_results,
        }
    }

    /// Evaluates all `TableBindingRec` rows belonging to a `TableRec` from a document slab.
    #[must_use]
    pub fn evaluate_table_rec(
        &self,
        table: &TableRec,
        bindings: &[TableBindingRec],
        numbers: &[ReportedNumber],
        methods_meta: &MethodsMetaRec,
        vector_tool: Option<ToolProfileId>,
    ) -> TableExpanderEvaluation {
        let mut rows = Vec::new();
        for b in bindings {
            if b.table_id != table.table_id {
                continue;
            }
            let Some(&mean) = numbers.get(b.mean_num_id as usize) else {
                continue;
            };
            // Skip low-confidence slot bindings (never emit false impossibilities on ambiguous columns)
            if (b.estimator_flags & EST_FLAG_LOW_SLOT_CONFIDENCE) != 0
                || (b.binding_conf_q16 > 0 && b.binding_conf_q16 < CONF_Q16_LOW_THRESHOLD)
            {
                continue;
            }
            let disp_kind_opt = DispersionKind::from_u8(b.disp_kind);
            let dispersion = match (b.disp_num_id, disp_kind_opt) {
                (id, Some(DispersionKind::Sd | DispersionKind::Se | DispersionKind::Variance))
                    if id != ABSENT_NUM_ID =>
                {
                    numbers.get(id as usize).copied()
                }
                _ => None,
            };
            let n = if b.n_num_id != ABSENT_NUM_ID {
                numbers.get(b.n_num_id as usize).and_then(parse_positive_n)
            } else {
                None
            };
            let items = if b.items_averaged > 0 {
                Some(u64::from(b.items_averaged))
            } else if matches!(b.granularity, GRANULARITY_INTEGER | GRANULARITY_BINARY) {
                Some(1)
            } else {
                // Keep None for GRANULARITY_LIKERT_MEAN and GRANULARITY_UNKNOWN so missing item counts abstain
                None
            };
            let scale_bounds = if b.scale_lo != ABSENT_SCALE_BOUND
                && b.scale_hi != ABSENT_SCALE_BOUND
                && b.scale_lo <= b.scale_hi
                && (b.scale_lo != 0 || b.scale_hi != 0)
            {
                Some((i64::from(b.scale_lo), i64::from(b.scale_hi)))
            } else {
                None
            };
            rows.push(TableRowSpec {
                row_idx: b.row,
                mean,
                dispersion,
                n,
                items,
                granularity: GranularityKind::from_u8(b.granularity)
                    .unwrap_or(GranularityKind::Unknown),
                disp_kind: disp_kind_opt.unwrap_or(DispersionKind::Unknown),
                scale_bounds,
                estimator_flags: translate_binding_estimator_flags(b.estimator_flags),
            });
        }
        self.evaluate_rows(table.table_id, &rows, methods_meta, vector_tool)
    }
}

fn parse_positive_n(num: &ReportedNumber) -> Option<u64> {
    if num.scale < 0 {
        return None;
    }
    let m = num.mantissa_i128();
    if m <= 0 {
        return None;
    }
    let scale_u = u32::try_from(num.scale).ok()?;
    let mult = 10_i128.checked_pow(scale_u)?;
    let val = m.checked_mul(mult)?;
    u64::try_from(val).ok()
}
