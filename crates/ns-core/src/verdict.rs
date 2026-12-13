//! Epistemic classes, three-valued verdicts, findings, and distinct-document cohort guards.

use std::collections::HashSet;
use thiserror::Error;

use crate::ids::{DetectorId, DocId, FindingId, RunId, ScopeKind};
use crate::number::SourceChannel;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum VerdictError {
    #[error("Undecidable verdict requires a non-zero UndecidableReason")]
    MissingUndecidableReason,
    #[error("Consistent/Inconsistent verdict must carry UndecidableReason::None (0), got {0}")]
    UnexpectedUndecidableReason(u16),
    #[error("cohort drift requires at least 200 distinct documents, got {0}")]
    TooFewDocs(usize),
}

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum EpistemicClass {
    DeterministicViolation = 0,
    ExactMathImpossibility = 1,
    HighPrecisionVisualMatch = 2,
    VerifiedSemanticDiscrepancy = 3,
    NetworkOrCollectionSignal = 4,
    CorpusDriftOnly = 5,
    AdvisoryReview = 6,
}

impl EpistemicClass {
    #[must_use]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::DeterministicViolation),
            1 => Some(Self::ExactMathImpossibility),
            2 => Some(Self::HighPrecisionVisualMatch),
            3 => Some(Self::VerifiedSemanticDiscrepancy),
            4 => Some(Self::NetworkOrCollectionSignal),
            5 => Some(Self::CorpusDriftOnly),
            6 => Some(Self::AdvisoryReview),
            _ => None,
        }
    }

    #[must_use]
    pub const fn is_public_eligible(self) -> bool {
        (self as u8) <= 2
    }

    #[must_use]
    pub const fn requires_human_review(self) -> bool {
        matches!(self, Self::VerifiedSemanticDiscrepancy)
    }
}

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum VerdictKind {
    Consistent = 0,
    Inconsistent = 1,
    Undecidable = 2,
}

impl VerdictKind {
    #[must_use]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Consistent),
            1 => Some(Self::Inconsistent),
            2 => Some(Self::Undecidable),
            _ => None,
        }
    }
}

#[repr(u16)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum UndecidableReason {
    None = 0,
    UnknownPrecision = 1,
    DualChannelDigitConflict = 2,
    MissingGranularity = 3,
    AdjustedPValueDetected = 4,
    LocalOneTailedAmbiguity = 5,
    MissingSubmissionDate = 6,
    OnlineMethodsTruncated = 7,
    NetworkLookupFailed = 8,
    EmptyText = 9,
    NonLatticeEstimator = 10,
    CoarseLatticeDigits = 11,
    InsufficientLengthOrPrecision = 12,
    NumericOverflow = 13,
    MissingRegistry = 14,
    UnbalancedFactorialRequiresCellDesign = 15,
    FallbackUnavailable = 16,
    StreamTruncatedOrCorrupt = 17,
}

impl UndecidableReason {
    #[must_use]
    pub const fn from_u16(v: u16) -> Option<Self> {
        match v {
            0 => Some(Self::None),
            1 => Some(Self::UnknownPrecision),
            2 => Some(Self::DualChannelDigitConflict),
            3 => Some(Self::MissingGranularity),
            4 => Some(Self::AdjustedPValueDetected),
            5 => Some(Self::LocalOneTailedAmbiguity),
            6 => Some(Self::MissingSubmissionDate),
            7 => Some(Self::OnlineMethodsTruncated),
            8 => Some(Self::NetworkLookupFailed),
            9 => Some(Self::EmptyText),
            10 => Some(Self::NonLatticeEstimator),
            11 => Some(Self::CoarseLatticeDigits),
            12 => Some(Self::InsufficientLengthOrPrecision),
            13 => Some(Self::NumericOverflow),
            14 => Some(Self::MissingRegistry),
            15 => Some(Self::UnbalancedFactorialRequiresCellDesign),
            16 => Some(Self::FallbackUnavailable),
            17 => Some(Self::StreamTruncatedOrCorrupt),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct FindingRecord {
    pub finding_id: FindingId,
    pub run_id: RunId,
    pub scope_kind: ScopeKind,
    pub scope_id: u128,
    pub detector_id: DetectorId,
    pub epistemic_class: EpistemicClass,
    pub verdict: VerdictKind,
    pub undecidable_reason: UndecidableReason,
    pub severity: u8,
    pub confidence_q16: u16,
    pub page_idx: u32,
    pub bbox: [f32; 4],
    pub source_channel: SourceChannel,
    pub byte_start: u32,
    pub byte_end: u32,
    pub witness_blob: Vec<u8>,
}

impl FindingRecord {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        finding_id: FindingId,
        run_id: RunId,
        scope_kind: ScopeKind,
        scope_id: u128,
        detector_id: DetectorId,
        epistemic_class: EpistemicClass,
        verdict: VerdictKind,
        undecidable_reason: UndecidableReason,
        severity: u8,
        confidence_q16: u16,
        page_idx: u32,
        bbox: [f32; 4],
        source_channel: SourceChannel,
        byte_start: u32,
        byte_end: u32,
        witness_blob: Vec<u8>,
    ) -> Result<Self, VerdictError> {
        let rec = Self {
            finding_id,
            run_id,
            scope_kind,
            scope_id,
            detector_id,
            epistemic_class,
            verdict,
            undecidable_reason,
            severity,
            confidence_q16,
            page_idx,
            bbox,
            source_channel,
            byte_start,
            byte_end,
            witness_blob,
        };
        rec.validate()?;
        Ok(rec)
    }

    pub const fn validate(&self) -> Result<(), VerdictError> {
        match (self.verdict, self.undecidable_reason) {
            (VerdictKind::Undecidable, UndecidableReason::None) => {
                Err(VerdictError::MissingUndecidableReason)
            }
            (VerdictKind::Consistent | VerdictKind::Inconsistent, r)
                if !matches!(r, UndecidableReason::None) =>
            {
                Err(VerdictError::UnexpectedUndecidableReason(r as u16))
            }
            _ => Ok(()),
        }
    }

    #[must_use]
    pub const fn is_public_eligible(&self) -> bool {
        matches!(self.verdict, VerdictKind::Inconsistent)
            && self.epistemic_class.is_public_eligible()
    }
}

#[derive(Copy, Clone, Debug)]
pub struct CohortSlice<'a>(&'a [DocId]);

impl<'a> CohortSlice<'a> {
    pub const MIN_DOCS: usize = 200;

    /// Enforces at least `200` **distinct** `DocId`s (rejecting duplicate single-paper padding).
    pub fn try_new(docs: &'a [DocId]) -> Result<Self, VerdictError> {
        let mut unique = HashSet::with_capacity(docs.len().min(Self::MIN_DOCS));
        for &d in docs {
            unique.insert(d);
            if unique.len() >= Self::MIN_DOCS {
                return Ok(Self(docs));
            }
        }
        Err(VerdictError::TooFewDocs(unique.len()))
    }

    #[must_use]
    pub const fn as_slice(&self) -> &'a [DocId] {
        self.0
    }
}
