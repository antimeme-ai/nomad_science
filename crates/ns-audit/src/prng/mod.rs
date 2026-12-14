//! Open-verifiable PRNG seed bank, Lehmer-indexed SNR matcher, lattices, and sparse `.xlsx` scanner (M5).
//!
//! Provides unified corpus-agnostic entry points:
//! - [`audit_prng_table_columns`]
//! - [`audit_csv_bytes`]
//! - [`audit_xlsx_bytes`]
//!
//! All `.xlsx` metadata signals (`xl/calcChain.xml`, hidden/veryHidden sheets, live volatile
//! `RAND()`/`RANDBETWEEN()`/`RANDARRAY()`, and custom precision-masking styles) strictly emit
//! [`EpistemicClass::AdvisoryReview`] and NEVER emit [`EpistemicClass::DeterministicViolation`].

pub mod engines;
pub mod matcher;
pub mod xlsx;

use ns_core::ids::{AnchorKind, DetectorId, DocId, FindingId, RunId, ScopeKind};
use ns_core::number::SourceChannel;
use ns_core::verdict::{EpistemicClass, FindingRecord, UndecidableReason, VerdictKind};

use crate::prng::matcher::{
    ColumnMatchOutcome, ColumnScanResult, LatticeHit, LatticeKind, LatticeOutcome, NumericColumn,
    PrngMatchHit, SeedBankIndex,
};
use crate::prng::xlsx::{
    SheetVisibility, XlsxError, XlsxLimits, scan_csv_bytes, scan_xlsx_bytes_with_limits,
};

/// Locked numeric `DetectorId`s for `ns-audit::prng` (`500..=508`).
pub const DETECTOR_PRNG_SEED_MATCH: DetectorId = DetectorId(500);
pub const DETECTOR_PRNG_CHAINED_OFFSET: DetectorId = DetectorId(501);
pub const DETECTOR_PRNG_LATTICE_MSVCRT15: DetectorId = DetectorId(502);
pub const DETECTOR_PRNG_LATTICE_VBA24: DetectorId = DetectorId(503);
pub const DETECTOR_XLSX_CALC_CHAIN: DetectorId = DetectorId(504);
pub const DETECTOR_XLSX_HIDDEN_SHEET: DetectorId = DetectorId(505);
pub const DETECTOR_XLSX_VOLATILE_RAND: DetectorId = DetectorId(506);
pub const DETECTOR_XLSX_PRECISION_MASK: DetectorId = DetectorId(507);
pub const DETECTOR_XLSX_ARCHIVE_ERROR: DetectorId = DetectorId(508);

/// Audits numeric table columns against the open-verifiable PRNG seed bank (including chained
/// multi-column offset continuation) and precision-gated rational lattices.
#[must_use]
pub fn audit_prng_table_columns(
    doc_id: DocId,
    run_id: RunId,
    cols: &[NumericColumn],
    bank: &SeedBankIndex,
) -> Vec<FindingRecord> {
    let results = bank.scan_columns(cols);
    let mut findings = Vec::new();
    emit_column_findings(doc_id, run_id, &results, &mut findings);
    findings
}

/// Audits a `.csv` or `.tsv` byte slice and returns deterministic [`FindingRecord`]s.
#[must_use]
pub fn audit_csv_bytes(
    doc_id: DocId,
    run_id: RunId,
    bytes: &[u8],
    delim: u8,
    is_simulation_labeled: bool,
    bank: &SeedBankIndex,
) -> Vec<FindingRecord> {
    let results = scan_csv_bytes(bytes, delim, is_simulation_labeled, bank);
    let mut findings = Vec::new();
    emit_column_findings(doc_id, run_id, &results, &mut findings);
    findings
}

/// Audits raw `.xlsx` workbook bytes under default hardened security caps.
pub fn audit_xlsx_bytes(
    doc_id: DocId,
    run_id: RunId,
    bytes: &[u8],
    bank: &SeedBankIndex,
) -> Result<Vec<FindingRecord>, XlsxError> {
    audit_xlsx_bytes_with_limits_and_label(doc_id, run_id, bytes, false, bank, XlsxLimits::default())
}

/// Audits raw `.xlsx` workbook bytes with an explicit external simulation label (e.g. filename).
pub fn audit_xlsx_bytes_with_simulation_label(
    doc_id: DocId,
    run_id: RunId,
    bytes: &[u8],
    is_simulation_labeled: bool,
    bank: &SeedBankIndex,
) -> Result<Vec<FindingRecord>, XlsxError> {
    audit_xlsx_bytes_with_limits_and_label(
        doc_id,
        run_id,
        bytes,
        is_simulation_labeled,
        bank,
        XlsxLimits::default(),
    )
}

/// Audits raw `.xlsx` workbook bytes under explicit [`XlsxLimits`].
pub fn audit_xlsx_bytes_with_limits(
    doc_id: DocId,
    run_id: RunId,
    bytes: &[u8],
    bank: &SeedBankIndex,
    limits: XlsxLimits,
) -> Result<Vec<FindingRecord>, XlsxError> {
    audit_xlsx_bytes_with_limits_and_label(doc_id, run_id, bytes, false, bank, limits)
}

fn audit_xlsx_bytes_with_limits_and_label(
    doc_id: DocId,
    run_id: RunId,
    bytes: &[u8],
    external_simulation_labeled: bool,
    bank: &SeedBankIndex,
    limits: XlsxLimits,
) -> Result<Vec<FindingRecord>, XlsxError> {
    let mut report = scan_xlsx_bytes_with_limits(bytes, bank, limits)?;
    if external_simulation_labeled {
        for col in &mut report.column_results {
            if let ColumnMatchOutcome::Matched(ref mut hits) = col.prng {
                for h in hits {
                    h.is_simulation_labeled = true;
                }
            }
            for lat in &mut col.lattices {
                if let LatticeOutcome::Matched(ref mut h) = *lat {
                    h.is_simulation_labeled = true;
                }
            }
        }
    }
    let mut findings = Vec::new();

    // 1. Metadata forensic signals — ALL strictly EpistemicClass::AdvisoryReview
    if report.calc_chain.present {
        let mut witness = Vec::with_capacity(8);
        witness.extend_from_slice(&report.calc_chain.entry_count.to_le_bytes());
        witness.extend_from_slice(&report.calc_chain.out_of_order_jumps.to_le_bytes());
        let severity = if report.calc_chain.out_of_order_jumps > 0 {
            2
        } else {
            1
        };
        push_finding(
            &mut findings,
            doc_id,
            run_id,
            DETECTOR_XLSX_CALC_CHAIN,
            AnchorKind::Document,
            0,
            u64::from(report.calc_chain.out_of_order_jumps),
            EpistemicClass::AdvisoryReview,
            VerdictKind::Inconsistent,
            UndecidableReason::None,
            severity,
            40_000,
            0,
            witness,
        );
    }

    for &(sheet_idx, vis) in &report.hidden_sheets {
        let witness = vec![vis as u8];
        let severity = match vis {
            SheetVisibility::VeryHidden => 2,
            SheetVisibility::Hidden => 1,
            SheetVisibility::Visible => 0,
        };
        push_finding(
            &mut findings,
            doc_id,
            run_id,
            DETECTOR_XLSX_HIDDEN_SHEET,
            AnchorKind::Table,
            u64::from(sheet_idx),
            u64::from(vis as u8),
            EpistemicClass::AdvisoryReview,
            VerdictKind::Inconsistent,
            UndecidableReason::None,
            severity,
            45_000,
            sheet_idx,
            witness,
        );
    }

    for hit in &report.volatile_formulas {
        let mut witness = Vec::with_capacity(7);
        witness.push(hit.kind as u8);
        witness.extend_from_slice(&hit.row.to_le_bytes());
        witness.extend_from_slice(&hit.col.to_le_bytes());
        let anchor = (u64::from(hit.sheet_idx) << 48)
            | (u64::from(hit.row) << 16)
            | u64::from(hit.col);
        push_finding(
            &mut findings,
            doc_id,
            run_id,
            DETECTOR_XLSX_VOLATILE_RAND,
            AnchorKind::Cell,
            anchor,
            u64::from(hit.kind as u8),
            EpistemicClass::AdvisoryReview,
            VerdictKind::Inconsistent,
            UndecidableReason::None,
            2,
            50_000,
            hit.sheet_idx,
            witness,
        );
    }

    for mask in &report.precision_masks {
        let mut witness = Vec::with_capacity(8);
        witness.extend_from_slice(&mask.row.to_le_bytes());
        witness.extend_from_slice(&mask.col.to_le_bytes());
        witness.push(mask.display_decimals);
        witness.push(mask.stored_decimals);
        let anchor = (u64::from(mask.sheet_idx) << 48)
            | (u64::from(mask.row) << 16)
            | u64::from(mask.col);
        push_finding(
            &mut findings,
            doc_id,
            run_id,
            DETECTOR_XLSX_PRECISION_MASK,
            AnchorKind::Cell,
            anchor,
            (u64::from(mask.display_decimals) << 8) | u64::from(mask.stored_decimals),
            EpistemicClass::AdvisoryReview,
            VerdictKind::Inconsistent,
            UndecidableReason::None,
            1,
            35_000,
            mask.sheet_idx,
            witness,
        );
    }

    // 2. Column PRNG seed matches & precision-gated lattices
    emit_column_findings(doc_id, run_id, &report.column_results, &mut findings);

    Ok(findings)
}

fn emit_column_findings(
    doc_id: DocId,
    run_id: RunId,
    results: &[ColumnScanResult],
    out: &mut Vec<FindingRecord>,
) {
    for res in results {
        let col_anchor = (u64::from(res.sheet_idx) << 32) | u64::from(res.col_idx);

        if let ColumnMatchOutcome::Matched(ref hits) = res.prng
            && let Some(best) = hits.first()
        {
            let detector = if best.is_chained {
                DETECTOR_PRNG_CHAINED_OFFSET
            } else {
                DETECTOR_PRNG_SEED_MATCH
            };
            let (epistemic, verdict) = if best.is_simulation_labeled {
                (EpistemicClass::AdvisoryReview, VerdictKind::Consistent)
            } else {
                (
                    EpistemicClass::DeterministicViolation,
                    VerdictKind::Inconsistent,
                )
            };
            let sub_key = ((best.engine as u64) << 48)
                | ((best.dist as u64) << 40)
                | (best.seed & 0x00FF_FFFF_FFFF);
            push_finding(
                out,
                doc_id,
                run_id,
                detector,
                AnchorKind::Column,
                col_anchor,
                sub_key,
                epistemic,
                verdict,
                UndecidableReason::None,
                if best.is_simulation_labeled { 1 } else { 5 },
                65_535,
                res.sheet_idx,
                encode_prng_witness(best),
            );
        }

        for lat in &res.lattices {
            if let LatticeOutcome::Matched(hit) = lat {
                let detector = match hit.kind {
                    LatticeKind::Msvcrt15 => DETECTOR_PRNG_LATTICE_MSVCRT15,
                    LatticeKind::ExcelVba24 => DETECTOR_PRNG_LATTICE_VBA24,
                };
                // Unseeded lattice-only hits and simulation-labeled columns MUST NOT auto-emit
                // DeterministicViolation; require exact LCG recurrence verification + non-sim label.
                let (epistemic, verdict, severity, conf) = if hit.is_simulation_labeled {
                    (EpistemicClass::AdvisoryReview, VerdictKind::Consistent, 1, 35_000)
                } else if hit.is_lcg_verified {
                    (
                        EpistemicClass::DeterministicViolation,
                        VerdictKind::Inconsistent,
                        5,
                        65_535,
                    )
                } else {
                    (EpistemicClass::AdvisoryReview, VerdictKind::Inconsistent, 2, 48_000)
                };
                push_finding(
                    out,
                    doc_id,
                    run_id,
                    detector,
                    AnchorKind::Column,
                    col_anchor,
                    u64::from(hit.modulus),
                    epistemic,
                    verdict,
                    UndecidableReason::None,
                    severity,
                    conf,
                    res.sheet_idx,
                    encode_lattice_witness(hit),
                );
            }
        }
    }
}

fn encode_prng_witness(hit: &PrngMatchHit) -> Vec<u8> {
    let mut w = Vec::with_capacity(60);
    w.extend_from_slice(&(hit.engine as u16).to_le_bytes());
    w.push(hit.dist as u8);
    w.push(u8::from(hit.is_chained));
    w.extend_from_slice(&hit.seed.to_le_bytes());
    w.extend_from_slice(&hit.offset.to_le_bytes());
    w.extend_from_slice(&hit.len.to_le_bytes());
    w.extend_from_slice(&hit.affine_a.to_le_bytes());
    w.extend_from_slice(&hit.affine_b.to_le_bytes());
    w.extend_from_slice(&hit.pearson_r.to_le_bytes());
    w.extend_from_slice(&hit.max_abs_err.to_le_bytes());
    w.extend_from_slice(&hit.p_per_col.to_le_bytes());
    w
}

fn encode_lattice_witness(hit: &LatticeHit) -> Vec<u8> {
    let mut w = Vec::with_capacity(28);
    w.push(hit.kind as u8);
    let flags = u8::from(hit.is_exact) | (u8::from(hit.is_lcg_verified) << 1);
    w.push(flags);
    w.extend_from_slice(&hit.max_prec_exp.to_le_bytes());
    w.extend_from_slice(&hit.modulus.to_le_bytes());
    w.extend_from_slice(&hit.len.to_le_bytes());
    w.extend_from_slice(&hit.max_abs_err.to_le_bytes());
    w.extend_from_slice(&hit.p_value.to_le_bytes());
    w
}

#[allow(clippy::too_many_arguments)]
fn push_finding(
    out: &mut Vec<FindingRecord>,
    doc_id: DocId,
    run_id: RunId,
    detector_id: DetectorId,
    anchor_kind: AnchorKind,
    primary_anchor_id: u64,
    sub_key: u64,
    epistemic_class: EpistemicClass,
    verdict: VerdictKind,
    undecidable_reason: UndecidableReason,
    severity: u8,
    confidence_q16: u16,
    page_idx: u32,
    witness_blob: Vec<u8>,
) {
    let finding_id = FindingId::derive(
        ScopeKind::Document,
        doc_id.0,
        detector_id,
        anchor_kind,
        primary_anchor_id,
        sub_key,
    );
    if let Ok(rec) = FindingRecord::new(
        finding_id,
        run_id,
        ScopeKind::Document,
        doc_id.0,
        detector_id,
        epistemic_class,
        verdict,
        undecidable_reason,
        severity,
        confidence_q16,
        page_idx,
        [0.0; 4],
        SourceChannel::RawStreamBuf,
        0,
        0,
        witness_blob,
    ) {
        out.push(rec);
    }
}
