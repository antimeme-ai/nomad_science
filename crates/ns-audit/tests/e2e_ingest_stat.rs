//! Mandatory End-to-End Ingest-to-Stat Oracles (Wave 3B — Milestone M6a).
//!
//! Exercises the complete offline pipeline starting from raw **PDF bytes** and raw **JATS XML bytes**:
//! `raw bytes -> ns_ingest -> .t0.nsdoc binary slab encode/decode -> ns_audit::stat`
//! verifying BOTH planted fraud detection (`NHST`, `GRIM`, `GRIMMER`, `BRIMMEST`, `Popoviciu`,
//! `CrossRowSoftwareInconsistency`, `SilentDefaultBug`) AND clean negative controls (`0` false
//! `ExactMathImpossibility` flags on weighted/imputed tables, SPSS `p = 0.000`, CMap-corrupt PDFs,
//! and GraphPad Prism variance-equality `F` next to `t`-test `p`).

use ns_audit::stat::exact_int::{ExactRational, ExactRoundingMode, JitterPolicy};
use ns_audit::stat::expander::{
    SoftwareAwareToleranceExpander, TableExpanderConfig, TableExpanderOutcome,
};
use ns_audit::stat::granularity::{
    BrimmestConfig, DispersionKind, ESTIMATOR_NONE, GranularityConfig, check_brimmest,
};
use ns_audit::stat::guards::{DdofMode, check_popoviciu_sd_ceiling};
use ns_audit::stat::nhst::{NhstConfig, NhstOutcome, evaluate_nhst_claim_rec};
use ns_core::flags::{ABSENT_NUM_ID, FLAG_PUA_OR_CMAP_ERROR, NHST_CTX_VARIANCE_EQUALITY_F};
use ns_core::slab::{BaseSlab, MethodsMetaRec, decode_base_slab, encode_base_slab};
use ns_core::verdict::{EpistemicClass, UndecidableReason, VerdictKind};
use ns_ingest::jats::{JatsIngestConfig, ingest_jats_bytes};
use ns_ingest::pdf_stream::{PdfIngestConfig, ingest_pdf_bytes};
use ns_ingest::phantom_lint::DETECTOR_CMAP_BROKEN;
use ns_ingest::table_binder::{base_slab_to_input, enrich_slab_with_ast_and_tables};

// ============================================================================
// Minimal zero-dependency deterministic PDF 1.7 builder for E2E oracles
// ============================================================================

struct MinimalPdf {
    objects: Vec<(u32, Vec<u8>)>,
}

impl MinimalPdf {
    fn new() -> Self {
        Self {
            objects: Vec::new(),
        }
    }

    fn add_obj(&mut self, id: u32, body: impl Into<Vec<u8>>) {
        self.objects.push((id, body.into()));
    }

    fn add_stream_obj(&mut self, id: u32, data: &[u8]) {
        let mut out = format!("<< /Length {} >>\nstream\n", data.len()).into_bytes();
        out.extend_from_slice(data);
        out.extend_from_slice(b"\nendstream");
        self.objects.push((id, out));
    }

    fn build(&self, root_id: u32) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"%PDF-1.7\n%\xE2\xE3\xCF\xD3\n");
        let max_id = self.objects.iter().map(|(id, _)| *id).max().unwrap_or(0);
        let mut offsets = vec![0usize; (max_id + 1) as usize];

        for (id, body) in &self.objects {
            offsets[*id as usize] = out.len();
            out.extend_from_slice(format!("{id} 0 obj\n").as_bytes());
            out.extend_from_slice(body);
            out.extend_from_slice(b"\nendobj\n");
        }

        let xref_pos = out.len();
        out.extend_from_slice(format!("xref\n0 {}\n0000000000 65535 f \n", max_id + 1).as_bytes());
        for off in offsets.iter().skip(1) {
            if *off == 0 {
                out.extend_from_slice(b"0000000000 65535 f \n");
            } else {
                out.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
            }
        }
        out.extend_from_slice(
            format!(
                "trailer\n<< /Size {} /Root {} 0 R >>\nstartxref\n{}\n%%EOF\n",
                max_id + 1,
                root_id,
                xref_pos
            )
            .as_bytes(),
        );
        out
    }
}

fn build_single_page_pdf(content: &[u8]) -> Vec<u8> {
    let mut pdf = MinimalPdf::new();
    pdf.add_obj(1, b"<< /Type /Catalog /Pages 2 0 R >>".to_vec());
    pdf.add_obj(2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec());
    pdf.add_obj(
        3,
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] \
          /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>"
            .to_vec(),
    );
    pdf.add_obj(
        4,
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_vec(),
    );
    pdf.add_stream_obj(5, content);
    pdf.build(1)
}

/// Runs raw PDF bytes -> `ingest_pdf_bytes` -> `enrich_slab_with_ast_and_tables` ->
/// explicit `.t0.nsdoc` binary encode/decode round-trip.
fn pdf_to_roundtripped_slab(pdf_bytes: &[u8]) -> Result<BaseSlab, String> {
    let pdf_out = ingest_pdf_bytes(pdf_bytes, &PdfIngestConfig::default())
        .map_err(|e| format!("PDF ingestion failed: {e}"))?;
    let raw_slab =
        decode_base_slab(&pdf_out.slab_bytes).map_err(|e| format!("raw decode failed: {e}"))?;
    let enriched =
        enrich_slab_with_ast_and_tables(&raw_slab).map_err(|e| format!("enrich failed: {e}"))?;
    let reencoded = encode_base_slab(&base_slab_to_input(&enriched))
        .map_err(|e| format!("re-encode failed: {e}"))?;
    decode_base_slab(&reencoded).map_err(|e| format!("round-trip decode failed: {e}"))
}

/// Runs raw JATS XML bytes -> `ingest_jats_bytes` -> explicit `.t0.nsdoc` decode round-trip.
fn jats_to_roundtripped_slab(xml_bytes: &[u8]) -> Result<BaseSlab, String> {
    let jats_out = ingest_jats_bytes(xml_bytes, &JatsIngestConfig::default())
        .map_err(|e| format!("JATS ingestion failed: {e}"))?;
    decode_base_slab(&jats_out.slab_bytes).map_err(|e| format!("round-trip decode failed: {e}"))
}

// ============================================================================
// Oracle 1: Planted NHST Decision Errors in BOTH PDF and JATS
// ============================================================================

#[test]
fn e2e_planted_nhst_decision_errors_in_pdf_and_jats() {
    let nhst_cfg = NhstConfig::default();

    // 1A. Raw PDF with planted gross NHST decision errors:
    //     t(28) = 1.45, p = .012 (true two-tailed p ~ 0.158 > 0.05!)
    //     F(2, 40) = 0.85, p = .003 (true p ~ 0.435 > 0.05!)
    let pdf_content = b"BT /F1 11 Tf \
        72 720 Td (Primary outcome showed a significant gain, t(28) = 1.45, p = .012.) Tj \
        0 -20 Td (Omnibus ANOVA confirmed group differences, F(2, 40) = 0.85, p = .003.) Tj \
        ET";
    let pdf_slab = pdf_to_roundtripped_slab(&build_single_page_pdf(pdf_content)).expect("pdf slab");
    assert!(
        pdf_slab.nhst_claims().len() >= 2,
        "expected >= 2 NHST claims extracted from PDF, got {}",
        pdf_slab.nhst_claims().len()
    );

    let pdf_evals: Vec<_> = pdf_slab
        .nhst_claims()
        .iter()
        .map(|rec| evaluate_nhst_claim_rec(rec, pdf_slab.numbers(), &nhst_cfg))
        .collect();
    assert_eq!(
        pdf_evals
            .iter()
            .filter(|e| {
                e.verdict == VerdictKind::Inconsistent
                    && e.epistemic_class == EpistemicClass::ExactMathImpossibility
                    && e.outcome == NhstOutcome::DecisionError
                    && e.is_decision_error
            })
            .count(),
        2,
        "both planted PDF NHST decision errors must be flagged: {pdf_evals:?}"
    );

    // 1B. Raw JATS XML with the same two planted NHST decision errors
    let jats_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<article>
  <body>
    <sec>
      <title>Results</title>
      <p>The treatment arm significantly outperformed control, t(28) = 1.45, p = .012.</p>
      <p>One-way ANOVA also yielded a significant main effect, F(2, 40) = 0.85, p = .003.</p>
    </sec>
  </body>
</article>"#;
    let jats_slab = jats_to_roundtripped_slab(jats_xml).expect("jats slab");
    assert_eq!(jats_slab.nhst_claims().len(), 2);

    let jats_evals: Vec<_> = jats_slab
        .nhst_claims()
        .iter()
        .map(|rec| evaluate_nhst_claim_rec(rec, jats_slab.numbers(), &nhst_cfg))
        .collect();
    assert_eq!(
        jats_evals
            .iter()
            .filter(|e| {
                e.verdict == VerdictKind::Inconsistent
                    && e.epistemic_class == EpistemicClass::ExactMathImpossibility
                    && e.outcome == NhstOutcome::DecisionError
                    && e.is_decision_error
            })
            .count(),
        2,
        "both planted JATS NHST decision errors must be flagged: {jats_evals:?}"
    );
}

// ============================================================================
// Oracle 2: Planted GRIM / GRIMMER / BRIMMEST / Popoviciu Fraud (JATS + PDF)
// ============================================================================

#[test]
fn e2e_planted_grim_grimmer_brimmest_popoviciu_in_jats_and_pdf() {
    let expander = SoftwareAwareToleranceExpander::new(TableExpanderConfig::default());

    // 2A. JATS table with planted GRIM + Popoviciu SD ceiling fraud on a 2-item Likert (1-7) scale:
    //     Row 1 (n=7): Mean = 1.11 (impossible on k*N = 14 grid: 15/14=1.07, 16/14=1.14) -> GRIM fail!
    //     Row 2 (n=10): Mean = 4.00, SD = 3.50 (exceeds Popoviciu max SD = sqrt(10/9)*3 = 3.162 on [1, 7])!
    let jats_fraud = br#"<?xml version="1.0" encoding="UTF-8"?>
<article>
  <body>
    <table-wrap id="t1">
      <caption><title>Table 1. 2-item Likert scale (1-7) outcome scores.</title></caption>
      <table>
        <thead>
          <tr>
            <th>Group</th>
            <th>n</th>
            <th>Mean</th>
            <th>SD</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td>Arm A</td>
            <td>7</td>
            <td>1.11</td>
            <td>0.85</td>
          </tr>
          <tr>
            <td>Arm B</td>
            <td>10</td>
            <td>4.00</td>
            <td>3.50</td>
          </tr>
        </tbody>
      </table>
    </table-wrap>
  </body>
</article>"#;
    let jats_slab = jats_to_roundtripped_slab(jats_fraud).expect("jats fraud slab");
    assert_eq!(jats_slab.tables().len(), 1);
    assert_eq!(jats_slab.bindings().len(), 2);

    let methods = jats_slab.methods_meta().copied().unwrap_or_default();
    let eval = expander.evaluate_table_rec(
        &jats_slab.tables()[0],
        jats_slab.bindings(),
        jats_slab.numbers(),
        &methods,
        None,
    );
    assert_eq!(eval.verdict, VerdictKind::Inconsistent);
    assert_eq!(eval.epistemic_class, EpistemicClass::ExactMathImpossibility);
    match &eval.outcome {
        TableExpanderOutcome::UniversalRowImpossibility { impossible_rows } => {
            assert_eq!(
                impossible_rows.len(),
                2,
                "both GRIM and Popoviciu/BRIMMEST rows must fail universally: {eval:?}"
            );
        }
        other => panic!("expected UniversalRowImpossibility, got {other:?}"),
    }

    // Verify direct Popoviciu SD ceiling check on Row 2's bound SD from the round-tripped slab
    let b_pop = &jats_slab.bindings()[1];
    assert_ne!(b_pop.disp_num_id, ABSENT_NUM_ID);
    let sd_num = &jats_slab.numbers()[b_pop.disp_num_id as usize];
    let pop_v = check_popoviciu_sd_ceiling(
        sd_num,
        10,
        &ExactRational::from_i64(i64::from(b_pop.scale_lo)),
        &ExactRational::from_i64(i64::from(b_pop.scale_hi)),
        Some(&jats_slab.numbers()[b_pop.mean_num_id as usize]),
        DdofMode::Either,
        ExactRoundingMode::UpOrDown,
        JitterPolicy::Binary64Ulps(1),
    );
    assert_eq!(pop_v.verdict, VerdictKind::Inconsistent);
    assert_eq!(pop_v.epistemic_class, EpistemicClass::ExactMathImpossibility);

    // 2B. JATS table with bounded top-zone BRIMMEST phantom (N=25, Likert 1-7, Mean=4.00, SD=2.99):
    //     Passes Popoviciu (max SD ~ 3.06) and unbounded GRIMMER, caught strictly by BRIMMEST
    //     under BOTH ddof=Sample (deficit 2 -> SS=214 unattainable) AND ddof=Population (max 2.939)!
    let jats_brimmest = br#"<?xml version="1.0" encoding="UTF-8"?>
<article>
  <body>
    <table-wrap id="t_brim">
      <caption><title>Table 2. Single Likert scale (1-7) summary.</title></caption>
      <table>
        <thead>
          <tr>
            <th>Group</th>
            <th>n</th>
            <th>Mean</th>
            <th>SD</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td>Phantom</td>
            <td>25</td>
            <td>4.00</td>
            <td>2.99</td>
          </tr>
        </tbody>
      </table>
    </table-wrap>
  </body>
</article>"#;
    let brim_slab = jats_to_roundtripped_slab(jats_brimmest).expect("brim slab");
    assert_eq!(brim_slab.bindings().len(), 1);
    let b_brim = &brim_slab.bindings()[0];
    let brim_v = check_brimmest(
        &brim_slab.numbers()[b_brim.mean_num_id as usize],
        &brim_slab.numbers()[b_brim.disp_num_id as usize],
        Some(25),
        i64::from(b_brim.scale_lo),
        i64::from(b_brim.scale_hi),
        Some(1),
        DispersionKind::Sd,
        ESTIMATOR_NONE,
        BrimmestConfig {
            granularity: GranularityConfig {
                ddof: DdofMode::Either,
                ..GranularityConfig::default()
            },
            ..BrimmestConfig::default()
        },
    );
    assert_eq!(brim_v.verdict, VerdictKind::Inconsistent);
    assert_eq!(brim_v.epistemic_class, EpistemicClass::ExactMathImpossibility);

    // 2C. Raw PDF ruled table with planted GRIM + GRIMMER/Popoviciu fraud:
    //     Horizontal rules at y = 695, 670, 625 (booktabs 3-rule layout, PDF bottom-up coords).
    let pdf_table_content = b"\
        BT /F1 11 Tf 1 0 0 1 72 712 Tm (Table 1. 2-item Likert scale (1-7) clinical outcomes.) Tj ET\n\
        q 0.5 w 70 695 m 440 695 l S Q\n\
        BT /F1 10 Tf \
        1 0 0 1 75 680 Tm (Group) Tj \
        1 0 0 1 180 680 Tm (n) Tj \
        1 0 0 1 250 680 Tm (Mean) Tj \
        1 0 0 1 340 680 Tm (SD) Tj ET\n\
        q 0.5 w 70 670 m 440 670 l S Q\n\
        BT /F1 10 Tf \
        1 0 0 1 75 654 Tm (Control) Tj \
        1 0 0 1 180 654 Tm (7) Tj \
        1 0 0 1 250 654 Tm (1.11) Tj \
        1 0 0 1 340 654 Tm (0.85) Tj ET\n\
        BT /F1 10 Tf \
        1 0 0 1 75 636 Tm (Treated) Tj \
        1 0 0 1 180 636 Tm (10) Tj \
        1 0 0 1 250 636 Tm (4.00) Tj \
        1 0 0 1 340 636 Tm (3.50) Tj ET\n\
        q 0.5 w 70 625 m 440 625 l S Q\n";
    let pdf_slab = pdf_to_roundtripped_slab(&build_single_page_pdf(pdf_table_content)).expect("pdf table slab");
    assert!(
        !pdf_slab.tables().is_empty(),
        "PDF ruled table must be reconstructed"
    );
    assert!(
        pdf_slab.bindings().len() >= 2,
        "PDF table rows must bind into TableBindingRecs, got {}",
        pdf_slab.bindings().len()
    );
    let pdf_methods = pdf_slab.methods_meta().copied().unwrap_or_default();
    let pdf_eval = expander.evaluate_table_rec(
        &pdf_slab.tables()[0],
        pdf_slab.bindings(),
        pdf_slab.numbers(),
        &pdf_methods,
        None,
    );
    assert_eq!(
        pdf_eval.verdict,
        VerdictKind::Inconsistent,
        "PDF planted GRIM/Popoviciu table must be caught: {pdf_eval:?}"
    );
    assert_eq!(
        pdf_eval.epistemic_class,
        EpistemicClass::ExactMathImpossibility
    );
}

// ============================================================================
// Oracle 3: Cross-Row Software Inconsistency vs Uniform NumPy ddof=0 Bug
// ============================================================================

#[test]
fn e2e_cross_row_software_inconsistency_vs_uniform_numpy_silent_default_bug() {
    let expander = SoftwareAwareToleranceExpander::new(TableExpanderConfig::default());

    // 3A. Cross-Row Software Inconsistency in JATS:
    //     2-item binary score (0-1), n = 10:
    //     Row 1: 0.50 +/- 0.50 -> passes ONLY population ddof=0 (NumPy)
    //     Row 2: 0.50 +/- 0.53 -> passes ONLY sample ddof=1 (SPSS/R)
    //     Table-global profile intersection is EMPTY -> CrossRowSoftwareInconsistency!
    let jats_mixed = br#"<?xml version="1.0" encoding="UTF-8"?>
<article>
  <body>
    <table-wrap id="t_mix">
      <caption><title>Table 1. 2-item binary score (0-1) outcomes.</title></caption>
      <table>
        <thead>
          <tr>
            <th>Condition</th>
            <th>n</th>
            <th>Mean</th>
            <th>SD</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td>Row NumPy</td>
            <td>10</td>
            <td>0.50</td>
            <td>0.50</td>
          </tr>
          <tr>
            <td>Row SPSS</td>
            <td>10</td>
            <td>0.50</td>
            <td>0.53</td>
          </tr>
        </tbody>
      </table>
    </table-wrap>
  </body>
</article>"#;
    let mixed_slab = jats_to_roundtripped_slab(jats_mixed).expect("mixed slab");
    assert_eq!(mixed_slab.tables().len(), 1);
    assert_eq!(mixed_slab.bindings().len(), 2);

    let eval_mixed = expander.evaluate_table_rec(
        &mixed_slab.tables()[0],
        mixed_slab.bindings(),
        mixed_slab.numbers(),
        &mixed_slab.methods_meta().copied().unwrap_or_default(),
        None,
    );
    assert_eq!(eval_mixed.verdict, VerdictKind::Inconsistent);
    assert_eq!(
        eval_mixed.epistemic_class,
        EpistemicClass::ExactMathImpossibility
    );
    assert!(
        matches!(
            eval_mixed.outcome,
            TableExpanderOutcome::CrossRowSoftwareInconsistency { .. }
        ),
        "expected CrossRowSoftwareInconsistency, got {eval_mixed:?}"
    );

    // 3B. Uniform NumPy ddof=0 across the entire table when Methods claims SPSS ->
    //     MUST emit SilentDefaultBug (AdvisoryReview), NEVER ExactMathImpossibility!
    let jats_uniform_numpy = br#"<?xml version="1.0" encoding="UTF-8"?>
<article>
  <body>
    <sec>
      <title>Methods</title>
      <p>All descriptive statistics were computed using IBM SPSS Statistics version 28.</p>
    </sec>
    <table-wrap id="t_unif">
      <caption><title>Table 2. 2-item binary score (0-1) outcomes.</title></caption>
      <table>
        <thead>
          <tr>
            <th>Condition</th>
            <th>n</th>
            <th>Mean</th>
            <th>SD</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td>Cohort A</td>
            <td>10</td>
            <td>0.50</td>
            <td>0.50</td>
          </tr>
          <tr>
            <td>Cohort B</td>
            <td>10</td>
            <td>0.50</td>
            <td>0.50</td>
          </tr>
        </tbody>
      </table>
    </table-wrap>
  </body>
</article>"#;
    let unif_slab = jats_to_roundtripped_slab(jats_uniform_numpy).expect("unif slab");
    assert_eq!(unif_slab.tables().len(), 1);
    assert_eq!(unif_slab.bindings().len(), 2);

    let eval_unif = expander.evaluate_table_rec(
        &unif_slab.tables()[0],
        unif_slab.bindings(),
        unif_slab.numbers(),
        &unif_slab.methods_meta().copied().unwrap_or_default(),
        None,
    );
    assert_eq!(
        eval_unif.epistemic_class,
        EpistemicClass::AdvisoryReview,
        "uniform NumPy ddof=0 table must NEVER emit ExactMathImpossibility: {eval_unif:?}"
    );
    match eval_unif.outcome {
        TableExpanderOutcome::SilentDefaultBug {
            inferred_profile, ..
        } => {
            assert_eq!(inferred_profile.ddof, DdofMode::Population);
        }
        other => panic!("expected SilentDefaultBug, got {other:?}"),
    }
}

// ============================================================================
// Oracle 4: Clean Negative Controls (0 ExactMathImpossibility False Positives)
// ============================================================================

#[test]
fn e2e_clean_negative_controls_zero_exact_math_false_positives() {
    let nhst_cfg = NhstConfig::default();
    let expander = SoftwareAwareToleranceExpander::new(TableExpanderConfig::default());

    // 4A. Weighted / survey-adjusted / imputed table -> Undecidable(NonLatticeEstimator)
    let jats_weighted = br#"<?xml version="1.0" encoding="UTF-8"?>
<article>
  <body>
    <table-wrap id="t_w">
      <caption><title>Table 1. Survey-weighted least-squares means for 2-item Likert scale (1-7).</title></caption>
      <table>
        <thead>
          <tr>
            <th>Arm</th>
            <th>n</th>
            <th>Mean</th>
            <th>SD</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td>Weighted A</td>
            <td>7</td>
            <td>1.11</td>
            <td>0.85</td>
          </tr>
        </tbody>
      </table>
      <table-wrap-foot>
        <p>Missing responses were multiply imputed prior to analysis.</p>
      </table-wrap-foot>
    </table-wrap>
  </body>
</article>"#;
    let w_slab = jats_to_roundtripped_slab(jats_weighted).expect("weighted slab");
    let w_eval = expander.evaluate_table_rec(
        &w_slab.tables()[0],
        w_slab.bindings(),
        w_slab.numbers(),
        &w_slab.methods_meta().copied().unwrap_or_default(),
        None,
    );
    assert_eq!(w_eval.verdict, VerdictKind::Undecidable);
    assert_eq!(
        w_eval.undecidable_reason,
        UndecidableReason::NonLatticeEstimator
    );
    assert_ne!(w_eval.epistemic_class, EpistemicClass::ExactMathImpossibility);

    // 4B. SPSS `p = 0.000` (`t(50) = 6.20, p = 0.000`) -> 0 ExactMathImpossibility in JATS & PDF
    let spss_jats = br#"<article><body><p>Treatment improved scores, t(50) = 6.20, p = 0.000.</p></body></article>"#;
    let spss_slab = jats_to_roundtripped_slab(spss_jats).expect("spss jats slab");
    assert_eq!(spss_slab.nhst_claims().len(), 1);
    let spss_eval = evaluate_nhst_claim_rec(&spss_slab.nhst_claims()[0], spss_slab.numbers(), &nhst_cfg);
    assert_eq!(spss_eval.verdict, VerdictKind::Consistent);
    assert_eq!(spss_eval.outcome, NhstOutcome::SpssZeroPAdvisory);
    assert_eq!(spss_eval.epistemic_class, EpistemicClass::AdvisoryReview);

    let spss_pdf = build_single_page_pdf(
        b"BT /F1 11 Tf 72 720 Td (Treatment improved scores, t(50) = 6.20, p = 0.000.) Tj ET",
    );
    let spss_pdf_slab = pdf_to_roundtripped_slab(&spss_pdf).expect("spss pdf slab");
    assert_eq!(spss_pdf_slab.nhst_claims().len(), 1);
    let spss_pdf_eval = evaluate_nhst_claim_rec(
        &spss_pdf_slab.nhst_claims()[0],
        spss_pdf_slab.numbers(),
        &nhst_cfg,
    );
    assert_eq!(spss_pdf_eval.verdict, VerdictKind::Consistent);
    assert_eq!(spss_pdf_eval.outcome, NhstOutcome::SpssZeroPAdvisory);
    assert_ne!(
        spss_pdf_eval.epistemic_class,
        EpistemicClass::ExactMathImpossibility
    );

    // 4C. CMap-corrupt PDF (`U+0002` + PUA `U+E001..E004`) -> quarantined/undecidable, 0 false stat impossibilities
    let broken_cmap = b"/CIDInit /ProcSet findresource begin\n\
12 dict begin\n\
begincmap\n\
/CMapName /Broken def\n\
/CMapType 2 def\n\
1 begincodespacerange\n\
<00> <FF>\n\
endcodespacerange\n\
5 beginbfchar\n\
<41> <0002>\n\
<42> <E001>\n\
<43> <E002>\n\
<44> <E003>\n\
<45> <E004>\n\
endbfchar\n\
endcmap\n\
CMapName currentdict /CMap defineresource pop\n\
end\n\
end\n";
    let mut pdf_broken = MinimalPdf::new();
    pdf_broken.add_obj(1, b"<< /Type /Catalog /Pages 2 0 R >>".to_vec());
    pdf_broken.add_obj(2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec());
    pdf_broken.add_obj(
        3,
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] \
          /Resources << /Font << /F1 4 0 R >> >> /Contents 6 0 R >>"
            .to_vec(),
    );
    pdf_broken.add_obj(
        4,
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /ToUnicode 5 0 R >>".to_vec(),
    );
    pdf_broken.add_stream_obj(5, broken_cmap);
    pdf_broken.add_stream_obj(6, b"BT /F1 12 Tf 72 700 Td (ABCDE) Tj ET");
    let broken_out =
        ingest_pdf_bytes(&pdf_broken.build(1), &PdfIngestConfig::default()).expect("ingest CMap PDF");
    assert!(
        broken_out.findings.iter().any(|f| {
            f.detector_id == DETECTOR_CMAP_BROKEN
                && f.verdict == VerdictKind::Undecidable
                && f.undecidable_reason == UndecidableReason::StreamTruncatedOrCorrupt
        }),
        "broken CMap must emit Undecidable(StreamTruncatedOrCorrupt)"
    );
    let broken_slab = enrich_slab_with_ast_and_tables(
        &decode_base_slab(&broken_out.slab_bytes).expect("decode"),
    )
    .expect("enrich");
    assert!(
        broken_slab
            .spans()
            .iter()
            .any(|s| (s.prov_flags & FLAG_PUA_OR_CMAP_ERROR) != 0)
    );
    for rec in broken_slab.nhst_claims() {
        let ev = evaluate_nhst_claim_rec(rec, broken_slab.numbers(), &nhst_cfg);
        assert_ne!(ev.epistemic_class, EpistemicClass::ExactMathImpossibility);
    }
    for tbl in broken_slab.tables() {
        let ev = expander.evaluate_table_rec(
            tbl,
            broken_slab.bindings(),
            broken_slab.numbers(),
            &MethodsMetaRec::default(),
            None,
        );
        assert_ne!(ev.epistemic_class, EpistemicClass::ExactMathImpossibility);
    }

    // 4D. GraphPad Prism variance-equality `F` next to `t`-test `p` -> Undecidable, 0 false impossibilities
    let prism_jats = br#"<article><body><p>Unpaired comparison: t(18) = 3.45, F(9, 9) = 1.42, p = 0.003.</p></body></article>"#;
    let prism_slab = jats_to_roundtripped_slab(prism_jats).expect("prism slab");
    assert_eq!(prism_slab.nhst_claims().len(), 1);
    assert_ne!(
        prism_slab.nhst_claims()[0].context_flags & NHST_CTX_VARIANCE_EQUALITY_F,
        0
    );
    let prism_eval =
        evaluate_nhst_claim_rec(&prism_slab.nhst_claims()[0], prism_slab.numbers(), &nhst_cfg);
    assert_eq!(prism_eval.verdict, VerdictKind::Undecidable);
    assert_ne!(
        prism_eval.epistemic_class,
        EpistemicClass::ExactMathImpossibility
    );
}
