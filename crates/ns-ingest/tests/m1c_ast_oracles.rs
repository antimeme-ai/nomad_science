//! Wave 2 — Milestone M1c Direct Oracles (Tiers 4–7) for Pure Text & Span AST Extractors.

use ns_core::flags::{FLAG_IN_REFERENCES, FLAG_QUOTED_EXAMPLE, NhstStatKind};
use ns_core::ids::{ArxivIdPacked, ToolProfileId, canonical_doi_hash, hash_author_surname};
use ns_core::number::{
    Comparator, NUM_FLAG_HAS_LEADING_ZERO, NUM_FLAG_IS_PERCENT, NUM_FLAG_PRECISION_OVERFLOW,
    NUM_FLAG_SCI_NOTATION, SourceChannel, UNKNOWN_PRECISION_EXP,
};
use ns_core::slab::SpanRec;
use ns_ingest::methods_meta::{
    DESIGN_FLAG_CLUSTER_RCT, DESIGN_FLAG_MEAN_PLUS_MINUS_SD, DESIGN_FLAG_MEAN_PLUS_MINUS_SE,
    DESIGN_FLAG_STRATIFIED_OR_MINIMIZED, DESIGN_FLAG_TWO_TAILED_CONVENTION,
    NON_LATTICE_BAYESIAN_POSTERIOR, NON_LATTICE_IPW_OR_PROPENSITY, NON_LATTICE_MARGINAL_OR_LSMEAN,
    NON_LATTICE_MIXED_OR_GEE, NON_LATTICE_MULTIPLE_IMPUTATION, NON_LATTICE_ROBUST_OR_TRIMMED,
    NON_LATTICE_SURVEY_WEIGHTED, TOOL_MASK_EXCEL, TOOL_MASK_GRAPHPAD_PRISM, TOOL_MASK_JASP,
    TOOL_MASK_JULIA, TOOL_MASK_MATLAB, TOOL_MASK_ORIGIN, TOOL_MASK_PYTHON_SCIPY, TOOL_MASK_R,
    TOOL_MASK_SAS, TOOL_MASK_SPSS, TOOL_MASK_STATA, extract_methods_meta, tool_profile_bit,
};
use ns_ingest::nhst_ast::{
    ABSENT_NUM_ID, NHST_CTX_ALPHA_01, NHST_CTX_CORRUPTED_OP, NHST_CTX_EXACT_OR_PERM,
    NHST_CTX_HAS_EXPR_OR_FRACTION, NHST_CTX_HAS_SAMPLE_N, NHST_CTX_MALFORMED_TOKEN,
    NHST_CTX_MULTILINE_WRAP, NHST_CTX_MULTIPLE_RESULTS, NHST_CTX_MULTIPLICITY_ADJ,
    NHST_CTX_N_INSTEAD_OF_DF, NHST_CTX_ONE_TAILED, NHST_CTX_PATHWAY_ACTIVATION_Z,
    NHST_CTX_POSTHOC_PAIRWISE, NHST_CTX_SPEARMAN_OR_RANK, NHST_CTX_VARIANCE_EQUALITY_F, StatKind,
    parse_nhst_claims,
};
use ns_ingest::num_tokenizer::{
    ABSENT_SPAN_ID, parse_reported_number, tokenize_numbers, tokenize_numbers_in_spans,
};
use ns_ingest::quoted_spans::{QuotedKind, detect_quoted_example_ranges, tag_quoted_spans};
use ns_ingest::ref_splitter::{
    REF_FLAG_AUTHOR_YEAR_STYLE, REF_FLAG_HAS_ARXIV, REF_FLAG_HAS_DOI, REF_FLAG_HAS_PMID,
    REF_FLAG_NUMBERED_STYLE, split_references, split_references_with_spans,
};

fn make_line_spans(text: &str) -> Vec<SpanRec> {
    let mut spans = Vec::new();
    let mut offset = 0usize;
    for (idx, line) in text.split_inclusive('\n').enumerate() {
        let start = offset as u32;
        let end = (offset + line.len()) as u32;
        spans.push(SpanRec {
            span_id: idx as u32,
            block_id: idx as u32,
            page_idx: 0,
            byte_start: start,
            byte_end: end,
            raw_start: start,
            raw_end: end,
            ocr_start: 0,
            ocr_end: 0,
            font_id: 0,
            rgba: 0x0000_00ff,
            prov_flags: 0,
            bbox: [0.0, 0.0, 100.0, 12.0],
            font_pt: 10.0,
            render_mode: 0,
            script_role: 0,
            _reserved: [0; 2],
        });
        offset += line.len();
    }
    spans
}

// ============================================================================
// 1. num_tokenizer Oracles
// ============================================================================

#[test]
fn oracle_num_tokenizer_exact_literals_signs_and_precision() {
    let ch = SourceChannel::TextBuf as u8;

    // ASCII minus with trailing zero preserved
    let n = parse_reported_number("-1.40", 10, ch).unwrap();
    assert_eq!(n.mantissa_i128(), -140);
    assert_eq!(n.scale, -2);
    assert_eq!(n.precision_exp, -2);
    assert_eq!(n.sig_figs, 3);
    assert_eq!(n.raw_byte_start, 10);
    assert_eq!(n.raw_byte_end, 15);
    assert_eq!(n.comparator, Comparator::Exact as u8);
    assert_eq!(n.num_flags, 0);

    // Unicode minus U+2212 and en-dash U+2013
    let u_minus = parse_reported_number("\u{2212}1.40", 0, ch).unwrap();
    assert_eq!(u_minus.mantissa_i128(), -140);
    assert_eq!(u_minus.scale, -2);
    assert_eq!(u_minus.precision_exp, -2);

    let en_dash = parse_reported_number("\u{2013}1.40", 0, ch).unwrap();
    assert_eq!(en_dash.mantissa_i128(), -140);
    assert_eq!(en_dash.scale, -2);
    assert_eq!(en_dash.precision_exp, -2);

    // Explicit plus
    let plus = parse_reported_number("+0.250", 0, ch).unwrap();
    assert_eq!(plus.mantissa_i128(), 250);
    assert_eq!(plus.scale, -3);
    assert_eq!(plus.precision_exp, -3);
    assert_ne!(plus.num_flags & NUM_FLAG_HAS_LEADING_ZERO, 0);

    // Leading decimal without leading zero
    let dot05 = parse_reported_number(".05", 5, ch).unwrap();
    assert_eq!(dot05.mantissa_i128(), 5);
    assert_eq!(dot05.scale, -2);
    assert_eq!(dot05.precision_exp, -2);
    assert_eq!(dot05.num_flags & NUM_FLAG_HAS_LEADING_ZERO, 0);

    // SPSS zero p-value preserves exact precision_exp = -3 and mantissa = 0
    let spss0 = parse_reported_number("0.000", 0, ch).unwrap();
    assert_eq!(spss0.mantissa_i128(), 0);
    assert_eq!(spss0.scale, -3);
    assert_eq!(spss0.precision_exp, -3);
    assert_ne!(spss0.num_flags & NUM_FLAG_HAS_LEADING_ZERO, 0);

    // Thousands separator
    let thou = parse_reported_number("1,234.50", 0, ch).unwrap();
    assert_eq!(thou.mantissa_i128(), 123_450);
    assert_eq!(thou.scale, -2);
    assert_eq!(thou.precision_exp, -2);
    assert_eq!(thou.sig_figs, 6);

    // Percentage and inequality prefixes
    let pct = parse_reported_number("45.2%", 0, ch).unwrap();
    assert_eq!(pct.mantissa_i128(), 452);
    assert_eq!(pct.scale, -1);
    assert_ne!(pct.num_flags & NUM_FLAG_IS_PERCENT, 0);

    let lt = parse_reported_number("< .001", 0, ch).unwrap();
    assert_eq!(lt.comparator, Comparator::Lt as u8);
    assert_eq!(lt.mantissa_i128(), 1);
    assert_eq!(lt.scale, -3);

    let le = parse_reported_number("\u{2264} 0.05", 0, ch).unwrap();
    assert_eq!(le.comparator, Comparator::Le as u8);
    assert_eq!(le.mantissa_i128(), 5);
    assert_eq!(le.scale, -2);

    let ge = parse_reported_number(">= 10", 0, ch).unwrap();
    assert_eq!(ge.comparator, Comparator::Ge as u8);
    assert_eq!(ge.mantissa_i128(), 10);
    assert_eq!(ge.scale, 0);
}

#[test]
fn oracle_num_tokenizer_scientific_and_overflow() {
    let ch = SourceChannel::TextBuf as u8;

    let sci1 = parse_reported_number("1.2e3", 0, ch).unwrap();
    assert_eq!(sci1.mantissa_i128(), 12);
    assert_eq!(sci1.scale, 2);
    assert_eq!(sci1.precision_exp, 2);
    assert_ne!(sci1.num_flags & NUM_FLAG_SCI_NOTATION, 0);

    for variant in [
        "3.4e-5",
        "3.4 \u{00d7} 10^-5",
        "3.4 \u{00d7} 10\u{2212}5",
        "3.4 \u{00d7} 10\u{207b}\u{2075}",
        "3.4 x 10^-5",
        "3.4 \u{00d7} 10<sup>-5</sup>",
    ] {
        let s = parse_reported_number(variant, 0, ch)
            .unwrap_or_else(|| panic!("failed to parse scientific variant: {variant}"));
        assert_eq!(s.mantissa_i128(), 34, "variant={variant}");
        assert_eq!(s.scale, -6, "variant={variant}");
        assert_eq!(s.precision_exp, -6, "variant={variant}");
        assert_ne!(s.num_flags & NUM_FLAG_SCI_NOTATION, 0, "variant={variant}");
        assert_eq!(s.num_flags & NUM_FLAG_PRECISION_OVERFLOW, 0, "variant={variant}");
    }

    // Extreme exponent must set PRECISION_OVERFLOW cleanly without panicking or saturating
    let ovf = parse_reported_number("1e50000", 0, ch).unwrap();
    assert_ne!(ovf.num_flags & NUM_FLAG_PRECISION_OVERFLOW, 0);
    assert_ne!(ovf.num_flags & NUM_FLAG_SCI_NOTATION, 0);
    assert_eq!(ovf.precision_exp, UNKNOWN_PRECISION_EXP);

    // Extreme negative exponent
    let ovf_neg = parse_reported_number("1e-50000", 0, ch).unwrap();
    assert_ne!(ovf_neg.num_flags & NUM_FLAG_PRECISION_OVERFLOW, 0);
    assert_eq!(ovf_neg.precision_exp, UNKNOWN_PRECISION_EXP);

    // Mantissa exceeding i128 (>39 digits)
    let big = parse_reported_number("123456789012345678901234567890123456789012345", 0, ch).unwrap();
    assert_ne!(big.num_flags & NUM_FLAG_PRECISION_OVERFLOW, 0);
    assert_eq!(big.precision_exp, UNKNOWN_PRECISION_EXP);
}

#[test]
fn oracle_num_tokenizer_negative_controls_and_roundtrip_invariant() {
    let ch = SourceChannel::TextBuf as u8;

    // Comma list is NOT a thousands-grouped number in single-token parse
    assert!(parse_reported_number("1, 2, 3", 0, ch).is_none());
    assert!(parse_reported_number("12,34", 0, ch).is_none());

    // Tokenizer distinguishes comma list from thousands separator
    let list_nums = tokenize_numbers("Values were 1, 2, 3 and total was 1,234.50.", ch);
    let mantissas: Vec<i128> = list_nums.iter().map(|n| n.mantissa_i128()).collect();
    assert_eq!(mantissas, vec![1, 2, 3, 123_450]);

    // Version strings, dates, DOIs, chemical formulas must NOT produce bogus numbers
    let neg_text = "Software v1.2.3 released 2024-08-15 (doi:10.1038/s41586-020-2649-2) measured CO2 and IL-6 on 08/15/2024.";
    let neg_nums = tokenize_numbers(neg_text, ch);
    assert!(
        neg_nums.is_empty(),
        "expected 0 numbers from version/date/DOI/chemical string, got: {neg_nums:?}"
    );

    // Range with en-dash must keep second endpoint positive, unary minus stays negative
    let range_nums = tokenize_numbers("Age 10\u{2013}20 years, delta = \u{2212}1.40, p < .001.", ch);
    assert_eq!(range_nums.len(), 4);
    assert_eq!(range_nums[0].mantissa_i128(), 10);
    assert_eq!(range_nums[1].mantissa_i128(), 20);
    assert_eq!(range_nums[2].mantissa_i128(), -140);
    assert_eq!(range_nums[2].precision_exp, -2);
    assert_eq!(range_nums[3].comparator, Comparator::Lt as u8);
    assert_eq!(range_nums[3].mantissa_i128(), 1);
    assert_eq!(range_nums[3].precision_exp, -3);

    // Metamorphic round-trip invariant: slicing raw_byte_start..raw_byte_end re-parses identically
    let prose = "Mean = -1.40 (SE = 0.000), count 1,234.50, rate 45.2%, p <= 3.4 \u{00d7} 10^-5, overflow 1e50000.";
    let toks = tokenize_numbers(prose, ch);
    assert_eq!(toks.len(), 6);
    for t in &toks {
        let slice = &prose[t.raw_byte_start as usize..t.raw_byte_end as usize];
        let reparsed = parse_reported_number(slice, t.raw_byte_start, ch)
            .unwrap_or_else(|| panic!("slice `{slice}` failed round-trip parse"));
        assert_eq!(reparsed.mantissa_i128(), t.mantissa_i128(), "slice={slice}");
        assert_eq!(reparsed.scale, t.scale, "slice={slice}");
        assert_eq!(reparsed.precision_exp, t.precision_exp, "slice={slice}");
        assert_eq!(reparsed.comparator, t.comparator, "slice={slice}");
        assert_eq!(reparsed.num_flags, t.num_flags, "slice={slice}");
    }
}

// ============================================================================
// 2. nhst_ast Oracles (All 21 Boschen 2024 Idioms + Modifiers + Negatives)
// ============================================================================

#[test]
fn oracle_nhst_all_21_boschen_idioms() {
    let ch = SourceChannel::TextBuf as u8;

    // 1. chi-square with superscripted 2
    let e1 = parse_nhst_claims("\u{03c7}\u{00b2}(12)=3.4, p<.05", ch);
    assert_eq!(e1.claims.len(), 1);
    assert_eq!(e1.claims[0].stat_kind, StatKind::Chi2 as u8);
    assert_eq!(e1.numbers[e1.claims[0].df1_num_id as usize].mantissa_i128(), 12);
    assert_eq!(e1.numbers[e1.claims[0].stat_num_id as usize].mantissa_i128(), 34);
    assert_eq!(e1.numbers[e1.claims[0].p_num_id as usize].comparator, Comparator::Lt as u8);

    // 2. chi-square with HTML-coded superscripted 2
    let e2 = parse_nhst_claims("\u{03c7} <sup>2</sup>(12)=3.4, p<.05", ch);
    assert_eq!(e2.claims.len(), 1);
    assert_eq!(e2.claims[0].stat_kind, StatKind::Chi2 as u8);
    assert_eq!(e2.numbers[e2.claims[0].df1_num_id as usize].mantissa_i128(), 12);

    // 3. missing df (does not allow recomputation)
    let e3 = parse_nhst_claims("t=.12, p=.34", ch);
    assert_eq!(e3.claims.len(), 1);
    assert_eq!(e3.claims[0].stat_kind, StatKind::T as u8);
    assert_eq!(e3.claims[0].df1_num_id, ABSENT_NUM_ID);
    assert_eq!(e3.numbers[e3.claims[0].stat_num_id as usize].mantissa_i128(), 12);
    assert_eq!(e3.numbers[e3.claims[0].p_num_id as usize].mantissa_i128(), 34);

    // 4. p-value only
    let e4 = parse_nhst_claims("The difference was not significant (p=.12).", ch);
    assert_eq!(e4.claims.len(), 1);
    assert_eq!(e4.claims[0].stat_kind, StatKind::POnly as u8);
    assert_eq!(e4.numbers[e4.claims[0].p_num_id as usize].mantissa_i128(), 12);

    // 5. intervening effect size between stat and p
    let e5 = parse_nhst_claims("t(12)=1.2, d=3.4, p=.56", ch);
    assert_eq!(e5.claims.len(), 1);
    assert_eq!(e5.claims[0].stat_kind, StatKind::T as u8);
    assert_eq!(e5.numbers[e5.claims[0].stat_num_id as usize].mantissa_i128(), 12);
    assert_eq!(e5.numbers[e5.claims[0].p_num_id as usize].mantissa_i128(), 56);

    // 6. semicolon separator
    let e6 = parse_nhst_claims("t(12)=1.2; p=.34", ch);
    assert_eq!(e6.claims.len(), 1);
    assert_eq!(e6.numbers[e6.claims[0].p_num_id as usize].mantissa_i128(), 34);

    // 7. no separator between stat and p
    let e7 = parse_nhst_claims("t(12)=1.2 p=.34", ch);
    assert_eq!(e7.claims.len(), 1);
    assert_eq!(e7.numbers[e7.claims[0].p_num_id as usize].mantissa_i128(), 34);

    // 8. df outside parentheses
    let e8 = parse_nhst_claims("t=1.2, df=34, p=.56", ch);
    assert_eq!(e8.claims.len(), 1);
    assert_eq!(e8.claims[0].stat_kind, StatKind::T as u8);
    assert_eq!(e8.numbers[e8.claims[0].df1_num_id as usize].mantissa_i128(), 34);
    assert_eq!(e8.numbers[e8.claims[0].stat_num_id as usize].mantissa_i128(), 12);
    assert_eq!(e8.numbers[e8.claims[0].p_num_id as usize].mantissa_i128(), 56);

    // 9. exponent or fraction
    let e9 = parse_nhst_claims("t(12)=1.2^3, p=4/5", ch);
    assert_eq!(e9.claims.len(), 1);
    assert_ne!(e9.claims[0].context_flags & NHST_CTX_HAS_EXPR_OR_FRACTION, 0);

    // 10. badly used decimals/typos (must NOT silently misparse t=1)
    let e10 = parse_nhst_claims("t(12)=1..2, p=.n3", ch);
    assert_eq!(e10.claims.len(), 1);
    assert_ne!(e10.claims[0].context_flags & NHST_CTX_MALFORMED_TOKEN, 0);

    // 11. indexed results
    let e11 = parse_nhst_claims("t index(12)=1.2, p=.34", ch);
    assert_eq!(e11.claims.len(), 1);
    assert_eq!(e11.claims[0].stat_kind, StatKind::T as u8);
    assert_eq!(e11.numbers[e11.claims[0].df1_num_id as usize].mantissa_i128(), 12);

    // 12. out-of-range r and p attached to stat
    let e12 = parse_nhst_claims("r(12)=1.2, p=3.45, R^2=6.7", ch);
    assert_eq!(e12.claims.len(), 1);
    assert_eq!(e12.claims[0].stat_kind, StatKind::R as u8);
    assert_eq!(e12.numbers[e12.claims[0].stat_num_id as usize].mantissa_i128(), 12);
    assert_eq!(e12.numbers[e12.claims[0].p_num_id as usize].mantissa_i128(), 345);

    // 13. beta + SE estimable p-value
    let e13 = parse_nhst_claims("beta=1.2, SE=.34, p<.05", ch);
    assert_eq!(e13.claims.len(), 1);
    assert_eq!(e13.claims[0].stat_kind, StatKind::BetaSe as u8);
    assert_eq!(e13.numbers[e13.claims[0].stat_num_id as usize].mantissa_i128(), 12);
    assert_eq!(e13.numbers[e13.claims[0].df1_num_id as usize].mantissa_i128(), 34);

    // 14. p-value with percent sign
    let e14 = parse_nhst_claims("t(12)=1.2, p=5%", ch);
    assert_eq!(e14.claims.len(), 1);
    let p14 = e14.numbers[e14.claims[0].p_num_id as usize];
    assert_ne!(p14.num_flags & NUM_FLAG_IS_PERCENT, 0);
    assert_eq!(p14.mantissa_i128(), 5);

    // 15. report of multiple results
    let e15 = parse_nhst_claims("all t\u{2019}s(12)>1.2, p\u{2019}s>.05", ch);
    assert_eq!(e15.claims.len(), 1);
    assert_ne!(e15.claims[0].context_flags & NHST_CTX_MULTIPLE_RESULTS, 0);

    // 16. <= / >= / ≤ / ≥ comparators
    let e16 = parse_nhst_claims("t(12)\u{2264}1.2, p\u{2265}.05", ch);
    assert_eq!(e16.claims.len(), 1);
    assert_eq!(e16.numbers[e16.claims[0].stat_num_id as usize].comparator, Comparator::Le as u8);
    assert_eq!(e16.numbers[e16.claims[0].p_num_id as usize].comparator, Comparator::Ge as u8);

    // 17. square brackets around df
    let e17 = parse_nhst_claims("t[12]=1.2, p<.05", ch);
    assert_eq!(e17.claims.len(), 1);
    assert_eq!(e17.numbers[e17.claims[0].df1_num_id as usize].mantissa_i128(), 12);

    // 18. high df with thousands comma
    let e18 = parse_nhst_claims("t(1,234)=5.6, p<.05", ch);
    assert_eq!(e18.claims.len(), 1);
    assert_eq!(e18.numbers[e18.claims[0].df1_num_id as usize].mantissa_i128(), 1234);
    assert_eq!(e18.claims[0].df2_num_id, ABSENT_NUM_ID);

    // 19. double space after comma
    let e19 = parse_nhst_claims("t(12)=1.2,  p<.05", ch);
    assert_eq!(e19.claims.len(), 1);
    assert_eq!(e19.numbers[e19.claims[0].p_num_id as usize].mantissa_i128(), 5);

    // 20. space inside n. s.
    let e20 = parse_nhst_claims("t(12)=.34, n. s.", ch);
    assert_eq!(e20.claims.len(), 1);
    assert_eq!(e20.numbers[e20.claims[0].p_num_id as usize].comparator, Comparator::Ns as u8);

    // 21. PDF-corrupted operator (`=` -> missing or `5`)
    let e21 = parse_nhst_claims("t(12) 1.2, p 5 .34", ch);
    assert_eq!(e21.claims.len(), 1);
    assert_ne!(e21.claims[0].context_flags & NHST_CTX_CORRUPTED_OP, 0);
    assert_eq!(e21.numbers[e21.claims[0].p_num_id as usize].mantissa_i128(), 34);
}

#[test]
fn oracle_nhst_families_variants_multiline_and_modifiers() {
    let ch = SourceChannel::TextBuf as u8;

    // F variants: standard, semicolon, glued, df outside, multiline
    for sample in [
        "F(2, 45) = 4.12, p = .023",
        "F(2; 45) = 4.12, p = .023",
        "F2,45 = 4.12, p = .023",
        "F = 4.12, df = 2, 45, p = .023",
        "F(2,\n 45) = 4.12,\n p = .023",
    ] {
        let ex = parse_nhst_claims(sample, ch);
        assert_eq!(ex.claims.len(), 1, "sample={sample}");
        let c = ex.claims[0];
        assert_eq!(c.stat_kind, StatKind::F as u8, "sample={sample}");
        assert_eq!(ex.numbers[c.df1_num_id as usize].mantissa_i128(), 2, "sample={sample}");
        assert_eq!(ex.numbers[c.df2_num_id as usize].mantissa_i128(), 45, "sample={sample}");
        assert_eq!(ex.numbers[c.stat_num_id as usize].mantissa_i128(), 412, "sample={sample}");
        assert_eq!(ex.numbers[c.p_num_id as usize].mantissa_i128(), 23, "sample={sample}");
    }

    // Multiline flag is set on wrapped statement
    let wrap = parse_nhst_claims("t(24) = 2.31,\n  p = 2.3 \u{00d7} 10^-4", ch);
    assert_eq!(wrap.claims.len(), 1);
    assert_ne!(wrap.claims[0].context_flags & NHST_CTX_MULTILINE_WRAP, 0);
    let pw = wrap.numbers[wrap.claims[0].p_num_id as usize];
    assert_eq!(pw.mantissa_i128(), 23);
    assert_eq!(pw.scale, -5);

    // Subscript and df-in-parens variants
    let t_sub = parse_nhst_claims("t_24 = 2.31, p = .030", ch);
    assert_eq!(t_sub.claims.len(), 1);
    assert_eq!(t_sub.numbers[t_sub.claims[0].df1_num_id as usize].mantissa_i128(), 24);

    let t_df_in = parse_nhst_claims("t (df = 24) = 2.31, p = .030", ch);
    assert_eq!(t_df_in.claims.len(), 1);
    assert_eq!(t_df_in.numbers[t_df_in.claims[0].df1_num_id as usize].mantissa_i128(), 24);

    // r with N instead of df vs r(df)
    let r_n = parse_nhst_claims("r = .45, n = 30, p = .012", ch);
    assert_eq!(r_n.claims.len(), 1);
    assert_eq!(r_n.claims[0].stat_kind, StatKind::R as u8);
    assert_eq!(r_n.numbers[r_n.claims[0].df1_num_id as usize].mantissa_i128(), 30);
    assert_ne!(r_n.claims[0].context_flags & NHST_CTX_N_INSTEAD_OF_DF, 0);

    // chi2 with N = 120 must keep df1 = 1 and NOT pollute df2 with 120
    let chi_n = parse_nhst_claims("\u{03c7}\u{00b2}(1, N = 120) = 5.42, p = .020", ch);
    assert_eq!(chi_n.claims.len(), 1);
    assert_eq!(chi_n.claims[0].stat_kind, StatKind::Chi2 as u8);
    assert_eq!(chi_n.numbers[chi_n.claims[0].df1_num_id as usize].mantissa_i128(), 1);
    assert_eq!(chi_n.claims[0].df2_num_id, ABSENT_NUM_ID);
    assert_ne!(chi_n.claims[0].context_flags & NHST_CTX_HAS_SAMPLE_N, 0);

    // Z, Q, Spearman rho, U, H, W
    let z = parse_nhst_claims("Z = 2.58, p = .010", ch);
    assert_eq!(z.claims.len(), 1);
    assert_eq!(z.claims[0].stat_kind, StatKind::Z as u8);

    let q = parse_nhst_claims("Q(4) = 11.2, p = .024", ch);
    assert_eq!(q.claims.len(), 1);
    assert_eq!(q.claims[0].stat_kind, StatKind::Q as u8);

    let sp = parse_nhst_claims("Spearman rank correlation r_s(28) = .45, p = .012", ch);
    assert_eq!(sp.claims.len(), 1);
    assert_eq!(sp.claims[0].stat_kind, StatKind::SpearmanRho as u8);
    assert_ne!(sp.claims[0].context_flags & NHST_CTX_SPEARMAN_OR_RANK, 0);

    let rho = parse_nhst_claims("\u{03c1}(28) = .45, p = .012", ch);
    assert_eq!(rho.claims.len(), 1);
    assert_eq!(rho.claims[0].stat_kind, StatKind::SpearmanRho as u8);
    assert_ne!(rho.claims[0].context_flags & NHST_CTX_SPEARMAN_OR_RANK, 0);

    // Local context modifier flags (bounded to local window, NOT document-global!)
    let ctx_doc = "Using a one-tailed directional test with Bonferroni-adjusted p-values, we found t(24) = 2.31, p = .030.\n\n\
                   In an unrelated experiment using a permutation test, Z = 2.10, p = .036.\n\n\
                   A standard unadjusted two-tailed control found t(30) = 2.50, p = .018.";
    let ex = parse_nhst_claims(ctx_doc, ch);
    assert_eq!(ex.claims.len(), 3);
    assert_ne!(ex.claims[0].context_flags & NHST_CTX_ONE_TAILED, 0);
    assert_ne!(ex.claims[0].context_flags & NHST_CTX_MULTIPLICITY_ADJ, 0);
    assert_eq!(ex.claims[0].context_flags & NHST_CTX_EXACT_OR_PERM, 0);

    assert_ne!(ex.claims[1].context_flags & NHST_CTX_EXACT_OR_PERM, 0);
    assert_eq!(ex.claims[1].context_flags & NHST_CTX_ONE_TAILED, 0);
    assert_eq!(ex.claims[1].context_flags & NHST_CTX_MULTIPLICITY_ADJ, 0);

    // Paragraph 3 must NOT inherit paragraph 1's one-tailed or Bonferroni flags!
    assert_eq!(ex.claims[2].context_flags & NHST_CTX_ONE_TAILED, 0);
    assert_eq!(ex.claims[2].context_flags & NHST_CTX_MULTIPLICITY_ADJ, 0);
    assert_eq!(ex.claims[2].context_flags & NHST_CTX_EXACT_OR_PERM, 0);
}

#[test]
fn oracle_nhst_negative_controls() {
    let ch = SourceChannel::TextBuf as u8;

    let clean_math = "\
        Consider the function x(2) = 5 and f(x) = 2x + 1 for real x.\n\
        The trajectory satisfies r(t) = 0.5 along the boundary and f(t) = 3.2.\n\
        See Table 1 (p = 12) and section 4 (p = 14 pages) for parameter count p = 8 variables.\n\
        Gene expression of TP53 and TNF-alpha was measured in H2O buffers.\n\
        Also G(2) = 4.10 and V(1) = 0.25 without p-values.\n";
    let ex = parse_nhst_claims(clean_math, ch);
    assert!(
        ex.claims.is_empty(),
        "expected 0 NHST claims on non-NHST math/page prose, got: {ex:?}"
    );
}

// ============================================================================
// 3. ref_splitter Oracles (Closed-Span Bibliography & RefEntry Parsing)
// ============================================================================

#[test]
fn oracle_ref_splitter_closed_span_excludes_appendix_and_extended_data() {
    let doc = "\
Introduction\n\
We evaluated statistical reporting accuracy across methods (Smith, 2020).\n\
\n\
References\n\
[1] Smith, J., & Doe, A. (2020). Exact interval bounds in forensic auditing. Journal of Methods, 12(3), 45-60. https://doi.org/10.1038/s41586-020-2649-2\n\
[2] Brown, N. J. L., & Heathers, J. A. J. (2017). The GRIM test: A simple technique detects numerous anomalies. Social Psychological and Personality Science, 8(4), 363-369. doi:10.1177/1948550616673876\n\
[3] Boschen, I. (2024). Evaluation of statcheck extraction recall. arXiv:2408.07948v1.\n\
[4] Carlisle, J. B. (2017). Data fabrication and other reasons for non-random sampling in 5087 randomised controlled trials. Anaesthesia, 72(8), 944-952. PMID: 28580651\n\
[5] Nuijten, M. B., Hartgerink, C. H. J., van Assen, M. A. L. M., Epskamp, S., & Wicherts, J. M. (2016). The prevalence of statistical reporting errors in psychology. Behavior Research Methods, 48, 1205-1226.\n\
\n\
Appendix A\n\
Table A1 reports supplementary tests where t(24) = 2.31, p = .030.\n\
\n\
Extended Data\n\
Extended Data Table 1 contains raw counts.\n";

    let mut spans = make_line_spans(doc);
    let res = split_references_with_spans(doc, &mut spans);

    let sec = res.section.expect("expected closed reference span");
    let ref_slice = &doc[sec.start_byte as usize..sec.end_byte as usize];
    assert!(ref_slice.contains("[1] Smith"));
    assert!(ref_slice.contains("[5] Nuijten"));
    assert!(!ref_slice.contains("Appendix A"), "Appendix A leaked into ref span!");
    assert!(!ref_slice.contains("Extended Data"), "Extended Data leaked into ref span!");
    assert!(!ref_slice.contains("t(24) = 2.31"), "Appendix NHST leaked into ref span!");

    assert_eq!(res.entries.len(), 5);
    assert_ne!(res.entries[0].ref_flags & REF_FLAG_NUMBERED_STYLE, 0);
    assert_ne!(res.entries[0].ref_flags & REF_FLAG_HAS_DOI, 0);
    let expected_doi = canonical_doi_hash("10.1038/s41586-020-2649-2").unwrap();
    let got_doi = ((res.entries[0].doi_hash_hi as u128) << 64) | (res.entries[0].doi_hash_lo as u128);
    assert_eq!(got_doi, expected_doi);
    assert_eq!(res.entries[0].year, 2020);
    assert!(res.entries[0].author_count >= 2);

    // Entry 3 has arXiv ID
    assert_ne!(res.entries[2].ref_flags & REF_FLAG_HAS_ARXIV, 0);
    let expected_arxiv = ArxivIdPacked::parse("2408.07948v1").unwrap().0;
    assert_eq!(res.entries[2].arxiv_id_packed, expected_arxiv);
    assert_eq!(res.entries[2].year, 2024);

    // Entry 4 has PMID
    assert_ne!(res.entries[3].ref_flags & REF_FLAG_HAS_PMID, 0);
    assert_eq!(res.entries[3].pmid, 28_580_651);
    assert_eq!(res.entries[3].year, 2017);

    // Verify FLAG_IN_REFERENCES tagging on SpanRecs
    for s in &spans {
        let line = &doc[s.byte_start as usize..s.byte_end as usize];
        let flagged = (s.prov_flags & FLAG_IN_REFERENCES) != 0;
        if line.starts_with('[') {
            assert!(flagged, "reference line should be flagged: {line:?}");
        } else if line.contains("Introduction")
            || line.contains("Appendix A")
            || line.contains("t(24)")
            || line.contains("Extended Data")
        {
            assert!(!flagged, "body/backmatter line must NOT be flagged: {line:?}");
        }
    }
}

#[test]
fn oracle_ref_splitter_author_year_and_short_heading_rejection() {
    // Author-year bibliography with Supplementary Information closing boundary
    let ay_doc = "\
Discussion\n\
Prior work established these bounds.\n\
\n\
Bibliography\n\
Adams, R., & Baker, C. (2019). Exact variance constraints on Likert scales. Psychometrika, 84(2), 300-315.\n\
Clark, D., Evans, E., & Foster, F. et al. (2021). Detecting impossible summary statistics. Nature Methods, 18, 102-110. https://doi.org/10.1038/s41592-021-01000-1\n\
Garcia, M. (2023). Reproducible numerical pipelines. PLOS ONE, 18(5), e0281234.\n\
\n\
Supplementary Information\n\
Table S1 lists full results.\n";

    let res = split_references(ay_doc);
    assert!(res.section.is_some());
    assert_eq!(res.entries.len(), 3);
    assert_ne!(res.entries[0].ref_flags & REF_FLAG_AUTHOR_YEAR_STYLE, 0);
    assert_eq!(res.entries[0].year, 2019);
    assert_eq!(res.entries[1].et_al, 1);
    assert_eq!(res.entries[1].year, 2021);
    assert_eq!(res.entries[2].year, 2023);
    assert!(!ay_doc[res.section.unwrap().start_byte as usize..res.section.unwrap().end_byte as usize]
        .contains("Supplementary Information"));

    // False heading with < 3 citation entries MUST NOT mark FLAG_IN_REFERENCES
    let false_ref_doc = "\
Introduction\n\
References\n\
See the online portal for further reading.\n\
[1] Only one citation (2022).\n\
\n\
Results\n\
The treatment increased scores significantly.\n";
    let mut spans = make_line_spans(false_ref_doc);
    let false_res = split_references_with_spans(false_ref_doc, &mut spans);
    assert!(false_res.section.is_none(), "heading with <3 entries must be rejected");
    assert!(
        spans.iter().all(|s| (s.prov_flags & FLAG_IN_REFERENCES) == 0),
        "no span may get FLAG_IN_REFERENCES when <3 entries"
    );
}

// ============================================================================
// 4. methods_meta Oracles
// ============================================================================

#[test]
fn oracle_methods_meta_tools_design_non_lattice_and_negative_controls() {
    let methods = "\
Methods\n\
We conducted a cluster-randomized stepped-wedge trial across 18 clinics.\n\
All statistical analyses were performed in R (version 4.3.1; R Core Team) with ggplot2, \
IBM SPSS Statistics 28, GraphPad Prism 9.5, Stata 18, MATLAB R2023b, Microsoft Excel 2021, \
SAS/STAT 9.4, JASP 0.18, and Python 3.11 (NumPy, SciPy, matplotlib).\n\
Continuous variables are reported as mean \u{00b1} SD and two-tailed tests were used.\n\
Because of complex sampling weights and inverse probability weighting (IPW), missing values \
were handled with multiple imputation by chained equations (MICE), and primary outcomes were \
estimated using linear mixed-effects models with estimated marginal means (LS-means), \
Huber-White robust standard errors, and Bayesian posterior means.\n\
Full replication code and Supplementary Data S1 Table are deposited on Zenodo and OSF.\n";

    let meta = extract_methods_meta(methods);
    assert_ne!(meta.claimed_tools_mask & TOOL_MASK_R, 0);
    assert_ne!(meta.claimed_tools_mask & tool_profile_bit(ToolProfileId::RGgplot2), 0);
    assert_ne!(meta.claimed_tools_mask & TOOL_MASK_SPSS, 0);
    assert_ne!(meta.claimed_tools_mask & TOOL_MASK_GRAPHPAD_PRISM, 0);
    assert_ne!(meta.claimed_tools_mask & TOOL_MASK_STATA, 0);
    assert_ne!(meta.claimed_tools_mask & TOOL_MASK_MATLAB, 0);
    assert_ne!(meta.claimed_tools_mask & TOOL_MASK_EXCEL, 0);
    assert_ne!(meta.claimed_tools_mask & TOOL_MASK_SAS, 0);
    assert_ne!(meta.claimed_tools_mask & TOOL_MASK_JASP, 0);
    assert_ne!(meta.claimed_tools_mask & TOOL_MASK_PYTHON_SCIPY, 0);
    assert_ne!(meta.claimed_tools_mask & tool_profile_bit(ToolProfileId::MatplotlibV2_3), 0);

    assert_ne!(meta.design_flags & DESIGN_FLAG_CLUSTER_RCT, 0);
    assert_ne!(meta.design_flags & DESIGN_FLAG_MEAN_PLUS_MINUS_SD, 0);
    assert_ne!(meta.design_flags & DESIGN_FLAG_TWO_TAILED_CONVENTION, 0);

    assert_ne!(meta.non_lattice_flags & NON_LATTICE_SURVEY_WEIGHTED, 0);
    assert_ne!(meta.non_lattice_flags & NON_LATTICE_IPW_OR_PROPENSITY, 0);
    assert_ne!(meta.non_lattice_flags & NON_LATTICE_MULTIPLE_IMPUTATION, 0);
    assert_ne!(meta.non_lattice_flags & NON_LATTICE_MIXED_OR_GEE, 0);
    assert_ne!(meta.non_lattice_flags & NON_LATTICE_MARGINAL_OR_LSMEAN, 0);
    assert_ne!(meta.non_lattice_flags & NON_LATTICE_ROBUST_OR_TRIMMED, 0);
    assert_ne!(meta.non_lattice_flags & NON_LATTICE_BAYESIAN_POSTERIOR, 0);
    assert_eq!(meta.has_supp_files, 1);

    // Mean +- SE check
    let se_meta = extract_methods_meta("Data are presented as mean \u{00b1} SE.");
    assert_ne!(se_meta.design_flags & DESIGN_FLAG_MEAN_PLUS_MINUS_SE, 0);

    // Negative control: bare R, SAS, origin, prism, excel, Julia as non-software words
    let neg = "\
        Patients with sleep apnea syndrome (SAS) had a gas constant R = 8.314 and R^2 = 0.72.\n\
        Julia Roberts studied the origin of optical prism dispersion to excel in optics.\n\
        Simple individual randomization was used with complete unweighted integer Likert scores.\n";
    let neg_meta = extract_methods_meta(neg);
    assert_eq!(neg_meta.claimed_tools_mask, 0, "bare non-software tokens triggered tool mask: {neg_meta:?}");
    assert_eq!(neg_meta.design_flags & DESIGN_FLAG_CLUSTER_RCT, 0);
    assert_eq!(neg_meta.non_lattice_flags, 0);
    assert_eq!(neg_meta.has_supp_files, 0);
}

// ============================================================================
// 5. quoted_spans Oracles (FLAG_QUOTED_EXAMPLE)
// ============================================================================

#[test]
fn oracle_quoted_spans_inline_unclosed_recovery_tables_and_negative_control() {
    // Balanced straight, curly double, curly single, and guillemets
    let qtext = "\
        The paper explicitly quoted \"counterfeit consciousness\" and \u{201c}bosom malignancy\u{201d} as examples.\n\
        Another paper cited \u{2018}profound neural network\u{2019} and \u{00ab}colossal information\u{00bb} verbatim.\n";
    let ranges = detect_quoted_example_ranges(qtext);
    assert_eq!(ranges.len(), 4, "expected 4 balanced quotes, got {ranges:?}");
    assert!(ranges.iter().all(|r| r.kind == QuotedKind::InlineQuote));
    let slices: Vec<&str> = ranges
        .iter()
        .map(|r| &qtext[r.byte_start as usize..r.byte_end as usize])
        .collect();
    assert!(slices[0].contains("counterfeit consciousness"));
    assert!(slices[1].contains("bosom malignancy"));
    assert!(slices[2].contains("profound neural network"));
    assert!(slices[3].contains("colossal information"));

    // Unclosed quote MUST NOT swallow the rest of the document across paragraphs!
    let unclosed = "\
        Here is an accidentally \"unclosed opening quote in paragraph one.\n\
        \n\
        Paragraph two is completely normal unquoted scientific prose with real claims.\n\
        Paragraph three is also unquoted.\n";
    let mut unclosed_spans = make_line_spans(unclosed);
    let unclosed_ranges = tag_quoted_spans(unclosed, &mut unclosed_spans);
    assert!(
        unclosed_ranges.is_empty(),
        "unclosed quote should recover cleanly without swallowing document: {unclosed_ranges:?}"
    );
    assert!(
        unclosed_spans
            .iter()
            .all(|s| (s.prov_flags & FLAG_QUOTED_EXAMPLE) == 0)
    );

    // Example-table header marks table body rows as FLAG_QUOTED_EXAMPLE, leaving prose untagged
    let table_doc = "\
        Normal introductory prose discussing lexical forensics.\n\
        \n\
        Tortured Phrase | Expected Phrase\n\
        --- | ---\n\
        counterfeit consciousness | artificial intelligence\n\
        bosom malignancy | breast cancer\n\
        \n\
        Concluding prose after the table is not quoted.\n";
    let mut table_spans = make_line_spans(table_doc);
    let table_ranges = tag_quoted_spans(table_doc, &mut table_spans);
    assert!(
        table_ranges.iter().any(|r| r.kind == QuotedKind::ExampleTable),
        "expected ExampleTable range, got {table_ranges:?}"
    );
    for s in &table_spans {
        let line = &table_doc[s.byte_start as usize..s.byte_end as usize];
        let flagged = (s.prov_flags & FLAG_QUOTED_EXAMPLE) != 0;
        if line.contains("counterfeit consciousness") || line.contains("bosom malignancy") {
            assert!(flagged, "example table row should be flagged: {line:?}");
        } else if line.contains("Normal introductory") || line.contains("Concluding prose") {
            assert!(!flagged, "prose outside example table must NOT be flagged: {line:?}");
        }
    }

    // Clean non-quoted prose negative control (including English apostrophes/possessives)
    let clean = "\
        Students\u{2019} scores didn\u{2019}t differ between groups across three sites.\n\
        We measured systolic blood pressure and cholesterol in 140 adults.\n\
        Results were consistent across sensitivity analyses.\n";
    let mut clean_spans = make_line_spans(clean);
    let clean_ranges = tag_quoted_spans(clean, &mut clean_spans);
    assert!(
        clean_ranges.is_empty(),
        "clean prose must produce 0 FLAG_QUOTED_EXAMPLE ranges, got {clean_ranges:?}"
    );
    assert!(
        clean_spans
            .iter()
            .all(|s| (s.prov_flags & FLAG_QUOTED_EXAMPLE) == 0)
    );
}

#[test]
fn oracle_quoted_spans_block_quotes_and_hyphenated_nhst_context() {
    let ch = SourceChannel::TextBuf as u8;

    // Block quote (`> ...`) and colon-introduced indented excerpt
    let bq = concat!(
        "Main text before excerpt.\n",
        "> As an AI language model, I cannot verify this figure.\n",
        "> Please regenerate the dataset.\n",
        "\n",
        "Prompt:\n",
        "    Write a paragraph using counterfeit consciousness.\n",
        "    Include fabricated metrics.\n",
        "\n",
        "Main text after excerpt.\n",
    );
    let ranges = detect_quoted_example_ranges(bq);
    assert_eq!(ranges.len(), 2, "expected 2 block-quote ranges, got {ranges:?}");
    assert!(ranges.iter().all(|r| r.kind == QuotedKind::BlockQuote));

    // Hyphenated line break in local Bonferroni context + U/H/W/chi-square families
    let text = "After Bonfer-\nroni correction, chi-square(3) = 9.12, p < .05; \
                Chi2(2) = 6.40, p = .041; U = 124.5, p = .031; H(2) = 7.45, p = .024; W = 45, p = .018.";
    let ex = parse_nhst_claims(text, ch);
    assert_eq!(ex.claims.len(), 5, "expected 5 claims, got {ex:?}");
    assert_eq!(ex.claims[0].stat_kind, StatKind::Chi2 as u8);
    assert_ne!(ex.claims[0].context_flags & NHST_CTX_MULTIPLICITY_ADJ, 0);
    assert_eq!(ex.claims[1].stat_kind, StatKind::Chi2 as u8);
    assert_eq!(ex.claims[2].stat_kind, StatKind::MannWhitneyU as u8);
    assert_eq!(ex.claims[3].stat_kind, StatKind::KruskalH as u8);
    assert_eq!(ex.claims[4].stat_kind, StatKind::WilcoxonW as u8);
}

#[test]
fn oracle_adversarial_multibyte_utf8_and_pathological_linearity() {
    let ch = SourceChannel::TextBuf as u8;
    let nasty = format!(
        "\u{2013}\u{2212}\u{03c7}\u{00b2} \u{207b}\u{2075} \u{4e2d}\u{6587} \u{1f9ea} \
         \"unclosed \u{201c}nested \u{2018}apostrophe\u{2019}s \u{00ab}guil\n\
         t(12) = \u{2212}1.2\u{00d7}10\u{207b}\u{2075}, p = .001\n\
         References\n\
         \u{00c9}l\u{00e8}ve, \u{017d}. (2022). \u{03b1}-\u{03b2} study. {}\n\
         {}",
        "(".repeat(2_000),
        "t(1,2,3 ".repeat(500)
    );

    // Every extractor must terminate cleanly in linear time with zero panics on adversarial UTF-8.
    let _ = tokenize_numbers(&nasty, ch);
    let _ = parse_nhst_claims(&nasty, ch);
    let _ = split_references(&nasty);
    let _ = extract_methods_meta(&nasty);
    let _ = detect_quoted_example_ranges(&nasty);
}

// ============================================================================
// 6. Adversarial Code-Review Regression Oracles (P0–P3 Fixes)
// ============================================================================

#[test]
fn regression_canonical_nhst_schema_alpha01_and_pmc_fp_traps() {
    let ch = SourceChannel::RawStreamBuf as u8;

    // P0-1 & P0-2: Canonical ns-core discriminants & alpha = 0.01 detection
    assert_eq!(StatKind::F as u8, NhstStatKind::F as u8);
    assert_eq!(StatKind::Z as u8, NhstStatKind::Z as u8);
    assert_eq!(StatKind::R as u8, NhstStatKind::R as u8);
    assert_eq!(StatKind::Chi2 as u8, NhstStatKind::Chi2 as u8);

    let alpha_ex = parse_nhst_claims(
        "Using a strict \u{03b1} = .01 threshold, we observed t(24) = 2.31, p = .030.",
        ch,
    );
    assert_eq!(alpha_ex.claims.len(), 1);
    assert_ne!(alpha_ex.claims[0].context_flags & NHST_CTX_ALPHA_01, 0);

    // P1-4a: GraphPad Prism variance-equality F immediately preceded by t(...) = ...
    let prism_f = parse_nhst_claims("t(18) = 3.45, F(9, 9) = 1.42, p = 0.003", ch);
    assert_eq!(prism_f.claims.len(), 1);
    assert_eq!(prism_f.claims[0].stat_kind, NhstStatKind::F as u8);
    assert_ne!(
        prism_f.claims[0].context_flags & NHST_CTX_VARIANCE_EQUALITY_F,
        0,
        "Prism variance-equality F preceded by t-clause must be flagged"
    );

    // Levene's test variance-equality F
    let levene_f = parse_nhst_claims(
        "Levene's test for equality of variances was non-significant, F(1, 38) = 0.84, p = .365.",
        ch,
    );
    assert_eq!(levene_f.claims.len(), 1);
    assert_ne!(levene_f.claims[0].context_flags & NHST_CTX_VARIANCE_EQUALITY_F, 0);

    // Negative control: separate ANOVA F after a complete t + p claim must NOT get VARIANCE_EQUALITY_F
    let separate_anova = parse_nhst_claims(
        "Group A differed (t(18) = 3.45, p = 0.003); omnibus ANOVA showed F(2, 30) = 4.12, p = 0.026.",
        ch,
    );
    assert_eq!(separate_anova.claims.len(), 2);
    assert_eq!(
        separate_anova.claims[1].context_flags & NHST_CTX_VARIANCE_EQUALITY_F,
        0,
        "unrelated ANOVA F must not inherit VARIANCE_EQUALITY_F"
    );

    // P1-4b: IPA / GSEA pathway activation z-score
    let ipa_z = parse_nhst_claims(
        "Ingenuity Pathway Analysis (IPA) predicted activation z-score = 2.45, overlap p = 0.001.",
        ch,
    );
    assert_eq!(ipa_z.claims.len(), 1);
    assert_eq!(ipa_z.claims[0].stat_kind, NhstStatKind::Z as u8);
    assert_ne!(ipa_z.claims[0].context_flags & NHST_CTX_PATHWAY_ACTIVATION_Z, 0);

    // P1-4c: Post-hoc pairwise F
    let posthoc_f = parse_nhst_claims(
        "Tukey post-hoc pairwise comparisons following one-way ANOVA F(3, 40) = 5.12, p = 0.004.",
        ch,
    );
    assert_eq!(posthoc_f.claims.len(), 1);
    assert_ne!(posthoc_f.claims[0].context_flags & NHST_CTX_POSTHOC_PAIRWISE, 0);

    // P3-1: source_channel preserved on glued F2,45 and subscript t_24
    let glued = parse_nhst_claims("F2,45 = 4.12, p = .023; t_24 = 2.31, p = .030", ch);
    assert_eq!(glued.claims.len(), 2);
    assert!(glued.numbers.iter().all(|n| n.source_channel == ch));
}

#[test]
fn regression_methods_meta_mice_prefix_needles_r_boundary_and_minimization() {
    // Lab mice paper MUST NOT trigger NON_LATTICE_MULTIPLE_IMPUTATION
    let lab_mice = "Forty male C57BL/6 mice were randomly assigned to treatment or saline. \
                    Energy minimization was performed before docking, and expression was \
                    performed in RNA-seq, analyzed in RCTs, conducted in RPMI, implemented in Rust, \
                    and computed in Real-time.";
    let m = extract_methods_meta(lab_mice);
    assert_eq!(
        m.non_lattice_flags & NON_LATTICE_MULTIPLE_IMPUTATION,
        0,
        "lab mice must not trigger MICE imputation"
    );
    assert_eq!(
        m.claimed_tools_mask & TOOL_MASK_R,
        0,
        "RNA-seq/RCTs/RPMI/Rust/Real-time must not trigger R"
    );
    assert_eq!(
        m.design_flags & DESIGN_FLAG_STRATIFIED_OR_MINIMIZED,
        0,
        "energy minimization must not trigger trial allocation minimization"
    );

    // Positive controls for MICE, SAS 9.4, Excel 2021, Origin 2023, Julia 1.9, trial minimization
    let pos = "Missing data were handled via MICE (also tested with the mice package). \
               Analyses used SAS 9.4, Excel 2021, Origin 2023, and Julia 1.9. \
               Patients were allocated via randomization by minimization.";
    let pm = extract_methods_meta(pos);
    assert_ne!(pm.non_lattice_flags & NON_LATTICE_MULTIPLE_IMPUTATION, 0);
    assert_ne!(pm.claimed_tools_mask & TOOL_MASK_SAS, 0);
    assert_ne!(pm.claimed_tools_mask & TOOL_MASK_EXCEL, 0);
    assert_ne!(pm.claimed_tools_mask & TOOL_MASK_ORIGIN, 0);
    assert_ne!(pm.claimed_tools_mask & TOOL_MASK_JULIA, 0);
    assert_ne!(pm.design_flags & DESIGN_FLAG_STRATIFIED_OR_MINIMIZED, 0);
}

#[test]
fn regression_quoted_spans_guards_and_majority_span_coverage() {
    // Decades (`‘90s`), contractions (`‘tis`, `‘cause`), inch marks (`2" wide`),
    // numeric comparison lines (`> 0.05`, `> 10`), and materials/clinical tables MUST NOT tag!
    let neg_doc = concat!(
        "Music from the \u{2018}90s was popular, \u{2018}cause \u{2018}tis timeless.\n",
        "An unclosed \"board measuring 2\" wide and 4\" long.\n",
        "> 0.05 was considered non-significant.\n",
        "> 10 samples exceeded threshold.\n",
        "\n",
        "Sample | Fabricated Temp | Yield\n",
        "--- | --- | ---\n",
        "A | 450 C | 92%\n",
        "\n",
        "Case Study Cohort | N | Mean\n",
        "--- | --- | ---\n",
        "Site 1 | 40 | 12.3\n",
    );
    let neg_ranges = detect_quoted_example_ranges(neg_doc);
    assert!(
        neg_ranges.is_empty(),
        "expected 0 quoted ranges on negative controls, got: {neg_ranges:?}"
    );

    // Majority-coverage guard: a long prose line with one short quoted word `"control"` must NOT taint the whole span!
    let mixed = "We compared the intervention arm against the \"control\" arm across all twelve clinics.\n\
                 \"counterfeit consciousness\" and \"bosom malignancy\"\n";
    let mut spans = make_line_spans(mixed);
    let _ = tag_quoted_spans(mixed, &mut spans);
    assert_eq!(
        spans[0].prov_flags & FLAG_QUOTED_EXAMPLE,
        0,
        "one short quoted word must not taint an entire prose span"
    );
    assert_ne!(
        spans[1].prov_flags & FLAG_QUOTED_EXAMPLE,
        0,
        "predominantly quoted span must still be tagged FLAG_QUOTED_EXAMPLE"
    );
}

#[test]
fn regression_ref_splitter_linear_wrapped_year_particles_doi_arxiv_and_canonical_hash() {
    // 1. 1,000 repeated "References\n" lines must run in linear time without panic or timeout
    let spam_refs = "References\n".repeat(1_000);
    let spam_res = split_references(&spam_refs);
    assert!(spam_res.section.is_none());

    // 2. Wrapped "2020." year line, semicolon-delimited DOI+PMID, line-broken DOI,
    //    "arXiv 2408.07948", and wrapped "Funding ..." citation line inside numbered refs!
    let numbered_doc = "\
Body text.\n\
\n\
References\n\
1. Smith, J. (2019). Exact bounds.\n\
2020. Continued title line that starts with a year. Nature, 10, 1-9. 10.1038/s41586-020-2649-2;PMID:28580651\n\
2. Doe, A. (2021). Line-broken identifier test.\n\
Funding for reproducible numerical checks in medicine. 10.1038/\n\
s41592-021-01000-1\n\
3. Boschen, I. (2024). Preprint citation format. arXiv preprint 2408.07948\n";
    let num_res = split_references(numbered_doc);
    assert!(num_res.section.is_some());
    assert_eq!(
        num_res.entries.len(),
        3,
        "wrapped 2020. and Funding lines must not split or truncate entries: {:?}",
        num_res.entries
    );
    // Entry 1: canonical author hash + DOI before `;` + PMID after `;`
    assert_eq!(num_res.entries[0].author_hashes[0], hash_author_surname("Smith"));
    assert_ne!(num_res.entries[0].ref_flags & REF_FLAG_HAS_DOI, 0);
    let got_doi0 =
        ((num_res.entries[0].doi_hash_hi as u128) << 64) | (num_res.entries[0].doi_hash_lo as u128);
    assert_eq!(
        got_doi0,
        canonical_doi_hash("10.1038/s41586-020-2649-2").unwrap()
    );
    assert_eq!(num_res.entries[0].pmid, 28_580_651);

    // Entry 2: unwrapped line-broken DOI
    assert_ne!(num_res.entries[1].ref_flags & REF_FLAG_HAS_DOI, 0);
    let got_doi1 =
        ((num_res.entries[1].doi_hash_hi as u128) << 64) | (num_res.entries[1].doi_hash_lo as u128);
    assert_eq!(
        got_doi1,
        canonical_doi_hash("10.1038/s41592-021-01000-1").unwrap()
    );

    // Entry 3: `arXiv preprint 2408.07948`
    assert_ne!(num_res.entries[2].ref_flags & REF_FLAG_HAS_ARXIV, 0);
    assert_eq!(
        num_res.entries[2].arxiv_id_packed,
        ArxivIdPacked::parse("2408.07948").unwrap().0
    );

    // 3. Author-year lowercase particle `van Assen, M.` + publisher line `New York, NY:` not splitting
    let ay_doc = "\
References\n\
van Assen, M. A. L. M. (2016). Statistical reporting.\n\
New York, NY: Academic Press.\n\
de Vries, J. (2020). Exact bounds in tables. Psychometrika, 85, 10-20.\n\
von Neumann, J. (1951). Various techniques. NBS, 12, 36-38.\n";
    let ay_res = split_references(ay_doc);
    assert!(ay_res.section.is_some());
    assert_eq!(ay_res.entries.len(), 3, "city/publisher line must not split entry");
    assert_eq!(
        ay_res.entries[0].author_hashes[0],
        hash_author_surname("van Assen")
    );
}

#[test]
fn regression_tokenizer_labels_dimensions_span_gap_and_sup_linearity() {
    let ch = SourceChannel::TextBuf as u8;

    // P2-4: `mean-1.40`, `z-2.58`, `p.05`, `CI-95` must NOT be swallowed!
    let labels = "Summary: mean-1.40, z-2.58, p.05, CI-95.";
    let toks = tokenize_numbers(labels, ch);
    let mantissas: Vec<i128> = toks.iter().map(|n| n.mantissa_i128()).collect();
    assert_eq!(mantissas, vec![140, 258, 5, 95], "toks={toks:?}");

    // P2-4: `3 × 10–15 cm` and `3 × 10-15 cm` must NOT parse as `3e-15`!
    let dims = "Dimensions: 3 \u{00d7} 10\u{2013}15 cm and 3 \u{00d7} 10-15 cm.";
    let dtoks = tokenize_numbers(dims, ch);
    let dmantissas: Vec<i128> = dtoks.iter().map(|n| n.mantissa_i128()).collect();
    assert_eq!(dmantissas, vec![3, 10, 15, 3, 10, 15], "dtoks={dtoks:?}");
    assert!(dtoks.iter().all(|n| (n.num_flags & NUM_FLAG_SCI_NOTATION) == 0));

    // P2-6: `find_span_id` returns ABSENT_SPAN_ID when spans empty or past end, and binds gap to next span
    let empty_toks = tokenize_numbers("42", ch);
    assert_eq!(empty_toks[0].span_id, ABSENT_SPAN_ID);

    let gap_text = "aaa 42 bbb 99";
    let spans = vec![
        SpanRec {
            span_id: 10,
            block_id: 0,
            page_idx: 2,
            byte_start: 0,
            byte_end: 3,
            raw_start: 0,
            raw_end: 3,
            ocr_start: 0,
            ocr_end: 0,
            font_id: 0,
            rgba: 0,
            prov_flags: 0,
            bbox: [0.0, 0.0, 10.0, 10.0],
            font_pt: 10.0,
            render_mode: 0,
            script_role: 0,
            _reserved: [0; 2],
        },
        SpanRec {
            span_id: 11,
            block_id: 0,
            page_idx: 2,
            byte_start: 7,
            byte_end: 10,
            raw_start: 7,
            raw_end: 10,
            ocr_start: 0,
            ocr_end: 0,
            font_id: 0,
            rgba: 0,
            prov_flags: 0,
            bbox: [0.0, 0.0, 10.0, 10.0],
            font_pt: 10.0,
            render_mode: 0,
            script_role: 0,
            _reserved: [0; 2],
        },
    ];
    let gap_toks = tokenize_numbers_in_spans(gap_text, &spans, ch);
    assert_eq!(gap_toks.len(), 2);
    // `42` at offset 4 lies in gap between span 10 and span 11 -> binds to next span 11 (never 0!)
    assert_eq!(gap_toks[0].span_id, 11);
    // `99` at offset 11 lies past all spans -> ABSENT_SPAN_ID (never 0!)
    assert_eq!(gap_toks[1].span_id, ABSENT_SPAN_ID);

    // P2-3: Repeated unclosed `10<sup> ` must run in linear time with zero allocation blowup
    let sup_dos = "t(10) = 1.2 \u{00d7} 10<sup> ".repeat(2_000);
    let _ = parse_nhst_claims(&sup_dos, ch);
}
