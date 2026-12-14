//! Direct-oracle verification suite for Pillar 4 — Corpus-Wide Figure, Vector Plot,
//! Raster Partial-Crop, and Numeric Table Reuse Engine (`ns-audit::corpus_reuse`).
//!
//! Every test constructs deterministic in-memory fixtures (zero external files, zero panics or
//! unwraps) and verifies True-Positive detection, 0-False-Positive negative controls,
//! ubiquitous-boilerplate suppression, preprint-duplicate suppression, and order-independent
//! determinism.

use std::io::Cursor;

use ns_audit::corpus_reuse::{
    CorpusReuseConfig, CorpusShardError, DETECTOR_DATA_TABLE_REUSE,
    DETECTOR_RASTER_CROSS_PAPER_PARTIAL, DocReuseEntry, NSSG_MAGIC, ReuseShardRecord,
    audit_corpus_reuse, build_table_column_signature, decode_reuse_shard_stream,
    decode_reuse_shard_zstd, derive_cluster_id, encode_reuse_shard_zstd, extract_title_shingles,
    is_same_or_duplicate_paper,
};
use ns_audit::raster::{
    DETECTOR_RASTER_PANEL_DUPLICATION, RasterAuditConfig, RasterInput, RasterKeypoint,
    RasterKeypointBank, audit_raster_document, build_panel_signature, photo_like_subrect,
};
use ns_audit::vector::reuse_and_charts::{build_curve_signature, build_scatter_signature};
use ns_audit::vector::{DETECTOR_VECTOR_CURVE_REUSE, DETECTOR_VECTOR_SCATTER_REUSE};
use ns_core::ids::{DocId, RunId, ScopeKind};
use ns_core::verdict::{EpistemicClass, VerdictKind};

#[derive(Copy, Clone)]
struct Lcg(u64);

impl Lcg {
    fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1))
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0
    }

    fn next_f32(&mut self) -> f32 {
        ((self.next_u64() >> 40) as f32) / ((1u32 << 24) as f32)
    }

    fn next_gauss(&mut self) -> f32 {
        let mut s = 0.0_f32;
        for _ in 0..12 {
            s += self.next_f32();
        }
        s - 6.0
    }
}

fn synth_micrograph(w: usize, h: usize, seed: u64, noise_sigma: f32) -> Vec<u8> {
    let mut rng = Lcg::new(seed);
    let n_blobs = ((w * h) / 220).clamp(24, 320);
    let mut blobs = Vec::with_capacity(n_blobs);
    for _ in 0..n_blobs {
        let cx = rng.next_f32() * (w as f32);
        let cy = rng.next_f32() * (h as f32);
        let r = 2.0 + rng.next_f32() * 6.0;
        let amp = (rng.next_f32() * 2.0 - 1.0) * 75.0;
        blobs.push((cx, cy, r * r, amp));
    }

    let phase1 = rng.next_f32() * core::f32::consts::TAU;
    let phase2 = rng.next_f32() * core::f32::consts::TAU;
    let mut img = vec![0u8; w * h];
    for y in 0..h {
        let yf = y as f32;
        for x in 0..w {
            let xf = x as f32;
            let mut val = 128.0
                + 14.0 * libm::sinf(xf * 0.09 + phase1) * libm::cosf(yf * 0.07 + phase2)
                + 8.0 * libm::sinf((xf + yf) * 0.23 + phase1);
            for &(cx, cy, r2, amp) in &blobs {
                let dx = xf - cx;
                let dy = yf - cy;
                let d2 = dx * dx + dy * dy;
                if d2 < 9.0 * r2 {
                    val += amp * libm::expf(-d2 / (2.0 * r2));
                }
            }
            val += rng.next_gauss() * noise_sigma;
            img[y * w + x] = val.round().clamp(12.0, 244.0) as u8;
        }
    }
    img
}

fn make_raster_input<'a>(
    fig_id: u32,
    page_idx: u32,
    w: usize,
    h: usize,
    gray: &'a [u8],
) -> RasterInput<'a> {
    let hash = *blake3::hash(gray).as_bytes();
    RasterInput {
        fig_id,
        page_idx,
        bbox: [40.0, 40.0, 40.0 + w as f32, 40.0 + h as f32],
        orig_width: w as u32,
        orig_height: h as u32,
        width: w as u32,
        height: h as u32,
        xobj_blake3: hash,
        gray,
        is_photo_like: true,
        is_jpeg: false,
        has_photoshop_8bim: false,
        has_adobe_app14: false,
        has_gimp_or_editor_comment: false,
        dqt_count: 0,
        dqt_hash: 0,
        est_quality_luma: 0,
    }
}

fn blank_entry(doc_id: DocId, seed_tag: &str) -> DocReuseEntry {
    let content_blake3 = *blake3::hash(seed_tag.as_bytes()).as_bytes();
    let mut title_text = String::new();
    for i in 0..20usize {
        if i > 0 {
            title_text.push(' ');
        }
        title_text.push_str(&format!("{seed_tag}tok{i}"));
    }
    DocReuseEntry {
        doc_id,
        content_blake3,
        title_shingles: extract_title_shingles(&title_text),
        curve_signatures: Vec::new(),
        scatter_signatures: Vec::new(),
        panel_signatures: Vec::new(),
        keypoint_banks: Vec::new(),
        table_columns: Vec::new(),
    }
}

// ============================================================================
// 1. Cross-Paper Vector Curve Reuse (DETECTOR_VECTOR_CURVE_REUSE = 603)
// ============================================================================

#[test]
fn oracle_cross_paper_vector_curve_reuse_tp_and_clean_zero_fp() {
    let mut curve_a_pts: Vec<[f32; 2]> = Vec::with_capacity(48);
    let mut curve_b_pts: Vec<[f32; 2]> = Vec::with_capacity(48);
    let mut curve_c_pts: Vec<[f32; 2]> = Vec::with_capacity(48);

    for i in 0..48usize {
        let t = (i as f32) / 47.0;
        let x = 50.0 + 180.0 * t;
        let y = 120.0
            + 55.0 * libm::sinf(t * 11.0)
            + 28.0 * libm::cosf(t * 19.0 + 0.6)
            + 18.0 * libm::sinf(t * 27.0 + 1.1);
        curve_a_pts.push([x, y]);
        // Shifted + scaled affine copy in Doc B.
        curve_b_pts.push([1.75 * x + 42.0, 0.65 * y + 115.0]);

        // Completely distinct waveform in Doc C.
        let yc = 140.0
            + 48.0 * libm::cosf(t * 7.5 + 1.4)
            - 35.0 * libm::sinf(t * 15.0 + 0.2)
            + 22.0 * libm::cosf(t * 23.0 + 2.1);
        curve_c_pts.push([60.0 + 160.0 * t, yc]);
    }

    let doc_a = DocId(101);
    let doc_b = DocId(202);
    let doc_c = DocId(303);

    let sig_a = build_curve_signature(doc_a, 1, [40.0, 40.0, 260.0, 260.0], &curve_a_pts);
    let sig_b = build_curve_signature(doc_b, 3, [80.0, 80.0, 500.0, 320.0], &curve_b_pts);
    let sig_c = build_curve_signature(doc_c, 2, [40.0, 40.0, 260.0, 260.0], &curve_c_pts);
    assert!(sig_a.is_some() && sig_b.is_some() && sig_c.is_some());

    let mut entry_a = blank_entry(doc_a, "curve-doc-a");
    let mut entry_b = blank_entry(doc_b, "curve-doc-b");
    let mut entry_c = blank_entry(doc_c, "curve-doc-c");
    if let Some(s) = sig_a {
        entry_a.curve_signatures.push(s);
    }
    if let Some(s) = sig_b {
        entry_b.curve_signatures.push(s);
    }
    if let Some(s) = sig_c {
        entry_c.curve_signatures.push(s);
    }

    let cfg = CorpusReuseConfig {
        run_id: RunId(801),
        ..CorpusReuseConfig::default()
    };
    let rep_fwd = audit_corpus_reuse(&[entry_a.clone(), entry_b.clone(), entry_c.clone()], &cfg);
    let rep_rev = audit_corpus_reuse(&[entry_c, entry_b, entry_a], &cfg);

    assert_eq!(rep_fwd, rep_rev, "corpus audit must be 100% input-order independent");
    assert_eq!(rep_fwd.docs_indexed, 3);
    assert_eq!(rep_fwd.cross_curve_matches, 1);
    assert_eq!(rep_fwd.findings.len(), 1);

    let f = &rep_fwd.findings[0];
    assert_eq!(f.detector_id, DETECTOR_VECTOR_CURVE_REUSE);
    assert_eq!(f.scope_kind, ScopeKind::Collection);
    assert_eq!(f.scope_id, derive_cluster_id(doc_a, doc_b));
    assert_eq!(f.epistemic_class, EpistemicClass::AdvisoryReview);
    assert_eq!(f.verdict, VerdictKind::Inconsistent);
    assert!(f.witness_blob.starts_with(b"CCRV"));
    assert_eq!(f.witness_blob.len(), 31);
    assert_eq!(rep_fwd.pair_doc_ids, vec![(f.finding_id, doc_a, doc_b)]);
}

// ============================================================================
// 2. Cross-Paper Vector Scatter Reuse (DETECTOR_VECTOR_SCATTER_REUSE = 604)
// ============================================================================

#[test]
fn oracle_cross_paper_vector_scatter_reuse_outlier_drop_tp_and_clean_zero_fp() {
    let mut rng_a = Lcg::new(404);
    let mut pts_a: Vec<[f32; 2]> = Vec::with_capacity(24);
    for _ in 0..22 {
        let x = 50.0 + rng_a.next_f32() * 140.0;
        let y = 60.0 + rng_a.next_f32() * 120.0;
        pts_a.push([x, y]);
    }
    // Add 2 extreme outliers to Doc A that will be deleted in Doc B.
    pts_a.push([235.0, 215.0]);
    pts_a.push([22.0, 210.0]);

    // Doc B drops the 2 extreme outliers AND applies affine rescaling.
    let pts_b: Vec<[f32; 2]> = pts_a[..22]
        .iter()
        .map(|&[x, y]| [2.1 * x + 35.0, 0.8 * y + 70.0])
        .collect();

    let mut rng_c = Lcg::new(909);
    let mut pts_c: Vec<[f32; 2]> = Vec::with_capacity(24);
    for _ in 0..24 {
        pts_c.push([50.0 + rng_c.next_f32() * 150.0, 50.0 + rng_c.next_f32() * 150.0]);
    }

    let doc_a = DocId(1101);
    let doc_b = DocId(1102);
    let doc_c = DocId(1103);

    let sig_a = build_scatter_signature(doc_a, 0, [10.0, 10.0, 250.0, 250.0], &pts_a);
    let sig_b = build_scatter_signature(doc_b, 2, [10.0, 10.0, 600.0, 300.0], &pts_b);
    let sig_c = build_scatter_signature(doc_c, 1, [10.0, 10.0, 250.0, 250.0], &pts_c);
    assert!(sig_a.is_some() && sig_b.is_some() && sig_c.is_some());

    let mut entry_a = blank_entry(doc_a, "scatter-doc-a");
    let mut entry_b = blank_entry(doc_b, "scatter-doc-b");
    let mut entry_c = blank_entry(doc_c, "scatter-doc-c");
    if let Some(s) = sig_a {
        entry_a.scatter_signatures.push(s);
    }
    if let Some(s) = sig_b {
        entry_b.scatter_signatures.push(s);
    }
    if let Some(s) = sig_c {
        entry_c.scatter_signatures.push(s);
    }

    let cfg = CorpusReuseConfig {
        run_id: RunId(802),
        ..CorpusReuseConfig::default()
    };
    let rep = audit_corpus_reuse(&[entry_a, entry_b, entry_c], &cfg);

    assert_eq!(rep.cross_scatter_matches, 1);
    assert_eq!(rep.findings.len(), 1);
    let f = &rep.findings[0];
    assert_eq!(f.detector_id, DETECTOR_VECTOR_SCATTER_REUSE);
    assert_eq!(f.scope_kind, ScopeKind::Collection);
    assert_eq!(f.scope_id, derive_cluster_id(doc_a, doc_b));
    assert_eq!(f.epistemic_class, EpistemicClass::AdvisoryReview);
    assert_eq!(f.verdict, VerdictKind::Inconsistent);
    assert!(f.witness_blob.starts_with(b"CSCT"));
    assert_eq!(f.witness_blob.len(), 34);
    assert_eq!(rep.pair_doc_ids, vec![(f.finding_id, doc_a, doc_b)]);
}

// ============================================================================
// 3. Cross-Paper Raster Panel Duplication (700) + Ubiquitous Logo 0-FP
// ============================================================================

#[test]
fn oracle_cross_paper_raster_panel_mirror_invert_tp_and_ubiquitous_logo_zero_fp() {
    let pw = 120usize;
    let ph = 120usize;
    let panel_a = synth_micrograph(pw, ph, 7001, 6.0);
    assert!(photo_like_subrect(&panel_a, pw, 0, 0, pw, ph));

    // Horizontally mirrored + contrast-inverted copy in Doc B.
    let mut panel_b = vec![0u8; pw * ph];
    for y in 0..ph {
        for x in 0..pw {
            panel_b[y * pw + (pw - 1 - x)] = 255u8.saturating_sub(panel_a[y * pw + x]);
        }
    }

    // Independent clean micrograph in Doc C.
    let panel_c = synth_micrograph(pw, ph, 7002, 6.0);

    // Ubiquitous publisher emblem embedded identically across 15 docs.
    let logo = synth_micrograph(pw, ph, 7777, 5.0);

    let doc_a = DocId(2001);
    let doc_b = DocId(2002);
    let doc_c = DocId(2003);

    let mut entries = Vec::new();

    let inp_a = make_raster_input(1, 0, pw, ph, &panel_a);
    let inp_b = make_raster_input(2, 4, pw, ph, &panel_b);
    let inp_c = make_raster_input(3, 1, pw, ph, &panel_c);

    let sig_a = build_panel_signature(doc_a, &inp_a, [0, 0, pw as u32, ph as u32]);
    let sig_b = build_panel_signature(doc_b, &inp_b, [0, 0, pw as u32, ph as u32]);
    let sig_c = build_panel_signature(doc_c, &inp_c, [0, 0, pw as u32, ph as u32]);
    assert!(sig_a.is_some() && sig_b.is_some() && sig_c.is_some());

    let mut entry_a = blank_entry(doc_a, "panel-doc-a");
    let mut entry_b = blank_entry(doc_b, "panel-doc-b");
    let mut entry_c = blank_entry(doc_c, "panel-doc-c");
    if let Some(s) = sig_a {
        entry_a.panel_signatures.push(s);
    }
    if let Some(s) = sig_b {
        entry_b.panel_signatures.push(s);
    }
    if let Some(s) = sig_c {
        entry_c.panel_signatures.push(s);
    }
    entries.push(entry_a);
    entries.push(entry_b);
    entries.push(entry_c);

    // Add 15 documents all carrying the same publisher logo XObject.
    for k in 0..15u128 {
        let logo_doc = DocId(2500 + k);
        let inp_logo = make_raster_input(10 + k as u32, 0, pw, ph, &logo);
        let mut e = blank_entry(logo_doc, &format!("logo-doc-{k}"));
        if let Some(s) = build_panel_signature(logo_doc, &inp_logo, [0, 0, pw as u32, ph as u32]) {
            e.panel_signatures.push(s);
        }
        entries.push(e);
    }

    let cfg = CorpusReuseConfig {
        run_id: RunId(803),
        ..CorpusReuseConfig::default()
    };
    let rep = audit_corpus_reuse(&entries, &cfg);

    assert_eq!(
        rep.cross_panel_matches, 1,
        "expected exactly 1 mirrored+inverted panel match and 0 logo FPs, got {}",
        rep.cross_panel_matches
    );
    assert_eq!(rep.findings.len(), 1);
    let f = &rep.findings[0];
    assert_eq!(f.detector_id, DETECTOR_RASTER_PANEL_DUPLICATION);
    assert_eq!(f.scope_kind, ScopeKind::Collection);
    assert_eq!(f.scope_id, derive_cluster_id(doc_a, doc_b));
    assert_eq!(f.epistemic_class, EpistemicClass::AdvisoryReview);
    assert_eq!(f.verdict, VerdictKind::Inconsistent);
    assert!(f.witness_blob.starts_with(b"CPAN"));
    assert_eq!(f.witness_blob.len(), 33);
    // Witness layout: 4 (magic) + 8 (doc_a) + 8 (doc_b) + 4 (page_a) + 4 (page_b) + 1 (tcode)
    let transform_code = f.witness_blob[28];
    assert_eq!(
        transform_code & 0x08,
        0x08,
        "expected contrast-inverted bit in CPAN witness"
    );
    assert_eq!(rep.pair_doc_ids, vec![(f.finding_id, doc_a, doc_b)]);
}

// ============================================================================
// 4. Cross-Paper Raster Partial-Crop Reuse (705)
// ============================================================================

#[test]
fn oracle_cross_paper_raster_partial_crop_reuse_tp_and_clean_zero_fp() {
    let w = 320usize;
    let h = 240usize;
    let img_a = synth_micrograph(w, h, 8101, 7.0);
    let mut img_b = synth_micrograph(w, h, 8102, 7.0);
    let img_c = synth_micrograph(w, h, 8103, 7.0);

    // Embed a 120×120 textured sub-crop from Doc A (36, 28) into Doc B at (148, 86).
    let crop = 120usize;
    let src_x = 36usize;
    let src_y = 28usize;
    let dst_x = 148usize;
    let dst_y = 86usize;
    for dy in 0..crop {
        for dx in 0..crop {
            img_b[(dst_y + dy) * w + (dst_x + dx)] = img_a[(src_y + dy) * w + (src_x + dx)];
        }
    }

    let doc_a = DocId(3001);
    let doc_b = DocId(3002);
    let doc_c = DocId(3003);

    let rcfg = RasterAuditConfig {
        run_id: RunId(804),
        ..RasterAuditConfig::default()
    };
    let rep_a = audit_raster_document(doc_a, &[make_raster_input(1, 0, w, h, &img_a)], &rcfg);
    let rep_b = audit_raster_document(doc_b, &[make_raster_input(2, 2, w, h, &img_b)], &rcfg);
    let rep_c = audit_raster_document(doc_c, &[make_raster_input(3, 1, w, h, &img_c)], &rcfg);

    assert!(!rep_a.keypoint_banks.is_empty());
    assert!(!rep_b.keypoint_banks.is_empty());
    assert!(!rep_c.keypoint_banks.is_empty());

    let mut entry_a = blank_entry(doc_a, "partial-doc-a");
    entry_a.panel_signatures = rep_a.panel_signatures;
    entry_a.keypoint_banks = rep_a.keypoint_banks;

    let mut entry_b = blank_entry(doc_b, "partial-doc-b");
    entry_b.panel_signatures = rep_b.panel_signatures;
    entry_b.keypoint_banks = rep_b.keypoint_banks;

    let mut entry_c = blank_entry(doc_c, "partial-doc-c");
    entry_c.panel_signatures = rep_c.panel_signatures;
    entry_c.keypoint_banks = rep_c.keypoint_banks;

    let cfg = CorpusReuseConfig {
        run_id: RunId(804),
        ..CorpusReuseConfig::default()
    };
    let rep = audit_corpus_reuse(&[entry_a, entry_b, entry_c], &cfg);

    assert_eq!(rep.cross_panel_matches, 0, "partial crop must not fire whole-panel 700");
    assert_eq!(
        rep.cross_partial_matches, 1,
        "expected exactly 1 partial-crop match (705) on 120x120 embedded crop"
    );
    assert_eq!(rep.findings.len(), 1);
    let f = &rep.findings[0];
    assert_eq!(f.detector_id, DETECTOR_RASTER_CROSS_PAPER_PARTIAL);
    assert_eq!(f.scope_kind, ScopeKind::Collection);
    assert_eq!(f.scope_id, derive_cluster_id(doc_a, doc_b));
    assert_eq!(f.epistemic_class, EpistemicClass::AdvisoryReview);
    assert_eq!(f.verdict, VerdictKind::Inconsistent);
    assert!(f.witness_blob.starts_with(b"CKPT"));
    assert_eq!(f.witness_blob.len(), 36);
    assert_eq!(f.witness_blob[28], 0, "expected photo channel is_plot == 0");
    assert_eq!(rep.pair_doc_ids, vec![(f.finding_id, doc_a, doc_b)]);
}

// ============================================================================
// 5. Cross-Paper Numeric Table Column Reuse (706) + Leaderboard + Preprint Guards
// ============================================================================

#[test]
fn oracle_cross_paper_table_column_exact_and_affine_tp_plus_leaderboard_and_preprint_zero_fp() {
    let base_vals = [14.23, 27.81, 19.04, 33.65, 22.17, 41.92, 16.58, 29.40, 37.11, 18.76];
    let base_decs = [2u8; 10];

    // Affinely rescaled column: y = 2.5 * x + 10.0.
    let rescaled_vals: Vec<f64> = base_vals.iter().map(|&x| 2.5 * x + 10.0).collect();
    let rescaled_decs = [3u8; 10];

    // Clean unrelated column.
    let clean_vals = [88.14, 12.67, 54.92, 71.03, 19.45, 63.28, 44.71, 91.56, 28.39, 57.82];
    let clean_decs = [2u8; 10];

    // Ubiquitous benchmark leaderboard column repeated across 10 docs.
    let bench_vals = [71.42, 76.85, 81.19, 83.64, 85.27, 86.91, 88.34, 89.72, 90.15, 91.48];
    let bench_decs = [2u8; 10];

    let doc_a = DocId(4001);
    let doc_b = DocId(4002); // Exact recycled column
    let doc_c = DocId(4003); // Clean unrelated column
    let doc_d = DocId(4004); // Affinely rescaled 2.5*x + 10 column
    let doc_preprint = DocId(4005); // Same paper preprint (identical title/abstract shingles)

    let shared_abstract = "Comprehensive evaluation of neural molecular dynamics potentials across transition metal catalysts demonstrating improved energy conservation and force fidelity under periodic boundary conditions with active learning sampling strategies across benchmark datasets";

    let mut entry_a = blank_entry(doc_a, "table-doc-a");
    entry_a.title_shingles = extract_title_shingles(shared_abstract);
    let mut entry_b = blank_entry(doc_b, "table-doc-b");
    let mut entry_c = blank_entry(doc_c, "table-doc-c");
    let mut entry_d = blank_entry(doc_d, "table-doc-d");

    let mut entry_preprint = blank_entry(doc_preprint, "table-doc-a-v2-preprint");
    entry_preprint.title_shingles = extract_title_shingles(&format!(
        "{shared_abstract} Revised manuscript version two with minor formatting updates."
    ));
    assert!(is_same_or_duplicate_paper(&entry_a, &entry_preprint, 0.40));

    let col_a = build_table_column_signature(doc_a, 1, 2, 1, &base_vals, &base_decs);
    let col_b = build_table_column_signature(doc_b, 2, 4, 3, &base_vals, &base_decs);
    let col_c = build_table_column_signature(doc_c, 1, 1, 2, &clean_vals, &clean_decs);
    let col_d = build_table_column_signature(doc_d, 3, 5, 2, &rescaled_vals, &rescaled_decs);
    let col_pre = build_table_column_signature(doc_preprint, 1, 2, 1, &base_vals, &base_decs);
    assert!(
        col_a.is_some()
            && col_b.is_some()
            && col_c.is_some()
            && col_d.is_some()
            && col_pre.is_some()
    );

    // Affine invariance oracle: `shape_key` must match identically under `2.5 * x + 10`.
    if let (Some(sa), Some(sd)) = (&col_a, &col_d) {
        assert_eq!(sa.shape_key, sd.shape_key);
        assert_ne!(sa.exact_digest, sd.exact_digest);
    }

    if let Some(c) = col_a {
        entry_a.table_columns.push(c);
    }
    if let Some(c) = col_b {
        entry_b.table_columns.push(c);
    }
    if let Some(c) = col_c {
        entry_c.table_columns.push(c);
    }
    if let Some(c) = col_d {
        entry_d.table_columns.push(c);
    }
    if let Some(c) = col_pre {
        entry_preprint.table_columns.push(c);
    }

    let mut entries = vec![entry_a, entry_b, entry_c, entry_d, entry_preprint];

    // Add 10 papers sharing the same ubiquitous benchmark leaderboard column.
    for k in 0..10u128 {
        let bench_doc = DocId(4500 + k);
        let mut e = blank_entry(bench_doc, &format!("bench-doc-{k}"));
        if let Some(c) = build_table_column_signature(bench_doc, 1, 3, 2, &bench_vals, &bench_decs) {
            e.table_columns.push(c);
        }
        entries.push(e);
    }

    let cfg = CorpusReuseConfig {
        run_id: RunId(805),
        ..CorpusReuseConfig::default()
    };
    let rep = audit_corpus_reuse(&entries, &cfg);

    // Expect:
    // - (doc_a, doc_b): exact (mode 0)
    // - (doc_a, doc_d): affine (mode 1)
    // - (doc_b, doc_d): affine (mode 1)
    // - (doc_b, doc_preprint): exact (mode 0) -- doc_b is a DIFFERENT paper from preprint!
    // - (doc_d, doc_preprint): affine (mode 1)
    // And STRICTLY ZERO matches for:
    // - (doc_a, doc_preprint) (preprint guard!)
    // - any pair involving doc_c (clean!)
    // - any pair among the 10 benchmark leaderboard docs (`10 > max_table_bucket_docs = 6`!)
    let pairs: Vec<(DocId, DocId)> = rep.pair_doc_ids.iter().map(|&(_, a, b)| (a, b)).collect();
    assert!(pairs.contains(&(doc_a, doc_b)), "missing exact match (doc_a, doc_b)");
    assert!(pairs.contains(&(doc_a, doc_d)), "missing affine match (doc_a, doc_d)");
    assert!(
        !pairs.contains(&(doc_a, doc_preprint)),
        "preprint duplicate (doc_a, doc_preprint) must be suppressed"
    );
    assert!(
        !pairs.iter().any(|&(a, b)| a == doc_c || b == doc_c),
        "clean doc_c must produce 0 FPs"
    );
    assert!(
        !pairs.iter().any(|&(a, b)| a.0 >= 4500 || b.0 >= 4500),
        "ubiquitous 10-doc benchmark leaderboard must produce 0 FPs"
    );

    // Check binary witness modes for (doc_a, doc_b) == 0 and (doc_a, doc_d) == 1.
    let mut saw_exact_ab = false;
    let mut saw_affine_ad = false;
    for (f, &(_, da, db)) in rep.findings.iter().zip(rep.pair_doc_ids.iter()) {
        assert_eq!(f.detector_id, DETECTOR_DATA_TABLE_REUSE);
        assert_eq!(f.scope_kind, ScopeKind::Collection);
        assert_eq!(f.epistemic_class, EpistemicClass::AdvisoryReview);
        assert_eq!(f.verdict, VerdictKind::Inconsistent);
        assert!(f.witness_blob.starts_with(b"CTBL"));
        assert_eq!(f.witness_blob.len(), 33);
        // Layout: 4 (magic) + 8 (doc_a) + 8 (doc_b) + 4 (page_a) + 4 (page_b) + 2 (len) + 1 (mode) + 2 (r_q16)
        let mode = f.witness_blob[30];
        if (da, db) == (doc_a, doc_b) {
            assert_eq!(mode, 0, "expected mode=0 exact match for (doc_a, doc_b)");
            saw_exact_ab = true;
        }
        if (da, db) == (doc_a, doc_d) {
            assert_eq!(mode, 1, "expected mode=1 affine match for (doc_a, doc_d)");
            saw_affine_ad = true;
        }
    }
    assert!(saw_exact_ab && saw_affine_ad);
}

#[test]
fn oracle_table_column_signature_rejects_trivial_and_boilerplate_columns() {
    let doc = DocId(5001);

    // Too short (< 8 values)
    assert!(build_table_column_signature(doc, 1, 0, 0, &[1.2, 3.4, 5.6, 7.8, 9.1, 2.3, 4.5], &[1; 7]).is_none());

    // Too few distinct values (< 5)
    assert!(
        build_table_column_signature(
            doc,
            1,
            0,
            0,
            &[1.23, 2.34, 1.23, 3.45, 2.34, 1.23, 4.56, 3.45],
            &[2; 8]
        )
        .is_none()
    );

    // Pure arithmetic progression
    assert!(
        build_table_column_signature(
            doc,
            1,
            0,
            0,
            &[10.5, 11.5, 12.5, 13.5, 14.5, 15.5, 16.5, 17.5],
            &[1; 8]
        )
        .is_none()
    );

    // Year sequence
    assert!(
        build_table_column_signature(
            doc,
            1,
            0,
            0,
            &[2015.0, 2018.0, 2016.0, 2021.0, 2019.0, 2023.0, 2017.0, 2022.0],
            &[0; 8]
        )
        .is_none()
    );

    // Index sequence 1..=8
    assert!(
        build_table_column_signature(
            doc,
            1,
            0,
            0,
            &[1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0],
            &[0; 8]
        )
        .is_none()
    );

    // Trivial small integers
    assert!(
        build_table_column_signature(
            doc,
            1,
            0,
            0,
            &[2.0, 7.0, 4.0, 9.0, 1.0, 6.0, 11.0, 3.0],
            &[0; 8]
        )
        .is_none()
    );

    // Wide-range non-multiple-of-5 integer column SHOULD pass!
    assert!(
        build_table_column_signature(
            doc,
            1,
            0,
            0,
            &[123.0, 417.0, 289.0, 531.0, 642.0, 198.0, 754.0, 311.0],
            &[0; 8]
        )
        .is_some()
    );
}

#[test]
fn oracle_exact_whole_image_copy_emits_700_and_suppresses_duplicate_705() {
    let w = 200usize;
    let h = 200usize;
    let img = synth_micrograph(w, h, 9301, 6.0);

    let doc_a = DocId(6001);
    let doc_b = DocId(6002);
    let rcfg = RasterAuditConfig {
        run_id: RunId(806),
        ..RasterAuditConfig::default()
    };
    let rep_a = audit_raster_document(doc_a, &[make_raster_input(1, 0, w, h, &img)], &rcfg);
    let rep_b = audit_raster_document(doc_b, &[make_raster_input(2, 1, w, h, &img)], &rcfg);

    let mut entry_a = blank_entry(doc_a, "exact-whole-a");
    entry_a.panel_signatures = rep_a.panel_signatures;
    entry_a.keypoint_banks = rep_a.keypoint_banks;

    let mut entry_b = blank_entry(doc_b, "exact-whole-b");
    entry_b.panel_signatures = rep_b.panel_signatures;
    entry_b.keypoint_banks = rep_b.keypoint_banks;

    let cfg = CorpusReuseConfig {
        run_id: RunId(806),
        ..CorpusReuseConfig::default()
    };
    let rep = audit_corpus_reuse(&[entry_a, entry_b], &cfg);
    assert_eq!(rep.cross_panel_matches, 1, "exact whole image must fire 700");
    assert_eq!(
        rep.cross_partial_matches, 0,
        "whole-panel match must suppress duplicate 705 on the same figure pair"
    );
}

#[test]
fn oracle_cross_paper_mirrored_partial_crop_reuse_fires_705() {
    let w = 320usize;
    let h = 240usize;
    let img_a = synth_micrograph(w, h, 9401, 7.0);
    let mut img_b = synth_micrograph(w, h, 9402, 7.0);

    // Horizontally mirror a 120×120 textured sub-crop from Doc A into Doc B.
    let crop = 120usize;
    let src_x = 40usize;
    let src_y = 32usize;
    let dst_x = 152usize;
    let dst_y = 84usize;
    for dy in 0..crop {
        for dx in 0..crop {
            img_b[(dst_y + dy) * w + (dst_x + (crop - 1 - dx))] =
                img_a[(src_y + dy) * w + (src_x + dx)];
        }
    }

    let doc_a = DocId(6101);
    let doc_b = DocId(6102);
    let rcfg = RasterAuditConfig {
        run_id: RunId(807),
        ..RasterAuditConfig::default()
    };
    let rep_a = audit_raster_document(doc_a, &[make_raster_input(1, 0, w, h, &img_a)], &rcfg);
    let rep_b = audit_raster_document(doc_b, &[make_raster_input(2, 3, w, h, &img_b)], &rcfg);

    let mut entry_a = blank_entry(doc_a, "mirror-crop-a");
    entry_a.panel_signatures = rep_a.panel_signatures;
    entry_a.keypoint_banks = rep_a.keypoint_banks;

    let mut entry_b = blank_entry(doc_b, "mirror-crop-b");
    entry_b.panel_signatures = rep_b.panel_signatures;
    entry_b.keypoint_banks = rep_b.keypoint_banks;

    let cfg = CorpusReuseConfig {
        run_id: RunId(807),
        ..CorpusReuseConfig::default()
    };
    let rep = audit_corpus_reuse(&[entry_a, entry_b], &cfg);
    assert_eq!(rep.cross_partial_matches, 1);
    let f = &rep.findings[0];
    assert_eq!(f.detector_id, DETECTOR_RASTER_CROSS_PAPER_PARTIAL);
    assert_eq!(f.witness_blob[29], 1, "expected flipH view_mode == 1");
}

// ============================================================================
// 6. Pre-PMC Guard #2: Page-0 Masthead / Publisher Logo Suppression (700)
// ============================================================================

#[test]
fn oracle_page0_masthead_logo_suppression_preserves_legitimate_page0_photo_panels() {
    let cfg = CorpusReuseConfig {
        run_id: RunId(808),
        ..CorpusReuseConfig::default()
    };

    // Case A: Small page-0 badge (64x64, height < 90.0) duplicated on page 0 -> SUPPRESSED
    let badge = synth_micrograph(64, 64, 9501, 6.0);
    let mut e_small_a = blank_entry(DocId(7001), "small-p0-a");
    let mut e_small_b = blank_entry(DocId(7002), "small-p0-b");
    if let Some(s) = build_panel_signature(
        DocId(7001),
        &make_raster_input(1, 0, 64, 64, &badge),
        [0, 0, 64, 64],
    ) {
        e_small_a.panel_signatures.push(s);
    }
    if let Some(s) = build_panel_signature(
        DocId(7002),
        &make_raster_input(1, 0, 64, 64, &badge),
        [0, 0, 64, 64],
    ) {
        e_small_b.panel_signatures.push(s);
    }
    let rep_small = audit_corpus_reuse(&[e_small_a, e_small_b], &cfg);
    assert_eq!(
        rep_small.cross_panel_matches, 0,
        "page-0 badge with height < 90 must be suppressed"
    );

    // Case B: Wide page-0 masthead banner (360x96, aspect 3.75 > 3.5) -> SUPPRESSED
    let banner = synth_micrograph(360, 96, 9502, 6.0);
    let mut e_wide_a = blank_entry(DocId(7011), "wide-p0-a");
    let mut e_wide_b = blank_entry(DocId(7012), "wide-p0-b");
    if let Some(s) = build_panel_signature(
        DocId(7011),
        &make_raster_input(1, 0, 360, 96, &banner),
        [0, 0, 360, 96],
    ) {
        e_wide_a.panel_signatures.push(s);
    }
    if let Some(s) = build_panel_signature(
        DocId(7012),
        &make_raster_input(1, 0, 360, 96, &banner),
        [0, 0, 360, 96],
    ) {
        e_wide_b.panel_signatures.push(s);
    }
    let rep_wide = audit_corpus_reuse(&[e_wide_a, e_wide_b], &cfg);
    assert_eq!(
        rep_wide.cross_panel_matches, 0,
        "page-0 masthead with aspect > 3.5 must be suppressed"
    );

    // Case C: 120x120 journal emblem on page 0 recurring across 4 distinct docs
    // (even with slightly perturbed pixels / distinct xobj_blake3, same quantized bbox) -> SUPPRESSED
    let emblem = synth_micrograph(120, 120, 9503, 6.0);
    let mut emblem_entries = Vec::new();
    for k in 0..4u128 {
        let mut copy = emblem.clone();
        // Distinct 1-LSB tweak per doc so xobj_blake3 differs (tests quantized geometry guard)
        copy[k as usize] = copy[k as usize].wrapping_add(1);
        let did = DocId(7020 + k);
        let mut e = blank_entry(did, &format!("emblem-p0-{k}"));
        if let Some(s) = build_panel_signature(
            did,
            &make_raster_input(1, 0, 120, 120, &copy),
            [0, 0, 120, 120],
        ) {
            e.panel_signatures.push(s);
        }
        emblem_entries.push(e);
    }
    let rep_emblem = audit_corpus_reuse(&emblem_entries, &cfg);
    assert_eq!(
        rep_emblem.cross_panel_matches, 0,
        "page-0 emblem recurring across >= 4 docs must be suppressed"
    );

    // Case D: Legitimate full-size 120x120 photo panel on page 0 shared by ONLY 2 docs
    // (height >= 90, aspect <= 3.5, < 4 docs) -> KEPT!
    let legit = synth_micrograph(120, 120, 9504, 6.0);
    let mut e_legit_a = blank_entry(DocId(7031), "legit-p0-a");
    let mut e_legit_b = blank_entry(DocId(7032), "legit-p0-b");
    if let Some(s) = build_panel_signature(
        DocId(7031),
        &make_raster_input(1, 0, 120, 120, &legit),
        [0, 0, 120, 120],
    ) {
        e_legit_a.panel_signatures.push(s);
    }
    if let Some(s) = build_panel_signature(
        DocId(7032),
        &make_raster_input(1, 0, 120, 120, &legit),
        [0, 0, 120, 120],
    ) {
        e_legit_b.panel_signatures.push(s);
    }
    let rep_legit = audit_corpus_reuse(&[e_legit_a, e_legit_b], &cfg);
    assert_eq!(
        rep_legit.cross_panel_matches, 1,
        "legitimate full-size page-0 photo panel (< 4 docs) must still be detected"
    );
}

// ============================================================================
// 7. Pre-PMC Guard #3: Plot-Channel Boilerplate Tightening (705)
// ============================================================================

fn synth_plot_keypoint_bank(
    doc_id: DocId,
    fig_id: u32,
    n_kps: usize,
    seed: u64,
) -> RasterKeypointBank {
    let mut rng = Lcg::new(seed);
    let mut keypoints = Vec::with_capacity(n_kps);
    for i in 0..n_kps {
        let mut desc = [0.0f32; 64];
        let mut norm_sq = 0.0f32;
        for d in &mut desc {
            let v = rng.next_f32() + 0.05;
            *d = v;
            norm_sq += v * v;
        }
        let inv = 1.0 / norm_sq.sqrt().max(1e-6);
        for d in &mut desc {
            *d *= inv;
        }
        let x = 20.0 + ((i % 7) as f32) * 35.0 + rng.next_f32() * 3.0;
        let y = 20.0 + ((i / 7) as f32) * 35.0 + rng.next_f32() * 3.0;
        keypoints.push(RasterKeypoint {
            x,
            y,
            scale: 2.0,
            view_mask: 0,
            desc,
        });
    }
    RasterKeypointBank {
        doc_id,
        fig_id,
        page_idx: 1,
        bbox: [20.0, 20.0, 320.0, 260.0],
        width: 300,
        height: 240,
        is_plot_channel: true,
        keypoints,
    }
}

#[test]
fn oracle_plot_channel_cross_paper_partial_requires_22_inliers_and_10_collisions() {
    let cfg = CorpusReuseConfig {
        run_id: RunId(809),
        ..CorpusReuseConfig::default()
    };

    // 14 shared plot keypoints (< 22 RANSAC inliers) -> SUPPRESSED under Guard #3
    let mut e_small_a = blank_entry(DocId(7101), "plot-small-a");
    let mut e_small_b = blank_entry(DocId(7102), "plot-small-b");
    e_small_a
        .keypoint_banks
        .push(synth_plot_keypoint_bank(DocId(7101), 1, 14, 4242));
    e_small_b
        .keypoint_banks
        .push(synth_plot_keypoint_bank(DocId(7102), 1, 14, 4242));
    let rep_small = audit_corpus_reuse(&[e_small_a, e_small_b], &cfg);
    assert_eq!(
        rep_small.cross_partial_matches, 0,
        "plot channel with only 14 keypoints (< 22 inliers) must be suppressed"
    );

    // 28 shared plot keypoints (>= 22 inliers & >= 10 visual word collisions) -> DETECTED!
    let mut e_big_a = blank_entry(DocId(7111), "plot-big-a");
    let mut e_big_b = blank_entry(DocId(7112), "plot-big-b");
    e_big_a
        .keypoint_banks
        .push(synth_plot_keypoint_bank(DocId(7111), 1, 28, 8484));
    e_big_b
        .keypoint_banks
        .push(synth_plot_keypoint_bank(DocId(7112), 1, 28, 8484));
    let rep_big = audit_corpus_reuse(&[e_big_a, e_big_b], &cfg);
    assert_eq!(
        rep_big.cross_partial_matches, 1,
        "genuinely duplicated 28-keypoint plot bank must still fire 705"
    );
    assert_eq!(rep_big.findings[0].witness_blob[28], 1, "expected is_plot == 1");
}

// ============================================================================
// 8. Pure Binary `.nssig` / `.nssig.zst` Signature Shard Codec Oracles
// ============================================================================

#[test]
fn oracle_nssig_binary_shard_roundtrip_multiframe_stream_and_corrupt_crc_rejection()
-> Result<(), CorpusShardError> {
    // Build a full record populating EVERY DocReuseEntry signature vector.
    let doc_a = DocId(9001);
    let doc_b = DocId(9002);
    let doc_c = DocId(9003);

    let mut curve_pts = Vec::with_capacity(48);
    for i in 0..48usize {
        let t = (i as f32) / 47.0;
        let x = 50.0 + 180.0 * t;
        let y = 120.0
            + 55.0 * libm::sinf(t * 11.0)
            + 28.0 * libm::cosf(t * 19.0 + 0.6)
            + 18.0 * libm::sinf(t * 27.0 + 1.1);
        curve_pts.push([x, y]);
    }
    let mut rng = Lcg::new(1337);
    let mut scatter_pts = Vec::with_capacity(20);
    for _ in 0..20 {
        scatter_pts.push([40.0 + rng.next_f32() * 140.0, 50.0 + rng.next_f32() * 120.0]);
    }
    let panel_img = synth_micrograph(120, 120, 9601, 6.0);
    let panel_inp = make_raster_input(7, 2, 120, 120, &panel_img);

    let mut entry_a = blank_entry(doc_a, "shard-doc-a");
    if let Some(c) = build_curve_signature(doc_a, 1, [10.0, 10.0, 260.0, 260.0], &curve_pts) {
        entry_a.curve_signatures.push(c);
    }
    if let Some(s) = build_scatter_signature(doc_a, 2, [10.0, 10.0, 240.0, 220.0], &scatter_pts) {
        entry_a.scatter_signatures.push(s);
    }
    if let Some(p) = build_panel_signature(doc_a, &panel_inp, [0, 0, 120, 120]) {
        entry_a.panel_signatures.push(p);
    }
    entry_a
        .keypoint_banks
        .push(synth_plot_keypoint_bank(doc_a, 9, 16, 5555));
    if let Some(t) = build_table_column_signature(
        doc_a,
        3,
        4,
        2,
        &[14.23, 27.81, 19.04, 33.65, 22.17, 41.92, 16.58, 29.40],
        &[2u8; 8],
    ) {
        entry_a.table_columns.push(t);
    }

    assert!(!entry_a.curve_signatures.is_empty());
    assert!(!entry_a.scatter_signatures.is_empty());
    assert!(!entry_a.panel_signatures.is_empty());
    assert!(!entry_a.keypoint_banks.is_empty());
    assert!(!entry_a.table_columns.is_empty());

    let rec_a = ReuseShardRecord {
        doc_label: "PMC1000001".to_owned(),
        entry: entry_a,
    };
    let rec_b = ReuseShardRecord {
        doc_label: "PMC1000002".to_owned(),
        entry: blank_entry(doc_b, "shard-doc-b"),
    };
    let rec_c = ReuseShardRecord {
        doc_label: "PMC1000003".to_owned(),
        entry: blank_entry(doc_c, "shard-doc-c"),
    };

    // 1. Single-frame deterministic binary + zstd round-trip
    let frame1 = encode_reuse_shard_zstd(std::slice::from_ref(&rec_a))?;
    assert!(frame1.starts_with(&NSSG_MAGIC));
    let decoded1 = decode_reuse_shard_zstd(&frame1)?;
    assert_eq!(decoded1, vec![rec_a.clone()]);

    // 2. Multi-frame streaming concatenation (micro-batch append pattern)
    let frame2 = encode_reuse_shard_zstd(std::slice::from_ref(&rec_b))?;
    let frame3 = encode_reuse_shard_zstd(std::slice::from_ref(&rec_c))?;
    let mut multi = Vec::with_capacity(frame1.len() + frame2.len() + frame3.len());
    multi.extend_from_slice(&frame1);
    multi.extend_from_slice(&frame2);
    multi.extend_from_slice(&frame3);

    let decoded_stream = decode_reuse_shard_stream(Cursor::new(&multi))?;
    assert_eq!(decoded_stream, vec![rec_a.clone(), rec_b, rec_c]);
    assert_eq!(decode_reuse_shard_zstd(&multi)?, decoded_stream);

    // 3. Empty stream -> Ok(empty)
    assert!(decode_reuse_shard_stream(Cursor::new(&[][..]))?.is_empty());

    // 4. Corrupted payload bit -> ChecksumMismatch
    let mut bad_crc = frame1.clone();
    let last_idx = bad_crc.len() - 1;
    bad_crc[last_idx] ^= 0x01;
    assert!(matches!(
        decode_reuse_shard_zstd(&bad_crc),
        Err(CorpusShardError::ChecksumMismatch { .. })
    ));

    // 5. Bad magic -> BadMagic
    let mut bad_magic = frame1.clone();
    bad_magic[0] = b'X';
    assert!(matches!(
        decode_reuse_shard_zstd(&bad_magic),
        Err(CorpusShardError::BadMagic)
    ));

    // 6. Unsupported flags -> UnsupportedFlags
    let mut bad_flags = frame1.clone();
    bad_flags[7] = 0x80;
    assert!(matches!(
        decode_reuse_shard_zstd(&bad_flags),
        Err(CorpusShardError::UnsupportedFlags(_))
    ));

    // 7. Truncated header and truncated payload -> CorruptPayload (zero panics)
    assert!(matches!(
        decode_reuse_shard_zstd(&frame1[..8]),
        Err(CorpusShardError::CorruptPayload(_))
    ));
    assert!(matches!(
        decode_reuse_shard_zstd(&frame1[..frame1.len() - 3]),
        Err(CorpusShardError::CorruptPayload(_))
    ));

    Ok(())
}
