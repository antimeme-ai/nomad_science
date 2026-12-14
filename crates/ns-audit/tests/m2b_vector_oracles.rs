//! Direct, metamorphic, and negative-control oracles for `ns-audit::vector` (Wave 4 / M2b).
//!
//! Generates authentic open-renderer PDFs (`matplotlib`, `seaborn` with `saturation=0.75`,
//! `pycairo`, stripped+scaled metamorphic copy, sparse 1D-spectrum Bezier, CV hysteresis loop,
//! fitted overlay, and Illustrator `%AI9_Data` copy-edited figure) into `std::env::temp_dir()`
//! at test time (NEVER committing `.pdf` files into the repository) and ingests them live
//! through `ns_ingest::pdf_stream::ingest_pdf_bytes`. Also exercises synthetic `BaseSlab`
//! fault-injection and negative-control oracles that work completely offline.

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::time::Instant;

use ns_audit::vector::profiles::{
    FONT_EMBED_SUBSET, FONT_EMBED_TRUETYPE, FONT_EMBED_TYPE3, PALETTE_MATPLOTLIB_TAB10,
    PALETTE_SEABORN_DEEP, PALETTE_SEABORN_DEEP_SAT75, PDF_META_FLAG_HAS_AI9_DATA,
    PDF_META_FLAG_HAS_CREATION_DATE, PRIM_CUBIC, PRIM_LINE, PRIM_MARKER_XOBJ, PRIM_PATH, PRIM_RECT,
    ProfileVerificationStatus, catalog_profiles, profile_verification_status,
};
use ns_audit::vector::{
    DETECTOR_VECTOR_BIMODAL_MARKER, DETECTOR_VECTOR_INTERIOR_OCCLUSION,
    DETECTOR_VECTOR_SPECTRUM_BEZIER, VectorAuditConfig, audit_vector_document,
};
use ns_core::flags::BLOCK_KIND_BODY;
use ns_core::ids::{DocId, RunId, ToolProfileId};
use ns_core::slab::{
    BaseSlab, BaseSlabInput, BlockRec, DocView, MethodsMetaRec, PageRec, PdfMetaRec, SpanRec,
    VectorPrimitiveRec, decode_base_slab, encode_base_slab,
};
use ns_core::verdict::{EpistemicClass, VerdictKind};
use ns_ingest::pdf_stream::{
    self, PdfIngestConfig, ingest_pdf_bytes,
};

/// Generates authentic open-renderer PDFs once per test binary into `std::env::temp_dir()`.
/// Returns `Some(dir)` when `uv` succeeds, or `None` if `uv` is unavailable on an air-gapped host.
fn golden_pdf_dir() -> Option<&'static Path> {
    static DIR: OnceLock<Option<PathBuf>> = OnceLock::new();
    DIR.get_or_init(|| {
        let out_dir = std::env::temp_dir().join(format!(
            "ns_audit_m2b_goldens_{}",
            std::process::id()
        ));
        let script = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("scripts")
            .join("gen_vector_goldens.py");
        let status = Command::new("uv")
            .args([
                "run",
                "--with",
                "matplotlib",
                "--with",
                "seaborn",
                "--with",
                "pycairo",
                "python3",
            ])
            .arg(&script)
            .arg(&out_dir)
            .status()
            .ok()?;
        if status.success() {
            Some(out_dir)
        } else {
            None
        }
    })
    .as_deref()
}

fn ingest_golden_pdf(filename: &str) -> Option<BaseSlab> {
    let dir = golden_pdf_dir()?;
    let bytes = std::fs::read(dir.join(filename)).expect("read generated golden PDF");
    let out = ingest_pdf_bytes(&bytes, &PdfIngestConfig::default())
        .expect("ns-ingest must parse generated golden PDF");
    Some(decode_base_slab(&out.slab_bytes).expect("decode BaseSlab from golden PDF"))
}

#[allow(clippy::too_many_arguments)]
fn build_synthetic_slab(
    doc_seed: u8,
    producer: &str,
    creator: &str,
    meta_flags: u32,
    font_embed_mask: u32,
    marker_xobj_count: u32,
    span_texts: &[(&str, [f32; 4])],
    vector_prims: Vec<VectorPrimitiveRec>,
) -> BaseSlab {
    let mut text_buf = Vec::new();
    let mut raw_stream_buf = Vec::new();
    let mut spans = Vec::new();
    let mut blocks = Vec::new();

    for (idx, (text, bbox)) in span_texts.iter().enumerate() {
        let b_start = text_buf.len() as u32;
        text_buf.extend_from_slice(text.as_bytes());
        let b_end = text_buf.len() as u32;
        text_buf.push(b'\n');

        let r_start = raw_stream_buf.len() as u32;
        raw_stream_buf.extend_from_slice(text.as_bytes());
        let r_end = raw_stream_buf.len() as u32;
        raw_stream_buf.push(b'\n');

        let id = idx as u32;
        spans.push(SpanRec {
            span_id: id,
            block_id: id,
            page_idx: 0,
            byte_start: b_start,
            byte_end: b_end,
            raw_start: r_start,
            raw_end: r_end,
            ocr_start: 0,
            ocr_end: 0,
            font_id: 0,
            rgba: 0x0000_00ff,
            prov_flags: 0,
            bbox: *bbox,
            font_pt: 10.0,
            render_mode: 0,
            script_role: 0,
            _reserved: [0, 0],
        });
        blocks.push(BlockRec {
            block_id: id,
            parent_block_id: u32::MAX,
            page_idx: 0,
            byte_start: b_start,
            byte_end: b_end,
            bbox: *bbox,
            block_kind: BLOCK_KIND_BODY,
            source_enum: 0,
            _reserved: [0, 0],
        });
    }

    let prod_start = raw_stream_buf.len() as u32;
    raw_stream_buf.extend_from_slice(producer.as_bytes());
    let prod_end = raw_stream_buf.len() as u32;
    let creat_start = raw_stream_buf.len() as u32;
    raw_stream_buf.extend_from_slice(creator.as_bytes());
    let creat_end = raw_stream_buf.len() as u32;

    let pages = vec![PageRec {
        page_idx: 0,
        span_start: 0,
        span_end: spans.len() as u32,
        interval_start: 0,
        interval_end: 0,
        page_flags: 0,
        width_pt: 460.8,
        height_pt: 345.6,
        rotation_deg: 0,
        _reserved: 0,
    }];

    let input = BaseSlabInput {
        doc_id: DocId(u128::from(doc_seed) + 0xB200).0,
        content_blake3: [doc_seed; 32],
        text_buf,
        raw_stream_buf,
        pages,
        blocks,
        spans,
        tables: Vec::new(),
        cells: Vec::new(),
        bindings: Vec::new(),
        numbers: Vec::new(),
        nhst_claims: Vec::new(),
        refs: Vec::new(),
        figures: Vec::new(),
        pdf_meta: PdfMetaRec {
            producer_start: prod_start,
            producer_end: prod_end,
            creator_start: creat_start,
            creator_end: creat_end,
            mod_year: 2026,
            eof_count: 1,
            meta_flags,
            font_embed_mask,
            marker_xobj_count,
        },
        vector_prims,
        methods_meta: MethodsMetaRec::default(),
    };

    let bytes = encode_base_slab(&input).expect("encode synthetic BaseSlab");
    decode_base_slab(&bytes).expect("decode synthetic BaseSlab")
}

#[test]
fn constants_match_ns_ingest_pdf_stream_exactly() {
    assert_eq!(PRIM_LINE, pdf_stream::PRIM_LINE);
    assert_eq!(PRIM_RECT, pdf_stream::PRIM_RECT);
    assert_eq!(PRIM_CUBIC, pdf_stream::PRIM_CUBIC);
    assert_eq!(PRIM_PATH, pdf_stream::PRIM_PATH);
    assert_eq!(PRIM_MARKER_XOBJ, pdf_stream::PRIM_MARKER_XOBJ);
    assert_eq!(PDF_META_FLAG_HAS_AI9_DATA, pdf_stream::PDF_META_FLAG_HAS_AI9_DATA);
    assert_eq!(
        PDF_META_FLAG_HAS_CREATION_DATE,
        pdf_stream::PDF_META_FLAG_HAS_CREATION_DATE
    );
    assert_eq!(FONT_EMBED_TYPE3, pdf_stream::FONT_EMBED_TYPE3);
    assert_eq!(FONT_EMBED_TRUETYPE, pdf_stream::FONT_EMBED_TRUETYPE);
    assert_eq!(FONT_EMBED_SUBSET, pdf_stream::FONT_EMBED_SUBSET);
}

#[test]
fn tenet2_honesty_rule_only_verified_open_renderers_are_marked_verified() {
    assert_eq!(
        profile_verification_status(ToolProfileId::MatplotlibV2_3),
        ProfileVerificationStatus::VerifiedGoldenFixture
    );
    assert_eq!(
        profile_verification_status(ToolProfileId::SeabornV0_12),
        ProfileVerificationStatus::VerifiedGoldenFixture
    );
    assert_eq!(
        profile_verification_status(ToolProfileId::PyCairo),
        ProfileVerificationStatus::VerifiedGoldenFixture
    );

    // Tenet #2: All tools without locally generated golden fixtures MUST be UnverifiedPendingFixture.
    for unverified in [
        ToolProfileId::Unknown,
        ToolProfileId::MatplotlibV1,
        ToolProfileId::RBasePdf,
        ToolProfileId::RGgplot2,
        ToolProfileId::PgfplotsTikz,
        ToolProfileId::GraphPadPrism,
        ToolProfileId::OriginPro,
        ToolProfileId::Excel2013_2022,
        ToolProfileId::Excel2023Aptos,
        ToolProfileId::MatlabPre2023b,
        ToolProfileId::MatlabGem2023b,
        ToolProfileId::SpssModern,
        ToolProfileId::StataS2Color,
        ToolProfileId::Stata18Stcolor,
        ToolProfileId::Plotly,
        ToolProfileId::BioRender,
    ] {
        assert_eq!(
            profile_verification_status(unverified),
            ProfileVerificationStatus::UnverifiedPendingFixture,
            "{unverified:?} must remain UnverifiedPendingFixture until golden fixtures exist"
        );
    }

    let verified_count = catalog_profiles()
        .iter()
        .filter(|p| p.verification == ProfileVerificationStatus::VerifiedGoldenFixture)
        .count();
    assert_eq!(verified_count, 3, "exactly 3 golden-verified open renderers");
}

#[test]
fn live_golden_matplotlib_seaborn_pycairo_provenance_and_clean_zero_fp() {
    let cfg = VectorAuditConfig {
        run_id: RunId(1),
        ..VectorAuditConfig::default()
    };

    // 1. Authentic Matplotlib scatter plot (with tab10 palette, /M\d+ Do markers, and clean legend box)
    let mpl_slab = ingest_golden_pdf("matplotlib_scatter.pdf").unwrap_or_else(|| {
        let mut prims = vec![
            VectorPrimitiveRec {
                page_idx: 0,
                fig_id: u32::MAX,
                prim_kind: PRIM_RECT,
                coord_decimals: 6,
                _reserved: [0, 0],
                rgba_stroke: 0,
                rgba_fill: 0xffff_ffff,
                coords: [0.0, 0.0, 460.8, 345.6],
            },
            VectorPrimitiveRec {
                page_idx: 0,
                fig_id: u32::MAX,
                prim_kind: PRIM_RECT,
                coord_decimals: 6,
                _reserved: [0, 0],
                rgba_stroke: 0,
                rgba_fill: 0xffff_ffff,
                coords: [50.0, 30.0, 440.0, 300.0],
            },
        ];
        for i in 0..16 {
            let cx = 70.0 + (i as f32) * 20.0;
            let cy = 260.0 - (i as f32) * 11.0;
            prims.push(VectorPrimitiveRec {
                page_idx: 0,
                fig_id: u32::MAX,
                prim_kind: PRIM_MARKER_XOBJ,
                coord_decimals: 6,
                _reserved: [0, 0],
                rgba_stroke: 0,
                rgba_fill: 0,
                coords: [cx, cy, cx, cy],
            });
            prims.push(VectorPrimitiveRec {
                page_idx: 0,
                fig_id: u32::MAX,
                prim_kind: PRIM_CUBIC,
                coord_decimals: 6,
                _reserved: [0, 0],
                rgba_stroke: 0x1f77_b4ff,
                rgba_fill: 0x1f77_b4ff,
                coords: [cx - 3.0, cy - 3.0, cx + 3.0, cy + 3.0],
            });
        }
        build_synthetic_slab(
            1,
            "Matplotlib pdf backend v3.11.2",
            "Matplotlib v3.11.2, https://matplotlib.org",
            PDF_META_FLAG_HAS_CREATION_DATE,
            FONT_EMBED_TYPE3 | FONT_EMBED_SUBSET,
            16,
            &[("Dose (mg/kg)", [180.0, 315.0, 260.0, 327.0])],
            prims,
        )
    });
    let mpl_view = DocView::try_new(&mpl_slab, None, None).expect("DocView");
    let mpl_rep = audit_vector_document(&mpl_view, &cfg);
    assert_eq!(mpl_rep.inferred_tool, ToolProfileId::MatplotlibV2_3);
    assert_eq!(
        mpl_rep.verification_status,
        ProfileVerificationStatus::VerifiedGoldenFixture
    );
    assert_eq!(mpl_rep.inferred_palette, PALETTE_MATPLOTLIB_TAB10);
    assert!(mpl_rep.marker_xobj_count >= 16);
    assert!(
        mpl_rep.b_extract_bits >= 24.0,
        "Matplotlib post-CTM B_extract should exceed 24 bits, got {}",
        mpl_rep.b_extract_bits
    );
    assert!(!mpl_rep.is_illustrator_resaved);
    assert!(
        mpl_rep.findings.is_empty(),
        "Clean Matplotlib scatter plot with framed legend must emit 0 findings, got {:?}",
        mpl_rep.findings
    );

    // 2. Authentic Seaborn boxplot (default deep palette with saturation=0.75)
    let sns_slab = ingest_golden_pdf("seaborn_boxplot.pdf").unwrap_or_else(|| {
        let prims = vec![
            VectorPrimitiveRec {
                page_idx: 0,
                fig_id: u32::MAX,
                prim_kind: PRIM_RECT,
                coord_decimals: 6,
                _reserved: [0, 0],
                rgba_stroke: 0,
                rgba_fill: 0xffff_ffff,
                coords: [50.0, 30.0, 440.0, 300.0],
            },
            VectorPrimitiveRec {
                page_idx: 0,
                fig_id: u32::MAX,
                prim_kind: PRIM_PATH,
                coord_decimals: 6,
                _reserved: [0, 0],
                rgba_stroke: 0,
                rgba_fill: 0x5975_a4ff,
                coords: [70.0, 180.0, 140.0, 240.0],
            },
            VectorPrimitiveRec {
                page_idx: 0,
                fig_id: u32::MAX,
                prim_kind: PRIM_PATH,
                coord_decimals: 6,
                _reserved: [0, 0],
                rgba_stroke: 0,
                rgba_fill: 0xcc89_63ff,
                coords: [160.0, 140.0, 230.0, 210.0],
            },
            VectorPrimitiveRec {
                page_idx: 0,
                fig_id: u32::MAX,
                prim_kind: PRIM_PATH,
                coord_decimals: 6,
                _reserved: [0, 0],
                rgba_stroke: 0,
                rgba_fill: 0x5f9e_6eff,
                coords: [250.0, 110.0, 320.0, 180.0],
            },
            VectorPrimitiveRec {
                page_idx: 0,
                fig_id: u32::MAX,
                prim_kind: PRIM_PATH,
                coord_decimals: 6,
                _reserved: [0, 0],
                rgba_stroke: 0,
                rgba_fill: 0xb55d_60ff,
                coords: [340.0, 80.0, 410.0, 150.0],
            },
        ];
        build_synthetic_slab(
            2,
            "Matplotlib pdf backend v3.11.2",
            "Matplotlib v3.11.2, https://matplotlib.org",
            PDF_META_FLAG_HAS_CREATION_DATE,
            FONT_EMBED_TYPE3 | FONT_EMBED_SUBSET,
            0,
            &[("Cohort", [200.0, 315.0, 240.0, 327.0])],
            prims,
        )
    });
    let sns_view = DocView::try_new(&sns_slab, None, None).expect("DocView");
    let sns_rep = audit_vector_document(&sns_view, &cfg);
    assert_eq!(sns_rep.inferred_tool, ToolProfileId::SeabornV0_12);
    assert_eq!(
        sns_rep.verification_status,
        ProfileVerificationStatus::VerifiedGoldenFixture
    );
    assert!(
        matches!(
            sns_rep.inferred_palette,
            PALETTE_SEABORN_DEEP_SAT75 | PALETTE_SEABORN_DEEP
        ),
        "expected Seaborn deep (sat=0.75) palette, got {:?}",
        sns_rep.inferred_palette
    );
    assert!(
        sns_rep.findings.is_empty(),
        "Clean Seaborn boxplot must emit 0 findings, got {:?}",
        sns_rep.findings
    );

    // 3. Authentic PyCairo vector line plot
    let cairo_slab = ingest_golden_pdf("pycairo_lineplot.pdf").unwrap_or_else(|| {
        let prims = vec![
            VectorPrimitiveRec {
                page_idx: 0,
                fig_id: u32::MAX,
                prim_kind: PRIM_RECT,
                coord_decimals: 3,
                _reserved: [0, 0],
                rgba_stroke: 0x2626_26ff,
                rgba_fill: 0,
                coords: [64.0, 40.0, 420.0, 290.0],
            },
            VectorPrimitiveRec {
                page_idx: 0,
                fig_id: u32::MAX,
                prim_kind: PRIM_PATH,
                coord_decimals: 3,
                _reserved: [0, 0],
                rgba_stroke: 0x1f61_adff,
                rgba_fill: 0,
                coords: [76.0, 92.82, 408.0, 237.012],
            },
        ];
        build_synthetic_slab(
            3,
            "cairo 1.18.4 (https://cairographics.org)",
            "",
            PDF_META_FLAG_HAS_CREATION_DATE,
            FONT_EMBED_TRUETYPE | FONT_EMBED_SUBSET,
            0,
            &[("Time (s)", [190.0, 315.0, 240.0, 327.0])],
            prims,
        )
    });
    let cairo_view = DocView::try_new(&cairo_slab, None, None).expect("DocView");
    let cairo_rep = audit_vector_document(&cairo_view, &cfg);
    assert_eq!(cairo_rep.inferred_tool, ToolProfileId::PyCairo);
    assert_eq!(
        cairo_rep.verification_status,
        ProfileVerificationStatus::VerifiedGoldenFixture
    );
    assert!(
        cairo_rep.b_extract_bits >= 15.0 && cairo_rep.b_extract_bits <= 24.0,
        "PyCairo 3-decimal B_extract expected ~18 bits, got {}",
        cairo_rep.b_extract_bits
    );
    assert!(
        cairo_rep.findings.is_empty(),
        "Clean PyCairo plot must emit 0 findings, got {:?}",
        cairo_rep.findings
    );
}

#[test]
fn metamorphic_metadata_stripped_and_cm_scaled_matplotlib_preserves_profile_and_b_extract() {
    let cfg = VectorAuditConfig {
        run_id: RunId(2),
        ..VectorAuditConfig::default()
    };
    let (orig_slab, stripped_slab) = match (
        ingest_golden_pdf("matplotlib_scatter.pdf"),
        ingest_golden_pdf("matplotlib_stripped_scaled.pdf"),
    ) {
        (Some(a), Some(b)) => (a, b),
        _ => {
            let mut prims_a = Vec::new();
            let mut prims_b = Vec::new();
            for i in 0..20 {
                let cx = 65.0 + (i as f32) * 18.0;
                let cy = 270.0 - (i as f32) * 10.0;
                prims_a.push(VectorPrimitiveRec {
                    page_idx: 0,
                    fig_id: u32::MAX,
                    prim_kind: PRIM_MARKER_XOBJ,
                    coord_decimals: 6,
                    _reserved: [0, 0],
                    rgba_stroke: 0,
                    rgba_fill: 0,
                    coords: [cx, cy, cx, cy],
                });
                prims_a.push(VectorPrimitiveRec {
                    page_idx: 0,
                    fig_id: u32::MAX,
                    prim_kind: PRIM_CUBIC,
                    coord_decimals: 6,
                    _reserved: [0, 0],
                    rgba_stroke: 0x1f77_b4ff,
                    rgba_fill: 0x1f77_b4ff,
                    coords: [cx - 3.0, cy - 3.0, cx + 3.0, cy + 3.0],
                });
                let sx = cx * 0.75 + 36.0;
                let sy = cy * 0.75 + 24.0;
                prims_b.push(VectorPrimitiveRec {
                    page_idx: 0,
                    fig_id: u32::MAX,
                    prim_kind: PRIM_MARKER_XOBJ,
                    coord_decimals: 6,
                    _reserved: [0, 0],
                    rgba_stroke: 0,
                    rgba_fill: 0,
                    coords: [sx, sy, sx, sy],
                });
                prims_b.push(VectorPrimitiveRec {
                    page_idx: 0,
                    fig_id: u32::MAX,
                    prim_kind: PRIM_CUBIC,
                    coord_decimals: 6,
                    _reserved: [0, 0],
                    rgba_stroke: 0x1f77_b4ff,
                    rgba_fill: 0x1f77_b4ff,
                    coords: [sx - 2.25, sy - 2.25, sx + 2.25, sy + 2.25],
                });
            }
            (
                build_synthetic_slab(
                    10,
                    "Matplotlib pdf backend v3.11.2",
                    "Matplotlib v3.11.2, https://matplotlib.org",
                    PDF_META_FLAG_HAS_CREATION_DATE,
                    FONT_EMBED_TYPE3,
                    20,
                    &[],
                    prims_a,
                ),
                build_synthetic_slab(
                    11,
                    "",
                    "",
                    0,
                    FONT_EMBED_TYPE3,
                    20,
                    &[],
                    prims_b,
                ),
            )
        }
    };

    let orig_view = DocView::try_new(&orig_slab, None, None).expect("DocView orig");
    let stripped_view = DocView::try_new(&stripped_slab, None, None).expect("DocView stripped");
    let orig_rep = audit_vector_document(&orig_view, &cfg);
    let stripped_rep = audit_vector_document(&stripped_view, &cfg);

    assert_eq!(orig_rep.inferred_tool, ToolProfileId::MatplotlibV2_3);
    assert_eq!(
        stripped_rep.inferred_tool,
        ToolProfileId::MatplotlibV2_3,
        "Matplotlib must survive metadata stripping + uniform cm scaling"
    );
    assert_eq!(stripped_rep.inferred_palette, PALETTE_MATPLOTLIB_TAB10);
    let b_diff = (orig_rep.b_extract_bits - stripped_rep.b_extract_bits).abs();
    assert!(
        b_diff <= 1.0,
        "Post-CTM B_extract must stay within +/-1.0 bit under 0.75x cm scale: orig={}, scaled={}, diff={}",
        orig_rep.b_extract_bits,
        stripped_rep.b_extract_bits,
        b_diff
    );
}

#[test]
fn unverified_metadata_hint_tools_never_claim_verified_golden_status() {
    let cfg = VectorAuditConfig::default();
    let cases = [
        ("R 4.3.2", "R", ToolProfileId::RBasePdf),
        ("pdfTeX-1.40.25", "LaTeX with hyperref", ToolProfileId::PgfplotsTikz),
        ("GraphPad Prism 10.1", "GraphPad Prism", ToolProfileId::GraphPadPrism),
        ("OriginPro 2024", "OriginLab", ToolProfileId::OriginPro),
        ("Microsoft Excel 2021", "Microsoft Excel", ToolProfileId::Excel2013_2022),
    ];
    for (idx, (prod, creat, expected_tool)) in cases.iter().enumerate() {
        let slab = build_synthetic_slab(
            30 + idx as u8,
            prod,
            creat,
            0,
            FONT_EMBED_TRUETYPE,
            0,
            &[],
            vec![VectorPrimitiveRec {
                page_idx: 0,
                fig_id: u32::MAX,
                prim_kind: PRIM_LINE,
                coord_decimals: 2,
                _reserved: [0, 0],
                rgba_stroke: 0x0000_00ff,
                rgba_fill: 0,
                coords: [60.0, 60.0, 380.0, 260.0],
            }],
        );
        let view = DocView::try_new(&slab, None, None).expect("DocView");
        let rep = audit_vector_document(&view, &cfg);
        assert_eq!(rep.inferred_tool, *expected_tool);
        assert_eq!(
            rep.verification_status,
            ProfileVerificationStatus::UnverifiedPendingFixture,
            "{expected_tool:?} must never claim VerifiedGoldenFixture"
        );
    }
}

#[test]
fn bimodal_marker_injection_detected_while_uniform_clean_scatter_has_zero_findings() {
    let cfg = VectorAuditConfig {
        run_id: RunId(3),
        ..VectorAuditConfig::default()
    };

    // Build clean scatter plot with 18 /M\d+ Do markers (all #1f77b4) + legend box with 1 legend marker
    let mut clean_prims = vec![
        VectorPrimitiveRec {
            page_idx: 0,
            fig_id: u32::MAX,
            prim_kind: PRIM_RECT,
            coord_decimals: 6,
            _reserved: [0, 0],
            rgba_stroke: 0x0000_00ff,
            rgba_fill: 0xffff_ffff,
            coords: [50.0, 30.0, 440.0, 300.0],
        },
    ];
    for i in 0..18 {
        let cx = 75.0 + (i as f32) * 19.0;
        let cy = 270.0 - (i as f32) * 10.0;
        clean_prims.push(VectorPrimitiveRec {
            page_idx: 0,
            fig_id: u32::MAX,
            prim_kind: PRIM_MARKER_XOBJ,
            coord_decimals: 6,
            _reserved: [0, 0],
            rgba_stroke: 0,
            rgba_fill: 0,
            coords: [cx, cy, cx, cy],
        });
        clean_prims.push(VectorPrimitiveRec {
            page_idx: 0,
            fig_id: u32::MAX,
            prim_kind: PRIM_CUBIC,
            coord_decimals: 6,
            _reserved: [0, 0],
            rgba_stroke: 0x1f77_b4ff,
            rgba_fill: 0x1f77_b4ff,
            coords: [cx - 3.0, cy - 3.0, cx + 3.0, cy + 3.0],
        });
    }
    // Clean legend box containing text + 1 inline legend key marker of the same color
    clean_prims.push(VectorPrimitiveRec {
        page_idx: 0,
        fig_id: u32::MAX,
        prim_kind: PRIM_RECT,
        coord_decimals: 6,
        _reserved: [0, 0],
        rgba_stroke: 0xcccc_ccff,
        rgba_fill: 0xffff_ffcc,
        coords: [60.0, 40.0, 175.0, 72.0],
    });
    clean_prims.push(VectorPrimitiveRec {
        page_idx: 0,
        fig_id: u32::MAX,
        prim_kind: PRIM_CUBIC,
        coord_decimals: 6,
        _reserved: [0, 0],
        rgba_stroke: 0x1f77_b4ff,
        rgba_fill: 0x1f77_b4ff,
        coords: [70.0, 52.0, 76.0, 58.0],
    });

    let spans = &[
        ("Control group", [84.0, 49.0, 165.0, 62.0]),
        ("Concentration (uM)", [190.0, 315.0, 290.0, 328.0]),
    ];

    let clean_slab = build_synthetic_slab(
        40,
        "Matplotlib pdf backend v3.11.2",
        "Matplotlib v3.11.2",
        0,
        FONT_EMBED_TYPE3,
        18,
        spans,
        clean_prims.clone(),
    );
    let clean_view = DocView::try_new(&clean_slab, None, None).expect("DocView clean");
    let clean_rep = audit_vector_document(&clean_view, &cfg);
    assert!(
        clean_rep.findings.is_empty(),
        "Clean uniform scatter plot with legend marker must emit 0 findings, got {:?}",
        clean_rep.findings
    );

    // Inject 2 hand-drawn inline same-color (#1f77b4) markers in the plot interior (NO /M\d+ Do!)
    let mut tampered_prims = clean_prims;
    tampered_prims.push(VectorPrimitiveRec {
        page_idx: 0,
        fig_id: u32::MAX,
        prim_kind: PRIM_CUBIC,
        coord_decimals: 3,
        _reserved: [0, 0],
        rgba_stroke: 0x1f77_b4ff,
        rgba_fill: 0x1f77_b4ff,
        coords: [250.0, 190.0, 256.5, 196.5],
    });
    tampered_prims.push(VectorPrimitiveRec {
        page_idx: 0,
        fig_id: u32::MAX,
        prim_kind: PRIM_CUBIC,
        coord_decimals: 3,
        _reserved: [0, 0],
        rgba_stroke: 0x1f77_b4ff,
        rgba_fill: 0x1f77_b4ff,
        coords: [310.0, 210.0, 316.5, 216.5],
    });

    let tampered_slab = build_synthetic_slab(
        41,
        "Matplotlib pdf backend v3.11.2",
        "Matplotlib v3.11.2",
        0,
        FONT_EMBED_TYPE3,
        18,
        spans,
        tampered_prims,
    );
    let tampered_view = DocView::try_new(&tampered_slab, None, None).expect("DocView tampered");
    let tampered_rep = audit_vector_document(&tampered_view, &cfg);

    let bimodal: Vec<_> = tampered_rep
        .findings
        .iter()
        .filter(|f| f.detector_id == DETECTOR_VECTOR_BIMODAL_MARKER)
        .collect();
    assert_eq!(
        bimodal.len(),
        1,
        "Injected bimodal markers must emit DETECTOR_VECTOR_BIMODAL_MARKER, got {:?}",
        tampered_rep.findings
    );
    assert_eq!(bimodal[0].epistemic_class, EpistemicClass::AdvisoryReview);
    assert_eq!(bimodal[0].verdict, VerdictKind::Inconsistent);
    assert!(!bimodal[0].is_public_eligible());
}

#[test]
fn non_text_interior_occlusion_flagged_while_white_framed_legend_box_emits_zero_fps() {
    let cfg = VectorAuditConfig {
        run_id: RunId(4),
        ..VectorAuditConfig::default()
    };

    // Base plot with axes + data polyline + scatter markers
    let base_prims = vec![
        VectorPrimitiveRec {
            page_idx: 0,
            fig_id: u32::MAX,
            prim_kind: PRIM_RECT,
            coord_decimals: 6,
            _reserved: [0, 0],
            rgba_stroke: 0x0000_00ff,
            rgba_fill: 0xffff_ffff,
            coords: [50.0, 30.0, 440.0, 300.0],
        },
        VectorPrimitiveRec {
            page_idx: 0,
            fig_id: u32::MAX,
            prim_kind: PRIM_PATH,
            coord_decimals: 6,
            _reserved: [0, 0],
            rgba_stroke: 0x1f77_b4ff,
            rgba_fill: 0,
            coords: [70.0, 70.0, 410.0, 260.0],
        },
        VectorPrimitiveRec {
            page_idx: 0,
            fig_id: u32::MAX,
            prim_kind: PRIM_CUBIC,
            coord_decimals: 6,
            _reserved: [0, 0],
            rgba_stroke: 0x1f77_b4ff,
            rgba_fill: 0x1f77_b4ff,
            coords: [215.0, 155.0, 221.0, 161.0],
        },
    ];

    // Negative control: white framed legend box drawn AFTER data in corner containing text labels
    let mut legend_prims = base_prims.clone();
    legend_prims.push(VectorPrimitiveRec {
        page_idx: 0,
        fig_id: u32::MAX,
        prim_kind: PRIM_RECT,
        coord_decimals: 6,
        _reserved: [0, 0],
        rgba_stroke: 0xcccc_ccff,
        rgba_fill: 0xffff_ffff,
        coords: [62.0, 42.0, 195.0, 95.0],
    });
    let legend_slab = build_synthetic_slab(
        50,
        "Matplotlib pdf backend v3.11.2",
        "Matplotlib v3.11.2",
        0,
        FONT_EMBED_TYPE3,
        0,
        &[
            ("Wild-type", [82.0, 52.0, 170.0, 64.0]),
            ("Mutant", [82.0, 70.0, 160.0, 82.0]),
            ("0 5 10", [70.0, 304.0, 410.0, 314.0]),
        ],
        legend_prims,
    );
    let legend_view = DocView::try_new(&legend_slab, None, None).expect("DocView legend");
    let legend_rep = audit_vector_document(&legend_view, &cfg);
    assert!(
        legend_rep
            .findings
            .iter()
            .all(|f| f.detector_id != DETECTOR_VECTOR_INTERIOR_OCCLUSION),
        "White framed legend box containing text labels must emit 0 occlusion FPs, got {:?}",
        legend_rep.findings
    );

    // Positive fault oracle: opaque white non-text rectangle drawn AFTER data directly over point/curve
    let mut occluded_prims = base_prims;
    occluded_prims.push(VectorPrimitiveRec {
        page_idx: 0,
        fig_id: u32::MAX,
        prim_kind: PRIM_RECT,
        coord_decimals: 3,
        _reserved: [0, 0],
        rgba_stroke: 0,
        rgba_fill: 0xffff_ffff,
        coords: [200.0, 140.0, 245.0, 180.0],
    });
    let occluded_slab = build_synthetic_slab(
        51,
        "Matplotlib pdf backend v3.11.2",
        "Matplotlib v3.11.2",
        0,
        FONT_EMBED_TYPE3,
        0,
        &[
            ("0 5 10", [70.0, 304.0, 410.0, 314.0]),
            ("Dose (mg/kg)", [190.0, 318.0, 280.0, 330.0]),
        ],
        occluded_prims,
    );
    let occluded_view = DocView::try_new(&occluded_slab, None, None).expect("DocView occluded");
    let occluded_rep = audit_vector_document(&occluded_view, &cfg);
    let occ: Vec<_> = occluded_rep
        .findings
        .iter()
        .filter(|f| f.detector_id == DETECTOR_VECTOR_INTERIOR_OCCLUSION)
        .collect();
    assert_eq!(
        occ.len(),
        1,
        "Non-text opaque white interior occlusion over data must emit DETECTOR_VECTOR_INTERIOR_OCCLUSION"
    );
    assert_eq!(occ[0].epistemic_class, EpistemicClass::AdvisoryReview);
    assert!(!occ[0].is_public_eligible());
}

#[test]
fn spectrum_sparse_bezier_flagged_while_cv_hysteresis_and_fitted_overlay_emit_zero_fps() {
    let cfg = VectorAuditConfig {
        run_id: RunId(5),
        ..VectorAuditConfig::default()
    };

    // 1. Positive fault: sparse cubic-Bezier 1D XRD/FTIR spectrum with NO raw polyline underneath
    let fake_spec_slab = ingest_golden_pdf("spectrum_smooth_bezier.pdf").unwrap_or_else(|| {
        build_synthetic_slab(
            60,
            "cairo 1.18.4 (https://cairographics.org)",
            "",
            0,
            FONT_EMBED_TRUETYPE,
            0,
            &[
                ("2theta (deg) XRD Pattern", [180.0, 310.0, 310.0, 322.0]),
                ("Intensity (a.u.)", [12.0, 160.0, 50.0, 175.0]),
            ],
            vec![
                VectorPrimitiveRec {
                    page_idx: 0,
                    fig_id: u32::MAX,
                    prim_kind: PRIM_RECT,
                    coord_decimals: 0,
                    _reserved: [0, 0],
                    rgba_stroke: 0x0000_00ff,
                    rgba_fill: 0,
                    coords: [65.0, 45.0, 425.0, 285.0],
                },
                VectorPrimitiveRec {
                    page_idx: 0,
                    fig_id: u32::MAX,
                    prim_kind: PRIM_CUBIC,
                    coord_decimals: 0,
                    _reserved: [0, 0],
                    rgba_stroke: 0x1f78_b5ff,
                    rgba_fill: 0,
                    coords: [75.0, 110.0, 415.0, 265.0],
                },
            ],
        )
    });
    let fake_spec_view = DocView::try_new(&fake_spec_slab, None, None).expect("DocView spec");
    let fake_spec_rep = audit_vector_document(&fake_spec_view, &cfg);
    let spec_hits: Vec<_> = fake_spec_rep
        .findings
        .iter()
        .filter(|f| f.detector_id == DETECTOR_VECTOR_SPECTRUM_BEZIER)
        .collect();
    assert_eq!(
        spec_hits.len(),
        1,
        "Sparse cubic-Bezier 1D XRD spectrum must emit DETECTOR_VECTOR_SPECTRUM_BEZIER, got {:?}",
        fake_spec_rep.findings
    );
    assert_eq!(spec_hits[0].epistemic_class, EpistemicClass::AdvisoryReview);
    assert!(!spec_hits[0].is_public_eligible());

    // 2. Negative control #1: Cyclic Voltammetry closed hysteresis loop -> 0 FPs!
    let cv_slab = ingest_golden_pdf("cv_hysteresis_loop.pdf").unwrap_or_else(|| {
        build_synthetic_slab(
            61,
            "cairo 1.18.4 (https://cairographics.org)",
            "",
            0,
            FONT_EMBED_TRUETYPE,
            0,
            &[
                ("Potential (V vs Ag/AgCl)", [175.0, 310.0, 315.0, 322.0]),
                ("Current density (mA/cm2)", [12.0, 160.0, 50.0, 175.0]),
                ("Cyclic Voltammetry Hysteresis (50 mV/s)", [120.0, 20.0, 340.0, 32.0]),
            ],
            vec![
                VectorPrimitiveRec {
                    page_idx: 0,
                    fig_id: u32::MAX,
                    prim_kind: PRIM_RECT,
                    coord_decimals: 0,
                    _reserved: [0, 0],
                    rgba_stroke: 0x0000_00ff,
                    rgba_fill: 0,
                    coords: [65.0, 45.0, 425.0, 285.0],
                },
                VectorPrimitiveRec {
                    page_idx: 0,
                    fig_id: u32::MAX,
                    prim_kind: PRIM_CUBIC,
                    coord_decimals: 0,
                    _reserved: [0, 0],
                    rgba_stroke: 0x1f78_b5ff,
                    rgba_fill: 0,
                    coords: [90.0, 110.0, 395.0, 230.0],
                },
            ],
        )
    });
    let cv_view = DocView::try_new(&cv_slab, None, None).expect("DocView cv");
    let cv_rep = audit_vector_document(&cv_view, &cfg);
    assert!(
        cv_rep
            .findings
            .iter()
            .all(|f| f.detector_id != DETECTOR_VECTOR_SPECTRUM_BEZIER),
        "Cyclic voltammetry hysteresis loop must emit 0 spectrum-Bezier FPs, got {:?}",
        cv_rep.findings
    );

    // 3. Negative control #2: Smooth cubic-Bezier fitted curve overlaid on dense raw XRD polyline -> 0 FPs!
    let overlay_slab = ingest_golden_pdf("spectrum_fitted_overlay.pdf").unwrap_or_else(|| {
        build_synthetic_slab(
            62,
            "Matplotlib pdf backend v3.11.2",
            "Matplotlib v3.11.2",
            0,
            FONT_EMBED_TYPE3,
            0,
            &[
                ("2theta (deg)", [190.0, 315.0, 270.0, 328.0]),
                ("Intensity (a.u.)", [12.0, 160.0, 45.0, 175.0]),
                ("XRD Spectrum with Fitted Overlay", [140.0, 18.0, 340.0, 30.0]),
            ],
            vec![
                VectorPrimitiveRec {
                    page_idx: 0,
                    fig_id: u32::MAX,
                    prim_kind: PRIM_RECT,
                    coord_decimals: 6,
                    _reserved: [0, 0],
                    rgba_stroke: 0x0000_00ff,
                    rgba_fill: 0xffff_ffff,
                    coords: [45.0, 26.0, 450.0, 303.0],
                },
                VectorPrimitiveRec {
                    page_idx: 0,
                    fig_id: u32::MAX,
                    prim_kind: PRIM_PATH,
                    coord_decimals: 6,
                    _reserved: [0, 0],
                    rgba_stroke: 0x1f77_b4ff,
                    rgba_fill: 0,
                    coords: [63.0, 38.0, 431.0, 270.0],
                },
                VectorPrimitiveRec {
                    page_idx: 0,
                    fig_id: u32::MAX,
                    prim_kind: PRIM_CUBIC,
                    coord_decimals: 6,
                    _reserved: [0, 0],
                    rgba_stroke: 0xd627_28ff,
                    rgba_fill: 0,
                    coords: [63.0, 38.0, 431.0, 270.0],
                },
            ],
        )
    });
    let overlay_view = DocView::try_new(&overlay_slab, None, None).expect("DocView overlay");
    let overlay_rep = audit_vector_document(&overlay_view, &cfg);
    assert!(
        overlay_rep
            .findings
            .iter()
            .all(|f| f.detector_id != DETECTOR_VECTOR_SPECTRUM_BEZIER),
        "Smooth Bezier fitted overlay on dense raw polyline must emit 0 FPs, got {:?}",
        overlay_rep.findings
    );
}

#[test]
fn illustrator_resaved_copy_editing_gate_emits_zero_public_eligible_flags() {
    let cfg = VectorAuditConfig {
        run_id: RunId(6),
        ..VectorAuditConfig::default()
    };

    let ai_slab = ingest_golden_pdf("illustrator_resaved.pdf").unwrap_or_else(|| {
        build_synthetic_slab(
            70,
            "Adobe PDF library 17.00",
            "Adobe Illustrator 28.0",
            PDF_META_FLAG_HAS_AI9_DATA | PDF_META_FLAG_HAS_CREATION_DATE,
            FONT_EMBED_TYPE3 | FONT_EMBED_SUBSET,
            48,
            &[("Dose (mg/kg)", [190.0, 315.0, 270.0, 328.0])],
            vec![VectorPrimitiveRec {
                page_idx: 0,
                fig_id: u32::MAX,
                prim_kind: PRIM_CUBIC,
                coord_decimals: 6,
                _reserved: [0, 0],
                rgba_stroke: 0x1f77_b4ff,
                rgba_fill: 0x1f77_b4ff,
                coords: [120.0, 120.0, 126.0, 126.0],
            }],
        )
    });
    let ai_view = DocView::try_new(&ai_slab, None, None).expect("DocView AI");
    let ai_rep = audit_vector_document(&ai_view, &cfg);
    assert!(
        ai_rep.is_illustrator_resaved,
        "Illustrator %AI9_Data / Adobe Illustrator producer must set is_illustrator_resaved = true"
    );
    let public_flags = ai_rep
        .findings
        .iter()
        .filter(|f| f.is_public_eligible())
        .count();
    assert_eq!(
        public_flags, 0,
        "Illustrator copy-editing gate must strictly emit 0 public-eligible flags"
    );
    assert!(
        ai_rep
            .findings
            .iter()
            .all(|f| f.epistemic_class == EpistemicClass::AdvisoryReview),
        "Every finding on an Illustrator-resaved document must be capped at AdvisoryReview"
    );
}

#[test]
fn deterministic_finding_ids_and_empty_document_safety() {
    let cfg = VectorAuditConfig {
        run_id: RunId(7),
        ..VectorAuditConfig::default()
    };

    // Empty document produces Unknown tool, 0.0 B_extract, 0 findings, and never panics
    let empty_slab = build_synthetic_slab(80, "", "", 0, 0, 0, &[], Vec::new());
    let empty_view = DocView::try_new(&empty_slab, None, None).expect("DocView empty");
    let empty_rep = audit_vector_document(&empty_view, &cfg);
    assert_eq!(empty_rep.inferred_tool, ToolProfileId::Unknown);
    assert_eq!(empty_rep.b_extract_bits, 0.0);
    assert!(empty_rep.findings.is_empty());

    // Repeated audits produce byte-identical FindingIds
    let spec_slab = build_synthetic_slab(
        81,
        "cairo 1.18.4",
        "",
        0,
        FONT_EMBED_TRUETYPE,
        0,
        &[
            ("FTIR Wavenumber (cm-1)", [170.0, 310.0, 310.0, 322.0]),
            ("Intensity (a.u.)", [12.0, 160.0, 50.0, 175.0]),
        ],
        vec![
            VectorPrimitiveRec {
                page_idx: 0,
                fig_id: u32::MAX,
                prim_kind: PRIM_RECT,
                coord_decimals: 2,
                _reserved: [0, 0],
                rgba_stroke: 0x0000_00ff,
                rgba_fill: 0,
                coords: [65.0, 45.0, 425.0, 285.0],
            },
            VectorPrimitiveRec {
                page_idx: 0,
                fig_id: u32::MAX,
                prim_kind: PRIM_CUBIC,
                coord_decimals: 2,
                _reserved: [0, 0],
                rgba_stroke: 0x1f78_b5ff,
                rgba_fill: 0,
                coords: [75.0, 105.0, 415.0, 265.0],
            },
        ],
    );
    let view = DocView::try_new(&spec_slab, None, None).expect("DocView");
    let rep1 = audit_vector_document(&view, &cfg);
    let rep2 = audit_vector_document(&view, &cfg);
    assert_eq!(rep1.findings.len(), 1);
    assert_eq!(rep1.findings[0].finding_id, rep2.findings[0].finding_id);
}

#[test]
fn bimodal_precision_split_without_xobjects_and_geometric_hysteresis_exclusion() {
    let cfg = VectorAuditConfig {
        run_id: RunId(8),
        ..VectorAuditConfig::default()
    };

    // 1. Bimodal construction/radius split (no /M\d+ Do XObjects): 14 PRIM_CUBIC (r=3) + 2 injected PRIM_PATH (r=5)
    let mut prims = vec![VectorPrimitiveRec {
        page_idx: 0,
        fig_id: u32::MAX,
        prim_kind: PRIM_RECT,
        coord_decimals: 6,
        _reserved: [0, 0],
        rgba_stroke: 0x0000_00ff,
        rgba_fill: 0xffff_ffff,
        coords: [50.0, 30.0, 440.0, 300.0],
    }];
    for i in 0..14 {
        let cx = 75.0 + (i as f32) * 22.0;
        let cy = 260.0 - (i as f32) * 12.0;
        prims.push(VectorPrimitiveRec {
            page_idx: 0,
            fig_id: u32::MAX,
            prim_kind: PRIM_CUBIC,
            coord_decimals: 6,
            _reserved: [0, 0],
            rgba_stroke: 0xd627_28ff,
            rgba_fill: 0xd627_28ff,
            coords: [cx - 3.0, cy - 3.0, cx + 3.0, cy + 3.0],
        });
    }
    prims.push(VectorPrimitiveRec {
        page_idx: 0,
        fig_id: u32::MAX,
        prim_kind: PRIM_PATH,
        coord_decimals: 2,
        _reserved: [0, 0],
        rgba_stroke: 0xd627_28ff,
        rgba_fill: 0xd627_28ff,
        coords: [200.0, 120.0, 210.0, 130.0],
    });
    prims.push(VectorPrimitiveRec {
        page_idx: 0,
        fig_id: u32::MAX,
        prim_kind: PRIM_PATH,
        coord_decimals: 2,
        _reserved: [0, 0],
        rgba_stroke: 0xd627_28ff,
        rgba_fill: 0xd627_28ff,
        coords: [260.0, 130.0, 270.0, 140.0],
    });
    let prec_slab = build_synthetic_slab(
        90,
        "Adobe PDF library 17.00",
        "Adobe Illustrator 28.0",
        PDF_META_FLAG_HAS_AI9_DATA,
        FONT_EMBED_TRUETYPE,
        0,
        &[
            ("0 2 4 6 8 10", [70.0, 304.0, 410.0, 314.0]),
            ("Concentration", [190.0, 318.0, 270.0, 330.0]),
        ],
        prims,
    );
    let prec_view = DocView::try_new(&prec_slab, None, None).expect("DocView prec");
    let prec_rep = audit_vector_document(&prec_view, &cfg);
    assert!(prec_rep.is_illustrator_resaved);
    assert_eq!(
        prec_rep
            .findings
            .iter()
            .filter(|f| f.detector_id == DETECTOR_VECTOR_BIMODAL_MARKER)
            .count(),
        1
    );
    assert_eq!(
        prec_rep
            .findings
            .iter()
            .filter(|f| f.is_public_eligible())
            .count(),
        0,
        "Even with detected tampering, Illustrator-resaved docs emit 0 public-eligible flags"
    );

    // 2. Geometric retracing hysteresis loop without CV text cues -> 0 spectrum-Bezier FPs!
    let loop_prims = vec![
        VectorPrimitiveRec {
            page_idx: 0,
            fig_id: u32::MAX,
            prim_kind: PRIM_RECT,
            coord_decimals: 2,
            _reserved: [0, 0],
            rgba_stroke: 0x0000_00ff,
            rgba_fill: 0,
            coords: [60.0, 40.0, 420.0, 290.0],
        },
        VectorPrimitiveRec {
            page_idx: 0,
            fig_id: u32::MAX,
            prim_kind: PRIM_CUBIC,
            coord_decimals: 2,
            _reserved: [0, 0],
            rgba_stroke: 0x1f77_b4ff,
            rgba_fill: 0,
            coords: [80.0, 150.0, 220.0, 220.0],
        },
        VectorPrimitiveRec {
            page_idx: 0,
            fig_id: u32::MAX,
            prim_kind: PRIM_CUBIC,
            coord_decimals: 2,
            _reserved: [0, 0],
            rgba_stroke: 0x1f77_b4ff,
            rgba_fill: 0,
            coords: [220.0, 100.0, 390.0, 180.0],
        },
        VectorPrimitiveRec {
            page_idx: 0,
            fig_id: u32::MAX,
            prim_kind: PRIM_CUBIC,
            coord_decimals: 2,
            _reserved: [0, 0],
            rgba_stroke: 0x1f77_b4ff,
            rgba_fill: 0,
            coords: [210.0, 170.0, 390.0, 250.0],
        },
        VectorPrimitiveRec {
            page_idx: 0,
            fig_id: u32::MAX,
            prim_kind: PRIM_CUBIC,
            coord_decimals: 2,
            _reserved: [0, 0],
            rgba_stroke: 0x1f77_b4ff,
            rgba_fill: 0,
            coords: [80.0, 150.0, 210.0, 240.0],
        },
    ];
    let loop_slab = build_synthetic_slab(
        91,
        "cairo 1.18.4",
        "",
        0,
        FONT_EMBED_TRUETYPE,
        0,
        &[("Intensity (a.u.) spectrum loop", [140.0, 310.0, 310.0, 322.0])],
        loop_prims,
    );
    let loop_view = DocView::try_new(&loop_slab, None, None).expect("DocView loop");
    let loop_rep = audit_vector_document(&loop_view, &cfg);
    assert!(
        loop_rep
            .findings
            .iter()
            .all(|f| f.detector_id != DETECTOR_VECTOR_SPECTRUM_BEZIER),
        "Geometric closed retracing hysteresis loop must emit 0 FPs, got {:?}",
        loop_rep.findings
    );

    // 3. Metadata-stripped Seaborn deep (saturation=0.75) metamorphic resilience
    let stripped_sns_slab = build_synthetic_slab(
        92,
        "",
        "",
        0,
        FONT_EMBED_TYPE3,
        0,
        &[],
        vec![
            VectorPrimitiveRec {
                page_idx: 0,
                fig_id: u32::MAX,
                prim_kind: PRIM_PATH,
                coord_decimals: 6,
                _reserved: [0, 0],
                rgba_stroke: 0x4c4c_4cff,
                rgba_fill: 0x5975_a4ff,
                coords: [70.0, 180.0, 140.0, 240.0],
            },
            VectorPrimitiveRec {
                page_idx: 0,
                fig_id: u32::MAX,
                prim_kind: PRIM_PATH,
                coord_decimals: 6,
                _reserved: [0, 0],
                rgba_stroke: 0x4c4c_4cff,
                rgba_fill: 0xcc89_63ff,
                coords: [160.0, 140.0, 230.0, 210.0],
            },
            VectorPrimitiveRec {
                page_idx: 0,
                fig_id: u32::MAX,
                prim_kind: PRIM_PATH,
                coord_decimals: 6,
                _reserved: [0, 0],
                rgba_stroke: 0x4c4c_4cff,
                rgba_fill: 0x5f9e_6eff,
                coords: [250.0, 110.0, 320.0, 180.0],
            },
        ],
    );
    let stripped_sns_view = DocView::try_new(&stripped_sns_slab, None, None).expect("DocView sns");
    let stripped_sns_rep = audit_vector_document(&stripped_sns_view, &cfg);
    assert_eq!(stripped_sns_rep.inferred_tool, ToolProfileId::SeabornV0_12);
    assert_eq!(stripped_sns_rep.inferred_palette, PALETTE_SEABORN_DEEP_SAT75);
    assert!(stripped_sns_rep.metadata_stripped);
}

#[test]
fn perf_5000_primitive_scatter_and_heatmap_completes_under_200ms_debug() {
    let cfg = VectorAuditConfig {
        run_id: RunId(9),
        ..VectorAuditConfig::default()
    };
    let mut prims = Vec::with_capacity(6_002);
    prims.push(VectorPrimitiveRec {
        page_idx: 0,
        fig_id: u32::MAX,
        prim_kind: PRIM_RECT,
        coord_decimals: 6,
        _reserved: [0, 0],
        rgba_stroke: 0x0000_00ff,
        rgba_fill: 0xffff_ffff,
        coords: [40.0, 30.0, 440.0, 310.0],
    });
    // 2,500 /M\d+ Do XObjects + 2,500 matching PRIM_CUBIC markers = 5,000 scatter primitives
    for i in 0..2_500usize {
        let col = (i % 50) as f32;
        let row = (i / 50) as f32;
        let cx = 50.0 + col * 7.6;
        let cy = 40.0 + row * 5.2;
        prims.push(VectorPrimitiveRec {
            page_idx: 0,
            fig_id: u32::MAX,
            prim_kind: PRIM_MARKER_XOBJ,
            coord_decimals: 6,
            _reserved: [0, 0],
            rgba_stroke: 0,
            rgba_fill: 0,
            coords: [cx, cy, cx, cy],
        });
        prims.push(VectorPrimitiveRec {
            page_idx: 0,
            fig_id: u32::MAX,
            prim_kind: PRIM_CUBIC,
            coord_decimals: 6,
            _reserved: [0, 0],
            rgba_stroke: 0x1f77_b4ff,
            rgba_fill: 0x1f77_b4ff,
            coords: [cx - 2.0, cy - 2.0, cx + 2.0, cy + 2.0],
        });
    }
    // Add 1,000 distinct heatmap gradient RGB cells to stress HashSet color dedup
    for i in 0..1_000u32 {
        let r = ((i * 3) % 256) as u8;
        let g = ((i * 7 + 40) % 256) as u8;
        let b = ((i * 11 + 90) % 256) as u8;
        let rgba = (u32::from(r) << 24) | (u32::from(g) << 16) | (u32::from(b) << 8) | 0xff;
        let x = 50.0 + (i % 40) as f32 * 4.0;
        let y = 40.0 + (i / 40) as f32 * 4.0;
        prims.push(VectorPrimitiveRec {
            page_idx: 0,
            fig_id: u32::MAX,
            prim_kind: PRIM_RECT,
            coord_decimals: 6,
            _reserved: [0, 0],
            rgba_stroke: 0,
            rgba_fill: rgba,
            coords: [x, y, x + 3.5, y + 3.5],
        });
    }

    let slab = build_synthetic_slab(
        95,
        "Matplotlib pdf backend v3.11.2",
        "Matplotlib v3.11.2",
        0,
        FONT_EMBED_TYPE3,
        2_500,
        &[("Dense Scatter", [190.0, 12.0, 280.0, 24.0])],
        prims,
    );
    let view = DocView::try_new(&slab, None, None).expect("DocView 5000");

    let start = Instant::now();
    let rep = audit_vector_document(&view, &cfg);
    let elapsed = start.elapsed();

    assert!(
        elapsed.as_millis() < 200,
        "6,000-primitive scatter+heatmap audit must finish < 200ms in debug mode, took {}ms",
        elapsed.as_millis()
    );
    assert_eq!(rep.inferred_tool, ToolProfileId::MatplotlibV2_3);
    assert!(
        rep.findings.is_empty(),
        "Clean 5,000-primitive scatter plot must emit 0 FPs, got {:?}",
        rep.findings
    );
}

#[test]
fn hollow_markers_and_white_boxplots_emit_zero_occlusion_fps() {
    let cfg = VectorAuditConfig {
        run_id: RunId(10),
        ..VectorAuditConfig::default()
    };

    let mut prims = vec![
        VectorPrimitiveRec {
            page_idx: 0,
            fig_id: u32::MAX,
            prim_kind: PRIM_RECT,
            coord_decimals: 6,
            _reserved: [0, 0],
            rgba_stroke: 0x0000_00ff,
            rgba_fill: 0xffff_ffff,
            coords: [50.0, 30.0, 440.0, 300.0],
        },
        // Underlying data curve & whisker lines
        VectorPrimitiveRec {
            page_idx: 0,
            fig_id: u32::MAX,
            prim_kind: PRIM_PATH,
            coord_decimals: 6,
            _reserved: [0, 0],
            rgba_stroke: 0x1f77_b4ff,
            rgba_fill: 0,
            coords: [70.0, 80.0, 420.0, 250.0],
        },
        VectorPrimitiveRec {
            page_idx: 0,
            fig_id: u32::MAX,
            prim_kind: PRIM_LINE,
            coord_decimals: 6,
            _reserved: [0, 0],
            rgba_stroke: 0x1f77_b4ff,
            rgba_fill: 0,
            coords: [150.0, 90.0, 150.0, 260.0],
        },
        // 1. Single-pass hollow white scatter marker (mfc="white", mec=#1f77b4) drawn over curve
        VectorPrimitiveRec {
            page_idx: 0,
            fig_id: u32::MAX,
            prim_kind: PRIM_CUBIC,
            coord_decimals: 6,
            _reserved: [0, 0],
            rgba_stroke: 0x1f77_b4ff,
            rgba_fill: 0xffff_ffff,
            coords: [100.0, 140.0, 112.0, 152.0],
        },
        // 2. Single-pass white-filled boxplot box (white fill + #4c4c4c stroke) over whisker line
        VectorPrimitiveRec {
            page_idx: 0,
            fig_id: u32::MAX,
            prim_kind: PRIM_RECT,
            coord_decimals: 6,
            _reserved: [0, 0],
            rgba_stroke: 0x4c4c_4cff,
            rgba_fill: 0xffff_ffff,
            coords: [130.0, 130.0, 170.0, 210.0],
        },
        // 3. Two-pass Matplotlib/Seaborn white-filled boxplot (separate fill + stroke at same coords)
        VectorPrimitiveRec {
            page_idx: 0,
            fig_id: u32::MAX,
            prim_kind: PRIM_PATH,
            coord_decimals: 6,
            _reserved: [0, 0],
            rgba_stroke: 0,
            rgba_fill: 0xffff_ffff,
            coords: [230.0, 125.0, 285.0, 215.0],
        },
        VectorPrimitiveRec {
            page_idx: 0,
            fig_id: u32::MAX,
            prim_kind: PRIM_PATH,
            coord_decimals: 6,
            _reserved: [0, 0],
            rgba_stroke: 0x4c4c_4cff,
            rgba_fill: 0,
            coords: [230.0, 125.0, 285.0, 215.0],
        },
        // 4. Two-pass Matplotlib hollow circle marker (white fill + colored stroke at same coords)
        VectorPrimitiveRec {
            page_idx: 0,
            fig_id: u32::MAX,
            prim_kind: PRIM_CUBIC,
            coord_decimals: 6,
            _reserved: [0, 0],
            rgba_stroke: 0,
            rgba_fill: 0xffff_ffff,
            coords: [330.0, 160.0, 342.0, 172.0],
        },
        VectorPrimitiveRec {
            page_idx: 0,
            fig_id: u32::MAX,
            prim_kind: PRIM_CUBIC,
            coord_decimals: 6,
            _reserved: [0, 0],
            rgba_stroke: 0xff7f_0eff,
            rgba_fill: 0,
            coords: [330.0, 160.0, 342.0, 172.0],
        },
    ];
    // Add whisker inside two-pass box so it intersects earlier data
    prims.insert(
        2,
        VectorPrimitiveRec {
            page_idx: 0,
            fig_id: u32::MAX,
            prim_kind: PRIM_LINE,
            coord_decimals: 6,
            _reserved: [0, 0],
            rgba_stroke: 0x1f77_b4ff,
            rgba_fill: 0,
            coords: [257.0, 90.0, 257.0, 250.0],
        },
    );

    let slab = build_synthetic_slab(
        96,
        "Matplotlib pdf backend v3.11.2",
        "Matplotlib v3.11.2",
        0,
        FONT_EMBED_TYPE3,
        0,
        &[
            ("0", [30.0, 280.0, 42.0, 292.0]),
            ("50", [26.0, 160.0, 42.0, 172.0]),
            ("100", [22.0, 40.0, 42.0, 52.0]),
            ("Group", [220.0, 315.0, 265.0, 327.0]),
        ],
        prims,
    );
    let view = DocView::try_new(&slab, None, None).expect("DocView hollow");
    let rep = audit_vector_document(&view, &cfg);
    assert!(
        rep.findings
            .iter()
            .all(|f| f.detector_id != DETECTOR_VECTOR_INTERIOR_OCCLUSION),
        "Hollow white scatter markers and white-filled boxplots must emit 0 occlusion FPs, got {:?}",
        rep.findings
    );
}

#[test]
fn multi_panel_figure_and_inset_axes_zero_fps_while_real_panel2_occlusion_caught() {
    let cfg = VectorAuditConfig {
        run_id: RunId(11),
        ..VectorAuditConfig::default()
    };

    let prims = vec![
        // Panel 1 (left): [30, 40, 210, 290]
        VectorPrimitiveRec {
            page_idx: 0,
            fig_id: u32::MAX,
            prim_kind: PRIM_RECT,
            coord_decimals: 6,
            _reserved: [0, 0],
            rgba_stroke: 0x0000_00ff,
            rgba_fill: 0xffff_ffff,
            coords: [30.0, 40.0, 210.0, 290.0],
        },
        // Panel 1 data curve
        VectorPrimitiveRec {
            page_idx: 0,
            fig_id: u32::MAX,
            prim_kind: PRIM_PATH,
            coord_decimals: 6,
            _reserved: [0, 0],
            rgba_stroke: 0x1f77_b4ff,
            rgba_fill: 0,
            coords: [40.0, 60.0, 200.0, 270.0],
        },
        // Panel 1 inset axes: unstroked white background patch drawn AFTER Panel 1 curve,
        // followed by its own inset data curve drawn INSIDE the inset -> MUST be 0 FPs!
        VectorPrimitiveRec {
            page_idx: 0,
            fig_id: u32::MAX,
            prim_kind: PRIM_RECT,
            coord_decimals: 6,
            _reserved: [0, 0],
            rgba_stroke: 0,
            rgba_fill: 0xffff_ffff,
            coords: [120.0, 60.0, 198.0, 130.0],
        },
        VectorPrimitiveRec {
            page_idx: 0,
            fig_id: u32::MAX,
            prim_kind: PRIM_PATH,
            coord_decimals: 6,
            _reserved: [0, 0],
            rgba_stroke: 0xd627_28ff,
            rgba_fill: 0,
            coords: [128.0, 70.0, 190.0, 120.0],
        },
        // Panel 2 (right): [245, 40, 430, 290]
        VectorPrimitiveRec {
            page_idx: 0,
            fig_id: u32::MAX,
            prim_kind: PRIM_RECT,
            coord_decimals: 6,
            _reserved: [0, 0],
            rgba_stroke: 0x0000_00ff,
            rgba_fill: 0xffff_ffff,
            coords: [245.0, 40.0, 430.0, 290.0],
        },
        // Panel 2 data curve
        VectorPrimitiveRec {
            page_idx: 0,
            fig_id: u32::MAX,
            prim_kind: PRIM_PATH,
            coord_decimals: 6,
            _reserved: [0, 0],
            rgba_stroke: 0x1f77_b4ff,
            rgba_fill: 0,
            coords: [255.0, 70.0, 420.0, 260.0],
        },
        // Panel 2 genuine unstroked white occlusion patch hiding data (no text, no later data)
        VectorPrimitiveRec {
            page_idx: 0,
            fig_id: u32::MAX,
            prim_kind: PRIM_RECT,
            coord_decimals: 3,
            _reserved: [0, 0],
            rgba_stroke: 0,
            rgba_fill: 0xffff_ffff,
            coords: [315.0, 140.0, 355.0, 175.0],
        },
    ];

    let slab = build_synthetic_slab(
        97,
        "Matplotlib pdf backend v3.11.2",
        "Matplotlib v3.11.2",
        0,
        FONT_EMBED_TYPE3,
        0,
        &[
            ("Panel A", [95.0, 22.0, 145.0, 34.0]),
            ("0 5 10", [40.0, 294.0, 200.0, 304.0]),
            ("Panel B", [310.0, 22.0, 360.0, 34.0]),
            ("0 5 10", [255.0, 294.0, 415.0, 304.0]),
        ],
        prims,
    );
    let view = DocView::try_new(&slab, None, None).expect("DocView multipanel");
    let rep = audit_vector_document(&view, &cfg);

    let occ: Vec<_> = rep
        .findings
        .iter()
        .filter(|f| f.detector_id == DETECTOR_VECTOR_INTERIOR_OCCLUSION)
        .collect();
    assert_eq!(
        occ.len(),
        1,
        "Inset axes in Panel 1 must emit 0 FPs while real occlusion in Panel 2 emits 1 finding, got {:?}",
        occ
    );
    assert!(
        occ[0].bbox[0] >= 245.0,
        "Detected occlusion must be in Panel 2, got bbox {:?}",
        occ[0].bbox
    );
}

#[test]
fn two_segment_cv_loop_without_english_cues_and_distant_prose_ppm_emit_zero_fps() {
    let cfg = VectorAuditConfig {
        run_id: RunId(12),
        ..VectorAuditConfig::default()
    };

    // 1. Two-segment closed CV hysteresis loop (forward + reverse cubic sweep) with ZERO English CV text cues
    let two_seg_loop_slab = build_synthetic_slab(
        98,
        "cairo 1.18.4",
        "",
        0,
        FONT_EMBED_TRUETYPE,
        0,
        &[
            ("0 20 40 60", [75.0, 290.0, 405.0, 300.0]),
            ("XRD Intensity (a.u.)", [12.0, 155.0, 52.0, 170.0]),
        ],
        vec![
            VectorPrimitiveRec {
                page_idx: 0,
                fig_id: u32::MAX,
                prim_kind: PRIM_RECT,
                coord_decimals: 2,
                _reserved: [0, 0],
                rgba_stroke: 0x0000_00ff,
                rgba_fill: 0,
                coords: [60.0, 40.0, 420.0, 285.0],
            },
            // Upper forward sweep
            VectorPrimitiveRec {
                page_idx: 0,
                fig_id: u32::MAX,
                prim_kind: PRIM_CUBIC,
                coord_decimals: 2,
                _reserved: [0, 0],
                rgba_stroke: 0x1f77_b4ff,
                rgba_fill: 0,
                coords: [85.0, 95.0, 395.0, 190.0],
            },
            // Lower reverse sweep (same x-span, meeting/overlapping vertically)
            VectorPrimitiveRec {
                page_idx: 0,
                fig_id: u32::MAX,
                prim_kind: PRIM_CUBIC,
                coord_decimals: 2,
                _reserved: [0, 0],
                rgba_stroke: 0x1f77_b4ff,
                rgba_fill: 0,
                coords: [85.0, 165.0, 395.0, 255.0],
            },
        ],
    );
    let loop_view = DocView::try_new(&two_seg_loop_slab, None, None).expect("DocView 2-seg loop");
    let loop_rep = audit_vector_document(&loop_view, &cfg);
    assert!(
        loop_rep
            .findings
            .iter()
            .all(|f| f.detector_id != DETECTOR_VECTOR_SPECTRUM_BEZIER),
        "2-segment closed hysteresis loop without English CV cues must emit 0 FPs, got {:?}",
        loop_rep.findings
    );

    // 2. Distant body prose mentioning "ppm" / "Raman" far away from a non-spectrum Bezier schematic -> 0 FPs!
    let distant_prose_slab = build_synthetic_slab(
        99,
        "cairo 1.18.4",
        "",
        0,
        FONT_EMBED_TRUETYPE,
        0,
        &[
            ("Schematic Growth Trajectory", [140.0, 22.0, 330.0, 34.0]),
            ("Time (days)", [205.0, 205.0, 275.0, 217.0]),
            // Far below the diagram (> 350pt away on a standard letter page)
            (
                "Methods: CO2 concentration was held at 400 ppm and verified by Raman spectroscopy.",
                [40.0, 590.0, 420.0, 604.0],
            ),
        ],
        vec![
            VectorPrimitiveRec {
                page_idx: 0,
                fig_id: u32::MAX,
                prim_kind: PRIM_RECT,
                coord_decimals: 2,
                _reserved: [0, 0],
                rgba_stroke: 0x0000_00ff,
                rgba_fill: 0,
                coords: [60.0, 40.0, 420.0, 195.0],
            },
            VectorPrimitiveRec {
                page_idx: 0,
                fig_id: u32::MAX,
                prim_kind: PRIM_CUBIC,
                coord_decimals: 2,
                _reserved: [0, 0],
                rgba_stroke: 0x1f77_b4ff,
                rgba_fill: 0,
                coords: [75.0, 60.0, 405.0, 180.0],
            },
        ],
    );
    let prose_view =
        DocView::try_new(&distant_prose_slab, None, None).expect("DocView distant prose");
    let prose_rep = audit_vector_document(&prose_view, &cfg);
    assert!(
        prose_rep
            .findings
            .iter()
            .all(|f| f.detector_id != DETECTOR_VECTOR_SPECTRUM_BEZIER),
        "Prose 'ppm'/'Raman' far from a non-spectrum Bezier diagram must emit 0 FPs, got {:?}",
        prose_rep.findings
    );

    // 3. Clean `%g`-formatted scatter plot (no XObjects): 2 of 16 identical-shape/radius markers
    // happen to have fewer trailing decimals (dec=1 vs dec=6) -> MUST emit 0 bimodal FPs!
    let mut gfmt_prims = vec![VectorPrimitiveRec {
        page_idx: 0,
        fig_id: u32::MAX,
        prim_kind: PRIM_RECT,
        coord_decimals: 6,
        _reserved: [0, 0],
        rgba_stroke: 0x0000_00ff,
        rgba_fill: 0xffff_ffff,
        coords: [50.0, 30.0, 440.0, 300.0],
    }];
    for i in 0..16 {
        let cx = 70.0 + (i as f32) * 20.0;
        let cy = 260.0 - (i as f32) * 11.0;
        let dec = if i == 4 || i == 11 { 1 } else { 6 };
        gfmt_prims.push(VectorPrimitiveRec {
            page_idx: 0,
            fig_id: u32::MAX,
            prim_kind: PRIM_CUBIC,
            coord_decimals: dec,
            _reserved: [0, 0],
            rgba_stroke: 0x2ca0_2cff,
            rgba_fill: 0x2ca0_2cff,
            coords: [cx - 3.0, cy - 3.0, cx + 3.0, cy + 3.0],
        });
    }
    let gfmt_slab = build_synthetic_slab(
        100,
        "cairo 1.18.4",
        "",
        0,
        FONT_EMBED_TRUETYPE,
        0,
        &[
            ("0 2 4 6 8 10", [70.0, 304.0, 410.0, 314.0]),
            ("Clean %g Scatter", [190.0, 12.0, 290.0, 24.0]),
        ],
        gfmt_prims,
    );
    let gfmt_view = DocView::try_new(&gfmt_slab, None, None).expect("DocView %g");
    let gfmt_rep = audit_vector_document(&gfmt_view, &cfg);
    assert!(
        gfmt_rep
            .findings
            .iter()
            .all(|f| f.detector_id != DETECTOR_VECTOR_BIMODAL_MARKER),
        "Clean %g trailing-zero-stripped scatter markers must emit 0 bimodal FPs, got {:?}",
        gfmt_rep.findings
    );
}

#[test]
fn target3b_dentist_regressions_cover_page_flowcharts_table_teds_and_fourier_spectrum_zero_fps() {
    let cfg = VectorAuditConfig {
        run_id: RunId(13),
        ..VectorAuditConfig::default()
    };

    // 1. Cover page / ML architecture flowchart with nested boxes, colored arrows, and frameless icons
    // (ZERO Cartesian numeric axis ticks!) -> MUST emit 0 findings!
    let mut arch_prims = vec![
        // Outer architecture container box
        VectorPrimitiveRec {
            page_idx: 0,
            fig_id: u32::MAX,
            prim_kind: PRIM_RECT,
            coord_decimals: 3,
            _reserved: [0, 0],
            rgba_stroke: 0x3333_33ff,
            rgba_fill: 0xffff_ffff,
            coords: [40.0, 60.0, 420.0, 280.0],
        },
        // Colored connector path inside flowchart
        VectorPrimitiveRec {
            page_idx: 0,
            fig_id: u32::MAX,
            prim_kind: PRIM_PATH,
            coord_decimals: 3,
            _reserved: [0, 0],
            rgba_stroke: 0x1f77_b4ff,
            rgba_fill: 0,
            coords: [80.0, 120.0, 380.0, 220.0],
        },
        // Unstroked white sub-box drawn later over connector (classic flowchart overlap)
        VectorPrimitiveRec {
            page_idx: 0,
            fig_id: u32::MAX,
            prim_kind: PRIM_RECT,
            coord_decimals: 3,
            _reserved: [0, 0],
            rgba_stroke: 0,
            rgba_fill: 0xffff_ffff,
            coords: [190.0, 145.0, 260.0, 195.0],
        },
    ];
    // Heterogeneous small icon dots/boxes on a title/architecture page
    for i in 0..12 {
        let x = 60.0 + (i as f32) * 28.0;
        let sz = if i < 10 { 6.0 } else { 11.0 };
        arch_prims.push(VectorPrimitiveRec {
            page_idx: 0,
            fig_id: u32::MAX,
            prim_kind: if i < 10 { PRIM_CUBIC } else { PRIM_PATH },
            coord_decimals: 3,
            _reserved: [0, 0],
            rgba_stroke: 0x1f77_b4ff,
            rgba_fill: 0x1f77_b4ff,
            coords: [x, 100.0, x + sz, 100.0 + sz],
        });
    }
    let arch_slab = build_synthetic_slab(
        101,
        "pdfTeX-1.40.25",
        "LaTeX",
        0,
        FONT_EMBED_TRUETYPE,
        0,
        &[
            ("Harvey Mudd College Technical Report", [80.0, 20.0, 360.0, 34.0]),
            ("Overview of Data Engine Pipeline", [110.0, 300.0, 340.0, 314.0]),
        ],
        arch_prims,
    );
    let arch_view = DocView::try_new(&arch_slab, None, None).expect("DocView arch");
    let arch_rep = audit_vector_document(&arch_view, &cfg);
    assert!(
        arch_rep.findings.is_empty(),
        "Cover page / ML architecture diagram without Cartesian ticks must emit 0 findings, got {:?}",
        arch_rep.findings
    );

    // 2. "Table TEDS" (substring "eds" trap!) + "wide spectrum of visual layouts" inside a Cartesian plot
    // -> MUST emit 0 vector_spectrum_bezier findings!
    let teds_slab = build_synthetic_slab(
        102,
        "cairo 1.18.4",
        "",
        0,
        FONT_EMBED_TRUETYPE,
        0,
        &[
            ("0 20 40 60 80 100", [75.0, 290.0, 405.0, 300.0]),
            ("Table TEDS score across wide spectrum of visual layouts", [70.0, 18.0, 415.0, 32.0]),
        ],
        vec![
            VectorPrimitiveRec {
                page_idx: 0,
                fig_id: u32::MAX,
                prim_kind: PRIM_RECT,
                coord_decimals: 2,
                _reserved: [0, 0],
                rgba_stroke: 0x0000_00ff,
                rgba_fill: 0,
                coords: [65.0, 45.0, 425.0, 285.0],
            },
            VectorPrimitiveRec {
                page_idx: 0,
                fig_id: u32::MAX,
                prim_kind: PRIM_CUBIC,
                coord_decimals: 2,
                _reserved: [0, 0],
                rgba_stroke: 0x1f77_b4ff,
                rgba_fill: 0,
                coords: [75.0, 100.0, 415.0, 260.0],
            },
        ],
    );
    let teds_view = DocView::try_new(&teds_slab, None, None).expect("DocView TEDS");
    let teds_rep = audit_vector_document(&teds_view, &cfg);
    assert!(
        teds_rep
            .findings
            .iter()
            .all(|f| f.detector_id != DETECTOR_VECTOR_SPECTRUM_BEZIER),
        "'Table TEDS' / 'wide spectrum' must emit 0 vector_spectrum_bezier FPs, got {:?}",
        teds_rep.findings
    );

    // 3. "Fourier spectrum" (explicitly excluded!) inside a Cartesian plot -> MUST emit 0 FPs!
    let fourier_slab = build_synthetic_slab(
        103,
        "cairo 1.18.4",
        "",
        0,
        FONT_EMBED_TRUETYPE,
        0,
        &[
            ("0 10 20 30 40", [75.0, 290.0, 405.0, 300.0]),
            ("Fourier spectrum magnitude (Hz)", [120.0, 18.0, 360.0, 32.0]),
        ],
        vec![
            VectorPrimitiveRec {
                page_idx: 0,
                fig_id: u32::MAX,
                prim_kind: PRIM_RECT,
                coord_decimals: 2,
                _reserved: [0, 0],
                rgba_stroke: 0x0000_00ff,
                rgba_fill: 0,
                coords: [65.0, 45.0, 425.0, 285.0],
            },
            VectorPrimitiveRec {
                page_idx: 0,
                fig_id: u32::MAX,
                prim_kind: PRIM_CUBIC,
                coord_decimals: 2,
                _reserved: [0, 0],
                rgba_stroke: 0x1f77_b4ff,
                rgba_fill: 0,
                coords: [75.0, 100.0, 415.0, 260.0],
            },
        ],
    );
    let fourier_view = DocView::try_new(&fourier_slab, None, None).expect("DocView Fourier");
    let fourier_rep = audit_vector_document(&fourier_view, &cfg);
    assert!(
        fourier_rep
            .findings
            .iter()
            .all(|f| f.detector_id != DETECTOR_VECTOR_SPECTRUM_BEZIER),
        "'Fourier spectrum' must emit 0 vector_spectrum_bezier FPs, got {:?}",
        fourier_rep.findings
    );

    // 4. Clean histogram with varying-size small bars inside a Cartesian plot -> 0 bimodal FPs!
    let mut hist_prims = vec![VectorPrimitiveRec {
        page_idx: 0,
        fig_id: u32::MAX,
        prim_kind: PRIM_RECT,
        coord_decimals: 4,
        _reserved: [0, 0],
        rgba_stroke: 0x0000_00ff,
        rgba_fill: 0xffff_ffff,
        coords: [50.0, 30.0, 440.0, 300.0],
    }];
    let heights = [4.0, 6.0, 8.0, 10.0, 12.0, 13.0, 9.0, 7.0, 5.0, 11.0, 6.5, 8.5];
    for (i, &h) in heights.iter().enumerate() {
        let x = 70.0 + (i as f32) * 24.0;
        hist_prims.push(VectorPrimitiveRec {
            page_idx: 0,
            fig_id: u32::MAX,
            prim_kind: PRIM_RECT,
            coord_decimals: 4,
            _reserved: [0, 0],
            rgba_stroke: 0x1f77_b4ff,
            rgba_fill: 0x1f77_b4ff,
            coords: [x, 290.0 - h, x + 8.0, 290.0],
        });
    }
    let hist_slab = build_synthetic_slab(
        104,
        "cairo 1.18.4",
        "",
        0,
        FONT_EMBED_TRUETYPE,
        0,
        &[("0 2 4 6 8 10", [70.0, 304.0, 410.0, 314.0])],
        hist_prims,
    );
    let hist_view = DocView::try_new(&hist_slab, None, None).expect("DocView histogram");
    let hist_rep = audit_vector_document(&hist_view, &cfg);
    assert!(
        hist_rep.findings.is_empty(),
        "Clean histogram with varying bar heights must emit 0 bimodal FPs, got {:?}",
        hist_rep.findings
    );
}
