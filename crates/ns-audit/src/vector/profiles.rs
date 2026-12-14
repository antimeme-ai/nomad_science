//! Open-renderer golden provenance profiles, palette matching, and post-CTM `B_extract` (M2b).
//!
//! Strictly enforces Tenet #2 honesty: ONLY `matplotlib` (`ToolProfileId::MatplotlibV2_3`),
//! `seaborn` (`ToolProfileId::SeabornV0_12`, including `saturation=0.75`), and `pycairo`
//! (`ToolProfileId::PyCairo`) carry `ProfileVerificationStatus::VerifiedGoldenFixture`,
//! calibrated empirically against authentic `uv`-generated PDFs ingested via `ns-ingest`.
//! All other tools (`R pdf()`, `pgfplots/TikZ`, `GraphPad Prism`, `Origin`, `Excel`, `MATLAB`,
//! `SPSS`, `Stata`, etc.) remain `ProfileVerificationStatus::UnverifiedPendingFixture`.

use std::collections::HashMap;

use ns_core::ids::{PaletteId, ToolProfileId};
use ns_core::slab::{BaseSlab, VectorPrimitiveRec};

/// Canonical `VectorPrimitiveRec::prim_kind` discriminants (mirrored from `ns-ingest::pdf_stream`).
pub const PRIM_LINE: u8 = 0;
pub const PRIM_RECT: u8 = 1;
pub const PRIM_CUBIC: u8 = 2;
pub const PRIM_PATH: u8 = 3;
pub const PRIM_MARKER_XOBJ: u8 = 4;

/// Canonical `PdfMetaRec::meta_flags` bitmasks (mirrored from `ns-ingest::pdf_stream`).
pub const PDF_META_FLAG_HAS_XMP: u32 = 1 << 0;
pub const PDF_META_FLAG_HAS_AI9_DATA: u32 = 1 << 1;
pub const PDF_META_FLAG_HAS_MOD_DATE: u32 = 1 << 2;
pub const PDF_META_FLAG_HAS_CREATION_DATE: u32 = 1 << 3;
pub const PDF_META_FLAG_HAS_OCGS: u32 = 1 << 4;
pub const PDF_META_FLAG_HAS_INCREMENTAL_UPDATES: u32 = 1 << 5;

/// Canonical `PdfMetaRec::font_embed_mask` bitmasks (mirrored from `ns-ingest::pdf_stream`).
pub const FONT_EMBED_TYPE1: u32 = 1 << 0;
pub const FONT_EMBED_TRUETYPE: u32 = 1 << 1;
pub const FONT_EMBED_TYPE0_CID: u32 = 1 << 2;
pub const FONT_EMBED_TYPE3: u32 = 1 << 3;
pub const FONT_EMBED_SUBSET: u32 = 1 << 4;
pub const FONT_EMBED_UNEMBEDDED: u32 = 1 << 5;

/// Locked numeric `PaletteId` constants (zero string primary keys).
pub const PALETTE_UNKNOWN: PaletteId = PaletteId(0);
pub const PALETTE_MATPLOTLIB_TAB10: PaletteId = PaletteId(1);
pub const PALETTE_MATPLOTLIB_V1_BGRCMYK: PaletteId = PaletteId(2);
pub const PALETTE_SEABORN_DEEP: PaletteId = PaletteId(3);
pub const PALETTE_SEABORN_DEEP_SAT75: PaletteId = PaletteId(4);
pub const PALETTE_CAIRO_GENERIC: PaletteId = PaletteId(5);
pub const PALETTE_R4_BASE: PaletteId = PaletteId(6);
pub const PALETTE_GGPLOT2_HUE: PaletteId = PaletteId(7);
pub const PALETTE_MATLAB_GEM: PaletteId = PaletteId(8);
pub const PALETTE_EXCEL_2013: PaletteId = PaletteId(9);
pub const PALETTE_EXCEL_2023_APTOS: PaletteId = PaletteId(10);
pub const PALETTE_PRISM_CLASSIC: PaletteId = PaletteId(11);
pub const PALETTE_STATA_S2COLOR: PaletteId = PaletteId(12);
pub const PALETTE_STATA_18_STCOLOR: PaletteId = PaletteId(13);

/// Empirical verification status for each plotting-tool profile (Tenet #2 Honesty Rule).
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum ProfileVerificationStatus {
    /// Calibrated and verified against locally generated open-source golden PDF fixtures.
    VerifiedGoldenFixture = 0,
    /// Metadata-hint only; geometric fingerprint is unverified pending authentic golden fixtures.
    UnverifiedPendingFixture = 1,
}

/// Static descriptor for a known visualization/plotting renderer in `FingerprintCatalog`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RendererProfileSpec {
    pub tool: ToolProfileId,
    pub verification: ProfileVerificationStatus,
    pub primary_palette: PaletteId,
    pub expected_decimals_min: u8,
    pub expected_decimals_max: u8,
    pub uses_marker_xobjects: bool,
}

const CATALOG_PROFILES: &[RendererProfileSpec] = &[
    // --- Verified open-renderer golden profiles (empirically calibrated via uv) ---
    RendererProfileSpec {
        tool: ToolProfileId::MatplotlibV2_3,
        verification: ProfileVerificationStatus::VerifiedGoldenFixture,
        primary_palette: PALETTE_MATPLOTLIB_TAB10,
        expected_decimals_min: 5,
        expected_decimals_max: 10,
        uses_marker_xobjects: true,
    },
    RendererProfileSpec {
        tool: ToolProfileId::SeabornV0_12,
        verification: ProfileVerificationStatus::VerifiedGoldenFixture,
        primary_palette: PALETTE_SEABORN_DEEP_SAT75,
        expected_decimals_min: 5,
        expected_decimals_max: 10,
        uses_marker_xobjects: false,
    },
    RendererProfileSpec {
        tool: ToolProfileId::PyCairo,
        verification: ProfileVerificationStatus::VerifiedGoldenFixture,
        primary_palette: PALETTE_CAIRO_GENERIC,
        expected_decimals_min: 2,
        expected_decimals_max: 6,
        uses_marker_xobjects: false,
    },
    // --- Unverified profiles pending authentic golden fixtures (metadata hints only) ---
    RendererProfileSpec {
        tool: ToolProfileId::RBasePdf,
        verification: ProfileVerificationStatus::UnverifiedPendingFixture,
        primary_palette: PALETTE_R4_BASE,
        expected_decimals_min: 2,
        expected_decimals_max: 2,
        uses_marker_xobjects: false,
    },
    RendererProfileSpec {
        tool: ToolProfileId::RGgplot2,
        verification: ProfileVerificationStatus::UnverifiedPendingFixture,
        primary_palette: PALETTE_GGPLOT2_HUE,
        expected_decimals_min: 2,
        expected_decimals_max: 6,
        uses_marker_xobjects: false,
    },
    RendererProfileSpec {
        tool: ToolProfileId::PgfplotsTikz,
        verification: ProfileVerificationStatus::UnverifiedPendingFixture,
        primary_palette: PALETTE_UNKNOWN,
        expected_decimals_min: 4,
        expected_decimals_max: 6,
        uses_marker_xobjects: false,
    },
    RendererProfileSpec {
        tool: ToolProfileId::GraphPadPrism,
        verification: ProfileVerificationStatus::UnverifiedPendingFixture,
        primary_palette: PALETTE_PRISM_CLASSIC,
        expected_decimals_min: 2,
        expected_decimals_max: 5,
        uses_marker_xobjects: false,
    },
    RendererProfileSpec {
        tool: ToolProfileId::OriginPro,
        verification: ProfileVerificationStatus::UnverifiedPendingFixture,
        primary_palette: PALETTE_UNKNOWN,
        expected_decimals_min: 2,
        expected_decimals_max: 5,
        uses_marker_xobjects: false,
    },
    RendererProfileSpec {
        tool: ToolProfileId::Excel2013_2022,
        verification: ProfileVerificationStatus::UnverifiedPendingFixture,
        primary_palette: PALETTE_EXCEL_2013,
        expected_decimals_min: 2,
        expected_decimals_max: 5,
        uses_marker_xobjects: false,
    },
    RendererProfileSpec {
        tool: ToolProfileId::Excel2023Aptos,
        verification: ProfileVerificationStatus::UnverifiedPendingFixture,
        primary_palette: PALETTE_EXCEL_2023_APTOS,
        expected_decimals_min: 2,
        expected_decimals_max: 5,
        uses_marker_xobjects: false,
    },
    RendererProfileSpec {
        tool: ToolProfileId::MatlabPre2023b,
        verification: ProfileVerificationStatus::UnverifiedPendingFixture,
        primary_palette: PALETTE_MATLAB_GEM,
        expected_decimals_min: 2,
        expected_decimals_max: 5,
        uses_marker_xobjects: false,
    },
    RendererProfileSpec {
        tool: ToolProfileId::MatlabGem2023b,
        verification: ProfileVerificationStatus::UnverifiedPendingFixture,
        primary_palette: PALETTE_MATLAB_GEM,
        expected_decimals_min: 2,
        expected_decimals_max: 5,
        uses_marker_xobjects: false,
    },
    RendererProfileSpec {
        tool: ToolProfileId::SpssModern,
        verification: ProfileVerificationStatus::UnverifiedPendingFixture,
        primary_palette: PALETTE_UNKNOWN,
        expected_decimals_min: 2,
        expected_decimals_max: 5,
        uses_marker_xobjects: false,
    },
    RendererProfileSpec {
        tool: ToolProfileId::StataS2Color,
        verification: ProfileVerificationStatus::UnverifiedPendingFixture,
        primary_palette: PALETTE_STATA_S2COLOR,
        expected_decimals_min: 2,
        expected_decimals_max: 5,
        uses_marker_xobjects: false,
    },
    RendererProfileSpec {
        tool: ToolProfileId::Stata18Stcolor,
        verification: ProfileVerificationStatus::UnverifiedPendingFixture,
        primary_palette: PALETTE_STATA_18_STCOLOR,
        expected_decimals_min: 2,
        expected_decimals_max: 5,
        uses_marker_xobjects: false,
    },
];

/// Returns the static catalog of known renderer profile specifications.
#[must_use]
pub const fn catalog_profiles() -> &'static [RendererProfileSpec] {
    CATALOG_PROFILES
}

/// Returns whether a `ToolProfileId` has a locally verified golden fixture or remains unverified.
#[must_use]
pub const fn profile_verification_status(tool: ToolProfileId) -> ProfileVerificationStatus {
    match tool {
        ToolProfileId::MatplotlibV2_3 | ToolProfileId::SeabornV0_12 | ToolProfileId::PyCairo => {
            ProfileVerificationStatus::VerifiedGoldenFixture
        }
        _ => ProfileVerificationStatus::UnverifiedPendingFixture,
    }
}

/// Matplotlib 2.x/3.x default `tab10` RGB palette (excluding neutral gray `#7f7f7f` for matching).
const MATPLOTLIB_TAB10_RGB: &[[u8; 3]] = &[
    [0x1f, 0x77, 0xb4],
    [0xff, 0x7f, 0x0e],
    [0x2c, 0xa0, 0x2c],
    [0xd6, 0x27, 0x28],
    [0x94, 0x67, 0xbd],
    [0x8c, 0x56, 0x4b],
    [0xe3, 0x77, 0xc2],
    [0xbc, 0xbd, 0x22],
    [0x17, 0xbe, 0xcf],
];

/// Seaborn `deep` palette at full saturation (`1.0`, used by `lineplot`/`scatterplot`).
const SEABORN_DEEP_RGB: &[[u8; 3]] = &[
    [0x4c, 0x72, 0xb0],
    [0xdd, 0x84, 0x52],
    [0x55, 0xa8, 0x68],
    [0xc4, 0x4e, 0x52],
    [0x81, 0x72, 0xb3],
    [0x93, 0x78, 0x60],
    [0xda, 0x8b, 0xc3],
    [0xcc, 0xb9, 0x74],
    [0x64, 0xb5, 0xcd],
];

/// Seaborn `deep` palette at `saturation=0.75` (exact default for `boxplot`/`barplot`/`violinplot`).
const SEABORN_DEEP_SAT75_RGB: &[[u8; 3]] = &[
    [0x58, 0x75, 0xa4],
    [0xcc, 0x89, 0x63],
    [0x5f, 0x9e, 0x6e],
    [0xb5, 0x5d, 0x60],
    [0x85, 0x7a, 0xab],
    [0x8d, 0x78, 0x66],
    [0xd0, 0x95, 0xbf],
    [0xc1, 0xb3, 0x7f],
    [0x71, 0xae, 0xc0],
];

/// Document-level vector renderer provenance and post-CTM coordinate precision summary.
#[derive(Clone, Debug, PartialEq)]
pub struct ProvenanceSummary {
    pub inferred_tool: ToolProfileId,
    pub verification_status: ProfileVerificationStatus,
    pub inferred_palette: PaletteId,
    pub palette_match_hits: u32,
    pub b_extract_bits: f32,
    pub coord_decimals_mode: u8,
    pub coord_decimals_max: u8,
    pub coord_decimals_histogram: [u32; 16],
    pub marker_xobj_count: u32,
    pub is_illustrator_resaved: bool,
    pub is_redistilled_or_rasterized: bool,
    pub metadata_stripped: bool,
}

/// Unpacks a `0xRRGGBBAA` color word into `[r, g, b, a]`.
#[must_use]
#[inline]
pub const fn unpack_rgba(packed: u32) -> [u8; 4] {
    [
        ((packed >> 24) & 0xff) as u8,
        ((packed >> 16) & 0xff) as u8,
        ((packed >> 8) & 0xff) as u8,
        (packed & 0xff) as u8,
    ]
}

/// Returns `true` if `rgb` is non-neutral (chromatic) so black/white/gray axes do not pollute palettes.
#[must_use]
#[inline]
pub fn is_chromatic_rgb(rgb: [u8; 3]) -> bool {
    let min_c = rgb[0].min(rgb[1]).min(rgb[2]);
    let max_c = rgb[0].max(rgb[1]).max(rgb[2]);
    max_c.saturating_sub(min_c) >= 14
}

#[inline]
fn rgb_within_tol(a: [u8; 3], b: [u8; 3], tol: u8) -> bool {
    a[0].abs_diff(b[0]) <= tol && a[1].abs_diff(b[1]) <= tol && a[2].abs_diff(b[2]) <= tol
}

/// Buckets `vector_prims` by `page_idx` in a single linear `O(N)` pass.
#[must_use]
pub(crate) fn bucket_prims_by_page<'a>(
    prims: &'a [VectorPrimitiveRec],
    page_count: usize,
) -> Vec<Vec<&'a VectorPrimitiveRec>> {
    let slots = page_count.max(1);
    let mut buckets: Vec<Vec<&'a VectorPrimitiveRec>> = vec![Vec::new(); slots];
    for p in prims {
        if let Some(bucket) = buckets.get_mut(p.page_idx as usize) {
            bucket.push(p);
        }
    }
    buckets
}

/// Safely extracts `(producer, creator)` slices from `BaseSlab::raw_stream_buf`.
#[must_use]
pub fn extract_producer_creator(slab: &BaseSlab) -> (&str, &str) {
    let Some(meta) = slab.pdf_meta() else {
        return ("", "");
    };
    let raw = slab.raw_stream_buf();
    let producer = slice_utf8(raw, meta.producer_start, meta.producer_end);
    let creator = slice_utf8(raw, meta.creator_start, meta.creator_end);
    (producer, creator)
}

fn slice_utf8(buf: &[u8], start: u32, end: u32) -> &str {
    let s = start as usize;
    let e = end as usize;
    if s >= e {
        return "";
    }
    buf.get(s..e)
        .and_then(|slice| core::str::from_utf8(slice).ok())
        .unwrap_or("")
}

/// Detects whether a document shows Adobe Illustrator / InDesign publisher copy-editing traces.
#[must_use]
pub fn detect_illustrator_copy_edit(slab: &BaseSlab) -> bool {
    let Some(meta) = slab.pdf_meta() else {
        return false;
    };
    if (meta.meta_flags & PDF_META_FLAG_HAS_AI9_DATA) != 0 {
        return true;
    }
    let (producer, creator) = extract_producer_creator(slab);
    let p_lc = producer.to_ascii_lowercase();
    let c_lc = creator.to_ascii_lowercase();
    p_lc.contains("illustrator")
        || c_lc.contains("illustrator")
        || p_lc.contains("indesign")
        || c_lc.contains("indesign")
}

/// Detects whether a document appears re-distilled or rasterized rather than a direct vector export.
#[must_use]
pub fn detect_redistilled_or_rasterized(slab: &BaseSlab) -> bool {
    let (producer, creator) = extract_producer_creator(slab);
    let p_lc = producer.to_ascii_lowercase();
    let c_lc = creator.to_ascii_lowercase();
    if p_lc.contains("ghostscript")
        || p_lc.contains("acrobat distiller")
        || p_lc.contains("quartz pdfcontext")
        || c_lc.contains("acrobat distiller")
    {
        return true;
    }
    slab.vector_prims().is_empty() && !slab.figures().is_empty()
}

/// Matches chromatic stroke/fill RGB colors against known open-renderer palettes within `rgb_tol`.
///
/// Uses `HashMap<[u8; 3], u32>` for `O(1)` color deduplication on dense heatmaps and gradients,
/// and filters out single-occurrence continuous-colormap noise when `> 32` distinct chromatic
/// colors are present so discrete series palettes are not polluted by gradient cells.
/// Returns `(best_palette, distinct_palette_color_hits)`.
#[must_use]
pub fn match_palette(prims: &[VectorPrimitiveRec], rgb_tol: u8) -> (PaletteId, u32) {
    let mut color_counts: HashMap<[u8; 3], u32> = HashMap::new();
    let mut total_colored = 0u32;
    for prim in prims {
        for packed in [prim.rgba_stroke, prim.rgba_fill] {
            if packed == 0 {
                continue;
            }
            let [r, g, b, a] = unpack_rgba(packed);
            if a < 32 {
                continue;
            }
            let rgb = [r, g, b];
            if is_chromatic_rgb(rgb) {
                *color_counts.entry(rgb).or_insert(0) += 1;
                total_colored = total_colored.saturating_add(1);
            }
        }
    }

    if color_counts.is_empty() {
        return (PALETTE_UNKNOWN, 0);
    }

    let colors: Vec<[u8; 3]> = if color_counts.len() <= 32 {
        color_counts.keys().copied().collect()
    } else {
        // Continuous gradient/heatmap guard: keep only dominant discrete series colors.
        let min_freq = (total_colored / 100).max(2);
        let mut ranked: Vec<([u8; 3], u32)> = color_counts
            .into_iter()
            .filter(|&(_, cnt)| cnt >= min_freq)
            .collect();
        ranked.sort_by_key(|a| std::cmp::Reverse(a.1));
        ranked.into_iter().take(16).map(|(rgb, _)| rgb).collect()
    };

    if colors.is_empty() {
        return (PALETTE_UNKNOWN, 0);
    }

    let score_palette = |pal: &[[u8; 3]]| -> u32 {
        let mut hits = 0u32;
        for &target in pal {
            if colors.iter().any(|&c| rgb_within_tol(c, target, rgb_tol)) {
                hits += 1;
            }
        }
        hits
    };

    let tab10_hits = score_palette(MATPLOTLIB_TAB10_RGB);
    let sns75_hits = score_palette(SEABORN_DEEP_SAT75_RGB);
    let sns100_hits = score_palette(SEABORN_DEEP_RGB);

    let candidates = [
        (PALETTE_SEABORN_DEEP_SAT75, sns75_hits),
        (PALETTE_SEABORN_DEEP, sns100_hits),
        (PALETTE_MATPLOTLIB_TAB10, tab10_hits),
    ];

    let mut best_id = PALETTE_UNKNOWN;
    let mut best_hits = 0u32;
    for (id, hits) in candidates {
        if hits > best_hits {
            best_hits = hits;
            best_id = id;
        }
    }

    (best_id, best_hits)
}

/// Computes post-CTM coordinate precision ceiling `B_extract` (bits) and decimal-place histogram
/// using pre-bucketed per-page primitives in `O(N)` time.
#[must_use]
pub(crate) fn compute_post_ctm_b_extract_bucketed(
    slab: &BaseSlab,
    prims_by_page: &[Vec<&VectorPrimitiveRec>],
) -> (f32, u8, u8, [u32; 16]) {
    let prims = slab.vector_prims();
    let mut hist = [0u32; 16];
    if prims.is_empty() {
        return (0.0, 0, 0, hist);
    }

    let mut max_dec = 0u8;
    for p in prims {
        let clamped = p.coord_decimals.min(15);
        hist[usize::from(clamped)] = hist[usize::from(clamped)].saturating_add(1);
        if clamped > max_dec {
            max_dec = clamped;
        }
    }

    let mut mode_dec = 0u8;
    let mut mode_count = 0u32;
    for (dec, &count) in hist.iter().enumerate() {
        if count > mode_count || (count == mode_count && count > 0) {
            mode_count = count;
            mode_dec = dec as u8;
        }
    }

    let mut best_span: f64 = 0.0;
    for (page_idx, page_prims) in prims_by_page.iter().enumerate() {
        if page_prims.is_empty() {
            continue;
        }
        let page_dims = slab
            .pages()
            .get(page_idx)
            .map(|p| (f64::from(p.width_pt), f64::from(p.height_pt)))
            .unwrap_or((0.0, 0.0));

        let mut min_x = f64::INFINITY;
        let mut min_y = f64::INFINITY;
        let mut max_x = f64::NEG_INFINITY;
        let mut max_y = f64::NEG_INFINITY;
        let mut inner_count = 0usize;

        let mut all_min_x = f64::INFINITY;
        let mut all_min_y = f64::INFINITY;
        let mut all_max_x = f64::NEG_INFINITY;
        let mut all_max_y = f64::NEG_INFINITY;

        for &p in page_prims {
            if !p.coords.iter().all(|v| v.is_finite()) {
                continue;
            }
            let x0 = f64::from(p.coords[0].min(p.coords[2]));
            let y0 = f64::from(p.coords[1].min(p.coords[3]));
            let x1 = f64::from(p.coords[0].max(p.coords[2]));
            let y1 = f64::from(p.coords[1].max(p.coords[3]));

            all_min_x = all_min_x.min(x0);
            all_min_y = all_min_y.min(y0);
            all_max_x = all_max_x.max(x1);
            all_max_y = all_max_y.max(y1);

            let is_full_page_bg = p.prim_kind == PRIM_RECT
                && p.rgba_stroke == 0
                && p.rgba_fill == 0xffff_ffff
                && page_dims.0 > 1.0
                && page_dims.1 > 1.0
                && (x1 - x0) >= 0.96 * page_dims.0
                && (y1 - y0) >= 0.96 * page_dims.1;
            if is_full_page_bg {
                continue;
            }

            min_x = min_x.min(x0);
            min_y = min_y.min(y0);
            max_x = max_x.max(x1);
            max_y = max_y.max(y1);
            inner_count += 1;
        }

        let span = if inner_count > 0 && max_x >= min_x && max_y >= min_y {
            (max_x - min_x).max(max_y - min_y)
        } else if all_max_x >= all_min_x && all_max_y >= all_min_y {
            (all_max_x - all_min_x).max(all_max_y - all_min_y)
        } else {
            0.0
        };
        if span > best_span {
            best_span = span;
        }
    }

    if best_span <= 0.0 || !best_span.is_finite() {
        return (0.0, mode_dec, max_dec, hist);
    }

    let eff_dec = i32::from(mode_dec.min(10));
    let delta_s = 10.0_f64.powi(-eff_dec);
    let bits = (best_span / delta_s).log2().clamp(0.0, 53.0) as f32;
    (bits, mode_dec, max_dec, hist)
}

/// Computes post-CTM coordinate precision ceiling `B_extract` (bits) and decimal-place histogram.
#[must_use]
pub fn compute_post_ctm_b_extract(slab: &BaseSlab) -> (f32, u8, u8, [u32; 16]) {
    let buckets = bucket_prims_by_page(slab.vector_prims(), slab.pages().len());
    compute_post_ctm_b_extract_bucketed(slab, &buckets)
}

fn has_seaborn_structural_accents(prims: &[VectorPrimitiveRec]) -> bool {
    prims.iter().any(|p| {
        let s = unpack_rgba(p.rgba_stroke);
        let f = unpack_rgba(p.rgba_fill);
        let dark_gray_edge = p.rgba_stroke != 0
            && s[3] >= 200
            && rgb_within_tol([s[0], s[1], s[2]], [0x4c, 0x4c, 0x4c], 4);
        let darkgrid_bg = p.rgba_fill != 0
            && f[3] >= 200
            && rgb_within_tol([f[0], f[1], f[2]], [0xea, 0xea, 0xf2], 4);
        dark_gray_edge || darkgrid_bg
    })
}

#[must_use]
pub(crate) fn analyze_provenance_with_buckets(
    slab: &BaseSlab,
    prims_by_page: &[Vec<&VectorPrimitiveRec>],
    rgb_tol: u8,
) -> ProvenanceSummary {
    let (producer, creator) = extract_producer_creator(slab);
    let p_lc = producer.to_ascii_lowercase();
    let c_lc = creator.to_ascii_lowercase();
    let metadata_stripped = producer.trim().is_empty() && creator.trim().is_empty();

    let meta = slab.pdf_meta().copied().unwrap_or_default();
    let prims = slab.vector_prims();
    let xobj_from_prims = prims
        .iter()
        .filter(|p| p.prim_kind == PRIM_MARKER_XOBJ)
        .count() as u32;
    let marker_xobj_count = meta.marker_xobj_count.max(xobj_from_prims);

    let (inferred_palette, palette_match_hits) = match_palette(prims, rgb_tol);
    let (b_extract_bits, coord_decimals_mode, coord_decimals_max, coord_decimals_histogram) =
        compute_post_ctm_b_extract_bucketed(slab, prims_by_page);
    let is_illustrator_resaved = detect_illustrator_copy_edit(slab);
    let is_redistilled_or_rasterized = detect_redistilled_or_rasterized(slab);

    let has_type3 = (meta.font_embed_mask & FONT_EMBED_TYPE3) != 0;
    let is_mpl_meta = p_lc.contains("matplotlib") || c_lc.contains("matplotlib");
    let is_cairo_meta = p_lc.contains("cairo") || c_lc.contains("cairo");
    let has_sns_accents = has_seaborn_structural_accents(prims);

    let is_seaborn_palette = matches!(
        inferred_palette,
        PALETTE_SEABORN_DEEP_SAT75 | PALETTE_SEABORN_DEEP
    );

    let inferred_tool = if is_seaborn_palette
        && (palette_match_hits >= 2
            || (palette_match_hits >= 1 && (is_mpl_meta || has_type3 || has_sns_accents)))
    {
        ToolProfileId::SeabornV0_12
    } else if is_mpl_meta
        || marker_xobj_count >= 1
        || (inferred_palette == PALETTE_MATPLOTLIB_TAB10
            && (palette_match_hits >= 2 || has_type3 || coord_decimals_mode >= 5))
    {
        ToolProfileId::MatplotlibV2_3
    } else if is_cairo_meta {
        ToolProfileId::PyCairo
    } else {
        infer_unverified_metadata_hint(&p_lc, &c_lc)
    };

    let verification_status = profile_verification_status(inferred_tool);

    ProvenanceSummary {
        inferred_tool,
        verification_status,
        inferred_palette,
        palette_match_hits,
        b_extract_bits,
        coord_decimals_mode,
        coord_decimals_max,
        coord_decimals_histogram,
        marker_xobj_count,
        is_illustrator_resaved,
        is_redistilled_or_rasterized,
        metadata_stripped,
    }
}

/// Classifies open-renderer provenance and computes full `ProvenanceSummary` for a `BaseSlab`.
#[must_use]
pub fn analyze_provenance(slab: &BaseSlab, rgb_tol: u8) -> ProvenanceSummary {
    let buckets = bucket_prims_by_page(slab.vector_prims(), slab.pages().len());
    analyze_provenance_with_buckets(slab, &buckets, rgb_tol)
}

fn infer_unverified_metadata_hint(p_lc: &str, c_lc: &str) -> ToolProfileId {
    if p_lc.contains("graphpad")
        || c_lc.contains("graphpad")
        || p_lc.contains("prism")
        || c_lc.contains("prism")
    {
        ToolProfileId::GraphPadPrism
    } else if p_lc.contains("origin") || c_lc.contains("origin") {
        ToolProfileId::OriginPro
    } else if p_lc.contains("excel") || c_lc.contains("excel") {
        ToolProfileId::Excel2013_2022
    } else if p_lc.contains("matlab") || c_lc.contains("matlab") {
        ToolProfileId::MatlabGem2023b
    } else if p_lc.contains("spss") || c_lc.contains("spss") {
        ToolProfileId::SpssModern
    } else if p_lc.contains("stata") || c_lc.contains("stata") {
        ToolProfileId::Stata18Stcolor
    } else if p_lc.contains("biorender") || c_lc.contains("biorender") {
        ToolProfileId::BioRender
    } else if p_lc.contains("pdftex")
        || p_lc.contains("luatex")
        || p_lc.contains("lualatex")
        || p_lc.contains("xetex")
        || c_lc.contains("latex")
        || c_lc.contains("pgfplots")
        || c_lc.contains("tikz")
    {
        ToolProfileId::PgfplotsTikz
    } else if p_lc.starts_with("r ")
        || p_lc == "r"
        || c_lc == "r"
        || p_lc.contains("r graphics")
        || c_lc.contains("r graphics")
    {
        ToolProfileId::RBasePdf
    } else if p_lc.contains("skia") || p_lc.contains("plotly") || c_lc.contains("chromium") {
        ToolProfileId::Plotly
    } else {
        ToolProfileId::Unknown
    }
}
