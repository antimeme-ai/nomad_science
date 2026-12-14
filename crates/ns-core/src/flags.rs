//! Unified provenance, visibility, and quarantine bitmasks.

pub const FLAG_INVISIBLE_RENDER_MODE: u32 = 1 << 0;
pub const FLAG_LOW_COLOR_CONTRAST: u32 = 1 << 1;
pub const FLAG_TINY_OR_ZERO_FONT: u32 = 1 << 2;
pub const FLAG_ZERO_ALPHA_OR_CLIP: u32 = 1 << 3;
pub const FLAG_OFFPAGE_COORDS: u32 = 1 << 4;
pub const FLAG_Z_ORDER_OCCLUDED: u32 = 1 << 5;
pub const FLAG_PUA_OR_CMAP_ERROR: u32 = 1 << 6;
pub const FLAG_SUPERSCRIPT_ATTACHED: u32 = 1 << 7;
pub const FLAG_LOW_SLOT_CONFIDENCE: u32 = 1 << 8;
pub const FLAG_STREAM_OCR_HIDDEN_TEXT: u32 = 1 << 9;
pub const FLAG_STREAM_OCR_NUM_CONFLICT: u32 = 1 << 10;
pub const FLAG_VLM_OCCLUDED_GLYPH: u32 = 1 << 11;
pub const FLAG_VLM_REPEAT_RETRY: u32 = 1 << 12;
pub const FLAG_PAGE_CHAR_DOS_FALLBACK: u32 = 1 << 13;
pub const FLAG_IN_REFERENCES: u32 = 1 << 14;
pub const FLAG_QUOTED_EXAMPLE: u32 = 1 << 15;
pub const FLAG_VERIFIED_DUAL_CHANNEL: u32 = 1 << 16;
pub const FLAG_LOW_VISIBILITY_QUARANTINE: u32 = 1 << 17;

/// Bits `0..=5 | bit 9`: hard `PhantomLint` quarantine mask excluded from safe body reads.
pub const PHANTOM_QUARANTINE_MASK: u32 = FLAG_INVISIBLE_RENDER_MODE
    | FLAG_LOW_COLOR_CONTRAST
    | FLAG_TINY_OR_ZERO_FONT
    | FLAG_ZERO_ALPHA_OR_CLIP
    | FLAG_OFFPAGE_COORDS
    | FLAG_Z_ORDER_OCCLUDED
    | FLAG_STREAM_OCR_HIDDEN_TEXT;

const _: () = assert!(PHANTOM_QUARANTINE_MASK == 0b0000_0010_0011_1111);

// ---------------------------------------------------------------------------
// Canonical `PageRec::page_flags` bitmasks (shared across ns-ingest & ns-audit)
// ---------------------------------------------------------------------------

/// Page-level flag indicating an OCR-sandwich page (full-page raster scan + `Tr == 3` overlay).
pub const PAGE_FLAG_OCR_SANDWICH: u32 = 1 << 0;
/// Page-level flag indicating the page hit `MAX_CHARS_PER_PAGE` DoS truncation.
pub const PAGE_FLAG_CHAR_DOS_CAPPED: u32 = 1 << 1;
/// Page-level flag indicating at least one quarantined hidden-text span on a non-OCR page.
pub const PAGE_FLAG_HAS_HIDDEN_TEXT: u32 = 1 << 2;
/// Page-level flag indicating CMap corruption or localized digit-tamper anomaly.
pub const PAGE_FLAG_CMAP_ANOMALY: u32 = 1 << 3;
/// Page-level flag indicating text extracted from an inactive `/OC /OFF` layer.
pub const PAGE_FLAG_HAS_OCG_OFF_TEXT: u32 = 1 << 4;

// ---------------------------------------------------------------------------
// Canonical `BlockRec::block_kind` values (shared across ns-ingest & ns-audit)
// ---------------------------------------------------------------------------

pub const BLOCK_KIND_BODY: u8 = 0;
pub const BLOCK_KIND_TITLE: u8 = 1;
pub const BLOCK_KIND_ABSTRACT: u8 = 2;
pub const BLOCK_KIND_HEADING: u8 = 3;
pub const BLOCK_KIND_CAPTION: u8 = 4;
pub const BLOCK_KIND_FOOTNOTE: u8 = 5;
pub const BLOCK_KIND_REFERENCES: u8 = 6;
pub const BLOCK_KIND_SUB_ARTICLE: u8 = 7;
pub const BLOCK_KIND_RESPONSE: u8 = 8;
pub const BLOCK_KIND_HEADER_FOOTER: u8 = 9;

// ---------------------------------------------------------------------------
// Canonical `NhstClaimRec` schema (shared across ns-ingest & ns-audit)
// ---------------------------------------------------------------------------

/// Sentinel value for absent optional numeric IDs (`df1_num_id`, `df2_num_id`, `stat_num_id`).
pub const ABSENT_NUM_ID: u32 = u32::MAX;

/// Canonical `NhstClaimRec::stat_kind` discriminants shared across ingestion and auditing.
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum NhstStatKind {
    Z = 0,
    T = 1,
    R = 2,
    Chi2 = 3,
    Q = 4,
    F = 5,
    SpearmanRho = 6,
    MannWhitneyU = 7,
    KruskalH = 8,
    WilcoxonW = 9,
    BetaSe = 10,
    POnly = 11,
    Unknown = 255,
}

impl NhstStatKind {
    #[must_use]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Z),
            1 => Some(Self::T),
            2 => Some(Self::R),
            3 => Some(Self::Chi2),
            4 => Some(Self::Q),
            5 => Some(Self::F),
            6 => Some(Self::SpearmanRho),
            7 => Some(Self::MannWhitneyU),
            8 => Some(Self::KruskalH),
            9 => Some(Self::WilcoxonW),
            10 => Some(Self::BetaSe),
            11 => Some(Self::POnly),
            255 => Some(Self::Unknown),
            _ => None,
        }
    }

    #[must_use]
    pub const fn is_parametric_recomputable(self) -> bool {
        matches!(
            self,
            Self::Z | Self::T | Self::R | Self::Chi2 | Self::Q | Self::F
        )
    }
}

/// Local clause indicates a one-tailed / one-sided / directional hypothesis test.
pub const NHST_CTX_ONE_TAILED: u32 = 1 << 0;
/// Local clause indicates a multiplicity adjustment (Bonferroni, Holm, FDR, Benjamini, Sidak, etc.).
pub const NHST_CTX_MULTIPLICITY_ADJ: u32 = 1 << 1;
/// Local clause indicates Spearman / Kendall / rank correlation (suppress parametric Pearson-`t`).
pub const NHST_CTX_SPEARMAN_OR_RANK: u32 = 1 << 2;
/// Local clause indicates Fisher's exact / permutation / bootstrap / Monte Carlo p-value.
pub const NHST_CTX_EXACT_OR_PERM: u32 = 1 << 3;
/// Local clause specifies a stricter decision threshold (`alpha = 0.01`).
pub const NHST_CTX_ALPHA_01: u32 = 1 << 4;
/// `r`-claim explicitly reported sample size `n`/`N` rather than `df = n - 2`.
pub const NHST_CTX_N_INSTEAD_OF_DF: u32 = 1 << 5;
/// Claim carried an explicit `, N = ...` clause (e.g. `chi2(1, N = 120) = 5.42`).
pub const NHST_CTX_HAS_SAMPLE_N: u32 = 1 << 6;
/// Plural/bundled summary bound (e.g. `all t's(12) > 1.2, p's > .05`).
pub const NHST_CTX_MULTIPLE_RESULTS: u32 = 1 << 7;
/// Statistic or `df` contained an unparsed algebraic expression or fraction.
pub const NHST_CTX_HAS_EXPR_OR_FRACTION: u32 = 1 << 8;
/// Malformed numeric token observed inside the NHST tuple (e.g. `1..2`, `.n3`).
pub const NHST_CTX_MALFORMED_TOKEN: u32 = 1 << 9;
/// OCR/PDF operator corruption observed inside the NHST tuple (e.g. `p 5 .34`).
pub const NHST_CTX_CORRUPTED_OP: u32 = 1 << 10;
/// NHST tuple spanned across a line break / wrap.
pub const NHST_CTX_MULTILINE_WRAP: u32 = 1 << 11;
/// `F` statistic is a variance-equality test (e.g. Prism `F` test beside `t`-test, Levene/Bartlett).
pub const NHST_CTX_VARIANCE_EQUALITY_F: u32 = 1 << 12;
/// `Z` statistic is a pathway/enrichment activation `z`-score (e.g. IPA/GSEA) next to overlap `p`.
pub const NHST_CTX_PATHWAY_ACTIVATION_Z: u32 = 1 << 13;
/// Reported `p` is a post-hoc pairwise comparison adjacent to an omnibus ANOVA `F`.
pub const NHST_CTX_POSTHOC_PAIRWISE: u32 = 1 << 14;

// ---------------------------------------------------------------------------
// Canonical `TableCellRec` & `TableBindingRec` schema (shared across ns-ingest & ns-audit)
// ---------------------------------------------------------------------------

/// Canonical `TableCellRec::role_enum` discriminants.
pub const CELL_ROLE_DATA: u8 = 0;
pub const CELL_ROLE_COL_HEADER: u8 = 1;
pub const CELL_ROLE_ROW_STUB: u8 = 2;
pub const CELL_ROLE_SUPER_HEADER: u8 = 3;
pub const CELL_ROLE_TOTAL_ROW: u8 = 4;
pub const CELL_ROLE_SEM_LOADING: u8 = 5;
pub const CELL_ROLE_SEM_CR: u8 = 6;
pub const CELL_ROLE_SEM_AVE: u8 = 7;

/// Canonical `TableBindingRec::disp_kind` discriminants.
pub const DISP_KIND_UNKNOWN: u8 = 0;
pub const DISP_KIND_SD: u8 = 1;
pub const DISP_KIND_SE: u8 = 2;
pub const DISP_KIND_IQR: u8 = 3;
pub const DISP_KIND_CI: u8 = 4;
pub const DISP_KIND_RANGE: u8 = 5;
pub const DISP_KIND_VARIANCE: u8 = 6;

/// Canonical `TableBindingRec::granularity` discriminants.
pub const GRANULARITY_UNKNOWN: u8 = 0;
pub const GRANULARITY_INTEGER: u8 = 1;
pub const GRANULARITY_BINARY: u8 = 2;
pub const GRANULARITY_CONTINUOUS: u8 = 3;
pub const GRANULARITY_LIKERT_MEAN: u8 = 4;

/// Canonical `TableBindingRec::estimator_flags` bitmasks.
pub const EST_FLAG_WEIGHTED: u16 = 1 << 0;
pub const EST_FLAG_PRORATED: u16 = 1 << 1;
pub const EST_FLAG_ADJUSTED_LSMEAN: u16 = 1 << 2;
pub const EST_FLAG_IRT_FACTOR: u16 = 1 << 3;
pub const EST_FLAG_IMPUTED: u16 = 1 << 4;
pub const EST_FLAG_CRONBACH_MENTIONED: u16 = 1 << 5;
pub const EST_FLAG_SEM_MEASUREMENT: u16 = 1 << 6;
pub const EST_FLAG_PROPORTION_N_PCT: u16 = 1 << 7;
pub const EST_FLAG_LOW_SLOT_CONFIDENCE: u16 = 1 << 8;
pub const EST_FLAG_SUPERSCRIPT_ATTACHED: u16 = 1 << 9;
pub const EST_FLAG_NON_LATTICE_ANY: u16 = EST_FLAG_WEIGHTED
    | EST_FLAG_PRORATED
    | EST_FLAG_ADJUSTED_LSMEAN
    | EST_FLAG_IRT_FACTOR
    | EST_FLAG_IMPUTED;

/// Confidence Q16 calibration constants (`0..=65535`).
pub const CONF_Q16_MAX: u16 = u16::MAX;
pub const CONF_Q16_HIGH: u16 = 58_982;
pub const CONF_Q16_MEDIUM: u16 = 45_875;
pub const CONF_Q16_LOW_THRESHOLD: u16 = 32_768;
pub const CONF_Q16_AMBIGUOUS: u16 = 19_660;

/// Absent optional block / scale bound sentinels.
pub const ABSENT_BLOCK_ID: u32 = u32::MAX;
pub const ABSENT_SCALE_BOUND: i32 = i32::MIN;
