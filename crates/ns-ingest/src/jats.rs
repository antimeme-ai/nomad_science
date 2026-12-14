//! XXE-proof streaming `quick-xml` NISO-JATS & TEI XML ingestor.
//!
//! Security & Structural Invariants:
//! 1. Hard rejection of `<!DOCTYPE` / `<!ENTITY` declarations and custom entity references
//!    (`JatsIngestError::UnsafeDtdOrEntity`), with zero custom entity expansion and zero I/O.
//! 2. Hard resource caps: `MAX_XML_BYTES = 128 MiB`, `MAX_XML_DEPTH = 128`, `MAX_TABLE_CELLS = 200_000`.
//! 3. Lossless `<table-wrap>` (`colspan`/`rowspan`, `<caption>`, `<table-wrap-foot>`) fed directly
//!    into the shared `table_binder` engine.
//! 4. Strict `<sub-article>` (`BLOCK_KIND_SUB_ARTICLE`) and `<response>` (`BLOCK_KIND_RESPONSE`)
//!    isolation so peer-review comments never pollute body forensic detectors.
//! 5. Lossless `<sup>`/`<sub>` handling: preserves scientific exponents (`10<sup>-5</sup>` -> `10^-5`)
//!    and statistical subscripts (`t<sub>24</sub>` -> `t_24`, `r<sub>s</sub>` -> `r_s`), while
//!    separating footnote superscripts (`12.34<sup>1</sup>` -> `12.34` + `FLAG_SUPERSCRIPT_ATTACHED`).

use std::collections::HashSet;

use ns_core::flags::{
    BLOCK_KIND_ABSTRACT, BLOCK_KIND_BODY, BLOCK_KIND_CAPTION, BLOCK_KIND_FOOTNOTE,
    BLOCK_KIND_HEADING, BLOCK_KIND_REFERENCES, BLOCK_KIND_RESPONSE, BLOCK_KIND_SUB_ARTICLE,
    BLOCK_KIND_TITLE, FLAG_IN_REFERENCES, FLAG_SUPERSCRIPT_ATTACHED,
};
use ns_core::ids::{ArxivIdPacked, DocId, canonical_doi_hash, hash_author_surname};
use ns_core::number::{PROSE_CELL_ID, SourceChannel};
use ns_core::slab::{
    BaseSlab, BaseSlabInput, BlockRec, FigureRec, MethodsMetaRec, PageRec, PdfMetaRec,
    RefEntryRec, SlabError, SpanRec, TableCellRec, TableRec, decode_base_slab, encode_base_slab,
};
use quick_xml::Reader;
use quick_xml::events::{BytesStart, Event};
use thiserror::Error;

use crate::methods_meta::extract_methods_meta;
use crate::nhst_ast::parse_nhst_claims_into;
use crate::num_tokenizer::tokenize_numbers_in_spans;
use crate::quoted_spans::tag_quoted_spans;
use crate::ref_splitter::{
    REF_FLAG_HAS_ARXIV, REF_FLAG_HAS_DOI, REF_FLAG_HAS_PMID, REF_FLAG_HAS_URL,
    REF_FLAG_HAS_VOLUME_PAGE,
};
use crate::table_binder::{
    ABSENT_BLOCK_ID, CELL_ROLE_COL_HEADER, CELL_ROLE_DATA, CELL_ROLE_ROW_STUB,
    CELL_ROLE_SUPER_HEADER, CONF_Q16_HIGH, bind_tables_into_input, build_body_only_masked_text,
    mask_table_cells_for_prose,
};

/// Hard maximum accepted XML byte size (`128 MiB`).
pub const MAX_XML_BYTES: usize = 128 * 1024 * 1024;
/// Hard maximum XML element nesting depth (`128`).
pub const MAX_XML_DEPTH: usize = 128;
/// Hard maximum table cells per document (`200_000`).
pub const MAX_TABLE_CELLS: usize = 200_000;
/// Hard maximum expanded `rowspan * colspan` occupancy slots per table/document (`250_000`).
pub const MAX_TABLE_OCCUPIED: usize = 250_000;

const MAX_SPAN_ATTR: u16 = 256;
const MAX_COLLECTOR_STACK: usize = 64;
const MAX_META_AUTHORS: usize = 256;
const MAX_META_GRANTS: usize = 128;

/// Configuration & security caps for JATS/TEI XML ingestion.
#[derive(Clone, Debug)]
pub struct JatsIngestConfig {
    pub max_xml_bytes: usize,
    pub max_xml_depth: usize,
    pub max_table_cells: usize,
    /// When `true` (default), rejects any `<!DOCTYPE ...>` declaration immediately.
    /// Even when `false`, internal subsets (`[...]`), `<!ENTITY`, `SYSTEM`, external URLs,
    /// and any custom entity reference are ALWAYS rejected with `UnsafeDtdOrEntity`.
    pub reject_all_doctype: bool,
}

impl Default for JatsIngestConfig {
    fn default() -> Self {
        Self {
            max_xml_bytes: MAX_XML_BYTES,
            max_xml_depth: MAX_XML_DEPTH,
            max_table_cells: MAX_TABLE_CELLS,
            reject_all_doctype: true,
        }
    }
}

/// Typed failure returned when JATS/TEI XML ingestion rejects unsafe or malformed input.
#[derive(Debug, Error)]
pub enum JatsIngestError {
    #[error("input XML size {actual} exceeds limit {max}")]
    InputTooLarge { actual: usize, max: usize },
    #[error("unsafe XML DTD or entity declaration rejected: {0}")]
    UnsafeDtdOrEntity(String),
    #[error("XML nesting depth exceeded hard limit {max}")]
    MaxDepthExceeded { max: usize },
    #[error("XML table cell count exceeded hard limit {max}")]
    MaxTableCellsExceeded { max: usize },
    #[error("invalid UTF-8 in XML input: {0}")]
    InvalidUtf8(#[from] std::str::Utf8Error),
    #[error("malformed XML: {0}")]
    MalformedXml(String),
    #[error("failed to encode or decode BaseSlab: {0}")]
    SlabEncode(#[from] SlabError),
}

/// Funding/grant record extracted from JATS `<funding-group><award-group>`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct JatsGrant {
    pub funder: String,
    pub award_id: String,
}

/// Author record extracted from JATS `<article-meta><contrib-group><contrib contrib-type="author">`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct JatsAuthor {
    pub surname: String,
    pub given_names: String,
    pub orcid: String,
}

/// Structured article-level metadata extracted during the single streaming JATS XML pass.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct JatsArticleMeta {
    pub pmcid: Option<String>,
    pub pmid: Option<String>,
    pub doi: Option<String>,
    pub title: Option<String>,
    pub submission_date_yyyymmdd: Option<u32>,
    pub pub_date_yyyymmdd: Option<u32>,
    pub authors: Vec<JatsAuthor>,
    pub grants: Vec<JatsGrant>,
}

/// Complete JATS/TEI ingestion output containing owned IR, encoded `.t0.nsdoc` bytes, and decoded `BaseSlab`.
#[derive(Debug)]
pub struct JatsIngestOutput {
    pub doc_id: DocId,
    pub content_blake3: [u8; 32],
    pub article_meta: JatsArticleMeta,
    pub slab_input: BaseSlabInput,
    pub slab_bytes: Vec<u8>,
    pub slab: BaseSlab,
}

// ============================================================================
// Security Pre-Scan & Safe Entity Resolution
// ============================================================================

fn contains_ascii_ci(haystack: &str, needle: &str) -> bool {
    let hb = haystack.as_bytes();
    let nb = needle.as_bytes();
    if nb.is_empty() || hb.len() < nb.len() {
        return false;
    }
    hb.windows(nb.len())
        .any(|w| w.eq_ignore_ascii_case(nb))
}

fn resolve_safe_named_entity(name: &str) -> Option<&'static str> {
    match name {
        // Core XML 5 predefined entities
        "amp" => Some("&"),
        "lt" => Some("<"),
        "gt" => Some(">"),
        "quot" => Some("\""),
        "apos" => Some("'"),
        // Static scientific typography/math symbols (no DTD expansion)
        "nbsp" | "thinsp" | "ensp" | "emsp" => Some(" "),
        "plusmn" => Some("\u{00b1}"),
        "minus" => Some("\u{2212}"),
        "times" => Some("\u{00d7}"),
        "middot" => Some("\u{00b7}"),
        "ndash" => Some("\u{2013}"),
        "mdash" => Some("\u{2014}"),
        "le" | "leq" => Some("\u{2264}"),
        "ge" | "geq" => Some("\u{2265}"),
        "ne" | "neq" => Some("\u{2260}"),
        "approx" => Some("\u{2248}"),
        "deg" => Some("\u{00b0}"),
        "micro" | "mu" => Some("\u{03bc}"),
        "alpha" => Some("\u{03b1}"),
        "beta" => Some("\u{03b2}"),
        "gamma" => Some("\u{03b3}"),
        "delta" => Some("\u{03b4}"),
        "Delta" => Some("\u{0394}"),
        "chi" => Some("\u{03c7}"),
        "rho" => Some("\u{03c1}"),
        "sigma" => Some("\u{03c3}"),
        "eta" => Some("\u{03b7}"),
        "omega" => Some("\u{03c9}"),
        "dagger" => Some("\u{2020}"),
        "Dagger" => Some("\u{2021}"),
        "sect" => Some("\u{00a7}"),
        "para" => Some("\u{00b6}"),
        "copy" => Some("\u{00a9}"),
        "reg" => Some("\u{00ae}"),
        "lsquo" => Some("\u{2018}"),
        "rsquo" => Some("\u{2019}"),
        "ldquo" => Some("\u{201c}"),
        "rdquo" => Some("\u{201d}"),
        _ => None,
    }
}

/// Scans every attribute on a start/empty tag and rejects any unrecognized/custom `&entity;`
/// reference in attribute values with `UnsafeDtdOrEntity` (P3-3).
fn validate_start_attributes(start: &BytesStart<'_>) -> Result<(), JatsIngestError> {
    for attr_res in start.attributes() {
        let attr = attr_res.map_err(|e| JatsIngestError::MalformedXml(e.to_string()))?;
        let raw: &str = &attr.value;
        let mut cursor = raw;
        while let Some(amp) = cursor.find('&') {
            let after_amp = &cursor[amp + 1..];
            let Some(semi) = after_amp.find(';') else {
                return Err(JatsIngestError::MalformedXml(
                    "unterminated entity reference in attribute value".to_owned(),
                ));
            };
            let entity = &after_amp[..semi];
            if let Some(num_ref) = entity.strip_prefix('#') {
                let parsed = if let Some(hex) = num_ref
                    .strip_prefix('x')
                    .or_else(|| num_ref.strip_prefix('X'))
                {
                    u32::from_str_radix(hex, 16).ok().and_then(char::from_u32)
                } else {
                    num_ref.parse::<u32>().ok().and_then(char::from_u32)
                };
                if parsed.is_none() || parsed == Some('\0') {
                    return Err(JatsIngestError::MalformedXml(format!(
                        "invalid character reference &#{num_ref}; in attribute"
                    )));
                }
            } else if resolve_safe_named_entity(entity).is_none() {
                return Err(JatsIngestError::UnsafeDtdOrEntity(format!(
                    "custom or unrecognized entity &{entity}; in attribute rejected"
                )));
            }
            cursor = &after_amp[semi + 1..];
        }
    }
    Ok(())
}

fn attr_value_ci(start: &BytesStart<'_>, name_lc: &str) -> Option<String> {
    for attr in start.attributes().flatten() {
        let key = attr.key.local_name();
        if key.as_ref().eq_ignore_ascii_case(name_lc)
            && let Ok(v) = attr.normalized_value(quick_xml::XmlVersion::Implicit1_0)
        {
            return Some(v.into_owned());
        }
    }
    None
}

fn parse_span_attr(start: &BytesStart<'_>, names: &[&str]) -> u16 {
    for &n in names {
        if let Some(v) = attr_value_ci(start, n)
            && let Ok(parsed) = v.trim().parse::<u16>()
        {
            return parsed.clamp(1, MAX_SPAN_ATTR);
        }
    }
    1
}

// ============================================================================
// Streaming JATS / TEI Parser State Machine
// ============================================================================

#[derive(Clone, Debug)]
struct TextCapture {
    buf: String,
    had_sup_attached: bool,
}

impl TextCapture {
    fn new() -> Self {
        Self {
            buf: String::new(),
            had_sup_attached: false,
        }
    }
}

#[derive(Clone, Debug)]
struct SupSubFrame {
    is_sup: bool,
    buf: String,
    is_footnote_xref: bool,
}

#[derive(Clone, Debug)]
struct ActiveTableCell {
    row: u32,
    col: u16,
    row_span: u16,
    col_span: u16,
    is_header: bool,
    capture: TextCapture,
}

#[derive(Clone, Debug)]
struct ActiveTableWrap {
    wrapped_in_table_wrap: bool,
    /// True when nested inside `<sub-article>` or `<response>` (emit blocks only, NEVER TableRec/TableCellRec).
    is_isolated: bool,
    caption_block_id: u32,
    footnote_block_id: u32,
    caption_capture: Option<TextCapture>,
    footnote_capture: Option<TextCapture>,
    in_caption: bool,
    in_explicit_caption: bool,
    in_footnote: bool,
    in_table: bool,
    in_thead: bool,
    current_row: u32,
    has_started_row: bool,
    max_col: u16,
    occupied: HashSet<(u32, u16)>,
    occupied_inserts: usize,
    current_cell: Option<ActiveTableCell>,
    pending_cells: Vec<TableCellRec>,
}

impl ActiveTableWrap {
    fn new(wrapped_in_table_wrap: bool, is_isolated: bool) -> Self {
        Self {
            wrapped_in_table_wrap,
            is_isolated,
            caption_block_id: ABSENT_BLOCK_ID,
            footnote_block_id: ABSENT_BLOCK_ID,
            caption_capture: None,
            footnote_capture: None,
            in_caption: false,
            in_explicit_caption: false,
            in_footnote: false,
            in_table: false,
            in_thead: false,
            current_row: 0,
            has_started_row: false,
            max_col: 0,
            occupied: HashSet::new(),
            occupied_inserts: 0,
            current_cell: None,
            pending_cells: Vec::new(),
        }
    }
}

#[derive(Clone, Debug)]
struct ActiveFigure {
    caption_block_id: u32,
    caption_capture: Option<TextCapture>,
}

#[derive(Clone, Debug)]
struct ActiveRef {
    full_text: String,
    surnames: Vec<String>,
    et_al: bool,
    year: u16,
    doi_raw: Option<String>,
    pmid: u32,
    arxiv_raw: Option<String>,
    has_url: bool,
    has_volume_or_page: bool,
    in_surname: bool,
    surname_buf: String,
    in_year: bool,
    year_buf: String,
    active_pub_id_type: Option<String>,
    pub_id_buf: String,
    in_ext_link: bool,
}

impl ActiveRef {
    fn new() -> Self {
        Self {
            full_text: String::new(),
            surnames: Vec::new(),
            et_al: false,
            year: 0,
            doi_raw: None,
            pmid: 0,
            arxiv_raw: None,
            has_url: false,
            has_volume_or_page: false,
            in_surname: false,
            surname_buf: String::new(),
            in_year: false,
            year_buf: String::new(),
            active_pub_id_type: None,
            pub_id_buf: String::new(),
            in_ext_link: false,
        }
    }
}

#[derive(Clone, Debug)]
struct ActiveMetaDate {
    is_history: bool,
    date_type: String,
    pub_priority: u8,
    iso_attr: Option<String>,
    year_buf: String,
    month_buf: String,
    day_buf: String,
    in_year: bool,
    in_month: bool,
    in_day: bool,
}

impl ActiveMetaDate {
    fn new_history(date_type: String, iso_attr: Option<String>) -> Self {
        Self {
            is_history: true,
            date_type,
            pub_priority: 0,
            iso_attr,
            year_buf: String::new(),
            month_buf: String::new(),
            day_buf: String::new(),
            in_year: false,
            in_month: false,
            in_day: false,
        }
    }

    fn new_pub(pub_priority: u8, iso_attr: Option<String>) -> Self {
        Self {
            is_history: false,
            date_type: String::new(),
            pub_priority,
            iso_attr,
            year_buf: String::new(),
            month_buf: String::new(),
            day_buf: String::new(),
            in_year: false,
            in_month: false,
            in_day: false,
        }
    }
}

#[derive(Clone, Debug, Default)]
struct ActiveMetaAuthor {
    surname_buf: String,
    given_names_buf: String,
    orcid_buf: String,
    in_surname: bool,
    in_given_names: bool,
    in_orcid: bool,
}

#[derive(Clone, Debug, Default)]
struct ActiveAwardGroup {
    funders: Vec<String>,
    award_ids: Vec<String>,
    funder_buf: String,
    award_id_buf: String,
    in_funding_source: bool,
    in_institution_id: usize,
    in_award_id: bool,
}

struct JatsBuilder {
    text_buf: Vec<u8>,
    blocks: Vec<BlockRec>,
    spans: Vec<SpanRec>,
    tables: Vec<TableRec>,
    cells: Vec<TableCellRec>,
    refs: Vec<RefEntryRec>,
    figures: Vec<FigureRec>,
    total_table_cells: usize,
    total_occupied_slots: usize,
    max_table_cells: usize,

    // Context stack flags
    in_sub_article: usize,
    in_response: usize,
    in_abstract: usize,
    in_ref_list: usize,
    in_title_group: usize,
    in_article_meta: usize,
    in_history: usize,
    in_contrib_group: usize,
    in_funding_group: usize,

    // Article-level metadata state (single streaming pass)
    article_meta: JatsArticleMeta,
    active_article_id_type: Option<String>,
    article_id_buf: String,
    active_meta_date: Option<ActiveMetaDate>,
    received_date_yyyymmdd: Option<u32>,
    accepted_date_yyyymmdd: Option<u32>,
    pub_date_best: Option<(u8, u32)>,
    meta_contrib_depth: usize,
    active_meta_author: Option<ActiveMetaAuthor>,
    active_award_group: Option<ActiveAwardGroup>,

    // Bounded collector stacks (P2-2: safe under arbitrary nesting)
    active_block: Option<(u8, TextCapture)>,
    table_stack: Vec<ActiveTableWrap>,
    figure_stack: Vec<ActiveFigure>,
    ref_stack: Vec<ActiveRef>,
    sup_sub_stack: Vec<SupSubFrame>,
    in_footnote_xref: usize,
}

impl JatsBuilder {
    fn new(max_table_cells: usize) -> Self {
        Self {
            text_buf: Vec::with_capacity(8192),
            blocks: Vec::new(),
            spans: Vec::new(),
            tables: Vec::new(),
            cells: Vec::new(),
            refs: Vec::new(),
            figures: Vec::new(),
            total_table_cells: 0,
            total_occupied_slots: 0,
            max_table_cells,
            in_sub_article: 0,
            in_response: 0,
            in_abstract: 0,
            in_ref_list: 0,
            in_title_group: 0,
            in_article_meta: 0,
            in_history: 0,
            in_contrib_group: 0,
            in_funding_group: 0,
            article_meta: JatsArticleMeta::default(),
            active_article_id_type: None,
            article_id_buf: String::new(),
            active_meta_date: None,
            received_date_yyyymmdd: None,
            accepted_date_yyyymmdd: None,
            pub_date_best: None,
            meta_contrib_depth: 0,
            active_meta_author: None,
            active_award_group: None,
            active_block: None,
            table_stack: Vec::new(),
            figure_stack: Vec::new(),
            ref_stack: Vec::new(),
            sup_sub_stack: Vec::new(),
            in_footnote_xref: 0,
        }
    }

    fn is_in_isolated_sub_or_response(&self) -> bool {
        self.in_sub_article > 0 || self.in_response > 0
    }

    fn effective_block_kind(&self, base: u8) -> u8 {
        if self.in_response > 0 {
            BLOCK_KIND_RESPONSE
        } else if self.in_sub_article > 0 {
            BLOCK_KIND_SUB_ARTICLE
        } else if self.in_ref_list > 0 {
            BLOCK_KIND_REFERENCES
        } else if self.in_abstract > 0 && base == BLOCK_KIND_BODY {
            BLOCK_KIND_ABSTRACT
        } else {
            base
        }
    }

    fn emit_block_and_span(
        &mut self,
        block_kind: u8,
        raw_text: &str,
        extra_span_flags: u32,
    ) -> Option<(u32, u32, u32, u32)> {
        let cleaned = normalize_inline_ws(raw_text);
        if cleaned.is_empty() {
            return None;
        }
        let byte_start = self.text_buf.len() as u32;
        self.text_buf.extend_from_slice(cleaned.as_bytes());
        let byte_end = self.text_buf.len() as u32;
        self.text_buf.push(b'\n');

        let block_id = self.blocks.len() as u32;
        self.blocks.push(BlockRec {
            block_id,
            parent_block_id: ABSENT_BLOCK_ID,
            page_idx: 0,
            byte_start,
            byte_end,
            bbox: [0.0; 4],
            block_kind,
            source_enum: 1, // JATS/TEI XML
            _reserved: [0, 0],
        });

        let mut prov_flags = extra_span_flags;
        if block_kind == BLOCK_KIND_REFERENCES {
            prov_flags |= FLAG_IN_REFERENCES;
        }
        let span_id = self.spans.len() as u32;
        self.spans.push(SpanRec {
            span_id,
            block_id,
            page_idx: 0,
            byte_start,
            byte_end,
            raw_start: 0,
            raw_end: 0,
            ocr_start: 0,
            ocr_end: 0,
            font_id: 0,
            rgba: 0x0000_00ff,
            prov_flags,
            bbox: [0.0; 4],
            font_pt: 10.0,
            render_mode: 0,
            script_role: 0,
            _reserved: [0, 0],
        });

        Some((block_id, span_id, byte_start, byte_end))
    }

    fn push_text(&mut self, s: &str) {
        if s.is_empty() {
            return;
        }
        // Inside <sup> or <sub> capture?
        if let Some(frame) = self.sup_sub_stack.last_mut() {
            frame.buf.push_str(s);
            return;
        }
        // Inside <ref>?
        if let Some(r) = self.ref_stack.last_mut() {
            r.full_text.push_str(s);
            if r.in_surname {
                r.surname_buf.push_str(s);
            }
            if r.in_year {
                r.year_buf.push_str(s);
            }
            if r.active_pub_id_type.is_some() {
                r.pub_id_buf.push_str(s);
            }
            if r.in_ext_link && (s.contains("http://") || s.contains("https://")) {
                r.has_url = true;
            }
            return;
        }
        // Inside top-level article metadata collectors?
        if self.active_article_id_type.is_some() {
            self.article_id_buf.push_str(s);
        }
        if let Some(d) = self.active_meta_date.as_mut() {
            if d.in_year {
                d.year_buf.push_str(s);
            }
            if d.in_month {
                d.month_buf.push_str(s);
            }
            if d.in_day {
                d.day_buf.push_str(s);
            }
        }
        if let Some(a) = self.active_meta_author.as_mut() {
            if a.in_surname {
                a.surname_buf.push_str(s);
            }
            if a.in_given_names {
                a.given_names_buf.push_str(s);
            }
            if a.in_orcid {
                a.orcid_buf.push_str(s);
            }
        }
        if let Some(ag) = self.active_award_group.as_mut() {
            if ag.in_funding_source && ag.in_institution_id == 0 {
                ag.funder_buf.push_str(s);
            }
            if ag.in_award_id {
                ag.award_id_buf.push_str(s);
            }
        }
        // Inside <table-wrap>?
        if let Some(tw) = self.table_stack.last_mut() {
            if let Some(cell) = tw.current_cell.as_mut() {
                cell.capture.buf.push_str(s);
                return;
            }
            if tw.in_footnote
                && let Some(foot) = tw.footnote_capture.as_mut()
            {
                foot.buf.push_str(s);
                return;
            }
            if tw.in_caption
                && let Some(cap) = tw.caption_capture.as_mut()
            {
                cap.buf.push_str(s);
                return;
            }
            return;
        }
        // Inside <fig> caption?
        if let Some(fig) = self.figure_stack.last_mut()
            && let Some(cap) = fig.caption_capture.as_mut()
        {
            cap.buf.push_str(s);
            return;
        }
        // Inside active text block?
        if let Some((_, cap)) = self.active_block.as_mut() {
            cap.buf.push_str(s);
        }
    }

    fn current_capture_mut(&mut self) -> Option<&mut TextCapture> {
        if let Some(tw) = self.table_stack.last_mut() {
            if let Some(cell) = tw.current_cell.as_mut() {
                return Some(&mut cell.capture);
            }
            if tw.in_footnote
                && let Some(foot) = tw.footnote_capture.as_mut()
            {
                return Some(foot);
            }
            if tw.in_caption
                && let Some(cap) = tw.caption_capture.as_mut()
            {
                return Some(cap);
            }
            return None;
        }
        if let Some(fig) = self.figure_stack.last_mut()
            && let Some(cap) = fig.caption_capture.as_mut()
        {
            return Some(cap);
        }
        self.active_block.as_mut().map(|(_, cap)| cap)
    }

    fn flush_sup_sub_frame(&mut self, frame: SupSubFrame) {
        let inner = frame.buf.trim();
        if inner.is_empty() {
            return;
        }
        // If nested inside an outer sup/sub, just append text.
        if let Some(outer) = self.sup_sub_stack.last_mut() {
            outer.buf.push_str(inner);
            outer.is_footnote_xref |= frame.is_footnote_xref;
            return;
        }
        if let Some(r) = self.ref_stack.last_mut() {
            r.full_text.push_str(inner);
            return;
        }
        let Some(cap) = self.current_capture_mut() else {
            return;
        };

        if frame.is_sup {
            apply_sup_to_capture(cap, inner, frame.is_footnote_xref);
        } else {
            apply_sub_to_capture(cap, inner);
        }
    }

    fn flush_active_block(&mut self) {
        if let Some((kind, cap)) = self.active_block.take() {
            let flags = if cap.had_sup_attached {
                FLAG_SUPERSCRIPT_ATTACHED
            } else {
                0
            };
            let _ = self.emit_block_and_span(kind, &cap.buf, flags);
        }
    }

    fn start_table_cell(&mut self, start: &BytesStart<'_>, is_th: bool) -> Result<(), JatsIngestError> {
        if self.total_table_cells >= self.max_table_cells {
            return Err(JatsIngestError::MaxTableCellsExceeded {
                max: self.max_table_cells,
            });
        }
        self.total_table_cells += 1;

        let raw_col_span = parse_span_attr(start, &["colspan", "cols"]);
        let row_span = parse_span_attr(start, &["rowspan", "rows"]);
        let is_tei_head = attr_value_ci(start, "role")
            .is_some_and(|r| r.eq_ignore_ascii_case("label") || r.eq_ignore_ascii_case("header"));

        if let Some(tw) = self.table_stack.last_mut() {
            let r = tw.current_row;
            // P0-1: Strict column clamping (`c < MAX_SPAN_ATTR` and `c + col_span <= MAX_SPAN_ATTR`).
            let mut c = 0u16;
            while c < MAX_SPAN_ATTR && tw.occupied.contains(&(r, c)) {
                c += 1;
            }
            let over_cap = c >= MAX_SPAN_ATTR;
            if over_cap {
                c = MAX_SPAN_ATTR - 1;
            }
            let col_span = raw_col_span.min(MAX_SPAN_ATTR.saturating_sub(c)).max(1);

            // P1-1: Cap total `rowspan * colspan` occupancy insertions BEFORE looping!
            let area = usize::from(row_span).saturating_mul(usize::from(raw_col_span));
            if tw.occupied_inserts.saturating_add(area) > MAX_TABLE_OCCUPIED
                || self.total_occupied_slots.saturating_add(area) > MAX_TABLE_OCCUPIED
            {
                return Err(JatsIngestError::MaxTableCellsExceeded {
                    max: self.max_table_cells,
                });
            }
            tw.occupied_inserts = tw.occupied_inserts.saturating_add(area);
            self.total_occupied_slots = self.total_occupied_slots.saturating_add(area);

            if !over_cap {
                for rr in r..r.saturating_add(u32::from(row_span)) {
                    for cc in c..c.saturating_add(col_span) {
                        tw.occupied.insert((rr, cc));
                    }
                }
            }
            tw.max_col = tw
                .max_col
                .max(c.saturating_add(col_span).min(MAX_SPAN_ATTR));
            tw.current_cell = Some(ActiveTableCell {
                row: r,
                col: c,
                row_span,
                col_span,
                is_header: is_th || tw.in_thead || is_tei_head,
                capture: TextCapture::new(),
            });
        }
        Ok(())
    }

    fn finish_table_cell(&mut self) {
        let Some((cell, is_isolated)) = self
            .table_stack
            .last_mut()
            .and_then(|tw| tw.current_cell.take().map(|c| (c, tw.is_isolated)))
        else {
            return;
        };
        let cleaned = normalize_inline_ws(&cell.capture.buf);
        let byte_start = self.text_buf.len() as u32;
        self.text_buf.extend_from_slice(cleaned.as_bytes());
        let byte_end = self.text_buf.len() as u32;
        self.text_buf.push(b'\n');

        let role_enum = if cell.is_header {
            if cell.col_span > 1 {
                CELL_ROLE_SUPER_HEADER
            } else {
                CELL_ROLE_COL_HEADER
            }
        } else if cell.col == 0 {
            CELL_ROLE_ROW_STUB
        } else {
            CELL_ROLE_DATA
        };
        let prov_flags = if cell.capture.had_sup_attached {
            FLAG_SUPERSCRIPT_ATTACHED
        } else {
            0
        };

        // Emit a SpanRec for the cell so span lookups and provenance flags stay consistent.
        let block_kind = self.effective_block_kind(BLOCK_KIND_BODY);
        let block_id = self.blocks.len() as u32;
        self.blocks.push(BlockRec {
            block_id,
            parent_block_id: ABSENT_BLOCK_ID,
            page_idx: 0,
            byte_start,
            byte_end,
            bbox: [0.0; 4],
            block_kind,
            source_enum: 1,
            _reserved: [0, 0],
        });
        let span_id = self.spans.len() as u32;
        self.spans.push(SpanRec {
            span_id,
            block_id,
            page_idx: 0,
            byte_start,
            byte_end,
            raw_start: 0,
            raw_end: 0,
            ocr_start: 0,
            ocr_end: 0,
            font_id: 0,
            rgba: 0x0000_00ff,
            prov_flags,
            bbox: [0.0; 4],
            font_pt: 10.0,
            render_mode: 0,
            script_role: 0,
            _reserved: [0, 0],
        });

        // P2-1: NEVER emit TableCellRec inside `<sub-article>` or `<response>`.
        if is_isolated {
            return;
        }

        if let Some(tw) = self.table_stack.last_mut() {
            tw.pending_cells.push(TableCellRec {
                cell_id: 0,
                table_id: 0,
                row: cell.row,
                byte_start,
                byte_end,
                prov_flags,
                col: cell.col,
                row_span: cell.row_span,
                col_span: cell.col_span,
                role_enum,
                _reserved: 0,
            });
        }
    }

    fn finish_table_wrap(&mut self) {
        let Some(mut tw) = self.table_stack.pop() else {
            return;
        };
        if let Some(cap) = tw.caption_capture.take()
            && let Some((bid, _, _, _)) =
                self.emit_block_and_span(self.effective_block_kind(BLOCK_KIND_CAPTION), &cap.buf, 0)
        {
            tw.caption_block_id = bid;
        }
        if let Some(foot) = tw.footnote_capture.take()
            && let Some((bid, _, _, _)) = self.emit_block_and_span(
                self.effective_block_kind(BLOCK_KIND_FOOTNOTE),
                &foot.buf,
                0,
            )
        {
            tw.footnote_block_id = bid;
        }
        // P2-1: NEVER emit TableRec for tables inside `<sub-article>` or `<response>`.
        if tw.is_isolated || tw.pending_cells.is_empty() {
            return;
        }

        let table_id = self.tables.len() as u32;
        let cell_start = self.cells.len() as u32;
        let mut row_count = 0u32;
        for mut c in tw.pending_cells {
            c.cell_id = self.cells.len() as u32;
            c.table_id = table_id;
            row_count = row_count.max(c.row + u32::from(c.row_span.max(1)));
            self.cells.push(c);
        }
        let cell_end = self.cells.len() as u32;
        self.tables.push(TableRec {
            table_id,
            page_idx: 0,
            cell_start,
            cell_end,
            caption_block_id: tw.caption_block_id,
            footnote_block_id: tw.footnote_block_id,
            bbox: [0.0; 4],
            row_count,
            col_count: tw.max_col.min(MAX_SPAN_ATTR),
            slot_conf_q16: CONF_Q16_HIGH,
        });
    }

    fn finish_figure(&mut self) {
        let Some(mut fig) = self.figure_stack.pop() else {
            return;
        };
        if let Some(cap) = fig.caption_capture.take()
            && let Some((bid, _, _, _)) =
                self.emit_block_and_span(self.effective_block_kind(BLOCK_KIND_CAPTION), &cap.buf, 0)
        {
            fig.caption_block_id = bid;
        }
        if self.is_in_isolated_sub_or_response() {
            return;
        }
        let fig_id = self.figures.len() as u32;
        self.figures.push(FigureRec {
            fig_id,
            page_idx: 0,
            caption_block_id: fig.caption_block_id,
            xobj_width: 0,
            xobj_height: 0,
            xobj_blake3: [0u8; 32],
            bbox: [0.0; 4],
            tool_profile_id: 0,
            modality: 0,
            _reserved: 0,
            b_extract_bits: 0.0,
        });
    }

    fn finish_ref(&mut self) {
        let Some(r) = self.ref_stack.pop() else {
            return;
        };
        let cleaned = normalize_inline_ws(&r.full_text);
        let fallback_text = if cleaned.is_empty() {
            let mut synth = String::new();
            for s in &r.surnames {
                if !synth.is_empty() {
                    synth.push_str(", ");
                }
                synth.push_str(s);
            }
            if r.year > 0 {
                synth.push_str(&format!(" ({})", r.year));
            }
            if let Some(ref d) = r.doi_raw {
                synth.push_str(&format!(" doi:{d}"));
            }
            synth
        } else {
            cleaned
        };
        if fallback_text.is_empty() {
            return;
        }
        let Some((_, span_id, byte_start, byte_end)) =
            self.emit_block_and_span(BLOCK_KIND_REFERENCES, &fallback_text, FLAG_IN_REFERENCES)
        else {
            return;
        };

        let mut ref_flags: u16 = 0;
        let mut doi_hash_lo: u64 = 0;
        let mut doi_hash_hi: u64 = 0;
        let doi_candidate = r
            .doi_raw
            .as_deref()
            .or_else(|| extract_inline_doi(&fallback_text));
        if let Some(d_str) = doi_candidate
            && let Ok(h) = canonical_doi_hash(d_str)
        {
            doi_hash_lo = h as u64;
            doi_hash_hi = (h >> 64) as u64;
            ref_flags |= REF_FLAG_HAS_DOI;
        }

        let mut arxiv_id_packed: u64 = 0;
        let arxiv_candidate = r
            .arxiv_raw
            .as_deref()
            .or_else(|| extract_inline_arxiv(&fallback_text));
        if let Some(a_str) = arxiv_candidate
            && let Ok(packed) = ArxivIdPacked::parse(a_str)
        {
            arxiv_id_packed = packed.0;
            ref_flags |= REF_FLAG_HAS_ARXIV;
        }

        let pmid = r.pmid;
        if pmid != 0 {
            ref_flags |= REF_FLAG_HAS_PMID;
        }
        if r.has_url
            || fallback_text.contains("http://")
            || fallback_text.contains("https://")
        {
            ref_flags |= REF_FLAG_HAS_URL;
        }
        if r.has_volume_or_page {
            ref_flags |= REF_FLAG_HAS_VOLUME_PAGE;
        }

        let mut author_hashes = [0u64; 10];
        let mut author_count = 0u8;
        for surname in r.surnames.iter().take(10) {
            let h = hash_author_surname(surname);
            if h != 0 {
                author_hashes[author_count as usize] = h;
                author_count += 1;
            }
        }
        let year = if r.year != 0 {
            r.year
        } else {
            extract_year_4digit(&fallback_text)
        };
        let et_al = u8::from(
            r.et_al
                || fallback_text.to_ascii_lowercase().contains("et al.")
                || fallback_text.to_ascii_lowercase().contains("et al "),
        );

        let ref_id = self.refs.len() as u32;
        self.refs.push(RefEntryRec {
            ref_id,
            span_id,
            doi_hash_lo,
            doi_hash_hi,
            arxiv_id_packed,
            author_hashes,
            pmid,
            byte_start,
            byte_end,
            year,
            author_count,
            et_al,
            ref_flags,
            _reserved: [0; 6],
        });
    }
}

fn normalize_inline_ws(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_ws = true;
    for ch in s.chars() {
        if ch.is_whitespace() {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            out.push(ch);
            prev_ws = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

fn is_signed_int_exponent(s: &str) -> bool {
    let mut chars = s.chars().peekable();
    if let Some(&c) = chars.peek()
        && matches!(c, '+' | '-' | '\u{2212}' | '\u{2013}')
    {
        chars.next();
    }
    let mut digits = 0usize;
    for c in chars {
        if c.is_ascii_digit() {
            digits += 1;
        } else {
            return false;
        }
    }
    digits > 0 && digits <= 4
}

fn is_footnote_marker_sup(s: &str) -> bool {
    let t = s.trim();
    if t.is_empty() || t.chars().count() > 5 {
        return false;
    }
    if t.bytes().all(|b| b.is_ascii_digit()) && t.len() <= 2 {
        return true;
    }
    if t.chars()
        .all(|c| matches!(c, '*' | '\u{2020}' | '\u{2021}' | '\u{00a7}' | '\u{00b6}' | '#' | ',' | ' '))
        && t.chars().any(|c| !matches!(c, ',' | ' '))
    {
        return true;
    }
    if t.chars()
        .all(|c| c.is_ascii_lowercase() || matches!(c, ',' | ' '))
        && t.chars().filter(|c| c.is_ascii_lowercase()).count() <= 3
    {
        return true;
    }
    false
}

fn apply_sup_to_capture(cap: &mut TextCapture, inner: &str, is_footnote_xref: bool) {
    let trimmed_before = cap.buf.trim_end();

    // 1. Scientific exponent after `10` (`10<sup>-5</sup>` -> `10^-5`)
    if !is_footnote_xref
        && is_signed_int_exponent(inner)
        && let Some(before_10) = trimmed_before.strip_suffix("10")
    {
        let prev_ok = before_10.trim_end().chars().next_back().is_none_or(|c| {
            matches!(
                c,
                '\u{00d7}' | 'x' | 'X' | '*' | '\u{00b7}' | '(' | '=' | '<' | '>' | '\u{2264}' | '\u{2265}' | ' '
            )
        });
        if prev_ok {
            cap.buf.push('^');
            for ch in inner.chars() {
                if matches!(ch, '\u{2212}' | '\u{2013}') {
                    cap.buf.push('-');
                } else {
                    cap.buf.push(ch);
                }
            }
            return;
        }
    }

    // 2. Power of statistical symbol (`χ<sup>2</sup>` -> `χ^2`, `R<sup>2</sup>` -> `R^2`)
    if !is_footnote_xref
        && matches!(inner, "2" | "3" | "-1" | "-2" | "\u{2212}1" | "\u{2212}2")
        && let Some(last_ch) = trimmed_before.chars().next_back()
        && matches!(last_ch, '\u{03c7}' | 'R' | 'r' | '\u{03b7}' | '\u{03c9}' | 'm' | 's')
    {
        cap.buf.push('^');
        cap.buf.push_str(inner);
        return;
    }

    // 3. Footnote superscript attached to a number (`12.34<sup>1</sup>` -> `12.34` + FLAG_SUPERSCRIPT_ATTACHED)
    let ends_with_digit = trimmed_before
        .chars()
        .next_back()
        .is_some_and(|c| c.is_ascii_digit() || c == ')' || c == '%');
    if ends_with_digit && (is_footnote_xref || is_footnote_marker_sup(inner)) {
        cap.had_sup_attached = true;
        // Never glue footnote digits onto the number!
        return;
    }

    // 4. Ordinals (`1<sup>st</sup>`) or footnote markers at start of footnote text (`<sup>1</sup>Data are...`)
    if matches!(inner.to_ascii_lowercase().as_str(), "st" | "nd" | "rd" | "th") {
        cap.buf.push_str(inner);
    } else if trimmed_before.is_empty() {
        cap.buf.push_str(inner);
        cap.buf.push(' ');
    } else if !is_footnote_xref {
        cap.buf.push('^');
        cap.buf.push_str(inner);
    }
}

fn apply_sub_to_capture(cap: &mut TextCapture, inner: &str) {
    let trimmed_before = cap.buf.trim_end();
    let is_stat_base = trimmed_before.chars().next_back().is_some_and(|c| {
        matches!(
            c,
            't' | 'F'
                | 'r'
                | 'R'
                | 'Z'
                | 'z'
                | 'Q'
                | 'U'
                | 'H'
                | 'W'
                | 'p'
                | 'n'
                | 'N'
                | 'd'
                | '\u{03c7}'
                | '\u{03b7}'
                | '\u{03c9}'
                | '\u{03c1}'
                | '\u{03b1}'
                | '\u{03b2}'
        )
    }) && trimmed_before
        .chars()
        .rev()
        .nth(1)
        .is_none_or(|prev| !prev.is_ascii_alphabetic());

    if is_stat_base {
        cap.buf.push('_');
        cap.buf.push_str(inner);
    } else {
        cap.buf.push_str(inner);
    }
}

fn parse_month_token(s: &str) -> Option<u32> {
    let t = s.trim();
    if t.is_empty() {
        return None;
    }
    if let Ok(m) = t.parse::<u32>()
        && (1..=12).contains(&m)
    {
        return Some(m);
    }
    let lower = t.to_ascii_lowercase();
    let prefix = lower.get(..3).unwrap_or(&lower);
    match prefix {
        "jan" => Some(1),
        "feb" => Some(2),
        "mar" => Some(3),
        "apr" => Some(4),
        "may" => Some(5),
        "jun" => Some(6),
        "jul" => Some(7),
        "aug" => Some(8),
        "sep" => Some(9),
        "oct" => Some(10),
        "nov" => Some(11),
        "dec" => Some(12),
        _ => None,
    }
}

fn parse_day_token(s: &str) -> Option<u32> {
    let t = s.trim();
    if let Ok(d) = t.parse::<u32>()
        && (1..=31).contains(&d)
    {
        return Some(d);
    }
    None
}

fn parse_iso_yyyymmdd(s: &str) -> Option<u32> {
    let mut parts = s.trim().split('-');
    let y = parts.next()?.parse::<u32>().ok()?;
    if !(1800..=2100).contains(&y) {
        return None;
    }
    let m = parts
        .next()
        .and_then(|p| p.parse::<u32>().ok())
        .filter(|m| (1..=12).contains(m))
        .unwrap_or(1);
    let d = parts
        .next()
        .and_then(|p| p.parse::<u32>().ok())
        .filter(|d| (1..=31).contains(d))
        .unwrap_or(1);
    Some(y * 10_000 + m * 100 + d)
}

fn pack_active_meta_date(d: &ActiveMetaDate) -> Option<u32> {
    let y = extract_year_4digit(&d.year_buf);
    if y != 0 {
        let m = parse_month_token(&d.month_buf).unwrap_or(1);
        let day = parse_day_token(&d.day_buf).unwrap_or(1);
        return Some(u32::from(y) * 10_000 + m * 100 + day);
    }
    d.iso_attr.as_deref().and_then(parse_iso_yyyymmdd)
}

fn pub_date_priority(e: &BytesStart<'_>) -> u8 {
    if let Some(pt) = attr_value_ci(e, "pub-type") {
        let lc = pt.trim().to_ascii_lowercase();
        if lc == "epub" || lc == "epub-ppub" {
            return 3;
        }
        if lc == "ppub" {
            return 2;
        }
        if lc == "collection" {
            return 1;
        }
    }
    if let Some(pf) = attr_value_ci(e, "publication-format") {
        let lc = pf.trim().to_ascii_lowercase();
        if lc == "electronic" {
            return 3;
        }
        if lc == "print" {
            return 2;
        }
    }
    0
}

fn record_meta_date(b: &mut JatsBuilder, d: ActiveMetaDate) {
    let Some(packed) = pack_active_meta_date(&d) else {
        return;
    };
    if d.is_history {
        match d.date_type.as_str() {
            "received" if b.received_date_yyyymmdd.is_none() => {
                b.received_date_yyyymmdd = Some(packed);
            }
            "accepted" if b.accepted_date_yyyymmdd.is_none() => {
                b.accepted_date_yyyymmdd = Some(packed);
            }
            _ => {}
        }
    } else {
        let should_replace = match b.pub_date_best {
            None => true,
            Some((best_prio, _)) => d.pub_priority > best_prio,
        };
        if should_replace {
            b.pub_date_best = Some((d.pub_priority, packed));
        }
    }
}

fn extract_year_4digit(s: &str) -> u16 {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i + 4 <= bytes.len() {
        if bytes[i..i + 4].iter().all(u8::is_ascii_digit) {
            let left_ok = i == 0 || !bytes[i - 1].is_ascii_digit();
            let right_ok = i + 4 == bytes.len() || !bytes[i + 4].is_ascii_digit();
            if left_ok
                && right_ok
                && let Ok(y) = s[i..i + 4].parse::<u16>()
                && (1800..=2100).contains(&y)
            {
                return y;
            }
        }
        i += 1;
    }
    0
}

fn extract_inline_doi(s: &str) -> Option<&str> {
    let idx = s.find("10.")?;
    let rest = &s[idx..];
    let end = rest
        .find(|c: char| c.is_whitespace() || matches!(c, '<' | '>' | '"'))
        .unwrap_or(rest.len());
    let candidate = &rest[..end];
    if candidate.contains('/') {
        Some(candidate)
    } else {
        None
    }
}

fn extract_inline_arxiv(s: &str) -> Option<&str> {
    let lc = s.to_ascii_lowercase();
    let idx = lc.find("arxiv:")?;
    let rest = s[idx + 6..].trim_start();
    let end = rest
        .find(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | ')' | ']'))
        .unwrap_or(rest.len());
    let candidate = &rest[..end];
    (!candidate.is_empty()).then_some(candidate)
}

/// Ingests NISO-JATS or TEI XML bytes into a verified, enriched `BaseSlab` with hard XXE/XML-bomb
/// defenses, lossless `<table-wrap>` binding, `<sub-article>`/`<response>` isolation, and M1c AST extraction.
pub fn ingest_jats_bytes(
    bytes: &[u8],
    cfg: &JatsIngestConfig,
) -> Result<JatsIngestOutput, JatsIngestError> {
    if bytes.len() > cfg.max_xml_bytes {
        return Err(JatsIngestError::InputTooLarge {
            actual: bytes.len(),
            max: cfg.max_xml_bytes,
        });
    }

    let (doc_id, content_blake3) = DocId::from_raw_bytes(bytes);

    let xml_full = std::str::from_utf8(bytes)?;
    let xml = xml_full.strip_prefix('\u{feff}').unwrap_or(xml_full);

    // Pre-scan unconditional ban on `<!ENTITY` and (when reject_all_doctype) any case of `<!DOCTYPE` (P3-3).
    if contains_ascii_ci(xml, "<!entity") {
        return Err(JatsIngestError::UnsafeDtdOrEntity(
            "<!ENTITY declaration is unconditionally forbidden".to_owned(),
        ));
    }
    if cfg.reject_all_doctype && contains_ascii_ci(xml, "<!doctype") {
        return Err(JatsIngestError::UnsafeDtdOrEntity(
            "<!DOCTYPE declaration rejected".to_owned(),
        ));
    }

    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(false);
    reader.config_mut().check_end_names = true;

    let mut builder = JatsBuilder::new(cfg.max_table_cells);
    let mut depth: usize = 0;

    loop {
        match reader.read_event() {
            Ok(Event::DocType(dt)) => {
                let dt_str: &str = &dt;
                if cfg.reject_all_doctype
                    || dt_str.contains('[')
                    || contains_ascii_ci(dt_str, "entity")
                    || contains_ascii_ci(dt_str, "system")
                    || contains_ascii_ci(dt_str, "file://")
                    || contains_ascii_ci(dt_str, "http://")
                    || contains_ascii_ci(dt_str, "https://")
                    || dt_str.contains("://")
                {
                    return Err(JatsIngestError::UnsafeDtdOrEntity(
                        "<!DOCTYPE declaration rejected".to_owned(),
                    ));
                }
            }
            Ok(Event::Start(e)) => {
                depth += 1;
                if depth > cfg.max_xml_depth {
                    return Err(JatsIngestError::MaxDepthExceeded {
                        max: cfg.max_xml_depth,
                    });
                }
                validate_start_attributes(&e)?;
                handle_start_element(&mut builder, &e, false)?;
            }
            Ok(Event::Empty(e)) => {
                if depth + 1 > cfg.max_xml_depth {
                    return Err(JatsIngestError::MaxDepthExceeded {
                        max: cfg.max_xml_depth,
                    });
                }
                validate_start_attributes(&e)?;
                handle_start_element(&mut builder, &e, true)?;
            }
            Ok(Event::End(e)) => {
                depth = depth.saturating_sub(1);
                let name = e.local_name();
                handle_end_element(&mut builder, name.as_ref());
            }
            Ok(Event::Text(e)) => {
                let txt = e.xml10_content();
                builder.push_text(&txt);
            }
            Ok(Event::CData(e)) => {
                let txt: &str = &e;
                builder.push_text(txt);
            }
            Ok(Event::GeneralRef(e)) => {
                match e.resolve_char_ref() {
                    Ok(Some(ch)) => {
                        let mut buf = [0u8; 4];
                        builder.push_text(ch.encode_utf8(&mut buf));
                    }
                    Ok(None) => {
                        let name: &str = &e;
                        if let Some(resolved) = resolve_safe_named_entity(name) {
                            builder.push_text(resolved);
                        } else {
                            return Err(JatsIngestError::UnsafeDtdOrEntity(format!(
                                "custom or unrecognized entity &{name}; rejected"
                            )));
                        }
                    }
                    Err(err) => {
                        return Err(JatsIngestError::MalformedXml(err.to_string()));
                    }
                }
            }
            Ok(Event::Comment(_) | Event::Decl(_) | Event::PI(_)) => {}
            Ok(Event::Eof) => {
                // P2-3: Reject truncated XML with unclosed tags at EOF.
                if depth != 0 {
                    return Err(JatsIngestError::MalformedXml(
                        "unclosed XML tags at EOF".to_owned(),
                    ));
                }
                break;
            }
            Err(err) => {
                return Err(JatsIngestError::MalformedXml(err.to_string()));
            }
        }
    }

    builder.flush_active_block();
    while !builder.table_stack.is_empty() {
        builder.finish_table_wrap();
    }
    while !builder.figure_stack.is_empty() {
        builder.finish_figure();
    }
    while !builder.ref_stack.is_empty() {
        builder.finish_ref();
    }

    let span_end = builder.spans.len() as u32;
    let pages = vec![PageRec {
        page_idx: 0,
        span_start: 0,
        span_end,
        interval_start: 0,
        interval_end: 0,
        page_flags: 0,
        width_pt: 0.0,
        height_pt: 0.0,
        rotation_deg: 0,
        _reserved: 0,
    }];

    let mut slab_input = BaseSlabInput {
        doc_id: doc_id.0,
        content_blake3,
        text_buf: builder.text_buf,
        raw_stream_buf: Vec::new(),
        pages,
        blocks: builder.blocks,
        spans: builder.spans,
        tables: builder.tables,
        cells: builder.cells,
        bindings: Vec::new(),
        numbers: Vec::new(),
        nhst_claims: Vec::new(),
        refs: builder.refs,
        figures: builder.figures,
        pdf_meta: PdfMetaRec::default(),
        vector_prims: Vec::new(),
        methods_meta: MethodsMetaRec::default(),
    };

    // Run M1c + shared M1b table binding strictly on body-only text (excluding refs/sub-article/response).
    let full_text = String::from_utf8_lossy(&slab_input.text_buf).into_owned();
    let _ = tag_quoted_spans(&full_text, &mut slab_input.spans);

    let body_text =
        build_body_only_masked_text(&slab_input.text_buf, &slab_input.blocks, &slab_input.spans);
    slab_input.methods_meta = extract_methods_meta(&body_text);
    // P3-5: Mask table cell byte ranges out of prose tokenization so cell numbers are not duplicated.
    let prose_text = mask_table_cells_for_prose(&body_text, &slab_input.cells);
    slab_input.numbers =
        tokenize_numbers_in_spans(&prose_text, &slab_input.spans, SourceChannel::TextBuf as u8);
    for num in &mut slab_input.numbers {
        num.cell_id = PROSE_CELL_ID;
    }

    bind_tables_into_input(&mut slab_input);

    slab_input.nhst_claims = parse_nhst_claims_into(
        &body_text,
        &slab_input.spans,
        SourceChannel::TextBuf as u8,
        &mut slab_input.numbers,
    );
    for (idx, num) in slab_input.numbers.iter_mut().enumerate() {
        num.num_id = idx as u32;
    }

    let slab_bytes = encode_base_slab(&slab_input)?;
    let slab = decode_base_slab(&slab_bytes)?;

    builder.article_meta.submission_date_yyyymmdd = builder
        .received_date_yyyymmdd
        .or(builder.accepted_date_yyyymmdd);
    builder.article_meta.pub_date_yyyymmdd = builder.pub_date_best.map(|(_, d)| d);

    Ok(JatsIngestOutput {
        doc_id,
        content_blake3,
        article_meta: builder.article_meta,
        slab_input,
        slab_bytes,
        slab,
    })
}

fn handle_start_element(
    b: &mut JatsBuilder,
    e: &BytesStart<'_>,
    is_empty: bool,
) -> Result<(), JatsIngestError> {
    let local = e.local_name();
    let tag = local.as_ref();

    // Empty self-closing markers inside <ref>, <history>, <pub-date>, or text.
    if is_empty {
        if tag.eq_ignore_ascii_case("etal")
            && let Some(r) = b.ref_stack.last_mut()
        {
            r.et_al = true;
            r.full_text.push_str(" et al.");
        } else if b.in_article_meta > 0
            && !b.is_in_isolated_sub_or_response()
            && b.ref_stack.is_empty()
        {
            if tag == "date" && b.in_history > 0 {
                let dt = attr_value_ci(e, "date-type")
                    .unwrap_or_default()
                    .trim()
                    .to_ascii_lowercase();
                let iso = attr_value_ci(e, "iso-8601-date");
                record_meta_date(b, ActiveMetaDate::new_history(dt, iso));
            } else if tag == "pub-date" {
                let prio = pub_date_priority(e);
                let iso = attr_value_ci(e, "iso-8601-date");
                record_meta_date(b, ActiveMetaDate::new_pub(prio, iso));
            }
        }
        return Ok(());
    }

    match tag {
        "sub-article" => {
            b.flush_active_block();
            b.in_sub_article += 1;
        }
        "response" => {
            b.flush_active_block();
            b.in_response += 1;
        }
        "article-meta" => {
            b.in_article_meta += 1;
        }
        "history" if b.in_article_meta > 0 && !b.is_in_isolated_sub_or_response() => {
            b.in_history += 1;
        }
        "contrib-group" if b.in_article_meta > 0 && !b.is_in_isolated_sub_or_response() => {
            b.in_contrib_group += 1;
        }
        "funding-group" if !b.is_in_isolated_sub_or_response() && b.ref_stack.is_empty() => {
            b.in_funding_group += 1;
        }
        "article-id"
            if b.in_article_meta > 0
                && !b.is_in_isolated_sub_or_response()
                && b.ref_stack.is_empty() =>
        {
            let id_type = attr_value_ci(e, "pub-id-type")
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase();
            if matches!(id_type.as_str(), "pmc" | "pmcid" | "pmid" | "doi") {
                b.active_article_id_type = Some(id_type);
                b.article_id_buf.clear();
            }
        }
        "pub-date"
            if b.in_article_meta > 0
                && !b.is_in_isolated_sub_or_response()
                && b.ref_stack.is_empty() =>
        {
            if b.active_meta_date.is_none() {
                let prio = pub_date_priority(e);
                let iso = attr_value_ci(e, "iso-8601-date");
                b.active_meta_date = Some(ActiveMetaDate::new_pub(prio, iso));
            }
        }
        "date"
            if b.ref_stack.is_empty()
                && b.in_article_meta > 0
                && b.in_history > 0
                && !b.is_in_isolated_sub_or_response() =>
        {
            if b.active_meta_date.is_none() {
                let dt = attr_value_ci(e, "date-type")
                    .unwrap_or_default()
                    .trim()
                    .to_ascii_lowercase();
                let iso = attr_value_ci(e, "iso-8601-date");
                b.active_meta_date = Some(ActiveMetaDate::new_history(dt, iso));
            }
        }
        "year" if b.ref_stack.is_empty() && b.active_meta_date.is_some() => {
            if let Some(d) = b.active_meta_date.as_mut() {
                d.in_year = true;
                d.year_buf.clear();
            }
        }
        "month" if b.ref_stack.is_empty() && b.active_meta_date.is_some() => {
            if let Some(d) = b.active_meta_date.as_mut() {
                d.in_month = true;
                d.month_buf.clear();
            }
        }
        "day" if b.ref_stack.is_empty() && b.active_meta_date.is_some() => {
            if let Some(d) = b.active_meta_date.as_mut() {
                d.in_day = true;
                d.day_buf.clear();
            }
        }
        "contrib"
            if b.in_article_meta > 0
                && b.in_contrib_group > 0
                && !b.is_in_isolated_sub_or_response()
                && b.ref_stack.is_empty() =>
        {
            if b.meta_contrib_depth == 0 {
                let is_author = attr_value_ci(e, "contrib-type")
                    .is_none_or(|t| t.trim().eq_ignore_ascii_case("author"));
                if is_author {
                    b.active_meta_author = Some(ActiveMetaAuthor::default());
                }
            }
            b.meta_contrib_depth += 1;
        }
        "surname" if b.ref_stack.is_empty() && b.active_meta_author.is_some() => {
            if let Some(a) = b.active_meta_author.as_mut() {
                a.in_surname = true;
                a.surname_buf.clear();
            }
        }
        "given-names" if b.ref_stack.is_empty() && b.active_meta_author.is_some() => {
            if let Some(a) = b.active_meta_author.as_mut() {
                a.in_given_names = true;
                a.given_names_buf.clear();
            }
        }
        "contrib-id" if b.ref_stack.is_empty() && b.active_meta_author.is_some() => {
            if attr_value_ci(e, "contrib-id-type")
                .is_some_and(|t| t.trim().eq_ignore_ascii_case("orcid"))
                && let Some(a) = b.active_meta_author.as_mut()
            {
                a.in_orcid = true;
                a.orcid_buf.clear();
            }
        }
        "award-group"
            if b.in_funding_group > 0
                && !b.is_in_isolated_sub_or_response()
                && b.ref_stack.is_empty() =>
        {
            if b.active_award_group.is_none() {
                b.active_award_group = Some(ActiveAwardGroup::default());
            }
        }
        "funding-source" if b.active_award_group.is_some() => {
            if let Some(ag) = b.active_award_group.as_mut() {
                ag.in_funding_source = true;
                ag.funder_buf.clear();
            }
        }
        "institution-id" if b.active_award_group.is_some() => {
            if let Some(ag) = b.active_award_group.as_mut() {
                ag.in_institution_id += 1;
            }
        }
        "award-id" if b.active_award_group.is_some() => {
            if let Some(ag) = b.active_award_group.as_mut() {
                ag.in_award_id = true;
                ag.award_id_buf.clear();
            }
        }
        "abstract" => {
            b.flush_active_block();
            b.in_abstract += 1;
        }
        "title-group" | "titleStmt" => {
            b.in_title_group += 1;
        }
        "ref-list" | "listBibl" => {
            b.flush_active_block();
            b.in_ref_list += 1;
        }
        "ref" | "biblStruct" | "bibl" if b.in_ref_list > 0 => {
            b.flush_active_block();
            if b.ref_stack.len() < MAX_COLLECTOR_STACK {
                b.ref_stack.push(ActiveRef::new());
            }
        }
        "surname" if !b.ref_stack.is_empty() => {
            if let Some(r) = b.ref_stack.last_mut() {
                r.in_surname = true;
                r.surname_buf.clear();
            }
        }
        "year" | "date" if !b.ref_stack.is_empty() => {
            if let Some(r) = b.ref_stack.last_mut() {
                r.in_year = true;
                r.year_buf.clear();
            }
        }
        "pub-id" | "idno" if !b.ref_stack.is_empty() => {
            let id_type = attr_value_ci(e, "pub-id-type")
                .or_else(|| attr_value_ci(e, "type"))
                .unwrap_or_default()
                .to_ascii_lowercase();
            if let Some(r) = b.ref_stack.last_mut() {
                r.active_pub_id_type = Some(id_type);
                r.pub_id_buf.clear();
            }
        }
        "volume" | "fpage" | "lpage" | "biblScope" if !b.ref_stack.is_empty() => {
            if let Some(r) = b.ref_stack.last_mut() {
                r.has_volume_or_page = true;
            }
        }
        "ext-link" | "uri" if !b.ref_stack.is_empty() => {
            if let Some(r) = b.ref_stack.last_mut() {
                r.in_ext_link = true;
                r.has_url = true;
            }
        }
        "etal" if !b.ref_stack.is_empty() => {
            if let Some(r) = b.ref_stack.last_mut() {
                r.et_al = true;
            }
        }
        "table-wrap" => {
            b.flush_active_block();
            if b.table_stack.len() < MAX_COLLECTOR_STACK {
                let iso = b.is_in_isolated_sub_or_response();
                b.table_stack.push(ActiveTableWrap::new(true, iso));
            }
        }
        "table" => {
            let need_push = b.table_stack.last().is_none_or(|tw| tw.in_table);
            if need_push {
                b.flush_active_block();
                if b.table_stack.len() < MAX_COLLECTOR_STACK {
                    let iso = b.is_in_isolated_sub_or_response();
                    b.table_stack.push(ActiveTableWrap::new(false, iso));
                }
            }
            if let Some(tw) = b.table_stack.last_mut() {
                tw.in_table = true;
            }
        }
        "thead" => {
            if let Some(tw) = b.table_stack.last_mut() {
                tw.in_thead = true;
            }
        }
        "tr" | "row" => {
            if let Some(tw) = b.table_stack.last_mut() {
                if tw.has_started_row {
                    tw.current_row += 1;
                } else {
                    tw.has_started_row = true;
                }
                if attr_value_ci(e, "role").is_some_and(|r| r.eq_ignore_ascii_case("label")) {
                    tw.in_thead = true;
                }
            }
        }
        "th" => {
            b.start_table_cell(e, true)?;
        }
        "td" | "cell" => {
            b.start_table_cell(e, false)?;
        }
        "caption" => {
            if let Some(tw) = b.table_stack.last_mut() {
                tw.in_caption = true;
                tw.in_explicit_caption = true;
                if tw.caption_capture.is_none() {
                    tw.caption_capture = Some(TextCapture::new());
                }
            } else if let Some(fig) = b.figure_stack.last_mut() {
                fig.caption_capture = Some(TextCapture::new());
            }
        }
        "table-wrap-foot" => {
            if let Some(tw) = b.table_stack.last_mut() {
                tw.in_footnote = true;
                if tw.footnote_capture.is_none() {
                    tw.footnote_capture = Some(TextCapture::new());
                }
            }
        }
        "fig" => {
            b.flush_active_block();
            if b.figure_stack.len() < MAX_COLLECTOR_STACK {
                b.figure_stack.push(ActiveFigure {
                    caption_block_id: ABSENT_BLOCK_ID,
                    caption_capture: None,
                });
            }
        }
        "figure" => {
            let is_table = attr_value_ci(e, "type").is_some_and(|t| t.eq_ignore_ascii_case("table"));
            b.flush_active_block();
            if is_table {
                if b.table_stack.len() < MAX_COLLECTOR_STACK {
                    let iso = b.is_in_isolated_sub_or_response();
                    b.table_stack.push(ActiveTableWrap::new(true, iso));
                }
            } else if b.figure_stack.len() < MAX_COLLECTOR_STACK {
                b.figure_stack.push(ActiveFigure {
                    caption_block_id: ABSENT_BLOCK_ID,
                    caption_capture: None,
                });
            }
        }
        "article-title" => {
            if b.ref_stack.is_empty() {
                b.flush_active_block();
                let kind = b.effective_block_kind(BLOCK_KIND_TITLE);
                b.active_block = Some((kind, TextCapture::new()));
            }
        }
        "title" | "head" => {
            if !b.ref_stack.is_empty() {
                // Reference title stays inside active_ref.full_text
            } else if let Some(tw) = b.table_stack.last_mut() {
                if !tw.in_table && !tw.in_footnote {
                    tw.in_caption = true;
                    if tw.caption_capture.is_none() {
                        tw.caption_capture = Some(TextCapture::new());
                    } else if let Some(cap) = tw.caption_capture.as_mut()
                        && !cap.buf.is_empty()
                    {
                        cap.buf.push(' ');
                    }
                }
            } else if let Some(fig) = b.figure_stack.last_mut() {
                if fig.caption_capture.is_none() {
                    fig.caption_capture = Some(TextCapture::new());
                }
            } else if b.in_ref_list == 0 {
                b.flush_active_block();
                let base = if b.in_title_group > 0 {
                    BLOCK_KIND_TITLE
                } else {
                    BLOCK_KIND_HEADING
                };
                let kind = b.effective_block_kind(base);
                b.active_block = Some((kind, TextCapture::new()));
            }
        }
        "p" => {
            if !b.ref_stack.is_empty() {
                // Keep inside active_ref
            } else if let Some(tw) = b.table_stack.last_mut() {
                if let Some(cell) = tw.current_cell.as_mut() {
                    if !cell.capture.buf.is_empty() {
                        cell.capture.buf.push(' ');
                    }
                } else if tw.in_footnote
                    && let Some(foot) = tw.footnote_capture.as_mut()
                {
                    if !foot.buf.is_empty() {
                        foot.buf.push(' ');
                    }
                } else if tw.in_caption
                    && let Some(cap) = tw.caption_capture.as_mut()
                    && !cap.buf.is_empty()
                {
                    cap.buf.push(' ');
                }
            } else if let Some(fig) = b.figure_stack.last_mut() {
                if let Some(cap) = fig.caption_capture.as_mut()
                    && !cap.buf.is_empty()
                {
                    cap.buf.push(' ');
                }
            } else if b.in_ref_list == 0 {
                b.flush_active_block();
                let kind = b.effective_block_kind(BLOCK_KIND_BODY);
                b.active_block = Some((kind, TextCapture::new()));
            }
        }
        "xref" => {
            if let Some(rt) = attr_value_ci(e, "ref-type")
                && matches!(
                    rt.to_ascii_lowercase().as_str(),
                    "table-fn" | "fn" | "bibr"
                )
            {
                b.in_footnote_xref += 1;
                if let Some(frame) = b.sup_sub_stack.last_mut() {
                    frame.is_footnote_xref = true;
                }
            }
        }
        "sup" => {
            b.sup_sub_stack.push(SupSubFrame {
                is_sup: true,
                buf: String::new(),
                is_footnote_xref: b.in_footnote_xref > 0,
            });
        }
        "sub" => {
            b.sup_sub_stack.push(SupSubFrame {
                is_sup: false,
                buf: String::new(),
                is_footnote_xref: false,
            });
        }
        _ => {}
    }

    Ok(())
}

fn handle_end_element(b: &mut JatsBuilder, tag: &str) {
    match tag {
        "sup" | "sub" => {
            if let Some(frame) = b.sup_sub_stack.pop() {
                b.flush_sup_sub_frame(frame);
            }
        }
        "xref" => {
            b.in_footnote_xref = b.in_footnote_xref.saturating_sub(1);
        }
        "th" | "td" | "cell" => {
            b.finish_table_cell();
        }
        "thead" => {
            if let Some(tw) = b.table_stack.last_mut() {
                tw.in_thead = false;
            }
        }
        "row" => {
            if let Some(tw) = b.table_stack.last_mut() {
                tw.in_thead = false;
            }
        }
        "caption" => {
            if let Some(tw) = b.table_stack.last_mut() {
                tw.in_caption = false;
                tw.in_explicit_caption = false;
            }
        }
        "table-wrap-foot" => {
            if let Some(tw) = b.table_stack.last_mut() {
                tw.in_footnote = false;
            }
        }
        "table" => {
            let should_finish = if let Some(tw) = b.table_stack.last_mut() {
                tw.in_table = false;
                !tw.wrapped_in_table_wrap
            } else {
                false
            };
            if should_finish {
                b.finish_table_wrap();
            }
        }
        "table-wrap" => {
            b.finish_table_wrap();
        }
        "figure" => {
            if !b.table_stack.is_empty() && b.figure_stack.is_empty() {
                b.finish_table_wrap();
            } else {
                b.finish_figure();
            }
        }
        "fig" => {
            b.finish_figure();
        }
        "article-title" | "title" | "head" | "p" => {
            if tag == "article-title"
                && b.in_title_group > 0
                && !b.is_in_isolated_sub_or_response()
                && b.ref_stack.is_empty()
                && b.article_meta.title.is_none()
                && let Some((_, ref cap)) = b.active_block
            {
                let cleaned = normalize_inline_ws(&cap.buf);
                if !cleaned.is_empty() {
                    b.article_meta.title = Some(cleaned);
                }
            }
            if let Some(tw) = b.table_stack.last_mut() {
                // P2-10: Clear `in_caption` on `</head>` or on `</title>` when not inside explicit `<caption>`.
                if tag == "head" || (tag == "title" && !tw.in_explicit_caption) {
                    tw.in_caption = false;
                }
            } else if b.figure_stack.is_empty() && b.ref_stack.is_empty() {
                b.flush_active_block();
            }
        }
        "article-id" => {
            if let Some(kind) = b.active_article_id_type.take() {
                let val = normalize_inline_ws(&b.article_id_buf);
                if !val.is_empty() {
                    match kind.as_str() {
                        "pmc" | "pmcid" if b.article_meta.pmcid.is_none() => {
                            b.article_meta.pmcid = Some(val);
                        }
                        "pmid" if b.article_meta.pmid.is_none() => {
                            b.article_meta.pmid = Some(val);
                        }
                        "doi" if b.article_meta.doi.is_none() => {
                            b.article_meta.doi = Some(val);
                        }
                        _ => {}
                    }
                }
                b.article_id_buf.clear();
            }
        }
        "pub-date" => {
            if let Some(d) = b.active_meta_date.take()
                && !d.is_history
            {
                record_meta_date(b, d);
            }
        }
        "month" => {
            if let Some(d) = b.active_meta_date.as_mut() {
                d.in_month = false;
            }
        }
        "day" => {
            if let Some(d) = b.active_meta_date.as_mut() {
                d.in_day = false;
            }
        }
        "given-names" => {
            if let Some(a) = b.active_meta_author.as_mut() {
                a.in_given_names = false;
            }
        }
        "contrib-id" => {
            if let Some(a) = b.active_meta_author.as_mut() {
                a.in_orcid = false;
            }
        }
        "contrib" => {
            if b.meta_contrib_depth > 0 {
                b.meta_contrib_depth -= 1;
                if b.meta_contrib_depth == 0
                    && let Some(a) = b.active_meta_author.take()
                {
                    let surname = normalize_inline_ws(&a.surname_buf);
                    let given_names = normalize_inline_ws(&a.given_names_buf);
                    let orcid = normalize_inline_ws(&a.orcid_buf);
                    if (!surname.is_empty() || !given_names.is_empty())
                        && b.article_meta.authors.len() < MAX_META_AUTHORS
                    {
                        b.article_meta.authors.push(JatsAuthor {
                            surname,
                            given_names,
                            orcid,
                        });
                    }
                }
            }
        }
        "institution-id" => {
            if let Some(ag) = b.active_award_group.as_mut() {
                ag.in_institution_id = ag.in_institution_id.saturating_sub(1);
            }
        }
        "funding-source" => {
            if let Some(ag) = b.active_award_group.as_mut() {
                ag.in_funding_source = false;
                let funder = normalize_inline_ws(&ag.funder_buf);
                if !funder.is_empty() {
                    ag.funders.push(funder);
                }
                ag.funder_buf.clear();
            }
        }
        "award-id" => {
            if let Some(ag) = b.active_award_group.as_mut() {
                ag.in_award_id = false;
                let award_id = normalize_inline_ws(&ag.award_id_buf);
                if !award_id.is_empty() {
                    ag.award_ids.push(award_id);
                }
                ag.award_id_buf.clear();
            }
        }
        "award-group" => {
            if let Some(ag) = b.active_award_group.take() {
                let funder = ag.funders.join("; ");
                if ag.award_ids.is_empty() {
                    if !funder.is_empty() && b.article_meta.grants.len() < MAX_META_GRANTS {
                        b.article_meta.grants.push(JatsGrant {
                            funder,
                            award_id: String::new(),
                        });
                    }
                } else {
                    for award_id in ag.award_ids {
                        if b.article_meta.grants.len() >= MAX_META_GRANTS {
                            break;
                        }
                        b.article_meta.grants.push(JatsGrant {
                            funder: funder.clone(),
                            award_id,
                        });
                    }
                }
            }
        }
        "funding-group" => {
            b.in_funding_group = b.in_funding_group.saturating_sub(1);
        }
        "contrib-group" => {
            b.in_contrib_group = b.in_contrib_group.saturating_sub(1);
        }
        "history" => {
            b.in_history = b.in_history.saturating_sub(1);
        }
        "article-meta" => {
            b.in_article_meta = b.in_article_meta.saturating_sub(1);
        }
        "surname" => {
            if let Some(r) = b.ref_stack.last_mut() {
                r.in_surname = false;
                let s = r.surname_buf.trim().to_owned();
                if !s.is_empty() {
                    r.surnames.push(s);
                }
                r.full_text.push(' ');
            } else if let Some(a) = b.active_meta_author.as_mut() {
                a.in_surname = false;
            }
        }
        "year" | "date" => {
            if let Some(r) = b.ref_stack.last_mut() {
                r.in_year = false;
                let y = extract_year_4digit(&r.year_buf);
                if y != 0 {
                    r.year = y;
                }
                r.full_text.push(' ');
            } else if tag == "year" {
                if let Some(d) = b.active_meta_date.as_mut() {
                    d.in_year = false;
                }
            } else if tag == "date"
                && let Some(d) = b.active_meta_date.take()
                && d.is_history
            {
                record_meta_date(b, d);
            }
        }
        "pub-id" | "idno" => {
            if let Some(r) = b.ref_stack.last_mut()
                && let Some(kind) = r.active_pub_id_type.take()
            {
                let val = r.pub_id_buf.trim().to_owned();
                if !val.is_empty() {
                    match kind.as_str() {
                        "doi" => r.doi_raw = Some(val),
                        "pmid" => {
                            if let Ok(p) = val.parse::<u32>() {
                                r.pmid = p;
                            }
                        }
                        "arxiv" => r.arxiv_raw = Some(val),
                        _ => {}
                    }
                }
                r.full_text.push(' ');
            }
        }
        "ext-link" | "uri" => {
            if let Some(r) = b.ref_stack.last_mut() {
                r.in_ext_link = false;
            }
        }
        "ref" | "biblStruct" | "bibl" => {
            if !b.ref_stack.is_empty() {
                b.finish_ref();
            }
        }
        "ref-list" | "listBibl" => {
            b.in_ref_list = b.in_ref_list.saturating_sub(1);
        }
        "title-group" | "titleStmt" => {
            b.in_title_group = b.in_title_group.saturating_sub(1);
        }
        "abstract" => {
            b.flush_active_block();
            b.in_abstract = b.in_abstract.saturating_sub(1);
        }
        "sub-article" => {
            b.flush_active_block();
            b.in_sub_article = b.in_sub_article.saturating_sub(1);
        }
        "response" => {
            b.flush_active_block();
            b.in_response = b.in_response.saturating_sub(1);
        }
        _ => {}
    }
}
