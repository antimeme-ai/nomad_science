//! Pure-Rust 16-byte-aligned versioned binary slab (`NSDC\x00\x01`) for `.t0.nsdoc` and `.nsoverlay`.

use std::collections::HashMap;
use std::io::Read;

use bytemuck::{Pod, Zeroable};
use thiserror::Error;

use crate::flags::{FLAG_IN_REFERENCES, FLAG_LOW_VISIBILITY_QUARANTINE, PHANTOM_QUARANTINE_MASK};
use crate::ids::DocId;
use crate::number::ReportedNumber;

const _: () = assert!(cfg!(target_endian = "little"));

pub const NSDC_MAGIC: [u8; 6] = *b"NSDC\x00\x01";
pub const IR_SCHEMA_VERSION: u16 = 1;
pub const MAX_SLAB_DECOMPRESSED_BYTES: usize = 256 * 1024 * 1024;
const HEADER_LEN: usize = 64;
const DIR_ENTRY_LEN: usize = 16;
const FOOTER_LEN: usize = 4;

const SLAB_KIND_BASE: u8 = 0;
const SLAB_KIND_OVERLAY: u8 = 1;

const SEC_TEXT_BUF: u16 = 1;
const SEC_RAW_STREAM_BUF: u16 = 2;
const SEC_PAGES: u16 = 3;
const SEC_BLOCKS: u16 = 4;
const SEC_SPANS: u16 = 5;
const SEC_SPAN_INTERVALS: u16 = 6;
const SEC_TABLES: u16 = 7;
const SEC_CELLS: u16 = 8;
const SEC_BINDINGS: u16 = 9;
const SEC_NUMBERS: u16 = 10;
const SEC_NHST_CLAIMS: u16 = 11;
const SEC_REFS: u16 = 12;
const SEC_FIGURES: u16 = 13;
const SEC_PDF_META: u16 = 14;
const SEC_VECTOR_PRIMS: u16 = 15;
const SEC_METHODS_META: u16 = 16;
const SEC_OCR_ALT_BUF: u16 = 17;
const SEC_OVERLAY_DELTAS: u16 = 18;

#[derive(Debug, Error)]
pub enum SlabError {
    #[error("bad magic header")]
    BadMagic,
    #[error("unsupported schema version: {0}")]
    UnsupportedVersion(u16),
    #[error("slab kind mismatch: expected {expected}, found {found}")]
    WrongSlabKind { expected: u8, found: u8 },
    #[error("invalid slab tier {tier} for slab kind {kind}")]
    InvalidTier { kind: u8, tier: u8 },
    #[error("overlay doc_id {overlay:?} does not match base doc_id {base:?}")]
    OverlayDocIdMismatch { base: DocId, overlay: DocId },
    #[error("overlay tier mismatch: expected {expected}, found {found}")]
    OverlayTierMismatch { expected: u8, found: u8 },
    #[error("decompressed slab exceeds hard cap of {MAX_SLAB_DECOMPRESSED_BYTES} bytes")]
    DecompressedCapExceeded,
    #[error("CRC32C checksum mismatch: expected {expected:#010x}, actual {actual:#010x}")]
    ChecksumMismatch { expected: u32, actual: u32 },
    #[error("corrupt or invalid slab layout: {0}")]
    CorruptLayout(&'static str),
    #[error("zstd codec error: {0}")]
    Codec(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Pod, Zeroable)]
pub struct PageRec {
    pub page_idx: u32,
    pub span_start: u32,
    pub span_end: u32,
    pub interval_start: u32,
    pub interval_end: u32,
    pub page_flags: u32,
    pub width_pt: f32,
    pub height_pt: f32,
    pub rotation_deg: u16,
    pub _reserved: u16,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Pod, Zeroable)]
pub struct BlockRec {
    pub block_id: u32,
    pub parent_block_id: u32,
    pub page_idx: u32,
    pub byte_start: u32,
    pub byte_end: u32,
    pub bbox: [f32; 4],
    pub block_kind: u8,
    pub source_enum: u8,
    pub _reserved: [u8; 2],
}

#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Pod, Zeroable)]
pub struct SpanRec {
    pub span_id: u32,
    pub block_id: u32,
    pub page_idx: u32,
    pub byte_start: u32,
    pub byte_end: u32,
    pub raw_start: u32,
    pub raw_end: u32,
    pub ocr_start: u32,
    pub ocr_end: u32,
    pub font_id: u32,
    pub rgba: u32,
    pub prov_flags: u32,
    pub bbox: [f32; 4],
    pub font_pt: f32,
    pub render_mode: u8,
    pub script_role: u8,
    pub _reserved: [u8; 2],
}

#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Pod, Zeroable)]
pub struct SpanIntervalNode {
    pub y0: f32,
    pub y1: f32,
    pub prefix_max_y1: f32,
    pub span_id: u32,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Pod, Zeroable)]
pub struct TableRec {
    pub table_id: u32,
    pub page_idx: u32,
    pub cell_start: u32,
    pub cell_end: u32,
    pub caption_block_id: u32,
    pub footnote_block_id: u32,
    pub bbox: [f32; 4],
    pub row_count: u32,
    pub col_count: u16,
    pub slot_conf_q16: u16,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Pod, Zeroable)]
pub struct TableCellRec {
    pub cell_id: u32,
    pub table_id: u32,
    pub row: u32,
    pub byte_start: u32,
    pub byte_end: u32,
    pub prov_flags: u32,
    pub col: u16,
    pub row_span: u16,
    pub col_span: u16,
    pub role_enum: u8,
    pub _reserved: u8,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Pod, Zeroable)]
pub struct TableBindingRec {
    pub binding_id: u32,
    pub table_id: u32,
    pub row: u32,
    pub mean_num_id: u32,
    pub disp_num_id: u32,
    pub n_num_id: u32,
    pub p_num_id: u32,
    pub caption_block_id: u32,
    pub footnote_block_id: u32,
    pub scale_lo: i32,
    pub scale_hi: i32,
    pub items_averaged: u16,
    pub estimator_flags: u16,
    pub binding_conf_q16: u16,
    pub disp_kind: u8,
    pub granularity: u8,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Pod, Zeroable)]
pub struct NhstClaimRec {
    pub claim_id: u32,
    pub span_id: u32,
    pub stat_num_id: u32,
    pub df1_num_id: u32,
    pub df2_num_id: u32,
    pub p_num_id: u32,
    pub context_flags: u32,
    pub stat_kind: u8,
    pub _reserved: [u8; 3],
}

#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Pod, Zeroable)]
pub struct RefEntryRec {
    pub ref_id: u32,
    pub span_id: u32,
    pub doi_hash_lo: u64,
    pub doi_hash_hi: u64,
    pub arxiv_id_packed: u64,
    pub author_hashes: [u64; 10],
    pub pmid: u32,
    pub byte_start: u32,
    pub byte_end: u32,
    pub year: u16,
    pub author_count: u8,
    pub et_al: u8,
    pub ref_flags: u16,
    pub _reserved: [u8; 6],
}

#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Pod, Zeroable)]
pub struct FigureRec {
    pub fig_id: u32,
    pub page_idx: u32,
    pub caption_block_id: u32,
    pub xobj_width: u32,
    pub xobj_height: u32,
    pub xobj_blake3: [u8; 32],
    pub bbox: [f32; 4],
    pub tool_profile_id: u16,
    pub modality: u8,
    pub _reserved: u8,
    pub b_extract_bits: f32,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Pod, Zeroable)]
pub struct PdfMetaRec {
    pub producer_start: u32,
    pub producer_end: u32,
    pub creator_start: u32,
    pub creator_end: u32,
    pub mod_year: u16,
    pub eof_count: u16,
    pub meta_flags: u32,
    pub font_embed_mask: u32,
    pub marker_xobj_count: u32,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Pod, Zeroable)]
pub struct VectorPrimitiveRec {
    pub page_idx: u32,
    pub fig_id: u32,
    pub prim_kind: u8,
    pub coord_decimals: u8,
    pub _reserved: [u8; 2],
    pub rgba_stroke: u32,
    pub rgba_fill: u32,
    pub coords: [f32; 4],
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Pod, Zeroable)]
pub struct MethodsMetaRec {
    pub claimed_tools_mask: u32,
    pub design_flags: u32,
    pub non_lattice_flags: u32,
    pub has_supp_files: u8,
    pub _reserved: [u8; 3],
}

#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Pod, Zeroable)]
pub struct OverlaySpanDelta {
    pub span_id: u32,
    pub prov_flags_or: u32,
    pub ocr_start: u32,
    pub ocr_end: u32,
}

#[derive(Clone, Debug, Default)]
pub struct BaseSlabInput {
    pub doc_id: u128,
    pub content_blake3: [u8; 32],
    pub text_buf: Vec<u8>,
    pub raw_stream_buf: Vec<u8>,
    pub pages: Vec<PageRec>,
    pub blocks: Vec<BlockRec>,
    pub spans: Vec<SpanRec>,
    pub tables: Vec<TableRec>,
    pub cells: Vec<TableCellRec>,
    pub bindings: Vec<TableBindingRec>,
    pub numbers: Vec<ReportedNumber>,
    pub nhst_claims: Vec<NhstClaimRec>,
    pub refs: Vec<RefEntryRec>,
    pub figures: Vec<FigureRec>,
    pub pdf_meta: PdfMetaRec,
    pub vector_prims: Vec<VectorPrimitiveRec>,
    pub methods_meta: MethodsMetaRec,
}

#[derive(Clone, Debug, Default)]
pub struct OverlaySlabInput {
    pub doc_id: u128,
    pub tier: u8,
    pub ocr_alt_buf: Vec<u8>,
    pub span_deltas: Vec<OverlaySpanDelta>,
}

#[repr(C, align(16))]
#[derive(Copy, Clone, Debug, Pod, Zeroable)]
struct Align16([u8; 16]);

const _: () = assert!(core::mem::size_of::<Align16>() == 16);
const _: () = assert!(core::mem::align_of::<Align16>() == 16);

/// 16-byte-aligned owned buffer guaranteeing sound `bytemuck::try_cast_slice` for all Pod types.
#[derive(Debug)]
struct AlignedBuf {
    chunks: Vec<Align16>,
    byte_len: usize,
}

impl AlignedBuf {
    fn from_bytes(src: &[u8]) -> Self {
        let count = src.len().div_ceil(16);
        let mut chunks = vec![Align16([0u8; 16]); count];
        let dst = bytemuck::cast_slice_mut::<Align16, u8>(&mut chunks);
        dst[..src.len()].copy_from_slice(src);
        Self {
            chunks,
            byte_len: src.len(),
        }
    }

    fn as_bytes(&self) -> &[u8] {
        &bytemuck::cast_slice::<Align16, u8>(&self.chunks)[..self.byte_len]
    }
}

#[derive(Copy, Clone, Debug, Default)]
struct SectionSlice {
    offset: usize,
    len: usize,
}

struct UnpackedSlab {
    buf: AlignedBuf,
    doc_id: DocId,
    content_blake3: [u8; 32],
    tier: u8,
    sections: HashMap<u16, (u32, SectionSlice)>,
}

#[derive(Debug)]
pub struct BaseSlab {
    buf: AlignedBuf,
    doc_id: DocId,
    content_blake3: [u8; 32],
    text_buf: SectionSlice,
    raw_stream_buf: SectionSlice,
    pages: SectionSlice,
    blocks: SectionSlice,
    spans: SectionSlice,
    intervals: SectionSlice,
    tables: SectionSlice,
    cells: SectionSlice,
    bindings: SectionSlice,
    numbers: SectionSlice,
    nhst_claims: SectionSlice,
    refs: SectionSlice,
    figures: SectionSlice,
    pdf_meta: SectionSlice,
    vector_prims: SectionSlice,
    methods_meta: SectionSlice,
}

#[derive(Debug)]
pub struct OverlaySlab {
    buf: AlignedBuf,
    doc_id: DocId,
    tier: u8,
    ocr_alt_buf: SectionSlice,
    span_deltas: SectionSlice,
}

#[derive(Debug)]
pub struct DocView<'a> {
    base: &'a BaseSlab,
    t1: Option<&'a OverlaySlab>,
    t2: Option<&'a OverlaySlab>,
}

fn align16(n: usize) -> Result<usize, SlabError> {
    n.checked_add(15)
        .map(|v| v & !15)
        .ok_or(SlabError::CorruptLayout("alignment overflow"))
}

fn is_valid_bbox(b: [f32; 4]) -> bool {
    b.iter().all(|v| v.is_finite()) && b[0] <= b[2] && b[1] <= b[3]
}

fn pack_sections(
    slab_kind: u8,
    tier: u8,
    doc_id: u128,
    content_blake3: [u8; 32],
    sections: &[(u16, u32, &[u8])],
) -> Result<Vec<u8>, SlabError> {
    if (slab_kind == SLAB_KIND_BASE && tier != 0) || (slab_kind == SLAB_KIND_OVERLAY && tier == 0) {
        return Err(SlabError::InvalidTier {
            kind: slab_kind,
            tier,
        });
    }
    let dir_bytes = sections
        .len()
        .checked_mul(DIR_ENTRY_LEN)
        .ok_or(SlabError::CorruptLayout("directory size overflow"))?;
    let payload_start = align16(
        HEADER_LEN
            .checked_add(dir_bytes)
            .ok_or(SlabError::CorruptLayout("header+dir overflow"))?,
    )?;
    let mut total_size = payload_start;
    let mut offsets = Vec::with_capacity(sections.len());
    for &(_, _, data) in sections {
        let off = align16(total_size)?;
        offsets.push(off);
        total_size = off
            .checked_add(data.len())
            .ok_or(SlabError::CorruptLayout("slab size overflow"))?;
    }
    let body_end = align16(total_size)?;
    let total_raw = body_end
        .checked_add(FOOTER_LEN)
        .ok_or(SlabError::CorruptLayout("footer overflow"))?;
    if total_raw > MAX_SLAB_DECOMPRESSED_BYTES {
        return Err(SlabError::DecompressedCapExceeded);
    }

    let mut raw = vec![0u8; total_raw];
    raw[0..6].copy_from_slice(&NSDC_MAGIC);
    raw[6..8].copy_from_slice(&IR_SCHEMA_VERSION.to_le_bytes());
    raw[8] = slab_kind;
    raw[9] = tier;
    let sec_cnt = u16::try_from(sections.len())
        .map_err(|_| SlabError::CorruptLayout("too many sections"))?;
    raw[10..12].copy_from_slice(&sec_cnt.to_le_bytes());
    raw[16..32].copy_from_slice(&doc_id.to_le_bytes());
    raw[32..64].copy_from_slice(&content_blake3);

    for (idx, (&(kind, elem_size, data), &off)) in sections.iter().zip(&offsets).enumerate() {
        let dpos = HEADER_LEN + idx * DIR_ENTRY_LEN;
        let off_u32 =
            u32::try_from(off).map_err(|_| SlabError::CorruptLayout("section offset > u32"))?;
        let len_u32 = u32::try_from(data.len())
            .map_err(|_| SlabError::CorruptLayout("section length > u32"))?;
        raw[dpos..dpos + 2].copy_from_slice(&kind.to_le_bytes());
        raw[dpos + 4..dpos + 8].copy_from_slice(&elem_size.to_le_bytes());
        raw[dpos + 8..dpos + 12].copy_from_slice(&off_u32.to_le_bytes());
        raw[dpos + 12..dpos + 16].copy_from_slice(&len_u32.to_le_bytes());
        raw[off..off + data.len()].copy_from_slice(data);
    }

    // Castagnoli CRC32C matching docs/DESIGN_SPEC.md
    let crc = crc32c::crc32c(&raw[..body_end]);
    raw[body_end..body_end + FOOTER_LEN].copy_from_slice(&crc.to_le_bytes());

    zstd::bulk::compress(&raw, 3).map_err(|e| SlabError::Codec(e.to_string()))
}

fn decompress_bounded(compressed: &[u8]) -> Result<Vec<u8>, SlabError> {
    let decoder = zstd::stream::read::Decoder::new(compressed)
        .map_err(|e| SlabError::Codec(e.to_string()))?;
    let mut out = Vec::new();
    let limit = (MAX_SLAB_DECOMPRESSED_BYTES as u64) + 1;
    decoder
        .take(limit)
        .read_to_end(&mut out)
        .map_err(|e| SlabError::Codec(e.to_string()))?;
    if out.len() > MAX_SLAB_DECOMPRESSED_BYTES {
        return Err(SlabError::DecompressedCapExceeded);
    }
    Ok(out)
}

fn unpack_header_and_dir(
    compressed: &[u8],
    expected_kind: u8,
) -> Result<UnpackedSlab, SlabError> {
    let decompressed = decompress_bounded(compressed)?;
    if decompressed.len() < HEADER_LEN + FOOTER_LEN {
        return Err(SlabError::CorruptLayout("slab too short"));
    }
    let body_end = decompressed.len() - FOOTER_LEN;
    let expected_crc = u32::from_le_bytes([
        decompressed[body_end],
        decompressed[body_end + 1],
        decompressed[body_end + 2],
        decompressed[body_end + 3],
    ]);
    let actual_crc = crc32c::crc32c(&decompressed[..body_end]);
    if expected_crc != actual_crc {
        return Err(SlabError::ChecksumMismatch {
            expected: expected_crc,
            actual: actual_crc,
        });
    }
    if decompressed[0..6] != NSDC_MAGIC {
        return Err(SlabError::BadMagic);
    }
    let ver = u16::from_le_bytes([decompressed[6], decompressed[7]]);
    if ver != IR_SCHEMA_VERSION {
        return Err(SlabError::UnsupportedVersion(ver));
    }
    let kind = decompressed[8];
    if kind != expected_kind {
        return Err(SlabError::WrongSlabKind {
            expected: expected_kind,
            found: kind,
        });
    }
    let tier = decompressed[9];
    if (kind == SLAB_KIND_BASE && tier != 0) || (kind == SLAB_KIND_OVERLAY && tier == 0) {
        return Err(SlabError::InvalidTier { kind, tier });
    }
    let sec_cnt = usize::from(u16::from_le_bytes([decompressed[10], decompressed[11]]));
    let dir_end = HEADER_LEN
        .checked_add(
            sec_cnt
                .checked_mul(DIR_ENTRY_LEN)
                .ok_or(SlabError::CorruptLayout("dir overflow"))?,
        )
        .ok_or(SlabError::CorruptLayout("dir overflow"))?;
    if dir_end > body_end {
        return Err(SlabError::CorruptLayout("directory overflows body"));
    }

    let mut id_bytes = [0u8; 16];
    id_bytes.copy_from_slice(&decompressed[16..32]);
    let doc_id = DocId(u128::from_le_bytes(id_bytes));

    let mut content_blake3 = [0u8; 32];
    content_blake3.copy_from_slice(&decompressed[32..64]);

    let mut map = HashMap::with_capacity(sec_cnt);
    for idx in 0..sec_cnt {
        let p = HEADER_LEN + idx * DIR_ENTRY_LEN;
        let skind = u16::from_le_bytes([decompressed[p], decompressed[p + 1]]);
        let elem_size = u32::from_le_bytes([
            decompressed[p + 4],
            decompressed[p + 5],
            decompressed[p + 6],
            decompressed[p + 7],
        ]);
        let off = u32::from_le_bytes([
            decompressed[p + 8],
            decompressed[p + 9],
            decompressed[p + 10],
            decompressed[p + 11],
        ]) as usize;
        let len = u32::from_le_bytes([
            decompressed[p + 12],
            decompressed[p + 13],
            decompressed[p + 14],
            decompressed[p + 15],
        ]) as usize;

        if !off.is_multiple_of(16) {
            return Err(SlabError::CorruptLayout("section offset not 16-byte aligned"));
        }
        if off < dir_end || off.checked_add(len).is_none_or(|end| end > body_end) {
            return Err(SlabError::CorruptLayout("section out of bounds"));
        }
        if elem_size == 0 || !len.is_multiple_of(elem_size as usize) {
            return Err(SlabError::CorruptLayout(
                "section byte_len not multiple of elem_size",
            ));
        }
        if map
            .insert(skind, (elem_size, SectionSlice { offset: off, len }))
            .is_some()
        {
            return Err(SlabError::CorruptLayout("duplicate section kind"));
        }
    }

    Ok(UnpackedSlab {
        buf: AlignedBuf::from_bytes(&decompressed[..body_end]),
        doc_id,
        content_blake3,
        tier,
        sections: map,
    })
}

fn validate_section<T: Pod>(
    buf: &AlignedBuf,
    map: &HashMap<u16, (u32, SectionSlice)>,
    kind: u16,
) -> Result<SectionSlice, SlabError> {
    let Some(&(elem_size, slice)) = map.get(&kind) else {
        return Ok(SectionSlice::default());
    };
    if elem_size as usize != core::mem::size_of::<T>() {
        return Err(SlabError::CorruptLayout("section elem_size mismatch"));
    }
    let bytes = &buf.as_bytes()[slice.offset..slice.offset + slice.len];
    bytemuck::try_cast_slice::<u8, T>(bytes)
        .map_err(|_| SlabError::CorruptLayout("section alignment or length invalid"))?;
    Ok(slice)
}

fn slice_as<T: Pod>(buf: &AlignedBuf, slice: SectionSlice) -> &[T] {
    if slice.len == 0 {
        return &[];
    }
    let bytes = &buf.as_bytes()[slice.offset..slice.offset + slice.len];
    bytemuck::try_cast_slice::<u8, T>(bytes).unwrap_or(&[])
}

fn validate_pages_and_spans(pages: &[PageRec], spans: &[SpanRec]) -> Result<(), SlabError> {
    for (i, span) in spans.iter().enumerate() {
        if span.span_id as usize != i {
            return Err(SlabError::CorruptLayout("spans must be densely indexed (span_id == index)"));
        }
        if !is_valid_bbox(span.bbox) {
            return Err(SlabError::CorruptLayout("span bbox is NaN, infinite, or inverted"));
        }
    }
    for (i, page) in pages.iter().enumerate() {
        if page.page_idx as usize != i {
            return Err(SlabError::CorruptLayout("pages must be densely indexed (page_idx == index)"));
        }
        if page.span_start > page.span_end || (page.span_end as usize) > spans.len() {
            return Err(SlabError::CorruptLayout("page span range out of bounds"));
        }
    }
    Ok(())
}

fn validate_intervals(
    pages: &[PageRec],
    spans: &[SpanRec],
    intervals: &[SpanIntervalNode],
) -> Result<(), SlabError> {
    for page in pages {
        let start = page.interval_start as usize;
        let end = page.interval_end as usize;
        if start > end || end > intervals.len() {
            return Err(SlabError::CorruptLayout("page interval range out of bounds"));
        }
        let mut prev_y0 = f32::NEG_INFINITY;
        let mut running_max = f32::NEG_INFINITY;
        for node in &intervals[start..end] {
            if !node.y0.is_finite() || !node.y1.is_finite() || !node.prefix_max_y1.is_finite() {
                return Err(SlabError::CorruptLayout("non-finite interval coordinate"));
            }
            if node.y0 > node.y1 || node.y0 < prev_y0 {
                return Err(SlabError::CorruptLayout("unsorted or inverted interval node"));
            }
            prev_y0 = node.y0;
            if node.y1 > running_max {
                running_max = node.y1;
            }
            if node.prefix_max_y1 < running_max {
                return Err(SlabError::CorruptLayout("corrupt interval prefix_max_y1"));
            }
            if (node.span_id as usize) >= spans.len() {
                return Err(SlabError::CorruptLayout("interval span_id out of bounds"));
            }
        }
    }
    Ok(())
}

pub fn encode_base_slab(input: &BaseSlabInput) -> Result<Vec<u8>, SlabError> {
    validate_pages_and_spans(&input.pages, &input.spans)?;

    let mut pages = input.pages.clone();
    let mut intervals: Vec<SpanIntervalNode> = Vec::with_capacity(input.spans.len());

    for page in &mut pages {
        let start_idx = u32::try_from(intervals.len())
            .map_err(|_| SlabError::CorruptLayout("interval count > u32"))?;
        let s_start = page.span_start as usize;
        let s_end = page.span_end as usize;
        let mut page_nodes: Vec<SpanIntervalNode> = input.spans[s_start..s_end]
            .iter()
            .map(|s| SpanIntervalNode {
                y0: s.bbox[1],
                y1: s.bbox[3],
                prefix_max_y1: s.bbox[3],
                span_id: s.span_id,
            })
            .collect();
        page_nodes.sort_by(|a, b| a.y0.total_cmp(&b.y0));
        let mut running_max = f32::NEG_INFINITY;
        for node in &mut page_nodes {
            if node.y1 > running_max {
                running_max = node.y1;
            }
            node.prefix_max_y1 = running_max;
        }
        intervals.extend_from_slice(&page_nodes);
        let end_idx = u32::try_from(intervals.len())
            .map_err(|_| SlabError::CorruptLayout("interval count > u32"))?;
        page.interval_start = start_idx;
        page.interval_end = end_idx;
    }

    let pdf_meta_arr = [input.pdf_meta];
    let methods_meta_arr = [input.methods_meta];

    let sections: Vec<(u16, u32, &[u8])> = vec![
        (SEC_TEXT_BUF, 1, &input.text_buf),
        (SEC_RAW_STREAM_BUF, 1, &input.raw_stream_buf),
        (SEC_PAGES, core::mem::size_of::<PageRec>() as u32, bytemuck::cast_slice(&pages)),
        (SEC_BLOCKS, core::mem::size_of::<BlockRec>() as u32, bytemuck::cast_slice(&input.blocks)),
        (SEC_SPANS, core::mem::size_of::<SpanRec>() as u32, bytemuck::cast_slice(&input.spans)),
        (
            SEC_SPAN_INTERVALS,
            core::mem::size_of::<SpanIntervalNode>() as u32,
            bytemuck::cast_slice(&intervals),
        ),
        (SEC_TABLES, core::mem::size_of::<TableRec>() as u32, bytemuck::cast_slice(&input.tables)),
        (SEC_CELLS, core::mem::size_of::<TableCellRec>() as u32, bytemuck::cast_slice(&input.cells)),
        (
            SEC_BINDINGS,
            core::mem::size_of::<TableBindingRec>() as u32,
            bytemuck::cast_slice(&input.bindings),
        ),
        (
            SEC_NUMBERS,
            core::mem::size_of::<ReportedNumber>() as u32,
            bytemuck::cast_slice(&input.numbers),
        ),
        (
            SEC_NHST_CLAIMS,
            core::mem::size_of::<NhstClaimRec>() as u32,
            bytemuck::cast_slice(&input.nhst_claims),
        ),
        (SEC_REFS, core::mem::size_of::<RefEntryRec>() as u32, bytemuck::cast_slice(&input.refs)),
        (SEC_FIGURES, core::mem::size_of::<FigureRec>() as u32, bytemuck::cast_slice(&input.figures)),
        (
            SEC_PDF_META,
            core::mem::size_of::<PdfMetaRec>() as u32,
            bytemuck::cast_slice(&pdf_meta_arr),
        ),
        (
            SEC_VECTOR_PRIMS,
            core::mem::size_of::<VectorPrimitiveRec>() as u32,
            bytemuck::cast_slice(&input.vector_prims),
        ),
        (
            SEC_METHODS_META,
            core::mem::size_of::<MethodsMetaRec>() as u32,
            bytemuck::cast_slice(&methods_meta_arr),
        ),
    ];

    pack_sections(SLAB_KIND_BASE, 0, input.doc_id, input.content_blake3, &sections)
}

pub fn decode_base_slab(compressed: &[u8]) -> Result<BaseSlab, SlabError> {
    let UnpackedSlab {
        buf,
        doc_id,
        content_blake3,
        sections: map,
        ..
    } = unpack_header_and_dir(compressed, SLAB_KIND_BASE)?;
    let text_buf = validate_section::<u8>(&buf, &map, SEC_TEXT_BUF)?;
    let raw_stream_buf = validate_section::<u8>(&buf, &map, SEC_RAW_STREAM_BUF)?;
    let pages = validate_section::<PageRec>(&buf, &map, SEC_PAGES)?;
    let blocks = validate_section::<BlockRec>(&buf, &map, SEC_BLOCKS)?;
    let spans = validate_section::<SpanRec>(&buf, &map, SEC_SPANS)?;
    let intervals = validate_section::<SpanIntervalNode>(&buf, &map, SEC_SPAN_INTERVALS)?;
    let tables = validate_section::<TableRec>(&buf, &map, SEC_TABLES)?;
    let cells = validate_section::<TableCellRec>(&buf, &map, SEC_CELLS)?;
    let bindings = validate_section::<TableBindingRec>(&buf, &map, SEC_BINDINGS)?;
    let numbers = validate_section::<ReportedNumber>(&buf, &map, SEC_NUMBERS)?;
    let nhst_claims = validate_section::<NhstClaimRec>(&buf, &map, SEC_NHST_CLAIMS)?;
    let refs = validate_section::<RefEntryRec>(&buf, &map, SEC_REFS)?;
    let figures = validate_section::<FigureRec>(&buf, &map, SEC_FIGURES)?;
    let pdf_meta = validate_section::<PdfMetaRec>(&buf, &map, SEC_PDF_META)?;
    let vector_prims = validate_section::<VectorPrimitiveRec>(&buf, &map, SEC_VECTOR_PRIMS)?;
    let methods_meta = validate_section::<MethodsMetaRec>(&buf, &map, SEC_METHODS_META)?;

    let pages_slice = slice_as::<PageRec>(&buf, pages);
    let spans_slice = slice_as::<SpanRec>(&buf, spans);
    let intervals_slice = slice_as::<SpanIntervalNode>(&buf, intervals);
    validate_pages_and_spans(pages_slice, spans_slice)?;
    validate_intervals(pages_slice, spans_slice, intervals_slice)?;

    Ok(BaseSlab {
        buf,
        doc_id,
        content_blake3,
        text_buf,
        raw_stream_buf,
        pages,
        blocks,
        spans,
        intervals,
        tables,
        cells,
        bindings,
        numbers,
        nhst_claims,
        refs,
        figures,
        pdf_meta,
        vector_prims,
        methods_meta,
    })
}

pub fn encode_overlay_slab(input: &OverlaySlabInput) -> Result<Vec<u8>, SlabError> {
    let sections: Vec<(u16, u32, &[u8])> = vec![
        (SEC_OCR_ALT_BUF, 1, &input.ocr_alt_buf),
        (
            SEC_OVERLAY_DELTAS,
            core::mem::size_of::<OverlaySpanDelta>() as u32,
            bytemuck::cast_slice(&input.span_deltas),
        ),
    ];
    pack_sections(SLAB_KIND_OVERLAY, input.tier, input.doc_id, [0u8; 32], &sections)
}

pub fn decode_overlay_slab(compressed: &[u8]) -> Result<OverlaySlab, SlabError> {
    let UnpackedSlab {
        buf,
        doc_id,
        tier,
        sections: map,
        ..
    } = unpack_header_and_dir(compressed, SLAB_KIND_OVERLAY)?;
    let ocr_alt_buf = validate_section::<u8>(&buf, &map, SEC_OCR_ALT_BUF)?;
    let span_deltas = validate_section::<OverlaySpanDelta>(&buf, &map, SEC_OVERLAY_DELTAS)?;
    Ok(OverlaySlab {
        buf,
        doc_id,
        tier,
        ocr_alt_buf,
        span_deltas,
    })
}

impl BaseSlab {
    #[must_use]
    pub const fn doc_id(&self) -> DocId {
        self.doc_id
    }

    #[must_use]
    pub const fn content_blake3(&self) -> [u8; 32] {
        self.content_blake3
    }

    #[must_use]
    pub fn text_buf(&self) -> &[u8] {
        slice_as(&self.buf, self.text_buf)
    }

    #[must_use]
    pub fn raw_stream_buf(&self) -> &[u8] {
        slice_as(&self.buf, self.raw_stream_buf)
    }

    #[must_use]
    pub fn pages(&self) -> &[PageRec] {
        slice_as(&self.buf, self.pages)
    }

    #[must_use]
    pub fn blocks(&self) -> &[BlockRec] {
        slice_as(&self.buf, self.blocks)
    }

    #[must_use]
    pub fn spans(&self) -> &[SpanRec] {
        slice_as(&self.buf, self.spans)
    }

    #[must_use]
    pub fn tables(&self) -> &[TableRec] {
        slice_as(&self.buf, self.tables)
    }

    #[must_use]
    pub fn cells(&self) -> &[TableCellRec] {
        slice_as(&self.buf, self.cells)
    }

    #[must_use]
    pub fn bindings(&self) -> &[TableBindingRec] {
        slice_as(&self.buf, self.bindings)
    }

    #[must_use]
    pub fn numbers(&self) -> &[ReportedNumber] {
        slice_as(&self.buf, self.numbers)
    }

    #[must_use]
    pub fn nhst_claims(&self) -> &[NhstClaimRec] {
        slice_as(&self.buf, self.nhst_claims)
    }

    #[must_use]
    pub fn refs(&self) -> &[RefEntryRec] {
        slice_as(&self.buf, self.refs)
    }

    #[must_use]
    pub fn figures(&self) -> &[FigureRec] {
        slice_as(&self.buf, self.figures)
    }

    #[must_use]
    pub fn pdf_meta(&self) -> Option<&PdfMetaRec> {
        slice_as::<PdfMetaRec>(&self.buf, self.pdf_meta).first()
    }

    #[must_use]
    pub fn vector_prims(&self) -> &[VectorPrimitiveRec] {
        slice_as(&self.buf, self.vector_prims)
    }

    #[must_use]
    pub fn methods_meta(&self) -> Option<&MethodsMetaRec> {
        slice_as::<MethodsMetaRec>(&self.buf, self.methods_meta).first()
    }

    /// Queries all `span_id`s on `page_idx` whose bbox intersects `[qx0, qy0, qx1, qy1]`.
    /// Rejects non-finite or inverted queries immediately.
    #[must_use]
    pub fn query_spans_in_bbox(&self, page_idx: u32, query: [f32; 4]) -> Vec<u32> {
        if !is_valid_bbox(query) {
            return Vec::new();
        }
        let Some(page) = self.pages().get(page_idx as usize) else {
            return Vec::new();
        };
        let intervals = slice_as::<SpanIntervalNode>(&self.buf, self.intervals);
        let spans = self.spans();
        let start = page.interval_start as usize;
        let end = page.interval_end as usize;
        if start >= end || end > intervals.len() {
            return Vec::new();
        }
        let slice = &intervals[start..end];
        let [qx0, qy0, qx1, qy1] = query;
        let upper = slice.partition_point(|n| n.y0 <= qy1);
        let mut out = Vec::new();
        let mut idx = upper;
        while idx > 0 {
            idx -= 1;
            let node = &slice[idx];
            if node.prefix_max_y1 < qy0 {
                break;
            }
            if node.y1 >= qy0
                && let Some(span) = spans.get(node.span_id as usize)
                && span.bbox[0] <= qx1
                && span.bbox[2] >= qx0
            {
                out.push(node.span_id);
            }
        }
        out
    }
}

impl OverlaySlab {
    #[must_use]
    pub const fn doc_id(&self) -> DocId {
        self.doc_id
    }

    #[must_use]
    pub const fn tier(&self) -> u8 {
        self.tier
    }

    #[must_use]
    pub fn ocr_alt_buf(&self) -> &[u8] {
        slice_as(&self.buf, self.ocr_alt_buf)
    }

    #[must_use]
    pub fn span_deltas(&self) -> &[OverlaySpanDelta] {
        slice_as(&self.buf, self.span_deltas)
    }
}

impl<'a> DocView<'a> {
    /// Composes a verified view, rejecting cross-document overlays or tier mismatches.
    pub fn try_new(
        base: &'a BaseSlab,
        t1: Option<&'a OverlaySlab>,
        t2: Option<&'a OverlaySlab>,
    ) -> Result<Self, SlabError> {
        if let Some(o1) = t1 {
            if o1.doc_id() != base.doc_id() {
                return Err(SlabError::OverlayDocIdMismatch {
                    base: base.doc_id(),
                    overlay: o1.doc_id(),
                });
            }
            if o1.tier() != 1 {
                return Err(SlabError::OverlayTierMismatch {
                    expected: 1,
                    found: o1.tier(),
                });
            }
        }
        if let Some(o2) = t2 {
            if o2.doc_id() != base.doc_id() {
                return Err(SlabError::OverlayDocIdMismatch {
                    base: base.doc_id(),
                    overlay: o2.doc_id(),
                });
            }
            if o2.tier() != 2 {
                return Err(SlabError::OverlayTierMismatch {
                    expected: 2,
                    found: o2.tier(),
                });
            }
        }
        Ok(Self { base, t1, t2 })
    }

    #[must_use]
    pub const fn base(&self) -> &'a BaseSlab {
        self.base
    }

    /// Returns all `span_id`s in reading/stream order whose merged base+overlay `prov_flags`
    /// clear `PHANTOM_QUARANTINE_MASK`, `FLAG_LOW_VISIBILITY_QUARANTINE`, and `FLAG_IN_REFERENCES`.
    #[must_use]
    pub fn safe_body_spans(&self) -> Vec<u32> {
        let spans = self.base.spans();
        let mut merged_flags: Vec<u32> = spans.iter().map(|s| s.prov_flags).collect();
        for overlay in [self.t1, self.t2].into_iter().flatten() {
            for delta in overlay.span_deltas() {
                if let Some(slot) = merged_flags.get_mut(delta.span_id as usize) {
                    *slot |= delta.prov_flags_or;
                }
            }
        }
        let reject_mask =
            PHANTOM_QUARANTINE_MASK | FLAG_LOW_VISIBILITY_QUARANTINE | FLAG_IN_REFERENCES;
        spans
            .iter()
            .zip(merged_flags)
            .filter_map(|(s, flags)| ((flags & reject_mask) == 0).then_some(s.span_id))
            .collect()
    }
}
