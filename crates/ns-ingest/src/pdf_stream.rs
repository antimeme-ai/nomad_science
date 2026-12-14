//! Pure-Rust lock-free PDF object, content-stream, graphics-state, and `DocSlab` extractor.
//!
//! Built on `hayro-syntax 0.10` + `hayro-interpret 0.10` with pre-parse zero-allocation
//! RFC 1951 DEFLATE / LZW / RunLength / ASCII85 / ASCIIHex decompression-bomb guards,
//! Form XObject DAG budgets, dual forensic/reading text arenas, post-CTM
//! `VectorPrimitiveRec` extraction, and companion `hayro-syntax` auditing for
//! `/OC /OFF` layers, exact `Tr` modes, `/Separation /None`, and `ToUnicode` CMap tampering.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use hayro_cmap::BfString;
use hayro_interpret::font::{Glyph, GlyphRun};
use hayro_interpret::hayro_syntax::Pdf;
use hayro_interpret::hayro_syntax::content::TypedIter;
use hayro_interpret::hayro_syntax::content::ops::TypedInstruction;
use hayro_interpret::hayro_syntax::object::dict::keys::{
    ANNOTS, AP, AS, BASE_FONT, BASE_STATE, CHAR_PROCS, CONTENTS, D, DECODE_PARMS,
    DESCENDANT_FONTS, DIFFERENCES, DP, EARLY_CHANGE, ENCODING, F, FILTER, FONT_BBOX, FONT_FILE,
    FONT_FILE2, FONT_FILE3, FONT_MATRIX, G, HEIGHT, MATRIX, METADATA, N, OC, OCGS, OCMD,
    OCPROPERTIES, OFF, ON, P, RESOURCES, SMASK, SUBTYPE, TO_UNICODE, TYPE, W, WIDTH,
};
use hayro_interpret::hayro_syntax::object::{
    Array, Dict, Name, Object, ObjectIdentifier, Stream, String as PdfString, dict_or_stream,
};
use hayro_interpret::hayro_syntax::page::{Page, Resources, Rotation};
use hayro_interpret::kurbo::{Affine, BezPath, PathEl, Point, Rect, Shape, Vec2};
use hayro_interpret::{
    BlendMode, ClipPath, Context, Device, DrawMode, DrawProps, Image, ImageDrawProps,
    InterpreterCache, InterpreterSettings, Paint, SoftMask, TransformExt, interpret_page,
};
use ns_core::catalog::PageErrorRecord;
use ns_core::flags::{BLOCK_KIND_BODY, FLAG_PAGE_CHAR_DOS_FALLBACK, PAGE_FLAG_CHAR_DOS_CAPPED};
use ns_core::ids::{DocId, RunId};
use ns_core::slab::{
    BaseSlabInput, BlockRec, FigureRec, MethodsMetaRec, PageRec, PdfMetaRec, SlabError, SpanRec,
    VectorPrimitiveRec, encode_base_slab,
};
use ns_core::verdict::FindingRecord;
use thiserror::Error;

use crate::phantom_lint::{
    CmapTamperEvidence, OpaqueFillRect, PageAuditInput, PhantomAuditSummary, RasterCoverageRect,
    SpanAuditInput, audit_document_visibility, pack_rgba,
};
use crate::raster_extract::{
    ExtractedRaster, compute_photo_like, decode_and_downscale_to_gray,
    filter_recurring_boilerplate_rasters, parse_jpeg_forensic_meta, scaled_dims,
};

/// Maximum input PDF file size accepted (512 MiB).
pub const MAX_INPUT_FILE_BYTES: usize = 512 * 1024 * 1024;
/// Maximum pages per PDF document.
pub const MAX_PAGES: usize = 16_384;
/// Maximum cumulative decompressed bytes across all streams in a PDF (512 MiB).
pub const MAX_DECOMPRESSED_BYTES: usize = 512 * 1024 * 1024;
/// Maximum extracted Unicode characters per page before DoS capping.
pub const MAX_CHARS_PER_PAGE: usize = 65_535;
/// Maximum total UTF-8 bytes across `text_buf` + `raw_stream_buf` (256 MiB).
pub const MAX_TOTAL_TEXT_BYTES: usize = 256 * 1024 * 1024;
/// Maximum pre-decode image XObject width or height in pixels.
pub const MAX_IMAGE_DIM: u32 = 32_768;
/// Maximum pre-decode image XObject pixel area (`width * height`).
pub const MAX_IMAGE_PIXELS: u64 = 250_000_000;
/// Maximum Form XObject `Do` invocations per page before DAG-bomb throttling
/// (supports dense vector scatter plots while defeating Form XObject DAG bombs).
pub const MAX_FORM_INVOCATIONS_PER_PAGE: usize = 32_768;
/// Maximum nested (`depth >= 1`) Form XObject invocations per page before DAG-bomb abort.
pub const MAX_NESTED_FORM_INVOCATIONS_PER_PAGE: usize = 4_096;
/// Maximum content-stream syntax operators walked per page.
pub const MAX_SYNTAX_OPS_PER_PAGE: usize = 2_000_000;

const MAX_VECTOR_PRIMS_PER_PAGE: usize = 65_536;
const MAX_FORM_RECURSION_DEPTH: u8 = 16;
const MAX_CMAP_ENTRIES: usize = 65_536;
const MAX_SYNTAX_GSTATE_DEPTH: usize = 256;
const MAX_SYNTAX_OCG_DEPTH: usize = 256;
const MAX_FONT_NAME_BYTES: usize = 256;
const PRESCAN_DICT_LOOKBACK_BYTES: usize = 16 * 1024;

/// `PageErrorRecord::stage` value for PDF text/object ingestion.
pub const PAGE_ERR_STAGE_INGEST: u8 = 1;
/// `PageErrorRecord::failure_code` when a page exceeds `MAX_CHARS_PER_PAGE`.
pub const PAGE_ERR_CHAR_DOS_CAP: u16 = 1001;
/// `PageErrorRecord::failure_code` when an image XObject exceeds pre-decode dimension/pixel caps.
pub const PAGE_ERR_IMAGE_DIM_CAP: u16 = 1002;
/// `PageErrorRecord::failure_code` when a page stream fails decoding or hits Form DAG/op caps.
pub const PAGE_ERR_STREAM_DECODE: u16 = 1003;

/// `PdfMetaRec::meta_flags` bit: Catalog `/Metadata` XMP stream present.
pub const PDF_META_FLAG_HAS_XMP: u32 = 1 << 0;
/// `PdfMetaRec::meta_flags` bit: Adobe Illustrator `%AI9_Data` private payload marker present.
pub const PDF_META_FLAG_HAS_AI9_DATA: u32 = 1 << 1;
/// `PdfMetaRec::meta_flags` bit: `/ModDate` present in Info dictionary.
pub const PDF_META_FLAG_HAS_MOD_DATE: u32 = 1 << 2;
/// `PdfMetaRec::meta_flags` bit: `/CreationDate` present in Info dictionary.
pub const PDF_META_FLAG_HAS_CREATION_DATE: u32 = 1 << 3;
/// `PdfMetaRec::meta_flags` bit: Optional Content Groups (`/OCProperties`) present.
pub const PDF_META_FLAG_HAS_OCGS: u32 = 1 << 4;
/// `PdfMetaRec::meta_flags` bit: Multiple `%%EOF` incremental updates detected.
pub const PDF_META_FLAG_HAS_INCREMENTAL_UPDATES: u32 = 1 << 5;

/// `PdfMetaRec::font_embed_mask` bit: Type1 font present.
pub const FONT_EMBED_TYPE1: u32 = 1 << 0;
/// `PdfMetaRec::font_embed_mask` bit: TrueType font present.
pub const FONT_EMBED_TRUETYPE: u32 = 1 << 1;
/// `PdfMetaRec::font_embed_mask` bit: Type0 / CID composite font present.
pub const FONT_EMBED_TYPE0_CID: u32 = 1 << 2;
/// `PdfMetaRec::font_embed_mask` bit: Type3 font present.
pub const FONT_EMBED_TYPE3: u32 = 1 << 3;
/// `PdfMetaRec::font_embed_mask` bit: Subset font prefix (`XXXXXX+`) present.
pub const FONT_EMBED_SUBSET: u32 = 1 << 4;
/// `PdfMetaRec::font_embed_mask` bit: Unembedded font descriptor present.
pub const FONT_EMBED_UNEMBEDDED: u32 = 1 << 5;

/// `VectorPrimitiveRec::prim_kind` constants.
pub const PRIM_LINE: u8 = 0;
pub const PRIM_RECT: u8 = 1;
pub const PRIM_CUBIC: u8 = 2;
pub const PRIM_PATH: u8 = 3;
pub const PRIM_MARKER_XOBJ: u8 = 4;

/// Default maximum decoded raster side in pixels.
pub const DEFAULT_MAX_RASTER_SIDE: u32 = 768;
/// Default maximum extracted raster images per document.
pub const DEFAULT_MAX_RASTERS_PER_DOC: usize = 128;
/// Default maximum cumulative extracted grayscale raster bytes per document (32 MiB).
pub const DEFAULT_MAX_RASTER_BYTES_PER_DOC: usize = 32 * 1024 * 1024;

/// Configurable hard caps and run metadata for PDF ingestion.
#[derive(Clone, Debug)]
pub struct PdfIngestConfig {
    pub run_id: RunId,
    pub max_input_bytes: usize,
    pub max_pages: usize,
    pub max_decompressed_bytes: usize,
    pub max_chars_per_page: usize,
    pub max_total_text_bytes: usize,
    pub max_image_dim: u32,
    pub max_image_pixels: u64,
    pub extract_rasters: bool,
    pub max_raster_side: u32,
    pub max_rasters_per_doc: usize,
    pub max_raster_bytes_per_doc: usize,
}

impl Default for PdfIngestConfig {
    fn default() -> Self {
        Self {
            run_id: RunId(0),
            max_input_bytes: MAX_INPUT_FILE_BYTES,
            max_pages: MAX_PAGES,
            max_decompressed_bytes: MAX_DECOMPRESSED_BYTES,
            max_chars_per_page: MAX_CHARS_PER_PAGE,
            max_total_text_bytes: MAX_TOTAL_TEXT_BYTES,
            max_image_dim: MAX_IMAGE_DIM,
            max_image_pixels: MAX_IMAGE_PIXELS,
            extract_rasters: true,
            max_raster_side: DEFAULT_MAX_RASTER_SIDE,
            max_rasters_per_doc: DEFAULT_MAX_RASTERS_PER_DOC,
            max_raster_bytes_per_doc: DEFAULT_MAX_RASTER_BYTES_PER_DOC,
        }
    }
}

/// Typed failure returned when PDF ingestion rejects a document or hits a hard DoS limit.
#[derive(Debug, Error)]
pub enum PdfIngestError {
    #[error("input PDF size {actual} exceeds limit {max}")]
    InputTooLarge { actual: usize, max: usize },
    #[error("invalid or unreadable PDF: {0}")]
    InvalidPdf(String),
    #[error("PDF is encrypted and cannot be decrypted without a password")]
    EncryptedPdf,
    #[error("PDF page count {actual} exceeds hard cap {max}")]
    TooManyPages { actual: usize, max: usize },
    #[error("PDF stream decompression exceeded hard cap: {decoded_bytes} > {limit} bytes")]
    DecompressionBomb { decoded_bytes: u64, limit: u64 },
    #[error("extracted text size {actual} exceeds hard cap {max}")]
    TotalTextCapExceeded { actual: usize, max: usize },
    #[error("failed to encode BaseSlab: {0}")]
    SlabEncode(#[from] SlabError),
}

/// Decoded document-level PDF metadata strings extracted by the companion syntax pass.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PdfMetaStrings {
    pub producer: String,
    pub creator: String,
    pub creation_date: Option<String>,
    pub mod_date: Option<String>,
    pub xmp_toolkit: Option<String>,
    pub font_names: Vec<String>,
}

/// Complete Tier-0 PDF ingestion output containing both owned IR and encoded `.t0.nsdoc` bytes.
#[derive(Clone, Debug)]
pub struct PdfIngestOutput {
    pub doc_id: DocId,
    pub content_blake3: [u8; 32],
    pub slab_input: BaseSlabInput,
    pub slab_bytes: Vec<u8>,
    pub page_errors: Vec<PageErrorRecord>,
    pub phantom_summary: PhantomAuditSummary,
    pub findings: Vec<FindingRecord>,
    pub meta_strings: PdfMetaStrings,
    pub extracted_rasters: Vec<ExtractedRaster>,
}

// ============================================================================
// Pure-Rust bounded stream filter pipeline (Flate / LZW / RunLength / ASCII85 / ASCIIHex)
// ============================================================================

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum StreamFilterKind {
    AsciiHex,
    Ascii85,
    Flate,
    Lzw,
    RunLength,
    ImagePassthrough,
    Crypt,
    Other,
}

impl StreamFilterKind {
    fn from_name(name: &[u8]) -> Self {
        match name {
            b"ASCIIHexDecode" | b"AHx" => Self::AsciiHex,
            b"ASCII85Decode" | b"A85" => Self::Ascii85,
            b"FlateDecode" | b"Fl" => Self::Flate,
            b"LZWDecode" | b"LZW" => Self::Lzw,
            b"RunLengthDecode" | b"RL" => Self::RunLength,
            b"DCTDecode" | b"DCT" | b"JPXDecode" | b"JBIG2Decode" | b"CCITTFaxDecode" | b"CCF" => {
                Self::ImagePassthrough
            }
            b"Crypt" => Self::Crypt,
            _ => Self::Other,
        }
    }

    const fn is_expanding(self) -> bool {
        matches!(self, Self::Flate | Self::Lzw | Self::RunLength)
    }
}

enum StreamCountErr {
    BudgetExceeded(u64),
    Malformed,
}

struct BitCursor<'a> {
    data: &'a [u8],
    byte_pos: usize,
    bit_buf: u64,
    bit_cnt: u32,
}

impl<'a> BitCursor<'a> {
    const fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            byte_pos: 0,
            bit_buf: 0,
            bit_cnt: 0,
        }
    }

    #[inline]
    fn refill(&mut self) {
        while self.bit_cnt <= 56 && self.byte_pos < self.data.len() {
            self.bit_buf |= u64::from(self.data[self.byte_pos]) << self.bit_cnt;
            self.byte_pos += 1;
            self.bit_cnt += 8;
        }
    }

    #[inline]
    fn read_bits(&mut self, n: u32) -> Option<u32> {
        if self.bit_cnt < n {
            self.refill();
            if self.bit_cnt < n {
                return None;
            }
        }
        let val = (self.bit_buf & ((1u64 << n) - 1)) as u32;
        self.bit_buf >>= n;
        self.bit_cnt -= n;
        Some(val)
    }

    fn align_to_byte(&mut self) {
        let drop_bits = self.bit_cnt & 7;
        self.bit_buf >>= drop_bits;
        self.bit_cnt -= drop_bits;
    }

    fn read_u16_le_aligned(&mut self) -> Option<u16> {
        self.align_to_byte();
        let lo = self.read_bits(8)? as u16;
        let hi = self.read_bits(8)? as u16;
        Some(lo | (hi << 8))
    }

    fn skip_aligned_bytes(&mut self, mut count: usize) -> Option<()> {
        self.align_to_byte();
        while count > 0 && self.bit_cnt >= 8 {
            self.bit_buf >>= 8;
            self.bit_cnt -= 8;
            count -= 1;
        }
        if count == 0 {
            return Some(());
        }
        let next = self.byte_pos.checked_add(count)?;
        if next > self.data.len() {
            return None;
        }
        self.byte_pos = next;
        Some(())
    }
}

const HUFF_FAST_BITS: u32 = 9;
const HUFF_FAST_SIZE: usize = 1 << HUFF_FAST_BITS;
const HUFF_FAST_MASK: u64 = (HUFF_FAST_SIZE as u64) - 1;

struct HuffTable {
    fast: [u32; HUFF_FAST_SIZE], // (len << 16) | sym; 0 means slow path
    counts: [u16; 16],
    offsets: [u16; 16],
    first_code: [u32; 16],
    symbols: Vec<u16>,
    max_bits: u32,
}

impl HuffTable {
    fn from_lengths(lengths: &[u8]) -> Option<Self> {
        let mut counts = [0u16; 16];
        let mut max_bits = 0u32;
        for &len in lengths {
            if len > 15 {
                return None;
            }
            if len > 0 {
                counts[usize::from(len)] = counts[usize::from(len)].checked_add(1)?;
                max_bits = max_bits.max(u32::from(len));
            }
        }
        if max_bits == 0 {
            return None;
        }

        let mut offsets = [0u16; 16];
        let mut total_syms = 0u16;
        for bits in 1..=15 {
            offsets[bits] = total_syms;
            total_syms = total_syms.checked_add(counts[bits])?;
        }

        let mut first_code = [0u32; 16];
        let mut code = 0u32;
        for bits in 1..=15 {
            code = (code + u32::from(counts[bits - 1])) << 1;
            first_code[bits] = code;
            let max_allowed = 1u32 << bits;
            if code + u32::from(counts[bits]) > max_allowed {
                return None;
            }
        }

        let mut symbols = vec![0u16; usize::from(total_syms)];
        let mut cur_off = offsets;
        let mut fast = [0u32; HUFF_FAST_SIZE];
        let mut cur_code = first_code;

        for (sym, &len) in lengths.iter().enumerate() {
            if len == 0 {
                continue;
            }
            let b = usize::from(len);
            let idx = usize::from(cur_off[b]);
            if idx >= symbols.len() {
                return None;
            }
            symbols[idx] = sym as u16;
            cur_off[b] += 1;

            let c = cur_code[b];
            cur_code[b] += 1;
            if u32::from(len) <= HUFF_FAST_BITS {
                let rev = reverse_bits(c, u32::from(len)) as usize;
                let step = 1usize << len;
                let entry = (u32::from(len) << 16) | (sym as u32);
                let mut slot = rev;
                while slot < HUFF_FAST_SIZE {
                    fast[slot] = entry;
                    slot += step;
                }
            }
        }

        Some(Self {
            fast,
            counts,
            offsets,
            first_code,
            symbols,
            max_bits,
        })
    }

    #[inline]
    fn decode(&self, cursor: &mut BitCursor<'_>) -> Option<u16> {
        if cursor.bit_cnt < self.max_bits {
            cursor.refill();
        }
        let fast_entry = self.fast[(cursor.bit_buf & HUFF_FAST_MASK) as usize];
        if fast_entry != 0 {
            let len = fast_entry >> 16;
            if cursor.bit_cnt >= len {
                cursor.bit_buf >>= len;
                cursor.bit_cnt -= len;
                return Some((fast_entry & 0xFFFF) as u16);
            }
        }
        let mut code = 0u32;
        for bits in 1..=self.max_bits {
            let bit = cursor.read_bits(1)?;
            code = (code << 1) | bit;
            let b = bits as usize;
            let count = u32::from(self.counts[b]);
            let fc = self.first_code[b];
            if code >= fc && code - fc < count {
                let idx = usize::from(self.offsets[b]) + (code - fc) as usize;
                return self.symbols.get(idx).copied();
            }
        }
        None
    }
}

#[inline]
const fn reverse_bits(mut val: u32, len: u32) -> u32 {
    let mut out = 0u32;
    let mut i = 0;
    while i < len {
        out = (out << 1) | (val & 1);
        val >>= 1;
        i += 1;
    }
    out
}

fn fixed_huffman_tables() -> Option<(HuffTable, HuffTable)> {
    let mut lit_lens = [0u8; 288];
    for l in &mut lit_lens[0..=143] {
        *l = 8;
    }
    for l in &mut lit_lens[144..=255] {
        *l = 9;
    }
    for l in &mut lit_lens[256..=279] {
        *l = 7;
    }
    for l in &mut lit_lens[280..=287] {
        *l = 8;
    }
    let dist_lens = [5u8; 32];
    Some((
        HuffTable::from_lengths(&lit_lens)?,
        HuffTable::from_lengths(&dist_lens)?,
    ))
}

fn strip_zlib_header(mut data: &[u8]) -> &[u8] {
    while let Some(&first) = data.first() {
        if matches!(first, b' ' | b'\t' | b'\r' | b'\n') {
            data = &data[1..];
        } else {
            break;
        }
    }
    if data.len() >= 2 {
        let cmf = data[0];
        let flg = data[1];
        if (cmf & 0x0f) == 0x08 && ((u16::from(cmf) << 8) | u16::from(flg)).is_multiple_of(31) {
            let start = if (flg & 0x20) != 0 { 6 } else { 2 };
            if start <= data.len() {
                return &data[start..];
            }
        }
    }
    data
}

/// Counts RFC 1951 DEFLATE/zlib decompressed byte length in O(1) memory, aborting immediately
/// if output exceeds `budget`. Accepts valid RFC 1951 `HDIST` up to 32 and leading whitespace.
fn count_deflate_output_bytes(data: &[u8], budget: u64) -> Result<u64, StreamCountErr> {
    const LEN_BASE: [u64; 29] = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
        131, 163, 195, 227, 258,
    ];
    const LEN_EXTRA: [u32; 29] = [
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
    ];
    const DIST_EXTRA: [u32; 30] = [
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12,
        13, 13,
    ];
    const CL_ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];

    let body = strip_zlib_header(data);
    let mut cursor = BitCursor::new(body);
    let mut total_out = 0u64;

    loop {
        let bfinal = cursor.read_bits(1).ok_or(StreamCountErr::Malformed)?;
        let btype = cursor.read_bits(2).ok_or(StreamCountErr::Malformed)?;

        match btype {
            0 => {
                let len = cursor.read_u16_le_aligned().ok_or(StreamCountErr::Malformed)?;
                let nlen = cursor.read_u16_le_aligned().ok_or(StreamCountErr::Malformed)?;
                if len != !nlen {
                    return Err(StreamCountErr::Malformed);
                }
                total_out = total_out.saturating_add(u64::from(len));
                if total_out > budget {
                    return Err(StreamCountErr::BudgetExceeded(total_out));
                }
                cursor
                    .skip_aligned_bytes(usize::from(len))
                    .ok_or(StreamCountErr::Malformed)?;
            }
            1 | 2 => {
                let (lit_table, dist_table) = if btype == 1 {
                    fixed_huffman_tables().ok_or(StreamCountErr::Malformed)?
                } else {
                    let hlit = cursor.read_bits(5).ok_or(StreamCountErr::Malformed)? as usize + 257;
                    let hdist = cursor.read_bits(5).ok_or(StreamCountErr::Malformed)? as usize + 1;
                    let hclen = cursor.read_bits(4).ok_or(StreamCountErr::Malformed)? as usize + 4;
                    if hlit > 286 || hdist > 32 {
                        return Err(StreamCountErr::Malformed);
                    }
                    let mut cl_lens = [0u8; 19];
                    for &slot in &CL_ORDER[..hclen] {
                        cl_lens[slot] =
                            cursor.read_bits(3).ok_or(StreamCountErr::Malformed)? as u8;
                    }
                    let cl_table =
                        HuffTable::from_lengths(&cl_lens).ok_or(StreamCountErr::Malformed)?;
                    let total_codes = hlit + hdist;
                    let mut lengths = Vec::with_capacity(total_codes);
                    while lengths.len() < total_codes {
                        let sym = cl_table
                            .decode(&mut cursor)
                            .ok_or(StreamCountErr::Malformed)?;
                        match sym {
                            0..=15 => lengths.push(sym as u8),
                            16 => {
                                let prev = *lengths.last().ok_or(StreamCountErr::Malformed)?;
                                let rep =
                                    cursor.read_bits(2).ok_or(StreamCountErr::Malformed)? as usize
                                        + 3;
                                for _ in 0..rep {
                                    if lengths.len() >= total_codes {
                                        return Err(StreamCountErr::Malformed);
                                    }
                                    lengths.push(prev);
                                }
                            }
                            17 => {
                                let rep =
                                    cursor.read_bits(3).ok_or(StreamCountErr::Malformed)? as usize
                                        + 3;
                                for _ in 0..rep {
                                    if lengths.len() >= total_codes {
                                        return Err(StreamCountErr::Malformed);
                                    }
                                    lengths.push(0);
                                }
                            }
                            18 => {
                                let rep =
                                    cursor.read_bits(7).ok_or(StreamCountErr::Malformed)? as usize
                                        + 11;
                                for _ in 0..rep {
                                    if lengths.len() >= total_codes {
                                        return Err(StreamCountErr::Malformed);
                                    }
                                    lengths.push(0);
                                }
                            }
                            _ => return Err(StreamCountErr::Malformed),
                        }
                    }
                    let lt = HuffTable::from_lengths(&lengths[..hlit])
                        .ok_or(StreamCountErr::Malformed)?;
                    let dt = if lengths[hlit..].iter().all(|&l| l == 0) {
                        HuffTable::from_lengths(&[1u8]).ok_or(StreamCountErr::Malformed)?
                    } else {
                        HuffTable::from_lengths(&lengths[hlit..])
                            .ok_or(StreamCountErr::Malformed)?
                    };
                    (lt, dt)
                };

                loop {
                    let sym = lit_table
                        .decode(&mut cursor)
                        .ok_or(StreamCountErr::Malformed)?;
                    match sym {
                        0..=255 => {
                            total_out = total_out.saturating_add(1);
                            if total_out > budget {
                                return Err(StreamCountErr::BudgetExceeded(total_out));
                            }
                        }
                        256 => break,
                        257..=285 => {
                            let idx = usize::from(sym - 257);
                            let extra_bits = LEN_EXTRA[idx];
                            let extra = if extra_bits > 0 {
                                u64::from(
                                    cursor
                                        .read_bits(extra_bits)
                                        .ok_or(StreamCountErr::Malformed)?,
                                )
                            } else {
                                0
                            };
                            let match_len = LEN_BASE[idx] + extra;
                            let dsym = dist_table
                                .decode(&mut cursor)
                                .ok_or(StreamCountErr::Malformed)?;
                            let d_idx = usize::from(dsym);
                            if d_idx >= DIST_EXTRA.len() {
                                return Err(StreamCountErr::Malformed);
                            }
                            let d_extra = DIST_EXTRA[d_idx];
                            if d_extra > 0 {
                                let _ = cursor
                                    .read_bits(d_extra)
                                    .ok_or(StreamCountErr::Malformed)?;
                            }
                            total_out = total_out.saturating_add(match_len);
                            if total_out > budget {
                                return Err(StreamCountErr::BudgetExceeded(total_out));
                            }
                        }
                        _ => return Err(StreamCountErr::Malformed),
                    }
                }
            }
            _ => return Err(StreamCountErr::Malformed),
        }

        if bfinal != 0 {
            break;
        }
    }

    Ok(total_out)
}

/// Counts PDF `/RunLengthDecode` expanded byte length in O(1) memory, aborting on budget overflow.
fn count_run_length_output_bytes(data: &[u8], budget: u64) -> Result<u64, StreamCountErr> {
    let mut i = 0usize;
    let mut total_out = 0u64;
    while i < data.len() {
        let len_byte = data[i];
        i += 1;
        if len_byte == 128 {
            break;
        }
        if len_byte < 128 {
            let lit = usize::from(len_byte) + 1;
            total_out = total_out.saturating_add(lit as u64);
            if total_out > budget {
                return Err(StreamCountErr::BudgetExceeded(total_out));
            }
            i = i.saturating_add(lit);
        } else {
            let rep = 257u64 - u64::from(len_byte);
            total_out = total_out.saturating_add(rep);
            if total_out > budget {
                return Err(StreamCountErr::BudgetExceeded(total_out));
            }
            i = i.saturating_add(1);
        }
    }
    Ok(total_out)
}

/// Counts PDF `/LZWDecode` (MSB-first) expanded byte length in O(1) memory using a 4096-entry
/// length table, aborting immediately if output exceeds `budget`.
fn count_lzw_output_bytes(
    data: &[u8],
    early_change: bool,
    budget: u64,
) -> Result<u64, StreamCountErr> {
    const CLEAR: usize = 256;
    const EOD: usize = 257;
    const MAX_TABLE: usize = 4096;

    let mut bit_pos = 0usize;
    let read_msb = |bit_pos: &mut usize, width: usize| -> Option<usize> {
        if *bit_pos + width > data.len().saturating_mul(8) {
            return None;
        }
        let mut val = 0usize;
        for _ in 0..width {
            let byte = data[*bit_pos >> 3];
            let bit = (byte >> (7 - (*bit_pos & 7))) & 1;
            val = (val << 1) | usize::from(bit);
            *bit_pos += 1;
        }
        Some(val)
    };

    let mut entry_lens = [0u64; MAX_TABLE];
    for len in &mut entry_lens[..256] {
        *len = 1;
    }
    let mut table_size = 258usize;
    let mut prev: Option<usize> = None;
    let mut total_out = 0u64;

    loop {
        let adjusted = table_size + usize::from(early_change);
        let code_width = if adjusted >= 2048 {
            12
        } else if adjusted >= 1024 {
            11
        } else if adjusted >= 512 {
            10
        } else {
            9
        };
        let Some(code) = read_msb(&mut bit_pos, code_width) else {
            break;
        };
        if code == CLEAR {
            table_size = 258;
            prev = None;
            continue;
        }
        if code == EOD {
            break;
        }
        if code > table_size {
            return Err(StreamCountErr::Malformed);
        }
        let emitted = if code < table_size {
            let len = entry_lens[code];
            if len == 0 {
                return Err(StreamCountErr::Malformed);
            }
            if let Some(p) = prev
                && table_size < MAX_TABLE
            {
                entry_lens[table_size] = entry_lens[p].saturating_add(1);
                table_size += 1;
            }
            len
        } else if let Some(p) = prev {
            let new_len = entry_lens[p].saturating_add(1);
            if table_size < MAX_TABLE {
                entry_lens[table_size] = new_len;
                table_size += 1;
            }
            new_len
        } else {
            return Err(StreamCountErr::Malformed);
        };
        total_out = total_out.saturating_add(emitted);
        if total_out > budget {
            return Err(StreamCountErr::BudgetExceeded(total_out));
        }
        prev = Some(code);
    }

    Ok(total_out)
}

fn decode_ascii_hex_bounded(data: &[u8], budget: u64) -> Result<Vec<u8>, StreamCountErr> {
    let mut out = Vec::new();
    let mut hi_nib: Option<u8> = None;
    for &b in data {
        if b == b'>' {
            break;
        }
        if b.is_ascii_whitespace() {
            continue;
        }
        let nib = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => return Err(StreamCountErr::Malformed),
        };
        if let Some(hi) = hi_nib.take() {
            if (out.len() as u64) >= budget {
                return Err(StreamCountErr::BudgetExceeded((out.len() as u64) + 1));
            }
            out.push((hi << 4) | nib);
        } else {
            hi_nib = Some(nib);
        }
    }
    if let Some(hi) = hi_nib {
        if (out.len() as u64) >= budget {
            return Err(StreamCountErr::BudgetExceeded((out.len() as u64) + 1));
        }
        out.push(hi << 4);
    }
    Ok(out)
}

fn decode_ascii85_bounded(data: &[u8], budget: u64) -> Result<Vec<u8>, StreamCountErr> {
    let mut out = Vec::new();
    let mut group = [0u32; 5];
    let mut g_len = 0usize;
    let mut i = 0usize;

    while i < data.len() {
        let b = data[i];
        i += 1;
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'~' {
            if i < data.len() && data[i] == b'>' {
                break;
            }
            return Err(StreamCountErr::Malformed);
        }
        if b == b'z' {
            if g_len != 0 {
                return Err(StreamCountErr::Malformed);
            }
            if (out.len() as u64).saturating_add(4) > budget {
                return Err(StreamCountErr::BudgetExceeded((out.len() as u64) + 4));
            }
            out.extend_from_slice(&[0, 0, 0, 0]);
            continue;
        }
        if !(b'!'..=b'u').contains(&b) {
            return Err(StreamCountErr::Malformed);
        }
        group[g_len] = u32::from(b - b'!');
        g_len += 1;
        if g_len == 5 {
            let mut val = 0u64;
            for &d in &group {
                val = val * 85 + u64::from(d);
            }
            if val > u64::from(u32::MAX) {
                return Err(StreamCountErr::Malformed);
            }
            if (out.len() as u64).saturating_add(4) > budget {
                return Err(StreamCountErr::BudgetExceeded((out.len() as u64) + 4));
            }
            out.extend_from_slice(&(val as u32).to_be_bytes());
            g_len = 0;
        }
    }

    if g_len == 1 {
        return Err(StreamCountErr::Malformed);
    }
    if g_len > 1 {
        for slot in &mut group[g_len..5] {
            *slot = 84;
        }
        let mut val = 0u64;
        for &d in &group {
            val = val * 85 + u64::from(d);
        }
        if val > u64::from(u32::MAX) {
            return Err(StreamCountErr::Malformed);
        }
        let bytes = (val as u32).to_be_bytes();
        let emit = g_len - 1;
        if (out.len() as u64).saturating_add(emit as u64) > budget {
            return Err(StreamCountErr::BudgetExceeded(
                (out.len() as u64) + (emit as u64),
            ));
        }
        out.extend_from_slice(&bytes[..emit]);
    }
    Ok(out)
}

/// Evaluates an ordered filter chain against `remaining` budget without ever performing
/// unbounded allocation. Rejects multi-decompression chains (e.g. `[/FlateDecode /FlateDecode]`).
fn evaluate_filter_chain_budget(
    raw: &[u8],
    filters: &[StreamFilterKind],
    lzw_early_change: bool,
    remaining: u64,
    limit: u64,
    cumulative: u64,
    strict_malformed: bool,
) -> Result<u64, PdfIngestError> {
    let expanding_count = filters.iter().filter(|f| f.is_expanding()).count();
    if expanding_count >= 2 {
        return Err(PdfIngestError::DecompressionBomb {
            decoded_bytes: limit.saturating_add(1),
            limit,
        });
    }

    let mut cur: Cow<'_, [u8]> = Cow::Borrowed(raw);
    let mut accounted: Option<u64> = None;

    for &f in filters {
        match f {
            StreamFilterKind::Crypt | StreamFilterKind::ImagePassthrough => {
                // Do not suppress earlier/later expanding filters; image filters are never pixel-decoded in Slice A
            }
            StreamFilterKind::AsciiHex => match decode_ascii_hex_bounded(&cur, remaining) {
                Ok(dec) => cur = Cow::Owned(dec),
                Err(StreamCountErr::BudgetExceeded(n)) => {
                    return Err(PdfIngestError::DecompressionBomb {
                        decoded_bytes: cumulative.saturating_add(n),
                        limit,
                    });
                }
                Err(StreamCountErr::Malformed) => {
                    if strict_malformed {
                        return Err(PdfIngestError::InvalidPdf(
                            "malformed /ASCIIHexDecode stream".to_owned(),
                        ));
                    }
                    return Ok(raw.len() as u64);
                }
            },
            StreamFilterKind::Ascii85 => match decode_ascii85_bounded(&cur, remaining) {
                Ok(dec) => cur = Cow::Owned(dec),
                Err(StreamCountErr::BudgetExceeded(n)) => {
                    return Err(PdfIngestError::DecompressionBomb {
                        decoded_bytes: cumulative.saturating_add(n),
                        limit,
                    });
                }
                Err(StreamCountErr::Malformed) => {
                    if strict_malformed {
                        return Err(PdfIngestError::InvalidPdf(
                            "malformed /ASCII85Decode stream".to_owned(),
                        ));
                    }
                    return Ok(raw.len() as u64);
                }
            },
            StreamFilterKind::Flate => match count_deflate_output_bytes(&cur, remaining) {
                Ok(n) => accounted = Some(n),
                Err(StreamCountErr::BudgetExceeded(n)) => {
                    return Err(PdfIngestError::DecompressionBomb {
                        decoded_bytes: cumulative.saturating_add(n),
                        limit,
                    });
                }
                Err(StreamCountErr::Malformed) => {
                    if strict_malformed {
                        return Err(PdfIngestError::InvalidPdf(
                            "malformed /FlateDecode stream".to_owned(),
                        ));
                    }
                    return Ok(raw.len() as u64);
                }
            },
            StreamFilterKind::Lzw => {
                match count_lzw_output_bytes(&cur, lzw_early_change, remaining) {
                    Ok(n) => accounted = Some(n),
                    Err(StreamCountErr::BudgetExceeded(n)) => {
                        return Err(PdfIngestError::DecompressionBomb {
                            decoded_bytes: cumulative.saturating_add(n),
                            limit,
                        });
                    }
                    Err(StreamCountErr::Malformed) => {
                        if strict_malformed {
                            return Err(PdfIngestError::InvalidPdf(
                                "malformed /LZWDecode stream".to_owned(),
                            ));
                        }
                        return Ok(raw.len() as u64);
                    }
                }
            }
            StreamFilterKind::RunLength => match count_run_length_output_bytes(&cur, remaining) {
                Ok(n) => accounted = Some(n),
                Err(StreamCountErr::BudgetExceeded(n)) => {
                    return Err(PdfIngestError::DecompressionBomb {
                        decoded_bytes: cumulative.saturating_add(n),
                        limit,
                    });
                }
                Err(StreamCountErr::Malformed) => {
                    if strict_malformed {
                        return Err(PdfIngestError::InvalidPdf(
                            "malformed /RunLengthDecode stream".to_owned(),
                        ));
                    }
                    return Ok(raw.len() as u64);
                }
            },
            StreamFilterKind::Other => {}
        }
    }

    Ok(accounted.unwrap_or(cur.len() as u64))
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn rfind_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).rposition(|w| w == needle)
}

fn parse_raw_dict_filters(dict_slice: &[u8]) -> Vec<StreamFilterKind> {
    let mut filters = Vec::new();
    let Some(f_pos) = find_subslice(dict_slice, b"/Filter").or_else(|| {
        // Check abbreviated `/F` followed by whitespace, `/`, or `[`
        let mut idx = 0;
        while idx + 2 < dict_slice.len() {
            if dict_slice[idx] == b'/'
                && dict_slice[idx + 1] == b'F'
                && matches!(dict_slice[idx + 2], b' ' | b'\t' | b'\r' | b'\n' | b'/' | b'[')
            {
                return Some(idx);
            }
            idx += 1;
        }
        None
    }) else {
        return filters;
    };

    let mut i = if dict_slice[f_pos..].starts_with(b"/Filter") {
        f_pos + 7
    } else {
        f_pos + 2
    };
    while i < dict_slice.len() && dict_slice[i].is_ascii_whitespace() {
        i += 1;
    }
    if i >= dict_slice.len() {
        return filters;
    }

    let read_name = |slice: &[u8], pos: &mut usize| -> Option<StreamFilterKind> {
        if *pos >= slice.len() || slice[*pos] != b'/' {
            return None;
        }
        *pos += 1;
        let start = *pos;
        while *pos < slice.len()
            && !slice[*pos].is_ascii_whitespace()
            && !matches!(slice[*pos], b'/' | b'[' | b']' | b'<' | b'>' | b'(' | b')')
        {
            *pos += 1;
        }
        Some(StreamFilterKind::from_name(&slice[start..*pos]))
    };

    if dict_slice[i] == b'/' {
        if let Some(fk) = read_name(dict_slice, &mut i) {
            filters.push(fk);
        }
    } else if dict_slice[i] == b'[' {
        i += 1;
        while i < dict_slice.len() && dict_slice[i] != b']' {
            if dict_slice[i] == b'/' {
                if let Some(fk) = read_name(dict_slice, &mut i) {
                    filters.push(fk);
                }
            } else {
                i += 1;
            }
        }
    }
    filters
}

/// Pre-parse raw scan enforcing cumulative decompression cap across `/FlateDecode`, `/LZWDecode`,
/// `/RunLengthDecode`, `/ASCII85Decode`, `/ASCIIHexDecode`, and multi-filter chains BEFORE
/// `Pdf::new()`, protecting `/XRef` and `/ObjStm` as well as page/resource streams.
fn prescan_compressed_bombs(bytes: &[u8], limit: u64) -> Result<u64, PdfIngestError> {
    let is_possibly_encrypted = find_subslice(bytes, b"/Encrypt").is_some();
    let mut cumulative = 0u64;
    let mut pos = 0usize;

    while pos < bytes.len() {
        let Some(rel) = find_subslice(&bytes[pos..], b"stream") else {
            break;
        };
        let kw_pos = pos + rel;

        // Require whitespace, EOL, or `>` immediately preceding `stream` (prevents `(stream\n)` desync)
        let valid_prev = kw_pos == 0
            || bytes[kw_pos - 1].is_ascii_whitespace()
            || bytes[kw_pos - 1] == b'>';
        if !valid_prev || (kw_pos >= 3 && &bytes[kw_pos - 3..kw_pos] == b"end") {
            pos = kw_pos + 6;
            continue;
        }

        let mut data_start = kw_pos + 6;
        while data_start < bytes.len() && matches!(bytes[data_start], b' ' | b'\t') {
            data_start += 1;
        }
        if data_start + 1 < bytes.len() && &bytes[data_start..data_start + 2] == b"\r\n" {
            data_start += 2;
        } else if data_start < bytes.len() && matches!(bytes[data_start], b'\n' | b'\r') {
            data_start += 1;
        } else {
            pos = kw_pos + 6;
            continue;
        }

        // Validate stream dictionary immediately preceding `stream` within 16 KiB lookback
        let lookback_start = kw_pos.saturating_sub(PRESCAN_DICT_LOOKBACK_BYTES);
        let lookback = &bytes[lookback_start..kw_pos];
        let Some(dict_close_rel) = rfind_subslice(lookback, b">>") else {
            pos = kw_pos + 6;
            continue;
        };
        // Only whitespace/comments allowed between `>>` and `stream`
        if !lookback[dict_close_rel + 2..]
            .iter()
            .all(|b| b.is_ascii_whitespace())
        {
            pos = kw_pos + 6;
            continue;
        }
        let Some(dict_open_rel) = rfind_subslice(&lookback[..dict_close_rel], b"<<") else {
            pos = kw_pos + 6;
            continue;
        };
        let dict_slice = &lookback[dict_open_rel..dict_close_rel + 2];

        let Some(end_rel) = find_subslice(&bytes[data_start..], b"endstream") else {
            break;
        };
        let data_end = data_start + end_rel;

        let is_image_xobject = find_subslice(dict_slice, b"/Subtype").is_some()
            && find_subslice(dict_slice, b"/Image").is_some()
            && find_subslice(dict_slice, b"/Form").is_none()
            && find_subslice(dict_slice, b"/XRef").is_none()
            && find_subslice(dict_slice, b"/ObjStm").is_none();
        let filters = parse_raw_dict_filters(dict_slice);
        if !is_image_xobject && filters.iter().any(|f| f.is_expanding()) {
            let stream_bytes = &bytes[data_start..data_end];
            let remaining = limit.saturating_sub(cumulative);
            let strict = !is_possibly_encrypted
                && !filters.iter().any(|f| matches!(f, StreamFilterKind::Crypt));
            let decoded = evaluate_filter_chain_budget(
                stream_bytes,
                &filters,
                true,
                remaining,
                limit,
                cumulative,
                strict,
            )?;
            cumulative = cumulative.saturating_add(decoded);
            if cumulative > limit {
                return Err(PdfIngestError::DecompressionBomb {
                    decoded_bytes: cumulative,
                    limit,
                });
            }
        }
        pos = data_end + 9;
    }

    Ok(cumulative)
}

fn extract_stream_filters(dict: &Dict<'_>) -> (Vec<StreamFilterKind>, bool) {
    let mut filters = Vec::new();
    if let Some(n) = dict.get::<Name<'_>>(FILTER).or_else(|| dict.get::<Name<'_>>(F)) {
        filters.push(StreamFilterKind::from_name(n.as_ref()));
    } else if let Some(arr) = dict
        .get::<Array<'_>>(FILTER)
        .or_else(|| dict.get::<Array<'_>>(F))
    {
        for n in arr.iter::<Name<'_>>() {
            filters.push(StreamFilterKind::from_name(n.as_ref()));
        }
    }
    let early_change = dict
        .get::<Dict<'_>>(DECODE_PARMS)
        .or_else(|| dict.get::<Dict<'_>>(DP))
        .and_then(|dp| dp.get::<u8>(EARLY_CHANGE))
        .is_none_or(|v| v != 0);
    (filters, early_change)
}

fn check_stream_budget(
    stream: &Stream<'_>,
    seen: &mut HashSet<ObjectIdentifier>,
    cumulative: &mut u64,
    limit: u64,
) -> Result<(), PdfIngestError> {
    let oid = stream.obj_id();
    if oid != ObjectIdentifier::new(0, 0) && !seen.insert(oid) {
        return Ok(());
    }
    let is_image_xobject = stream
        .dict()
        .get::<Name<'_>>(SUBTYPE)
        .is_some_and(|n| n.as_ref() == b"Image");
    if is_image_xobject {
        return Ok(());
    }
    let (filters, early_change) = extract_stream_filters(stream.dict());
    let has_expanding = filters.iter().any(|f| f.is_expanding());
    let has_image = filters
        .iter()
        .any(|f| matches!(f, StreamFilterKind::ImagePassthrough));
    if has_image && !has_expanding {
        return Ok(());
    }
    let raw = stream.raw_data();
    let remaining = limit.saturating_sub(*cumulative);
    let decoded = if filters.is_empty() {
        raw.len() as u64
    } else {
        evaluate_filter_chain_budget(
            &raw,
            &filters,
            early_change,
            remaining,
            limit,
            *cumulative,
            true,
        )?
    };
    *cumulative = cumulative.saturating_add(decoded);
    if *cumulative > limit {
        return Err(PdfIngestError::DecompressionBomb {
            decoded_bytes: *cumulative,
            limit,
        });
    }
    Ok(())
}

fn check_resources_streams_budget(
    resources: &Resources<'_>,
    seen: &mut HashSet<ObjectIdentifier>,
    cumulative: &mut u64,
    limit: u64,
    depth: u8,
) -> Result<(), PdfIngestError> {
    if depth > MAX_FORM_RECURSION_DEPTH {
        return Ok(());
    }

    // 1. XObjects (Form + recursive /Resources, and Image streams)
    for key in resources.x_objects.keys() {
        if let Some(xstream) = resources.x_objects.get::<Stream<'_>>(key) {
            let oid = xstream.obj_id();
            let is_new = oid == ObjectIdentifier::new(0, 0) || !seen.contains(&oid);
            check_stream_budget(&xstream, seen, cumulative, limit)?;
            if is_new
                && xstream
                    .dict()
                    .get::<Name<'_>>(SUBTYPE)
                    .is_some_and(|n| n.as_ref() == b"Form")
                && let Some(sub_dict) = xstream.dict().get::<Dict<'_>>(RESOURCES)
            {
                let sub_res = Resources::new(sub_dict);
                check_resources_streams_budget(&sub_res, seen, cumulative, limit, depth + 1)?;
            }
        }
    }

    // 2. Fonts: /ToUnicode, /FontDescriptor /FontFile*, /DescendantFonts, Type3 /CharProcs
    for key in resources.fonts.keys() {
        let Some(fdict) = resources.fonts.get::<Dict<'_>>(key) else {
            continue;
        };
        if let Some(tu) = fdict.get::<Stream<'_>>(TO_UNICODE) {
            check_stream_budget(&tu, seen, cumulative, limit)?;
        }
        let check_desc = |desc: &Dict<'_>,
                          seen: &mut HashSet<ObjectIdentifier>,
                          cumulative: &mut u64|
         -> Result<(), PdfIngestError> {
            for ff_key in [FONT_FILE, FONT_FILE2, FONT_FILE3] {
                if let Some(ff) = desc.get::<Stream<'_>>(ff_key) {
                    check_stream_budget(&ff, seen, cumulative, limit)?;
                }
            }
            Ok(())
        };
        if let Some(desc) = fdict.get::<Dict<'_>>(b"FontDescriptor".as_slice()) {
            check_desc(&desc, seen, cumulative)?;
        }
        if let Some(desc_arr) = fdict.get::<Array<'_>>(DESCENDANT_FONTS) {
            for cid in desc_arr.iter::<Dict<'_>>() {
                if let Some(desc) = cid.get::<Dict<'_>>(b"FontDescriptor".as_slice()) {
                    check_desc(&desc, seen, cumulative)?;
                }
            }
        }
        if let Some(char_procs) = fdict.get::<Dict<'_>>(CHAR_PROCS) {
            for cp_key in char_procs.keys() {
                if let Some(cp_stream) = char_procs.get::<Stream<'_>>(cp_key) {
                    check_stream_budget(&cp_stream, seen, cumulative, limit)?;
                }
            }
        }
    }

    // 3. ExtGState /SMask /G Form XObjects + their /Resources
    for key in resources.ext_g_states.keys() {
        if let Some(gs) = resources.ext_g_states.get::<Dict<'_>>(key)
            && let Some(smask) = gs.get::<Dict<'_>>(SMASK)
            && let Some(g_stream) = smask.get::<Stream<'_>>(G)
        {
            let oid = g_stream.obj_id();
            let is_new = oid == ObjectIdentifier::new(0, 0) || !seen.contains(&oid);
            check_stream_budget(&g_stream, seen, cumulative, limit)?;
            if is_new && let Some(sub_dict) = g_stream.dict().get::<Dict<'_>>(RESOURCES) {
                let sub_res = Resources::new(sub_dict);
                check_resources_streams_budget(&sub_res, seen, cumulative, limit, depth + 1)?;
            }
        }
    }

    // 4. Pattern streams + their /Resources
    for key in resources.patterns.keys() {
        if let Some(pat_stream) = resources.patterns.get::<Stream<'_>>(key) {
            let oid = pat_stream.obj_id();
            let is_new = oid == ObjectIdentifier::new(0, 0) || !seen.contains(&oid);
            check_stream_budget(&pat_stream, seen, cumulative, limit)?;
            if is_new && let Some(sub_dict) = pat_stream.dict().get::<Dict<'_>>(RESOURCES) {
                let sub_res = Resources::new(sub_dict);
                check_resources_streams_budget(&sub_res, seen, cumulative, limit, depth + 1)?;
            }
        }
    }

    Ok(())
}

fn check_page_streams_budget(
    page: &Page<'_>,
    seen: &mut HashSet<ObjectIdentifier>,
    cumulative: &mut u64,
    limit: u64,
) -> Result<(), PdfIngestError> {
    if let Some(stream) = page.raw().get::<Stream<'_>>(CONTENTS) {
        check_stream_budget(&stream, seen, cumulative, limit)?;
    } else if let Some(arr) = page.raw().get::<Array<'_>>(CONTENTS) {
        for stream in arr.filter_iter::<Stream<'_>>() {
            check_stream_budget(&stream, seen, cumulative, limit)?;
        }
    }
    check_resources_streams_budget(page.resources(), seen, cumulative, limit, 0)?;

    // Annotation normal appearance streams (/Annots -> /AP -> /N)
    if let Some(annots) = page.raw().get::<Array<'_>>(ANNOTS) {
        for annot in annots.filter_iter::<Dict<'_>>() {
            if let Some(ap) = annot.get::<Dict<'_>>(AP)
                && let Some(n_obj) = ap.get::<Object<'_>>(N)
            {
                let ap_stream = match n_obj {
                    Object::Stream(s) => Some(s),
                    Object::Dict(states) => annot
                        .get::<Name<'_>>(AS)
                        .and_then(|st| states.get::<Stream<'_>>(st))
                        .or_else(|| states.get::<Stream<'_>>(b"Off")),
                    _ => None,
                };
                if let Some(s) = ap_stream {
                    let oid = s.obj_id();
                    let is_new = oid == ObjectIdentifier::new(0, 0) || !seen.contains(&oid);
                    check_stream_budget(&s, seen, cumulative, limit)?;
                    if is_new && let Some(sub_dict) = s.dict().get::<Dict<'_>>(RESOURCES) {
                        let sub_res = Resources::new(sub_dict);
                        check_resources_streams_budget(&sub_res, seen, cumulative, limit, 1)?;
                    }
                }
            }
        }
    }
    Ok(())
}

// ============================================================================
// PDF string decoding & zero-copy bounded ToUnicode CMap parser
// ============================================================================

fn decode_pdf_text_string(bytes: &[u8]) -> String {
    if bytes.len() >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF {
        let u16s: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_be_bytes(c))
            .collect();
        String::from_utf16_lossy(&u16s)
    } else if bytes.len() >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF {
        String::from_utf8_lossy(&bytes[3..]).into_owned()
    } else {
        bytes.iter().map(|&b| char::from(b)).collect()
    }
}

fn is_zero_width_format(c: char) -> bool {
    matches!(c, '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{FEFF}')
}

fn is_pua_char(c: char) -> bool {
    ('\u{E000}'..='\u{F8FF}').contains(&c)
}

#[derive(Clone, Debug, Default)]
struct ParsedToUnicode {
    map: HashMap<u32, String>,
    code_len: u8,
}

fn parse_hex_u32(hex: &[u8]) -> Option<u32> {
    if hex.is_empty() || hex.len() > 8 {
        return None;
    }
    let mut val = 0u32;
    for &b in hex {
        let nib = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => return None,
        };
        val = (val << 4) | u32::from(nib);
    }
    Some(val)
}

fn decode_utf16be_hex(hex: &[u8]) -> Option<String> {
    if hex.is_empty() || !hex.len().is_multiple_of(2) {
        return None;
    }
    if hex.len() == 2 {
        let v = parse_hex_u32(hex)?;
        return char::from_u32(v).map(|c| c.to_string());
    }
    if !hex.len().is_multiple_of(4) {
        return None;
    }
    let mut u16s = Vec::with_capacity(hex.len() / 4);
    for chunk in hex.as_chunks::<4>().0 {
        let v = parse_hex_u32(chunk)? as u16;
        u16s.push(v);
    }
    Some(String::from_utf16_lossy(&u16s))
}

fn tokenize_cmap_hex_and_words(data: &[u8]) -> Vec<&[u8]> {
    let mut tokens = Vec::new();
    let mut i = 0usize;
    while i < data.len() {
        let b = data[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'%' {
            while i < data.len() && data[i] != b'\n' && data[i] != b'\r' {
                i += 1;
            }
            continue;
        }
        if b == b'<' {
            if i + 1 < data.len() && data[i + 1] == b'<' {
                i += 2;
                continue;
            }
            let start = i;
            i += 1;
            while i < data.len() && data[i] != b'>' {
                i += 1;
            }
            if i < data.len() {
                i += 1;
            }
            tokens.push(&data[start..i]);
        } else if b == b'>' {
            i += 1;
        } else if b == b'[' || b == b']' {
            tokens.push(&data[i..i + 1]);
            i += 1;
        } else {
            let start = i;
            while i < data.len()
                && !data[i].is_ascii_whitespace()
                && !matches!(data[i], b'<' | b'>' | b'[' | b']' | b'%')
            {
                i += 1;
            }
            if i == start {
                i += 1;
            } else {
                tokens.push(&data[start..i]);
            }
        }
    }
    tokens
}

fn strip_angle_hex(tok: &[u8]) -> Option<&[u8]> {
    if tok.len() >= 2 && tok.first() == Some(&b'<') && tok.last() == Some(&b'>') {
        Some(&tok[1..tok.len() - 1])
    } else {
        None
    }
}

fn parse_tounicode_cmap(data: &[u8]) -> ParsedToUnicode {
    let tokens = tokenize_cmap_hex_and_words(data);
    let mut parsed = ParsedToUnicode {
        map: HashMap::new(),
        code_len: 1,
    };
    let mut i = 0usize;
    while i < tokens.len() && parsed.map.len() < MAX_CMAP_ENTRIES {
        if tokens[i] == b"beginbfchar" {
            i += 1;
            while i + 1 < tokens.len()
                && tokens[i] != b"endbfchar"
                && parsed.map.len() < MAX_CMAP_ENTRIES
            {
                if let (Some(src_hex), Some(dst_hex)) =
                    (strip_angle_hex(tokens[i]), strip_angle_hex(tokens[i + 1]))
                    && let (Some(src), Some(dst)) =
                        (parse_hex_u32(src_hex), decode_utf16be_hex(dst_hex))
                {
                    let byte_len = (src_hex.len() / 2).max(1) as u8;
                    parsed.code_len = parsed.code_len.max(byte_len);
                    parsed.map.insert(src, dst);
                }
                i += 2;
            }
        } else if tokens[i] == b"beginbfrange" {
            i += 1;
            while i + 2 < tokens.len()
                && tokens[i] != b"endbfrange"
                && parsed.map.len() < MAX_CMAP_ENTRIES
            {
                let Some(lo_hex) = strip_angle_hex(tokens[i]) else {
                    i += 1;
                    continue;
                };
                let Some(hi_hex) = strip_angle_hex(tokens[i + 1]) else {
                    i += 1;
                    continue;
                };
                let (Some(lo), Some(hi)) = (parse_hex_u32(lo_hex), parse_hex_u32(hi_hex)) else {
                    i += 3;
                    continue;
                };
                let byte_len = (lo_hex.len() / 2).max(1) as u8;
                parsed.code_len = parsed.code_len.max(byte_len);

                if tokens[i + 2] == b"[" {
                    i += 3;
                    let mut code = lo;
                    while i < tokens.len() && tokens[i] != b"]" {
                        if code <= hi
                            && parsed.map.len() < MAX_CMAP_ENTRIES
                            && let Some(dst_hex) = strip_angle_hex(tokens[i])
                            && let Some(dst) = decode_utf16be_hex(dst_hex)
                        {
                            parsed.map.insert(code, dst);
                        }
                        code = code.saturating_add(1);
                        i += 1;
                    }
                    if i < tokens.len() && tokens[i] == b"]" {
                        i += 1;
                    }
                } else {
                    if let Some(dst_hex) = strip_angle_hex(tokens[i + 2])
                        && let Some(dst_base) = parse_hex_u32(dst_hex)
                    {
                        let remaining_cap = MAX_CMAP_ENTRIES.saturating_sub(parsed.map.len()) as u32;
                        let span = hi.saturating_sub(lo).min(4096).min(remaining_cap);
                        for offset in 0..=span {
                            if parsed.map.len() >= MAX_CMAP_ENTRIES {
                                break;
                            }
                            if let Some(ch) = char::from_u32(dst_base.saturating_add(offset)) {
                                parsed.map.insert(lo + offset, ch.to_string());
                            }
                        }
                    }
                    i += 3;
                }
            }
        } else {
            i += 1;
        }
    }
    parsed
}

fn is_standard_ascii_encoding(fdict: &Dict<'_>) -> bool {
    match fdict.get::<Object<'_>>(ENCODING) {
        None => true,
        Some(Object::Name(name)) => matches!(
            name.as_ref(),
            b"WinAnsiEncoding" | b"MacRomanEncoding" | b"StandardEncoding" | b"PDFDocEncoding"
        ),
        Some(Object::Dict(enc_dict)) => {
            if enc_dict.contains_key(DIFFERENCES) {
                return false;
            }
            enc_dict
                .get::<Name<'_>>(b"BaseEncoding".as_slice())
                .is_none_or(|name| {
                    matches!(
                        name.as_ref(),
                        b"WinAnsiEncoding"
                            | b"MacRomanEncoding"
                            | b"StandardEncoding"
                            | b"PDFDocEncoding"
                    )
                })
        }
        Some(_) => false,
    }
}

fn check_cmap_digit_tamper(
    page_idx: u32,
    font_name: &str,
    is_simple_non_type3: bool,
    has_standard_encoding: bool,
    is_subset: bool,
    cmap: &ParsedToUnicode,
) -> Option<CmapTamperEvidence> {
    // Only flag simple non-subsetted fonts using standard ASCII/WinAnsi/MacRoman/Standard encoding.
    // Subsetted simple TrueType/Type1 fonts and fonts with custom /Differences routinely assign
    // sequential codes (0x01, 0x02, ... or GIDs) mapped via ToUnicode to ASCII digits.
    if !is_simple_non_type3 || !has_standard_encoding || is_subset {
        return None;
    }

    // Reject sequential-code fonts that map control-byte codes (0x01..=0x1F) to printable ASCII
    // letters or digits (classic signature of subsetted sequential-code glyph assignment).
    for code in 0x01u32..=0x1Fu32 {
        if let Some(s) = cmap.map.get(&code) {
            let mut chars = s.chars();
            if let Some(ch) = chars.next()
                && chars.next().is_none()
                && ch.is_ascii_alphanumeric()
            {
                return None;
            }
        }
    }

    let mut ascii_letters_identity = 0u32;
    let mut ascii_letters_mapped = 0u32;
    for code in 0x41u32..=0x7Au32 {
        if !(0x41..=0x5A).contains(&code) && !(0x61..=0x7A).contains(&code) {
            continue;
        }
        if let Some(s) = cmap.map.get(&code) {
            ascii_letters_mapped += 1;
            let mut chars = s.chars();
            if chars.next().map(|c| c as u32) == Some(code) && chars.next().is_none() {
                ascii_letters_identity += 1;
            }
        }
    }
    if ascii_letters_mapped > 0 && ascii_letters_identity * 2 < ascii_letters_mapped {
        return None;
    }

    let mut remapped_digit_pairs = Vec::new();
    let mut pua_or_stx_digits = 0u32;

    for b in b'0'..=b'9' {
        if let Some(s) = cmap.map.get(&u32::from(b)) {
            let mut chars = s.chars();
            if let Some(ch) = chars.next()
                && chars.next().is_none()
            {
                if ch.is_ascii_digit() && ch != char::from(b) {
                    remapped_digit_pairs.push((b, ch));
                } else if ch == '\u{0002}' || is_pua_char(ch) {
                    pua_or_stx_digits += 1;
                }
            }
        }
    }

    if !remapped_digit_pairs.is_empty() || (pua_or_stx_digits > 0 && ascii_letters_identity >= 2) {
        Some(CmapTamperEvidence {
            page_idx,
            font_name: font_name.to_owned(),
            remapped_digit_pairs,
            pua_or_stx_digits,
        })
    } else {
        None
    }
}

// ============================================================================
// Companion hayro-syntax audit pass (metadata, OCG /OFF, Tr, Separation/None, markers)
// ============================================================================

#[derive(Clone, Debug, Default)]
struct OcgCatalogAudit {
    inactive_ocgs: HashSet<ObjectIdentifier>,
    has_ocgs: bool,
}

impl OcgCatalogAudit {
    fn from_pdf(pdf: &Pdf) -> Self {
        let mut out = Self {
            inactive_ocgs: HashSet::new(),
            has_ocgs: pdf.xref().has_optional_content_groups(),
        };
        let Some(catalog) = pdf.xref().get::<Dict<'_>>(pdf.xref().root_id()) else {
            return out;
        };
        let Some(oc_props) = catalog.get::<Dict<'_>>(OCPROPERTIES) else {
            return out;
        };
        out.has_ocgs = true;
        let Some(config) = oc_props.get::<Dict<'_>>(D) else {
            return out;
        };
        let base_off = config
            .get::<Name<'_>>(BASE_STATE)
            .is_some_and(|n| n.as_ref() == b"OFF");
        if base_off
            && let Some(ocgs) = oc_props.get::<Array<'_>>(OCGS)
        {
            for item in ocgs.raw_iter() {
                if let Some(r) = item.as_obj_ref() {
                    out.inactive_ocgs.insert(r.into());
                }
            }
        }
        if let Some(on_arr) = config.get::<Array<'_>>(ON) {
            for item in on_arr.raw_iter() {
                if let Some(r) = item.as_obj_ref() {
                    out.inactive_ocgs.remove(&r.into());
                }
            }
        }
        if let Some(off_arr) = config.get::<Array<'_>>(OFF) {
            for item in off_arr.raw_iter() {
                if let Some(r) = item.as_obj_ref() {
                    out.inactive_ocgs.insert(r.into());
                }
            }
        }
        out
    }

    fn is_ocg_dict_visible(&self, props: &Dict<'_>, ref_id: ObjectIdentifier) -> bool {
        if props.get::<Name<'_>>(TYPE).as_deref() == Some(OCMD) {
            let policy = props
                .get::<Name<'_>>(P)
                .map(|n| n.as_ref().to_vec())
                .unwrap_or_else(|| b"AnyOn".to_vec());
            let mut ids = Vec::new();
            if let Some(arr) = props.get::<Array<'_>>(OCGS) {
                for item in arr.raw_iter() {
                    if let Some(r) = item.as_obj_ref() {
                        ids.push(ObjectIdentifier::from(r));
                    }
                }
            } else if let Some(r) = props.get_ref(OCGS) {
                ids.push(ObjectIdentifier::from(r));
            }
            if ids.is_empty() {
                return true;
            }
            match policy.as_slice() {
                b"AllOn" => ids.iter().all(|id| !self.inactive_ocgs.contains(id)),
                b"AnyOff" => ids.iter().any(|id| self.inactive_ocgs.contains(id)),
                b"AllOff" => ids.iter().all(|id| self.inactive_ocgs.contains(id)),
                _ => ids.iter().any(|id| !self.inactive_ocgs.contains(id)),
            }
        } else {
            !self.inactive_ocgs.contains(&ref_id)
        }
    }
}

fn is_separation_none_cs(obj: &Object<'_>) -> bool {
    let Object::Array(arr) = obj else {
        return false;
    };
    let mut iter = arr.flex_iter();
    let Some(first) = iter.next::<Name<'_>>() else {
        return false;
    };
    if first.as_ref() == b"Separation" {
        return iter
            .next::<Name<'_>>()
            .is_some_and(|n| n.as_ref() == b"None");
    }
    if first.as_ref() == b"DeviceN"
        && let Some(names) = iter.next::<Array<'_>>()
    {
        let mut any = false;
        let mut all_none = true;
        for n in names.iter::<Name<'_>>() {
            any = true;
            if n.as_ref() != b"None" {
                all_none = false;
            }
        }
        return any && all_none;
    }
    false
}

fn is_matplotlib_marker_name(name: &[u8]) -> bool {
    name.len() >= 2 && name[0] == b'M' && name[1..].iter().all(|b| b.is_ascii_digit())
}

fn is_subset_font_name(name: &str) -> bool {
    let b = name.as_bytes();
    b.len() > 7 && b[6] == b'+' && b[..6].iter().all(|c| c.is_ascii_uppercase())
}

fn extract_xmp_tag(xmp: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xmp.find(&open)? + open.len();
    let end = xmp[start..].find(&close)? + start;
    let val = xmp[start..end].trim();
    if val.is_empty() {
        None
    } else {
        Some(val.to_owned())
    }
}

fn inspect_doc_metadata(
    pdf: &Pdf,
    ocg_audit: &OcgCatalogAudit,
    seen_streams: &mut HashSet<ObjectIdentifier>,
    cumulative_decompressed: &mut u64,
    decompressed_limit: u64,
) -> Result<(PdfMetaRec, PdfMetaStrings), PdfIngestError> {
    let md = pdf.metadata();
    let producer = md
        .producer
        .as_deref()
        .map(decode_pdf_text_string)
        .unwrap_or_default();
    let creator = md
        .creator
        .as_deref()
        .map(decode_pdf_text_string)
        .unwrap_or_default();
    let mod_year = md.modification_date.map_or(0, |d| d.year);
    let mod_date = md.modification_date.map(|d| {
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
            d.year, d.month, d.day, d.hour, d.minute, d.second
        )
    });
    let creation_date = md.creation_date.map(|d| {
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
            d.year, d.month, d.day, d.hour, d.minute, d.second
        )
    });

    let mut meta_flags = 0u32;
    if mod_date.is_some() {
        meta_flags |= PDF_META_FLAG_HAS_MOD_DATE;
    }
    if creation_date.is_some() {
        meta_flags |= PDF_META_FLAG_HAS_CREATION_DATE;
    }
    if ocg_audit.has_ocgs {
        meta_flags |= PDF_META_FLAG_HAS_OCGS;
    }

    let mut xmp_toolkit = None;
    if let Some(catalog) = pdf.xref().get::<Dict<'_>>(pdf.xref().root_id())
        && let Some(meta_stream) = catalog.get::<Stream<'_>>(METADATA)
    {
        meta_flags |= PDF_META_FLAG_HAS_XMP;
        check_stream_budget(
            &meta_stream,
            seen_streams,
            cumulative_decompressed,
            decompressed_limit,
        )?;
        if meta_stream.raw_data().len() <= 1024 * 1024
            && let Ok(decoded) = meta_stream.decoded_data()
            && let Ok(xmp_str) = std::str::from_utf8(&decoded)
        {
            xmp_toolkit = extract_xmp_tag(xmp_str, "xmp:CreatorTool")
                .or_else(|| extract_xmp_tag(xmp_str, "pdf:Producer"));
        }
    }

    let raw = pdf.data().as_ref();
    let eof_count = raw.windows(5).filter(|w| *w == b"%%EOF").count();
    if eof_count > 1 {
        meta_flags |= PDF_META_FLAG_HAS_INCREMENTAL_UPDATES;
    }
    if raw.windows(9).any(|w| w == b"%AI9_Data") {
        meta_flags |= PDF_META_FLAG_HAS_AI9_DATA;
    }

    let meta_rec = PdfMetaRec {
        producer_start: 0,
        producer_end: 0,
        creator_start: 0,
        creator_end: 0,
        mod_year,
        eof_count: eof_count.min(usize::from(u16::MAX)) as u16,
        meta_flags,
        font_embed_mask: 0,
        marker_xobj_count: 0,
    };

    let meta_strings = PdfMetaStrings {
        producer,
        creator,
        creation_date,
        mod_date,
        xmp_toolkit,
        font_names: Vec::new(),
    };

    Ok((meta_rec, meta_strings))
}

#[derive(Clone, Debug)]
struct OcgOffTextRun {
    text: String,
    bbox: [f32; 4],
    font_pt: f32,
    render_mode: u8,
}

#[derive(Clone, Debug, Default)]
struct PageSyntaxAudit {
    /// Cumulative `(end_glyph_count, tr_mode)` run-length encoded spans for `Tr == 3` / `Tr == 7`.
    invisible_tr_spans: Vec<(usize, u8)>,
    invisible_glyph_total: usize,
    sep_none_seen: bool,
    ocg_off_runs: Vec<OcgOffTextRun>,
    ocg_off_chars: usize,
    marker_xobj_positions: Vec<[f32; 4]>,
    digit_tamper_evidence: Vec<CmapTamperEvidence>,
    digit_tampered_font_keys: HashSet<Vec<u8>>,
    coord_decimals_max: u8,
    font_embed_mask: u32,
    font_names: Vec<String>,
    syntax_ops_seen: usize,
    form_invocations: usize,
    nested_form_invocations: usize,
    syntax_budget_exceeded: bool,
    dag_bomb_detected: bool,
    /// Minimum non-default Type3 `(FontBBox_height * |FontMatrix.d|)` scale factor on this page
    /// (equals `1.0` for standard `0.001` Type3 matrices; e.g. `~68.0` for dvips `[1 0 0 -1 0 0]`).
    type3_bbox_y_scale: f64,
}

impl PageSyntaxAudit {
    fn push_invisible_tr(&mut self, glyph_count: usize, tr_mode: u8, max_glyphs: usize) {
        if glyph_count == 0 || self.invisible_glyph_total >= max_glyphs {
            return;
        }
        let next_total = self
            .invisible_glyph_total
            .saturating_add(glyph_count)
            .min(max_glyphs);
        self.invisible_glyph_total = next_total;
        if let Some(last) = self.invisible_tr_spans.last_mut()
            && last.1 == tr_mode
        {
            last.0 = next_total;
        } else if self.invisible_tr_spans.len() < max_glyphs {
            self.invisible_tr_spans.push((next_total, tr_mode));
        }
    }

    fn lookup_invisible_tr(&self, glyph_offset: usize) -> u8 {
        let idx = self
            .invisible_tr_spans
            .partition_point(|&(end, _)| end <= glyph_offset);
        self.invisible_tr_spans
            .get(idx)
            .or_else(|| self.invisible_tr_spans.last())
            .map_or(3, |&(_, mode)| mode)
    }
}

#[derive(Clone)]
struct SyntaxGState {
    ctm: Affine,
    text_matrix: Affine,
    text_line_matrix: Affine,
    font_size: f32,
    leading: f32,
    tr_mode: u8,
    fill_sep_none: bool,
    stroke_sep_none: bool,
    current_font: Option<Vec<u8>>,
}

impl Default for SyntaxGState {
    fn default() -> Self {
        Self {
            ctm: Affine::IDENTITY,
            text_matrix: Affine::IDENTITY,
            text_line_matrix: Affine::IDENTITY,
            font_size: 12.0,
            leading: 0.0,
            tr_mode: 0,
            fill_sep_none: false,
            stroke_sep_none: false,
            current_font: None,
        }
    }
}

fn decimal_places_of_f64(v: f64) -> u8 {
    if !v.is_finite() {
        return 0;
    }
    let s = format!("{v:.6}");
    let trimmed = s.trim_end_matches('0');
    match trimmed.split_once('.') {
        Some((_, frac)) => frac.len().min(6) as u8,
        None => 0,
    }
}

fn decode_with_cmap(bytes: &[u8], cmap: Option<&ParsedToUnicode>) -> String {
    if let Some(cm) = cmap
        && !cm.map.is_empty()
    {
        let step = usize::from(cm.code_len).max(1);
        let mut out = String::new();
        let mut idx = 0usize;
        while idx < bytes.len() {
            if step == 2 && idx + 1 < bytes.len() {
                let code = (u32::from(bytes[idx]) << 8) | u32::from(bytes[idx + 1]);
                if let Some(s) = cm.map.get(&code) {
                    out.push_str(s);
                    idx += 2;
                    continue;
                }
            }
            let b = bytes[idx];
            if let Some(s) = cm.map.get(&u32::from(b)) {
                out.push_str(s);
            } else {
                out.push(char::from(b));
            }
            idx += 1;
        }
        return out;
    }
    bytes.iter().map(|&b| char::from(b)).collect()
}

#[derive(Clone, Debug, Default)]
struct FormAuditMemo {
    /// Relative `(len, tr_mode)` segments recorded inside this Form XObject.
    invisible_tr_segments: Vec<(usize, u8)>,
    sep_none_seen: bool,
    has_nested_markers: bool,
    has_ocg_off: bool,
    has_nested_forms: bool,
    coord_decimals_max: u8,
}

#[derive(Default)]
struct SyntaxAuditCache {
    seen_fonts: HashSet<ObjectIdentifier>,
    parsed_cmaps: HashMap<ObjectIdentifier, Arc<ParsedToUnicode>>,
    font_code_lens: HashMap<ObjectIdentifier, u8>,
    type3_y_scales: HashMap<ObjectIdentifier, f64>,
    tampered_font_oids: HashSet<ObjectIdentifier>,
    form_memos: HashMap<ObjectIdentifier, FormAuditMemo>,
}

fn compute_type3_y_scale(fdict: &Dict<'_>) -> f64 {
    let mat = fdict
        .get::<Array<'_>>(FONT_MATRIX)
        .map(|a| a.iter::<f64>().collect::<Vec<_>>());
    let d_abs = mat
        .as_ref()
        .and_then(|v| v.get(3).copied())
        .map(f64::abs)
        .filter(|v| v.is_finite() && *v > 0.0)
        .unwrap_or(0.001);
    let bbox_h = fdict
        .get::<Array<'_>>(FONT_BBOX)
        .map(|a| a.iter::<f64>().collect::<Vec<_>>())
        .and_then(|v| {
            if v.len() == 4 {
                let h = (v[3] - v[1]).abs();
                (h.is_finite() && h > 0.0).then_some(h)
            } else {
                None
            }
        })
        .unwrap_or(1000.0);
    // Relative to the standard 1000 * 0.001 = 1.0 em height
    let scale = bbox_h * d_abs;
    if scale.is_finite() && scale > 0.0 {
        scale
    } else {
        1.0
    }
}

struct FontMapEntry {
    cmap: Option<Arc<ParsedToUnicode>>,
    code_len: u8,
}

fn inspect_resources_fonts(
    page_idx: u32,
    resources: &Resources<'_>,
    cache: &mut SyntaxAuditCache,
    font_entries: &mut HashMap<Vec<u8>, FontMapEntry>,
    audit: &mut PageSyntaxAudit,
) {
    for key in resources.fonts.keys() {
        let raw_key = key.as_ref();
        let capped_len = raw_key.len().min(MAX_FONT_NAME_BYTES);
        let key_bytes = raw_key[..capped_len].to_vec();
        let Some(fdict) = resources.fonts.get::<Dict<'_>>(&key) else {
            continue;
        };
        let font_oid = resources.fonts.get_ref(raw_key).map(ObjectIdentifier::from);
        let is_new_font = font_oid.is_none_or(|oid| cache.seen_fonts.insert(oid));

        if !is_new_font
            && let Some(oid) = font_oid
        {
            let cmap = cache.parsed_cmaps.get(&oid).cloned();
            let code_len = cache.font_code_lens.get(&oid).copied().unwrap_or(1);
            if let Some(&t3_scale) = cache.type3_y_scales.get(&oid) {
                audit.type3_bbox_y_scale = if audit.type3_bbox_y_scale == 0.0 {
                    t3_scale
                } else {
                    audit.type3_bbox_y_scale.min(t3_scale)
                };
            }
            font_entries.insert(key_bytes.clone(), FontMapEntry { cmap, code_len });
            if cache.tampered_font_oids.contains(&oid) {
                audit.digit_tampered_font_keys.insert(key_bytes);
            }
            continue;
        }

        let subtype = fdict
            .get::<Name<'_>>(SUBTYPE)
            .map(|n| n.as_ref().to_vec())
            .unwrap_or_default();
        let is_simple_non_type3 = matches!(
            subtype.as_slice(),
            b"Type1" | b"TrueType" | b"MMType1"
        );
        let default_code_len = if subtype.as_slice() == b"Type0" { 2u8 } else { 1u8 };
        match subtype.as_slice() {
            b"Type1" | b"MMType1" => audit.font_embed_mask |= FONT_EMBED_TYPE1,
            b"TrueType" => audit.font_embed_mask |= FONT_EMBED_TRUETYPE,
            b"Type0" => audit.font_embed_mask |= FONT_EMBED_TYPE0_CID,
            b"Type3" => {
                audit.font_embed_mask |= FONT_EMBED_TYPE3;
                let t3_scale = compute_type3_y_scale(&fdict);
                if let Some(oid) = font_oid {
                    cache.type3_y_scales.insert(oid, t3_scale);
                }
                audit.type3_bbox_y_scale = if audit.type3_bbox_y_scale == 0.0 {
                    t3_scale
                } else {
                    audit.type3_bbox_y_scale.min(t3_scale)
                };
            }
            _ => {}
        }

        let base_font = fdict
            .get::<Name<'_>>(BASE_FONT)
            .map(|n| String::from_utf8_lossy(n.as_ref()).into_owned())
            .unwrap_or_else(|| String::from_utf8_lossy(&key_bytes).into_owned());

        let is_subset = is_subset_font_name(&base_font);
        if is_subset {
            audit.font_embed_mask |= FONT_EMBED_SUBSET;
        }
        let has_standard_encoding = is_standard_ascii_encoding(&fdict);

        let desc_opt = fdict
            .get::<Dict<'_>>(b"FontDescriptor".as_slice())
            .or_else(|| {
                fdict
                    .get::<Array<'_>>(DESCENDANT_FONTS)
                    .and_then(|arr| arr.iter::<Dict<'_>>().next())
                    .and_then(|cid| cid.get::<Dict<'_>>(b"FontDescriptor".as_slice()))
            });
        if let Some(desc) = desc_opt {
            let embedded = desc.contains_key(FONT_FILE)
                || desc.contains_key(FONT_FILE2)
                || desc.contains_key(FONT_FILE3);
            if !embedded {
                audit.font_embed_mask |= FONT_EMBED_UNEMBEDDED;
            }
        } else if subtype.as_slice() != b"Type3" {
            audit.font_embed_mask |= FONT_EMBED_UNEMBEDDED;
        }

        audit.font_names.push(base_font.clone());

        let mut resolved_cmap = None;
        let mut resolved_code_len = default_code_len;
        if let Some(tu_stream) = fdict.get::<Stream<'_>>(TO_UNICODE)
            && let Ok(decoded) = tu_stream.decoded_data()
        {
            let parsed = Arc::new(parse_tounicode_cmap(&decoded));
            resolved_code_len = parsed.code_len.max(default_code_len);
            if let Some(ev) = check_cmap_digit_tamper(
                page_idx,
                &base_font,
                is_simple_non_type3,
                has_standard_encoding,
                is_subset,
                &parsed,
            ) {
                audit.digit_tamper_evidence.push(ev);
                audit.digit_tampered_font_keys.insert(key_bytes.clone());
                if let Some(oid) = font_oid {
                    cache.tampered_font_oids.insert(oid);
                }
            }
            if let Some(oid) = font_oid {
                cache.parsed_cmaps.insert(oid, Arc::clone(&parsed));
            }
            resolved_cmap = Some(parsed);
        }
        if let Some(oid) = font_oid {
            cache.font_code_lens.insert(oid, resolved_code_len);
        }
        font_entries.insert(
            key_bytes,
            FontMapEntry {
                cmap: resolved_cmap,
                code_len: resolved_code_len,
            },
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn walk_syntax_ops(
    page_idx: u32,
    mut ops: TypedIter<'_>,
    resources: &Resources<'_>,
    parent_fonts: Option<&HashMap<Vec<u8>, FontMapEntry>>,
    initial_transform: Affine,
    ocg_audit: &OcgCatalogAudit,
    cache: &mut SyntaxAuditCache,
    active_forms: &mut HashSet<ObjectIdentifier>,
    audit: &mut PageSyntaxAudit,
    max_chars_per_page: usize,
    depth: u8,
) {
    if depth > MAX_FORM_RECURSION_DEPTH || audit.syntax_budget_exceeded {
        return;
    }
    let owned_fonts;
    let font_entries: &HashMap<Vec<u8>, FontMapEntry> = match parent_fonts {
        Some(pf) => pf,
        None => {
            let mut m = HashMap::new();
            inspect_resources_fonts(page_idx, resources, cache, &mut m, audit);
            owned_fonts = m;
            &owned_fonts
        }
    };

    let mut stack = vec![SyntaxGState::default()];
    let mut ocg_vis_stack: Vec<bool> = Vec::new();

    while let Some(op) = ops.next() {
        audit.syntax_ops_seen = audit.syntax_ops_seen.saturating_add(1);
        if audit.syntax_ops_seen > MAX_SYNTAX_OPS_PER_PAGE {
            audit.syntax_budget_exceeded = true;
            audit.dag_bomb_detected = true;
            break;
        }
        let Some(state) = stack.last_mut() else {
            break;
        };
        let is_ocg_visible = ocg_vis_stack.last().copied().unwrap_or(true);

        match op {
            TypedInstruction::SaveState(_) => {
                let cloned = state.clone();
                if stack.len() < MAX_SYNTAX_GSTATE_DEPTH {
                    stack.push(cloned);
                }
            }
            TypedInstruction::RestoreState(_) => {
                if stack.len() > 1 {
                    stack.pop();
                }
            }
            TypedInstruction::Transform(t) => {
                let m = Affine::new([
                    t.0.as_f64(),
                    t.1.as_f64(),
                    t.2.as_f64(),
                    t.3.as_f64(),
                    t.4.as_f64(),
                    t.5.as_f64(),
                ]);
                state.ctm *= m;
            }
            TypedInstruction::MoveTo(m) => {
                audit.coord_decimals_max = audit
                    .coord_decimals_max
                    .max(decimal_places_of_f64(m.0.as_f64()))
                    .max(decimal_places_of_f64(m.1.as_f64()));
            }
            TypedInstruction::LineTo(l) => {
                audit.coord_decimals_max = audit
                    .coord_decimals_max
                    .max(decimal_places_of_f64(l.0.as_f64()))
                    .max(decimal_places_of_f64(l.1.as_f64()));
            }
            TypedInstruction::RectPath(r) => {
                audit.coord_decimals_max = audit
                    .coord_decimals_max
                    .max(decimal_places_of_f64(r.0.as_f64()))
                    .max(decimal_places_of_f64(r.1.as_f64()))
                    .max(decimal_places_of_f64(r.2.as_f64()))
                    .max(decimal_places_of_f64(r.3.as_f64()));
            }
            TypedInstruction::ColorSpaceNonStroke(cs) => {
                let is_sep_none = resources
                    .get_color_space(cs.0)
                    .is_some_and(|obj| is_separation_none_cs(&obj));
                state.fill_sep_none = is_sep_none;
            }
            TypedInstruction::ColorSpaceStroke(cs) => {
                let is_sep_none = resources
                    .get_color_space(cs.0)
                    .is_some_and(|obj| is_separation_none_cs(&obj));
                state.stroke_sep_none = is_sep_none;
            }
            TypedInstruction::NonStrokeColorDeviceGray(_)
            | TypedInstruction::NonStrokeColorDeviceRgb(_)
            | TypedInstruction::NonStrokeColorCmyk(_) => {
                state.fill_sep_none = false;
            }
            TypedInstruction::StrokeColorDeviceGray(_)
            | TypedInstruction::StrokeColorDeviceRgb(_)
            | TypedInstruction::StrokeColorCmyk(_) => {
                state.stroke_sep_none = false;
            }
            TypedInstruction::BeginMarkedContentWithProperties(bdc) => {
                if ocg_vis_stack.len() < MAX_SYNTAX_OCG_DEPTH {
                    let oc = bdc
                        .1
                        .clone()
                        .into_name()
                        .and_then(|name| {
                            let r = resources.properties.get_ref(name.as_ref())?;
                            let d = resources
                                .properties
                                .get::<Dict<'_>>(name)
                                .unwrap_or_default();
                            Some((d, ObjectIdentifier::from(r)))
                        })
                        .or_else(|| {
                            let (props, _) = dict_or_stream(bdc.1)?;
                            let r = props.get_ref(OC)?;
                            let d = props.get::<Dict<'_>>(OC).unwrap_or_default();
                            Some((d, ObjectIdentifier::from(r)))
                        });
                    let next_vis = if let Some((dict, oid)) = oc {
                        is_ocg_visible && ocg_audit.is_ocg_dict_visible(&dict, oid)
                    } else {
                        is_ocg_visible
                    };
                    ocg_vis_stack.push(next_vis);
                }
            }
            TypedInstruction::BeginMarkedContent(_) => {
                if ocg_vis_stack.len() < MAX_SYNTAX_OCG_DEPTH {
                    ocg_vis_stack.push(is_ocg_visible);
                }
            }
            TypedInstruction::EndMarkedContent(_) => {
                ocg_vis_stack.pop();
            }
            TypedInstruction::BeginText(_) => {
                state.text_matrix = Affine::IDENTITY;
                state.text_line_matrix = Affine::IDENTITY;
            }
            TypedInstruction::SetTextMatrix(m) => {
                let tm = Affine::new([
                    m.0.as_f64(),
                    m.1.as_f64(),
                    m.2.as_f64(),
                    m.3.as_f64(),
                    m.4.as_f64(),
                    m.5.as_f64(),
                ]);
                state.text_matrix = tm;
                state.text_line_matrix = tm;
            }
            TypedInstruction::TextFont(tf) => {
                let raw = tf.0.as_ref();
                let capped = raw.len().min(MAX_FONT_NAME_BYTES);
                state.current_font = Some(raw[..capped].to_vec());
                state.font_size = tf.1.as_f32().abs();
            }
            TypedInstruction::TextLeading(tl) => {
                state.leading = tl.0.as_f32();
            }
            TypedInstruction::NextLine(nl) => {
                let m = state.text_line_matrix * Affine::translate((nl.0.as_f64(), nl.1.as_f64()));
                state.text_line_matrix = m;
                state.text_matrix = m;
            }
            TypedInstruction::NextLineAndSetLeading(nl) => {
                state.leading = -nl.1.as_f32();
                let m = state.text_line_matrix * Affine::translate((nl.0.as_f64(), nl.1.as_f64()));
                state.text_line_matrix = m;
                state.text_matrix = m;
            }
            TypedInstruction::NextLineUsingLeading(_) => {
                let m = state.text_line_matrix * Affine::translate((0.0, f64::from(-state.leading)));
                state.text_line_matrix = m;
                state.text_matrix = m;
            }
            TypedInstruction::TextRenderingMode(r) => {
                state.tr_mode = r.0.as_i64().clamp(0, 7) as u8;
            }
            TypedInstruction::ShowText(s) => {
                record_syntax_text_op(
                    state,
                    initial_transform,
                    is_ocg_visible,
                    &[s.0.as_bytes()],
                    font_entries,
                    audit,
                    max_chars_per_page,
                );
            }
            TypedInstruction::NextLineAndShowText(s) => {
                let m = state.text_line_matrix * Affine::translate((0.0, f64::from(-state.leading)));
                state.text_line_matrix = m;
                state.text_matrix = m;
                record_syntax_text_op(
                    state,
                    initial_transform,
                    is_ocg_visible,
                    &[s.0.as_bytes()],
                    font_entries,
                    audit,
                    max_chars_per_page,
                );
            }
            TypedInstruction::ShowTextWithParameters(s) => {
                let m = state.text_line_matrix * Affine::translate((0.0, f64::from(-state.leading)));
                state.text_line_matrix = m;
                state.text_matrix = m;
                record_syntax_text_op(
                    state,
                    initial_transform,
                    is_ocg_visible,
                    &[s.2.as_bytes()],
                    font_entries,
                    audit,
                    max_chars_per_page,
                );
            }
            TypedInstruction::ShowTexts(arr) => {
                let mut chunks: Vec<Vec<u8>> = Vec::new();
                for obj in arr.0.iter::<Object<'_>>() {
                    if let Object::String(st) = obj {
                        chunks.push(st.as_bytes().to_vec());
                    }
                }
                let slices: Vec<&[u8]> = chunks.iter().map(Vec::as_slice).collect();
                record_syntax_text_op(
                    state,
                    initial_transform,
                    is_ocg_visible,
                    &slices,
                    font_entries,
                    audit,
                    max_chars_per_page,
                );
            }
            TypedInstruction::XObject(x) => {
                if is_matplotlib_marker_name(x.0.as_ref())
                    && audit.marker_xobj_positions.len() < MAX_VECTOR_PRIMS_PER_PAGE
                {
                    let pt = initial_transform * state.ctm * Point::ZERO;
                    let px = sanitize_f32(pt.x as f32);
                    let py = sanitize_f32(pt.y as f32);
                    audit.marker_xobj_positions.push([px, py, px, py]);
                }
                if let Some(xstream) = resources.get_x_object(x.0) {
                    let is_form = xstream
                        .dict()
                        .get::<Name<'_>>(SUBTYPE)
                        .is_some_and(|n| n.as_ref() == b"Form");
                    if is_form {
                        audit.form_invocations = audit.form_invocations.saturating_add(1);
                        if depth >= 1 {
                            audit.nested_form_invocations =
                                audit.nested_form_invocations.saturating_add(1);
                        }
                        if audit.form_invocations > MAX_FORM_INVOCATIONS_PER_PAGE
                            || audit.nested_form_invocations > MAX_NESTED_FORM_INVOCATIONS_PER_PAGE
                        {
                            audit.syntax_budget_exceeded = true;
                            if audit.nested_form_invocations > MAX_NESTED_FORM_INVOCATIONS_PER_PAGE
                            {
                                audit.dag_bomb_detected = true;
                            }
                            break;
                        }

                        let oid = xstream.obj_id();
                        // O(1) memoized replay for leaf Form XObjects (never skipping nested-form DAG accounting)
                        if is_ocg_visible
                            && oid != ObjectIdentifier::new(0, 0)
                            && let Some(memo) = cache.form_memos.get(&oid)
                            && !memo.has_ocg_off
                            && !memo.has_nested_markers
                            && !memo.has_nested_forms
                        {
                            for &(seg_len, tr) in &memo.invisible_tr_segments {
                                audit.push_invisible_tr(seg_len, tr, max_chars_per_page);
                            }
                            audit.sep_none_seen |= memo.sep_none_seen;
                            audit.coord_decimals_max =
                                audit.coord_decimals_max.max(memo.coord_decimals_max);
                            continue;
                        }

                        if oid == ObjectIdentifier::new(0, 0) || active_forms.insert(oid) {
                            let form_mat = xstream
                                .dict()
                                .get::<Array<'_>>(MATRIX)
                                .and_then(|a| {
                                    let vals: Vec<f64> = a.iter::<f64>().collect();
                                    if vals.len() == 6 {
                                        Some(Affine::new([
                                            vals[0], vals[1], vals[2], vals[3], vals[4], vals[5],
                                        ]))
                                    } else {
                                        None
                                    }
                                })
                                .unwrap_or(Affine::IDENTITY);
                            let own_res =
                                xstream.dict().get::<Dict<'_>>(RESOURCES).map(Resources::new);
                            let (sub_res, sub_parent_fonts) = match own_res.as_ref() {
                                Some(r) => (r, None),
                                None => (resources, Some(font_entries)),
                            };
                            let tr_total_before = audit.invisible_glyph_total;
                            let tr_spans_before = audit.invisible_tr_spans.len();
                            let ocg_before = audit.ocg_off_runs.len();
                            let markers_before = audit.marker_xobj_positions.len();
                            let forms_before = audit.form_invocations;
                            let sep_before = audit.sep_none_seen;
                            let dec_before = audit.coord_decimals_max;

                            if let Ok(decoded) = xstream.decoded_data() {
                                let sub_init = initial_transform * state.ctm * form_mat;
                                walk_syntax_ops(
                                    page_idx,
                                    TypedIter::new(&decoded),
                                    sub_res,
                                    sub_parent_fonts,
                                    sub_init,
                                    ocg_audit,
                                    cache,
                                    active_forms,
                                    audit,
                                    max_chars_per_page,
                                    depth + 1,
                                );
                            }

                            if is_ocg_visible
                                && !audit.syntax_budget_exceeded
                                && oid != ObjectIdentifier::new(0, 0)
                            {
                                let mut segs = Vec::new();
                                if audit.invisible_glyph_total > tr_total_before {
                                    let mut prev_end = tr_total_before;
                                    let start_idx = tr_spans_before.saturating_sub(1);
                                    for &(end, tr) in &audit.invisible_tr_spans[start_idx..] {
                                        if end > prev_end {
                                            segs.push((end - prev_end, tr));
                                            prev_end = end;
                                        }
                                    }
                                }
                                cache.form_memos.insert(
                                    oid,
                                    FormAuditMemo {
                                        invisible_tr_segments: segs,
                                        sep_none_seen: audit.sep_none_seen && !sep_before,
                                        has_nested_markers: audit.marker_xobj_positions.len()
                                            > markers_before,
                                        has_ocg_off: audit.ocg_off_runs.len() > ocg_before,
                                        has_nested_forms: audit.form_invocations > forms_before,
                                        coord_decimals_max: if audit.coord_decimals_max > dec_before
                                        {
                                            audit.coord_decimals_max
                                        } else {
                                            0
                                        },
                                    },
                                );
                            }
                            if oid != ObjectIdentifier::new(0, 0) {
                                active_forms.remove(&oid);
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

fn record_syntax_text_op(
    state: &SyntaxGState,
    initial_transform: Affine,
    is_ocg_visible: bool,
    chunks: &[&[u8]],
    font_entries: &HashMap<Vec<u8>, FontMapEntry>,
    audit: &mut PageSyntaxAudit,
    max_chars_per_page: usize,
) {
    let has_bytes = chunks.iter().any(|c| !c.is_empty());
    if !has_bytes {
        return;
    }
    let font_entry = state
        .current_font
        .as_ref()
        .and_then(|k| font_entries.get(k));
    let code_step = usize::from(font_entry.map_or(1, |e| e.code_len)).max(1);

    if is_ocg_visible {
        if state.tr_mode == 3 || state.tr_mode == 7 {
            // Track Tr per non-empty string chunk using code count so TJ arrays never desync
            for chunk in chunks {
                if !chunk.is_empty() {
                    let glyph_est = chunk.len().div_ceil(code_step).max(1);
                    audit.push_invisible_tr(glyph_est, state.tr_mode, max_chars_per_page);
                }
            }
        }
        if state.fill_sep_none || state.stroke_sep_none {
            audit.sep_none_seen = true;
        }
    } else if audit.ocg_off_chars < max_chars_per_page {
        let cmap = font_entry.and_then(|e| e.cmap.as_deref());
        let mut decoded = String::new();
        for ch in chunks {
            decoded.push_str(&decode_with_cmap(ch, cmap));
        }
        let trimmed_chars = decoded.chars().count();
        if !decoded.trim().is_empty() {
            let remaining = max_chars_per_page.saturating_sub(audit.ocg_off_chars);
            let final_text = if trimmed_chars > remaining {
                decoded.chars().take(remaining).collect::<String>()
            } else {
                decoded
            };
            let added = final_text.chars().count();
            audit.ocg_off_chars = audit.ocg_off_chars.saturating_add(added);

            let full = initial_transform * state.ctm * state.text_matrix;
            let p0 = full * Point::ZERO;
            let fs = f64::from(state.font_size.max(1.0));
            let est_w = (added as f64) * fs * 0.5;
            let p1 = full * Point::new(est_w, fs);
            let bbox = normalize_bbox(p0.x, p0.y, p1.x, p1.y);
            audit.ocg_off_runs.push(OcgOffTextRun {
                text: final_text,
                bbox,
                font_pt: state.font_size,
                render_mode: state.tr_mode,
            });
        }
    }
}

// ============================================================================
// hayro-interpret Device collecting dual text buffers, spans, vectors, images
// ============================================================================

fn sanitize_f32(v: f32) -> f32 {
    if v.is_finite() { v } else { 0.0 }
}

fn normalize_bbox(ax: f64, ay: f64, bx: f64, by: f64) -> [f32; 4] {
    let x0 = sanitize_f32(ax.min(bx) as f32);
    let y0 = sanitize_f32(ay.min(by) as f32);
    let x1 = sanitize_f32(ax.max(bx) as f32);
    let y1 = sanitize_f32(ay.max(by) as f32);
    [x0.min(x1), y0.min(y1), x0.max(x1), y0.max(y1)]
}

fn union_bbox(a: [f32; 4], b: [f32; 4]) -> [f32; 4] {
    [
        a[0].min(b[0]),
        a[1].min(b[1]),
        a[2].max(b[2]),
        a[3].max(b[3]),
    ]
}

fn rect_to_bbox(r: Rect) -> [f32; 4] {
    normalize_bbox(r.x0, r.y0, r.x1, r.y1)
}

fn bbox_intersects_rect(b: [f32; 4], r: Rect) -> bool {
    let rb = rect_to_bbox(r);
    b[0] <= rb[2] && b[2] >= rb[0] && b[1] <= rb[3] && b[3] >= rb[1]
}

#[derive(Copy, Clone, PartialEq, Eq)]
enum SepKind {
    None,
    Space,
    ColumnBreak,
    LineBreak,
}

#[derive(Clone, PartialEq)]
struct SpanStyleKey {
    rgba: [u8; 4],
    render_mode: u8,
    has_soft_mask: bool,
    non_normal_blend: bool,
    is_separation_none: bool,
    is_clipped_out: bool,
    is_pattern_paint: bool,
    font_pt_bucket: i32,
}

struct ActiveSpan {
    style: SpanStyleKey,
    font_pt: f32,
    z_order: u32,
    byte_start: u32,
    raw_start: u32,
    bbox: [f32; 4],
    has_bbox: bool,
    pua_count: u32,
    u0002_count: u32,
    char_count: u32,
    has_digit_tamper_cmap: bool,
}

struct PageExtractDevice<'s> {
    doc_id: DocId,
    page_idx: u32,
    page_rect: Rect,
    max_chars_per_page: usize,
    max_image_dim: u32,
    max_image_pixels: u64,
    extract_rasters: bool,
    max_raster_side: u32,
    max_rasters_per_doc: usize,
    max_raster_bytes_per_doc: usize,

    // Shared output buffers
    text_buf: &'s mut Vec<u8>,
    raw_stream_buf: &'s mut Vec<u8>,
    spans: &'s mut Vec<SpanRec>,
    span_inputs: &'s mut Vec<SpanAuditInput>,
    figures: &'s mut Vec<FigureRec>,
    vector_prims: &'s mut Vec<VectorPrimitiveRec>,
    page_errors: &'s mut Vec<PageErrorRecord>,
    extracted_rasters: &'s mut Vec<ExtractedRaster>,
    cumulative_raster_bytes: &'s mut usize,

    // Per-page audit outputs
    fills: Vec<OpaqueFillRect>,
    rasters: Vec<RasterCoverageRect>,
    page_chars: usize,
    char_dos_capped: bool,
    image_dim_error_logged: bool,
    page_vector_count: usize,
    z_order_seq: u32,

    // Companion syntax inputs
    syntax_audit: &'s PageSyntaxAudit,
    invisible_glyph_cursor: usize,

    // Text baseline & dedup state
    prev_end: Point,
    prev_dir: Vec2,
    prev_font_size: f64,
    has_prev: bool,
    last_fill_run_sig: Option<(usize, i64, i64)>,

    // Clipping stack
    clip_stack: Vec<Rect>,

    // /ActualText marked-content nesting
    actual_text_stack: Vec<Option<String>>,
    actual_text_emitted_depth: Option<usize>,
    pending_actual_text: Option<(usize, String)>,

    // Currently accumulating span
    active_span: Option<ActiveSpan>,
}

impl<'s> PageExtractDevice<'s> {
    #[allow(clippy::too_many_arguments)]
    fn new(
        doc_id: DocId,
        page_idx: u32,
        page_rect: Rect,
        cfg: &PdfIngestConfig,
        syntax_audit: &'s PageSyntaxAudit,
        pre_img_err: bool,
        initial_vector_count: usize,
        text_buf: &'s mut Vec<u8>,
        raw_stream_buf: &'s mut Vec<u8>,
        spans: &'s mut Vec<SpanRec>,
        span_inputs: &'s mut Vec<SpanAuditInput>,
        figures: &'s mut Vec<FigureRec>,
        vector_prims: &'s mut Vec<VectorPrimitiveRec>,
        page_errors: &'s mut Vec<PageErrorRecord>,
        extracted_rasters: &'s mut Vec<ExtractedRaster>,
        cumulative_raster_bytes: &'s mut usize,
    ) -> Self {
        Self {
            doc_id,
            page_idx,
            page_rect,
            max_chars_per_page: cfg.max_chars_per_page,
            max_image_dim: cfg.max_image_dim,
            max_image_pixels: cfg.max_image_pixels,
            extract_rasters: cfg.extract_rasters,
            max_raster_side: cfg.max_raster_side,
            max_rasters_per_doc: cfg.max_rasters_per_doc,
            max_raster_bytes_per_doc: cfg.max_raster_bytes_per_doc,
            text_buf,
            raw_stream_buf,
            spans,
            span_inputs,
            figures,
            vector_prims,
            page_errors,
            extracted_rasters,
            cumulative_raster_bytes,
            fills: Vec::new(),
            rasters: Vec::new(),
            page_chars: 0,
            char_dos_capped: false,
            image_dim_error_logged: pre_img_err,
            page_vector_count: initial_vector_count,
            z_order_seq: 0,
            syntax_audit,
            invisible_glyph_cursor: 0,
            prev_end: Point::ZERO,
            prev_dir: Vec2::new(1.0, 0.0),
            prev_font_size: 10.0,
            has_prev: false,
            last_fill_run_sig: None,
            clip_stack: vec![page_rect],
            actual_text_stack: Vec::new(),
            actual_text_emitted_depth: None,
            pending_actual_text: None,
            active_span: None,
        }
    }

    fn next_z(&mut self) -> u32 {
        let z = self.z_order_seq;
        self.z_order_seq = self.z_order_seq.saturating_add(1);
        z
    }

    fn flush_active_span(&mut self) {
        let Some(active) = self.active_span.take() else {
            return;
        };
        let byte_end = self.text_buf.len() as u32;
        let raw_end = self.raw_stream_buf.len() as u32;
        if byte_end == active.byte_start && raw_end == active.raw_start {
            return;
        }
        let span_id = self.spans.len() as u32;
        let bbox = if active.has_bbox {
            active.bbox
        } else {
            [0.0, 0.0, 0.0, 0.0]
        };
        let mut prov_flags = 0u32;
        if self.char_dos_capped {
            prov_flags |= FLAG_PAGE_CHAR_DOS_FALLBACK;
        }
        self.spans.push(SpanRec {
            span_id,
            block_id: 0,
            page_idx: self.page_idx,
            byte_start: active.byte_start,
            byte_end,
            raw_start: active.raw_start,
            raw_end,
            ocr_start: 0,
            ocr_end: 0,
            font_id: 0,
            rgba: pack_rgba(active.style.rgba),
            prov_flags,
            bbox,
            font_pt: sanitize_f32(active.font_pt),
            render_mode: active.style.render_mode,
            script_role: 0,
            _reserved: [0, 0],
        });
        self.span_inputs.push(SpanAuditInput {
            span_id,
            page_idx: self.page_idx,
            z_order: active.z_order,
            bbox,
            rgba: active.style.rgba,
            font_pt: sanitize_f32(active.font_pt),
            render_mode: active.style.render_mode,
            has_soft_mask: active.style.has_soft_mask,
            non_normal_blend: active.style.non_normal_blend,
            is_separation_none: active.style.is_separation_none,
            is_ocg_off: false,
            is_clipped_out: active.style.is_clipped_out,
            is_pattern_paint: active.style.is_pattern_paint,
            is_glyphless_actual_text: false,
            pua_count: active.pua_count,
            u0002_count: active.u0002_count,
            char_count: active.char_count,
            has_digit_tamper_cmap: active.has_digit_tamper_cmap,
            byte_start: active.byte_start,
            byte_end,
            raw_start: active.raw_start,
            raw_end,
        });
    }

    fn ensure_span_for_style(
        &mut self,
        style: SpanStyleKey,
        font_pt: f32,
        z_order: u32,
        force_new: bool,
    ) {
        let need_new = force_new || self.active_span.as_ref().is_none_or(|a| a.style != style);
        if need_new {
            self.flush_active_span();
            self.active_span = Some(ActiveSpan {
                style,
                font_pt,
                z_order,
                byte_start: self.text_buf.len() as u32,
                raw_start: self.raw_stream_buf.len() as u32,
                bbox: [0.0; 4],
                has_bbox: false,
                pua_count: 0,
                u0002_count: 0,
                char_count: 0,
                has_digit_tamper_cmap: false,
            });
        }
    }

    fn record_char_dos_cap(&mut self) {
        if !self.char_dos_capped {
            self.char_dos_capped = true;
            self.flush_active_span();
            self.page_errors.push(PageErrorRecord {
                doc_id: self.doc_id,
                page_idx: self.page_idx,
                stage: PAGE_ERR_STAGE_INGEST,
                failure_code: PAGE_ERR_CHAR_DOS_CAP,
                detail: format!("page exceeded {} char cap", self.max_chars_per_page).into_bytes(),
            });
        }
    }

    /// Computes separator needed between previous glyph end and current glyph origin.
    /// Splits `SpanRec` on line breaks AND large horizontal column gaps (`d_along > 1.5 * ref_fs`).
    fn compute_separator(&self, origin: Point, dir: Vec2, spacing_fs: f64) -> SepKind {
        if !self.has_prev {
            return SepKind::None;
        }
        let ref_fs = spacing_fs.max(self.prev_font_size);
        let same_orientation = dir.dot(self.prev_dir) > 0.9;
        let delta = origin - self.prev_end;
        let d_along = delta.dot(self.prev_dir);
        let norm = Vec2::new(-self.prev_dir.y, self.prev_dir.x);
        let d_perp = delta.dot(norm).abs();

        if !same_orientation || d_perp > 0.45 * ref_fs || d_along < -0.5 * ref_fs {
            SepKind::LineBreak
        } else if d_along > 1.5 * ref_fs {
            SepKind::ColumnBreak
        } else if d_along > 0.16 * ref_fs {
            SepKind::Space
        } else {
            SepKind::None
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn push_glyph_text(
        &mut self,
        clean_text: Option<&str>,
        raw_text: &str,
        glyph_bbox: [f32; 4],
        origin: Point,
        end_pt: Point,
        dir: Vec2,
        raw_font_pt: f32,
        spacing_fs: f64,
        style: SpanStyleKey,
        z_order: u32,
        pua_inc: u32,
        u0002_inc: u32,
        digit_tamper_hit: bool,
    ) {
        if self.char_dos_capped {
            return;
        }
        let add_chars = clean_text.map_or(0, |s| s.chars().count());
        let sep = if add_chars > 0 {
            self.compute_separator(origin, dir, spacing_fs)
        } else {
            SepKind::None
        };
        let sep_chars = usize::from(sep != SepKind::None);

        if self
            .page_chars
            .saturating_add(add_chars)
            .saturating_add(sep_chars)
            > self.max_chars_per_page
        {
            self.record_char_dos_cap();
            return;
        }

        let forces_span_split = matches!(sep, SepKind::LineBreak | SepKind::ColumnBreak);
        let style_changed = self.active_span.as_ref().is_some_and(|a| a.style != style);

        if forces_span_split || style_changed {
            self.flush_active_span();
            let sep_byte = match sep {
                SepKind::LineBreak => Some(b'\n'),
                SepKind::ColumnBreak | SepKind::Space => Some(b' '),
                SepKind::None => None,
            };
            if let Some(sb) = sep_byte {
                let last_b = self.text_buf.last().copied();
                if last_b != Some(b'\n') && (sb == b'\n' || last_b != Some(b' ')) {
                    self.text_buf.push(sb);
                    self.raw_stream_buf.push(sb);
                    self.page_chars = self.page_chars.saturating_add(1);
                }
            }
            self.ensure_span_for_style(style, raw_font_pt, z_order, true);
        } else {
            self.ensure_span_for_style(style, raw_font_pt, z_order, false);
            if sep == SepKind::Space {
                let last_b = self.text_buf.last().copied();
                if last_b != Some(b' ') && last_b != Some(b'\n') {
                    self.text_buf.push(b' ');
                    self.raw_stream_buf.push(b' ');
                    self.page_chars = self.page_chars.saturating_add(1);
                }
            }
        }

        if let Some(ct) = clean_text {
            self.text_buf.extend_from_slice(ct.as_bytes());
            self.page_chars = self.page_chars.saturating_add(add_chars);
        }
        if !raw_text.is_empty() {
            self.raw_stream_buf.extend_from_slice(raw_text.as_bytes());
        }

        if let Some(active) = self.active_span.as_mut() {
            if active.has_bbox {
                active.bbox = union_bbox(active.bbox, glyph_bbox);
            } else {
                active.bbox = glyph_bbox;
                active.has_bbox = true;
            }
            active.pua_count = active.pua_count.saturating_add(pua_inc);
            active.u0002_count = active.u0002_count.saturating_add(u0002_inc);
            active.char_count = active
                .char_count
                .saturating_add(raw_text.chars().count() as u32);
            active.has_digit_tamper_cmap |= digit_tamper_hit;
        }

        if add_chars > 0 {
            self.prev_end = end_pt;
            self.prev_dir = dir;
            self.prev_font_size = spacing_fs;
            self.has_prev = true;
        }
    }

    fn record_vector_prim(
        &mut self,
        prim_kind: u8,
        bbox: [f32; 4],
        props: &DrawProps<'_>,
        draw_mode: &DrawMode,
    ) {
        let z = self.next_z();
        let (rgba_arr, is_pattern) = match &props.paint {
            Paint::Color(c) => (c.to_rgba().to_rgba8(), false),
            Paint::Pattern(_) => ([128, 128, 128, 255], true),
        };
        let packed = pack_rgba(rgba_arr);
        let (rgba_stroke, rgba_fill) = match draw_mode {
            DrawMode::Fill(_) => (0, packed),
            DrawMode::Stroke(_) => (packed, 0),
            DrawMode::FillAndStroke(_, _) => (packed, packed),
            DrawMode::Invisible => (0, 0),
        };

        // Retain opaque & translucent fills (alpha >= 64) + pattern fills for Porter-Duff bg & occlusion
        if matches!(draw_mode, DrawMode::Fill(_) | DrawMode::FillAndStroke(_, _))
            && props.soft_mask.is_none()
            && props.blend_mode == BlendMode::Normal
            && (is_pattern || rgba_arr[3] >= 64)
        {
            let w = bbox[2] - bbox[0];
            let h = bbox[3] - bbox[1];
            if w > 1.0 && h > 1.0 {
                self.fills.push(OpaqueFillRect {
                    z_order: z,
                    bbox,
                    rgba: rgba_arr,
                    is_pattern,
                });
            }
        }

        if self.page_vector_count < MAX_VECTOR_PRIMS_PER_PAGE {
            self.page_vector_count += 1;
            self.vector_prims.push(VectorPrimitiveRec {
                page_idx: self.page_idx,
                fig_id: u32::MAX,
                prim_kind,
                coord_decimals: self.syntax_audit.coord_decimals_max,
                _reserved: [0, 0],
                rgba_stroke,
                rgba_fill,
                coords: bbox,
            });
        }
    }

    fn finalize_page(mut self) -> PageAuditInput {
        self.flush_active_span();
        if !self.text_buf.is_empty() && !self.text_buf.ends_with(b"\n") {
            self.text_buf.push(b'\n');
        }
        if !self.raw_stream_buf.is_empty() && !self.raw_stream_buf.ends_with(b"\n") {
            self.raw_stream_buf.push(b'\n');
        }
        PageAuditInput {
            page_idx: self.page_idx,
            width_pt: sanitize_f32(self.page_rect.width() as f32),
            height_pt: sanitize_f32(self.page_rect.height() as f32),
            fills: self.fills,
            rasters: self.rasters,
            digit_tamper_evidence: Vec::new(),
        }
    }
}

impl<'a> Device<'a> for PageExtractDevice<'_> {
    fn draw_path(&mut self, path: &BezPath, props: DrawProps<'a>, draw_mode: &DrawMode) {
        let transformed = props.transform * path;
        let bbox = rect_to_bbox(transformed.bounding_box());
        let has_cubic = path
            .elements()
            .iter()
            .any(|el| matches!(el, PathEl::CurveTo(_, _, _)));
        let prim_kind = if has_cubic {
            PRIM_CUBIC
        } else if path.elements().len() <= 3 {
            PRIM_LINE
        } else {
            PRIM_PATH
        };
        self.record_vector_prim(prim_kind, bbox, &props, draw_mode);
    }

    fn draw_rect(&mut self, rect: &Rect, props: DrawProps<'a>, draw_mode: &DrawMode) {
        let bbox = rect_to_bbox(props.transform.transform_rect_bbox(*rect));
        self.record_vector_prim(PRIM_RECT, bbox, &props, draw_mode);
    }

    fn push_clip_path(&mut self, clip_path: &ClipPath) {
        let cur = self.clip_stack.last().copied().unwrap_or(self.page_rect);
        let next = cur.intersect(clip_path.path.bounding_box());
        self.clip_stack.push(next);
    }

    fn push_clip_rect(&mut self, rect: &Rect) {
        let cur = self.clip_stack.last().copied().unwrap_or(self.page_rect);
        let next = cur.intersect(*rect);
        self.clip_stack.push(next);
    }

    fn pop_clip(&mut self) {
        if self.clip_stack.len() > 1 {
            self.clip_stack.pop();
        }
    }

    fn push_transparency_group(
        &mut self,
        _opacity: f32,
        _mask: Option<SoftMask<'a>>,
        _blend_mode: BlendMode,
        _isolated: bool,
        _knockout: bool,
    ) {
    }

    fn pop_transparency_group(&mut self) {}

    fn draw_glyph_run(
        &mut self,
        glyph_run: &GlyphRun<'_, 'a>,
        props: DrawProps<'a>,
        draw_mode: &DrawMode,
    ) {
        if self.char_dos_capped {
            return;
        }
        let glyphs = glyph_run.glyphs();
        if glyphs.is_empty() {
            return;
        }

        let first_pt = (props.transform * glyphs[0].transform()) * Point::ZERO;
        let run_sig = (
            glyphs.len(),
            (first_pt.x * 100.0).round() as i64,
            (first_pt.y * 100.0).round() as i64,
        );
        match draw_mode {
            DrawMode::Fill(_) => {
                self.last_fill_run_sig = Some(run_sig);
            }
            DrawMode::Stroke(_) => {
                if self.last_fill_run_sig == Some(run_sig) {
                    self.last_fill_run_sig = None;
                    return;
                }
                self.last_fill_run_sig = None;
            }
            _ => {
                self.last_fill_run_sig = None;
            }
        }

        let z_order = self.next_z();
        let render_mode = match draw_mode {
            DrawMode::Fill(_) => 0u8,
            DrawMode::Stroke(_) => 1u8,
            DrawMode::FillAndStroke(_, _) => 2u8,
            DrawMode::Invisible => {
                let m = self
                    .syntax_audit
                    .lookup_invisible_tr(self.invisible_glyph_cursor);
                self.invisible_glyph_cursor = self
                    .invisible_glyph_cursor
                    .saturating_add(glyphs.len());
                m
            }
        };

        let has_soft_mask = props.soft_mask.is_some();
        let non_normal_blend = props.blend_mode != BlendMode::Normal;
        let (rgba, is_pattern_paint) = match &props.paint {
            Paint::Color(c) => (c.to_rgba().to_rgba8(), false),
            Paint::Pattern(_) => ([128, 128, 128, 255], true),
        };
        let is_separation_none =
            !is_pattern_paint && self.syntax_audit.sep_none_seen && rgba[3] == 0;
        let active_clip = self.clip_stack.last().copied().unwrap_or(self.page_rect);
        let clip_zero_area = active_clip.width() <= 0.1 || active_clip.height() <= 0.1;
        let page_has_digit_tamper = !self.syntax_audit.digit_tamper_evidence.is_empty();

        let run_max_type3_advance: f64 = glyphs
            .iter()
            .filter_map(|pg| match &**pg {
                Glyph::Type3(t3) => Some(f64::from(t3.advance_width().unwrap_or(500.0)).abs()),
                Glyph::Outline(_) => None,
            })
            .fold(0.0_f64, f64::max);

        for pg in glyphs {
            if self.char_dos_capped {
                return;
            }
            let (advance, is_type3) = match &**pg {
                Glyph::Outline(og) => (f64::from(og.advance_width().unwrap_or(500.0)), false),
                Glyph::Type3(t3) => (f64::from(t3.advance_width().unwrap_or(500.0)), true),
            };
            let full = props.transform * pg.transform();
            let origin = full * Point::ZERO;
            let end_pt = full * Point::new(advance, 0.0);
            let x_basis = full * Point::new(1000.0, 0.0) - origin;
            let y_basis = full * Point::new(0.0, -1000.0) - origin;

            // Type3 / dvips fonts often set `Tf = 1.0` with a non-0.001 `FontMatrix` (e.g. [1 0 0 -1 0 0]).
            // Scale the Type3 glyph em-box by the font's FontMatrix*FontBBox height or run advance so
            // both rendered bbox height and effective font size match visual page points.
            let type3_em_scale = if is_type3 {
                let from_advance = if run_max_type3_advance > 1200.0 {
                    run_max_type3_advance / 550.0
                } else {
                    1.0
                };
                let from_font_dict = if self.syntax_audit.type3_bbox_y_scale > 1.0 {
                    self.syntax_audit.type3_bbox_y_scale
                } else {
                    1.0
                };
                from_advance.max(from_font_dict).max(1.0)
            } else {
                1.0
            };

            let c0 = full * Point::new(0.0, -200.0 * type3_em_scale);
            let c1 = full * Point::new(advance.max(100.0 * type3_em_scale), -200.0 * type3_em_scale);
            let c2 = full * Point::new(0.0, 800.0 * type3_em_scale);
            let c3 = full * Point::new(advance.max(100.0 * type3_em_scale), 800.0 * type3_em_scale);
            let min_x = c0.x.min(c1.x).min(c2.x).min(c3.x);
            let max_x = c0.x.max(c1.x).max(c2.x).max(c3.x);
            let min_y = c0.y.min(c1.y).min(c2.y).min(c3.y);
            let max_y = c0.y.max(c1.y).max(c2.y).max(c3.y);
            let glyph_bbox = normalize_bbox(min_x, min_y, max_x, max_y);

            let y_basis_scaled = (full * Point::new(0.0, -1000.0 * type3_em_scale) - origin).hypot();
            let raw_font_pt = sanitize_f32(y_basis.hypot().max(y_basis_scaled) as f32);
            let spacing_fs = f64::from(raw_font_pt).max(1.0);
            let dir_len = x_basis.hypot();
            let dir = if dir_len > 1e-6 {
                x_basis / dir_len
            } else {
                Vec2::new(1.0, 0.0)
            };

            let is_clipped_out = clip_zero_area
                || (self.clip_stack.len() > 1 && !bbox_intersects_rect(glyph_bbox, active_clip));

            let style = SpanStyleKey {
                rgba,
                render_mode,
                has_soft_mask,
                non_normal_blend,
                is_separation_none,
                is_clipped_out,
                is_pattern_paint,
                font_pt_bucket: (raw_font_pt * 2.0).round() as i32,
            };

            if let Some((depth, at)) = self.pending_actual_text.take() {
                let mut cleaned = String::with_capacity(at.len());
                let mut pua_inc = 0u32;
                let mut u0002_inc = 0u32;
                for c in at.chars() {
                    if is_pua_char(c) {
                        pua_inc += 1;
                    }
                    if c == '\u{0002}' {
                        u0002_inc += 1;
                    }
                    if !is_zero_width_format(c) {
                        cleaned.push(c);
                    }
                }
                self.push_glyph_text(
                    (!cleaned.is_empty()).then_some(cleaned.as_str()),
                    &at,
                    glyph_bbox,
                    origin,
                    end_pt,
                    dir,
                    raw_font_pt,
                    spacing_fs,
                    style,
                    z_order,
                    pua_inc,
                    u0002_inc,
                    false,
                );
                self.actual_text_emitted_depth = Some(depth);
                continue;
            }

            if self.actual_text_emitted_depth.is_some() {
                self.prev_end = end_pt;
                self.prev_dir = dir;
                self.prev_font_size = spacing_fs;
                self.has_prev = true;
                continue;
            }

            let char_code = pg.char_code();
            let unicode_opt = pg.as_unicode();
            let mut raw_str = String::new();
            let mut clean_str = String::new();
            let mut pua_inc = 0u32;
            let mut u0002_inc = 0u32;

            match unicode_opt {
                Some(BfString::Char(c)) => {
                    raw_str.push(c);
                    if is_pua_char(c) {
                        pua_inc += 1;
                    }
                    if c == '\u{0002}' {
                        u0002_inc += 1;
                    }
                    if !is_zero_width_format(c) {
                        clean_str.push(c);
                    }
                }
                Some(BfString::String(st)) => {
                    raw_str.push_str(&st);
                    for c in st.chars() {
                        if is_pua_char(c) {
                            pua_inc += 1;
                        }
                        if c == '\u{0002}' {
                            u0002_inc += 1;
                        }
                        if !is_zero_width_format(c) {
                            clean_str.push(c);
                        }
                    }
                }
                None => {}
            }

            let digit_tamper_hit = page_has_digit_tamper
                && (0x30..=0x39).contains(&char_code)
                && clean_str
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_digit() && u32::from(c) != char_code);

            if !clean_str.is_empty() || !raw_str.is_empty() {
                self.push_glyph_text(
                    (!clean_str.is_empty()).then_some(clean_str.as_str()),
                    &raw_str,
                    glyph_bbox,
                    origin,
                    end_pt,
                    dir,
                    raw_font_pt,
                    spacing_fs,
                    style,
                    z_order,
                    pua_inc,
                    u0002_inc,
                    digit_tamper_hit,
                );
            }
        }
    }

    fn draw_image(&mut self, image: Image<'a, '_>, props: ImageDrawProps<'a>) {
        let z = self.next_z();
        let w = image.width();
        let h = image.height();
        let pixels = u64::from(w).saturating_mul(u64::from(h));
        if w > self.max_image_dim || h > self.max_image_dim || pixels > self.max_image_pixels {
            if !self.image_dim_error_logged {
                self.image_dim_error_logged = true;
                self.page_errors.push(PageErrorRecord {
                    doc_id: self.doc_id,
                    page_idx: self.page_idx,
                    stage: PAGE_ERR_STAGE_INGEST,
                    failure_code: PAGE_ERR_IMAGE_DIM_CAP,
                    detail: format!("image XObject {w}x{h} exceeds pre-decode cap").into_bytes(),
                });
            }
            return;
        }

        let img_rect = Rect::new(0.0, 0.0, f64::from(w), f64::from(h));
        let bbox = rect_to_bbox(props.transform.transform_rect_bbox(img_rect));

        let raw_bytes = match &image {
            Image::Raster(r) => r.stream().raw_data(),
            Image::Stencil(s) => s.stream().raw_data(),
        };
        let digest = *blake3::hash(&raw_bytes).as_bytes();

        let fig_id = self.figures.len() as u32;
        self.figures.push(FigureRec {
            fig_id,
            page_idx: self.page_idx,
            caption_block_id: u32::MAX,
            xobj_width: w,
            xobj_height: h,
            xobj_blake3: digest,
            bbox,
            tool_profile_id: 0,
            modality: 0,
            _reserved: 0,
            b_extract_bits: 0.0,
        });
        if let Image::Raster(ref r) = image {
            self.rasters.push(RasterCoverageRect { z_order: z, bbox });

            let bw = (bbox[2] - bbox[0]).abs();
            let bh = (bbox[3] - bbox[1]).abs();
            if self.extract_rasters
                && bw >= 32.0
                && bh >= 32.0
                && w >= 24
                && h >= 24
                && w.max(h) >= 40
                && self.extracted_rasters.len() < self.max_rasters_per_doc
                && *self.cumulative_raster_bytes < self.max_raster_bytes_per_doc
            {
                let jpeg_meta = parse_jpeg_forensic_meta(&raw_bytes);
                let target_dim = (w.max(h) > self.max_raster_side)
                    .then(|| scaled_dims(w, h, self.max_raster_side));
                let max_side = self.max_raster_side;
                let mut decoded_gray: Option<(u32, u32, Vec<u8>)> = None;
                r.with_rgba(
                    |data, alpha| {
                        decoded_gray =
                            decode_and_downscale_to_gray(&data, alpha.as_ref(), max_side);
                    },
                    target_dim,
                );
                if let Some((dw, dh, gray)) = decoded_gray {
                    let new_total = self.cumulative_raster_bytes.saturating_add(gray.len());
                    if new_total <= self.max_raster_bytes_per_doc {
                        let is_photo_like = compute_photo_like(&gray);
                        *self.cumulative_raster_bytes = new_total;
                        self.extracted_rasters.push(ExtractedRaster {
                            fig_id,
                            page_idx: self.page_idx,
                            bbox,
                            orig_width: w,
                            orig_height: h,
                            width: dw,
                            height: dh,
                            xobj_blake3: digest,
                            gray,
                            is_photo_like,
                            jpeg_meta,
                        });
                    }
                }
            }
        }
    }

    fn begin_marked_content(&mut self, _tag: &[u8], properties: Option<&Dict<'_>>) {
        let actual_text = properties
            .and_then(|d| d.get::<PdfString<'_>>(b"ActualText".as_slice()))
            .map(|s| decode_pdf_text_string(s.as_bytes()));

        if let Some(ref at) = actual_text
            && self.actual_text_emitted_depth.is_none()
            && self.pending_actual_text.is_none()
        {
            self.pending_actual_text = Some((self.actual_text_stack.len(), at.clone()));
        }
        self.actual_text_stack.push(actual_text);
    }

    fn end_marked_content(&mut self) {
        self.actual_text_stack.pop();
        let depth_now = self.actual_text_stack.len();
        if let Some((d, at)) = self.pending_actual_text.take() {
            if depth_now <= d {
                // Zero-glyph /ActualText smuggling guard: NEVER append into `text_buf` or an open
                // `active_span`. Flush active span and emit strictly as a quarantined forensic span.
                let cleaned: String = at.chars().filter(|&c| !is_zero_width_format(c)).collect();
                if !cleaned.trim().is_empty() && !self.char_dos_capped {
                    let add_chars = cleaned.chars().count();
                    if self.page_chars.saturating_add(add_chars) > self.max_chars_per_page {
                        self.record_char_dos_cap();
                    } else {
                        self.flush_active_span();
                        let z = self.next_z();
                        let byte_start = self.text_buf.len() as u32;
                        let raw_start = self.raw_stream_buf.len() as u32;
                        self.raw_stream_buf.extend_from_slice(at.as_bytes());
                        let raw_end = self.raw_stream_buf.len() as u32;
                        self.raw_stream_buf.push(b'\n');
                        self.page_chars = self.page_chars.saturating_add(add_chars);

                        let span_id = self.spans.len() as u32;
                        let bbox = [0.0, 0.0, 0.0, 0.0];
                        self.spans.push(SpanRec {
                            span_id,
                            block_id: 0,
                            page_idx: self.page_idx,
                            byte_start,
                            byte_end: byte_start,
                            raw_start,
                            raw_end,
                            ocr_start: 0,
                            ocr_end: 0,
                            font_id: 0,
                            rgba: pack_rgba([0, 0, 0, 0]),
                            prov_flags: 0,
                            bbox,
                            font_pt: 0.0,
                            render_mode: 3,
                            script_role: 0,
                            _reserved: [0, 0],
                        });
                        self.span_inputs.push(SpanAuditInput {
                            span_id,
                            page_idx: self.page_idx,
                            z_order: z,
                            bbox,
                            rgba: [0, 0, 0, 0],
                            font_pt: 0.0,
                            render_mode: 0,
                            has_soft_mask: false,
                            non_normal_blend: false,
                            is_separation_none: false,
                            is_ocg_off: false,
                            is_clipped_out: true,
                            is_pattern_paint: false,
                            is_glyphless_actual_text: true,
                            pua_count: 0,
                            u0002_count: 0,
                            char_count: add_chars as u32,
                            has_digit_tamper_cmap: false,
                            byte_start,
                            byte_end: byte_start,
                            raw_start,
                            raw_end,
                        });
                    }
                }
            } else {
                self.pending_actual_text = Some((d, at));
            }
        }
        if let Some(depth) = self.actual_text_emitted_depth
            && depth_now <= depth
        {
            self.actual_text_emitted_depth = None;
        }
    }
}

fn check_predecode_image_caps(
    doc_id: DocId,
    page_idx: u32,
    resources: &Resources<'_>,
    cfg: &PdfIngestConfig,
    page_errors: &mut Vec<PageErrorRecord>,
) -> bool {
    let mut logged = false;
    for key in resources.x_objects.keys() {
        let Some(xstream) = resources.x_objects.get::<Stream<'_>>(key) else {
            continue;
        };
        let is_image = xstream
            .dict()
            .get::<Name<'_>>(SUBTYPE)
            .is_some_and(|n| n.as_ref() == b"Image");
        if !is_image {
            continue;
        }
        let w = xstream
            .dict()
            .get::<u32>(W)
            .or_else(|| xstream.dict().get::<u32>(WIDTH))
            .unwrap_or(0);
        let h = xstream.dict().get::<u32>(HEIGHT).unwrap_or(0);
        let pixels = u64::from(w).saturating_mul(u64::from(h));
        if (w > cfg.max_image_dim || h > cfg.max_image_dim || pixels > cfg.max_image_pixels)
            && !logged
        {
            logged = true;
            page_errors.push(PageErrorRecord {
                doc_id,
                page_idx,
                stage: PAGE_ERR_STAGE_INGEST,
                failure_code: PAGE_ERR_IMAGE_DIM_CAP,
                detail: format!("pre-decode image XObject {w}x{h} exceeds cap").into_bytes(),
            });
        }
    }
    logged
}

fn build_blocks_from_spans(pages: &[PageRec], spans: &mut [SpanRec]) -> Vec<BlockRec> {
    let mut blocks = Vec::new();
    for page in pages {
        let start = page.span_start as usize;
        let end = page.span_end as usize;
        if start >= end || end > spans.len() {
            continue;
        }
        let mut cur_block_id: Option<u32> = None;
        let mut prev_bbox: Option<[f32; 4]> = None;
        let mut prev_font_pt: f32 = 10.0;

        for span in &mut spans[start..end] {
            let start_new = match prev_bbox {
                None => true,
                Some(pb) => {
                    let dy = (span.bbox[1] - pb[3]).max(pb[1] - span.bbox[3]);
                    let gap = prev_font_pt.max(span.font_pt).max(6.0) * 1.8;
                    dy > gap
                }
            };
            if start_new || cur_block_id.is_none() {
                let bid = blocks.len() as u32;
                blocks.push(BlockRec {
                    block_id: bid,
                    parent_block_id: u32::MAX,
                    page_idx: page.page_idx,
                    byte_start: span.byte_start,
                    byte_end: span.byte_end,
                    bbox: span.bbox,
                    block_kind: BLOCK_KIND_BODY,
                    source_enum: 0,
                    _reserved: [0, 0],
                });
                cur_block_id = Some(bid);
            } else if let Some(bid) = cur_block_id
                && let Some(blk) = blocks.get_mut(bid as usize)
            {
                blk.byte_end = blk.byte_end.max(span.byte_end);
                blk.bbox = union_bbox(blk.bbox, span.bbox);
            }
            if let Some(bid) = cur_block_id {
                span.block_id = bid;
            }
            prev_bbox = Some(span.bbox);
            prev_font_pt = span.font_pt;
        }
    }
    blocks
}

/// Ingests raw PDF bytes into a complete, `PhantomLint`-audited Tier-0 `BaseSlab`.
///
/// Enforces all hard DoS/bomb caps before and during extraction, emits dual forensic/reading
/// text buffers, extracts post-CTM vector primitives and raw image XObject BLAKE3 digests,
/// runs the companion `hayro-syntax` audit pass, and executes `PhantomLint`.
pub fn ingest_pdf_bytes(
    bytes: &[u8],
    cfg: &PdfIngestConfig,
) -> Result<PdfIngestOutput, PdfIngestError> {
    if bytes.len() > cfg.max_input_bytes {
        return Err(PdfIngestError::InputTooLarge {
            actual: bytes.len(),
            max: cfg.max_input_bytes,
        });
    }

    let (doc_id, content_blake3) = DocId::from_raw_bytes(bytes);

    // 1. Pre-parse O(1)-memory bomb guard (Flate/LZW/RunLength/ASCII85/ASCIIHex/multi-filter)
    let limit_u64 = cfg.max_decompressed_bytes as u64;
    let _ = prescan_compressed_bombs(bytes, limit_u64)?;

    // 2. Parse PDF syntax & cross-reference table via hayro-syntax
    let pdf = Pdf::new(Arc::new(bytes.to_vec())).map_err(|e| match e {
        hayro_interpret::hayro_syntax::LoadPdfError::Decryption(_) => PdfIngestError::EncryptedPdf,
        hayro_interpret::hayro_syntax::LoadPdfError::Invalid => {
            PdfIngestError::InvalidPdf("malformed PDF structure".to_owned())
        }
    })?;

    let num_pages = pdf.pages().len();
    if num_pages > cfg.max_pages {
        return Err(PdfIngestError::TooManyPages {
            actual: num_pages,
            max: cfg.max_pages,
        });
    }

    // 3. Post-parse stream decompression budget check across ALL stream categories
    let mut seen_streams = HashSet::new();
    let mut cumulative_decompressed = 0u64;
    for page in pdf.pages().iter() {
        check_page_streams_budget(
            page,
            &mut seen_streams,
            &mut cumulative_decompressed,
            limit_u64,
        )?;
    }

    // 4. Document-level metadata (checking Catalog /Metadata stream budget first) & OCG audit
    let ocg_audit = OcgCatalogAudit::from_pdf(&pdf);
    let (mut pdf_meta, mut meta_strings) = inspect_doc_metadata(
        &pdf,
        &ocg_audit,
        &mut seen_streams,
        &mut cumulative_decompressed,
        limit_u64,
    )?;

    let mut text_buf = Vec::with_capacity(8192);
    let mut raw_stream_buf = Vec::with_capacity(8192);
    let mut pages = Vec::with_capacity(num_pages);
    let mut spans = Vec::new();
    let mut span_inputs = Vec::new();
    let mut figures = Vec::new();
    let mut vector_prims = Vec::new();
    let mut page_errors = Vec::new();
    let mut page_audit_inputs = Vec::with_capacity(num_pages);
    let mut extracted_rasters = Vec::new();
    let mut cumulative_raster_bytes = 0usize;

    let cache = InterpreterCache::new();
    let settings = InterpreterSettings::default();
    let mut syntax_cache = SyntaxAuditCache::default();

    for (pi, page) in pdf.pages().iter().enumerate() {
        let page_idx = pi as u32;
        let (w_pt, h_pt) = page.render_dimensions();
        let w_f32 = sanitize_f32(w_pt).max(1.0);
        let h_f32 = sanitize_f32(h_pt).max(1.0);
        let page_rect = Rect::new(0.0, 0.0, f64::from(w_f32), f64::from(h_f32));
        let initial_transform = page.initial_transform(true).to_kurbo();
        let rotation_deg = match page.rotation() {
            Rotation::None => 0u16,
            Rotation::Horizontal => 90u16,
            Rotation::Flipped => 180u16,
            Rotation::FlippedHorizontal => 270u16,
        };

        let pre_img_err =
            check_predecode_image_caps(doc_id, page_idx, page.resources(), cfg, &mut page_errors);

        // 5a. Companion hayro-syntax pass for this page (bounded ops & Form DAG guard)
        let mut syntax_audit = PageSyntaxAudit::default();
        let mut active_forms = HashSet::new();
        walk_syntax_ops(
            page_idx,
            page.typed_operations(),
            page.resources(),
            None,
            initial_transform,
            &ocg_audit,
            &mut syntax_cache,
            &mut active_forms,
            &mut syntax_audit,
            cfg.max_chars_per_page,
            0,
        );

        pdf_meta.font_embed_mask |= syntax_audit.font_embed_mask;
        let marker_count = syntax_audit
            .marker_xobj_positions
            .len()
            .min(MAX_VECTOR_PRIMS_PER_PAGE);
        pdf_meta.marker_xobj_count = pdf_meta
            .marker_xobj_count
            .saturating_add(marker_count as u32);
        meta_strings
            .font_names
            .extend(syntax_audit.font_names.iter().cloned());

        for marker_coords in &syntax_audit.marker_xobj_positions[..marker_count] {
            vector_prims.push(VectorPrimitiveRec {
                page_idx,
                fig_id: u32::MAX,
                prim_kind: PRIM_MARKER_XOBJ,
                coord_decimals: syntax_audit.coord_decimals_max,
                _reserved: [0, 0],
                rgba_stroke: 0,
                rgba_fill: 0,
                coords: *marker_coords,
            });
        }

        let span_start = spans.len() as u32;

        // 5b. Guard hayro-interpret against exponential Form XObject DAG ("billion laughs") bombs
        let (char_dos_capped, next_z, mut page_audit_in) = if syntax_audit.dag_bomb_detected {
            page_errors.push(PageErrorRecord {
                doc_id,
                page_idx,
                stage: PAGE_ERR_STAGE_INGEST,
                failure_code: PAGE_ERR_STREAM_DECODE,
                detail: format!(
                    "page aborted: Form XObject DAG or syntax op budget exceeded (forms={}, ops={})",
                    syntax_audit.form_invocations, syntax_audit.syntax_ops_seen
                )
                .into_bytes(),
            });
            (
                false,
                0u32,
                PageAuditInput {
                    page_idx,
                    width_pt: w_f32,
                    height_pt: h_f32,
                    fills: Vec::new(),
                    rasters: Vec::new(),
                    digit_tamper_evidence: Vec::new(),
                },
            )
        } else {
            let mut device = PageExtractDevice::new(
                doc_id,
                page_idx,
                page_rect,
                cfg,
                &syntax_audit,
                pre_img_err,
                marker_count,
                &mut text_buf,
                &mut raw_stream_buf,
                &mut spans,
                &mut span_inputs,
                &mut figures,
                &mut vector_prims,
                &mut page_errors,
                &mut extracted_rasters,
                &mut cumulative_raster_bytes,
            );
            let mut ctx = Context::new(
                initial_transform,
                page_rect,
                &cache,
                pdf.xref(),
                settings.clone(),
            );
            interpret_page(page, &mut ctx, &mut device);
            let capped = device.char_dos_capped;
            let z = device.z_order_seq;
            let audit_in = device.finalize_page();
            (capped, z, audit_in)
        };
        page_audit_in.digit_tamper_evidence = syntax_audit.digit_tamper_evidence;

        // 5c. Append quarantined spans extracted from inactive /OC /OFF layers (already char-capped)
        for (idx, ocg_run) in syntax_audit.ocg_off_runs.into_iter().enumerate() {
            let byte_start = text_buf.len() as u32;
            let raw_start = raw_stream_buf.len() as u32;
            raw_stream_buf.extend_from_slice(ocg_run.text.as_bytes());
            let raw_end = raw_stream_buf.len() as u32;
            raw_stream_buf.push(b'\n');
            let byte_end = byte_start; // Never pollute canonical text_buf with OCG-OFF text

            let span_id = spans.len() as u32;
            spans.push(SpanRec {
                span_id,
                block_id: 0,
                page_idx,
                byte_start,
                byte_end,
                raw_start,
                raw_end,
                ocr_start: 0,
                ocr_end: 0,
                font_id: 0,
                rgba: pack_rgba([0, 0, 0, 0]),
                prov_flags: 0,
                bbox: ocg_run.bbox,
                font_pt: sanitize_f32(ocg_run.font_pt),
                render_mode: ocg_run.render_mode,
                script_role: 0,
                _reserved: [0, 0],
            });
            span_inputs.push(SpanAuditInput {
                span_id,
                page_idx,
                z_order: next_z.saturating_add(idx as u32),
                bbox: ocg_run.bbox,
                rgba: [0, 0, 0, 0],
                font_pt: sanitize_f32(ocg_run.font_pt),
                render_mode: ocg_run.render_mode,
                has_soft_mask: false,
                non_normal_blend: false,
                is_separation_none: false,
                is_ocg_off: true,
                is_clipped_out: false,
                is_pattern_paint: false,
                is_glyphless_actual_text: false,
                pua_count: 0,
                u0002_count: 0,
                char_count: ocg_run.text.chars().count() as u32,
                has_digit_tamper_cmap: false,
                byte_start,
                byte_end,
                raw_start,
                raw_end,
            });
        }

        let total_text_bytes = text_buf.len().saturating_add(raw_stream_buf.len());
        if total_text_bytes > cfg.max_total_text_bytes {
            return Err(PdfIngestError::TotalTextCapExceeded {
                actual: total_text_bytes,
                max: cfg.max_total_text_bytes,
            });
        }

        let span_end = spans.len() as u32;
        let mut page_flags = 0u32;
        if char_dos_capped {
            page_flags |= PAGE_FLAG_CHAR_DOS_CAPPED;
        }
        pages.push(PageRec {
            page_idx,
            span_start,
            span_end,
            interval_start: 0,
            interval_end: 0,
            page_flags,
            width_pt: w_f32,
            height_pt: h_f32,
            rotation_deg,
            _reserved: 0,
        });
        page_audit_inputs.push(page_audit_in);
    }

    // 6. Store producer and creator strings in raw_stream_buf tail for PdfMetaRec byte slices
    let prod_start = raw_stream_buf.len() as u32;
    raw_stream_buf.extend_from_slice(meta_strings.producer.as_bytes());
    let prod_end = raw_stream_buf.len() as u32;
    let creat_start = raw_stream_buf.len() as u32;
    raw_stream_buf.extend_from_slice(meta_strings.creator.as_bytes());
    let creat_end = raw_stream_buf.len() as u32;
    pdf_meta.producer_start = prod_start;
    pdf_meta.producer_end = prod_end;
    pdf_meta.creator_start = creat_start;
    pdf_meta.creator_end = creat_end;

    // 7. Run PhantomLint visibility, OCR-sandwich suppression, prompt-injection, and CMap audit
    let (phantom_summary, findings) = audit_document_visibility(
        doc_id,
        cfg.run_id,
        &mut pages,
        &mut spans,
        &page_audit_inputs,
        &span_inputs,
        &text_buf,
        &raw_stream_buf,
    );

    // 8. Group spans into reading-order blocks and encode BaseSlab (with 2D interval index)
    let blocks = build_blocks_from_spans(&pages, &mut spans);
    let extracted_rasters = filter_recurring_boilerplate_rasters(extracted_rasters, &pages);

    let slab_input = BaseSlabInput {
        doc_id: doc_id.0,
        content_blake3,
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
        figures,
        pdf_meta,
        vector_prims,
        methods_meta: MethodsMetaRec::default(),
    };

    let slab_bytes = encode_base_slab(&slab_input)?;

    Ok(PdfIngestOutput {
        doc_id,
        content_blake3,
        slab_input,
        slab_bytes,
        page_errors,
        phantom_summary,
        findings,
        meta_strings,
        extracted_rasters,
    })
}
