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
