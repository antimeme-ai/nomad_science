//! Exact 48-byte zero-padding `ReportedNumber` preserving trailing zeros and signed exponents.

use bytemuck::{Pod, Zeroable};

pub const NUM_FLAG_IS_PERCENT: u32 = 1 << 0;
pub const NUM_FLAG_HAS_LEADING_ZERO: u32 = 1 << 1;
pub const NUM_FLAG_SCI_NOTATION: u32 = 1 << 2;
pub const NUM_FLAG_UNRELIABLE_OCR: u32 = 1 << 3;
pub const NUM_FLAG_DUAL_CHANNEL_CONFLICT: u32 = 1 << 4;
pub const NUM_FLAG_HAS_SUPERSCRIPT: u32 = 1 << 5;
pub const NUM_FLAG_PRECISION_OVERFLOW: u32 = 1 << 6;

pub const UNKNOWN_PRECISION_EXP: i16 = i16::MIN;
pub const PROSE_CELL_ID: u32 = u32::MAX;

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Comparator {
    Exact = 0,
    Lt = 1,
    Le = 2,
    Gt = 3,
    Ge = 4,
    Approx = 5,
    Ns = 6,
}

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SourceChannel {
    TextBuf = 0,
    RawStreamBuf = 1,
    OcrAltBuf = 2,
}

impl SourceChannel {
    #[must_use]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::TextBuf),
            1 => Some(Self::RawStreamBuf),
            2 => Some(Self::OcrAltBuf),
            _ => None,
        }
    }
}

#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Pod, Zeroable)]
pub struct ReportedNumber {
    pub mantissa_lo: u64,
    pub mantissa_hi: i64,
    pub num_id: u32,
    pub span_id: u32,
    pub cell_id: u32,
    pub raw_byte_start: u32,
    pub raw_byte_end: u32,
    pub num_flags: u32,
    pub scale: i16,
    pub precision_exp: i16,
    pub sig_figs: u8,
    pub comparator: u8,
    pub source_channel: u8,
    pub _reserved: u8,
}

const _: () = assert!(core::mem::size_of::<ReportedNumber>() == 48);
const _: () = assert!(core::mem::align_of::<ReportedNumber>() == 8);

impl ReportedNumber {
    #[must_use]
    pub const fn mantissa_i128(&self) -> i128 {
        ((self.mantissa_hi as i128) << 64) | (self.mantissa_lo as u128 as i128)
    }

    #[must_use]
    pub const fn split_i128(v: i128) -> (u64, i64) {
        (v as u64, (v >> 64) as i64)
    }

    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub const fn new(
        num_id: u32,
        span_id: u32,
        cell_id: u32,
        raw_byte_start: u32,
        raw_byte_end: u32,
        mantissa: i128,
        scale: i16,
        precision_exp: i16,
        sig_figs: u8,
        comparator: Comparator,
        source_channel: SourceChannel,
        num_flags: u32,
    ) -> Self {
        let (mantissa_lo, mantissa_hi) = Self::split_i128(mantissa);
        Self {
            mantissa_lo,
            mantissa_hi,
            num_id,
            span_id,
            cell_id,
            raw_byte_start,
            raw_byte_end,
            num_flags,
            scale,
            precision_exp,
            sig_figs,
            comparator: comparator as u8,
            source_channel: source_channel as u8,
            _reserved: 0,
        }
    }
}
