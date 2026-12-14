//! Optional fallback PDF renderer trait (`FallbackRenderer`) for malformed streams and page crops.
//!
//! While `libpdfium.so` is absent, [`NullFallbackRenderer`] returns
//! [`FallbackError::FallbackUnavailable`] cleanly without invoking any FFI or subprocesses.

use thiserror::Error;

/// Error returned by a [`FallbackRenderer`] implementation.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum FallbackError {
    /// No fallback rendering backend (e.g. sandboxed PDFium worker) is installed or configured.
    #[error("fallback PDF renderer is unavailable")]
    FallbackUnavailable,
    /// Requested page index is outside the document's page range.
    #[error("invalid page index: {0}")]
    InvalidPageIndex(u32),
    /// Fallback backend failed while extracting text or rendering a crop.
    #[error("fallback render failed: {0}")]
    RenderFailed(String),
}

/// Single text span returned by a fallback extractor.
#[derive(Clone, Debug, PartialEq)]
pub struct FallbackSpan {
    pub text: String,
    pub bbox: [f32; 4],
}

/// Page-level text extraction result from a fallback renderer.
#[derive(Clone, Debug, PartialEq)]
pub struct FallbackPageResult {
    pub page_idx: u32,
    pub text: String,
    pub spans: Vec<FallbackSpan>,
}

/// Trait implemented by an optional isolated fallback PDF renderer (such as a sandboxed PDFium pool).
pub trait FallbackRenderer: Send + Sync + std::fmt::Debug {
    /// Extracts fallback text and bounding boxes for a single 0-based `page_idx`.
    fn extract_page_text(
        &self,
        pdf_bytes: &[u8],
        page_idx: u32,
    ) -> Result<FallbackPageResult, FallbackError>;

    /// Renders a cropped PNG image of `[x0, y0, x1, y1]` (page points) at `dpi`.
    fn render_page_crop(
        &self,
        pdf_bytes: &[u8],
        page_idx: u32,
        bbox: [f32; 4],
        dpi: u16,
    ) -> Result<Vec<u8>, FallbackError>;
}

/// Default no-op fallback renderer when no external PDFium worker is available.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NullFallbackRenderer;

impl FallbackRenderer for NullFallbackRenderer {
    fn extract_page_text(
        &self,
        _pdf_bytes: &[u8],
        _page_idx: u32,
    ) -> Result<FallbackPageResult, FallbackError> {
        Err(FallbackError::FallbackUnavailable)
    }

    fn render_page_crop(
        &self,
        _pdf_bytes: &[u8],
        _page_idx: u32,
        _bbox: [f32; 4],
        _dpi: u16,
    ) -> Result<Vec<u8>, FallbackError> {
        Err(FallbackError::FallbackUnavailable)
    }
}
