//! Pure-Rust document ingestion (pre-scaffolded for conflict-free parallel M1a/M1b/M1c builds).

pub mod fallback;
pub mod jats;
pub mod methods_meta;
pub mod nhst_ast;
pub mod num_tokenizer;
pub mod pdf_stream;
pub mod phantom_lint;
pub mod quoted_spans;
pub mod raster_extract;
pub mod ref_splitter;
pub mod table_binder;
