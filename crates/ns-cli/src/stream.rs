//! Streaming PMC `.tar.gz`/bundle co-processing (`nomad stream`) and cross-shard corpus
//! reducer (`nomad reduce`).
//!
//! Architectural invariants:
//! - Constant-memory micro-batching: reads `--manifest` / `--stdin` lazily in chunks of
//!   `--batch-size` (default `64`), processes each batch in parallel via `rayon`, flushes
//!   findings NDJSON, article metadata NDJSON, and binary `NSSG\x00\x01` signature frames,
//!   then immediately drops all batch allocations.
//! - Pure binary `.nssig` / `.nssig.zst` signature shards via `encode_reuse_shard_zstd` /
//!   `decode_reuse_shard_stream` (JSON appears strictly at external NDJSON boundaries).
//! - Complete error isolation: corrupt archives, malformed XML, broken PDFs, or bad tabular
//!   supplements are recorded in `--meta-out` / stderr counters and never abort the stream.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Instant;

use clap::Args;
use ns_audit::corpus_reuse::{
    CorpusReuseConfig, DocReuseEntry, ReuseShardRecord, TableColumnSignature, audit_corpus_reuse,
    build_table_column_signature, decode_reuse_shard_stream, encode_reuse_shard_zstd,
    extract_title_shingles,
};
use ns_audit::prng::matcher::{SeedBankConfig, SeedBankIndex};
use ns_audit::prng::xlsx::{CellValue, scan_xlsx_bytes};
use ns_audit::prng::{
    DETECTOR_XLSX_ARCHIVE_ERROR, audit_csv_bytes, audit_prng_table_columns,
    audit_xlsx_bytes_with_simulation_label,
};
use ns_audit::raster::{RasterAuditConfig, RasterInput, audit_raster_document};
use ns_audit::refs::online::{OnlineConfig, verify_references_online};
use ns_audit::refs::{DocDateMetadata, RefAuditConfig, audit_refs_document};
use ns_audit::stat::expander::{SoftwareAwareToleranceExpander, TableExpanderConfig};
use ns_audit::stat::nhst::{NhstConfig, NhstOutcome, evaluate_nhst_claim_rec};
use ns_audit::text::{TextAuditConfig, audit_text_document};
use ns_audit::vector::{VectorAuditConfig, audit_vector_document};
use ns_core::flags::FLAG_PUA_OR_CMAP_ERROR;
use ns_core::ids::{AnchorKind, DocId, FindingId, RunId, ScopeKind, ToolProfileId};
use ns_core::number::{PROSE_CELL_ID, ReportedNumber, SourceChannel};
use ns_core::registry::PackedDate;
use ns_core::slab::{BaseSlab, DocView, decode_base_slab, encode_base_slab};
use ns_core::verdict::{EpistemicClass, FindingRecord, UndecidableReason, VerdictKind};
use ns_ingest::jats::{JatsArticleMeta, JatsIngestConfig, ingest_jats_bytes};
use ns_ingest::methods_meta::DESIGN_FLAG_SIMULATION_OR_SYNTHETIC;
use ns_ingest::pdf_stream::{PdfIngestConfig, ingest_pdf_bytes};
use ns_ingest::table_binder::enrich_slab_input_with_ast_and_tables;
use rayon::prelude::*;
use serde::Serialize;

use crate::format::{
    FindingDisplay, detector_name, html_safe_json_line, render_finding_ndjson_line,
    sanitize_untrusted_text,
};
use crate::tar_bundle::{
    ArticleBundle, is_tar_archive_path, load_article_bundle_from_path,
    load_article_bundle_from_paths,
};
use crate::{
    CliError, DETECTOR_STAT_NHST, DETECTOR_STAT_TABLE_EXPANDER, InputKind, SharedScanContext,
    audit_carlisle_table, audit_port_corr_table, audit_sem_table, audit_terminal_digits_table,
    build_online_ref_queries, describe_corpus_finding, describe_finding_with_text,
    doc_display_label, extract_table_prng_columns, extract_table_reuse_columns,
    has_simulation_keywords, is_supported_extension, load_lexicon_bundle, load_ref_registries,
    resolve_nhst_claim_location, table_has_sem_roles, table_has_simulation_context,
    validate_explicit_registry_dir,
};

#[cfg(unix)]
use crate::file_identity_key;

const MAX_TABULAR_REUSE_COLS: usize = 256;
const MAX_TABULAR_REUSE_ROWS_PER_COL: usize = 64;
const SUPP_TABLE_ID_BASE: u32 = 10_000;

/// CLI arguments for `nomad stream`.
#[derive(Debug, Args)]
pub(crate) struct StreamArgs {
    /// Directory containing compiled offline `.bin` registries from `nomad sync`.
    #[arg(long)]
    pub registry_dir: Option<PathBuf>,
    /// Newline-delimited manifest file (each line: path, or tab-separated bundle paths/label).
    #[arg(long)]
    pub manifest: Option<PathBuf>,
    /// Read newline-delimited manifest lines lazily from stdin in streaming micro-batches.
    #[arg(long, default_value_t = false)]
    pub stdin: bool,
    /// Treat positional directories as individual article bundle directories (or parent of bundle dirs).
    #[arg(long, default_value_t = false)]
    pub bundle_dirs: bool,
    /// Optional NDJSON findings output path (auto-zstd if `.zst`; defaults to stdout).
    #[arg(long)]
    pub findings_out: Option<PathBuf>,
    /// Optional binary `.nssig` / `.nssig.zst` signature shard output path (one zstd frame per batch).
    #[arg(long)]
    pub signatures_out: Option<PathBuf>,
    /// Optional per-article NDJSON metadata output path (auto-zstd if `.zst`).
    #[arg(long)]
    pub meta_out: Option<PathBuf>,
    /// Micro-batch size processed in parallel via `rayon` before flushing and dropping memory.
    #[arg(long, default_value_t = 64)]
    pub batch_size: usize,
    /// Disable raster decoding and image forensics (700..=705) for fast text-only streaming.
    #[arg(long, default_value_t = false)]
    pub no_raster: bool,
    /// Emit ONLY public-eligible (`EpistemicClass 0-2` & `Inconsistent`) findings and strip local paths.
    #[arg(long, default_value_t = false)]
    pub public_only: bool,
    /// Explicitly opt into outbound online reference verification (strictly disabled by default).
    #[arg(long, default_value_t = false)]
    pub allow_network: bool,
    /// Positional files, `.tar.gz`/`.tgz`/`.tar` bundles, or directories.
    pub paths: Vec<PathBuf>,
}

/// CLI arguments for `nomad reduce`.
#[derive(Debug, Args)]
pub(crate) struct ReduceArgs {
    /// Optional NDJSON findings output path (auto-zstd if `.zst`; defaults to stdout).
    #[arg(long)]
    pub findings_out: Option<PathBuf>,
    /// Emit ONLY public-eligible (`EpistemicClass 0-2` & `Inconsistent`) findings and strip local paths.
    #[arg(long, default_value_t = false)]
    pub public_only: bool,
    /// One or more `.nssig` / `.nssig.zst` shard files or directories containing them.
    #[arg(required = true)]
    pub shards: Vec<PathBuf>,
}

// ============================================================================
// Auto-Zstd NDJSON Output Sink
// ============================================================================

enum OutputSink {
    Plain(BufWriter<File>),
    Zstd(zstd::stream::write::Encoder<'static, BufWriter<File>>),
    Stdout(BufWriter<io::Stdout>),
}

impl OutputSink {
    fn open_optional(path: Option<&Path>) -> Result<Self, CliError> {
        match path {
            Some(p) => Self::open_file(p),
            None => Ok(Self::Stdout(BufWriter::new(io::stdout()))),
        }
    }

    fn open_file(path: &Path) -> Result<Self, CliError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let file = File::create(path)?;
        let writer = BufWriter::new(file);
        let is_zst = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("zst"));
        if is_zst {
            let enc = zstd::stream::write::Encoder::new(writer, 3)?;
            Ok(Self::Zstd(enc))
        } else {
            Ok(Self::Plain(writer))
        }
    }

    fn write_line(&mut self, line: &str) -> Result<(), CliError> {
        match self {
            Self::Plain(w) => {
                w.write_all(line.as_bytes())?;
                w.write_all(b"\n")?;
            }
            Self::Zstd(enc) => {
                enc.write_all(line.as_bytes())?;
                enc.write_all(b"\n")?;
            }
            Self::Stdout(w) => {
                w.write_all(line.as_bytes())?;
                w.write_all(b"\n")?;
            }
        }
        Ok(())
    }

    fn flush_batch(&mut self) -> Result<(), CliError> {
        match self {
            Self::Plain(w) => w.flush()?,
            Self::Zstd(enc) => enc.flush()?,
            Self::Stdout(w) => w.flush()?,
        }
        Ok(())
    }

    fn finish(self) -> Result<(), CliError> {
        match self {
            Self::Plain(mut w) => w.flush()?,
            Self::Zstd(enc) => {
                let mut inner = enc.finish()?;
                inner.flush()?;
            }
            Self::Stdout(mut w) => w.flush()?,
        }
        Ok(())
    }
}

// ============================================================================
// Lazy Streaming Input Source (Positional Paths + --manifest + --stdin)
// ============================================================================

#[derive(Clone, Debug)]
enum StreamItem {
    SinglePath { label: String, path: PathBuf },
    GroupedPaths { label: String, paths: Vec<PathBuf> },
}

impl StreamItem {
    fn label(&self) -> &str {
        match self {
            Self::SinglePath { label, .. } | Self::GroupedPaths { label, .. } => label,
        }
    }
}

fn is_stream_file_candidate(path: &Path) -> bool {
    is_tar_archive_path(path) || is_supported_extension(path)
}

fn classify_dir_as_single_bundle(dir: &Path) -> Result<(bool, Vec<(PathBuf, bool)>), CliError> {
    let mut children: Vec<(PathBuf, bool)> = Vec::new();
    let mut tar_count = 0usize;
    let mut pdf_count = 0usize;
    let mut xml_count = 0usize;
    let mut tab_count = 0usize;
    let mut subdir_count = 0usize;

    for entry_res in fs::read_dir(dir)? {
        let entry = entry_res?;
        let ft = entry.file_type()?;
        if ft.is_symlink() {
            continue;
        }
        let p = entry.path();
        if ft.is_dir() {
            subdir_count += 1;
            children.push((p, true));
        } else if ft.is_file() {
            children.push((p.clone(), false));
            if is_tar_archive_path(&p) {
                tar_count += 1;
            } else {
                let ext = p
                    .extension()
                    .and_then(|e| e.to_str())
                    .map(str::to_ascii_lowercase);
                match ext.as_deref() {
                    Some("pdf") => pdf_count += 1,
                    Some("nxml" | "xml" | "jats" | "tei") => xml_count += 1,
                    Some("csv" | "tsv" | "xlsx") => tab_count += 1,
                    _ => {}
                }
            }
        }
    }
    children.sort_by(|a, b| a.0.cmp(&b.0));

    let is_single_bundle = tar_count == 0
        && subdir_count == 0
        && pdf_count <= 1
        && xml_count <= 1
        && (pdf_count + xml_count + tab_count) >= 1;

    Ok((is_single_bundle, children))
}

fn expand_positional_paths(paths: &[PathBuf], bundle_dirs: bool) -> Result<Vec<StreamItem>, CliError> {
    let mut items = Vec::new();
    #[cfg(unix)]
    let mut seen_dirs: HashSet<(u64, u64)> = HashSet::new();
    #[cfg(unix)]
    let mut seen_files: HashSet<(u64, u64)> = HashSet::new();

    for p in paths {
        let meta = fs::symlink_metadata(p).map_err(|_| {
            CliError::InvalidArg(format!("input path does not exist: {}", p.display()))
        })?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_file() {
            #[cfg(unix)]
            if !seen_files.insert(file_identity_key(&meta)) {
                continue;
            }
            items.push(StreamItem::SinglePath {
                label: doc_display_label(p),
                path: p.clone(),
            });
            continue;
        }
        if !meta.is_dir() {
            continue;
        }
        #[cfg(unix)]
        if !seen_dirs.insert(file_identity_key(&meta)) {
            continue;
        }

        let (is_single, children) = classify_dir_as_single_bundle(p)?;
        if bundle_dirs {
            let has_direct_article = children
                .iter()
                .any(|(cp, is_dir)| !*is_dir && is_supported_extension(cp));
            if is_single || has_direct_article {
                items.push(StreamItem::SinglePath {
                    label: doc_display_label(p),
                    path: p.clone(),
                });
            } else {
                for (cp, is_dir) in children {
                    if is_dir {
                        items.push(StreamItem::SinglePath {
                            label: doc_display_label(&cp),
                            path: cp,
                        });
                    }
                }
            }
            continue;
        }

        if is_single {
            items.push(StreamItem::SinglePath {
                label: doc_display_label(p),
                path: p.clone(),
            });
            continue;
        }

        // Recursive auto-detect walk using an explicit stack (LIFO with reversed push preserves sorted order)
        let mut stack: Vec<(PathBuf, bool)> = children.into_iter().rev().collect();
        while let Some((cur, is_dir)) = stack.pop() {
            let Ok(cmeta) = fs::symlink_metadata(&cur) else {
                continue;
            };
            if cmeta.file_type().is_symlink() {
                continue;
            }
            if is_dir && cmeta.is_dir() {
                #[cfg(unix)]
                if !seen_dirs.insert(file_identity_key(&cmeta)) {
                    continue;
                }
                let (sub_single, sub_children) = classify_dir_as_single_bundle(&cur)?;
                if sub_single {
                    items.push(StreamItem::SinglePath {
                        label: doc_display_label(&cur),
                        path: cur,
                    });
                } else {
                    for child in sub_children.into_iter().rev() {
                        stack.push(child);
                    }
                }
            } else if !is_dir && cmeta.is_file() && is_stream_file_candidate(&cur) {
                #[cfg(unix)]
                if !seen_files.insert(file_identity_key(&cmeta)) {
                    continue;
                }
                items.push(StreamItem::SinglePath {
                    label: doc_display_label(&cur),
                    path: cur,
                });
            }
        }
    }

    Ok(items)
}

fn parse_manifest_line(raw_line: &str) -> Option<StreamItem> {
    let trimmed = raw_line.trim_end_matches(['\r', '\n']);
    if trimmed.trim().is_empty() {
        return None;
    }
    let fields: Vec<&str> = trimmed
        .split('\t')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if fields.is_empty() {
        return None;
    }
    if fields.len() == 1 {
        let path = PathBuf::from(fields[0]);
        return Some(StreamItem::SinglePath {
            label: doc_display_label(&path),
            path,
        });
    }

    // Distinguish `bundle_label\tpath1\tpath2...` vs `path1\tpath2...`:
    // If field 0 does not exist on disk and lacks a path separator / supported file suffix,
    // treat field 0 as an explicit bundle label!
    let first_path = Path::new(fields[0]);
    let first_is_existing_path = fs::symlink_metadata(first_path).is_ok();
    let first_looks_like_path = first_is_existing_path
        || fields[0].contains('/')
        || fields[0].contains('\\')
        || is_stream_file_candidate(first_path);

    if !first_looks_like_path {
        let label = fields[0].to_owned();
        let paths: Vec<PathBuf> = fields[1..].iter().map(PathBuf::from).collect();
        Some(StreamItem::GroupedPaths { label, paths })
    } else {
        let paths: Vec<PathBuf> = fields.iter().map(PathBuf::from).collect();
        let label = doc_display_label(&paths[0]);
        Some(StreamItem::GroupedPaths { label, paths })
    }
}

struct LazyStreamSource {
    positional: std::vec::IntoIter<StreamItem>,
    manifest_reader: Option<BufReader<File>>,
    stdin_reader: Option<BufReader<io::Stdin>>,
    line_buf: String,
}

impl LazyStreamSource {
    fn new(args: &StreamArgs) -> Result<Self, CliError> {
        let positional = expand_positional_paths(&args.paths, args.bundle_dirs)?.into_iter();
        let manifest_reader = match &args.manifest {
            Some(path) => {
                let f = File::open(path).map_err(|e| {
                    CliError::InvalidArg(format!(
                        "cannot open --manifest {}: {e}",
                        path.display()
                    ))
                })?;
                Some(BufReader::new(f))
            }
            None => None,
        };
        let stdin_reader = args.stdin.then(|| BufReader::new(io::stdin()));
        Ok(Self {
            positional,
            manifest_reader,
            stdin_reader,
            line_buf: String::with_capacity(256),
        })
    }

    fn next_item(&mut self) -> Result<Option<StreamItem>, CliError> {
        if let Some(item) = self.positional.next() {
            return Ok(Some(item));
        }
        if let Some(reader) = self.manifest_reader.as_mut() {
            loop {
                self.line_buf.clear();
                let n = reader.read_line(&mut self.line_buf)?;
                if n == 0 {
                    self.manifest_reader = None;
                    break;
                }
                if let Some(item) = parse_manifest_line(&self.line_buf) {
                    return Ok(Some(item));
                }
            }
        }
        if let Some(reader) = self.stdin_reader.as_mut() {
            loop {
                self.line_buf.clear();
                let n = reader.read_line(&mut self.line_buf)?;
                if n == 0 {
                    self.stdin_reader = None;
                    break;
                }
                if let Some(item) = parse_manifest_line(&self.line_buf) {
                    return Ok(Some(item));
                }
            }
        }
        Ok(None)
    }

    fn next_batch(&mut self, batch_size: usize) -> Result<Vec<StreamItem>, CliError> {
        let mut batch = Vec::with_capacity(batch_size);
        while batch.len() < batch_size {
            match self.next_item()? {
                Some(item) => batch.push(item),
                None => break,
            }
        }
        Ok(batch)
    }
}

// ============================================================================
// Tabular Supplement Column Signature Extraction (>= 8 finite rows)
// ============================================================================

fn empty_seed_bank() -> &'static SeedBankIndex {
    static EMPTY: OnceLock<SeedBankIndex> = OnceLock::new();
    EMPTY.get_or_init(|| {
        SeedBankIndex::build(SeedBankConfig {
            stream_len: 16,
            seeds: Vec::new(),
            engines: Vec::new(),
        })
    })
}

fn decimal_places_from_str(token: &str) -> u8 {
    let base = token
        .split(['e', 'E'])
        .next()
        .unwrap_or(token);
    let Some(dot) = base.find('.') else {
        return 0;
    };
    let frac = &base[(dot + 1)..];
    let cnt = frac.bytes().take_while(u8::is_ascii_digit).count();
    u8::try_from(cnt).unwrap_or(u8::MAX)
}

fn extract_csv_reuse_columns(
    doc_id: DocId,
    table_id: u32,
    bytes: &[u8],
    delim: u8,
) -> Vec<TableColumnSignature> {
    let text = String::from_utf8_lossy(bytes);
    let mut cols_vals: Vec<Vec<f64>> = Vec::new();
    let mut cols_decs: Vec<Vec<u8>> = Vec::new();

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut any_room = false;
        for (idx, field) in trimmed.split(delim as char).take(MAX_TABULAR_REUSE_COLS).enumerate() {
            if idx >= cols_vals.len() {
                cols_vals.resize_with(idx + 1, Vec::new);
                cols_decs.resize_with(idx + 1, Vec::new);
            }
            if cols_vals[idx].len() >= MAX_TABULAR_REUSE_ROWS_PER_COL {
                continue;
            }
            any_room = true;
            let cleaned = field.trim().trim_matches(['"', '\'']);
            if let Ok(v) = cleaned.parse::<f64>()
                && v.is_finite()
            {
                cols_vals[idx].push(v);
                cols_decs[idx].push(decimal_places_from_str(cleaned));
            }
        }
        if !any_room && !cols_vals.is_empty() {
            break;
        }
    }

    let mut out = Vec::new();
    for (col_idx, (vals, decs)) in cols_vals.into_iter().zip(cols_decs).enumerate() {
        let Ok(col_u16) = u16::try_from(col_idx) else {
            continue;
        };
        if let Some(sig) = build_table_column_signature(doc_id, table_id, 0, col_u16, &vals, &decs)
        {
            out.push(sig);
        }
    }
    out
}

fn extract_xlsx_reuse_columns(
    doc_id: DocId,
    table_id_base: u32,
    bytes: &[u8],
) -> Vec<TableColumnSignature> {
    let Ok(report) = scan_xlsx_bytes(bytes, empty_seed_bank()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for sheet in &report.sheets {
        let mut per_col: BTreeMap<u16, (Vec<f64>, Vec<u8>)> = BTreeMap::new();
        for (&(_row, col), cell) in &sheet.cells {
            if per_col.len() >= MAX_TABULAR_REUSE_COLS && !per_col.contains_key(&col) {
                continue;
            }
            if let CellValue::Number {
                value,
                stored_decimals,
                ..
            } = cell.value
                && value.is_finite()
            {
                let entry = per_col.entry(col).or_insert_with(|| (Vec::new(), Vec::new()));
                if entry.0.len() < MAX_TABULAR_REUSE_ROWS_PER_COL {
                    entry.0.push(value);
                    entry.1.push(stored_decimals);
                }
            }
        }
        let table_id = table_id_base.saturating_add(sheet.sheet_idx);
        for (col_idx, (vals, decs)) in per_col {
            if let Some(sig) = build_table_column_signature(
                doc_id,
                table_id,
                sheet.sheet_idx,
                col_idx,
                &vals,
                &decs,
            ) {
                out.push(sig);
            }
        }
    }
    out
}

// ============================================================================
// Core Slab Detector Pass (Text + Refs + NHST + Tables + PRNG + Table Reuse)
// ============================================================================

struct CoreSlabAuditResult {
    findings: Vec<FindingRecord>,
    table_reuse_cols: Vec<TableColumnSignature>,
    is_simulation_doc: bool,
}

fn audit_document_slab_core(
    doc_id: DocId,
    slab: &BaseSlab,
    doc_dates: &DocDateMetadata,
    vector_tool: Option<ToolProfileId>,
    ctx: &SharedScanContext<'_>,
) -> Result<CoreSlabAuditResult, CliError> {
    let view = DocView::try_new(slab, None, None)?;
    let mut findings: Vec<FindingRecord> = Vec::new();

    // 1. M2a lexical forensics (`text`)
    let text_report = audit_text_document(&view, ctx.lexicon_bundle, ctx.text_cfg);
    findings.extend(text_report.findings);

    // 2. M3 offline reference & hijacked-venue forensics (`refs`) with exact submission/pub dates
    let ref_report = audit_refs_document(&view, doc_dates, ctx.ref_registries, ctx.ref_cfg);
    findings.extend(ref_report.findings);

    // 3. Opt-in online reference verification — STRICTLY ONLY when `--allow-network` is true!
    if ctx.allow_network {
        let queries = build_online_ref_queries(slab);
        if !queries.is_empty() {
            let online_cfg = OnlineConfig::from_env(true);
            let online_report =
                verify_references_online(doc_id, ctx.run_id, &queries, &online_cfg);
            findings.extend(online_report.findings);
        }
    }

    // 4. M4a exact interval NHST recalculator (`stat::nhst`)
    let spans = slab.spans();
    let numbers = slab.numbers();
    for rec in slab.nhst_claims() {
        let (page_idx, bbox, byte_start, byte_end, cmap_corrupt) =
            resolve_nhst_claim_location(rec, spans, numbers);
        if cmap_corrupt {
            let fid = FindingId::derive(
                ScopeKind::Document,
                doc_id.0,
                DETECTOR_STAT_NHST,
                AnchorKind::NhstClaim,
                u64::from(rec.claim_id),
                0,
            );
            if let Ok(fr) = FindingRecord::new(
                fid,
                ctx.run_id,
                ScopeKind::Document,
                doc_id.0,
                DETECTOR_STAT_NHST,
                EpistemicClass::AdvisoryReview,
                VerdictKind::Undecidable,
                UndecidableReason::StreamTruncatedOrCorrupt,
                0,
                0,
                page_idx,
                bbox,
                SourceChannel::TextBuf,
                byte_start,
                byte_end,
                Vec::new(),
            ) {
                findings.push(fr);
            }
            continue;
        }
        let eval = evaluate_nhst_claim_rec(rec, numbers, ctx.nhst_cfg);
        let emit_nhst =
            eval.verdict != VerdictKind::Consistent || eval.outcome == NhstOutcome::SpssZeroPAdvisory;
        if emit_nhst
            && let Ok(fr) = eval.to_finding_record(
                doc_id,
                ctx.run_id,
                DETECTOR_STAT_NHST,
                rec.claim_id,
                page_idx,
                bbox,
                SourceChannel::TextBuf,
                byte_start,
                byte_end,
            )
        {
            findings.push(fr);
        }
    }

    // 5. M4b (`expander` + SEM `CR`/`AVE`), M4c (`Carlisle`, `TerminalDigit`, `PORT`), M5 (`PRNG`)
    let mut cell_numbers: HashMap<u32, Vec<ReportedNumber>> = HashMap::new();
    for &num in numbers {
        if num.cell_id != PROSE_CELL_ID {
            cell_numbers.entry(num.cell_id).or_default().push(num);
        }
    }

    let doc_text_lc = String::from_utf8_lossy(slab.text_buf()).to_ascii_lowercase();
    let methods_meta = slab.methods_meta().copied().unwrap_or_default();
    let is_simulation_doc = (methods_meta.design_flags & DESIGN_FLAG_SIMULATION_OR_SYNTHETIC) != 0;
    let cells = slab.cells();
    let mut table_reuse_cols: Vec<TableColumnSignature> = Vec::new();

    for table in slab.tables() {
        let c0 = table.cell_start as usize;
        let c1 = (table.cell_end as usize).min(cells.len());
        let table_cells = if c0 < c1 { &cells[c0..c1] } else { &[] };
        let table_cmap_corrupt = table_cells
            .iter()
            .any(|c| (c.prov_flags & FLAG_PUA_OR_CMAP_ERROR) != 0);
        if table_cmap_corrupt {
            let fid = FindingId::derive(
                ScopeKind::Document,
                doc_id.0,
                DETECTOR_STAT_TABLE_EXPANDER,
                AnchorKind::Table,
                u64::from(table.table_id),
                0,
            );
            if let Ok(fr) = FindingRecord::new(
                fid,
                ctx.run_id,
                ScopeKind::Document,
                doc_id.0,
                DETECTOR_STAT_TABLE_EXPANDER,
                EpistemicClass::AdvisoryReview,
                VerdictKind::Undecidable,
                UndecidableReason::StreamTruncatedOrCorrupt,
                0,
                0,
                table.page_idx,
                table.bbox,
                SourceChannel::TextBuf,
                0,
                0,
                Vec::new(),
            ) {
                findings.push(fr);
            }
            continue;
        }

        if table_has_sem_roles(table_cells) {
            findings.extend(audit_sem_table(
                doc_id,
                ctx.run_id,
                table,
                slab,
                &cell_numbers,
            ));
        } else {
            let eval = ctx.expander.evaluate_table_rec(
                table,
                slab.bindings(),
                numbers,
                &methods_meta,
                vector_tool,
            );
            if eval.verdict != VerdictKind::Consistent
                && let Ok(fr) = eval.to_finding_record(
                    doc_id,
                    ctx.run_id,
                    DETECTOR_STAT_TABLE_EXPANDER,
                    table,
                )
            {
                findings.push(fr);
            }

            if let Some(fr) = audit_carlisle_table(
                doc_id,
                ctx.run_id,
                table,
                slab,
                &methods_meta,
                &doc_text_lc,
            ) {
                findings.push(fr);
            }

            if let Some(fr) = audit_port_corr_table(
                doc_id,
                ctx.run_id,
                table,
                slab,
                &cell_numbers,
                &doc_text_lc,
            ) {
                findings.push(fr);
            }
        }

        findings.extend(audit_terminal_digits_table(
            doc_id,
            ctx.run_id,
            table,
            slab,
            &cell_numbers,
        ));

        let is_sim = table_has_simulation_context(slab, table, &methods_meta);
        let prng_cols = extract_table_prng_columns(table, slab, &cell_numbers, is_sim);
        if !prng_cols.is_empty() {
            findings.extend(audit_prng_table_columns(
                doc_id,
                ctx.run_id,
                &prng_cols,
                ctx.seed_bank,
            ));
        }

        if !ctx.no_corpus_reuse {
            table_reuse_cols.extend(extract_table_reuse_columns(
                doc_id,
                table,
                slab,
                &cell_numbers,
            ));
        }
    }

    Ok(CoreSlabAuditResult {
        findings,
        table_reuse_cols,
        is_simulation_doc,
    })
}

// ============================================================================
// Per-Bundle Co-Processing Pipeline (`process_article_bundle`)
// ============================================================================

#[derive(Debug, Serialize)]
struct MetaAuthorJson {
    surname: String,
    given_names: String,
    orcid: String,
}

#[derive(Debug, Serialize)]
struct MetaGrantJson {
    funder: String,
    award_id: String,
}

#[derive(Debug, Serialize)]
struct ArticleMetaJson {
    doc_id: Option<String>,
    bundle_label: String,
    pmcid: Option<String>,
    pmid: Option<String>,
    doi: Option<String>,
    title: Option<String>,
    submission_date: Option<u32>,
    pub_date: Option<u32>,
    authors: Vec<MetaAuthorJson>,
    grants: Vec<MetaGrantJson>,
    has_jats: bool,
    has_pdf: bool,
    tabular_count: usize,
    pages_scanned: u64,
    rasters_analyzed: u64,
    findings_count: usize,
    error: Option<String>,
}

struct BundleOutcome {
    succeeded: bool,
    pages_scanned: u64,
    rasters_analyzed: u64,
    display_findings: Vec<FindingDisplay>,
    reuse_record: Option<ReuseShardRecord>,
    meta: ArticleMetaJson,
}

struct MetaBuildInput<'a> {
    doc_id: Option<DocId>,
    bundle_label: &'a str,
    jats_meta: Option<&'a JatsArticleMeta>,
    has_jats: bool,
    has_pdf: bool,
    tabular_count: usize,
    pages_scanned: u64,
    rasters_analyzed: u64,
    findings_count: usize,
    error: Option<String>,
    public_only: bool,
}

fn build_meta_json(inp: MetaBuildInput<'_>) -> ArticleMetaJson {
    let clean_label = if inp.public_only {
        inp.doc_id.map_or_else(String::new, DocId::to_hex)
    } else {
        sanitize_untrusted_text(inp.bundle_label, true)
    };
    let (pmcid, pmid, doi, title, submission_date, pub_date, authors, grants) = match inp.jats_meta {
        Some(m) => (
            m.pmcid.as_deref().map(|s| sanitize_untrusted_text(s, true)),
            m.pmid.as_deref().map(|s| sanitize_untrusted_text(s, true)),
            m.doi.as_deref().map(|s| sanitize_untrusted_text(s, true)),
            m.title.as_deref().map(|s| sanitize_untrusted_text(s, true)),
            m.submission_date_yyyymmdd,
            m.pub_date_yyyymmdd,
            m.authors
                .iter()
                .map(|a| MetaAuthorJson {
                    surname: sanitize_untrusted_text(&a.surname, true),
                    given_names: sanitize_untrusted_text(&a.given_names, true),
                    orcid: sanitize_untrusted_text(&a.orcid, true),
                })
                .collect(),
            m.grants
                .iter()
                .map(|g| MetaGrantJson {
                    funder: sanitize_untrusted_text(&g.funder, true),
                    award_id: sanitize_untrusted_text(&g.award_id, true),
                })
                .collect(),
        ),
        None => (None, None, None, None, None, None, Vec::new(), Vec::new()),
    };

    ArticleMetaJson {
        doc_id: inp.doc_id.map(DocId::to_hex),
        bundle_label: clean_label,
        pmcid,
        pmid,
        doi,
        title,
        submission_date,
        pub_date,
        authors,
        grants,
        has_jats: inp.has_jats,
        has_pdf: inp.has_pdf,
        tabular_count: inp.tabular_count,
        pages_scanned: inp.pages_scanned,
        rasters_analyzed: inp.rasters_analyzed,
        findings_count: inp.findings_count,
        error: inp.error.map(|e| sanitize_untrusted_text(&e, true)),
    }
}

fn packed_date_from_yyyymmdd(yyyymmdd: u32) -> Option<PackedDate> {
    let year_u32 = yyyymmdd / 10_000;
    let month_u32 = (yyyymmdd / 100) % 100;
    let day_u32 = yyyymmdd % 100;
    let year = u16::try_from(year_u32).ok()?;
    let month = u8::try_from(month_u32).ok()?;
    let day = u8::try_from(day_u32).ok()?;
    if year == 0 || month > 12 || day > 31 {
        return None;
    }
    Some(PackedDate { year, month, day })
}

fn process_article_bundle(
    bundle: ArticleBundle,
    ctx: &SharedScanContext<'_>,
    public_only: bool,
) -> BundleOutcome {
    let label = bundle.bundle_label.clone();
    let tabular_count = bundle.tabular.len();
    let mut member_errors: Vec<String> = Vec::new();
    let mut all_displays: Vec<FindingDisplay> = Vec::new();

    let mut canonical_doc_id: Option<DocId> = None;
    let mut bundle_blake3: [u8; 32] = [0u8; 32];
    let mut jats_meta: Option<JatsArticleMeta> = None;
    let mut jats_slab_opt: Option<BaseSlab> = None;
    let mut jats_refs_count: usize = 0;
    let mut has_jats = false;
    let mut has_pdf = false;
    let mut pages_scanned = 0u64;
    let mut rasters_analyzed = 0u64;
    let mut article_is_sim = false;

    let mut title_shingles: Vec<u64> = Vec::new();
    let mut curve_signatures = Vec::new();
    let mut scatter_signatures = Vec::new();
    let mut panel_signatures = Vec::new();
    let mut keypoint_banks = Vec::new();
    let mut table_columns: Vec<TableColumnSignature> = Vec::new();

    // Step A1: Parse JATS XML (allowing standard NLM DOCTYPE while still forbidding XXE/entities)
    if let Some(jats_member) = &bundle.jats_xml {
        let jats_cfg = JatsIngestConfig {
            reject_all_doctype: false,
            ..JatsIngestConfig::default()
        };
        match ingest_jats_bytes(&jats_member.bytes, &jats_cfg) {
            Ok(jats_out) => {
                canonical_doc_id = Some(jats_out.doc_id);
                bundle_blake3 = jats_out.content_blake3;
                jats_refs_count = jats_out.slab.refs().len();
                jats_meta = Some(jats_out.article_meta);
                jats_slab_opt = Some(jats_out.slab);
                has_jats = true;
            }
            Err(err) => {
                member_errors.push(format!("jats({}): {err}", jats_member.name));
            }
        }
    }

    let jats_has_supp_flag = jats_slab_opt
        .as_ref()
        .and_then(|s| s.methods_meta())
        .is_some_and(|m| m.has_supp_files != 0);
    let doc_dates = DocDateMetadata {
        submission_date: jats_meta
            .as_ref()
            .and_then(|m| m.submission_date_yyyymmdd)
            .and_then(packed_date_from_yyyymmdd),
        pub_date: jats_meta
            .as_ref()
            .and_then(|m| m.pub_date_yyyymmdd)
            .and_then(packed_date_from_yyyymmdd),
        has_supplementary_files: jats_has_supp_flag || !bundle.tabular.is_empty(),
    };

    // Step B: Parse PDF (always run PhantomLint + vector + raster; run full text/stats/tables if no JATS)
    let mut vector_tool: Option<ToolProfileId> = None;
    if let Some(pdf_member) = &bundle.pdf {
        let pdf_cfg = PdfIngestConfig {
            run_id: ctx.run_id,
            extract_rasters: !ctx.no_raster,
            ..PdfIngestConfig::default()
        };
        match ingest_pdf_bytes(&pdf_member.bytes, &pdf_cfg) {
            Ok(mut pdf_out) => {
                has_pdf = true;
                let eff_doc_id = if let Some(cid) = canonical_doc_id {
                    pdf_out.slab_input.doc_id = cid.0;
                    cid
                } else {
                    let cid = DocId(pdf_out.slab_input.doc_id);
                    canonical_doc_id = Some(cid);
                    bundle_blake3 = pdf_out.slab_input.content_blake3;
                    cid
                };

                // Enrich PDF slab with AST/tables/refs when JATS is absent or JATS had 0 refs.
                if !has_jats || jats_refs_count == 0 {
                    enrich_slab_input_with_ast_and_tables(&mut pdf_out.slab_input);
                }

                match encode_base_slab(&pdf_out.slab_input)
                    .and_then(|bytes| decode_base_slab(&bytes))
                {
                    Ok(pdf_slab) => {
                        pages_scanned = pdf_slab.pages().len() as u64;
                        let mut pdf_findings: Vec<FindingRecord> = Vec::new();

                        // Re-anchor PhantomLint findings to canonical bundle DocId when JATS is primary
                        for mut f in pdf_out.findings {
                            if f.scope_id != eff_doc_id.0 {
                                f.scope_id = eff_doc_id.0;
                                f.finding_id = FindingId::derive(
                                    f.scope_kind,
                                    eff_doc_id.0,
                                    f.detector_id,
                                    AnchorKind::Span,
                                    u64::from(f.byte_start),
                                    (u64::from(f.page_idx) << 32) | u64::from(f.byte_end),
                                );
                            }
                            pdf_findings.push(f);
                        }

                        if let Ok(pdf_view) = DocView::try_new(&pdf_slab, None, None) {
                            // Vector forensics (600..=606)
                            let vec_cfg = VectorAuditConfig {
                                run_id: ctx.run_id,
                                ..VectorAuditConfig::default()
                            };
                            let vec_report = audit_vector_document(&pdf_view, &vec_cfg);
                            pdf_findings.extend(vec_report.findings);
                            if !ctx.no_corpus_reuse {
                                curve_signatures = vec_report.curve_signatures;
                                scatter_signatures = vec_report.scatter_signatures;
                            }
                            vector_tool = (vec_report.inferred_tool != ToolProfileId::Unknown)
                                .then_some(vec_report.inferred_tool);

                            // Raster forensics (700..=704)
                            if !ctx.no_raster && !pdf_out.extracted_rasters.is_empty() {
                                let raster_inputs: Vec<RasterInput<'_>> = pdf_out
                                    .extracted_rasters
                                    .iter()
                                    .map(|r| RasterInput {
                                        fig_id: r.fig_id,
                                        page_idx: r.page_idx,
                                        bbox: r.bbox,
                                        orig_width: r.orig_width,
                                        orig_height: r.orig_height,
                                        width: r.width,
                                        height: r.height,
                                        xobj_blake3: r.xobj_blake3,
                                        gray: &r.gray,
                                        is_photo_like: r.is_photo_like,
                                        is_jpeg: r.jpeg_meta.is_jpeg,
                                        has_photoshop_8bim: r.jpeg_meta.has_photoshop_8bim,
                                        has_adobe_app14: r.jpeg_meta.has_adobe_app14,
                                        has_gimp_or_editor_comment: r
                                            .jpeg_meta
                                            .has_gimp_or_editor_comment,
                                        dqt_count: r.jpeg_meta.dqt_count,
                                        dqt_hash: r.jpeg_meta.dqt_hash,
                                        est_quality_luma: r.jpeg_meta.est_quality_luma,
                                    })
                                    .collect();
                                let raster_cfg = RasterAuditConfig {
                                    run_id: ctx.run_id,
                                    ..RasterAuditConfig::default()
                                };
                                let raster_report =
                                    audit_raster_document(eff_doc_id, &raster_inputs, &raster_cfg);
                                rasters_analyzed = u64::from(raster_report.images_analyzed);
                                pdf_findings.extend(raster_report.findings);
                                if !ctx.no_corpus_reuse {
                                    panel_signatures = raster_report.panel_signatures;
                                    keypoint_banks = raster_report.keypoint_banks;
                                }
                            }

                            if !has_jats {
                                // PDF-only bundle: run complete text + refs + NHST + tables + PRNG on PDF
                                let pdf_dates = DocDateMetadata {
                                    submission_date: doc_dates.submission_date,
                                    pub_date: doc_dates.pub_date,
                                    has_supplementary_files: doc_dates.has_supplementary_files
                                        || pdf_slab
                                            .methods_meta()
                                            .is_some_and(|m| m.has_supp_files != 0),
                                };
                                match audit_document_slab_core(
                                    eff_doc_id,
                                    &pdf_slab,
                                    &pdf_dates,
                                    vector_tool,
                                    ctx,
                                ) {
                                    Ok(core_res) => {
                                        article_is_sim |= core_res.is_simulation_doc;
                                        pdf_findings.extend(core_res.findings);
                                        table_columns.extend(core_res.table_reuse_cols);
                                    }
                                    Err(err) => {
                                        member_errors
                                            .push(format!("pdf_audit({}): {err}", pdf_member.name));
                                    }
                                }
                                if !ctx.no_corpus_reuse {
                                    let prefix_len = pdf_slab.text_buf().len().min(4096);
                                    let prefix =
                                        String::from_utf8_lossy(&pdf_slab.text_buf()[..prefix_len]);
                                    title_shingles = extract_title_shingles(&prefix);
                                }
                            } else {
                                // Both JATS and PDF present: run PDF refs ONLY when JATS had 0 refs
                                if jats_refs_count == 0 && !pdf_slab.refs().is_empty() {
                                    let ref_report = audit_refs_document(
                                        &pdf_view,
                                        &doc_dates,
                                        ctx.ref_registries,
                                        ctx.ref_cfg,
                                    );
                                    pdf_findings.extend(ref_report.findings);
                                    if ctx.allow_network {
                                        let queries = build_online_ref_queries(&pdf_slab);
                                        if !queries.is_empty() {
                                            let online_cfg = OnlineConfig::from_env(true);
                                            let online_report = verify_references_online(
                                                eff_doc_id,
                                                ctx.run_id,
                                                &queries,
                                                &online_cfg,
                                            );
                                            pdf_findings.extend(online_report.findings);
                                        }
                                    }
                                }
                                if !ctx.no_corpus_reuse && title_shingles.is_empty() {
                                    let prefix_len = pdf_slab.text_buf().len().min(4096);
                                    let prefix =
                                        String::from_utf8_lossy(&pdf_slab.text_buf()[..prefix_len]);
                                    title_shingles = extract_title_shingles(&prefix);
                                }
                            }
                        }

                        for finding in pdf_findings {
                            let summary = describe_finding_with_text(&finding, pdf_slab.text_buf());
                            all_displays.push(FindingDisplay {
                                detector_name: detector_name(finding.detector_id).to_owned(),
                                doc_label: label.clone(),
                                summary,
                                finding,
                            });
                        }
                    }
                    Err(err) => {
                        member_errors.push(format!("pdf_slab({}): {err}", pdf_member.name));
                    }
                }
            }
            Err(err) => {
                member_errors.push(format!("pdf({}): {err}", pdf_member.name));
            }
        }
    }

    // Step A2: Run full text/refs/NHST/tables/PRNG on JATS slab (benefiting from PDF vector_tool!)
    if let (Some(jats_slab), Some(doc_id)) = (jats_slab_opt.as_ref(), canonical_doc_id) {
        if pages_scanned == 0 {
            pages_scanned = jats_slab.pages().len() as u64;
        }
        match audit_document_slab_core(doc_id, jats_slab, &doc_dates, vector_tool, ctx) {
            Ok(core_res) => {
                article_is_sim |= core_res.is_simulation_doc;
                table_columns.extend(core_res.table_reuse_cols);
                for finding in core_res.findings {
                    let summary = describe_finding_with_text(&finding, jats_slab.text_buf());
                    all_displays.push(FindingDisplay {
                        detector_name: detector_name(finding.detector_id).to_owned(),
                        doc_label: label.clone(),
                        summary,
                        finding,
                    });
                }
            }
            Err(err) => {
                member_errors.push(format!("jats_audit: {err}"));
            }
        }
        if !ctx.no_corpus_reuse {
            let prefix_len = jats_slab.text_buf().len().min(4096);
            let prefix = String::from_utf8_lossy(&jats_slab.text_buf()[..prefix_len]);
            let jats_shingles = extract_title_shingles(&prefix);
            if !jats_shingles.is_empty() {
                title_shingles = jats_shingles;
            }
        }
    }

    // Step C: Audit all tabular supplements (.xlsx / .csv / .tsv) and collect reuse column signatures
    for (supp_idx, tab) in bundle.tabular.iter().enumerate() {
        let eff_doc_id = if let Some(cid) = canonical_doc_id {
            cid
        } else {
            let (cid, blake) = DocId::from_raw_bytes(&tab.bytes);
            canonical_doc_id = Some(cid);
            bundle_blake3 = blake;
            cid
        };
        let supp_table_base = SUPP_TABLE_ID_BASE.saturating_add((supp_idx as u32).saturating_mul(256));

        let mut tab_findings: Vec<FindingRecord> = Vec::new();
        match tab.kind {
            InputKind::Csv | InputKind::Tsv => {
                let delim = if tab.kind == InputKind::Tsv { b'\t' } else { b',' };
                let header_preview_len = tab.bytes.len().min(512);
                let header_preview = String::from_utf8_lossy(&tab.bytes[..header_preview_len]);
                let is_sim = article_is_sim
                    || has_simulation_keywords(&tab.name)
                    || has_simulation_keywords(&header_preview);
                tab_findings.extend(audit_csv_bytes(
                    eff_doc_id,
                    ctx.run_id,
                    &tab.bytes,
                    delim,
                    is_sim,
                    ctx.seed_bank,
                ));
                if !ctx.no_corpus_reuse {
                    table_columns.extend(extract_csv_reuse_columns(
                        eff_doc_id,
                        supp_table_base,
                        &tab.bytes,
                        delim,
                    ));
                }
            }
            InputKind::Xlsx => {
                let is_sim = article_is_sim || has_simulation_keywords(&tab.name);
                match audit_xlsx_bytes_with_simulation_label(
                    eff_doc_id,
                    ctx.run_id,
                    &tab.bytes,
                    is_sim,
                    ctx.seed_bank,
                ) {
                    Ok(xlsx_findings) => {
                        tab_findings.extend(xlsx_findings);
                        if !ctx.no_corpus_reuse {
                            table_columns.extend(extract_xlsx_reuse_columns(
                                eff_doc_id,
                                supp_table_base,
                                &tab.bytes,
                            ));
                        }
                    }
                    Err(err) => {
                        member_errors.push(format!("xlsx({}): {err}", tab.name));
                        let fid = FindingId::derive(
                            ScopeKind::Document,
                            eff_doc_id.0,
                            DETECTOR_XLSX_ARCHIVE_ERROR,
                            AnchorKind::Document,
                            supp_idx as u64,
                            0,
                        );
                        if let Ok(fr) = FindingRecord::new(
                            fid,
                            ctx.run_id,
                            ScopeKind::Document,
                            eff_doc_id.0,
                            DETECTOR_XLSX_ARCHIVE_ERROR,
                            EpistemicClass::AdvisoryReview,
                            VerdictKind::Undecidable,
                            UndecidableReason::StreamTruncatedOrCorrupt,
                            0,
                            0,
                            0,
                            [0.0; 4],
                            SourceChannel::RawStreamBuf,
                            0,
                            0,
                            err.to_string().into_bytes(),
                        ) {
                            tab_findings.push(fr);
                        }
                    }
                }
            }
            _ => {}
        }

        for finding in tab_findings {
            let summary = describe_finding_with_text(&finding, &[]);
            all_displays.push(FindingDisplay {
                detector_name: detector_name(finding.detector_id).to_owned(),
                doc_label: label.clone(),
                summary,
                finding,
            });
        }
    }

    // Deterministic per-bundle finding ordering & deduplication
    all_displays.sort_by_key(|d| {
        let f = &d.finding;
        (
            f.detector_id.0,
            f.page_idx,
            f.byte_start,
            f.byte_end,
            f.finding_id.0,
        )
    });
    all_displays.dedup_by_key(|d| d.finding.finding_id.0);

    let emitted_count = if public_only {
        all_displays
            .iter()
            .filter(|d| d.finding.is_public_eligible())
            .count()
    } else {
        all_displays.len()
    };

    let reuse_record = if !ctx.no_corpus_reuse
        && let Some(doc_id) = canonical_doc_id
    {
        let shard_label = if public_only {
            doc_id.to_hex()
        } else {
            label.clone()
        };
        Some(ReuseShardRecord {
            doc_label: shard_label,
            entry: DocReuseEntry {
                doc_id,
                content_blake3: bundle_blake3,
                title_shingles,
                curve_signatures,
                scatter_signatures,
                panel_signatures,
                keypoint_banks,
                table_columns,
            },
        })
    } else {
        None
    };

    let succeeded = canonical_doc_id.is_some();
    let error = if member_errors.is_empty() {
        (!succeeded).then(|| "no supported members processed in bundle".to_owned())
    } else {
        Some(member_errors.join("; "))
    };

    let meta = build_meta_json(MetaBuildInput {
        doc_id: canonical_doc_id,
        bundle_label: &label,
        jats_meta: jats_meta.as_ref(),
        has_jats,
        has_pdf,
        tabular_count,
        pages_scanned,
        rasters_analyzed,
        findings_count: emitted_count,
        error,
        public_only,
    });

    BundleOutcome {
        succeeded,
        pages_scanned,
        rasters_analyzed,
        display_findings: all_displays,
        reuse_record,
        meta,
    }
}

fn process_stream_item(
    item: StreamItem,
    ctx: &SharedScanContext<'_>,
    public_only: bool,
) -> BundleOutcome {
    let fallback_label = item.label().to_owned();
    let bundle_res = match item {
        StreamItem::SinglePath { path, .. } => load_article_bundle_from_path(&path),
        StreamItem::GroupedPaths { label, paths } => load_article_bundle_from_paths(label, &paths),
    };
    match bundle_res {
        Ok(bundle) => process_article_bundle(bundle, ctx, public_only),
        Err(err) => BundleOutcome {
            succeeded: false,
            pages_scanned: 0,
            rasters_analyzed: 0,
            display_findings: Vec::new(),
            reuse_record: None,
            meta: build_meta_json(MetaBuildInput {
                doc_id: None,
                bundle_label: &fallback_label,
                jats_meta: None,
                has_jats: false,
                has_pdf: false,
                tabular_count: 0,
                pages_scanned: 0,
                rasters_analyzed: 0,
                findings_count: 0,
                error: Some(err),
                public_only,
            }),
        },
    }
}

// ============================================================================
// Top-Level `nomad stream` Entrypoint
// ============================================================================

pub(crate) fn run_stream(args: StreamArgs) -> Result<(), CliError> {
    let t_start = Instant::now();
    if args.batch_size == 0 {
        return Err(CliError::InvalidArg("--batch-size must be >= 1".to_owned()));
    }
    if args.paths.is_empty() && args.manifest.is_none() && !args.stdin {
        return Err(CliError::InvalidArg(
            "nomad stream requires positional PATHS, --manifest <FILE>, or --stdin".to_owned(),
        ));
    }

    validate_explicit_registry_dir(args.registry_dir.as_deref())?;
    let lexicon_bundle = load_lexicon_bundle(args.registry_dir.as_deref())?;
    let ref_registries = load_ref_registries(args.registry_dir.as_deref())?;

    let mut source = LazyStreamSource::new(&args)?;
    let mut findings_sink = OutputSink::open_optional(args.findings_out.as_deref())?;
    let mut meta_sink = match args.meta_out.as_deref() {
        Some(p) => Some(OutputSink::open_file(p)?),
        None => None,
    };
    let mut sig_writer = match args.signatures_out.as_deref() {
        Some(p) => {
            if let Some(parent) = p.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent)?;
            }
            Some(BufWriter::new(File::create(p)?))
        }
        None => None,
    };

    let run_id = RunId(1);
    let seed_bank = SeedBankIndex::default_bank();
    let text_cfg = TextAuditConfig {
        run_id,
        ..TextAuditConfig::default()
    };
    let ref_cfg = RefAuditConfig { run_id };
    let nhst_cfg = NhstConfig::default();
    let expander = SoftwareAwareToleranceExpander::new(TableExpanderConfig::default());

    let ctx = SharedScanContext {
        run_id,
        supplement_of: None,
        allow_network: args.allow_network,
        no_raster: args.no_raster,
        no_corpus_reuse: args.signatures_out.is_none(),
        lexicon_bundle: lexicon_bundle.as_ref(),
        ref_registries: &ref_registries,
        seed_bank,
        text_cfg: &text_cfg,
        ref_cfg: &ref_cfg,
        nhst_cfg: &nhst_cfg,
        expander: &expander,
    };

    let mut total_bundles = 0u64;
    let mut ok_bundles = 0u64;
    let mut failed_bundles = 0u64;
    let mut total_pages = 0u64;
    let mut total_rasters = 0u64;
    let mut total_findings = 0u64;

    loop {
        let batch = source.next_batch(args.batch_size)?;
        if batch.is_empty() {
            break;
        }

        let outcomes: Vec<BundleOutcome> = batch
            .into_par_iter()
            .map(|item| process_stream_item(item, &ctx, args.public_only))
            .collect();

        let mut batch_sig_records: Vec<ReuseShardRecord> = Vec::new();

        for out in outcomes {
            total_bundles = total_bundles.saturating_add(1);
            if out.succeeded {
                ok_bundles = ok_bundles.saturating_add(1);
            } else {
                failed_bundles = failed_bundles.saturating_add(1);
            }
            total_pages = total_pages.saturating_add(out.pages_scanned);
            total_rasters = total_rasters.saturating_add(out.rasters_analyzed);

            for disp in &out.display_findings {
                if let Some(line) = render_finding_ndjson_line(disp, args.public_only)? {
                    findings_sink.write_line(&line)?;
                    total_findings = total_findings.saturating_add(1);
                }
            }

            if let Some(ms) = meta_sink.as_mut() {
                let meta_line = html_safe_json_line(&out.meta)?;
                ms.write_line(&meta_line)?;
            }

            if let Some(rec) = out.reuse_record {
                batch_sig_records.push(rec);
            }
        }

        if let Some(sw) = sig_writer.as_mut()
            && !batch_sig_records.is_empty()
        {
            let frame = encode_reuse_shard_zstd(&batch_sig_records)
                .map_err(|e| CliError::InvalidArg(format!("signature shard encode error: {e}")))?;
            sw.write_all(&frame)?;
            sw.flush()?;
        }

        findings_sink.flush_batch()?;
        if let Some(ms) = meta_sink.as_mut() {
            ms.flush_batch()?;
        }
    }

    findings_sink.finish()?;
    if let Some(ms) = meta_sink {
        ms.finish()?;
    }
    if let Some(mut sw) = sig_writer {
        sw.flush()?;
    }

    let elapsed_ms = t_start.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
    eprintln!(
        "nomad stream complete: bundles={total_bundles} ok={ok_bundles} failed={failed_bundles} pages={total_pages} rasters={total_rasters} findings={total_findings} elapsed_ms={elapsed_ms}"
    );
    Ok(())
}

// ============================================================================
// Top-Level `nomad reduce` Entrypoint
// ============================================================================

fn is_shard_filename(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let lc = name.to_ascii_lowercase();
    lc.ends_with(".nssig") || lc.ends_with(".nssig.zst")
}

fn collect_shard_files(paths: &[PathBuf]) -> Result<Vec<PathBuf>, CliError> {
    let mut out = Vec::new();
    #[cfg(unix)]
    let mut seen_dirs: HashSet<(u64, u64)> = HashSet::new();
    #[cfg(unix)]
    let mut seen_files: HashSet<(u64, u64)> = HashSet::new();

    for p in paths {
        let meta = fs::symlink_metadata(p).map_err(|_| {
            CliError::InvalidArg(format!("shard path does not exist: {}", p.display()))
        })?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_file() {
            #[cfg(unix)]
            if !seen_files.insert(file_identity_key(&meta)) {
                continue;
            }
            out.push(p.clone());
        } else if meta.is_dir() {
            #[cfg(unix)]
            if !seen_dirs.insert(file_identity_key(&meta)) {
                continue;
            }
            let mut stack = vec![p.clone()];
            while let Some(dir) = stack.pop() {
                let mut entries: Vec<(PathBuf, fs::FileType)> = Vec::new();
                for entry_res in fs::read_dir(&dir)? {
                    let entry = entry_res?;
                    let ft = entry.file_type()?;
                    if ft.is_symlink() {
                        continue;
                    }
                    entries.push((entry.path(), ft));
                }
                entries.sort_by(|a, b| a.0.cmp(&b.0));
                for (cp, ft) in entries {
                    let Ok(cmeta) = fs::symlink_metadata(&cp) else {
                        continue;
                    };
                    if cmeta.file_type().is_symlink() {
                        continue;
                    }
                    if ft.is_dir() && cmeta.is_dir() {
                        #[cfg(unix)]
                        if !seen_dirs.insert(file_identity_key(&cmeta)) {
                            continue;
                        }
                        stack.push(cp);
                    } else if ft.is_file() && cmeta.is_file() && is_shard_filename(&cp) {
                        #[cfg(unix)]
                        if !seen_files.insert(file_identity_key(&cmeta)) {
                            continue;
                        }
                        out.push(cp);
                    }
                }
            }
        }
    }

    out.sort();
    out.dedup();
    Ok(out)
}

pub(crate) fn run_reduce(args: ReduceArgs) -> Result<(), CliError> {
    let t_start = Instant::now();
    let shard_files = collect_shard_files(&args.shards)?;
    let mut findings_sink = OutputSink::open_optional(args.findings_out.as_deref())?;

    let mut seen_doc_ids: HashSet<DocId> = HashSet::new();
    let mut doc_labels: HashMap<DocId, String> = HashMap::new();
    let mut entries: Vec<DocReuseEntry> = Vec::new();
    let mut total_records = 0u64;

    for shard_path in &shard_files {
        let file = File::open(shard_path)?;
        let records = decode_reuse_shard_stream(BufReader::new(file)).map_err(|e| {
            CliError::InvalidArg(format!(
                "corrupt or unreadable signature shard {}: {e}",
                shard_path.display()
            ))
        })?;
        total_records = total_records.saturating_add(records.len() as u64);
        for rec in records {
            if seen_doc_ids.insert(rec.entry.doc_id) {
                doc_labels.insert(rec.entry.doc_id, rec.doc_label);
                entries.push(rec.entry);
            }
        }
    }

    let mut emitted_findings = 0u64;
    if entries.len() >= 2 {
        let cfg = CorpusReuseConfig {
            run_id: RunId(1),
            ..CorpusReuseConfig::default()
        };
        let report = audit_corpus_reuse(&entries, &cfg);
        let pair_map: HashMap<FindingId, (DocId, DocId)> = report
            .pair_doc_ids
            .into_iter()
            .map(|(fid, da, db)| (fid, (da, db)))
            .collect();

        for finding in report.findings {
            let (doc_label, label_a, label_b) = match pair_map.get(&finding.finding_id) {
                Some(&(doc_a, doc_b)) => {
                    let la = doc_labels
                        .get(&doc_a)
                        .cloned()
                        .unwrap_or_else(|| doc_a.to_hex());
                    let lb = doc_labels
                        .get(&doc_b)
                        .cloned()
                        .unwrap_or_else(|| doc_b.to_hex());
                    let combined = format!("{la} <-> {lb}");
                    (combined, la, lb)
                }
                None => {
                    let fallback = format!("{:032x}", finding.scope_id);
                    (fallback.clone(), fallback.clone(), fallback)
                }
            };
            let summary = describe_corpus_finding(&finding, &label_a, &label_b);
            let disp = FindingDisplay {
                detector_name: detector_name(finding.detector_id).to_owned(),
                doc_label,
                summary,
                finding,
            };
            if let Some(line) = render_finding_ndjson_line(&disp, args.public_only)? {
                findings_sink.write_line(&line)?;
                emitted_findings = emitted_findings.saturating_add(1);
            }
        }
    }

    findings_sink.finish()?;

    let elapsed_ms = t_start.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
    eprintln!(
        "nomad reduce complete: shards={} records={} unique_docs={} findings={} elapsed_ms={elapsed_ms}",
        shard_files.len(),
        total_records,
        entries.len(),
        emitted_findings
    );
    Ok(())
}
