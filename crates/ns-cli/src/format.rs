//! Strict hostile-output escaping, `--public-only` epistemic filtering, and external
//! Markdown / JSON report renderers for `nomad`.
//!
//! All untrusted text originating from PDFs, XML, or filenames passes through
//! [`sanitize_untrusted_text`] and Markdown/JSON boundary escapers so hostile payloads
//! can never inject HTML/XSS, terminal CSI/OSC-8 hyperlinks, bidi spoofing, or Markdown
//! fence/table/link breakouts.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use ns_core::ids::{DetectorId, DocId, ScopeKind};
use ns_core::verdict::{EpistemicClass, FindingRecord, UndecidableReason, VerdictKind};
use serde::Serialize;

/// Per-detector and pipeline telemetry emitted in every `nomad scan` report.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DetectorTelemetry {
    pub docs_scanned: u64,
    pub docs_warm_replayed: u64,
    pub pages_scanned: u64,
    pub tables_bound: u64,
    pub nhst_checked: u64,
    pub refs_checked: u64,
    pub vector_checked: u64,
    pub rasters_analyzed: u64,
    pub corpus_reuse_findings: u64,
    pub prng_columns_checked: u64,
    pub xlsx_sheets_checked: u64,
    pub elapsed_ms: u64,
    pub undecidable_counts: BTreeMap<String, u64>,
    pub findings_by_class: BTreeMap<u8, u64>,
}

/// Canonical human-readable name for a locked numeric [`DetectorId`].
#[must_use]
pub const fn detector_name(id: DetectorId) -> &'static str {
    match id.0 {
        100 => "phantom_lint",
        101 => "phantom_prompt_injection",
        102 => "cmap_digit_tamper",
        103 => "cmap_broken",
        200 => "text_empty",
        201 => "text_homoglyph",
        202 => "text_tortured_phrase",
        203 => "text_llm_leak",
        204 => "text_iclac_cell_line",
        205 => "text_scislop_orphan",
        206 => "text_scislop_redundancy",
        207 => "text_scislop_citation_isolation",
        208 => "text_bidi_obfuscation",
        300 => "ref_retraction",
        301 => "ref_hijacked_venue",
        302 => "ref_phantom_single",
        303 => "ref_identifier_hijack",
        304 => "ref_paper_phantom_high",
        305 => "ref_sneaked_m2",
        400 => "stat_nhst",
        401 => "stat_table_expander",
        402 => "stat_sem_cr_ave",
        410 => "stat_port_corr_matrix",
        411 => "stat_summary_anova",
        412 => "stat_carlisle_stouffer",
        413 => "stat_terminal_digit_chi2",
        500 => "prng_seed_match",
        501 => "prng_chained_offset",
        502 => "prng_lattice_msvcrt15",
        503 => "prng_lattice_vba24",
        504 => "xlsx_calc_chain",
        505 => "xlsx_hidden_sheet",
        506 => "xlsx_volatile_rand",
        507 => "xlsx_precision_mask",
        508 => "xlsx_archive_error",
        600 => "vector_bimodal_marker",
        601 => "vector_interior_occlusion",
        602 => "vector_spectrum_bezier",
        603 => "vector_curve_reuse",
        604 => "vector_scatter_reuse",
        605 => "vector_errorbar_anomaly",
        606 => "vector_bar_height_mismatch",
        700 => "raster_panel_duplication",
        701 => "raster_copy_move_clone",
        702 => "raster_splice_seam",
        703 => "raster_plot_curve_reuse",
        704 => "raster_edit_artifact",
        705 => "raster_cross_paper_partial",
        706 => "data_table_reuse",
        _ => "unknown_detector",
    }
}

/// Display projection of a `FindingRecord` paired with human-readable labels for report rendering.
#[derive(Clone, Debug, PartialEq)]
pub struct FindingDisplay {
    pub finding: FindingRecord,
    pub doc_label: String,
    pub detector_name: String,
    pub summary: String,
}

/// Complete scan report passed to [`render_markdown`] or [`render_json`].
#[derive(Clone, Debug, PartialEq)]
pub struct ScanReport {
    pub run_id: u64,
    pub telemetry: DetectorTelemetry,
    pub findings: Vec<FindingDisplay>,
}

/// Returns `true` for Unicode bidirectional override, isolate, or directional mark code points.
#[must_use]
const fn is_bidi_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{061C}'
            | '\u{200E}'
            | '\u{200F}'
    )
}

/// Strips ANSI/VT100 CSI & OSC-8 hyperlink escape sequences, Unicode bidirectional
/// override/isolate controls, and ASCII C0/C1 control characters from untrusted text.
///
/// When `single_line` is `true`, `\n`, `\r`, and `\t` are collapsed to a single ASCII space;
/// when `false`, `\n` and `\t` are preserved and `\r\n`/`\r` normalized to `\n`.
#[must_use]
pub fn sanitize_untrusted_text(input: &str, single_line: bool) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    let mut prev_was_space = false;

    while let Some(ch) = chars.next() {
        // 1. 7-bit ESC sequences (`\x1b[...` CSI, `\x1b]...` OSC / OSC-8, DCS/APC/PM/SOS, 2-byte ESC)
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    // CSI: parameter bytes 0x30..=0x3F, intermediate 0x20..=0x2F, final 0x40..=0x7E
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                }
                Some(']' | 'P' | '_' | '^' | 'X') => {
                    let _ = chars.next();
                    // OSC / DCS / APC / PM / SOS terminated by BEL (\x07), ST (\x1b\\), or C1 ST (\u{009C})
                    while let Some(c) = chars.next() {
                        if c == '\x07' || c == '\u{009C}' {
                            break;
                        }
                        if c == '\x1b' && chars.peek() == Some(&'\\') {
                            let _ = chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    // Consume single trailing escape final byte
                    let _ = chars.next();
                }
                None => {}
            }
            continue;
        }

        // 2. 8-bit C1 CSI (`\u{009B}`) and C1 OSC (`\u{009D}`)
        if ch == '\u{009B}' {
            for c in chars.by_ref() {
                if ('@'..='~').contains(&c) {
                    break;
                }
            }
            continue;
        }
        if ch == '\u{009D}' {
            while let Some(c) = chars.next() {
                if c == '\x07' || c == '\u{009C}' {
                    break;
                }
                if c == '\x1b' && chars.peek() == Some(&'\\') {
                    let _ = chars.next();
                    break;
                }
            }
            continue;
        }

        // 3. Unicode bidirectional override / isolate / mark characters
        if is_bidi_control(ch) {
            continue;
        }

        // 4. Line breaks and tabs
        if matches!(ch, '\n' | '\r' | '\t') {
            if single_line {
                if !prev_was_space {
                    out.push(' ');
                    prev_was_space = true;
                }
            } else if ch == '\r' {
                if chars.peek() == Some(&'\n') {
                    let _ = chars.next();
                }
                out.push('\n');
                prev_was_space = false;
            } else {
                out.push(ch);
                prev_was_space = false;
            }
            continue;
        }

        // 5. Drop all remaining ASCII C0 (`0x00..=0x1F`, `0x7F`) and C1 (`0x80..=0x9F`) controls
        let code = ch as u32;
        if code <= 0x1F || (0x7F..=0x9F).contains(&code) {
            continue;
        }

        if ch == ' ' {
            if single_line {
                if !prev_was_space {
                    out.push(' ');
                    prev_was_space = true;
                }
            } else {
                out.push(' ');
            }
        } else {
            out.push(ch);
            prev_was_space = false;
        }
    }

    if single_line {
        out.trim().to_owned()
    } else {
        out
    }
}

/// Escapes untrusted text for safe inclusion inside Markdown inline text or table cells.
///
/// Neutralizes HTML/XSS angle brackets, quotes, ampersands, pipes, backticks, brackets,
/// parentheses, backslashes, ANSI/OSC-8 escapes, bidi overrides, and control characters.
#[must_use]
pub fn escape_markdown_inline(input: &str) -> String {
    let clean = sanitize_untrusted_text(input, true);
    let mut out = String::with_capacity(clean.len() + 16);
    for ch in clean.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            '\\' => out.push_str("\\\\"),
            '`' => out.push_str("\\`"),
            '|' => out.push_str("\\|"),
            '[' => out.push_str("\\["),
            ']' => out.push_str("\\]"),
            '(' => out.push_str("\\("),
            ')' => out.push_str("\\)"),
            _ => out.push(ch),
        }
    }
    out
}

/// Escapes untrusted text for safe inclusion inside a Markdown fenced code block.
///
/// Neutralizes triple-backtick and triple-tilde fence breakouts, HTML/XSS angle brackets,
/// ANSI/OSC-8 escape sequences, bidi overrides, and control characters.
#[must_use]
pub fn escape_markdown_code_fence(input: &str) -> String {
    let clean = sanitize_untrusted_text(input, false);
    let mut html_safe = String::with_capacity(clean.len() + 16);
    for ch in clean.chars() {
        match ch {
            '&' => html_safe.push_str("&amp;"),
            '<' => html_safe.push_str("&lt;"),
            '>' => html_safe.push_str("&gt;"),
            '"' => html_safe.push_str("&quot;"),
            '\'' => html_safe.push_str("&#39;"),
            _ => html_safe.push(ch),
        }
    }
    html_safe
        .replace("```", "\\`\\`\\`")
        .replace("~~~", "\\~\\~\\~")
}

/// Filters findings according to the `--public-only` epistemic gate.
///
/// When `public_only == true`:
/// - Retains ONLY findings where `finding.is_public_eligible()` (`EpistemicClass` 0–2 AND
///   `VerdictKind::Inconsistent`).
/// - Strips all local filesystem paths from `doc_label`, replacing with canonical `DocId` hex.
#[must_use]
pub fn filter_findings(findings: &[FindingDisplay], public_only: bool) -> Vec<FindingDisplay> {
    if !public_only {
        return findings.to_vec();
    }
    findings
        .iter()
        .filter(|item| item.finding.is_public_eligible())
        .map(|item| {
            let doc_hex = DocId(item.finding.scope_id).to_hex();
            FindingDisplay {
                finding: item.finding.clone(),
                doc_label: doc_hex,
                detector_name: item.detector_name.clone(),
                summary: item.summary.clone(),
            }
        })
        .collect()
}

/// Canonical human-readable name for a [`ScopeKind`].
#[must_use]
pub const fn scope_kind_name(sk: ScopeKind) -> &'static str {
    match sk {
        ScopeKind::Document => "Document",
        ScopeKind::Collection => "Collection",
    }
}

/// Canonical human-readable name for an [`EpistemicClass`].
#[must_use]
pub const fn epistemic_class_name(ec: EpistemicClass) -> &'static str {
    match ec {
        EpistemicClass::DeterministicViolation => "DeterministicViolation",
        EpistemicClass::ExactMathImpossibility => "ExactMathImpossibility",
        EpistemicClass::HighPrecisionVisualMatch => "HighPrecisionVisualMatch",
        EpistemicClass::VerifiedSemanticDiscrepancy => "VerifiedSemanticDiscrepancy",
        EpistemicClass::NetworkOrCollectionSignal => "NetworkOrCollectionSignal",
        EpistemicClass::CorpusDriftOnly => "CorpusDriftOnly",
        EpistemicClass::AdvisoryReview => "AdvisoryReview",
    }
}

/// Canonical human-readable name for a [`VerdictKind`].
#[must_use]
pub const fn verdict_name(v: VerdictKind) -> &'static str {
    match v {
        VerdictKind::Consistent => "Consistent",
        VerdictKind::Inconsistent => "Inconsistent",
        VerdictKind::Undecidable => "Undecidable",
    }
}

/// Canonical human-readable name for an [`UndecidableReason`].
#[must_use]
pub const fn undecidable_reason_name(r: UndecidableReason) -> &'static str {
    match r {
        UndecidableReason::None => "None",
        UndecidableReason::UnknownPrecision => "UnknownPrecision",
        UndecidableReason::DualChannelDigitConflict => "DualChannelDigitConflict",
        UndecidableReason::MissingGranularity => "MissingGranularity",
        UndecidableReason::AdjustedPValueDetected => "AdjustedPValueDetected",
        UndecidableReason::LocalOneTailedAmbiguity => "LocalOneTailedAmbiguity",
        UndecidableReason::MissingSubmissionDate => "MissingSubmissionDate",
        UndecidableReason::OnlineMethodsTruncated => "OnlineMethodsTruncated",
        UndecidableReason::NetworkLookupFailed => "NetworkLookupFailed",
        UndecidableReason::EmptyText => "EmptyText",
        UndecidableReason::NonLatticeEstimator => "NonLatticeEstimator",
        UndecidableReason::CoarseLatticeDigits => "CoarseLatticeDigits",
        UndecidableReason::InsufficientLengthOrPrecision => "InsufficientLengthOrPrecision",
        UndecidableReason::NumericOverflow => "NumericOverflow",
        UndecidableReason::MissingRegistry => "MissingRegistry",
        UndecidableReason::UnbalancedFactorialRequiresCellDesign => {
            "UnbalancedFactorialRequiresCellDesign"
        }
        UndecidableReason::FallbackUnavailable => "FallbackUnavailable",
        UndecidableReason::StreamTruncatedOrCorrupt => "StreamTruncatedOrCorrupt",
    }
}

fn format_hex_u128(v: u128) -> String {
    format!("{v:032x}")
}

/// Renders a strictly escaped Markdown forensic scan report.
#[must_use]
pub fn render_markdown(report: &ScanReport, public_only: bool) -> String {
    let filtered = filter_findings(&report.findings, public_only);
    let mut out = String::with_capacity(2048);

    let mode_label = if public_only {
        "public-only (EpistemicClass 0-2, Inconsistent only)"
    } else {
        "full"
    };

    let _ = writeln!(out, "# Nomad Science Forensic Scan Report\n");
    let _ = writeln!(out, "- **Run ID:** `{}`", report.run_id);
    let _ = writeln!(out, "- **Export Mode:** {mode_label}");
    let _ = writeln!(out, "- **Emitted Findings:** `{}`\n", filtered.len());

    // Per-detector telemetry matrix
    let _ = writeln!(out, "## Telemetry Matrix\n");
    let _ = writeln!(out, "| Metric | Value |");
    let _ = writeln!(out, "| :--- | ---: |");
    let _ = writeln!(out, "| `docs_scanned` | {} |", report.telemetry.docs_scanned);
    let _ = writeln!(
        out,
        "| `docs_warm_replayed` | {} |",
        report.telemetry.docs_warm_replayed
    );
    let _ = writeln!(
        out,
        "| `pages_scanned` | {} |",
        report.telemetry.pages_scanned
    );
    let _ = writeln!(
        out,
        "| `tables_bound` | {} |",
        report.telemetry.tables_bound
    );
    let _ = writeln!(
        out,
        "| `nhst_checked` | {} |",
        report.telemetry.nhst_checked
    );
    let _ = writeln!(
        out,
        "| `refs_checked` | {} |",
        report.telemetry.refs_checked
    );
    let _ = writeln!(
        out,
        "| `vector_checked` | {} |",
        report.telemetry.vector_checked
    );
    let _ = writeln!(
        out,
        "| `rasters_analyzed` | {} |",
        report.telemetry.rasters_analyzed
    );
    let _ = writeln!(
        out,
        "| `corpus_reuse_findings` | {} |",
        report.telemetry.corpus_reuse_findings
    );
    let _ = writeln!(
        out,
        "| `prng_columns_checked` | {} |",
        report.telemetry.prng_columns_checked
    );
    let _ = writeln!(
        out,
        "| `xlsx_sheets_checked` | {} |",
        report.telemetry.xlsx_sheets_checked
    );
    let _ = writeln!(out, "| `elapsed_ms` | {} |\n", report.telemetry.elapsed_ms);

    // Findings by epistemic class (computed over emitted findings when public_only, else telemetry)
    let mut class_counts: BTreeMap<u8, u64> = BTreeMap::new();
    if public_only {
        for item in &filtered {
            *class_counts
                .entry(item.finding.epistemic_class as u8)
                .or_insert(0) += 1;
        }
    } else {
        class_counts = report.telemetry.findings_by_class.clone();
    }

    if !class_counts.is_empty() {
        let _ = writeln!(out, "### Findings by Epistemic Class\n");
        let _ = writeln!(out, "| Class | Name | Count |");
        let _ = writeln!(out, "| ---: | :--- | ---: |");
        for (code, cnt) in &class_counts {
            let name = EpistemicClass::from_u8(*code).map_or("Unknown", epistemic_class_name);
            let _ = writeln!(out, "| {code} | {name} | {cnt} |");
        }
        out.push('\n');
    }

    if !public_only && !report.telemetry.undecidable_counts.is_empty() {
        let _ = writeln!(out, "### Undecidable Reasons\n");
        let _ = writeln!(out, "| Reason | Count |");
        let _ = writeln!(out, "| :--- | ---: |");
        for (reason, cnt) in &report.telemetry.undecidable_counts {
            let _ = writeln!(out, "| {} | {} |", escape_markdown_inline(reason), cnt);
        }
        out.push('\n');
    }

    // Findings table
    let _ = writeln!(out, "## Findings\n");
    if filtered.is_empty() {
        let _ = writeln!(out, "_No findings matched the active export filter._");
        return out;
    }

    let _ = writeln!(
        out,
        "| FindingId | Document | Detector | Class | Verdict | Reason | Page | Summary |"
    );
    let _ = writeln!(
        out,
        "| :--- | :--- | :--- | :--- | :--- | :--- | ---: | :--- |"
    );
    for item in &filtered {
        let f = &item.finding;
        let fid_hex = format_hex_u128(f.finding_id.0);
        let doc_escaped = escape_markdown_inline(&item.doc_label);
        let det_escaped = escape_markdown_inline(&item.detector_name);
        let class_str = format!(
            "{} ({})",
            f.epistemic_class as u8,
            epistemic_class_name(f.epistemic_class)
        );
        let verdict_str = verdict_name(f.verdict);
        let reason_str = undecidable_reason_name(f.undecidable_reason);
        let summary_escaped = escape_markdown_inline(&item.summary);
        let _ = writeln!(
            out,
            "| `{fid_hex}` | {doc_escaped} | `{det_escaped}` | {class_str} | {verdict_str} | {reason_str} | {} | {summary_escaped} |",
            f.page_idx
        );
    }

    let utf8_witnesses: Vec<(&FindingDisplay, &str)> = filtered
        .iter()
        .filter_map(|item| {
            let f = &item.finding;
            if f.verdict != VerdictKind::Inconsistent || f.witness_blob.is_empty() {
                return None;
            }
            let txt = std::str::from_utf8(&f.witness_blob).ok()?;
            let has_printable = txt
                .chars()
                .all(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'))
                && txt.chars().any(|c| c.is_alphanumeric());
            has_printable.then_some((item, txt))
        })
        .collect();

    if !utf8_witnesses.is_empty() {
        let _ = writeln!(out, "\n### Witness Excerpts\n");
        for (item, txt) in utf8_witnesses {
            let fid_hex = format_hex_u128(item.finding.finding_id.0);
            let fenced = escape_markdown_code_fence(txt);
            let _ = writeln!(out, "#### `{fid_hex}`\n");
            let _ = writeln!(out, "```text\n{fenced}\n```\n");
        }
    }

    out
}

#[derive(Debug, Serialize)]
struct JsonTelemetry {
    docs_scanned: u64,
    docs_warm_replayed: u64,
    pages_scanned: u64,
    tables_bound: u64,
    nhst_checked: u64,
    refs_checked: u64,
    vector_checked: u64,
    rasters_analyzed: u64,
    corpus_reuse_findings: u64,
    prng_columns_checked: u64,
    xlsx_sheets_checked: u64,
    elapsed_ms: u64,
    undecidable_counts: BTreeMap<String, u64>,
    findings_by_class: BTreeMap<u8, u64>,
}

#[derive(Debug, Serialize)]
struct JsonFinding {
    finding_id: String,
    run_id: u64,
    scope_kind: &'static str,
    doc_id: String,
    doc_label: String,
    detector_id: u16,
    detector_name: String,
    epistemic_class: u8,
    epistemic_class_name: &'static str,
    verdict: u8,
    verdict_name: &'static str,
    undecidable_reason: u16,
    undecidable_reason_name: &'static str,
    severity: u8,
    confidence_q16: u16,
    page_idx: u32,
    bbox: [f32; 4],
    byte_start: u32,
    byte_end: u32,
    summary: String,
}

#[derive(Debug, Serialize)]
struct JsonReport {
    run_id: u64,
    public_only: bool,
    telemetry: JsonTelemetry,
    findings: Vec<JsonFinding>,
}

/// Renders an external-boundary JSON forensic scan report with strict text sanitization
/// and HTML-safe JSON escaping (`<`, `>`, `&` encoded as `\u003c`, `\u003e`, `\u0026`).
pub fn render_json(report: &ScanReport, public_only: bool) -> Result<String, serde_json::Error> {
    let filtered = filter_findings(&report.findings, public_only);

    let mut findings_by_class: BTreeMap<u8, u64> = BTreeMap::new();
    let undecidable_counts: BTreeMap<String, u64> = if public_only {
        for item in &filtered {
            *findings_by_class
                .entry(item.finding.epistemic_class as u8)
                .or_insert(0) += 1;
        }
        BTreeMap::new()
    } else {
        findings_by_class = report.telemetry.findings_by_class.clone();
        report
            .telemetry
            .undecidable_counts
            .iter()
            .map(|(k, &v)| (sanitize_untrusted_text(k, true), v))
            .collect()
    };

    let json_findings: Vec<JsonFinding> = filtered
        .iter()
        .map(|item| {
            let f = &item.finding;
            JsonFinding {
                finding_id: format_hex_u128(f.finding_id.0),
                run_id: f.run_id.0,
                scope_kind: scope_kind_name(f.scope_kind),
                doc_id: format_hex_u128(f.scope_id),
                doc_label: sanitize_untrusted_text(&item.doc_label, true),
                detector_id: f.detector_id.0,
                detector_name: sanitize_untrusted_text(&item.detector_name, true),
                epistemic_class: f.epistemic_class as u8,
                epistemic_class_name: epistemic_class_name(f.epistemic_class),
                verdict: f.verdict as u8,
                verdict_name: verdict_name(f.verdict),
                undecidable_reason: f.undecidable_reason as u16,
                undecidable_reason_name: undecidable_reason_name(f.undecidable_reason),
                severity: f.severity,
                confidence_q16: f.confidence_q16,
                page_idx: f.page_idx,
                bbox: f.bbox,
                byte_start: f.byte_start,
                byte_end: f.byte_end,
                summary: sanitize_untrusted_text(&item.summary, true),
            }
        })
        .collect();

    let payload = JsonReport {
        run_id: report.run_id,
        public_only,
        telemetry: JsonTelemetry {
            docs_scanned: report.telemetry.docs_scanned,
            docs_warm_replayed: report.telemetry.docs_warm_replayed,
            pages_scanned: report.telemetry.pages_scanned,
            tables_bound: report.telemetry.tables_bound,
            nhst_checked: report.telemetry.nhst_checked,
            refs_checked: report.telemetry.refs_checked,
            vector_checked: report.telemetry.vector_checked,
            rasters_analyzed: report.telemetry.rasters_analyzed,
            corpus_reuse_findings: report.telemetry.corpus_reuse_findings,
            prng_columns_checked: report.telemetry.prng_columns_checked,
            xlsx_sheets_checked: report.telemetry.xlsx_sheets_checked,
            elapsed_ms: report.telemetry.elapsed_ms,
            undecidable_counts,
            findings_by_class,
        },
        findings: json_findings,
    };

    let raw_json = serde_json::to_string_pretty(&payload)?;
    // HTML-safe RFC-8259 JSON escaping so `<script>` never appears raw in serialized JSON
    Ok(raw_json
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026"))
}

/// Serializes any external-boundary value as a single compact HTML-safe RFC-8259 JSON line
/// (without trailing newline).
#[allow(dead_code)]
pub fn html_safe_json_line<T: Serialize>(value: &T) -> Result<String, serde_json::Error> {
    let raw = serde_json::to_string(value)?;
    Ok(raw
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026"))
}

/// Renders one [`FindingDisplay`] as a single compact, strictly sanitized, HTML-safe NDJSON line
/// (without trailing newline). Returns `Ok(None)` when `public_only` excludes the finding.
#[allow(dead_code)]
pub fn render_finding_ndjson_line(
    item: &FindingDisplay,
    public_only: bool,
) -> Result<Option<String>, serde_json::Error> {
    let f = &item.finding;
    if public_only && !f.is_public_eligible() {
        return Ok(None);
    }
    let doc_label = if public_only {
        DocId(f.scope_id).to_hex()
    } else {
        sanitize_untrusted_text(&item.doc_label, true)
    };
    let jf = JsonFinding {
        finding_id: format_hex_u128(f.finding_id.0),
        run_id: f.run_id.0,
        scope_kind: scope_kind_name(f.scope_kind),
        doc_id: format_hex_u128(f.scope_id),
        doc_label,
        detector_id: f.detector_id.0,
        detector_name: sanitize_untrusted_text(&item.detector_name, true),
        epistemic_class: f.epistemic_class as u8,
        epistemic_class_name: epistemic_class_name(f.epistemic_class),
        verdict: f.verdict as u8,
        verdict_name: verdict_name(f.verdict),
        undecidable_reason: f.undecidable_reason as u16,
        undecidable_reason_name: undecidable_reason_name(f.undecidable_reason),
        severity: f.severity,
        confidence_q16: f.confidence_q16,
        page_idx: f.page_idx,
        bbox: f.bbox,
        byte_start: f.byte_start,
        byte_end: f.byte_end,
        summary: sanitize_untrusted_text(&item.summary, true),
    };
    html_safe_json_line(&jf).map(Some)
}
