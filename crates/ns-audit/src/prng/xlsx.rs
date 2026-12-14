//! Hardened streaming sparse `.xlsx` and `.csv`/`.tsv` forensic scanner.
//!
//! Enforces strict ZIP/XML resource caps (`MAX_ZIP_ENTRIES`, `MAX_DECOMPRESSED_ZIP_BYTES`,
//! `MAX_ZIP_RATIO`, `MAX_XML_DEPTH`, `MAX_XLSX_CELLS`, `MAX_SHARED_STRINGS`) and rejects
//! `<!DOCTYPE` / `<!ENTITY` XXE payloads cleanly. Stores cells in a sparse
//! `BTreeMap<(u32, u16), XlsxCell>` so extreme coordinates like `XFD1048576` use O(1) RAM.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{Cursor, Read};

use quick_xml::events::{BytesRef, Event};
use quick_xml::{Reader, XmlVersion};
use thiserror::Error;
use zip::ZipArchive;

use crate::prng::matcher::{ColumnScanResult, MIN_COLUMN_LEN, NumericColumn, SeedBankIndex};

/// Hard cap on total ZIP entries inside a single `.xlsx` archive.
pub const MAX_ZIP_ENTRIES: usize = 4_096;
/// Hard cap on cumulative decompressed bytes across all entries in an `.xlsx` archive (512 MiB).
pub const MAX_DECOMPRESSED_ZIP_BYTES: u64 = 512 * 1024 * 1024;
/// Hard cap on per-entry and cumulative archive decompression ratio above 64 KiB.
pub const MAX_ZIP_RATIO: u64 = 100;
/// Minimum decompressed size before enforcing the compression ratio cap (avoids FPs on tiny XMLs).
const RATIO_CHECK_MIN_BYTES: u64 = 65_536;
/// Hard cap on XML element nesting depth.
pub const MAX_XML_DEPTH: usize = 64;
/// Hard cap on total parsed cells across all worksheets.
pub const MAX_XLSX_CELLS: usize = 2_000_000;
/// Hard cap on shared strings in `xl/sharedStrings.xml`.
pub const MAX_SHARED_STRINGS: usize = 1_000_000;
/// Hard cap on worksheet count in a single workbook.
pub const MAX_XLSX_SHEETS: usize = 256;

/// Configurable resource limits for hardened `.xlsx` parsing (defaults match `DESIGN_SPEC.md` §3.6).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct XlsxLimits {
    pub max_zip_entries: usize,
    pub max_decompressed_zip_bytes: u64,
    pub max_zip_ratio: u64,
    pub max_xml_depth: usize,
    pub max_xlsx_cells: usize,
    pub max_shared_strings: usize,
    pub max_xlsx_sheets: usize,
}

impl Default for XlsxLimits {
    fn default() -> Self {
        Self {
            max_zip_entries: MAX_ZIP_ENTRIES,
            max_decompressed_zip_bytes: MAX_DECOMPRESSED_ZIP_BYTES,
            max_zip_ratio: MAX_ZIP_RATIO,
            max_xml_depth: MAX_XML_DEPTH,
            max_xlsx_cells: MAX_XLSX_CELLS,
            max_shared_strings: MAX_SHARED_STRINGS,
            max_xlsx_sheets: MAX_XLSX_SHEETS,
        }
    }
}

/// Errors returned when an `.xlsx` archive is malformed, unsafe, or exceeds hard resource caps.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum XlsxError {
    #[error("invalid ZIP archive: {0}")]
    ZipFormat(String),
    #[error("ZIP entry count {count} exceeds hard cap {limit}")]
    TooManyZipEntries { count: usize, limit: usize },
    #[error("cumulative decompressed ZIP bytes {bytes} exceed hard cap {limit}")]
    DecompressedCapExceeded { bytes: u64, limit: u64 },
    #[error("ZIP bomb detected: compressed={compressed}, decompressed={decompressed}, max_ratio={max_ratio}")]
    ZipBombRatioExceeded {
        compressed: u64,
        decompressed: u64,
        max_ratio: u64,
    },
    #[error("XML nesting depth {depth} exceeds hard cap {limit}")]
    XmlDepthExceeded { depth: usize, limit: usize },
    #[error("parsed cell count {count} exceeds hard cap {limit}")]
    TooManyCells { count: usize, limit: usize },
    #[error("shared string count {count} exceeds hard cap {limit}")]
    TooManySharedStrings { count: usize, limit: usize },
    #[error("worksheet count {count} exceeds hard cap {limit}")]
    TooManySheets { count: usize, limit: usize },
    #[error("duplicate worksheet relationship target rejected: {0}")]
    DuplicateSheetTarget(String),
    #[error("unsafe XML DTD or ENTITY declaration rejected")]
    UnsafeDtdOrEntity,
    #[error("XML parse error: {0}")]
    XmlParse(String),
}

/// Worksheet visibility state from `xl/workbook.xml`.
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SheetVisibility {
    Visible = 0,
    Hidden = 1,
    VeryHidden = 2,
}

/// Parsed cell payload.
#[derive(Clone, Debug, PartialEq)]
pub enum CellValue {
    Empty,
    Number {
        value: f64,
        precision_exp: i16,
        stored_decimals: u8,
    },
    Text(String),
    Bool(bool),
}

/// Sparse cell record stored in `BTreeMap<(row_0based, col_0based), XlsxCell>`.
#[derive(Clone, Debug, PartialEq)]
pub struct XlsxCell {
    pub value: CellValue,
    pub formula: Option<String>,
    pub style_idx: Option<u32>,
}

/// Parsed worksheet with sparse coordinate storage.
#[derive(Clone, Debug)]
pub struct ParsedSheet {
    pub sheet_idx: u32,
    pub sheet_id: u32,
    pub name: String,
    pub visibility: SheetVisibility,
    pub is_simulation_labeled: bool,
    pub cells: BTreeMap<(u32, u16), XlsxCell>,
}

/// Summary of `xl/calcChain.xml` calculation-order evidence.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CalcChainSummary {
    pub present: bool,
    pub entry_count: u32,
    pub out_of_order_jumps: u32,
}

/// Volatile RNG worksheet formula kind.
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum VolatileKind {
    Rand = 1,
    RandBetween = 2,
    RandArray = 3,
}

/// Live volatile RNG formula detected in a worksheet cell.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VolatileFormulaHit {
    pub sheet_idx: u32,
    pub row: u32,
    pub col: u16,
    pub kind: VolatileKind,
}

/// High-precision stored float masked by a coarse custom display format in `xl/styles.xml`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrecisionMaskHit {
    pub sheet_idx: u32,
    pub row: u32,
    pub col: u16,
    pub display_decimals: u8,
    pub stored_decimals: u8,
}

/// Complete forensic report for a scanned `.xlsx` workbook.
#[derive(Clone, Debug)]
pub struct XlsxScanReport {
    pub sheets: Vec<ParsedSheet>,
    pub total_cells: usize,
    pub calc_chain: CalcChainSummary,
    pub hidden_sheets: Vec<(u32, SheetVisibility)>,
    pub volatile_formulas: Vec<VolatileFormulaHit>,
    pub precision_masks: Vec<PrecisionMaskHit>,
    pub column_results: Vec<ColumnScanResult>,
}

/// Scans an `.xlsx` byte slice under default hardened resource caps.
pub fn scan_xlsx_bytes(bytes: &[u8], bank: &SeedBankIndex) -> Result<XlsxScanReport, XlsxError> {
    scan_xlsx_bytes_with_limits(bytes, bank, XlsxLimits::default())
}

/// Scans an `.xlsx` byte slice under explicit `XlsxLimits`.
pub fn scan_xlsx_bytes_with_limits(
    bytes: &[u8],
    bank: &SeedBankIndex,
    limits: XlsxLimits,
) -> Result<XlsxScanReport, XlsxError> {
    let mut archive =
        ZipArchive::new(Cursor::new(bytes)).map_err(|e| XlsxError::ZipFormat(e.to_string()))?;

    let entry_count = archive.len();
    if entry_count > limits.max_zip_entries {
        return Err(XlsxError::TooManyZipEntries {
            count: entry_count,
            limit: limits.max_zip_entries,
        });
    }

    let archive_len = bytes.len() as u64;
    let mut total_decompressed = 0u64;

    // 1. Parse workbook relationships (optional)
    let rels = if let Some(xml) = read_zip_entry_bounded(
        &mut archive,
        "xl/_rels/workbook.xml.rels",
        archive_len,
        &mut total_decompressed,
        limits,
    )? {
        parse_workbook_rels(&xml, limits)?
    } else {
        HashMap::new()
    };

    // 2. Parse workbook.xml for sheet names, visibility, and r:id targets
    let sheet_defs = if let Some(xml) = read_zip_entry_bounded(
        &mut archive,
        "xl/workbook.xml",
        archive_len,
        &mut total_decompressed,
        limits,
    )? {
        parse_workbook_xml(&xml, &rels, limits)?
    } else {
        Vec::new()
    };

    // 3. Parse sharedStrings.xml (optional)
    let shared_strings = if let Some(xml) = read_zip_entry_bounded(
        &mut archive,
        "xl/sharedStrings.xml",
        archive_len,
        &mut total_decompressed,
        limits,
    )? {
        parse_shared_strings(&xml, limits)?
    } else {
        Vec::new()
    };

    // 4. Parse styles.xml for cellXf -> display_decimals (optional)
    let style_decimals = if let Some(xml) = read_zip_entry_bounded(
        &mut archive,
        "xl/styles.xml",
        archive_len,
        &mut total_decompressed,
        limits,
    )? {
        parse_styles_xml(&xml, limits)?
    } else {
        Vec::new()
    };

    // 5. Parse calcChain.xml (optional)
    let calc_chain = if let Some(xml) = read_zip_entry_bounded(
        &mut archive,
        "xl/calcChain.xml",
        archive_len,
        &mut total_decompressed,
        limits,
    )? {
        parse_calc_chain(&xml, limits)?
    } else {
        CalcChainSummary::default()
    };

    // Resolve worksheet targets (fallback to xl/worksheets/sheetN.xml if workbook.xml omitted r:id)
    let mut resolved_sheets = sheet_defs;
    if resolved_sheets.is_empty() {
        let mut names: Vec<String> = Vec::new();
        for idx in 0..archive.len() {
            if let Ok(f) = archive.by_index(idx) {
                let name = f.name().to_owned();
                if name.starts_with("xl/worksheets/sheet") && name.ends_with(".xml") {
                    names.push(name);
                }
            }
        }
        names.sort();
        for (i, path) in names.into_iter().enumerate() {
            resolved_sheets.push(SheetDef {
                sheet_id: (i + 1) as u32,
                name: format!("Sheet{}", i + 1),
                visibility: SheetVisibility::Visible,
                target_path: path,
            });
        }
    }

    // Hard cap on worksheet count and reject duplicate target_path amplification bombs
    if resolved_sheets.len() > limits.max_xlsx_sheets {
        return Err(XlsxError::TooManySheets {
            count: resolved_sheets.len(),
            limit: limits.max_xlsx_sheets,
        });
    }
    let mut seen_targets: HashSet<String> = HashSet::with_capacity(resolved_sheets.len());
    for def in &resolved_sheets {
        if !seen_targets.insert(def.target_path.clone()) {
            return Err(XlsxError::DuplicateSheetTarget(def.target_path.clone()));
        }
    }

    let mut sheets = Vec::with_capacity(resolved_sheets.len());
    let mut hidden_sheets = Vec::new();
    let mut volatile_formulas = Vec::new();
    let mut precision_masks = Vec::new();
    let mut total_cells = 0usize;
    let mut all_columns = Vec::new();

    for (idx, def) in resolved_sheets.into_iter().enumerate() {
        let sheet_idx = idx as u32;
        if def.visibility != SheetVisibility::Visible {
            hidden_sheets.push((sheet_idx, def.visibility));
        }

        let mut cells = BTreeMap::new();
        if let Some(xml) = read_zip_entry_bounded(
            &mut archive,
            &def.target_path,
            archive_len,
            &mut total_decompressed,
            limits,
        )? {
            parse_worksheet_xml(
                &xml,
                sheet_idx,
                &shared_strings,
                &style_decimals,
                limits,
                &mut total_cells,
                &mut cells,
                &mut volatile_formulas,
                &mut precision_masks,
            )?;
        }

        let is_sim = has_simulation_label(&def.name);
        let sheet_cols = extract_sheet_columns(sheet_idx, &cells, &style_decimals, is_sim);
        all_columns.extend(sheet_cols);

        sheets.push(ParsedSheet {
            sheet_idx,
            sheet_id: def.sheet_id,
            name: def.name,
            visibility: def.visibility,
            is_simulation_labeled: is_sim,
            cells,
        });
    }

    let column_results = bank.scan_columns(&all_columns);

    Ok(XlsxScanReport {
        sheets,
        total_cells,
        calc_chain,
        hidden_sheets,
        volatile_formulas,
        precision_masks,
        column_results,
    })
}

/// Scans delimited `.csv` / `.tsv` bytes and runs PRNG seed + lattice matching on numeric columns.
#[must_use]
pub fn scan_csv_bytes(
    bytes: &[u8],
    delim: u8,
    is_simulation_labeled: bool,
    bank: &SeedBankIndex,
) -> Vec<ColumnScanResult> {
    let text = String::from_utf8_lossy(bytes);
    let mut rows: Vec<Vec<String>> = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim_end_matches('\r');
        if trimmed.trim().is_empty() {
            continue;
        }
        rows.push(parse_delimited_line(trimmed, delim));
    }
    if rows.is_empty() {
        return Vec::new();
    }

    let max_cols = rows.iter().map(Vec::len).max().unwrap_or(0);
    let mut columns = Vec::new();

    for c in 0..max_cols {
        let mut header_sim = is_simulation_labeled;
        let mut values = Vec::new();
        let mut precs = Vec::new();

        for (r_idx, row) in rows.iter().enumerate() {
            let Some(raw) = row.get(c) else {
                continue;
            };
            let cell = raw.trim();
            if cell.is_empty() {
                continue;
            }
            if let Some((val, prec, _)) = parse_numeric_literal(cell) {
                values.push(val);
                precs.push(prec);
            } else if r_idx == 0 && has_simulation_label(cell) {
                header_sim = true;
            }
        }

        if values.len() >= MIN_COLUMN_LEN {
            columns.push(NumericColumn {
                col_idx: c as u32,
                sheet_idx: 0,
                values,
                precision_exps: precs,
                is_simulation_labeled: header_sim,
            });
        }
    }

    bank.scan_columns(&columns)
}

// ============================================================================
// Hardened Streaming ZIP Reader & DTD Guard
// ============================================================================

fn read_zip_entry_bounded(
    archive: &mut ZipArchive<Cursor<&[u8]>>,
    name: &str,
    archive_len: u64,
    total_decompressed: &mut u64,
    limits: XlsxLimits,
) -> Result<Option<Vec<u8>>, XlsxError> {
    let file = match archive.by_name(name) {
        Ok(f) => f,
        Err(zip::result::ZipError::FileNotFound) => return Ok(None),
        Err(e) => return Err(XlsxError::ZipFormat(e.to_string())),
    };

    // Never trust forged ZIP headers claiming compressed_size > actual archive byte length.
    let comp_size = file.compressed_size().min(archive_len);
    let mut out = Vec::new();
    let mut entry_bytes = 0u64;
    let remaining = limits
        .max_decompressed_zip_bytes
        .saturating_sub(*total_decompressed);
    let mut limited = file.take(remaining.saturating_add(1));
    let mut buf = [0u8; 8192];

    loop {
        let n = limited
            .read(&mut buf)
            .map_err(|e| XlsxError::ZipFormat(e.to_string()))?;
        if n == 0 {
            break;
        }
        entry_bytes = entry_bytes.saturating_add(n as u64);
        *total_decompressed = total_decompressed.saturating_add(n as u64);
        if *total_decompressed > limits.max_decompressed_zip_bytes {
            return Err(XlsxError::DecompressedCapExceeded {
                bytes: *total_decompressed,
                limit: limits.max_decompressed_zip_bytes,
            });
        }
        if entry_bytes >= RATIO_CHECK_MIN_BYTES
            && entry_bytes > comp_size.max(1).saturating_mul(limits.max_zip_ratio)
        {
            return Err(XlsxError::ZipBombRatioExceeded {
                compressed: comp_size,
                decompressed: entry_bytes,
                max_ratio: limits.max_zip_ratio,
            });
        }
        if *total_decompressed >= RATIO_CHECK_MIN_BYTES
            && *total_decompressed > archive_len.max(1).saturating_mul(limits.max_zip_ratio)
        {
            return Err(XlsxError::ZipBombRatioExceeded {
                compressed: archive_len,
                decompressed: *total_decompressed,
                max_ratio: limits.max_zip_ratio,
            });
        }
        out.extend_from_slice(&buf[..n]);
    }

    Ok(Some(out))
}

fn resolve_general_ref(e: &BytesRef<'_>) -> Result<String, XlsxError> {
    match e.resolve_char_ref() {
        Ok(Some(ch)) => Ok(ch.to_string()),
        Ok(None) => {
            let name: &str = e;
            match name {
                "lt" => Ok("<".to_owned()),
                "gt" => Ok(">".to_owned()),
                "amp" => Ok("&".to_owned()),
                "quot" => Ok("\"".to_owned()),
                "apos" => Ok("'".to_owned()),
                _ => Err(XlsxError::UnsafeDtdOrEntity),
            }
        }
        Err(_) => Err(XlsxError::UnsafeDtdOrEntity),
    }
}

fn check_depth(depth: &mut usize, limit: usize) -> Result<(), XlsxError> {
    *depth += 1;
    if *depth > limit {
        return Err(XlsxError::XmlDepthExceeded {
            depth: *depth,
            limit,
        });
    }
    Ok(())
}

fn local_name_str(raw: &str) -> &str {
    match raw.rsplit_once(':') {
        Some((_, local)) => local,
        None => raw,
    }
}

// ============================================================================
// OOXML Parsers (workbook.xml, rels, sharedStrings, styles, calcChain, sheet)
// ============================================================================

struct SheetDef {
    sheet_id: u32,
    name: String,
    visibility: SheetVisibility,
    target_path: String,
}

fn parse_workbook_rels(
    xml: &[u8],
    limits: XlsxLimits,
) -> Result<HashMap<String, String>, XlsxError> {
    let mut reader = Reader::from_reader(xml);
    let mut buf = Vec::new();
    let mut depth = 0usize;
    let mut out = HashMap::new();

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::DocType(_)) => return Err(XlsxError::UnsafeDtdOrEntity),
            Ok(Event::GeneralRef(r)) => {
                let _ = resolve_general_ref(&r)?;
            }
            Ok(Event::Start(e)) => {
                check_depth(&mut depth, limits.max_xml_depth)?;
                handle_rel_elem(&e, &mut out);
            }
            Ok(Event::Empty(e)) => {
                if depth + 1 > limits.max_xml_depth {
                    return Err(XlsxError::XmlDepthExceeded {
                        depth: depth + 1,
                        limit: limits.max_xml_depth,
                    });
                }
                handle_rel_elem(&e, &mut out);
            }
            Ok(Event::End(_)) => depth = depth.saturating_sub(1),
            Ok(Event::Eof) => break,
            Err(e) => return Err(XlsxError::XmlParse(e.to_string())),
            _ => {}
        }
        buf.clear();
    }
    Ok(out)
}

fn handle_rel_elem(e: &quick_xml::events::BytesStart<'_>, out: &mut HashMap<String, String>) {
    if local_name_str(e.name().as_ref()) != "Relationship" {
        return;
    }
    let mut id = None;
    let mut target = None;
    for attr in e.attributes().flatten() {
        let key = local_name_str(attr.key.as_ref());
        if let Ok(val) = attr.normalized_value(XmlVersion::Implicit1_0) {
            if key == "Id" {
                id = Some(val.into_owned());
            } else if key == "Target" {
                target = Some(val.into_owned());
            }
        }
    }
    if let (Some(id), Some(target)) = (id, target) {
        let normalized = normalize_xl_target(&target);
        out.insert(id, normalized);
    }
}

fn normalize_xl_target(target: &str) -> String {
    let slashed = target.replace('\\', "/");
    let is_abs = slashed.starts_with('/');
    let mut parts: Vec<&str> = if is_abs { Vec::new() } else { vec!["xl"] };
    for seg in slashed.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    parts.join("/")
}

fn parse_workbook_xml(
    xml: &[u8],
    rels: &HashMap<String, String>,
    limits: XlsxLimits,
) -> Result<Vec<SheetDef>, XlsxError> {
    let mut reader = Reader::from_reader(xml);
    let mut buf = Vec::new();
    let mut depth = 0usize;
    let mut sheets = Vec::new();

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::DocType(_)) => return Err(XlsxError::UnsafeDtdOrEntity),
            Ok(Event::GeneralRef(r)) => {
                let _ = resolve_general_ref(&r)?;
            }
            Ok(Event::Start(e)) => {
                check_depth(&mut depth, limits.max_xml_depth)?;
                handle_sheet_elem(&e, rels, &mut sheets);
            }
            Ok(Event::Empty(e)) => {
                if depth + 1 > limits.max_xml_depth {
                    return Err(XlsxError::XmlDepthExceeded {
                        depth: depth + 1,
                        limit: limits.max_xml_depth,
                    });
                }
                handle_sheet_elem(&e, rels, &mut sheets);
            }
            Ok(Event::End(_)) => depth = depth.saturating_sub(1),
            Ok(Event::Eof) => break,
            Err(e) => return Err(XlsxError::XmlParse(e.to_string())),
            _ => {}
        }
        buf.clear();
    }
    Ok(sheets)
}

fn handle_sheet_elem(
    e: &quick_xml::events::BytesStart<'_>,
    rels: &HashMap<String, String>,
    sheets: &mut Vec<SheetDef>,
) {
    if local_name_str(e.name().as_ref()) != "sheet" {
        return;
    }
    let mut name = String::new();
    let mut sheet_id = (sheets.len() + 1) as u32;
    let mut visibility = SheetVisibility::Visible;
    let mut r_id: Option<String> = None;

    for attr in e.attributes().flatten() {
        let key_local = local_name_str(attr.key.as_ref());
        if let Ok(val) = attr.normalized_value(XmlVersion::Implicit1_0) {
            if key_local == "name" {
                name = val.into_owned();
            } else if key_local == "sheetId" {
                if let Ok(id) = val.parse::<u32>() {
                    sheet_id = id;
                }
            } else if key_local == "state" {
                visibility = match val.as_ref() {
                    "hidden" => SheetVisibility::Hidden,
                    "veryHidden" => SheetVisibility::VeryHidden,
                    _ => SheetVisibility::Visible,
                };
            } else if key_local == "id" {
                r_id = Some(val.into_owned());
            }
        }
    }

    let idx1 = sheets.len() + 1;
    let target_path = r_id
        .and_then(|rid| rels.get(&rid).cloned())
        .unwrap_or_else(|| format!("xl/worksheets/sheet{idx1}.xml"));

    sheets.push(SheetDef {
        sheet_id,
        name,
        visibility,
        target_path,
    });
}

fn parse_shared_strings(xml: &[u8], limits: XlsxLimits) -> Result<Vec<String>, XlsxError> {
    let mut reader = Reader::from_reader(xml);
    let mut buf = Vec::new();
    let mut depth = 0usize;
    let mut out = Vec::new();
    let mut in_si = false;
    let mut in_t = false;
    let mut in_rph = false;
    let mut cur = String::new();

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::DocType(_)) => return Err(XlsxError::UnsafeDtdOrEntity),
            Ok(Event::Start(e)) => {
                check_depth(&mut depth, limits.max_xml_depth)?;
                let qn = e.name();
                let tag = local_name_str(qn.as_ref());
                if tag == "si" {
                    in_si = true;
                    in_rph = false;
                    cur.clear();
                } else if in_si && tag == "rPh" {
                    in_rph = true;
                } else if in_si && !in_rph && tag == "t" {
                    in_t = true;
                }
            }
            Ok(Event::Empty(e)) => {
                if depth + 1 > limits.max_xml_depth {
                    return Err(XlsxError::XmlDepthExceeded {
                        depth: depth + 1,
                        limit: limits.max_xml_depth,
                    });
                }
                let qn = e.name();
                if local_name_str(qn.as_ref()) == "si" {
                    if out.len() >= limits.max_shared_strings {
                        return Err(XlsxError::TooManySharedStrings {
                            count: out.len() + 1,
                            limit: limits.max_shared_strings,
                        });
                    }
                    out.push(String::new());
                }
            }
            Ok(Event::End(e)) => {
                depth = depth.saturating_sub(1);
                let qn = e.name();
                let tag = local_name_str(qn.as_ref());
                if tag == "t" {
                    in_t = false;
                } else if tag == "rPh" {
                    in_rph = false;
                } else if tag == "si" && in_si {
                    in_si = false;
                    in_rph = false;
                    if out.len() >= limits.max_shared_strings {
                        return Err(XlsxError::TooManySharedStrings {
                            count: out.len() + 1,
                            limit: limits.max_shared_strings,
                        });
                    }
                    out.push(core::mem::take(&mut cur));
                }
            }
            Ok(Event::Text(t)) if in_si && in_t && !in_rph => {
                cur.push_str(&t.xml10_content());
            }
            Ok(Event::CData(c)) if in_si && in_t && !in_rph => {
                let txt: &str = &c;
                cur.push_str(txt);
            }
            Ok(Event::GeneralRef(r)) => {
                let resolved = resolve_general_ref(&r)?;
                if in_si && in_t && !in_rph {
                    cur.push_str(&resolved);
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => return Err(XlsxError::XmlParse(e.to_string())),
            _ => {}
        }
        buf.clear();
    }
    Ok(out)
}

fn parse_styles_xml(xml: &[u8], limits: XlsxLimits) -> Result<Vec<Option<u8>>, XlsxError> {
    let mut reader = Reader::from_reader(xml);
    let mut buf = Vec::new();
    let mut depth = 0usize;
    let mut custom_fmts: HashMap<u32, String> = HashMap::new();
    let mut cell_xfs_num_fmt_ids: Vec<u32> = Vec::new();
    let mut in_cell_xfs = false;

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::DocType(_)) => return Err(XlsxError::UnsafeDtdOrEntity),
            Ok(Event::GeneralRef(r)) => {
                let _ = resolve_general_ref(&r)?;
            }
            Ok(Event::Start(e)) => {
                check_depth(&mut depth, limits.max_xml_depth)?;
                let qn = e.name();
                let tag = local_name_str(qn.as_ref());
                if tag == "cellXfs" {
                    in_cell_xfs = true;
                } else if tag == "numFmt" {
                    record_num_fmt(&e, &mut custom_fmts);
                } else if in_cell_xfs && tag == "xf" {
                    cell_xfs_num_fmt_ids.push(extract_num_fmt_id(&e));
                }
            }
            Ok(Event::Empty(e)) => {
                if depth + 1 > limits.max_xml_depth {
                    return Err(XlsxError::XmlDepthExceeded {
                        depth: depth + 1,
                        limit: limits.max_xml_depth,
                    });
                }
                let qn = e.name();
                let tag = local_name_str(qn.as_ref());
                if tag == "numFmt" {
                    record_num_fmt(&e, &mut custom_fmts);
                } else if in_cell_xfs && tag == "xf" {
                    cell_xfs_num_fmt_ids.push(extract_num_fmt_id(&e));
                }
            }
            Ok(Event::End(e)) => {
                depth = depth.saturating_sub(1);
                if local_name_str(e.name().as_ref()) == "cellXfs" {
                    in_cell_xfs = false;
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => return Err(XlsxError::XmlParse(e.to_string())),
            _ => {}
        }
        buf.clear();
    }

    let out = cell_xfs_num_fmt_ids
        .into_iter()
        .map(|fmt_id| {
            if let Some(code) = custom_fmts.get(&fmt_id) {
                infer_format_decimals(code)
            } else {
                builtin_num_fmt_decimals(fmt_id)
            }
        })
        .collect();
    Ok(out)
}

fn record_num_fmt(e: &quick_xml::events::BytesStart<'_>, map: &mut HashMap<u32, String>) {
    let mut id: Option<u32> = None;
    let mut code: Option<String> = None;
    for attr in e.attributes().flatten() {
        let key = local_name_str(attr.key.as_ref());
        if let Ok(val) = attr.normalized_value(XmlVersion::Implicit1_0) {
            if key == "numFmtId" {
                id = val.parse::<u32>().ok();
            } else if key == "formatCode" {
                code = Some(val.into_owned());
            }
        }
    }
    if let (Some(id), Some(code)) = (id, code) {
        map.insert(id, code);
    }
}

fn extract_num_fmt_id(e: &quick_xml::events::BytesStart<'_>) -> u32 {
    for attr in e.attributes().flatten() {
        if local_name_str(attr.key.as_ref()) == "numFmtId"
            && let Ok(val) = attr.normalized_value(XmlVersion::Implicit1_0)
            && let Ok(id) = val.parse::<u32>()
        {
            return id;
        }
    }
    0
}

fn builtin_num_fmt_decimals(id: u32) -> Option<u8> {
    match id {
        1 | 3 => Some(0),
        2 | 4 => Some(2),
        // Percentage formats multiply stored fraction by 100 (+2 decimal places on stored value)
        9 => Some(2),
        10 => Some(4),
        // Scientific notation (id 11 = "0.00E+00") does not map to a fixed decimal place
        _ => None,
    }
}

fn infer_format_decimals(code: &str) -> Option<u8> {
    let first_section = code.split(';').next().unwrap_or(code);
    // Strip quoted text and bracketed locale/color blocks
    let mut cleaned = String::with_capacity(first_section.len());
    let mut in_quotes = false;
    let mut in_brackets = false;
    let mut prev_backslash = false;
    for ch in first_section.chars() {
        if prev_backslash {
            prev_backslash = false;
            continue;
        }
        if ch == '\\' {
            prev_backslash = true;
            continue;
        }
        if ch == '"' {
            in_quotes = !in_quotes;
            continue;
        }
        if in_quotes {
            continue;
        }
        if ch == '[' {
            in_brackets = true;
            continue;
        }
        if ch == ']' {
            in_brackets = false;
            continue;
        }
        if !in_brackets {
            cleaned.push(ch);
        }
    }

    if cleaned.eq_ignore_ascii_case("General") || cleaned.contains('@') {
        return None;
    }
    // Exclude scientific notation and date/time formats
    if cleaned.contains('E') || cleaned.contains('e') {
        return None;
    }
    let lower = cleaned.to_ascii_lowercase();
    if lower.contains('y') || lower.contains('m') || lower.contains('d') || lower.contains('h') {
        return None;
    }
    if !cleaned.contains('0') && !cleaned.contains('#') {
        return None;
    }
    let is_percent = cleaned.contains('%');
    let base_decs = if let Some((_, frac)) = cleaned.split_once('.') {
        frac.chars()
            .take_while(|&c| matches!(c, '0' | '#' | '?'))
            .count()
            .min(15) as u8
    } else {
        0
    };
    let eff = if is_percent {
        base_decs.saturating_add(2).min(15)
    } else {
        base_decs
    };
    Some(eff)
}

fn parse_calc_chain(xml: &[u8], limits: XlsxLimits) -> Result<CalcChainSummary, XlsxError> {
    let mut reader = Reader::from_reader(xml);
    let mut buf = Vec::new();
    let mut depth = 0usize;
    let mut summary = CalcChainSummary {
        present: true,
        entry_count: 0,
        out_of_order_jumps: 0,
    };
    let mut current_sheet_id = 1u32;
    let mut last_pos_per_sheet: HashMap<u32, (u32, u16)> = HashMap::new();

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::DocType(_)) => return Err(XlsxError::UnsafeDtdOrEntity),
            Ok(Event::GeneralRef(r)) => {
                let _ = resolve_general_ref(&r)?;
            }
            Ok(Event::Start(e)) => {
                check_depth(&mut depth, limits.max_xml_depth)?;
                handle_calc_entry(
                    &e,
                    &mut current_sheet_id,
                    &mut last_pos_per_sheet,
                    &mut summary,
                );
            }
            Ok(Event::Empty(e)) => {
                if depth + 1 > limits.max_xml_depth {
                    return Err(XlsxError::XmlDepthExceeded {
                        depth: depth + 1,
                        limit: limits.max_xml_depth,
                    });
                }
                handle_calc_entry(
                    &e,
                    &mut current_sheet_id,
                    &mut last_pos_per_sheet,
                    &mut summary,
                );
            }
            Ok(Event::End(_)) => depth = depth.saturating_sub(1),
            Ok(Event::Eof) => break,
            Err(e) => return Err(XlsxError::XmlParse(e.to_string())),
            _ => {}
        }
        buf.clear();
    }

    Ok(summary)
}

fn handle_calc_entry(
    e: &quick_xml::events::BytesStart<'_>,
    current_sheet_id: &mut u32,
    last_pos_per_sheet: &mut HashMap<u32, (u32, u16)>,
    summary: &mut CalcChainSummary,
) {
    if local_name_str(e.name().as_ref()) != "c" {
        return;
    }
    let mut cell_ref: Option<(u32, u16)> = None;
    for attr in e.attributes().flatten() {
        let key = local_name_str(attr.key.as_ref());
        if let Ok(val) = attr.normalized_value(XmlVersion::Implicit1_0) {
            if key == "i" {
                if let Ok(sid) = val.parse::<u32>() {
                    *current_sheet_id = sid;
                }
            } else if key == "r" {
                cell_ref = parse_cell_ref(&val);
            }
        }
    }
    summary.entry_count = summary.entry_count.saturating_add(1);
    if let Some(pos) = cell_ref {
        if let Some(&prev) = last_pos_per_sheet.get(current_sheet_id)
            && pos < prev
        {
            summary.out_of_order_jumps = summary.out_of_order_jumps.saturating_add(1);
        }
        last_pos_per_sheet.insert(*current_sheet_id, pos);
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum CellTypeTag {
    Number,
    SharedString,
    InlineString,
    Bool,
    Str,
    Error,
}

#[allow(clippy::too_many_arguments)]
fn parse_worksheet_xml(
    xml: &[u8],
    sheet_idx: u32,
    shared_strings: &[String],
    style_decimals: &[Option<u8>],
    limits: XlsxLimits,
    total_cells: &mut usize,
    cells: &mut BTreeMap<(u32, u16), XlsxCell>,
    volatile_formulas: &mut Vec<VolatileFormulaHit>,
    precision_masks: &mut Vec<PrecisionMaskHit>,
) -> Result<(), XlsxError> {
    let mut reader = Reader::from_reader(xml);
    let mut buf = Vec::new();
    let mut depth = 0usize;

    let mut cur_row: u32 = 0;
    let mut next_row: u32 = 0;
    let mut cur_col_auto: u16 = 0;
    let mut in_cell = false;
    let mut cell_coord: (u32, u16) = (0, 0);
    let mut cell_type = CellTypeTag::Number;
    let mut cell_style: Option<u32> = None;

    let mut in_v = false;
    let mut in_f = false;
    let mut in_is = false;
    let mut in_t = false;
    let mut in_rph = false;

    let mut v_buf = String::new();
    let mut f_buf = String::new();
    let mut is_buf = String::new();

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::DocType(_)) => return Err(XlsxError::UnsafeDtdOrEntity),
            Ok(Event::Start(e)) => {
                check_depth(&mut depth, limits.max_xml_depth)?;
                let qn = e.name();
                let tag = local_name_str(qn.as_ref());
                if tag == "row" {
                    cur_col_auto = 0;
                    let mut explicit_r = None;
                    for attr in e.attributes().flatten() {
                        if local_name_str(attr.key.as_ref()) == "r"
                            && let Ok(val) = attr.normalized_value(XmlVersion::Implicit1_0)
                            && let Ok(r1) = val.parse::<u32>()
                        {
                            explicit_r = Some(r1.saturating_sub(1));
                        }
                    }
                    cur_row = explicit_r.unwrap_or(next_row);
                    next_row = cur_row.saturating_add(1);
                } else if tag == "c" {
                    in_cell = true;
                    in_rph = false;
                    cell_type = CellTypeTag::Number;
                    cell_style = None;
                    v_buf.clear();
                    f_buf.clear();
                    is_buf.clear();

                    let mut parsed_coord = None;
                    for attr in e.attributes().flatten() {
                        let key = local_name_str(attr.key.as_ref());
                        if let Ok(val) = attr.normalized_value(XmlVersion::Implicit1_0) {
                            if key == "r" {
                                parsed_coord = parse_cell_ref(&val);
                            } else if key == "s" {
                                cell_style = val.parse::<u32>().ok();
                            } else if key == "t" {
                                cell_type = match val.as_ref() {
                                    "s" => CellTypeTag::SharedString,
                                    "inlineStr" => CellTypeTag::InlineString,
                                    "b" => CellTypeTag::Bool,
                                    "str" => CellTypeTag::Str,
                                    "e" => CellTypeTag::Error,
                                    _ => CellTypeTag::Number,
                                };
                            }
                        }
                    }
                    cell_coord = match parsed_coord {
                        Some(coord) => {
                            cur_row = coord.0;
                            next_row = cur_row.saturating_add(1);
                            cur_col_auto = coord.1.saturating_add(1);
                            coord
                        }
                        None => {
                            let coord = (cur_row, cur_col_auto);
                            cur_col_auto = cur_col_auto.saturating_add(1);
                            coord
                        }
                    };
                } else if in_cell && tag == "v" {
                    in_v = true;
                } else if in_cell && tag == "f" {
                    in_f = true;
                } else if in_cell && tag == "is" {
                    in_is = true;
                } else if in_cell && in_is && tag == "rPh" {
                    in_rph = true;
                } else if in_cell && in_is && !in_rph && tag == "t" {
                    in_t = true;
                }
            }
            Ok(Event::Empty(e)) => {
                if depth + 1 > limits.max_xml_depth {
                    return Err(XlsxError::XmlDepthExceeded {
                        depth: depth + 1,
                        limit: limits.max_xml_depth,
                    });
                }
                let qn = e.name();
                let tag = local_name_str(qn.as_ref());
                if tag == "row" {
                    let mut explicit_r = None;
                    for attr in e.attributes().flatten() {
                        if local_name_str(attr.key.as_ref()) == "r"
                            && let Ok(val) = attr.normalized_value(XmlVersion::Implicit1_0)
                            && let Ok(r1) = val.parse::<u32>()
                        {
                            explicit_r = Some(r1.saturating_sub(1));
                        }
                    }
                    cur_row = explicit_r.unwrap_or(next_row);
                    next_row = cur_row.saturating_add(1);
                    cur_col_auto = 0;
                } else if tag == "c" {
                    *total_cells = total_cells.saturating_add(1);
                    if *total_cells > limits.max_xlsx_cells {
                        return Err(XlsxError::TooManyCells {
                            count: *total_cells,
                            limit: limits.max_xlsx_cells,
                        });
                    }
                    let mut parsed_coord = None;
                    for attr in e.attributes().flatten() {
                        if local_name_str(attr.key.as_ref()) == "r"
                            && let Ok(val) = attr.normalized_value(XmlVersion::Implicit1_0)
                        {
                            parsed_coord = parse_cell_ref(&val);
                        }
                    }
                    if let Some(coord) = parsed_coord {
                        cur_row = coord.0;
                        next_row = cur_row.saturating_add(1);
                        cur_col_auto = coord.1.saturating_add(1);
                    } else {
                        cur_col_auto = cur_col_auto.saturating_add(1);
                    }
                }
            }
            Ok(Event::Text(t)) if in_cell => {
                let s = t.xml10_content();
                if in_v {
                    v_buf.push_str(&s);
                } else if in_f {
                    f_buf.push_str(&s);
                } else if in_is && in_t && !in_rph {
                    is_buf.push_str(&s);
                }
            }
            Ok(Event::CData(c)) if in_cell => {
                let s: &str = &c;
                if in_v {
                    v_buf.push_str(s);
                } else if in_f {
                    f_buf.push_str(s);
                } else if in_is && in_t && !in_rph {
                    is_buf.push_str(s);
                }
            }
            Ok(Event::GeneralRef(r)) => {
                let resolved = resolve_general_ref(&r)?;
                if in_cell {
                    if in_v {
                        v_buf.push_str(&resolved);
                    } else if in_f {
                        f_buf.push_str(&resolved);
                    } else if in_is && in_t && !in_rph {
                        is_buf.push_str(&resolved);
                    }
                }
            }
            Ok(Event::End(e)) => {
                depth = depth.saturating_sub(1);
                let qn = e.name();
                let tag = local_name_str(qn.as_ref());
                if tag == "v" {
                    in_v = false;
                } else if tag == "f" {
                    in_f = false;
                } else if tag == "t" {
                    in_t = false;
                } else if tag == "rPh" {
                    in_rph = false;
                } else if tag == "is" {
                    in_is = false;
                    in_rph = false;
                } else if tag == "row" {
                    next_row = cur_row.saturating_add(1);
                } else if tag == "c" && in_cell {
                    in_cell = false;
                    in_rph = false;
                    *total_cells = total_cells.saturating_add(1);
                    if *total_cells > limits.max_xlsx_cells {
                        return Err(XlsxError::TooManyCells {
                            count: *total_cells,
                            limit: limits.max_xlsx_cells,
                        });
                    }

                    let formula = if f_buf.trim().is_empty() {
                        None
                    } else {
                        let f_str = f_buf.trim().to_owned();
                        if let Some(kind) = detect_volatile_formula(&f_str) {
                            volatile_formulas.push(VolatileFormulaHit {
                                sheet_idx,
                                row: cell_coord.0,
                                col: cell_coord.1,
                                kind,
                            });
                        }
                        Some(f_str)
                    };

                    let value = match cell_type {
                        CellTypeTag::SharedString => v_buf
                            .trim()
                            .parse::<usize>()
                            .ok()
                            .and_then(|i| shared_strings.get(i))
                            .map(|s| CellValue::Text(s.clone()))
                            .unwrap_or(CellValue::Empty),
                        CellTypeTag::InlineString => {
                            if is_buf.is_empty() {
                                CellValue::Empty
                            } else {
                                CellValue::Text(is_buf.clone())
                            }
                        }
                        CellTypeTag::Str => {
                            if v_buf.is_empty() {
                                CellValue::Empty
                            } else {
                                CellValue::Text(v_buf.clone())
                            }
                        }
                        CellTypeTag::Bool => match v_buf.trim() {
                            "1" | "true" | "TRUE" => CellValue::Bool(true),
                            "0" | "false" | "FALSE" => CellValue::Bool(false),
                            _ => CellValue::Empty,
                        },
                        CellTypeTag::Error => CellValue::Empty,
                        CellTypeTag::Number => {
                            if let Some((val, prec, stored_dec)) =
                                parse_numeric_literal(v_buf.trim())
                            {
                                // Check precision masking via custom display format, filtering out
                                // IEEE-754 representation artifacts such as 0.1 + 0.2 = 0.30000000000000004.
                                if let Some(s_idx) = cell_style
                                    && let Some(Some(disp_dec)) =
                                        style_decimals.get(s_idx as usize).copied()
                                    && stored_dec >= 6
                                    && disp_dec <= 2
                                    && stored_dec >= disp_dec.saturating_add(4)
                                {
                                    let scale = 10.0_f64.powi(i32::from(disp_dec));
                                    let scaled = val * scale;
                                    if scaled.is_finite()
                                        && (scaled.round() - scaled).abs() > 1e-9
                                    {
                                        precision_masks.push(PrecisionMaskHit {
                                            sheet_idx,
                                            row: cell_coord.0,
                                            col: cell_coord.1,
                                            display_decimals: disp_dec,
                                            stored_decimals: stored_dec,
                                        });
                                    }
                                }
                                CellValue::Number {
                                    value: val,
                                    precision_exp: prec,
                                    stored_decimals: stored_dec,
                                }
                            } else {
                                CellValue::Empty
                            }
                        }
                    };

                    if !matches!(value, CellValue::Empty) || formula.is_some() {
                        cells.insert(
                            cell_coord,
                            XlsxCell {
                                value,
                                formula,
                                style_idx: cell_style,
                            },
                        );
                    }
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => return Err(XlsxError::XmlParse(e.to_string())),
            _ => {}
        }
        buf.clear();
    }

    Ok(())
}

/// Parses an Excel A1 cell reference (e.g. `"A1"` -> `(0, 0)`, `"XFD1048576"` -> `(1_048_575, 16_383)`).
#[must_use]
pub fn parse_cell_ref(r: &str) -> Option<(u32, u16)> {
    let bytes = r.trim().as_bytes();
    let mut i = 0usize;
    let mut col: u32 = 0;
    while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
        let d = u32::from(bytes[i].to_ascii_uppercase() - b'A') + 1;
        col = col.checked_mul(26)?.checked_add(d)?;
        i += 1;
    }
    if col == 0 || i >= bytes.len() {
        return None;
    }
    let col_0 = u16::try_from(col - 1).ok()?;
    let row_1: u32 = r.trim()[i..].parse().ok()?;
    if row_1 == 0 {
        return None;
    }
    Some((row_1 - 1, col_0))
}

fn detect_volatile_formula(formula: &str) -> Option<VolatileKind> {
    let upper = formula.to_ascii_uppercase();
    // Tokenize identifiers followed by '(' so column names like BRAND() aren't false positives
    let bytes = upper.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let start = i;
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'.')
            {
                i += 1;
            }
            let ident = &upper[start..i];
            let stripped = ident.strip_prefix("_XLFN.").unwrap_or(ident);
            let mut j = i;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'(' {
                match stripped {
                    "RAND" => return Some(VolatileKind::Rand),
                    "RANDBETWEEN" => return Some(VolatileKind::RandBetween),
                    "RANDARRAY" => return Some(VolatileKind::RandArray),
                    _ => {}
                }
            }
        } else {
            i += 1;
        }
    }
    None
}

fn extract_sheet_columns(
    sheet_idx: u32,
    cells: &BTreeMap<(u32, u16), XlsxCell>,
    style_decimals: &[Option<u8>],
    sheet_sim: bool,
) -> Vec<NumericColumn> {
    // Group sparse cells by column index in row order
    let mut by_col: BTreeMap<u16, Vec<(u32, &XlsxCell)>> = BTreeMap::new();
    for (&(row, col), cell) in cells {
        by_col.entry(col).or_default().push((row, cell));
    }

    let mut out = Vec::new();
    for (col, entries) in by_col {
        let mut col_sim = sheet_sim;
        let mut values = Vec::new();
        let mut precs = Vec::new();

        for (row, cell) in entries {
            match &cell.value {
                CellValue::Text(s) if row <= 1 => {
                    if has_simulation_label(s) {
                        col_sim = true;
                    }
                }
                CellValue::Number {
                    value,
                    precision_exp,
                    stored_decimals,
                } => {
                    // When Excel/openpyxl stores `50.20` as float `50.2` with format `0.00`,
                    // honor the format's finer decimal precision so trailing zeros are preserved.
                    let eff_prec = if let Some(s_idx) = cell.style_idx
                        && let Some(Some(disp_dec)) =
                            style_decimals.get(s_idx as usize).copied()
                        && *stored_decimals <= disp_dec
                    {
                        -i16::from(disp_dec)
                    } else {
                        *precision_exp
                    };
                    values.push(*value);
                    precs.push(eff_prec);
                }
                _ => {}
            }
        }

        if values.len() >= MIN_COLUMN_LEN {
            out.push(NumericColumn {
                col_idx: u32::from(col),
                sheet_idx,
                values,
                precision_exps: precs,
                is_simulation_labeled: col_sim,
            });
        }
    }
    out
}

fn has_simulation_label(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    for kw in [
        "simulation",
        "simulated",
        "synthetic",
        "monte carlo",
        "benchmark",
        "toy_data",
        "toy data",
        "mock_data",
        "mock data",
    ] {
        if lower.contains(kw) {
            return true;
        }
    }
    false
}

/// Parses a decimal/scientific literal, returning `(value, precision_exp, stored_decimals)`.
fn parse_numeric_literal(raw: &str) -> Option<(f64, i16, u8)> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let val: f64 = s.parse().ok()?;
    if !val.is_finite() {
        return None;
    }

    let unsigned = s.strip_prefix(['+', '-']).unwrap_or(s);
    let (mantissa, exp_part) = match unsigned.split_once(['e', 'E']) {
        Some((m, e)) => (m, e.parse::<i16>().ok()?),
        None => (unsigned, 0i16),
    };
    let frac_len = match mantissa.split_once('.') {
        Some((_, f)) => f.bytes().filter(u8::is_ascii_digit).count(),
        None => 0,
    };
    let stored_dec = frac_len.min(255) as u8;
    let prec_exp = exp_part.saturating_sub(i16::try_from(frac_len).unwrap_or(15));
    Some((val, prec_exp, stored_dec))
}

fn parse_delimited_line(line: &str, delim: u8) -> Vec<String> {
    let bytes = line.as_bytes();
    let mut out = Vec::new();
    let mut cur = Vec::new();
    let mut i = 0usize;
    let mut in_quotes = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_quotes {
            if b == b'"' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                    cur.push(b'"');
                    i += 2;
                    continue;
                }
                in_quotes = false;
            } else {
                cur.push(b);
            }
        } else if b == b'"' && cur.is_empty() {
            in_quotes = true;
        } else if b == delim {
            out.push(String::from_utf8_lossy(&cur).into_owned());
            cur.clear();
        } else {
            cur.push(b);
        }
        i += 1;
    }
    out.push(String::from_utf8_lossy(&cur).into_owned());
    out
}
