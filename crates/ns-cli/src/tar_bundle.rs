//! Pure-Rust bounded POSIX/GNU `.tar` & `.tar.gz`/`.tgz` reader and [`ArticleBundle`] loader.
//!
//! Security & Structural Invariants:
//! - Zero `unsafe`, zero panics, zero external `tar` crates.
//! - Auto-detects gzip magic (`0x1F 0x8B`) and wraps in `flate2::read::MultiGzDecoder`
//!   (supporting concatenated multi-member gzip streams).
//! - Parses POSIX `ustar` 512-byte headers (octal & base-256 sizes, prefix `345..500`),
//!   GNU LongName (`'L'`), and PAX extended headers (`'x'` `path=` / `size=`).
//! - Enforces strict hard caps (`DEFAULT_MAX_MEMBER_BYTES = 256 MiB`,
//!   `DEFAULT_MAX_TOTAL_BYTES = 512 MiB`, `DEFAULT_MAX_MEMBERS = 256`) via `Read::take`
//!   so tar bombs and gzip bombs can never exhaust memory.

use std::fs::{self, File};
use std::io::{self, BufReader, Cursor, Read};
use std::path::{Path, PathBuf};

use flate2::read::MultiGzDecoder;

use crate::{InputKind, classify_input, doc_display_label};

/// Hard cap per extracted bundle member (`256 MiB`).
pub const DEFAULT_MAX_MEMBER_BYTES: usize = 256 * 1024 * 1024;
/// Hard cap on cumulative payload bytes processed from a single bundle (`512 MiB`).
pub const DEFAULT_MAX_TOTAL_BYTES: usize = 512 * 1024 * 1024;
/// Hard cap on regular file members inspected in a single bundle (`256`).
pub const DEFAULT_MAX_MEMBERS: usize = 256;

const TAR_BLOCK_SIZE: usize = 512;
const MAX_META_HEADER_BYTES: usize = 64 * 1024;
const MAX_SKIPPED_ENTRIES: usize = 4_096;

/// One extracted or loaded file belonging to an [`ArticleBundle`].
#[derive(Clone, Debug)]
pub struct BundleMember {
    pub name: String,
    pub kind: InputKind,
    pub bytes: Vec<u8>,
}

/// Co-located article bundle (`JATS XML` + `PDF` + tabular supplements `.xlsx`/`.csv`/`.tsv`).
#[derive(Clone, Debug)]
pub struct ArticleBundle {
    pub bundle_label: String,
    pub jats_xml: Option<BundleMember>,
    pub pdf: Option<BundleMember>,
    pub tabular: Vec<BundleMember>,
}

impl ArticleBundle {
    /// Returns `true` when the bundle contains at least one supported article or tabular member.
    #[must_use]
    pub fn has_any_member(&self) -> bool {
        self.jats_xml.is_some() || self.pdf.is_some() || !self.tabular.is_empty()
    }
}

/// Returns `true` if `path` has a `.tar`, `.tar.gz`, or `.tgz` filename suffix (case-insensitive).
#[must_use]
pub fn is_tar_archive_path(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let lc = name.to_ascii_lowercase();
    lc.ends_with(".tar.gz") || lc.ends_with(".tgz") || lc.ends_with(".tar")
}

fn member_basename(name: &str) -> &str {
    let trimmed = name.trim_end_matches('/');
    trimmed
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(trimmed)
}

fn should_ignore_member_name(name: &str) -> bool {
    if name.is_empty() {
        return true;
    }
    if name
        .split(['/', '\\'])
        .any(|seg| seg.eq_ignore_ascii_case("__MACOSX") || seg.starts_with("._"))
    {
        return true;
    }
    let base_lc = member_basename(name).to_ascii_lowercase();
    base_lc.starts_with("._")
        || matches!(
            base_lc.as_str(),
            "meta.xml" | "metadata.xml" | "manifest.xml" | "[content_types].xml"
        )
}

fn classify_member_by_name(name: &str) -> InputKind {
    if should_ignore_member_name(name) {
        return InputKind::Unsupported;
    }
    let ext = Path::new(member_basename(name))
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    match ext.as_deref() {
        Some("pdf") => InputKind::Pdf,
        Some("nxml" | "xml" | "jats" | "tei") => InputKind::JatsXml,
        Some("csv") => InputKind::Csv,
        Some("tsv") => InputKind::Tsv,
        Some("xlsx") => InputKind::Xlsx,
        _ => InputKind::Unsupported,
    }
}

fn is_supplementary_pdf_name(name: &str) -> bool {
    let base_lc = member_basename(name).to_ascii_lowercase();
    base_lc.contains("supp")
        || base_lc.contains("supporting")
        || base_lc.contains("appendix")
        || base_lc.contains("moesm")
        || base_lc.contains("additional_file")
        || base_lc.contains("additional file")
        || base_lc.contains("_s1")
        || base_lc.contains("_s2")
        || base_lc.starts_with("s1_")
        || base_lc.starts_with("s2_")
}

fn is_nxml_name(name: &str) -> bool {
    Path::new(member_basename(name))
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("nxml"))
}

fn assemble_article_bundle(label: String, members: Vec<BundleMember>) -> ArticleBundle {
    let mut xml_cands: Vec<BundleMember> = Vec::new();
    let mut pdf_cands: Vec<BundleMember> = Vec::new();
    let mut tabular: Vec<BundleMember> = Vec::new();

    for m in members {
        if should_ignore_member_name(&m.name) {
            continue;
        }
        match m.kind {
            InputKind::JatsXml => xml_cands.push(m),
            InputKind::Pdf => pdf_cands.push(m),
            InputKind::Csv | InputKind::Tsv | InputKind::Xlsx => tabular.push(m),
            InputKind::Unsupported => {}
        }
    }

    // Select primary JATS XML: prefer `.nxml` over other XML extensions, then largest, then name.
    xml_cands.sort_by(|a, b| {
        is_nxml_name(&b.name)
            .cmp(&is_nxml_name(&a.name))
            .then_with(|| b.bytes.len().cmp(&a.bytes.len()))
            .then_with(|| a.name.cmp(&b.name))
    });
    let jats_xml = xml_cands.into_iter().next();

    // Select primary PDF: prefer non-supplementary PDFs, then largest, then lexicographical name.
    pdf_cands.sort_by(|a, b| {
        is_supplementary_pdf_name(&a.name)
            .cmp(&is_supplementary_pdf_name(&b.name))
            .then_with(|| b.bytes.len().cmp(&a.bytes.len()))
            .then_with(|| a.name.cmp(&b.name))
    });
    let pdf = pdf_cands.into_iter().next();

    tabular.sort_by(|a, b| a.name.cmp(&b.name));

    ArticleBundle {
        bundle_label: label,
        jats_xml,
        pdf,
        tabular,
    }
}

// ============================================================================
// Pure-Rust Bounded POSIX / GNU / PAX TAR Reader
// ============================================================================

fn read_exact_or_eof<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<bool, String> {
    let mut filled = 0usize;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => {
                if filled == 0 {
                    return Ok(false);
                }
                return Err("truncated tar header block".to_owned());
            }
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("tar read error: {e}")),
        }
    }
    Ok(true)
}

fn read_exact_bounded<R: Read>(reader: &mut R, len: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(len.min(1024 * 1024));
    let n = reader
        .by_ref()
        .take(len as u64)
        .read_to_end(&mut out)
        .map_err(|e| format!("tar member read error: {e}"))?;
    if n != len {
        return Err(format!(
            "truncated tar member payload: expected {len} bytes, got {n}"
        ));
    }
    Ok(out)
}

fn skip_exact_bounded<R: Read>(reader: &mut R, len: u64) -> Result<(), String> {
    if len == 0 {
        return Ok(());
    }
    let skipped = io::copy(&mut reader.by_ref().take(len), &mut io::sink())
        .map_err(|e| format!("tar skip error: {e}"))?;
    if skipped != len {
        return Err(format!(
            "truncated tar stream while skipping payload: expected {len} bytes, got {skipped}"
        ));
    }
    Ok(())
}

fn tar_padding(size: u64) -> u64 {
    let rem = size % (TAR_BLOCK_SIZE as u64);
    if rem == 0 {
        0
    } else {
        (TAR_BLOCK_SIZE as u64) - rem
    }
}

fn parse_tar_octal(field: &[u8]) -> Result<u64, String> {
    let trimmed = field
        .iter()
        .copied()
        .skip_while(|&b| b == b' ' || b == 0)
        .take_while(|&b| b != 0 && b != b' ')
        .collect::<Vec<u8>>();
    if trimmed.is_empty() {
        return Ok(0);
    }
    let s = std::str::from_utf8(&trimmed)
        .map_err(|_| "invalid UTF-8 in tar octal header field".to_owned())?;
    u64::from_str_radix(s, 8).map_err(|_| format!("invalid octal value in tar header: '{s}'"))
}

fn parse_tar_size(field: &[u8]) -> Result<u64, String> {
    if field.is_empty() {
        return Ok(0);
    }
    // GNU / POSIX base-256 extension (high bit set on first byte)
    if (field[0] & 0x80) != 0 {
        if (field[0] & 0x40) != 0 {
            return Err("negative base-256 tar member size rejected".to_owned());
        }
        let mut acc: u128 = u128::from(field[0] & 0x7F);
        for &b in &field[1..] {
            acc = (acc << 8) | u128::from(b);
            if acc > u128::from(u64::MAX) {
                return Err("base-256 tar member size overflows u64".to_owned());
            }
        }
        return u64::try_from(acc)
            .map_err(|_| "base-256 tar member size overflows u64".to_owned());
    }
    parse_tar_octal(field)
}

fn verify_tar_checksum(hdr: &[u8; TAR_BLOCK_SIZE]) -> Result<(), String> {
    let expected = parse_tar_octal(&hdr[148..156])?;
    let mut unsigned_sum: u64 = 0;
    let mut signed_sum: i64 = 0;
    for (idx, &b) in hdr.iter().enumerate() {
        let effective = if (148..156).contains(&idx) { b' ' } else { b };
        unsigned_sum = unsigned_sum.wrapping_add(u64::from(effective));
        signed_sum = signed_sum.wrapping_add(i64::from(effective as i8));
    }
    if expected == unsigned_sum
        || (signed_sum >= 0 && expected == signed_sum as u64)
    {
        Ok(())
    } else {
        Err(format!(
            "corrupt tar header checksum: header={expected}, computed={unsigned_sum}"
        ))
    }
}

fn extract_nul_string(slice: &[u8]) -> String {
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..end]).into_owned()
}

fn parse_pax_records(data: &[u8]) -> (Option<String>, Option<u64>) {
    let mut path_override: Option<String> = None;
    let mut size_override: Option<u64> = None;
    let mut pos = 0usize;

    while pos < data.len() {
        let rest = &data[pos..];
        let Some(sp_rel) = rest.iter().position(|&b| b == b' ') else {
            break;
        };
        let Ok(len_str) = std::str::from_utf8(&rest[..sp_rel]) else {
            break;
        };
        let Ok(rec_len) = len_str.parse::<usize>() else {
            break;
        };
        if rec_len <= sp_rel + 1 || pos.saturating_add(rec_len) > data.len() {
            break;
        }
        let body = &rest[(sp_rel + 1)..rec_len];
        let body = body.strip_suffix(b"\n").unwrap_or(body);
        if let Some(eq) = body.iter().position(|&b| b == b'=') {
            let key = &body[..eq];
            let val = &body[(eq + 1)..];
            if key == b"path" {
                path_override = Some(String::from_utf8_lossy(val).into_owned());
            } else if key == b"size"
                && let Ok(s) = std::str::from_utf8(val)
                && let Ok(parsed) = s.trim().parse::<u64>()
            {
                size_override = Some(parsed);
            }
        }
        pos += rec_len;
    }

    (path_override, size_override)
}

fn parse_tar_stream<R: Read>(
    mut reader: R,
    label: String,
    max_member_bytes: usize,
    max_total_bytes: usize,
    max_members: usize,
) -> Result<ArticleBundle, String> {
    let mut members: Vec<BundleMember> = Vec::new();
    let mut total_payload_bytes: usize = 0;
    let mut regular_count: usize = 0;
    let mut total_entries_seen: usize = 0;
    let mut zero_blocks: u8 = 0;

    let mut gnu_long_name: Option<String> = None;
    let mut pax_path: Option<String> = None;
    let mut pax_size: Option<u64> = None;

    let mut hdr = [0u8; TAR_BLOCK_SIZE];
    while read_exact_or_eof(&mut reader, &mut hdr)? {
        if hdr.iter().all(|&b| b == 0) {
            zero_blocks = zero_blocks.saturating_add(1);
            if zero_blocks >= 2 {
                break;
            }
            continue;
        }
        zero_blocks = 0;

        total_entries_seen = total_entries_seen.saturating_add(1);
        if total_entries_seen > MAX_SKIPPED_ENTRIES {
            return Err(format!(
                "tar archive exceeds hard entry limit of {MAX_SKIPPED_ENTRIES}"
            ));
        }

        verify_tar_checksum(&hdr)?;
        let raw_size = parse_tar_size(&hdr[124..136])?;
        let typeflag = hdr[156];

        match typeflag {
            // GNU LongName ('L'): payload is NUL-terminated path override for next entry
            b'L' => {
                let sz = usize::try_from(raw_size)
                    .map_err(|_| "GNU LongName size overflows usize".to_owned())?;
                if sz > MAX_META_HEADER_BYTES {
                    return Err(format!(
                        "GNU LongName header ({sz} bytes) exceeds cap {MAX_META_HEADER_BYTES}"
                    ));
                }
                let data = read_exact_bounded(&mut reader, sz)?;
                skip_exact_bounded(&mut reader, tar_padding(raw_size))?;
                gnu_long_name = Some(extract_nul_string(&data));
                continue;
            }
            // GNU LongLink ('K'): skip link target override
            b'K' => {
                let sz = usize::try_from(raw_size)
                    .map_err(|_| "GNU LongLink size overflows usize".to_owned())?;
                if sz > MAX_META_HEADER_BYTES {
                    return Err(format!(
                        "GNU LongLink header ({sz} bytes) exceeds cap {MAX_META_HEADER_BYTES}"
                    ));
                }
                skip_exact_bounded(&mut reader, raw_size.saturating_add(tar_padding(raw_size)))?;
                continue;
            }
            // PAX extended header for next entry ('x') or global ('g')
            b'x' | b'g' => {
                let sz = usize::try_from(raw_size)
                    .map_err(|_| "PAX header size overflows usize".to_owned())?;
                if sz > MAX_META_HEADER_BYTES {
                    return Err(format!(
                        "PAX extended header ({sz} bytes) exceeds cap {MAX_META_HEADER_BYTES}"
                    ));
                }
                let data = read_exact_bounded(&mut reader, sz)?;
                skip_exact_bounded(&mut reader, tar_padding(raw_size))?;
                if typeflag == b'x' {
                    let (p, s) = parse_pax_records(&data);
                    if p.is_some() {
                        pax_path = p;
                    }
                    if s.is_some() {
                        pax_size = s;
                    }
                }
                continue;
            }
            _ => {}
        }

        let effective_size = pax_size.take().unwrap_or(raw_size);
        let entry_name = if let Some(p) = pax_path.take() {
            let _ = gnu_long_name.take();
            p
        } else if let Some(ln) = gnu_long_name.take() {
            ln
        } else {
            let name_part = extract_nul_string(&hdr[0..100]);
            let prefix_part = extract_nul_string(&hdr[345..500]);
            if prefix_part.is_empty() {
                name_part
            } else {
                format!("{prefix_part}/{name_part}")
            }
        };

        let is_regular = typeflag == b'0' || typeflag == 0;
        if !is_regular {
            // Skip directories, symlinks, hardlinks, FIFOs, device nodes, etc.
            let sz_usize = usize::try_from(effective_size).unwrap_or(usize::MAX);
            if total_payload_bytes.saturating_add(sz_usize) > max_total_bytes {
                return Err(format!(
                    "tar archive payload exceeds hard total cap of {max_total_bytes} bytes"
                ));
            }
            total_payload_bytes = total_payload_bytes.saturating_add(sz_usize);
            skip_exact_bounded(
                &mut reader,
                effective_size.saturating_add(tar_padding(effective_size)),
            )?;
            continue;
        }

        regular_count = regular_count.saturating_add(1);
        if regular_count > max_members {
            return Err(format!(
                "tar archive exceeds hard regular-member cap of {max_members}"
            ));
        }

        let sz_usize = usize::try_from(effective_size).map_err(|_| {
            format!("tar member '{entry_name}' size {effective_size} exceeds address space")
        })?;
        if sz_usize > max_member_bytes {
            return Err(format!(
                "tar member '{entry_name}' ({sz_usize} bytes) exceeds hard member cap of {max_member_bytes} bytes"
            ));
        }
        if total_payload_bytes.saturating_add(sz_usize) > max_total_bytes {
            return Err(format!(
                "tar archive cumulative payload exceeds hard total cap of {max_total_bytes} bytes"
            ));
        }
        total_payload_bytes = total_payload_bytes.saturating_add(sz_usize);

        let kind = classify_member_by_name(&entry_name);
        if kind == InputKind::Unsupported {
            skip_exact_bounded(
                &mut reader,
                effective_size.saturating_add(tar_padding(effective_size)),
            )?;
            continue;
        }

        let bytes = read_exact_bounded(&mut reader, sz_usize)?;
        skip_exact_bounded(&mut reader, tar_padding(effective_size))?;
        let refined_kind = classify_input(Path::new(&entry_name), &bytes);
        if refined_kind != InputKind::Unsupported {
            members.push(BundleMember {
                name: entry_name,
                kind: refined_kind,
                bytes,
            });
        }
    }

    Ok(assemble_article_bundle(label, members))
}

/// Parses a POSIX/GNU `.tar` or gzip-compressed `.tar.gz`/`.tgz` stream into an [`ArticleBundle`],
/// auto-detecting gzip magic (`0x1F 0x8B`) and strictly enforcing member/total size caps.
pub fn parse_tar_bundle<R: Read>(
    mut reader: R,
    label: String,
    max_member_bytes: usize,
    max_total_bytes: usize,
) -> Result<ArticleBundle, String> {
    let mut magic = [0u8; 2];
    let mut filled = 0usize;
    while filled < 2 {
        match reader.read(&mut magic[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("tar stream read error: {e}")),
        }
    }
    if filled == 0 {
        return Err("empty tar archive".to_owned());
    }

    let chained = Cursor::new(magic[..filled].to_vec()).chain(reader);
    // Hard outer stream cap: payload cap + generous allowance for tar headers & padding blocks.
    let stream_cap = (max_total_bytes as u64)
        .saturating_add((MAX_SKIPPED_ENTRIES as u64).saturating_mul(TAR_BLOCK_SIZE as u64 * 4))
        .saturating_add(64 * 1024);

    if filled == 2 && magic == [0x1F, 0x8B] {
        let gz = MultiGzDecoder::new(chained).take(stream_cap);
        parse_tar_stream(
            gz,
            label,
            max_member_bytes,
            max_total_bytes,
            DEFAULT_MAX_MEMBERS,
        )
    } else {
        let bounded = chained.take(stream_cap);
        parse_tar_stream(
            bounded,
            label,
            max_member_bytes,
            max_total_bytes,
            DEFAULT_MAX_MEMBERS,
        )
    }
}

fn read_bounded_member(path: &Path, max_bytes: usize) -> Result<Vec<u8>, String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("cannot stat {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!("refusing to follow symlink {}", path.display()));
    }
    if !meta.is_file() {
        return Err(format!("path is not a regular file: {}", path.display()));
    }
    if meta.len() > max_bytes as u64 {
        return Err(format!(
            "file {} ({} bytes) exceeds hard cap of {max_bytes} bytes",
            path.display(),
            meta.len()
        ));
    }
    let file = File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let cap = usize::try_from(meta.len().min(max_bytes as u64)).unwrap_or(0);
    let mut buf = Vec::with_capacity(cap);
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("read failed for {}: {e}", path.display()))?;
    if buf.len() > max_bytes {
        return Err(format!(
            "file {} exceeded hard cap of {max_bytes} bytes during read",
            path.display()
        ));
    }
    Ok(buf)
}

/// Loads an [`ArticleBundle`] from a `.tar.gz`/`.tgz`/`.tar` archive, a 1-level article directory
/// (skipping symlinks), or a standalone supported file (`.pdf`, `.nxml`/`.xml`, `.xlsx`/`.csv`/`.tsv`).
pub fn load_article_bundle_from_path(path: &Path) -> Result<ArticleBundle, String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("input path unavailable {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!("refusing to follow symlink {}", path.display()));
    }
    let label = doc_display_label(path);

    if meta.is_file() {
        if is_tar_archive_path(path) {
            let file =
                File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
            return parse_tar_bundle(
                BufReader::new(file),
                label,
                DEFAULT_MAX_MEMBER_BYTES,
                DEFAULT_MAX_TOTAL_BYTES,
            );
        }
        let bytes = read_bounded_member(path, DEFAULT_MAX_MEMBER_BYTES)?;
        let kind = classify_input(path, &bytes);
        if kind == InputKind::Unsupported {
            return Err(format!("unsupported input format: {}", path.display()));
        }
        let member = BundleMember {
            name: label.clone(),
            kind,
            bytes,
        };
        return Ok(assemble_article_bundle(label, vec![member]));
    }

    if meta.is_dir() {
        let mut child_paths: Vec<PathBuf> = Vec::new();
        for entry_res in fs::read_dir(path)
            .map_err(|e| format!("cannot read directory {}: {e}", path.display()))?
        {
            let entry = entry_res
                .map_err(|e| format!("directory entry error in {}: {e}", path.display()))?;
            let ft = entry
                .file_type()
                .map_err(|e| format!("file_type error in {}: {e}", path.display()))?;
            if ft.is_symlink() || !ft.is_file() {
                continue;
            }
            child_paths.push(entry.path());
        }
        child_paths.sort();

        let mut members: Vec<BundleMember> = Vec::new();
        let mut total_bytes: usize = 0;
        let mut count: usize = 0;
        for child in child_paths {
            let child_name = doc_display_label(&child);
            let pre_kind = classify_member_by_name(&child_name);
            if pre_kind == InputKind::Unsupported {
                continue;
            }
            count = count.saturating_add(1);
            if count > DEFAULT_MAX_MEMBERS {
                return Err(format!(
                    "bundle directory {} exceeds hard member cap of {DEFAULT_MAX_MEMBERS}",
                    path.display()
                ));
            }
            let bytes = read_bounded_member(&child, DEFAULT_MAX_MEMBER_BYTES)?;
            if total_bytes.saturating_add(bytes.len()) > DEFAULT_MAX_TOTAL_BYTES {
                return Err(format!(
                    "bundle directory {} exceeds hard total cap of {DEFAULT_MAX_TOTAL_BYTES} bytes",
                    path.display()
                ));
            }
            total_bytes = total_bytes.saturating_add(bytes.len());
            let kind = classify_input(&child, &bytes);
            if kind != InputKind::Unsupported {
                members.push(BundleMember {
                    name: child_name,
                    kind,
                    bytes,
                });
            }
        }
        let bundle = assemble_article_bundle(label, members);
        if !bundle.has_any_member() {
            return Err(format!(
                "bundle directory {} contains no supported article files",
                path.display()
            ));
        }
        return Ok(bundle);
    }

    Err(format!("unsupported filesystem object: {}", path.display()))
}

/// Loads an [`ArticleBundle`] from an explicit group of co-located member paths (e.g., from a
/// tab-separated manifest line `bundle_label\tpath1\tpath2...`).
pub fn load_article_bundle_from_paths(
    label: String,
    paths: &[PathBuf],
) -> Result<ArticleBundle, String> {
    if paths.is_empty() {
        return Err(format!("empty path list for bundle '{label}'"));
    }
    if paths.len() == 1 {
        let mut bundle = load_article_bundle_from_path(&paths[0])?;
        if !label.is_empty() {
            bundle.bundle_label = label;
        }
        return Ok(bundle);
    }

    let mut members: Vec<BundleMember> = Vec::new();
    let mut total_bytes: usize = 0;
    for p in paths {
        if members.len() >= DEFAULT_MAX_MEMBERS {
            return Err(format!(
                "grouped bundle '{label}' exceeds hard member cap of {DEFAULT_MAX_MEMBERS}"
            ));
        }
        let bytes = read_bounded_member(p, DEFAULT_MAX_MEMBER_BYTES)?;
        if total_bytes.saturating_add(bytes.len()) > DEFAULT_MAX_TOTAL_BYTES {
            return Err(format!(
                "grouped bundle '{label}' exceeds hard total cap of {DEFAULT_MAX_TOTAL_BYTES} bytes"
            ));
        }
        total_bytes = total_bytes.saturating_add(bytes.len());
        let kind = classify_input(p, &bytes);
        if kind != InputKind::Unsupported {
            members.push(BundleMember {
                name: doc_display_label(p),
                kind,
                bytes,
            });
        }
    }

    let bundle = assemble_article_bundle(label.clone(), members);
    if !bundle.has_any_member() {
        return Err(format!(
            "grouped bundle '{label}' contained no supported files"
        ));
    }
    Ok(bundle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Write as _;

    fn make_tar_header(name: &str, size: u64, typeflag: u8) -> [u8; 512] {
        let mut hdr = [0u8; 512];
        let nb = name.as_bytes();
        let copy_len = nb.len().min(100);
        hdr[..copy_len].copy_from_slice(&nb[..copy_len]);
        hdr[100..107].copy_from_slice(b"0000644");
        hdr[108..115].copy_from_slice(b"0000000");
        hdr[116..123].copy_from_slice(b"0000000");
        let sz_oct = format!("{size:011o}");
        hdr[124..135].copy_from_slice(sz_oct.as_bytes());
        hdr[136..147].copy_from_slice(b"00000000000");
        for slot in &mut hdr[148..156] {
            *slot = b' ';
        }
        hdr[156] = typeflag;
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");
        let csum: u64 = hdr.iter().map(|&b| u64::from(b)).sum();
        let csum_str = format!("{csum:06o}\0 ");
        hdr[148..156].copy_from_slice(csum_str.as_bytes());
        hdr
    }

    fn append_tar_entry(out: &mut Vec<u8>, name: &str, typeflag: u8, data: &[u8]) {
        let hdr = make_tar_header(name, data.len() as u64, typeflag);
        out.extend_from_slice(&hdr);
        out.extend_from_slice(data);
        let pad = tar_padding(data.len() as u64) as usize;
        out.resize(out.len() + pad, 0);
    }

    #[test]
    fn tar_reader_handles_gnu_longname_pax_and_multimember_gzip() -> Result<(), String> {
        let mut tar_bytes = Vec::new();
        // 1. Ignored macOS resource fork & meta.xml
        append_tar_entry(&mut tar_bytes, "PMC999/._hidden.nxml", b'0', b"<article/>");
        append_tar_entry(&mut tar_bytes, "PMC999/meta.xml", b'0', b"<meta/>");

        // 2. GNU LongName for primary .nxml
        let long_nxml = format!("PMC999/{}/article.nxml", "very_long_segment_".repeat(8));
        let mut ln_payload = long_nxml.as_bytes().to_vec();
        ln_payload.push(0);
        append_tar_entry(&mut tar_bytes, "././@LongLink", b'L', &ln_payload);
        append_tar_entry(
            &mut tar_bytes,
            "truncated_placeholder",
            b'0',
            b"<article><body><p>ok</p></body></article>",
        );

        // 3. PAX path= override for a supplementary CSV
        let pax_path_name = "PMC999/supp_table_data.csv";
        let pax_body = format!("path={pax_path_name}\n");
        let mut rec_len = pax_body.len() + 2;
        loop {
            let cand = format!("{rec_len} {pax_body}");
            if cand.len() == rec_len {
                append_tar_entry(&mut tar_bytes, "PaxHeader", b'x', cand.as_bytes());
                break;
            }
            rec_len = cand.len();
        }
        append_tar_entry(&mut tar_bytes, "short.csv", b'0', b"a,b\n1,2\n");

        // 4. Two PDFs: supplementary (larger) and main article PDF (smaller, non-supp)
        append_tar_entry(
            &mut tar_bytes,
            "PMC999/supplement_appendix.pdf",
            b'0',
            b"%PDF-1.4 supplement payload extra bytes here",
        );
        append_tar_entry(&mut tar_bytes, "PMC999/main.pdf", b'0', b"%PDF-1.4 main");

        // EOF two zero blocks
        tar_bytes.resize(tar_bytes.len() + 1024, 0);

        // Compress as a TWO-MEMBER concatenated gzip stream!
        let mid = tar_bytes.len() / 2;
        let mut gz_bytes = Vec::new();
        {
            let mut enc1 = GzEncoder::new(&mut gz_bytes, Compression::fast());
            enc1.write_all(&tar_bytes[..mid])
                .map_err(|e| e.to_string())?;
            enc1.finish().map_err(|e| e.to_string())?;
        }
        {
            let mut enc2 = GzEncoder::new(&mut gz_bytes, Compression::fast());
            enc2.write_all(&tar_bytes[mid..])
                .map_err(|e| e.to_string())?;
            enc2.finish().map_err(|e| e.to_string())?;
        }

        let bundle = parse_tar_bundle(
            Cursor::new(&gz_bytes),
            "PMC999.tar.gz".to_owned(),
            1024 * 1024,
            4 * 1024 * 1024,
        )?;
        let jats = bundle.jats_xml.ok_or("missing jats_xml")?;
        assert_eq!(jats.name, long_nxml);
        let pdf = bundle.pdf.ok_or("missing pdf")?;
        assert_eq!(pdf.name, "PMC999/main.pdf");
        assert_eq!(bundle.tabular.len(), 1);
        assert_eq!(bundle.tabular[0].name, pax_path_name);
        Ok(())
    }

    #[test]
    fn tar_reader_rejects_member_cap_and_total_cap_bombs() {
        let mut tar_bytes = Vec::new();
        append_tar_entry(&mut tar_bytes, "huge.pdf", b'0', &vec![b'A'; 4096]);
        tar_bytes.resize(tar_bytes.len() + 1024, 0);

        let err = parse_tar_bundle(Cursor::new(&tar_bytes), "bomb.tar".to_owned(), 1024, 8192);
        assert!(err.is_err(), "member exceeding max_member_bytes must fail");

        let err2 = parse_tar_bundle(Cursor::new(&tar_bytes), "bomb2.tar".to_owned(), 8192, 2048);
        assert!(err2.is_err(), "archive exceeding max_total_bytes must fail");
    }
}
