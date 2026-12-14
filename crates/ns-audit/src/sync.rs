//! Offline binary registry compilers and `nomad sync` engine (Wave 3 — M3).
//!
//! Compiles all four pinned open-license registries into atomic, checksum-verified
//! `NSRG\x00\x01` binary files via `ns_core::registry::write_registry_file`:
//! 1. `retraction_index.bin` — Crossref Retraction Watch CSV (`RetractionEntry`, sorted by `doi_hash`)
//! 2. `venue_integrity.bin` — Retraction Watch / Abalkina Hijacked Journal Checker CSV (`VenueIntegrityEntry`, sorted by `IssnU32` + title/host BLAKE3-64)
//! 3. `lexicon_automaton.bin` — PPS CC-BY-4.0 tortured phrases CSV/TSV/JSON (`LexiconAutomaton`)
//! 4. `iclac_cellosaurus.bin` — ICLAC / Cellosaurus misidentified cell lines TSV/CSV (`IclacRegistry`)

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use ns_core::ids::{IssnU32, canonical_doi_hash};
use ns_core::registry::{
    PackedDate, RegistryError, RegistryKind, RetractionEntry, VenueIntegrityEntry,
    write_registry_file,
};
use serde::Deserialize;
use thiserror::Error;

use crate::refs::{
    RETRACTION_NATURE_CORRECTION, RETRACTION_NATURE_EOC, RETRACTION_NATURE_REINSTATEMENT,
    RETRACTION_NATURE_RETRACTION, VENUE_FLAG_CLONED_DOMAIN, VENUE_FLAG_HIJACKED,
    VENUE_FLAG_HIJACKER_HOST_RECORD, VENUE_FLAG_PREDATORY, VENUE_FLAG_TITLE_HASH_RECORD,
    normalize_host_hash, normalize_journal_title_hash, retraction_entry_doi_hash, venue_sort_key,
};
use crate::text::lexicon::{IclacEntryInput, IclacRegistry, LexiconAutomaton, LexiconError};

/// Pinned public Crossref Retraction Watch CSV feed URL.
pub const PINNED_RETRACTION_WATCH_URL: &str =
    "https://gitlab.com/crossref/retraction-watch-data/-/raw/main/retraction_watch.csv";

/// Pinned public Retraction Watch / Abalkina Hijacked Journal Checker CSV feed URL.
pub const PINNED_HIJACKED_JOURNALS_URL: &str =
    "https://docs.google.com/spreadsheets/d/1ak985WGOgGbJRJbZFanoktAN_UFeExpE/gviz/tq?tqx=out:csv&gid=364865985";

/// Pinned public Problematic Paper Screener (CC-BY-4.0) tortured-phrases lexicon feed URL.
pub const PINNED_PPS_LEXICON_URL: &str =
    "https://raw.githubusercontent.com/giladfeldman/torturedcheck/main/src/data/tortured-phrases.json";

/// Pinned public ICLAC / Cellosaurus misidentified cell lines TSV feed URL (CC-BY-4.0 API).
pub const PINNED_ICLAC_CELLOSAURUS_URL: &str =
    "https://api.cellosaurus.org/search/cell-line?q=cc:misidentified&format=tsv&fields=ac,id,sy&rows=2000";

/// Default User-Agent sent by `nomad sync`.
pub const DEFAULT_SYNC_USER_AGENT: &str = "nomad-science/0.1";

/// Maximum allowed malformed-row reject ratio (`0.5%`, checked exactly via `rejected * 200 > total`).
pub const MAX_PARSE_REJECT_RATIO_PCT: f64 = 0.5;

/// Binary registry file names written inside `registry_dir`.
pub const RETRACTION_INDEX_FILENAME: &str = "retraction_index.bin";
pub const VENUE_INTEGRITY_FILENAME: &str = "venue_integrity.bin";
pub const LEXICON_AUTOMATON_FILENAME: &str = "lexicon_automaton.bin";
pub const ICLAC_CELLOSAURUS_FILENAME: &str = "iclac_cellosaurus.bin";
pub const SYNC_MANIFEST_FILENAME: &str = "sync_manifest.sha256";

/// Reason bitmask flags stored in `RetractionEntry::reason_bitmask`.
pub const REASON_BIT_FABRICATION_FALSIFICATION: u64 = 1 << 0;
pub const REASON_BIT_PLAGIARISM_DUPLICATION: u64 = 1 << 1;
pub const REASON_BIT_IMAGE_MANIPULATION: u64 = 1 << 2;
pub const REASON_BIT_PEER_REVIEW_MANIPULATION: u64 = 1 << 3;
pub const REASON_BIT_PAPER_MILL: u64 = 1 << 4;
pub const REASON_BIT_AUTHORSHIP_ETHICS: u64 = 1 << 5;
pub const REASON_BIT_DATA_OR_ERROR: u64 = 1 << 6;
pub const REASON_BIT_OTHER: u64 = 1 << 7;

/// Source bitmask for `RetractionEntry::source_mask`.
pub const SOURCE_MASK_RETRACTION_WATCH: u8 = 1 << 0;

static MANIFEST_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Errors returned by offline registry compilers and `sync_registries`.
#[derive(Debug, Error)]
pub enum SyncError {
    #[error("malformed row rate {rejected}/{total} exceeds maximum {max_ratio_pct:.2}%")]
    ExcessiveParseRejects {
        rejected: usize,
        total: usize,
        max_ratio_pct: f64,
    },
    #[error("network access disabled while attempting to fetch remote URL: {0}")]
    NetworkDisabled(String),
    #[error("HTTP request failed for {url} (status {status:?}): {detail}")]
    HttpFailed {
        url: String,
        status: Option<u16>,
        detail: String,
    },
    #[error("invalid feed input ({feed}): {detail}")]
    InvalidInput {
        feed: &'static str,
        detail: String,
    },
    #[error("registry write/verification error: {0}")]
    Registry(#[from] RegistryError),
    #[error("lexicon build/write error: {0}")]
    Lexicon(#[from] LexiconError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Source specification for a single registry feed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FeedSource {
    Url(String),
    LocalFile(PathBuf),
}

/// Configuration for `sync_registries`.
#[derive(Clone, Debug)]
pub struct SyncConfig {
    pub registry_dir: PathBuf,
    pub allow_network: bool,
    pub timeout_secs: u64,
    pub max_response_bytes: u64,
    pub user_agent: String,
    pub retraction_watch: Option<FeedSource>,
    pub hijacked_journals: Option<FeedSource>,
    pub pps_lexicon: Option<FeedSource>,
    pub iclac_table: Option<FeedSource>,
    pub manifest_path: Option<PathBuf>,
}

impl Default for SyncConfig {
    fn default() -> Self {
        Self {
            registry_dir: PathBuf::from("registries"),
            allow_network: true,
            timeout_secs: 60,
            max_response_bytes: 256 * 1024 * 1024,
            user_agent: DEFAULT_SYNC_USER_AGENT.to_owned(),
            retraction_watch: Some(FeedSource::Url(PINNED_RETRACTION_WATCH_URL.to_owned())),
            hijacked_journals: Some(FeedSource::Url(PINNED_HIJACKED_JOURNALS_URL.to_owned())),
            pps_lexicon: Some(FeedSource::Url(PINNED_PPS_LEXICON_URL.to_owned())),
            iclac_table: Some(FeedSource::Url(PINNED_ICLAC_CELLOSAURUS_URL.to_owned())),
            manifest_path: None,
        }
    }
}

/// Compilation statistics for a single compiled binary registry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompiledRegistryStats {
    pub output_path: PathBuf,
    pub rows_total: usize,
    pub rows_written: usize,
    pub rows_malformed: usize,
    pub rows_skipped_no_id: usize,
    pub source_blake3: [u8; 32],
    pub source_sha256_hex: String,
}

/// Combined summary returned by `sync_registries`.
#[derive(Clone, Debug)]
pub struct SyncSummary {
    pub retraction_index: Option<CompiledRegistryStats>,
    pub venue_integrity: Option<CompiledRegistryStats>,
    pub lexicon_automaton: Option<CompiledRegistryStats>,
    pub iclac_cellosaurus: Option<CompiledRegistryStats>,
    pub manifest_path: PathBuf,
}

// ============================================================================
// Pure-Rust FIPS 180-4 SHA-256 (zero external crate, zero unsafe)
// ============================================================================

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
    0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
    0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
    0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
    0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
    0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
    0xc67178f2,
];

/// Computes the exact FIPS 180-4 SHA-256 digest of `data`.
#[must_use]
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 64];
    for chunk in padded.as_chunks::<64>().0 {
        for (i, word) in w.iter_mut().take(16).enumerate() {
            let off = i * 4;
            *word = u32::from_be_bytes([chunk[off], chunk[off + 1], chunk[off + 2], chunk[off + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Computes the lowercase hexadecimal SHA-256 digest of `data`.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    let digest = sha256_bytes(data);
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

// ============================================================================
// RFC-4180 Delimited Record Parser (CSV / TSV, CRLF & LF, quoted commas & "")
// ============================================================================

#[derive(Debug)]
struct ParsedRow {
    fields: Vec<String>,
    malformed: bool,
}

fn strip_utf8_bom(raw: &str) -> &str {
    raw.strip_prefix('\u{FEFF}').unwrap_or(raw)
}

fn parse_delimited_rows(raw_str: &str, delim: u8) -> Vec<ParsedRow> {
    let text = strip_utf8_bom(raw_str);
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut rows = Vec::new();
    let mut i = 0usize;

    while i < len {
        // Skip empty blank lines
        if bytes[i] == b'\r' || bytes[i] == b'\n' {
            i += 1;
            continue;
        }
        let mut fields: Vec<String> = Vec::new();
        let mut malformed = false;

        loop {
            let mut field = Vec::new();
            if i < len && bytes[i] == b'"' {
                i += 1; // consume opening quote
                let mut closed = false;
                while i < len {
                    if bytes[i] == b'"' {
                        if i + 1 < len && bytes[i + 1] == b'"' {
                            field.push(b'"');
                            i += 2;
                        } else {
                            i += 1;
                            closed = true;
                            break;
                        }
                    } else {
                        field.push(bytes[i]);
                        i += 1;
                    }
                }
                if !closed {
                    malformed = true;
                }
                // Consume trailing spaces after closing quote; any unexpected non-delim/newline char is malformed
                while i < len && bytes[i] == b' ' {
                    i += 1;
                }
                if i < len && bytes[i] != delim && bytes[i] != b'\r' && bytes[i] != b'\n' {
                    malformed = true;
                    while i < len && bytes[i] != delim && bytes[i] != b'\r' && bytes[i] != b'\n' {
                        field.push(bytes[i]);
                        i += 1;
                    }
                }
            } else {
                while i < len && bytes[i] != delim && bytes[i] != b'\r' && bytes[i] != b'\n' {
                    if bytes[i] == b'"' {
                        malformed = true;
                    }
                    field.push(bytes[i]);
                    i += 1;
                }
            }

            let s = String::from_utf8_lossy(&field).into_owned();
            fields.push(s);

            if i < len && bytes[i] == delim {
                i += 1;
                continue;
            }
            if i < len && bytes[i] == b'\r' {
                i += 1;
                if i < len && bytes[i] == b'\n' {
                    i += 1;
                }
            } else if i < len && bytes[i] == b'\n' {
                i += 1;
            }
            break;
        }

        if fields.iter().all(|f| f.trim().is_empty()) {
            continue;
        }
        rows.push(ParsedRow { fields, malformed });
    }

    rows
}

fn check_reject_rate(rejected: usize, total: usize) -> Result<(), SyncError> {
    if total > 0 && rejected.saturating_mul(200) > total {
        return Err(SyncError::ExcessiveParseRejects {
            rejected,
            total,
            max_ratio_pct: MAX_PARSE_REJECT_RATIO_PCT,
        });
    }
    Ok(())
}

// ============================================================================
// Flexible Date Parsing (YYYY, YYYY-MM, YYYY-MM-DD, MM/DD/YYYY [HH:MM])
// ============================================================================

const fn is_leap_year(y: u16) -> bool {
    (y.is_multiple_of(4) && !y.is_multiple_of(100)) || y.is_multiple_of(400)
}

pub(crate) const fn days_in_month(year: u16, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Parses partial or full dates commonly found in Retraction Watch CSVs:
/// `YYYY`, `YYYY-MM`, `YYYY-MM-DD`, `MM/DD/YYYY`, `M/D/YYYY 0:00`, `YYYY-MM-DDTHH:MM:SSZ`.
#[must_use]
pub fn parse_flexible_date(raw: &str) -> Option<PackedDate> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    // Strip trailing time portion (` 0:00`, `T00:00:00Z`)
    let date_part = trimmed
        .split(|c: char| c.is_ascii_whitespace() || c == 'T' || c == 't')
        .next()
        .unwrap_or("")
        .trim();
    if date_part.is_empty() {
        return None;
    }

    // Pure 4-digit year `YYYY`
    if date_part.len() == 4 && date_part.bytes().all(|b| b.is_ascii_digit()) {
        let year: u16 = date_part.parse().ok()?;
        if (1800..=2200).contains(&year) {
            return Some(PackedDate {
                year,
                month: 0,
                day: 0,
            });
        }
        return None;
    }

    // Hyphenated: `YYYY-MM` or `YYYY-MM-DD`
    if date_part.contains('-') {
        let parts: Vec<&str> = date_part.split('-').collect();
        if parts.len() == 2 {
            let year: u16 = parts[0].parse().ok()?;
            let month: u8 = parts[1].parse().ok()?;
            if (1800..=2200).contains(&year) && (1..=12).contains(&month) {
                return Some(PackedDate {
                    year,
                    month,
                    day: 0,
                });
            }
            return None;
        }
        if parts.len() == 3 {
            let year: u16 = parts[0].parse().ok()?;
            let month: u8 = parts[1].parse().ok()?;
            let day: u8 = parts[2].parse().ok()?;
            if (1800..=2200).contains(&year)
                && (1..=12).contains(&month)
                && day >= 1
                && day <= days_in_month(year, month)
            {
                return Some(PackedDate { year, month, day });
            }
            return None;
        }
        return None;
    }

    // Slash-separated: `MM/DD/YYYY`, `YYYY/MM/DD`, or `YYYY/MM`
    if date_part.contains('/') {
        let parts: Vec<&str> = date_part.split('/').collect();
        if parts.len() == 2 && parts[0].len() == 4 {
            let year: u16 = parts[0].parse().ok()?;
            let month: u8 = parts[1].parse().ok()?;
            if (1800..=2200).contains(&year) && (1..=12).contains(&month) {
                return Some(PackedDate {
                    year,
                    month,
                    day: 0,
                });
            }
            return None;
        }
        if parts.len() == 3 {
            if parts[0].len() == 4 {
                let year: u16 = parts[0].parse().ok()?;
                let month: u8 = parts[1].parse().ok()?;
                let day: u8 = parts[2].parse().ok()?;
                if (1800..=2200).contains(&year)
                    && (1..=12).contains(&month)
                    && day >= 1
                    && day <= days_in_month(year, month)
                {
                    return Some(PackedDate { year, month, day });
                }
                return None;
            }
            if parts[2].len() == 4 {
                let month: u8 = parts[0].parse().ok()?;
                let day: u8 = parts[1].parse().ok()?;
                let year: u16 = parts[2].parse().ok()?;
                if (1800..=2200).contains(&year)
                    && (1..=12).contains(&month)
                    && day >= 1
                    && day <= days_in_month(year, month)
                {
                    return Some(PackedDate { year, month, day });
                }
                return None;
            }
        }
    }

    None
}

fn is_placeholder_empty(s: &str) -> bool {
    let t = s.trim();
    t.is_empty()
        || t.eq_ignore_ascii_case("unavailable")
        || t.eq_ignore_ascii_case("none")
        || t.eq_ignore_ascii_case("n/a")
        || t.eq_ignore_ascii_case("na")
        || t == "-"
        || t == "0"
}

fn normalize_header_key(s: &str) -> String {
    s.trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect()
}

fn find_col(headers: &[String], candidates: &[&str]) -> Option<usize> {
    headers
        .iter()
        .position(|h| candidates.iter().any(|&c| h == c))
}

fn encode_retraction_nature(raw: &str) -> u8 {
    let lc = raw.trim().to_ascii_lowercase();
    if lc.contains("expression of concern") || lc == "eoc" {
        RETRACTION_NATURE_EOC
    } else if lc.contains("reinstat") {
        RETRACTION_NATURE_REINSTATEMENT
    } else if lc.contains("correction") || lc.contains("erratum") {
        RETRACTION_NATURE_CORRECTION
    } else {
        RETRACTION_NATURE_RETRACTION
    }
}

fn encode_reason_bitmask(raw: &str) -> u64 {
    let lc = raw.to_ascii_lowercase();
    let mut mask = 0u64;
    if lc.contains("fabricat") || lc.contains("falsif") || lc.contains("fraud") {
        mask |= REASON_BIT_FABRICATION_FALSIFICATION;
    }
    if lc.contains("plagiar") || lc.contains("duplicat") || lc.contains("salami") {
        mask |= REASON_BIT_PLAGIARISM_DUPLICATION;
    }
    if lc.contains("image") || lc.contains("figure") || lc.contains("manipulation") {
        mask |= REASON_BIT_IMAGE_MANIPULATION;
    }
    if lc.contains("peer review") || lc.contains("fake review") {
        mask |= REASON_BIT_PEER_REVIEW_MANIPULATION;
    }
    if lc.contains("paper mill") || lc.contains("papermill") {
        mask |= REASON_BIT_PAPER_MILL;
    }
    if lc.contains("author") || lc.contains("ethic") || lc.contains("irb") || lc.contains("consent")
    {
        mask |= REASON_BIT_AUTHORSHIP_ETHICS;
    }
    if lc.contains("data") || lc.contains("error") || lc.contains("unreliable") {
        mask |= REASON_BIT_DATA_OR_ERROR;
    }
    if mask == 0 && !raw.trim().is_empty() {
        mask |= REASON_BIT_OTHER;
    }
    mask
}

/// Picks the earlier date, preferring exact `YYYY-MM-DD` over partial `YYYY-00-00` / `YYYY-MM-00`
/// within the same year/month so precision is never lost during deduplication.
#[must_use]
pub const fn pick_earlier_date(a: PackedDate, b: PackedDate) -> PackedDate {
    if a.year == 0 {
        return b;
    }
    if b.year == 0 {
        return a;
    }
    let ka = (a.year, a.month == 0, a.month, a.day == 0, a.day);
    let kb = (b.year, b.month == 0, b.month, b.day == 0, b.day);
    if ka.0 < kb.0
        || (ka.0 == kb.0 && (!ka.1 && kb.1))
        || (ka.0 == kb.0 && ka.1 == kb.1 && ka.2 < kb.2)
        || (ka.0 == kb.0 && ka.1 == kb.1 && ka.2 == kb.2 && (!ka.3 && kb.3))
        || (ka.0 == kb.0 && ka.1 == kb.1 && ka.2 == kb.2 && ka.3 == kb.3 && ka.4 <= kb.4)
    {
        a
    } else {
        b
    }
}

const fn date_is_newer_or_equal(cand: PackedDate, base: PackedDate) -> bool {
    if cand.year == 0 {
        return false;
    }
    if base.year == 0 {
        return true;
    }
    if cand.year != base.year {
        return cand.year > base.year;
    }
    if cand.month != base.month {
        return cand.month >= base.month;
    }
    cand.day >= base.day
}

const fn date_is_strictly_newer(cand: PackedDate, base: PackedDate) -> bool {
    if cand.year == 0 {
        return false;
    }
    if base.year == 0 {
        return true;
    }
    if cand.year != base.year {
        return cand.year > base.year;
    }
    if cand.month != base.month {
        return cand.month > base.month;
    }
    cand.day > base.day
}

// ============================================================================
// 1. Crossref Retraction Watch CSV -> `retraction_index.bin`
// ============================================================================

/// Compiles Crossref Retraction Watch CSV bytes into a sorted, mmap-ready `retraction_index.bin`.
///
/// Aborts with `SyncError::ExcessiveParseRejects` (without writing `out_path`) if the malformed-row
/// rate exceeds `0.5%` across non-empty data rows.
pub fn compile_retraction_watch_csv(
    raw: &[u8],
    out_path: &Path,
) -> Result<CompiledRegistryStats, SyncError> {
    let source_blake3 = *blake3::hash(raw).as_bytes();
    let source_sha256_hex = sha256_hex(raw);

    let text = core::str::from_utf8(raw).map_err(|e| SyncError::InvalidInput {
        feed: "retraction_watch",
        detail: format!("invalid UTF-8: {e}"),
    })?;
    let rows = parse_delimited_rows(text, b',');
    if rows.is_empty() {
        return Err(SyncError::InvalidInput {
            feed: "retraction_watch",
            detail: "empty CSV input".to_owned(),
        });
    }

    let header_cols = rows[0].fields.len();
    let headers: Vec<String> = rows[0]
        .fields
        .iter()
        .map(|h| normalize_header_key(h))
        .collect();

    let doi_col = find_col(&headers, &["originalpaperdoi", "doi", "paperdoi"]).ok_or_else(|| {
        SyncError::InvalidInput {
            feed: "retraction_watch",
            detail: "missing OriginalPaperDOI column".to_owned(),
        }
    })?;
    let ret_date_col = find_col(&headers, &["retractiondate", "noticedate"]).ok_or_else(|| {
        SyncError::InvalidInput {
            feed: "retraction_watch",
            detail: "missing RetractionDate column".to_owned(),
        }
    })?;
    let pub_date_col = find_col(&headers, &["originalpaperdate", "pubdate", "publicationdate"]);
    let nature_col = find_col(&headers, &["retractionnature", "nature"]);
    let reason_col = find_col(&headers, &["reason", "reasons"]);
    let pmid_col = find_col(&headers, &["originalpaperpubmedid", "pmid", "pubmedid"]);

    let mut rows_total = 0usize;
    let mut rows_malformed = 0usize;
    let mut rows_skipped_no_id = 0usize;
    let mut entries: Vec<RetractionEntry> = Vec::with_capacity(rows.len().saturating_sub(1));

    for row in rows.iter().skip(1) {
        rows_total += 1;
        if row.malformed || row.fields.len() != header_cols {
            rows_malformed += 1;
            continue;
        }

        let doi_raw = row.fields.get(doi_col).map_or("", String::as_str).trim();
        let doi_hash = if is_placeholder_empty(doi_raw) {
            0u128
        } else {
            match canonical_doi_hash(doi_raw) {
                Ok(h) => h,
                Err(_) => {
                    rows_malformed += 1;
                    continue;
                }
            }
        };

        let ret_date_raw = row.fields.get(ret_date_col).map_or("", String::as_str).trim();
        let retraction_date = if is_placeholder_empty(ret_date_raw) {
            PackedDate {
                year: 0,
                month: 0,
                day: 0,
            }
        } else if let Some(d) = parse_flexible_date(ret_date_raw) {
            d
        } else {
            rows_malformed += 1;
            continue;
        };

        let pub_date = pub_date_col
            .and_then(|c| row.fields.get(c))
            .and_then(|s| parse_flexible_date(s))
            .unwrap_or(PackedDate {
                year: 0,
                month: 0,
                day: 0,
            });

        let pmid = pmid_col
            .and_then(|c| row.fields.get(c))
            .map(|s| s.trim())
            .filter(|s| !is_placeholder_empty(s))
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(0);

        if doi_hash == 0 && pmid == 0 {
            rows_skipped_no_id += 1;
            continue;
        }

        let nature = nature_col
            .and_then(|c| row.fields.get(c))
            .map_or(RETRACTION_NATURE_RETRACTION, |s| encode_retraction_nature(s));
        let reason_bitmask = reason_col
            .and_then(|c| row.fields.get(c))
            .map_or(0, |s| encode_reason_bitmask(s));

        entries.push(RetractionEntry {
            doi_hash_lo: doi_hash as u64,
            doi_hash_hi: (doi_hash >> 64) as u64,
            reason_bitmask,
            pmid,
            retraction_date,
            pub_date,
            nature,
            source_mask: SOURCE_MASK_RETRACTION_WATCH,
            _reserved: [0; 2],
        });
    }

    check_reject_rate(rows_malformed, rows_total)?;

    // Sort by (doi_hash, pmid, notice_date_asc, nature) and deduplicate identical keys cleanly.
    // A Reinstatement whose notice date is newer than (or equal to) an earlier Retraction WINS.
    entries.sort_by_key(|e| {
        (
            retraction_entry_doi_hash(e),
            e.pmid,
            e.retraction_date.year,
            e.retraction_date.month,
            e.retraction_date.day,
            e.nature,
        )
    });
    let mut deduped: Vec<RetractionEntry> = Vec::with_capacity(entries.len());
    for entry in entries {
        let key_doi = retraction_entry_doi_hash(&entry);
        if let Some(last) = deduped.last_mut() {
            let last_doi = retraction_entry_doi_hash(last);
            let same_key = if key_doi != 0 {
                key_doi == last_doi
            } else {
                last_doi == 0 && entry.pmid == last.pmid
            };
            if same_key {
                last.reason_bitmask |= entry.reason_bitmask;
                if last.pmid == 0 {
                    last.pmid = entry.pmid;
                }
                last.pub_date = pick_earlier_date(last.pub_date, entry.pub_date);
                last.source_mask |= entry.source_mask;

                if entry.nature == RETRACTION_NATURE_REINSTATEMENT {
                    if last.nature != RETRACTION_NATURE_REINSTATEMENT
                        && date_is_newer_or_equal(entry.retraction_date, last.retraction_date)
                    {
                        last.nature = RETRACTION_NATURE_REINSTATEMENT;
                        last.retraction_date = entry.retraction_date;
                    } else if last.nature == RETRACTION_NATURE_REINSTATEMENT
                        && date_is_strictly_newer(entry.retraction_date, last.retraction_date)
                    {
                        last.retraction_date = entry.retraction_date;
                    }
                } else if last.nature == RETRACTION_NATURE_REINSTATEMENT {
                    // Only supersede a prior Reinstatement if this new notice is strictly newer.
                    if date_is_strictly_newer(entry.retraction_date, last.retraction_date) {
                        last.nature = entry.nature;
                        last.retraction_date = entry.retraction_date;
                    }
                } else {
                    last.retraction_date =
                        pick_earlier_date(last.retraction_date, entry.retraction_date);
                    if entry.nature < last.nature {
                        last.nature = entry.nature;
                    }
                }
                continue;
            }
        }
        deduped.push(entry);
    }

    let payload = bytemuck::cast_slice::<RetractionEntry, u8>(&deduped);
    write_registry_file(
        out_path,
        RegistryKind::RetractionIndex,
        1,
        deduped.len() as u64,
        source_blake3,
        payload,
    )?;

    Ok(CompiledRegistryStats {
        output_path: out_path.to_path_buf(),
        rows_total,
        rows_written: deduped.len(),
        rows_malformed,
        rows_skipped_no_id,
        source_blake3,
        source_sha256_hex,
    })
}

// ============================================================================
// 2. Hijacked Journal Checker CSV -> `venue_integrity.bin`
// ============================================================================

fn encode_venue_flags(status_raw: &str, has_hijacked_url: bool) -> u16 {
    let lc = status_raw.to_ascii_lowercase();
    let mut flags = 0u16;
    if lc.contains("hijack") || has_hijacked_url {
        flags |= VENUE_FLAG_HIJACKED;
    }
    if lc.contains("predator") {
        flags |= VENUE_FLAG_PREDATORY;
    }
    if lc.contains("clone") || lc.contains("mirror") || lc.contains("spoof") {
        flags |= VENUE_FLAG_CLONED_DOMAIN;
    }
    if flags == 0 {
        flags |= VENUE_FLAG_HIJACKED;
    }
    flags
}

/// Compiles Retraction Watch / Abalkina Hijacked Journal Checker CSV bytes into `venue_integrity.bin`.
pub fn compile_hijacked_journals_csv(
    raw: &[u8],
    out_path: &Path,
) -> Result<CompiledRegistryStats, SyncError> {
    let source_blake3 = *blake3::hash(raw).as_bytes();
    let source_sha256_hex = sha256_hex(raw);

    let text = core::str::from_utf8(raw).map_err(|e| SyncError::InvalidInput {
        feed: "hijacked_journals",
        detail: format!("invalid UTF-8: {e}"),
    })?;
    let rows = parse_delimited_rows(text, b',');
    if rows.is_empty() {
        return Err(SyncError::InvalidInput {
            feed: "hijacked_journals",
            detail: "empty CSV input".to_owned(),
        });
    }

    let header_cols = rows[0].fields.len();
    let headers: Vec<String> = rows[0]
        .fields
        .iter()
        .map(|h| normalize_header_key(h))
        .collect();

    let title_col = find_col(
        &headers,
        &["journalname", "journal", "title", "journaltitle"],
    )
    .or_else(|| {
        headers
            .iter()
            .position(|h| h.contains("hijackedjournaltitle") || h == "originaljournal")
    });
    let issn_col = find_col(&headers, &["issn", "pissn", "eissn", "issns", "issnhijacked"])
        .or_else(|| headers.iter().position(|h| h.contains("issnhijacked")));
    let orig_issn_col = find_col(&headers, &["issnoriginal"])
        .or_else(|| headers.iter().position(|h| h.contains("issnoriginal")));
    let legit_url_col = find_col(
        &headers,
        &[
            "authenticurl",
            "legitimateurl",
            "authenticwebsite",
            "originalurl",
            "urloriginaljournal",
        ],
    )
    .or_else(|| headers.iter().position(|h| h.contains("urloriginal")));
    let hijack_url_col = find_col(
        &headers,
        &[
            "hijackedurl",
            "fraudulenturl",
            "hijackerurl",
            "urlhijacked",
            "url",
            "website",
        ],
    )
    .or_else(|| headers.iter().position(|h| h.contains("urlhijacked")));
    let status_col = find_col(&headers, &["status", "category", "type", "notes"]);

    let mut rows_total = 0usize;
    let mut rows_malformed = 0usize;
    let mut rows_skipped_no_id = 0usize;
    let mut entries: Vec<VenueIntegrityEntry> = Vec::new();

    for row in rows.iter().skip(1) {
        rows_total += 1;
        if row.malformed || row.fields.len() != header_cols {
            rows_malformed += 1;
            continue;
        }

        let title = title_col
            .and_then(|c| row.fields.get(c))
            .map_or("", String::as_str)
            .trim();
        let issn_raw = issn_col
            .and_then(|c| row.fields.get(c))
            .map_or("", String::as_str)
            .trim();
        let legit_url = legit_url_col
            .and_then(|c| row.fields.get(c))
            .map_or("", String::as_str)
            .trim();
        let hijack_url = hijack_url_col
            .and_then(|c| row.fields.get(c))
            .map_or("", String::as_str)
            .trim();
        let status_raw = status_col
            .and_then(|c| row.fields.get(c))
            .map_or("", String::as_str)
            .trim();

        let legitimate_host_hash = normalize_host_hash(legit_url);
        let hijacker_host_hash = normalize_host_hash(hijack_url);
        let title_hash = normalize_journal_title_hash(title);
        let base_flags = encode_venue_flags(status_raw, hijacker_host_hash != 0);

        let mut parsed_issns = Vec::new();
        for raw_issn_field in [
            issn_raw,
            orig_issn_col
                .and_then(|c| row.fields.get(c))
                .map_or("", String::as_str)
                .trim(),
        ] {
            if !is_placeholder_empty(raw_issn_field) {
                for part in raw_issn_field.split([';', ',', '/', '|', ' ']) {
                    let p = part.trim();
                    if p.is_empty() {
                        continue;
                    }
                    if let Ok(issn) = IssnU32::parse(p)
                        && !parsed_issns.contains(&issn.0)
                    {
                        parsed_issns.push(issn.0);
                    }
                }
            }
        }

        if parsed_issns.is_empty() && title_hash == 0 && hijacker_host_hash == 0 {
            rows_skipped_no_id += 1;
            continue;
        }

        for issn_u32 in parsed_issns {
            entries.push(VenueIntegrityEntry {
                issn_u32,
                flags: base_flags,
                _reserved: 0,
                legitimate_host_hash,
                hijacker_host_hash,
            });
        }
        if title_hash != 0 {
            entries.push(VenueIntegrityEntry {
                issn_u32: 0,
                flags: base_flags | VENUE_FLAG_TITLE_HASH_RECORD,
                _reserved: 0,
                legitimate_host_hash: title_hash,
                hijacker_host_hash,
            });
        }
        if hijacker_host_hash != 0 {
            entries.push(VenueIntegrityEntry {
                issn_u32: 0,
                flags: base_flags | VENUE_FLAG_HIJACKER_HOST_RECORD,
                _reserved: 0,
                legitimate_host_hash: 0,
                hijacker_host_hash,
            });
        }
    }

    check_reject_rate(rows_malformed, rows_total)?;

    entries.sort_by_key(venue_sort_key);
    entries.dedup_by(|a, b| venue_sort_key(a) == venue_sort_key(b));

    let payload = bytemuck::cast_slice::<VenueIntegrityEntry, u8>(&entries);
    write_registry_file(
        out_path,
        RegistryKind::VenueIntegrity,
        1,
        entries.len() as u64,
        source_blake3,
        payload,
    )?;

    Ok(CompiledRegistryStats {
        output_path: out_path.to_path_buf(),
        rows_total,
        rows_written: entries.len(),
        rows_malformed,
        rows_skipped_no_id,
        source_blake3,
        source_sha256_hex,
    })
}

// ============================================================================
// 3. PPS CC-BY-4.0 Tortured Phrases CSV/TSV/JSON -> `lexicon_automaton.bin`
// ============================================================================

#[derive(Deserialize)]
#[serde(untagged)]
enum PpsJsonInput {
    StringList(Vec<String>),
    ObjectList(Vec<PpsJsonRow>),
    Structured {
        #[serde(default)]
        phrases: Vec<String>,
        #[serde(default)]
        whitelist: Vec<String>,
        #[serde(default)]
        wordlist: Vec<String>,
    },
    StructuredObjects {
        #[serde(default)]
        phrases: Vec<PpsJsonRow>,
        #[serde(default)]
        whitelist: Vec<String>,
        #[serde(default)]
        wordlist: Vec<String>,
    },
}

#[derive(Deserialize)]
struct PpsJsonRow {
    #[serde(alias = "tortured_phrase", alias = "phrase", alias = "term")]
    tortured: String,
}

/// Compiles PPS CC-BY-4.0 tortured phrases (JSON, CSV, or TSV) into `lexicon_automaton.bin`.
pub fn compile_pps_lexicon(
    raw: &[u8],
    out_path: &Path,
) -> Result<CompiledRegistryStats, SyncError> {
    let source_blake3 = *blake3::hash(raw).as_bytes();
    let source_sha256_hex = sha256_hex(raw);

    let text = strip_utf8_bom(core::str::from_utf8(raw).map_err(|e| SyncError::InvalidInput {
        feed: "pps_lexicon",
        detail: format!("invalid UTF-8: {e}"),
    })?)
    .trim();

    let mut phrases: Vec<String> = Vec::new();
    let mut whitelist: Vec<String> = Vec::new();
    let mut wordlist: Vec<String> = Vec::new();
    let mut rows_total = 0usize;
    let mut rows_malformed = 0usize;

    if text.starts_with('[') || text.starts_with('{') {
        let parsed: PpsJsonInput =
            serde_json::from_str(text).map_err(|e| SyncError::InvalidInput {
                feed: "pps_lexicon",
                detail: format!("invalid JSON: {e}"),
            })?;
        match parsed {
            PpsJsonInput::StringList(list) => {
                rows_total = list.len();
                phrases = list;
            }
            PpsJsonInput::ObjectList(list) => {
                rows_total = list.len();
                phrases = list.into_iter().map(|r| r.tortured).collect();
            }
            PpsJsonInput::Structured {
                phrases: p,
                whitelist: w,
                wordlist: d,
            } => {
                rows_total = p.len();
                phrases = p;
                whitelist = w;
                wordlist = d;
            }
            PpsJsonInput::StructuredObjects {
                phrases: p,
                whitelist: w,
                wordlist: d,
            } => {
                rows_total = p.len();
                phrases = p.into_iter().map(|r| r.tortured).collect();
                whitelist = w;
                wordlist = d;
            }
        }
    } else {
        let first_line = text.lines().next().unwrap_or("");
        let delim = if first_line.contains('\t') { b'\t' } else { b',' };
        let rows = parse_delimited_rows(text, delim);
        if !rows.is_empty() {
            let headers: Vec<String> = rows[0]
                .fields
                .iter()
                .map(|h| normalize_header_key(h))
                .collect();
            let detected_col = find_col(
                &headers,
                &["tortured", "torturedphrase", "phrase", "term", "fingerprint"],
            );
            let (col_idx, start_row) = match detected_col {
                Some(idx) => (idx, 1usize),
                None => (0usize, 0usize),
            };
            for row in rows.iter().skip(start_row) {
                rows_total += 1;
                if row.malformed {
                    rows_malformed += 1;
                    continue;
                }
                if let Some(val) = row.fields.get(col_idx) {
                    let trimmed = val.trim();
                    if !trimmed.is_empty() {
                        phrases.push(trimmed.to_owned());
                    }
                }
            }
        }
    }

    check_reject_rate(rows_malformed, rows_total)?;

    let phrase_refs: Vec<&str> = phrases.iter().map(String::as_str).collect();
    let wl_refs: Vec<&str> = whitelist.iter().map(String::as_str).collect();
    let dict_refs: Vec<&str> = wordlist.iter().map(String::as_str).collect();

    let automaton = LexiconAutomaton::from_entries(&phrase_refs, &wl_refs, &dict_refs)?;
    automaton.write_registry(out_path, source_blake3)?;

    Ok(CompiledRegistryStats {
        output_path: out_path.to_path_buf(),
        rows_total,
        rows_written: automaton.pps_entry_count(),
        rows_malformed,
        rows_skipped_no_id: 0,
        source_blake3,
        source_sha256_hex,
    })
}

// ============================================================================
// 4. ICLAC / Cellosaurus Misidentified Cell Lines TSV/CSV -> `iclac_cellosaurus.bin`
// ============================================================================

fn parse_cvcl_id(raw: &str) -> Option<u32> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let stripped = trimmed
        .strip_prefix("CVCL_")
        .or_else(|| trimmed.strip_prefix("cvcl_"))
        .or_else(|| trimmed.strip_prefix("CVCL:"))
        .or_else(|| trimmed.strip_prefix("cvcl:"))
        .unwrap_or(trimmed);
    if stripped.is_empty() {
        return None;
    }
    if stripped.bytes().all(|b| b.is_ascii_digit()) {
        return stripped.parse::<u32>().ok();
    }
    // Alphanumeric Cellosaurus accessions (e.g., `CVCL_A1B2`) map deterministically into base-36
    // offset above `10_000_000` so they never collide with pure-decimal accessions.
    u32::from_str_radix(stripped, 36)
        .ok()
        .and_then(|v| v.checked_add(10_000_000))
}

/// Compiles ICLAC / Cellosaurus misidentified cell lines (TSV or CSV) into `iclac_cellosaurus.bin`.
pub fn compile_iclac_table(
    raw: &[u8],
    out_path: &Path,
) -> Result<CompiledRegistryStats, SyncError> {
    let source_blake3 = *blake3::hash(raw).as_bytes();
    let source_sha256_hex = sha256_hex(raw);

    let text = strip_utf8_bom(core::str::from_utf8(raw).map_err(|e| SyncError::InvalidInput {
        feed: "iclac_cellosaurus",
        detail: format!("invalid UTF-8: {e}"),
    })?);
    let filtered_text: String = text
        .lines()
        .filter(|l| {
            let t = l.trim();
            !t.is_empty() && !t.starts_with("##")
        })
        .collect::<Vec<_>>()
        .join("\n");
    let first_line = filtered_text.lines().next().unwrap_or("");
    let delim = if first_line.contains('\t') { b'\t' } else { b',' };
    let rows = parse_delimited_rows(&filtered_text, delim);
    if rows.is_empty() {
        return Err(SyncError::InvalidInput {
            feed: "iclac_cellosaurus",
            detail: "empty ICLAC/Cellosaurus input".to_owned(),
        });
    }

    let headers: Vec<String> = rows[0]
        .fields
        .iter()
        .map(|h| normalize_header_key(h))
        .collect();
    let name_col = find_col(
        &headers,
        &[
            "misidentifiedcellline",
            "cellline",
            "name",
            "misidentifiedcelllinename",
            "id",
        ],
    )
    .unwrap_or(0);
    let cvcl_col = find_col(
        &headers,
        &[
            "cellosaurusaccession",
            "cellosaurusid",
            "cvcl",
            "accession",
            "cvclid",
            "ac",
        ],
    );
    let contam_col = find_col(
        &headers,
        &[
            "contaminatingcellline",
            "trueidentity",
            "contaminant",
            "ishelacontaminated",
            "notes",
        ],
    );

    let mut rows_total = 0usize;
    let mut rows_malformed = 0usize;
    let mut rows_skipped_no_id = 0usize;
    let mut inputs: Vec<IclacEntryInput> = Vec::new();
    let mut synthetic_id: u32 = 900_000_000;

    for row in rows.iter().skip(1) {
        rows_total += 1;
        if row.malformed {
            rows_malformed += 1;
            continue;
        }
        let name = row.fields.get(name_col).map_or("", String::as_str).trim();
        if name.is_empty() {
            rows_skipped_no_id += 1;
            continue;
        }
        let cvcl_id = cvcl_col
            .and_then(|c| row.fields.get(c))
            .and_then(|s| parse_cvcl_id(s))
            .unwrap_or_else(|| {
                let id = synthetic_id;
                synthetic_id = synthetic_id.saturating_add(1);
                id
            });
        let is_hela_contaminated = contam_col
            .and_then(|c| row.fields.get(c))
            .is_some_and(|s| {
                let lc = s.to_ascii_lowercase();
                lc.contains("hela") || lc == "true" || lc == "1" || lc == "yes"
            });
        inputs.push(IclacEntryInput {
            cvcl_id,
            name: name.to_owned(),
            is_hela_contaminated,
        });
    }

    check_reject_rate(rows_malformed, rows_total)?;

    let registry = IclacRegistry::from_entries(&inputs)?;
    registry.write_registry(out_path, source_blake3)?;

    Ok(CompiledRegistryStats {
        output_path: out_path.to_path_buf(),
        rows_total,
        rows_written: inputs.len(),
        rows_malformed,
        rows_skipped_no_id,
        source_blake3,
        source_sha256_hex,
    })
}

// ============================================================================
// Network / Local Feed Loader + `sync_registries` Orchestrator
// ============================================================================

/// Validates remote feed URLs before opening outbound connections:
/// - Requires `http://` or `https://`
/// - Permits loopback (`localhost`, `127.0.0.0/8`, `::1`) for local test servers
/// - Blocks RFC-1918 private IPs, link-local/cloud metadata (`169.254.0.0/16`, `fe80::/10`, `fc00::/7`), and `0.0.0.0`.
pub(crate) fn validate_remote_url(url: &str) -> Result<(), String> {
    let rest = crate::refs::strip_prefix_ignore_ascii_case(url.trim(), "https://")
        .or_else(|| crate::refs::strip_prefix_ignore_ascii_case(url.trim(), "http://"))
        .ok_or_else(|| "URL must use http:// or https:// scheme".to_owned())?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("").trim();
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let host = if let Some(bracketed) = host_port.strip_prefix('[') {
        bracketed
            .split(']')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase()
    } else {
        host_port
            .split(':')
            .next()
            .unwrap_or("")
            .trim_end_matches('.')
            .to_ascii_lowercase()
    };
    if host.is_empty() {
        return Err("empty host in remote URL".to_owned());
    }
    if host == "localhost" {
        return Ok(());
    }
    if host == "metadata.google.internal" || host.ends_with(".internal") {
        return Err(format!("blocked private/metadata host: {host}"));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                if v4.is_loopback() {
                    return Ok(());
                }
                let oct = v4.octets();
                let is_private_or_meta = oct[0] == 10
                    || (oct[0] == 172 && (16..=31).contains(&oct[1]))
                    || (oct[0] == 192 && oct[1] == 168)
                    || (oct[0] == 169 && oct[1] == 254)
                    || v4.is_unspecified();
                if is_private_or_meta {
                    return Err(format!("blocked private/link-local IPv4 host: {v4}"));
                }
            }
            IpAddr::V6(v6) => {
                if v6.is_loopback() {
                    return Ok(());
                }
                let seg0 = v6.segments()[0];
                let is_private_or_link_local = (seg0 & 0xfe00) == 0xfc00
                    || (seg0 & 0xffc0) == 0xfe80
                    || v6.is_unspecified();
                if is_private_or_link_local {
                    return Err(format!("blocked private/link-local IPv6 host: {v6}"));
                }
            }
        }
    }
    Ok(())
}

fn load_feed_bytes(source: &FeedSource, cfg: &SyncConfig) -> Result<(String, Vec<u8>), SyncError> {
    match source {
        FeedSource::LocalFile(path) => {
            let bytes = fs::read(path)?;
            let label = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("local_feed")
                .to_owned();
            Ok((label, bytes))
        }
        FeedSource::Url(url) => {
            if !cfg.allow_network {
                return Err(SyncError::NetworkDisabled(url.clone()));
            }
            validate_remote_url(url).map_err(|detail| SyncError::HttpFailed {
                url: url.clone(),
                status: None,
                detail,
            })?;
            let agent: ureq::Agent = ureq::Agent::config_builder()
                .timeout_global(Some(Duration::from_secs(cfg.timeout_secs)))
                .max_redirects(5)
                .user_agent(cfg.user_agent.as_str())
                .http_status_as_error(false)
                .build()
                .into();
            let mut resp = agent.get(url).call().map_err(|e| SyncError::HttpFailed {
                url: url.clone(),
                status: None,
                detail: e.to_string(),
            })?;
            let status = resp.status().as_u16();
            if status != 200 {
                return Err(SyncError::HttpFailed {
                    url: url.clone(),
                    status: Some(status),
                    detail: format!("unexpected HTTP status {status}"),
                });
            }
            let bytes = resp
                .body_mut()
                .with_config()
                .limit(cfg.max_response_bytes)
                .read_to_vec()
                .map_err(|e| SyncError::HttpFailed {
                    url: url.clone(),
                    status: Some(status),
                    detail: e.to_string(),
                })?;
            Ok((url.clone(), bytes))
        }
    }
}

/// Downloads (or reads from local files) and compiles all configured binary registries atomically,
/// emitting a deterministic SHA-256 manifest alongside the `.bin` outputs.
pub fn sync_registries(cfg: &SyncConfig) -> Result<SyncSummary, SyncError> {
    fs::create_dir_all(&cfg.registry_dir)?;
    let mut manifest_entries: BTreeMap<String, (String, String, usize)> = BTreeMap::new();

    let retraction_index = if let Some(src) = cfg.retraction_watch.as_ref() {
        let (label, bytes) = load_feed_bytes(src, cfg)?;
        let out = cfg.registry_dir.join(RETRACTION_INDEX_FILENAME);
        let stats = compile_retraction_watch_csv(&bytes, &out)?;
        manifest_entries.insert(
            RETRACTION_INDEX_FILENAME.to_owned(),
            (stats.source_sha256_hex.clone(), label, stats.rows_written),
        );
        Some(stats)
    } else {
        None
    };

    let venue_integrity = if let Some(src) = cfg.hijacked_journals.as_ref() {
        let (label, bytes) = load_feed_bytes(src, cfg)?;
        let out = cfg.registry_dir.join(VENUE_INTEGRITY_FILENAME);
        let stats = compile_hijacked_journals_csv(&bytes, &out)?;
        manifest_entries.insert(
            VENUE_INTEGRITY_FILENAME.to_owned(),
            (stats.source_sha256_hex.clone(), label, stats.rows_written),
        );
        Some(stats)
    } else {
        None
    };

    let lexicon_automaton = if let Some(src) = cfg.pps_lexicon.as_ref() {
        let (label, bytes) = load_feed_bytes(src, cfg)?;
        let out = cfg.registry_dir.join(LEXICON_AUTOMATON_FILENAME);
        let stats = compile_pps_lexicon(&bytes, &out)?;
        manifest_entries.insert(
            LEXICON_AUTOMATON_FILENAME.to_owned(),
            (stats.source_sha256_hex.clone(), label, stats.rows_written),
        );
        Some(stats)
    } else {
        None
    };

    let iclac_cellosaurus = if let Some(src) = cfg.iclac_table.as_ref() {
        let (label, bytes) = load_feed_bytes(src, cfg)?;
        let out = cfg.registry_dir.join(ICLAC_CELLOSAURUS_FILENAME);
        let stats = compile_iclac_table(&bytes, &out)?;
        manifest_entries.insert(
            ICLAC_CELLOSAURUS_FILENAME.to_owned(),
            (stats.source_sha256_hex.clone(), label, stats.rows_written),
        );
        Some(stats)
    } else {
        None
    };

    let manifest_path = cfg
        .manifest_path
        .clone()
        .unwrap_or_else(|| cfg.registry_dir.join(SYNC_MANIFEST_FILENAME));
    let mut manifest_buf = String::new();
    for (bin_name, (sha256, label, rows)) in manifest_entries {
        manifest_buf.push_str(&format!("{sha256}  {bin_name}  rows={rows}  source={label}\n"));
    }
    let parent_dir = match manifest_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => {
            fs::create_dir_all(p)?;
            p
        }
        _ => Path::new("."),
    };
    let file_name = manifest_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(SYNC_MANIFEST_FILENAME);
    let seq = MANIFEST_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_manifest = parent_dir.join(format!("{file_name}.tmp.{}.{seq}", std::process::id()));
    let write_res = (|| -> Result<(), std::io::Error> {
        let mut f = File::create(&tmp_manifest)?;
        f.write_all(manifest_buf.as_bytes())?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp_manifest, &manifest_path)?;
        let dir_fd = File::open(parent_dir)?;
        dir_fd.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_manifest);
        return Err(SyncError::Io(err));
    }

    Ok(SyncSummary {
        retraction_index,
        venue_integrity,
        lexicon_automaton,
        iclac_cellosaurus,
        manifest_path,
    })
}
