//! Reference, retraction, hijacked-venue, and sneaked-reference auditing (Wave 3 — M3).
//!
//! Provides:
//! - Zero-copy `MappedRegistry` loaders (`RetractionIndex`, `VenueIntegrityIndex`, `RefRegistryBundle`)
//! - Sound 4-state temporal retraction logic (never firing 90-day hard violations on `pub_date` alone,
//!   conservative partial-date interval bounds, and `±3`-sentence critique suppression)
//! - Hijacked-venue lookup by `IssnU32`, normalized journal-title BLAKE3-64, and hijacker host hash
//! - Opt-in `--allow-network` multi-source verification waterfall (`online`)
//! - Normalized `text_buf` Myers bit-parallel `M2` sneaked-reference detector (`sneaked`)

pub mod online;
pub mod sneaked;

use std::path::{Path, PathBuf};

use ns_core::ids::{
    AnchorKind, DetectorId, DocId, FindingId, IssnU32, RunId, ScopeKind, canonical_doi_hash,
    hash_author_surname,
};
use ns_core::number::SourceChannel;
use ns_core::registry::{
    MappedRegistry, PackedDate, RegistryError, RegistryKind, RetractionEntry, VenueIntegrityEntry,
};
use ns_core::slab::DocView;
use ns_core::verdict::{EpistemicClass, FindingRecord, UndecidableReason, VerdictKind};
use thiserror::Error;
use unicode_normalization::UnicodeNormalization;

use crate::sync::{RETRACTION_INDEX_FILENAME, VENUE_INTEGRITY_FILENAME, days_in_month};

/// Locked numeric `DetectorId`s for `ns-audit::refs` (300..=305).
pub const DETECTOR_REF_RETRACTION: DetectorId = DetectorId(300);
pub const DETECTOR_REF_HIJACKED_VENUE: DetectorId = DetectorId(301);
pub const DETECTOR_REF_PHANTOM_SINGLE: DetectorId = DetectorId(302);
pub const DETECTOR_REF_IDENTIFIER_HIJACK: DetectorId = DetectorId(303);
pub const DETECTOR_REF_PAPER_PHANTOM_HIGH: DetectorId = DetectorId(304);
pub const DETECTOR_REF_SNEAKED_M2: DetectorId = DetectorId(305);

/// `RetractionEntry::nature` discriminants.
pub const RETRACTION_NATURE_RETRACTION: u8 = 1;
pub const RETRACTION_NATURE_EOC: u8 = 2;
pub const RETRACTION_NATURE_CORRECTION: u8 = 3;
pub const RETRACTION_NATURE_REINSTATEMENT: u8 = 4;

/// `VenueIntegrityEntry::flags` bitmasks.
pub const VENUE_FLAG_HIJACKED: u16 = 1 << 0;
pub const VENUE_FLAG_PREDATORY: u16 = 1 << 1;
pub const VENUE_FLAG_CLONED_DOMAIN: u16 = 1 << 2;
pub const VENUE_FLAG_TITLE_HASH_RECORD: u16 = 1 << 3;
pub const VENUE_FLAG_HIJACKER_HOST_RECORD: u16 = 1 << 4;

/// Minimum days after retraction with a verified `submission_date` to confirm a hard violation.
pub const POST_RETRACTION_HARD_DAYS: i64 = 90;

/// Minimum days after retraction with `pub_date` ONLY (no `submission_date`) for `AdvisoryReview`.
pub const POST_RETRACTION_PUBDATE_ADVISORY_DAYS: i64 = 730;

/// Errors arising when loading offline reference registries in strict mode.
#[derive(Debug, Error)]
pub enum RefAuditError {
    #[error("missing required binary registry: {0}")]
    MissingRegistry(PathBuf),
    #[error("registry integrity/open error: {0}")]
    Registry(#[from] RegistryError),
}

/// Extracts the packed `u128` DOI hash from a `RetractionEntry`.
#[must_use]
pub const fn retraction_entry_doi_hash(entry: &RetractionEntry) -> u128 {
    ((entry.doi_hash_hi as u128) << 64) | (entry.doi_hash_lo as u128)
}

/// Deterministic sort key partitioning `VenueIntegrityEntry` into 3 contiguous O(log N) buckets:
/// - `(0, 0, title_hash, hijacker_hash)` for normalized journal titles
/// - `(0, 1, 0, hijacker_hash)` for hijacker URL hosts
/// - `(issn_u32, 2, legit_hash, hijacker_hash)` for ISSN records
#[must_use]
pub const fn venue_sort_key(e: &VenueIntegrityEntry) -> (u32, u8, u64, u64) {
    let bucket = if e.issn_u32 != 0 {
        2u8
    } else if (e.flags & VENUE_FLAG_TITLE_HASH_RECORD) != 0 {
        0u8
    } else {
        1u8
    };
    (e.issn_u32, bucket, e.legitimate_host_hash, e.hijacker_host_hash)
}

/// Safe ASCII case-insensitive prefix stripper that never panics on multi-byte UTF-8 boundaries.
#[must_use]
pub(crate) fn strip_prefix_ignore_ascii_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let head = s.as_bytes().get(..prefix.len())?;
    if head.eq_ignore_ascii_case(prefix.as_bytes()) && s.is_char_boundary(prefix.len()) {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

/// Extracts a canonicalized ASCII lowercase host from a URL or bare hostname.
#[must_use]
pub fn extract_host(url_or_host: &str) -> Option<String> {
    let mut s = url_or_host.trim();
    if s.is_empty() {
        return None;
    }
    for prefix in ["https://", "http://", "//"] {
        if let Some(rest) = strip_prefix_ignore_ascii_case(s, prefix) {
            s = rest;
            break;
        }
    }
    let host_port = s.split(['/', '?', '#']).next().unwrap_or("").trim();
    let host = host_port
        .rsplit_once('@')
        .map_or(host_port, |(_, h)| h)
        .split(':')
        .next()
        .unwrap_or("")
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let host = host.strip_prefix("www.").unwrap_or(&host).to_owned();
    if host.is_empty() || !host.contains('.') {
        return None;
    }
    Some(host)
}

/// Computes a canonical BLAKE3-64 hash of a normalized URL host (`0` if empty/invalid).
#[must_use]
pub fn normalize_host_hash(url_or_host: &str) -> u64 {
    let Some(host) = extract_host(url_or_host) else {
        return 0;
    };
    blake3_64_nonzero(host.as_bytes())
}

/// Computes a canonical BLAKE3-64 hash of a normalized journal title (`0` if empty).
#[must_use]
pub fn normalize_journal_title_hash(title: &str) -> u64 {
    let mut tokens: Vec<String> = Vec::new();
    let mut cur = String::new();
    for ch in title.nfkd() {
        if ('\u{0300}'..='\u{036F}').contains(&ch) {
            continue;
        }
        if ch == '&' {
            if !cur.is_empty() {
                tokens.push(core::mem::take(&mut cur));
            }
            tokens.push("and".to_owned());
            continue;
        }
        if ch.is_alphanumeric() {
            for lc in ch.to_lowercase() {
                cur.push(lc);
            }
        } else if !cur.is_empty() {
            tokens.push(core::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    if tokens.is_empty() {
        return 0;
    }
    let joined = tokens.join(" ");
    blake3_64_nonzero(joined.as_bytes())
}

fn blake3_64_nonzero(bytes: &[u8]) -> u64 {
    let digest = blake3::hash(bytes);
    let mut lo = [0u8; 8];
    lo.copy_from_slice(&digest.as_bytes()[..8]);
    let v = u64::from_le_bytes(lo);
    if v == 0 { 1 } else { v }
}

// ============================================================================
// Zero-Copy Mmap Offline Indexes
// ============================================================================

/// Zero-copy `MappedRegistry` wrapper over `retraction_index.bin` with O(log N) binary search.
#[derive(Debug)]
pub struct RetractionIndex {
    mapped: MappedRegistry,
}

impl RetractionIndex {
    /// Opens and verifies `retraction_index.bin`, validating its `RetractionEntry` layout up front.
    pub fn open(path: &Path) -> Result<Self, RegistryError> {
        let mapped = MappedRegistry::open(path, RegistryKind::RetractionIndex)?;
        let _ = mapped.payload_as::<RetractionEntry>()?;
        Ok(Self { mapped })
    }

    #[must_use]
    pub fn entries(&self) -> &[RetractionEntry] {
        self.mapped.payload_as::<RetractionEntry>().unwrap_or(&[])
    }

    /// O(log N) binary search by canonicalized `BLAKE3-128` DOI hash.
    #[must_use]
    pub fn lookup_doi_hash(&self, doi_hash: u128) -> Option<RetractionEntry> {
        if doi_hash == 0 {
            return None;
        }
        let entries = self.entries();
        let idx = entries
            .binary_search_by_key(&doi_hash, retraction_entry_doi_hash)
            .ok()?;
        entries.get(idx).copied()
    }

    /// Canonicalizes `raw_doi` and performs O(log N) binary search.
    #[must_use]
    pub fn lookup_doi(&self, raw_doi: &str) -> Option<RetractionEntry> {
        let hash = canonical_doi_hash(raw_doi).ok()?;
        self.lookup_doi_hash(hash)
    }

    /// Looks up a retraction entry by PubMed ID (binary-searching PMID-only entries first).
    #[must_use]
    pub fn lookup_pmid(&self, pmid: u32) -> Option<RetractionEntry> {
        if pmid == 0 {
            return None;
        }
        let entries = self.entries();
        let zero_end = entries.partition_point(|e| retraction_entry_doi_hash(e) == 0);
        if let Ok(idx) = entries[..zero_end].binary_search_by_key(&pmid, |e| e.pmid) {
            return entries.get(idx).copied();
        }
        entries[zero_end..].iter().find(|e| e.pmid == pmid).copied()
    }
}

/// Zero-copy `MappedRegistry` wrapper over `venue_integrity.bin` with O(log N) binary search.
#[derive(Debug)]
pub struct VenueIntegrityIndex {
    mapped: MappedRegistry,
}

impl VenueIntegrityIndex {
    /// Opens and verifies `venue_integrity.bin`, validating its `VenueIntegrityEntry` layout.
    pub fn open(path: &Path) -> Result<Self, RegistryError> {
        let mapped = MappedRegistry::open(path, RegistryKind::VenueIntegrity)?;
        let _ = mapped.payload_as::<VenueIntegrityEntry>()?;
        Ok(Self { mapped })
    }

    #[must_use]
    pub fn entries(&self) -> &[VenueIntegrityEntry] {
        self.mapped.payload_as::<VenueIntegrityEntry>().unwrap_or(&[])
    }

    /// O(log N) binary search returning ALL `VenueIntegrityEntry` rows matching `issn`.
    #[must_use]
    pub fn lookup_issn_all(&self, issn: IssnU32) -> &[VenueIntegrityEntry] {
        if issn.0 == 0 {
            return &[];
        }
        let entries = self.entries();
        let start = entries.partition_point(|e| e.issn_u32 < issn.0);
        let mut end = start;
        while end < entries.len() && entries[end].issn_u32 == issn.0 {
            end += 1;
        }
        &entries[start..end]
    }

    /// O(log N) binary search by validated `IssnU32`.
    #[must_use]
    pub fn lookup_issn(&self, issn: IssnU32) -> Option<VenueIntegrityEntry> {
        self.lookup_issn_all(issn).first().copied()
    }

    /// O(log N) binary search returning ALL title-hash records matching `title`.
    #[must_use]
    pub fn lookup_journal_title_all(&self, title: &str) -> &[VenueIntegrityEntry] {
        let title_hash = normalize_journal_title_hash(title);
        if title_hash == 0 {
            return &[];
        }
        let entries = self.entries();
        let start = entries.partition_point(|e| venue_sort_key(e) < (0, 0, title_hash, 0));
        let mut end = start;
        while end < entries.len()
            && entries[end].issn_u32 == 0
            && (entries[end].flags & VENUE_FLAG_TITLE_HASH_RECORD) != 0
            && entries[end].legitimate_host_hash == title_hash
        {
            end += 1;
        }
        &entries[start..end]
    }

    /// O(log N) binary search by normalized journal-title BLAKE3-64 hash.
    #[must_use]
    pub fn lookup_journal_title(&self, title: &str) -> Option<VenueIntegrityEntry> {
        self.lookup_journal_title_all(title).first().copied()
    }

    /// Returns `true` if `host_hash` matches any recorded authentic/legitimate journal host.
    #[must_use]
    pub fn is_known_legitimate_host(&self, host_hash: u64) -> bool {
        if host_hash == 0 {
            return false;
        }
        self.entries()
            .iter()
            .any(|e| e.issn_u32 != 0 && e.legitimate_host_hash == host_hash)
    }

    /// O(log N) binary search by normalized hijacker URL host hash.
    #[must_use]
    pub fn lookup_hijacker_host(&self, url_or_host: &str) -> Option<VenueIntegrityEntry> {
        let host_hash = normalize_host_hash(url_or_host);
        if host_hash == 0 {
            return None;
        }
        let entries = self.entries();
        let pos = entries.partition_point(|e| venue_sort_key(e) < (0, 1, 0, host_hash));
        let cand = entries.get(pos)?;
        (cand.issn_u32 == 0
            && (cand.flags & VENUE_FLAG_HIJACKER_HOST_RECORD) != 0
            && cand.hijacker_host_hash == host_hash)
            .then_some(*cand)
    }
}

/// Optional bundle of offline reference registries.
///
/// Missing files are NEVER silently skipped: `open_dir(..., true)` returns
/// `Err(RefAuditError::MissingRegistry)`, and `open_dir(..., false)` leaves the missing slot as
/// `None` so `audit_refs_offline` / `audit_refs_document` emits explicit
/// `VerdictKind::Undecidable(UndecidableReason::MissingRegistry)` findings.
#[derive(Debug, Default)]
pub struct RefRegistryBundle {
    pub retractions: Option<RetractionIndex>,
    pub venues: Option<VenueIntegrityIndex>,
}

impl RefRegistryBundle {
    /// Opens `retraction_index.bin` and `venue_integrity.bin` from `dir`.
    pub fn open_dir(dir: &Path, strict: bool) -> Result<Self, RefAuditError> {
        let ret_path = dir.join(RETRACTION_INDEX_FILENAME);
        let venue_path = dir.join(VENUE_INTEGRITY_FILENAME);

        let retractions = if ret_path.exists() {
            Some(RetractionIndex::open(&ret_path)?)
        } else if strict {
            return Err(RefAuditError::MissingRegistry(ret_path));
        } else {
            None
        };

        let venues = if venue_path.exists() {
            Some(VenueIntegrityIndex::open(&venue_path)?)
        } else if strict {
            return Err(RefAuditError::MissingRegistry(venue_path));
        } else {
            None
        };

        Ok(Self {
            retractions,
            venues,
        })
    }
}

// ============================================================================
// Conservative Date Interval Math & 4-State Temporal Retraction Logic
// ============================================================================

/// Howard Hinnant's exact civil-date-to-days conversion (days since 1970-01-01).
const fn days_from_civil(year: i64, month: u8, day: u8) -> i64 {
    let m = month as i64;
    let d = day as i64;
    let y = if m <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Returns the conservative inclusive day interval `[min_day, max_day]` for a partial/exact `PackedDate`.
#[must_use]
pub const fn packed_date_day_interval(d: PackedDate) -> Option<(i64, i64)> {
    if d.year == 0 {
        return None;
    }
    let y = d.year as i64;
    if d.month == 0 {
        return Some((days_from_civil(y, 1, 1), days_from_civil(y, 12, 31)));
    }
    if d.month > 12 {
        return None;
    }
    let last_day = days_in_month(d.year, d.month);
    if d.day == 0 {
        return Some((days_from_civil(y, d.month, 1), days_from_civil(y, d.month, last_day)));
    }
    if d.day > last_day {
        return None;
    }
    let exact = days_from_civil(y, d.month, d.day);
    Some((exact, exact))
}

/// Four-state retraction lookup classification preserved per reference.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RetractionLookupState {
    Retracted(RetractionEntry),
    CleanIndexed,
    UnknownNotIndexed,
    NoIdentifier,
}

/// Deterministic temporal classification for a matched retracted reference.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RetractionTemporalStatus {
    /// Cited strictly before the retraction notice date (`0` findings).
    PreRetraction,
    /// Verified `submission_date` falls within the `[0, 90)` day post-retraction grace/overlap window (`0` hard violations).
    GraceWindow,
    /// Verified `submission_date >= retraction_date + 90 days` without critique cues (`DeterministicViolation`).
    PostRetractionConfirmed,
    /// No verified `submission_date`, and `pub_date` is either absent or `< retraction_date + 730 days` (`Undecidable(MissingSubmissionDate)`).
    UnverifiedSubmissionWithinLag,
    /// No verified `submission_date`, `pub_date >= retraction_date + 730 days` (`AdvisoryReview` — NEVER `DeterministicViolation`).
    PostRetractionUnverifiedSubmission,
    /// Local `±3`-sentence context acknowledges retraction or critiques the cited work (`0` violations).
    CritiqueCitation,
}

/// Deterministic pre-filter status for non-paper hosts and parser artifacts.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RefPreFilterStatus {
    AcademicPaper,
    NonPaper,
    ParserUncertain,
}

/// Classifies non-paper software/data hosts and parser-uncertain entries deterministically.
#[must_use]
pub fn prefilter_reference(raw_text: &str, url_host: Option<&str>) -> RefPreFilterStatus {
    const NON_PAPER_HOSTS: &[&str] = &[
        "github.com",
        "gitlab.com",
        "huggingface.co",
        "zenodo.org",
        "osf.io",
        "figshare.com",
        "datadryad.org",
        "dryad.org",
        "pypi.org",
        "cran.r-project.org",
        "kaggle.com",
    ];
    if let Some(host) = url_host.and_then(extract_host)
        && NON_PAPER_HOSTS
            .iter()
            .any(|&h| host == h || host.ends_with(&format!(".{h}")))
    {
        return RefPreFilterStatus::NonPaper;
    }
    let lc = raw_text.to_ascii_lowercase();
    if NON_PAPER_HOSTS.iter().any(|&h| lc.contains(h)) {
        return RefPreFilterStatus::NonPaper;
    }
    let trimmed = raw_text.trim();
    if trimmed.len() < 12 {
        return RefPreFilterStatus::ParserUncertain;
    }
    if trimmed.to_ascii_lowercase().starts_with("isbn") {
        return RefPreFilterStatus::ParserUncertain;
    }
    RefPreFilterStatus::AcademicPaper
}

/// Detects explicit critique or retraction-acknowledgment cues within a local citation context window.
#[must_use]
pub fn has_critique_context(context: &str) -> bool {
    const CRITIQUE_CUES: &[&str] = &[
        "retracted",
        "retraction",
        "withdrawn",
        "erratum",
        "corrigendum",
        "expression of concern",
        "fraudulent",
        "fabricated",
        "falsified",
        "data fabrication",
        "image manipulation",
        "scientific misconduct",
        "research misconduct",
        "discredited",
        "debunked",
        "refuted",
        "comment on",
        "re-analysis of",
        "reanalysis of",
        "meta-analysis of retracted",
    ];
    let lc = context.to_ascii_lowercase();
    CRITIQUE_CUES.iter().any(|&cue| lc.contains(cue))
}

/// Evaluates the sound 4-state temporal retraction status with conservative partial-date intervals.
#[must_use]
pub fn evaluate_retraction_temporal(
    retraction_date: PackedDate,
    submission_date: Option<PackedDate>,
    pub_date: Option<PackedDate>,
    citing_context: &str,
) -> RetractionTemporalStatus {
    if has_critique_context(citing_context) {
        return RetractionTemporalStatus::CritiqueCitation;
    }

    let Some((ret_min, ret_max)) = packed_date_day_interval(retraction_date) else {
        return RetractionTemporalStatus::UnverifiedSubmissionWithinLag;
    };

    // Preferred path: verified citing submission_date
    if let Some(sub) = submission_date
        && let Some((sub_min, sub_max)) = packed_date_day_interval(sub)
    {
        if sub_max < ret_min {
            return RetractionTemporalStatus::PreRetraction;
        }
        if sub_min >= ret_max.saturating_add(POST_RETRACTION_HARD_DAYS) {
            return RetractionTemporalStatus::PostRetractionConfirmed;
        }
        return RetractionTemporalStatus::GraceWindow;
    }

    // Fallback path: pub_date ONLY — NEVER fires the 90-day hard DeterministicViolation rule!
    if let Some(pubd) = pub_date
        && let Some((pub_min, pub_max)) = packed_date_day_interval(pubd)
    {
        if pub_max < ret_min {
            return RetractionTemporalStatus::PreRetraction;
        }
        if pub_min >= ret_max.saturating_add(POST_RETRACTION_PUBDATE_ADVISORY_DAYS) {
            return RetractionTemporalStatus::PostRetractionUnverifiedSubmission;
        }
        return RetractionTemporalStatus::UnverifiedSubmissionWithinLag;
    }

    RetractionTemporalStatus::UnverifiedSubmissionWithinLag
}

// ============================================================================
// Offline Reference Auditing Entry Points
// ============================================================================

/// Document-level publication/submission metadata for temporal retraction auditing.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct DocDateMetadata {
    pub submission_date: Option<PackedDate>,
    pub pub_date: Option<PackedDate>,
    pub has_supplementary_files: bool,
}

/// Configuration for `audit_refs_offline` and `audit_refs_document`.
#[derive(Clone, Debug)]
pub struct RefAuditConfig {
    pub run_id: RunId,
}

impl Default for RefAuditConfig {
    fn default() -> Self {
        Self { run_id: RunId(0) }
    }
}

/// Per-reference input record for offline retraction and hijacked-venue auditing.
#[derive(Clone, Debug, Default)]
pub struct RefContextInput {
    pub ref_id: u32,
    pub doi_hash: u128,
    pub pmid: u32,
    pub arxiv_id_packed: u64,
    pub year: u16,
    pub issn: Option<IssnU32>,
    pub venue_title: Option<String>,
    pub url_host: Option<String>,
    pub raw_text: String,
    pub citing_context: String,
    pub page_idx: u32,
    pub bbox: [f32; 4],
    pub byte_start: u32,
    pub byte_end: u32,
}

/// Per-reference offline audit outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefOfflineResult {
    pub ref_id: u32,
    pub prefilter: RefPreFilterStatus,
    pub lookup_state: RetractionLookupState,
    pub temporal_status: Option<RetractionTemporalStatus>,
    pub hijacked_venue_match: Option<VenueIntegrityEntry>,
}

/// Complete offline reference audit report for one document.
#[derive(Clone, Debug)]
pub struct RefAuditReport {
    pub doc_id: DocId,
    pub ref_results: Vec<RefOfflineResult>,
    pub findings: Vec<FindingRecord>,
}

/// Audits a slice of `RefContextInput`s against offline mmap'd retraction & hijacked-venue registries.
#[must_use]
pub fn audit_refs_offline(
    doc_id: DocId,
    refs: &[RefContextInput],
    doc_dates: &DocDateMetadata,
    registries: &RefRegistryBundle,
    cfg: &RefAuditConfig,
) -> RefAuditReport {
    let mut findings: Vec<FindingRecord> = Vec::new();
    let mut ref_results: Vec<RefOfflineResult> = Vec::with_capacity(refs.len());

    // Zero silent skip: missing binary registries MUST emit explicit Undecidable(MissingRegistry).
    if registries.retractions.is_none() {
        push_ref_finding(
            &mut findings,
            doc_id,
            cfg.run_id,
            DETECTOR_REF_RETRACTION,
            AnchorKind::Document,
            0,
            0,
            EpistemicClass::AdvisoryReview,
            VerdictKind::Undecidable,
            UndecidableReason::MissingRegistry,
            0,
            65535,
            0,
            [0.0; 4],
            0,
            0,
            vec![1u8],
        );
    }
    if registries.venues.is_none() {
        push_ref_finding(
            &mut findings,
            doc_id,
            cfg.run_id,
            DETECTOR_REF_HIJACKED_VENUE,
            AnchorKind::Document,
            0,
            0,
            EpistemicClass::AdvisoryReview,
            VerdictKind::Undecidable,
            UndecidableReason::MissingRegistry,
            0,
            65535,
            0,
            [0.0; 4],
            0,
            0,
            vec![2u8],
        );
    }

    for r in refs {
        let prefilter = prefilter_reference(&r.raw_text, r.url_host.as_deref());

        // 1. 4-State Temporal Retraction Check
        let (lookup_state, temporal_status) = if r.doi_hash == 0 && r.pmid == 0 {
            (RetractionLookupState::NoIdentifier, None)
        } else if let Some(ret_idx) = registries.retractions.as_ref() {
            let found = ret_idx
                .lookup_doi_hash(r.doi_hash)
                .or_else(|| ret_idx.lookup_pmid(r.pmid));
            if let Some(entry) = found {
                let status = evaluate_retraction_temporal(
                    entry.retraction_date,
                    doc_dates.submission_date,
                    doc_dates.pub_date,
                    &r.citing_context,
                );
                emit_retraction_finding(&mut findings, doc_id, cfg.run_id, r, entry, status);
                (RetractionLookupState::Retracted(entry), Some(status))
            } else {
                (RetractionLookupState::CleanIndexed, None)
            }
        } else {
            (RetractionLookupState::UnknownNotIndexed, None)
        };

        // 2. Hijacked Venue Check
        let hijacked_venue_match = registries.venues.as_ref().and_then(|v_idx| {
            check_hijacked_venue(&mut findings, doc_id, cfg.run_id, r, v_idx)
        });

        ref_results.push(RefOfflineResult {
            ref_id: r.ref_id,
            prefilter,
            lookup_state,
            temporal_status,
            hijacked_venue_match,
        });
    }

    RefAuditReport {
        doc_id,
        ref_results,
        findings,
    }
}

fn emit_retraction_finding(
    findings: &mut Vec<FindingRecord>,
    doc_id: DocId,
    run_id: RunId,
    r: &RefContextInput,
    entry: RetractionEntry,
    status: RetractionTemporalStatus,
) {
    // Reinstated papers are NOT retracted: suppress all violation/undecidable findings.
    if entry.nature == RETRACTION_NATURE_REINSTATEMENT {
        return;
    }

    let mut witness = Vec::with_capacity(32);
    witness.extend_from_slice(&entry.doi_hash_lo.to_le_bytes());
    witness.extend_from_slice(&entry.doi_hash_hi.to_le_bytes());
    witness.extend_from_slice(&entry.reason_bitmask.to_le_bytes());
    witness.extend_from_slice(&entry.retraction_date.year.to_le_bytes());
    witness.push(entry.retraction_date.month);
    witness.push(entry.retraction_date.day);
    witness.push(entry.nature);
    witness.push(status as u8);

    match status {
        RetractionTemporalStatus::PreRetraction
        | RetractionTemporalStatus::GraceWindow
        | RetractionTemporalStatus::CritiqueCitation => {}
        RetractionTemporalStatus::PostRetractionConfirmed => {
            // Only true Retractions (nature == 1) fire DeterministicViolation;
            // Corrections (nature == 3) and Expressions of Concern (nature == 2) stay AdvisoryReview.
            let is_hard_retraction = entry.nature == RETRACTION_NATURE_RETRACTION;
            let epistemic = if is_hard_retraction {
                EpistemicClass::DeterministicViolation
            } else {
                EpistemicClass::AdvisoryReview
            };
            push_ref_finding(
                findings,
                doc_id,
                run_id,
                DETECTOR_REF_RETRACTION,
                AnchorKind::RefEntry,
                u64::from(r.ref_id),
                entry.doi_hash_lo,
                epistemic,
                VerdictKind::Inconsistent,
                UndecidableReason::None,
                if is_hard_retraction { 3 } else { 1 },
                64000,
                r.page_idx,
                r.bbox,
                r.byte_start,
                r.byte_end,
                witness,
            );
        }
        RetractionTemporalStatus::UnverifiedSubmissionWithinLag => {
            push_ref_finding(
                findings,
                doc_id,
                run_id,
                DETECTOR_REF_RETRACTION,
                AnchorKind::RefEntry,
                u64::from(r.ref_id),
                entry.doi_hash_lo,
                EpistemicClass::AdvisoryReview,
                VerdictKind::Undecidable,
                UndecidableReason::MissingSubmissionDate,
                1,
                40000,
                r.page_idx,
                r.bbox,
                r.byte_start,
                r.byte_end,
                witness,
            );
        }
        RetractionTemporalStatus::PostRetractionUnverifiedSubmission => {
            push_ref_finding(
                findings,
                doc_id,
                run_id,
                DETECTOR_REF_RETRACTION,
                AnchorKind::RefEntry,
                u64::from(r.ref_id),
                entry.doi_hash_lo,
                EpistemicClass::AdvisoryReview,
                VerdictKind::Inconsistent,
                UndecidableReason::None,
                2,
                50000,
                r.page_idx,
                r.bbox,
                r.byte_start,
                r.byte_end,
                witness,
            );
        }
    }
}

fn check_hijacked_venue(
    findings: &mut Vec<FindingRecord>,
    doc_id: DocId,
    run_id: RunId,
    r: &RefContextInput,
    v_idx: &VenueIntegrityIndex,
) -> Option<VenueIntegrityEntry> {
    let ref_host_hash = r.url_host.as_deref().map_or(0, normalize_host_hash);

    // 1. Direct exact hijacker URL host match -> DeterministicViolation
    if let Some(host_str) = r.url_host.as_deref()
        && let Some(entry) = v_idx.lookup_hijacker_host(host_str)
    {
        emit_venue_finding(
            findings,
            doc_id,
            run_id,
            r,
            entry,
            EpistemicClass::DeterministicViolation,
            64000,
        );
        return Some(entry);
    }

    // 2. ISSN match across full equal-ISSN range (suppress if ANY entry matches known legitimate host!)
    if let Some(issn) = r.issn {
        let matches = v_idx.lookup_issn_all(issn);
        if !matches.is_empty() {
            if ref_host_hash != 0
                && matches.iter().any(|e| e.legitimate_host_hash == ref_host_hash)
            {
                return None;
            }
            let exact_entry = if ref_host_hash != 0 {
                matches
                    .iter()
                    .find(|e| e.hijacker_host_hash == ref_host_hash)
                    .copied()
            } else {
                None
            };
            let (entry, exact_hijacker) = match exact_entry {
                Some(e) => (e, true),
                None => (matches[0], false),
            };
            let epistemic = if exact_hijacker {
                EpistemicClass::DeterministicViolation
            } else {
                EpistemicClass::AdvisoryReview
            };
            emit_venue_finding(
                findings,
                doc_id,
                run_id,
                r,
                entry,
                epistemic,
                if exact_hijacker { 64000 } else { 42000 },
            );
            return Some(entry);
        }
    }

    // 3. Normalized journal title match (suppress if ref_host_hash matches any known legitimate host)
    if let Some(title) = r.venue_title.as_deref() {
        let matches = v_idx.lookup_journal_title_all(title);
        if !matches.is_empty() {
            if ref_host_hash != 0 && v_idx.is_known_legitimate_host(ref_host_hash) {
                return None;
            }
            let exact_entry = if ref_host_hash != 0 {
                matches
                    .iter()
                    .find(|e| e.hijacker_host_hash == ref_host_hash)
                    .copied()
            } else {
                None
            };
            let (entry, exact_hijacker) = match exact_entry {
                Some(e) => (e, true),
                None => (matches[0], false),
            };
            let epistemic = if exact_hijacker {
                EpistemicClass::DeterministicViolation
            } else {
                EpistemicClass::AdvisoryReview
            };
            emit_venue_finding(
                findings,
                doc_id,
                run_id,
                r,
                entry,
                epistemic,
                if exact_hijacker { 64000 } else { 38000 },
            );
            return Some(entry);
        }
    }

    None
}

fn emit_venue_finding(
    findings: &mut Vec<FindingRecord>,
    doc_id: DocId,
    run_id: RunId,
    r: &RefContextInput,
    entry: VenueIntegrityEntry,
    epistemic: EpistemicClass,
    confidence_q16: u16,
) {
    let mut witness = Vec::with_capacity(24);
    witness.extend_from_slice(&entry.issn_u32.to_le_bytes());
    witness.extend_from_slice(&entry.flags.to_le_bytes());
    witness.extend_from_slice(&entry.legitimate_host_hash.to_le_bytes());
    witness.extend_from_slice(&entry.hijacker_host_hash.to_le_bytes());
    let sub_key = if entry.issn_u32 != 0 {
        u64::from(entry.issn_u32)
    } else if entry.hijacker_host_hash != 0 {
        entry.hijacker_host_hash
    } else {
        entry.legitimate_host_hash
    };
    push_ref_finding(
        findings,
        doc_id,
        run_id,
        DETECTOR_REF_HIJACKED_VENUE,
        AnchorKind::RefEntry,
        u64::from(r.ref_id),
        sub_key,
        epistemic,
        VerdictKind::Inconsistent,
        UndecidableReason::None,
        if epistemic == EpistemicClass::DeterministicViolation {
            3
        } else {
            1
        },
        confidence_q16,
        r.page_idx,
        r.bbox,
        r.byte_start,
        r.byte_end,
        witness,
    );
}

// ============================================================================
// DocView Integration with Automatic ±3-Sentence Context Extraction
// ============================================================================

fn is_non_terminating_period(text: &str, period_idx: usize) -> bool {
    const SCHOLARLY_ABBREVS: &[&str] = &[
        "al", "fig", "figs", "dr", "prof", "mr", "mrs", "ms", "e.g", "eg", "i.e", "ie", "vs", "no",
        "vol", "vols", "pp", "ed", "eds", "ch", "sec", "eq", "eqs", "ref", "refs", "st", "cf",
        "approx", "inc", "ltd", "jan", "feb", "mar", "apr", "jun", "jul", "aug", "sep", "sept",
        "oct", "nov", "dec",
    ];
    let prefix = &text[..period_idx];
    let tok_start = prefix
        .char_indices()
        .rev()
        .find(|&(_, c)| c.is_whitespace() || matches!(c, '(' | '[' | '"' | '\''))
        .map_or(0, |(p, c)| p + c.len_utf8());
    let token = &prefix[tok_start..];
    if token.is_empty() {
        return false;
    }
    // Single uppercase author initial (e.g., `J. Smith`)
    if token.len() == 1 && token.as_bytes()[0].is_ascii_uppercase() {
        return true;
    }
    let lc = token.to_ascii_lowercase();
    SCHOLARLY_ABBREVS.contains(&lc.as_str())
}

fn split_sentences(text: &str) -> Vec<&str> {
    let mut sentences = Vec::new();
    let mut start = 0usize;
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if matches!(bytes[i], b'.' | b'!' | b'?')
            && (i + 1 == bytes.len() || bytes[i + 1].is_ascii_whitespace())
        {
            if bytes[i] == b'.' && is_non_terminating_period(text, i) {
                i += 1;
                continue;
            }
            let seg = text[start..=i].trim();
            if !seg.is_empty() {
                sentences.push(seg);
            }
            start = i + 1;
        }
        i += 1;
    }
    if start < text.len() {
        let seg = text[start..].trim();
        if !seg.is_empty() {
            sentences.push(seg);
        }
    }
    sentences
}

fn parse_citation_group_contains(inner: &str, ref_num: u32, is_parens: bool) -> bool {
    let trimmed = inner.trim();
    if trimmed.is_empty() {
        return false;
    }
    let mut parts_count = 0usize;
    let mut has_range = false;
    let mut matched = false;

    for raw_part in trimmed.split([',', ';']) {
        let part = raw_part.trim();
        if part.is_empty() {
            return false;
        }
        parts_count += 1;
        // Check range `A-B` / `A–B` / `A—B` / `A−B`
        if let Some((a_str, b_str)) = part.split_once(['-', '\u{2013}', '\u{2014}', '\u{2212}']) {
            let Ok(a) = a_str.trim().parse::<u32>() else {
                return false;
            };
            let Ok(b) = b_str.trim().parse::<u32>() else {
                return false;
            };
            if a == 0 || b < a || b - a > 200 || b > 2000 {
                return false;
            }
            has_range = true;
            if ref_num >= a && ref_num <= b {
                matched = true;
            }
        } else {
            let Ok(n) = part.parse::<u32>() else {
                return false;
            };
            if n == 0 || n > 2000 {
                return false;
            }
            if n == ref_num {
                matched = true;
            }
        }
    }

    if !matched {
        return false;
    }
    // For parenthesized `(2019)`, reject single 4-digit year-like numbers unless multi-item or range.
    if is_parens && parts_count == 1 && !has_range && ref_num >= 1000 {
        return false;
    }
    true
}

fn sentence_mentions_numeric_ref(sentence: &str, ref_num: u32) -> bool {
    for (open, close, is_parens) in [('[', ']', false), ('(', ')', true)] {
        let mut rest = sentence;
        while let Some(o_idx) = rest.find(open) {
            let after_open = &rest[o_idx + open.len_utf8()..];
            let Some(c_idx) = after_open.find(close) else {
                break;
            };
            let inner = &after_open[..c_idx];
            if parse_citation_group_contains(inner, ref_num, is_parens) {
                return true;
            }
            rest = &after_open[c_idx + close.len_utf8()..];
        }
    }
    false
}

fn sentence_mentions_ref(sentence: &str, ref_num: u32, first_author_hash: u64, year: u16) -> bool {
    if sentence_mentions_numeric_ref(sentence, ref_num) {
        return true;
    }
    if first_author_hash != 0 {
        let has_author = sentence
            .split(|c: char| !c.is_alphabetic() && c != '-')
            .filter(|t| t.len() >= 2)
            .any(|tok| hash_author_surname(tok) == first_author_hash);
        if has_author {
            if year == 0 {
                return true;
            }
            let year_str = year.to_string();
            if sentence.contains(&year_str) {
                return true;
            }
        }
    }
    false
}

fn extract_pm3_sentence_context(body_sentences: &[&str], ref_num: u32, first_author_hash: u64, year: u16) -> String {
    let mut collected = String::new();
    for (idx, sent) in body_sentences.iter().enumerate() {
        if sentence_mentions_ref(sent, ref_num, first_author_hash, year) {
            let lo = idx.saturating_sub(3);
            let hi = (idx + 4).min(body_sentences.len());
            for s in &body_sentences[lo..hi] {
                if !collected.is_empty() {
                    collected.push(' ');
                }
                collected.push_str(s);
            }
        }
    }
    collected
}

fn extract_issn_from_text(raw: &str) -> Option<IssnU32> {
    let bytes = raw.as_bytes();
    if bytes.len() < 9 {
        return None;
    }
    for i in 0..=bytes.len() - 9 {
        if bytes[i + 4] == b'-'
            && bytes[i..i + 4].iter().all(u8::is_ascii_digit)
            && bytes[i + 5..i + 8].iter().all(u8::is_ascii_digit)
            && let Ok(cand) = core::str::from_utf8(&bytes[i..i + 9])
            && let Ok(issn) = IssnU32::parse(cand)
        {
            return Some(issn);
        }
    }
    None
}

fn extract_url_host_from_text(raw: &str) -> Option<String> {
    for tok in raw.split_whitespace() {
        let cleaned = tok.trim_matches(|c: char| matches!(c, '(' | ')' | '[' | ']' | '<' | '>' | '.' | ',' | ';'));
        if (strip_prefix_ignore_ascii_case(cleaned, "http://").is_some()
            || strip_prefix_ignore_ascii_case(cleaned, "https://").is_some())
            && let Some(host) = extract_host(cleaned)
        {
            return Some(host);
        }
    }
    None
}

/// Runs offline retraction and hijacked-venue auditing over a `DocView`, automatically extracting
/// `±3`-sentence citation context windows from `DocView::safe_body_spans()`.
#[must_use]
pub fn audit_refs_document(
    view: &DocView<'_>,
    doc_dates: &DocDateMetadata,
    registries: &RefRegistryBundle,
    cfg: &RefAuditConfig,
) -> RefAuditReport {
    let base = view.base();
    let text_buf = base.text_buf();
    let spans = base.spans();

    let mut body_text = String::new();
    for sid in view.safe_body_spans() {
        if let Some(sp) = spans.get(sid as usize)
            && let Some(bytes) = text_buf.get(sp.byte_start as usize..sp.byte_end as usize)
            && let Ok(s) = core::str::from_utf8(bytes)
        {
            if !body_text.is_empty() {
                body_text.push(' ');
            }
            body_text.push_str(s);
        }
    }
    let body_sentences = split_sentences(&body_text);

    let mut inputs = Vec::with_capacity(base.refs().len());
    for r in base.refs() {
        let raw_text = text_buf
            .get(r.byte_start as usize..r.byte_end as usize)
            .and_then(|b| core::str::from_utf8(b).ok())
            .unwrap_or("")
            .to_owned();
        let (page_idx, bbox) = spans
            .get(r.span_id as usize)
            .map_or((0, [0.0; 4]), |s| (s.page_idx, s.bbox));
        let citing_context = extract_pm3_sentence_context(
            &body_sentences,
            r.ref_id.saturating_add(1),
            r.author_hashes[0],
            r.year,
        );
        let doi_hash = ((r.doi_hash_hi as u128) << 64) | (r.doi_hash_lo as u128);
        inputs.push(RefContextInput {
            ref_id: r.ref_id,
            doi_hash,
            pmid: r.pmid,
            arxiv_id_packed: r.arxiv_id_packed,
            year: r.year,
            issn: extract_issn_from_text(&raw_text),
            venue_title: None,
            url_host: extract_url_host_from_text(&raw_text),
            raw_text,
            citing_context,
            page_idx,
            bbox,
            byte_start: r.byte_start,
            byte_end: r.byte_end,
        });
    }

    audit_refs_offline(base.doc_id(), &inputs, doc_dates, registries, cfg)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn push_ref_finding(
    out: &mut Vec<FindingRecord>,
    doc_id: DocId,
    run_id: RunId,
    detector_id: DetectorId,
    anchor_kind: AnchorKind,
    primary_anchor_id: u64,
    sub_key: u64,
    epistemic_class: EpistemicClass,
    verdict: VerdictKind,
    undecidable_reason: UndecidableReason,
    severity: u8,
    confidence_q16: u16,
    page_idx: u32,
    bbox: [f32; 4],
    byte_start: u32,
    byte_end: u32,
    witness_blob: Vec<u8>,
) {
    let finding_id = FindingId::derive(
        ScopeKind::Document,
        doc_id.0,
        detector_id,
        anchor_kind,
        primary_anchor_id,
        sub_key,
    );
    if let Ok(rec) = FindingRecord::new(
        finding_id,
        run_id,
        ScopeKind::Document,
        doc_id.0,
        detector_id,
        epistemic_class,
        verdict,
        undecidable_reason,
        severity,
        confidence_q16,
        page_idx,
        bbox,
        SourceChannel::TextBuf,
        byte_start,
        byte_end,
        witness_blob,
    ) {
        out.push(rec);
    }
}
