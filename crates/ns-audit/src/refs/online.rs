//! Opt-in `--allow-network` multi-source reference verification waterfall (Wave 3 — M3).
//!
//! Strictly air-gapped by default (`allow_network == false` makes ZERO socket/HTTP calls and emits
//! explicit `OnlineRefOutcome::NetworkDisabled` + `VerdictKind::Undecidable(NetworkLookupFailed)`).
//!
//! Verification waterfall:
//! 1. Exact DOI: Crossref (`/works/{doi}`) -> DataCite fallback (`/dois/{doi}`)
//! 2. arXiv Atom API (`/api/query?id_list=...`)
//! 3. Metadata search fallback: OpenAlex (`/works?search=...`) -> Semantic Scholar
//!    (`/graph/v1/paper/search?query=...`) -> Crossref title query (`/works?query.bibliographic=...`)
//!
//! Zero-FP comparison guards:
//! - Asymmetric `et al.` containment (`3`-of-`12` cited authors = match)
//! - Consortium / group author recognition (`ATLAS Collaboration`, `GBD 2019 Collaborators`, etc.)
//! - Book chapter / edited volume exemption (`In:`, `Eds.`, `pp.`, `Chapter`, ISBN)
//! - East Asian name-order swaps (`Zhang Wei` <-> `Wei Zhang`, `Kim Min-ji` <-> `Min-ji Kim`)
//! - HTTP 5xx / 429 / timeout / network errors ALWAYS emit `Undecidable` — NEVER phantom!

use std::collections::HashSet;
use std::time::Duration;

use ns_core::ids::{AnchorKind, DocId, RunId};
use ns_core::verdict::{EpistemicClass, FindingRecord, UndecidableReason, VerdictKind};
use quick_xml::Reader;
use quick_xml::events::Event;
use serde::Deserialize;
use unicode_normalization::UnicodeNormalization;

use crate::refs::{
    DETECTOR_REF_IDENTIFIER_HIJACK, DETECTOR_REF_PAPER_PHANTOM_HIGH, DETECTOR_REF_PHANTOM_SINGLE,
    RefPreFilterStatus, prefilter_reference, push_ref_finding, strip_prefix_ignore_ascii_case,
};

/// Default public API endpoints.
pub const DEFAULT_CROSSREF_BASE_URL: &str = "https://api.crossref.org";
pub const DEFAULT_DATACITE_BASE_URL: &str = "https://api.datacite.org";
pub const DEFAULT_OPENALEX_BASE_URL: &str = "https://api.openalex.org";
pub const DEFAULT_SEMANTIC_SCHOLAR_BASE_URL: &str = "https://api.semanticscholar.org";
pub const DEFAULT_ARXIV_BASE_URL: &str = "https://export.arxiv.org";

/// Binary witness tags distinguishing `NetworkDisabled` vs `UpstreamApiError` inside `FindingRecord`.
pub const WITNESS_NETWORK_DISABLED: u8 = 1;
pub const WITNESS_UPSTREAM_HTTP_ERROR: u8 = 2;
pub const WITNESS_TRANSPORT_ERROR: u8 = 3;

/// Configuration for opt-in online reference verification.
#[derive(Clone, Debug)]
pub struct OnlineConfig {
    /// MUST be explicitly `true` to perform any network request. Defaults to `false` (air-gapped).
    pub allow_network: bool,
    pub crossref_base_url: String,
    pub datacite_base_url: String,
    pub openalex_base_url: String,
    pub semantic_scholar_base_url: String,
    pub arxiv_base_url: String,
    pub timeout_secs: u64,
    pub max_response_bytes: u64,
    pub user_agent: String,
    pub min_paper_phantom_count: usize,
}

impl Default for OnlineConfig {
    fn default() -> Self {
        Self {
            allow_network: false,
            crossref_base_url: DEFAULT_CROSSREF_BASE_URL.to_owned(),
            datacite_base_url: DEFAULT_DATACITE_BASE_URL.to_owned(),
            openalex_base_url: DEFAULT_OPENALEX_BASE_URL.to_owned(),
            semantic_scholar_base_url: DEFAULT_SEMANTIC_SCHOLAR_BASE_URL.to_owned(),
            arxiv_base_url: DEFAULT_ARXIV_BASE_URL.to_owned(),
            timeout_secs: 15,
            max_response_bytes: 4 * 1024 * 1024,
            user_agent: "nomad-science/0.1".to_owned(),
            min_paper_phantom_count: 2,
        }
    }
}

impl OnlineConfig {
    /// Overrides all upstream API base URLs to a single endpoint (e.g., local mock `TcpListener`).
    #[must_use]
    pub fn with_base_url(base_url: impl Into<String>) -> Self {
        let base = base_url.into().trim_end_matches('/').to_owned();
        Self {
            crossref_base_url: base.clone(),
            datacite_base_url: base.clone(),
            openalex_base_url: base.clone(),
            semantic_scholar_base_url: base.clone(),
            arxiv_base_url: base,
            ..Self::default()
        }
    }

    /// Builds an `OnlineConfig`, honoring `NOMAD_API_BASE_URL` if present in the environment.
    #[must_use]
    pub fn from_env(allow_network: bool) -> Self {
        let mut cfg = match std::env::var("NOMAD_API_BASE_URL") {
            Ok(url) if !url.trim().is_empty() => Self::with_base_url(url),
            _ => Self::default(),
        };
        cfg.allow_network = allow_network;
        cfg
    }
}

/// Upstream source that resolved a reference.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum UpstreamSource {
    Crossref,
    DataCite,
    Arxiv,
    OpenAlex,
    SemanticScholar,
}

/// Structured reference query submitted to the online verification waterfall.
#[derive(Clone, Debug, Default)]
pub struct OnlineRefQuery {
    pub ref_id: u32,
    pub raw_citation: String,
    pub doi: Option<String>,
    pub arxiv_id: Option<String>,
    pub title: Option<String>,
    pub authors: Vec<String>,
    pub et_al: bool,
    pub year: Option<u16>,
    pub venue: Option<String>,
    pub isbn: Option<String>,
    pub page_idx: u32,
    pub bbox: [f32; 4],
    pub byte_start: u32,
    pub byte_end: u32,
}

/// Deterministic per-reference outcome from online verification.
#[derive(Clone, Debug, PartialEq)]
pub enum OnlineRefOutcome {
    NetworkDisabled,
    ExemptBookChapter,
    ExemptNonPaper,
    Verified {
        source: UpstreamSource,
        title_jaccard: f64,
        author_overlap: f64,
    },
    IdentifierHijack {
        source: UpstreamSource,
        title_jaccard: f64,
        author_overlap: f64,
    },
    PhantomNonexistentDoi,
    PhantomUnverifiedReference,
    UpstreamApiError {
        source: UpstreamSource,
        status: Option<u16>,
    },
}

/// Aggregated online verification report for one document.
#[derive(Clone, Debug)]
pub struct OnlineAuditReport {
    pub doc_id: DocId,
    pub outcomes: Vec<OnlineRefOutcome>,
    pub failed_academic_count: usize,
    pub findings: Vec<FindingRecord>,
}

// ============================================================================
// Upstream Work Record & JSON Boundary Deserializers (External API Boundary ONLY)
// ============================================================================

#[derive(Clone, Debug, Default)]
struct UpstreamWork {
    title: String,
    authors: Vec<String>,
    year: Option<u16>,
    venue: Option<String>,
}

#[derive(Deserialize)]
struct CrossrefWorkResp {
    message: Option<CrossrefWork>,
}

#[derive(Deserialize)]
struct CrossrefSearchResp {
    message: Option<CrossrefSearchMessage>,
}

#[derive(Deserialize)]
struct CrossrefSearchMessage {
    #[serde(default)]
    items: Vec<CrossrefWork>,
}

#[derive(Deserialize)]
struct CrossrefWork {
    #[serde(default)]
    title: Vec<String>,
    #[serde(default)]
    author: Vec<CrossrefAuthor>,
    issued: Option<CrossrefDateParts>,
    #[serde(rename = "published-print")]
    published_print: Option<CrossrefDateParts>,
    #[serde(rename = "published-online")]
    published_online: Option<CrossrefDateParts>,
    #[serde(rename = "container-title", default)]
    container_title: Vec<String>,
}

#[derive(Deserialize)]
struct CrossrefAuthor {
    given: Option<String>,
    family: Option<String>,
    name: Option<String>,
}

#[derive(Deserialize)]
struct CrossrefDateParts {
    #[serde(rename = "date-parts", default)]
    date_parts: Vec<Vec<u16>>,
}

impl CrossrefWork {
    fn into_upstream(self) -> UpstreamWork {
        let title = self.title.into_iter().next().unwrap_or_default();
        let authors = self
            .author
            .into_iter()
            .filter_map(|a| {
                if let Some(n) = a.name
                    && !n.trim().is_empty()
                {
                    return Some(n);
                }
                match (a.given, a.family) {
                    (Some(g), Some(f)) => Some(format!("{g} {f}")),
                    (None, Some(f)) => Some(f),
                    (Some(g), None) => Some(g),
                    (None, None) => None,
                }
            })
            .collect();
        let year = self
            .issued
            .or(self.published_print)
            .or(self.published_online)
            .and_then(|d| d.date_parts.into_iter().next())
            .and_then(|p| p.into_iter().next());
        let venue = self.container_title.into_iter().next();
        UpstreamWork {
            title,
            authors,
            year,
            venue,
        }
    }
}

#[derive(Deserialize)]
struct DataCiteResp {
    data: Option<DataCiteData>,
}

#[derive(Deserialize)]
struct DataCiteData {
    attributes: Option<DataCiteAttrs>,
}

#[derive(Deserialize)]
struct DataCiteAttrs {
    #[serde(default)]
    titles: Vec<DataCiteTitle>,
    #[serde(default)]
    creators: Vec<DataCiteCreator>,
    #[serde(rename = "publicationYear")]
    publication_year: Option<u16>,
    publisher: Option<String>,
}

#[derive(Deserialize)]
struct DataCiteTitle {
    title: Option<String>,
}

#[derive(Deserialize)]
struct DataCiteCreator {
    name: Option<String>,
    #[serde(rename = "givenName")]
    given_name: Option<String>,
    #[serde(rename = "familyName")]
    family_name: Option<String>,
}

#[derive(Deserialize)]
struct OpenAlexSearchResp {
    #[serde(default)]
    results: Vec<OpenAlexWork>,
}

#[derive(Deserialize)]
struct OpenAlexWork {
    title: Option<String>,
    publication_year: Option<u16>,
    #[serde(default)]
    authorships: Vec<OpenAlexAuthorship>,
    primary_location: Option<OpenAlexLocation>,
}

#[derive(Deserialize)]
struct OpenAlexAuthorship {
    author: Option<OpenAlexAuthor>,
}

#[derive(Deserialize)]
struct OpenAlexAuthor {
    display_name: Option<String>,
}

#[derive(Deserialize)]
struct OpenAlexLocation {
    source: Option<OpenAlexSource>,
}

#[derive(Deserialize)]
struct OpenAlexSource {
    display_name: Option<String>,
}

#[derive(Deserialize)]
struct SemanticScholarResp {
    #[serde(default)]
    data: Vec<SemanticScholarWork>,
}

#[derive(Deserialize)]
struct SemanticScholarWork {
    title: Option<String>,
    year: Option<u16>,
    venue: Option<String>,
    #[serde(default)]
    authors: Vec<SemanticScholarAuthor>,
}

#[derive(Deserialize)]
struct SemanticScholarAuthor {
    name: Option<String>,
}

// ============================================================================
// Book Chapter, Consortium, East Asian Name Swaps & Asymmetric `et al.` Guards
// ============================================================================

/// Returns `true` if the citation represents a book chapter or edited volume that should not be
/// flagged as a fabricated journal paper when absent from journal indexes.
#[must_use]
pub fn is_book_chapter_or_edited_volume(q: &OnlineRefQuery) -> bool {
    if q.isbn.as_deref().is_some_and(|s| !s.trim().is_empty()) {
        return true;
    }
    let lc = q.raw_citation.to_ascii_lowercase();
    if lc.contains("isbn")
        || lc.contains("in:")
        || lc.contains("eds.")
        || lc.contains("(eds")
        || lc.contains("(ed.")
        || lc.contains("edited by")
        || lc.contains("chapter ")
        || lc.contains("ch. ")
    {
        return true;
    }
    if lc.contains("pp.")
        && (lc.contains("press")
            || lc.contains("springer")
            || lc.contains("wiley")
            || lc.contains("elsevier")
            || lc.contains("routledge")
            || lc.contains("handbook")
            || lc.contains("encyclopedia")
            || lc.contains("cambridge")
            || lc.contains("oxford"))
    {
        return true;
    }
    if let Some(v) = q.venue.as_deref() {
        let vlc = v.to_ascii_lowercase();
        if vlc.contains("handbook") || vlc.contains("encyclopedia") || vlc.contains("book") {
            return true;
        }
    }
    false
}

/// Returns `true` if `name` represents a scientific consortium, collaboration, or working group.
#[must_use]
pub fn is_consortium_author(name: &str) -> bool {
    const CONSORTIUM_CUES: &[&str] = &[
        "collaboration",
        "consortium",
        "study group",
        "investigators",
        "working group",
        "collaborators",
        "task force",
        "committee",
        "project",
        "research group",
        "network",
        "panel",
        "team",
    ];
    let lc = fold_diacritics_lower(name);
    CONSORTIUM_CUES.iter().any(|&cue| lc.contains(cue))
}

fn fold_diacritics_lower(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.nfkd() {
        if ('\u{0300}'..='\u{036F}').contains(&ch) {
            continue;
        }
        for lc in ch.to_lowercase() {
            out.push(lc);
        }
    }
    out
}

fn strip_team_prefix(s: &str) -> &str {
    let t = s.trim();
    for prefix in [
        "on behalf of the ",
        "on behalf of ",
        "for the ",
        "the ",
    ] {
        if let Some(rest) = strip_prefix_ignore_ascii_case(t, prefix) {
            return rest.trim();
        }
    }
    t
}

fn tokenize_alpha(s: &str) -> Vec<String> {
    let folded = fold_diacritics_lower(s);
    folded
        .split(|c: char| !c.is_alphanumeric())
        .filter(|t| !t.is_empty())
        .map(str::to_owned)
        .collect()
}

fn tokenize_name_with_hyphens(s: &str) -> Vec<String> {
    let folded = fold_diacritics_lower(s);
    folded
        .split(|c: char| !c.is_alphanumeric() && c != '-')
        .filter(|t| !t.is_empty())
        .map(str::to_owned)
        .collect()
}

const SURNAME_PARTICLES: &[&str] = &[
    "de", "del", "della", "van", "von", "der", "den", "la", "le", "du", "al", "el", "ben", "ibn",
    "di", "da", "dos", "das", "st", "san",
];

/// Extracts normalized candidate surname strings for an author (supporting `Last, First`,
/// `First Last`, compound particles, and East Asian `Family Given` order).
fn extract_surname_candidates(raw: &str) -> Vec<String> {
    let cleaned = strip_team_prefix(raw);
    let mut cands = Vec::new();
    if let Some((before_comma, _)) = cleaned.split_once(',') {
        let toks = tokenize_alpha(before_comma);
        if !toks.is_empty() {
            cands.push(toks.join(" "));
            if let Some(last) = toks.last() {
                cands.push(last.clone());
            }
        }
    }
    let toks = tokenize_alpha(cleaned);
    if !toks.is_empty() {
        // Western `First Last` (with compound particle support)
        if let Some(last) = toks.last() {
            cands.push(last.clone());
            if toks.len() >= 2 && SURNAME_PARTICLES.contains(&toks[toks.len() - 2].as_str()) {
                cands.push(format!("{} {}", toks[toks.len() - 2], last));
            }
        }
        // Author-initials `Smith J` or East Asian `Zhang Wei` / `Kim Min-ji`
        if let Some(first) = toks.first() {
            cands.push(first.clone());
        }
    }
    cands.sort();
    cands.dedup();
    cands
}

/// Cleanroom Jaro-Winkler similarity in `[0.0, 1.0]`.
#[must_use]
pub fn jaro_winkler(a: &str, b: &str) -> f64 {
    if a == b {
        return 1.0;
    }
    let ca: Vec<char> = a.chars().collect();
    let cb: Vec<char> = b.chars().collect();
    if ca.is_empty() || cb.is_empty() {
        return 0.0;
    }
    let match_dist = (ca.len().max(cb.len()) / 2).saturating_sub(1);
    let mut a_matched = vec![false; ca.len()];
    let mut b_matched = vec![false; cb.len()];
    let mut matches = 0usize;

    for (i, &ch_a) in ca.iter().enumerate() {
        let start = i.saturating_sub(match_dist);
        let end = (i + match_dist + 1).min(cb.len());
        for j in start..end {
            if !b_matched[j] && cb[j] == ch_a {
                a_matched[i] = true;
                b_matched[j] = true;
                matches += 1;
                break;
            }
        }
    }
    if matches == 0 {
        return 0.0;
    }
    let mut transpositions = 0usize;
    let mut k = 0usize;
    for (i, &matched) in a_matched.iter().enumerate() {
        if !matched {
            continue;
        }
        while k < cb.len() && !b_matched[k] {
            k += 1;
        }
        if k < cb.len() && ca[i] != cb[k] {
            transpositions += 1;
        }
        k += 1;
    }
    let m = matches as f64;
    let jaro = (m / ca.len() as f64
        + m / cb.len() as f64
        + (m - (transpositions as f64) / 2.0) / m)
        / 3.0;
    let prefix = ca
        .iter()
        .zip(cb.iter())
        .take(4)
        .take_while(|(x, y)| x == y)
        .count() as f64;
    jaro + prefix * 0.1 * (1.0 - jaro)
}

fn normalized_name_bag(raw: &str) -> HashSet<String> {
    let mut set = HashSet::new();
    for tok in tokenize_name_with_hyphens(strip_team_prefix(raw)) {
        let dehyphenated: String = tok.chars().filter(|&c| c != '-').collect();
        if !dehyphenated.is_empty() {
            set.insert(dehyphenated);
        }
        for sub in tok.split('-') {
            if !sub.is_empty() {
                set.insert(sub.to_owned());
            }
        }
    }
    set
}

/// Deterministic author comparison supporting Western, compound particles, consortiums,
/// and East Asian order swaps (`Zhang Wei` <-> `Wei Zhang`, `Kim Min-ji` <-> `Min-ji Kim`).
#[must_use]
pub fn authors_match(cited: &str, upstream: &str) -> bool {
    let c_trim = cited.trim();
    let u_trim = upstream.trim();
    if c_trim.is_empty() || u_trim.is_empty() {
        return false;
    }

    // 1. Consortium / group author matching
    if is_consortium_author(c_trim) || is_consortium_author(u_trim) {
        let c_toks: HashSet<String> = tokenize_alpha(strip_team_prefix(c_trim)).into_iter().collect();
        let u_toks: HashSet<String> = tokenize_alpha(strip_team_prefix(u_trim)).into_iter().collect();
        let shared = c_toks.intersection(&u_toks).count();
        let denom = c_toks.len().min(u_toks.len()).max(1);
        if shared * 2 >= denom {
            return true;
        }
    }

    // 2. Order-insensitive full token bag match (handles East Asian swaps & hyphenation seamlessly:
    //    `Zhang Wei` <-> `Wei Zhang`, `Kim Min-ji` <-> `Min-ji Kim` <-> `Minji Kim`)
    let c_bag = normalized_name_bag(c_trim);
    let u_bag = normalized_name_bag(u_trim);
    if c_bag.len() >= 2 && c_bag == u_bag {
        return true;
    }

    // 3. Surname candidate exact or Jaro-Winkler >= 0.88 matching
    let c_surnames = extract_surname_candidates(c_trim);
    let u_surnames = extract_surname_candidates(u_trim);
    for cs in &c_surnames {
        if cs.len() < 2 {
            continue;
        }
        for us in &u_surnames {
            if us.len() < 2 {
                continue;
            }
            if cs == us || (cs.len() >= 4 && us.len() >= 4 && jaro_winkler(cs, us) >= 0.88) {
                return true;
            }
        }
    }

    false
}

/// Computes asymmetric author containment `|cited ∩ upstream| / |cited|` (so `3` cited authors +
/// `et al.` contained in `12` upstream authors yields `1.0`).
#[must_use]
pub fn compute_author_overlap(cited: &[String], upstream: &[String], _et_al: bool) -> f64 {
    if cited.is_empty() || upstream.is_empty() {
        return 1.0;
    }
    let matched = cited
        .iter()
        .filter(|c| upstream.iter().any(|u| authors_match(c, u)))
        .count();
    (matched as f64) / (cited.len() as f64)
}

/// Computes normalized alphanumeric token Jaccard similarity between two titles.
#[must_use]
pub fn title_jaccard_similarity(a: &str, b: &str) -> f64 {
    let sa: HashSet<String> = tokenize_alpha(a).into_iter().filter(|t| t.len() >= 2).collect();
    let sb: HashSet<String> = tokenize_alpha(b).into_iter().filter(|t| t.len() >= 2).collect();
    if sa.is_empty() || sb.is_empty() {
        return 0.0;
    }
    let inter = sa.intersection(&sb).count();
    let union = sa.union(&sb).count();
    if union == 0 {
        0.0
    } else {
        (inter as f64) / (union as f64)
    }
}

// ============================================================================
// HTTP Helpers & Multi-Source Waterfall
// ============================================================================

enum HttpFetch {
    Ok(Vec<u8>),
    NotFound,
    UpstreamError(Option<u16>),
}

fn percent_encode_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
}

fn clean_doi_for_url(raw: &str) -> String {
    let mut s = raw.trim();
    for prefix in [
        "https://doi.org/",
        "http://doi.org/",
        "https://dx.doi.org/",
        "http://dx.doi.org/",
        "doi:",
    ] {
        if let Some(rest) = strip_prefix_ignore_ascii_case(s, prefix) {
            s = rest.trim();
        }
    }
    s.trim_end_matches(['.', ',', ';']).to_owned()
}

fn http_get_bounded(agent: &ureq::Agent, url: &str, max_bytes: u64) -> HttpFetch {
    let mut resp = match agent.get(url).call() {
        Ok(r) => r,
        Err(_) => return HttpFetch::UpstreamError(None),
    };
    let status = resp.status().as_u16();
    if status == 404 {
        return HttpFetch::NotFound;
    }
    if status != 200 {
        return HttpFetch::UpstreamError(Some(status));
    }
    match resp.body_mut().with_config().limit(max_bytes).read_to_vec() {
        Ok(bytes) => HttpFetch::Ok(bytes),
        Err(_) => HttpFetch::UpstreamError(Some(status)),
    }
}

fn decode_xml_entity(entity: &str) -> Option<String> {
    match entity {
        "amp" => Some("&".to_owned()),
        "lt" => Some("<".to_owned()),
        "gt" => Some(">".to_owned()),
        "quot" => Some("\"".to_owned()),
        "apos" => Some("'".to_owned()),
        _ => {
            let num = entity.strip_prefix('#')?;
            let code = if let Some(hex) = num.strip_prefix(['x', 'X']) {
                u32::from_str_radix(hex, 16).ok()?
            } else {
                num.parse::<u32>().ok()?
            };
            char::from_u32(code).map(|c| c.to_string())
        }
    }
}

fn collapse_whitespace(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn parse_arxiv_atom_entry(xml_bytes: &[u8]) -> Option<UpstreamWork> {
    let xml_str = core::str::from_utf8(xml_bytes).ok()?;
    let mut reader = Reader::from_str(xml_str);
    let mut in_entry = false;
    let mut in_author = false;
    let mut current_tag = String::new();
    let mut raw_title = String::new();
    let mut raw_author = String::new();
    let mut raw_published = String::new();
    let mut title = String::new();
    let mut authors = Vec::new();
    let mut year: Option<u16> = None;

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let name = e.name().0.to_owned();
                if name == "entry" {
                    in_entry = true;
                } else if in_entry && name == "author" {
                    in_author = true;
                } else if in_entry {
                    current_tag = name;
                    if in_author && current_tag == "name" {
                        raw_author.clear();
                    } else if !in_author && current_tag == "title" {
                        raw_title.clear();
                    } else if !in_author && current_tag == "published" {
                        raw_published.clear();
                    }
                }
            }
            Ok(Event::End(e)) => {
                let name = e.name().0.to_owned();
                if name == "entry" {
                    break;
                }
                if name == "author" {
                    in_author = false;
                } else if in_author && name == "name" {
                    let collapsed = collapse_whitespace(&raw_author);
                    if !collapsed.is_empty() {
                        authors.push(collapsed);
                    }
                    raw_author.clear();
                } else if !in_author && name == "title" {
                    let collapsed = collapse_whitespace(&raw_title);
                    if !collapsed.is_empty() {
                        title = collapsed;
                    }
                    raw_title.clear();
                } else if !in_author && name == "published" {
                    let trimmed = raw_published.trim();
                    if let Some(y_str) = trimmed.get(..4) {
                        year = y_str.parse::<u16>().ok();
                    }
                    raw_published.clear();
                }
                current_tag.clear();
            }
            Ok(Event::Text(e)) => {
                if !in_entry {
                    continue;
                }
                let chunk: &str = e.as_ref();
                if in_author && current_tag == "name" {
                    raw_author.push_str(chunk);
                } else if !in_author && current_tag == "title" {
                    raw_title.push_str(chunk);
                } else if !in_author && current_tag == "published" {
                    raw_published.push_str(chunk);
                }
            }
            Ok(Event::CData(e)) => {
                if !in_entry {
                    continue;
                }
                let chunk: &str = e.as_ref();
                if in_author && current_tag == "name" {
                    raw_author.push_str(chunk);
                } else if !in_author && current_tag == "title" {
                    raw_title.push_str(chunk);
                } else if !in_author && current_tag == "published" {
                    raw_published.push_str(chunk);
                }
            }
            Ok(Event::GeneralRef(e)) => {
                if !in_entry {
                    continue;
                }
                let ent: &str = e.as_ref();
                if let Some(decoded) = decode_xml_entity(ent) {
                    if in_author && current_tag == "name" {
                        raw_author.push_str(&decoded);
                    } else if !in_author && current_tag == "title" {
                        raw_title.push_str(&decoded);
                    } else if !in_author && current_tag == "published" {
                        raw_published.push_str(&decoded);
                    }
                }
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
    }

    if (title.is_empty() && authors.is_empty())
        || (title.eq_ignore_ascii_case("error") && authors.is_empty())
    {
        None
    } else {
        Some(UpstreamWork {
            title,
            authors,
            year,
            venue: Some("arXiv".to_owned()),
        })
    }
}

fn compare_resolved_doi_work(
    q: &OnlineRefQuery,
    work: &UpstreamWork,
    source: UpstreamSource,
) -> OnlineRefOutcome {
    let title_j = q
        .title
        .as_deref()
        .map_or(1.0, |t| title_jaccard_similarity(t, &work.title));
    let author_ov = compute_author_overlap(&q.authors, &work.authors, q.et_al);

    let has_both_titles =
        q.title.as_deref().is_some_and(|t| !t.trim().is_empty()) && !work.title.trim().is_empty();
    let has_both_authors = !q.authors.is_empty() && !work.authors.is_empty();

    let year_compatible = match (q.year, work.year) {
        (Some(qy), Some(wy)) => qy.abs_diff(wy) <= 2,
        _ => false,
    };
    let venue_compatible = match (q.venue.as_deref(), work.venue.as_deref()) {
        (Some(qv), Some(wv)) if !qv.trim().is_empty() && !wv.trim().is_empty() => {
            title_jaccard_similarity(qv, wv) >= 0.50
        }
        _ => false,
    };

    if !is_book_chapter_or_edited_volume(q)
        && has_both_titles
        && has_both_authors
        && title_j < 0.30
        && author_ov < 0.40
        && !(year_compatible && venue_compatible)
    {
        return OnlineRefOutcome::IdentifierHijack {
            source,
            title_jaccard: title_j,
            author_overlap: author_ov,
        };
    }

    OnlineRefOutcome::Verified {
        source,
        title_jaccard: title_j,
        author_overlap: author_ov,
    }
}

fn title_containment_in_raw(upstream_title: &str, raw_citation: &str) -> f64 {
    let utoks: HashSet<String> = tokenize_alpha(upstream_title)
        .into_iter()
        .filter(|t| t.len() >= 2)
        .collect();
    if utoks.len() < 2 {
        return 0.0;
    }
    let rtoks: HashSet<String> = tokenize_alpha(raw_citation)
        .into_iter()
        .filter(|t| t.len() >= 2)
        .collect();
    if rtoks.is_empty() {
        return 0.0;
    }
    let hit = utoks.intersection(&rtoks).count();
    (hit as f64) / (utoks.len() as f64)
}

fn best_search_candidate<'a>(
    q: &OnlineRefQuery,
    works: &'a [UpstreamWork],
) -> Option<(&'a UpstreamWork, f64, f64)> {
    let mut best: Option<(&UpstreamWork, f64, f64, f64)> = None;
    let explicit_title = q.title.as_deref().filter(|t| !t.trim().is_empty());
    for w in works {
        let tj = match explicit_title {
            Some(t) => title_jaccard_similarity(t, &w.title),
            None => title_containment_in_raw(&w.title, &q.raw_citation),
        };
        let ao = compute_author_overlap(&q.authors, &w.authors, q.et_al);
        let year_bonus = match (q.year, w.year) {
            (Some(qy), Some(wy)) if qy.abs_diff(wy) <= 1 => 0.05,
            _ => 0.0,
        };
        let venue_bonus = match (q.venue.as_deref(), w.venue.as_deref()) {
            (Some(qv), Some(wv)) if title_jaccard_similarity(qv, wv) >= 0.50 => 0.05,
            _ => 0.0,
        };
        let score = tj * 0.65 + ao * 0.35 + year_bonus + venue_bonus;
        if best.is_none_or(|b| score > b.3) {
            best = Some((w, tj, ao, score));
        }
    }
    let min_title_score = if explicit_title.is_some() { 0.45 } else { 0.70 };
    best.and_then(|(w, tj, ao, _)| {
        if tj >= min_title_score && ao >= 0.40 {
            Some((w, tj, ao))
        } else {
            None
        }
    })
}

fn verify_single_online(
    agent: &ureq::Agent,
    q: &OnlineRefQuery,
    cfg: &OnlineConfig,
) -> OnlineRefOutcome {
    if is_book_chapter_or_edited_volume(q) {
        return OnlineRefOutcome::ExemptBookChapter;
    }

    // 1. Exact DOI lookup: Crossref -> DataCite fallback
    if let Some(raw_doi) = q.doi.as_deref()
        && !raw_doi.trim().is_empty()
    {
        let doi = clean_doi_for_url(raw_doi);
        let encoded = percent_encode_component(&doi);
        let cr_url = format!("{}/works/{encoded}", cfg.crossref_base_url.trim_end_matches('/'));
        match http_get_bounded(agent, &cr_url, cfg.max_response_bytes) {
            HttpFetch::Ok(bytes) => {
                if let Ok(parsed) = serde_json::from_slice::<CrossrefWorkResp>(&bytes)
                    && let Some(msg) = parsed.message
                {
                    let work = msg.into_upstream();
                    return compare_resolved_doi_work(q, &work, UpstreamSource::Crossref);
                }
                return OnlineRefOutcome::UpstreamApiError {
                    source: UpstreamSource::Crossref,
                    status: Some(200),
                };
            }
            HttpFetch::UpstreamError(status) => {
                return OnlineRefOutcome::UpstreamApiError {
                    source: UpstreamSource::Crossref,
                    status,
                };
            }
            HttpFetch::NotFound => {
                // Mandatory DataCite fallback for Zenodo/Figshare/Dryad/OSF/software DOIs!
                let dc_url = format!("{}/dois/{encoded}", cfg.datacite_base_url.trim_end_matches('/'));
                match http_get_bounded(agent, &dc_url, cfg.max_response_bytes) {
                    HttpFetch::Ok(bytes) => {
                        if let Ok(parsed) = serde_json::from_slice::<DataCiteResp>(&bytes)
                            && let Some(attrs) = parsed.data.and_then(|d| d.attributes)
                        {
                            let title = attrs
                                .titles
                                .into_iter()
                                .find_map(|t| t.title)
                                .unwrap_or_default();
                            let authors = attrs
                                .creators
                                .into_iter()
                                .filter_map(|c| {
                                    if let Some(n) = c.name
                                        && !n.trim().is_empty()
                                    {
                                        return Some(n);
                                    }
                                    match (c.given_name, c.family_name) {
                                        (Some(g), Some(f)) => Some(format!("{g} {f}")),
                                        (None, Some(f)) => Some(f),
                                        (Some(g), None) => Some(g),
                                        (None, None) => None,
                                    }
                                })
                                .collect();
                            let work = UpstreamWork {
                                title,
                                authors,
                                year: attrs.publication_year,
                                venue: attrs.publisher,
                            };
                            return compare_resolved_doi_work(q, &work, UpstreamSource::DataCite);
                        }
                        return OnlineRefOutcome::UpstreamApiError {
                            source: UpstreamSource::DataCite,
                            status: Some(200),
                        };
                    }
                    HttpFetch::NotFound => {
                        if prefilter_reference(&q.raw_citation, None) == RefPreFilterStatus::NonPaper
                        {
                            return OnlineRefOutcome::ExemptNonPaper;
                        }
                        return OnlineRefOutcome::PhantomNonexistentDoi;
                    }
                    HttpFetch::UpstreamError(status) => {
                        return OnlineRefOutcome::UpstreamApiError {
                            source: UpstreamSource::DataCite,
                            status,
                        };
                    }
                }
            }
        }
    }

    // 2. arXiv lookup
    if let Some(arxiv) = q.arxiv_id.as_deref()
        && !arxiv.trim().is_empty()
    {
        let encoded = percent_encode_component(arxiv.trim());
        let url = format!(
            "{}/api/query?id_list={encoded}",
            cfg.arxiv_base_url.trim_end_matches('/')
        );
        match http_get_bounded(agent, &url, cfg.max_response_bytes) {
            HttpFetch::Ok(bytes) => {
                if let Some(work) = parse_arxiv_atom_entry(&bytes) {
                    return compare_resolved_doi_work(q, &work, UpstreamSource::Arxiv);
                }
                return OnlineRefOutcome::PhantomUnverifiedReference;
            }
            HttpFetch::NotFound => return OnlineRefOutcome::PhantomUnverifiedReference,
            HttpFetch::UpstreamError(status) => {
                return OnlineRefOutcome::UpstreamApiError {
                    source: UpstreamSource::Arxiv,
                    status,
                };
            }
        }
    }

    if prefilter_reference(&q.raw_citation, None) == RefPreFilterStatus::NonPaper {
        return OnlineRefOutcome::ExemptNonPaper;
    }

    // 3. Title / metadata search waterfall: OpenAlex -> Semantic Scholar -> Crossref
    let query_text = q
        .title
        .as_deref()
        .filter(|t| !t.trim().is_empty())
        .unwrap_or(q.raw_citation.as_str());
    if tokenize_alpha(query_text).len() < 2 {
        return OnlineRefOutcome::UpstreamApiError {
            source: UpstreamSource::OpenAlex,
            status: None,
        };
    }
    let encoded_q = percent_encode_component(query_text);
    let mut saw_upstream_err: Option<(UpstreamSource, Option<u16>)> = None;

    // 3a. OpenAlex
    let oa_url = format!(
        "{}/works?search={encoded_q}&per-page=5",
        cfg.openalex_base_url.trim_end_matches('/')
    );
    match http_get_bounded(agent, &oa_url, cfg.max_response_bytes) {
        HttpFetch::Ok(bytes) => match serde_json::from_slice::<OpenAlexSearchResp>(&bytes) {
            Ok(parsed) => {
                let works: Vec<UpstreamWork> = parsed
                    .results
                    .into_iter()
                    .map(|w| UpstreamWork {
                        title: w.title.unwrap_or_default(),
                        authors: w
                            .authorships
                            .into_iter()
                            .filter_map(|a| a.author.and_then(|au| au.display_name))
                            .collect(),
                        year: w.publication_year,
                        venue: w
                            .primary_location
                            .and_then(|l| l.source)
                            .and_then(|s| s.display_name),
                    })
                    .collect();
                if let Some((_, tj, ao)) = best_search_candidate(q, &works) {
                    return OnlineRefOutcome::Verified {
                        source: UpstreamSource::OpenAlex,
                        title_jaccard: tj,
                        author_overlap: ao,
                    };
                }
            }
            Err(_) => {
                if saw_upstream_err.is_none() {
                    saw_upstream_err = Some((UpstreamSource::OpenAlex, Some(200)));
                }
            }
        },
        HttpFetch::UpstreamError(status) => {
            saw_upstream_err = Some((UpstreamSource::OpenAlex, status));
        }
        HttpFetch::NotFound => {}
    }

    // 3b. Semantic Scholar
    let s2_url = format!(
        "{}/graph/v1/paper/search?query={encoded_q}&limit=5&fields=title,authors,year,venue",
        cfg.semantic_scholar_base_url.trim_end_matches('/')
    );
    match http_get_bounded(agent, &s2_url, cfg.max_response_bytes) {
        HttpFetch::Ok(bytes) => match serde_json::from_slice::<SemanticScholarResp>(&bytes) {
            Ok(parsed) => {
                let works: Vec<UpstreamWork> = parsed
                    .data
                    .into_iter()
                    .map(|w| UpstreamWork {
                        title: w.title.unwrap_or_default(),
                        authors: w.authors.into_iter().filter_map(|a| a.name).collect(),
                        year: w.year,
                        venue: w.venue,
                    })
                    .collect();
                if let Some((_, tj, ao)) = best_search_candidate(q, &works) {
                    return OnlineRefOutcome::Verified {
                        source: UpstreamSource::SemanticScholar,
                        title_jaccard: tj,
                        author_overlap: ao,
                    };
                }
            }
            Err(_) => {
                if saw_upstream_err.is_none() {
                    saw_upstream_err = Some((UpstreamSource::SemanticScholar, Some(200)));
                }
            }
        },
        HttpFetch::UpstreamError(status) => {
            if saw_upstream_err.is_none() {
                saw_upstream_err = Some((UpstreamSource::SemanticScholar, status));
            }
        }
        HttpFetch::NotFound => {}
    }

    // 3c. Crossref bibliographic query
    let cr_search_url = format!(
        "{}/works?query.bibliographic={encoded_q}&rows=5",
        cfg.crossref_base_url.trim_end_matches('/')
    );
    match http_get_bounded(agent, &cr_search_url, cfg.max_response_bytes) {
        HttpFetch::Ok(bytes) => match serde_json::from_slice::<CrossrefSearchResp>(&bytes) {
            Ok(parsed) => {
                if let Some(msg) = parsed.message {
                    let works: Vec<UpstreamWork> =
                        msg.items.into_iter().map(CrossrefWork::into_upstream).collect();
                    if let Some((_, tj, ao)) = best_search_candidate(q, &works) {
                        return OnlineRefOutcome::Verified {
                            source: UpstreamSource::Crossref,
                            title_jaccard: tj,
                            author_overlap: ao,
                        };
                    }
                } else if saw_upstream_err.is_none() {
                    saw_upstream_err = Some((UpstreamSource::Crossref, Some(200)));
                }
            }
            Err(_) => {
                if saw_upstream_err.is_none() {
                    saw_upstream_err = Some((UpstreamSource::Crossref, Some(200)));
                }
            }
        },
        HttpFetch::UpstreamError(status) => {
            if saw_upstream_err.is_none() {
                saw_upstream_err = Some((UpstreamSource::Crossref, status));
            }
        }
        HttpFetch::NotFound => {}
    }

    if let Some((source, status)) = saw_upstream_err {
        return OnlineRefOutcome::UpstreamApiError { source, status };
    }
    OnlineRefOutcome::PhantomUnverifiedReference
}

/// Runs opt-in online reference verification across a document's bibliography.
///
/// Strictly enforces `cfg.allow_network`: when `false`, makes **ZERO** network/socket calls and
/// returns explicit `OnlineRefOutcome::NetworkDisabled` + `Undecidable(NetworkLookupFailed)`.
#[must_use]
pub fn verify_references_online(
    doc_id: DocId,
    run_id: RunId,
    queries: &[OnlineRefQuery],
    cfg: &OnlineConfig,
) -> OnlineAuditReport {
    let mut findings: Vec<FindingRecord> = Vec::new();

    if !cfg.allow_network {
        let outcomes = vec![OnlineRefOutcome::NetworkDisabled; queries.len()];
        push_ref_finding(
            &mut findings,
            doc_id,
            run_id,
            DETECTOR_REF_PHANTOM_SINGLE,
            AnchorKind::Document,
            0,
            0,
            EpistemicClass::AdvisoryReview,
            VerdictKind::Undecidable,
            UndecidableReason::NetworkLookupFailed,
            0,
            65535,
            0,
            [0.0; 4],
            0,
            0,
            vec![WITNESS_NETWORK_DISABLED],
        );
        return OnlineAuditReport {
            doc_id,
            outcomes,
            failed_academic_count: 0,
            findings,
        };
    }

    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(cfg.timeout_secs)))
        .max_redirects(5)
        .user_agent(cfg.user_agent.as_str())
        .http_status_as_error(false)
        .build()
        .into();

    let mut outcomes = Vec::with_capacity(queries.len());
    let mut failed_academic_count = 0usize;

    for q in queries {
        let outcome = verify_single_online(&agent, q, cfg);
        match &outcome {
            OnlineRefOutcome::Verified { .. }
            | OnlineRefOutcome::ExemptBookChapter
            | OnlineRefOutcome::ExemptNonPaper
            | OnlineRefOutcome::NetworkDisabled => {}
            OnlineRefOutcome::UpstreamApiError { source, status } => {
                let mut witness = Vec::with_capacity(8);
                witness.push(if status.is_some() {
                    WITNESS_UPSTREAM_HTTP_ERROR
                } else {
                    WITNESS_TRANSPORT_ERROR
                });
                witness.push(*source as u8);
                witness.extend_from_slice(&status.unwrap_or(0).to_le_bytes());
                // Constant sub_key = 0 keeps FindingId stable across 429 vs 503 retries;
                // exact HTTP status is preserved inside witness_blob.
                push_ref_finding(
                    &mut findings,
                    doc_id,
                    run_id,
                    DETECTOR_REF_PHANTOM_SINGLE,
                    AnchorKind::RefEntry,
                    u64::from(q.ref_id),
                    0,
                    EpistemicClass::AdvisoryReview,
                    VerdictKind::Undecidable,
                    UndecidableReason::NetworkLookupFailed,
                    0,
                    65535,
                    q.page_idx,
                    q.bbox,
                    q.byte_start,
                    q.byte_end,
                    witness,
                );
            }
            OnlineRefOutcome::IdentifierHijack {
                source,
                title_jaccard,
                author_overlap,
            } => {
                failed_academic_count += 1;
                let mut witness = Vec::with_capacity(20);
                witness.push(*source as u8);
                witness.extend_from_slice(&title_jaccard.to_le_bytes());
                witness.extend_from_slice(&author_overlap.to_le_bytes());
                push_ref_finding(
                    &mut findings,
                    doc_id,
                    run_id,
                    DETECTOR_REF_IDENTIFIER_HIJACK,
                    AnchorKind::RefEntry,
                    u64::from(q.ref_id),
                    1,
                    EpistemicClass::VerifiedSemanticDiscrepancy,
                    VerdictKind::Inconsistent,
                    UndecidableReason::None,
                    3,
                    60000,
                    q.page_idx,
                    q.bbox,
                    q.byte_start,
                    q.byte_end,
                    witness,
                );
            }
            OnlineRefOutcome::PhantomNonexistentDoi => {
                failed_academic_count += 1;
                push_ref_finding(
                    &mut findings,
                    doc_id,
                    run_id,
                    DETECTOR_REF_PHANTOM_SINGLE,
                    AnchorKind::RefEntry,
                    u64::from(q.ref_id),
                    1,
                    EpistemicClass::VerifiedSemanticDiscrepancy,
                    VerdictKind::Inconsistent,
                    UndecidableReason::None,
                    3,
                    61000,
                    q.page_idx,
                    q.bbox,
                    q.byte_start,
                    q.byte_end,
                    vec![1u8],
                );
            }
            OnlineRefOutcome::PhantomUnverifiedReference => {
                failed_academic_count += 1;
                push_ref_finding(
                    &mut findings,
                    doc_id,
                    run_id,
                    DETECTOR_REF_PHANTOM_SINGLE,
                    AnchorKind::RefEntry,
                    u64::from(q.ref_id),
                    2,
                    EpistemicClass::VerifiedSemanticDiscrepancy,
                    VerdictKind::Inconsistent,
                    UndecidableReason::None,
                    2,
                    56000,
                    q.page_idx,
                    q.bbox,
                    q.byte_start,
                    q.byte_end,
                    vec![2u8],
                );
            }
        }
        outcomes.push(outcome);
    }

    if failed_academic_count >= cfg.min_paper_phantom_count {
        let mut witness = Vec::with_capacity(8);
        witness.extend_from_slice(&(failed_academic_count as u32).to_le_bytes());
        witness.extend_from_slice(&(queries.len() as u32).to_le_bytes());
        push_ref_finding(
            &mut findings,
            doc_id,
            run_id,
            DETECTOR_REF_PAPER_PHANTOM_HIGH,
            AnchorKind::Document,
            0,
            0,
            EpistemicClass::DeterministicViolation,
            VerdictKind::Inconsistent,
            UndecidableReason::None,
            3,
            63000,
            0,
            [0.0; 4],
            0,
            0,
            witness,
        );
    }

    OnlineAuditReport {
        doc_id,
        outcomes,
        failed_academic_count,
        findings,
    }
}
