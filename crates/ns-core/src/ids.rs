//! Fixed-width numeric primary keys, locked tool/PRNG enums, and canonical secondary encoders.

use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum IdError {
    #[error("invalid DOI: {0}")]
    InvalidDoi(String),
    #[error("invalid ISSN: {0}")]
    InvalidIssn(String),
    #[error("invalid ORCID: {0}")]
    InvalidOrcid(String),
    #[error("invalid arXiv identifier: {0}")]
    InvalidArxivId(String),
}

#[repr(transparent)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DocId(pub u128);

#[repr(transparent)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FindingId(pub u128);

#[repr(transparent)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RunId(pub u64);

#[repr(transparent)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WorkId(pub u64);

#[repr(transparent)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VenueId(pub u32);

#[repr(transparent)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AuthorId(pub u64);

#[repr(transparent)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OrgId(pub u32);

#[repr(transparent)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DetectorId(pub u16);

#[repr(transparent)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PaletteId(pub u16);

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ScopeKind {
    Document = 0,
    Collection = 1,
}

impl ScopeKind {
    #[must_use]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Document),
            1 => Some(Self::Collection),
            _ => None,
        }
    }
}

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AnchorKind {
    Document = 0,
    Page = 1,
    Span = 2,
    Table = 3,
    Cell = 4,
    TableBinding = 5,
    NhstClaim = 6,
    RefEntry = 7,
    Figure = 8,
    Panel = 9,
    Column = 10,
}

impl DocId {
    #[must_use]
    pub fn from_raw_bytes(bytes: &[u8]) -> (Self, [u8; 32]) {
        let hash = blake3::hash(bytes);
        let full = *hash.as_bytes();
        let mut lo16 = [0u8; 16];
        lo16.copy_from_slice(&full[..16]);
        (Self(u128::from_le_bytes(lo16)), full)
    }

    #[must_use]
    pub const fn hi_lo(self) -> (i64, i64) {
        ((self.0 >> 64) as i64, self.0 as i64)
    }

    #[must_use]
    pub const fn from_hi_lo(hi: i64, lo: i64) -> Self {
        Self(((hi as u64 as u128) << 64) | (lo as u64 as u128))
    }

    #[must_use]
    pub fn to_hex(self) -> String {
        format!("{:032x}", self.0)
    }
}

impl FindingId {
    /// Deterministic `BLAKE3-128` finding ID intentionally excluding `epistemic_class`.
    #[must_use]
    pub fn derive(
        scope_kind: ScopeKind,
        scope_id: u128,
        detector_id: DetectorId,
        anchor_kind: AnchorKind,
        primary_anchor_id: u64,
        sub_key: u64,
    ) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&[scope_kind as u8]);
        hasher.update(&scope_id.to_le_bytes());
        hasher.update(&detector_id.0.to_le_bytes());
        hasher.update(&[anchor_kind as u8]);
        hasher.update(&primary_anchor_id.to_le_bytes());
        hasher.update(&sub_key.to_le_bytes());
        let out = hasher.finalize();
        let mut lo16 = [0u8; 16];
        lo16.copy_from_slice(&out.as_bytes()[..16]);
        Self(u128::from_le_bytes(lo16))
    }

    #[must_use]
    pub const fn hi_lo(self) -> (i64, i64) {
        ((self.0 >> 64) as i64, self.0 as i64)
    }

    #[must_use]
    pub const fn from_hi_lo(hi: i64, lo: i64) -> Self {
        Self(((hi as u64 as u128) << 64) | (lo as u64 as u128))
    }
}

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RoundingMode {
    UpOrDown = 0,
    HalfToEven = 1,
    HalfAwayFromZero = 2,
    Truncate = 3,
    Floor = 4,
    Ceiling = 5,
}

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TTestDefault {
    Both = 0,
    Student = 1,
    Welch = 2,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct StatDefaults {
    pub sd_ddof: u8,
    pub rounding: RoundingMode,
    pub ttest_var: TTestDefault,
    pub quantile_hf_type: u8,
    pub logit_regularized: bool,
    pub min_release_year: u16,
    pub is_verified_open: bool,
}

#[repr(u16)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum ToolProfileId {
    Unknown = 0,
    MatplotlibV1 = 1,
    MatplotlibV2_3 = 2,
    SeabornV0_12 = 3,
    PyCairo = 4,
    RBasePdf = 5,
    RGgplot2 = 6,
    PgfplotsTikz = 7,
    MatlabPre2023b = 8,
    MatlabGem2023b = 9,
    GraphPadPrism = 10,
    OriginPro = 11,
    Excel2013_2022 = 12,
    Excel2023Aptos = 13,
    StataS2Color = 14,
    Stata18Stcolor = 15,
    SpssModern = 16,
    Plotly = 17,
    AltairVegaLite = 18,
    JuliaMakie = 19,
    Gnuplot = 20,
    BioRender = 21,
}

impl ToolProfileId {
    #[must_use]
    pub const fn stat_defaults(self) -> StatDefaults {
        match self {
            Self::MatplotlibV1 | Self::MatplotlibV2_3 | Self::SeabornV0_12 => StatDefaults {
                sd_ddof: 0,
                rounding: RoundingMode::HalfToEven,
                ttest_var: TTestDefault::Student,
                quantile_hf_type: 7,
                logit_regularized: true,
                min_release_year: match self {
                    Self::MatplotlibV1 => 2003,
                    Self::MatplotlibV2_3 => 2017,
                    Self::SeabornV0_12 => 2022,
                    _ => 0,
                },
                is_verified_open: true,
            },
            Self::PyCairo => StatDefaults {
                sd_ddof: 1,
                rounding: RoundingMode::UpOrDown,
                ttest_var: TTestDefault::Both,
                quantile_hf_type: 7,
                logit_regularized: false,
                min_release_year: 2005,
                is_verified_open: true,
            },
            Self::RBasePdf | Self::RGgplot2 => StatDefaults {
                sd_ddof: 1,
                rounding: RoundingMode::HalfToEven,
                ttest_var: TTestDefault::Welch,
                quantile_hf_type: 7,
                logit_regularized: false,
                min_release_year: 2000,
                is_verified_open: false,
            },
            Self::MatlabPre2023b | Self::MatlabGem2023b => StatDefaults {
                sd_ddof: 1,
                rounding: RoundingMode::HalfAwayFromZero,
                ttest_var: TTestDefault::Student,
                quantile_hf_type: 5,
                logit_regularized: false,
                min_release_year: match self {
                    Self::MatlabPre2023b => 2014,
                    Self::MatlabGem2023b => 2023,
                    _ => 0,
                },
                is_verified_open: false,
            },
            Self::GraphPadPrism | Self::SpssModern => StatDefaults {
                sd_ddof: 1,
                rounding: RoundingMode::HalfAwayFromZero,
                ttest_var: TTestDefault::Student,
                quantile_hf_type: 6,
                logit_regularized: false,
                min_release_year: 2000,
                is_verified_open: false,
            },
            Self::Excel2013_2022 | Self::Excel2023Aptos => StatDefaults {
                sd_ddof: 1,
                rounding: RoundingMode::HalfAwayFromZero,
                ttest_var: TTestDefault::Student,
                quantile_hf_type: 7,
                logit_regularized: false,
                min_release_year: match self {
                    Self::Excel2013_2022 => 2013,
                    Self::Excel2023Aptos => 2023,
                    _ => 0,
                },
                is_verified_open: false,
            },
            Self::StataS2Color | Self::Stata18Stcolor => StatDefaults {
                sd_ddof: 1,
                rounding: RoundingMode::HalfAwayFromZero,
                ttest_var: TTestDefault::Student,
                quantile_hf_type: 2,
                logit_regularized: false,
                min_release_year: match self {
                    Self::StataS2Color => 2003,
                    Self::Stata18Stcolor => 2023,
                    _ => 0,
                },
                is_verified_open: false,
            },
            _ => StatDefaults {
                sd_ddof: 1,
                rounding: RoundingMode::UpOrDown,
                ttest_var: TTestDefault::Both,
                quantile_hf_type: 7,
                logit_regularized: false,
                min_release_year: 0,
                is_verified_open: false,
            },
        }
    }
}

#[repr(u16)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum PrngEngineId {
    PythonMt19937BoxMuller = 1,
    NumpyMt19937Polar = 2,
    NumpyPcg64Ziggurat = 3,
    RMt19937Inversion = 4,
    JuliaXoshiro256ppZiggurat = 5,
    PyTorchMt19937BoxMuller = 6,
    PyTorchPhilox4x32BoxMuller = 7,
    GlibcRand = 8,
    MsvcrtLcg15 = 9,
    JavaLcg48 = 10,
    ExcelVbaLcg24 = 11,
    MatlabMt19937Uniform = 12,
    MatlabMt19937ZigguratNormal = 101,
    StataMt64ZigguratNormal = 102,
    SpssMt19937Normal = 103,
}

impl PrngEngineId {
    #[must_use]
    pub const fn is_verified_open(self) -> bool {
        (self as u16) < 100
    }
}

#[repr(transparent)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IssnU32(pub u32);

#[repr(transparent)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OrcidU64(pub u64);

#[repr(transparent)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ArxivIdPacked(pub u64);

fn strip_prefix_ignore_ascii_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() >= prefix.len() && s.is_char_boundary(prefix.len()) && s[..prefix.len()].eq_ignore_ascii_case(prefix) {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

fn strip_suffix_ignore_ascii_case<'a>(s: &'a str, suffix: &str) -> Option<&'a str> {
    let split = s.len().checked_sub(suffix.len())?;
    if s.is_char_boundary(split) && s[split..].eq_ignore_ascii_case(suffix) {
        Some(&s[..split])
    } else {
        None
    }
}

fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_strict_ascii_lower(input: &str, raw: &str) -> Result<String, IdError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) =
                (decode_hex_nibble(bytes[i + 1]), decode_hex_nibble(bytes[i + 2]))
        {
            out.push(((hi << 4) | lo).to_ascii_lowercase());
            i += 3;
            continue;
        }
        out.push(bytes[i].to_ascii_lowercase());
        i += 1;
    }
    String::from_utf8(out).map_err(|_| IdError::InvalidDoi(raw.to_owned()))
}

fn trim_unmatched_citation_punct(mut s: &str) -> &str {
    loop {
        let trimmed = s.trim_end_matches(['.', ',', ';', '"', '\'', ' ']);
        s = trimmed;
        if let Some(rest) = s.strip_suffix(')') {
            let open = rest.bytes().filter(|&b| b == b'(').count();
            let close = rest.bytes().filter(|&b| b == b')').count();
            if close >= open {
                s = rest;
                continue;
            }
        }
        if let Some(rest) = s.strip_suffix(']') {
            let open = rest.bytes().filter(|&b| b == b'[').count();
            let close = rest.bytes().filter(|&b| b == b']').count();
            if close >= open {
                s = rest;
                continue;
            }
        }
        if let Some(rest) = s.strip_suffix('>') {
            let open = rest.bytes().filter(|&b| b == b'<').count();
            let close = rest.bytes().filter(|&b| b == b'>').count();
            if close >= open {
                s = rest;
                continue;
            }
        }
        break;
    }
    s
}

/// Canonicalizes a DOI string and returns its truncated `BLAKE3-128` hash.
pub fn canonical_doi_hash(raw: &str) -> Result<u128, IdError> {
    let mut s = raw.trim();
    loop {
        let mut stripped = false;
        for prefix in [
            "https://doi.org/",
            "http://doi.org/",
            "https://dx.doi.org/",
            "http://dx.doi.org/",
            "doi.org/",
            "dx.doi.org/",
            "doi:",
        ] {
            if let Some(rest) = strip_prefix_ignore_ascii_case(s, prefix) {
                s = rest.trim();
                stripped = true;
                break;
            }
        }
        if !stripped {
            break;
        }
    }
    // Strip citation trailing punctuation BEFORE percent-decoding (preserving balanced SICI parens)
    let pre_cleaned = trim_unmatched_citation_punct(s);
    let cleaned = percent_decode_strict_ascii_lower(pre_cleaned, raw)?;
    if cleaned.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control()) {
        return Err(IdError::InvalidDoi(raw.to_owned()));
    }
    let Some((registrant, suffix)) = cleaned.split_once('/') else {
        return Err(IdError::InvalidDoi(raw.to_owned()));
    };
    if suffix.is_empty() {
        return Err(IdError::InvalidDoi(raw.to_owned()));
    }
    let Some(reg_rest) = registrant.strip_prefix("10.") else {
        return Err(IdError::InvalidDoi(raw.to_owned()));
    };
    let mut parts = reg_rest.split('.');
    let Some(first_part) = parts.next() else {
        return Err(IdError::InvalidDoi(raw.to_owned()));
    };
    if first_part.len() < 4 || !first_part.bytes().all(|b| b.is_ascii_digit()) {
        return Err(IdError::InvalidDoi(raw.to_owned()));
    }
    for sub in parts {
        if sub.is_empty() || !sub.bytes().all(|b| b.is_ascii_digit()) {
            return Err(IdError::InvalidDoi(raw.to_owned()));
        }
    }
    let hash = blake3::hash(cleaned.as_bytes());
    let mut lo16 = [0u8; 16];
    lo16.copy_from_slice(&hash.as_bytes()[..16]);
    Ok(u128::from_le_bytes(lo16))
}

impl IssnU32 {
    /// Parses strictly canonical `NNNN-NNNX` or `NNNNNNNX`, validating the mod-11 check digit (`'X' => 10`).
    pub fn parse(raw: &str) -> Result<Self, IdError> {
        let s = raw.trim().as_bytes();
        let compact: [u8; 8] = match s.len() {
            8 => [s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]],
            9 if s[4] == b'-' => [s[0], s[1], s[2], s[3], s[5], s[6], s[7], s[8]],
            _ => return Err(IdError::InvalidIssn(raw.to_owned())),
        };
        let mut digits = [0u8; 8];
        for (i, &b) in compact.iter().enumerate() {
            digits[i] = match b {
                b'0'..=b'9' => b - b'0',
                b'X' | b'x' if i == 7 => 10,
                _ => return Err(IdError::InvalidIssn(raw.to_owned())),
            };
        }
        let mut sum: u32 = 0;
        let mut base7: u32 = 0;
        for (i, &d) in digits[..7].iter().enumerate() {
            sum += u32::from(d) * (8 - i as u32);
            base7 = base7 * 10 + u32::from(d);
        }
        let expected_check = (11 - (sum % 11)) % 11;
        if u32::from(digits[7]) != expected_check {
            return Err(IdError::InvalidIssn(raw.to_owned()));
        }
        Ok(Self(base7 * 11 + expected_check))
    }
}

impl OrcidU64 {
    /// Parses canonical `NNNN-NNNN-NNNN-NNNX`, 16 contiguous digits, or `orcid.org` URL (`'X' => 10`).
    pub fn parse(raw: &str) -> Result<Self, IdError> {
        let mut s = raw.trim();
        for prefix in ["https://orcid.org/", "http://orcid.org/", "orcid.org/"] {
            if let Some(rest) = strip_prefix_ignore_ascii_case(s, prefix) {
                s = rest.trim();
                break;
            }
        }
        s = s.trim_end_matches('/');
        let b = s.as_bytes();
        let compact: [u8; 16] = match b.len() {
            16 => [
                b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12],
                b[13], b[14], b[15],
            ],
            19 if b[4] == b'-' && b[9] == b'-' && b[14] == b'-' => [
                b[0], b[1], b[2], b[3], b[5], b[6], b[7], b[8], b[10], b[11], b[12], b[13], b[15],
                b[16], b[17], b[18],
            ],
            _ => return Err(IdError::InvalidOrcid(raw.to_owned())),
        };
        let mut digits = [0u8; 16];
        for (i, &ch) in compact.iter().enumerate() {
            digits[i] = match ch {
                b'0'..=b'9' => ch - b'0',
                b'X' | b'x' if i == 15 => 10,
                _ => return Err(IdError::InvalidOrcid(raw.to_owned())),
            };
        }
        let mut total: u64 = 0;
        let mut base15: u64 = 0;
        for &d in &digits[..15] {
            total = (total + u64::from(d)) * 2;
            base15 = base15 * 10 + u64::from(d);
        }
        let remainder = total % 11;
        let expected = (12 - remainder) % 11;
        if u64::from(digits[15]) != expected {
            return Err(IdError::InvalidOrcid(raw.to_owned()));
        }
        Ok(Self(base15 * 11 + expected))
    }
}

const LEGACY_ARCHIVES: &[&str] = &[
    "acc-phys", "adap-org", "alg-geom", "ao-sci", "astro-ph", "atom-ph", "bayes-an",
    "chao-dyn", "chem-ph", "cmp-lg", "comp-gas", "cond-mat", "cs", "dg-ga", "funct-an",
    "gr-qc", "hep-ex", "hep-lat", "hep-ph", "hep-th", "math", "math-ph", "mtrl-th",
    "nlin", "nucl-ex", "nucl-th", "patt-sol", "physics", "plasm-ph", "q-alg", "q-bio",
    "q-fin", "quant-ph", "solv-int", "stat", "supr-con",
];

impl ArxivIdPacked {
    /// Parses modern (`YYMM.NNNNN[vV]`) or legacy (`archive[.sub]/YYMMNNN[vV]`) arXiv IDs.
    /// Bit 63 = `0` modern `[year:7 | month:4 | num:20 | ver:10]`, `1` legacy `[archive:8 | yymm:14 | num:12 | ver:10]`.
    pub fn parse(raw: &str) -> Result<Self, IdError> {
        let mut s = raw.trim();
        for prefix in [
            "https://arxiv.org/abs/",
            "http://arxiv.org/abs/",
            "https://arxiv.org/pdf/",
            "http://arxiv.org/pdf/",
            "arxiv:",
        ] {
            if let Some(rest) = strip_prefix_ignore_ascii_case(s, prefix) {
                s = rest.trim();
                break;
            }
        }
        if let Some(stripped) = strip_suffix_ignore_ascii_case(s, ".pdf") {
            s = stripped;
        }
        let (core, ver): (&str, u64) = match s.rsplit_once(['v', 'V']) {
            Some((left, right))
                if !right.is_empty()
                    && right.bytes().all(|b| b.is_ascii_digit())
                    && (left.ends_with(|c: char| c.is_ascii_digit())) =>
            {
                let v: u64 = right.parse().map_err(|_| IdError::InvalidArxivId(raw.to_owned()))?;
                if v == 0 || v >= (1 << 10) {
                    return Err(IdError::InvalidArxivId(raw.to_owned()));
                }
                (left, v)
            }
            _ => (s, 0),
        };

        // Check legacy slash form FIRST so `math.GT/0309136` is not misrouted to modern `.`
        if let Some((archive_raw, id_str)) = core.split_once('/') {
            let (archive_base, sub_opt) = match archive_raw.split_once('.') {
                Some((base, sub)) => (base, Some(sub)),
                None => (archive_raw, None),
            };
            if let Some(sub) = sub_opt
                && (sub.is_empty()
                    || !sub
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-'))
            {
                return Err(IdError::InvalidArxivId(raw.to_owned()));
            }
            let archive_lc = archive_base.to_ascii_lowercase();
            let Some(arch_idx) = LEGACY_ARCHIVES.iter().position(|&a| a == archive_lc) else {
                return Err(IdError::InvalidArxivId(raw.to_owned()));
            };
            if id_str.len() != 7 || !id_str.bytes().all(|b| b.is_ascii_digit()) {
                return Err(IdError::InvalidArxivId(raw.to_owned()));
            }
            let yymm: u64 = id_str[..4].parse().map_err(|_| IdError::InvalidArxivId(raw.to_owned()))?;
            let num: u64 = id_str[4..].parse().map_err(|_| IdError::InvalidArxivId(raw.to_owned()))?;
            let mm = yymm % 100;
            if !(1..=12).contains(&mm) || yymm >= (1 << 14) || num >= (1 << 12) {
                return Err(IdError::InvalidArxivId(raw.to_owned()));
            }
            let packed = (1u64 << 63) | ((arch_idx as u64) << 36) | (yymm << 22) | (num << 10) | ver;
            return Ok(Self(packed));
        }

        if let Some((yymm, num_str)) = core.split_once('.') {
            if yymm.len() != 4
                || !(4..=5).contains(&num_str.len())
                || !yymm.bytes().all(|b| b.is_ascii_digit())
                || !num_str.bytes().all(|b| b.is_ascii_digit())
            {
                return Err(IdError::InvalidArxivId(raw.to_owned()));
            }
            let year: u64 = yymm[..2].parse().map_err(|_| IdError::InvalidArxivId(raw.to_owned()))?;
            let month: u64 = yymm[2..].parse().map_err(|_| IdError::InvalidArxivId(raw.to_owned()))?;
            let num: u64 = num_str.parse().map_err(|_| IdError::InvalidArxivId(raw.to_owned()))?;
            if !(1..=12).contains(&month) || year >= (1 << 7) || num >= (1 << 20) {
                return Err(IdError::InvalidArxivId(raw.to_owned()));
            }
            let packed = (year << 34) | (month << 30) | (num << 10) | ver;
            return Ok(Self(packed));
        }

        Err(IdError::InvalidArxivId(raw.to_owned()))
    }
}

/// Canonical 64-bit hash of an author surname shared by reference splitters and citation matchers.
///
/// Normalizes ASCII case and strips surrounding whitespace/punctuation before taking the low
/// 64 little-endian bytes of `BLAKE3`. Returns `0` for empty normalized inputs.
#[must_use]
pub fn hash_author_surname(raw: &str) -> u64 {
    let trimmed = raw.trim().trim_matches(|c: char| {
        c.is_whitespace() || matches!(c, ',' | '.' | ';' | ':' | '(' | ')' | '[' | ']' | '"')
    });
    if trimmed.is_empty() {
        return 0;
    }
    let normalized = trimmed.to_lowercase();
    let digest = blake3::hash(normalized.as_bytes());
    let mut lo = [0u8; 8];
    lo.copy_from_slice(&digest.as_bytes()[..8]);
    u64::from_le_bytes(lo)
}
