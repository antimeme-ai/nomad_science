//! Unified `daachorse` Aho-Corasick lexical forensics:
//! - PPS tortured phrases (boundary-enforced, operator/default whitelisted, density-gated)
//! - Multi-token high-specificity LLM refusal/artifact leaks (sentence-guarded, `FLAG_QUOTED_EXAMPLE` & NLP-gated)
//! - Context-gated ICLAC / Cellosaurus misidentified cell lines (`CVCL` numeric IDs)
//! - Pure binary registry serialization matching `ns_core::registry::{LexiconAutomaton, IclacCellosaurus}`

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt;
use std::path::Path;
use std::sync::OnceLock;

use daachorse::{DoubleArrayAhoCorasick, DoubleArrayAhoCorasickBuilder, MatchKind};
use ns_core::flags::{BLOCK_KIND_ABSTRACT, BLOCK_KIND_HEADING, BLOCK_KIND_TITLE};
use ns_core::registry::{MappedRegistry, RegistryError, RegistryKind, write_registry_file};
use thiserror::Error;

use crate::text::normalize::normalize_for_matching;
use crate::text::wordlist::WordList;
use crate::text::JoinedBlock;

const LEXICON_PAYLOAD_MAGIC: [u8; 4] = *b"NSLX";
const ICLAC_PAYLOAD_MAGIC: [u8; 4] = *b"NSIC";
const PAYLOAD_FORMAT_VERSION: u16 = 1;
const WHITELIST_VALUE_BIT: u32 = 1 << 31;

/// Errors arising when compiling, serializing, or loading binary lexical registries.
#[derive(Debug, Error)]
pub enum LexiconError {
    #[error("daachorse automaton build error: {0}")]
    AutomatonBuild(String),
    #[error("daachorse automaton deserialize error: {0}")]
    AutomatonDeserialize(String),
    #[error("invalid binary registry payload: {0}")]
    InvalidPayload(&'static str),
    #[error("payload field integer overflow: {0}")]
    PayloadOverflow(&'static str),
    #[error("registry I/O error: {0}")]
    Registry(#[from] RegistryError),
}

/// Combined optional offline lexical registries passed to `audit_text_document`.
#[derive(Debug)]
pub struct LexiconBundle {
    pub pps: Option<LexiconAutomaton>,
    pub iclac: Option<IclacRegistry>,
}

#[derive(Clone, Debug)]
struct PpsEntryMeta {
    phrase_id: u32,
    word_count: u16,
    separators: Vec<String>,
}

#[derive(Clone, Debug)]
struct WhitelistEntryMeta {
    word_count: u16,
    separators: Vec<String>,
}

/// Compiled `daachorse` PPS tortured-phrase + whitelist automaton and optional wordlist.
pub struct LexiconAutomaton {
    ac: Option<DoubleArrayAhoCorasick<u32>>,
    pps_entries: Vec<PpsEntryMeta>,
    whitelist_entries: Vec<WhitelistEntryMeta>,
    extra_wordlist: Option<WordList>,
}

impl fmt::Debug for LexiconAutomaton {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LexiconAutomaton")
            .field("has_ac", &self.ac.is_some())
            .field("pps_entry_count", &self.pps_entries.len())
            .field("whitelist_entry_count", &self.whitelist_entries.len())
            .field("has_extra_wordlist", &self.extra_wordlist.is_some())
            .finish()
    }
}

/// A single validated PPS tortured-phrase match mapped back to exact original byte offsets.
#[derive(Clone, Debug, PartialEq)]
pub struct PpsMatch {
    pub phrase_id: u32,
    pub span_id: u32,
    pub page_idx: u32,
    pub bbox: [f32; 4],
    pub byte_start: u32,
    pub byte_end: u32,
}

/// Summary report of PPS tortured-phrase scanning.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PpsReport {
    pub matches: Vec<PpsMatch>,
    pub unique_phrase_count: usize,
    pub density_per_1k: f64,
}

impl LexiconAutomaton {
    /// Builds an in-memory `LexiconAutomaton` from raw PPS tortured phrases, explicit
    /// operator/registry-supplied whitelist phrases (merged with the compact first-principles
    /// technical-collocation default whitelist), and optional extra English dictionary words.
    pub fn from_entries(
        pps_phrases: &[&str],
        extra_whitelist: &[&str],
        extra_wordlist: &[&str],
    ) -> Result<Self, LexiconError> {
        let mut whitelist_map: BTreeMap<String, WhitelistEntryMeta> = BTreeMap::new();
        for &w in DEFAULT_TECHNICAL_COLLOCATIONS
            .iter()
            .chain(extra_whitelist.iter())
        {
            if let Some((key, wc, separators)) = canonicalize_phrase_pattern(w) {
                whitelist_map
                    .entry(key)
                    .or_insert(WhitelistEntryMeta { word_count: wc, separators });
            }
        }

        let mut pps_map: BTreeMap<String, PpsEntryMeta> = BTreeMap::new();
        let mut next_phrase_id: u32 = 1;
        for &raw_phrase in pps_phrases {
            let Some((key, wc, separators)) = canonicalize_phrase_pattern(raw_phrase) else {
                continue;
            };
            // Drop single-word entries and anything explicitly whitelisted.
            if wc < 2 || whitelist_map.contains_key(&key) {
                continue;
            }
            pps_map.entry(key).or_insert_with(|| {
                let pid = next_phrase_id;
                next_phrase_id = next_phrase_id.saturating_add(1);
                PpsEntryMeta {
                    phrase_id: pid,
                    word_count: wc,
                    separators,
                }
            });
        }

        let mut patvals: Vec<(String, u32)> =
            Vec::with_capacity(pps_map.len() + whitelist_map.len());
        let mut pps_entries = Vec::with_capacity(pps_map.len());
        let mut whitelist_entries = Vec::with_capacity(whitelist_map.len());

        for (pat, meta) in pps_map {
            let idx = u32::try_from(pps_entries.len())
                .map_err(|_| LexiconError::PayloadOverflow("too many PPS entries"))?;
            if (idx & WHITELIST_VALUE_BIT) != 0 {
                return Err(LexiconError::PayloadOverflow("PPS index collides with flag bit"));
            }
            pps_entries.push(meta);
            patvals.push((pat, idx));
        }
        for (pat, meta) in whitelist_map {
            let idx = u32::try_from(whitelist_entries.len())
                .map_err(|_| LexiconError::PayloadOverflow("too many whitelist entries"))?;
            if (idx & WHITELIST_VALUE_BIT) != 0 {
                return Err(LexiconError::PayloadOverflow("whitelist index collides with flag bit"));
            }
            whitelist_entries.push(meta);
            patvals.push((pat, WHITELIST_VALUE_BIT | idx));
        }

        let ac = if patvals.is_empty() {
            None
        } else {
            let built = DoubleArrayAhoCorasickBuilder::new()
                .match_kind(MatchKind::Standard)
                .build_with_values(patvals)
                .map_err(|e| LexiconError::AutomatonBuild(e.to_string()))?;
            Some(built)
        };

        let wl = if extra_wordlist.is_empty() {
            None
        } else {
            Some(WordList::from_words(extra_wordlist.iter().copied()))
        };

        Ok(Self {
            ac,
            pps_entries,
            whitelist_entries,
            extra_wordlist: wl,
        })
    }

    /// Returns the optional embedded English wordlist stored inside this registry.
    #[must_use]
    pub fn wordlist(&self) -> Option<&WordList> {
        self.extra_wordlist.as_ref()
    }

    /// Returns the number of active (non-whitelisted, multi-word) PPS entries.
    #[must_use]
    pub fn pps_entry_count(&self) -> usize {
        self.pps_entries.len()
    }

    /// Serializes this automaton into a checked pure little-endian binary payload (zero JSON).
    pub fn to_payload(&self) -> Result<Vec<u8>, LexiconError> {
        let ac_bytes = self
            .ac
            .as_ref()
            .map_or_else(Vec::new, DoubleArrayAhoCorasick::serialize);
        let wl_slice: &[String] = self
            .extra_wordlist
            .as_ref()
            .map_or(&[], WordList::as_slice);

        let pps_cnt = u32::try_from(self.pps_entries.len())
            .map_err(|_| LexiconError::PayloadOverflow("pps_entries count > u32"))?;
        let wl_phrase_cnt = u32::try_from(self.whitelist_entries.len())
            .map_err(|_| LexiconError::PayloadOverflow("whitelist_entries count > u32"))?;
        let dict_word_cnt = u32::try_from(wl_slice.len())
            .map_err(|_| LexiconError::PayloadOverflow("wordlist count > u32"))?;
        let ac_len = u32::try_from(ac_bytes.len())
            .map_err(|_| LexiconError::PayloadOverflow("daachorse byte length > u32"))?;

        let mut out = Vec::with_capacity(64 + ac_bytes.len());
        out.extend_from_slice(&LEXICON_PAYLOAD_MAGIC);
        out.extend_from_slice(&PAYLOAD_FORMAT_VERSION.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&pps_cnt.to_le_bytes());
        out.extend_from_slice(&wl_phrase_cnt.to_le_bytes());
        out.extend_from_slice(&dict_word_cnt.to_le_bytes());
        out.extend_from_slice(&ac_len.to_le_bytes());

        for e in &self.pps_entries {
            let sep_cnt = u16::try_from(e.separators.len())
                .map_err(|_| LexiconError::PayloadOverflow("PPS separator count > u16"))?;
            out.extend_from_slice(&e.phrase_id.to_le_bytes());
            out.extend_from_slice(&e.word_count.to_le_bytes());
            out.extend_from_slice(&sep_cnt.to_le_bytes());
            for s in &e.separators {
                let sb = s.as_bytes();
                let slen = u16::try_from(sb.len())
                    .map_err(|_| LexiconError::PayloadOverflow("PPS separator len > u16"))?;
                out.extend_from_slice(&slen.to_le_bytes());
                out.extend_from_slice(sb);
            }
        }
        for w in &self.whitelist_entries {
            let sep_cnt = u16::try_from(w.separators.len())
                .map_err(|_| LexiconError::PayloadOverflow("whitelist separator count > u16"))?;
            out.extend_from_slice(&w.word_count.to_le_bytes());
            out.extend_from_slice(&sep_cnt.to_le_bytes());
            for s in &w.separators {
                let sb = s.as_bytes();
                let slen = u16::try_from(sb.len())
                    .map_err(|_| LexiconError::PayloadOverflow("whitelist separator len > u16"))?;
                out.extend_from_slice(&slen.to_le_bytes());
                out.extend_from_slice(sb);
            }
        }
        for word in wl_slice {
            let wb = word.as_bytes();
            let wlen = u16::try_from(wb.len())
                .map_err(|_| LexiconError::PayloadOverflow("wordlist word len > u16"))?;
            out.extend_from_slice(&wlen.to_le_bytes());
            out.extend_from_slice(wb);
        }
        out.extend_from_slice(&ac_bytes);
        Ok(out)
    }

    /// Deserializes a `LexiconAutomaton` safely (zero `unsafe`) from a verified binary payload,
    /// enforcing `MatchKind::Standard` and rejecting trailing unparsed bytes.
    pub fn from_payload(bytes: &[u8]) -> Result<Self, LexiconError> {
        let mut cur = ByteCursor::new(bytes);
        let magic = cur.read_bytes(4)?;
        if magic != LEXICON_PAYLOAD_MAGIC {
            return Err(LexiconError::InvalidPayload("bad lexicon magic"));
        }
        let ver = cur.read_u16()?;
        if ver != PAYLOAD_FORMAT_VERSION {
            return Err(LexiconError::InvalidPayload("unsupported lexicon version"));
        }
        let _reserved = cur.read_u16()?;
        let pps_cnt = cur.read_u32()? as usize;
        let wl_phrase_cnt = cur.read_u32()? as usize;
        let dict_word_cnt = cur.read_u32()? as usize;
        let ac_len = cur.read_u32()? as usize;

        let mut pps_entries = Vec::with_capacity(pps_cnt.min(65_536));
        for _ in 0..pps_cnt {
            let phrase_id = cur.read_u32()?;
            let word_count = cur.read_u16()?;
            let sep_cnt = cur.read_u16()? as usize;
            let mut separators = Vec::with_capacity(sep_cnt.min(32));
            for _ in 0..sep_cnt {
                let slen = cur.read_u16()? as usize;
                let sbytes = cur.read_bytes(slen)?;
                let sstr = core::str::from_utf8(sbytes)
                    .map_err(|_| LexiconError::InvalidPayload("invalid UTF-8 in PPS separator"))?;
                separators.push(sstr.to_owned());
            }
            pps_entries.push(PpsEntryMeta {
                phrase_id,
                word_count,
                separators,
            });
        }

        let mut whitelist_entries = Vec::with_capacity(wl_phrase_cnt.min(4_096));
        for _ in 0..wl_phrase_cnt {
            let word_count = cur.read_u16()?;
            let sep_cnt = cur.read_u16()? as usize;
            let mut separators = Vec::with_capacity(sep_cnt.min(32));
            for _ in 0..sep_cnt {
                let slen = cur.read_u16()? as usize;
                let sbytes = cur.read_bytes(slen)?;
                let sstr = core::str::from_utf8(sbytes)
                    .map_err(|_| LexiconError::InvalidPayload("invalid UTF-8 in whitelist separator"))?;
                separators.push(sstr.to_owned());
            }
            whitelist_entries.push(WhitelistEntryMeta {
                word_count,
                separators,
            });
        }

        let extra_wordlist = if dict_word_cnt == 0 {
            None
        } else {
            let mut words = Vec::with_capacity(dict_word_cnt.min(131_072));
            for _ in 0..dict_word_cnt {
                let wlen = cur.read_u16()? as usize;
                let wbytes = cur.read_bytes(wlen)?;
                let wstr = core::str::from_utf8(wbytes)
                    .map_err(|_| LexiconError::InvalidPayload("invalid UTF-8 in wordlist"))?;
                words.push(wstr);
            }
            Some(WordList::from_words(words))
        };

        let ac_bytes = cur.read_bytes(ac_len)?;
        if cur.pos != bytes.len() {
            return Err(LexiconError::InvalidPayload("trailing bytes after lexicon payload"));
        }

        let ac = if ac_len == 0 {
            None
        } else {
            let (deser, rest) = DoubleArrayAhoCorasick::<u32>::deserialize(ac_bytes)
                .map_err(|e| LexiconError::AutomatonDeserialize(e.to_string()))?;
            if !rest.is_empty() {
                return Err(LexiconError::InvalidPayload("trailing bytes inside lexicon daachorse stream"));
            }
            if deser.match_kind() != MatchKind::Standard {
                return Err(LexiconError::InvalidPayload(
                    "lexicon automaton must use MatchKind::Standard",
                ));
            }
            Some(deser)
        };

        Ok(Self {
            ac,
            pps_entries,
            whitelist_entries,
            extra_wordlist,
        })
    }

    /// Writes `lexicon_automaton.bin` atomically via `ns_core::registry::write_registry_file`.
    pub fn write_registry(&self, path: &Path, source_blake3: [u8; 32]) -> Result<(), LexiconError> {
        let payload = self.to_payload()?;
        write_registry_file(
            path,
            RegistryKind::LexiconAutomaton,
            u32::from(PAYLOAD_FORMAT_VERSION),
            self.pps_entries.len() as u64,
            source_blake3,
            &payload,
        )?;
        Ok(())
    }

    /// Opens and verifies `lexicon_automaton.bin` via `ns_core::registry::MappedRegistry`.
    pub fn open_registry(path: &Path) -> Result<Self, LexiconError> {
        let mapped = MappedRegistry::open(path, RegistryKind::LexiconAutomaton)?;
        Self::from_payload(mapped.payload())
    }

    pub(crate) fn scan_blocks(&self, blocks: &[JoinedBlock], word_count: usize) -> PpsReport {
        let Some(ac) = self.ac.as_ref() else {
            return PpsReport::default();
        };
        let mut all_matches: Vec<PpsMatch> = Vec::new();
        let mut unique_ids: BTreeSet<u32> = BTreeSet::new();

        for blk in blocks {
            if blk.is_quoted_example {
                continue;
            }
            self.scan_single_block(ac, blk, &mut all_matches, &mut unique_ids);
        }

        let unique_phrase_count = unique_ids.len();
        let density_per_1k = if word_count == 0 {
            0.0
        } else {
            (unique_phrase_count as f64) * 1000.0 / (word_count as f64)
        };

        PpsReport {
            matches: all_matches,
            unique_phrase_count,
            density_per_1k,
        }
    }

    fn scan_single_block(
        &self,
        ac: &DoubleArrayAhoCorasick<u32>,
        blk: &JoinedBlock,
        out: &mut Vec<PpsMatch>,
        unique_ids: &mut BTreeSet<u32>,
    ) {
        let norm = &blk.normalized;
        let tokens = tokenize_normalized(&norm.normalized);
        if tokens.len() < 2 {
            return;
        }
        let (stream, stream_starts) = build_token_stream(&tokens);
        let stream_bytes = stream.as_bytes();

        #[derive(Copy, Clone)]
        struct Candidate {
            first_tok: usize,
            last_tok: usize,
            is_whitelist: bool,
            entry_idx: usize,
            norm_start: usize,
            norm_end: usize,
        }

        let mut cands: Vec<Candidate> = Vec::new();

        for m in ac.find_overlapping_iter(&stream) {
            let ms = m.start();
            let me = m.end();
            if ms > 0 && stream_bytes[ms - 1] != b' ' {
                continue;
            }
            let Ok(first_tok) = stream_starts.binary_search(&ms) else {
                continue;
            };

            let raw_val = m.value();
            let is_whitelist = (raw_val & WHITELIST_VALUE_BIT) != 0;
            let entry_idx = (raw_val & !WHITELIST_VALUE_BIT) as usize;
            let (word_count, expected_seps): (usize, &[String]) = if is_whitelist {
                let Some(meta) = self.whitelist_entries.get(entry_idx) else {
                    continue;
                };
                (usize::from(meta.word_count), &meta.separators)
            } else {
                let Some(meta) = self.pps_entries.get(entry_idx) else {
                    continue;
                };
                (usize::from(meta.word_count), &meta.separators)
            };

            if word_count < 2 || first_tok + word_count > tokens.len() {
                continue;
            }
            let last_tok = first_tok + word_count - 1;

            // Enforce exact right token boundary (allowing trailing numeric footnote indices
            // or English possessive suffix attached to an alphabetic final word of len >= 3).
            let last_tok_end = stream_starts[last_tok] + tokens[last_tok].word.len();
            let last_matched_len: usize = if me == last_tok_end {
                tokens[last_tok].word.len()
            } else if me < last_tok_end && me > stream_starts[last_tok] {
                let matched_part = &stream[stream_starts[last_tok]..me];
                let trailing = &stream[me..last_tok_end];
                let trailing_ok = matched_part.len() >= 3
                    && matched_part
                        .bytes()
                        .last()
                        .is_some_and(|b| b.is_ascii_alphabetic())
                    && (trailing.bytes().all(|b| b.is_ascii_digit())
                        || trailing == "'s"
                        || trailing == "'");
                if !trailing_ok {
                    continue;
                }
                matched_part.len()
            } else {
                continue;
            };

            // Reject matches that start midway through a hyphenated compound token.
            if is_mid_compound_start(
                &norm.normalized,
                &norm.orig_offset_map,
                &blk.raw_text,
                tokens[first_tok].norm_start,
            ) {
                continue;
            }

            // Verify every inter-token separator matches the phrase's punctuation profile
            // and does not bridge a paragraph break or strong dash punctuation.
            let mut seps_ok = true;
            for j in 1..word_count {
                let prev = &tokens[first_tok + j - 1];
                let curr = &tokens[first_tok + j];
                let norm_between = &norm.normalized[prev.norm_end..curr.norm_start];
                let expected = expected_seps.get(j - 1).map_or("", String::as_str);
                if canonical_separator_signature(norm_between) != expected {
                    seps_ok = false;
                    break;
                }
                let (_, prev_raw_end) =
                    norm.map_norm_range_to_orig(&blk.raw_text, prev.norm_start, prev.norm_end);
                let (curr_raw_start, _) =
                    norm.map_norm_range_to_orig(&blk.raw_text, curr.norm_start, curr.norm_end);
                if prev_raw_end <= curr_raw_start
                    && raw_separator_breaks_phrase(&blk.raw_text[prev_raw_end..curr_raw_start])
                {
                    seps_ok = false;
                    break;
                }
            }
            if !seps_ok {
                continue;
            }

            let norm_start = tokens[first_tok].norm_start;
            let norm_end = tokens[last_tok].norm_start + last_matched_len;
            cands.push(Candidate {
                first_tok,
                last_tok,
                is_whitelist,
                entry_idx,
                norm_start,
                norm_end,
            });
        }

        // Longest and whitelisted matches claim overlapping token intervals first.
        cands.sort_by(|a, b| {
            a.first_tok
                .cmp(&b.first_tok)
                .then_with(|| (b.last_tok - b.first_tok).cmp(&(a.last_tok - a.first_tok)))
                .then_with(|| b.is_whitelist.cmp(&a.is_whitelist))
        });

        let mut claimed: Vec<(usize, usize)> = Vec::new();
        for c in cands {
            if claimed
                .iter()
                .any(|&(s, e)| c.first_tok <= e && c.last_tok >= s)
            {
                continue;
            }
            claimed.push((c.first_tok, c.last_tok));
            if c.is_whitelist {
                continue;
            }
            let Some(meta) = self.pps_entries.get(c.entry_idx) else {
                continue;
            };
            let (joined_s, joined_e) =
                norm.map_norm_range_to_orig(&blk.raw_text, c.norm_start, c.norm_end);
            let (span_id, page_idx, bbox, byte_start, byte_end) =
                blk.map_joined_range_to_span(joined_s, joined_e);
            unique_ids.insert(meta.phrase_id);
            out.push(PpsMatch {
                phrase_id: meta.phrase_id,
                span_id,
                page_idx,
                bbox,
                byte_start,
                byte_end,
            });
        }
    }
}

// ============================================================================
// Multi-Token High-Specificity LLM Leaks + NLP/LLM Paper Suppression
// ============================================================================

/// A verified multi-token chatbot refusal/artifact leak hit.
#[derive(Clone, Debug, PartialEq)]
pub struct LlmLeakHit {
    pub template_id: u16,
    pub span_id: u32,
    pub page_idx: u32,
    pub bbox: [f32; 4],
    pub byte_start: u32,
    pub byte_end: u32,
}

/// Summary report of multi-token LLM leak scanning.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct LlmLeakReport {
    pub hits: Vec<LlmLeakHit>,
    pub is_nlp_methodology_paper: bool,
}

const REGENERATE_RESPONSE_TPL_ID: u32 = 13;

const LLM_LEAK_TEMPLATES: &[&str] = &[
    "as an ai language model",
    "as a large language model",
    "as an artificial intelligence language model",
    "certainly here is",
    "i cannot fulfill this request",
    "i apologize but as an ai",
    "i am sorry but as an ai",
    "i'm sorry but as an ai",
    "here is a revised version",
    "here is a rewritten version",
    "my knowledge cutoff",
    "i do not have access to real time",
    "i don't have access to real time",
    "regenerate response",
];

static LLM_LEAK_AC: OnceLock<Option<DoubleArrayAhoCorasick<u32>>> = OnceLock::new();

fn llm_leak_automaton() -> Option<&'static DoubleArrayAhoCorasick<u32>> {
    LLM_LEAK_AC
        .get_or_init(|| {
            let patvals: Vec<(&str, u32)> = LLM_LEAK_TEMPLATES
                .iter()
                .enumerate()
                .map(|(i, &s)| (s, i as u32))
                .collect();
            DoubleArrayAhoCorasickBuilder::new()
                .match_kind(MatchKind::Standard)
                .build_with_values(patvals)
                .ok()
        })
        .as_ref()
}

pub(crate) fn detect_nlp_methodology_paper(blocks: &[JoinedBlock]) -> bool {
    const STRONG_NLP_CUES: &[&str] = &[
        "large language model",
        "large language models",
        "prompt engineering",
        "chatgpt",
        "gpt-4",
        "gpt-3",
        "llm benchmark",
        "llm evaluation",
        "language model benchmark",
        "instruction tuning",
        "red teaming",
        "refusal behavior",
        "hallucination benchmark",
        "ai-generated",
        "chatbot",
        "problematic paper",
        "tortured phrase",
    ];
    const METHOD_CUES: &[&str] = &[
        "benchmark",
        "evaluating",
        "evaluation",
        "prompt",
        "prompts",
        "refusal",
        "alignment",
        "fine-tuning",
        "jailbreak",
        "prevalence",
        "fingerprint",
        "detection",
        "screener",
        "audit",
    ];

    let mut title_abs_cues: HashSet<usize> = HashSet::new();
    let mut body_cues: HashSet<usize> = HashSet::new();
    let mut saw_method_cue = false;
    let mut scanned_chars = 0usize;

    for blk in blocks {
        let is_header = matches!(blk.block_kind, BLOCK_KIND_TITLE | BLOCK_KIND_ABSTRACT);
        if !is_header && scanned_chars >= 2_500 {
            continue;
        }
        let text = &blk.normalized.normalized;
        if !is_header {
            scanned_chars += text.len();
        }
        for (idx, cue) in STRONG_NLP_CUES.iter().enumerate() {
            if text.contains(cue) {
                if is_header {
                    title_abs_cues.insert(idx);
                } else {
                    body_cues.insert(idx);
                }
            }
        }
        if METHOD_CUES.iter().any(|c| text.contains(c)) {
            saw_method_cue = true;
        }
    }

    (!title_abs_cues.is_empty() && saw_method_cue) || (body_cues.len() >= 2 && saw_method_cue)
}

pub(crate) fn scan_llm_leaks(
    blocks: &[JoinedBlock],
    is_nlp_methodology_paper: bool,
) -> LlmLeakReport {
    let Some(ac) = llm_leak_automaton() else {
        return LlmLeakReport {
            hits: Vec::new(),
            is_nlp_methodology_paper,
        };
    };

    const CHATBOT_UI_CUES: &[&str] = &[
        "chatgpt",
        "openai",
        "copy code",
        "stop generating",
        "free research preview",
        "message chatgpt",
        "send a message",
        "thumbs up",
    ];

    let doc_has_ui_cue = blocks.iter().any(|blk| {
        !blk.is_quoted_example
            && CHATBOT_UI_CUES
                .iter()
                .any(|c| blk.normalized.normalized.contains(c))
    });

    let mut hits: Vec<LlmLeakHit> = Vec::new();
    let mut seen_span_tpl: HashSet<(u32, u16)> = HashSet::new();

    for blk in blocks {
        if blk.is_quoted_example {
            continue;
        }
        let norm = &blk.normalized;
        let tokens = tokenize_normalized(&norm.normalized);
        if tokens.len() < 2 {
            continue;
        }
        let (stream, stream_starts) = build_token_stream(&tokens);
        let stream_bytes = stream.as_bytes();

        for m in ac.find_overlapping_iter(&stream) {
            let ms = m.start();
            let me = m.end();
            if ms > 0 && stream_bytes[ms - 1] != b' ' {
                continue;
            }
            if me < stream_bytes.len() && stream_bytes[me] != b' ' {
                continue;
            }
            let Ok(first_tok) = stream_starts.binary_search(&ms) else {
                continue;
            };
            let tpl_id = m.value();
            let tpl_words = LLM_LEAK_TEMPLATES[tpl_id as usize].split(' ').count();
            if first_tok + tpl_words > tokens.len() {
                continue;
            }
            let last_tok = first_tok + tpl_words - 1;

            // Sentence & paragraph boundary guard: never bridge across '.', '!', '?', ';', ':' or '\n\n'.
            let mut crosses_sentence = false;
            for j in 1..tpl_words {
                let prev = &tokens[first_tok + j - 1];
                let curr = &tokens[first_tok + j];
                let norm_between = &norm.normalized[prev.norm_end..curr.norm_start];
                if norm_between.contains(['.', '!', '?', ';', ':']) {
                    crosses_sentence = true;
                    break;
                }
                let (_, prev_raw_end) =
                    norm.map_norm_range_to_orig(&blk.raw_text, prev.norm_start, prev.norm_end);
                let (curr_raw_start, _) =
                    norm.map_norm_range_to_orig(&blk.raw_text, curr.norm_start, curr.norm_end);
                if prev_raw_end <= curr_raw_start
                    && has_paragraph_break(&blk.raw_text[prev_raw_end..curr_raw_start])
                {
                    crosses_sentence = true;
                    break;
                }
            }
            if crosses_sentence {
                continue;
            }

            let norm_start = tokens[first_tok].norm_start;
            let norm_end = tokens[last_tok].norm_end;

            // Special precision guard for 2-word "regenerate response":
            // Require chatbot UI cue OR isolated sentence/trailing UI artifact so ordinary
            // biology prose ("nerves regenerate response amplitude") produces zero FPs.
            if tpl_id == REGENERATE_RESPONSE_TPL_ID {
                let starts_clause = first_tok == 0
                    || norm.normalized[..norm_start]
                        .trim_end()
                        .ends_with(['.', '!', '?', ':', '\n']);
                let ends_clause = last_tok + 1 == tokens.len()
                    || norm.normalized[norm_end..]
                        .trim_start()
                        .starts_with(['.', '!', '?']);
                if !doc_has_ui_cue && !(starts_clause && ends_clause) {
                    continue;
                }
            }

            let (joined_s, joined_e) =
                norm.map_norm_range_to_orig(&blk.raw_text, norm_start, norm_end);
            if is_match_inside_inline_quotes(&blk.raw_text, joined_s, joined_e) {
                continue;
            }
            let (span_id, page_idx, bbox, byte_start, byte_end) =
                blk.map_joined_range_to_span(joined_s, joined_e);
            let tpl_u16 = tpl_id as u16;
            if !seen_span_tpl.insert((span_id, tpl_u16)) {
                continue;
            }

            hits.push(LlmLeakHit {
                template_id: tpl_u16,
                span_id,
                page_idx,
                bbox,
                byte_start,
                byte_end,
            });
        }
    }

    LlmLeakReport {
        hits,
        is_nlp_methodology_paper,
    }
}

// ============================================================================
// Context-Gated ICLAC / Cellosaurus Misidentified Cell Lines
// ============================================================================

/// Input row used to compile an `IclacRegistry` (in-memory tests or Wave 3 `sync.rs`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IclacEntryInput {
    pub cvcl_id: u32,
    pub name: String,
    pub is_hela_contaminated: bool,
}

#[derive(Clone, Debug)]
struct IclacEntry {
    cvcl_id: u32,
    exact_name: String,
    word_count: u16,
    flags: u32,
}

const ICLAC_FLAG_AMBIGUOUS_SHORT: u32 = 1 << 0;
const ICLAC_FLAG_HELA_CONTAMINATED: u32 = 1 << 1;

/// Compiled `daachorse` ICLAC / Cellosaurus misidentified cell-line registry.
pub struct IclacRegistry {
    ac: Option<DoubleArrayAhoCorasick<u32>>,
    entries: Vec<IclacEntry>,
}

impl fmt::Debug for IclacRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IclacRegistry")
            .field("has_ac", &self.ac.is_some())
            .field("entry_count", &self.entries.len())
            .finish()
    }
}

/// A verified context-gated misidentified cell-line hit.
#[derive(Clone, Debug, PartialEq)]
pub struct IclacHit {
    pub cvcl_id: u32,
    pub is_hela_contaminated: bool,
    pub span_id: u32,
    pub page_idx: u32,
    pub bbox: [f32; 4],
    pub byte_start: u32,
    pub byte_end: u32,
}

/// Summary report of context-gated ICLAC scanning.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct IclacReport {
    pub hits: Vec<IclacHit>,
}

impl IclacRegistry {
    /// Compiles an `IclacRegistry` from typed `IclacEntryInput` rows.
    pub fn from_entries(inputs: &[IclacEntryInput]) -> Result<Self, LexiconError> {
        let mut dedup: BTreeMap<String, IclacEntry> = BTreeMap::new();

        for inp in inputs {
            let trimmed = inp.name.trim();
            if trimmed.is_empty() {
                continue;
            }
            let canon_name = canonicalize_unicode_hyphens(trimmed);
            let toks = tokenize_cell_name(&canon_name);
            if toks.is_empty() {
                continue;
            }
            let lc_key = toks
                .iter()
                .map(|t| t.to_ascii_lowercase())
                .collect::<Vec<_>>()
                .join(" ");
            let wc = u16::try_from(toks.len())
                .map_err(|_| LexiconError::PayloadOverflow("cell line name too long"))?;
            let mut flags = 0u32;
            if is_ambiguous_cell_name(&canon_name) {
                flags |= ICLAC_FLAG_AMBIGUOUS_SHORT;
            }
            if inp.is_hela_contaminated {
                flags |= ICLAC_FLAG_HELA_CONTAMINATED;
            }
            dedup.entry(lc_key).or_insert(IclacEntry {
                cvcl_id: inp.cvcl_id,
                exact_name: canon_name,
                word_count: wc,
                flags,
            });
        }

        let mut entries = Vec::with_capacity(dedup.len());
        let mut patvals = Vec::with_capacity(dedup.len());
        for (pat, entry) in dedup {
            let idx = u32::try_from(entries.len())
                .map_err(|_| LexiconError::PayloadOverflow("too many ICLAC entries"))?;
            entries.push(entry);
            patvals.push((pat, idx));
        }

        let ac = if patvals.is_empty() {
            None
        } else {
            let built = DoubleArrayAhoCorasickBuilder::new()
                .match_kind(MatchKind::Standard)
                .build_with_values(patvals)
                .map_err(|e| LexiconError::AutomatonBuild(e.to_string()))?;
            Some(built)
        };

        Ok(Self { ac, entries })
    }

    /// Serializes this ICLAC registry into a checked pure binary payload.
    pub fn to_payload(&self) -> Result<Vec<u8>, LexiconError> {
        let ac_bytes = self
            .ac
            .as_ref()
            .map_or_else(Vec::new, DoubleArrayAhoCorasick::serialize);
        let entry_cnt = u32::try_from(self.entries.len())
            .map_err(|_| LexiconError::PayloadOverflow("ICLAC entry count > u32"))?;
        let ac_len = u32::try_from(ac_bytes.len())
            .map_err(|_| LexiconError::PayloadOverflow("ICLAC daachorse len > u32"))?;

        let mut out = Vec::with_capacity(32 + ac_bytes.len() + self.entries.len() * 24);
        out.extend_from_slice(&ICLAC_PAYLOAD_MAGIC);
        out.extend_from_slice(&PAYLOAD_FORMAT_VERSION.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&entry_cnt.to_le_bytes());
        out.extend_from_slice(&ac_len.to_le_bytes());
        for e in &self.entries {
            let nb = e.exact_name.as_bytes();
            let nlen = u16::try_from(nb.len())
                .map_err(|_| LexiconError::PayloadOverflow("ICLAC exact_name len > u16"))?;
            out.extend_from_slice(&e.cvcl_id.to_le_bytes());
            out.extend_from_slice(&e.flags.to_le_bytes());
            out.extend_from_slice(&e.word_count.to_le_bytes());
            out.extend_from_slice(&nlen.to_le_bytes());
            out.extend_from_slice(nb);
        }
        out.extend_from_slice(&ac_bytes);
        Ok(out)
    }

    /// Safely deserializes an `IclacRegistry` from a binary payload, enforcing
    /// `MatchKind::Standard` and rejecting trailing unparsed bytes.
    pub fn from_payload(bytes: &[u8]) -> Result<Self, LexiconError> {
        let mut cur = ByteCursor::new(bytes);
        let magic = cur.read_bytes(4)?;
        if magic != ICLAC_PAYLOAD_MAGIC {
            return Err(LexiconError::InvalidPayload("bad ICLAC magic"));
        }
        let ver = cur.read_u16()?;
        if ver != PAYLOAD_FORMAT_VERSION {
            return Err(LexiconError::InvalidPayload("unsupported ICLAC version"));
        }
        let _reserved = cur.read_u16()?;
        let entry_cnt = cur.read_u32()? as usize;
        let ac_len = cur.read_u32()? as usize;

        let mut entries = Vec::with_capacity(entry_cnt.min(16_384));
        for _ in 0..entry_cnt {
            let cvcl_id = cur.read_u32()?;
            let flags = cur.read_u32()?;
            let word_count = cur.read_u16()?;
            let nlen = cur.read_u16()? as usize;
            let nbytes = cur.read_bytes(nlen)?;
            let exact_name = core::str::from_utf8(nbytes)
                .map_err(|_| LexiconError::InvalidPayload("invalid UTF-8 in ICLAC name"))?
                .to_owned();
            entries.push(IclacEntry {
                cvcl_id,
                exact_name,
                word_count,
                flags,
            });
        }

        let ac_bytes = cur.read_bytes(ac_len)?;
        if cur.pos != bytes.len() {
            return Err(LexiconError::InvalidPayload("trailing bytes after ICLAC payload"));
        }

        let ac = if ac_len == 0 {
            None
        } else {
            let (deser, rest) = DoubleArrayAhoCorasick::<u32>::deserialize(ac_bytes)
                .map_err(|e| LexiconError::AutomatonDeserialize(e.to_string()))?;
            if !rest.is_empty() {
                return Err(LexiconError::InvalidPayload("trailing bytes inside ICLAC daachorse stream"));
            }
            if deser.match_kind() != MatchKind::Standard {
                return Err(LexiconError::InvalidPayload(
                    "ICLAC automaton must use MatchKind::Standard",
                ));
            }
            Some(deser)
        };

        Ok(Self { ac, entries })
    }

    /// Writes `iclac_cellosaurus.bin` atomically via `ns_core::registry::write_registry_file`.
    pub fn write_registry(&self, path: &Path, source_blake3: [u8; 32]) -> Result<(), LexiconError> {
        let payload = self.to_payload()?;
        write_registry_file(
            path,
            RegistryKind::IclacCellosaurus,
            u32::from(PAYLOAD_FORMAT_VERSION),
            self.entries.len() as u64,
            source_blake3,
            &payload,
        )?;
        Ok(())
    }

    /// Opens and verifies `iclac_cellosaurus.bin` via `ns_core::registry::MappedRegistry`.
    pub fn open_registry(path: &Path) -> Result<Self, LexiconError> {
        let mapped = MappedRegistry::open(path, RegistryKind::IclacCellosaurus)?;
        Self::from_payload(mapped.payload())
    }

    pub(crate) fn scan_blocks(
        &self,
        blocks: &[JoinedBlock],
        context_window_tokens: usize,
    ) -> IclacReport {
        let Some(ac) = self.ac.as_ref() else {
            return IclacReport::default();
        };

        let mut hits: Vec<IclacHit> = Vec::new();
        let mut seen_cvcl: HashSet<u32> = HashSet::new();

        for blk in blocks {
            if blk.is_quoted_example {
                continue;
            }
            let raw_toks = tokenize_raw_case_preserving(&blk.raw_text);
            if raw_toks.is_empty() {
                continue;
            }
            let mut lc_stream = String::with_capacity(blk.raw_text.len());
            let mut stream_starts = Vec::with_capacity(raw_toks.len());
            for (idx, t) in raw_toks.iter().enumerate() {
                if idx > 0 {
                    lc_stream.push(' ');
                }
                stream_starts.push(lc_stream.len());
                lc_stream.push_str(&t.lc);
            }
            let sb = lc_stream.as_bytes();

            for m in ac.find_overlapping_iter(&lc_stream) {
                let ms = m.start();
                let me = m.end();
                if ms > 0 && sb[ms - 1] != b' ' {
                    continue;
                }
                if me < sb.len() && sb[me] != b' ' {
                    continue;
                }
                let Ok(first_tok) = stream_starts.binary_search(&ms) else {
                    continue;
                };
                let Some(entry) = self.entries.get(m.value() as usize) else {
                    continue;
                };
                let wc = usize::from(entry.word_count);
                if wc == 0 || first_tok + wc > raw_toks.len() {
                    continue;
                }
                let last_tok = first_tok + wc - 1;
                let is_single_plain_alpha_non_allcaps = wc == 1
                    && entry.exact_name.bytes().all(|b| b.is_ascii_alphabetic())
                    && entry.exact_name.bytes().any(|b| b.is_ascii_lowercase());
                let is_pure_digits = !entry.exact_name.is_empty()
                    && entry.exact_name.bytes().all(|b| b.is_ascii_digit());
                let is_short_two_char = wc == 1 && entry.exact_name.len() <= 2;
                let is_ambiguous = (entry.flags & ICLAC_FLAG_AMBIGUOUS_SHORT) != 0
                    || is_single_plain_alpha_non_allcaps
                    || is_pure_digits;

                let win_start = first_tok.saturating_sub(context_window_tokens);
                let win_end = (last_tok + 1 + context_window_tokens).min(raw_toks.len());
                let window_slice = &raw_toks[win_start..win_end];

                // Exact-casing, heading/ALL-CAPS, and data-size guards for short/ambiguous names.
                if is_ambiguous {
                    if matches!(blk.block_kind, BLOCK_KIND_HEADING | BLOCK_KIND_TITLE)
                        || is_mostly_all_caps(window_slice)
                    {
                        continue;
                    }
                    let matched_canon = raw_toks[first_tok..=last_tok]
                        .iter()
                        .map(|t| t.raw_canon.as_str())
                        .collect::<Vec<_>>()
                        .join(" ");
                    if matched_canon != entry.exact_name {
                        continue;
                    }
                    if entry.exact_name == "KB"
                        && looks_like_data_size(&raw_toks, first_tok, last_tok)
                    {
                        continue;
                    }
                }
                if entry.exact_name == "HEK"
                    && looks_like_hek293_context(&raw_toks, first_tok, last_tok, window_slice)
                {
                    continue;
                }
                if is_single_plain_alpha_non_allcaps
                    && (looks_like_author_citation_or_reagent(&raw_toks, first_tok, last_tok)
                        || !has_adjacent_cell_anchor(&raw_toks, first_tok, last_tok, 3))
                {
                    continue;
                }
                if (is_pure_digits || is_short_two_char)
                    && !has_adjacent_cell_anchor(&raw_toks, first_tok, last_tok, 2)
                {
                    continue;
                }
                if looks_like_gas_or_chemical_symbol(
                    &blk.raw_text,
                    &entry.exact_name,
                    raw_toks[first_tok].start,
                    raw_toks[last_tok].end,
                ) {
                    continue;
                }

                // Tight token-window cell-culture context gating
                let has_context = if is_ambiguous {
                    has_strong_cell_culture_context(window_slice)
                } else {
                    has_strong_cell_culture_context(window_slice)
                        || has_general_cell_bio_context(window_slice)
                };
                if !has_context {
                    continue;
                }

                if is_match_inside_inline_quotes(
                    &blk.raw_text,
                    raw_toks[first_tok].start,
                    raw_toks[last_tok].end,
                ) {
                    continue;
                }
                if !seen_cvcl.insert(entry.cvcl_id) {
                    continue;
                }
                let (span_id, page_idx, bbox, byte_start, byte_end) = blk
                    .map_joined_range_to_span(raw_toks[first_tok].start, raw_toks[last_tok].end);
                hits.push(IclacHit {
                    cvcl_id: entry.cvcl_id,
                    is_hela_contaminated: (entry.flags & ICLAC_FLAG_HELA_CONTAMINATED) != 0,
                    span_id,
                    page_idx,
                    bbox,
                    byte_start,
                    byte_end,
                });
            }
        }

        IclacReport { hits }
    }
}

/// Checks whether an exact match range `[match_start, match_end)` inside `raw_text` is directly
/// enclosed within balanced inline quotation marks (`"..."`, `“...”`, `‘...’`, `'...'`, `«...»`)
/// on the same paragraph (bounded to 240 bytes on either side so unclosed quotes never swallow prose).
fn is_match_inside_inline_quotes(raw_text: &str, match_start: usize, match_end: usize) -> bool {
    if match_start > match_end
        || match_end > raw_text.len()
        || !raw_text.is_char_boundary(match_start)
        || !raw_text.is_char_boundary(match_end)
    {
        return false;
    }
    const MAX_HALF_WINDOW: usize = 240;

    let mut left_bound = match_start.saturating_sub(MAX_HALF_WINDOW);
    while left_bound < match_start && !raw_text.is_char_boundary(left_bound) {
        left_bound += 1;
    }
    let mut right_bound = (match_end + MAX_HALF_WINDOW).min(raw_text.len());
    while right_bound > match_end && !raw_text.is_char_boundary(right_bound) {
        right_bound -= 1;
    }

    let before = &raw_text[left_bound..match_start];
    let after = &raw_text[match_end..right_bound];
    // Never cross a paragraph break.
    let before = before.rsplit("\n\n").next().unwrap_or(before);
    let after = after.split("\n\n").next().unwrap_or(after);

    const PAIRS: &[(char, char)] = &[
        ('“', '”'),
        ('‘', '’'),
        ('«', '»'),
        ('"', '"'),
        ('\'', '\''),
    ];

    for &(open_q, close_q) in PAIRS {
        if open_q != close_q {
            // Asymmetric curly/guillemet quotes: require an unmatched opener before the match
            // AND a matching closer after the match (before any new opener).
            let mut open_pos = None;
            let mut depth = 0i32;
            for (idx, ch) in before.char_indices() {
                if ch == open_q {
                    depth += 1;
                    open_pos = Some(idx);
                } else if ch == close_q && depth > 0 {
                    depth -= 1;
                }
            }
            if depth > 0 && open_pos.is_some() {
                for ch in after.chars() {
                    if ch == close_q {
                        return true;
                    }
                    if ch == open_q {
                        break;
                    }
                }
            }
        } else {
            // Symmetric ASCII quotes: count non-apostrophe / non-prime quote delimiters before match.
            let before_chars: Vec<char> = before.chars().collect();
            let mut parity = 0usize;
            for (i, &ch) in before_chars.iter().enumerate() {
                if ch != open_q {
                    continue;
                }
                let prev = i.checked_sub(1).and_then(|k| before_chars.get(k)).copied();
                let next = before_chars.get(i + 1).copied();
                if open_q == '\''
                    && prev.is_some_and(char::is_alphanumeric)
                    && next.is_some_and(char::is_alphanumeric)
                {
                    continue;
                }
                parity ^= 1;
            }
            if parity == 1 {
                let after_chars: Vec<char> = after.chars().collect();
                for (i, &ch) in after_chars.iter().enumerate() {
                    if ch != close_q {
                        continue;
                    }
                    let prev = i.checked_sub(1).and_then(|k| after_chars.get(k)).copied();
                    let next = after_chars.get(i + 1).copied();
                    if close_q == '\''
                        && prev.is_some_and(char::is_alphanumeric)
                        && next.is_some_and(char::is_alphanumeric)
                    {
                        continue;
                    }
                    return true;
                }
            }
        }
    }
    false
}

fn is_mostly_all_caps(window: &[RawCaseToken]) -> bool {
    let mut alpha_tokens = 0usize;
    let mut all_caps_tokens = 0usize;
    for t in window {
        let mut has_alpha = false;
        let mut all_upper = true;
        for ch in t.raw_canon.chars() {
            if ch.is_alphabetic() {
                has_alpha = true;
                if !ch.is_uppercase() {
                    all_upper = false;
                    break;
                }
            }
        }
        if has_alpha {
            alpha_tokens += 1;
            if all_upper {
                all_caps_tokens += 1;
            }
        }
    }
    alpha_tokens >= 4 && all_caps_tokens * 4 >= alpha_tokens * 3
}

fn looks_like_gas_or_chemical_symbol(
    raw_text: &str,
    exact_name: &str,
    match_start: usize,
    match_end: usize,
) -> bool {
    if exact_name.len() > 2 || !exact_name.bytes().all(|b| b.is_ascii_alphabetic()) {
        return false;
    }
    if let Some(after) = raw_text.get(match_end..)
        && after
            .trim_start_matches([' ', '\t', '\u{00A0}'])
            .chars()
            .next()
            .is_some_and(|c| {
                c.is_ascii_digit()
                    || matches!(
                        c,
                        '\u{2080}'..='\u{2089}'
                            | '\u{00B2}'
                            | '\u{00B3}'
                            | '\u{00B9}'
                            | '\u{2070}'..='\u{2079}'
                    )
            })
    {
        return true;
    }
    if let Some(before) = raw_text.get(..match_start)
        && before.trim_end_matches([' ', '\t', '\u{00A0}']).ends_with('%')
    {
        return true;
    }
    false
}

fn looks_like_data_size(toks: &[RawCaseToken], first_tok: usize, last_tok: usize) -> bool {
    if first_tok > 0
        && toks[first_tok - 1]
            .lc
            .bytes()
            .all(|b| b.is_ascii_digit() || b == b'.')
    {
        return true;
    }
    if last_tok + 1 < toks.len() {
        let next = toks[last_tok + 1].lc.as_str();
        if matches!(
            next,
            "file"
                | "files"
                | "size"
                | "memory"
                | "ram"
                | "buffer"
                | "cache"
                | "disk"
                | "storage"
                | "download"
        ) {
            return true;
        }
    }
    false
}

fn looks_like_hek293_context(
    toks: &[RawCaseToken],
    _first_tok: usize,
    last_tok: usize,
    window: &[RawCaseToken],
) -> bool {
    if let Some(next) = toks.get(last_tok + 1)
        && next.lc.starts_with("293")
    {
        return true;
    }
    let has_embryonic = window.iter().any(|t| t.lc == "embryonic");
    let has_kidney = window.iter().any(|t| t.lc == "kidney");
    has_embryonic && has_kidney
}

fn looks_like_author_citation_or_reagent(
    toks: &[RawCaseToken],
    _first_tok: usize,
    last_tok: usize,
) -> bool {
    if let Some(next) = toks.get(last_tok + 1) {
        if matches!(next.lc.as_str(), "serum" | "blood" | "radish") {
            return true;
        }
        if next.lc == "et"
            && toks
                .get(last_tok + 2)
                .is_some_and(|t| t.lc == "al")
        {
            return true;
        }
        if next.lc.len() == 4
            && let Ok(yr) = next.lc.parse::<u16>()
            && (1900..=2035).contains(&yr)
        {
            return true;
        }
    }
    false
}

fn has_adjacent_cell_anchor(
    toks: &[RawCaseToken],
    first_tok: usize,
    last_tok: usize,
    radius: usize,
) -> bool {
    let lo = first_tok.saturating_sub(radius);
    let hi = (last_tok + 1 + radius).min(toks.len());
    for (idx, t) in toks.iter().enumerate().take(hi).skip(lo) {
        if idx >= first_tok && idx <= last_tok {
            continue;
        }
        if matches!(t.lc.as_str(), "cell" | "cells" | "cellosaurus" | "cvcl") {
            return true;
        }
    }
    false
}

fn has_strong_cell_culture_context(window: &[RawCaseToken]) -> bool {
    const SINGLE_ANCHORS: &[&str] = &[
        "atcc",
        "dmem",
        "rpmi",
        "rpmi-1640",
        "fbs",
        "cultured",
        "subcultured",
        "passage",
        "passaged",
        "mycoplasma",
        "trypsin",
        "trypsinized",
        "transfected",
        "transfection",
        "cellosaurus",
        "cvcl",
        "monolayer",
        "confluency",
        "confluence",
        "incubator",
    ];
    const PAIR_ANCHORS: &[(&str, &str)] = &[
        ("cell", "line"),
        ("cell", "lines"),
        ("cell", "culture"),
        ("cell", "viability"),
        ("cells", "were"),
        ("str", "profiling"),
        ("fetal", "bovine"),
        ("mtt", "assay"),
        ("western", "blot"),
        ("flow", "cytometry"),
        ("cultured", "in"),
        ("grown", "in"),
        ("maintained", "in"),
    ];

    for t in window {
        if SINGLE_ANCHORS.contains(&t.lc.as_str()) {
            return true;
        }
    }
    for pair in window.windows(2) {
        let a = pair[0].lc.as_str();
        let b = pair[1].lc.as_str();
        if PAIR_ANCHORS.iter().any(|&(pa, pb)| pa == a && pb == b) {
            return true;
        }
    }
    false
}

fn has_general_cell_bio_context(window: &[RawCaseToken]) -> bool {
    const BIO_ANCHORS: &[&str] = &[
        "cell",
        "cells",
        "line",
        "lines",
        "carcinoma",
        "adenocarcinoma",
        "tumor",
        "tumour",
        "xenograft",
        "assay",
        "medium",
        "serum",
    ];
    window.iter().any(|t| BIO_ANCHORS.contains(&t.lc.as_str()))
}

fn is_ambiguous_cell_name(name: &str) -> bool {
    if name.len() <= 4 {
        return true;
    }
    let lc = name.to_ascii_lowercase();
    matches!(
        lc.as_str(),
        "change" | "liver" | "blood" | "brain" | "heart" | "mouse" | "human" | "focus" | "scale"
    )
}

fn canonicalize_unicode_hyphens(s: &str) -> String {
    s.chars()
        .map(|c| {
            if matches!(c, '\u{2010}' | '\u{2011}' | '\u{2013}') {
                '-'
            } else {
                c
            }
        })
        .collect()
}

fn tokenize_cell_name(s: &str) -> Vec<&str> {
    s.split(|c: char| !c.is_ascii_alphanumeric() && c != '-')
        .filter(|t| !t.is_empty())
        .collect()
}

struct RawCaseToken {
    raw_canon: String,
    lc: String,
    start: usize,
    end: usize,
}

const fn is_cell_internal_hyphen(c: char) -> bool {
    matches!(c, '-' | '\u{2010}' | '\u{2011}' | '\u{2013}')
}

fn tokenize_raw_case_preserving(text: &str) -> Vec<RawCaseToken> {
    let mut out = Vec::new();
    let mut i = 0usize;
    let len = text.len();
    while i < len {
        while i < len {
            let Some(ch) = text.get(i..).and_then(|s| s.chars().next()) else {
                break;
            };
            if ch.is_ascii_alphanumeric() {
                break;
            }
            i += ch.len_utf8();
        }
        let start = i;
        while i < len {
            let Some(ch) = text.get(i..).and_then(|s| s.chars().next()) else {
                break;
            };
            let ch_len = ch.len_utf8();
            if ch.is_ascii_alphanumeric()
                || (is_cell_internal_hyphen(ch)
                    && text
                        .get(i + ch_len..)
                        .and_then(|s| s.chars().next())
                        .is_some_and(|n| n.is_ascii_alphanumeric()))
            {
                i += ch_len;
            } else {
                break;
            }
        }
        if start < i {
            let raw_canon = canonicalize_unicode_hyphens(&text[start..i]);
            let lc = raw_canon.to_ascii_lowercase();
            out.push(RawCaseToken {
                raw_canon,
                lc,
                start,
                end: i,
            });
        }
    }
    out
}

// ============================================================================
// Shared UAX #29-Style Tokenization, Boundary & Binary Cursor Helpers
// ============================================================================

struct NormToken {
    word: String,
    norm_start: usize,
    norm_end: usize,
}

fn tokenize_normalized(norm: &str) -> Vec<NormToken> {
    let mut out = Vec::new();
    let mut i = 0usize;
    let len = norm.len();

    while i < len {
        while i < len {
            let Some(ch) = norm.get(i..).and_then(|s| s.chars().next()) else {
                break;
            };
            if ch.is_alphanumeric() {
                break;
            }
            i += ch.len_utf8();
        }
        let start = i;
        while i < len {
            let Some(ch) = norm.get(i..).and_then(|s| s.chars().next()) else {
                break;
            };
            if ch.is_alphanumeric() {
                i += ch.len_utf8();
            } else if ch == '\''
                && norm
                    .get(i + 1..)
                    .and_then(|s| s.chars().next())
                    .is_some_and(char::is_alphanumeric)
            {
                i += 1;
            } else {
                break;
            }
        }
        if start < i {
            out.push(NormToken {
                word: norm[start..i].to_owned(),
                norm_start: start,
                norm_end: i,
            });
        }
    }
    out
}

fn build_token_stream(tokens: &[NormToken]) -> (String, Vec<usize>) {
    let mut stream = String::new();
    let mut starts = Vec::with_capacity(tokens.len());
    for (idx, tok) in tokens.iter().enumerate() {
        if idx > 0 {
            stream.push(' ');
        }
        starts.push(stream.len());
        stream.push_str(&tok.word);
    }
    (stream, starts)
}

/// Extracts non-whitespace, non-hyphen, non-quote punctuation separating consecutive tokens.
fn canonical_separator_signature(between: &str) -> String {
    between
        .chars()
        .filter(|c| !c.is_whitespace() && !matches!(c, '-' | '\'' | '"'))
        .collect()
}

fn has_paragraph_break(raw: &str) -> bool {
    let mut saw_nl = false;
    for ch in raw.chars() {
        if ch == '\n' {
            if saw_nl {
                return true;
            }
            saw_nl = true;
        } else if ch != ' ' && ch != '\t' && ch != '\r' {
            saw_nl = false;
        }
    }
    false
}

/// Returns true when the raw inter-token slice contains a paragraph break, em-dash/bar,
/// or a whitespace-delimited en-dash/figure-dash/minus sign.
fn raw_separator_breaks_phrase(raw: &str) -> bool {
    if has_paragraph_break(raw) || raw.contains(['\u{2014}', '\u{2015}']) {
        return true;
    }
    let chars: Vec<char> = raw.chars().collect();
    for (i, &c) in chars.iter().enumerate() {
        if matches!(c, '\u{2012}' | '\u{2013}' | '\u{2212}') {
            let left_ws = i > 0 && chars[i - 1].is_whitespace();
            let right_ws = i + 1 < chars.len() && chars[i + 1].is_whitespace();
            if left_ws || right_ws {
                return true;
            }
        }
    }
    false
}

/// Returns true when `tok_norm_start` sits immediately after a hyphen joining an alphanumeric
/// prefix into a compound word (preventing partial-compound false matches).
fn is_mid_compound_start(
    normalized: &str,
    orig_map: &[u32],
    raw_text: &str,
    tok_norm_start: usize,
) -> bool {
    if tok_norm_start < 2 {
        return false;
    }
    let bytes = normalized.as_bytes();
    if bytes[tok_norm_start - 1] != b'-' {
        return false;
    }
    let prev_char = normalized[..tok_norm_start - 1].chars().next_back();
    if !prev_char.is_some_and(char::is_alphanumeric) {
        return false;
    }
    let Some(&orig_hyphen_off) = orig_map.get(tok_norm_start - 1) else {
        return false;
    };
    let orig_ch = raw_text
        .get(orig_hyphen_off as usize..)
        .and_then(|s| s.chars().next());
    matches!(orig_ch, Some('-' | '\u{2010}' | '\u{2011}'))
}

fn canonicalize_phrase_pattern(raw: &str) -> Option<(String, u16, Vec<String>)> {
    let norm = normalize_for_matching(raw);
    let toks = tokenize_normalized(&norm.normalized);
    if toks.is_empty() {
        return None;
    }
    let wc = u16::try_from(toks.len()).ok()?;
    let (stream, _) = build_token_stream(&toks);
    let mut separators = Vec::with_capacity(toks.len().saturating_sub(1));
    for k in 1..toks.len() {
        separators.push(canonical_separator_signature(
            &norm.normalized[toks[k - 1].norm_end..toks[k].norm_start],
        ));
    }
    Some((stream, wc, separators))
}

/// Counts alphanumeric word tokens directly from an already-normalized string.
#[must_use]
pub fn count_words_in_normalized(normalized: &str) -> usize {
    tokenize_normalized(normalized).len()
}

/// Counts scannable alphanumeric words in a raw text slice.
#[must_use]
pub fn count_scannable_words(text: &str) -> usize {
    let norm = normalize_for_matching(text);
    count_words_in_normalized(&norm.normalized)
}

struct ByteCursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> ByteCursor<'a> {
    const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn read_bytes(&mut self, n: usize) -> Result<&'a [u8], LexiconError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or(LexiconError::InvalidPayload("cursor overflow"))?;
        let slice = self
            .buf
            .get(self.pos..end)
            .ok_or(LexiconError::InvalidPayload("truncated payload"))?;
        self.pos = end;
        Ok(slice)
    }

    fn read_u16(&mut self) -> Result<u16, LexiconError> {
        let b = self.read_bytes(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn read_u32(&mut self) -> Result<u32, LexiconError> {
        let b = self.read_bytes(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
}

/// Compact first-principles default whitelist of standard technical collocations across
/// computer science, physics, and biomedical domains. Extended domain whitelists are
/// supplied explicitly by the operator/registry via `LexiconAutomaton::from_entries`.
const DEFAULT_TECHNICAL_COLLOCATIONS: &[&str] = &[
    "random forest",
    "neural network",
    "support vector machine",
    "principal component analysis",
    "monte carlo",
    "markov chain",
    "decision tree",
    "gradient descent",
    "deep learning",
    "machine learning",
    "natural language processing",
    "convolutional neural network",
    "magnetic resonance imaging",
    "computed tomography",
    "polymerase chain reaction",
    "western blot",
    "flow cytometry",
    "mass spectrometry",
    "gene expression",
    "clinical trial",
];
