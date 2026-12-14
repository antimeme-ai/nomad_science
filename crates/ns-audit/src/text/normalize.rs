//! Unicode UAX #15 (NFKD) + UTS #39 confusable skeleton normalizer with an exact
//! normalized-byte to original-byte back-map.

use unicode_normalization::UnicodeNormalization;

/// Normalized UTF-8 text paired with an exact byte-offset back-map into the source slice.
///
/// Invariant: `orig_offset_map.len() == normalized.len() + 1`, where for every byte index
/// `i < normalized.len()`, `orig_offset_map[i]` is the starting byte offset in the input
/// slice of the source scalar that emitted `normalized.as_bytes()[i]`, and the trailing
/// sentinel `orig_offset_map[normalized.len()]` equals `input.len()` (clamped to `u32::MAX`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NormalizedText {
    pub normalized: String,
    pub orig_offset_map: Vec<u32>,
    pub bidi_override_count: u32,
    pub bidi_offsets: Vec<u32>,
}

impl NormalizedText {
    /// Maps a byte range `[norm_start, norm_end)` in `self.normalized` back to the exact
    /// UTF-8 byte range `(orig_start, orig_end)` in `input`.
    #[must_use]
    pub fn map_norm_range_to_orig(
        &self,
        input: &str,
        norm_start: usize,
        norm_end: usize,
    ) -> (usize, usize) {
        if self.normalized.is_empty() || norm_start >= self.normalized.len() {
            let end = input.len();
            return (end, end);
        }
        let ns = norm_start.min(self.normalized.len().saturating_sub(1));
        let ne = norm_end.min(self.normalized.len());
        let orig_start = self
            .orig_offset_map
            .get(ns)
            .copied()
            .unwrap_or(0) as usize;
        let orig_start = clamp_char_boundary_floor(input, orig_start);

        if ne <= ns {
            return (orig_start, orig_start);
        }
        let last_norm = ne - 1;
        let last_orig_start = self
            .orig_offset_map
            .get(last_norm)
            .copied()
            .unwrap_or(0) as usize;
        let last_orig_start = clamp_char_boundary_floor(input, last_orig_start);

        let mut orig_end = input
            .get(last_orig_start..)
            .and_then(|s| s.chars().next())
            .map_or(input.len(), |ch| last_orig_start + ch.len_utf8());

        // Include trailing Unicode combining marks attached to the final base character.
        if let Some(tail) = input.get(orig_end..) {
            for ch in tail.chars() {
                if is_combining_mark(ch) {
                    orig_end += ch.len_utf8();
                } else {
                    break;
                }
            }
        }
        let orig_end = orig_end.clamp(orig_start, input.len());
        (orig_start, orig_end)
    }
}

/// Normalizes text for lexical matching: NFKD decomposition, combining-mark stripping,
/// format/zero-width/bidi removal, line-wrap de-hyphenation, punctuation folding,
/// ASCII whitespace collapsing, lowercasing, and UTS #39 confusable skeleton mapping.
#[must_use]
pub fn normalize_for_matching(input: &str) -> NormalizedText {
    normalize_impl(input, true)
}

/// Normalizes text while preserving script identity (skips UTS #39 cross-script folding).
#[must_use]
pub fn normalize_preserving_scripts(input: &str) -> NormalizedText {
    normalize_impl(input, false)
}

/// Returns true if `c` is a Unicode bidirectional override, embedding, or isolate control
/// (`U+202A..=U+202E`, `U+2066..=U+2069`).
#[must_use]
pub const fn is_bidi_override_char(c: char) -> bool {
    matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

/// Returns true if `c` is a Unicode soft hyphen or `Cf` format character removed without
/// introducing a token boundary.
#[must_use]
pub const fn is_invisible_format_char(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{061C}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FEFF}'
    )
}

/// Returns true if `c` falls in the core Unicode combining-diacritic mark blocks.
#[must_use]
pub const fn is_combining_mark(c: char) -> bool {
    matches!(
        c,
        '\u{0300}'..='\u{036F}'
            | '\u{0483}'..='\u{0489}'
            | '\u{1AB0}'..='\u{1AFF}'
            | '\u{1DC0}'..='\u{1DFF}'
            | '\u{20D0}'..='\u{20FF}'
            | '\u{FE20}'..='\u{FE2F}'
    )
}

/// Maps UTS #39 cross-script confusable scalars (Cyrillic, Greek, Armenian, Cherokee,
/// and IPA/dotless Latin lookalikes) to their lowercase ASCII Latin skeleton.
#[must_use]
pub const fn confusable_skeleton(c: char) -> Option<&'static str> {
    match c {
        // Cyrillic lookalikes
        '\u{0410}' | '\u{0430}' => Some("a"),
        '\u{0412}' => Some("b"),
        '\u{0421}' | '\u{0441}' => Some("c"),
        '\u{0500}' | '\u{0501}' => Some("d"),
        '\u{0415}' | '\u{0435}' | '\u{0404}' | '\u{0454}' => Some("e"),
        '\u{041D}' | '\u{04BA}' | '\u{04BB}' => Some("h"),
        '\u{0406}' | '\u{0456}' | '\u{04C0}' | '\u{04CF}' => Some("i"),
        '\u{0408}' | '\u{0458}' => Some("j"),
        '\u{041A}' | '\u{043A}' => Some("k"),
        '\u{041C}' | '\u{043C}' => Some("m"),
        '\u{041E}' | '\u{043E}' => Some("o"),
        '\u{0420}' | '\u{0440}' => Some("p"),
        '\u{0405}' | '\u{0455}' => Some("s"),
        '\u{0422}' => Some("t"),
        '\u{0423}' | '\u{0443}' => Some("y"),
        '\u{0474}' | '\u{0475}' => Some("v"),
        '\u{051C}' | '\u{051D}' => Some("w"),
        '\u{0425}' | '\u{0445}' => Some("x"),
        '\u{0417}' => Some("3"),
        // Greek lookalikes
        '\u{0391}' | '\u{03B1}' => Some("a"),
        '\u{0392}' => Some("b"),
        '\u{0395}' | '\u{03B5}' => Some("e"),
        '\u{0396}' => Some("z"),
        '\u{0397}' => Some("h"),
        '\u{0399}' | '\u{03B9}' => Some("i"),
        '\u{039A}' | '\u{03BA}' => Some("k"),
        '\u{039C}' => Some("m"),
        '\u{039D}' => Some("n"),
        '\u{03BD}' => Some("v"),
        '\u{039F}' | '\u{03BF}' => Some("o"),
        '\u{03A1}' | '\u{03C1}' => Some("p"),
        '\u{03A4}' | '\u{03C4}' => Some("t"),
        '\u{03A5}' => Some("y"),
        '\u{03C5}' => Some("u"),
        '\u{03A7}' | '\u{03C7}' => Some("x"),
        '\u{03F2}' | '\u{03F9}' => Some("c"),
        '\u{03F3}' => Some("j"),
        // Armenian lookalikes
        '\u{0570}' => Some("h"),
        '\u{0578}' => Some("n"),
        '\u{0585}' => Some("o"),
        '\u{057D}' => Some("u"),
        '\u{0581}' => Some("g"),
        // Cherokee lookalikes
        '\u{13AA}' => Some("a"),
        '\u{13F4}' => Some("b"),
        '\u{13DF}' => Some("c"),
        '\u{13A0}' => Some("d"),
        '\u{13AC}' => Some("e"),
        '\u{13B6}' => Some("g"),
        '\u{13BB}' => Some("h"),
        '\u{13A5}' => Some("i"),
        '\u{13AB}' => Some("j"),
        '\u{13E6}' => Some("k"),
        '\u{13B7}' => Some("m"),
        '\u{13BE}' => Some("n"),
        '\u{13EB}' => Some("o"),
        '\u{13E2}' => Some("p"),
        '\u{13A1}' => Some("r"),
        '\u{13D5}' => Some("s"),
        '\u{13A2}' => Some("t"),
        '\u{13D9}' => Some("v"),
        '\u{13B3}' => Some("w"),
        '\u{13A9}' => Some("y"),
        '\u{13C3}' => Some("z"),
        // IPA / dotless Latin lookalikes
        '\u{0131}' => Some("i"),
        '\u{0237}' => Some("j"),
        '\u{0251}' => Some("a"),
        '\u{0261}' => Some("g"),
        _ => None,
    }
}

const fn is_apostrophe_variant(c: char) -> bool {
    matches!(
        c,
        '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}' | '\u{02BC}' | '\u{2032}' | '`' | '\u{00B4}'
    )
}

const fn is_quote_variant(c: char) -> bool {
    matches!(c, '\u{201C}' | '\u{201D}' | '\u{201E}' | '\u{201F}')
}

const fn is_dash_variant(c: char) -> bool {
    matches!(
        c,
        '\u{2010}' | '\u{2011}' | '\u{2012}' | '\u{2013}' | '\u{2014}' | '\u{2015}' | '\u{2212}'
    )
}

const fn is_linewrap_hyphen(c: char) -> bool {
    matches!(c, '-' | '\u{2010}' | '\u{2011}' | '\u{00AD}')
}

fn clamp_char_boundary_floor(s: &str, mut idx: usize) -> usize {
    if idx >= s.len() {
        return s.len();
    }
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

/// Detects a wrapped-line word break (`[hyphen]\r?\n[ \t]*[letter]`) without crossing
/// blank-line paragraph breaks, returning the byte index where the word resumes.
fn detect_linewrap_dehyphenation(input: &str, hyphen_byte_idx: usize, ch: char) -> Option<usize> {
    if !is_linewrap_hyphen(ch) {
        return None;
    }
    let after_hyphen = hyphen_byte_idx + ch.len_utf8();
    let rest = input.get(after_hyphen..)?;
    let mut iter = rest.char_indices().peekable();
    let mut saw_newline = false;

    while let Some(&(_, c)) = iter.peek() {
        if c == '\r' || c == '\n' {
            saw_newline = true;
            iter.next();
            if c == '\n' {
                while let Some(&(_, ws)) = iter.peek() {
                    if ws == ' ' || ws == '\t' {
                        iter.next();
                    } else {
                        break;
                    }
                }
                break;
            }
        } else if !saw_newline {
            return None;
        } else {
            break;
        }
    }

    if !saw_newline {
        return None;
    }
    let &(next_rel, next_ch) = iter.peek()?;
    next_ch.is_alphabetic().then_some(after_hyphen + next_rel)
}

fn normalize_impl(input: &str, fold_confusables: bool) -> NormalizedText {
    let mut out = String::with_capacity(input.len());
    let mut map: Vec<u32> = Vec::with_capacity(input.len() + 1);
    let mut bidi_override_count: u32 = 0;
    let mut bidi_offsets: Vec<u32> = Vec::new();

    let mut pending_space: Option<u32> = None;
    let mut prev_was_alpha = false;
    let mut byte_idx = 0usize;

    while byte_idx < input.len() {
        let Some(ch) = input.get(byte_idx..).and_then(|s| s.chars().next()) else {
            break;
        };
        let at_u32 = u32::try_from(byte_idx).unwrap_or(u32::MAX);
        let next_idx = byte_idx + ch.len_utf8();

        if is_bidi_override_char(ch) {
            bidi_override_count = bidi_override_count.saturating_add(1);
            bidi_offsets.push(at_u32);
            byte_idx = next_idx;
            continue;
        }

        if prev_was_alpha
            && pending_space.is_none()
            && let Some(resume_idx) = detect_linewrap_dehyphenation(input, byte_idx, ch)
        {
            byte_idx = resume_idx;
            continue;
        }

        if is_invisible_format_char(ch) {
            byte_idx = next_idx;
            continue;
        }

        if ch.is_whitespace() {
            if !out.is_empty() && pending_space.is_none() {
                pending_space = Some(at_u32);
            }
            prev_was_alpha = false;
            byte_idx = next_idx;
            continue;
        }

        // Map apostrophe, quotation, and dash scalars prior to UAX #15 NFKD decomposition so
        // spacing diacritics like U+00B4 fold to '\'' rather than space + combining mark.
        let mut piece = String::new();
        if is_apostrophe_variant(ch) {
            piece.push('\'');
        } else if is_quote_variant(ch) {
            piece.push('"');
        } else if is_dash_variant(ch) {
            piece.push('-');
        } else if fold_confusables && let Some(skel) = confusable_skeleton(ch) {
            piece.push_str(skel);
        } else {
            for d in ch.nfkd() {
                if is_combining_mark(d) || is_invisible_format_char(d) {
                    continue;
                }
                if is_apostrophe_variant(d) {
                    piece.push('\'');
                } else if is_quote_variant(d) {
                    piece.push('"');
                } else if is_dash_variant(d) {
                    piece.push('-');
                } else if fold_confusables && let Some(skel) = confusable_skeleton(d) {
                    piece.push_str(skel);
                } else {
                    for lc in d.to_lowercase() {
                        if fold_confusables && let Some(skel) = confusable_skeleton(lc) {
                            piece.push_str(skel);
                        } else {
                            piece.push(lc);
                        }
                    }
                }
            }
            // Discard isolated spacing modifier marks that decompose purely to whitespace.
            if piece.chars().all(char::is_whitespace) {
                piece.clear();
            }
        }

        if piece.is_empty() {
            byte_idx = next_idx;
            continue;
        }

        if let Some(sp_off) = pending_space.take() {
            out.push(' ');
            map.push(sp_off);
        }

        for _ in 0..piece.len() {
            map.push(at_u32);
        }
        prev_was_alpha = piece.chars().last().is_some_and(char::is_alphabetic);
        out.push_str(&piece);
        byte_idx = next_idx;
    }

    map.push(u32::try_from(input.len()).unwrap_or(u32::MAX));
    NormalizedText {
        normalized: out,
        orig_offset_map: map,
        bidi_override_count,
        bidi_offsets,
    }
}
