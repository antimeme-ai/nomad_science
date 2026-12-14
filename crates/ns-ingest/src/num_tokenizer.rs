//! Deterministic exact `ReportedNumber` tokenizer preserving trailing zeros, signed
//! precision exponents, scientific notation, inequality comparators, and overflow flags.

use ns_core::number::{
    Comparator, NUM_FLAG_HAS_LEADING_ZERO, NUM_FLAG_IS_PERCENT, NUM_FLAG_PRECISION_OVERFLOW,
    NUM_FLAG_SCI_NOTATION, PROSE_CELL_ID, ReportedNumber, UNKNOWN_PRECISION_EXP,
};
use ns_core::slab::SpanRec;

const MIN_VALID_SCALE: i64 = (i16::MIN as i64) + 1;
const MAX_VALID_SCALE: i64 = i16::MAX as i64;

/// Sentinel `span_id` used when no enclosing or following `SpanRec` exists.
pub const ABSENT_SPAN_ID: u32 = u32::MAX;

/// Parses a single numeric literal (with optional leading comparator, sign, thousands
/// separators, scientific notation, and trailing `%`) into an exact `ReportedNumber`.
#[must_use]
pub fn parse_reported_number(
    raw: &str,
    raw_byte_start: u32,
    source_channel: u8,
) -> Option<ReportedNumber> {
    let lead_ws = raw.len() - raw.trim_start().len();
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let start_byte = raw_byte_start.checked_add(u32::try_from(lead_ws).ok()?)?;
    let end_byte = start_byte.checked_add(u32::try_from(trimmed.len()).ok()?)?;

    let mut rest = trimmed;
    let mut comparator = Comparator::Exact;
    let mut has_comparator = false;

    if let Some((comp, after)) = strip_comparator(rest) {
        comparator = comp;
        has_comparator = true;
        rest = after.trim_start();
    }

    let (parsed, consumed) = parse_core_number(rest, has_comparator)?;
    if consumed != rest.len() {
        return None;
    }

    Some(build_reported_number(
        0,
        ABSENT_SPAN_ID,
        PROSE_CELL_ID,
        start_byte,
        end_byte,
        parsed,
        comparator,
        source_channel,
    ))
}

/// Tokenizes all standalone numeric literals in `text` into dense `ReportedNumber`s.
#[must_use]
pub fn tokenize_numbers(text: &str, source_channel: u8) -> Vec<ReportedNumber> {
    tokenize_numbers_in_spans(text, &[], source_channel)
}

/// Tokenizes all standalone numeric literals in `text`, binding each number's `span_id`
/// to the enclosing/next `SpanRec` (or `ABSENT_SPAN_ID` when no span covers it).
#[must_use]
pub fn tokenize_numbers_in_spans(
    text: &str,
    spans: &[SpanRec],
    source_channel: u8,
) -> Vec<ReportedNumber> {
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let len = text.len();
    let mut i = 0usize;

    while i < len {
        let Some(ch) = text[i..].chars().next() else {
            break;
        };

        // Skip URLs, DOIs, and arxiv-prefixed tokens wholesale.
        if let Some(skip_end) = try_skip_non_numeric_token(text, i) {
            i = skip_end;
            continue;
        }

        // Skip alphabetic identifiers with attached digits/versions (e.g. `v1.2.3`, `CO2`, `IL-6`),
        // without swallowing label-value expressions like `mean-1.40`, `z-2.58`, `p.05`, `CI-95`.
        if ch.is_ascii_alphabetic() || ch == '_' {
            i = skip_identifier_run(text, i);
            continue;
        }

        // Check for optional leading comparator (<, <=, >, >=, ≤, ≥, ≈, ~).
        if let Some((comp, comp_len)) = match_standalone_comparator(text, i) {
            let after_comp = i + comp_len;
            let ws_end = skip_spaces_tabs(text, after_comp);
            if ws_end < len
                && !is_date_or_multidot_start(text, ws_end)
                && let Some((parsed, num_len)) = parse_core_number(&text[ws_end..], true)
                && is_valid_token_end(text, ws_end + num_len)
            {
                let end_pos = ws_end + num_len;
                let start_u32 = u32::try_from(i).unwrap_or(u32::MAX);
                let end_u32 = u32::try_from(end_pos).unwrap_or(u32::MAX);
                let span_id = find_span_id(spans, start_u32);
                let num_id = u32::try_from(out.len()).unwrap_or(u32::MAX);
                out.push(build_reported_number(
                    num_id,
                    span_id,
                    PROSE_CELL_ID,
                    start_u32,
                    end_u32,
                    parsed,
                    comp,
                    source_channel,
                ));
                i = end_pos;
                continue;
            }
            i += comp_len;
            continue;
        }

        // Check for standalone signed or unsigned numeric token.
        let can_be_unary_sign = is_unary_sign_char(ch) && is_unary_sign_context(text, i, ch);
        let starts_num = ch.is_ascii_digit()
            || (ch == '.'
                && i + 1 < len
                && bytes[i + 1].is_ascii_digit()
                && !prev_is_digit(text, i))
            || can_be_unary_sign;

        if starts_num {
            if let Some(skip_end) = try_skip_date_or_multidot(text, i) {
                i = skip_end;
                continue;
            }
            let allow_sign_ws = can_be_unary_sign && prev_non_ws_is_operator(text, i);
            if let Some((parsed, num_len)) = parse_core_number(&text[i..], allow_sign_ws)
                && is_valid_token_end(text, i + num_len)
            {
                let end_pos = i + num_len;
                let start_u32 = u32::try_from(i).unwrap_or(u32::MAX);
                let end_u32 = u32::try_from(end_pos).unwrap_or(u32::MAX);
                let span_id = find_span_id(spans, start_u32);
                let num_id = u32::try_from(out.len()).unwrap_or(u32::MAX);
                out.push(build_reported_number(
                    num_id,
                    span_id,
                    PROSE_CELL_ID,
                    start_u32,
                    end_u32,
                    parsed,
                    Comparator::Exact,
                    source_channel,
                ));
                i = end_pos;
                continue;
            }
        }

        i += ch.len_utf8();
    }

    out
}

#[derive(Copy, Clone, Debug)]
struct ParsedCore {
    mantissa: i128,
    scale: i16,
    precision_exp: i16,
    sig_figs: u8,
    num_flags: u32,
}

#[allow(clippy::too_many_arguments)]
fn build_reported_number(
    num_id: u32,
    span_id: u32,
    cell_id: u32,
    raw_byte_start: u32,
    raw_byte_end: u32,
    parsed: ParsedCore,
    comparator: Comparator,
    source_channel: u8,
) -> ReportedNumber {
    let (mantissa_lo, mantissa_hi) = ReportedNumber::split_i128(parsed.mantissa);
    ReportedNumber {
        mantissa_lo,
        mantissa_hi,
        num_id,
        span_id,
        cell_id,
        raw_byte_start,
        raw_byte_end,
        num_flags: parsed.num_flags,
        scale: parsed.scale,
        precision_exp: parsed.precision_exp,
        sig_figs: parsed.sig_figs,
        comparator: comparator as u8,
        source_channel,
        _reserved: 0,
    }
}

fn strip_comparator(s: &str) -> Option<(Comparator, &str)> {
    if let Some(rest) = s.strip_prefix("<=") {
        return Some((Comparator::Le, rest));
    }
    if let Some(rest) = s.strip_prefix(">=") {
        return Some((Comparator::Ge, rest));
    }
    if let Some(rest) = s.strip_prefix('\u{2264}') {
        return Some((Comparator::Le, rest));
    }
    if let Some(rest) = s.strip_prefix('\u{2265}') {
        return Some((Comparator::Ge, rest));
    }
    if let Some(rest) = s.strip_prefix('<') {
        return Some((Comparator::Lt, rest));
    }
    if let Some(rest) = s.strip_prefix('>') {
        return Some((Comparator::Gt, rest));
    }
    if let Some(rest) = s.strip_prefix('\u{2248}') {
        return Some((Comparator::Approx, rest));
    }
    if let Some(rest) = s.strip_prefix('~') {
        return Some((Comparator::Approx, rest));
    }
    if let Some(rest) = s.strip_prefix('=') {
        return Some((Comparator::Exact, rest));
    }
    None
}

fn match_standalone_comparator(text: &str, pos: usize) -> Option<(Comparator, usize)> {
    let slice = &text[pos..];
    let (comp, comp_len) = if slice.starts_with("<=") {
        (Comparator::Le, 2)
    } else if slice.starts_with(">=") {
        (Comparator::Ge, 2)
    } else if slice.starts_with('\u{2264}') {
        (Comparator::Le, '\u{2264}'.len_utf8())
    } else if slice.starts_with('\u{2265}') {
        (Comparator::Ge, '\u{2265}'.len_utf8())
    } else if slice.starts_with('\u{2248}') {
        (Comparator::Approx, '\u{2248}'.len_utf8())
    } else if slice.starts_with('~') {
        (Comparator::Approx, 1)
    } else if let Some(after_lt) = slice.strip_prefix('<') {
        // Avoid XML/HTML tags like `<sup>` or `</p>` or arrows `<-`.
        let next = after_lt.chars().next();
        if matches!(next, Some(c) if c.is_ascii_alphabetic() || c == '/' || c == '!') {
            return None;
        }
        (Comparator::Lt, 1)
    } else if slice.starts_with('>') {
        // Avoid closing XML/HTML tags like `<sup>2</sup>` or arrows `->`.
        if is_xml_close_angle(text, pos) {
            return None;
        }
        (Comparator::Gt, 1)
    } else {
        return None;
    };

    // Must not be part of an arrow `->`.
    if comp == Comparator::Gt && text[..pos].ends_with('-') {
        return None;
    }

    Some((comp, comp_len))
}

fn is_xml_close_angle(text: &str, pos: usize) -> bool {
    let before = &text[..pos];
    for (idx, ch) in before.char_indices().rev() {
        if ch == '<' {
            let inside = &before[idx + 1..];
            if !inside.is_empty()
                && inside
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b':'))
            {
                return true;
            }
            return false;
        }
        if ch.is_whitespace() || matches!(ch, ';' | ',' | ')' | ']') {
            return false;
        }
        if pos - idx > 32 {
            return false;
        }
    }
    false
}

fn is_unary_sign_char(ch: char) -> bool {
    matches!(ch, '+' | '-' | '\u{2212}' | '\u{2013}')
}

fn is_unary_sign_context(text: &str, pos: usize, ch: char) -> bool {
    let after = &text[pos + ch.len_utf8()..];
    let next_ch = after.chars().next();
    let attached_to_digit = matches!(next_ch, Some(c) if c.is_ascii_digit() || c == '.');
    let op_before = prev_non_ws_is_operator(text, pos);

    // En-dash or ASCII hyphen immediately after a digit/letter/closing-paren is a range/hyphen, not unary minus.
    if let Some(prev) = text[..pos].chars().next_back()
        && (prev.is_ascii_alphanumeric() || matches!(prev, ')' | ']' | '%'))
    {
        return false;
    }

    if attached_to_digit {
        return true;
    }
    // Allow space between sign and digit only after an operator (e.g. `= - 1.40` or `= − 1.40`).
    op_before && matches!(after.trim_start().chars().next(), Some(c) if c.is_ascii_digit() || c == '.')
}

fn prev_non_ws_is_operator(text: &str, pos: usize) -> bool {
    let before = text[..pos].trim_end();
    matches!(
        before.chars().next_back(),
        None | Some('=' | '<' | '>' | '\u{2264}' | '\u{2265}' | '\u{2248}' | '~' | '(' | '[' | ',' | ';' | ':' | '\u{00b1}')
    )
}

fn prev_is_digit(text: &str, pos: usize) -> bool {
    matches!(text[..pos].chars().next_back(), Some(c) if c.is_ascii_digit())
}

fn skip_spaces_tabs(text: &str, mut pos: usize) -> usize {
    let bytes = text.as_bytes();
    while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t') {
        pos += 1;
    }
    pos
}

fn starts_with_ascii_ci(s: &str, prefix: &str) -> bool {
    s.as_bytes()
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
}

fn try_skip_non_numeric_token(text: &str, pos: usize) -> Option<usize> {
    let rest = &text[pos..];
    // URLs
    if starts_with_ascii_ci(rest, "https://")
        || starts_with_ascii_ci(rest, "http://")
        || starts_with_ascii_ci(rest, "www.")
    {
        return Some(skip_non_ws(text, pos));
    }
    // DOIs: `doi:...` or `10.NNNN/...`
    if starts_with_ascii_ci(rest, "doi:") {
        return Some(skip_non_ws(text, pos));
    }
    if rest.starts_with("10.") && is_doi_start(rest) {
        return Some(skip_non_ws(text, pos));
    }
    // arXiv prefix
    if starts_with_ascii_ci(rest, "arxiv:") {
        return Some(skip_non_ws(text, pos));
    }
    None
}

fn is_doi_start(s: &str) -> bool {
    let Some(after) = s.strip_prefix("10.") else {
        return false;
    };
    let mut digits = 0usize;
    let bytes = after.as_bytes();
    let mut k = 0usize;
    while k < bytes.len() && (bytes[k].is_ascii_digit() || bytes[k] == b'.') {
        if bytes[k].is_ascii_digit() {
            digits += 1;
        }
        k += 1;
    }
    digits >= 4 && k < bytes.len() && bytes[k] == b'/'
}

fn skip_non_ws(text: &str, mut pos: usize) -> usize {
    while pos < text.len() {
        let Some(ch) = text[pos..].chars().next() else {
            break;
        };
        if ch.is_whitespace() || matches!(ch, ')' | ']' | '}' | '>' | '"') {
            break;
        }
        pos += ch.len_utf8();
    }
    pos
}

/// Skips an alphabetic identifier run (including dotted version strings like `v1.2.3`
/// and uppercase chemical/standard codes like `IL-6`, `UTF-8`, `COVID-19`, `s41586-020-2649-2`),
/// while preserving numeric values in label-value expressions such as `mean-1.40`, `z-2.58`,
/// `p.05`, and `CI-95`.
fn skip_identifier_run(text: &str, start: usize) -> usize {
    let bytes = text.as_bytes();
    let mut pos = start;
    let mut has_digit = false;

    while pos < bytes.len() {
        let b = bytes[pos];
        if b.is_ascii_alphabetic() || b == b'_' {
            pos += 1;
            continue;
        }
        if b.is_ascii_digit() {
            has_digit = true;
            pos += 1;
            continue;
        }

        // Dotted continuation (e.g. `v1.2.3` or `fig.a`):
        // NEVER swallow `.digit` after a pure-letter word (e.g. `p.05`).
        if b == b'.' && pos + 1 < bytes.len() {
            let next = bytes[pos + 1];
            if next.is_ascii_alphabetic() || (has_digit && next.is_ascii_digit()) {
                pos += 1;
                continue;
            }
            break;
        }

        // Hyphenated continuation (e.g. `IL-6`, `UTF-8`, `TNF-alpha`, `s41586-020-2649-2`):
        // NEVER swallow `-1.40` or `-2.58` after prose/stat words like `mean`, `z`, `CI`, `SD`, `SE`.
        if b == b'-' && pos + 1 < bytes.len() {
            let next = bytes[pos + 1];
            if next.is_ascii_alphabetic() || (has_digit && next.is_ascii_digit()) {
                pos += 1;
                continue;
            }
            if next.is_ascii_digit() {
                let prefix = &text[start..pos];
                if is_code_prefix_for_hyphen_int(prefix) && !follows_decimal_number(bytes, pos + 1) {
                    pos += 1;
                    continue;
                }
            }
            break;
        }

        break;
    }
    pos
}

fn is_code_prefix_for_hyphen_int(prefix: &str) -> bool {
    if prefix.is_empty() || prefix.len() > 5 || !prefix.bytes().all(|b| b.is_ascii_uppercase()) {
        return false;
    }
    // Exclude common statistical/clinical label abbreviations so `CI-95`, `SD-1`, `DF-2` keep their numbers.
    !matches!(
        prefix,
        "CI" | "SD" | "SE" | "OR" | "HR" | "RR" | "DF" | "IQ" | "BP" | "BMI" | "IQR" | "SEM"
    )
}

fn follows_decimal_number(bytes: &[u8], start: usize) -> bool {
    let mut k = start;
    while k < bytes.len() && bytes[k].is_ascii_digit() {
        k += 1;
    }
    k + 1 < bytes.len() && bytes[k] == b'.' && bytes[k + 1].is_ascii_digit()
}

fn is_date_or_multidot_start(text: &str, pos: usize) -> bool {
    try_skip_date_or_multidot(text, pos).is_some()
}

fn try_skip_date_or_multidot(text: &str, pos: usize) -> Option<usize> {
    let b = text.as_bytes();
    let rem = &b[pos..];

    // ISO date: YYYY-MM-DD or YYYY/MM/DD
    if rem.len() >= 10
        && rem[0..4].iter().all(u8::is_ascii_digit)
        && (rem[4] == b'-' || rem[4] == b'/')
        && rem[5..7].iter().all(u8::is_ascii_digit)
        && rem[7] == rem[4]
        && rem[8..10].iter().all(u8::is_ascii_digit)
        && (rem.len() == 10 || !rem[10].is_ascii_alphanumeric())
    {
        return Some(pos + 10);
    }

    // Slash/dash date: DD/MM/YYYY or MM/DD/YYYY or MM-DD-YYYY
    if rem.len() >= 10
        && rem[0..2].iter().all(u8::is_ascii_digit)
        && (rem[2] == b'/' || rem[2] == b'-')
        && rem[3..5].iter().all(u8::is_ascii_digit)
        && rem[5] == rem[2]
        && rem[6..10].iter().all(u8::is_ascii_digit)
        && (rem.len() == 10 || !rem[10].is_ascii_alphanumeric())
    {
        return Some(pos + 10);
    }

    // Multi-dot semantic version: `d+.d+.d+`
    if !rem.is_empty() && rem[0].is_ascii_digit() {
        let mut k = 0usize;
        let mut dots = 0usize;
        let mut last_was_dot = false;
        while k < rem.len() {
            if rem[k].is_ascii_digit() {
                last_was_dot = false;
                k += 1;
            } else if rem[k] == b'.'
                && !last_was_dot
                && k + 1 < rem.len()
                && rem[k + 1].is_ascii_digit()
            {
                dots += 1;
                last_was_dot = true;
                k += 1;
            } else {
                break;
            }
        }
        if dots >= 2 {
            return Some(pos + k);
        }
    }

    None
}

fn is_valid_token_end(text: &str, end_pos: usize) -> bool {
    if end_pos >= text.len() {
        return true;
    }
    let Some(next) = text[end_pos..].chars().next() else {
        return true;
    };
    if next == '.'
        && text
            .as_bytes()
            .get(end_pos + 1)
            .is_some_and(u8::is_ascii_digit)
    {
        return false;
    }
    if next.is_ascii_alphabetic() || next == '_' {
        return false;
    }
    true
}

/// Parses a signed/unsigned decimal or scientific literal at the start of `s`,
/// returning `(ParsedCore, bytes_consumed)`.
fn parse_core_number(s: &str, allow_ws_after_sign: bool) -> Option<(ParsedCore, usize)> {
    let mut pos = 0usize;
    let mut negative = false;

    if let Some(first) = s.chars().next() {
        match first {
            '+' => {
                pos += 1;
            }
            '-' | '\u{2212}' | '\u{2013}' => {
                negative = true;
                pos += first.len_utf8();
            }
            _ => {}
        }
    }

    if pos > 0 && allow_ws_after_sign {
        pos = skip_spaces_tabs(s, pos);
    }

    let bytes = s.as_bytes();
    if pos >= bytes.len() {
        return None;
    }

    let mut flags: u32 = 0;
    let mut int_digits: Vec<u8> = Vec::new();
    let mut frac_digits: Vec<u8> = Vec::new();
    let mut has_dot = false;

    if bytes[pos].is_ascii_digit() {
        // Check for valid thousands grouping: 1..=3 digits followed by one or more `,DDD` groups.
        let mut first_group_len = 0usize;
        while pos < bytes.len() && bytes[pos].is_ascii_digit() {
            int_digits.push(bytes[pos] - b'0');
            pos += 1;
            first_group_len += 1;
        }
        if (1..=3).contains(&first_group_len)
            && pos + 3 < bytes.len()
            && bytes[pos] == b','
            && bytes[pos + 1].is_ascii_digit()
            && bytes[pos + 2].is_ascii_digit()
            && bytes[pos + 3].is_ascii_digit()
            && !(pos + 4 < bytes.len() && bytes[pos + 4].is_ascii_digit())
        {
            while pos + 3 < bytes.len()
                && bytes[pos] == b','
                && bytes[pos + 1].is_ascii_digit()
                && bytes[pos + 2].is_ascii_digit()
                && bytes[pos + 3].is_ascii_digit()
                && !(pos + 4 < bytes.len() && bytes[pos + 4].is_ascii_digit())
            {
                int_digits.push(bytes[pos + 1] - b'0');
                int_digits.push(bytes[pos + 2] - b'0');
                int_digits.push(bytes[pos + 3] - b'0');
                pos += 4;
            }
        }
    }

    if pos < bytes.len()
        && bytes[pos] == b'.'
        && pos + 1 < bytes.len()
        && bytes[pos + 1].is_ascii_digit()
    {
        has_dot = true;
        pos += 1;
        while pos < bytes.len() && bytes[pos].is_ascii_digit() {
            frac_digits.push(bytes[pos] - b'0');
            pos += 1;
        }
    }

    if int_digits.is_empty() && frac_digits.is_empty() {
        return None;
    }

    // Leading zero before decimal point (e.g. `0.05`, `0.000`, `+0.250`).
    if has_dot && int_digits.len() == 1 && int_digits[0] == 0 {
        flags |= NUM_FLAG_HAS_LEADING_ZERO;
    }

    // Parse optional scientific notation exponent.
    let mut sci_exp: Option<Result<i64, ()>> = None;
    if let Some((exp_res, new_pos)) = try_parse_sci_exponent(s, pos) {
        flags |= NUM_FLAG_SCI_NOTATION;
        sci_exp = Some(exp_res);
        pos = new_pos;
    }

    // Optional percent suffix.
    if pos < bytes.len() && bytes[pos] == b'%' {
        flags |= NUM_FLAG_IS_PERCENT;
        pos += 1;
    }

    // Compute exact mantissa, scale, precision_exp, sig_figs without panicking or saturating silently.
    let mut overflow = false;
    let mut acc: u128 = 0;
    let mut saw_nonzero = false;
    let mut sig_figs_count: usize = 0;

    for &d in int_digits.iter().chain(frac_digits.iter()) {
        if d != 0 {
            saw_nonzero = true;
        }
        if saw_nonzero {
            sig_figs_count += 1;
        }
        if !overflow {
            match acc.checked_mul(10).and_then(|v| v.checked_add(u128::from(d))) {
                Some(next) => acc = next,
                None => overflow = true,
            }
        }
    }

    if !saw_nonzero {
        sig_figs_count = if has_dot { frac_digits.len().max(1) } else { 1 };
    }

    let mantissa: i128 = if overflow {
        0
    } else if negative {
        if acc == (i128::MAX as u128) + 1 {
            i128::MIN
        } else if let Ok(pos_v) = i128::try_from(acc) {
            -pos_v
        } else {
            overflow = true;
            0
        }
    } else if let Ok(pos_v) = i128::try_from(acc) {
        pos_v
    } else {
        overflow = true;
        0
    };

    let frac_len_i64 = i64::try_from(frac_digits.len()).unwrap_or(i64::MAX);
    let exp_val_i64 = match sci_exp {
        None => 0i64,
        Some(Ok(e)) => e,
        Some(Err(())) => {
            overflow = true;
            0i64
        }
    };

    let scale_i64 = exp_val_i64.checked_sub(frac_len_i64);
    let (final_mantissa, final_scale, final_prec, final_sig) = match scale_i64 {
        Some(sc) if !overflow && (MIN_VALID_SCALE..=MAX_VALID_SCALE).contains(&sc) => {
            let sc16 = sc as i16;
            let sf = u8::try_from(sig_figs_count.min(usize::from(u8::MAX))).unwrap_or(u8::MAX);
            (mantissa, sc16, sc16, sf)
        }
        _ => {
            flags |= NUM_FLAG_PRECISION_OVERFLOW;
            (0i128, 0i16, UNKNOWN_PRECISION_EXP, 0u8)
        }
    };

    Some((
        ParsedCore {
            mantissa: final_mantissa,
            scale: final_scale,
            precision_exp: final_prec,
            sig_figs: final_sig,
            num_flags: flags,
        },
        pos,
    ))
}

fn try_parse_sci_exponent(s: &str, pos: usize) -> Option<(Result<i64, ()>, usize)> {
    let rest = &s[pos..];

    // Form 1: `e[+-−–]?DIGITS` or `E[+-−–]?DIGITS`
    if let Some(after_e) = rest.strip_prefix('e').or_else(|| rest.strip_prefix('E')) {
        let mut p = 0usize;
        let mut neg = false;
        if let Some(c) = after_e.chars().next() {
            match c {
                '+' => p += 1,
                '-' | '\u{2212}' | '\u{2013}' => {
                    neg = true;
                    p += c.len_utf8();
                }
                _ => {}
            }
        }
        let digit_start = p;
        let bytes = after_e.as_bytes();
        while p < bytes.len() && bytes[p].is_ascii_digit() {
            p += 1;
        }
        if p > digit_start {
            let exp_res = parse_signed_i64_digits(&after_e[digit_start..p], neg);
            return Some((exp_res, pos + 1 + p));
        }
    }

    // Form 2: `\s*[×xX*·]\s*10...`
    let after_ws = skip_spaces_tabs(s, pos);
    let mul_slice = &s[after_ws..];
    let mul_char = mul_slice.chars().next()?;
    if !matches!(mul_char, '\u{00d7}' | 'x' | 'X' | '*' | '\u{00b7}') {
        return None;
    }
    let after_mul = skip_spaces_tabs(s, after_ws + mul_char.len_utf8());
    let ten_slice = &s[after_mul..];
    if !ten_slice.starts_with("10") {
        return None;
    }
    let after_10 = after_mul + 2;
    let exp_slice = &s[after_10..];

    // Sub-form 2a: `^` + optional sign + digits (e.g. `10^-5`, `10^−5`, `10^{-5}`)
    if let Some(after_caret) = exp_slice.strip_prefix('^') {
        let mut p = 0usize;
        let braced = after_caret.starts_with('{');
        if braced {
            p += 1;
        }
        let mut neg = false;
        if let Some(c) = after_caret[p..].chars().next() {
            match c {
                '+' => p += 1,
                '-' | '\u{2212}' | '\u{2013}' => {
                    neg = true;
                    p += c.len_utf8();
                }
                _ => {}
            }
        }
        let digit_start = p;
        let bytes = after_caret.as_bytes();
        while p < bytes.len() && bytes[p].is_ascii_digit() {
            p += 1;
        }
        if p > digit_start {
            let exp_res = parse_signed_i64_digits(&after_caret[digit_start..p], neg);
            if braced {
                if after_caret[p..].starts_with('}') {
                    p += 1;
                } else {
                    return None;
                }
            }
            return Some((exp_res, after_10 + 1 + p));
        }
        return None;
    }

    // Sub-form 2b: `<sup>...</sup>`
    if starts_with_ascii_ci(exp_slice, "<sup>") {
        let inner = &exp_slice[5..];
        let mut p = 0usize;
        let mut neg = false;
        if let Some(c) = inner.chars().next() {
            match c {
                '+' => p += 1,
                '-' | '\u{2212}' | '\u{2013}' => {
                    neg = true;
                    p += c.len_utf8();
                }
                _ => {}
            }
        }
        let digit_start = p;
        let bytes = inner.as_bytes();
        while p < bytes.len() && bytes[p].is_ascii_digit() {
            p += 1;
        }
        if p > digit_start && starts_with_ascii_ci(&inner[p..], "</sup>") {
            let exp_res = parse_signed_i64_digits(&inner[digit_start..p], neg);
            return Some((exp_res, after_10 + 5 + p + 6));
        }
        return None;
    }

    // Sub-form 2c: Unicode superscript sign/digits (`⁻⁵`, `⁺³`, `⁴`)
    if let Some((exp_res, sup_bytes)) = parse_unicode_superscript_exp(exp_slice) {
        return Some((exp_res, after_10 + sup_bytes));
    }

    // Sub-form 2d: direct sign + ASCII digits immediately after `10` (e.g. `10−5`, `10-5`, `10+3`).
    // Explicitly reject en-dash U+2013 (`3 × 10–15 cm`) and ASCII `-` followed by dimension units
    // so physical dimension ranges are never misparsed as negative exponents!
    if let Some(c) = exp_slice.chars().next()
        && matches!(c, '+' | '-' | '\u{2212}')
    {
        let neg = c != '+';
        let p0 = c.len_utf8();
        let mut p = p0;
        let bytes = exp_slice.as_bytes();
        while p < bytes.len() && bytes[p].is_ascii_digit() {
            p += 1;
        }
        if p > p0 {
            if c == '-' && follows_physical_dimension_unit(&exp_slice[p..]) {
                return None;
            }
            let exp_res = parse_signed_i64_digits(&exp_slice[p0..p], neg);
            return Some((exp_res, after_10 + p));
        }
    }

    None
}

pub(crate) fn follows_physical_dimension_unit(after: &str) -> bool {
    let trimmed = after.trim_start();
    let unit: String = trimmed
        .chars()
        .take_while(|c| c.is_alphabetic() || *c == '\u{00b5}' || *c == '\u{03bc}')
        .collect();
    if unit.is_empty() {
        return false;
    }
    let lc = unit.to_lowercase();
    matches!(
        lc.as_str(),
        "cm" | "mm"
            | "m"
            | "km"
            | "um"
            | "\u{00b5}m"
            | "\u{03bc}m"
            | "nm"
            | "in"
            | "ft"
            | "px"
            | "pt"
            | "ml"
            | "ul"
            | "mg"
            | "kg"
    )
}

fn parse_unicode_superscript_exp(s: &str) -> Option<(Result<i64, ()>, usize)> {
    let mut pos = 0usize;
    let mut neg = false;
    if let Some(c) = s.chars().next() {
        match c {
            '\u{207b}' => {
                neg = true;
                pos += c.len_utf8();
            }
            '\u{207a}' => {
                pos += c.len_utf8();
            }
            _ => {}
        }
    }
    let mut digits = String::new();
    for ch in s[pos..].chars() {
        let Some(d) = unicode_sup_digit(ch) else {
            break;
        };
        digits.push(d);
        pos += ch.len_utf8();
    }
    if digits.is_empty() {
        return None;
    }
    Some((parse_signed_i64_digits(&digits, neg), pos))
}

fn unicode_sup_digit(ch: char) -> Option<char> {
    match ch {
        '\u{2070}' => Some('0'),
        '\u{00b9}' => Some('1'),
        '\u{00b2}' => Some('2'),
        '\u{00b3}' => Some('3'),
        '\u{2074}' => Some('4'),
        '\u{2075}' => Some('5'),
        '\u{2076}' => Some('6'),
        '\u{2077}' => Some('7'),
        '\u{2078}' => Some('8'),
        '\u{2079}' => Some('9'),
        _ => None,
    }
}

fn parse_signed_i64_digits(digits: &str, neg: bool) -> Result<i64, ()> {
    let mut acc: i64 = 0;
    for b in digits.bytes() {
        let d = i64::from(b - b'0');
        acc = acc.checked_mul(10).and_then(|v| v.checked_add(d)).ok_or(())?;
    }
    if neg {
        acc.checked_neg().ok_or(())
    } else {
        Ok(acc)
    }
}

/// Resolves the owning `span_id` for `byte_offset`: returns the enclosing span, or
/// the next span if `byte_offset` lies in an inter-span gap, or `ABSENT_SPAN_ID` (`u32::MAX`)
/// when `spans` is empty or `byte_offset` lies past all spans.
pub(crate) fn find_span_id(spans: &[SpanRec], byte_offset: u32) -> u32 {
    if spans.is_empty() {
        return ABSENT_SPAN_ID;
    }
    let idx = spans.partition_point(|s| s.byte_end <= byte_offset);
    if let Some(s) = spans.get(idx) {
        return s.span_id;
    }
    ABSENT_SPAN_ID
}
