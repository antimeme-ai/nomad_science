//! Hand-written recursive-descent parser for APA and all 21 Boschen (2024) inline NHST idioms,
//! including multi-line wrapped statements, canonical `ns-core` flags/discriminants,
//! and empirical PMC false-positive context tagging.

pub use ns_core::flags::{
    ABSENT_NUM_ID, NHST_CTX_ALPHA_01, NHST_CTX_CORRUPTED_OP, NHST_CTX_EXACT_OR_PERM,
    NHST_CTX_HAS_EXPR_OR_FRACTION, NHST_CTX_HAS_SAMPLE_N, NHST_CTX_MALFORMED_TOKEN,
    NHST_CTX_MULTILINE_WRAP, NHST_CTX_MULTIPLE_RESULTS, NHST_CTX_MULTIPLICITY_ADJ,
    NHST_CTX_N_INSTEAD_OF_DF, NHST_CTX_ONE_TAILED, NHST_CTX_PATHWAY_ACTIVATION_Z,
    NHST_CTX_POSTHOC_PAIRWISE, NHST_CTX_SPEARMAN_OR_RANK, NHST_CTX_VARIANCE_EQUALITY_F,
    NhstStatKind as StatKind,
};
use ns_core::number::{
    Comparator, NUM_FLAG_IS_PERCENT, NUM_FLAG_PRECISION_OVERFLOW, PROSE_CELL_ID, ReportedNumber,
    SourceChannel, UNKNOWN_PRECISION_EXP,
};
use ns_core::slab::{NhstClaimRec, SpanRec};

use crate::num_tokenizer::{
    ABSENT_SPAN_ID, find_span_id, follows_physical_dimension_unit, parse_reported_number,
};

/// Extracted NHST claims paired with their indexed `ReportedNumber` table.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NhstExtraction {
    pub claims: Vec<NhstClaimRec>,
    pub numbers: Vec<ReportedNumber>,
}

/// Parses all inline NHST claims from UTF-8 `text`.
#[must_use]
pub fn parse_nhst_claims(text: &str, source_channel: u8) -> NhstExtraction {
    parse_nhst_claims_in_spans(text, &[], source_channel)
}

/// Parses all inline NHST claims from UTF-8 `text`, linking `span_id` via `spans`.
#[must_use]
pub fn parse_nhst_claims_in_spans(
    text: &str,
    spans: &[SpanRec],
    source_channel: u8,
) -> NhstExtraction {
    let mut numbers = Vec::new();
    let claims = parse_nhst_claims_into(text, spans, source_channel, &mut numbers);
    NhstExtraction { claims, numbers }
}

/// Appends parsed `ReportedNumber`s into `numbers` and returns dense `NhstClaimRec`s.
#[must_use]
pub fn parse_nhst_claims_into(
    text: &str,
    spans: &[SpanRec],
    source_channel: u8,
    numbers: &mut Vec<ReportedNumber>,
) -> Vec<NhstClaimRec> {
    let mut claims = Vec::new();
    let mut pos = 0usize;
    let len = text.len();

    while pos < len {
        if let Some((claim, next_pos)) =
            try_parse_claim_at(text, pos, spans, source_channel, numbers, claims.len())
        {
            claims.push(claim);
            if next_pos > pos && text.is_char_boundary(next_pos) {
                pos = next_pos;
            } else if let Some(ch) = text[pos..].chars().next() {
                pos += ch.len_utf8();
            } else {
                break;
            }
            continue;
        }
        let Some(ch) = text[pos..].chars().next() else {
            break;
        };
        pos += ch.len_utf8();
    }

    claims
}

#[derive(Copy, Clone, Debug)]
struct Cursor<'a> {
    text: &'a str,
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(text: &'a str, pos: usize) -> Self {
        Self { text, pos }
    }

    fn rest(&self) -> &'a str {
        &self.text[self.pos..]
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.text.len()
    }

    fn skip_ws(&mut self) {
        let mut p = self.pos;
        let mut newlines = 0u8;
        while p < self.text.len() {
            let Some(ch) = self.text[p..].chars().next() else {
                break;
            };
            if ch == '\n' {
                newlines += 1;
                if newlines > 1 {
                    break;
                }
                p += 1;
            } else if ch.is_whitespace() {
                p += ch.len_utf8();
            } else {
                break;
            }
        }
        self.pos = p;
    }

    fn skip_inline_ws(&mut self) {
        while let Some(ch) = self.rest().chars().next() {
            if matches!(ch, ' ' | '\t' | '\u{00a0}' | '\u{2009}' | '\u{202f}') {
                self.pos += ch.len_utf8();
            } else {
                break;
            }
        }
    }

    fn starts_with_ci(&self, pat: &str) -> bool {
        self.rest()
            .as_bytes()
            .get(..pat.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(pat.as_bytes()))
    }

    fn eat_ci(&mut self, pat: &str) -> bool {
        if self.starts_with_ci(pat) {
            self.pos += pat.len();
            true
        } else {
            false
        }
    }

    fn eat_char(&mut self, expected: char) -> bool {
        if self.rest().starts_with(expected) {
            self.pos += expected.len_utf8();
            true
        } else {
            false
        }
    }
}

/// Bounded ASCII case-insensitive byte search (`O(max_scan * needle.len())`, zero allocation).
fn find_ascii_ci_bounded(haystack: &str, needle: &str, max_scan: usize) -> Option<usize> {
    let hb = haystack.as_bytes();
    let nb = needle.as_bytes();
    if nb.is_empty() || hb.len() < nb.len() {
        return None;
    }
    let limit = hb.len().min(max_scan);
    if limit < nb.len() {
        return None;
    }
    let max_start = limit - nb.len();
    for i in 0..=max_start {
        if hb[i..i + nb.len()].eq_ignore_ascii_case(nb) {
            return Some(i);
        }
    }
    None
}

fn prev_is_word_boundary(text: &str, pos: usize) -> bool {
    let Some(prev) = text[..pos].chars().next_back() else {
        return true;
    };
    !prev.is_alphanumeric() && prev != '_'
}

fn next_is_non_alpha(text: &str, pos: usize) -> bool {
    let Some(next) = text[pos..].chars().next() else {
        return true;
    };
    !next.is_alphabetic()
}

fn try_parse_claim_at(
    text: &str,
    start: usize,
    spans: &[SpanRec],
    source_channel: u8,
    numbers: &mut Vec<ReportedNumber>,
    claim_idx: usize,
) -> Option<(NhstClaimRec, usize)> {
    if !prev_is_word_boundary(text, start) {
        return None;
    }

    let mut cur = Cursor::new(text, start);
    let mut ctx_flags: u32 = 0;

    // Optional plural quantifier `all ` before plural stat (`all t's(12) > 1.2, p's > .05`).
    let saved_all = cur.pos;
    let had_all = if cur.eat_ci("all") && cur.rest().starts_with(char::is_whitespace) {
        cur.skip_inline_ws();
        true
    } else {
        cur.pos = saved_all;
        false
    };

    let (stat_kind, sym_flags, glued_df) = match parse_stat_symbol(&mut cur, source_channel) {
        Some(v) => v,
        None => {
            if had_all {
                return None;
            }
            return try_parse_standalone_p(text, start, spans, source_channel, numbers, claim_idx);
        }
    };
    ctx_flags |= sym_flags;
    if had_all && (ctx_flags & NHST_CTX_MULTIPLE_RESULTS) == 0 {
        return None;
    }

    let mut df1_opt: Option<ReportedNumber> = None;
    let mut df2_opt: Option<ReportedNumber> = None;
    let mut p_opt: Option<ReportedNumber> = None;
    let mut had_bracket_df = false;

    if let Some((d1, d2)) = glued_df {
        df1_opt = Some(d1);
        df2_opt = d2;
        had_bracket_df = true;
    } else {
        let before_df = cur.pos;
        cur.skip_ws();
        if matches!(cur.rest().chars().next(), Some('(' | '[')) {
            if let Some((d1, d2, df_flags)) = parse_bracket_df(&mut cur, stat_kind, source_channel) {
                df1_opt = d1;
                df2_opt = d2;
                ctx_flags |= df_flags;
                had_bracket_df = true;
            } else {
                return None;
            }
        } else {
            cur.pos = before_df;
        }
    }

    cur.skip_ws();
    let stat_comp = match parse_operator(&mut cur, had_bracket_df) {
        Some((comp, corrupted)) => {
            if corrupted {
                ctx_flags |= NHST_CTX_CORRUPTED_OP;
            }
            comp
        }
        None => return None,
    };

    cur.skip_ws();
    let (stat_num, val_flags) = parse_nhst_value(&mut cur, stat_comp, source_channel, false)?;
    ctx_flags |= val_flags;
    let stat_opt = Some(stat_num);

    let mut clauses_seen = 0u8;
    while clauses_seen < 6 {
        let loop_start = cur.pos;
        let sep_kind = consume_clause_separator(&mut cur);

        if cur.is_eof() {
            cur.pos = loop_start;
            break;
        }

        if let Some((p_num, p_flags)) =
            try_parse_p_clause(&mut cur, source_channel, sep_kind != SepKind::None)
        {
            ctx_flags |= p_flags;
            p_opt = Some(p_num);
            break;
        }

        if let Some((d1, d2)) = try_parse_df_clause(&mut cur, stat_kind, source_channel) {
            if df1_opt.is_none() {
                df1_opt = Some(d1);
            }
            if df2_opt.is_none() {
                df2_opt = d2;
            }
            clauses_seen += 1;
            continue;
        }

        if let Some(se_num) = try_parse_se_clause(&mut cur, source_channel) {
            if stat_kind == StatKind::BetaSe && df1_opt.is_none() {
                df1_opt = Some(se_num);
            }
            clauses_seen += 1;
            continue;
        }

        if let Some(n_num) = try_parse_n_clause(&mut cur, source_channel) {
            if matches!(stat_kind, StatKind::R | StatKind::SpearmanRho) && df1_opt.is_none() {
                df1_opt = Some(n_num);
                ctx_flags |= NHST_CTX_N_INSTEAD_OF_DF;
            } else {
                ctx_flags |= NHST_CTX_HAS_SAMPLE_N;
            }
            clauses_seen += 1;
            continue;
        }

        if sep_kind != SepKind::None && try_skip_auxiliary_clause(&mut cur) {
            clauses_seen += 1;
            continue;
        }

        cur.pos = loop_start;
        break;
    }

    let p_num = p_opt?;
    if stat_kind == StatKind::BetaSe && df1_opt.is_none() {
        return None;
    }

    let claim_end = cur.pos;
    if text[start..claim_end].contains('\n') {
        ctx_flags |= NHST_CTX_MULTILINE_WRAP;
    }
    ctx_flags |= scan_local_context_flags(text, start, claim_end, stat_kind);
    if stat_kind == StatKind::SpearmanRho {
        ctx_flags |= NHST_CTX_SPEARMAN_OR_RANK;
    }

    let span_id = find_span_id(spans, u32::try_from(start).unwrap_or(u32::MAX));
    let push_num = |numbers: &mut Vec<ReportedNumber>, mut n: ReportedNumber| -> u32 {
        let id = u32::try_from(numbers.len()).unwrap_or(u32::MAX);
        n.num_id = id;
        n.span_id = find_span_id(spans, n.raw_byte_start);
        numbers.push(n);
        id
    };

    let stat_num_id = stat_opt.map_or(ABSENT_NUM_ID, |n| push_num(numbers, n));
    let df1_num_id = df1_opt.map_or(ABSENT_NUM_ID, |n| push_num(numbers, n));
    let df2_num_id = df2_opt.map_or(ABSENT_NUM_ID, |n| push_num(numbers, n));
    let p_num_id = push_num(numbers, p_num);

    let rec = NhstClaimRec {
        claim_id: u32::try_from(claim_idx).unwrap_or(u32::MAX),
        span_id,
        stat_num_id,
        df1_num_id,
        df2_num_id,
        p_num_id,
        context_flags: ctx_flags,
        stat_kind: stat_kind as u8,
        _reserved: [0; 3],
    };
    Some((rec, claim_end))
}

fn try_parse_standalone_p(
    text: &str,
    start: usize,
    spans: &[SpanRec],
    source_channel: u8,
    numbers: &mut Vec<ReportedNumber>,
    claim_idx: usize,
) -> Option<(NhstClaimRec, usize)> {
    let mut cur = Cursor::new(text, start);
    let rest = cur.rest();
    if !(rest.starts_with('p') || rest.starts_with('P')) {
        return None;
    }
    if rest.starts_with("p.") || rest.starts_with("P.") {
        return None;
    }
    cur.pos += 1;
    let after_p = cur.pos;
    if cur.eat_ci("-value") || cur.eat_ci("_adj") || cur.eat_ci("-adj") || cur.eat_ci("_corr") {
        // ok
    } else {
        cur.pos = after_p;
        if !next_is_non_alpha(text, cur.pos) {
            return None;
        }
    }

    cur.skip_inline_ws();
    let (comp, corrupted) = parse_operator(&mut cur, false)?;
    if corrupted {
        return None;
    }
    cur.skip_inline_ws();

    let (p_num, mut ctx_flags) = parse_nhst_value(&mut cur, comp, source_channel, true)?;

    if is_non_pvalue_context(text, start, cur.pos, &p_num) {
        return None;
    }

    ctx_flags |= scan_local_context_flags(text, start, cur.pos, StatKind::POnly);
    let span_id = find_span_id(spans, u32::try_from(start).unwrap_or(u32::MAX));
    let id = u32::try_from(numbers.len()).unwrap_or(u32::MAX);
    let mut num = p_num;
    num.num_id = id;
    num.span_id = find_span_id(spans, num.raw_byte_start);
    numbers.push(num);

    Some((
        NhstClaimRec {
            claim_id: u32::try_from(claim_idx).unwrap_or(u32::MAX),
            span_id,
            stat_num_id: ABSENT_NUM_ID,
            df1_num_id: ABSENT_NUM_ID,
            df2_num_id: ABSENT_NUM_ID,
            p_num_id: id,
            context_flags: ctx_flags,
            stat_kind: StatKind::POnly as u8,
            _reserved: [0; 3],
        },
        cur.pos,
    ))
}

fn is_non_pvalue_context(text: &str, start: usize, end: usize, p_num: &ReportedNumber) -> bool {
    let after_word: String = text[end..]
        .trim_start()
        .chars()
        .take_while(|c| c.is_ascii_alphabetic())
        .collect();
    let after_lc = after_word.to_ascii_lowercase();
    if matches!(
        after_lc.as_str(),
        "page"
            | "pages"
            | "pp"
            | "parameter"
            | "parameters"
            | "variable"
            | "variables"
            | "predictor"
            | "predictors"
            | "dimension"
            | "dimensions"
            | "feature"
            | "features"
            | "item"
            | "items"
            | "observations"
            | "subjects"
            | "participants"
            | "mmhg"
            | "pa"
            | "kpa"
            | "bar"
            | "atm"
    ) {
        return true;
    }

    if p_num.comparator != Comparator::Ns as u8 && (p_num.num_flags & NUM_FLAG_PRECISION_OVERFLOW) == 0 {
        let is_pct = (p_num.num_flags & NUM_FLAG_IS_PERCENT) != 0;
        let m = p_num.mantissa_i128();
        if m < 0 {
            return true;
        }
        if !is_pct {
            if p_num.scale >= 0 && m > 1 {
                return true;
            }
            if p_num.scale < 0 {
                let shift = u32::try_from(-p_num.scale).unwrap_or(0);
                if let Some(pow10) = 10i128.checked_pow(shift)
                    && m > pow10
                {
                    return true;
                }
            }
            if p_num.scale == 0 {
                let mut lb = start.saturating_sub(32);
                while lb < start && !text.is_char_boundary(lb) {
                    lb += 1;
                }
                let before_lc = text[lb..start].to_ascii_lowercase();
                if before_lc.contains("table")
                    || before_lc.contains("fig")
                    || before_lc.contains("parameter")
                    || before_lc.contains("section")
                    || before_lc.contains("page")
                {
                    return true;
                }
            }
        }
    }

    false
}

type GluedDf = (ReportedNumber, Option<ReportedNumber>);

fn parse_stat_symbol(
    cur: &mut Cursor<'_>,
    source_channel: u8,
) -> Option<(StatKind, u32, Option<GluedDf>)> {
    let start = cur.pos;
    let rest = cur.rest();
    let mut flags = 0u32;

    // 1. Chi-square variants
    if let Some(after_chi) = rest
        .strip_prefix('\u{03c7}')
        .or_else(|| rest.strip_prefix('\u{03a7}'))
    {
        cur.pos += rest.len() - after_chi.len();
        if consume_square_marker(cur) {
            return Some((StatKind::Chi2, flags, None));
        }
        cur.pos = start;
    }

    if cur.eat_ci("chi-squared")
        || cur.eat_ci("chi-square")
        || cur.eat_ci("chi2")
        || cur.eat_ci("chi^2")
        || cur.eat_ci("chi\u{00b2}")
    {
        if next_is_non_alpha(cur.text, cur.pos) {
            return Some((StatKind::Chi2, flags, None));
        }
        cur.pos = start;
    }
    if cur.eat_ci("chi") {
        if consume_square_marker(cur) {
            return Some((StatKind::Chi2, flags, None));
        }
        cur.pos = start;
    }
    if rest.starts_with('X') {
        cur.pos += 1;
        if consume_square_marker(cur) && next_is_non_alpha(cur.text, cur.pos) {
            return Some((StatKind::Chi2, flags, None));
        }
        cur.pos = start;
    }

    // 2. Spearman / rank correlation: `r_s`, `r<sub>s</sub>`, `rs`, `ρ`, `rho`
    if rest.starts_with('\u{03c1}') {
        cur.pos += '\u{03c1}'.len_utf8();
        flags |= NHST_CTX_SPEARMAN_OR_RANK;
        return Some((StatKind::SpearmanRho, flags, None));
    }
    if cur.eat_ci("rho") && next_is_non_alpha(cur.text, cur.pos) {
        flags |= NHST_CTX_SPEARMAN_OR_RANK;
        return Some((StatKind::SpearmanRho, flags, None));
    }
    if rest.starts_with("r_s") || rest.starts_with("r<sub>s</sub>") || rest.starts_with("rs") {
        let adv = if rest.starts_with("r<sub>s</sub>") {
            "r<sub>s</sub>".len()
        } else if rest.starts_with("r_s") {
            3
        } else {
            2
        };
        if next_is_non_alpha(cur.text, cur.pos + adv) {
            cur.pos += adv;
            flags |= NHST_CTX_SPEARMAN_OR_RANK;
            return Some((StatKind::SpearmanRho, flags, None));
        }
    }

    // 3. Wald beta + SE (Boschen idiom 13)
    if rest.starts_with('\u{03b2}') {
        cur.pos += '\u{03b2}'.len_utf8();
        return Some((StatKind::BetaSe, flags, None));
    }
    if cur.eat_ci("beta") && next_is_non_alpha(cur.text, cur.pos) {
        return Some((StatKind::BetaSe, flags, None));
    }

    // 4. Single-letter stat families: t, F, r, Z/z, Q, U, H, W, b/B
    let first = rest.chars().next()?;
    let kind = match first {
        't' => StatKind::T,
        'F' => StatKind::F,
        'r' => StatKind::R,
        'Z' | 'z' => StatKind::Z,
        'Q' => StatKind::Q,
        'U' => StatKind::MannWhitneyU,
        'H' => StatKind::KruskalH,
        'W' => StatKind::WilcoxonW,
        'b' | 'B' => StatKind::BetaSe,
        _ => return None,
    };
    cur.pos += 1;

    // Support `z-score` / `z score` / `z_score` for pathway activation / Z tests.
    if kind == StatKind::Z {
        let after_z = cur.pos;
        if (cur.eat_ci("-score") || cur.eat_ci(" score") || cur.eat_ci("_score"))
            && next_is_non_alpha(cur.text, cur.pos)
        {
            return Some((StatKind::Z, flags | NHST_CTX_PATHWAY_ACTIVATION_Z, None));
        }
        cur.pos = after_z;
    }

    // Plural forms: `t's`, `t’s`, `ts` (Boschen idiom 15)
    if cur.rest().starts_with("'s") {
        cur.pos += 2;
        flags |= NHST_CTX_MULTIPLE_RESULTS;
    } else if cur.rest().starts_with("\u{2019}s") {
        cur.pos += "\u{2019}s".len();
        flags |= NHST_CTX_MULTIPLE_RESULTS;
    } else if cur.rest().starts_with('s')
        && matches!(kind, StatKind::T | StatKind::F | StatKind::Z)
        && next_is_non_alpha(cur.text, cur.pos + 1)
    {
        cur.pos += 1;
        flags |= NHST_CTX_MULTIPLE_RESULTS;
    }

    // Glued `F2,45` or `t_24` subscript df
    if kind == StatKind::F
        && let Some((d1, d2)) = try_parse_glued_f_df(cur, source_channel)
    {
        return Some((kind, flags, Some((d1, Some(d2)))));
    }

    if cur.eat_char('_') {
        let sub_start = cur.pos;
        if let Some((n1, n2_opt)) = try_parse_subscript_df(cur, kind, source_channel) {
            return Some((kind, flags, Some((n1, n2_opt))));
        }
        cur.pos = sub_start;
        while let Some(c) = cur.rest().chars().next() {
            if c.is_ascii_alphanumeric() {
                cur.pos += 1;
            } else {
                break;
            }
        }
    } else if cur.starts_with_ci("<sub>") {
        if let Some(close) = find_ascii_ci_bounded(cur.rest(), "</sub>", 32) {
            cur.pos += close + "</sub>".len();
        }
    } else if cur.rest().starts_with(" index") && next_is_non_alpha(cur.text, cur.pos + 6) {
        cur.pos += 6;
    }

    if !next_is_non_alpha(cur.text, cur.pos) {
        cur.pos = start;
        return None;
    }

    Some((kind, flags, None))
}

fn consume_square_marker(cur: &mut Cursor<'_>) -> bool {
    let saved = cur.pos;
    cur.skip_inline_ws();
    if cur.eat_char('\u{00b2}') || cur.eat_ci("^2") || cur.eat_ci("<sup>2</sup>") {
        return true;
    }
    if cur.eat_char('2') && next_is_non_alpha(cur.text, cur.pos) {
        return true;
    }
    cur.pos = saved;
    false
}

fn try_parse_glued_f_df(
    cur: &mut Cursor<'_>,
    source_channel: u8,
) -> Option<(ReportedNumber, ReportedNumber)> {
    let saved = cur.pos;
    let res = (|| {
        let d1_start = cur.pos;
        let d1_len = scan_simple_unsigned_num(cur.rest(), false)?;
        cur.pos += d1_len;
        if !cur.eat_char(',') && !cur.eat_char(';') {
            return None;
        }
        cur.skip_inline_ws();
        let d2_start = cur.pos;
        let d2_len = scan_simple_unsigned_num(cur.rest(), false)?;
        cur.pos += d2_len;
        let d1 = parse_reported_number(
            &cur.text[d1_start..d1_start + d1_len],
            u32::try_from(d1_start).ok()?,
            source_channel,
        )?;
        let d2 = parse_reported_number(
            &cur.text[d2_start..d2_start + d2_len],
            u32::try_from(d2_start).ok()?,
            source_channel,
        )?;
        Some((d1, d2))
    })();
    if res.is_none() {
        cur.pos = saved;
    }
    res
}

fn try_parse_subscript_df(
    cur: &mut Cursor<'_>,
    kind: StatKind,
    source_channel: u8,
) -> Option<(ReportedNumber, Option<ReportedNumber>)> {
    let saved = cur.pos;
    let res = (|| {
        let d1_start = cur.pos;
        let d1_len = scan_simple_unsigned_num(cur.rest(), false)?;
        cur.pos += d1_len;
        let d1 = parse_reported_number(
            &cur.text[d1_start..d1_start + d1_len],
            u32::try_from(d1_start).ok()?,
            source_channel,
        )?;
        let mut d2_opt = None;
        if kind == StatKind::F && (cur.eat_char(',') || cur.eat_char(';')) {
            let after_sep = cur.pos;
            cur.skip_inline_ws();
            let d2_start = cur.pos;
            if let Some(d2_len) = scan_simple_unsigned_num(cur.rest(), false) {
                cur.pos += d2_len;
                d2_opt = parse_reported_number(
                    &cur.text[d2_start..d2_start + d2_len],
                    u32::try_from(d2_start).ok()?,
                    source_channel,
                );
            } else {
                cur.pos = after_sep;
            }
        }
        let mut peek_cur = *cur;
        peek_cur.skip_inline_ws();
        if matches!(peek_cur.rest().chars().next(), Some('(' | '[')) {
            return None;
        }
        Some((d1, d2_opt))
    })();
    if res.is_none() {
        cur.pos = saved;
    }
    res
}

fn parse_bracket_df(
    cur: &mut Cursor<'_>,
    kind: StatKind,
    source_channel: u8,
) -> Option<(Option<ReportedNumber>, Option<ReportedNumber>, u32)> {
    let saved = cur.pos;
    let res = (|| {
        let close_ch = match cur.rest().chars().next()? {
            '(' => ')',
            '[' => ']',
            _ => return None,
        };
        cur.pos += 1;
        cur.skip_ws();

        let mut flags = 0u32;
        let mut is_n_only = false;

        let prefix_saved = cur.pos;
        if cur.eat_ci("d.f.") || cur.eat_ci("df") {
            cur.skip_inline_ws();
            cur.eat_char('=');
            cur.skip_ws();
        } else if (cur.eat_char('N') || cur.eat_char('n')) && {
            let mut p = *cur;
            p.skip_inline_ws();
            p.eat_char('=')
        } {
            cur.skip_inline_ws();
            cur.eat_char('=');
            cur.skip_ws();
            is_n_only = true;
            flags |= NHST_CTX_N_INSTEAD_OF_DF;
        } else {
            cur.pos = prefix_saved;
        }

        let allow_thousands_df1 = kind != StatKind::F || has_two_df_parts(cur.rest(), close_ch);
        let d1_start = cur.pos;
        let d1_len = scan_simple_unsigned_num(cur.rest(), allow_thousands_df1)?;
        cur.pos += d1_len;
        let d1 = parse_reported_number(
            &cur.text[d1_start..d1_start + d1_len],
            u32::try_from(d1_start).ok()?,
            source_channel,
        )?;

        let mut d2_opt = None;
        cur.skip_ws();

        if cur.eat_char(',') || cur.eat_char(';') {
            cur.skip_ws();
            let n_saved = cur.pos;
            if (cur.eat_char('N') || cur.eat_char('n')) && {
                let mut p = *cur;
                p.skip_inline_ws();
                p.eat_char('=')
            } {
                cur.skip_inline_ws();
                cur.eat_char('=');
                cur.skip_ws();
                let n_len = scan_simple_unsigned_num(cur.rest(), true)?;
                cur.pos += n_len;
                flags |= NHST_CTX_HAS_SAMPLE_N;
            } else {
                cur.pos = n_saved;
                if kind == StatKind::F || !is_n_only {
                    let d2_start = cur.pos;
                    let d2_len = scan_simple_unsigned_num(cur.rest(), true)?;
                    cur.pos += d2_len;
                    d2_opt = parse_reported_number(
                        &cur.text[d2_start..d2_start + d2_len],
                        u32::try_from(d2_start).ok()?,
                        source_channel,
                    );
                }
            }
            cur.skip_ws();
        }

        if !cur.eat_char(close_ch) {
            return None;
        }

        Some((Some(d1), d2_opt, flags))
    })();
    if res.is_none() {
        cur.pos = saved;
    }
    res
}

fn has_two_df_parts(s: &str, close_ch: char) -> bool {
    let limit = s.len().min(64);
    let mut b = limit;
    while b > 0 && !s.is_char_boundary(b) {
        b -= 1;
    }
    let Some(end) = s[..b].find(close_ch) else {
        return false;
    };
    let inside = &s[..end];
    inside.contains(';') || inside.matches(',').count() >= 2
}

fn scan_simple_unsigned_num(s: &str, allow_thousands: bool) -> Option<usize> {
    let b = s.as_bytes();
    let mut pos = 0usize;
    let mut first_group = 0usize;
    while pos < b.len() && b[pos].is_ascii_digit() {
        pos += 1;
        first_group += 1;
    }
    if allow_thousands
        && (1..=3).contains(&first_group)
        && pos + 3 < b.len()
        && b[pos] == b','
        && b[pos + 1].is_ascii_digit()
        && b[pos + 2].is_ascii_digit()
        && b[pos + 3].is_ascii_digit()
        && !(pos + 4 < b.len() && b[pos + 4].is_ascii_digit())
    {
        while pos + 3 < b.len()
            && b[pos] == b','
            && b[pos + 1].is_ascii_digit()
            && b[pos + 2].is_ascii_digit()
            && b[pos + 3].is_ascii_digit()
            && !(pos + 4 < b.len() && b[pos + 4].is_ascii_digit())
        {
            pos += 4;
        }
    }
    if pos < b.len() && b[pos] == b'.' && pos + 1 < b.len() && b[pos + 1].is_ascii_digit() {
        pos += 1;
        while pos < b.len() && b[pos].is_ascii_digit() {
            pos += 1;
        }
    }
    if pos == 0 { None } else { Some(pos) }
}

fn parse_operator(cur: &mut Cursor<'_>, allow_corrupted_missing_eq: bool) -> Option<(Comparator, bool)> {
    let r = cur.rest();
    if r.starts_with("<=") {
        cur.pos += 2;
        return Some((Comparator::Le, false));
    }
    if r.starts_with(">=") {
        cur.pos += 2;
        return Some((Comparator::Ge, false));
    }
    if r.starts_with('\u{2264}') {
        cur.pos += '\u{2264}'.len_utf8();
        return Some((Comparator::Le, false));
    }
    if r.starts_with('\u{2265}') {
        cur.pos += '\u{2265}'.len_utf8();
        return Some((Comparator::Ge, false));
    }
    if r.starts_with('=') {
        cur.pos += 1;
        return Some((Comparator::Exact, false));
    }
    if r.starts_with('<') {
        cur.pos += 1;
        return Some((Comparator::Lt, false));
    }
    if r.starts_with('>') {
        cur.pos += 1;
        return Some((Comparator::Gt, false));
    }
    if r.starts_with('\u{2248}') {
        cur.pos += '\u{2248}'.len_utf8();
        return Some((Comparator::Approx, false));
    }
    if r.starts_with('~') {
        cur.pos += 1;
        return Some((Comparator::Approx, false));
    }

    if r.starts_with("5 ") || r.starts_with('\u{00bc}') {
        let adv = if r.starts_with("5 ") { 1 } else { '\u{00bc}'.len_utf8() };
        let after = r[adv..].trim_start();
        if matches!(after.chars().next(), Some(c) if c.is_ascii_digit() || matches!(c, '.' | '-' | '\u{2212}')) {
            cur.pos += adv;
            return Some((Comparator::Exact, true));
        }
    }
    if allow_corrupted_missing_eq
        && matches!(r.chars().next(), Some(c) if c.is_ascii_digit() || matches!(c, '.' | '-' | '\u{2212}'))
    {
        return Some((Comparator::Exact, true));
    }

    None
}

fn parse_nhst_value(
    cur: &mut Cursor<'_>,
    comp: Comparator,
    source_channel: u8,
    allow_ns: bool,
) -> Option<(ReportedNumber, u32)> {
    let val_start = cur.pos;

    if allow_ns && let Some(ns_len) = match_ns_token(cur.rest()) {
        cur.pos += ns_len;
        let num = ReportedNumber::new(
            0,
            ABSENT_SPAN_ID,
            PROSE_CELL_ID,
            u32::try_from(val_start).unwrap_or(u32::MAX),
            u32::try_from(cur.pos).unwrap_or(u32::MAX),
            0,
            0,
            UNKNOWN_PRECISION_EXP,
            0,
            Comparator::Ns,
            SourceChannel::from_u8(source_channel).unwrap_or(SourceChannel::TextBuf),
            0,
        );
        return Some((num, 0));
    }

    if let Some(mal_len) = match_malformed_nhst_token(cur.rest()) {
        cur.pos += mal_len;
        let num = ReportedNumber::new(
            0,
            ABSENT_SPAN_ID,
            PROSE_CELL_ID,
            u32::try_from(val_start).unwrap_or(u32::MAX),
            u32::try_from(cur.pos).unwrap_or(u32::MAX),
            0,
            0,
            UNKNOWN_PRECISION_EXP,
            0,
            comp,
            SourceChannel::from_u8(source_channel).unwrap_or(SourceChannel::TextBuf),
            0,
        );
        return Some((num, NHST_CTX_MALFORMED_TOKEN));
    }

    let num_len = scan_nhst_number_span(cur.rest())?;
    let raw_slice = &cur.rest()[..num_len];
    let mut num = parse_reported_number(
        raw_slice,
        u32::try_from(val_start).unwrap_or(u32::MAX),
        source_channel,
    )?;
    num.comparator = comp as u8;
    cur.pos += num_len;

    // Reject range expressions like `r = 0.52–0.88`, `r = 0.52-0.88`, or `p = 0.01–0.04`
    // where the value token is immediately followed by a dash/hyphen and another numeric token.
    if is_range_continuation(cur.rest()) {
        return None;
    }

    if let Some(after_op) = cur
        .rest()
        .strip_prefix('^')
        .or_else(|| cur.rest().strip_prefix('/'))
        && let Some(rhs_len) = scan_nhst_number_span(after_op)
    {
        cur.pos += 1 + rhs_len;
        num.raw_byte_end = u32::try_from(cur.pos).unwrap_or(u32::MAX);
        num.precision_exp = UNKNOWN_PRECISION_EXP;
        return Some((num, NHST_CTX_HAS_EXPR_OR_FRACTION));
    }

    Some((num, 0))
}

fn is_range_continuation(rest: &str) -> bool {
    let Some(dash) = rest.chars().next() else {
        return false;
    };
    if !matches!(dash, '-' | '\u{2013}' | '\u{2014}') {
        return false;
    }
    let mut after = &rest[dash.len_utf8()..];
    while let Some(ch) = after.chars().next() {
        if matches!(ch, ' ' | '\t' | '\u{00a0}' | '\u{2009}' | '\u{202f}') {
            after = &after[ch.len_utf8()..];
        } else {
            break;
        }
    }
    if let Some(sign) = after.chars().next()
        && matches!(sign, '-' | '\u{2212}' | '+')
    {
        after = &after[sign.len_utf8()..];
    }
    let b = after.as_bytes();
    !b.is_empty() && (b[0].is_ascii_digit() || (b[0] == b'.' && b.len() >= 2 && b[1].is_ascii_digit()))
}

fn match_ns_token(s: &str) -> Option<usize> {
    let lower = s.as_bytes();
    if lower.len() >= 4 && (lower[0] == b'n' || lower[0] == b'N') && lower[1] == b'.' {
        let mut p = 2usize;
        while p < lower.len() && lower[p] == b' ' {
            p += 1;
        }
        if p < lower.len() && (lower[p] == b's' || lower[p] == b'S') {
            p += 1;
            if p < lower.len() && lower[p] == b'.' {
                p += 1;
            }
            if p == lower.len() || !lower[p].is_ascii_alphabetic() {
                return Some(p);
            }
        }
    }
    if lower.len() >= 2
        && (lower[0] == b'n' || lower[0] == b'N')
        && (lower[1] == b's' || lower[1] == b'S')
        && (lower.len() == 2 || !lower[2].is_ascii_alphabetic())
    {
        return Some(2);
    }
    None
}

fn match_malformed_nhst_token(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    let mut p = 0usize;
    if matches!(bytes[0], b'+' | b'-') {
        p = 1;
    }
    let start_digits = p;
    while p < bytes.len() && bytes[p].is_ascii_digit() {
        p += 1;
    }
    if p > start_digits
        && p + 2 < bytes.len()
        && bytes[p] == b'.'
        && bytes[p + 1] == b'.'
        && bytes[p + 2].is_ascii_digit()
    {
        p += 2;
        while p < bytes.len() && (bytes[p].is_ascii_digit() || bytes[p] == b'.') {
            p += 1;
        }
        return Some(p);
    }
    if bytes[0] == b'.'
        && bytes.len() >= 3
        && bytes[1].is_ascii_alphabetic()
        && bytes[2].is_ascii_digit()
    {
        let mut k = 2usize;
        while k < bytes.len() && bytes[k].is_ascii_alphanumeric() {
            k += 1;
        }
        return Some(k);
    }
    None
}

fn scan_nhst_number_span(s: &str) -> Option<usize> {
    let mut pos = 0usize;
    if let Some(c) = s.chars().next()
        && matches!(c, '+' | '-' | '\u{2212}' | '\u{2013}')
    {
        pos += c.len_utf8();
    }
    let b = s.as_bytes();
    let mut has_digits = false;
    let mut first_group = 0usize;
    while pos < b.len() && b[pos].is_ascii_digit() {
        has_digits = true;
        first_group += 1;
        pos += 1;
    }
    if (1..=3).contains(&first_group)
        && pos + 3 < b.len()
        && b[pos] == b','
        && b[pos + 1].is_ascii_digit()
        && b[pos + 2].is_ascii_digit()
        && b[pos + 3].is_ascii_digit()
        && !(pos + 4 < b.len() && b[pos + 4].is_ascii_digit())
    {
        while pos + 3 < b.len()
            && b[pos] == b','
            && b[pos + 1].is_ascii_digit()
            && b[pos + 2].is_ascii_digit()
            && b[pos + 3].is_ascii_digit()
            && !(pos + 4 < b.len() && b[pos + 4].is_ascii_digit())
        {
            pos += 4;
        }
    }
    if pos < b.len() && b[pos] == b'.' && pos + 1 < b.len() && b[pos + 1].is_ascii_digit() {
        has_digits = true;
        pos += 1;
        while pos < b.len() && b[pos].is_ascii_digit() {
            pos += 1;
        }
    }
    if !has_digits {
        return None;
    }
    if let Some(sci_end) = scan_sci_suffix(s, pos) {
        pos = sci_end;
    }
    if pos < b.len() && b[pos] == b'%' {
        pos += 1;
    }
    Some(pos)
}

fn scan_sci_suffix(s: &str, pos: usize) -> Option<usize> {
    let rest = &s[pos..];
    if let Some(after_e) = rest.strip_prefix('e').or_else(|| rest.strip_prefix('E')) {
        let mut p = 0usize;
        if let Some(c) = after_e.chars().next()
            && matches!(c, '+' | '-' | '\u{2212}' | '\u{2013}')
        {
            p += c.len_utf8();
        }
        let d0 = p;
        let b = after_e.as_bytes();
        while p < b.len() && b[p].is_ascii_digit() {
            p += 1;
        }
        if p > d0 {
            return Some(pos + 1 + p);
        }
    }

    let mut p = pos;
    let mut nl = 0u8;
    while p < s.len() {
        let Some(c) = s[p..].chars().next() else {
            break;
        };
        if c == '\n' {
            nl += 1;
            if nl > 1 {
                break;
            }
            p += 1;
        } else if c.is_whitespace() {
            p += c.len_utf8();
        } else {
            break;
        }
    }
    let mul = s[p..].chars().next()?;
    if !matches!(mul, '\u{00d7}' | 'x' | 'X' | '*' | '\u{00b7}') {
        return None;
    }
    p += mul.len_utf8();
    while p < s.len() {
        let Some(c) = s[p..].chars().next() else {
            break;
        };
        if c == '\n' {
            nl += 1;
            if nl > 1 {
                break;
            }
            p += 1;
        } else if c.is_whitespace() {
            p += c.len_utf8();
        } else {
            break;
        }
    }
    if !s[p..].starts_with("10") {
        return None;
    }
    p += 2;
    let exp_s = &s[p..];
    if let Some(after) = exp_s.strip_prefix('^') {
        let mut q = 0usize;
        let braced = after.starts_with('{');
        if braced {
            q += 1;
        }
        if let Some(c) = after[q..].chars().next()
            && matches!(c, '+' | '-' | '\u{2212}' | '\u{2013}')
        {
            q += c.len_utf8();
        }
        let d0 = q;
        while q < after.len() && after.as_bytes()[q].is_ascii_digit() {
            q += 1;
        }
        if q > d0 {
            if braced {
                if after[q..].starts_with('}') {
                    q += 1;
                } else {
                    return None;
                }
            }
            return Some(p + 1 + q);
        }
        return None;
    }
    if exp_s
        .as_bytes()
        .get(..5)
        .is_some_and(|head| head.eq_ignore_ascii_case(b"<sup>"))
    {
        if let Some(close) = find_ascii_ci_bounded(exp_s, "</sup>", 24) {
            return Some(p + close + 6);
        }
        return None;
    }
    let mut q = 0usize;
    if let Some(c) = exp_s.chars().next()
        && matches!(c, '\u{207b}' | '\u{207a}')
    {
        q += c.len_utf8();
    }
    let d0 = q;
    for ch in exp_s[q..].chars() {
        if matches!(
            ch,
            '\u{2070}' | '\u{00b9}' | '\u{00b2}' | '\u{00b3}' | '\u{2074}'..='\u{2079}'
        ) {
            q += ch.len_utf8();
        } else {
            break;
        }
    }
    if q > d0 {
        return Some(p + q);
    }
    if let Some(c) = exp_s.chars().next()
        && matches!(c, '+' | '-' | '\u{2212}')
    {
        let mut q2 = c.len_utf8();
        let d0 = q2;
        while q2 < exp_s.len() && exp_s.as_bytes()[q2].is_ascii_digit() {
            q2 += 1;
        }
        if q2 > d0 {
            if c == '-' && follows_physical_dimension_unit(&exp_s[q2..]) {
                return None;
            }
            return Some(p + q2);
        }
    }
    None
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum SepKind {
    None,
    Punct,
    SpaceOnly,
}

fn consume_clause_separator(cur: &mut Cursor<'_>) -> SepKind {
    let saved = cur.pos;
    cur.skip_ws();
    if cur.eat_char(',') || cur.eat_char(';') {
        cur.skip_ws();
        return SepKind::Punct;
    }
    if cur.pos > saved {
        return SepKind::SpaceOnly;
    }
    SepKind::None
}

fn try_parse_p_clause(
    cur: &mut Cursor<'_>,
    source_channel: u8,
    had_separator: bool,
) -> Option<(ReportedNumber, u32)> {
    let saved = cur.pos;
    let mut flags = 0u32;

    if had_separator && let Some(ns_len) = match_ns_token(cur.rest()) {
        let start = cur.pos;
        cur.pos += ns_len;
        let num = ReportedNumber::new(
            0,
            ABSENT_SPAN_ID,
            PROSE_CELL_ID,
            u32::try_from(start).unwrap_or(u32::MAX),
            u32::try_from(cur.pos).unwrap_or(u32::MAX),
            0,
            0,
            UNKNOWN_PRECISION_EXP,
            0,
            Comparator::Ns,
            SourceChannel::from_u8(source_channel).unwrap_or(SourceChannel::TextBuf),
            0,
        );
        return Some((num, flags));
    }

    // Optional `overlap ` prefix (e.g. `activation z-score = 2.4, overlap p = 0.001`).
    if cur.eat_ci("overlap") && cur.rest().starts_with(char::is_whitespace) {
        cur.skip_inline_ws();
        flags |= NHST_CTX_PATHWAY_ACTIVATION_Z;
    }

    if !(cur.rest().starts_with('p') || cur.rest().starts_with('P')) {
        cur.pos = saved;
        return None;
    }
    cur.pos += 1;
    if cur.rest().starts_with("'s") {
        cur.pos += 2;
        flags |= NHST_CTX_MULTIPLE_RESULTS;
    } else if cur.rest().starts_with("\u{2019}s") {
        cur.pos += "\u{2019}s".len();
        flags |= NHST_CTX_MULTIPLE_RESULTS;
    } else if cur.rest().starts_with('s') && next_is_non_alpha(cur.text, cur.pos + 1) {
        cur.pos += 1;
        flags |= NHST_CTX_MULTIPLE_RESULTS;
    } else if cur.eat_ci("-value") || cur.eat_ci(" value") {
        // ok
    } else if cur.eat_ci("_adj") || cur.eat_ci("-adj") || cur.eat_ci("adj") || cur.eat_ci("_corr") {
        flags |= NHST_CTX_MULTIPLICITY_ADJ;
    } else if !next_is_non_alpha(cur.text, cur.pos) {
        cur.pos = saved;
        return None;
    }

    cur.skip_ws();
    let Some((comp, corrupted)) = parse_operator(cur, false) else {
        cur.pos = saved;
        return None;
    };
    if corrupted {
        flags |= NHST_CTX_CORRUPTED_OP;
    }
    cur.skip_ws();

    let Some((p_num, v_flags)) = parse_nhst_value(cur, comp, source_channel, true) else {
        cur.pos = saved;
        return None;
    };
    flags |= v_flags;
    Some((p_num, flags))
}

fn try_parse_df_clause(
    cur: &mut Cursor<'_>,
    kind: StatKind,
    source_channel: u8,
) -> Option<(ReportedNumber, Option<ReportedNumber>)> {
    let saved = cur.pos;
    let res = (|| {
        if !(cur.eat_ci("d.f.") || cur.eat_ci("df")) || !next_is_non_alpha(cur.text, cur.pos) {
            return None;
        }
        cur.skip_inline_ws();
        if !cur.eat_char('=') {
            return None;
        }
        cur.skip_ws();
        let d1_start = cur.pos;
        let d1_len = scan_simple_unsigned_num(cur.rest(), kind != StatKind::F)?;
        cur.pos += d1_len;
        let d1 = parse_reported_number(
            &cur.text[d1_start..d1_start + d1_len],
            u32::try_from(d1_start).ok()?,
            source_channel,
        )?;
        let mut d2_opt = None;
        if kind == StatKind::F {
            let after_d1 = cur.pos;
            cur.skip_inline_ws();
            if cur.eat_char(',') || cur.eat_char(';') {
                cur.skip_ws();
                let d2_start = cur.pos;
                if let Some(d2_len) = scan_simple_unsigned_num(cur.rest(), true) {
                    cur.pos += d2_len;
                    d2_opt = parse_reported_number(
                        &cur.text[d2_start..d2_start + d2_len],
                        u32::try_from(d2_start).ok()?,
                        source_channel,
                    );
                } else {
                    cur.pos = after_d1;
                }
            } else {
                cur.pos = after_d1;
            }
        }
        Some((d1, d2_opt))
    })();
    if res.is_none() {
        cur.pos = saved;
    }
    res
}

fn try_parse_se_clause(cur: &mut Cursor<'_>, source_channel: u8) -> Option<ReportedNumber> {
    let saved = cur.pos;
    let res = (|| {
        let paren = cur.eat_char('(');
        cur.skip_inline_ws();
        if !(cur.eat_ci("s.e.") || cur.eat_ci("se")) || !next_is_non_alpha(cur.text, cur.pos) {
            return None;
        }
        cur.skip_inline_ws();
        if !cur.eat_char('=') {
            return None;
        }
        cur.skip_ws();
        let start = cur.pos;
        let len = scan_nhst_number_span(cur.rest())?;
        cur.pos += len;
        let num = parse_reported_number(
            &cur.text[start..start + len],
            u32::try_from(start).ok()?,
            source_channel,
        )?;
        if paren {
            cur.skip_inline_ws();
            if !cur.eat_char(')') {
                return None;
            }
        }
        Some(num)
    })();
    if res.is_none() {
        cur.pos = saved;
    }
    res
}

fn try_parse_n_clause(cur: &mut Cursor<'_>, source_channel: u8) -> Option<ReportedNumber> {
    let saved = cur.pos;
    let res = (|| {
        if !(cur.eat_char('n') || cur.eat_char('N')) || !next_is_non_alpha(cur.text, cur.pos) {
            return None;
        }
        cur.skip_inline_ws();
        if !cur.eat_char('=') {
            return None;
        }
        cur.skip_ws();
        let start = cur.pos;
        let len = scan_simple_unsigned_num(cur.rest(), true)?;
        cur.pos += len;
        parse_reported_number(
            &cur.text[start..start + len],
            u32::try_from(start).ok()?,
            source_channel,
        )
    })();
    if res.is_none() {
        cur.pos = saved;
    }
    res
}

fn try_skip_auxiliary_clause(cur: &mut Cursor<'_>) -> bool {
    let saved = cur.pos;

    if cur.eat_ci("95% ci")
        || cur.eat_ci("90% ci")
        || cur.eat_ci("99% ci")
        || cur.eat_ci("ci95")
        || cur.eat_ci("ci")
    {
        if next_is_non_alpha(cur.text, cur.pos) {
            cur.skip_inline_ws();
            cur.eat_char('=');
            cur.skip_inline_ws();
            if cur.eat_char('[') || cur.eat_char('(') {
                let close = if cur.text[..cur.pos].ends_with('[') { ']' } else { ')' };
                let lim = cur.rest().len().min(48);
                let mut b = lim;
                while b > 0 && !cur.rest().is_char_boundary(b) {
                    b -= 1;
                }
                if let Some(idx) = cur.rest()[..b].find(close) {
                    cur.pos += idx + 1;
                    return true;
                }
            }
        }
        cur.pos = saved;
    }

    for prefix in [
        "cohen's d",
        "cohen\u{2019}s d",
        "hedges' g",
        "hedges\u{2019} g",
        "partial \u{03b7}\u{00b2}",
        "partial eta2",
        "\u{03b7}p\u{00b2}",
        "\u{03b7}\u{00b2}",
        "\u{03b7}2",
        "\u{03c9}\u{00b2}",
        "eta2",
        "eta^2",
        "omega2",
        "r^2",
        "r\u{00b2}",
        "bf10",
        "bf01",
        "bf",
        "sd",
        "se",
        "or",
        "hr",
        "rr",
        "d",
        "g",
        "r",
        "m",
    ] {
        cur.pos = saved;
        if cur.eat_ci(prefix) && next_is_non_alpha(cur.text, cur.pos) {
            cur.skip_inline_ws();
            if parse_operator(cur, false).is_some() {
                cur.skip_ws();
                if let Some(nlen) = scan_nhst_number_span(cur.rest()) {
                    cur.pos += nlen;
                    return true;
                }
            }
        }
    }

    cur.pos = saved;
    false
}

/// Scans a bounded ±200-char paragraph-local window around `[claim_start..claim_end]`
/// for one-tailed, multiplicity-adjustment, Spearman/rank, exact/permutation, `alpha = 0.01`,
/// and empirical PMC false-positive cues (Prism variance-equality F, IPA/GSEA pathway Z,
/// post-hoc pairwise F).
fn scan_local_context_flags(
    text: &str,
    claim_start: usize,
    claim_end: usize,
    stat_kind: StatKind,
) -> u32 {
    let win_start = bounded_window_start(text, claim_start, 200);
    let win_end = bounded_window_end(text, claim_end, 200);
    let raw_win = &text[win_start..win_end];
    let norm = normalize_window_text(raw_win);
    let mut flags = 0u32;

    if contains_any_cue(
        &norm,
        &[
            "one-tailed",
            "one tailed",
            "one-sided",
            "one sided",
            "1-tailed",
            "1-sided",
            "directional test",
            "directional hypothesis",
            "directional",
        ],
    ) {
        flags |= NHST_CTX_ONE_TAILED;
    }

    if contains_any_cue(
        &norm,
        &[
            "bonferroni",
            "holm",
            "benjamini",
            "hochberg",
            "false discovery rate",
            "fdr",
            "sidak",
            "\u{0161}id\u{00e1}k",
            "tukey",
            "scheffe",
            "scheff\u{00e9}",
            "dunnett",
            "adjusted p",
            "p_adj",
            "padj",
            "p-adj",
            "q-value",
            "q value",
            "corrected p",
            "p_corr",
            "pcorr",
            "multiplicity",
            "family-wise",
            "fwer",
        ],
    ) {
        flags |= NHST_CTX_MULTIPLICITY_ADJ;
    }

    if contains_any_cue(
        &norm,
        &[
            "spearman",
            "kendall",
            "rank correlation",
            "rank-order",
            "r_s",
            "\u{03c1}",
            "tau-b",
            "tau-c",
        ],
    ) {
        flags |= NHST_CTX_SPEARMAN_OR_RANK;
    }

    if contains_any_cue(
        &norm,
        &[
            "fisher's exact",
            "fisher\u{2019}s exact",
            "fisher exact",
            "exact test",
            "permutation",
            "bootstrap",
            "bootstrapped",
            "monte carlo",
            "randomization test",
        ],
    ) {
        flags |= NHST_CTX_EXACT_OR_PERM;
    }

    if contains_any_cue(
        &norm,
        &[
            "alpha = 0.01",
            "alpha = .01",
            "alpha=0.01",
            "alpha=.01",
            "\u{03b1} = 0.01",
            "\u{03b1} = .01",
            "\u{03b1}=0.01",
            "\u{03b1}=.01",
            "alpha < 0.01",
            "\u{03b1} < 0.01",
            "alpha of 0.01",
            "\u{03b1} of 0.01",
            "p < 0.01 significance threshold",
            "p < .01 significance threshold",
            "significance threshold of 0.01",
            "significance threshold of .01",
            "significance level of 0.01",
            "significance level of .01",
        ],
    ) {
        flags |= NHST_CTX_ALPHA_01;
    }

    // Empirical PMC trap 1: Variance-equality F-test (Prism t+F tuple or Levene/Bartlett/etc.).
    if stat_kind == StatKind::F {
        if immediately_preceded_by_t_clause(text, claim_start)
            || contains_any_cue(
                &norm,
                &[
                    "levene",
                    "levene's",
                    "levene\u{2019}s",
                    "bartlett",
                    "bartlett's",
                    "bartlett\u{2019}s",
                    "brown-forsythe",
                    "brown\u{2013}forsythe",
                    "equal variances",
                    "equality of variances",
                    "variance equality",
                    "homogeneity of variance",
                    "homogeneity of variances",
                    "f test to compare variances",
                    "f-test to compare variances",
                ],
            )
        {
            flags |= NHST_CTX_VARIANCE_EQUALITY_F;
        }

        // Empirical PMC trap 3: Post-hoc pairwise comparison adjacent to omnibus F.
        if contains_any_cue(
            &norm,
            &[
                "post-hoc",
                "post hoc",
                "posthoc",
                "pairwise",
                "tukey",
                "dunnett",
                "scheffe",
                "scheff\u{00e9}",
                "games-howell",
                "games\u{2013}howell",
                "dunn",
                "dunn's",
                "dunn\u{2019}s",
                "lsd",
                "newman-keuls",
                "newman\u{2013}keuls",
                "duncan",
                "duncan's",
                "duncan\u{2019}s",
            ],
        ) {
            flags |= NHST_CTX_POSTHOC_PAIRWISE;
        }
    }

    // Empirical PMC trap 2: Pathway/enrichment activation z-scores (IPA/GSEA) next to overlap p.
    if stat_kind == StatKind::Z
        && contains_any_cue(
            &norm,
            &[
                "activation z",
                "z-score",
                "z score",
                "ipa",
                "ingenuity",
                "gsea",
                "pathway enrichment",
                "gene set",
                "overlap p",
                "p-value of overlap",
                "upstream regulator",
            ],
        )
    {
        flags |= NHST_CTX_PATHWAY_ACTIVATION_Z;
    }

    flags
}

/// Checks whether `text[..claim_start]` immediately ends with a `t(...) = <num>` (or `t = <num>`)
/// clause separated only by `,` / `;` / whitespace (GraphPad Prism's variance-equality F layout).
fn immediately_preceded_by_t_clause(text: &str, claim_start: usize) -> bool {
    let before = text[..claim_start].trim_end_matches(|c: char| {
        c.is_whitespace() || matches!(c, ',' | ';' | '(' | '[')
    });
    if before.is_empty() {
        return false;
    }
    let mut scan_start = before.len().saturating_sub(48);
    while scan_start < before.len() && !before.is_char_boundary(scan_start) {
        scan_start += 1;
    }
    let tail = &before[scan_start..];
    // Locate the last standalone `t` in `tail` and verify it parses strictly up to `tail.len()`.
    for (idx, ch) in tail.char_indices().rev() {
        if ch != 't' {
            continue;
        }
        if !prev_is_word_boundary(tail, idx) {
            continue;
        }
        let mut cur = Cursor::new(tail, idx + 1);
        cur.skip_inline_ws();
        if matches!(cur.rest().chars().next(), Some('(' | '['))
            && parse_bracket_df(&mut cur, StatKind::T, 0).is_none()
        {
            continue;
        }
        cur.skip_inline_ws();
        if parse_operator(&mut cur, false).is_none() {
            continue;
        }
        cur.skip_inline_ws();
        let Some(nlen) = scan_nhst_number_span(cur.rest()) else {
            continue;
        };
        cur.pos += nlen;
        if cur.pos == tail.len() {
            return true;
        }
    }
    false
}

fn bounded_window_start(text: &str, pos: usize, max_chars: usize) -> usize {
    let mut start = pos;
    let mut count = 0usize;
    let mut prev_nl = false;
    for (idx, ch) in text[..pos].char_indices().rev() {
        if ch == '\n' {
            if prev_nl {
                break;
            }
            prev_nl = true;
        } else if ch != '\r' {
            prev_nl = false;
        }
        start = idx;
        count += 1;
        if count >= max_chars {
            break;
        }
    }
    start
}

fn bounded_window_end(text: &str, pos: usize, max_chars: usize) -> usize {
    let mut end = pos;
    let mut count = 0usize;
    let mut prev_nl = false;
    for (rel, ch) in text[pos..].char_indices() {
        if ch == '\n' {
            if prev_nl {
                break;
            }
            prev_nl = true;
        } else if ch != '\r' {
            prev_nl = false;
        }
        end = pos + rel + ch.len_utf8();
        count += 1;
        if count >= max_chars {
            break;
        }
    }
    end
}

fn normalize_window_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '-' && matches!(chars.peek(), Some('\n' | '\r')) {
            while matches!(chars.peek(), Some('\n' | '\r' | ' ' | '\t')) {
                chars.next();
            }
            continue;
        }
        for lc in c.to_lowercase() {
            out.push(lc);
        }
    }
    out
}

fn contains_any_cue(haystack: &str, cues: &[&str]) -> bool {
    cues.iter().any(|&cue| contains_word_bounded(haystack, cue))
}

fn contains_word_bounded(haystack: &str, needle: &str) -> bool {
    let check_left = needle.chars().next().is_some_and(char::is_alphanumeric);
    let check_right = needle.chars().next_back().is_some_and(char::is_alphanumeric);
    let mut search_from = 0usize;
    while let Some(rel) = haystack[search_from..].find(needle) {
        let start = search_from + rel;
        let end = start + needle.len();
        let left_ok = !check_left
            || start == 0
            || haystack[..start]
                .chars()
                .next_back()
                .is_none_or(|c| !c.is_alphanumeric());
        let right_ok = !check_right
            || end == haystack.len()
            || haystack[end..]
                .chars()
                .next()
                .is_none_or(|c| !c.is_alphanumeric());
        if left_ok && right_ok {
            return true;
        }
        search_from = start + needle.len().max(1);
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_correlation_range_expressions() {
        let cases = [
            "Correlations were strong (r = 0.52\u{2013}0.88, p < 0.05).",
            "Correlations were strong (r = 0.52-0.88, p < 0.05).",
            "Correlations were strong (r = 0.52\u{2014}0.88, p < 0.05).",
            "Correlations were strong (r = 0.52\u{2013} 0.88, n = 30, p < 0.05).",
            "Correlations were strong (r(28) = .52\u{2013}.88, p < 0.05).",
        ];
        for text in cases {
            let ext = parse_nhst_claims(text, 0);
            assert!(
                !ext.claims
                    .iter()
                    .any(|c| c.stat_kind == StatKind::R as u8),
                "range expression must not emit a single NHST correlation: {text}"
            );
        }

        // Single correlation values (positive and negative) must still parse normally.
        let valid_pos = parse_nhst_claims("r = 0.52, n = 30, p < 0.05", 0);
        assert!(
            valid_pos
                .claims
                .iter()
                .any(|c| c.stat_kind == StatKind::R as u8)
        );
        let valid_neg = parse_nhst_claims("r = -0.52, n = 30, p < 0.05", 0);
        assert!(
            valid_neg
                .claims
                .iter()
                .any(|c| c.stat_kind == StatKind::R as u8)
        );
    }
}
