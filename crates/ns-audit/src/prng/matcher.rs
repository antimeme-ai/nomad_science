//! Lehmer-code `K = 7` rainbow seed bank, SNR-adaptive affine-box matcher,
//! chained multi-column offset recovery, and precision-gated lattice detectors.

use std::sync::OnceLock;

use ns_core::ids::PrngEngineId;
use ns_core::number::UNKNOWN_PRECISION_EXP;
use ns_core::verdict::UndecidableReason;

use crate::prng::engines::{OPEN_ENGINE_STREAMS, StreamDist, generate_stream_into};

/// Ordinal-pattern prefix length (`7! = 5,040` Lehmer buckets).
pub const LEHMER_K: usize = 7;
/// Total number of `K = 7` permutations (`7!`).
pub const LEHMER_FACTORIAL: usize = 5_040;
/// Minimum column length required for PRNG seed or lattice matching (`DESIGN_SPEC.md` §3.6).
pub const MIN_COLUMN_LEN: usize = 12;
/// Minimum effective information bits required before evaluating PRNG seed matches.
pub const MIN_INFO_BITS: f64 = 60.0;
/// Maximum look-elsewhere-adjusted per-column collision probability (`E[FP] < 10^-9` at 1M cols).
pub const MAX_P_PER_COL: f64 = 1e-15;
/// Default precomputed stream length per `(engine, dist, seed)` (supports chained multi-column offsets).
pub const DEFAULT_STREAM_LEN: usize = 256;
/// Hard cap on near-tie linear-extension Lehmer buckets enumerated per query.
pub const MAX_TIE_BUCKETS: usize = 64;
/// Hard cap on active chained continuation candidates tracked per worksheet.
pub const MAX_ACTIVE_CHAINS_PER_SHEET: usize = 64;
/// Maximum `precision_exp` (inclusive) required to evaluate the `msvcrt` `1/32767` lattice (`d >= 6`).
pub const LATTICE_MSVCRT_MAX_PREC_EXP: i16 = -6;
/// Maximum `precision_exp` (inclusive) required to evaluate the Excel VBA `1/2^24` lattice (`d >= 9`).
pub const LATTICE_VBA24_MAX_PREC_EXP: i16 = -9;
/// Maximum exact binomial collision probability for lattice hits.
pub const LATTICE_MAX_P: f64 = 1e-9;

/// Numeric column input (corpus-agnostic, zero string primary keys).
#[derive(Clone, Debug)]
pub struct NumericColumn {
    pub col_idx: u32,
    pub sheet_idx: u32,
    pub values: Vec<f64>,
    pub precision_exps: Vec<i16>,
    pub is_simulation_labeled: bool,
}

/// Configuration for building a [`SeedBankIndex`].
#[derive(Clone, Debug)]
pub struct SeedBankConfig {
    pub stream_len: usize,
    pub seeds: Vec<u64>,
    pub engines: Vec<(PrngEngineId, StreamDist)>,
}

impl Default for SeedBankConfig {
    fn default() -> Self {
        let mut seeds: Vec<u64> = (0u64..=1_000).collect();
        seeds.extend_from_slice(&[
            1_234,
            1_337,
            2_010,
            2_011,
            2_012,
            2_013,
            2_014,
            2_015,
            2_016,
            2_017,
            2_018,
            2_019,
            2_020,
            2_021,
            2_022,
            2_023,
            2_024,
            2_025,
            2_026,
            4_321,
            5_489,
            9_999,
            12_345,
            31_415,
            42_069,
            54_321,
            65_536,
            99_999,
            123_456,
            314_159,
            327_680,
            1_234_567,
            2_000_000,
            12_345_678,
            123_456_789,
            2_147_483_647,
        ]);
        seeds.sort_unstable();
        seeds.dedup();
        Self {
            stream_len: DEFAULT_STREAM_LEN,
            seeds,
            engines: OPEN_ENGINE_STREAMS.to_vec(),
        }
    }
}

impl SeedBankConfig {
    /// Appends extra candidate seeds and re-deduplicates cleanly.
    pub fn with_extra_seeds(mut self, extra: &[u64]) -> Self {
        self.seeds.extend_from_slice(extra);
        self.seeds.sort_unstable();
        self.seeds.dedup();
        self
    }
}

#[derive(Copy, Clone, Debug)]
struct StreamMeta {
    engine: PrngEngineId,
    dist: StreamDist,
    seed: u64,
}

/// Verified affine-box + SNR + look-elsewhere PRNG seed match.
#[derive(Clone, Debug, PartialEq)]
pub struct PrngMatchHit {
    pub engine: PrngEngineId,
    pub dist: StreamDist,
    pub seed: u64,
    pub offset: u32,
    pub len: u32,
    pub affine_a: f64,
    pub affine_b: f64,
    pub pearson_r: f64,
    pub r_min: f64,
    pub info_bits: f64,
    pub max_abs_err: f64,
    pub p_single: f64,
    pub p_per_col: f64,
    pub is_chained: bool,
    pub is_simulation_labeled: bool,
}

/// Three-valued outcome of matching a single column against the seed bank.
#[derive(Clone, Debug, PartialEq)]
pub enum ColumnMatchOutcome {
    Matched(Vec<PrngMatchHit>),
    NoMatch,
    Undecidable(UndecidableReason),
}

/// Quantized rational lattice family detected in high-precision columns.
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LatticeKind {
    Msvcrt15 = 1,
    ExcelVba24 = 2,
}

/// Verified precision-gated rational lattice match.
#[derive(Clone, Debug, PartialEq)]
pub struct LatticeHit {
    pub kind: LatticeKind,
    pub col_idx: u32,
    pub sheet_idx: u32,
    pub modulus: u32,
    pub len: u32,
    pub max_prec_exp: i16,
    pub max_abs_err: f64,
    pub p_value: f64,
    pub is_exact: bool,
    /// True iff consecutive numerators satisfy the exact LCG recurrence `k_{i+1} = (a*k_i + c) mod m`.
    pub is_lcg_verified: bool,
    pub is_simulation_labeled: bool,
}

/// Three-valued outcome of a precision-gated lattice check.
#[derive(Clone, Debug, PartialEq)]
pub enum LatticeOutcome {
    Matched(LatticeHit),
    NoMatch,
    Undecidable(UndecidableReason),
}

/// Combined PRNG + lattice scan result for a single column.
#[derive(Clone, Debug)]
pub struct ColumnScanResult {
    pub col_idx: u32,
    pub sheet_idx: u32,
    pub prng: ColumnMatchOutcome,
    pub lattices: Vec<LatticeOutcome>,
}

/// Compact CSR Lehmer-indexed precomputed bank of open-verifiable PRNG streams.
#[derive(Debug)]
pub struct SeedBankIndex {
    stream_len: usize,
    meta: Vec<StreamMeta>,
    /// Flat row-major storage: `meta.len() * stream_len` `f64` values.
    streams: Vec<f64>,
    /// CSR bucket offsets of length `LEHMER_FACTORIAL + 1` (`5,041`).
    bucket_offsets: Vec<u32>,
    /// Stream IDs sorted by Lehmer code of `stream[0..7]`.
    bucket_entries: Vec<u32>,
}

impl SeedBankIndex {
    /// Builds a Lehmer-indexed seed bank for the configured open-verifiable engines and seeds.
    #[must_use]
    pub fn build(config: SeedBankConfig) -> Self {
        let stream_len = config.stream_len.max(MIN_COLUMN_LEN);
        let open_engines: Vec<(PrngEngineId, StreamDist)> = config
            .engines
            .into_iter()
            .filter(|(e, _)| e.is_verified_open())
            .collect();

        let cap = open_engines.len().saturating_mul(config.seeds.len());
        let mut meta = Vec::with_capacity(cap);
        let mut streams = Vec::with_capacity(cap.saturating_mul(stream_len));
        let mut codes = Vec::with_capacity(cap);
        let mut scratch = vec![0.0_f64; stream_len];

        for &(engine, dist) in &open_engines {
            for &seed in &config.seeds {
                if generate_stream_into(engine, dist, seed, &mut scratch).is_err() {
                    continue;
                }
                let prefix = [
                    scratch[0], scratch[1], scratch[2], scratch[3], scratch[4], scratch[5],
                    scratch[6],
                ];
                let code = lehmer_code_7(&prefix);
                meta.push(StreamMeta { engine, dist, seed });
                streams.extend_from_slice(&scratch);
                codes.push(code);
            }
        }

        // Build compact CSR bucket index over 0..5040
        let mut counts = vec![0u32; LEHMER_FACTORIAL];
        for &code in &codes {
            let idx = usize::from(code);
            if idx < LEHMER_FACTORIAL {
                counts[idx] = counts[idx].saturating_add(1);
            }
        }
        let mut bucket_offsets = vec![0u32; LEHMER_FACTORIAL + 1];
        let mut acc = 0u32;
        for i in 0..LEHMER_FACTORIAL {
            bucket_offsets[i] = acc;
            acc = acc.saturating_add(counts[i]);
        }
        bucket_offsets[LEHMER_FACTORIAL] = acc;

        let mut cursor = bucket_offsets[..LEHMER_FACTORIAL].to_vec();
        let mut bucket_entries = vec![0u32; codes.len()];
        for (sid, &code) in codes.iter().enumerate() {
            let b = usize::from(code);
            if b < LEHMER_FACTORIAL {
                let pos = cursor[b] as usize;
                if pos < bucket_entries.len() {
                    bucket_entries[pos] = sid as u32;
                }
                cursor[b] = cursor[b].saturating_add(1);
            }
        }

        Self {
            stream_len,
            meta,
            streams,
            bucket_offsets,
            bucket_entries,
        }
    }

    /// Returns a process-wide cached default seed bank (`OnceLock`).
    #[must_use]
    pub fn default_bank() -> &'static Self {
        static BANK: OnceLock<SeedBankIndex> = OnceLock::new();
        BANK.get_or_init(|| Self::build(SeedBankConfig::default()))
    }

    #[must_use]
    pub fn num_streams(&self) -> usize {
        self.meta.len()
    }

    #[must_use]
    pub const fn stream_len(&self) -> usize {
        self.stream_len
    }

    #[must_use]
    pub fn bucket_len(&self, lehmer_code: usize) -> usize {
        if lehmer_code >= LEHMER_FACTORIAL {
            return 0;
        }
        (self.bucket_offsets[lehmer_code + 1] - self.bucket_offsets[lehmer_code]) as usize
    }

    fn stream_slice(&self, sid: usize, offset: usize, len: usize) -> Option<&[f64]> {
        let end = offset.checked_add(len)?;
        if end > self.stream_len || sid >= self.meta.len() {
            return None;
        }
        let base = sid.checked_mul(self.stream_len)?;
        self.streams.get(base + offset..base + end)
    }

    /// Matches a single numeric column at offset `0` using the Lehmer CSR index,
    /// SNR-adaptive correlation gate, exact 2D affine rounding-box verification,
    /// and multiple-testing collision bound `p_per_col < 1e-15`.
    #[must_use]
    pub fn match_column(&self, col: &NumericColumn) -> ColumnMatchOutcome {
        let prep = match prepare_column(col, self.stream_len) {
            Ok(p) => p,
            Err(reason) => return ColumnMatchOutcome::Undecidable(reason),
        };
        let n = prep.n;
        if n < MIN_COLUMN_LEN {
            return ColumnMatchOutcome::Undecidable(UndecidableReason::InsufficientLengthOrPrecision);
        }

        let x7 = [
            col.values[0],
            col.values[1],
            col.values[2],
            col.values[3],
            col.values[4],
            col.values[5],
            col.values[6],
        ];
        let h7 = [
            prep.half_widths[0],
            prep.half_widths[1],
            prep.half_widths[2],
            prep.half_widths[3],
            prep.half_widths[4],
            prep.half_widths[5],
            prep.half_widths[6],
        ];

        let mut buckets = Vec::with_capacity(8);
        enumerate_tie_lehmer_codes(&x7, &h7, &mut buckets);
        buckets.sort_unstable();
        buckets.dedup();

        let num_hypotheses = (self.meta.len().max(1)) as f64;
        let mut hits = Vec::new();
        for code in buckets {
            let b = usize::from(code);
            if b >= LEHMER_FACTORIAL {
                continue;
            }
            let lo = self.bucket_offsets[b] as usize;
            let hi = self.bucket_offsets[b + 1] as usize;
            for &sid_u32 in &self.bucket_entries[lo..hi] {
                let sid = sid_u32 as usize;
                let Some(g) = self.stream_slice(sid, 0, n) else {
                    continue;
                };
                if let Some(hit) = evaluate_candidate(
                    self.meta[sid],
                    g,
                    &col.values[..n],
                    &prep,
                    0,
                    num_hypotheses,
                    false,
                    col.is_simulation_labeled,
                ) {
                    hits.push(hit);
                }
            }
        }

        if hits.is_empty() {
            ColumnMatchOutcome::NoMatch
        } else {
            hits.sort_by(|a, b| a.p_per_col.total_cmp(&b.p_per_col));
            ColumnMatchOutcome::Matched(hits)
        }
    }

    /// Scans a sequence of columns with both offset-0 Lehmer lookup, chained multi-column
    /// offset continuation (`k = n_1, n_1 + n_2, ...`), and precision-gated lattice checks.
    #[must_use]
    pub fn scan_columns(&self, cols: &[NumericColumn]) -> Vec<ColumnScanResult> {
        // Active chained continuations per sheet: (sheet_idx, sid, next_offset)
        let mut active_chains: Vec<(u32, usize, usize)> = Vec::new();
        let mut results = Vec::with_capacity(cols.len());

        for col in cols {
            let lattices = check_lattices(col);
            let mut prng = self.match_column(col);

            // If offset-0 didn't match, try chained continuation offsets from earlier matched columns on the same sheet
            if matches!(prng, ColumnMatchOutcome::NoMatch) {
                let sheet_chain_count = active_chains
                    .iter()
                    .filter(|&&(s, _, _)| s == col.sheet_idx)
                    .count();
                let num_chained_hypotheses =
                    self.meta.len().saturating_add(sheet_chain_count).max(1) as f64;
                let mut chained_hits = Vec::new();
                let mut next_links = Vec::new();

                for &(chain_sheet, sid, next_off) in &active_chains {
                    if chain_sheet != col.sheet_idx {
                        continue;
                    }
                    let avail = self.stream_len.saturating_sub(next_off);
                    if avail < MIN_COLUMN_LEN {
                        continue;
                    }
                    let Ok(prep) = prepare_column(col, avail) else {
                        continue;
                    };
                    let n = prep.n;
                    let Some(g) = self.stream_slice(sid, next_off, n) else {
                        continue;
                    };
                    if let Some(hit) = evaluate_candidate(
                        self.meta[sid],
                        g,
                        &col.values[..n],
                        &prep,
                        next_off as u32,
                        num_chained_hypotheses,
                        true,
                        col.is_simulation_labeled,
                    ) {
                        chained_hits.push(hit);
                        let adv = next_off.saturating_add(n);
                        if adv + MIN_COLUMN_LEN <= self.stream_len {
                            next_links.push((chain_sheet, sid, adv));
                        }
                    }
                }

                if !chained_hits.is_empty() {
                    chained_hits.sort_by(|a, b| a.p_per_col.total_cmp(&b.p_per_col));
                    prng = ColumnMatchOutcome::Matched(chained_hits);
                    for link in next_links {
                        push_active_chain(&mut active_chains, link);
                    }
                }
            } else if let ColumnMatchOutcome::Matched(ref hits) = prng {
                for hit in hits {
                    if let Some(sid) = self.find_stream_id(hit.engine, hit.dist, hit.seed) {
                        let next_off = (hit.offset as usize).saturating_add(hit.len as usize);
                        if next_off + MIN_COLUMN_LEN <= self.stream_len {
                            push_active_chain(&mut active_chains, (col.sheet_idx, sid, next_off));
                        }
                    }
                }
            }

            results.push(ColumnScanResult {
                col_idx: col.col_idx,
                sheet_idx: col.sheet_idx,
                prng,
                lattices,
            });
        }

        results
    }

    fn find_stream_id(&self, engine: PrngEngineId, dist: StreamDist, seed: u64) -> Option<usize> {
        self.meta
            .iter()
            .position(|m| m.engine == engine && m.dist == dist && m.seed == seed)
    }
}

// ============================================================================
// Lehmer Code (K = 7) & Exact Interval-Poset Linear Extensions
// ============================================================================

/// Computes the exact Lehmer code (`0..5040`) of the stable rank order of 7 floats.
///
/// Strictly invariant under positive affine maps `x -> a * x + b` (`a > 0`).
#[must_use]
pub fn lehmer_code_7(vals: &[f64; LEHMER_K]) -> u16 {
    let mut order = [0usize, 1, 2, 3, 4, 5, 6];
    // Insertion sort (stable, zero allocation)
    for i in 1..LEHMER_K {
        let cur = order[i];
        let v = vals[cur];
        let mut j = i;
        while j > 0 && vals[order[j - 1]].total_cmp(&v).is_gt() {
            order[j] = order[j - 1];
            j -= 1;
        }
        order[j] = cur;
    }
    let mut ranks = [0u8; LEHMER_K];
    for (rank, &idx) in order.iter().enumerate() {
        ranks[idx] = rank as u8;
    }
    lehmer_code_from_ranks(&ranks)
}

#[inline]
fn lehmer_code_from_ranks(ranks: &[u8; LEHMER_K]) -> u16 {
    let mut code: u16 = 0;
    for i in 0..LEHMER_K {
        let mut smaller = 0u16;
        for j in (i + 1)..LEHMER_K {
            if ranks[j] < ranks[i] {
                smaller += 1;
            }
        }
        code = code * ((LEHMER_K - i) as u16) + smaller;
    }
    code
}

/// Enumerates all Lehmer codes consistent with the rounding-interval poset
/// `[x_i - h_i, x_i + h_i]` under strictly positive scaling (`a > 0`), capped at `MAX_TIE_BUCKETS`.
fn enumerate_tie_lehmer_codes(x: &[f64; LEHMER_K], h: &[f64; LEHMER_K], out: &mut Vec<u16>) {
    let mut must_precede = [0u8; LEHMER_K];
    for u in 0..LEHMER_K {
        let hi_u = x[u] + h[u];
        for v in 0..LEHMER_K {
            if u == v {
                continue;
            }
            let lo_v = x[v] - h[v];
            let eps = 1e-12 * (h[u] + h[v] + x[u].abs() + x[v].abs());
            if hi_u + eps < lo_v {
                must_precede[v] |= 1u8 << u;
            }
        }
    }

    let mut order = [0usize; LEHMER_K];
    dfs_linear_extensions(0, 0, &must_precede, &mut order, out);
}

fn dfs_linear_extensions(
    depth: usize,
    used_mask: u8,
    must_precede: &[u8; LEHMER_K],
    order: &mut [usize; LEHMER_K],
    out: &mut Vec<u16>,
) {
    if out.len() >= MAX_TIE_BUCKETS {
        return;
    }
    if depth == LEHMER_K {
        let mut ranks = [0u8; LEHMER_K];
        for (rank, &idx) in order.iter().enumerate() {
            ranks[idx] = rank as u8;
        }
        out.push(lehmer_code_from_ranks(&ranks));
        return;
    }
    let remaining = !used_mask;
    for v in 0..LEHMER_K {
        let bit = 1u8 << v;
        if (used_mask & bit) == 0 && (must_precede[v] & remaining) == 0 {
            order[depth] = v;
            dfs_linear_extensions(depth + 1, used_mask | bit, must_precede, order, out);
            if out.len() >= MAX_TIE_BUCKETS {
                return;
            }
        }
    }
}

// ============================================================================
// SNR Gate, Column Preparation, Affine-Box Verification & Beta Tail
// ============================================================================

/// Computes the SNR-adaptive minimum Pearson `r` threshold `1 - 1.5 / (2 * rho^2)`
/// clamped below `1.0 - 1e-11` so machine-precision floats do not fail due to 1-ULP drift.
#[must_use]
pub fn r_min_for_snr(rho: f64) -> f64 {
    if !rho.is_finite() || rho <= 1.0 {
        return 0.5;
    }
    let raw = 1.0 - 1.5 / (2.0 * rho * rho);
    raw.clamp(0.5, 1.0 - 1e-11)
}

struct PreparedColumn {
    n: usize,
    mean_x: f64,
    ss_x: f64,
    r_min: f64,
    info_bits: f64,
    half_widths: Vec<f64>,
}

fn is_monotone(vals: &[f64]) -> bool {
    let non_dec = vals.windows(2).all(|w| w[0] <= w[1]);
    let non_inc = vals.windows(2).all(|w| w[0] >= w[1]);
    non_dec || non_inc
}

fn push_active_chain(chains: &mut Vec<(u32, usize, usize)>, item: (u32, usize, usize)) {
    if chains.contains(&item) {
        return;
    }
    let sheet_count = chains.iter().filter(|&&(s, _, _)| s == item.0).count();
    if sheet_count >= MAX_ACTIVE_CHAINS_PER_SHEET {
        return;
    }
    chains.push(item);
}

fn prepare_column(col: &NumericColumn, max_len: usize) -> Result<PreparedColumn, UndecidableReason> {
    if col.values.len() != col.precision_exps.len() {
        return Err(UndecidableReason::InsufficientLengthOrPrecision);
    }
    let n = col.values.len().min(max_len);
    if n < MIN_COLUMN_LEN {
        return Err(UndecidableReason::InsufficientLengthOrPrecision);
    }
    let vals = &col.values[..n];
    let precs = &col.precision_exps[..n];

    if vals.iter().any(|v| !v.is_finite()) {
        return Err(UndecidableReason::NumericOverflow);
    }
    if precs.contains(&UNKNOWN_PRECISION_EXP) {
        return Err(UndecidableReason::UnknownPrecision);
    }
    if is_monotone(vals) {
        return Err(UndecidableReason::InsufficientLengthOrPrecision);
    }

    let mut min_v = f64::INFINITY;
    let mut max_v = f64::NEG_INFINITY;
    let mut sum_x = 0.0_f64;
    for &v in vals {
        if v < min_v {
            min_v = v;
        }
        if v > max_v {
            max_v = v;
        }
        sum_x += v;
    }
    let range = max_v - min_v;
    if range <= 0.0 || !range.is_finite() {
        return Err(UndecidableReason::InsufficientLengthOrPrecision);
    }

    let mean_x = sum_x / (n as f64);
    let mut ss_x = 0.0_f64;
    for &v in vals {
        let d = v - mean_x;
        ss_x += d * d;
    }
    let sd_x = (ss_x / ((n - 1) as f64)).sqrt();
    if sd_x <= 0.0 || !sd_x.is_finite() {
        return Err(UndecidableReason::InsufficientLengthOrPrecision);
    }

    let mut half_widths = Vec::with_capacity(n);
    let mut max_h = 0.0_f64;
    let mut info_bits = 0.0_f64;
    for &prec in precs {
        let step = 10.0_f64.powi(i32::from(prec));
        if !step.is_finite() || step <= 0.0 {
            return Err(UndecidableReason::NumericOverflow);
        }
        let h = 0.5 * step;
        if h > max_h {
            max_h = h;
        }
        half_widths.push(h);
        let ratio = range / (2.0 * h);
        if ratio <= 1.0 {
            return Err(UndecidableReason::InsufficientLengthOrPrecision);
        }
        info_bits += ratio.log2();
    }

    if info_bits < MIN_INFO_BITS {
        return Err(UndecidableReason::InsufficientLengthOrPrecision);
    }

    let rho = sd_x / max_h;
    if rho <= 1.5 {
        return Err(UndecidableReason::InsufficientLengthOrPrecision);
    }
    let r_min = r_min_for_snr(rho);

    Ok(PreparedColumn {
        n,
        mean_x,
        ss_x,
        r_min,
        info_bits,
        half_widths,
    })
}

#[allow(clippy::too_many_arguments)]
fn evaluate_candidate(
    meta: StreamMeta,
    g: &[f64],
    x: &[f64],
    prep: &PreparedColumn,
    offset: u32,
    num_hypotheses: f64,
    is_chained: bool,
    is_simulation_labeled: bool,
) -> Option<PrngMatchHit> {
    let n = x.len();
    let nf = n as f64;
    let mut sum_g = 0.0_f64;
    for &gi in g {
        sum_g += gi;
    }
    let mean_g = sum_g / nf;
    let mut ss_g = 0.0_f64;
    let mut cov = 0.0_f64;
    for i in 0..n {
        let dg = g[i] - mean_g;
        let dx = x[i] - prep.mean_x;
        ss_g += dg * dg;
        cov += dg * dx;
    }
    if ss_g <= 0.0 || cov <= 0.0 {
        return None;
    }
    let r = cov / (ss_g * prep.ss_x).sqrt();
    if !r.is_finite() || r < prep.r_min {
        return None;
    }

    let a_ols = cov / ss_g;
    if a_ols <= 0.0 || !a_ols.is_finite() {
        return None;
    }

    // Exact 2D linear-feasibility rounding-box verification (a > 0)
    let (a_fit, b_fit, max_abs_err) = solve_affine_box(g, x, &prep.half_widths, a_ols)?;

    // Exact one-sided correlation tail probability: 0.5 * I_{1 - r^2}((n - 2) / 2, 1/2)
    let p_single = correlation_upper_tail_p(r, n);
    let p_per_col = (num_hypotheses * p_single).min(1.0);
    if p_per_col >= MAX_P_PER_COL {
        return None;
    }

    Some(PrngMatchHit {
        engine: meta.engine,
        dist: meta.dist,
        seed: meta.seed,
        offset,
        len: n as u32,
        affine_a: a_fit,
        affine_b: b_fit,
        pearson_r: r,
        r_min: prep.r_min,
        info_bits: prep.info_bits,
        max_abs_err,
        p_single,
        p_per_col,
        is_chained,
        is_simulation_labeled,
    })
}

/// Checks whether there exists `(a > 0, b)` such that `|x_i - (a * g_i + b)| <= h_i + eps_i`
/// for all `i = 0..n`. Returns `Some((a_fit, b_fit, max_abs_err))` when feasible.
fn solve_affine_box(g: &[f64], x: &[f64], h: &[f64], a_ols: f64) -> Option<(f64, f64, f64)> {
    let n = x.len();
    let prefix_n = n.min(128);
    let mut a_lo = 0.0_f64;
    let mut a_hi = f64::INFINITY;

    for i in 0..prefix_n {
        let eps_i = 1e-11 * (h[i] + x[i].abs());
        let lo_i = x[i] - h[i] - eps_i;
        let hi_i = x[i] + h[i] + eps_i;
        for j in (i + 1)..prefix_n {
            let eps_j = 1e-11 * (h[j] + x[j].abs());
            let lo_j = x[j] - h[j] - eps_j;
            let hi_j = x[j] + h[j] + eps_j;
            let dg = g[j] - g[i];
            if dg > 1e-15 {
                let u = (hi_j - lo_i) / dg;
                let l = (lo_j - hi_i) / dg;
                if u < a_hi {
                    a_hi = u;
                }
                if l > a_lo {
                    a_lo = l;
                }
            } else if dg < -1e-15 {
                let ndg = -dg;
                let l = (lo_i - hi_j) / ndg;
                let u = (hi_i - lo_j) / ndg;
                if l > a_lo {
                    a_lo = l;
                }
                if u < a_hi {
                    a_hi = u;
                }
            } else if lo_i > hi_j || lo_j > hi_i {
                return None;
            }
            if a_lo > a_hi {
                return None;
            }
        }
    }

    let lo_pos = a_lo.max(f64::MIN_POSITIVE);
    if lo_pos > a_hi || !lo_pos.is_finite() || !a_hi.is_finite() {
        return None;
    }

    // Refine `a` over full slice `0..n` when `n > 128` via exact convex subgradient bisection
    let a_fit = if n <= 128 {
        if a_ols >= lo_pos && a_ols <= a_hi {
            a_ols
        } else {
            0.5 * (lo_pos + a_hi)
        }
    } else {
        let mut lo = lo_pos;
        let mut hi = a_hi;
        let mut best_a = a_ols.clamp(lo, hi);
        for _ in 0..64 {
            let (gap, subgrad) = b_interval_gap(g, x, h, best_a);
            if gap <= 0.0 {
                break;
            }
            if subgrad < 0.0 {
                lo = best_a;
            } else if subgrad > 0.0 {
                hi = best_a;
            } else {
                return None;
            }
            if lo > hi {
                return None;
            }
            best_a = 0.5 * (lo + hi);
        }
        best_a
    };

    let mut b_lo = f64::NEG_INFINITY;
    let mut b_hi = f64::INFINITY;
    for i in 0..n {
        let eps_i = 1e-11 * (h[i] + x[i].abs());
        let lo_i = (x[i] - h[i] - eps_i) - a_fit * g[i];
        let hi_i = (x[i] + h[i] + eps_i) - a_fit * g[i];
        if lo_i > b_lo {
            b_lo = lo_i;
        }
        if hi_i < b_hi {
            b_hi = hi_i;
        }
    }
    if b_lo > b_hi || !b_lo.is_finite() || !b_hi.is_finite() {
        return None;
    }
    let b_fit = 0.5 * (b_lo + b_hi);
    let mut max_abs_err = 0.0_f64;
    for i in 0..n {
        let err = (x[i] - (a_fit * g[i] + b_fit)).abs();
        let eps_i = 1e-10 * (h[i] + x[i].abs());
        if err > h[i] + eps_i {
            return None;
        }
        if err > max_abs_err {
            max_abs_err = err;
        }
    }
    Some((a_fit, b_fit, max_abs_err))
}

fn b_interval_gap(g: &[f64], x: &[f64], h: &[f64], a: f64) -> (f64, f64) {
    let mut max_lo = f64::NEG_INFINITY;
    let mut g_at_max_lo = 0.0_f64;
    let mut min_hi = f64::INFINITY;
    let mut g_at_min_hi = 0.0_f64;
    for i in 0..x.len() {
        let eps_i = 1e-11 * (h[i] + x[i].abs());
        let lo_i = (x[i] - h[i] - eps_i) - a * g[i];
        let hi_i = (x[i] + h[i] + eps_i) - a * g[i];
        if lo_i > max_lo {
            max_lo = lo_i;
            g_at_max_lo = g[i];
        }
        if hi_i < min_hi {
            min_hi = hi_i;
            g_at_min_hi = g[i];
        }
    }
    // Derivative of (max_lo - min_hi) w.r.t. a is (-g_at_max_lo) - (-g_at_min_hi)
    (max_lo - min_hi, g_at_min_hi - g_at_max_lo)
}

/// Exact one-sided null probability `P(R >= r)` for `n` isotropic draws (`df = n - 2`):
/// `0.5 * I_{1 - r^2}((n - 2)/2, 1/2)`.
fn correlation_upper_tail_p(r: f64, n: usize) -> f64 {
    if n <= 2 || r <= 0.0 {
        return 0.5;
    }
    if r >= 1.0 {
        return 0.0;
    }
    let x = (1.0 - r * r).clamp(0.0, 1.0);
    if x == 0.0 {
        return 0.0;
    }
    let a = 0.5 * ((n - 2) as f64);
    if x <= 0.5 {
        let log_beta = libm::lgamma(a) + libm::lgamma(0.5) - libm::lgamma(a + 0.5);
        let log_pref = a * x.ln() - log_beta;
        let pref = log_pref.exp();
        if pref == 0.0 {
            return 0.0;
        }
        let mut sum = 0.0_f64;
        let mut coeff = 1.0_f64;
        let mut xpow = 1.0_f64;
        for k in 0..256 {
            let kf = k as f64;
            let term = coeff * xpow / (a + kf);
            sum += term;
            if term <= sum * 1e-16 {
                break;
            }
            coeff *= (kf + 0.5) / (kf + 1.0);
            xpow *= x;
        }
        (0.5 * pref * sum).clamp(0.0, 0.5)
    } else {
        (0.5 * statrs::function::beta::beta_reg(a, 0.5, x)).clamp(0.0, 0.5)
    }
}

// ============================================================================
// Precision-Gated Rational Lattice Checks (`1/32767` & `1/2^24`)
// ============================================================================

/// Evaluates precision-gated `msvcrt` (`1/32767`, `d >= 6`) and Excel VBA (`1/2^24`, `d >= 9`)
/// rational lattice checks on `col`.
#[must_use]
pub fn check_lattices(col: &NumericColumn) -> Vec<LatticeOutcome> {
    vec![
        check_single_lattice(col, LatticeKind::Msvcrt15, 32_767, LATTICE_MSVCRT_MAX_PREC_EXP),
        check_single_lattice(
            col,
            LatticeKind::ExcelVba24,
            16_777_216,
            LATTICE_VBA24_MAX_PREC_EXP,
        ),
    ]
}

fn check_single_lattice(
    col: &NumericColumn,
    kind: LatticeKind,
    modulus: u32,
    max_prec_exp: i16,
) -> LatticeOutcome {
    let n = col.values.len();
    if n < MIN_COLUMN_LEN || col.precision_exps.len() != n {
        return LatticeOutcome::Undecidable(UndecidableReason::InsufficientLengthOrPrecision);
    }
    if col.values.iter().any(|v| !v.is_finite()) {
        return LatticeOutcome::Undecidable(UndecidableReason::NumericOverflow);
    }
    if col.precision_exps.contains(&UNKNOWN_PRECISION_EXP) {
        return LatticeOutcome::Undecidable(UndecidableReason::UnknownPrecision);
    }
    // Strict precision gate: skip cleanly if ANY element is coarser than required precision
    let worst_prec = col.precision_exps.iter().copied().max().unwrap_or(0);
    if worst_prec > max_prec_exp {
        return LatticeOutcome::Undecidable(UndecidableReason::InsufficientLengthOrPrecision);
    }
    if is_monotone(&col.values) {
        return LatticeOutcome::NoMatch;
    }

    // All values must lie in [0, 1] and carry non-trivial fractional diversity
    if col.values.iter().any(|&v| !(0.0..=1.0).contains(&v)) {
        return LatticeOutcome::NoMatch;
    }

    // IEEE-754 float32 in [0.5, 1.0] has spacing 2^-24, identically hitting the VBA 1/2^24 lattice.
    // Require at least one value strictly in (0.0, 0.5) to rule out float32 probabilities/AUROCs.
    if matches!(kind, LatticeKind::ExcelVba24)
        && !col.values.iter().any(|&v| v > 0.0 && v < 0.5)
    {
        return LatticeOutcome::NoMatch;
    }

    // Guard against coarse decimals or clean dyadic fractions (e.g., 0.25, 0.5, 0.125)
    let mut non_coarse_count = 0usize;
    let mut non_dyadic_count = 0usize;
    for &v in &col.values {
        if (v * 100.0 - (v * 100.0).round()).abs() > 1e-7 {
            non_coarse_count += 1;
        }
        if (v * 4096.0 - (v * 4096.0).round()).abs() > 1e-7 {
            non_dyadic_count += 1;
        }
    }
    if non_coarse_count < n / 2 {
        return LatticeOutcome::NoMatch;
    }
    if matches!(kind, LatticeKind::ExcelVba24) && non_dyadic_count < n / 2 {
        return LatticeOutcome::NoMatch;
    }

    let m_f = f64::from(modulus);
    let m_u64 = u64::from(modulus);
    let mut max_abs_err = 0.0_f64;
    let mut log_p = 0.0_f64;
    let mut is_exact = true;
    let mut ks = Vec::with_capacity(n);

    for (&v, &prec) in col.values.iter().zip(&col.precision_exps) {
        let step = 10.0_f64.powi(i32::from(prec));
        let h = 0.5 * step;
        let k_f = (v * m_f).round();
        let grid_val = k_f / m_f;
        let err = (v - grid_val).abs();
        if err > h + 1e-12 {
            return LatticeOutcome::NoMatch;
        }
        if err > 1e-12 {
            is_exact = false;
        }
        if err > max_abs_err {
            max_abs_err = err;
        }
        // Sound acceptance-box width: 2 * (h + 1e-12) = step + 2e-12
        let q = (m_f * (step + 2e-12)).min(1.0);
        if q >= 1.0 {
            return LatticeOutcome::Undecidable(UndecidableReason::InsufficientLengthOrPrecision);
        }
        log_p += q.ln();
        ks.push(k_f as u64);
    }

    // Primitivity check: eliminate sub-lattices (e.g. k/7, k/31, k/151 on 32767 = 7*31*151;
    // k/2^14, k/2^15, k/2^16 on 2^24) via gcd(k_i, m) == 1 AND gcd(|k_i - k_0|, m) == 1.
    let mut g_abs = m_u64;
    let mut g_diff = m_u64;
    let k0 = ks[0];
    for &k in &ks {
        g_abs = gcd_u64(g_abs, k);
        g_diff = gcd_u64(g_diff, k.abs_diff(k0));
    }
    if g_abs != 1 || g_diff != 1 {
        return LatticeOutcome::NoMatch;
    }

    let p_value = log_p.exp();
    if p_value >= LATTICE_MAX_P {
        return LatticeOutcome::NoMatch;
    }

    let is_lcg_verified = verify_lcg_recurrence(kind, &ks);

    LatticeOutcome::Matched(LatticeHit {
        kind,
        col_idx: col.col_idx,
        sheet_idx: col.sheet_idx,
        modulus,
        len: n as u32,
        max_prec_exp: worst_prec,
        max_abs_err,
        p_value,
        is_exact,
        is_lcg_verified,
        is_simulation_labeled: col.is_simulation_labeled,
    })
}

fn gcd_u64(mut a: u64, mut b: u64) -> u64 {
    while b != 0 {
        let t = a % b;
        a = b;
        b = t;
    }
    a
}

/// Verifies whether consecutive lattice numerators `ks` satisfy the exact LCG recurrence.
fn verify_lcg_recurrence(kind: LatticeKind, ks: &[u64]) -> bool {
    if ks.len() < MIN_COLUMN_LEN {
        return false;
    }
    match kind {
        LatticeKind::ExcelVba24 => {
            for w in ks.windows(2) {
                let next = w[0]
                    .wrapping_mul(1_140_671_485)
                    .wrapping_add(12_820_163)
                    & 0x00FF_FFFF;
                if next != w[1] {
                    return false;
                }
            }
            true
        }
        LatticeKind::Msvcrt15 => {
            // In msvcrt, output is bits 16..=30; bit 31 never affects bits 0..=30 under mod 2^32.
            // Exhaustively test all 65,536 possible low-16-bit states for k_0.
            let k0 = (ks[0] as u32) & 0x7FFF;
            for lo16 in 0u32..=0xFFFF {
                let mut state = (k0 << 16) | lo16;
                let mut ok = true;
                for &expected in &ks[1..] {
                    state = state.wrapping_mul(214_013).wrapping_add(2_531_011);
                    if u64::from((state >> 16) & 0x7FFF) != expected {
                        ok = false;
                        break;
                    }
                }
                if ok {
                    return true;
                }
            }
            false
        }
    }
}
