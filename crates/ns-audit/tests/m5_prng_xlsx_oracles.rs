//! Direct Tier 4–7 adversarial oracles for Wave 4 Milestone M5 (`ns-audit::prng`).
//!
//! Covers:
//! 1. Bit-exact golden stream verification across all open-verifiable PRNG engines
//!    plus Tenet #2 honesty (`UnverifiedProprietary`) for proprietary Ziggurat engines.
//! 2. Lehmer-code `K = 7` bijection & positive-affine invariance + SNR-adaptive
//!    affine-rounded recovery (`> 99%` recall at `d = 1, σ = 1.0` and `d = 2, σ = 0.1`)
//!    + chained multi-column offset recovery.
//! 3. Null-distribution collision oracle (`10,000` random Gaussian columns at `n = 12` -> `0` FPs).
//! 4. Anti-FP guards: monotone/sorted rejection, low-info/short rejection, and precision-gated
//!    `1/32767` (`d >= 6`) & `1/2^24` (`d >= 9`) lattices.
//! 5. Authentic `openpyxl` `.xlsx` scanning: sparse `XFD1048576` O(1) RAM, `xl/calcChain.xml`,
//!    `veryHidden` sheets, live `RAND()`/`RANDBETWEEN()`, precision-masking `styles.xml`
//!    (ALL strictly `AdvisoryReview`, `0` `DeterministicViolation`s), plus planted NumPy seed-42
//!    `.xlsx` & `.csv`/`.tsv` detection.
//! 6. Hardened `.xlsx` security oracles: XXE `<!DOCTYPE` rejection, zip-bomb ratio `> 100`
//!    rejection, streaming byte-cap rejection, XML depth `> 64` rejection, and entry-count cap.

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use std::io::{Cursor, Write};
use std::path::PathBuf;
use std::process::Command;
use std::time::Instant;

use ns_audit::prng::engines::{PrngEngineError, StreamDist, generate_stream};
use ns_audit::prng::matcher::{
    ColumnMatchOutcome, LEHMER_FACTORIAL, LatticeKind, LatticeOutcome, NumericColumn,
    SeedBankConfig, SeedBankIndex, check_lattices, lehmer_code_7, r_min_for_snr,
};
use ns_audit::prng::xlsx::{
    CellValue, SheetVisibility, VolatileKind, XlsxError, XlsxLimits, scan_xlsx_bytes,
    scan_xlsx_bytes_with_limits,
};
use ns_audit::prng::{
    DETECTOR_PRNG_CHAINED_OFFSET, DETECTOR_PRNG_LATTICE_MSVCRT15, DETECTOR_PRNG_LATTICE_VBA24,
    DETECTOR_PRNG_SEED_MATCH, DETECTOR_XLSX_CALC_CHAIN, DETECTOR_XLSX_HIDDEN_SHEET,
    DETECTOR_XLSX_PRECISION_MASK, DETECTOR_XLSX_VOLATILE_RAND, audit_csv_bytes,
    audit_prng_table_columns, audit_xlsx_bytes,
};
use ns_core::ids::{DocId, PrngEngineId, RunId};
use ns_core::verdict::{EpistemicClass, UndecidableReason, VerdictKind};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

fn round_decimals(v: f64, d: u32) -> f64 {
    let scale = 10.0_f64.powi(d as i32);
    (v * scale).round() / scale
}

fn fixture_goldens_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("prng_goldens.tsv")
}

fn map_golden_key(key: &str) -> (PrngEngineId, StreamDist) {
    match key {
        "python_mt19937_uniform" => (PrngEngineId::PythonMt19937BoxMuller, StreamDist::Uniform),
        "python_mt19937_normal" => (PrngEngineId::PythonMt19937BoxMuller, StreamDist::Normal),
        "numpy_legacy_mt19937_uniform" => (PrngEngineId::NumpyMt19937Polar, StreamDist::Uniform),
        "numpy_legacy_mt19937_normal" => (PrngEngineId::NumpyMt19937Polar, StreamDist::Normal),
        "matlab_mt19937_uniform" => (PrngEngineId::MatlabMt19937Uniform, StreamDist::Uniform),
        "numpy_pcg64_uniform" => (PrngEngineId::NumpyPcg64Ziggurat, StreamDist::Uniform),
        "numpy_pcg64_normal" => (PrngEngineId::NumpyPcg64Ziggurat, StreamDist::Normal),
        "r_mt19937_uniform" => (PrngEngineId::RMt19937Inversion, StreamDist::Uniform),
        "r_mt19937_normal" => (PrngEngineId::RMt19937Inversion, StreamDist::Normal),
        "julia_xoshiro256pp_uniform" => {
            (PrngEngineId::JuliaXoshiro256ppZiggurat, StreamDist::Uniform)
        }
        "glibc_rand_uniform" => (PrngEngineId::GlibcRand, StreamDist::Uniform),
        "msvcrt_lcg15_uniform" => (PrngEngineId::MsvcrtLcg15, StreamDist::Uniform),
        "java_lcg48_uniform" => (PrngEngineId::JavaLcg48, StreamDist::Uniform),
        "java_lcg48_normal" => (PrngEngineId::JavaLcg48, StreamDist::Normal),
        "excel_vba_lcg24_uniform" => (PrngEngineId::ExcelVbaLcg24, StreamDist::Uniform),
        other => panic!("unexpected golden engine key: {other}"),
    }
}

// ============================================================================
// Oracle 1: Bit-Exact Golden Streams + Proprietary Honesty Rule
// ============================================================================

#[test]
fn oracle_bit_exact_golden_streams_and_proprietary_honesty() {
    let raw = std::fs::read_to_string(fixture_goldens_path())
        .expect("prng_goldens.tsv fixture must exist");
    let mut verified_rows = 0usize;

    for (line_no, line) in raw.lines().enumerate() {
        if line_no == 0 || line.trim().is_empty() {
            continue;
        }
        let mut parts = line.split('\t');
        let key = parts.next().expect("engine_key");
        let seed: u64 = parts.next().expect("seed").parse().expect("u64 seed");
        let expected: Vec<f64> = parts
            .next()
            .expect("values")
            .split(',')
            .map(|s| s.parse::<f64>().expect("f64 value"))
            .collect();
        assert_eq!(expected.len(), 16);

        let (engine, dist) = map_golden_key(key);
        assert!(engine.is_verified_open());
        let got = generate_stream(engine, dist, seed, expected.len())
            .expect("open engine must generate stream");
        assert_eq!(got.len(), expected.len());

        let max_err = got
            .iter()
            .zip(&expected)
            .map(|(a, b)| (a - b).abs())
            .fold(0.0_f64, f64::max);
        let tol = match (engine, dist) {
            (PrngEngineId::NumpyPcg64Ziggurat, StreamDist::Normal)
            | (PrngEngineId::RMt19937Inversion, StreamDist::Normal) => 2e-15,
            (_, StreamDist::Normal) => 1e-14,
            (_, StreamDist::Uniform) => 1e-15,
        };
        assert!(
            max_err <= tol,
            "golden mismatch for {key} seed={seed}: max_err={max_err:.3e} > tol={tol:.3e}\ngot={got:?}\nexp={expected:?}"
        );
        verified_rows += 1;
    }
    assert_eq!(verified_rows, 75, "all 15 open streams x 5 seeds must pass");

    // MATLAB rng(0, 'twister') == NumPy RandomState(5489).random_sample()
    let matlab_0 = generate_stream(PrngEngineId::MatlabMt19937Uniform, StreamDist::Uniform, 0, 16)
        .expect("matlab uniform 0");
    let numpy_5489 = generate_stream(PrngEngineId::NumpyMt19937Polar, StreamDist::Uniform, 5489, 16)
        .expect("numpy uniform 5489");
    assert_eq!(matlab_0, numpy_5489);
    assert!((matlab_0[0] - 0.814_723_686_393_178_9).abs() < 1e-15);

    // PyTorch engines are open-source but pending local PyTorch golden calibration (Tenet #2 honesty)
    for eng in [
        PrngEngineId::PyTorchMt19937BoxMuller,
        PrngEngineId::PyTorchPhilox4x32BoxMuller,
    ] {
        for dist in [StreamDist::Uniform, StreamDist::Normal] {
            assert_eq!(
                generate_stream(eng, dist, 42, 16),
                Err(PrngEngineError::UnverifiedPendingGolden(eng))
            );
        }
    }

    // Tenet #2 Honesty Rule: proprietary Ziggurat/unverified engines MUST refuse to guess
    for prop in [
        PrngEngineId::MatlabMt19937ZigguratNormal,
        PrngEngineId::StataMt64ZigguratNormal,
        PrngEngineId::SpssMt19937Normal,
    ] {
        assert!(!prop.is_verified_open());
        assert_eq!(
            generate_stream(prop, StreamDist::Normal, 0, 16),
            Err(PrngEngineError::UnverifiedProprietary(prop))
        );
        assert_eq!(
            generate_stream(prop, StreamDist::Uniform, 0, 16),
            Err(PrngEngineError::UnverifiedProprietary(prop))
        );
    }
}

// ============================================================================
// Oracle 2: Lehmer Code Bijection, Affine + Rounded Recovery (>99% Recall)
//           & Chained Multi-Column Offset Recovery
// ============================================================================

#[test]
fn oracle_lehmer_bijection_and_affine_rounded_recovery_recall() {
    // Bijection over all 7! = 5040 permutations + positive-affine invariance
    let mut perm = [0usize, 1, 2, 3, 4, 5, 6];
    let mut seen = vec![false; LEHMER_FACTORIAL];
    let mut count = 0usize;
    loop {
        let vals: [f64; 7] = perm.map(|v| v as f64);
        let code = lehmer_code_7(&vals) as usize;
        assert!(code < LEHMER_FACTORIAL);
        assert!(!seen[code], "duplicate lehmer code {code}");
        seen[code] = true;

        // Positive affine map preserves Lehmer code
        let scaled = vals.map(|v| 3.7 * v - 12.4);
        assert_eq!(lehmer_code_7(&scaled) as usize, code);
        count += 1;

        // Next lexicographic permutation
        let mut i = 6usize;
        while i > 0 && perm[i - 1] >= perm[i] {
            i -= 1;
        }
        if i == 0 {
            break;
        }
        let mut j = 6usize;
        while perm[j] <= perm[i - 1] {
            j -= 1;
        }
        perm.swap(i - 1, j);
        perm[i..].reverse();
    }
    assert_eq!(count, LEHMER_FACTORIAL);

    // Check SNR threshold helper
    assert!((r_min_for_snr(20.0) - (1.0 - 1.5 / 800.0)).abs() < 1e-12);

    let bank = SeedBankIndex::default_bank();

    // Regime A: d = 1, sigma = 1.0, n = 20 across 100 planted seeds/engines -> > 99% recall
    let test_engines = [
        (PrngEngineId::NumpyPcg64Ziggurat, StreamDist::Normal),
        (PrngEngineId::NumpyMt19937Polar, StreamDist::Normal),
        (PrngEngineId::PythonMt19937BoxMuller, StreamDist::Normal),
        (PrngEngineId::RMt19937Inversion, StreamDist::Normal),
        (PrngEngineId::JavaLcg48, StreamDist::Normal),
    ];

    let mut found_d1 = 0usize;
    let total_d1 = 100usize;
    for trial in 0..total_d1 {
        let (eng, dist) = test_engines[trial % test_engines.len()];
        let seed = (trial as u64) + 1;
        let raw = generate_stream(eng, dist, seed, 20).expect("stream");
        let shift = 50.0 + (trial as f64) * 0.37;
        let values: Vec<f64> = raw.iter().map(|&g| round_decimals(shift + 1.0 * g, 1)).collect();
        let col = NumericColumn {
            col_idx: trial as u32,
            sheet_idx: 0,
            values,
            precision_exps: vec![-1; 20],
            is_simulation_labeled: false,
        };
        if let ColumnMatchOutcome::Matched(hits) = bank.match_column(&col)
            && hits
                .iter()
                .any(|h| h.engine == eng && h.dist == dist && h.seed == seed && h.offset == 0)
        {
            found_d1 += 1;
        }
    }
    assert!(
        found_d1 >= 99,
        "d=1, sigma=1.0 recall must be >= 99%: got {found_d1}/{total_d1}"
    );

    // Regime B: d = 2, sigma = 0.1, n = 20 across 100 planted seeds/engines -> > 99% recall
    let mut found_d2_s01 = 0usize;
    let total_d2_s01 = 100usize;
    for trial in 0..total_d2_s01 {
        let (eng, dist) = test_engines[trial % test_engines.len()];
        let seed = (trial as u64) + 101;
        let raw = generate_stream(eng, dist, seed, 20).expect("stream");
        let shift = 5.0 + (trial as f64) * 0.13;
        let values: Vec<f64> = raw.iter().map(|&g| round_decimals(shift + 0.1 * g, 2)).collect();
        let col = NumericColumn {
            col_idx: trial as u32,
            sheet_idx: 0,
            values,
            precision_exps: vec![-2; 20],
            is_simulation_labeled: false,
        };
        if let ColumnMatchOutcome::Matched(hits) = bank.match_column(&col)
            && hits
                .iter()
                .any(|h| h.engine == eng && h.dist == dist && h.seed == seed && h.offset == 0)
        {
            found_d2_s01 += 1;
        }
    }
    assert!(
        found_d2_s01 >= 99,
        "d=2, sigma=0.1 recall must be >= 99%: got {found_d2_s01}/{total_d2_s01}"
    );

    // Regime C: Uniform engines at n = 12, d = 3, affine a > 0
    for (eng, seed) in [
        (PrngEngineId::MatlabMt19937Uniform, 0u64),
        (PrngEngineId::PythonMt19937BoxMuller, 42),
        (PrngEngineId::NumpyPcg64Ziggurat, 12345),
        (PrngEngineId::JuliaXoshiro256ppZiggurat, 2024),
        (PrngEngineId::GlibcRand, 1),
    ] {
        let raw = generate_stream(eng, StreamDist::Uniform, seed, 12).expect("uniform stream");
        let values: Vec<f64> = raw
            .iter()
            .map(|&g| round_decimals(10.0 + 25.0 * g, 3))
            .collect();
        let col = NumericColumn {
            col_idx: 0,
            sheet_idx: 0,
            values,
            precision_exps: vec![-3; 12],
            is_simulation_labeled: false,
        };
        match bank.match_column(&col) {
            ColumnMatchOutcome::Matched(hits) => {
                assert!(
                    hits.iter().any(|h| h.engine == eng
                        && h.dist == StreamDist::Uniform
                        && h.seed == seed
                        && h.p_per_col < 1e-15),
                    "expected hit for {eng:?} seed={seed}, got {hits:?}"
                );
            }
            other => panic!("expected match for {eng:?} seed={seed}, got {other:?}"),
        }
    }

    // Chained multi-column offset recovery: col1 at 0..16, col2 at 16..32, col3 at 32..48
    let chained_stream =
        generate_stream(PrngEngineId::NumpyPcg64Ziggurat, StreamDist::Normal, 42, 48)
            .expect("chained stream");
    let cols = vec![
        NumericColumn {
            col_idx: 0,
            sheet_idx: 0,
            values: chained_stream[0..16]
                .iter()
                .map(|&g| round_decimals(100.0 + 5.0 * g, 2))
                .collect(),
            precision_exps: vec![-2; 16],
            is_simulation_labeled: false,
        },
        NumericColumn {
            col_idx: 1,
            sheet_idx: 0,
            values: chained_stream[16..32]
                .iter()
                .map(|&g| round_decimals(20.0 + 3.5 * g, 2))
                .collect(),
            precision_exps: vec![-2; 16],
            is_simulation_labeled: false,
        },
        NumericColumn {
            col_idx: 2,
            sheet_idx: 0,
            values: chained_stream[32..48]
                .iter()
                .map(|&g| round_decimals(5.0 + 1.2 * g, 2))
                .collect(),
            precision_exps: vec![-2; 16],
            is_simulation_labeled: false,
        },
    ];
    let findings = audit_prng_table_columns(DocId(101), RunId(1), &cols, bank);
    let seed_hits: Vec<_> = findings
        .iter()
        .filter(|f| {
            f.detector_id == DETECTOR_PRNG_SEED_MATCH
                && f.epistemic_class == EpistemicClass::DeterministicViolation
        })
        .collect();
    let chained_hits: Vec<_> = findings
        .iter()
        .filter(|f| {
            f.detector_id == DETECTOR_PRNG_CHAINED_OFFSET
                && f.epistemic_class == EpistemicClass::DeterministicViolation
        })
        .collect();
    assert_eq!(seed_hits.len(), 1, "col 0 must emit DETECTOR_PRNG_SEED_MATCH");
    assert_eq!(
        chained_hits.len(),
        2,
        "cols 1 and 2 must emit DETECTOR_PRNG_CHAINED_OFFSET"
    );

    // Simulation-labeled table MUST NOT emit DeterministicViolation
    let sim_col = NumericColumn {
        is_simulation_labeled: true,
        ..cols[0].clone()
    };
    let sim_findings = audit_prng_table_columns(DocId(102), RunId(1), &[sim_col], bank);
    assert!(
        sim_findings
            .iter()
            .all(|f| f.epistemic_class != EpistemicClass::DeterministicViolation),
        "simulation-labeled columns must never emit DeterministicViolation"
    );
}

// ============================================================================
// Oracle 3: Null-Distribution Collision Oracle (10,000 Columns at n = 12 -> 0 FPs)
// ============================================================================

#[test]
fn oracle_null_distribution_10000_columns_zero_false_positives() {
    let bank = SeedBankIndex::default_bank();
    let mut state: u64 = 0xDEAD_BEEF_CAFE_BABEu64;
    let mut next_u64 = || {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    };
    let mut next_gauss = || {
        let u1 = ((next_u64() >> 11) as f64 / 9_007_199_254_740_992.0).max(1e-15);
        let u2 = (next_u64() >> 11) as f64 / 9_007_199_254_740_992.0;
        (-2.0 * u1.ln()).sqrt() * (std::f64::consts::TAU * u2).cos()
    };

    let t0 = Instant::now();
    let mut false_positives = 0usize;
    for c in 0..10_000u32 {
        let d = if c % 2 == 0 { 2u32 } else { 3u32 };
        let prec = -(d as i16);
        let sigma = if d == 2 { 10.0 } else { 1.0 };
        let values: Vec<f64> = (0..12)
            .map(|_| round_decimals(50.0 + sigma * next_gauss(), d))
            .collect();
        let col = NumericColumn {
            col_idx: c,
            sheet_idx: 0,
            values,
            precision_exps: vec![prec; 12],
            is_simulation_labeled: false,
        };
        if let ColumnMatchOutcome::Matched(hits) = bank.match_column(&col)
            && hits.iter().any(|h| h.p_per_col < 1e-15)
        {
            false_positives += 1;
        }
    }
    let elapsed_ms = t0.elapsed().as_millis();
    eprintln!(
        "10,000 null Gaussian columns (n=12) against {} indexed streams: {false_positives} FPs in {elapsed_ms} ms",
        bank.num_streams()
    );
    assert_eq!(
        false_positives, 0,
        "10,000 null Gaussian columns at n=12 must yield 0 false collisions (ran in {elapsed_ms} ms)"
    );
}

// ============================================================================
// Oracle 4: Anti-FP Guards (Monotone Rejection + Precision-Gated Lattices)
// ============================================================================

#[test]
fn oracle_anti_fp_guards_monotone_and_precision_gated_lattices() {
    let bank = SeedBankIndex::default_bank();

    // 1. Sorted / monotone column from a real seeded stream must be rejected (0 alerts)
    let mut asc =
        generate_stream(PrngEngineId::NumpyPcg64Ziggurat, StreamDist::Normal, 42, 20)
            .expect("stream");
    asc.sort_by(f64::total_cmp);
    let mut desc = asc.clone();
    desc.reverse();

    for (idx, seq) in [asc, desc].into_iter().enumerate() {
        let col = NumericColumn {
            col_idx: idx as u32,
            sheet_idx: 0,
            values: seq.into_iter().map(|v| round_decimals(50.0 + 10.0 * v, 3)).collect(),
            precision_exps: vec![-3; 20],
            is_simulation_labeled: false,
        };
        assert_eq!(
            bank.match_column(&col),
            ColumnMatchOutcome::Undecidable(UndecidableReason::InsufficientLengthOrPrecision)
        );
        let findings = audit_prng_table_columns(DocId(200), RunId(1), &[col], bank);
        assert!(
            findings
                .iter()
                .all(|f| f.verdict != VerdictKind::Inconsistent),
            "monotone/sorted column must produce 0 inconsistent alerts"
        );
    }

    // 2. Short column (n = 8 < 12) and low-info coarse integers (< 60 bits) rejected
    let short_col = NumericColumn {
        col_idx: 0,
        sheet_idx: 0,
        values: vec![1.23, 4.56, 2.34, 7.89, 3.21, 6.54, 5.43, 8.76],
        precision_exps: vec![-2; 8],
        is_simulation_labeled: false,
    };
    assert_eq!(
        bank.match_column(&short_col),
        ColumnMatchOutcome::Undecidable(UndecidableReason::InsufficientLengthOrPrecision)
    );

    let low_info_col = NumericColumn {
        col_idx: 1,
        sheet_idx: 0,
        values: vec![1.0, 3.0, 2.0, 4.0, 1.0, 2.0, 3.0, 1.0, 4.0, 2.0, 3.0, 1.0],
        precision_exps: vec![0; 12],
        is_simulation_labeled: false,
    };
    assert_eq!(
        bank.match_column(&low_info_col),
        ColumnMatchOutcome::Undecidable(UndecidableReason::InsufficientLengthOrPrecision)
    );

    // 3. Precision-gated msvcrt 1/32767 lattice: skipped at d = 4 & d = 5, caught at d = 6!
    let msvcrt_raw = generate_stream(PrngEngineId::MsvcrtLcg15, StreamDist::Uniform, 987654, 16)
        .expect("msvcrt stream");
    for d in [4u32, 5u32] {
        let col = NumericColumn {
            col_idx: 0,
            sheet_idx: 0,
            values: msvcrt_raw.iter().map(|&v| round_decimals(v, d)).collect(),
            precision_exps: vec![-(d as i16); 16],
            is_simulation_labeled: false,
        };
        let outcomes = check_lattices(&col);
        assert!(
            outcomes.iter().all(|o| !matches!(o, LatticeOutcome::Matched(_))),
            "msvcrt 1/32767 lattice must be skipped cleanly at d={d}"
        );
    }

    let msvcrt_d6 = NumericColumn {
        col_idx: 0,
        sheet_idx: 0,
        values: msvcrt_raw.iter().map(|&v| round_decimals(v, 6)).collect(),
        precision_exps: vec![-6; 16],
        is_simulation_labeled: false,
    };
    let msvcrt_outcomes = check_lattices(&msvcrt_d6);
    assert!(msvcrt_outcomes.iter().any(|o| matches!(
        o,
        LatticeOutcome::Matched(hit) if hit.kind == LatticeKind::Msvcrt15 && hit.p_value < 1e-9
    )));
    let small_bank = SeedBankIndex::build(SeedBankConfig {
        seeds: vec![0, 1],
        ..SeedBankConfig::default()
    });
    let msvcrt_findings = audit_prng_table_columns(DocId(201), RunId(1), &[msvcrt_d6], &small_bank);
    assert!(
        msvcrt_findings
            .iter()
            .any(|f| f.detector_id == DETECTOR_PRNG_LATTICE_MSVCRT15
                && f.verdict == VerdictKind::Inconsistent)
    );

    // 4. Precision-gated Excel VBA 1/2^24 lattice: skipped at d = 8, caught at d = 9!
    let vba_raw = generate_stream(PrngEngineId::ExcelVbaLcg24, StreamDist::Uniform, 777777, 16)
        .expect("vba stream");
    let vba_d8 = NumericColumn {
        col_idx: 0,
        sheet_idx: 0,
        values: vba_raw.iter().map(|&v| round_decimals(v, 8)).collect(),
        precision_exps: vec![-8; 16],
        is_simulation_labeled: false,
    };
    assert!(
        check_lattices(&vba_d8)
            .iter()
            .all(|o| !matches!(o, LatticeOutcome::Matched(_))),
        "VBA 1/2^24 lattice must be skipped cleanly at d=8"
    );

    let vba_d9 = NumericColumn {
        col_idx: 0,
        sheet_idx: 0,
        values: vba_raw.iter().map(|&v| round_decimals(v, 9)).collect(),
        precision_exps: vec![-9; 16],
        is_simulation_labeled: false,
    };
    assert!(check_lattices(&vba_d9).iter().any(|o| matches!(
        o,
        LatticeOutcome::Matched(hit) if hit.kind == LatticeKind::ExcelVba24 && hit.p_value < 1e-9
    )));
    let vba_findings = audit_prng_table_columns(DocId(202), RunId(1), &[vba_d9], &small_bank);
    assert!(
        vba_findings
            .iter()
            .any(|f| f.detector_id == DETECTOR_PRNG_LATTICE_VBA24
                && f.verdict == VerdictKind::Inconsistent)
    );

    // Clean dyadic fractions (0.125, 0.25, 0.5, 0.75) at d = 9 MUST NOT trigger VBA 1/2^24!
    let dyadic = NumericColumn {
        col_idx: 0,
        sheet_idx: 0,
        values: vec![
            0.25, 0.75, 0.125, 0.5, 0.375, 0.625, 0.875, 0.25, 0.5, 0.125, 0.75, 0.375, 0.625,
            0.875, 0.25, 0.5,
        ],
        precision_exps: vec![-9; 16],
        is_simulation_labeled: false,
    };
    assert!(
        check_lattices(&dyadic)
            .iter()
            .all(|o| !matches!(o, LatticeOutcome::Matched(_))),
        "simple dyadic fractions must not trigger VBA 1/2^24 lattice"
    );
}

// ============================================================================
// Helpers for Authentic openpyxl + Synthetic Malicious .xlsx Generation
// ============================================================================

fn build_zip_from_entries(entries: &[(&str, &[u8])], method: CompressionMethod) -> Vec<u8> {
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut cursor);
        let opts = SimpleFileOptions::default().compression_method(method);
        for &(name, data) in entries {
            zw.start_file(name, opts).expect("start_file");
            zw.write_all(data).expect("write_all");
        }
        zw.finish().expect("finish zip");
    }
    cursor.into_inner()
}

fn generate_openpyxl_fixture(script: &str) -> Option<Vec<u8>> {
    let out = Command::new("uv")
        .args(["run", "--with", "openpyxl", "--with", "numpy", "python3", "-c", script])
        .output()
        .ok()?;
    if !out.status.success() || out.stdout.is_empty() {
        return None;
    }
    Some(out.stdout)
}

fn build_metadata_advisory_xlsx() -> Vec<u8> {
    let py = r#"
import io, sys, zipfile, openpyxl
wb = openpyxl.Workbook()
ws = wb.active
ws.title = 'Measurements'
ws['A1'] = 'Score'
ws['A2'] = 1.23456789012345
ws['A2'].number_format = '0.0'
ws['B2'] = '=RAND()'
ws['B3'] = '=RANDBETWEEN(1, 100)'
ws['XFD1048576'] = 42.5
ws2 = wb.create_sheet('HiddenRaw')
ws2.sheet_state = 'veryHidden'
ws2['A1'] = 99.0
buf = io.BytesIO()
wb.save(buf)
# Inject an authentic Excel xl/calcChain.xml with non-sequential edit jumps
out = io.BytesIO()
with zipfile.ZipFile(io.BytesIO(buf.getvalue()), 'r') as zin, zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED) as zout:
    for item in zin.infolist():
        zout.writestr(item, zin.read(item.filename))
    calc_chain = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<calcChain xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        '<c r="B2" i="1"/><c r="B3" i="1"/><c r="B50" i="1"/><c r="B4" i="1"/><c r="B25" i="1"/><c r="B5" i="1"/>'
        '</calcChain>'
    )
    zout.writestr('xl/calcChain.xml', calc_chain)
sys.stdout.buffer.write(out.getvalue())
"#;
    if let Some(bytes) = generate_openpyxl_fixture(py) {
        return bytes;
    }
    // Fallback synthetic OOXML archive if uv/openpyxl is absent
    build_zip_from_entries(
        &[
            (
                "xl/workbook.xml",
                br#"<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Measurements" sheetId="1" state="visible" r:id="rId1"/><sheet name="HiddenRaw" sheetId="2" state="veryHidden" r:id="rId2"/></sheets></workbook>"#,
            ),
            (
                "xl/_rels/workbook.xml.rels",
                br#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/></Relationships>"#,
            ),
            (
                "xl/styles.xml",
                br#"<?xml version="1.0" encoding="UTF-8"?><styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><numFmts count="1"><numFmt numFmtId="164" formatCode="0.0"/></numFmts><cellXfs count="2"><xf numFmtId="0"/><xf numFmtId="164"/></cellXfs></styleSheet>"#,
            ),
            (
                "xl/worksheets/sheet1.xml",
                br#"<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>Score</t></is></c></row><row r="2"><c r="A2" s="1" t="n"><v>1.23456789012345</v></c><c r="B2"><f>RAND()</f></c></row><row r="3"><c r="B3"><f>RANDBETWEEN(1, 100)</f></c></row><row r="1048576"><c r="XFD1048576" t="n"><v>42.5</v></c></row></sheetData></worksheet>"#,
            ),
            (
                "xl/worksheets/sheet2.xml",
                br#"<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="n"><v>99.0</v></c></row></sheetData></worksheet>"#,
            ),
            (
                "xl/calcChain.xml",
                br#"<?xml version="1.0" encoding="UTF-8"?><calcChain xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><c r="B2" i="1"/><c r="B3" i="1"/><c r="B50" i="1"/><c r="B4" i="1"/><c r="B25" i="1"/><c r="B5" i="1"/></calcChain>"#,
            ),
        ],
        CompressionMethod::Deflated,
    )
}

fn build_planted_numpy_seed42_xlsx() -> Vec<u8> {
    let py = r#"
import io, sys, numpy as np, openpyxl
wb = openpyxl.Workbook()
ws = wb.active
ws.title = 'Results'
ws['A1'] = 'Treatment'
vals = np.round(50.0 + 10.0 * np.random.default_rng(42).standard_normal(20), 2)
for i, v in enumerate(vals, start=2):
    ws.cell(row=i, column=1, value=float(v))
    ws.cell(row=i, column=1).number_format = '0.00'
buf = io.BytesIO()
wb.save(buf)
sys.stdout.buffer.write(buf.getvalue())
"#;
    if let Some(bytes) = generate_openpyxl_fixture(py) {
        return bytes;
    }
    let raw = generate_stream(PrngEngineId::NumpyPcg64Ziggurat, StreamDist::Normal, 42, 20)
        .expect("stream");
    let mut rows = String::from(
        r#"<row r="1"><c r="A1" t="inlineStr"><is><t>Treatment</t></is></c></row>"#,
    );
    for (idx, &g) in raw.iter().enumerate() {
        let r = idx + 2;
        let v = round_decimals(50.0 + 10.0 * g, 2);
        rows.push_str(&format!(
            r#"<row r="{r}"><c r="A{r}" s="1" t="n"><v>{v:.2}</v></c></row>"#
        ));
    }
    let sheet_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>{rows}</sheetData></worksheet>"#
    );
    build_zip_from_entries(
        &[
            (
                "xl/workbook.xml",
                br#"<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Results" sheetId="1" state="visible" r:id="rId1"/></sheets></workbook>"#,
            ),
            (
                "xl/_rels/workbook.xml.rels",
                br#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>"#,
            ),
            (
                "xl/styles.xml",
                br#"<?xml version="1.0" encoding="UTF-8"?><styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><numFmts count="1"><numFmt numFmtId="164" formatCode="0.00"/></numFmts><cellXfs count="2"><xf numFmtId="0"/><xf numFmtId="164"/></cellXfs></styleSheet>"#,
            ),
            ("xl/worksheets/sheet1.xml", sheet_xml.as_bytes()),
        ],
        CompressionMethod::Deflated,
    )
}

// ============================================================================
// Oracle 5: Authentic openpyxl .xlsx (Sparse XFD1048576, Advisory Signals,
//           Planted NumPy Seed-42) + CSV/TSV Scanner
// ============================================================================

#[test]
fn oracle_xlsx_authentic_openpyxl_sparse_advisory_and_planted_prng() {
    let bank = SeedBankIndex::default_bank();

    // Part A: Sparse XFD1048576 + metadata signals (strictly AdvisoryReview, 0 DeterministicViolations)
    let meta_xlsx = build_metadata_advisory_xlsx();
    let report = scan_xlsx_bytes(&meta_xlsx, bank).expect("valid openpyxl xlsx must parse");
    assert_eq!(report.sheets.len(), 2);
    assert!(
        report.total_cells < 100,
        "sparse XFD1048576 must use O(1) memory, not dense allocation"
    );

    // Verify sparse XFD1048576 cell exact coordinates: row = 1_048_575, col = 16_383
    let sparse_cell = report.sheets[0]
        .cells
        .get(&(1_048_575, 16_383))
        .expect("XFD1048576 must be present in sparse BTreeMap");
    assert!(matches!(
        sparse_cell.value,
        CellValue::Number { value, .. } if (value - 42.5).abs() < 1e-12
    ));

    // Verify all 4 forensic metadata signals
    assert!(report.calc_chain.present);
    assert!(report.calc_chain.out_of_order_jumps >= 1);
    assert_eq!(report.hidden_sheets, vec![(1, SheetVisibility::VeryHidden)]);
    assert!(
        report
            .volatile_formulas
            .iter()
            .any(|v| v.kind == VolatileKind::Rand)
    );
    assert!(
        report
            .volatile_formulas
            .iter()
            .any(|v| v.kind == VolatileKind::RandBetween)
    );
    assert!(!report.precision_masks.is_empty());

    // Audit findings: ALL metadata signals strictly AdvisoryReview, ZERO DeterministicViolations!
    let meta_findings =
        audit_xlsx_bytes(DocId(300), RunId(1), &meta_xlsx, bank).expect("audit metadata xlsx");
    assert!(
        meta_findings
            .iter()
            .all(|f| f.epistemic_class == EpistemicClass::AdvisoryReview),
        "all .xlsx metadata signals must be strictly AdvisoryReview, got: {meta_findings:?}"
    );
    assert!(
        meta_findings
            .iter()
            .any(|f| f.detector_id == DETECTOR_XLSX_CALC_CHAIN)
    );
    assert!(
        meta_findings
            .iter()
            .any(|f| f.detector_id == DETECTOR_XLSX_HIDDEN_SHEET)
    );
    assert!(
        meta_findings
            .iter()
            .any(|f| f.detector_id == DETECTOR_XLSX_VOLATILE_RAND)
    );
    assert!(
        meta_findings
            .iter()
            .any(|f| f.detector_id == DETECTOR_XLSX_PRECISION_MASK)
    );

    // Part B: Planted NumPy PCG64 seed-42 column inside authentic openpyxl .xlsx -> caught!
    let planted_xlsx = build_planted_numpy_seed42_xlsx();
    let planted_findings =
        audit_xlsx_bytes(DocId(301), RunId(1), &planted_xlsx, bank).expect("audit planted xlsx");
    assert!(
        planted_findings.iter().any(|f| {
            f.detector_id == DETECTOR_PRNG_SEED_MATCH
                && f.epistemic_class == EpistemicClass::DeterministicViolation
                && f.verdict == VerdictKind::Inconsistent
        }),
        "planted NumPy PCG64 seed-42 column inside .xlsx must trigger DeterministicViolation"
    );

    // Part C: CSV / TSV scanner catches planted Python gauss(0, 1) seed-42 column
    let py_norm =
        generate_stream(PrngEngineId::PythonMt19937BoxMuller, StreamDist::Normal, 42, 16)
            .expect("py norm");
    let mut csv = String::from("id,biomarker\n");
    for (i, &g) in py_norm.iter().enumerate() {
        let v = round_decimals(100.0 + 15.0 * g, 2);
        csv.push_str(&format!("{},{v:.2}\n", i + 1));
    }
    let csv_findings = audit_csv_bytes(DocId(302), RunId(1), csv.as_bytes(), b',', false, bank);
    assert!(
        csv_findings.iter().any(|f| {
            f.detector_id == DETECTOR_PRNG_SEED_MATCH
                && f.epistemic_class == EpistemicClass::DeterministicViolation
        }),
        "CSV scanner must catch planted Python gauss seed-42 column"
    );
    // Column 0 ("id": 1..=16) is monotone and must NOT trigger
    assert_eq!(
        csv_findings
            .iter()
            .filter(|f| f.detector_id == DETECTOR_PRNG_SEED_MATCH)
            .count(),
        1
    );
}

// ============================================================================
// Oracle 6: Hardened .xlsx Security Caps (XXE, Zip Bomb, Byte Cap, Depth, Entries)
// ============================================================================

#[test]
fn oracle_xlsx_security_xxe_zipbomb_and_depth_caps() {
    let bank = SeedBankIndex::default_bank();

    // 1. XXE <!DOCTYPE / <!ENTITY rejection
    let xxe_xlsx = build_zip_from_entries(
        &[
            (
                "xl/workbook.xml",
                br#"<?xml version="1.0"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheets><sheet name="S1" sheetId="1"/></sheets></workbook>"#,
            ),
            (
                "xl/worksheets/sheet1.xml",
                br#"<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><worksheet><sheetData><row r="1"><c r="A1"><v>&xxe;</v></c></row></sheetData></worksheet>"#,
            ),
        ],
        CompressionMethod::Deflated,
    );
    assert_eq!(
        scan_xlsx_bytes(&xxe_xlsx, bank).unwrap_err(),
        XlsxError::UnsafeDtdOrEntity
    );

    // 2. Zip-bomb ratio > 100 rejection (512 KiB of spaces compresses to < 1 KiB -> ratio > 500x)
    let mut bomb_xml = String::with_capacity(520_000);
    bomb_xml.push_str(
        r#"<?xml version="1.0"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>"#,
    );
    for _ in 0..512_000 {
        bomb_xml.push(' ');
    }
    bomb_xml.push_str("</sheetData></worksheet>");
    let bomb_xlsx = build_zip_from_entries(
        &[
            (
                "xl/workbook.xml",
                br#"<?xml version="1.0"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheets><sheet name="S1" sheetId="1"/></sheets></workbook>"#,
            ),
            ("xl/worksheets/sheet1.xml", bomb_xml.as_bytes()),
        ],
        CompressionMethod::Deflated,
    );
    assert!(
        matches!(
            scan_xlsx_bytes(&bomb_xlsx, bank),
            Err(XlsxError::ZipBombRatioExceeded { .. })
        ),
        "zip bomb with >100x compression ratio must be rejected cleanly"
    );

    // 3. Streaming decompressed byte cap (with uncompressed Stored entries so ratio=1)
    let payload_64k = format!(
        r#"<?xml version="1.0"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>{}</sheetData></worksheet>"#,
        " ".repeat(64 * 1024)
    );
    let stored_big = build_zip_from_entries(
        &[
            (
                "xl/workbook.xml",
                br#"<?xml version="1.0"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheets><sheet name="S1" sheetId="1"/></sheets></workbook>"#,
            ),
            ("xl/worksheets/sheet1.xml", payload_64k.as_bytes()),
        ],
        CompressionMethod::Stored,
    );
    let tight_limits = XlsxLimits {
        max_decompressed_zip_bytes: 32 * 1024,
        ..XlsxLimits::default()
    };
    assert!(matches!(
        scan_xlsx_bytes_with_limits(&stored_big, bank, tight_limits),
        Err(XlsxError::DecompressedCapExceeded { .. })
    ));

    // 4. XML nesting depth > 64 rejection
    let mut deep_xml = String::from(r#"<?xml version="1.0"?>"#);
    for _ in 0..70 {
        deep_xml.push_str("<a>");
    }
    for _ in 0..70 {
        deep_xml.push_str("</a>");
    }
    let deep_xlsx = build_zip_from_entries(
        &[
            (
                "xl/workbook.xml",
                br#"<?xml version="1.0"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheets><sheet name="S1" sheetId="1"/></sheets></workbook>"#,
            ),
            ("xl/worksheets/sheet1.xml", deep_xml.as_bytes()),
        ],
        CompressionMethod::Deflated,
    );
    assert!(matches!(
        scan_xlsx_bytes(&deep_xlsx, bank),
        Err(XlsxError::XmlDepthExceeded { .. })
    ));

    // 5. ZIP entry count cap
    let many_limits = XlsxLimits {
        max_zip_entries: 1,
        ..XlsxLimits::default()
    };
    assert!(matches!(
        scan_xlsx_bytes_with_limits(&stored_big, bank, many_limits),
        Err(XlsxError::TooManyZipEntries { .. })
    ));
}

// ============================================================================
// Oracle 7: 64-Bit Seed PCG64, sharedStrings, Hidden Sheet, RANDARRAY, TSV & Determinism
// ============================================================================

#[test]
fn oracle_extended_64bit_seed_shared_strings_tsv_and_determinism() {
    let bank = SeedBankIndex::default_bank();

    // 64-bit seed PCG64 exact match against NumPy 2.x default_rng(0x1_0000_002A).random(4)
    let got_64 = generate_stream(
        PrngEngineId::NumpyPcg64Ziggurat,
        StreamDist::Uniform,
        0x1_0000_002A,
        4,
    )
    .expect("64-bit pcg64 seed");
    let exp_64 = [
        0.793_502_691_2_f64,
        0.245_958_66_f64,
        0.404_426_33_f64,
        0.632_755_18_f64,
    ];
    for (g, e) in got_64.iter().zip(exp_64) {
        assert!((g - e).abs() < 1e-7, "64-bit seed mismatch: got={g}, exp={e}");
    }

    // sharedStrings.xml + state="hidden" + _xlfn.RANDARRAY(10, 1)
    let ss_xlsx = build_zip_from_entries(
        &[
            (
                "xl/workbook.xml",
                br#"<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Main" sheetId="1" state="visible" r:id="rId1"/><sheet name="Scratch" sheetId="2" state="hidden" r:id="rId2"/></sheets></workbook>"#,
            ),
            (
                "xl/_rels/workbook.xml.rels",
                br#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/></Relationships>"#,
            ),
            (
                "xl/sharedStrings.xml",
                br#"<?xml version="1.0" encoding="UTF-8"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><si><t>Measurement</t></si></sst>"#,
            ),
            (
                "xl/worksheets/sheet1.xml",
                br#"<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1"><f>_xlfn.RANDARRAY(10,1)</f></c></row></sheetData></worksheet>"#,
            ),
            (
                "xl/worksheets/sheet2.xml",
                br#"<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="n"><v>1.0</v></c></row></sheetData></worksheet>"#,
            ),
        ],
        CompressionMethod::Deflated,
    );
    let rep = scan_xlsx_bytes(&ss_xlsx, bank).expect("sharedStrings xlsx");
    assert_eq!(
        rep.sheets[0].cells.get(&(0, 0)).map(|c| &c.value),
        Some(&CellValue::Text("Measurement".to_owned()))
    );
    assert_eq!(rep.hidden_sheets, vec![(1, SheetVisibility::Hidden)]);
    assert!(
        rep.volatile_formulas
            .iter()
            .any(|v| v.kind == VolatileKind::RandArray)
    );

    // Determinism of FindingIds and binary witness blobs across repeated audits
    let run_a = audit_xlsx_bytes(DocId(404), RunId(7), &ss_xlsx, bank).expect("run a");
    let run_b = audit_xlsx_bytes(DocId(404), RunId(7), &ss_xlsx, bank).expect("run b");
    assert_eq!(run_a, run_b);
    assert!(
        run_a
            .iter()
            .all(|f| f.epistemic_class == EpistemicClass::AdvisoryReview)
    );

    // TSV scan catches R set.seed(42) rnorm(16)
    let r_norm = generate_stream(PrngEngineId::RMt19937Inversion, StreamDist::Normal, 42, 16)
        .expect("r norm");
    let mut tsv = String::from("sample\tresponse\n");
    for (i, &g) in r_norm.iter().enumerate() {
        let v = round_decimals(12.5 + 2.4 * g, 2);
        tsv.push_str(&format!("S{:02}\t{v:.2}\n", i + 1));
    }
    let tsv_findings = audit_csv_bytes(DocId(405), RunId(7), tsv.as_bytes(), b'\t', false, bank);
    assert!(tsv_findings.iter().any(|f| {
        f.detector_id == DETECTOR_PRNG_SEED_MATCH
            && f.epistemic_class == EpistemicClass::DeterministicViolation
    }));
}

// ============================================================================
// Oracle 8: [P0-1, P1-2, P3-2] Tiny-Scale No-Panic Clamp & >256-Row Columns
// ============================================================================

#[test]
fn oracle_p0_regression_tiny_scale_clamp_and_long_column_gt256() {
    let bank = SeedBankIndex::default_bank();

    // [P0-1 + P3-2]: n = 200 (> 128 bisection path) rescaled by tiny a = 1e-18 (< old 1e-15 floor!)
    // MUST NOT panic in f64::clamp and must recover cleanly with scale-aware eps_i.
    let raw_200 =
        generate_stream(PrngEngineId::NumpyPcg64Ziggurat, StreamDist::Normal, 42, 200)
            .expect("pcg64 200");
    let tiny_vals: Vec<f64> = raw_200.iter().map(|&g| 1e-18 * g + 5e-18).collect();
    let tiny_col = NumericColumn {
        col_idx: 0,
        sheet_idx: 0,
        values: tiny_vals,
        precision_exps: vec![-21; 200],
        is_simulation_labeled: false,
    };
    match bank.match_column(&tiny_col) {
        ColumnMatchOutcome::Matched(hits) => {
            assert!(
                hits.iter().any(|h| h.engine == PrngEngineId::NumpyPcg64Ziggurat
                    && h.dist == StreamDist::Normal
                    && h.seed == 42),
                "tiny-scale n=200 column must recover without panic, got {hits:?}"
            );
        }
        other => panic!("expected tiny-scale n=200 match, got {other:?}"),
    }

    // Also probe adversarial tiny near-collinear noisy n=200 column (must never panic!)
    let mut noisy_vals = raw_200
        .iter()
        .enumerate()
        .map(|(i, &g)| 1e-20 * g + if i == 150 { 1e-17 } else { 0.0 })
        .collect::<Vec<_>>();
    noisy_vals[151] -= 1e-17;
    let noisy_col = NumericColumn {
        col_idx: 1,
        sheet_idx: 0,
        values: noisy_vals,
        precision_exps: vec![-22; 200],
        is_simulation_labeled: false,
    };
    let _ = bank.match_column(&noisy_col);

    // [P1-2]: n = 500 column (> DEFAULT_STREAM_LEN = 256) MUST be recovered (not 100% FN!)
    let raw_500 =
        generate_stream(PrngEngineId::NumpyPcg64Ziggurat, StreamDist::Normal, 42, 500)
            .expect("pcg64 500");
    let long_col = NumericColumn {
        col_idx: 2,
        sheet_idx: 0,
        values: raw_500
            .iter()
            .map(|&g| round_decimals(50.0 + 10.0 * g, 2))
            .collect(),
        precision_exps: vec![-2; 500],
        is_simulation_labeled: false,
    };
    match bank.match_column(&long_col) {
        ColumnMatchOutcome::Matched(hits) => {
            assert!(
                hits.iter().any(|h| h.engine == PrngEngineId::NumpyPcg64Ziggurat
                    && h.dist == StreamDist::Normal
                    && h.seed == 42
                    && h.len == 256),
                "n=500 column must match on prefix 256, got {hits:?}"
            );
        }
        other => panic!("expected n=500 column match, got {other:?}"),
    }
}

// ============================================================================
// Oracle 9: [P0-2] Lattice Primitivity, float32 Protection, LCG Recurrence & Sim Suppression
// ============================================================================

#[test]
fn oracle_p0_regression_lattice_primitivity_float32_and_sim_suppression() {
    let small_bank = SeedBankIndex::build(SeedBankConfig {
        seeds: vec![0, 1],
        ..SeedBankConfig::default()
    });

    // 1. Sub-lattice k/31 (32767 = 7 * 31 * 151) at d = 7 MUST NOT trigger Msvcrt15
    let k31_nums = [3u32, 17, 5, 29, 11, 23, 2, 19, 7, 27, 13, 21, 4, 25, 9, 15];
    let k31_col = NumericColumn {
        col_idx: 0,
        sheet_idx: 0,
        values: k31_nums
            .iter()
            .map(|&k| round_decimals(f64::from(k) / 31.0, 7))
            .collect(),
        precision_exps: vec![-7; k31_nums.len()],
        is_simulation_labeled: false,
    };
    assert!(
        check_lattices(&k31_col)
            .iter()
            .all(|o| !matches!(o, LatticeOutcome::Matched(_))),
        "k/31 sub-lattice must not trigger 1/32767 lattice"
    );

    // 2. Sub-lattice k/2^15 at d = 10 MUST NOT trigger ExcelVba24
    let k215_nums = [
        1023u32, 19841, 4111, 28003, 7321, 15991, 901, 24117, 12345, 31001, 5555, 17777, 2222,
        29999, 8888, 14444,
    ];
    let k215_col = NumericColumn {
        col_idx: 1,
        sheet_idx: 0,
        values: k215_nums
            .iter()
            .map(|&k| f64::from(k) / 32_768.0)
            .collect(),
        precision_exps: vec![-10; k215_nums.len()],
        is_simulation_labeled: false,
    };
    assert!(
        check_lattices(&k215_col)
            .iter()
            .all(|o| !matches!(o, LatticeOutcome::Matched(_))),
        "k/2^15 sub-lattice must not trigger ExcelVba24 lattice"
    );

    // 3. IEEE-754 float32 probabilities/AUROCs in [0.5, 1.0] at d = 10 MUST produce 0 alerts
    let aurocs_f32: [f32; 16] = [
        0.7123, 0.8451, 0.6319, 0.9102, 0.5547, 0.7891, 0.6624, 0.8935, 0.5812, 0.7408, 0.8216,
        0.6943, 0.9317, 0.6185, 0.7752, 0.8569,
    ];
    let f32_col = NumericColumn {
        col_idx: 2,
        sheet_idx: 0,
        values: aurocs_f32.iter().map(|&v| f64::from(v)).collect(),
        precision_exps: vec![-10; aurocs_f32.len()],
        is_simulation_labeled: false,
    };
    assert!(
        check_lattices(&f32_col)
            .iter()
            .all(|o| !matches!(o, LatticeOutcome::Matched(_))),
        "float32 values in [0.5, 1.0] must not trigger ExcelVba24 lattice"
    );
    let f32_findings = audit_prng_table_columns(DocId(501), RunId(1), &[f32_col], &small_bank);
    assert!(
        f32_findings
            .iter()
            .all(|f| f.epistemic_class != EpistemicClass::DeterministicViolation)
    );

    // 4. Shuffled (non-LCG-ordered) VBA 1/2^24 lattice values -> AdvisoryReview ONLY (0 DeterministicViolations!)
    let mut vba_vals = generate_stream(PrngEngineId::ExcelVbaLcg24, StreamDist::Uniform, 777777, 16)
        .expect("vba stream");
    vba_vals.swap(0, 5);
    vba_vals.swap(2, 9);
    let shuffled_vba = NumericColumn {
        col_idx: 3,
        sheet_idx: 0,
        values: vba_vals,
        precision_exps: vec![-14; 16],
        is_simulation_labeled: false,
    };
    let shuffled_outcomes = check_lattices(&shuffled_vba);
    let vba_hit = shuffled_outcomes.iter().find_map(|o| match o {
        LatticeOutcome::Matched(h) if h.kind == LatticeKind::ExcelVba24 => Some(h),
        _ => None,
    });
    let hit = vba_hit.expect("shuffled VBA still lies on primitive 1/2^24 lattice");
    assert!(
        !hit.is_lcg_verified,
        "shuffled VBA sequence must not pass LCG recurrence check"
    );
    // Sound p_value check at prec_exp = -14: q >= m * 2e-12
    let min_sound_p = (16_777_216.0_f64 * 2e-12).powi(16);
    assert!(
        hit.p_value >= min_sound_p * 0.99,
        "p_value {} must reflect 2e-12 acceptance slack (min {min_sound_p})",
        hit.p_value
    );
    let shuf_findings =
        audit_prng_table_columns(DocId(502), RunId(1), &[shuffled_vba], &small_bank);
    assert!(
        shuf_findings
            .iter()
            .all(|f| f.epistemic_class == EpistemicClass::AdvisoryReview),
        "unverified lattice-only hit must be capped at AdvisoryReview"
    );

    // 5. Authentic consecutive LCG streams -> is_lcg_verified == true -> DeterministicViolation,
    //    UNLESS is_simulation_labeled == true -> suppressed from DeterministicViolation!
    let authentic_msvcrt =
        generate_stream(PrngEngineId::MsvcrtLcg15, StreamDist::Uniform, 987654, 16)
            .expect("msvcrt");
    let msvcrt_real = NumericColumn {
        col_idx: 4,
        sheet_idx: 0,
        values: authentic_msvcrt
            .iter()
            .map(|&v| round_decimals(v, 6))
            .collect(),
        precision_exps: vec![-6; 16],
        is_simulation_labeled: false,
    };
    let real_findings = audit_prng_table_columns(
        DocId(503),
        RunId(1),
        std::slice::from_ref(&msvcrt_real),
        &small_bank,
    );
    assert!(real_findings.iter().any(|f| {
        f.detector_id == DETECTOR_PRNG_LATTICE_MSVCRT15
            && f.epistemic_class == EpistemicClass::DeterministicViolation
    }));

    let msvcrt_sim = NumericColumn {
        is_simulation_labeled: true,
        ..msvcrt_real
    };
    let sim_findings = audit_prng_table_columns(DocId(504), RunId(1), &[msvcrt_sim], &small_bank);
    assert!(
        sim_findings
            .iter()
            .all(|f| f.epistemic_class != EpistemicClass::DeterministicViolation),
        "simulation-labeled lattice column must never emit DeterministicViolation"
    );
}

// ============================================================================
// Oracle 10: [P1-1, P1-5, P2-4, P3-3, P3-4] XLSX Security & XML Parsing Regressions
// ============================================================================

#[test]
fn oracle_p1_p2_p3_regression_xlsx_dup_sheet_entities_sci_and_ieee754() {
    let bank = SeedBankIndex::default_bank();

    // 1. [P1-1] Multi-sheet duplicate rId1 ZIP amplification bomb -> DuplicateSheetTarget
    let dup_sheet_xlsx = build_zip_from_entries(
        &[
            (
                "xl/workbook.xml",
                br#"<?xml version="1.0"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="S1" sheetId="1" r:id="rId1"/><sheet name="S2" sheetId="2" r:id="rId1"/></sheets></workbook>"#,
            ),
            (
                "xl/_rels/workbook.xml.rels",
                br#"<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>"#,
            ),
            (
                "xl/worksheets/sheet1.xml",
                br#"<?xml version="1.0"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1"><v>1</v></c></row></sheetData></worksheet>"#,
            ),
        ],
        CompressionMethod::Deflated,
    );
    assert!(matches!(
        scan_xlsx_bytes(&dup_sheet_xlsx, bank),
        Err(XlsxError::DuplicateSheetTarget(_))
    ));

    // 2. [P1-1] Too many sheets (> max_xlsx_sheets) -> TooManySheets
    let mut wb_sheets = String::new();
    for i in 1..=260 {
        wb_sheets.push_str(&format!(r#"<sheet name="S{i}" sheetId="{i}"/>"#));
    }
    let wb_many = format!(
        r#"<?xml version="1.0"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheets>{wb_sheets}</sheets></workbook>"#
    );
    let many_sheets_xlsx = build_zip_from_entries(
        &[("xl/workbook.xml", wb_many.as_bytes())],
        CompressionMethod::Deflated,
    );
    assert!(matches!(
        scan_xlsx_bytes(&many_sheets_xlsx, bank),
        Err(XlsxError::TooManySheets { count: 260, .. })
    ));

    // 3. [P1-5 + P2-4 + P3-3 + P3-4] GeneralRef, CData, <si/>, <rPh>, omitted row r, <c/>,
    //    XML comment containing `<!DOCTYPE`, backslash/relative rel path, 0.00E+00, 0.0%, and 0.1+0.2
    let rich_xlsx = build_zip_from_entries(
        &[
            (
                "xl/workbook.xml",
                br#"<?xml version="1.0"?><!-- <!DOCTYPE harmless comment --><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="EdgeCases" sheetId="1" r:id="rId1"/></sheets></workbook>"#,
            ),
            (
                "xl/_rels/workbook.xml.rels",
                br#"<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target=".\worksheets\sheet1.xml"/></Relationships>"#,
            ),
            (
                "xl/sharedStrings.xml",
                br#"<?xml version="1.0"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><si/><si><t>Monte&#32;Carlo</t><rPh sb="0" eb="5"><t>IGNORED_PHONETIC</t></rPh></si></sst>"#,
            ),
            (
                "xl/styles.xml",
                br#"<?xml version="1.0"?><styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><numFmts count="3"><numFmt numFmtId="164" formatCode="0.00"/><numFmt numFmtId="165" formatCode="0.00E+00"/><numFmt numFmtId="166" formatCode="0.0%"/></numFmts><cellXfs count="5"><xf numFmtId="0"/><xf numFmtId="164"/><xf numFmtId="165"/><xf numFmtId="11"/><xf numFmtId="166"/></cellXfs></styleSheet>"#,
            ),
            (
                "xl/worksheets/sheet1.xml",
                br#"<?xml version="1.0"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row><c t="s"><v>1</v></c><c/><c><f>R&#65;ND()</f></c></row><row><c s="1" t="n"><v>0.30000000000000004</v></c><c s="2" t="n"><v>1.23456789e-5</v></c><c s="3" t="n"><v>9.87654321e-4</v></c><c s="4" t="n"><v>0.12345678</v></c><c t="n"><v>1.2&#51;45</v></c></row></sheetData></worksheet>"#,
            ),
        ],
        CompressionMethod::Deflated,
    );
    let rep = scan_xlsx_bytes(&rich_xlsx, bank).expect("rich edge-case xlsx must parse cleanly");
    let sheet = &rep.sheets[0];

    // Row 0, Col 0: shared string index 1 after <si/>, with &#32; decoded and <rPh> stripped!
    assert_eq!(
        sheet.cells.get(&(0, 0)).map(|c| &c.value),
        Some(&CellValue::Text("Monte Carlo".to_owned()))
    );
    // Row 0, Col 2 (after empty <c/> at Col 1): <f>R&#65;ND()</f> detected as RAND()!
    assert!(rep.volatile_formulas.iter().any(|v| {
        v.sheet_idx == 0 && v.row == 0 && v.col == 2 && v.kind == VolatileKind::Rand
    }));
    // Row 1 (omitted r attribute!), Col 4: <v>1.2&#51;45</v> decoded as 1.2345!
    assert!(matches!(
        sheet.cells.get(&(1, 4)).map(|c| &c.value),
        Some(CellValue::Number { value, .. }) if (*value - 1.2345).abs() < 1e-12
    ));
    // ZERO precision masks: 0.30000000000000004 (IEEE-754 artifact), 0.00E+00 (custom & builtin 11),
    // and 0.0% (effective 3 decimals > 2) must ALL produce 0 PrecisionMaskHits!
    assert!(
        rep.precision_masks.is_empty(),
        "IEEE-754 0.1+0.2, scientific 0.00E+00, and 0.0% must produce 0 precision masks, got {:?}",
        rep.precision_masks
    );

    // 4. [P1-5] Unknown custom XML entity (&evil;) without DOCTYPE -> rejected with UnsafeDtdOrEntity
    let bad_entity_xlsx = build_zip_from_entries(
        &[
            (
                "xl/workbook.xml",
                br#"<?xml version="1.0"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheets><sheet name="S1" sheetId="1"/></sheets></workbook>"#,
            ),
            (
                "xl/worksheets/sheet1.xml",
                br#"<?xml version="1.0"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>&evil;</t></is></c></row></sheetData></worksheet>"#,
            ),
        ],
        CompressionMethod::Deflated,
    );
    assert_eq!(
        scan_xlsx_bytes(&bad_entity_xlsx, bank).unwrap_err(),
        XlsxError::UnsafeDtdOrEntity
    );
}
