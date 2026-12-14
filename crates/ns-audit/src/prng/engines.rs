//! Cleanroom, zero-`unsafe`, bit-exact implementations of open-verifiable PRNG engines.
//!
//! Enforces Tenet #2 Honesty: proprietary Ziggurat/normal engines whose internal tables
//! are not locally verified (`MatlabMt19937ZigguratNormal`, `StataMt64ZigguratNormal`,
//! `SpssMt19937Normal`) unconditionally return [`PrngEngineError::UnverifiedProprietary`].

use std::sync::OnceLock;

use ns_core::ids::PrngEngineId;
use thiserror::Error;

/// Distribution emitted by an open-verifiable PRNG stream.
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StreamDist {
    Uniform = 0,
    Normal = 1,
}

/// Errors returned when requesting a PRNG stream.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum PrngEngineError {
    /// Engine is proprietary / unverified (`!engine.is_verified_open()`).
    #[error("unverified proprietary PRNG engine (refusing to guess tables): {0:?}")]
    UnverifiedProprietary(PrngEngineId),
    /// Open-source engine whose output stream is not yet calibrated against a local golden fixture.
    #[error("open PRNG engine pending golden stream verification: {0:?}")]
    UnverifiedPendingGolden(PrngEngineId),
    /// Requested distribution is not defined for this open-verifiable engine.
    #[error("distribution {dist:?} is unsupported for open PRNG engine {engine:?}")]
    UnsupportedDistribution {
        engine: PrngEngineId,
        dist: StreamDist,
    },
}

/// All bit-exact golden-verified open-source `(engine, distribution)` streams indexed in the
/// default seed bank. Uncalibrated engines (e.g., PyTorch CPU/CUDA pending local PyTorch goldens)
/// are intentionally excluded under Tenet #2 honesty.
pub const OPEN_ENGINE_STREAMS: &[(PrngEngineId, StreamDist)] = &[
    (PrngEngineId::PythonMt19937BoxMuller, StreamDist::Uniform),
    (PrngEngineId::PythonMt19937BoxMuller, StreamDist::Normal),
    (PrngEngineId::NumpyMt19937Polar, StreamDist::Uniform),
    (PrngEngineId::NumpyMt19937Polar, StreamDist::Normal),
    (PrngEngineId::NumpyPcg64Ziggurat, StreamDist::Uniform),
    (PrngEngineId::NumpyPcg64Ziggurat, StreamDist::Normal),
    (PrngEngineId::RMt19937Inversion, StreamDist::Uniform),
    (PrngEngineId::RMt19937Inversion, StreamDist::Normal),
    (PrngEngineId::JuliaXoshiro256ppZiggurat, StreamDist::Uniform),
    (PrngEngineId::GlibcRand, StreamDist::Uniform),
    (PrngEngineId::MsvcrtLcg15, StreamDist::Uniform),
    (PrngEngineId::JavaLcg48, StreamDist::Uniform),
    (PrngEngineId::JavaLcg48, StreamDist::Normal),
    (PrngEngineId::ExcelVbaLcg24, StreamDist::Uniform),
    (PrngEngineId::MatlabMt19937Uniform, StreamDist::Uniform),
];

/// Generates `len` IEEE-754 `f64` values for an open-verifiable `(engine, dist, seed)`.
pub fn generate_stream(
    engine: PrngEngineId,
    dist: StreamDist,
    seed: u64,
    len: usize,
) -> Result<Vec<f64>, PrngEngineError> {
    let mut out = vec![0.0; len];
    generate_stream_into(engine, dist, seed, &mut out)?;
    Ok(out)
}

/// Fills `out` with bit-exact values from an open-verifiable `(engine, dist, seed)`.
pub fn generate_stream_into(
    engine: PrngEngineId,
    dist: StreamDist,
    seed: u64,
    out: &mut [f64],
) -> Result<(), PrngEngineError> {
    if !engine.is_verified_open() {
        return Err(PrngEngineError::UnverifiedProprietary(engine));
    }

    match (engine, dist) {
        (PrngEngineId::PythonMt19937BoxMuller, StreamDist::Uniform) => {
            let mut mt = Mt19937::from_python_seed(seed);
            for slot in out.iter_mut() {
                *slot = mt.next_res53();
            }
            Ok(())
        }
        (PrngEngineId::PythonMt19937BoxMuller, StreamDist::Normal) => {
            let mut mt = Mt19937::from_python_seed(seed);
            let mut cached: Option<f64> = None;
            for slot in out.iter_mut() {
                if let Some(z) = cached.take() {
                    *slot = z;
                } else {
                    let x2pi = mt.next_res53() * core::f64::consts::TAU;
                    let g2rad = (-2.0 * (1.0 - mt.next_res53()).ln()).sqrt();
                    *slot = x2pi.cos() * g2rad;
                    cached = Some(x2pi.sin() * g2rad);
                }
            }
            Ok(())
        }
        (PrngEngineId::NumpyMt19937Polar, StreamDist::Uniform) => {
            let mut mt = Mt19937::from_genrand(seed as u32);
            for slot in out.iter_mut() {
                *slot = mt.next_res53();
            }
            Ok(())
        }
        (PrngEngineId::NumpyMt19937Polar, StreamDist::Normal) => {
            let mut mt = Mt19937::from_genrand(seed as u32);
            let mut cached: Option<f64> = None;
            for slot in out.iter_mut() {
                if let Some(z) = cached.take() {
                    *slot = z;
                } else {
                    loop {
                        let x1 = 2.0 * mt.next_res53() - 1.0;
                        let x2 = 2.0 * mt.next_res53() - 1.0;
                        let r2 = x1 * x1 + x2 * x2;
                        if r2 > 0.0 && r2 < 1.0 {
                            let f = (-2.0 * r2.ln() / r2).sqrt();
                            cached = Some(f * x1);
                            *slot = f * x2;
                            break;
                        }
                    }
                }
            }
            Ok(())
        }
        (PrngEngineId::MatlabMt19937Uniform, StreamDist::Uniform) => {
            let eff = if seed == 0 { 5489u32 } else { seed as u32 };
            let mut mt = Mt19937::from_genrand(eff);
            for slot in out.iter_mut() {
                *slot = mt.next_res53();
            }
            Ok(())
        }
        (PrngEngineId::MatlabMt19937Uniform, StreamDist::Normal) => Err(
            PrngEngineError::UnverifiedProprietary(PrngEngineId::MatlabMt19937ZigguratNormal),
        ),
        (PrngEngineId::NumpyPcg64Ziggurat, StreamDist::Uniform) => {
            let mut pcg = NumpyPcg64::from_seed(seed);
            for slot in out.iter_mut() {
                *slot = pcg.next_double();
            }
            Ok(())
        }
        (PrngEngineId::NumpyPcg64Ziggurat, StreamDist::Normal) => {
            let mut pcg = NumpyPcg64::from_seed(seed);
            let zig = ziggurat_table();
            for slot in out.iter_mut() {
                *slot = pcg.next_standard_normal(zig);
            }
            Ok(())
        }
        (PrngEngineId::RMt19937Inversion, StreamDist::Uniform) => {
            let mut mt = Mt19937::from_r_seed(seed);
            for slot in out.iter_mut() {
                *slot = mt.next_r_unif();
            }
            Ok(())
        }
        (PrngEngineId::RMt19937Inversion, StreamDist::Normal) => {
            let mut mt = Mt19937::from_r_seed(seed);
            const BIG: f64 = 134_217_728.0; // 2^27
            for slot in out.iter_mut() {
                let u1 = mt.next_r_unif();
                let combined = ((BIG * u1).trunc() + mt.next_r_unif()) / BIG;
                *slot = wichura_as241_qnorm(combined);
            }
            Ok(())
        }
        (PrngEngineId::JuliaXoshiro256ppZiggurat, StreamDist::Uniform) => {
            let mut rng = Xoshiro256pp::from_splitmix64(seed);
            for slot in out.iter_mut() {
                *slot = rng.next_double();
            }
            Ok(())
        }
        (PrngEngineId::JuliaXoshiro256ppZiggurat, StreamDist::Normal) => {
            Err(PrngEngineError::UnsupportedDistribution { engine, dist })
        }
        (
            PrngEngineId::PyTorchMt19937BoxMuller | PrngEngineId::PyTorchPhilox4x32BoxMuller,
            _,
        ) => Err(PrngEngineError::UnverifiedPendingGolden(engine)),
        (PrngEngineId::GlibcRand, StreamDist::Uniform) => {
            let mut rng = GlibcRand::from_seed(seed as u32);
            for slot in out.iter_mut() {
                *slot = f64::from(rng.next_i32()) / 2_147_483_647.0;
            }
            Ok(())
        }
        (PrngEngineId::GlibcRand, StreamDist::Normal) => {
            Err(PrngEngineError::UnsupportedDistribution { engine, dist })
        }
        (PrngEngineId::MsvcrtLcg15, StreamDist::Uniform) => {
            let mut state = seed as u32;
            for slot in out.iter_mut() {
                state = state.wrapping_mul(214_013).wrapping_add(2_531_011);
                let raw = (state >> 16) & 0x7FFF;
                *slot = f64::from(raw) / 32_767.0;
            }
            Ok(())
        }
        (PrngEngineId::MsvcrtLcg15, StreamDist::Normal) => {
            Err(PrngEngineError::UnsupportedDistribution { engine, dist })
        }
        (PrngEngineId::JavaLcg48, StreamDist::Uniform) => {
            let mut java = JavaRandom::from_seed(seed);
            for slot in out.iter_mut() {
                *slot = java.next_double();
            }
            Ok(())
        }
        (PrngEngineId::JavaLcg48, StreamDist::Normal) => {
            let mut java = JavaRandom::from_seed(seed);
            for slot in out.iter_mut() {
                *slot = java.next_gaussian();
            }
            Ok(())
        }
        (PrngEngineId::ExcelVbaLcg24, StreamDist::Uniform) => {
            let mut state = (seed as u32) & 0x00FF_FFFF;
            for slot in out.iter_mut() {
                state = state
                    .wrapping_mul(1_140_671_485)
                    .wrapping_add(12_820_163)
                    & 0x00FF_FFFF;
                *slot = f64::from(state) / 16_777_216.0;
            }
            Ok(())
        }
        (PrngEngineId::ExcelVbaLcg24, StreamDist::Normal) => {
            Err(PrngEngineError::UnsupportedDistribution { engine, dist })
        }
        (
            PrngEngineId::MatlabMt19937ZigguratNormal
            | PrngEngineId::StataMt64ZigguratNormal
            | PrngEngineId::SpssMt19937Normal,
            _,
        ) => Err(PrngEngineError::UnverifiedProprietary(engine)),
    }
}

// ============================================================================
// MT19937 (Matsumoto & Nishimura 1998) — Python, NumPy Legacy, MATLAB, R, PyTorch
// ============================================================================

const MT_N: usize = 624;
const MT_M: usize = 397;
const MT_MATRIX_A: u32 = 0x9908_B0DF;
const MT_UPPER_MASK: u32 = 0x8000_0000;
const MT_LOWER_MASK: u32 = 0x7FFF_FFFF;

struct Mt19937 {
    mt: [u32; MT_N],
    mti: usize,
}

impl Mt19937 {
    fn from_genrand(s: u32) -> Self {
        let mut mt = [0u32; MT_N];
        mt[0] = s;
        for i in 1..MT_N {
            let prev = mt[i - 1];
            mt[i] = 1_812_433_253u32
                .wrapping_mul(prev ^ (prev >> 30))
                .wrapping_add(i as u32);
        }
        Self { mt, mti: MT_N }
    }

    fn from_python_seed(seed: u64) -> Self {
        let mut key = [0u32; 2];
        let key_len = if seed == 0 {
            key[0] = 0;
            1usize
        } else if seed <= u64::from(u32::MAX) {
            key[0] = seed as u32;
            1usize
        } else {
            key[0] = seed as u32;
            key[1] = (seed >> 32) as u32;
            2usize
        };
        Self::init_by_array(&key[..key_len])
    }

    fn init_by_array(init_key: &[u32]) -> Self {
        let mut st = Self::from_genrand(19_650_218);
        let mut i = 1usize;
        let mut j = 0usize;
        let key_len = init_key.len();
        let mut k = MT_N.max(key_len);
        while k > 0 {
            let prev = st.mt[i - 1];
            st.mt[i] = (st.mt[i] ^ (prev ^ (prev >> 30)).wrapping_mul(1_664_525))
                .wrapping_add(init_key[j])
                .wrapping_add(j as u32);
            i += 1;
            j += 1;
            if i >= MT_N {
                st.mt[0] = st.mt[MT_N - 1];
                i = 1;
            }
            if j >= key_len {
                j = 0;
            }
            k -= 1;
        }
        for _ in 0..(MT_N - 1) {
            let prev = st.mt[i - 1];
            st.mt[i] = (st.mt[i] ^ (prev ^ (prev >> 30)).wrapping_mul(1_566_083_941))
                .wrapping_sub(i as u32);
            i += 1;
            if i >= MT_N {
                st.mt[0] = st.mt[MT_N - 1];
                i = 1;
            }
        }
        st.mt[0] = 0x8000_0000;
        st.mti = MT_N;
        st
    }

    fn from_r_seed(seed: u64) -> Self {
        let mut s = seed as u32;
        for _ in 0..50 {
            s = s.wrapping_mul(69_069).wrapping_add(1);
        }
        // dummy[0] is overwritten with mti = 624 by R's fixup_seeds
        s = s.wrapping_mul(69_069).wrapping_add(1);
        let mut mt = [0u32; MT_N];
        let mut all_zero = true;
        for word in &mut mt {
            s = s.wrapping_mul(69_069).wrapping_add(1);
            *word = s;
            if s != 0 {
                all_zero = false;
            }
        }
        if all_zero {
            mt[0] = 0x8000_0000;
        }
        Self { mt, mti: MT_N }
    }

    #[inline]
    fn next_u32(&mut self) -> u32 {
        if self.mti >= MT_N {
            for kk in 0..(MT_N - MT_M) {
                let y = (self.mt[kk] & MT_UPPER_MASK) | (self.mt[kk + 1] & MT_LOWER_MASK);
                let mag = if (y & 1) != 0 { MT_MATRIX_A } else { 0 };
                self.mt[kk] = self.mt[kk + MT_M] ^ (y >> 1) ^ mag;
            }
            for kk in (MT_N - MT_M)..(MT_N - 1) {
                let y = (self.mt[kk] & MT_UPPER_MASK) | (self.mt[kk + 1] & MT_LOWER_MASK);
                let mag = if (y & 1) != 0 { MT_MATRIX_A } else { 0 };
                self.mt[kk] = self.mt[kk + MT_M - MT_N] ^ (y >> 1) ^ mag;
            }
            let y = (self.mt[MT_N - 1] & MT_UPPER_MASK) | (self.mt[0] & MT_LOWER_MASK);
            let mag = if (y & 1) != 0 { MT_MATRIX_A } else { 0 };
            self.mt[MT_N - 1] = self.mt[MT_M - 1] ^ (y >> 1) ^ mag;
            self.mti = 0;
        }
        let mut y = self.mt[self.mti];
        self.mti += 1;
        y ^= y >> 11;
        y ^= (y << 7) & 0x9D2C_5680;
        y ^= (y << 15) & 0xEFC6_0000;
        y ^= y >> 18;
        y
    }

    #[inline]
    fn next_res53(&mut self) -> f64 {
        let a = self.next_u32() >> 5;
        let b = self.next_u32() >> 6;
        (f64::from(a) * 67_108_864.0 + f64::from(b)) * (1.0 / 9_007_199_254_740_992.0)
    }

    #[inline]
    fn next_r_unif(&mut self) -> f64 {
        const I2_32M1: f64 = 2.328_306_436_538_696_3e-10; // 2^-32
        let x = f64::from(self.next_u32()) * I2_32M1;
        if x <= 0.0 {
            0.5 * I2_32M1
        } else if (1.0 - x) <= 0.0 {
            1.0 - 0.5 * I2_32M1
        } else {
            x
        }
    }
}

// ============================================================================
// NumPy Modern SeedSequence + PCG64 (PCG-XSL-RR-128/64) + 256-Table Ziggurat
// ============================================================================

struct ZigguratNormalTable {
    ki: [u64; 256],
    wi: [f64; 256],
    fi: [f64; 256],
}

const ZIG_NOR_R: f64 = 3.654_152_885_361_009;
const ZIG_NOR_V: f64 = 0.004_928_673_233_974_653;

fn ziggurat_table() -> &'static ZigguratNormalTable {
    static TABLE: OnceLock<ZigguratNormalTable> = OnceLock::new();
    TABLE.get_or_init(|| {
        const TWO52: f64 = 4_503_599_627_370_496.0; // 2^52
        let mut x = [0.0_f64; 256];
        let mut fi = [0.0_f64; 256];
        x[255] = ZIG_NOR_R;
        fi[255] = (-0.5 * ZIG_NOR_R * ZIG_NOR_R).exp();
        for i in (1..255).rev() {
            x[i] = (-2.0 * (ZIG_NOR_V / x[i + 1] + fi[i + 1]).ln()).sqrt();
            fi[i] = (-0.5 * x[i] * x[i]).exp();
        }
        x[0] = ZIG_NOR_V / fi[255];
        fi[0] = 1.0;

        let mut wi = [0.0_f64; 256];
        for i in 0..256 {
            wi[i] = x[i] / TWO52;
        }
        let mut ki = [0u64; 256];
        ki[0] = ((ZIG_NOR_R / x[0]) * TWO52) as u64;
        ki[1] = 0;
        for i in 2..256 {
            ki[i] = ((x[i - 1] / x[i]) * TWO52) as u64;
        }
        ZigguratNormalTable { ki, wi, fi }
    })
}

fn numpy_seed_sequence_u64x4(seed: u64) -> [u64; 4] {
    const INIT_A: u32 = 0x43b0_d7e5;
    const MULT_A: u32 = 0x931e_8875;
    const INIT_B: u32 = 0x8b51_f9dd;
    const MULT_B: u32 = 0x58f3_8ded;
    const MIX_MULT_L: u32 = 0xca01_f9dd;
    const MIX_MULT_R: u32 = 0x4973_f715;
    const XSHIFT: u32 = 16;

    let mut entropy = [0u32; 2];
    let ent_len = if seed == 0 {
        entropy[0] = 0;
        1usize
    } else if seed <= u64::from(u32::MAX) {
        entropy[0] = seed as u32;
        1usize
    } else {
        entropy[0] = seed as u32;
        entropy[1] = (seed >> 32) as u32;
        2usize
    };

    let mut hash_const = INIT_A;
    let mut hashmix = |value: u32| -> u32 {
        let mut v = value ^ hash_const;
        hash_const = hash_const.wrapping_mul(MULT_A);
        v = v.wrapping_mul(hash_const);
        v ^ (v >> XSHIFT)
    };
    let mix = |x: u32, y: u32| -> u32 {
        let mut r = MIX_MULT_L
            .wrapping_mul(x)
            .wrapping_sub(MIX_MULT_R.wrapping_mul(y));
        r ^= r >> XSHIFT;
        r
    };

    let mut pool = [0u32; 4];
    for (i, slot) in pool.iter_mut().enumerate() {
        let val = if i < ent_len { entropy[i] } else { 0 };
        *slot = hashmix(val);
    }
    for i_src in 0..4 {
        for i_dst in 0..4 {
            if i_src != i_dst {
                pool[i_dst] = mix(pool[i_dst], hashmix(pool[i_src]));
            }
        }
    }

    // Generate 8 u32 words -> 4 little-endian u64 words
    let mut gen_const = INIT_B;
    let mut words = [0u32; 8];
    for (idx, word) in words.iter_mut().enumerate() {
        let mut data_val = pool[idx % 4];
        data_val ^= gen_const;
        gen_const = gen_const.wrapping_mul(MULT_B);
        data_val = data_val.wrapping_mul(gen_const);
        data_val ^= data_val >> XSHIFT;
        *word = data_val;
    }

    let mut out = [0u64; 4];
    for i in 0..4 {
        out[i] = u64::from(words[2 * i]) | (u64::from(words[2 * i + 1]) << 32);
    }
    out
}

struct NumpyPcg64 {
    state: u128,
    inc: u128,
}

impl NumpyPcg64 {
    const MULT: u128 = 0x2360_ed05_1fc6_5da4_4385_df64_9fcc_f645;

    fn from_seed(seed: u64) -> Self {
        let st = numpy_seed_sequence_u64x4(seed);
        let init_state = (u128::from(st[0]) << 64) | u128::from(st[1]);
        let init_seq = (u128::from(st[2]) << 64) | u128::from(st[3]);
        let mut pcg = Self {
            state: 0,
            inc: (init_seq << 1) | 1,
        };
        pcg.step();
        pcg.state = pcg.state.wrapping_add(init_state);
        pcg.step();
        pcg
    }

    #[inline]
    fn step(&mut self) {
        self.state = self.state.wrapping_mul(Self::MULT).wrapping_add(self.inc);
    }

    #[inline]
    fn next_u64(&mut self) -> u64 {
        self.step();
        let x = ((self.state >> 64) as u64) ^ (self.state as u64);
        let rot = (self.state >> 122) as u32;
        x.rotate_right(rot)
    }

    #[inline]
    fn next_double(&mut self) -> f64 {
        ((self.next_u64() >> 11) as f64) * (1.0 / 9_007_199_254_740_992.0)
    }

    fn next_standard_normal(&mut self, zig: &ZigguratNormalTable) -> f64 {
        loop {
            let mut r = self.next_u64();
            let idx = (r & 0xFF) as usize;
            r >>= 8;
            let sign = (r & 1) != 0;
            let rabs = (r >> 1) & 0x000F_FFFF_FFFF_FFFF;
            let mut val = (rabs as f64) * zig.wi[idx];
            if sign {
                val = -val;
            }
            if rabs < zig.ki[idx] {
                return val;
            }
            if idx == 0 {
                loop {
                    let xx = -(1.0 - self.next_double()).ln() / ZIG_NOR_R;
                    let yy = -(1.0 - self.next_double()).ln();
                    if yy + yy >= xx * xx {
                        return if sign {
                            -(ZIG_NOR_R + xx)
                        } else {
                            ZIG_NOR_R + xx
                        };
                    }
                }
            } else {
                let f_prev = if idx == 1 { 1.0 } else { zig.fi[idx - 1] };
                if (f_prev - zig.fi[idx]) * self.next_double() + zig.fi[idx]
                    < (-0.5 * val * val).exp()
                {
                    return val;
                }
            }
        }
    }
}

// ============================================================================
// Wichura AS 241 (1988) Standard Normal Quantile `qnorm` (16-Digit Rational)
// ============================================================================

/// Exact Wichura (1988) Algorithm AS 241 (`ppnd16`) standard normal quantile function.
#[must_use]
pub fn wichura_as241_qnorm(p: f64) -> f64 {
    if p <= 0.0 {
        return f64::NEG_INFINITY;
    }
    if p >= 1.0 {
        return f64::INFINITY;
    }
    let q = p - 0.5;
    if q.abs() <= 0.425 {
        let r = 0.180_625 - q * q;
        let num = ((((((2.509_080_928_730_122_7e3 * r + 3.343_057_558_358_813e4) * r
            + 6.726_577_092_700_87e4)
            * r
            + 4.592_195_393_154_987e4)
            * r
            + 1.373_169_376_550_946e4)
            * r
            + 1.971_590_950_306_551_4e3)
            * r
            + 1.331_416_678_917_843_8e2)
            * r
            + 3.387_132_872_796_366_6;
        let den = ((((((5.226_495_278_852_854e3 * r + 2.872_908_573_572_194_3e4) * r
            + 3.930_789_580_009_271e4)
            * r
            + 2.121_379_430_158_659_6e4)
            * r
            + 5.394_196_021_424_751e3)
            * r
            + 6.871_870_074_920_579e2)
            * r
            + 4.231_333_070_160_091e1)
            * r
            + 1.0;
        return q * num / den;
    }

    let r_raw = if q < 0.0 { p } else { 1.0 - p };
    let r = (-r_raw.ln()).sqrt();
    let val = if r <= 5.0 {
        let r = r - 1.6;
        let num = ((((((7.745_450_142_783_414e-4 * r + 2.272_384_498_926_918_4e-2) * r
            + 2.417_807_251_774_506e-1)
            * r
            + 1.270_458_252_452_368_4)
            * r
            + 3.647_848_324_763_204_6)
            * r
            + 5.769_497_221_460_691)
            * r
            + 4.630_337_846_156_546)
            * r
            + 1.423_437_110_749_683_6;
        let den = ((((((1.050_750_071_644_416_8e-9 * r + 5.475_938_084_995_345e-4) * r
            + 1.519_866_656_361_645_7e-2)
            * r
            + 1.481_039_764_274_800_7e-1)
            * r
            + 6.897_673_349_851e-1)
            * r
            + 1.676_384_830_183_803_8)
            * r
            + 2.053_191_626_637_759)
            * r
            + 1.0;
        num / den
    } else {
        let r = r - 5.0;
        let num = ((((((2.010_334_399_292_288_1e-7 * r + 2.711_555_568_743_487_6e-5) * r
            + 1.242_660_947_388_078_4e-3)
            * r
            + 2.653_218_952_657_612_3e-2)
            * r
            + 2.965_605_718_285_049e-1)
            * r
            + 1.784_826_539_917_291_3)
            * r
            + 5.463_784_911_164_114)
            * r
            + 6.657_904_643_501_103;
        let den = ((((((2.044_263_103_389_939_8e-15 * r + 1.421_511_758_316_446e-7) * r
            + 1.846_318_317_510_054_7e-5)
            * r
            + 7.868_691_311_456_133e-4)
            * r
            + 1.487_536_129_085_061_5e-2)
            * r
            + 1.369_298_809_227_358e-1)
            * r
            + 5.998_322_065_558_879e-1)
            * r
            + 1.0;
        num / den
    };
    if q < 0.0 { -val } else { val }
}

// ============================================================================
// Julia Xoshiro256++ (Blackman & Vigna 2021) + SplitMix64 Seeding
// ============================================================================

struct Xoshiro256pp {
    s: [u64; 4],
}

impl Xoshiro256pp {
    fn from_splitmix64(mut x: u64) -> Self {
        let mut s = [0u64; 4];
        for slot in &mut s {
            x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = x;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            *slot = z ^ (z >> 31);
        }
        Self { s }
    }

    #[inline]
    fn next_u64(&mut self) -> u64 {
        let res = self.s[0]
            .wrapping_add(self.s[3])
            .rotate_left(23)
            .wrapping_add(self.s[0]);
        let t = self.s[1] << 17;
        self.s[2] ^= self.s[0];
        self.s[3] ^= self.s[1];
        self.s[1] ^= self.s[2];
        self.s[0] ^= self.s[3];
        self.s[2] ^= t;
        self.s[3] = self.s[3].rotate_left(45);
        res
    }

    #[inline]
    fn next_double(&mut self) -> f64 {
        ((self.next_u64() >> 11) as f64) * (1.0 / 9_007_199_254_740_992.0)
    }
}

// ============================================================================
// glibc Type-3 Additive Lagged Fibonacci (`srand` / `rand`)
// ============================================================================

struct GlibcRand {
    r: [u32; 31],
    idx: usize,
}

impl GlibcRand {
    fn from_seed(seed: u32) -> Self {
        let mut r = [0i64; 344];
        r[0] = i64::from(if seed == 0 { 1i32 } else { seed as i32 });
        for i in 1..31 {
            let mut val = (16_807i64 * r[i - 1]) % 2_147_483_647i64;
            if val < 0 {
                val += 2_147_483_647i64;
            }
            r[i] = val;
        }
        for i in 31..34 {
            r[i] = r[i - 31];
        }
        for i in 34..344 {
            r[i] = (r[i - 31] + r[i - 3]) & 0xFFFF_FFFF;
        }
        let mut ring = [0u32; 31];
        for i in 0..31 {
            ring[i] = r[344 - 31 + i] as u32;
        }
        Self { r: ring, idx: 0 }
    }

    #[inline]
    fn next_i32(&mut self) -> i32 {
        let front = (self.idx + 28) % 31;
        let rear = self.idx;
        let val = self.r[front].wrapping_add(self.r[rear]);
        self.r[rear] = val;
        self.idx = (self.idx + 1) % 31;
        (val >> 1) as i32
    }
}

// ============================================================================
// Java 48-Bit LCG (`java.util.Random`)
// ============================================================================

struct JavaRandom {
    state: u64,
    cached_gaussian: Option<f64>,
}

impl JavaRandom {
    const MULT: u64 = 0x0005_DEEC_E66D;
    const MASK: u64 = (1u64 << 48) - 1;

    fn from_seed(seed: u64) -> Self {
        Self {
            state: (seed ^ Self::MULT) & Self::MASK,
            cached_gaussian: None,
        }
    }

    #[inline]
    fn next_bits(&mut self, bits: u32) -> u32 {
        self.state = self.state.wrapping_mul(Self::MULT).wrapping_add(11) & Self::MASK;
        (self.state >> (48 - bits)) as u32
    }

    #[inline]
    fn next_double(&mut self) -> f64 {
        let hi = u64::from(self.next_bits(26));
        let lo = u64::from(self.next_bits(27));
        (((hi << 27) + lo) as f64) / 9_007_199_254_740_992.0
    }

    fn next_gaussian(&mut self) -> f64 {
        if let Some(z) = self.cached_gaussian.take() {
            return z;
        }
        loop {
            let v1 = 2.0 * self.next_double() - 1.0;
            let v2 = 2.0 * self.next_double() - 1.0;
            let s = v1 * v1 + v2 * v2;
            if s > 0.0 && s < 1.0 {
                let mult = (-2.0 * s.ln() / s).sqrt();
                self.cached_gaussian = Some(v2 * mult);
                return v1 * mult;
            }
        }
    }
}
