//! Auto-promoting exact integer (`ExactInt`), exact rational (`ExactRational`),
//! and rounding-mode + IEEE-754 `binary64` jitter decimal interval arithmetic.

use std::cmp::Ordering;
use std::hash::{Hash, Hasher};
use std::ops::{Add, Div, Mul, Neg, Sub};

use ns_core::ids::RoundingMode;
use ns_core::number::{NUM_FLAG_PRECISION_OVERFLOW, ReportedNumber, UNKNOWN_PRECISION_EXP};
use num_bigint::{BigInt, Sign};
use num_traits::{Signed, ToPrimitive, Zero};
use thiserror::Error;

/// Safety cap on decimal exponent magnitudes to prevent hostile OOM allocations.
pub const MAX_ABS_DECIMAL_EXP: i32 = 4_096;

/// Errors returned by exact integer and decimal-interval conversions.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum ExactIntError {
    #[error("numeric literal or decimal exponent exceeds exact-arithmetic bounds")]
    PrecisionOverflow,
    #[error("reported number has unknown precision_exp")]
    UnknownPrecision,
    #[error("division by zero in exact arithmetic")]
    DivisionByZero,
    #[error("negative exponent passed to unsigned power helper")]
    NegativeExponent,
}

/// Auto-promoting signed exact integer (`i128` fast path, seamless promotion to `BigInt` on overflow).
#[derive(Clone, Debug)]
pub enum ExactInt {
    I128(i128),
    Big(BigInt),
}

impl Default for ExactInt {
    fn default() -> Self {
        Self::I128(0)
    }
}

impl ExactInt {
    #[must_use]
    pub const fn from_i128(v: i128) -> Self {
        Self::I128(v)
    }

    #[must_use]
    pub const fn from_i64(v: i64) -> Self {
        Self::I128(v as i128)
    }

    #[must_use]
    pub const fn from_u64(v: u64) -> Self {
        Self::I128(v as i128)
    }

    #[must_use]
    pub fn from_u128(v: u128) -> Self {
        if let Ok(s) = i128::try_from(v) {
            Self::I128(s)
        } else {
            Self::Big(BigInt::from(v))
        }
    }

    #[must_use]
    pub fn from_bigint(b: BigInt) -> Self {
        if let Some(v) = b.to_i128() {
            Self::I128(v)
        } else {
            Self::Big(b)
        }
    }

    #[must_use]
    pub const fn is_big(&self) -> bool {
        matches!(self, Self::Big(_))
    }

    #[must_use]
    pub fn to_bigint(&self) -> BigInt {
        match self {
            Self::I128(v) => BigInt::from(*v),
            Self::Big(b) => b.clone(),
        }
    }

    #[must_use]
    pub fn to_i128(&self) -> Option<i128> {
        match self {
            Self::I128(v) => Some(*v),
            Self::Big(b) => b.to_i128(),
        }
    }

    #[must_use]
    pub fn is_zero(&self) -> bool {
        match self {
            Self::I128(v) => *v == 0,
            Self::Big(b) => b.is_zero(),
        }
    }

    #[must_use]
    pub fn is_negative(&self) -> bool {
        match self {
            Self::I128(v) => *v < 0,
            Self::Big(b) => b.is_negative(),
        }
    }

    #[must_use]
    pub fn is_positive(&self) -> bool {
        match self {
            Self::I128(v) => *v > 0,
            Self::Big(b) => b.is_positive(),
        }
    }

    #[must_use]
    pub fn is_even(&self) -> bool {
        match self {
            Self::I128(v) => (v & 1) == 0,
            Self::Big(b) => (b & BigInt::from(1u8)).is_zero(),
        }
    }

    #[must_use]
    pub fn abs(&self) -> Self {
        match self {
            Self::I128(v) => match v.checked_abs() {
                Some(a) => Self::I128(a),
                None => Self::Big(BigInt::from(*v).abs()),
            },
            Self::Big(b) => Self::Big(b.abs()),
        }
    }

    #[must_use]
    pub fn checked_add_promote(&self, rhs: &Self) -> Self {
        match (self, rhs) {
            (Self::I128(a), Self::I128(b)) => match a.checked_add(*b) {
                Some(sum) => Self::I128(sum),
                None => Self::Big(BigInt::from(*a) + BigInt::from(*b)),
            },
            _ => Self::Big(self.to_bigint() + rhs.to_bigint()),
        }
    }

    #[must_use]
    pub fn checked_sub_promote(&self, rhs: &Self) -> Self {
        match (self, rhs) {
            (Self::I128(a), Self::I128(b)) => match a.checked_sub(*b) {
                Some(diff) => Self::I128(diff),
                None => Self::Big(BigInt::from(*a) - BigInt::from(*b)),
            },
            _ => Self::Big(self.to_bigint() - rhs.to_bigint()),
        }
    }

    #[must_use]
    pub fn checked_mul_promote(&self, rhs: &Self) -> Self {
        match (self, rhs) {
            (Self::I128(a), Self::I128(b)) => match a.checked_mul(*b) {
                Some(prod) => Self::I128(prod),
                None => Self::Big(BigInt::from(*a) * BigInt::from(*b)),
            },
            _ => Self::Big(self.to_bigint() * rhs.to_bigint()),
        }
    }

    #[must_use]
    pub fn checked_neg_promote(&self) -> Self {
        match self {
            Self::I128(a) => match a.checked_neg() {
                Some(n) => Self::I128(n),
                None => Self::Big(-BigInt::from(*a)),
            },
            Self::Big(b) => Self::Big(-b),
        }
    }

    /// Truncating integer division (`a / b`), promoting cleanly if `i128::MIN / -1` occurs.
    pub fn div_trunc(&self, rhs: &Self) -> Result<Self, ExactIntError> {
        if rhs.is_zero() {
            return Err(ExactIntError::DivisionByZero);
        }
        match (self, rhs) {
            (Self::I128(a), Self::I128(b)) => match a.checked_div(*b) {
                Some(q) => Ok(Self::I128(q)),
                None => Ok(Self::Big(BigInt::from(*a) / BigInt::from(*b))),
            },
            _ => Ok(Self::from_bigint(self.to_bigint() / rhs.to_bigint())),
        }
    }

    /// Mathematical floor division `floor(self / rhs)`.
    pub fn div_floor(&self, rhs: &Self) -> Result<Self, ExactIntError> {
        if rhs.is_zero() {
            return Err(ExactIntError::DivisionByZero);
        }
        let a = self.to_bigint();
        let b = rhs.to_bigint();
        let q = &a / &b;
        let r = &a % &b;
        let needs_dec = !r.is_zero() && ((a.sign() == Sign::Minus) != (b.sign() == Sign::Minus));
        let res = if needs_dec { q - BigInt::from(1u8) } else { q };
        Ok(Self::from_bigint(res))
    }

    /// Mathematical ceiling division `ceil(self / rhs)`.
    pub fn div_ceil(&self, rhs: &Self) -> Result<Self, ExactIntError> {
        if rhs.is_zero() {
            return Err(ExactIntError::DivisionByZero);
        }
        let a = self.to_bigint();
        let b = rhs.to_bigint();
        let q = &a / &b;
        let r = &a % &b;
        let needs_inc = !r.is_zero() && ((a.sign() == Sign::Minus) == (b.sign() == Sign::Minus));
        let res = if needs_inc { q + BigInt::from(1u8) } else { q };
        Ok(Self::from_bigint(res))
    }

    /// Euclidean division `(q, r)` with `0 <= r < |rhs|`.
    pub fn div_rem_euclid(&self, rhs: &Self) -> Result<(Self, Self), ExactIntError> {
        if rhs.is_zero() {
            return Err(ExactIntError::DivisionByZero);
        }
        let a = self.to_bigint();
        let b = rhs.to_bigint();
        let mut q = &a / &b;
        let mut r = &a % &b;
        if r.is_negative() {
            if b.is_positive() {
                q -= BigInt::from(1u8);
                r += &b;
            } else {
                q += BigInt::from(1u8);
                r -= &b;
            }
        }
        Ok((Self::from_bigint(q), Self::from_bigint(r)))
    }

    #[must_use]
    pub fn pow_u32(&self, exp: u32) -> Self {
        match self {
            Self::I128(v) => {
                if let Some(p) = v.checked_pow(exp) {
                    Self::I128(p)
                } else {
                    Self::Big(BigInt::from(*v).pow(exp))
                }
            }
            Self::Big(b) => Self::Big(b.pow(exp)),
        }
    }

    #[must_use]
    pub fn to_f64(&self) -> f64 {
        match self {
            Self::I128(v) => *v as f64,
            Self::Big(b) => b.to_f64().unwrap_or(if b.is_negative() {
                f64::NEG_INFINITY
            } else {
                f64::INFINITY
            }),
        }
    }
}

impl PartialEq for ExactInt {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::I128(a), Self::I128(b)) => a == b,
            (Self::I128(a), Self::Big(b)) => b.to_i128() == Some(*a),
            (Self::Big(a), Self::I128(b)) => a.to_i128() == Some(*b),
            (Self::Big(a), Self::Big(b)) => a == b,
        }
    }
}

impl Eq for ExactInt {}

impl PartialOrd for ExactInt {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ExactInt {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::I128(a), Self::I128(b)) => a.cmp(b),
            (Self::Big(a), Self::Big(b)) => a.cmp(b),
            _ => self.to_bigint().cmp(&other.to_bigint()),
        }
    }
}

impl Hash for ExactInt {
    fn hash<H: Hasher>(&self, state: &mut H) {
        match self {
            Self::I128(v) => {
                0u8.hash(state);
                v.hash(state);
            }
            Self::Big(b) => {
                if let Some(v) = b.to_i128() {
                    0u8.hash(state);
                    v.hash(state);
                } else {
                    1u8.hash(state);
                    b.hash(state);
                }
            }
        }
    }
}

impl Add for &ExactInt {
    type Output = ExactInt;
    fn add(self, rhs: Self) -> ExactInt {
        self.checked_add_promote(rhs)
    }
}

impl Add for ExactInt {
    type Output = Self;
    fn add(self, rhs: Self) -> Self {
        self.checked_add_promote(&rhs)
    }
}

impl Sub for &ExactInt {
    type Output = ExactInt;
    fn sub(self, rhs: Self) -> ExactInt {
        self.checked_sub_promote(rhs)
    }
}

impl Sub for ExactInt {
    type Output = Self;
    fn sub(self, rhs: Self) -> Self {
        self.checked_sub_promote(&rhs)
    }
}

impl Mul for &ExactInt {
    type Output = ExactInt;
    fn mul(self, rhs: Self) -> ExactInt {
        self.checked_mul_promote(rhs)
    }
}

impl Mul for ExactInt {
    type Output = Self;
    fn mul(self, rhs: Self) -> Self {
        self.checked_mul_promote(&rhs)
    }
}

impl Neg for &ExactInt {
    type Output = ExactInt;
    fn neg(self) -> ExactInt {
        self.checked_neg_promote()
    }
}

impl Neg for ExactInt {
    type Output = Self;
    fn neg(self) -> Self {
        self.checked_neg_promote()
    }
}

impl Div for &ExactInt {
    type Output = Result<ExactInt, ExactIntError>;
    fn div(self, rhs: Self) -> Self::Output {
        self.div_trunc(rhs)
    }
}

impl Div for ExactInt {
    type Output = Result<Self, ExactIntError>;
    fn div(self, rhs: Self) -> Self::Output {
        self.div_trunc(&rhs)
    }
}

/// Exact power of 10 (`10^exp`), using `I128` for `exp <= 38` and auto-promoting to `Big` above.
#[must_use]
pub fn pow10_exact(exp: u32) -> ExactInt {
    if exp <= 38 {
        ExactInt::I128(10_i128.pow(exp))
    } else {
        ExactInt::Big(BigInt::from(10u8).pow(exp))
    }
}

/// Exact power of 2 (`2^exp`), using `I128` for `exp <= 126` and auto-promoting to `Big` above.
#[must_use]
pub fn pow2_exact(exp: u32) -> ExactInt {
    if exp <= 126 {
        ExactInt::I128(1_i128 << exp)
    } else {
        ExactInt::Big(BigInt::from(1u8) << exp)
    }
}

/// Exact signed rational `num / den` with strictly positive denominator `den > 0`.
#[derive(Clone, Debug)]
pub struct ExactRational {
    num: ExactInt,
    den: ExactInt,
}

impl ExactRational {
    pub fn new(num: ExactInt, den: ExactInt) -> Result<Self, ExactIntError> {
        if den.is_zero() {
            return Err(ExactIntError::DivisionByZero);
        }
        if den.is_negative() {
            Ok(Self {
                num: -num,
                den: -den,
            })
        } else {
            Ok(Self { num, den })
        }
    }

    #[must_use]
    pub const fn from_i64(v: i64) -> Self {
        Self {
            num: ExactInt::I128(v as i128),
            den: ExactInt::I128(1),
        }
    }

    #[must_use]
    pub const fn from_i128(v: i128) -> Self {
        Self {
            num: ExactInt::I128(v),
            den: ExactInt::I128(1),
        }
    }

    #[must_use]
    pub fn from_exact_int(v: ExactInt) -> Self {
        Self {
            num: v,
            den: ExactInt::I128(1),
        }
    }

    #[must_use]
    pub const fn num(&self) -> &ExactInt {
        &self.num
    }

    #[must_use]
    pub const fn den(&self) -> &ExactInt {
        &self.den
    }

    #[must_use]
    pub fn is_zero(&self) -> bool {
        self.num.is_zero()
    }

    #[must_use]
    pub fn is_negative(&self) -> bool {
        self.num.is_negative()
    }

    #[must_use]
    pub fn is_positive(&self) -> bool {
        self.num.is_positive()
    }

    #[must_use]
    pub fn neg(&self) -> Self {
        Self {
            num: -&self.num,
            den: self.den.clone(),
        }
    }

    #[must_use]
    pub fn abs(&self) -> Self {
        Self {
            num: self.num.abs(),
            den: self.den.clone(),
        }
    }

    #[must_use]
    pub fn add(&self, other: &Self) -> Self {
        if self.den == other.den {
            Self {
                num: &self.num + &other.num,
                den: self.den.clone(),
            }
        } else {
            Self {
                num: &(&self.num * &other.den) + &(&other.num * &self.den),
                den: &self.den * &other.den,
            }
        }
    }

    #[must_use]
    pub fn sub(&self, other: &Self) -> Self {
        if self.den == other.den {
            Self {
                num: &self.num - &other.num,
                den: self.den.clone(),
            }
        } else {
            Self {
                num: &(&self.num * &other.den) - &(&other.num * &self.den),
                den: &self.den * &other.den,
            }
        }
    }

    #[must_use]
    pub fn mul(&self, other: &Self) -> Self {
        Self {
            num: &self.num * &other.num,
            den: &self.den * &other.den,
        }
    }

    pub fn div(&self, other: &Self) -> Result<Self, ExactIntError> {
        if other.is_zero() {
            return Err(ExactIntError::DivisionByZero);
        }
        Self::new(&self.num * &other.den, &self.den * &other.num)
    }

    #[must_use]
    pub fn square(&self) -> Self {
        self.mul(self)
    }

    /// Converts to `f64` safely even when numerator and denominator exceed `f64::MAX`.
    #[must_use]
    pub fn to_f64(&self) -> f64 {
        if self.num.is_zero() {
            return 0.0;
        }
        // Fast path when both fit nicely in exact f64 range
        if let (ExactInt::I128(n), ExactInt::I128(d)) = (&self.num, &self.den) {
            let nf = *n as f64;
            let df = *d as f64;
            if nf.is_finite() && df.is_finite() && df != 0.0 {
                // Both |n| and |d| <= 2^53 => exact in IEEE-754 before division
                if n.unsigned_abs() <= (1u128 << 53) && d.unsigned_abs() <= (1u128 << 53) {
                    return nf / df;
                }
            }
        }
        let neg = self.num.is_negative();
        let a = self.num.to_bigint().abs();
        let b = self.den.to_bigint();
        let ba = a.bits() as i64;
        let bb = b.bits() as i64;
        let shift = ba - bb;
        let k = 60 - shift;
        let (q, _r) = if k >= 0 {
            let scaled = &a << (k as usize);
            (&scaled / &b, &scaled % &b)
        } else {
            let scaled = &b << ((-k) as usize);
            (&a / &scaled, &a % &scaled)
        };
        let qf = q.to_f64().unwrap_or(0.0);
        let mag = libm::ldexp(qf, (-k).clamp(-2_000, 2_000) as i32);
        if neg { -mag } else { mag }
    }

    #[inline]
    fn is_exact_integer_f64(&self) -> bool {
        matches!(
            (&self.num, &self.den),
            (ExactInt::I128(n), ExactInt::I128(1)) if n.unsigned_abs() <= (1u128 << 53)
        )
    }

    /// Outward downward-rounded `f64` (`<= self`).
    #[must_use]
    pub fn to_f64_floor(&self) -> f64 {
        if self.num.is_zero() {
            return 0.0;
        }
        let v = self.to_f64();
        if self.is_exact_integer_f64() {
            return v;
        }
        if v == f64::INFINITY {
            // Positive finite rational overflowed f64: largest finite f64 is strictly <= self
            return f64::MAX;
        }
        if v == f64::NEG_INFINITY {
            return f64::NEG_INFINITY;
        }
        if v == 0.0 {
            return if self.is_negative() {
                -f64::from_bits(1)
            } else {
                0.0
            };
        }
        next_down_f64(v)
    }

    /// Outward upward-rounded `f64` (`>= self`).
    #[must_use]
    pub fn to_f64_ceil(&self) -> f64 {
        if self.num.is_zero() {
            return 0.0;
        }
        let v = self.to_f64();
        if self.is_exact_integer_f64() {
            return v;
        }
        if v == f64::NEG_INFINITY {
            // Negative finite rational overflowed f64: -f64::MAX is >= self
            return -f64::MAX;
        }
        if v == f64::INFINITY {
            return f64::INFINITY;
        }
        if v == 0.0 {
            return if self.is_positive() {
                f64::from_bits(1)
            } else {
                0.0
            };
        }
        next_up_f64(v)
    }
}

impl PartialEq for ExactRational {
    fn eq(&self, other: &Self) -> bool {
        (&self.num * &other.den) == (&other.num * &self.den)
    }
}

impl Eq for ExactRational {}

impl PartialOrd for ExactRational {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ExactRational {
    fn cmp(&self, other: &Self) -> Ordering {
        (&self.num * &other.den).cmp(&(&other.num * &self.den))
    }
}

/// Pure-Rust IEEE-754 next representable `f64` toward `+infinity`.
#[must_use]
pub fn next_up_f64(x: f64) -> f64 {
    if x.is_nan() || x == f64::INFINITY {
        return x;
    }
    if x == 0.0 {
        return f64::from_bits(1);
    }
    let bits = x.to_bits();
    if x > 0.0 {
        f64::from_bits(bits + 1)
    } else {
        f64::from_bits(bits - 1)
    }
}

/// Pure-Rust IEEE-754 next representable `f64` toward `-infinity`.
#[must_use]
pub fn next_down_f64(x: f64) -> f64 {
    if x.is_nan() || x == f64::NEG_INFINITY {
        return x;
    }
    if x == 0.0 {
        return -f64::from_bits(1);
    }
    let bits = x.to_bits();
    if x > 0.0 {
        f64::from_bits(bits - 1)
    } else {
        f64::from_bits(bits + 1)
    }
}

/// Rounding modes including all 6 half/truncation modes, `Floor`, `Ceiling`,
/// and conservative tie-inclusive `UpOrDown`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum ExactRoundingMode {
    /// Ties round toward `+infinity`: pre-image `[x - h, x + h)`.
    RoundHalfUp,
    /// Ties round toward `-infinity`: pre-image `(x - h, x + h]`.
    RoundHalfDown,
    /// Banker's rounding (IEEE-754 / R / Python): closed at ties for even digit, open for odd.
    RoundHalfEven,
    /// Ties round to odd digit: closed at ties for odd digit, open for even.
    RoundHalfOdd,
    /// Truncation toward zero: `[x, x + U)` for `x > 0`, `(x - U, x]` for `x < 0`, `(-U, U)` for `x == 0`.
    TruncateTowardZero,
    /// SPSS / Excel / SAS / Stata standard: ties round away from zero.
    RoundHalfAwayFromZero,
    /// Floor toward `-infinity`: pre-image `[x, x + U)` for all signs.
    Floor,
    /// Ceiling toward `+infinity`: pre-image `(x - U, x]` for all signs.
    Ceiling,
    /// Conservative forensic tie-inclusive union: closed `[x - h, x + h]`.
    UpOrDown,
}

impl From<RoundingMode> for ExactRoundingMode {
    fn from(m: RoundingMode) -> Self {
        match m {
            RoundingMode::UpOrDown => Self::UpOrDown,
            RoundingMode::HalfToEven => Self::RoundHalfEven,
            RoundingMode::HalfAwayFromZero => Self::RoundHalfAwayFromZero,
            RoundingMode::Truncate => Self::TruncateTowardZero,
            RoundingMode::Floor => Self::Floor,
            RoundingMode::Ceiling => Self::Ceiling,
        }
    }
}

/// IEEE-754 `binary64` representation jitter tolerance applied to exact rounding intervals.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum JitterPolicy {
    /// Strictly exact rational rounding pre-image with zero floating-point jitter.
    None,
    /// Widen interval endpoints outward by `ulps` IEEE-754 `binary64` ULPs at the number's magnitude.
    Binary64Ulps(u32),
}

impl Default for JitterPolicy {
    fn default() -> Self {
        Self::Binary64Ulps(1)
    }
}

/// Sound exact rational uncertainty interval `[lo, hi]` with endpoint-inclusion flags.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExactDecimalInterval {
    pub lo: ExactRational,
    pub hi: ExactRational,
    pub incl_lo: bool,
    pub incl_hi: bool,
    pub precision_exp: i16,
    pub scale: i16,
}

fn dyadic_ulp_rational(scale_ref: f64, ulps: u32) -> ExactRational {
    let v = scale_ref.abs();
    let exp_unbiased: i32 = if !v.is_finite() || v == 0.0 {
        -53
    } else {
        let exp_bits = ((v.to_bits() >> 52) & 0x7ff) as i32;
        if exp_bits == 0 {
            -1022
        } else {
            exp_bits - 1023
        }
    };
    let ulp_exp = (exp_unbiased - 52).clamp(-200, 200);
    if ulp_exp >= 0 {
        ExactRational {
            num: &ExactInt::from_u64(u64::from(ulps)) * &pow2_exact(ulp_exp as u32),
            den: ExactInt::I128(1),
        }
    } else {
        ExactRational {
            num: ExactInt::from_u64(u64::from(ulps)),
            den: pow2_exact((-ulp_exp) as u32),
        }
    }
}

impl ExactDecimalInterval {
    /// Builds an exact rational point interval `[v, v]`.
    #[must_use]
    pub fn point(v: ExactRational, precision_exp: i16, scale: i16) -> Self {
        Self {
            lo: v.clone(),
            hi: v,
            incl_lo: true,
            incl_hi: true,
            precision_exp,
            scale,
        }
    }

    /// Converts a `ReportedNumber` into its exact rational value (without rounding width).
    pub fn exact_value(num: &ReportedNumber) -> Result<ExactRational, ExactIntError> {
        if (num.num_flags & NUM_FLAG_PRECISION_OVERFLOW) != 0 {
            return Err(ExactIntError::PrecisionOverflow);
        }
        let s = i32::from(num.scale);
        if s.abs() > MAX_ABS_DECIMAL_EXP {
            return Err(ExactIntError::PrecisionOverflow);
        }
        let m = ExactInt::from_i128(num.mantissa_i128());
        if s >= 0 {
            Ok(ExactRational::from_exact_int(&m * &pow10_exact(s as u32)))
        } else {
            ExactRational::new(m, pow10_exact((-s) as u32))
        }
    }

    /// Constructs the sound exact rational uncertainty interval `[lo, hi]` for `ReportedNumber`
    /// under `mode` and optional IEEE-754 `binary64` jitter.
    pub fn from_reported(
        num: &ReportedNumber,
        mode: ExactRoundingMode,
        jitter: JitterPolicy,
    ) -> Result<Self, ExactIntError> {
        if (num.num_flags & NUM_FLAG_PRECISION_OVERFLOW) != 0 {
            return Err(ExactIntError::PrecisionOverflow);
        }
        if num.precision_exp == UNKNOWN_PRECISION_EXP {
            return Err(ExactIntError::UnknownPrecision);
        }
        let scale = i32::from(num.scale);
        let p = i32::from(num.precision_exp);
        if scale.abs() > MAX_ABS_DECIMAL_EXP
            || p.abs() > MAX_ABS_DECIMAL_EXP
            || (scale - p).abs() > MAX_ABS_DECIMAL_EXP
        {
            return Err(ExactIntError::PrecisionOverflow);
        }

        let m = ExactInt::from_i128(num.mantissa_i128());
        let min_exp = scale.min(p).min(0);
        let x_scaled = &m * &pow10_exact((scale - min_exp) as u32);
        let u_scaled = pow10_exact((p - min_exp) as u32);
        let base_den = if min_exp < 0 {
            pow10_exact((-min_exp) as u32)
        } else {
            ExactInt::I128(1)
        };

        // Multiply numerator and denominator by 2 so half-ULP `h = 0.5 * U` is exact integer `u_scaled`.
        let two = ExactInt::I128(2);
        let x2 = &x_scaled * &two;
        let u2 = &u_scaled * &two;
        let h2 = u_scaled;
        let den2 = &base_den * &two;

        // Digit parity at `precision_exp`: q = floor(x / 10^p)
        let digit_even = if scale >= p {
            let q = &m * &pow10_exact((scale - p) as u32);
            q.is_even()
        } else {
            let q = m.div_floor(&pow10_exact((p - scale) as u32))?;
            q.is_even()
        };

        let (lo_num, hi_num, mut incl_lo, mut incl_hi) = match mode {
            ExactRoundingMode::UpOrDown => (&x2 - &h2, &x2 + &h2, true, true),
            ExactRoundingMode::RoundHalfUp => (&x2 - &h2, &x2 + &h2, true, false),
            ExactRoundingMode::RoundHalfDown => (&x2 - &h2, &x2 + &h2, false, true),
            ExactRoundingMode::RoundHalfEven => {
                (&x2 - &h2, &x2 + &h2, digit_even, digit_even)
            }
            ExactRoundingMode::RoundHalfOdd => {
                (&x2 - &h2, &x2 + &h2, !digit_even, !digit_even)
            }
            ExactRoundingMode::RoundHalfAwayFromZero => {
                if m.is_positive() {
                    (&x2 - &h2, &x2 + &h2, true, false)
                } else if m.is_negative() {
                    (&x2 - &h2, &x2 + &h2, false, true)
                } else {
                    (&x2 - &h2, &x2 + &h2, false, false)
                }
            }
            ExactRoundingMode::TruncateTowardZero => {
                if m.is_positive() {
                    (x2.clone(), &x2 + &u2, true, false)
                } else if m.is_negative() {
                    (&x2 - &u2, x2, false, true)
                } else {
                    (-&u2, u2, false, false)
                }
            }
            ExactRoundingMode::Floor => (x2.clone(), &x2 + &u2, true, false),
            ExactRoundingMode::Ceiling => (&x2 - &u2, x2, false, true),
        };

        let mut lo = ExactRational::new(lo_num, den2.clone())?;
        let mut hi = ExactRational::new(hi_num, den2)?;

        if let JitterPolicy::Binary64Ulps(ulps) = jitter
            && ulps > 0
        {
            let mag = lo.to_f64().abs().max(hi.to_f64().abs());
            let unit_ref = if (-300..=300).contains(&p) {
                10.0_f64.powi(p)
            } else {
                1.0
            };
            let delta = dyadic_ulp_rational(mag.max(unit_ref), ulps);
            lo = lo.sub(&delta);
            hi = hi.add(&delta);
            incl_lo = true;
            incl_hi = true;
        }

        Ok(Self {
            lo,
            hi,
            incl_lo,
            incl_hi,
            precision_exp: num.precision_exp,
            scale: num.scale,
        })
    }

    #[must_use]
    pub fn contains_rational(&self, v: &ExactRational) -> bool {
        let ge_lo = match v.cmp(&self.lo) {
            Ordering::Greater => true,
            Ordering::Equal => self.incl_lo,
            Ordering::Less => false,
        };
        let le_hi = match v.cmp(&self.hi) {
            Ordering::Less => true,
            Ordering::Equal => self.incl_hi,
            Ordering::Greater => false,
        };
        ge_lo && le_hi
    }

    /// True iff `self` and `other` share at least one real point.
    #[must_use]
    pub fn overlaps(&self, other: &Self) -> bool {
        !self.strictly_less_than(other) && !self.strictly_greater_than(other)
    }

    /// True iff every real point in `self` is strictly greater than every real point in `other`.
    #[must_use]
    pub fn strictly_greater_than(&self, other: &Self) -> bool {
        match self.lo.cmp(&other.hi) {
            Ordering::Greater => true,
            Ordering::Equal => !(self.incl_lo && other.incl_hi),
            Ordering::Less => false,
        }
    }

    /// True iff every real point in `self` is strictly less than every real point in `other`.
    #[must_use]
    pub fn strictly_less_than(&self, other: &Self) -> bool {
        other.strictly_greater_than(self)
    }

    /// Returns outward-rounded float bounds `(lo_f64, hi_f64)` soundly enclosing the exact interval.
    #[must_use]
    pub fn to_f64_bounds(&self) -> (f64, f64) {
        let lo = self.lo.to_f64_floor();
        let hi = self.hi.to_f64_ceil();
        if lo <= hi { (lo, hi) } else { (hi, lo) }
    }

    /// Returns exact float bounds for `|x|` over `x in [lo, hi]`, clamping lower bound to `0.0`
    /// whenever the interval crosses zero (preventing `statcheck`'s `abs(low_stat)` bug).
    #[must_use]
    pub fn abs_bounds_f64(&self) -> (f64, f64) {
        let (lo, hi) = self.to_f64_bounds();
        if lo <= 0.0 && hi >= 0.0 {
            (0.0, lo.abs().max(hi.abs()))
        } else if hi < 0.0 {
            (hi.abs(), lo.abs())
        } else {
            (lo, hi)
        }
    }
}
