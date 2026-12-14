#!/usr/bin/env python3
"""Generate bit-exact open-verifiable PRNG golden vectors for ns-audit::prng oracles.

Run with:
    uv run --with numpy --with openpyxl python3 scripts/gen_prng_goldens.py

Emits `crates/ns-audit/tests/fixtures/prng_goldens.tsv` with 16 IEEE-754 full-precision
floats (`{v:.17g}`) per (engine_key, seed) across seeds [0, 1, 42, 123, 12345].
"""

from __future__ import annotations

import ctypes
import math
import pathlib
import random
from statistics import NormalDist
import numpy as np

SEEDS = (0, 1, 42, 123, 12345)
COUNT = 16


def gen_python_uniform(seed: int, n: int) -> list[float]:
    rng = random.Random(seed)
    return [rng.random() for _ in range(n)]


def gen_python_normal(seed: int, n: int) -> list[float]:
    rng = random.Random(seed)
    return [rng.gauss(0.0, 1.0) for _ in range(n)]


def gen_numpy_legacy_uniform(seed: int, n: int) -> list[float]:
    return [float(x) for x in np.random.RandomState(seed).random_sample(n)]


def gen_numpy_legacy_normal(seed: int, n: int) -> list[float]:
    return [float(x) for x in np.random.RandomState(seed).standard_normal(n)]


def gen_matlab_uniform(seed: int, n: int) -> list[float]:
    # MATLAB rng(0, 'twister') / rng('default') remaps seed 0 -> 5489.
    effective = 5489 if seed == 0 else seed
    return [float(x) for x in np.random.RandomState(effective).random_sample(n)]


def gen_numpy_pcg64_uniform(seed: int, n: int) -> list[float]:
    return [float(x) for x in np.random.default_rng(seed).random(n)]


def gen_numpy_pcg64_normal(seed: int, n: int) -> list[float]:
    return [float(x) for x in np.random.default_rng(seed).standard_normal(n)]


def gen_glibc_uniform(seed: int, n: int) -> list[float]:
    libc = ctypes.CDLL("libc.so.6")
    libc.srand.argtypes = [ctypes.c_uint]
    libc.rand.restype = ctypes.c_int
    libc.srand(ctypes.c_uint(seed & 0xFFFFFFFF))
    return [float(libc.rand()) / 2147483647.0 for _ in range(n)]


def _r_unif_stream(seed: int):
    # R src/main/RNG.c: 50 scramble LCG steps + 625 dummy fill (dummy[0]=mti, dummy[1..625]=mt[0..624]).
    s = seed & 0xFFFFFFFF
    for _ in range(50):
        s = (69069 * s + 1) & 0xFFFFFFFF
    dummy = [0] * 625
    for j in range(625):
        s = (69069 * s + 1) & 0xFFFFFFFF
        dummy[j] = s
    mt = dummy[1:625]
    mti = 624
    i2_32m1 = 2.3283064365386963e-10

    def next_u() -> float:
        nonlocal mti
        if mti >= 624:
            for kk in range(227):
                y = (mt[kk] & 0x80000000) | (mt[kk + 1] & 0x7FFFFFFF)
                mt[kk] = mt[kk + 397] ^ (y >> 1) ^ (0x9908B0DF if (y & 1) else 0)
            for kk in range(227, 623):
                y = (mt[kk] & 0x80000000) | (mt[kk + 1] & 0x7FFFFFFF)
                mt[kk] = mt[kk - 227] ^ (y >> 1) ^ (0x9908B0DF if (y & 1) else 0)
            y = (mt[623] & 0x80000000) | (mt[0] & 0x7FFFFFFF)
            mt[623] = mt[396] ^ (y >> 1) ^ (0x9908B0DF if (y & 1) else 0)
            mti = 0
        y = mt[mti]
        mti += 1
        y ^= y >> 11
        y ^= (y << 7) & 0x9D2C5680
        y ^= (y << 15) & 0xEFC60000
        y ^= y >> 18
        x = y * i2_32m1
        if x <= 0.0:
            return 0.5 * i2_32m1
        if 1.0 - x <= 0.0:
            return 1.0 - 0.5 * i2_32m1
        return x

    return next_u


def gen_r_uniform(seed: int, n: int) -> list[float]:
    nxt = _r_unif_stream(seed)
    return [nxt() for _ in range(n)]


def gen_r_normal(seed: int, n: int) -> list[float]:
    nxt = _r_unif_stream(seed)
    nd = NormalDist(0.0, 1.0)
    big = 134217728.0  # 2^27
    out: list[float] = []
    for _ in range(n):
        u1 = nxt()
        u1 = int(big * u1) + nxt()
        out.append(nd.inv_cdf(u1 / big))
    return out


def gen_julia_xoshiro256pp_uniform(seed: int, n: int) -> list[float]:
    mask64 = 0xFFFFFFFFFFFFFFFF

    def splitmix64(x: int) -> tuple[int, int]:
        x = (x + 0x9E3779B97F4A7C15) & mask64
        z = x
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & mask64
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & mask64
        z = z ^ (z >> 31)
        return x, z

    def rotl(x: int, k: int) -> int:
        return ((x << k) | (x >> (64 - k))) & mask64

    sm = seed & mask64
    s = [0, 0, 0, 0]
    for i in range(4):
        sm, s[i] = splitmix64(sm)

    out: list[float] = []
    for _ in range(n):
        res = (rotl((s[0] + s[3]) & mask64, 23) + s[0]) & mask64
        t = (s[1] << 17) & mask64
        s[2] ^= s[0]
        s[3] ^= s[1]
        s[1] ^= s[2]
        s[0] ^= s[3]
        s[2] ^= t
        s[3] = rotl(s[3], 45)
        out.append((res >> 11) * (1.0 / 9007199254740992.0))
    return out


def gen_msvcrt_uniform(seed: int, n: int) -> list[float]:
    state = seed & 0xFFFFFFFF
    out: list[float] = []
    for _ in range(n):
        state = (state * 214013 + 2531011) & 0xFFFFFFFF
        out.append(((state >> 16) & 0x7FFF) / 32767.0)
    return out


def _java_lcg(seed: int):
    mask48 = (1 << 48) - 1
    state = (seed ^ 0x5DEECE66D) & mask48

    def next_bits(bits: int) -> int:
        nonlocal state
        state = (state * 0x5DEECE66D + 11) & mask48
        return state >> (48 - bits)

    def next_double() -> float:
        hi = next_bits(26)
        lo = next_bits(27)
        return ((hi << 27) + lo) / float(1 << 53)

    return next_double


def gen_java_uniform(seed: int, n: int) -> list[float]:
    nxt = _java_lcg(seed)
    return [nxt() for _ in range(n)]


def gen_java_normal(seed: int, n: int) -> list[float]:
    nxt = _java_lcg(seed)
    cached: float | None = None
    out: list[float] = []
    for _ in range(n):
        if cached is not None:
            out.append(cached)
            cached = None
            continue
        while True:
            v1 = 2.0 * nxt() - 1.0
            v2 = 2.0 * nxt() - 1.0
            s = v1 * v1 + v2 * v2
            if 0.0 < s < 1.0:
                break
        mult = math.sqrt(-2.0 * math.log(s) / s)
        cached = v2 * mult
        out.append(v1 * mult)
    return out


def gen_excel_vba_uniform(seed: int, n: int) -> list[float]:
    state = seed & 0xFFFFFF
    out: list[float] = []
    for _ in range(n):
        state = (state * 1140671485 + 12820163) & 0xFFFFFF
        out.append(state / 16777216.0)
    return out


GENERATORS = [
    ("python_mt19937_uniform", gen_python_uniform),
    ("python_mt19937_normal", gen_python_normal),
    ("numpy_legacy_mt19937_uniform", gen_numpy_legacy_uniform),
    ("numpy_legacy_mt19937_normal", gen_numpy_legacy_normal),
    ("matlab_mt19937_uniform", gen_matlab_uniform),
    ("numpy_pcg64_uniform", gen_numpy_pcg64_uniform),
    ("numpy_pcg64_normal", gen_numpy_pcg64_normal),
    ("r_mt19937_uniform", gen_r_uniform),
    ("r_mt19937_normal", gen_r_normal),
    ("julia_xoshiro256pp_uniform", gen_julia_xoshiro256pp_uniform),
    ("glibc_rand_uniform", gen_glibc_uniform),
    ("msvcrt_lcg15_uniform", gen_msvcrt_uniform),
    ("java_lcg48_uniform", gen_java_uniform),
    ("java_lcg48_normal", gen_java_normal),
    ("excel_vba_lcg24_uniform", gen_excel_vba_uniform),
]


def main() -> None:
    repo_root = pathlib.Path(__file__).resolve().parents[1]
    out_path = repo_root / "crates" / "ns-audit" / "tests" / "fixtures" / "prng_goldens.tsv"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    lines = ["engine_key\tseed\tvalues"]
    for key, fn in GENERATORS:
        for seed in SEEDS:
            vals = fn(seed, COUNT)
            encoded = ",".join(f"{v:.17g}" for v in vals)
            lines.append(f"{key}\t{seed}\t{encoded}")
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"wrote {len(lines) - 1} golden streams -> {out_path.relative_to(repo_root)}")


if __name__ == "__main__":
    main()
