#!/usr/bin/env python3
"""Generate 500-point mpmath (mp.dps=100) survival-function golden table for ns-audit::stat.

Also empirically verifies per-family monotonicity (t, chi2) and non-monotone interior
extrema of Snedecor F(d1, d2) cited in docs/TRIBUNAL_REVIEW.md (Judge 2).

Run:
    uv run --with mpmath python3 scripts/gen_stat_goldens.py
"""

from __future__ import annotations

import math
from pathlib import Path
from mpmath import mp

mp.dps = 100

ROOT = Path(__file__).resolve().parent.parent
OUT_PATH = ROOT / "crates" / "ns-audit" / "tests" / "fixtures" / "special_mpmath.tsv"


def normal_sf_two_tailed_mp(z: float) -> tuple[mp.mpf, mp.mpf]:
    az = mp.fabs(mp.mpf(float(z)))
    if az == 0:
        return mp.mpf(1), mp.mpf(0)
    p = mp.erfc(az / mp.sqrt(2))
    return p, mp.log(p)


def student_t_sf_two_tailed_mp(t: float, df: float) -> tuple[mp.mpf, mp.mpf]:
    at = mp.fabs(mp.mpf(float(t)))
    nu = mp.mpf(float(df))
    if at == 0:
        return mp.mpf(1), mp.mpf(0)
    x = nu / (nu + at * at)
    p = mp.betainc(nu / 2, mp.mpf("0.5"), 0, x, regularized=True)
    return p, mp.log(p)


def chi2_sf_mp(x: float, df: float) -> tuple[mp.mpf, mp.mpf]:
    xv = mp.mpf(float(x))
    nu = mp.mpf(float(df))
    if xv <= 0:
        return mp.mpf(1), mp.mpf(0)
    a = nu / 2
    p = mp.gammainc(a, xv / 2, mp.inf, regularized=True)
    return p, mp.log(p)


def f_sf_mp(f_val: float, d1: float, d2: float) -> tuple[mp.mpf, mp.mpf]:
    fv = mp.mpf(float(f_val))
    v1 = mp.mpf(float(d1))
    v2 = mp.mpf(float(d2))
    if fv <= 0:
        return mp.mpf(1), mp.mpf(0)
    x = v2 / (v2 + v1 * fv)
    p = mp.betainc(v2 / 2, v1 / 2, 0, x, regularized=True)
    return p, mp.log(p)


def calibrate_t_for_target_logp(df: float, target_log10_p: float) -> float:
    """Find positive float t such that log10(student_t_sf_two_tailed(t, df)) ~= target_log10_p."""
    target_ln = target_log10_p * math.log(10.0)
    lo = 0.0
    hi = 1.0
    while float(student_t_sf_two_tailed_mp(hi, df)[1]) > target_ln:
        hi *= 2.0
        if hi > 1e140:
            break
    for _ in range(60):
        mid = math.sqrt(lo * hi) if lo > 0 else hi * 0.5
        if float(student_t_sf_two_tailed_mp(mid, df)[1]) > target_ln:
            lo = mid
        else:
            hi = mid
    # Round to a clean finite float so exact binary64 roundtrip is clean
    return float(f"{hi:.8g}")


def calibrate_chi2_for_target_logp(df: float, target_log10_p: float) -> float:
    target_ln = target_log10_p * math.log(10.0)
    lo = 0.0
    hi = max(df, 1.0)
    while float(chi2_sf_mp(hi, df)[1]) > target_ln:
        hi *= 2.0
    for _ in range(60):
        mid = 0.5 * (lo + hi)
        if float(chi2_sf_mp(mid, df)[1]) > target_ln:
            lo = mid
        else:
            hi = mid
    return float(f"{hi:.8g}")


def calibrate_f_for_target_logp(d1: float, d2: float, target_log10_p: float) -> float:
    target_ln = target_log10_p * math.log(10.0)
    lo = 0.0
    hi = 1.0
    while float(f_sf_mp(hi, d1, d2)[1]) > target_ln:
        hi *= 2.0
        if hi > 1e140:
            break
    for _ in range(60):
        mid = math.sqrt(lo * hi) if lo > 0 else hi * 0.5
        if float(f_sf_mp(mid, d1, d2)[1]) > target_ln:
            lo = mid
        else:
            hi = mid
    return float(f"{hi:.8g}")


def verify_monotonicity_and_extrema() -> None:
    # 1. Verify Student-t two-tailed p(|t|, df) is strictly decreasing in df for all |t| > 0
    for t_val in [0.01, 0.1, 0.5, 1.0, 1.96, 2.57, 10.0, 50.0]:
        dfs = [0.5, 1.0, 2.0, 4.5, 5.0, 5.5, 10.0, 50.0, 1000.0]
        ps = [student_t_sf_two_tailed_mp(t_val, nu)[0] for nu in dfs]
        for a, b in zip(ps, ps[1:]):
            assert a > b, f"t monotonicity failed at t={t_val}: {a} <= {b}"

    # 2. Verify Chi-square p(x, df) is strictly increasing in df for all x > 0
    for x_val in [0.01, 0.5, 2.0, 10.0, 50.0, 200.0]:
        dfs = [0.5, 1.0, 2.0, 5.0, 10.0, 50.0, 200.0]
        ps = [chi2_sf_mp(x_val, nu)[0] for nu in dfs]
        for a, b in zip(ps, ps[1:]):
            assert a < b, f"chi2 monotonicity failed at x={x_val}: {a} >= {b}"

    # 3. Verify Judge 2 non-monotone F(d1, d2) traps:
    # Trap A: F(d1, 9.95) = 1.995 has strict interior maximum in d1 around 1.3
    p_lo = f_sf_mp(1.995, 1.25, 9.95)[0]
    p_mid = f_sf_mp(1.995, 1.30, 9.95)[0]
    p_hi = f_sf_mp(1.995, 1.35, 9.95)[0]
    print(f"F(d1, 9.95)=1.995: d1=1.25 -> {mp.nstr(p_lo, 15)}, d1=1.30 -> {mp.nstr(p_mid, 15)}, d1=1.35 -> {mp.nstr(p_hi, 15)}")
    assert p_mid > p_lo and p_mid > p_hi, "Expected strict interior maximum in d1 at F(1.3, 9.95)=1.995"

    # Trap B: F(10, d2) = 0.70 has strict interior minimum in d2
    best_d2 = None
    best_p = mp.mpf(2)
    for k in range(1, 200):
        d2 = k * 0.5
        pv = f_sf_mp(0.70, 10.0, d2)[0]
        if pv < best_p:
            best_p = pv
            best_d2 = d2
    p_d2_lo = f_sf_mp(0.70, 10.0, 1.0)[0]
    p_d2_hi = f_sf_mp(0.70, 10.0, 100.0)[0]
    print(f"F(10, d2)=0.70: d2=1 -> {mp.nstr(p_d2_lo, 15)}, min near d2={best_d2} -> {mp.nstr(best_p, 15)}, d2=100 -> {mp.nstr(p_d2_hi, 15)}")
    assert best_p < p_d2_lo and best_p < p_d2_hi, "Expected strict interior minimum in d2 at F(10, d2)=0.70"
    # Check tighter interval around best_d2
    assert best_d2 is not None
    p_left = f_sf_mp(0.70, 10.0, best_d2 - 2.0)[0]
    p_right = f_sf_mp(0.70, 10.0, best_d2 + 2.0)[0]
    print(f"F(10, d2)=0.70 tighter: d2={best_d2-2} -> {mp.nstr(p_left, 15)}, d2={best_d2} -> {mp.nstr(best_p, 15)}, d2={best_d2+2} -> {mp.nstr(p_right, 15)}")
    assert best_p < p_left and best_p < p_right


def build_rows() -> list[tuple[str, float, float, float, mp.mpf, mp.mpf]]:
    rows: list[tuple[str, float, float, float, mp.mpf, mp.mpf]] = []

    # 1. Standard normal two-tailed: 100 points (z = 0 to 37.05 -> p ~ 1.8e-300)
    z_values = [
        0.0, 1e-12, 1e-8, 1e-4, 0.01, 0.05, 0.1, 0.25, 0.5, 0.75,
        1.0, 1.2815515655, 1.5, 1.6448536269, 1.9599639845, 2.0, 2.326347874, 2.5, 2.5758293035, 3.0,
        3.2905267315, 3.5, 3.8905918864, 4.0, 4.5, 5.0, 5.5, 6.0, 6.5, 7.0,
        7.5, 8.0, 8.2, 8.5, 9.0, 9.5, 10.0, 10.5, 11.0, 11.5,
        12.0, 12.5, 13.0, 13.5, 14.0, 14.5, 15.0, 15.5, 16.0, 16.5,
        17.0, 17.5, 18.0, 18.5, 19.0, 19.5, 20.0, 20.5, 21.0, 21.5,
        22.0, 22.5, 23.0, 23.5, 24.0, 24.5, 25.0, 25.5, 26.0, 26.5,
        27.0, 27.5, 28.0, 28.5, 29.0, 29.5, 30.0, 30.5, 31.0, 31.5,
        32.0, 32.5, 33.0, 33.5, 34.0, 34.5, 35.0, 35.5, 36.0, 36.2,
        36.5, 36.8, 37.0, 37.05, -0.5, -1.96, -5.0, -15.0, -28.0, -36.5,
    ]
    assert len(z_values) == 100
    for z in z_values:
        p, lp = normal_sf_two_tailed_mp(z)
        rows.append(("normal", z, 0.0, 0.0, p, lp))

    # 2. Student-t two-tailed: 130 points across integer & fractional Welch df down to p ~ 1e-300
    t_dfs = [0.5, 1.0, 1.3, 2.0, 4.5, 5.0, 5.5, 10.0, 38.8, 50.0, 200.0, 1000.0, 1e6]
    assert len(t_dfs) == 13
    for df in t_dfs:
        # 10 points per df: 0.0, tiny, body, moderate, and calibrated extreme tails
        t_pts = [0.0, 0.05, 0.5, 1.5, 2.57]
        # Target log10(p) values depending on df (keeping t <= 1e140 so t^2 fits or tests extreme)
        if df <= 0.5:
            targets = [-2, -5, -15, -35, -65]
        elif df <= 1.0:
            targets = [-3, -10, -30, -80, -130]
        elif df <= 1.3:
            targets = [-3, -15, -45, -100, -165]
        elif df <= 2.0:
            targets = [-5, -20, -60, -150, -260]
        else:
            targets = [-5, -25, -80, -180, -300]
        for tgt in targets:
            t_pts.append(calibrate_t_for_target_logp(df, tgt))
        assert len(t_pts) == 10
        for tv in t_pts:
            p, lp = student_t_sf_two_tailed_mp(tv, df)
            rows.append(("student_t", tv, df, 0.0, p, lp))

    # 3. Chi-square upper survival: 130 points across integer & fractional df down to p ~ 1e-300
    chi2_dfs = [0.5, 1.0, 1.5, 2.0, 3.0, 5.0, 10.0, 25.5, 50.0, 100.0, 250.0, 500.0, 1000.0]
    assert len(chi2_dfs) == 13
    for df in chi2_dfs:
        x_pts = [
            0.0,
            float(f"{max(1e-6, df * 0.01):.8g}"),
            float(f"{df * 0.5:.8g}"),
            float(f"{df:.8g}"),
            float(f"{df * 1.5:.8g}"),
        ]
        for tgt in [-5, -25, -80, -180, -300]:
            x_pts.append(calibrate_chi2_for_target_logp(df, tgt))
        assert len(x_pts) == 10
        for xv in x_pts:
            p, lp = chi2_sf_mp(xv, df)
            rows.append(("chi2", xv, df, 0.0, p, lp))

    # 4. Snedecor F(d1, d2) upper survival: 140 points
    # 4a. Judge 2 non-monotone interior extrema regions (20 points)
    non_monotone_f = [
        # Interior max in d1 around 1.3 for F(d1, 9.95) = 1.995
        (1.995, 1.20, 9.95),
        (1.995, 1.25, 9.95),
        (1.995, 1.27, 9.95),
        (1.995, 1.29, 9.95),
        (1.995, 1.30, 9.95),
        (1.995, 1.31, 9.95),
        (1.995, 1.33, 9.95),
        (1.995, 1.35, 9.95),
        (1.995, 1.40, 9.95),
        (1.995, 1.50, 9.95),
        # Interior min in d2 for F(10, d2) = 0.70
        (0.70, 10.0, 1.0),
        (0.70, 10.0, 2.0),
        (0.70, 10.0, 4.0),
        (0.70, 10.0, 6.0),
        (0.70, 10.0, 8.0),
        (0.70, 10.0, 10.0),
        (0.70, 10.0, 12.0),
        (0.70, 10.0, 20.0),
        (0.70, 10.0, 50.0),
        (0.70, 10.0, 200.0),
    ]
    assert len(non_monotone_f) == 20
    for fv, d1, d2 in non_monotone_f:
        p, lp = f_sf_mp(fv, d1, d2)
        rows.append(("f", fv, d1, d2, p, lp))

    # 4b. Broad (d1, d2) grid with extreme tails down to p ~ 1e-300 (12 pairs * 10 = 120 points)
    f_pairs = [
        (0.5, 0.5),
        (0.5, 10.0),
        (1.0, 1.0),
        (1.3, 9.95),
        (2.0, 40.0),
        (5.5, 12.5),
        (10.0, 10.0),
        (10.0, 100.0),
        (100.0, 10.0),
        (100.0, 100.0),
        (500.0, 500.0),
        (1.0, 1e6),
    ]
    assert len(f_pairs) == 12
    for d1, d2 in f_pairs:
        f_pts = [0.0, 0.01, 0.5, 1.0, 2.5]
        if d2 <= 0.5:
            targets = [-1.5, -5, -12, -25, -34]
        elif d2 <= 1.0:
            targets = [-2, -8, -20, -45, -68]
        else:
            targets = [-5, -25, -80, -180, -300]
        for tgt in targets:
            f_pts.append(calibrate_f_for_target_logp(d1, d2, tgt))
        assert len(f_pts) == 10
        for fv in f_pts:
            p, lp = f_sf_mp(fv, d1, d2)
            rows.append(("f", fv, d1, d2, p, lp))

    assert len(rows) == 500, f"Expected 500 rows, got {len(rows)}"
    return rows


def main() -> None:
    verify_monotonicity_and_extrema()
    rows = build_rows()
    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    with OUT_PATH.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write("family\tstat\tdf1\tdf2\tp_exact\tlog_p_exact\n")
        for fam, stat, df1, df2, p, lp in rows:
            p_str = mp.nstr(p, 20)
            lp_str = mp.nstr(lp, 20)
            fh.write(f"{fam}\t{repr(float(stat))}\t{repr(float(df1))}\t{repr(float(df2))}\t{p_str}\t{lp_str}\n")
    min_p = min(r[4] for r in rows)
    print(f"Wrote {len(rows)} rows to {OUT_PATH} (min p = {mp.nstr(min_p, 6)})")


if __name__ == "__main__":
    main()
