#!/usr/bin/env python3
"""Deterministic golden vector PDF generator for `ns-audit::vector` (M2b).

Generates authentic open-renderer vector PDFs into a caller-supplied output
directory (NEVER committed to git) using:
  uv run --with matplotlib --with seaborn --with pycairo python3 scripts/gen_vector_goldens.py <out_dir>

Files generated in <out_dir>:
  1. matplotlib_scatter.pdf         - Matplotlib tab10 scatter + /M\\d+ Do markers + clean legend
  2. matplotlib_stripped_scaled.pdf - Same plot with /Producer & /Creator stripped + uniform cm scale
  3. seaborn_boxplot.pdf            - Seaborn default deep palette with saturation=0.75 boxplot
  4. pycairo_lineplot.pdf           - PyCairo native PDF surface vector line plot
  5. spectrum_smooth_bezier.pdf     - Suspicious sparse cubic-Bezier 1D XRD/FTIR spectrum (no raw polyline)
  6. cv_hysteresis_loop.pdf         - Cyclic voltammetry closed hysteresis loop (0 FP negative control)
  7. illustrator_resaved.pdf        - Matplotlib plot re-saved with Illustrator producer & %AI9_Data
  8. spectrum_fitted_overlay.pdf    - Dense raw noisy spectrum + smooth cubic-Bezier fitted overlay (0 FP)
"""

from __future__ import annotations

import math
import os
import re
import sys
import zlib
from pathlib import Path

os.environ.setdefault("MPLBACKEND", "Agg")
os.environ.setdefault("SOURCE_DATE_EPOCH", "1704067200")

import cairo
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import PathPatch
from matplotlib.path import Path as MplPath
import numpy as np
import seaborn as sns


def _rebuild_pdf(
    pdf_bytes: bytes,
    *,
    replace_producer: str | None = None,
    replace_creator: str | None = None,
    strip_producer_creator: bool = False,
    prepend_page_cm: str | None = None,
    inject_ai9_comment: bool = False,
) -> bytes:
    """Rewrites simple flat-xref PDFs (such as Matplotlib output) cleanly in pure Python."""
    header_end = pdf_bytes.find(b"\n")
    if header_end < 0 or not pdf_bytes.startswith(b"%PDF-"):
        raise ValueError("input is not a valid PDF")
    header = pdf_bytes[: header_end + 1]
    # Keep binary comment line if present
    second_nl = pdf_bytes.find(b"\n", header_end + 1)
    if second_nl > header_end and pdf_bytes[header_end + 1 : header_end + 2] == b"%":
        header = pdf_bytes[: second_nl + 1]

    obj_pattern = re.compile(rb"(\d+)\s+0\s+obj\b(.*?)endobj", re.DOTALL)
    objects: dict[int, bytes] = {}
    for m in obj_pattern.finditer(pdf_bytes):
        obj_num = int(m.group(1))
        objects[obj_num] = m.group(2)

    trailer_match = re.search(rb"trailer\s*<<(.*?)>>", pdf_bytes, re.DOTALL)
    if not trailer_match:
        raise ValueError("missing PDF trailer dictionary")
    trailer_inner = trailer_match.group(1)

    # Identify Info object and Page Contents object(s)
    info_match = re.search(rb"/Info\s+(\d+)\s+0\s+R", trailer_inner)
    info_obj_num = int(info_match.group(1)) if info_match else None

    content_obj_nums: set[int] = set()
    for body in objects.values():
        if re.search(rb"/Type\s*/Page\b", body) and not re.search(rb"/Type\s*/Pages\b", body):
            for cm in re.finditer(rb"/Contents\s+(\d+)\s+0\s+R", body):
                content_obj_nums.add(int(cm.group(1)))
            for arr_m in re.finditer(rb"/Contents\s*\[(.*?)\]", body, re.DOTALL):
                for ref_m in re.finditer(rb"(\d+)\s+0\s+R", arr_m.group(1)):
                    content_obj_nums.add(int(ref_m.group(1)))

    if info_obj_num is not None and info_obj_num in objects:
        info_body = objects[info_obj_num]
        if strip_producer_creator:
            info_body = re.sub(rb"/Producer\s*\((?:\\.|[^\\()])*\)", b"", info_body)
            info_body = re.sub(rb"/Creator\s*\((?:\\.|[^\\()])*\)", b"", info_body)
            info_body = re.sub(rb"/Producer\s*<[0-9A-Fa-f\s]*>", b"", info_body)
            info_body = re.sub(rb"/Creator\s*<[0-9A-Fa-f\s]*>", b"", info_body)
        if replace_producer is not None:
            escaped = replace_producer.encode("latin-1")
            if re.search(rb"/Producer\s*\((?:\\.|[^\\()])*\)", info_body):
                info_body = re.sub(
                    rb"/Producer\s*\((?:\\.|[^\\()])*\)",
                    b"/Producer (" + escaped + b")",
                    info_body,
                )
            else:
                info_body = info_body.replace(b">>", b" /Producer (" + escaped + b") >>", 1)
        if replace_creator is not None:
            escaped = replace_creator.encode("latin-1")
            if re.search(rb"/Creator\s*\((?:\\.|[^\\()])*\)", info_body):
                info_body = re.sub(
                    rb"/Creator\s*\((?:\\.|[^\\()])*\)",
                    b"/Creator (" + escaped + b")",
                    info_body,
                )
            else:
                info_body = info_body.replace(b">>", b" /Creator (" + escaped + b") >>", 1)
        objects[info_obj_num] = info_body

    if prepend_page_cm is not None:
        prefix_bytes = (prepend_page_cm.strip() + "\n").encode("ascii")
        for cnum in sorted(content_obj_nums):
            body = objects.get(cnum)
            if body is None:
                continue
            sm = re.search(rb"(<<.*?>>)\s*stream\r?\n(.*?)\r?\nendstream", body, re.DOTALL)
            if not sm:
                continue
            dict_bytes = sm.group(1)
            stream_data = sm.group(2)
            is_flate = b"/FlateDecode" in dict_bytes
            raw_ops = zlib.decompress(stream_data) if is_flate else stream_data
            new_ops = prefix_bytes + raw_ops
            new_stream = zlib.compress(new_ops) if is_flate else new_ops
            new_dict = re.sub(
                rb"/Length\s+\d+",
                f"/Length {len(new_stream)}".encode("ascii"),
                dict_bytes,
            )
            objects[cnum] = b"\n" + new_dict + b"\nstream\n" + new_stream + b"\nendstream\n"

    max_obj = max(objects.keys())
    out = bytearray(header)
    if inject_ai9_comment:
        out.extend(b"%AI9_Data_Illustrator_CopyEdit_Marker\n")

    offsets: dict[int, int] = {}
    for num in range(1, max_obj + 1):
        if num in objects:
            offsets[num] = len(out)
            out.extend(f"{num} 0 obj".encode("ascii"))
            out.extend(objects[num])
            if not objects[num].endswith(b"\n"):
                out.extend(b"\n")
            out.extend(b"endobj\n")

    xref_pos = len(out)
    out.extend(f"xref\n0 {max_obj + 1}\n".encode("ascii"))
    out.extend(b"0000000000 65535 f \n")
    for num in range(1, max_obj + 1):
        if num in offsets:
            out.extend(f"{offsets[num]:010d} 00000 n \n".encode("ascii"))
        else:
            out.extend(b"0000000000 65535 f \n")

    new_trailer = re.sub(
        rb"/Size\s+\d+",
        f"/Size {max_obj + 1}".encode("ascii"),
        trailer_inner,
    )
    out.extend(b"trailer\n<<" + new_trailer + b">>\n")
    out.extend(f"startxref\n{xref_pos}\n%%EOF\n".encode("ascii"))
    return bytes(out)


def gen_matplotlib_scatter(out_dir: Path) -> bytes:
    """Generates matplotlib_scatter.pdf with default tab10 palette, /M\\d+ Do markers, and legend."""
    plt.rcdefaults()
    rng = np.random.default_rng(202601)
    x1 = np.linspace(0.5, 9.5, 24)
    y1 = 1.4 * x1 + rng.normal(0.0, 0.9, size=x1.size)
    x2 = np.linspace(0.7, 9.3, 24)
    y2 = 0.8 * x2 + 2.5 + rng.normal(0.0, 0.8, size=x2.size)

    fig, ax = plt.subplots(figsize=(6.4, 4.8))
    ax.scatter(x1, y1, label="Control group", s=36)
    ax.scatter(x2, y2, label="Treatment group", s=36)
    ax.set_xlabel("Dose (mg/kg)")
    ax.set_ylabel("Response (a.u.)")
    ax.set_title("Dose-Response Scatter")
    ax.legend(loc="upper left", frameon=True)
    fig.tight_layout()

    target = out_dir / "matplotlib_scatter.pdf"
    fig.savefig(target, format="pdf")
    plt.close(fig)
    return target.read_bytes()


def gen_matplotlib_stripped_scaled(out_dir: Path, base_pdf: bytes) -> None:
    """Strips /Producer and /Creator and applies a uniform cm scale transform."""
    rewritten = _rebuild_pdf(
        base_pdf,
        strip_producer_creator=True,
        prepend_page_cm="0.75 0 0 0.75 36 24 cm",
    )
    (out_dir / "matplotlib_stripped_scaled.pdf").write_bytes(rewritten)


def gen_illustrator_resaved(out_dir: Path, base_pdf: bytes) -> None:
    """Simulates Adobe Illustrator copy-editing re-save with %AI9_Data and Illustrator metadata."""
    rewritten = _rebuild_pdf(
        base_pdf,
        replace_producer="Adobe PDF library 17.00",
        replace_creator="Adobe Illustrator 28.0",
        inject_ai9_comment=True,
    )
    (out_dir / "illustrator_resaved.pdf").write_bytes(rewritten)


def gen_seaborn_boxplot(out_dir: Path) -> None:
    """Generates seaborn_boxplot.pdf using seaborn default deep palette (saturation=0.75)."""
    plt.rcdefaults()
    sns.set_theme(style="whitegrid", palette="deep")
    rng = np.random.default_rng(202602)
    groups = ["Alpha", "Beta", "Gamma", "Delta"]
    xs: list[str] = []
    ys: list[float] = []
    for idx, g in enumerate(groups):
        vals = rng.normal(loc=10.0 + 2.5 * idx, scale=1.6, size=32)
        xs.extend([g] * vals.size)
        ys.extend(vals.tolist())

    fig, ax = plt.subplots(figsize=(6.4, 4.8))
    sns.boxplot(x=xs, y=ys, hue=xs, legend=False, saturation=0.75, ax=ax)
    ax.set_xlabel("Cohort")
    ax.set_ylabel("Biomarker concentration (ng/mL)")
    ax.set_title("Seaborn Default Boxplot")
    fig.tight_layout()

    target = out_dir / "seaborn_boxplot.pdf"
    fig.savefig(target, format="pdf")
    plt.close(fig)
    plt.rcdefaults()


def gen_pycairo_lineplot(out_dir: Path) -> None:
    """Generates pycairo_lineplot.pdf directly via cairo.PDFSurface."""
    target = out_dir / "pycairo_lineplot.pdf"
    width, height = 460.0, 345.0
    surface = cairo.PDFSurface(str(target), width, height)
    ctx = cairo.Context(surface)

    # White background
    ctx.set_source_rgb(1.0, 1.0, 1.0)
    ctx.rectangle(0.0, 0.0, width, height)
    ctx.fill()

    # Plot frame
    x0, y0, x1, y1 = 64.0, 40.0, 420.0, 290.0
    ctx.set_source_rgb(0.15, 0.15, 0.15)
    ctx.set_line_width(1.0)
    ctx.rectangle(x0, y0, x1 - x0, y1 - y0)
    ctx.stroke()

    # Vector polyline series
    ctx.set_source_rgb(0.12, 0.38, 0.68)
    ctx.set_line_width(1.6)
    n_pts = 40
    for i in range(n_pts):
        t = i / (n_pts - 1)
        px = x0 + 12.0 + t * (x1 - x0 - 24.0)
        py = y1 - 30.0 - (0.5 + 0.38 * math.sin(2.4 * math.pi * t)) * (y1 - y0 - 60.0)
        if i == 0:
            ctx.move_to(px, py)
        else:
            ctx.line_to(px, py)
    ctx.stroke()

    # Axis labels
    ctx.select_font_face("Sans", cairo.FONT_SLANT_NORMAL, cairo.FONT_WEIGHT_NORMAL)
    ctx.set_font_size(11.0)
    ctx.set_source_rgb(0.0, 0.0, 0.0)
    ctx.move_to(190.0, 325.0)
    ctx.show_text("Time (s)")
    ctx.move_to(160.0, 24.0)
    ctx.show_text("PyCairo Vector Signal")

    surface.show_page()
    surface.finish()


def gen_spectrum_smooth_bezier(out_dir: Path) -> None:
    """Generates a suspicious sparse smooth cubic-Bezier 1D XRD/FTIR spectrum (no raw polyline)."""
    target = out_dir / "spectrum_smooth_bezier.pdf"
    width, height = 460.0, 345.0
    surface = cairo.PDFSurface(str(target), width, height)
    ctx = cairo.Context(surface)

    ctx.set_source_rgb(1.0, 1.0, 1.0)
    ctx.rectangle(0.0, 0.0, width, height)
    ctx.fill()

    x0, y0, x1, y1 = 65.0, 45.0, 425.0, 285.0
    ctx.set_source_rgb(0.0, 0.0, 0.0)
    ctx.set_line_width(1.0)
    ctx.rectangle(x0, y0, x1 - x0, y1 - y0)
    ctx.stroke()

    # Draw a smooth 1D spectrum made exclusively of sparse cubic Bezier segments
    ctx.set_source_rgb(0.12, 0.47, 0.71)
    ctx.set_line_width(1.5)
    ctx.move_to(75.0, 265.0)
    ctx.curve_to(115.0, 264.0, 145.0, 260.0, 175.0, 110.0)
    ctx.curve_to(195.0, 255.0, 230.0, 260.0, 265.0, 140.0)
    ctx.curve_to(290.0, 258.0, 345.0, 262.0, 415.0, 264.0)
    ctx.stroke()

    ctx.select_font_face("Sans", cairo.FONT_SLANT_NORMAL, cairo.FONT_WEIGHT_NORMAL)
    ctx.set_font_size(11.0)
    ctx.set_source_rgb(0.0, 0.0, 0.0)
    ctx.move_to(185.0, 315.0)
    ctx.show_text("2theta (deg) XRD Pattern")
    ctx.move_to(15.0, 170.0)
    ctx.show_text("Intensity (a.u.)")
    ctx.move_to(140.0, 28.0)
    ctx.show_text("Raw XRD Spectrum (FTIR / Raman check)")

    surface.show_page()
    surface.finish()


def gen_cv_hysteresis_loop(out_dir: Path) -> None:
    """Generates a cyclic voltammetry closed hysteresis loop using cubic Beziers (0 FP control)."""
    target = out_dir / "cv_hysteresis_loop.pdf"
    width, height = 460.0, 345.0
    surface = cairo.PDFSurface(str(target), width, height)
    ctx = cairo.Context(surface)

    ctx.set_source_rgb(1.0, 1.0, 1.0)
    ctx.rectangle(0.0, 0.0, width, height)
    ctx.fill()

    x0, y0, x1, y1 = 65.0, 45.0, 425.0, 285.0
    ctx.set_source_rgb(0.0, 0.0, 0.0)
    ctx.set_line_width(1.0)
    ctx.rectangle(x0, y0, x1 - x0, y1 - y0)
    ctx.stroke()

    # Closed duck-shaped CV hysteresis loop (forward + reverse scan)
    ctx.set_source_rgb(0.12, 0.47, 0.71)
    ctx.set_line_width(1.6)
    ctx.move_to(90.0, 210.0)
    ctx.curve_to(160.0, 195.0, 240.0, 85.0, 395.0, 115.0)
    ctx.curve_to(350.0, 185.0, 240.0, 270.0, 90.0, 210.0)
    ctx.close_path()
    ctx.stroke()

    ctx.select_font_face("Sans", cairo.FONT_SLANT_NORMAL, cairo.FONT_WEIGHT_NORMAL)
    ctx.set_font_size(11.0)
    ctx.set_source_rgb(0.0, 0.0, 0.0)
    ctx.move_to(175.0, 315.0)
    ctx.show_text("Potential (V vs Ag/AgCl)")
    ctx.move_to(12.0, 170.0)
    ctx.show_text("Current density (mA/cm2)")
    ctx.move_to(120.0, 28.0)
    ctx.show_text("Cyclic Voltammetry Hysteresis (50 mV/s)")

    surface.show_page()
    surface.finish()


def gen_spectrum_fitted_overlay(out_dir: Path) -> None:
    """Generates a dense raw experimental XRD polyline with a smooth cubic Bezier fit overlay (0 FP)."""
    plt.rcdefaults()
    rng = np.random.default_rng(202603)
    x = np.linspace(10.0, 80.0, 280)
    peak1 = 80.0 * np.exp(-0.5 * ((x - 32.0) / 2.2) ** 2)
    peak2 = 55.0 * np.exp(-0.5 * ((x - 54.0) / 3.0) ** 2)
    y_fit = 5.0 + peak1 + peak2
    y_raw = y_fit + rng.normal(0.0, 2.5, size=x.size)

    fig, ax = plt.subplots(figsize=(6.4, 4.8))
    ax.plot(x, y_raw, color="#1f77b4", linewidth=0.9, label="Raw XRD data")

    # Add a smooth cubic Bezier fitted envelope patch
    verts = [
        (10.0, 5.0),
        (24.0, 6.0),
        (28.0, 86.0),
        (32.0, 85.0),
        (36.0, 84.0),
        (44.0, 6.0),
        (54.0, 60.0),
        (64.0, 6.0),
        (72.0, 5.0),
        (80.0, 5.0),
    ]
    codes = [
        MplPath.MOVETO,
        MplPath.CURVE4,
        MplPath.CURVE4,
        MplPath.CURVE4,
        MplPath.CURVE4,
        MplPath.CURVE4,
        MplPath.CURVE4,
        MplPath.CURVE4,
        MplPath.CURVE4,
        MplPath.CURVE4,
    ]
    patch = PathPatch(
        MplPath(verts, codes),
        facecolor="none",
        edgecolor="#d62728",
        linewidth=1.5,
        label="Gaussian fit",
    )
    ax.add_patch(patch)
    ax.set_xlabel("2theta (deg)")
    ax.set_ylabel("Intensity (a.u.)")
    ax.set_title("XRD Spectrum with Fitted Overlay")
    ax.legend(loc="upper right")
    fig.tight_layout()

    target = out_dir / "spectrum_fitted_overlay.pdf"
    fig.savefig(target, format="pdf")
    plt.close(fig)


def main() -> int:
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} <out_dir>", file=sys.stderr)
        return 2
    out_dir = Path(sys.argv[1])
    out_dir.mkdir(parents=True, exist_ok=True)

    base_mpl = gen_matplotlib_scatter(out_dir)
    gen_matplotlib_stripped_scaled(out_dir, base_mpl)
    gen_illustrator_resaved(out_dir, base_mpl)
    gen_seaborn_boxplot(out_dir)
    gen_pycairo_lineplot(out_dir)
    gen_spectrum_smooth_bezier(out_dir)
    gen_cv_hysteresis_loop(out_dir)
    gen_spectrum_fitted_overlay(out_dir)

    print(f"Generated 8 golden vector PDFs in {out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
