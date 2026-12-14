#!/usr/bin/env bash
# Corpus-agnostic tabular + JATS XML forensic dogfood harness for `nomad_science`.
#
# Usage:
#   scripts/dogfood_tabular_jats.sh <out_dir>
#
# Generates deterministic synthetic JATS XML (clean + planted NHST/GRIM/SEM tables),
# clean + planted NumPy-PCG64-seed-42 `.csv`, and clean + `RAND()`/`veryHidden`/planted `.xlsx`
# fixtures into `<out_dir>/fixtures`, runs `nomad scan` across them (including `--supplement-of`
# and `--public-only`), verifies all expected detections and 0 FPs on clean fixtures, and asserts
# bit-identical warm-replay parity.

set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "Usage: $0 <out_dir>" >&2
  exit 2
fi

OUT_DIR="$1"
FIXTURES_DIR="$OUT_DIR/fixtures"
STORE_DIR="$OUT_DIR/store"

mkdir -p "$FIXTURES_DIR" "$STORE_DIR"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

echo "[dogfood_tabular_jats] Building release binary for ns-cli..."
cargo build --release -p ns-cli --manifest-path "$REPO_ROOT/Cargo.toml"
NOMAD_BIN="$REPO_ROOT/target/release/nomad"

if ! command -v python3 >/dev/null 2>&1; then
  echo "error: python3 is required for fixture generation and report verification" >&2
  exit 1
fi

echo "[dogfood_tabular_jats] Generating deterministic synthetic JATS, CSV, and XLSX fixtures in $FIXTURES_DIR..."
python3 - "$FIXTURES_DIR" <<'PY'
import os
import sys
import zipfile

fixtures_dir = sys.argv[1]

# Exact first 16 values of numpy.random.default_rng(42).standard_normal(16)
NUMPY_PCG64_SEED42_NORMAL = [
    0.30471707975443135,
    -1.0399841062404955,
    0.75045119580645725,
    0.94056471639121386,
    -1.9510351886538364,
    -1.3021795068623181,
    0.12784040316728537,
    -0.31624259234358221,
    -0.016801157504288795,
    -0.85304392757358005,
    0.87939797486282856,
    0.77779193542894831,
    0.066030697561216045,
    1.1272412069680329,
    0.4675093422520456,
    -0.85929246288323824,
]

# 1. Clean JATS XML (consistent NHST, consistent GRIM/GRIMMER, consistent SEM CR/AVE, cited tables)
clean_jats = """<?xml version="1.0" encoding="UTF-8"?>
<article>
  <body>
    <p>In the validation cohort of healthy adult participants recruited for this study, all baseline
    measurements were collected under standardized laboratory protocols and summarized in Table 1.
    The primary comparison yielded t(30) = 2.04, p = .050, consistent with the planned two-tailed
    evaluation. Measurement model factor loadings, composite reliability, and average variance
    extracted for the Clarity construct are presented in Table 2 and meet standard reliability criteria.</p>
    <table-wrap id="t1">
      <caption><title>Table 1. Clean 1-item Likert scale (1-7) summary.</title></caption>
      <table>
        <thead>
          <tr><th>Group</th><th>n</th><th>Mean</th><th>SD</th></tr>
        </thead>
        <tbody>
          <tr><td>Control</td><td>10</td><td>3.50</td><td>1.08</td></tr>
        </tbody>
      </table>
    </table-wrap>
    <table-wrap id="t2">
      <caption><title>Table 2. Clean SEM measurement reliability.</title></caption>
      <table>
        <thead>
          <tr><th>Construct</th><th>Item</th><th>Factor Loading</th><th>CR</th><th>AVE</th></tr>
        </thead>
        <tbody>
          <tr><td rowspan="3">Clarity</td><td>C1</td><td>0.80</td><td rowspan="3">0.84</td><td rowspan="3">0.64</td></tr>
          <tr><td>C2</td><td>0.80</td></tr>
          <tr><td>C3</td><td>0.80</td></tr>
        </tbody>
      </table>
    </table-wrap>
  </body>
</article>
"""
with open(os.path.join(fixtures_dir, "01_clean_article.xml"), "w", encoding="utf-8") as f:
    f.write(clean_jats)

# 2. Planted JATS XML (NHST decision error + GRIM impossibility + tampered SEM CR/AVE)
planted_jats = """<?xml version="1.0" encoding="UTF-8"?>
<article>
  <body>
    <p>Primary comparison reported an impossible decision error t(28) = 1.45, p = .012.</p>
    <table-wrap id="t1">
      <caption><title>Table 1. 2-item Likert scale (1-7) scores.</title></caption>
      <table>
        <thead>
          <tr><th>Group</th><th>n</th><th>Mean</th><th>SD</th></tr>
        </thead>
        <tbody>
          <tr><td>Treatment</td><td>7</td><td>1.11</td><td>0.85</td></tr>
        </tbody>
      </table>
    </table-wrap>
    <table-wrap id="t2">
      <caption><title>Table 2. Tampered SEM measurement model.</title></caption>
      <table>
        <thead>
          <tr><th>Construct</th><th>Item</th><th>Factor Loading</th><th>CR</th><th>AVE</th></tr>
        </thead>
        <tbody>
          <tr><td rowspan="3">Trust</td><td>T1</td><td>0.60</td><td rowspan="3">0.95</td><td rowspan="3">0.85</td></tr>
          <tr><td>T2</td><td>0.62</td></tr>
          <tr><td>T3</td><td>0.61</td></tr>
        </tbody>
      </table>
    </table-wrap>
  </body>
</article>
"""
with open(os.path.join(fixtures_dir, "02_planted_nhst_grim_sem.xml"), "w", encoding="utf-8") as f:
    f.write(planted_jats)

# 3. Clean CSV (16 realistic non-PRNG measurements)
clean_csv_vals = [
    12.41, 14.82, 11.95, 16.03, 13.77, 15.14, 12.68, 17.29,
    14.05, 13.19, 15.86, 12.34, 16.47, 14.52, 13.88, 15.61,
]
with open(os.path.join(fixtures_dir, "03_clean_measurements.csv"), "w", encoding="utf-8") as f:
    f.write("sample_id,concentration_mg_l\n")
    for idx, val in enumerate(clean_csv_vals, start=1):
        f.write(f"{idx},{val:.2f}\n")

# 4. Planted NumPy PCG64 seed-42 CSV (affine-scaled normal stream)
with open(os.path.join(fixtures_dir, "04_planted_numpy_seed42.csv"), "w", encoding="utf-8") as f:
    f.write("subject_id,biomarker_score\n")
    for idx, z in enumerate(NUMPY_PCG64_SEED42_NORMAL, start=1):
        val = 50.0 + 10.0 * z
        f.write(f"{idx},{val:.4f}\n")

def write_xlsx(path: str, sheets: list[tuple[str, str, list[tuple[int, str, str, str | None]]]]):
    """Writes a minimal standard `.xlsx` archive using only Python stdlib zipfile."""
    ct_overrides = [
        '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
    ]
    sheet_elems = []
    wb_rels = []
    for idx, (name, state, _rows) in enumerate(sheets, start=1):
        ct_overrides.append(
            f'<Override PartName="/xl/worksheets/sheet{idx}.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
        )
        state_attr = f' state="{state}"' if state != "visible" else ""
        sheet_elems.append(f'<sheet name="{name}" sheetId="{idx}"{state_attr} r:id="rId{idx}"/>')
        wb_rels.append(
            f'<Relationship Id="rId{idx}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet{idx}.xml"/>'
        )

    content_types = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        + "".join(ct_overrides)
        + "</Types>"
    )
    root_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>'
        "</Relationships>"
    )
    workbook_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        "<sheets>"
        + "".join(sheet_elems)
        + "</sheets></workbook>"
    )
    wb_rels_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        + "".join(wb_rels)
        + "</Relationships>"
    )

    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", content_types)
        zf.writestr("_rels/.rels", root_rels)
        zf.writestr("xl/workbook.xml", workbook_xml)
        zf.writestr("xl/_rels/workbook.xml.rels", wb_rels_xml)
        for idx, (_name, _state, rows) in enumerate(sheets, start=1):
            row_xml_parts = []
            for r_num, col_letter, val, formula in rows:
                cell_ref = f"{col_letter}{r_num}"
                if formula is not None:
                    cell = f'<c r="{cell_ref}"><f>{formula}</f><v>{val}</v></c>'
                elif col_letter == "A" and r_num == 1:
                    cell = f'<c r="{cell_ref}" t="inlineStr"><is><t>{val}</t></is></c>'
                else:
                    cell = f'<c r="{cell_ref}"><v>{val}</v></c>'
                row_xml_parts.append(f'<row r="{r_num}">{cell}</row>')
            sheet_xml = (
                '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
                "<sheetData>"
                + "".join(row_xml_parts)
                + "</sheetData></worksheet>"
            )
            zf.writestr(f"xl/worksheets/sheet{idx}.xml", sheet_xml)

# 5. Clean XLSX (single visible sheet, realistic measurements, no RAND/veryHidden)
clean_xlsx_rows = [(1, "A", "Measurement", None)] + [
    (i + 2, "A", f"{v:.2f}", None) for i, v in enumerate(clean_csv_vals)
]
write_xlsx(
    os.path.join(fixtures_dir, "05_clean_workbook.xlsx"),
    [("Results", "visible", clean_xlsx_rows)],
)

# 6. Planted XLSX (`veryHidden` sheet + live `RAND()` + planted NumPy PCG64 seed-42 column)
planted_sheet1_rows = [(1, "A", "Biomarker", None)]
for i, z in enumerate(NUMPY_PCG64_SEED42_NORMAL, start=2):
    planted_sheet1_rows.append((i, "A", f"{100.0 + 15.0 * z:.5f}", None))
planted_sheet1_rows.append((20, "B", "0.418273", "RAND()"))

write_xlsx(
    os.path.join(fixtures_dir, "06_planted_advisory_and_prng.xlsx"),
    [
        ("PrimaryData", "visible", planted_sheet1_rows),
        ("HiddenDraft", "veryHidden", [(1, "A", "Draft", None), (2, "A", "12.34", None)]),
    ],
)
PY

COLD_JSON="$OUT_DIR/cold_report.json"
WARM_JSON="$OUT_DIR/warm_report.json"
PUBLIC_JSON="$OUT_DIR/public_report.json"
COLD_MD="$OUT_DIR/cold_report.md"
SUPP_JSON="$OUT_DIR/supplement_report.json"

echo "[dogfood_tabular_jats] Running cold scan across all 6 fixtures..."
"$NOMAD_BIN" scan \
  --out-dir "$STORE_DIR" \
  --format json \
  --report "$COLD_JSON" \
  "$FIXTURES_DIR"

echo "[dogfood_tabular_jats] Running Markdown report render..."
"$NOMAD_BIN" scan \
  --out-dir "$STORE_DIR" \
  --format md \
  --report "$COLD_MD" \
  "$FIXTURES_DIR"

echo "[dogfood_tabular_jats] Running warm replay scan..."
"$NOMAD_BIN" scan \
  --out-dir "$STORE_DIR" \
  --format json \
  --report "$WARM_JSON" \
  "$FIXTURES_DIR"

echo "[dogfood_tabular_jats] Running --public-only scan..."
"$NOMAD_BIN" scan \
  --out-dir "$STORE_DIR" \
  --format json \
  --public-only \
  --report "$PUBLIC_JSON" \
  "$FIXTURES_DIR"

# Exercise `--supplement-of <parent_doc_id>` explicitly against the planted JATS parent DocId
PARENT_DOC_ID="$(python3 - "$COLD_JSON" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    data = json.load(f)
for item in data["findings"]:
    if item["doc_label"] == "02_planted_nhst_grim_sem.xml":
        print(item["doc_id"])
        sys.exit(0)
sys.exit(1)
PY
)"

echo "[dogfood_tabular_jats] Running --supplement-of $PARENT_DOC_ID scan on planted CSV..."
"$NOMAD_BIN" scan \
  --out-dir "$STORE_DIR" \
  --supplement-of "$PARENT_DOC_ID" \
  --format json \
  --report "$SUPP_JSON" \
  "$FIXTURES_DIR/04_planted_numpy_seed42.csv"

echo "[dogfood_tabular_jats] Verifying detections, 0 FPs on clean fixtures, --public-only gate, and warm-replay parity..."
python3 - "$COLD_JSON" "$WARM_JSON" "$PUBLIC_JSON" "$SUPP_JSON" <<'PY'
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as f:
    cold = json.load(f)
with open(sys.argv[2], "r", encoding="utf-8") as f:
    warm = json.load(f)
with open(sys.argv[3], "r", encoding="utf-8") as f:
    pub = json.load(f)
with open(sys.argv[4], "r", encoding="utf-8") as f:
    supp = json.load(f)

print("[dogfood_tabular_jats] Cold telemetry:", json.dumps(cold["telemetry"], indent=2))
print("[dogfood_tabular_jats] Warm telemetry:", json.dumps(warm["telemetry"], indent=2))

# 1. Document counts & warm cache reuse
assert cold["telemetry"]["docs_scanned"] == 6, f"expected 6 docs cold: {cold['telemetry']}"
assert cold["telemetry"]["docs_warm_replayed"] == 0, f"expected 0 warm cold: {cold['telemetry']}"
assert warm["telemetry"]["docs_scanned"] == 6, f"expected 6 docs warm: {warm['telemetry']}"
assert warm["telemetry"]["docs_warm_replayed"] == 6, f"expected 6 warm replayed: {warm['telemetry']}"

# 2. Bit-identical ordered FindingId sequence between cold and warm runs
cold_seq = [
    (x["finding_id"], x["detector_id"], x["doc_id"], x["page_idx"], x["byte_start"], x["byte_end"])
    for x in cold["findings"]
]
warm_seq = [
    (x["finding_id"], x["detector_id"], x["doc_id"], x["page_idx"], x["byte_start"], x["byte_end"])
    for x in warm["findings"]
]
assert cold_seq == warm_seq, f"warm replay mismatch:\ncold={cold_seq}\nwarm={warm_seq}"

# 3. Zero false positives (0 Inconsistent findings) on all clean fixtures
clean_docs = {
    "01_clean_article.xml",
    "03_clean_measurements.csv",
    "05_clean_workbook.xlsx",
}
clean_fps = [
    x for x in cold["findings"]
    if x["doc_label"] in clean_docs and x["verdict_name"] == "Inconsistent"
]
assert not clean_fps, f"FALSE POSITIVES on clean fixtures: {clean_fps}"

# 4. Expected planted detections
def has_hit(doc_label: str, det_id: int, expected_class: int) -> bool:
    return any(
        x["doc_label"] == doc_label
        and x["detector_id"] == det_id
        and x["epistemic_class"] == expected_class
        and x["verdict_name"] == "Inconsistent"
        for x in cold["findings"]
    )

assert has_hit("02_planted_nhst_grim_sem.xml", 400, 1), "missing stat_nhst (400)"
assert has_hit("02_planted_nhst_grim_sem.xml", 401, 1), "missing stat_table_expander (401)"
assert has_hit("02_planted_nhst_grim_sem.xml", 402, 1), "missing stat_sem_cr_ave (402)"
assert has_hit("04_planted_numpy_seed42.csv", 500, 0), "missing prng_seed_match (500) on CSV"
assert has_hit("06_planted_advisory_and_prng.xlsx", 500, 0), "missing prng_seed_match (500) on XLSX"
assert has_hit("06_planted_advisory_and_prng.xlsx", 505, 6), "missing xlsx_hidden_sheet (505) on XLSX"
assert has_hit("06_planted_advisory_and_prng.xlsx", 506, 6), "missing xlsx_volatile_rand (506) on XLSX"

# 5. `--public-only` gate: excludes ALL AdvisoryReview (6), strips filenames, keeps 400/401/402/500
pub_dets = {x["detector_id"] for x in pub["findings"]}
assert {400, 401, 402, 500}.issubset(pub_dets), f"missing public-only hits: {pub_dets}"
assert 505 not in pub_dets and 506 not in pub_dets, f"advisory xlsx leaked into public-only: {pub_dets}"
for x in pub["findings"]:
    assert x["epistemic_class"] in (0, 1, 2), f"non-public class leaked: {x}"
    assert not x["doc_label"].endswith((".xml", ".csv", ".xlsx")), f"filename leaked: {x}"

# 6. `--supplement-of` scan succeeded with PRNG seed match
assert any(x["detector_id"] == 500 for x in supp["findings"]), f"missing PRNG hit on --supplement-of: {supp}"

print(
    f"[dogfood_tabular_jats] ALL CHECKS PASSED: {len(cold_seq)} bit-identical FindingIds, "
    f"0 FPs on clean fixtures, {len(pub['findings'])} public-only findings."
)
PY
