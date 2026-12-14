#!/usr/bin/env bash
# Corpus-agnostic Gate 0 PDF/XML dogfood harness for `nomad_science`.
#
# Usage:
#   scripts/dogfood_pdfs.sh <pdf_dir> <out_dir> [registry_dir]
#
# Runs a cold `nomad scan` sweep (capturing wall-clock time, peak RSS via `/usr/bin/time -v`
# when available, and per-detector JSON/Markdown reports), followed by a warm-replay pass
# against the same `<out_dir>` verifying bit-identical `FindingId` sets and `.t0.nsdoc` reuse.

set -euo pipefail

if [[ $# -lt 2 || $# -gt 3 ]]; then
  echo "Usage: $0 <pdf_dir> <out_dir> [registry_dir]" >&2
  exit 2
fi

PDF_DIR="$1"
OUT_DIR="$2"
REGISTRY_DIR="${3:-}"

if [[ ! -d "$PDF_DIR" ]]; then
  echo "error: input directory does not exist: $PDF_DIR" >&2
  exit 1
fi

mkdir -p "$OUT_DIR"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

if [[ -x "$REPO_ROOT/target/release/nomad" ]]; then
  NOMAD_CMD=("$REPO_ROOT/target/release/nomad")
else
  echo "[dogfood] Building release binary for ns-cli..."
  cargo build --release -p ns-cli --manifest-path "$REPO_ROOT/Cargo.toml"
  NOMAD_CMD=("$REPO_ROOT/target/release/nomad")
fi

REG_ARGS=()
if [[ -n "$REGISTRY_DIR" ]]; then
  REG_ARGS=(--registry-dir "$REGISTRY_DIR")
fi

COLD_JSON="$OUT_DIR/dogfood_cold_report.json"
COLD_MD="$OUT_DIR/dogfood_cold_report.md"
WARM_JSON="$OUT_DIR/dogfood_warm_report.json"
COLD_TIME_LOG="$OUT_DIR/dogfood_cold_time.log"
WARM_TIME_LOG="$OUT_DIR/dogfood_warm_time.log"

run_timed() {
  local log_file="$1"
  shift
  local start_ns end_ns elapsed_ms
  start_ns="$(date +%s%N)"
  if command -v /usr/bin/time >/dev/null 2>&1; then
    /usr/bin/time -v -o "$log_file" "$@"
  else
    "$@"
    : > "$log_file"
  fi
  end_ns="$(date +%s%N)"
  elapsed_ms=$(( (end_ns - start_ns) / 1000000 ))
  echo "$elapsed_ms"
}

extract_rss_kb() {
  local log_file="$1"
  if [[ -s "$log_file" ]]; then
    awk -F': ' '/Maximum resident set size/ { print $2; exit }' "$log_file" || echo "n/a"
  else
    echo "n/a"
  fi
}

echo "[dogfood] Cold scan: input=$PDF_DIR out_dir=$OUT_DIR"
COLD_MS="$(run_timed "$COLD_TIME_LOG" "${NOMAD_CMD[@]}" scan \
  --out-dir "$OUT_DIR" \
  "${REG_ARGS[@]}" \
  --format json \
  --report "$COLD_JSON" \
  "$PDF_DIR")"
COLD_RSS_KB="$(extract_rss_kb "$COLD_TIME_LOG")"

# Emit Markdown report alongside JSON (warm-cached read of same slabs)
"${NOMAD_CMD[@]}" scan \
  --out-dir "$OUT_DIR" \
  "${REG_ARGS[@]}" \
  --format md \
  --report "$COLD_MD" \
  "$PDF_DIR"

echo "[dogfood] Warm replay verification..."
WARM_MS="$(run_timed "$WARM_TIME_LOG" "${NOMAD_CMD[@]}" scan \
  --out-dir "$OUT_DIR" \
  "${REG_ARGS[@]}" \
  --format json \
  --report "$WARM_JSON" \
  "$PDF_DIR")"
WARM_RSS_KB="$(extract_rss_kb "$WARM_TIME_LOG")"

echo "[dogfood] Summary:"
echo "  cold_wall_ms: $COLD_MS  cold_peak_rss_kb: $COLD_RSS_KB"
echo "  warm_wall_ms: $WARM_MS  warm_peak_rss_kb: $WARM_RSS_KB"
echo "  cold_json:    $COLD_JSON"
echo "  cold_md:      $COLD_MD"
echo "  warm_json:    $WARM_JSON"

if command -v python3 >/dev/null 2>&1; then
  python3 - "$COLD_JSON" "$WARM_JSON" <<'PY'
import json, sys

with open(sys.argv[1], "r", encoding="utf-8") as f:
    cold = json.load(f)
with open(sys.argv[2], "r", encoding="utf-8") as f:
    warm = json.load(f)

print("[dogfood] Telemetry (cold):", json.dumps(cold["telemetry"], indent=2))
print("[dogfood] Telemetry (warm):", json.dumps(warm["telemetry"], indent=2))

cold_ids = sorted(x["finding_id"] for x in cold["findings"])
warm_ids = sorted(x["finding_id"] for x in warm["findings"])

if cold_ids != warm_ids:
    print(
        f"error: warm replay FindingId mismatch (cold={len(cold_ids)} warm={len(warm_ids)})",
        file=sys.stderr,
    )
    sys.exit(1)

docs_scanned = warm["telemetry"]["docs_scanned"]
warm_replayed = warm["telemetry"]["docs_warm_replayed"]
if docs_scanned > 0 and warm_replayed != docs_scanned:
    print(
        f"error: warm replay did not reuse all cached slabs ({warm_replayed}/{docs_scanned})",
        file=sys.stderr,
    )
    sys.exit(1)

print(
    f"[dogfood] Warm replay parity OK: {len(warm_ids)} bit-identical FindingIds across {docs_scanned} documents."
)
PY
fi
