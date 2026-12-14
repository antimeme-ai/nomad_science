# AWS EC2 Streaming Runbook — Full-Corpus PMC Processing (`nomad stream` + `nomad reduce`)

This runbook covers running `nomad` across the public PubMed Central Open Access corpus (`s3://pmc-oa-opendata`, `--no-sign-request`) on prefix-sharded AWS EC2 workers (x86_64 or Graviton ARM64 Spot instances), co-processing **JATS XML (`.nxml`) + PDF (`.pdf`) + tabular supplements (`.xlsx`/`.csv`/`.tsv`)** in constant memory.

---

## 1. Instance Sizing & Architecture

`nomad` is a pure-Rust, zero-Python, zero-GPU, `rayon`-parallel binary. It saturates all vCPUs linearly with flat memory (`~1–2 GiB` peak RSS per worker at `--batch-size 64`).

- **Recommended worker instances:** Spot `c7g.8xlarge` / `c7g.16xlarge` (ARM64 Graviton3, best price/perf) or `c7a.8xlarge` / `c7i.8xlarge` (x86_64), in **`us-east-1`** (same region as `s3://pmc-oa-opendata` — **$0 cross-region egress**).
- **Disk:** 50–100 GB local NVMe / `gp3` scratch (only holds active micro-batches + local compressed output shards before uploading to your S3 results bucket).
- **Two-stage Map / Reduce:**
  1. **Stage 1 (`nomad stream` — Map):** Each EC2 worker owns a disjoint S3 prefix/shard list, streams articles through `nomad stream`, and uploads 3 compact compressed outputs per shard:
     - `*.findings.ndjson.zst` — all findings (`Class 0–6`, RFC-8259 HTML-safe NDJSON, ready for DuckDB / Athena / ClickHouse)
     - `*.meta.ndjson.zst` — per-article metadata (`pmcid`, `pmid`, `doi`, `title`, `submission_date`, `pub_date`, `authors` + ORCIDs, `<funding-group>` `grants`, `pages_scanned`, `rasters_analyzed`, `findings_count`, `error`)
     - `*.nssig.zst` — framed binary `NSSG\x00\x01` zstd+CRC32C signature shards (vector curves, vector scatters, raster panels, RootSIFT-style keypoint banks, numeric table columns)
  2. **Stage 2 (`nomad reduce` — Reduce):** Merges `.nssig.zst` signature shards across batches / author clusters / partitions to emit cross-paper figure, plot, and numeric table reuse (`603`, `604`, `700`, `705`, `706`).

---

## 2. One-Time Build & Registry Bootstrap (on EC2 / AMI)

Build directly on the target EC2 architecture (takes ~45s; avoids host `glibc` mismatches across distros):

```bash
# Ubuntu 22.04/24.04:
sudo apt-get update && sudo apt-get install -y build-essential git curl awscli zstd
# (Amazon Linux 2023: sudo dnf install -y gcc git curl awscli zstd)

# Install Rust >= 1.99 (or current stable matching Cargo.toml rust-version)
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
source "$HOME/.cargo/env"

git clone https://github.com/antimeme-ai/nomad_science.git /opt/nomad_science
cd /opt/nomad_science
cargo build --release --bin nomad
sudo install -m 0755 target/release/nomad /usr/local/bin/nomad
```

### Build Offline Forensic Registries Once (~4.4 MB total) and Sync to Your S3 Bucket

Run `nomad sync` **once** on one box, verify `sync_manifest.sha256`, and upload the 5 compiled files to your S3 bucket so all workers pull them locally in <1 second (zero per-worker external HTTP calls):

```bash
mkdir -p /opt/nomad/registries
nomad sync --allow-network --registry-dir /opt/nomad/registries
ls -lh /opt/nomad/registries/
# Expect (~4.4 MB total):
#   retraction_index.bin      (~2.6 MB — Crossref Retraction Watch)
#   lexicon_automaton.bin     (~1.6 MB — PPS tortured phrases)
#   iclac_cellosaurus.bin     (~151 KB — ICLAC/Cellosaurus misidentified cell lines)
#   venue_integrity.bin       (~37 KB  — Hijacked Journal Checker)
#   sync_manifest.sha256

aws s3 sync /opt/nomad/registries/ s3://<YOUR-RESULTS-BUCKET>/nomad/registries/
```

---

## 3. Input Formats Supported by `nomad stream`

`nomad stream` handles **three** article-packaging styles seamlessly (all inside one manifest):

1. **PMC `.tar.gz` / `.tgz` / `.tar` Article Packages (Recommended for `oa_package`):**
   - Each manifest line is simply the local path to an article `.tar.gz` (e.g., `/scratch/PMC00912345.tar.gz`).
   - `nomad` streams the `.tar.gz` directly in pure Rust (bounded `256 MiB` member / `512 MiB` bundle caps, **no `tar xzf` unpack to disk!**) and automatically co-processes the `.nxml` + `.pdf` + all `.xlsx`/`.csv`/`.tsv` supplements inside it.
2. **Tab-Separated Multi-File Article Groups (Recommended for `s3://pmc-oa-opendata` Separate XML/PDF/Supp Keys):**
   - Each manifest line groups all files for one article on a single tab-separated line:
     ```text
     PMC10583442	/scratch/PMC10583442.xml	/scratch/PMC10583442.pdf	/scratch/PMC10583442_supp1.xlsx
     PMC11015661	/scratch/PMC11015661.xml	/scratch/PMC11015661.pdf
     ```
   - The first column is the external bundle label (`PMC10583442`); all remaining tab-separated paths are loaded together as one `ArticleBundle`.
3. **Bundle Directories or Standalone Files:**
   - Pass a directory containing one article's `.nxml` + `.pdf` + supplements, or a standalone `.pdf` / `.nxml` / `.xlsx` / `.csv` path.

### Why Co-Processing JATS XML + PDF + Tabular Supplements Matters
- **JATS XML (`.nxml`)** supplies exact `<history><date date-type="received">` submission dates and `<pub-date>`, automatically upgrading `ref_retraction` from `Undecidable (MissingSubmissionDate)` to decisive **`Class 0` post-retraction citations**, plus extracting `<funding-group>` grant IDs and author ORCIDs into `--meta-out`.
- **PDF (`.pdf`)** supplies `PhantomLint` visibility/prompt-injection/CMap forensics, vector provenance/curves/scatters/error-bars/bar-heights (`600..=606`), and embedded raster panel/copy-move/splice/plot-ink/JPEG forensics (`700..=704`).
- **Tabular Supplements (`.xlsx`/`.csv`/`.tsv`)** supply PRNG seed-bank / rational-lattice / Excel `calcChain` / volatile-`RAND()` / hidden-sheet / precision-mask forensics (`500..=508`) and numeric column signatures (`706`), inheriting simulation context from the parent article's Methods section.

---

## 4. Prefix-Sharded Worker Loop (Stage 1 — Map)

Each EC2 worker pulls its assigned prefix manifest (e.g., 1,000–5,000 articles per chunk so Spot interruptions lose at most ~2–5 minutes of work), downloads the chunk's files to local NVMe scratch, runs `nomad stream`, uploads the 3 compressed outputs, and wipes scratch:

```bash
#!/usr/bin/env bash
set -euo pipefail

SHARD_ID="${1:?usage: run_shard.sh <shard_id> <s3_key_list_file>}"
KEY_LIST="${2:?usage: run_shard.sh <shard_id> <s3_key_list_file>}"
RESULTS_S3="s3://<YOUR-RESULTS-BUCKET>/nomad/shards/${SHARD_ID}"
REG_DIR="/opt/nomad/registries"
SCRATCH="/mnt/nvme/work_${SHARD_ID}"
OUT="/mnt/nvme/out_${SHARD_ID}"

mkdir -p "$SCRATCH" "$OUT"
trap 'rm -rf "$SCRATCH" "$OUT"' EXIT

# 1. Pull registries once if not present
if [ ! -f "$REG_DIR/sync_manifest.sha256" ]; then
  mkdir -p "$REG_DIR"
  aws s3 sync "s3://<YOUR-RESULTS-BUCKET>/nomad/registries/" "$REG_DIR/"
fi

# 2. Download this shard's bundles in parallel from PMC Open Data (us-east-1, unsigned)
#    Adjust bucket/key prefix to match your PMC listing (oa_comm / oa_noncomm / oa_other).
xargs -P 32 -I{} bash -c '
  key="$1"; dst="$2/$(basename "$1")"
  aws s3 cp --no-sign-request --only-show-errors "s3://pmc-oa-opendata/$key" "$dst" || true
' _ {} "$SCRATCH" < "$KEY_LIST"

# 3. Build manifest of downloaded bundles/files
find "$SCRATCH" -maxdepth 1 -type f \( -name '*.tar.gz' -o -name '*.tgz' -o -name '*.pdf' -o -name '*.nxml' -o -name '*.xml' \) | sort > "$OUT/manifest.txt"

# 4. Run nomad stream (constant memory, all vCPUs saturated via rayon)
nomad stream \
  --registry-dir "$REG_DIR" \
  --manifest "$OUT/manifest.txt" \
  --batch-size 64 \
  --findings-out "$OUT/${SHARD_ID}.findings.ndjson.zst" \
  --meta-out "$OUT/${SHARD_ID}.meta.ndjson.zst" \
  --signatures-out "$OUT/${SHARD_ID}.nssig.zst" \
  2> "$OUT/${SHARD_ID}.stderr.log"

# 5. Upload compressed shard outputs to S3
aws s3 cp --only-show-errors "$OUT/${SHARD_ID}.findings.ndjson.zst" "$RESULTS_S3/"
aws s3 cp --only-show-errors "$OUT/${SHARD_ID}.meta.ndjson.zst"     "$RESULTS_S3/"
aws s3 cp --only-show-errors "$OUT/${SHARD_ID}.nssig.zst"           "$RESULTS_S3/"
aws s3 cp --only-show-errors "$OUT/${SHARD_ID}.stderr.log"          "$RESULTS_S3/"
```

### Tuning Knobs
- `--batch-size 64` (default): sweet spot for 32–64 vCPU instances (~1–2 GiB RSS). Drop to `32` on smaller RAM instances (`<= 8 GiB`); raise to `128` on `64+` vCPU instances with `>= 32 GiB` RAM.
- `--no-raster`: disables PDF raster decoding and `700..=705` image forensics (~3–4× faster) if you want a first-pass statistical/text/vector/PRNG/retraction sweep before running full raster forensics.
- `--public-only`: filters NDJSON output strictly to `EpistemicClass 0–2` (`Inconsistent`). **Recommended for full-PMC collection:** omit `--public-only` on Stage 1 so you keep `Class 3` (`text_llm_leak`) and `Class 6` (`raster_*`, `vector_*`, `ref_retraction` advisories) in S3 for downstream DuckDB filtering.
- **Fault isolation:** One corrupt PDF/XML/tar member logs an `"error"` field in `*.meta.ndjson.zst` and never crashes or aborts the shard.

---

## 5. Cross-Paper Reuse Reduction (Stage 2 — `nomad reduce`)

After Stage 1 shards land in S3, run `nomad reduce` over groups of `.nssig.zst` shards (e.g., per journal/discipline/author-cluster or in 25k–100k article blocks depending on instance RAM — a 128–256 GiB `r7g`/`r7a` instance can reduce hundreds of thousands of articles in a single pass):

```bash
mkdir -p /mnt/nvme/shards /mnt/nvme/reduced
aws s3 sync "s3://<YOUR-RESULTS-BUCKET>/nomad/shards/" /mnt/nvme/shards/ \
  --exclude "*" --include "*.nssig.zst"

nomad reduce /mnt/nvme/shards \
  --findings-out /mnt/nvme/reduced/cross_paper_reuse.ndjson.zst
```

Emits `ScopeKind::Collection` NDJSON findings for:
- `603` `vector_curve_reuse` (shifted/scaled/mirrored vector curves)
- `604` `vector_scatter_reuse` (exact & outlier-dropped vector scatter clouds)
- `700` `raster_panel_duplication` (exact, rotated, mirrored, contrast-inverted panels; page-0 mastheads suppressed)
- `705` `raster_cross_paper_partial` (partial-crop photo & plot reuse via 16th-NN crowd ratio + 2D Affine RANSAC)
- `706` `data_table_reuse` (exact & positive-affine rescaled numeric table columns; ubiquitous benchmark leaderboards & preprint duplicates suppressed)

---

## 6. Instant Downstream Querying (DuckDB over S3 NDJSON.zst)

DuckDB reads `.ndjson.zst` directly from S3 with zero ETL:

```sql
-- Top Class 0 & Class 1 mathematical/deterministic hits across all shards
SELECT detector_name, epistemic_class_name, COUNT(*) AS hits, COUNT(DISTINCT doc_id) AS docs
FROM read_json_auto('s3://<YOUR-RESULTS-BUCKET>/nomad/shards/*/*.findings.ndjson.zst')
WHERE epistemic_class <= 1 AND verdict_name = 'Inconsistent'
GROUP BY 1, 2
ORDER BY hits DESC;

-- Join high-epistemic findings with JATS grants & funding-at-publication-time metadata
SELECT f.detector_name, f.doc_label, f.summary, m.pmcid, m.doi, m.pub_date, m.grants
FROM read_json_auto('s3://<YOUR-RESULTS-BUCKET>/nomad/shards/*/*.findings.ndjson.zst') f
JOIN read_json_auto('s3://<YOUR-RESULTS-BUCKET>/nomad/shards/*/*.meta.ndjson.zst') m
  ON f.doc_id = m.doc_id
WHERE f.epistemic_class <= 1 AND f.verdict_name = 'Inconsistent'
LIMIT 100;
```

---

## 7. Quick Smoke Test Before Launching Fleet

Run a 5-second sanity check on 10 real PMC `.tar.gz` bundles before scaling out to `N` Spot workers:

```bash
nomad stream \
  --registry-dir /opt/nomad/registries \
  --batch-size 8 \
  --findings-out /tmp/smoke.findings.ndjson.zst \
  --meta-out /tmp/smoke.meta.ndjson.zst \
  --signatures-out /tmp/smoke.nssig.zst \
  /tmp/sample_pmc/*.tar.gz

zstdcat /tmp/smoke.meta.ndjson.zst | head -n 5
zstdcat /tmp/smoke.findings.ndjson.zst | head -n 5
nomad reduce /tmp/smoke.nssig.zst --findings-out /tmp/smoke.reduced.ndjson
```

Verify that:
1. `smoke.meta.ndjson.zst` shows non-null `pmcid`, `submission_date`/`pub_date`, `authors`, `grants`, and `rasters_analyzed > 0`.
2. `smoke.stderr.log` reports `0` unhandled errors and clean throughput (`bundles/s`, `pages/s`).
3. `nomad reduce` exits `0` cleanly on `smoke.nssig.zst`.
