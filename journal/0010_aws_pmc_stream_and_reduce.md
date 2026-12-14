# Journal 0010 — AWS PMC Streaming Worker (`nomad stream`), Binary `.nssig` Shards, and Sharded Reducer (`nomad reduce`)

- **Date:** `2026-12-13`
- **Scope:** Added constant-memory micro-batch streaming (`nomad stream`), pure-Rust `.tar`/`.tar.gz` article-bundle co-processing (`PDF + JATS XML + .xlsx/.csv/.tsv`), JATS article dates/authors/funding extraction, binary `NSSG\x00\x01` zstd+CRC32C signature shard codec, sharded cross-paper reducer (`nomad reduce`), and three pre-PMC precision guards.

---

## 1. JATS Article Metadata & Safe NLM DOCTYPE (`ns-ingest::jats`)

- Added `JatsGrant`, `JatsAuthor`, and `JatsArticleMeta` (`pmcid`, `pmid`, `doi`, `title`, `submission_date_yyyymmdd`, `pub_date_yyyymmdd`, `authors`, `grants`) to `JatsIngestOutput`, extracted in the existing single streaming `quick-xml` pass (strictly isolated from `<ref>`, `<sub-article>`, and `<response>`).
- Hardened `reject_all_doctype: false` to accept standard public NLM/PMC JATS DTD declarations while unconditionally rejecting internal subsets (`[`), `<!ENTITY`, `SYSTEM`, `http://`/`https://`/`file://`, and unknown entities.

## 2. Pre-PMC Precision Guards (`ns-audit::stat::matrix_anova`, `ns-audit::corpus_reuse`, `ns-cli`)

- **`PORT` Diagonal-Reliability Guard:** Added `CORR_FLAG_DIAGONAL_RELIABILITY = 1 << 7` returning `Undecidable (NonLatticeEstimator)` when correlation tables report internal-reliability coefficients (e.g., Cronbach's $\alpha$) on the diagonal instead of `1.0` (triggered on caption/header cues or `>= 2` diagonal values strictly in `(0.30, 0.99)`).
- **Page-0 Masthead / Logo Suppression:** Skips cross-paper `DETECTOR_RASTER_PANEL_DUPLICATION (700)` matches where both panels sit on `page_idx == 0` with `height < 90 pt`, `aspect > 3.5`, or recurring across `>= 4` distinct docs at the same page-0 corner, while preserving genuine full-size page-0 photo panels.
- **Plot-Channel Partial-Crop Boilerplate Tightening:** Tightened cross-paper `DETECTOR_RASTER_CROSS_PAPER_PARTIAL (705)` on `is_plot_channel == true` to drop visual words occurring in `> 16` distinct docs, require `>= 10` visual-word collisions, and require `>= 22` RANSAC inliers.

## 3. Binary `.nssig` Signature Shard Codec (`ns-audit::corpus_reuse`)

- Implemented pure-binary framed codec (`NSSG\x00\x01`, wire layout `[magic:6][flags:2][payload_len:u32][crc32c:u32][zstd_payload]`) via `encode_reuse_shard_zstd`, `decode_reuse_shard_zstd`, and multi-frame `decode_reuse_shard_stream<R: Read>`.
- Losslessly serializes `ReuseShardRecord` (`doc_label` envelope + all numeric fields of `DocReuseEntry`) with pre-decompression CRC32C checks, bounded zstd decompression (`256 MiB` frame cap), and checked counts.

## 4. `nomad stream`, `.tar.gz` Bundle Loader, and `nomad reduce` (`ns-cli`)

- **`tar_bundle.rs`:** Pure-Rust bounded POSIX `ustar` + GNU LongName (`'L'`) + PAX (`'x'`) `.tar` / multi-member `.tar.gz` reader (via `flate2`, zero new crates; `256 MiB` member / `512 MiB` total / `256` member caps) plus directory and tab-separated manifest bundle loaders grouping `JATS XML + PDF + .xlsx/.csv/.tsv` per article.
- **`nomad stream`:** Constant-memory micro-batching (`--batch-size`, default `64`, `rayon`-parallel per batch), reading positional paths, `--manifest`, or `--stdin`, co-processing JATS XML (feeding exact `submission_date`/`pub_date` into `ref_retraction` so pre-submission retractions upgrade cleanly to `Class 0`), PDF (PhantomLint + vector + raster, plus fallback stat/text/refs when no JATS), and tabular supplements (PRNG/XLSX + table-column signatures). Streams HTML-safe NDJSON findings (`--findings-out`, auto-zstd on `.zst`), per-article funding/author/date metadata (`--meta-out`, auto-zstd on `.zst`), and binary `NSSG\x00\x01` frames (`--signatures-out`), with per-bundle error isolation.
- **`nomad reduce`:** Streams 1..N `.nssig` / `.nssig.zst` shard files or directories via `decode_reuse_shard_stream`, deduplicates by `DocId`, runs `audit_corpus_reuse`, and emits cross-paper `Collection` NDJSON findings (`603`, `604`, `700`, `705`, `706`).

## 5. Verification

- `cargo clippy --workspace --all-targets -- -D warnings`: **0 warnings**.
- `cargo test --workspace`: **226 passed, 0 failed** (including 4 end-to-end `m9_stream_reduce_oracles` tests covering `.tar.gz` JATS+PDF+CSV co-processing, JATS date-upgraded `Class 0` retraction + funding metadata, multi-shard `nomad reduce` cross-paper raster reuse, corrupt-member isolation, and `PORT` diagonal-$\alpha$ suppression).
