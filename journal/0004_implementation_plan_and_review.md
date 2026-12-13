# Journal 0004 — Hardened Implementation Plan (`v1.0`) & Adversarial Plan Review

- **Date:** 2026-12-13
- **Actor:** Coordinator (Neon) + 2 parallel Adversarial Plan Reviewers
- **Trigger:** Operator go-ahead (`"send it!"`) to execute `BLACKBIRD.md` Step 4: probe local toolchains, author the brutal implementation plan, pressure-test it under adversarial review, and sync all findings before writing production code.

## Concrete Actions

1. **Empirical Host Toolchain Probe:** Verified `rustc 1.99.1`, `cargo 1.99.1`, `clang`, `gcc`, `cmake`, `ninja`, `lld`, `libzstd`, `libsqlite3`, `python3 3.14.7`, `uv 0.13.4`, `/usr/bin/pdftotext`, `/usr/bin/pdfimages`, and `487 GiB` free disk; verified `flatc`, `libpdfium.so`, `Rscript`, `pdflatex`, MATLAB/Stata/SPSS/Julia, and base-Python scientific packages are absent.
2. **Drafted `docs/IMPLEMENTATION_PLAN.md` (`v0.1`)** and dispatched two orthogonal Adversarial Plan Reviewers:
   - **Reviewer A (Execution, Sizing, Parallelism & Dependencies — 14 findings):** Split `M1` and `M4` monoliths and `M2` (`text` + `vector`) into tight single-owner conceptual units; replaced raw `lopdf` text decoding with pure-Rust `hayro` (`MIT OR Apache-2.0`, `#![forbid(unsafe_code)]`) gated behind a Pre-M0 1-day `pdftotext` model-oracle spike; restricted `ns-audit::prng` strictly to open-source bit-exact verifiable engines (`UnverifiedProprietary` for MATLAB `randn`/Stata/SPSS); pre-scaffolded `crates/ns-audit` stubs + locked `ToolProfileId` & binary registry headers in `M0`; added `clippy.toml` (`allow-unwrap-in-tests = true`), `PdfMetaRec`/`VectorPrimitiveRec`, `WriteMsg::Flush`, and Gate 0 operational SLOs (`<120s`, `<2 GiB` RSS, `<2s` warm replay).
   - **Reviewer B (Forensic Signal, Oracles & Gate 0 Effectiveness — 12 findings):** Caught the Gate 0 epistemic paradox (methodology PDFs quote fraud verbatim, and `FLAG_QUOTED_EXAMPLE` had no producer) → added structural `FLAG_QUOTED_EXAMPLE` tagger + 3-bucket `papers/SELF_AUDIT.md` adjudication (`GenuineDefect` / `PedagogicalQuotedExample` / `ToolBugFP == 0`) + clean 10–20 non-metascience CC-BY PDF smoke pack; removed invalid `PaperCorrectnessCheck` oracle from Slices A–B; pinned exact public `nomad sync` feed URLs & non-silent missing-registry failure; added `scripts/dogfood_tabular_jats.sh` for JATS + `.csv`/`.xlsx` PRNG; deferred untestable `ns-pdf-sandbox` (`M1d`) until `libpdfium.so` is installed; reordered into a **Signal-First Thin Vertical Spine** hitting live **`Gate 0-Alpha` in Wave 3** before building Wave 4 (`M4c`, `M2b`, `M5`); added `uv run --with ...` golden generators and a Tier-6 `/usr/bin/pdftotext` model oracle for M1a.
3. **Resolved all 26 Plan Review findings** in `docs/IMPLEMENTATION_PLAN.md` (`v1.0`), documented dispositions in `docs/PLAN_REVIEW.md`, synced `docs/DESIGN_SPEC.md` (`NSDC\x00\x01` 16B-aligned binary slab, `hayro` + `FallbackRenderer`, open-verifiable PRNG/vector profiles, 3-bucket Gate 0), updated `SHOPPING_LIST.md` §5 with proprietary PRNG seed dumps + `R`/`pgfplots` goldens + `libpdfium.so`, and updated `README.md`.

## Next

Enter `BLACKBIRD.md` Step 5 (JSMNTL): execute the **Pre-M0 1-day `hayro` PDF extraction spike** against 10 stratified PDFs from `papers/pdfs/` vs `/usr/bin/pdftotext`, then build **Wave 1 (`M0`: `ns-core`)** red-first → green → code-reviewed.
