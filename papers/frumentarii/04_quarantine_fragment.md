# Quarantine Fragment — Lane 4 (`04_`): Semantic, Logical, Non-Sequitur & AI Auditing

*Acquired: 2026-12-13. All repositories were shallow-cloned (`GIT_LFS_SKIP_SMUDGE=1 git clone --depth 1`), inspected for commit metadata and licenses, stripped of all `.git` directories and `.DS_Store` files (verified zero remaining), and hashed deterministically over sorted relative paths (`relpath + "\0" + sha256(content) + "\n"`). Third-party code in `quarantine/` is strictly for algorithm inspection, prompt/pipeline anatomy, and oracle cross-checking; never shipped in `nomad_science`.*

---

## Summary Table

| Directory (`quarantine/`) | Source URL | Author / Org | Pinned Commit SHA | Commit Date | License | Files | Bytes | Post-Strip Tree SHA-256 |
| --- | --- | --- | --- | --- | --- | ---: | ---: | --- |
| `skepthical-benchmark` | `https://github.com/inigozubeldia/skepthical-benchmark.git` | Íñigo Zubeldia, Boris Bolliet, Francisco Villaescusa-Navarro, Pablo Villanueva-Domingo, Miles Cranmer (Cambridge / Flatiron / Polymathic AI) | `c82f204a4bbe580f80bb8b9f77cbb310385dbde6` | 2026-11-05 | MIT (`LICENSE-CODE`) + CC-BY-4.0 (`LICENSE-DATA`) | 2,074 | 26,720,448 | `9f8ed00f9eb71921053f91f4bccde1ba628820f9c2167b3d0174e6b895520301` |
| `RegCheck` | `https://github.com/JamieCummins/RegCheck.git` | Jamie Cummins, Beth Clarke, Ian Hussey, Malte Elson (Univ. of Bern / Oxford — ERЯOR group) | `e1c7ec28e9e3c2357a0f43f0a763e4eddea3b4c5` | 2026-12-04 | AGPL-3.0 | 219 | 12,370,026 | `ef74793b5cfcc827899c5bf11dc8d7003d24a59cebc4c4c14ba6a1bb40bf443d` |
| `paper-qa` | `https://github.com/Future-House/paper-qa.git` | FutureHouse Inc. (`PaperQA2` / `ContraCrow` / `WikiCrow`) | `c692d0dfeac4a0296599f7fe21a253a58b7ac12a` | 2026-10-25 | Apache-2.0 | 183 | 37,717,292 | `45f7e0c604254b0a80cf6894d2a69fea7f1674489ec46bb61b7c3c53d0647863` |
| `CiteGuard` | `https://github.com/KathCYM/CiteGuard.git` | Yee Man Choi, Xuehang Guo, Yi R. Fung, Qingyun Wang / Bethge Lab (ACL 2026) | `391aee8bd3204c130c6fd0db2e515a8719db682f` | 2026-04-12 | MIT (`LICENSE`) + CC-BY-4.0 (`LICENSE_DATASET`) | 43 | 105,999,829 | `8ac8d98200d0a95f4d2f0720ab480257b475acba5f008302e76540ea263345b3` |
| `multivers` | `https://github.com/dwadden/multivers.git` | David Wadden, Kyle Lo, Lucy Lu Wang, Arman Cohan, Iz Beltagy, Hannaneh Hajishirzi (UW / AI2) | `a6ce033f0e17ae38c1f102eae1ee4ca213fbbe2e` | 2023-08-15 | MIT | 25 | 206,900 | `0953e2b08d8058805b7dfa5f7b6d1ea9a2856b0c2f49e2c4bf4a217702dbdeb4` |
| `black-spatula-project` | `https://github.com/The-Black-Spatula-Project/black-spatula-project.git` | The Black Spatula Project / Anusheel Bhushan | `a4e4fd4ff67f0dc00bc5fdf54657680e7a548810` | 2024-12-23 | MIT | 11 | 288,562 | `939f97f26b559645d0d1552868a4437d6d626075f5f52a8889112b4c275bf03e` |
| `PaperCorrectnessCheck` | `https://github.com/niharshah/PaperCorrectnessCheck.git` | Nihar B. Shah et al. (CMU) | `e82aba24361acfe2d16f561062b07f47911bad3f` | 2024-07-29 | CC0-1.0 | 12 | 2,196,945 | `7397d0e3caddffbb5bb24e25b7ce4a2fe67e6159512c4a3df0c9952314ad1a5d` |

---

## Detailed Provenance & Code-Anatomy Findings

### 1. `skepthical-benchmark` (Zubeldia et al., NeurIPS 2026 / `arXiv:2611.17052`)

- **URL:** `https://github.com/inigozubeldia/skepthical-benchmark.git`
- **Pinned SHA:** `c82f204a4bbe580f80bb8b9f77cbb310385dbde6` (2026-11-05)
- **Acquired:** 2026-12-13
- **License:** MIT (code) / CC-BY-4.0 (data)
- **Post-Strip Metrics:** 2,074 files, 26,720,448 bytes, tree SHA-256 `9f8ed00f9eb71921053f91f4bccde1ba628820f9c2167b3d0174e6b895520301`
- **Role in `nomad_science`:** Primary neuro-symbolic verification reference architecture AND primary dual-axis oracle (357 controlled injected errors across 30 real arXiv preprints in astrophysics + ML at severities S1–S3, paired with uncorrupted clean-copy false-positive adjudication).
- **Key Code / Prompt / Oracle Findings:**
  - `evaluation_pipeline/skepthical/numerics_predicates.py` implements 11 deterministic half-ULP and sigfig-aware arithmetic predicates (`sum_eq_total`, `percent_to_100`, `repeated_constant`, `abstract_vs_body_match`, `rounded_match`, `integer_equal`, `percent_of`, `ratio_eq`, `difference_eq`, `table_row_total`, `table_col_total`) computing worst-case additive half-ULP tolerance `0.5 * 10**(-decimals_in_raw(raw))` and relative sigfig tolerance `0.5 * 10**(-(n-1))` — driving clean-copy numeric FP to `0.0%` (`0/1` astro, `0/8` ML).
  - `evaluation_pipeline/skepthical/maths_engines.py` + `maths.py` execute symbolic identity checks via a persistent `pexpect`-backed `WolframSession` (with `BEGIN`/`END` sentinels and subprocess fallback) and dimensional consistency via `pint.UnitRegistry` — driving clean-copy math FP from `30.4%–67.3%` (frontier LLMs pooled) down to `0.0%` (`0/11` astro, `0/5` ML).
  - `evaluation_pipeline/skepthical/ref.py` + `search.py` resolve cited arXiv IDs, download PDFs, validate `%PDF-` magic bytes, crop long PDFs (`head 10 + tail 10` pages when >20 pages), and run directional contradiction checks (`v6-directional-contradiction`) — lifting astrophysics citation error detection to `46.7%` vs `18.2%` for single-LLM structured GPT-5.5 (`+28.5 pp`).
  - `evaluation_pipeline/pipeline/verifier.py` + `fp_orchestrator.py` implement a 3-judge cross-family panel (`claude-sonnet-4-6`, `gpt-5.4`, `gemini-3-flash-preview`) with PDF re-judging for ambiguous verdicts and full API cost logging (`$2.41/paper` for Skepthical, median `24.1 min`; vs `$0.55/paper` and `2.0 min` for single-LLM structured).
- **Restore Command:**
  ```bash
  GIT_LFS_SKIP_SMUDGE=1 git clone --depth 1 https://github.com/inigozubeldia/skepthical-benchmark.git quarantine/skepthical-benchmark \
    && (cd quarantine/skepthical-benchmark && git fetch --depth 1 origin c82f204a4bbe580f80bb8b9f77cbb310385dbde6 && git checkout --detach c82f204a4bbe580f80bb8b9f77cbb310385dbde6) \
    && find quarantine/skepthical-benchmark \( -name .git -o -name .DS_Store \) -exec rm -rf {} +
  ```

### 2. `RegCheck` (Cummins, Clarke, Hussey, & Elson, 2026 / `arXiv:2601.13330`)

- **URL:** `https://github.com/JamieCummins/RegCheck.git`
- **Pinned SHA:** `e1c7ec28e9e3c2357a0f43f0a763e4eddea3b4c5` (2026-12-04)
- **Acquired:** 2026-12-13
- **License:** GNU Affero General Public License v3.0 (AGPL-3.0; study only — strict license boundary, zero code reuse)
- **Post-Strip Metrics:** 219 files, 12,370,026 bytes, tree SHA-256 `ef74793b5cfcc827899c5bf11dc8d7003d24a59cebc4c4c14ba6a1bb40bf443d`
- **Role in `nomad_science`:** Reference design for automated preregistration/clinical-trial-registry vs published-paper deviation auditing, deterministic verbatim quote anchoring, and input/parser hardening.
- **Key Code / Prompt / Oracle Findings:**
  - `backend/services/registries.py`, `registry_versions.py`, `trials.py`, `isrctn.py`, `eudract.py`, `ctis.py`, `ictrp.py`, `osf.py` implement multi-registry fetching and historical version selection (`auto` = version in force at study start date, `first`, `latest`, explicit date or version number) across ClinicalTrials.gov, ISRCTN, EudraCT, CTIS, WHO ICTRP (ANZCTR/ChiCTR), and OSF.
  - `backend/services/evidence.py` implements length-preserving normalization + reflow (`_display_text`) so rendered text and extracted chunk offsets stay aligned for deterministic quote verification (`tests/js/quote_locator_test.mjs`), and marks bibliography spans via `_references_span` (`in_references: True`) so retrieval skips reference lists ("a cited title is not evidence that an element was reported").
  - `backend/data/discipline_dimensions.json` encodes structured comparison dimensions across 5 discipline presets (`psychology`, `clinical`, `economics`, `preclinical`, `political_science`) plus Registered Report addons (`Outcome-neutral quality checks`, `Carried-forward text fidelity`).
  - `tests/test_input_hardening.py` + `tests/test_comparisons.py` (108 KB) demonstrate production defensive boundaries (download byte caps, multi-file aggregate caps, parser fallback chains `grobid -> dpt2 -> pymupdf`, cost tracking).
- **Restore Command:**
  ```bash
  GIT_LFS_SKIP_SMUDGE=1 git clone --depth 1 https://github.com/JamieCummins/RegCheck.git quarantine/RegCheck \
    && (cd quarantine/RegCheck && git fetch --depth 1 origin e1c7ec28e9e3c2357a0f43f0a763e4eddea3b4c5 && git checkout --detach e1c7ec28e9e3c2357a0f43f0a763e4eddea3b4c5) \
    && find quarantine/RegCheck \( -name .git -o -name .DS_Store \) -exec rm -rf {} +
  ```

### 3. `paper-qa` (FutureHouse Inc., `PaperQA2` & `ContraCrow` / `arXiv:2409.13740`)

- **URL:** `https://github.com/Future-House/paper-qa.git`
- **Pinned SHA:** `c692d0dfeac4a0296599f7fe21a253a58b7ac12a` (2026-10-25)
- **Acquired:** 2026-12-13
- **License:** Apache-2.0
- **Post-Strip Metrics:** 183 files, 37,717,292 bytes, tree SHA-256 `45f7e0c604254b0a80cf6894d2a69fea7f1674489ec46bb61b7c3c53d0647863`
- **Role in `nomad_science`:** Reference design for agentic scientific RAG, decoupled evidence gathering vs adjudication, cross-literature contradiction scoring (`ContraCrow`), opaque citation-key enforcement, and automated retraction/clinical-trial metadata enrichment.
- **Key Code / Prompt / Oracle Findings:**
  - `src/paperqa/configs/contracrow.json` exposes ContraCrow's exact 11-level ordinal contradiction scale (`explicit contradiction` through `lack of evidence` to `explicit agreement`) and its two-stage prompt separation: `summary_json_system` explicitly forbids early verdicts (*"Do not directly answer if it is contradicted - only summarize relevant information"*), isolating evidence extraction (`evidence_k=30`, `chunk_chars=7000`, `overlap=250`) from XML-structured final judgment (`answer_max_sources=15`).
  - `src/paperqa/prompts.py` enforces opaque chunk citation keys (`pqac-d79ef6fa`) rather than author-year strings to prevent parametric hallucination, and defines an explicit `CANNOT_ANSWER_PHRASE` abstention sentinel.
  - `src/paperqa/clients/retractions.py` caches Crossref's Retraction Watch CSV and flags both `OriginalPaperDOI` and `RetractionDOI` on every retrieved document; `src/paperqa/sources/clinical_trials.py` integrates ClinicalTrials.gov retrieval directly into the agent loop.
- **Restore Command:**
  ```bash
  GIT_LFS_SKIP_SMUDGE=1 git clone --depth 1 https://github.com/Future-House/paper-qa.git quarantine/paper-qa \
    && (cd quarantine/paper-qa && git fetch --depth 1 origin c692d0dfeac4a0296599f7fe21a253a58b7ac12a && git checkout --detach c692d0dfeac4a0296599f7fe21a253a58b7ac12a) \
    && find quarantine/paper-qa \( -name .git -o -name .DS_Store \) -exec rm -rf {} +
  ```

### 4. `CiteGuard` (Choi et al. / Bethge Lab, ACL 2026 / `arXiv:2510.17853`)

- **URL:** `https://github.com/KathCYM/CiteGuard.git`
- **Pinned SHA:** `391aee8bd3204c130c6fd0db2e515a8719db682f` (2026-04-12)
- **Acquired:** 2026-12-13
- **License:** MIT (code) / CC-BY-4.0 (dataset)
- **Post-Strip Metrics:** 43 files, 105,999,829 bytes, tree SHA-256 `8ac8d98200d0a95f4d2f0720ab480257b475acba5f008302e76540ea263345b3`
- **Role in `nomad_science`:** Reference implementation for retrieval-aware citation attribution alignment (validating whether a cited paper actually supports an inline citation context and surfacing alternative valid citations).
- **Key Code / Prompt / Oracle Findings:**
  - `src/retriever/agent.py` + `search_provider.py` + `src/utils/semantic_scholar.py` implement an iterative Semantic Scholar search-and-read tool loop with explicit `ContextProvider` hooks when the local excerpt lacks sufficient context to verify attribution.
  - `src/retriever/prompt_templates/` contrasts 7 ablations (`zero_shot_no_search`, `zero_shot_search`, `one_shot_search`, `few_shot_no_search`, `few_shot_search_no_read`, `few_shot_search`, `few_shot_tool`), proving that reading retrieved paper content (`few_shot_tool`) outperforms search-only and LLM-as-a-Judge baselines (+10 pp over prior baseline, 68.1% vs 69.2% human accuracy on CiteME).
  - `results/few-shot-tool-*.json` preserves complete multi-model execution traces (`gpt-4o`, `deepseek-r1`, `gemini`, `kimi`, `qwen`) useful for cross-model calibration studies.
- **Restore Command:**
  ```bash
  GIT_LFS_SKIP_SMUDGE=1 git clone --depth 1 https://github.com/KathCYM/CiteGuard.git quarantine/CiteGuard \
    && (cd quarantine/CiteGuard && git fetch --depth 1 origin 391aee8bd3204c130c6fd0db2e515a8719db682f && git checkout --detach 391aee8bd3204c130c6fd0db2e515a8719db682f) \
    && find quarantine/CiteGuard \( -name .git -o -name .DS_Store \) -exec rm -rf {} +
  ```

### 5. `multivers` (Wadden et al., NAACL 2022 / `arXiv:2112.01640`)

- **URL:** `https://github.com/dwadden/multivers.git`
- **Pinned SHA:** `a6ce033f0e17ae38c1f102eae1ee4ca213fbbe2e` (2023-08-15)
- **Acquired:** 2026-12-13
- **License:** MIT
- **Post-Strip Metrics:** 25 files, 206,900 bytes, tree SHA-256 `0953e2b08d8058805b7dfa5f7b6d1ea9a2856b0c2f49e2c4bf4a217702dbdeb4`
- **Role in `nomad_science`:** Fast, zero-API-cost local baseline architecture for tiered triage of claim-evidence alignment (`SUPPORTS` / `REFUTES` / `NEI` + sentence-level rationale selection) prior to invoking heavyweight frontier LLM agents.
- **Key Code / Prompt / Oracle Findings:**
  - `multivers/model.py` encodes `(claim, full_document)` jointly in a single `LongformerModel` pass with global attention on claim tokens and sentence-separator tokens, optimizing a multi-task loss combining document-level 3-way entailment classification and masked sentence-level binary cross-entropy (`masked_binary_cross_entropy_with_logits` with `rationale_mask` enabling weak supervision when sentence rationales are absent).
  - `multivers/metrics.py` implements exact SciFact abstract-level and sentence-level precision/recall/F1 evaluation, enforcing that a predicted `SUPPORTS`/`REFUTES` label only counts as valid when its extracted rationale sentences cover a gold rationale set.
- **Restore Command:**
  ```bash
  GIT_LFS_SKIP_SMUDGE=1 git clone --depth 1 https://github.com/dwadden/multivers.git quarantine/multivers \
    && (cd quarantine/multivers && git fetch --depth 1 origin a6ce033f0e17ae38c1f102eae1ee4ca213fbbe2e && git checkout --detach a6ce033f0e17ae38c1f102eae1ee4ca213fbbe2e) \
    && find quarantine/multivers \( -name .git -o -name .DS_Store \) -exec rm -rf {} +
  ```

### 6. `black-spatula-project` (The Black Spatula Project, Dec 2024)

- **URL:** `https://github.com/The-Black-Spatula-Project/black-spatula-project.git`
- **Pinned SHA:** `a4e4fd4ff67f0dc00bc5fdf54657680e7a548810` (2024-12-23)
- **Acquired:** 2026-12-13
- **License:** MIT
- **Post-Strip Metrics:** 11 files, 288,562 bytes, tree SHA-256 `939f97f26b559645d0d1552868a4437d6d626075f5f52a8889112b4c275bf03e`
- **Role in `nomad_science`:** Concrete anti-pattern / first-generation baseline illustrating why naive PDF-to-LLM single-pass prompting produces high false positives and unverified noise.
- **Key Code / Prompt / Oracle Findings:**
  - Entire pipeline consists of 3 TypeScript files (`src/extract_pdf.ts`, `src/fetch_attachment.ts`, `src/call_openai.ts`) triggered by a GitHub Actions workflow (`.github/workflows/issues_opened.yaml`): it runs raw `pdftotext` on an uploaded PDF (destroying table structure, equations, and figures), concatenates the entire raw text after a free-form user prompt, calls `chat/completions` once (`max_completion_tokens: 4096`), and runs a second `gpt-4o` pass solely to pretty-print LaTeX for GitHub Markdown.
  - Contains zero symbolic verification, zero code execution, zero external citation lookup, zero abstention/confidence gating, and zero prompt-injection sanitization.
- **Restore Command:**
  ```bash
  GIT_LFS_SKIP_SMUDGE=1 git clone --depth 1 https://github.com/The-Black-Spatula-Project/black-spatula-project.git quarantine/black-spatula-project \
    && (cd quarantine/black-spatula-project && git fetch --depth 1 origin a4e4fd4ff67f0dc00bc5fdf54657680e7a548810 && git checkout --detach a4e4fd4ff67f0dc00bc5fdf54657680e7a548810) \
    && find quarantine/black-spatula-project \( -name .git -o -name .DS_Store \) -exec rm -rf {} +
  ```

### 7. `PaperCorrectnessCheck` (Nihar B. Shah et al., CMU, 2024)

- **URL:** `https://github.com/niharshah/PaperCorrectnessCheck.git`
- **Pinned SHA:** `e82aba24361acfe2d16f561062b07f47911bad3f` (2024-07-29)
- **Acquired:** 2026-12-13
- **License:** CC0-1.0
- **Post-Strip Metrics:** 12 files, 2,196,945 bytes, tree SHA-256 `7397d0e3caddffbb5bb24e25b7ce4a2fe67e6159512c4a3df0c9952314ad1a5d`
- **Role in `nomad_science`:** Ground-truth human-engineered synthetic-error fixture set (precursor to `FLAWS`) providing three matched manuscript variants with deliberate, claim-invalidating methodological/mathematical errors plus highlighted diff versions and supplementary code/data bundles.
- **Key Code / Prompt / Oracle Findings:**
  - Provides three paired clean/corrupted PDF + supplementary ZIP fixtures (`Paper_with_evaluation_error`, `Paper_with_optimization_error`, `Paper_with_statistical_error`) with `*_highlighted_changes.pdf` showing the exact localized error spans, plus `LLMevaluation/LLM_evaluation.pdf` documenting early LLM failure modes on deliberate subtle errors.
  - Directly usable as an immediate Tier-7 specification oracle fixture when validating `nomad_science`'s methodological and statistical audit modules.
- **Restore Command:**
  ```bash
  GIT_LFS_SKIP_SMUDGE=1 git clone --depth 1 https://github.com/niharshah/PaperCorrectnessCheck.git quarantine/PaperCorrectnessCheck \
    && (cd quarantine/PaperCorrectnessCheck && git fetch --depth 1 origin e82aba24361acfe2d16f561062b07f47911bad3f && git checkout --detach e82aba24361acfe2d16f561062b07f47911bad3f) \
    && find quarantine/PaperCorrectnessCheck \( -name .git -o -name .DS_Store \) -exec rm -rf {} +
  ```
