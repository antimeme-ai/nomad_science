# Frumentarius Lane 2 — Quarantine Fragment

> **Lane:** `02_` — Paper Mills, Tortured Phrases, AI-Slop / "Humeslop", Citation Cartels & Metadata/Retraction Graphs  
> **Acquisition Date:** `2026-12-13`  
> **Status:** 7 reference repositories cloned with `GIT_LFS_SKIP_SMUDGE=1 git clone --depth 1`, stripped of all `.git` and `.DS_Store` metadata, verified zero nested `.git` entries remain, and deterministically hashed (`os.walk` sorted, `relpath + b"\0" + sha256(content)`).

> **Boundary Reminder:** Code inside `quarantine/` is strictly for algorithm inspection, schema study, and oracle cross-checking. Never ship third-party code from `quarantine/` (especially AGPL-3.0, GPL-3.0, or unlicensed academic repos).

---

## Summary Table

| Directory (`quarantine/`) | Upstream Repo | Pinned Commit SHA | Commit Date | License | Files | Bytes | Post-Strip Tree SHA-256 |
| --- | --- | --- | --- | --- | ---: | ---: | --- |
| `torturedcheck` | `giladfeldman/torturedcheck` | `de4c8dab7b4613cc9875cd8e215d0e2d1428d556` | `2026-11-19` | AGPL-3.0-only (data: CC BY 4.0) | 20 | 1,074,721 | `c8a62c4f3c68e1f3314ab82f3a6b0befccfacfc39e7f6e943adb0aa9c11e0ff3` |
| `systematic_fraud` | `amarallab/systematic_fraud` | `5a55073e44867c78abb7cb7c8a58fa6c88dead5a` | `2025-08-27` | GPL-3.0 | 90 | 16,471,228 | `e684867f3b135d9dc57beb7ebfbea8f47d0dd09abd618994eb438cbe7ed5f7c9` |
| `llm-excess-vocab` | `berenslab/llm-excess-vocab` | `53db991afc251782106cd817a1c3fa47a4d41781` | `2026-05-22` | MIT | 61 | 41,869,486 | `ab39c9856a94902d81a1a9bee1bcb9a40d53f0581c48a44c3bf67494612a0926` |
| `refchecker` | `markrussinovich/refchecker` | `adf692d95f7c2e1e6bee132832ff7a1868227896` | `2026-12-12` | MIT | 3,684 | 49,967,798 | `09756a2f2649cfc7fe211204511c146af36ef84d28dae39dcb910e258ddaf6fb` |
| `journal-citation-cartels` | `skojaku/journal-citation-cartels` | `e76e4e8657e1edee721d0badb6296bca448349b3` | `2020-07-02` | BSD-2-Clause | 37 | 2,662,439 | `bb3cade881a8eb3960a4746b712c5ad8eba836d678e29ec75f3c5d448a5325e8` |
| `retractobot` | `ebmdatalab/retractobot` | `7da1f5bd40030fdb441f328a19e8c5e937125868` | `2024-07-16` | MIT | 80 | 510,725 | `f913f4fd78ec4949c14d065cef9b3843a42d2904e9fd4efe2aaaaf0c2f4fd7b3` |
| `peer-review-collusion-detection` | `sjecmen/peer-review-collusion-detection` | `7c969790d8ed66a9a5b097906597fa6bd17161d8` | `2024-12-16` | None (All Rights Reserved — research study only) | 17 | 67,733 | `7030c9d1f8c7f7df4a496531703c840bbb7b8090279f8f5d01982728402c18b7` |

---

## Detailed Provenance, Anatomy & Restore Commands

### 1. `quarantine/torturedcheck`
- **Source URL:** `https://github.com/giladfeldman/torturedcheck`
- **Author / Org:** Gilad Feldman (extracted from Scimeto; bundles PPS lexicon by Guillaume Cabanac, Cyril Labbé, Alexander Magazinov)
- **Pinned Commit SHA:** `de4c8dab7b4613cc9875cd8e215d0e2d1428d556` (`2026-11-19`)
- **Acquisition Date:** `2026-12-13`
- **License:** `AGPL-3.0-only` (code); `CC BY 4.0` (`src/data/tortured-phrases.json`, 7,942 pairs dated `2026-03-06`)
- **Post-Strip Tree SHA-256:** `c8a62c4f3c68e1f3314ab82f3a6b0befccfacfc39e7f6e943adb0aa9c11e0ff3` (`20` files, `1,074,721` bytes)
- **Role in `nomad_science`:** Reference implementation for deterministic tortured-phrase normalization, boundary matching, precision whitelisting, density-aware risk scoring, and PPS dictionary coverage auditing.
- **Key Code & Algorithm Findings:**
  - `src/torturedPhrasesDetection.ts`: Performs per-character NFKD normalization (`ﬁ` → `fi`), combining-mark removal, `\u00AD\p{Cf}` invisible/bidi stripping, pre-NFKD apostrophe/dash/quote normalization (specifically handling U+00B4 acute accent decomposition), and emits an exact character offset `map[]` back to caller text.
  - Enforces strict boundary invariants: `startsInsideCompound` prevents `self-regulated learning` matching `regulated learning`; `gapKey` and `gapSeparates` block matches spanning full stops, slashes, brackets, em dashes, or blank lines; `wordMatch` allows glued trailing footnote digits (`consciousness12`, `consciousness¹`) and possessives (`brainpower's`) on the terminal token only.
  - Ships a 98-entry `PHRASE_WHITELIST` suppressing legitimate scientific collocations (e.g., `brain organization`, `feedback processing`, `malignant growth`) and adds whitelisted spans to `coveredRanges` so shorter entries cannot match inside them.
  - Uses a density-aware scoring model (`DENSITY_NOISE_FLOOR = 0.3/1000 words`, `SUSPICIOUS_DENSITY = 0.6/1000 && count >= 3`, `HIGH_DENSITY = 1.2/1000 && count >= 6`) and returns `not_checked` when `wordCount <= 0` so empty extractions never look `clean`.
- **Restore Command:**
```bash
GIT_LFS_SKIP_SMUDGE=1 git clone --depth 1 https://github.com/giladfeldman/torturedcheck.git quarantine/torturedcheck && \
git -C quarantine/torturedcheck fetch --depth 1 origin de4c8dab7b4613cc9875cd8e215d0e2d1428d556 && \
git -C quarantine/torturedcheck checkout de4c8dab7b4613cc9875cd8e215d0e2d1428d556 && \
find quarantine/torturedcheck -name .git -exec rm -rf {} + && find quarantine/torturedcheck -name .DS_Store -delete
```

### 2. `quarantine/systematic_fraud`
- **Source URL:** `https://github.com/amarallab/systematic_fraud`
- **Author / Org:** Reese A. K. Richardson, Spencer S. Hong, Jennifer A. Byrne, Thomas Stoeger, Luís A. Nunes Amaral (Amaral Lab, Northwestern University — PNAS 2025, `10.1073/pnas.2420092122`)
- **Pinned Commit SHA:** `5a55073e44867c78abb7cb7c8a58fa6c88dead5a` (`2025-08-27`)
- **Acquisition Date:** `2026-12-13`
- **License:** `GPL-3.0`
- **Post-Strip Tree SHA-256:** `e684867f3b135d9dc57beb7ebfbea8f47d0dd09abd618994eb438cbe7ed5f7c9` (`90` files, `16,471,228` bytes)
- **Role in `nomad_science`:** Reference implementation for editor-level collusion testing (Poisson-binomial enrichment with BH-FDR), broker/de-indexing survival tracking, PubPeer image-sharing SBM clustering, and macro-level growth-rate estimation.
- **Key Code & Algorithm Findings:**
  - `notebooks/analyze_allofplos.ipynb` & `analyze_allofhindawi.ipynb`: Computes exact Poisson-binomial tail probabilities (`PoiBin` FFT implementation) for each handling editor across yearly baseline rates for retractions, PubPeer comments, and anomalously short submission-to-acceptance delays, correcting via Benjamini-Hochberg FDR (`q < 0.05`). `compare_flagging_models.ipynb` proves leaving the tested editor out of the background rate yields an identical flagged set in PLOS ONE (`22` retraction-enriched, `33` PubPeer-enriched, `88` short-turnaround editors).
  - `notebooks/pubpeer_network.ipynb`: Builds a bidirectional image-duplication co-comment graph (`52,267` raw edges → `27,528` reciprocal edges), runs stochastic block model (SBM) clustering, and computes publisher entropy and year entropy per cluster to distinguish localized lab misconduct from cross-publisher industrial paper mills.
  - `notebooks/arda_timeline.ipynb` & `openalex_summary_figures.ipynb`: Tracks journal de-indexing waves (e.g., 13/39 Scopus-indexed ARDA brokered journals subsequently de-indexed) and fits log-linear doubling times showing suspected paper-mill output doubles every ~1.5–1.6 years vs. ~3.1–4.0 years for retractions and ~15–22 years for total literature.
  - `notebooks/semantic_distance.ipynb`: Uses Jensen-Shannon divergence across retraction notice corpora to detect batch/mill-coordinated retraction waves.
- **Restore Command:**
```bash
GIT_LFS_SKIP_SMUDGE=1 git clone --depth 1 https://github.com/amarallab/systematic_fraud.git quarantine/systematic_fraud && \
git -C quarantine/systematic_fraud fetch --depth 1 origin 5a55073e44867c78abb7cb7c8a58fa6c88dead5a && \
git -C quarantine/systematic_fraud checkout 5a55073e44867c78abb7cb7c8a58fa6c88dead5a && \
find quarantine/systematic_fraud -name .git -exec rm -rf {} + && find quarantine/systematic_fraud -name .DS_Store -delete
```

### 3. `quarantine/llm-excess-vocab`
- **Source URL:** `https://github.com/berenslab/llm-excess-vocab`
- **Author / Org:** Dmitry Kobak, Rita González-Márquez, Emőke-Ágnes Horvát, Jan Lause (Berens Lab, University of Tübingen & Northwestern University — *Science Advances* 2025, `10.1126/sciadv.adt3813`)
- **Pinned Commit SHA:** `53db991afc251782106cd817a1c3fa47a4d41781` (`2026-05-22`)
- **Acquisition Date:** `2026-12-13`
- **License:** `MIT`
- **Post-Strip Tree SHA-256:** `ab39c9856a94902d81a1a9bee1bcb9a40d53f0581c48a44c3bf67494612a0926` (`61` files, `41,869,486` bytes)
- **Role in `nomad_science`:** Reference dataset (`results/excess_words.csv`, 900 annotated words; `results/yearly-counts.csv.gz`, 362,442 × 15 PubMed yearly count matrix) and statistical methodology for **corpus-level** LLM writing shift monitoring (journals, conferences, special issues — explicitly NOT single-paper punitive classification).
- **Key Code & Algorithm Findings:**
  - `scripts/02-preprocess-and-count.py` & `scripts/102-preprocess-and-count-2025.py`: Uses binary document-frequency `CountVectorizer(binary=True, min_df=1e-6)` over 15.1M–15.9M PubMed abstracts (`2010–2025`) to compute linear extrapolation gaps (`excess frequency` and `frequency ratio`) separating content nouns (COVID/biomed surges) from LLM-favored style words (280+ rare style words + 10 common style words).
  - `scripts/07-analysis-retracted-papers.ipynb`: Cross-joins Retraction Watch + PubMed retracted PMIDs onto a PubMedBERT + t-SNE map to identify sub-fields where retracted papers cluster alongside high excess-style-word density.
  - Post-publication 2025–2026 updates compute monthly resolution across `2010–2025`, demonstrating both persistence of common LLM style markers and post-publicity decay of famous markers like `"delves"`.
- **Restore Command:**
```bash
GIT_LFS_SKIP_SMUDGE=1 git clone --depth 1 https://github.com/berenslab/llm-excess-vocab.git quarantine/llm-excess-vocab && \
git -C quarantine/llm-excess-vocab fetch --depth 1 origin 53db991afc251782106cd817a1c3fa47a4d41781 && \
git -C quarantine/llm-excess-vocab checkout 53db991afc251782106cd817a1c3fa47a4d41781 && \
find quarantine/llm-excess-vocab -name .git -exec rm -rf {} + && find quarantine/llm-excess-vocab -name .DS_Store -delete
```

### 4. `quarantine/refchecker`
- **Source URL:** `https://github.com/markrussinovich/refchecker`
- **Author / Org:** Mark Russinovich, Ram Shankar Siva Kumar, Ahmed Salem (Microsoft — *Phantom References*, arXiv:2607.00738, Jul 2026)
- **Pinned Commit SHA:** `adf692d95f7c2e1e6bee132832ff7a1868227896` (`2026-12-12`)
- **Acquisition Date:** `2026-12-13`
- **License:** `MIT`
- **Post-Strip Tree SHA-256:** `09756a2f2649cfc7fe211204511c146af36ef84d28dae39dcb910e258ddaf6fb` (`3,684` files, `49,967,798` bytes)
- **Role in `nomad_science`:** Reference architecture for multi-source bibliographic verification, local offline database caching, deterministic false-positive guards against parser/OCR/non-paper artifacts, DataCite DOI fallback, and OpenAlex retraction checking.
- **Key Code & Algorithm Findings:**
  - `src/refchecker/checkers/enhanced_hybrid_checker.py`: Executes a tiered waterfall: Local Semantic Scholar SQLite DB → ArXiv Citation Checker → Semantic Scholar API → OpenAlex API → Crossref API → OpenReview → DBLP → ACL Anthology → Official Proceedings → Institutional Reports → **DataCite API** (critical DOI-gated fallback; explicitly documented as eliminating the #1 false-positive source for Zenodo/Figshare/OSF/Dryad DOIs).
  - `src/refchecker/core/hallucination_policy.py`: Applies deterministic guards before escalating to LLM web search: non-paper host/marker bypass (`github.com`, `huggingface.co`, `zenodo.org`, `archive.ics.uci.edu`), structural parser-artifact suppression (`title == venue`, ISBN-as-title, publisher-as-author, editor role leakage), OCR split/concatenated word guards, team-name stripping (`DeepSeek-AI`, `Qwen`, `Gemini Team`), compressed `Lastname, F.` author-list repair, name-order swap detector, and deterministic author-overlap hallucination flagging (`< 60%` unverified / `< 40%` verified, capped at first 10 authors).
  - `backend/retraction.py`: Queries OpenAlex in chunks of 40 DOIs (`filter=doi:d1|d2|...`) with strict epistemic states (`retracted`, `clean`, `unknown`, `no_doi`) so missing OpenAlex records never silently report `clean`.
  - `tests/fixtures/hallucination_regression_refs.json`: Reusable regression pattern catalog of real hallucinated and tricky edge-case citations.
- **Restore Command:**
```bash
GIT_LFS_SKIP_SMUDGE=1 git clone --depth 1 https://github.com/markrussinovich/refchecker.git quarantine/refchecker && \
git -C quarantine/refchecker fetch --depth 1 origin adf692d95f7c2e1e6bee132832ff7a1868227896 && \
git -C quarantine/refchecker checkout adf692d95f7c2e1e6bee132832ff7a1868227896 && \
find quarantine/refchecker -name .git -exec rm -rf {} + && find quarantine/refchecker -name .DS_Store -delete
```

### 5. `quarantine/journal-citation-cartels`
- **Source URL:** `https://github.com/skojaku/journal-citation-cartels`
- **Author / Org:** Sadamori Kojaku, Giacomo Livan, Naoki Masuda (*Scientific Reports* 2021, CIDRE)
- **Pinned Commit SHA:** `e76e4e8657e1edee721d0badb6296bca448349b3` (`2020-07-02`)
- **Acquisition Date:** `2026-12-13`
- **License:** `BSD-2-Clause`
- **Post-Strip Tree SHA-256:** `bb3cade881a8eb3960a4746b712c5ad8eba836d678e29ec75f3c5d448a5325e8` (`37` files, `2,662,439` bytes)
- **Role in `nomad_science`:** Reference implementation of the **CIDRE** directed citation-cartel detection algorithm using a Degree-Corrected Stochastic Block Model (DCSBM) null model + Benjamini-Hochberg edge pruning + iterative donor/recipient core peeling.
- **Key Code & Algorithm Findings:**
  - `libs/cidre/cidre/filters.py`: Computes expected inter-journal edge weight $\lambda_{ij} = \Lambda_{c_i, c_j} \theta^{\text{out}}_i \theta^{\text{in}}_j$ under a DCSBM partitioned by scholarly community, evaluates Poisson survival $p$-values $1 - F_{\text{Pois}}(w_{ij}-1; \max(\lambda_{ij}, 1))$, applies Benjamini-Hochberg FDR control ($\alpha = 0.01$), and intersects with a reference-network weight ratio filter.
  - `libs/cidre/cidre/cidre.py`: Strips self-loops, keeps only statistically excessive directed edges in sparse matrix $A_{\text{pruned}}$, iteratively computes `donor_score = (A_pruned @ U) / outdeg` and `recipient_score = (U @ A_pruned) / indeg`, removes nodes where `max(donor_score, recipient_score) < threshold` until fixed point, and extracts weakly connected components exceeding `min_group_edge_num`.
  - Directly portable to OpenAlex sparse CSR graphs indexed by integer `VenueId(u32)` or `AuthorId(u64)`.
- **Restore Command:**
```bash
GIT_LFS_SKIP_SMUDGE=1 git clone --depth 1 https://github.com/skojaku/journal-citation-cartels.git quarantine/journal-citation-cartels && \
git -C quarantine/journal-citation-cartels fetch --depth 1 origin e76e4e8657e1edee721d0badb6296bca448349b3 && \
git -C quarantine/journal-citation-cartels checkout e76e4e8657e1edee721d0badb6296bca448349b3 && \
find quarantine/journal-citation-cartels -name .git -exec rm -rf {} + && find quarantine/journal-citation-cartels -name .DS_Store -delete
```

### 6. `quarantine/retractobot`
- **Source URL:** `https://github.com/ebmdatalab/retractobot`
- **Author / Org:** Bennett Institute for Applied Data Science, University of Oxford (Nicholas DeVito, Ben Goldacre, et al.)
- **Pinned Commit SHA:** `7da1f5bd40030fdb441f328a19e8c5e937125868` (`2024-07-16`)
- **Acquisition Date:** `2026-12-13`
- **License:** `MIT`
- **Post-Strip Tree SHA-256:** `f913f4fd78ec4949c14d065cef9b3843a42d2904e9fd4efe2aaaaf0c2f4fd7b3` (`80` files, `510,725` bytes)
- **Role in `nomad_science`:** Reference implementation of retracted-citation ("Feet of Clay" / zombie citation) temporal date-granularity reconciliation and PubMed XML retraction-notice linking — plus a concrete cautionary schema anti-pattern.
- **Key Code & Algorithm Findings:**
  - `retractions/pubmed.py`: Links retraction notices to targets via `.//CommentsCorrectionsList/CommentsCorrections[@RefType="RetractionOf"]/PMID`, parses all six PubMed history timestamps (`received`, `revised`, `accepted`, `entrez`, `pubmed`, `medline`), and preserves explicit date granularity (`y`/`m`/`d`) across messy `MedlineDate` strings (ranges, seasons, month-only dates) — essential to avoid false positives when a citing paper was submitted *before* the retraction notice appeared!
  - `retractions/models.py`: Models `CitationRetractionPair` with `negative_citation` and `context_citation` flags (crucial: citing a retracted paper to *critique* or *audit* it is not a Feet-of-Clay failure). **Anti-pattern to reject in `nomad_science`:** keys `RetractedPaper` by string `pmid` (`CharField(primary_key=True)`) and `CitingPaper` by string `scopus_id`, forcing SQL `pmid::float` ordering hacks — directly validating Blackbird Tenet #6 (numeric/binary primary keys only).
- **Restore Command:**
```bash
GIT_LFS_SKIP_SMUDGE=1 git clone --depth 1 https://github.com/ebmdatalab/retractobot.git quarantine/retractobot && \
git -C quarantine/retractobot fetch --depth 1 origin 7da1f5bd40030fdb441f328a19e8c5e937125868 && \
git -C quarantine/retractobot checkout 7da1f5bd40030fdb441f328a19e8c5e937125868 && \
find quarantine/retractobot -name .git -exec rm -rf {} + && find quarantine/retractobot -name .DS_Store -delete
```

### 7. `quarantine/peer-review-collusion-detection`
- **Source URL:** `https://github.com/sjecmen/peer-review-collusion-detection`
- **Author / Org:** Steven Jecmen, Minji Yoon, Vincent Conitzer, Nihar B. Shah, Fei Fang (CMU / Duke — arXiv:2402.07860)
- **Pinned Commit SHA:** `7c969790d8ed66a9a5b097906597fa6bd17161d8` (`2024-12-16`)
- **Acquisition Date:** `2026-12-13`
- **License:** Unspecified (no `LICENSE` file in upstream repository — treat as All Rights Reserved; strictly study/oracle inspection only, never copy code)
- **Post-Strip Tree SHA-256:** `7030c9d1f8c7f7df4a496531703c840bbb7b8090279f8f5d01982728402c18b7` (`17` files, `67,733` bytes)
- **Role in `nomad_science`:** Reference implementation comparing five dense-subgraph / collusion-ring detectors on unipartite and bipartite review/authorship graphs, plus synthetic collusion-ring injection harnesses (`plant_clique`, `plant_clique_bipartite`) for direct-oracle testing.
- **Key Code & Algorithm Findings:**
  - `detection_eval.py`: Benchmarks **Densest Subgraph (`ds.py`)**, **Optimal Quasi-Clique (`oqc.py`, greedy & local search, adaptive & bipartite variants)**, **TellTail (`telltail.py`)**, and **FRAUDAR (`fraudar/greedy.py` with `MinTree.py`)** on both reviewer-author unipartite projections ($B^\top A$) and bipartite paper-reviewer graphs ($B$, $B \cup A$).
  - Initializes local search with fast structural motif heuristics: triangle-to-degree ratio $\text{diag}(G^3)/d$ (unipartite) and butterfly/4-cycle ratio $\text{diag}((B^\top A)^2)/d$ (bipartite).
  - Includes compiled C++ exact clique/biclique counters (`count_cliques_c.cpp`, `count_cliques_bipartite.cpp`) and a clean **synthetic planted-clique oracle** parameterized by ring size $k$ and edge density $\gamma$, directly transferable to `nomad_science` author-editor and citation-ring test suites.
- **Restore Command:**
```bash
GIT_LFS_SKIP_SMUDGE=1 git clone --depth 1 https://github.com/sjecmen/peer-review-collusion-detection.git quarantine/peer-review-collusion-detection && \
git -C quarantine/peer-review-collusion-detection fetch --depth 1 origin 7c969790d8ed66a9a5b097906597fa6bd17161d8 && \
git -C quarantine/peer-review-collusion-detection checkout 7c969790d8ed66a9a5b097906597fa6bd17161d8 && \
find quarantine/peer-review-collusion-detection -name .git -exec rm -rf {} + && find quarantine/peer-review-collusion-detection -name .DS_Store -delete
```
