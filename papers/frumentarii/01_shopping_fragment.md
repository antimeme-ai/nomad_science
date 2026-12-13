# Lane 1 Shopping List Fragment (`01_`: Statistical Forensics & Numerical Integrity)

Items below are high-signal statistical-forensics papers, preprints, or code assets that could not be downloaded automatically on `2026-12-13` because they are paywalled, publisher/Cloudflare HTTP-403 gated, moved/unavailable via open APIs, or lack an explicit repository license. No anti-bot or paywall circumvention was attempted.

---

## Priority 1 — Must-Acquire Core Methodology (2024–2026 & Foundational)

1. **Wilkinson, J., Bero, L., Heal, C., et al. (2026).** *INSPECT-SR tool for assessing trustworthiness of randomised controlled trials.* **The BMJ**, 394, e100611 (published 24 Sep 2026).
   - **DOI / URL:** `https://doi.org/10.1136/bmj-2026-100611` (`https://www.bmj.com/content/bmj/394/bmj-2026-100611.full.pdf`) and medRxiv preprint `https://doi.org/10.1101/2025.09.03.25334905`; live manual at `https://inspect-sr.com`.
   - **Block Reason:** HTTP 403 Forbidden (publisher bot-gate) on direct automated PDF fetch.
   - **Why Needed:** Formal 2026 specification of all 21 structured RCT trustworthiness checks across 4 domains (especially Domain 4: statistical/numerical study results), needed to align `nomad_science` RCT detectors and reporting schemas with the Cochrane standard.

2. **Wilkinson, J., Heal, C., Antoniou, G. A., et al. (2025).** *Assessing the feasibility and impact of clinical trial trustworthiness checks via an application to Cochrane Reviews: Stage 2 of the INSPECT-SR project.* **Journal of Clinical Epidemiology**, 184, 111824 (Aug 2025).
   - **DOI / URL:** `https://doi.org/10.1016/j.jclinepi.2025.111824`
   - **Block Reason:** HTTP 403 Forbidden (Elsevier / JCE bot-gate on OA PDF).
   - **Why Needed:** Empirical false-positive, inter-rater agreement, and meta-analytic impact measurements of INSPECT-SR checks across real Cochrane systematic reviews.

3. **Bolland, M. J., Grey, A., Avenell, A., et al. (2024).** *Statistical techniques to assess publication integrity in groups of randomized trials: a narrative review.* **Journal of Clinical Epidemiology**, 111365 (2024).
   - **DOI / URL:** `https://doi.org/10.1016/j.jclinepi.2024.111365`
   - **Block Reason:** HTTP 403 Forbidden (Elsevier / JCE bot-gate on OA PDF).
   - **Why Needed:** Authoritative 2024 synthesis of statistical RCT integrity tests (Carlisle-Stouffer, baseline ANOVA, categorical baseline `p`-values, arm-size balance, summary-stat matching, terminal digits) directly tied to `quarantine/reappraised`.

4. **Carlisle, J. B. (2017).** *Data fabrication and other reasons for non-random sampling in 5087 randomised, controlled trials in anaesthetic and general medical journals.* **Anaesthesia**, 72(8), 944–952.
   - **DOI / URL:** `https://doi.org/10.1111/anae.13938`
   - **Block Reason:** Wiley Online Library automated-fetch restriction / gating.
   - **Why Needed:** Foundational corpus-scale baseline-table audit (5,087 RCTs) and empirical false-positive / correlation / rounding calibration benchmark.

5. **Carlisle, J. B. (2020/2021).** *False individual patient data and zombie randomised controlled trials submitted to Anaesthesia.* **Anaesthesia**, 76(4), 472–479 (online Oct 2020; print Apr 2021).
   - **DOI / URL:** `https://doi.org/10.1111/anae.15263`
   - **Block Reason:** Paywalled (`is_oa = False`).
   - **Why Needed:** Prospective pre-publication screening benchmark comparing summary-table detection vs individual patient data (IPD) forensics (44% false/zombie rate in submitted trials).

6. **Brown, N. J. L., & Heathers, J. A. J. (2016/2017).** *The GRIM test: A simple technique detects numerous anomalies in the reporting of results in psychology.* **PeerJ Preprints** 4:e2064v1 / **Social Psychological and Personality Science**, 8(4), 363–369.
   - **DOI / URL:** `https://doi.org/10.7287/peerj.preprints.2064v1` (PeerJ PDF: HTTP 403) / `https://doi.org/10.1177/1948550616673876` (paywalled).
   - **Block Reason:** HTTP 403 Forbidden on PeerJ Preprints PDF; SAGE journal version paywalled.
   - **Why Needed:** Primary specification and empirical prevalence baseline for GRIM (exact algorithm already inspected via `quarantine/scrutiny`).

7. **Anaya, J. (2016).** *The GRIMMER test: A method for testing the validity of reported measures of variability.* **PeerJ Preprints** 4:e2400v1; and **Allard, A. (2018).** *Analytic-GRIMMER: A new way of testing the possibility of standard deviations* (web essay).
   - **DOI / URL:** `https://doi.org/10.7287/peerj.preprints.2400v1` (HTTP 403); `https://aurelienallard.netlify.app/post/anaytic-grimmer-possibility-standard-deviations/`.
   - **Block Reason:** HTTP 403 Forbidden on PeerJ Preprints PDF; Allard (2018) is an HTML blog post (algorithm inspected in `quarantine/scrutiny/R/grimmer.R`).
   - **Why Needed:** Original GRIMMER and A-GRIMMER derivations and historical comparison against `scrutiny` v1.0.0's exact integer improvements.

8. **Heathers, J. A. J., Anaya, J., van der Zee, T., & Brown, N. J. L. (2018).** *Recovering data from summary statistics: Sample Parameter Reconstruction via Iterative TEchniques (SPRITE).* **PeerJ Preprints** 6:e26968v1.
   - **DOI / URL:** `https://doi.org/10.7287/peerj.preprints.26968v1`
   - **Block Reason:** HTTP 403 Forbidden on PeerJ Preprints PDF.
   - **Why Needed:** Primary methodological specification of SPRITE and "horns of no confidence" case studies (code inspected in `quarantine/rsprite2` and `quarantine/unsum`).

---

## Priority 2 — Important Supporting Methodology & Datasets

9. **Heathers, J. A. J., & Brown, N. J. L. (2019).** *DEBIT: A simple consistency test for binary data.*
   - **URL:** `https://osf.io/5vb3u/` (referenced in `quarantine/scrutiny/DESCRIPTION`).
   - **Block Reason:** OSF API v2 returned HTTP 404 for both preprint and node `5vb3u` (likely moved or browser-accessible landing/registration page).
   - **Why Needed:** Original DEBIT empirical validation paper (exact algorithm already verified from `quarantine/scrutiny/R/debit.R`).

10. **Grey, A., Bolland, M. J., Avenell, A., Klein, A. A., & Gunsalus, C. K. (2020).** *Check for publication integrity before misconduct (REAPPRAISED checklist).* **Nature**, 577, 167–169.
    - **DOI / URL:** `https://doi.org/10.1038/d41586-019-03959-6`
    - **Block Reason:** Paywalled (`is_oa = False`).
    - **Why Needed:** Original 11-domain REAPPRAISED checklist (predecessor to INSPECT-SR).

11. **Bolland, M. J., Gamble, G. D., Avenell, A., Grey, A., & Lumley, T. (2019).** *Baseline P value distributions in randomized trials were uniform for continuous but not categorical variables.* **Journal of Clinical Epidemiology**, 112, 67–76.
    - **DOI / URL:** `https://doi.org/10.1016/j.jclinepi.2019.05.006`
    - **Block Reason:** Paywalled (`is_oa = False`).
    - **Why Needed:** Critical negative-control result proving naive uniformity tests produce severe false positives on discrete/categorical baseline variables.

12. **Nuijten, M. B., & Polanin, J. R. (2020).** *"statcheck": Automatically detect statistical reporting inconsistencies to increase reproducibility of meta-analyses.* **Research Synthesis Methods**, 11(5), 574–579.
    - **DOI / URL:** `https://doi.org/10.1002/jrsm.1408` (PMC7540394)
    - **Block Reason:** HTTP 403 Forbidden on both Wiley PDF and Europe PMC automated render endpoint.
    - **Why Needed:** Guidelines and validation metrics for deploying NHST recalculation within systematic review / meta-analysis screening pipelines.

13. **Etemady, D.-L. J., & Roettger, T. B. (2025).** *Statistical reporting inconsistencies in experimental linguistics.* **Glossa: A Journal of General Linguistics** / eScholarship (2025).
    - **DOI / URL:** `https://doi.org/10.5070/g6011.47896` (`https://escholarship.org/content/qt373639hj/qt373639hj.pdf`)
    - **Block Reason:** HTTP 403 Forbidden on eScholarship PDF endpoint.
    - **Why Needed:** 2025 large-scale audit (>85,000 tests across >13,000 papers using `statcheck` v1.5.0) documenting false-positive rate and error prevalence outside psychology.

14. **Simonsohn, U. (2013).** *Just post it: The lesson from two cases of fabricated data detected by statistics alone.* **Psychological Science**, 24(10), 1875–1889; and **Simonsohn, U., Nelson, L. D., & Simmons, J. P. (2014).** *P-curve: A key to the file-drawer.* **Journal of Experimental Psychology: General**, 143(2), 534–547.
    - **DOI / URL:** `https://doi.org/10.1177/0956797613480366` (SSRN `https://doi.org/10.2139/ssrn.2114571`) and `https://doi.org/10.1037/a0033242`.
    - **Block Reason:** Publisher paywalls (and SSRN browser-gated PDF). Note: Simonsohn, Simmons, & Nelson (2015) *Better P-curves* was acquired cleanly as `01_simonsohn_2015_better_pcurves.pdf`.
    - **Why Needed:** Foundational raw-data variance/mean/similarity fraud detection methodology (Smeesters & Sanna cases) and original `p`-curve derivation.

15. **Wilkinson, J., et al. (2024).** *Protocol for the development of a tool (INSPECT-SR) to identify problematic randomised controlled trials in systematic reviews of health interventions.* **BMJ Open**, 14(3), e084164 (PMC10936473); and **INSPECT-JR Protocol (2026)** (`https://doi.org/10.6084/m9.figshare.34157064`).
    - **Block Reason:** HTTP 403 Forbidden on Europe PMC / BMJ Open PDF endpoint; INSPECT-JR is a Figshare item requiring direct landing-page file resolution.
    - **Why Needed:** Full check taxonomy evolution from systematic-review screening (INSPECT-SR) to journal-submission screening (INSPECT-JR).

16. **Data Colada Forensic Case Archive (Web Essays & Scripts):** Posts #98 (Dan Ariely / auto-insurance odometer fabrication & font/duplicate anomalies), #109–#112 (Francesca Gino / Excel `calcChain.xml` tampering, sorting-order anomalies, cloned/perturbed rows).
    - **URL:** `https://datacolada.org`
    - **Block Reason:** Interactive HTML blog posts with embedded OSF data/R scripts rather than standalone methodology PDFs.
    - **Why Needed:** Canonical ground-truth positive-control raw datasets (`.xlsx` / `.csv`) for testing raw-data forensics (duplicate/perturbed rows, variance ratios, Excel XML provenance) when building `nomad_science` raw-data modules.

17. **Rust Engine Source — `lhdjung/closure-core` & `ianhussey/port` (License Verification):**
    - **URLs:** `https://github.com/lhdjung/closure-core` (Rust core imported by `quarantine/unsum/src/rust/Cargo.toml` on branch `optimize`) and `https://github.com/ianhussey/port` (Positive-definiteness Of $r$ Tables).
    - **Block Reason:** `lhdjung/closure-core` currently lacks a root `LICENSE` file in GitHub metadata (`license: None`), and `ianhussey/port` reports `NOASSERTION`. Neither was cloned to keep `quarantine/` strictly license-clean.
    - **Why Needed:** Operator can inspect `closure-core` directly (or check upstream license clarification) if studying exact branch-and-bound Rust pruning details beyond what `quarantine/unsum` and `quarantine/strait` already expose.
