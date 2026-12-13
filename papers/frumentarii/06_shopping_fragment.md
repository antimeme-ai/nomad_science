# Lane 6 Shopping List Fragment — Paywalled / Blocked Methodology Papers & Proprietary Software Specs

The following high-signal papers and proprietary reference artifacts for Lane 6 (Visualization Defaults, PRNG Forensics & Statistical Software Signatures) were paywalled, publisher-gated, or unavailable as direct unauthenticated PDFs and were NOT bypassed. Operator acquisition is requested if full archival copies are needed.

## Paywalled / Publisher-Gated Methodology Papers

1. **Hyndman, R. J., & Fan, Y. (1996).** *Sample Quantiles in Statistical Packages.* The American Statistician, 50(4), 361–365.
   - **DOI / URL:** `https://doi.org/10.1080/00031305.1996.10473566` / `https://www.jstor.org/stable/2684934`
   - **Why needed:** Canonical specification of Types 1–9 sample quantile definitions used across R, NumPy, SciPy, Excel, MATLAB, SPSS, SAS, Stata, and GraphPad Prism.
   - **Block reason:** JSTOR/Taylor & Francis paywall; author PDF URL returned 404.

2. **McCullough, B. D. (2008).** *Microsoft Excel's 'Not The Wichmann–Hill' random number generators.* Computational Statistics & Data Analysis, 52(10), 4587–4593.
   - **DOI:** `https://doi.org/10.1016/j.csda.2008.03.005`
   - **Why needed:** Primary forensic proof of Microsoft's broken Wichmann-Hill implementation in Excel 2003/2007 (negative outputs, non-Wichmann-Hill sequence) and separate RNG code paths across `RAND()`, VBA, and Analysis ToolPak.
   - **Block reason:** Elsevier ScienceDirect paywall.

3. **McCullough, B. D., & Heiser, D. A. (2008).** *On the accuracy of statistical procedures in Microsoft Excel 2007.* Computational Statistics & Data Analysis, 52(10), 4570–4578.
   - **DOI:** `https://doi.org/10.1016/j.csda.2008.03.004`
   - **Why needed:** NIST StRD accuracy audit of Excel 2007 distributions, RNGs, and nonlinear estimation; critical baseline for software-artifact vs. fabrication triage.
   - **Block reason:** Elsevier ScienceDirect paywall.

4. **Yalta, A. T. (2008).** *The accuracy of statistical distributions in Microsoft Excel 2007.* Computational Statistics & Data Analysis, 52(10), 4579–4586.
   - **DOI:** `https://doi.org/10.1016/j.csda.2008.03.003`
   - **Why needed:** Quantifies exact digit-loss failure domains in Excel distribution functions vs. Gnumeric and OpenOffice Calc.
   - **Block reason:** Elsevier ScienceDirect paywall.

5. **Mélard, G. (2014).** *On the accuracy of statistical procedures in Microsoft Excel 2010.* Computational Statistics, 29(5), 1095–1128.
   - **DOI:** `https://doi.org/10.1007/s00180-014-0482-5`
   - **Why needed:** Documents the Excel 2010 migration from broken Wichmann-Hill to Mersenne Twister (`RAND()`) and remaining Analysis ToolPak / legacy function discrepancies.
   - **Block reason:** Springer paywall.

6. **L'Ecuyer, P., & Simard, R. (2007).** *TestU01: A C Library for Empirical Testing of Random Number Generators.* ACM Transactions on Mathematical Software, 33(4), Article 22.
   - **DOI:** `https://doi.org/10.1145/1268776.1268777`
   - **Why needed:** Canonical SmallCrush / Crush / BigCrush test-failure matrix classifying LCGs, MT19937, Wichmann-Hill, KISS, and xorshift generators.
   - **Block reason:** ACM paywall; Montreal DIRO author mirror timed out during fetch.

7. **Cumming, G., Fidler, F., & Vaux, D. L. (2007).** *Error bars in experimental biology.* Journal of Cell Biology, 177(1), 7–11.
   - **DOI:** `https://doi.org/10.1083/jcb.200611141` (PMCID: `PMC2064100`)
   - **Why needed:** Canonical rules relating SD, SEM, and 95% CI error bar overlap to p-values and sample size $n$.
   - **Block reason:** PMC/EuropePMC automated PDF download returned HTML/challenge instead of `%PDF-`.

8. **Krzywinski, M., & Altman, N. (2013).** *Error bars (Points of Significance).* Nature Methods, 10(10), 921–922.
   - **DOI:** `https://doi.org/10.1038/nmeth.2659`
   - **Why needed:** Concise diagnostic reference on SD vs. SEM vs. CI vs. range error bars and common software default misinterpretations.
   - **Block reason:** Nature Publishing Group paywall.

9. **Brown, N. J. L., & Heathers, J. A. J. (2017).** *The GRIM Test: A Simple Technique Detects Numerous Anomalies in the Reporting of Results in Psychology.* Social Psychological and Personality Science, 8(4), 363–369.
   - **DOI:** `https://doi.org/10.1177/1948550616673876` (PeerJ Preprint 2064)
   - **Why needed:** Formalizes rounding-mode sensitivity (round-half-to-even vs. round-half-away-from-zero vs. truncation) in granularity-consistency auditing.
   - **Block reason:** SAGE paywall; PeerJ Preprints PDF endpoint returned non-PDF response.

10. **Carlisle, J. B. (2017).** *Data fabrication and other reasons for non-random sampling in 5087 randomised, controlled trials in anaesthetic and general medical journals.* Anaesthesia, 72(8), 944–952.
    - **DOI:** `https://doi.org/10.1111/anae.13938`
    - **Why needed:** Landmark baseline-table forensic audit demonstrating how fabricated RCT summaries diverge from true random sampling distributions.
    - **Block reason:** Wiley paywall.

11. **Masson, D., Malacria, S., Vogel, D., Lank, E., & Casiez, G. (2023).** *ChartDetective: Easy and Accurate Interactive Data Extraction from Complex Vector Charts.* Proceedings of ACM CHI 2023.
    - **DOI:** `https://doi.org/10.1145/3544548.3581113` / HAL `hal-04017638`
    - **Why needed:** Architecture for vector-chart primitive extraction, occlusion recovery, and shape-command hooking across complex multi-panel scientific PDFs.
    - **Block reason:** ACM paywall; HAL `/document` redirect did not serve raw `%PDF-` to curl.

## Proprietary Software Export Specimens & Manuals (Recommended for Operator Golden-Fixture Generation)

12. **Proprietary PDF/SVG Export Golden Fixtures (1 synthetic reference plot each):**
    - **GraphPad Prism 8 / 9 / 10** (macOS Quartz & Windows GDI/PDF export) — exact `/Producer`, `/Creator`, coordinate decimal quantization, font embedding, and default error-bar cap geometry.
    - **OriginPro 2021–2025** (PDF/EPS/SVG export) — exact `/Producer`, coordinate quantization, and default multi-dataset color list beyond "Classic".
    - **IBM SPSS Statistics (v22 legacy vs. v27–29 modern)** — exact `.sgt` default XML chart template hex cycles and PDF export stream structure.
    - **Stata 17 (`s2color`) vs. Stata 18/19 (`stcolor`)** — exact PDF `/Producer`, coordinate precision, and default font metrics.
    - **MATLAB R2014b–R2023a (`exportgraphics` / `print -dpdf`) vs. R2023b–R2025a (`gem`)** — exact PDF stream structure and coordinate decimal precision (Sun & Xiao 2026 only measured MATLAB & OriginLab on published figures, not controlled local round-trips).
    - **BioRender (paid vector PDF export)** — exact server-side `/Producer`, font subsetting vs. path-outlined text, and raster-vs-vector hybrid layer structure.
    - **Excel 2016 (`Calibri` / Office 2013–2022 theme) vs. Excel 365 (2024+ `Aptos` theme)** — exact PDF print/export stream + default error-bar geometry (fixed SE vs. 5% percentage error bar).
