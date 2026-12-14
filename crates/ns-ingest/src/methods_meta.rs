//! Methods & body metadata extractor populating `MethodsMetaRec`:
//! claimed statistical software profiles, trial/reporting design conventions,
//! supplementary-file cues, and `NonLatticeEstimator` abstention signals.

use ns_core::ids::ToolProfileId;
use ns_core::slab::MethodsMetaRec;

/// Converts a locked `ToolProfileId` into its bit position inside `MethodsMetaRec::claimed_tools_mask`.
#[must_use]
pub const fn tool_profile_bit(id: ToolProfileId) -> u32 {
    1u32 << (id as u32)
}

pub const TOOL_MASK_R: u32 = tool_profile_bit(ToolProfileId::RBasePdf);
pub const TOOL_MASK_SPSS: u32 = tool_profile_bit(ToolProfileId::SpssModern);
pub const TOOL_MASK_STATA: u32 = tool_profile_bit(ToolProfileId::StataS2Color);
pub const TOOL_MASK_GRAPHPAD_PRISM: u32 = tool_profile_bit(ToolProfileId::GraphPadPrism);
pub const TOOL_MASK_MATLAB: u32 = tool_profile_bit(ToolProfileId::MatlabPre2023b);
pub const TOOL_MASK_EXCEL: u32 = tool_profile_bit(ToolProfileId::Excel2013_2022);
pub const TOOL_MASK_ORIGIN: u32 = tool_profile_bit(ToolProfileId::OriginPro);
pub const TOOL_MASK_JULIA: u32 = tool_profile_bit(ToolProfileId::JuliaMakie);
pub const TOOL_MASK_PLOTLY: u32 = tool_profile_bit(ToolProfileId::Plotly);
pub const TOOL_MASK_BIORENDER: u32 = tool_profile_bit(ToolProfileId::BioRender);
pub const TOOL_MASK_GNUPLOT: u32 = tool_profile_bit(ToolProfileId::Gnuplot);
// Additional statistical software bits above `ToolProfileId` (0..=21):
pub const TOOL_MASK_PYTHON_SCIPY: u32 = 1 << 22;
pub const TOOL_MASK_SAS: u32 = 1 << 23;
pub const TOOL_MASK_JASP: u32 = 1 << 24;
pub const TOOL_MASK_JAMOVI: u32 = 1 << 25;
pub const TOOL_MASK_MINITAB: u32 = 1 << 26;

// `MethodsMetaRec::design_flags` bitmasks
pub const DESIGN_FLAG_CLUSTER_RCT: u32 = 1 << 0;
pub const DESIGN_FLAG_STRATIFIED_OR_MINIMIZED: u32 = 1 << 1;
pub const DESIGN_FLAG_ONE_TAILED_CONVENTION: u32 = 1 << 2;
pub const DESIGN_FLAG_TWO_TAILED_CONVENTION: u32 = 1 << 3;
pub const DESIGN_FLAG_MEAN_PLUS_MINUS_SD: u32 = 1 << 4;
pub const DESIGN_FLAG_MEAN_PLUS_MINUS_SE: u32 = 1 << 5;
pub const DESIGN_FLAG_DDOF_ZERO_MENTIONED: u32 = 1 << 6;
pub const DESIGN_FLAG_DDOF_ONE_MENTIONED: u32 = 1 << 7;
pub const DESIGN_FLAG_SIMULATION_OR_SYNTHETIC: u32 = 1 << 8;

// `MethodsMetaRec::non_lattice_flags` bitmasks (GRIM/GRIMMER abstention cues)
pub const NON_LATTICE_SURVEY_WEIGHTED: u32 = 1 << 0;
pub const NON_LATTICE_IPW_OR_PROPENSITY: u32 = 1 << 1;
pub const NON_LATTICE_MULTIPLE_IMPUTATION: u32 = 1 << 2;
pub const NON_LATTICE_MIXED_OR_GEE: u32 = 1 << 3;
pub const NON_LATTICE_MARGINAL_OR_LSMEAN: u32 = 1 << 4;
pub const NON_LATTICE_ROBUST_OR_TRIMMED: u32 = 1 << 5;
pub const NON_LATTICE_BAYESIAN_POSTERIOR: u32 = 1 << 6;
pub const NON_LATTICE_PRORATED_OR_IRT: u32 = 1 << 7;

/// Scans document text (Methods section and/or full body) to populate `MethodsMetaRec`.
#[must_use]
pub fn extract_methods_meta(text: &str) -> MethodsMetaRec {
    let lc = text.to_lowercase();

    let claimed_tools_mask = detect_claimed_tools(text, &lc);
    let design_flags = detect_design_flags(&lc);
    let non_lattice_flags = detect_non_lattice_flags(text, &lc);
    let has_supp_files = u8::from(detect_supplementary_files(&lc));

    MethodsMetaRec {
        claimed_tools_mask,
        design_flags,
        non_lattice_flags,
        has_supp_files,
        _reserved: [0; 3],
    }
}

fn detect_claimed_tools(orig: &str, lc: &str) -> u32 {
    let mut mask = 0u32;

    // R — strictly context-gated with right word boundary so `in RNA-seq`, `in RCTs`, `in RPMI`, `in Rust` never trigger!
    if has_any_phrase(
        lc,
        &[
            "r core team",
            "r foundation",
            "rstudio",
            "r-project",
            "r statistical",
            "r software",
            "r environment",
            "r programming",
            "r package",
            "r packages",
            "r version",
            "cran",
            "bioconductor",
            "lme4",
            "tidyverse",
            "dplyr",
        ],
    ) || has_case_sensitive_r_context(orig)
    {
        mask |= TOOL_MASK_R;
    }
    if has_any_phrase(lc, &["ggplot2", "ggplot"]) {
        mask |= TOOL_MASK_R | tool_profile_bit(ToolProfileId::RGgplot2);
    }

    // Python / NumPy / SciPy / statsmodels / pandas / matplotlib / seaborn
    if has_any_phrase(
        lc,
        &[
            "python",
            "numpy",
            "scipy",
            "statsmodels",
            "pandas",
            "scikit-learn",
            "sklearn",
        ],
    ) {
        mask |= TOOL_MASK_PYTHON_SCIPY;
    }
    if has_any_phrase(lc, &["matplotlib"]) {
        mask |= TOOL_MASK_PYTHON_SCIPY | tool_profile_bit(ToolProfileId::MatplotlibV2_3);
    }
    if has_any_phrase(lc, &["seaborn"]) {
        mask |= TOOL_MASK_PYTHON_SCIPY | tool_profile_bit(ToolProfileId::SeabornV0_12);
    }

    // SPSS
    if has_any_phrase(lc, &["spss", "pasw statistics"]) {
        mask |= TOOL_MASK_SPSS;
    }

    // SAS — strictly context-gated so bare `(SAS)` (e.g. sleep apnea syndrome) never triggers!
    if has_any_phrase(
        lc,
        &[
            "sas institute",
            "sas software",
            "sas version",
            "sas/stat",
            "sas studio",
            "sas enterprise",
            "sas statistical",
            "sas v9",
            "sas 9.",
            "sas 9 ",
            "proc mixed",
            "proc glm",
            "proc logistic",
            "proc genmod",
            "proc reg",
            "using sas",
            "in sas (",
            "in sas version",
            "performed in sas",
            "analyzed in sas",
            "analysed in sas",
        ],
    ) {
        mask |= TOOL_MASK_SAS;
    }

    // Stata
    if has_any_phrase(lc, &["stata", "statacorp"]) {
        mask |= TOOL_MASK_STATA;
        if has_any_phrase(lc, &["stata 18", "stata/se 18", "stata/mp 18", "stata 19"]) {
            mask |= tool_profile_bit(ToolProfileId::Stata18Stcolor);
        }
    }

    // GraphPad Prism — context-gated so bare optical `prism` never triggers!
    if has_any_phrase(
        lc,
        &[
            "graphpad",
            "graph pad",
            "prism 5",
            "prism 6",
            "prism 7",
            "prism 8",
            "prism 9",
            "prism 10",
            "prism version",
            "prism software",
        ],
    ) {
        mask |= TOOL_MASK_GRAPHPAD_PRISM;
    }

    // MATLAB
    if has_any_phrase(lc, &["matlab", "mathworks"]) {
        mask |= TOOL_MASK_MATLAB;
        if has_any_phrase(lc, &["r2023b", "r2024a", "r2024b", "r2025a", "r2025b", "r2026a"]) {
            mask |= tool_profile_bit(ToolProfileId::MatlabGem2023b);
        }
    }

    // Microsoft Excel — context-gated so verb `to excel` never triggers!
    if has_any_phrase(
        lc,
        &[
            "microsoft excel",
            "ms excel",
            "excel spreadsheet",
            "excel workbook",
            "excel 365",
            "excel version",
            "in excel",
            "using excel",
        ],
    ) || has_prefix_followed_by_digits(lc, "excel 20", 2)
    {
        mask |= TOOL_MASK_EXCEL;
    }

    // OriginPro — context-gated so word `origin` never triggers!
    if has_any_phrase(
        lc,
        &["originpro", "originlab", "origin software", "origin version"],
    ) || has_prefix_followed_by_digits(lc, "origin 20", 2)
    {
        mask |= TOOL_MASK_ORIGIN;
    }

    // Julia — context-gated so author name `Julia` never triggers!
    if has_any_phrase(
        lc,
        &[
            "julia language",
            "julia version",
            "julia 1.",
            "in julia",
            "using julia",
            "makie.jl",
            "dataframes.jl",
            "julialang",
        ],
    ) {
        mask |= TOOL_MASK_JULIA;
    }

    // JASP, jamovi, Minitab, Plotly, BioRender, Gnuplot
    if has_any_phrase(lc, &["jasp"]) {
        mask |= TOOL_MASK_JASP;
    }
    if has_any_phrase(lc, &["jamovi"]) {
        mask |= TOOL_MASK_JAMOVI;
    }
    if has_any_phrase(lc, &["minitab"]) {
        mask |= TOOL_MASK_MINITAB;
    }
    if has_any_phrase(lc, &["plotly"]) {
        mask |= TOOL_MASK_PLOTLY;
    }
    if has_any_phrase(lc, &["biorender"]) {
        mask |= TOOL_MASK_BIORENDER;
    }
    if has_any_phrase(lc, &["gnuplot"]) {
        mask |= TOOL_MASK_GNUPLOT;
    }

    mask
}

fn has_case_sensitive_r_context(orig: &str) -> bool {
    // Patterns that end with `'R'` MUST enforce a non-alphanumeric, non-hyphen right boundary
    // so `performed in RNA-seq`, `analyzed in RCTs`, `in RPMI`, `in Rust`, `in Real-time` NEVER match!
    for pat in [
        "performed in R",
        "conducted in R",
        "analyzed in R",
        "analysed in R",
        "computed in R",
        "implemented in R",
        "scripts in R",
    ] {
        if contains_word_bounded_strict_r(orig, pat) {
            return true;
        }
    }

    for pat in [
        "in R (",
        "in R version",
        "in R v3",
        "in R v4",
        "in R 3.",
        "in R 4.",
        "using R (",
        "using R version",
        "using R 3.",
        "using R 4.",
        "with R (",
        "with R version",
        "R (version",
        "R (v3",
        "R (v4",
    ] {
        if contains_word_bounded(orig, pat) {
            return true;
        }
    }
    false
}

fn contains_word_bounded_strict_r(haystack: &str, needle: &str) -> bool {
    let mut from = 0usize;
    while let Some(rel) = haystack[from..].find(needle) {
        let start = from + rel;
        let end = start + needle.len();
        let left_ok = start == 0
            || haystack[..start]
                .chars()
                .next_back()
                .is_none_or(|c| !c.is_alphanumeric());
        let right_ok = end == haystack.len()
            || haystack[end..]
                .chars()
                .next()
                .is_none_or(|c| !c.is_alphanumeric() && c != '-');
        if left_ok && right_ok {
            return true;
        }
        from = start + needle.len().max(1);
    }
    false
}

fn detect_design_flags(lc: &str) -> u32 {
    let mut flags = 0u32;

    if has_any_phrase(
        lc,
        &[
            "cluster-randomized",
            "cluster randomized",
            "cluster-randomised",
            "cluster randomised",
            "cluster rct",
            "stepped-wedge",
            "stepped wedge",
            "group-randomized",
            "group randomized",
            "group-randomised",
        ],
    ) {
        flags |= DESIGN_FLAG_CLUSTER_RCT;
    }

    // Gate `minimization` on trial-allocation context (never `energy minimization` / `loss minimization`).
    if has_any_phrase(
        lc,
        &[
            "stratified randomization",
            "stratified randomisation",
            "randomization by minimization",
            "randomisation by minimisation",
            "randomized by minimization",
            "randomised by minimisation",
            "adaptive minimization",
            "adaptive minimisation",
            "covariate minimization",
            "covariate minimisation",
            "allocation by minimization",
            "allocation by minimisation",
            "minimization algorithm",
            "minimisation algorithm",
            "pocock and simon",
            "pocock-simon",
            "permuted block",
            "block randomization",
            "block randomisation",
        ],
    ) {
        flags |= DESIGN_FLAG_STRATIFIED_OR_MINIMIZED;
    }

    if has_any_phrase(lc, &["one-tailed", "one tailed", "one-sided", "one sided"]) {
        flags |= DESIGN_FLAG_ONE_TAILED_CONVENTION;
    }
    if has_any_phrase(lc, &["two-tailed", "two tailed", "two-sided", "two sided"]) {
        flags |= DESIGN_FLAG_TWO_TAILED_CONVENTION;
    }

    if has_any_phrase(
        lc,
        &[
            "mean \u{00b1} sd",
            "mean +/- sd",
            "means \u{00b1} sd",
            "mean (sd)",
            "mean and sd",
            "mean and standard deviation",
        ],
    ) {
        flags |= DESIGN_FLAG_MEAN_PLUS_MINUS_SD;
    }

    if has_any_phrase(
        lc,
        &[
            "mean \u{00b1} se",
            "mean \u{00b1} sem",
            "mean +/- se",
            "mean +/- sem",
            "mean (se)",
            "mean (sem)",
            "mean and se",
            "mean and standard error",
        ],
    ) {
        flags |= DESIGN_FLAG_MEAN_PLUS_MINUS_SE;
    }

    if has_any_phrase(lc, &["ddof=0", "ddof = 0", "population standard deviation"]) {
        flags |= DESIGN_FLAG_DDOF_ZERO_MENTIONED;
    }
    if has_any_phrase(
        lc,
        &[
            "ddof=1",
            "ddof = 1",
            "bessel's correction",
            "bessel\u{2019}s correction",
        ],
    ) {
        flags |= DESIGN_FLAG_DDOF_ONE_MENTIONED;
    }

    if has_any_phrase(
        lc,
        &[
            "monte carlo simulation",
            "synthetic data",
            "simulated data",
            "simulation study",
            "synthetic benchmark",
        ],
    ) {
        flags |= DESIGN_FLAG_SIMULATION_OR_SYNTHETIC;
    }

    flags
}

fn detect_non_lattice_flags(orig: &str, lc: &str) -> u32 {
    let mut flags = 0u32;

    if has_any_phrase(
        lc,
        &[
            "sampling weight",
            "sampling weights",
            "survey weight",
            "survey weights",
            "survey-weighted",
            "survey weighted",
            "complex survey",
            "weighted mean",
            "weighted means",
            "post-stratification weight",
        ],
    ) {
        flags |= NON_LATTICE_SURVEY_WEIGHTED;
    }

    if has_any_phrase(
        lc,
        &[
            "inverse probability weight",
            "inverse-probability weight",
            "ipw",
            "iptw",
            "propensity score",
            "propensity-score",
        ],
    ) {
        flags |= NON_LATTICE_IPW_OR_PROPENSITY;
    }

    // Multiple imputation: NEVER match bare lowercase `"mice"` (laboratory mouse studies!).
    let has_mice_imputation = has_any_phrase(
        lc,
        &[
            "multiple imputation",
            "chained equations",
            "mice package",
            "r package mice",
            "mice(",
            "rubin's rules",
            "rubin\u{2019}s rules",
            "full information maximum likelihood",
            "fiml",
        ],
    ) || (contains_word_bounded(orig, "MICE")
        && (lc.contains("imput") || lc.contains("missing")));
    if has_mice_imputation {
        flags |= NON_LATTICE_MULTIPLE_IMPUTATION;
    }

    if has_any_phrase(
        lc,
        &[
            "mixed-effects",
            "mixed effects",
            "linear mixed model",
            "generalized linear mixed",
            "hierarchical linear model",
            "multilevel model",
            "generalized estimating equation",
            "generalised estimating equation",
            "gee",
        ],
    ) {
        flags |= NON_LATTICE_MIXED_OR_GEE;
    }

    if has_any_phrase(
        lc,
        &[
            "marginal mean",
            "marginal means",
            "estimated marginal",
            "ls-mean",
            "ls-means",
            "lsmean",
            "lsmeans",
            "least-squares mean",
            "least squares mean",
            "adjusted mean",
            "adjusted means",
            "emmeans",
        ],
    ) {
        flags |= NON_LATTICE_MARGINAL_OR_LSMEAN;
    }

    if has_any_phrase(
        lc,
        &[
            "huber-white",
            "huber\u{2013}white",
            "sandwich estimator",
            "trimmed mean",
            "trimmed means",
            "winsorized",
            "winsorised",
            "robust standard error",
            "robust regression",
        ],
    ) {
        flags |= NON_LATTICE_ROBUST_OR_TRIMMED;
    }

    if has_any_phrase(
        lc,
        &[
            "bayesian posterior",
            "posterior mean",
            "posterior means",
            "credible interval",
            "markov chain monte carlo",
            "mcmc",
        ],
    ) {
        flags |= NON_LATTICE_BAYESIAN_POSTERIOR;
    }

    if has_any_phrase(
        lc,
        &[
            "prorated",
            "proration",
            "factor score",
            "factor scores",
            "item response theory",
            "irt score",
            "rasch score",
            "z-scored",
            "standardized score",
        ],
    ) {
        flags |= NON_LATTICE_PRORATED_OR_IRT;
    }

    flags
}

fn detect_supplementary_files(lc: &str) -> bool {
    has_any_phrase(
        lc,
        &[
            "supplementary data",
            "supplementary table",
            "supplementary tables",
            "supplementary figure",
            "supplementary figures",
            "supplementary information",
            "supplementary material",
            "supplementary materials",
            "supplementary file",
            "supplementary files",
            "supporting information",
            "extended data",
            "s1 table",
            "s1 fig",
            "s1 data",
            "s2 table",
            "table s1",
            "figure s1",
            "osf.io",
            "open science framework",
            "osf",
            "zenodo.org",
            "zenodo",
            "datadryad.org",
            "dryad",
            "figshare",
            "github.com",
            "gitlab.com",
            "online methods",
            "source data",
        ],
    )
}

fn has_any_phrase(haystack: &str, phrases: &[&str]) -> bool {
    phrases.iter().any(|&p| contains_word_bounded(haystack, p))
}

fn has_prefix_followed_by_digits(haystack: &str, prefix: &str, exact_digits: usize) -> bool {
    let mut from = 0usize;
    while let Some(rel) = haystack[from..].find(prefix) {
        let start = from + rel;
        let left_ok = start == 0
            || haystack[..start]
                .chars()
                .next_back()
                .is_none_or(|c| !c.is_alphanumeric());
        let after = start + prefix.len();
        if left_ok && after + exact_digits <= haystack.len() {
            let digits_slice = &haystack.as_bytes()[after..after + exact_digits];
            let end = after + exact_digits;
            let right_ok = end == haystack.len()
                || haystack[end..]
                    .chars()
                    .next()
                    .is_none_or(|c| !c.is_alphanumeric());
            if digits_slice.iter().all(u8::is_ascii_digit) && right_ok {
                return true;
            }
        }
        from = start + prefix.len().max(1);
    }
    false
}

/// Word-bounded substring check. Only enforces a left/right alphanumeric boundary when the
/// corresponding edge of `needle` is itself alphanumeric, so prefix needles like `"sas 9."`,
/// `"in sas ("`, `"julia 1."`, and `"mice("` match as intended.
fn contains_word_bounded(haystack: &str, needle: &str) -> bool {
    let check_left = needle.chars().next().is_some_and(char::is_alphanumeric);
    let check_right = needle.chars().next_back().is_some_and(char::is_alphanumeric);
    let mut from = 0usize;
    while let Some(rel) = haystack[from..].find(needle) {
        let start = from + rel;
        let end = start + needle.len();
        let left_ok = !check_left
            || start == 0
            || haystack[..start]
                .chars()
                .next_back()
                .is_none_or(|c| !c.is_alphanumeric());
        let right_ok = !check_right
            || end == haystack.len()
            || haystack[end..]
                .chars()
                .next()
                .is_none_or(|c| !c.is_alphanumeric());
        if left_ok && right_ok {
            return true;
        }
        from = start + needle.len().max(1);
    }
    false
}
