//! Compact cleanroom English & scientific vocabulary for dictionary-verified homoglyph checks.
//!
//! Operates standalone with an embedded sorted core vocabulary (zero external files required)
//! and optionally merges a larger dictionary loaded from `lexicon_automaton.bin`.

use std::sync::OnceLock;

/// Sorted, deduplicated lowercase ASCII English wordlist.
#[derive(Clone, Debug)]
pub struct WordList {
    words: Vec<String>,
}

impl WordList {
    /// Creates a sorted, deduplicated `WordList` from an iterator of ASCII lowercase words.
    #[must_use]
    pub fn from_words<'a, I>(iter: I) -> Self
    where
        I: IntoIterator<Item = &'a str>,
    {
        let mut words: Vec<String> = iter
            .into_iter()
            .map(|w| w.trim().to_ascii_lowercase())
            .filter(|w| w.len() >= 2 && w.bytes().all(|b| b.is_ascii_lowercase()))
            .collect();
        words.sort_unstable();
        words.dedup();
        Self { words }
    }

    /// Merges extra words into a clone of this wordlist, preserving sorted uniqueness.
    #[must_use]
    pub fn with_extra<'a, I>(&self, extra: I) -> Self
    where
        I: IntoIterator<Item = &'a str>,
    {
        let mut merged = self.words.clone();
        for w in extra {
            let lc = w.trim().to_ascii_lowercase();
            if lc.len() >= 2 && lc.bytes().all(|b| b.is_ascii_lowercase()) {
                merged.push(lc);
            }
        }
        merged.sort_unstable();
        merged.dedup();
        Self { words: merged }
    }

    /// Returns the number of base words stored in this wordlist.
    #[must_use]
    pub fn len(&self) -> usize {
        self.words.len()
    }

    /// Returns true if the wordlist has no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.words.is_empty()
    }

    /// Returns all stored base words in sorted order.
    #[must_use]
    pub fn as_slice(&self) -> &[String] {
        &self.words
    }

    /// Verifies that the internal table is strictly sorted and deduplicated.
    #[must_use]
    pub fn is_sorted_and_unique(&self) -> bool {
        self.words.windows(2).all(|w| w[0] < w[1])
    }

    /// Exact binary search on base vocabulary.
    #[must_use]
    pub fn contains_exact(&self, lower_ascii: &str) -> bool {
        self.words
            .binary_search_by(|probe| probe.as_str().cmp(lower_ascii))
            .is_ok()
    }

    /// Checks exact vocabulary membership plus regular English inflectional stems
    /// (`-s`, `-es`, `-ies`->`-y`, `-ed`, `-ied`->`-y`, `-ing`, `-ly`, `-er`, `-ers`).
    #[must_use]
    pub fn contains(&self, word: &str) -> bool {
        let lc = word.to_ascii_lowercase();
        if lc.len() < 2 || !lc.bytes().all(|b| b.is_ascii_lowercase()) {
            return false;
        }
        if self.contains_exact(&lc) {
            return true;
        }
        if lc.len() >= 4
            && let Some(stem) = lc.strip_suffix('s')
            && self.contains_exact(stem)
        {
            return true;
        }
        if lc.len() >= 5
            && let Some(stem) = lc.strip_suffix("es")
            && self.contains_exact(stem)
        {
            return true;
        }
        if lc.len() >= 5
            && let Some(stem) = lc.strip_suffix("ies")
        {
            let mut y = String::with_capacity(stem.len() + 1);
            y.push_str(stem);
            y.push('y');
            if self.contains_exact(&y) {
                return true;
            }
        }
        if lc.len() >= 5
            && let Some(stem) = lc.strip_suffix("ed")
        {
            if self.contains_exact(stem) {
                return true;
            }
            let mut e_stem = String::with_capacity(stem.len() + 1);
            e_stem.push_str(stem);
            e_stem.push('e');
            if self.contains_exact(&e_stem) {
                return true;
            }
        }
        if lc.len() >= 6
            && let Some(stem) = lc.strip_suffix("ied")
        {
            let mut y = String::with_capacity(stem.len() + 1);
            y.push_str(stem);
            y.push('y');
            if self.contains_exact(&y) {
                return true;
            }
        }
        if lc.len() >= 6
            && let Some(stem) = lc.strip_suffix("ing")
        {
            if self.contains_exact(stem) {
                return true;
            }
            let mut e_stem = String::with_capacity(stem.len() + 1);
            e_stem.push_str(stem);
            e_stem.push('e');
            if self.contains_exact(&e_stem) {
                return true;
            }
        }
        if lc.len() >= 5
            && let Some(stem) = lc.strip_suffix("ly")
            && self.contains_exact(stem)
        {
            return true;
        }
        if lc.len() >= 5
            && let Some(stem) = lc.strip_suffix("er")
        {
            if self.contains_exact(stem) {
                return true;
            }
            let mut e_stem = String::with_capacity(stem.len() + 1);
            e_stem.push_str(stem);
            e_stem.push('e');
            if self.contains_exact(&e_stem) {
                return true;
            }
        }
        if lc.len() >= 6
            && let Some(stem) = lc.strip_suffix("ers")
            && self.contains_exact(stem)
        {
            return true;
        }
        false
    }
}

static DEFAULT_WORDLIST: OnceLock<WordList> = OnceLock::new();

/// Returns a reference to the compact built-in cleanroom English & scientific wordlist.
#[must_use]
pub fn default_english_wordlist() -> &'static WordList {
    DEFAULT_WORDLIST.get_or_init(|| WordList::from_words(BUILTIN_CORE_WORDS.iter().copied()))
}

/// Cleanroom core English & scholarly vocabulary (~900 root entries covering thousands of
/// inflected forms via `WordList::contains`).
const BUILTIN_CORE_WORDS: &[&str] = &[
    "ability", "able", "abnormal", "about", "above", "absence", "absent", "absolute",
    "absorb", "absorption", "abstract", "academic", "accelerate", "acceleration", "accept",
    "acceptable", "access", "according", "account", "accuracy", "accurate", "achieve",
    "acid", "acquire", "acquisition", "across", "action", "activate", "activation",
    "active", "activity", "actor", "actual", "acute", "adapt", "adaptation", "adaptive",
    "add", "addition", "additional", "address", "adequate", "adhesion", "adjacent",
    "adjust", "adjusted", "adjustment", "administer", "administration", "adopt", "adult",
    "advance", "advanced", "advantage", "adverse", "affect", "affinity", "after", "again",
    "against", "age", "aged", "agent", "aggregate", "aggregation", "agree", "agreement",
    "aim", "air", "alcohol", "algorithm", "align", "alignment", "all", "allele", "allocate",
    "allocation", "allow", "alloy", "almost", "alone", "along", "already", "also", "alter",
    "alteration", "alternate", "alternative", "although", "always", "ambient", "ambiguous",
    "amino", "among", "amount", "amplitude", "analog", "analogue", "analyse", "analysis",
    "analytic", "analytical", "analyze", "anatomy", "anchor", "ancient", "and", "angle",
    "animal", "anion", "annual", "anomalous", "anomaly", "another", "answer", "anterior",
    "antibiotic", "antibody", "antigen", "any", "appear", "appearance", "appendix",
    "application", "apply", "approach", "appropriate", "approximate", "approximation",
    "aqueous", "arbitrary", "architecture", "archive", "are", "area", "argue", "argument",
    "arise", "arm", "around", "arrange", "arrangement", "array", "artery", "article",
    "artifact", "artificial", "aspect", "assay", "assemble", "assembly", "assess",
    "assessment", "assign", "assignment", "assist", "associate", "associated", "association",
    "assume", "assumption", "atom", "atomic", "attach", "attachment", "attack", "attempt",
    "attention", "attenuate", "attribute", "audit", "augment", "author", "auto", "automated",
    "automatic", "available", "average", "avoid", "axis",
    "back", "background", "bacteria", "bacterial", "bad", "balance", "balanced", "band",
    "bar", "barrier", "base", "based", "baseline", "basic", "basis", "batch", "beam",
    "bear", "because", "become", "been", "before", "begin", "behave", "behavior",
    "behaviour", "behind", "being", "belief", "believe", "below", "benchmark", "bend",
    "beneath", "benefit", "benign", "beside", "best", "better", "between", "beyond", "bias",
    "biased", "bibliography", "bilateral", "binary", "bind", "binding", "bio", "biochemical",
    "biological", "biology", "biomarker", "biomedical", "biopsy", "birth", "bit", "black",
    "blind", "blinded", "block", "blood", "blue", "board", "body", "bond", "bone", "book",
    "boolean", "boost", "border", "both", "bottom", "bound", "boundary", "bounded", "bovine",
    "box", "brain", "branch", "break", "breast", "bridge", "brief", "bright", "bring",
    "broad", "broken", "buffer", "build", "bulk", "burden", "burst", "but", "byte",
    "cable", "cache", "calcium", "calculate", "calculation", "calibrate", "calibration",
    "call", "camera", "can", "cancer", "candidate", "cannot", "cap", "capable", "capacity",
    "capture", "carbon", "carcinoma", "cardiac", "care", "carrier", "carry", "case", "cast",
    "catalyst", "catalytic", "catch", "category", "cation", "causal", "cause", "cavity",
    "cell", "cellular", "center", "central", "centre", "century", "certain", "chain",
    "challenge", "chamber", "chance", "change", "channel", "chapter", "character",
    "characteristic", "characterize", "charge", "chart", "check", "chemical", "chemistry",
    "chief", "child", "children", "choice", "choose", "chromosome", "chronic", "circle",
    "circuit", "circular", "circulate", "citation", "cite", "city", "claim", "clamp",
    "class", "classic", "classical", "classification", "classify", "clean", "clear",
    "clinical", "clip", "clock", "clone", "close", "closed", "cloud", "cluster", "coat",
    "coating", "code", "codon", "coefficient", "cognitive", "coherent", "cohort", "coil",
    "cold", "collaboration", "collapse", "collect", "collection", "collision", "colon",
    "color", "colour", "column", "combination", "combine", "come", "comment", "common",
    "communicate", "communication", "community", "compact", "compare", "comparison",
    "compartment", "compatible", "compensate", "compete", "competition", "compile",
    "complement", "complete", "complex", "complexity", "component", "compose", "composite",
    "composition", "compound", "compress", "compression", "compute", "computer", "computing",
    "concentrate", "concentration", "concept", "concern", "conclude", "conclusion",
    "concrete", "concurrent", "condition", "conduct", "conductivity", "conductor", "cone",
    "conference", "confidence", "config", "configuration", "confirm", "conflict",
    "confound", "connect", "connection", "consensus", "consequence", "conserve", "consider",
    "considerable", "consist", "consistency", "consistent", "constant", "constitute",
    "constrain", "constraint", "construct", "construction", "consume", "contact", "contain",
    "contaminate", "contamination", "content", "context", "continue", "continuity",
    "continuous", "contour", "contract", "contrast", "contribute", "contribution", "control",
    "controlled", "convection", "conventional", "converge", "convergence", "conversion",
    "convert", "convex", "cool", "cooling", "coordinate", "cope", "copper", "copy", "core",
    "corner", "coronary", "corpus", "correct", "correction", "correlate", "correlation",
    "correspond", "cortex", "cortical", "cost", "could", "count", "counter", "couple",
    "coupled", "coupling", "course", "covariance", "cover", "coverage", "create", "creation",
    "criteria", "criterion", "critical", "crop", "cross", "crystal", "crystalline", "cube",
    "cubic", "culture", "cumulative", "current", "curvature", "curve", "cut", "cutoff",
    "cycle", "cyclic", "cylinder", "cytokine", "cytoplasm",
    "daily", "damage", "dark", "data", "database", "dataset", "date", "day", "dead", "deal",
    "death", "decay", "decide", "decimal", "decision", "declare", "decline", "decode",
    "decompose", "decomposition", "decrease", "dedicate", "deep", "default", "defect",
    "defense", "define", "definite", "definition", "deform", "deformation", "degrade",
    "degradation", "degree", "delay", "delete", "deletion", "deliver", "delivery", "delta",
    "demand", "demographic", "demonstrate", "dense", "density", "dental", "depend",
    "dependence", "dependent", "deplete", "deposit", "deposition", "depth", "derive",
    "derivative", "describe", "description", "design", "desire", "despite", "detail",
    "detect", "detection", "detector", "determine", "deterministic", "develop", "development",
    "deviate", "deviation", "device", "diagnose", "diagnosis", "diagnostic", "diagonal",
    "diagram", "diameter", "dict", "dictionary", "did", "die", "diet", "differ", "difference",
    "different", "differential", "difficult", "diffuse", "diffusion", "digest", "digit",
    "digital", "dilute", "dilution", "dimension", "dimensional", "dimer", "diode", "direct",
    "direction", "directional", "disable", "discard", "discharge", "discover", "discovery",
    "discrete", "discriminate", "discuss", "discussion", "disease", "disk", "disorder",
    "disperse", "dispersion", "displace", "displacement", "display", "distal", "distance",
    "distant", "distinct", "distinguish", "distort", "distribute", "distribution", "diverse",
    "diversity", "divide", "division", "document", "does", "domain", "dominant", "done",
    "donor", "dorsal", "dosage", "dose", "dot", "double", "down", "draft", "drag", "draw",
    "drift", "drive", "driver", "drop", "droplet", "drug", "dry", "dual", "duct", "due",
    "duplicate", "duplication", "duration", "during", "dust", "duty", "dye", "dynamic",
    "each", "early", "earth", "ease", "east", "easy", "edge", "edit", "editor", "education",
    "effect", "effective", "efficacy", "efficiency", "efficient", "effort", "eight", "either",
    "elastic", "electric", "electrical", "electrode", "electrolyte", "electron", "electronic",
    "element", "elevate", "elevated", "eliminate", "else", "embed", "embedded", "embedding",
    "embryo", "emerge", "emission", "emit", "empirical", "empty", "enable", "encode",
    "encoder", "encounter", "end", "endocrine", "endogenous", "endothelial", "energy",
    "enforce", "engage", "engine", "engineer", "engineering", "enhance", "enhancement",
    "enough", "enrich", "enrichment", "enroll", "enrollment", "ensemble", "ensure", "enter",
    "entire", "entity", "entrance", "entropy", "entry", "envelope", "environment",
    "environmental", "enzyme", "epidemic", "epithelial", "epithelium", "epoch", "equal",
    "equality", "equation", "equilibrium", "equipment", "equivalent", "error", "escape",
    "essential", "establish", "estimate", "estimation", "estimator", "ethanol", "ethical",
    "ethics", "evaluate", "evaluation", "evaporate", "even", "event", "every", "evidence",
    "evident", "evolution", "evolve", "exact", "examine", "example", "exceed", "excel",
    "except", "exception", "excess", "exchange", "excitation", "excite", "exclude",
    "exclusion", "execute", "execution", "exercise", "exhibit", "exist", "existence", "exit",
    "exogenous", "expand", "expansion", "expect", "expectation", "expected", "experiment",
    "experimental", "expert", "explain", "explanation", "explicit", "explore", "exponential",
    "export", "expose", "exposure", "express", "expression", "extend", "extended",
    "extension", "extensive", "extent", "external", "extra", "extract", "extraction",
    "extreme", "eye",
    "fabric", "fabricate", "fabrication", "face", "facial", "facilitate", "facility", "fact",
    "factor", "fail", "failure", "fair", "fall", "false", "family", "far", "fast", "fat",
    "fatal", "fatigue", "fatty", "fault", "favor", "feasible", "feature", "feed", "feedback",
    "feel", "female", "ferment", "fetal", "few", "fiber", "fibre", "field", "fifth", "fifty",
    "figure", "file", "fill", "film", "filter", "final", "find", "finding", "fine", "finger",
    "finish", "finite", "fire", "firm", "first", "fish", "fit", "fitness", "five", "fix",
    "fixed", "flag", "flame", "flash", "flat", "flaw", "flexible", "flight", "float", "flood",
    "floor", "flow", "fluctuate", "fluctuation", "fluid", "fluorescence", "fluorescent",
    "flux", "focal", "focus", "fold", "follow", "following", "food", "foot", "for", "force",
    "forecast", "forest", "form", "formal", "format", "formation", "former", "formula",
    "formulate", "forty", "forward", "fossil", "found", "foundation", "four", "fourth",
    "fraction", "fracture", "fragile", "fragment", "frame", "framework", "fraud", "free",
    "freeze", "frequency", "frequent", "fresh", "friction", "from", "front", "frontal",
    "frozen", "fruit", "fuel", "fulfill", "full", "function", "functional", "fund",
    "fundamental", "fungal", "further", "fuse", "fusion", "future",
    "gain", "galaxy", "game", "gap", "gas", "gastric", "gate", "gather", "gauge", "gaussian",
    "gear", "gel", "gender", "gene", "general", "generate", "generation", "generator",
    "generic", "genetic", "genome", "genomic", "genotype", "gentle", "geometry", "geometric",
    "get", "giant", "give", "given", "gland", "glass", "global", "glucose", "glue", "goal",
    "gold", "good", "govern", "grade", "gradient", "gradual", "graft", "grain", "gram",
    "grant", "granule", "graph", "graphic", "graphite", "gravity", "gray", "great", "greater",
    "green", "grey", "grid", "ground", "group", "grow", "growth", "guard", "guess", "guide",
    "guideline", "gut",
    "habit", "habitat", "had", "hair", "half", "hallmark", "hand", "handle", "happen", "hard",
    "hardness", "hardware", "harm", "harmonic", "harvest", "has", "hash", "have", "hazard",
    "head", "header", "heal", "health", "healthy", "hear", "heart", "heat", "heavy", "height",
    "held", "helix", "help", "hence", "hepatic", "her", "here", "heterogeneous", "heuristic",
    "hidden", "hide", "hierarchy", "high", "higher", "highest", "highlight", "hint", "hip",
    "histology", "history", "hit", "hold", "hole", "hollow", "home", "homogeneous", "hook",
    "hope", "horizon", "horizontal", "hormone", "hospital", "host", "hot", "hour", "house",
    "how", "however", "human", "humidity", "hundred", "hybrid", "hydrate", "hydraulic",
    "hydrogen", "hydrolysis", "hydrophobic", "hydroxy", "hyper", "hypothesis", "hypoxia",
    "ice", "idea", "ideal", "identical", "identify", "identification", "identity", "ignore",
    "ill", "illness", "illuminate", "illustrate", "image", "imaging", "immediate", "immune",
    "immunity", "impact", "impair", "impedance", "implant", "implement", "implementation",
    "implication", "implicit", "imply", "import", "important", "impose", "impossible",
    "improve", "improvement", "impulse", "inactive", "inadequate", "inborn", "incidence",
    "incident", "include", "inclusion", "income", "incomplete", "inconsistent", "incorporate",
    "incorrect", "increase", "increment", "incubate", "incubation", "incubator", "indeed",
    "independent", "index", "indicate", "indicator", "indirect", "individual", "induce",
    "induction", "industrial", "industry", "inequality", "inert", "infant", "infect",
    "infection", "infectious", "infer", "inference", "inferior", "infinite", "inflammation",
    "inflammatory", "influence", "inform", "information", "infrared", "ingest", "ingestion",
    "inhabit", "inhibit", "inhibition", "inhibitor", "initial", "initiate", "inject",
    "injection", "injury", "ink", "inlet", "inner", "input", "inquiry", "insect", "insert",
    "insertion", "inside", "insight", "inspect", "inspection", "install", "instance",
    "instant", "instead", "institute", "institution", "instruction", "instrument", "insulate",
    "insulin", "intact", "intake", "integer", "integral", "integrate", "integration",
    "integrity", "intelligence", "intense", "intensity", "intensive", "intent", "interact",
    "interaction", "intercept", "interest", "interface", "interfere", "interference",
    "interior", "intermediate", "internal", "international", "interpret", "interpretation",
    "interval", "intervention", "intestine", "into", "intracellular", "intrinsic",
    "introduce", "introduction", "invalid", "invariant", "invasion", "invasive", "inverse",
    "invert", "investigate", "investigation", "involve", "ion", "ionic", "iron", "irregular",
    "ischemia", "island", "isolate", "isolation", "isomer", "isotope", "isotropic", "issue",
    "item", "iterate", "iteration", "iterative", "its", "itself",
    "jaw", "jet", "job", "join", "joint", "journal", "judge", "judgment", "jump", "junction",
    "just", "justify",
    "keep", "kept", "kernel", "key", "keyword", "kidney", "kill", "kind", "kinetic",
    "kinetics", "knee", "knew", "know", "knowledge", "known",
    "lab", "label", "labor", "laboratory", "lack", "lactate", "ladder", "lag", "lake",
    "laminar", "lamp", "land", "landscape", "lane", "language", "large", "larger", "largest",
    "laser", "last", "late", "latency", "latent", "later", "lateral", "latest", "lattice",
    "launch", "law", "layer", "layout", "lead", "leader", "leaf", "leak", "leakage", "lean",
    "learn", "learning", "least", "leave", "led", "left", "leg", "legacy", "legal", "legend",
    "length", "lens", "lesion", "less", "let", "lethal", "letter", "leukocyte", "level",
    "lever", "leverage", "library", "license", "lid", "lie", "life", "lifetime", "lift",
    "ligand", "light", "like", "likelihood", "likely", "limb", "limit", "limitation", "line",
    "linear", "lineage", "link", "linkage", "lipid", "liquid", "list", "listen", "literal",
    "literature", "lithium", "little", "live", "liver", "living", "load", "lobe", "local",
    "localize", "locate", "location", "lock", "locus", "log", "logarithm", "logic", "logical",
    "logistic", "long", "longer", "longitudinal", "look", "loop", "loose", "lose", "loss",
    "lost", "lot", "loud", "low", "lower", "lowest", "lumen", "lunar", "lung", "lymph",
    "lymphocyte", "lysis",
    "machine", "macro", "macromolecule", "macrophage", "made", "magnet", "magnetic",
    "magnitude", "main", "maintain", "maintenance", "major", "majority", "make", "male",
    "malignant", "mammal", "mammalian", "man", "manage", "management", "manifest",
    "manipulate", "manner", "manual", "manufacture", "manuscript", "many", "map", "mapping",
    "margin", "marginal", "marine", "mark", "marker", "market", "marrow", "mask", "mass",
    "master", "match", "material", "maternal", "math", "mathematical", "matrix", "matter",
    "mature", "maturity", "max", "maximal", "maximize", "maximum", "may", "maybe", "mean",
    "meaning", "means", "measure", "measurement", "mechanical", "mechanics", "mechanism",
    "medial", "median", "mediate", "medical", "medication", "medicine", "medium", "meet",
    "melt", "melting", "member", "membrane", "memory", "men", "mental", "mention", "mercury",
    "merge", "merit", "mesh", "message", "messenger", "met", "meta", "metabolic",
    "metabolism", "metabolite", "metal", "metallic", "metastasis", "meter", "methane",
    "methanol", "method", "methodology", "methyl", "metric", "micro", "microbe", "microbial",
    "microbiome", "microscope", "microscopy", "microwave", "mid", "middle", "migrate",
    "migration", "mild", "mill", "million", "mimic", "min", "mind", "mine", "mineral",
    "minimal", "minimize", "minimum", "mining", "minor", "minority", "minus", "minute",
    "mirror", "mis", "miss", "missing", "mitochondria", "mitosis", "mix", "mixed", "mixture",
    "mobile", "mobility", "modal", "modality", "mode", "model", "moderate", "modern",
    "modification", "modify", "modulate", "modulation", "module", "modulus", "moisture",
    "molar", "mold", "mole", "molecular", "molecule", "moment", "momentum", "monitor",
    "monoclonal", "monocyte", "monolayer", "monomer", "monotone", "monotonic", "month",
    "moral", "more", "moreover", "morning", "morphology", "mortality", "most", "mostly",
    "mother", "motif", "motion", "motivate", "motor", "mount", "mouse", "mouth", "move",
    "movement", "much", "mucosa", "mucus", "multi", "multicenter", "multimodal", "multiple",
    "multiply", "muscle", "muscular", "must", "mutant", "mutate", "mutation", "mutual",
    "mycoplasma", "myelin", "myocardial",
    "name", "nano", "nanometer", "nanoparticle", "narrow", "nasal", "nation", "national",
    "native", "natural", "nature", "navigate", "near", "nearby", "nearly", "necessary",
    "neck", "need", "needle", "negative", "neglect", "neighbor", "neighbour", "neither",
    "neonatal", "neoplasm", "nerve", "nervous", "nest", "nested", "net", "network", "neural",
    "neuro", "neuron", "neuronal", "neutral", "neutron", "never", "new", "newly", "next",
    "niche", "nickel", "night", "nine", "nitrate", "nitric", "nitrogen", "node", "noise",
    "noisy", "nominal", "non", "none", "nonlinear", "normal", "normalize", "norm", "north",
    "nose", "not", "notation", "note", "nothing", "notice", "novel", "now", "nozzle",
    "nuclear", "nucleic", "nucleotide", "nucleus", "null", "number", "numeric", "numerical",
    "numerous", "nurse", "nutrient", "nutrition",
    "obese", "obesity", "object", "objective", "obscure", "observation", "observe",
    "observed", "obstacle", "obtain", "obvious", "occasion", "occlude", "occlusion", "occupy",
    "occur", "occurrence", "ocean", "odd", "odds", "off", "offer", "office", "official",
    "offset", "often", "oil", "old", "older", "olfactory", "oligomer", "omit", "once",
    "oncology", "one", "ongoing", "online", "only", "onset", "onto", "open", "operate",
    "operation", "operator", "opioid", "opinion", "opposite", "optic", "optical", "optimal",
    "optimization", "optimize", "optimum", "option", "optional", "oral", "orange", "orbit",
    "orbital", "order", "ordinary", "organ", "organelle", "organic", "organism",
    "organization", "organize", "orient", "orientation", "origin", "original", "orphan",
    "orthogonal", "oscillate", "oscillation", "osmotic", "other", "otherwise", "our", "out",
    "outcome", "outer", "outlier", "outline", "output", "outside", "oval", "ovarian", "oven",
    "over", "overall", "overcome", "overflow", "overlap", "overlay", "override", "overview",
    "own", "owner", "oxidant", "oxidation", "oxidative", "oxide", "oxidize", "oxygen",
    "pace", "pack", "package", "packet", "pad", "padding", "page", "paid", "pain", "paint",
    "pair", "paired", "pairwise", "pale", "palette", "pancreas", "pandemic", "panel", "paper",
    "paradox", "paragraph", "parallel", "parameter", "parametric", "parasite", "parent",
    "parental", "parity", "park", "parse", "parser", "part", "partial", "participant",
    "participate", "particle", "particular", "partition", "partner", "party", "pass",
    "passage", "passive", "past", "paste", "patch", "patent", "path", "pathogen", "pathology",
    "pathway", "patient", "pattern", "pause", "pay", "payload", "peak", "pediatric", "peer",
    "pellet", "pelvic", "penalty", "pending", "penetrate", "penetration", "peptide", "per",
    "perceive", "percent", "percentage", "percentile", "perception", "perfect", "perform",
    "performance", "perfusion", "perhaps", "period", "periodic", "peripheral", "permanent",
    "permeability", "permeable", "permission", "permit", "peroxide", "perpendicular",
    "persist", "persistent", "person", "personal", "perspective", "perturb", "perturbation",
    "pesticide", "phage", "phantom", "pharmaceutical", "phase", "phenol", "phenomenon",
    "phenotype", "phenyl", "phosphate", "phospholipid", "phosphorylation", "photo", "photon",
    "phrase", "physical", "physician", "physics", "physiological", "physiology", "pick",
    "picture", "piece", "pigment", "pill", "pilot", "pin", "pipe", "pipeline", "pit", "pitch",
    "pixel", "place", "placebo", "placenta", "plain", "plan", "planar", "plane", "planet",
    "plant", "plaque", "plasma", "plasmid", "plastic", "plate", "plateau", "platelet",
    "platform", "platinum", "plausible", "play", "please", "plot", "plug", "plus", "pocket",
    "pod", "point", "pointer", "poison", "polar", "polarity", "polarize", "pole", "policy",
    "polish", "pollen", "pollutant", "pollution", "poly", "polymer", "polymerase",
    "polymorphism", "polynomial", "polypeptide", "pool", "pooled", "poor", "population",
    "pore", "porosity", "porous", "port", "portable", "portal", "portion", "pose", "position",
    "positive", "possess", "possible", "post", "posterior", "potassium", "potential",
    "potency", "potent", "powder", "power", "practical", "practice", "pre", "precede",
    "precipitate", "precise", "precision", "preclinical", "precursor", "predict",
    "prediction", "predictive", "predictor", "predominant", "prefer", "preference", "prefix",
    "pregnancy", "pregnant", "preliminary", "premature", "premise", "preparation", "prepare",
    "prescribe", "presence", "present", "presentation", "preserve", "press", "pressure",
    "prevalence", "prevalent", "prevent", "prevention", "previous", "price", "primary",
    "primate", "prime", "primer", "primitive", "principal", "principle", "print", "prior",
    "priority", "prism", "private", "probability", "probable", "probably", "probe", "problem",
    "procedure", "proceed", "process", "processing", "produce", "producer", "product",
    "production", "profile", "proficient", "profit", "profound", "prognosis", "program",
    "progress", "progression", "progressive", "project", "projection", "proliferate",
    "proliferation", "prolong", "prominent", "promise", "promote", "promoter", "prompt",
    "prone", "proof", "propagate", "propagation", "proper", "property", "proportion",
    "proportional", "proposal", "propose", "prose", "prospective", "prostate", "protect",
    "protection", "protective", "protein", "proteome", "proteomic", "protocol", "proton",
    "prototype", "prove", "proven", "provenance", "provide", "provider", "proximal",
    "proximity", "proxy", "prune", "pseudo", "psychiatric", "psychological", "psychology",
    "public", "publication", "publish", "pulmonary", "pulse", "pump", "punch", "pupil",
    "purchase", "pure", "purify", "purity", "purple", "purpose", "push", "put", "putative",
    "pyramidal",
    "quad", "quadratic", "qualitative", "quality", "quantify", "quantile", "quantitative",
    "quantity", "quantum", "quarter", "quartz", "quasi", "query", "question", "queue",
    "quick", "quiet", "quite", "quota", "quote", "quotient",
    "rabbit", "race", "radar", "radial", "radiant", "radiate", "radiation", "radical",
    "radio", "radius", "rain", "raise", "random", "randomize", "randomized", "range", "rank",
    "rapid", "rare", "rat", "rate", "rather", "ratio", "rational", "raw", "ray", "reach",
    "react", "reaction", "reactive", "reactor", "read", "reader", "reading", "ready",
    "reagent", "real", "realize", "really", "realm", "rear", "reason", "reasonable", "recall",
    "receive", "receiver", "recent", "receptor", "recessive", "recipient", "reciprocal",
    "recognition", "recognize", "recommend", "reconstruct", "reconstruction", "record",
    "recover", "recovery", "recruit", "recruitment", "rectal", "rectangle", "rectify",
    "recur", "recurrent", "recursion", "recursive", "recycle", "red", "redox", "reduce",
    "reduction", "redundancy", "redundant", "refer", "reference", "refine", "refinement",
    "reflect", "reflection", "reflex", "refractive", "refresh", "refusal", "refuse", "regard",
    "regenerate", "regeneration", "regime", "regimen", "region", "regional", "register",
    "registry", "regress", "regression", "regular", "regularize", "regulate", "regulated",
    "regulation", "regulator", "regulatory", "rehabilitate", "reinforce", "reinforcement",
    "reject", "rejection", "relate", "related", "relation", "relationship", "relative",
    "relax", "relaxation", "release", "relevance", "relevant", "reliability", "reliable",
    "reliance", "relief", "rely", "remain", "remainder", "remark", "remedy", "remember",
    "remind", "remission", "remote", "removal", "remove", "renal", "render", "renderer",
    "renew", "repair", "repeat", "repeated", "replace", "replacement", "replay", "replica",
    "replicate", "replication", "reply", "report", "reported", "repository", "represent",
    "representation", "representative", "repress", "reproduce", "reproducible",
    "reproduction", "reproductive", "request", "require", "requirement", "rescue", "research",
    "resect", "resection", "resemble", "reserve", "reservoir", "reset", "reside", "resident",
    "residual", "residue", "resin", "resist", "resistance", "resistant", "resolution",
    "resolve", "resonance", "resonant", "resort", "resource", "respect", "respiration",
    "respiratory", "respond", "response", "responsible", "rest", "restore", "restrain",
    "restrict", "restriction", "result", "resume", "retain", "retention", "retina", "retinal",
    "retract", "retracted", "retraction", "retrieval", "retrieve", "retrospective", "return",
    "reuse", "reveal", "revenue", "reverse", "reversible", "review", "reviewer", "revise",
    "revised", "revision", "revisit", "reward", "rewrite", "rewritten", "rhythm", "rib",
    "ribbon", "ribosome", "rich", "ridge", "right", "rigid", "rigorous", "ring", "rinse",
    "rise", "risk", "river", "road", "robust", "robustness", "rock", "rod", "rodent", "role",
    "roll", "room", "root", "rotate", "rotation", "rotor", "rough", "round", "rounding",
    "route", "routine", "row", "rubber", "rule", "run", "running", "rupture", "rural",
    "safe", "safety", "said", "saline", "saliva", "salt", "same", "sample", "sampling",
    "sand", "sandwich", "satellite", "satisfy", "saturate", "saturated", "saturation", "save",
    "saw", "say", "scaffold", "scalar", "scale", "scan", "scanner", "scar", "scarce",
    "scatter", "scattering", "scenario", "scene", "schedule", "schema", "scheme", "scholar",
    "scholarly", "school", "science", "scientific", "scientist", "scope", "score", "scoring",
    "scratch", "screen", "screening", "screw", "script", "sea", "seal", "search", "season",
    "seasonal", "seat", "second", "secondary", "secrete", "secretion", "section", "sector",
    "secure", "security", "sediment", "see", "seed", "seek", "seem", "seen", "segment",
    "segmentation", "segregate", "seismic", "seizure", "select", "selection", "selective",
    "self", "sell", "semantic", "semi", "semiconductor", "send", "senior", "sense",
    "sensitive", "sensitivity", "sensor", "sensory", "sent", "sentence", "separate",
    "separation", "sepsis", "sequence", "sequential", "serial", "series", "serious", "serum",
    "serve", "server", "service", "session", "set", "setting", "settle", "seven", "several",
    "severe", "severity", "sex", "shade", "shadow", "shaft", "shake", "shall", "shallow",
    "sham", "shape", "share", "shared", "sharp", "shear", "sheet", "shelf", "shell", "shield",
    "shift", "shine", "shock", "shoot", "short", "shorter", "shoulder", "should", "show",
    "shown", "shrink", "shut", "sibling", "sick", "side", "sieve", "sight", "sigma", "sign",
    "signal", "signature", "significance", "significant", "silent", "silica", "silicon",
    "silk", "silver", "similar", "similarity", "simple", "simplify", "simulate", "simulation",
    "simultaneous", "since", "sine", "single", "singular", "sink", "site", "situ",
    "situation", "six", "sixth", "sixty", "size", "skeletal", "skeleton", "sketch", "skew",
    "skill", "skin", "skip", "skull", "sky", "slab", "sleep", "slice", "slide", "slight",
    "slim", "slip", "slope", "slot", "slow", "slower", "sludge", "small", "smaller", "smart",
    "smear", "smell", "smoke", "smooth", "snap", "snow", "social", "society", "sodium",
    "soft", "software", "soil", "solar", "sold", "solder", "sole", "solid", "soluble",
    "solute", "solution", "solve", "solvent", "solver", "somatic", "some", "somehow",
    "something", "sometimes", "somewhat", "son", "soon", "sort", "sorted", "sound", "source",
    "south", "space", "spacing", "span", "spare", "spark", "sparse", "spatial", "speak",
    "special", "species", "specific", "specificity", "specimen", "spectra", "spectral",
    "spectroscopy", "spectrum", "speech", "speed", "spend", "sperm", "sphere", "spherical",
    "spike", "spin", "spinal", "spine", "spiral", "spleen", "split", "spoke", "sponge",
    "spontaneous", "spore", "spot", "spray", "spread", "spreadsheet", "spring", "square",
    "squeeze", "stability", "stabilize", "stable", "stack", "staff", "stage", "stain",
    "staining", "stair", "stake", "stamp", "stand", "standard", "standardize", "star",
    "starch", "start", "state", "statement", "static", "station", "stationary", "statistic",
    "statistical", "statistics", "status", "stay", "steady", "steal", "steam", "steel",
    "steep", "steer", "stem", "stenosis", "step", "stereo", "sterile", "steroid", "stick",
    "stiff", "stiffness", "still", "stimulate", "stimulation", "stimuli", "stimulus",
    "stochastic", "stock", "stomach", "stone", "stop", "storage", "store", "storm", "story",
    "straight", "strain", "strand", "strange", "strata", "strategy", "stratified", "stratify",
    "stratum", "stream", "street", "strength", "strengthen", "stress", "stretch", "strict",
    "stride", "strike", "string", "strip", "stripe", "stroke", "strong", "stronger",
    "structural", "structure", "study", "style", "sub", "subcellular", "subculture",
    "subcultured", "subgroup", "subject", "subjective", "submission", "submit", "subset",
    "substance", "substantial", "substitute", "substitution", "substrate", "subtle",
    "subtract", "subunit", "succeed", "success", "successful", "successive", "such", "sucrose",
    "sudden", "suffer", "sufficient", "suffix", "sugar", "suggest", "suggestion", "suitable",
    "suite", "sulfate", "sulfur", "sum", "summarize", "summary", "summer", "sun", "super",
    "superficial", "superior", "supervise", "supervised", "supplement", "supplementary",
    "supply", "support", "suppose", "suppress", "suppression", "surface", "surfactant",
    "surge", "surgeon", "surgery", "surgical", "surname", "surplus", "surprise", "surrogate",
    "surround", "survey", "survival", "survive", "susceptible", "suspect", "suspend",
    "suspension", "suspicious", "sustain", "sustainable", "swab", "swap", "sweat", "sweep",
    "sweet", "swell", "swelling", "swift", "swim", "swing", "switch", "symbol", "symbolic",
    "symmetric", "symmetry", "sympathetic", "symptom", "synapse", "synaptic", "sync",
    "synchronous", "syndrome", "synergy", "syntax", "synthesis", "synthesize", "synthetic",
    "syringe", "system", "systematic", "systemic", "systolic",
    "tab", "table", "tablet", "tabular", "tag", "tail", "take", "taken", "talk", "tall",
    "tamper", "tandem", "tangent", "tank", "tap", "tape", "target", "task", "taste", "tax",
    "taxonomy", "teach", "team", "tear", "tech", "technical", "technique", "technology",
    "telemetry", "tell", "temper", "temperature", "template", "temporal", "temporary", "ten",
    "tend", "tendency", "tendon", "tensile", "tension", "tensor", "term", "terminal",
    "terminate", "terms", "terrain", "tertiary", "test", "testing", "text", "texture", "than",
    "thank", "that", "the", "their", "them", "theme", "themselves", "then", "theorem",
    "theoretical", "theory", "therapeutic", "therapy", "there", "thereby", "therefore",
    "thermal", "thermo", "thermodynamic", "these", "thesis", "they", "thick", "thickness",
    "thin", "thing", "think", "third", "thirty", "this", "thoracic", "thorough", "those",
    "though", "thought", "thousand", "thread", "threat", "three", "threshold", "thrombosis",
    "through", "throughout", "throughput", "throw", "thumb", "thymus", "thyroid", "tick",
    "tidal", "tide", "tie", "tier", "tight", "tile", "tilt", "timber", "time", "timeline",
    "timestamp", "tiny", "tip", "tissue", "titanium", "titer", "title", "today", "together",
    "token", "tokenize", "tolerance", "tolerate", "toll", "tone", "tongue", "too", "took",
    "tool", "toolchain", "tooth", "top", "topic", "topical", "topology", "torque", "tortured",
    "total", "touch", "tough", "toward", "towards", "tower", "toxic", "toxicity", "toxin",
    "trace", "tracer", "trachea", "track", "tract", "trade", "tradition", "traditional",
    "traffic", "trail", "train", "training", "trait", "trajectory", "trans", "transaction",
    "transcribe", "transcript", "transcription", "transducer", "transfect", "transfected",
    "transfection", "transfer", "transform", "transformation", "transient", "transistor",
    "transit", "transition", "translate", "translation", "transmission", "transmit",
    "transparent", "transplant", "transport", "transpose", "transverse", "trap", "trauma",
    "travel", "tray", "treat", "treatment", "tree", "trend", "trial", "triangle", "tribal",
    "trick", "trie", "trigger", "trim", "triple", "triplet", "trivial", "tropical", "trouble",
    "true", "truncate", "truncation", "trunk", "trust", "truth", "try", "trypsin", "tube",
    "tubule", "tumor", "tumour", "tune", "tuning", "tunnel", "tuple", "turbidity",
    "turbulence", "turbulent", "turn", "turnover", "twelve", "twenty", "twice", "twin",
    "twist", "two", "type", "typical", "tyrosine",
    "ulcer", "ultimate", "ultra", "ultrasound", "ultraviolet", "unable", "unanimous",
    "unbalanced", "uncertain", "uncertainty", "unchanged", "uncited", "unclear", "uncommon",
    "under", "undergo", "underlying", "understand", "undertake", "unexpected", "unfair",
    "unfold", "unfortunately", "uniform", "unimodal", "union", "unique", "unit", "unite",
    "unity", "universal", "universe", "university", "unknown", "unless", "unlike", "unlikely",
    "unlimited", "unlock", "unmatched", "unmodified", "unobserved", "unpack", "unpaired",
    "unpredictable", "unquoted", "unreferenced", "unreliable", "unresolved", "unsafe",
    "unsaturated", "unseen", "unsigned", "unstable", "unstructured", "unsupervised", "until",
    "untreated", "untrusted", "unusual", "unverified", "unweighted", "update", "upgrade",
    "upon", "upper", "upright", "upstream", "uptake", "upward", "urban", "urea", "urgent",
    "urinary", "urine", "usage", "use", "used", "useful", "user", "using", "usual", "usually",
    "uterine", "utility", "utilize", "utter",
    "vacancy", "vaccine", "vacuum", "vaginal", "vague", "valid", "validate", "validation",
    "validity", "valley", "valuable", "value", "valve", "vanish", "vapor", "vapour",
    "variability", "variable", "variance", "variant", "variation", "varied", "variety",
    "various", "vary", "vascular", "vasoconstriction", "vast", "vector", "vegetable",
    "vegetation", "vehicle", "vein", "velocity", "venous", "vent", "ventilation", "ventral",
    "ventricle", "ventricular", "venue", "verb", "verbal", "verbatim", "verdict", "verify",
    "verified", "verification", "version", "versus", "vertebra", "vertebrate", "vertex",
    "vertical", "very", "vesicle", "vessel", "vestibular", "viable", "viability", "vibrate",
    "vibration", "victim", "video", "view", "viewer", "vigorous", "village", "viral",
    "virtual", "virtue", "virus", "visceral", "viscosity", "viscous", "visibility", "visible",
    "vision", "visit", "visual", "visualization", "visualize", "vital", "vitamin", "vitro",
    "vivo", "vocabulary", "vocal", "voice", "void", "volatile", "volcanic", "volt", "voltage",
    "volume", "volumetric", "voluntary", "volunteer", "vortex", "vote", "vowel", "voxel",
    "vulnerable",
    "wage", "waist", "wait", "wake", "walk", "wall", "want", "war", "ward", "warm", "warn",
    "warning", "warp", "wash", "waste", "watch", "water", "watt", "wave", "waveform",
    "wavelength", "wavelet", "wax", "way", "weak", "weaker", "wealth", "wear", "weather",
    "weave", "web", "wedge", "week", "weekly", "weigh", "weight", "weighted", "weird",
    "welcome", "weld", "welfare", "well", "went", "were", "west", "western", "wet", "what",
    "whatever", "wheat", "wheel", "when", "whenever", "where", "whereas", "whereby",
    "whether", "which", "while", "whilst", "white", "who", "whole", "whom", "whose", "why",
    "wide", "widely", "wider", "widespread", "width", "wife", "wild", "wildtype", "will",
    "willing", "win", "wind", "window", "wine", "wing", "winter", "wipe", "wire", "wireless",
    "wisdom", "wise", "wish", "with", "withdraw", "withdrawal", "within", "without",
    "witness", "woman", "women", "wood", "word", "work", "worker", "workflow", "workshop",
    "workspace", "world", "worldwide", "worm", "worn", "worry", "worse", "worst", "worth",
    "would", "wound", "wrap", "wrapped", "wrapper", "wrist", "write", "writer", "written",
    "wrong",
    "xenograft", "xray",
    "yard", "year", "yearly", "yeast", "yellow", "yes", "yesterday", "yet", "yield", "yolk",
    "young", "younger", "youth",
    "zero", "zinc", "zip", "zone", "zoo", "zoom", "zygote",
];
