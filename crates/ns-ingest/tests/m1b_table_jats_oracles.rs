//! M1b Direct Oracles (Blackbird Tiers 4–7) for `ns-ingest::jats` and `ns-ingest::table_binder`.

use std::io::Write;

use flate2::Compression;
use flate2::write::ZlibEncoder;
use ns_core::flags::{
    ABSENT_NUM_ID, BLOCK_KIND_ABSTRACT, BLOCK_KIND_CAPTION, BLOCK_KIND_FOOTNOTE,
    BLOCK_KIND_REFERENCES, BLOCK_KIND_RESPONSE, BLOCK_KIND_SUB_ARTICLE, BLOCK_KIND_TITLE,
    FLAG_IN_REFERENCES, FLAG_LOW_SLOT_CONFIDENCE, FLAG_SUPERSCRIPT_ATTACHED, NhstStatKind,
};
use ns_core::ids::{ArxivIdPacked, canonical_doi_hash, hash_author_surname};
use ns_core::number::{
    Comparator, NUM_FLAG_HAS_SUPERSCRIPT, NUM_FLAG_IS_PERCENT, NUM_FLAG_SCI_NOTATION,
};
use ns_core::slab::{BaseSlab, DocView, TableCellRec, TableRec, decode_base_slab};
use ns_ingest::jats::{
    JatsAuthor, JatsGrant, JatsIngestConfig, JatsIngestError, MAX_TABLE_CELLS, MAX_XML_BYTES,
    MAX_XML_DEPTH, ingest_jats_bytes,
};
use ns_ingest::pdf_stream::{PdfIngestConfig, ingest_pdf_bytes};
use ns_ingest::ref_splitter::{REF_FLAG_HAS_ARXIV, REF_FLAG_HAS_DOI, REF_FLAG_HAS_PMID};
use ns_ingest::table_binder::{
    ABSENT_BLOCK_ID, ABSENT_SCALE_BOUND, CELL_ROLE_SEM_AVE, CELL_ROLE_SEM_CR,
    CELL_ROLE_SEM_LOADING, CONF_Q16_LOW_THRESHOLD, DISP_KIND_IQR, DISP_KIND_SD, DISP_KIND_SE,
    EST_FLAG_ADJUSTED_LSMEAN, EST_FLAG_CRONBACH_MENTIONED, EST_FLAG_IMPUTED,
    EST_FLAG_LOW_SLOT_CONFIDENCE, EST_FLAG_PROPORTION_N_PCT, EST_FLAG_SEM_MEASUREMENT,
    EST_FLAG_WEIGHTED, GRANULARITY_BINARY, GRANULARITY_CONTINUOUS, GRANULARITY_INTEGER,
    GRANULARITY_LIKERT_MEAN, GRANULARITY_UNKNOWN, bind_table_grid, bind_tables_into_slab,
    enrich_slab_with_ast_and_tables, reconstruct_pdf_tables,
};

// ============================================================================
// Minimal deterministic PDF 1.7 builder for synthetic table oracles
// ============================================================================

struct SyntheticPdf {
    objects: Vec<(u32, Vec<u8>)>,
}

impl SyntheticPdf {
    fn new() -> Self {
        Self {
            objects: Vec::new(),
        }
    }

    fn add_obj(&mut self, id: u32, body: impl Into<Vec<u8>>) {
        self.objects.push((id, body.into()));
    }

    fn add_stream_obj(&mut self, id: u32, data: &[u8], flate: bool) {
        let (payload, filter) = if flate {
            let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
            let _ = enc.write_all(data);
            (enc.finish().unwrap_or_default(), " /Filter /FlateDecode")
        } else {
            (data.to_vec(), "")
        };
        let mut out = format!("<<{filter} /Length {} >>\nstream\n", payload.len()).into_bytes();
        out.extend_from_slice(&payload);
        out.extend_from_slice(b"\nendstream");
        self.objects.push((id, out));
    }

    fn build(&self, root_id: u32) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"%PDF-1.7\n%\xE2\xE3\xCF\xD3\n");
        let max_id = self.objects.iter().map(|(id, _)| *id).max().unwrap_or(0);
        let mut offsets = vec![0usize; (max_id + 1) as usize];

        for (id, body) in &self.objects {
            offsets[*id as usize] = out.len();
            out.extend_from_slice(format!("{id} 0 obj\n").as_bytes());
            out.extend_from_slice(body);
            out.extend_from_slice(b"\nendobj\n");
        }

        let xref_pos = out.len();
        out.extend_from_slice(format!("xref\n0 {}\n0000000000 65535 f \n", max_id + 1).as_bytes());
        for off in offsets.iter().skip(1) {
            if *off == 0 {
                out.extend_from_slice(b"0000000000 65535 f \n");
            } else {
                out.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
            }
        }
        out.extend_from_slice(
            format!(
                "trailer\n<< /Size {} /Root {} 0 R >>\nstartxref\n{}\n%%EOF\n",
                max_id + 1,
                root_id,
                xref_pos
            )
            .as_bytes(),
        );
        out
    }
}

fn build_single_page_pdf(content: &[u8]) -> Vec<u8> {
    let mut pdf = SyntheticPdf::new();
    pdf.add_obj(1, b"<< /Type /Catalog /Pages 2 0 R >>".to_vec());
    pdf.add_obj(2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec());
    pdf.add_obj(
        3,
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>"
            .to_vec(),
    );
    pdf.add_obj(
        4,
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_vec(),
    );
    pdf.add_stream_obj(5, content, false);
    pdf.build(1)
}

fn cell_text<'a>(slab: &'a BaseSlab, cell: &ns_core::slab::TableCellRec) -> &'a str {
    std::str::from_utf8(&slab.text_buf()[cell.byte_start as usize..cell.byte_end as usize])
        .unwrap_or("")
}

fn num_by_id(slab: &BaseSlab, id: u32) -> Option<&ns_core::number::ReportedNumber> {
    if id == ABSENT_NUM_ID {
        return None;
    }
    slab.numbers().get(id as usize)
}

// ============================================================================
// Oracle 1 & 2: XXE & Billion-Laughs Entity-Bomb Security Oracles
// ============================================================================

#[test]
fn oracle_jats_rejects_xxe_system_entity_and_billion_laughs_bombs() {
    assert_eq!(MAX_XML_BYTES, 128 * 1024 * 1024);
    assert_eq!(MAX_XML_DEPTH, 128);
    assert_eq!(MAX_TABLE_CELLS, 200_000);

    let cfg = JatsIngestConfig::default();

    // 1. Classic external SYSTEM entity XXE payload
    let xxe_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE foo [
  <!ENTITY xxe SYSTEM "file:///etc/passwd">
]>
<article><body><p>&xxe;</p></body></article>"#;
    let err = ingest_jats_bytes(xxe_xml, &cfg).unwrap_err();
    assert!(
        matches!(err, JatsIngestError::UnsafeDtdOrEntity(_)),
        "expected UnsafeDtdOrEntity for XXE payload, got {err:?}"
    );

    // 2. Billion-laughs nested entity expansion bomb
    let laughs_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE lolz [
  <!ENTITY lol "lol">
  <!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">
  <!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">
  <!ENTITY lol4 "&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;">
]>
<article><body><p>&lol4;</p></body></article>"#;
    let err2 = ingest_jats_bytes(laughs_xml, &cfg).unwrap_err();
    assert!(
        matches!(err2, JatsIngestError::UnsafeDtdOrEntity(_)),
        "expected UnsafeDtdOrEntity for billion-laughs payload, got {err2:?}"
    );

    // 3. Unknown custom entity reference even without DOCTYPE
    let custom_ent_xml = br#"<article><body><p>Leak: &secret_entity;</p></body></article>"#;
    let err3 = ingest_jats_bytes(custom_ent_xml, &cfg).unwrap_err();
    assert!(
        matches!(err3, JatsIngestError::UnsafeDtdOrEntity(_)),
        "expected UnsafeDtdOrEntity for custom entity ref, got {err3:?}"
    );

    // 4. Deep XML nesting DoS guard (> MAX_XML_DEPTH)
    let mut deep_xml = String::new();
    for _ in 0..140 {
        deep_xml.push_str("<sec>");
    }
    deep_xml.push_str("<p>deep</p>");
    for _ in 0..140 {
        deep_xml.push_str("</sec>");
    }
    let err4 = ingest_jats_bytes(deep_xml.as_bytes(), &cfg).unwrap_err();
    assert!(
        matches!(err4, JatsIngestError::MaxDepthExceeded { .. }),
        "expected MaxDepthExceeded, got {err4:?}"
    );
}

// ============================================================================
// Oracle 3: Lossless JATS <table-wrap> + colspan/rowspan + Most-Specific N
//           + 12.34<sup>1</sup> + SE Footnote + <sub-article> Isolation
// ============================================================================

#[test]
fn oracle_jats_table_colspan_rowspan_most_specific_n_superscript_se_and_sub_article_isolation() {
    let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<article>
  <front>
    <article-meta>
      <title-group>
        <article-title>Randomized Trial of Cognitive Intervention</article-title>
      </title-group>
      <abstract>
        <p>We randomized 100 participants into two subgroups and measured outcomes.</p>
      </abstract>
    </article-meta>
  </front>
  <body>
    <sec>
      <title>Results</title>
      <p>Statistical analyses were performed in R version 4.3.1.</p>
      <table-wrap id="tab1">
        <caption><title>Table 1. Primary cognitive outcomes by subgroup.</title></caption>
        <table>
          <thead>
            <tr>
              <th rowspan="2">Outcome</th>
              <th colspan="2">Control (N = 100)</th>
              <th rowspan="2">Responders n (%)</th>
              <th rowspan="2">p-value</th>
            </tr>
            <tr>
              <th>Subgroup A (n = 30)</th>
              <th>Subgroup B (n = 70)</th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <td>Memory score</td>
              <td>12.34<sup>1</sup> &#x00B1; 2.15</td>
              <td>14.50 (1.80)</td>
              <td>15 (50.0%)</td>
              <td>0.024</td>
            </tr>
            <tr>
              <td>Attention score</td>
              <td>21.10 &#x00B1; 3.40</td>
              <td>22.80 (2.90)</td>
              <td>21 (70.0%)</td>
              <td>&lt;0.001</td>
            </tr>
          </tbody>
        </table>
        <table-wrap-foot>
          <fn id="tfn1"><p><sup>1</sup>Data are mean (SE) unless otherwise stated.</p></fn>
        </table-wrap-foot>
      </table-wrap>
    </sec>
  </body>
  <sub-article article-type="reviewer-report" id="sa1">
    <body>
      <p>As an AI language model, I cannot verify the supplementary data. Also t(10) = 9.99, p = 0.50.</p>
    </body>
  </sub-article>
  <response response-type="reply" id="resp1">
    <body>
      <p>We thank the reviewer for pointing out the phrasing.</p>
    </body>
  </response>
</article>"#;

    let out = ingest_jats_bytes(xml, &JatsIngestConfig::default()).expect("valid JATS must parse");
    let slab = decode_base_slab(&out.slab_bytes).expect("encoded slab must round-trip cleanly");

    // Verify title & abstract block kinds exist
    assert!(
        slab.blocks()
            .iter()
            .any(|b| b.block_kind == BLOCK_KIND_TITLE),
        "missing BLOCK_KIND_TITLE"
    );
    assert!(
        slab.blocks()
            .iter()
            .any(|b| b.block_kind == BLOCK_KIND_ABSTRACT),
        "missing BLOCK_KIND_ABSTRACT"
    );

    // Verify <sub-article> and <response> isolation
    let sub_blocks: Vec<_> = slab
        .blocks()
        .iter()
        .filter(|b| b.block_kind == BLOCK_KIND_SUB_ARTICLE)
        .collect();
    assert!(
        !sub_blocks.is_empty(),
        "expected BLOCK_KIND_SUB_ARTICLE block for <sub-article>"
    );
    let sub_block_text: String = sub_blocks
        .iter()
        .map(|b| {
            std::str::from_utf8(&slab.text_buf()[b.byte_start as usize..b.byte_end as usize])
                .unwrap_or("")
        })
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        sub_block_text.contains("As an AI language model"),
        "expected sub-article text inside BLOCK_KIND_SUB_ARTICLE, got {sub_block_text:?}"
    );
    assert!(
        slab.blocks()
            .iter()
            .any(|b| b.block_kind == BLOCK_KIND_RESPONSE),
        "expected BLOCK_KIND_RESPONSE block for <response>"
    );
    // Fake NHST claim inside <sub-article> MUST NOT leak into body nhst_claims
    assert!(
        slab.nhst_claims().is_empty(),
        "NHST claim inside <sub-article> leaked into body claims: {:?}",
        slab.nhst_claims()
    );

    // Verify 1 table with linked caption and footnote blocks
    assert_eq!(slab.tables().len(), 1);
    let tbl = &slab.tables()[0];
    assert_ne!(tbl.caption_block_id, ABSENT_BLOCK_ID);
    assert_ne!(tbl.footnote_block_id, ABSENT_BLOCK_ID);
    assert_eq!(
        slab.blocks()[tbl.caption_block_id as usize].block_kind,
        BLOCK_KIND_CAPTION
    );
    assert_eq!(
        slab.blocks()[tbl.footnote_block_id as usize].block_kind,
        BLOCK_KIND_FOOTNOTE
    );

    // Verify 12.34<sup>1</sup> cell has FLAG_SUPERSCRIPT_ATTACHED and did NOT glue `1` -> `12.341`
    let sup_cell = slab
        .cells()
        .iter()
        .find(|c| cell_text(&slab, c).contains("12.34"))
        .expect("missing 12.34 cell");
    assert!(
        !cell_text(&slab, sup_cell).contains("12.341"),
        "superscript footnote 1 was glued into number: {:?}",
        cell_text(&slab, sup_cell)
    );
    assert_ne!(
        sup_cell.prov_flags & FLAG_SUPERSCRIPT_ATTACHED,
        0,
        "expected FLAG_SUPERSCRIPT_ATTACHED on 12.34^1 cell"
    );

    // Verify bindings on data rows: 2 subgroups x 2 data rows = 4 arm bindings
    let bindings = slab.bindings();
    assert!(
        bindings.len() >= 4,
        "expected at least 4 arm bindings (2 rows x 2 subgroups), got {}: {bindings:?}",
        bindings.len()
    );

    // Find the binding for 12.34 ± 2.15 under Subgroup A (n = 30)
    let b_sub_a = bindings
        .iter()
        .find(|b| {
            num_by_id(&slab, b.mean_num_id)
                .is_some_and(|n| n.mantissa_i128() == 1234 && n.scale == -2)
        })
        .expect("missing binding for 12.34 under Subgroup A");

    let mean_a = num_by_id(&slab, b_sub_a.mean_num_id).expect("mean_a");
    let disp_a = num_by_id(&slab, b_sub_a.disp_num_id).expect("disp_a");
    let n_a = num_by_id(&slab, b_sub_a.n_num_id).expect("n_a");
    let p_a = num_by_id(&slab, b_sub_a.p_num_id).expect("p_a");

    assert_eq!(mean_a.mantissa_i128(), 1234);
    assert_eq!(mean_a.scale, -2);
    assert_ne!(
        mean_a.num_flags & NUM_FLAG_HAS_SUPERSCRIPT,
        0,
        "expected NUM_FLAG_HAS_SUPERSCRIPT on 12.34^1"
    );
    assert_eq!(disp_a.mantissa_i128(), 215);
    assert_eq!(disp_a.scale, -2);
    // CRITICAL HANDMER ORACLE: Subgroup A MUST get n = 30, NEVER parent super-header N = 100!
    assert_eq!(
        n_a.mantissa_i128(),
        30,
        "parent super-header N=100 leaked into Subgroup A!"
    );
    assert_eq!(n_a.scale, 0);
    assert_eq!(p_a.mantissa_i128(), 24);
    assert_eq!(p_a.scale, -3);
    // Footnote explicitly states "Data are mean (SE)" -> DISP_KIND_SE
    assert_eq!(
        b_sub_a.disp_kind, DISP_KIND_SE,
        "expected DISP_KIND_SE from <table-wrap-foot>"
    );

    // Find the binding for 14.50 (1.80) under Subgroup B (n = 70)
    let b_sub_b = bindings
        .iter()
        .find(|b| {
            num_by_id(&slab, b.mean_num_id)
                .is_some_and(|n| n.mantissa_i128() == 1450 && n.scale == -2)
        })
        .expect("missing binding for 14.50 (1.80) under Subgroup B");
    let disp_b = num_by_id(&slab, b_sub_b.disp_num_id).expect("disp_b");
    let n_b = num_by_id(&slab, b_sub_b.n_num_id).expect("n_b");
    assert_eq!(disp_b.mantissa_i128(), 180);
    assert_eq!(disp_b.scale, -2);
    assert_eq!(
        n_b.mantissa_i128(),
        70,
        "parent super-header N=100 leaked into Subgroup B!"
    );
    assert_eq!(b_sub_b.disp_kind, DISP_KIND_SE);
}

// ============================================================================
// Oracle 4: Handmer Empirical Negative Controls (Strict Slot Exclusion)
// ============================================================================

#[test]
fn oracle_handmer_strict_slot_exclusion_sd_z_beta_delta_never_bound_as_mean() {
    let xml = br#"<article>
  <body>
    <table-wrap id="tab2">
      <caption><title>Table 2. Regression and cognitive summary (n = 40).</title></caption>
      <table>
        <thead>
          <tr>
            <th>Cohort</th>
            <th>N</th>
            <th>SD</th>
            <th>z-score</th>
            <th>&#x03B2; (Regression)</th>
            <th>&#x0394; Change</th>
            <th>Mean (MMSE 0-30)</th>
            <th>p-value</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td>Baseline</td>
            <td>40</td>
            <td>3.21</td>
            <td>1.96</td>
            <td>0.45</td>
            <td>-1.20</td>
            <td>24.75</td>
            <td>0.041</td>
          </tr>
          <tr>
            <td>Follow-up</td>
            <td>38</td>
            <td>2.84</td>
            <td>2.44</td>
            <td>0.62</td>
            <td>-0.85</td>
            <td>26.10</td>
            <td>0.015</td>
          </tr>
        </tbody>
      </table>
    </table-wrap>
  </body>
</article>"#;

    let out = ingest_jats_bytes(xml, &JatsIngestConfig::default()).expect("JATS ingest");
    let slab = &out.slab;

    // Only the Mean (MMSE 0-30) column should bind into mean_num_id (2 data rows = 2 bindings)
    assert_eq!(
        slab.bindings().len(),
        2,
        "excluded columns (SD, z-score, beta, delta) must NOT emit mean bindings: {:?}",
        slab.bindings()
    );

    let bound_means: Vec<(i128, i16)> = slab
        .bindings()
        .iter()
        .filter_map(|b| num_by_id(slab, b.mean_num_id).map(|n| (n.mantissa_i128(), n.scale)))
        .collect();
    assert_eq!(bound_means, vec![(2475, -2), (2610, -2)]);

    for b in slab.bindings() {
        assert_eq!(b.scale_lo, 0, "expected MMSE scale_lo = 0");
        assert_eq!(b.scale_hi, 30, "expected MMSE scale_hi = 30");
        assert_eq!(b.granularity, GRANULARITY_INTEGER);
        assert_ne!(b.n_num_id, ABSENT_NUM_ID);
    }

    // Double-check none of the excluded column values (3.21, 1.96, 0.45, -1.20) appear as mean_num_id
    for forbidden in [321i128, 196, 45, -120, 284, 244, 62, -85] {
        assert!(
            !slab.bindings().iter().any(|b| {
                num_by_id(slab, b.mean_num_id).is_some_and(|n| n.mantissa_i128() == forbidden)
            }),
            "forbidden excluded-column value {forbidden} was bound as mean!"
        );
    }
}

// ============================================================================
// Oracle 5: JATS <ref-list> + <sub>/<sup> + SEM Table Tagging
// ============================================================================

#[test]
fn oracle_jats_refs_sub_sup_scientific_nhst_and_sem_columns() {
    let xml = br#"<article>
  <body>
    <sec>
      <title>Results</title>
      <p>The primary effect was significant, t<sub>24</sub> = 2.31, p = .030, and rank correlation was r<sub>s</sub> = 0.42, p = .012.</p>
      <p>Concentration reached 2.5 &#x00D7; 10<sup>-5</sup> M in the assay.</p>
      <table-wrap id="tab3">
        <caption><title>Table 3. SEM measurement model.</title></caption>
        <table>
          <thead>
            <tr>
              <th>Item</th>
              <th>Factor Loading</th>
              <th>CR</th>
              <th>AVE</th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <td>Q1</td>
              <td>0.82</td>
              <td>0.89</td>
              <td>0.67</td>
            </tr>
            <tr>
              <td>Q2</td>
              <td>0.79</td>
              <td>0.89</td>
              <td>0.67</td>
            </tr>
          </tbody>
        </table>
      </table-wrap>
    </sec>
  </body>
  <back>
    <ref-list>
      <title>References</title>
      <ref id="r1">
        <element-citation publication-type="journal">
          <person-group person-group-type="author">
            <name><surname>Kovacs</surname><given-names>A</given-names></name>
            <name><surname>Nakamura</surname><given-names>T</given-names></name>
            <etal/>
          </person-group>
          <article-title>Statistical verification at scale</article-title>
          <year>2024</year>
          <volume>12</volume>
          <fpage>101</fpage>
          <pub-id pub-id-type="doi">10.1038/s41586-024-00001-x</pub-id>
          <pub-id pub-id-type="pmid">38123456</pub-id>
        </element-citation>
      </ref>
      <ref id="r2">
        <element-citation publication-type="preprint">
          <person-group person-group-type="author">
            <name><surname>Alvarez</surname><given-names>M</given-names></name>
          </person-group>
          <article-title>Deterministic parsers</article-title>
          <year>2023</year>
          <pub-id pub-id-type="arxiv">2305.01234v2</pub-id>
        </element-citation>
      </ref>
    </ref-list>
  </back>
</article>"#;

    let out = ingest_jats_bytes(xml, &JatsIngestConfig::default()).expect("JATS ingest");
    let slab = &out.slab;

    // 1. Check 10<sup>-5</sup> preserved as 10^-5 and parsed cleanly by num_tokenizer
    let body_text = std::str::from_utf8(slab.text_buf()).expect("utf8");
    assert!(
        body_text.contains("10^-5"),
        "expected 10<sup>-5</sup> -> 10^-5 in text_buf: {body_text:?}"
    );
    let sci_hit = slab.numbers().iter().find(|n| {
        n.mantissa_i128() == 25 && n.scale == -6 && (n.num_flags & NUM_FLAG_SCI_NOTATION) != 0
    });
    assert!(
        sci_hit.is_some(),
        "expected 2.5 x 10^-5 parsed into ReportedNumber(25, -6, SCI): {:?}",
        slab.numbers()
    );

    // 2. Check t<sub>24</sub> = 2.31, p = .030 and r<sub>s</sub> = 0.42, p = .012 parsed by nhst_ast
    let t_claim = slab
        .nhst_claims()
        .iter()
        .find(|c| c.stat_kind == NhstStatKind::T as u8)
        .expect("missing t_24 NHST claim");
    let t_df1 = num_by_id(slab, t_claim.df1_num_id).expect("t df1");
    let t_stat = num_by_id(slab, t_claim.stat_num_id).expect("t stat");
    let t_p = num_by_id(slab, t_claim.p_num_id).expect("t p");
    assert_eq!(t_df1.mantissa_i128(), 24);
    assert_eq!(t_stat.mantissa_i128(), 231);
    assert_eq!(t_stat.scale, -2);
    assert_eq!(t_p.mantissa_i128(), 30);
    assert_eq!(t_p.scale, -3);

    assert!(
        slab.nhst_claims()
            .iter()
            .any(|c| c.stat_kind == NhstStatKind::SpearmanRho as u8),
        "missing r_s SpearmanRho claim: {:?}",
        slab.nhst_claims()
    );

    // 3. Check SEM cell roles & estimator flag
    assert!(
        slab.cells()
            .iter()
            .any(|c| c.role_enum == CELL_ROLE_SEM_LOADING)
    );
    assert!(slab.cells().iter().any(|c| c.role_enum == CELL_ROLE_SEM_CR));
    assert!(
        slab.cells()
            .iter()
            .any(|c| c.role_enum == CELL_ROLE_SEM_AVE)
    );
    assert!(
        slab.bindings()
            .iter()
            .any(|b| (b.estimator_flags & EST_FLAG_SEM_MEASUREMENT) != 0),
        "expected EST_FLAG_SEM_MEASUREMENT binding for SEM table"
    );

    // 4. Check RefEntryRecs and FLAG_IN_REFERENCES
    assert_eq!(slab.refs().len(), 2);
    let r1 = &slab.refs()[0];
    let expected_doi = canonical_doi_hash("10.1038/s41586-024-00001-x").expect("doi");
    assert_eq!(r1.doi_hash_lo, expected_doi as u64);
    assert_eq!(r1.doi_hash_hi, (expected_doi >> 64) as u64);
    assert_eq!(r1.pmid, 38_123_456);
    assert_eq!(r1.year, 2024);
    assert_eq!(r1.author_count, 2);
    assert_eq!(r1.et_al, 1);
    assert_eq!(r1.author_hashes[0], hash_author_surname("Kovacs"));
    assert_eq!(r1.author_hashes[1], hash_author_surname("Nakamura"));
    assert_ne!(r1.ref_flags & REF_FLAG_HAS_DOI, 0);
    assert_ne!(r1.ref_flags & REF_FLAG_HAS_PMID, 0);

    let r2 = &slab.refs()[1];
    let expected_arxiv = ArxivIdPacked::parse("2305.01234v2").expect("arxiv");
    assert_eq!(r2.arxiv_id_packed, expected_arxiv.0);
    assert_eq!(r2.year, 2023);
    assert_eq!(r2.author_hashes[0], hash_author_surname("Alvarez"));
    assert_ne!(r2.ref_flags & REF_FLAG_HAS_ARXIV, 0);

    // Verify reference spans carry FLAG_IN_REFERENCES and BLOCK_KIND_REFERENCES
    let r1_span = &slab.spans()[r1.span_id as usize];
    assert_ne!(r1_span.prov_flags & FLAG_IN_REFERENCES, 0);
    assert_eq!(
        slab.blocks()[r1_span.block_id as usize].block_kind,
        BLOCK_KIND_REFERENCES
    );
    let view = DocView::try_new(slab, None, None).expect("doc view");
    assert!(
        !view.safe_body_spans().contains(&r1.span_id),
        "reference span must be excluded from safe_body_spans()"
    );
}

// ============================================================================
// Oracle 6: Synthetic Multi-Column PDF Booktabs Table Reconstructor & Binder
// ============================================================================

#[test]
fn oracle_pdf_booktabs_table_reconstructor_superscript_and_se_footer() {
    // MediaBox [0 0 612 792] (PDF y-up; top-down y = 792 - pdf_y):
    // Caption at y=700, top rule at y=682, header at y=665, mid rule at y=654,
    // 3 data rows at y=636, 616, 596, bottom rule at y=584, footnote at y=566.
    // Superscript `1` glued near `12.34` at elevated y=640 with smaller font 6pt!
    let stream = b"\
q 0.8 w 50 682 m 560 682 l S 50 654 m 560 654 l S 50 584 m 560 584 l S Q\n\
BT /F1 10 Tf 1 0 0 1 54 700 Tm (Table 1. Treatment outcomes across study arms.) Tj ET\n\
BT /F1 10 Tf 1 0 0 1 54 665 Tm (Group) Tj 1 0 0 1 160 665 Tm (N) Tj 1 0 0 1 220 665 Tm (Mean +/- SD) Tj 1 0 0 1 360 665 Tm (n (%)) Tj 1 0 0 1 470 665 Tm (p) Tj ET\n\
BT /F1 10 Tf 1 0 0 1 54 636 Tm (Control) Tj 1 0 0 1 160 636 Tm (25) Tj 1 0 0 1 220 636 Tm (12.34) Tj /F1 6 Tf 1 0 0 1 246 641 Tm (1) Tj /F1 10 Tf 1 0 0 1 253 636 Tm (+/- 2.15) Tj 1 0 0 1 360 636 Tm (10 (40.0%)) Tj 1 0 0 1 470 636 Tm (0.012) Tj ET\n\
BT /F1 10 Tf 1 0 0 1 54 616 Tm (Treated) Tj 1 0 0 1 160 616 Tm (28) Tj 1 0 0 1 220 616 Tm (15.60 +/- 2.40) Tj 1 0 0 1 360 616 Tm (18 (64.3%)) Tj 1 0 0 1 470 616 Tm (0.004) Tj ET\n\
BT /F1 10 Tf 1 0 0 1 54 596 Tm (Placebo) Tj 1 0 0 1 160 596 Tm (22) Tj 1 0 0 1 220 596 Tm (11.80 +/- 1.95) Tj 1 0 0 1 360 596 Tm (8 (36.4%)) Tj 1 0 0 1 470 596 Tm (0.210) Tj ET\n\
BT /F1 8 Tf 1 0 0 1 54 566 Tm (1 Values are presented as mean (SE).) Tj ET\n\
BT /F1 10 Tf 1 0 0 1 54 510 Tm (Analyses used GraphPad Prism 9, t(51) = 2.61, p = 0.012.) Tj ET\n";

    let pdf_bytes = build_single_page_pdf(stream);
    let ingested = ingest_pdf_bytes(&pdf_bytes, &PdfIngestConfig::default()).expect("M1a ingest");
    let raw_slab = decode_base_slab(&ingested.slab_bytes).expect("decode raw slab");

    // 1. Direct reconstruct_pdf_tables + bind_table_grid path
    let recon = reconstruct_pdf_tables(&raw_slab);
    assert_eq!(
        recon.tables.len(),
        1,
        "expected 1 reconstructed booktabs table, got {}",
        recon.tables.len()
    );
    assert_eq!(recon.tables[0].col_count, 5);
    assert_eq!(recon.tables[0].row_count, 4);

    let bound_slab = bind_tables_into_slab(&raw_slab, &recon).expect("bind_tables_into_slab");
    assert_eq!(bound_slab.tables().len(), 1);
    assert_eq!(bound_slab.bindings().len(), 3);

    // Check Control row: 12.34 (NOT 12.341!), disp = 2.15, N = 25, p = 0.012, DISP_KIND_SE from footer
    let ctrl = bound_slab
        .bindings()
        .iter()
        .find(|b| {
            num_by_id(&bound_slab, b.mean_num_id)
                .is_some_and(|n| n.mantissa_i128() == 1234 && n.scale == -2)
        })
        .expect("missing Control 12.34 binding (superscript 1 must NOT glue to 12.341)");
    let ctrl_mean = num_by_id(&bound_slab, ctrl.mean_num_id).expect("ctrl_mean");
    let ctrl_disp = num_by_id(&bound_slab, ctrl.disp_num_id).expect("ctrl_disp");
    let ctrl_n = num_by_id(&bound_slab, ctrl.n_num_id).expect("ctrl_n");
    let ctrl_p = num_by_id(&bound_slab, ctrl.p_num_id).expect("ctrl_p");

    assert_eq!(ctrl_mean.mantissa_i128(), 1234);
    assert_eq!(ctrl_mean.scale, -2);
    assert_ne!(ctrl_mean.num_flags & NUM_FLAG_HAS_SUPERSCRIPT, 0);
    assert_eq!(ctrl_disp.mantissa_i128(), 215);
    assert_eq!(ctrl_disp.scale, -2);
    assert_eq!(ctrl_n.mantissa_i128(), 25);
    assert_eq!(ctrl_p.mantissa_i128(), 12);
    assert_eq!(ctrl_p.scale, -3);
    assert_eq!(
        ctrl.disp_kind, DISP_KIND_SE,
        "expected DISP_KIND_SE from footer 'Values are presented as mean (SE).'"
    );

    // Verify cell carrying 12.34 has FLAG_SUPERSCRIPT_ATTACHED and never contains "12.341"
    let sup_cell = bound_slab
        .cells()
        .iter()
        .find(|c| cell_text(&bound_slab, c).contains("12.34"))
        .expect("12.34 cell");
    assert!(!cell_text(&bound_slab, sup_cell).contains("12.341"));
    assert_ne!(sup_cell.prov_flags & FLAG_SUPERSCRIPT_ATTACHED, 0);

    // 2. Also verify direct bind_table_grid works cleanly standalone
    let mut standalone_nums = Vec::new();
    let mut standalone_cells = bound_slab.cells().to_vec();
    let mut standalone_tbl = bound_slab.tables()[0];
    let text_str = std::str::from_utf8(bound_slab.text_buf()).expect("utf8");
    let cap_text = bound_slab
        .blocks()
        .get(standalone_tbl.caption_block_id as usize)
        .and_then(|b| text_str.get(b.byte_start as usize..b.byte_end as usize))
        .unwrap_or("");
    let foot_text = bound_slab
        .blocks()
        .get(standalone_tbl.footnote_block_id as usize)
        .and_then(|b| text_str.get(b.byte_start as usize..b.byte_end as usize))
        .unwrap_or("");
    let direct_bindings = bind_table_grid(
        &mut standalone_tbl,
        &mut standalone_cells,
        text_str,
        cap_text,
        foot_text,
        bound_slab.spans(),
        &mut standalone_nums,
        0,
    );
    assert_eq!(direct_bindings.len(), 3);

    // 3. Full convenience enrichment pipeline: tables + NHST + methods_meta + numbers
    let enriched = enrich_slab_with_ast_and_tables(&raw_slab).expect("enrich slab");
    assert_eq!(enriched.tables().len(), 1);
    assert_eq!(enriched.bindings().len(), 3);
    assert!(
        enriched
            .nhst_claims()
            .iter()
            .any(|c| c.stat_kind == NhstStatKind::T as u8),
        "expected inline t(51) = 2.61, p = 0.012 NHST claim after enrich_slab_with_ast_and_tables"
    );
    assert_ne!(
        enriched
            .methods_meta()
            .map_or(0, |m| m.claimed_tools_mask),
        0,
        "expected GraphPad Prism claimed_tools_mask populated by enrich_slab_with_ast_and_tables"
    );
}

// ============================================================================
// Oracle 7: Unruled PDF M (SD) + Missing Header N + Ambiguous Column Low-Conf
// ============================================================================

#[test]
fn oracle_pdf_unruled_m_sd_missing_n_and_ambiguous_column_low_slot_confidence() {
    // Unruled whitespace-aligned 4-row table (1 header + 3 data rows)
    // Columns: Arm | M (SD) | Metric (ambiguous header with plain numeric values)
    let stream = b"\
BT /F1 10 Tf 1 0 0 1 60 700 Tm (Arm) Tj 1 0 0 1 200 700 Tm (M (SD)) Tj 1 0 0 1 360 700 Tm (Metric) Tj ET\n\
BT /F1 10 Tf 1 0 0 1 60 680 Tm (Alpha) Tj 1 0 0 1 200 680 Tm (4.25 (0.85)) Tj 1 0 0 1 360 680 Tm (7.10) Tj ET\n\
BT /F1 10 Tf 1 0 0 1 60 660 Tm (Beta) Tj 1 0 0 1 200 660 Tm (5.10 (0.92)) Tj 1 0 0 1 360 660 Tm (8.40) Tj ET\n\
BT /F1 10 Tf 1 0 0 1 60 640 Tm (Gamma) Tj 1 0 0 1 200 640 Tm (3.80 (0.74)) Tj 1 0 0 1 360 640 Tm (6.20) Tj ET\n";

    let pdf_bytes = build_single_page_pdf(stream);
    let ingested = ingest_pdf_bytes(&pdf_bytes, &PdfIngestConfig::default()).expect("M1a ingest");
    let raw_slab = decode_base_slab(&ingested.slab_bytes).expect("decode raw slab");
    let enriched = enrich_slab_with_ast_and_tables(&raw_slab).expect("enrich unruled table");

    assert_eq!(
        enriched.tables().len(),
        1,
        "expected unruled whitespace-aligned table reconstructed"
    );

    // Verify M (SD) bindings exist with DISP_KIND_SD and absent N
    let m_sd_binding = enriched
        .bindings()
        .iter()
        .find(|b| {
            num_by_id(&enriched, b.mean_num_id)
                .is_some_and(|n| n.mantissa_i128() == 425 && n.scale == -2)
        })
        .expect("missing 4.25 (0.85) M (SD) binding");
    assert_eq!(m_sd_binding.disp_kind, DISP_KIND_SD);
    assert_eq!(m_sd_binding.n_num_id, ABSENT_NUM_ID);
    let sd_num = num_by_id(&enriched, m_sd_binding.disp_num_id).expect("sd_num");
    assert_eq!(sd_num.mantissa_i128(), 85);
    assert_eq!(sd_num.scale, -2);
    assert!(
        m_sd_binding.binding_conf_q16 >= CONF_Q16_LOW_THRESHOLD,
        "explicit M (SD) column should have high confidence"
    );

    // Verify ambiguous "Metric" column sets FLAG_LOW_SLOT_CONFIDENCE on its cells and low binding_conf_q16
    let ambig_cell = enriched
        .cells()
        .iter()
        .find(|c| cell_text(&enriched, c).contains("7.10"))
        .expect("missing 7.10 ambiguous cell");
    assert_ne!(
        ambig_cell.prov_flags & FLAG_LOW_SLOT_CONFIDENCE,
        0,
        "ambiguous Metric column cell must carry FLAG_LOW_SLOT_CONFIDENCE"
    );

    let ambig_binding = enriched
        .bindings()
        .iter()
        .find(|b| {
            num_by_id(&enriched, b.mean_num_id)
                .is_some_and(|n| n.mantissa_i128() == 710 && n.scale == -2)
        })
        .expect("expected low-confidence binding for ambiguous Metric column");
    assert!(
        ambig_binding.binding_conf_q16 < CONF_Q16_LOW_THRESHOLD,
        "ambiguous column binding_conf_q16 ({}) must be below CONF_Q16_LOW_THRESHOLD ({})",
        ambig_binding.binding_conf_q16,
        CONF_Q16_LOW_THRESHOLD
    );
    assert_ne!(
        ambig_binding.estimator_flags & EST_FLAG_LOW_SLOT_CONFIDENCE,
        0
    );
}

// ============================================================================
// Oracle 8: Caption/Footnote Non-Lattice Flags, Scale Bounds & No Super-Header Leak
// ============================================================================

#[test]
fn oracle_caption_footnote_non_lattice_flags_scales_and_no_super_header_n_leak() {
    let xml = br#"<article>
  <body>
    <table-wrap id="tab4">
      <caption><title>Table 4. Survey-weighted least-squares means on 1-7 Likert scale (Cronbach's alpha = 0.86).</title></caption>
      <table>
        <thead>
          <tr>
            <th rowspan="2">Domain</th>
            <th colspan="2">All Participants (N = 200)</th>
          </tr>
          <tr>
            <th>Arm X Mean &#x00B1; SD</th>
            <th>Arm Y Mean &#x00B1; SD</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td>Satisfaction</td>
            <td>5.42 &#x00B1; 1.11</td>
            <td>4.89 &#x00B1; 1.24</td>
          </tr>
        </tbody>
      </table>
      <table-wrap-foot>
        <p>Missing values were multiply imputed before analysis.</p>
      </table-wrap-foot>
    </table-wrap>
  </body>
</article>"#;

    let out = ingest_jats_bytes(xml, &JatsIngestConfig::default()).expect("JATS ingest");
    let slab = &out.slab;
    assert_eq!(slab.bindings().len(), 2);

    for b in slab.bindings() {
        // Super-header N=200 spans two distinct arms without child N -> MUST NOT leak N=200!
        assert_eq!(
            b.n_num_id, ABSENT_NUM_ID,
            "super-header total N=200 leaked into an arm that lacks its own N!"
        );
        assert_eq!(b.scale_lo, 1);
        assert_eq!(b.scale_hi, 7);
        assert_eq!(b.granularity, GRANULARITY_LIKERT_MEAN);
        assert_ne!(b.estimator_flags & EST_FLAG_WEIGHTED, 0);
        assert_ne!(b.estimator_flags & EST_FLAG_ADJUSTED_LSMEAN, 0);
        assert_ne!(b.estimator_flags & EST_FLAG_IMPUTED, 0);
        assert_ne!(b.estimator_flags & EST_FLAG_CRONBACH_MENTIONED, 0);
    }

    // Verify ABSENT_SCALE_BOUND sentinel is i32::MIN
    assert_eq!(ABSENT_SCALE_BOUND, i32::MIN);
}

// ============================================================================
// Oracle 9: Single-Arm Super-Header N Inheritance + Separate Mean/SD + MoCA + IQR + NS
// ============================================================================

#[test]
fn oracle_single_arm_super_header_mean_sd_pairing_moca_iqr_and_ns() {
    let xml = br#"<article>
  <body>
    <table-wrap id="tab5">
      <caption><title>Table 5. MoCA (0-30) performance.</title></caption>
      <table>
        <thead>
          <tr>
            <th rowspan="2">Visit</th>
            <th colspan="2">Treatment (n = 42)</th>
            <th rowspan="2">Secondary [IQR]</th>
            <th rowspan="2">p</th>
          </tr>
          <tr>
            <th>Mean</th>
            <th>SD</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td>Month 6</td>
            <td>25.40</td>
            <td>2.65</td>
            <td>18.0 [4.5]</td>
            <td>NS</td>
          </tr>
        </tbody>
      </table>
    </table-wrap>
  </body>
</article>"#;

    let out = ingest_jats_bytes(xml, &JatsIngestConfig::default()).expect("JATS ingest");
    let slab = &out.slab;

    // 1 binding for Treatment Mean+SD, 1 binding for Secondary [IQR] (SD column itself never binds as Mean)
    let treat_b = slab
        .bindings()
        .iter()
        .find(|b| {
            num_by_id(slab, b.mean_num_id)
                .is_some_and(|n| n.mantissa_i128() == 2540 && n.scale == -2)
        })
        .expect("missing Treatment Mean+SD binding");
    let sd_num = num_by_id(slab, treat_b.disp_num_id).expect("paired SD");
    let n_num = num_by_id(slab, treat_b.n_num_id).expect("single-arm super-header n=42");
    let p_num = num_by_id(slab, treat_b.p_num_id).expect("NS p-value");

    assert_eq!(sd_num.mantissa_i128(), 265);
    assert_eq!(sd_num.scale, -2);
    assert_eq!(treat_b.disp_kind, DISP_KIND_SD);
    assert_eq!(n_num.mantissa_i128(), 42);
    assert_eq!(p_num.comparator, Comparator::Ns as u8);
    assert_eq!(treat_b.scale_lo, 0);
    assert_eq!(treat_b.scale_hi, 30);
    assert_eq!(treat_b.granularity, GRANULARITY_INTEGER);

    let iqr_b = slab
        .bindings()
        .iter()
        .find(|b| {
            num_by_id(slab, b.mean_num_id)
                .is_some_and(|n| n.mantissa_i128() == 180 && n.scale == -1)
        })
        .expect("missing Secondary [IQR] binding");
    assert_eq!(iqr_b.disp_kind, DISP_KIND_IQR);
    assert_eq!(
        num_by_id(slab, iqr_b.disp_num_id).map(|n| (n.mantissa_i128(), n.scale)),
        Some((45, -1))
    );
}

// ============================================================================
// Oracle 10: TEI XML Table (`n/N (%)`) + `<fig>` Caption Extraction
// ============================================================================

#[test]
fn oracle_tei_proportion_table_and_figure_caption() {
    let tei = br#"<TEI>
  <teiHeader><fileDesc><titleStmt><title>TEI Clinical Report</title></titleStmt></fileDesc></teiHeader>
  <text><body>
    <figure type="table">
      <head>Table 1. Adverse event proportions.</head>
      <table>
        <row role="label">
          <cell>Arm</cell>
          <cell>Events n/N (%)</cell>
        </row>
        <row>
          <cell>Active</cell>
          <cell>12/40 (30.0%)</cell>
        </row>
        <row>
          <cell>Control</cell>
          <cell>6/40 (15.0%)</cell>
        </row>
      </table>
    </figure>
    <fig id="f1"><caption><p>Figure 1. Kaplan-Meier survival curve.</p></caption></fig>
  </body></text>
</TEI>"#;

    let out = ingest_jats_bytes(tei, &JatsIngestConfig::default()).expect("TEI ingest");
    let slab = &out.slab;
    assert_eq!(slab.tables().len(), 1);
    assert_eq!(slab.figures().len(), 1);
    assert_ne!(slab.figures()[0].caption_block_id, ABSENT_BLOCK_ID);
    assert_eq!(
        slab.blocks()[slab.figures()[0].caption_block_id as usize].block_kind,
        BLOCK_KIND_CAPTION
    );

    assert_eq!(slab.bindings().len(), 2);
    let b0 = &slab.bindings()[0];
    assert_ne!(b0.estimator_flags & EST_FLAG_PROPORTION_N_PCT, 0);
    assert_eq!(b0.granularity, GRANULARITY_BINARY);
    let pct = num_by_id(slab, b0.mean_num_id).expect("pct");
    let cnt = num_by_id(slab, b0.disp_num_id).expect("cnt");
    let den = num_by_id(slab, b0.n_num_id).expect("den");
    assert_eq!(pct.mantissa_i128(), 300);
    assert_eq!(pct.scale, -1);
    assert_ne!(pct.num_flags & NUM_FLAG_IS_PERCENT, 0);
    assert_eq!(cnt.mantissa_i128(), 12);
    assert_eq!(den.mantissa_i128(), 40);
}

// ============================================================================
// Oracle 11: JATS Hard Resource Caps + JATS-vs-PDF Metamorphic Binding Parity
// ============================================================================

#[test]
fn oracle_jats_dos_caps_and_jats_vs_pdf_metamorphic_parity() {
    // 1. InputTooLarge cap
    let tiny_cfg = JatsIngestConfig {
        max_xml_bytes: 16,
        ..JatsIngestConfig::default()
    };
    let err_sz = ingest_jats_bytes(b"<article><body><p>too large</p></body></article>", &tiny_cfg)
        .unwrap_err();
    assert!(matches!(err_sz, JatsIngestError::InputTooLarge { .. }));

    // 2. MaxTableCellsExceeded cap
    let cell_cfg = JatsIngestConfig {
        max_table_cells: 3,
        ..JatsIngestConfig::default()
    };
    let xml_4cells =
        b"<article><body><table><tr><td>1</td><td>2</td></tr><tr><td>3</td><td>4</td></tr></table></body></article>";
    let err_cells = ingest_jats_bytes(xml_4cells, &cell_cfg).unwrap_err();
    assert!(matches!(
        err_cells,
        JatsIngestError::MaxTableCellsExceeded { max: 3 }
    ));

    // 3. Metamorphic Parity: same table in JATS vs PDF must produce identical (mean, disp, n, p, disp_kind)!
    let jats_xml = br#"<article><body>
      <table-wrap>
        <caption><title>Table 1. Parity test.</title></caption>
        <table>
          <thead><tr><th>Arm</th><th>N</th><th>Mean &#x00B1; SD</th><th>p</th></tr></thead>
          <tbody>
            <tr><td>A</td><td>20</td><td>10.50 &#x00B1; 1.25</td><td>0.031</td></tr>
            <tr><td>B</td><td>24</td><td>12.75 &#x00B1; 1.50</td><td>0.008</td></tr>
          </tbody>
        </table>
      </table-wrap>
    </body></article>"#;
    let jats_slab = ingest_jats_bytes(jats_xml, &JatsIngestConfig::default())
        .expect("jats")
        .slab;

    let pdf_stream = b"\
q 0.8 w 50 690 m 500 690 l S 50 662 m 500 662 l S 50 610 m 500 610 l S Q\n\
BT /F1 10 Tf 1 0 0 1 54 706 Tm (Table 1. Parity test.) Tj ET\n\
BT /F1 10 Tf 1 0 0 1 54 674 Tm (Arm) Tj 1 0 0 1 150 674 Tm (N) Tj 1 0 0 1 220 674 Tm (Mean +/- SD) Tj 1 0 0 1 380 674 Tm (p) Tj ET\n\
BT /F1 10 Tf 1 0 0 1 54 644 Tm (A) Tj 1 0 0 1 150 644 Tm (20) Tj 1 0 0 1 220 644 Tm (10.50 +/- 1.25) Tj 1 0 0 1 380 644 Tm (0.031) Tj ET\n\
BT /F1 10 Tf 1 0 0 1 54 624 Tm (B) Tj 1 0 0 1 150 624 Tm (24) Tj 1 0 0 1 220 624 Tm (12.75 +/- 1.50) Tj 1 0 0 1 380 624 Tm (0.008) Tj ET\n";
    let pdf_raw = decode_base_slab(
        &ingest_pdf_bytes(&build_single_page_pdf(pdf_stream), &PdfIngestConfig::default())
            .expect("pdf")
            .slab_bytes,
    )
    .expect("decode");
    let pdf_slab = enrich_slab_with_ast_and_tables(&pdf_raw).expect("enrich");

    type NumPair = (i128, i16);
    type BindingSig = (NumPair, NumPair, NumPair, NumPair, u8);
    let extract_sig = |s: &BaseSlab| -> Vec<BindingSig> {
        s.bindings()
            .iter()
            .map(|b| {
                let m = num_by_id(s, b.mean_num_id).expect("m");
                let d = num_by_id(s, b.disp_num_id).expect("d");
                let n = num_by_id(s, b.n_num_id).expect("n");
                let p = num_by_id(s, b.p_num_id).expect("p");
                (
                    (m.mantissa_i128(), m.scale),
                    (d.mantissa_i128(), d.scale),
                    (n.mantissa_i128(), n.scale),
                    (p.mantissa_i128(), p.scale),
                    b.disp_kind,
                )
            })
            .collect()
    };

    assert_eq!(
        extract_sig(&jats_slab),
        extract_sig(&pdf_slab),
        "JATS and PDF shared table_binder paths must produce identical semantic bindings"
    );
}

// ============================================================================
// Oracle 12: Full-Grid PDF Table (Horizontal + Vertical Rules) & `*` Superscript
// ============================================================================

#[test]
fn oracle_pdf_full_grid_vertical_rules_and_asterisk_superscript() {
    let stream = b"\
q 0.8 w \
50 690 m 450 690 l S \
50 662 m 450 662 l S \
50 610 m 450 610 l S \
50 690 m 50 610 l S \
150 690 m 150 610 l S \
250 690 m 250 610 l S \
450 690 m 450 610 l S Q\n\
BT /F1 10 Tf 1 0 0 1 60 674 Tm (Group) Tj 1 0 0 1 160 674 Tm (N) Tj 1 0 0 1 260 674 Tm (Mean +/- SE) Tj ET\n\
BT /F1 10 Tf 1 0 0 1 60 644 Tm (Case) Tj 1 0 0 1 160 644 Tm (32) Tj 1 0 0 1 260 644 Tm (8.40) Tj /F1 6 Tf 1 0 0 1 281 649 Tm (*) Tj /F1 10 Tf 1 0 0 1 287 644 Tm (+/- 0.55) Tj ET\n\
BT /F1 10 Tf 1 0 0 1 60 624 Tm (Ctrl) Tj 1 0 0 1 160 624 Tm (30) Tj 1 0 0 1 260 624 Tm (7.10 +/- 0.48) Tj ET\n";

    let raw = decode_base_slab(
        &ingest_pdf_bytes(&build_single_page_pdf(stream), &PdfIngestConfig::default())
            .expect("pdf")
            .slab_bytes,
    )
    .expect("decode");
    let enriched = enrich_slab_with_ast_and_tables(&raw).expect("enrich");
    assert_eq!(enriched.tables().len(), 1);
    assert_eq!(enriched.tables()[0].col_count, 3);
    assert_eq!(enriched.bindings().len(), 2);

    let b0 = &enriched.bindings()[0];
    assert_eq!(b0.disp_kind, DISP_KIND_SE);
    let m0 = num_by_id(&enriched, b0.mean_num_id).expect("m0");
    assert_eq!(m0.mantissa_i128(), 840);
    assert_eq!(m0.scale, -2);
    assert_ne!(m0.num_flags & NUM_FLAG_HAS_SUPERSCRIPT, 0);
}

// ============================================================================
// Adversarial Review Regressions: P0-1, P0-4, P1-1, P1-3, P1-9, P2-1..P3-5
// ============================================================================

#[test]
fn regression_p0_1_over_256_cols_never_panics_in_jats_or_bind_table_grid() {
    // 1. JATS table with 258 columns (> MAX_GRID_COLS = 256)
    let mut xml = String::from("<article><body><table-wrap><table><thead><tr>");
    for i in 0..258 {
        if i == 0 {
            xml.push_str("<th>Group</th>");
        } else if i == 1 {
            xml.push_str("<th>Mean</th>");
        } else {
            xml.push_str(&format!("<th>C{i}</th>"));
        }
    }
    xml.push_str("</tr></thead><tbody><tr>");
    for i in 0..258 {
        if i == 0 {
            xml.push_str("<td>A</td>");
        } else {
            xml.push_str("<td>1.50</td>");
        }
    }
    xml.push_str("</tr></tbody></table></table-wrap></body></article>");

    let out = ingest_jats_bytes(xml.as_bytes(), &JatsIngestConfig::default())
        .expect("258-col JATS table must not panic");
    assert_eq!(out.slab.tables().len(), 1);
    assert!(out.slab.tables()[0].col_count <= 256);

    // 2. Direct bind_table_grid with col = 257 and col_count = 260
    let text = "Group\nMean\nA\n12.50\n";
    let mut tbl = TableRec {
        table_id: 0,
        page_idx: 0,
        cell_start: 0,
        cell_end: 4,
        caption_block_id: ABSENT_BLOCK_ID,
        footnote_block_id: ABSENT_BLOCK_ID,
        bbox: [0.0; 4],
        row_count: 2,
        col_count: 260,
        slot_conf_q16: 65_535,
    };
    let mut cells = vec![
        TableCellRec {
            cell_id: 0,
            table_id: 0,
            row: 0,
            byte_start: 0,
            byte_end: 5,
            prov_flags: 0,
            col: 0,
            row_span: 1,
            col_span: 1,
            role_enum: 1,
            _reserved: 0,
        },
        TableCellRec {
            cell_id: 1,
            table_id: 0,
            row: 0,
            byte_start: 6,
            byte_end: 10,
            prov_flags: 0,
            col: 257,
            row_span: 1,
            col_span: 4,
            role_enum: 1,
            _reserved: 0,
        },
        TableCellRec {
            cell_id: 2,
            table_id: 0,
            row: 1,
            byte_start: 11,
            byte_end: 12,
            prov_flags: 0,
            col: 0,
            row_span: 1,
            col_span: 1,
            role_enum: 2,
            _reserved: 0,
        },
        TableCellRec {
            cell_id: 3,
            table_id: 0,
            row: 1,
            byte_start: 13,
            byte_end: 18,
            prov_flags: 0,
            col: 257,
            row_span: 1,
            col_span: 4,
            role_enum: 0,
            _reserved: 0,
        },
    ];
    let mut nums = Vec::new();
    let _ = bind_table_grid(&mut tbl, &mut cells, text, "", "", &[], &mut nums, 0);
    assert!(tbl.col_count <= 256);
}

#[test]
fn regression_p1_1_rowspan_colspan_256_occupancy_dos_bomb_rejected() {
    // 5 cells each requesting rowspan=256 x colspan=256 = 327,680 slots > MAX_TABLE_OCCUPIED (250,000)
    let xml = br#"<article><body><table>
      <tr><td rowspan="256" colspan="256">a</td></tr>
      <tr><td rowspan="256" colspan="256">b</td></tr>
      <tr><td rowspan="256" colspan="256">c</td></tr>
      <tr><td rowspan="256" colspan="256">d</td></tr>
      <tr><td rowspan="256" colspan="256">e</td></tr>
    </table></body></article>"#;

    let err = ingest_jats_bytes(xml, &JatsIngestConfig::default()).unwrap_err();
    assert!(
        matches!(err, JatsIngestError::MaxTableCellsExceeded { .. }),
        "expected MaxTableCellsExceeded for rowspan/colspan DoS bomb, got {err:?}"
    );
}

#[test]
fn regression_p0_4_and_p1_3_demographics_calendar_years_likert_and_phq9_items() {
    // 1. Continuous clinical row stub `Age (years)` NEVER inherits caption `MMSE (0-30)`!
    let xml_demo = br#"<article><body>
      <table-wrap>
        <caption><title>Table 1. Baseline demographics and MMSE (0-30).</title></caption>
        <table>
          <thead><tr><th>Variable</th><th>Control (n = 30)</th></tr></thead>
          <tbody>
            <tr><td>Age (years)</td><td>68.4 &#x00B1; 7.2</td></tr>
            <tr><td>BMI (kg/m2)</td><td>26.1 &#x00B1; 3.5</td></tr>
            <tr><td>MMSE score</td><td>27.3 &#x00B1; 2.1</td></tr>
          </tbody>
        </table>
      </table-wrap>
    </body></article>"#;
    let slab_demo = ingest_jats_bytes(xml_demo, &JatsIngestConfig::default())
        .expect("demo ingest")
        .slab;
    assert_eq!(slab_demo.bindings().len(), 3);

    let age_b = &slab_demo.bindings()[0];
    assert_eq!(age_b.granularity, GRANULARITY_CONTINUOUS);
    assert_eq!(age_b.scale_lo, ABSENT_SCALE_BOUND);
    assert_eq!(age_b.scale_hi, ABSENT_SCALE_BOUND);

    let bmi_b = &slab_demo.bindings()[1];
    assert_eq!(bmi_b.granularity, GRANULARITY_CONTINUOUS);
    assert_eq!(bmi_b.scale_lo, ABSENT_SCALE_BOUND);

    let mmse_b = &slab_demo.bindings()[2];
    assert_eq!(mmse_b.granularity, GRANULARITY_INTEGER);
    assert_eq!(mmse_b.scale_lo, 0);
    assert_eq!(mmse_b.scale_hi, 30);
    assert_eq!(mmse_b.items_averaged, 1);

    // 2. Calendar-year range `(2018-2022)` MUST NOT be parsed as scale bounds!
    let xml_year = br#"<article><body>
      <table-wrap>
        <caption><title>Table 2. Cognitive score (2018-2022).</title></caption>
        <table>
          <thead><tr><th>Arm</th><th>Mean &#x00B1; SD</th></tr></thead>
          <tbody><tr><td>A</td><td>15.2 &#x00B1; 3.1</td></tr></tbody>
        </table>
      </table-wrap>
    </body></article>"#;
    let slab_year = ingest_jats_bytes(xml_year, &JatsIngestConfig::default())
        .expect("year ingest")
        .slab;
    let yb = &slab_year.bindings()[0];
    assert_eq!(yb.scale_lo, ABSENT_SCALE_BOUND);
    assert_eq!(yb.scale_hi, ABSENT_SCALE_BOUND);
    assert_eq!(yb.granularity, GRANULARITY_UNKNOWN);

    // 3. `"7-point Likert scale"` -> `(1, 7)` (NOT hardcoded `(1, 5)`), and bare `"Likert scale"` -> ABSENT bounds!
    let xml_likert = br#"<article><body>
      <table-wrap>
        <caption><title>Table 3. Ratings on a 7-point Likert scale.</title></caption>
        <table>
          <thead><tr><th>Arm</th><th>Mean &#x00B1; SD</th></tr></thead>
          <tbody><tr><td>A</td><td>5.20 &#x00B1; 1.10</td></tr></tbody>
        </table>
      </table-wrap>
      <table-wrap>
        <caption><title>Table 4. Ratings on a Likert scale.</title></caption>
        <table>
          <thead><tr><th>Arm</th><th>Mean &#x00B1; SD</th></tr></thead>
          <tbody><tr><td>A</td><td>3.40 &#x00B1; 0.90</td></tr></tbody>
        </table>
      </table-wrap>
    </body></article>"#;
    let slab_likert = ingest_jats_bytes(xml_likert, &JatsIngestConfig::default())
        .expect("likert ingest")
        .slab;
    assert_eq!(slab_likert.bindings().len(), 2);
    assert_eq!(slab_likert.bindings()[0].scale_lo, 1);
    assert_eq!(slab_likert.bindings()[0].scale_hi, 7);
    assert_eq!(slab_likert.bindings()[0].granularity, GRANULARITY_LIKERT_MEAN);
    assert_eq!(slab_likert.bindings()[1].scale_lo, ABSENT_SCALE_BOUND);
    assert_eq!(slab_likert.bindings()[1].scale_hi, ABSENT_SCALE_BOUND);
    assert_eq!(slab_likert.bindings()[1].granularity, GRANULARITY_LIKERT_MEAN);

    // 4. P1-3: `"9-item PHQ-9 (0-27)"` sum score MUST have `items_averaged == 1` (never 9)!
    let xml_phq9 = br#"<article><body>
      <table-wrap>
        <caption><title>Table 5. 9-item PHQ-9 depression score (0-27).</title></caption>
        <table>
          <thead><tr><th>Arm</th><th>N</th><th>Mean &#x00B1; SD</th></tr></thead>
          <tbody><tr><td>Treated</td><td>30</td><td>11.40 &#x00B1; 4.20</td></tr></tbody>
        </table>
      </table-wrap>
    </body></article>"#;
    let slab_phq9 = ingest_jats_bytes(xml_phq9, &JatsIngestConfig::default())
        .expect("phq9 ingest")
        .slab;
    let pb = &slab_phq9.bindings()[0];
    assert_eq!(pb.scale_lo, 0);
    assert_eq!(pb.scale_hi, 27);
    assert_eq!(pb.granularity, GRANULARITY_INTEGER);
    assert_eq!(
        pb.items_averaged, 1,
        "9-item PHQ-9 sum score must emit items_averaged = 1, not 9"
    );
}

#[test]
fn regression_p1_9_abbreviations_legend_does_not_override_mean_sd_header() {
    let xml = br#"<article><body>
      <table-wrap>
        <caption><title>Table 1. Outcomes.</title></caption>
        <table>
          <thead><tr><th>Group</th><th>N</th><th>Mean &#x00B1; SD</th></tr></thead>
          <tbody><tr><td>Control</td><td>25</td><td>14.20 &#x00B1; 2.10</td></tr></tbody>
        </table>
        <table-wrap-foot>
          <p>Abbreviations: SD, standard deviation; SE, standard error.</p>
        </table-wrap-foot>
      </table-wrap>
    </body></article>"#;

    let slab = ingest_jats_bytes(xml, &JatsIngestConfig::default())
        .expect("ingest")
        .slab;
    assert_eq!(slab.bindings().len(), 1);
    assert_eq!(
        slab.bindings()[0].disp_kind, DISP_KIND_SD,
        "Abbreviations legend mentioning SE must NOT override explicit Mean +/- SD header"
    );
}

#[test]
fn regression_p2_1_p2_2_p2_3_p3_3_isolation_nesting_eof_and_doctype_hardening() {
    // 1. P2-1: Tables inside <sub-article> and <response> MUST NOT emit TableRec/TableCellRec/TableBindingRec
    let xml_sub_tbl = br#"<article>
      <body><p>Main body paragraph.</p></body>
      <sub-article><body>
        <table-wrap>
          <table>
            <thead><tr><th>Arm</th><th>N</th><th>Mean &#x00B1; SD</th></tr></thead>
            <tbody><tr><td>ReviewArm</td><td>10</td><td>5.00 &#x00B1; 1.00</td></tr></tbody>
          </table>
        </table-wrap>
      </body></sub-article>
      <response><body>
        <table-wrap>
          <table>
            <thead><tr><th>Arm</th><th>N</th><th>Mean &#x00B1; SD</th></tr></thead>
            <tbody><tr><td>ReplyArm</td><td>12</td><td>6.00 &#x00B1; 1.20</td></tr></tbody>
          </table>
        </table-wrap>
      </body></response>
    </article>"#;
    let slab_sub = ingest_jats_bytes(xml_sub_tbl, &JatsIngestConfig::default())
        .expect("sub-article table ingest")
        .slab;
    assert!(
        slab_sub.tables().is_empty(),
        "tables inside <sub-article>/<response> must be isolated"
    );
    assert!(slab_sub.cells().is_empty());
    assert!(slab_sub.bindings().is_empty());

    // 2. P2-2: Nested <table-wrap> preserves BOTH tables with disjoint contiguous cell slices
    let xml_nested = br#"<article><body>
      <table-wrap id="outer">
        <caption><title>Outer Table</title></caption>
        <table>
          <thead><tr><th>Arm</th><th>Mean &#x00B1; SD</th></tr></thead>
          <tbody><tr><td>OuterArm</td><td>10.0 &#x00B1; 2.0</td></tr></tbody>
        </table>
        <table-wrap id="inner">
          <caption><title>Inner Table</title></caption>
          <table>
            <thead><tr><th>Arm</th><th>Mean &#x00B1; SD</th></tr></thead>
            <tbody><tr><td>InnerArm</td><td>20.0 &#x00B1; 3.0</td></tr></tbody>
          </table>
        </table-wrap>
      </table-wrap>
    </body></article>"#;
    let slab_nested = ingest_jats_bytes(xml_nested, &JatsIngestConfig::default())
        .expect("nested table-wrap")
        .slab;
    assert_eq!(slab_nested.tables().len(), 2);
    assert_eq!(slab_nested.bindings().len(), 2);
    let t0 = &slab_nested.tables()[0];
    let t1 = &slab_nested.tables()[1];
    assert!(t0.cell_end <= t1.cell_start);

    // 3. P2-3: Truncated XML with unclosed tags at EOF -> Err(MalformedXml)
    let truncated = br#"<article><body><p>Unclosed paragraph"#;
    let err_eof = ingest_jats_bytes(truncated, &JatsIngestConfig::default()).unwrap_err();
    assert!(
        matches!(err_eof, JatsIngestError::MalformedXml(_)),
        "expected MalformedXml on truncated XML at EOF, got {err_eof:?}"
    );

    // 4. P3-3: Lowercase `<!doctype`, external-URL/SYSTEM DTD (even if reject_all_doctype=false), and custom `&evil;` in attribute
    let lower_dt = br#"<!doctype html><article><body><p>hi</p></body></article>"#;
    let err_dt = ingest_jats_bytes(lower_dt, &JatsIngestConfig::default()).unwrap_err();
    assert!(
        matches!(err_dt, JatsIngestError::UnsafeDtdOrEntity(_)),
        "expected UnsafeDtdOrEntity for lowercase <!doctype, got {err_dt:?}"
    );

    let public_dt = br#"<!DOCTYPE article PUBLIC "-//NLM//DTD JATS v1.2//EN" "jats.dtd"><article><body><p>hi</p></body></article>"#;
    let err_pub_default = ingest_jats_bytes(public_dt, &JatsIngestConfig::default()).unwrap_err();
    assert!(
        matches!(err_pub_default, JatsIngestError::UnsafeDtdOrEntity(_)),
        "expected UnsafeDtdOrEntity for PUBLIC DTD under default reject_all_doctype=true, got {err_pub_default:?}"
    );

    let cfg_allow_dt = JatsIngestConfig {
        reject_all_doctype: false,
        ..JatsIngestConfig::default()
    };
    let public_url_dt = br#"<!DOCTYPE article PUBLIC "-//NLM//DTD JATS v1.2//EN" "http://evil.example/jats.dtd"><article><body><p>hi</p></body></article>"#;
    let err_pub_url = ingest_jats_bytes(public_url_dt, &cfg_allow_dt).unwrap_err();
    assert!(
        matches!(err_pub_url, JatsIngestError::UnsafeDtdOrEntity(_)),
        "expected UnsafeDtdOrEntity for external URL PUBLIC DTD even when reject_all_doctype=false, got {err_pub_url:?}"
    );

    let attr_ent = br#"<article><body id="&evil_attr;"><p>hi</p></body></article>"#;
    let err_attr = ingest_jats_bytes(attr_ent, &JatsIngestConfig::default()).unwrap_err();
    assert!(
        matches!(err_attr, JatsIngestError::UnsafeDtdOrEntity(_)),
        "expected UnsafeDtdOrEntity for unknown entity in attribute value, got {err_attr:?}"
    );

    // 5. P3-5: Table cell numbers are NOT double-tokenized into slab.numbers
    let xml_nodup = br#"<article><body>
      <table-wrap>
        <table>
          <thead><tr><th>Group</th><th>Mean</th></tr></thead>
          <tbody><tr><td>A</td><td>17.42</td></tr></tbody>
        </table>
      </table-wrap>
    </body></article>"#;
    let slab_nodup = ingest_jats_bytes(xml_nodup, &JatsIngestConfig::default())
        .expect("nodup")
        .slab;
    let count_1742 = slab_nodup
        .numbers()
        .iter()
        .filter(|n| n.mantissa_i128() == 1742 && n.scale == -2)
        .count();
    assert_eq!(
        count_1742, 1,
        "table cell number 17.42 must appear once (cell-scoped), not duplicated as prose"
    );
}

#[test]
fn oracle_jats_pmc_article_meta_extraction_and_doctype_hardening() {
    let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE article PUBLIC "-//NLM//DTD JATS (Z39.96) Journal Archiving and Interchange DTD v1.3 20210610//EN" "JATS-archivearticle1-3.dtd">
<article article-type="research-article">
  <front>
    <article-meta>
      <article-id pub-id-type="pmid">38123456</article-id>
      <article-id pub-id-type="pmc">PMC10987654</article-id>
      <article-id pub-id-type="doi">10.1000/nomad.2024.001</article-id>
      <title-group>
        <article-title>Single-Pass Extraction of <italic>In Vivo</italic> R<sup>2</sup> Metrics</article-title>
      </title-group>
      <contrib-group>
        <contrib contrib-type="author">
          <contrib-id contrib-id-type="orcid">https://orcid.org/0000-0001-2345-6789</contrib-id>
          <name>
            <surname>Curie</surname>
            <given-names>Marie S.</given-names>
          </name>
        </contrib>
        <contrib contrib-type="author">
          <name>
            <surname>Noether</surname>
            <given-names>Emmy</given-names>
          </name>
        </contrib>
        <contrib contrib-type="editor">
          <name>
            <surname>HandlingEditor</surname>
            <given-names>Excluded</given-names>
          </name>
        </contrib>
      </contrib-group>
      <pub-date pub-type="collection">
        <year>2024</year>
      </pub-date>
      <pub-date pub-type="ppub">
        <year>2024</year>
        <month>06</month>
      </pub-date>
      <pub-date pub-type="epub">
        <year>2024</year>
        <month>04</month>
        <day>17</day>
      </pub-date>
      <history>
        <date date-type="received">
          <year>2023</year>
          <month>11</month>
          <day>05</day>
        </date>
        <date date-type="accepted">
          <year>2024</year>
          <month>03</month>
          <day>19</day>
        </date>
      </history>
      <funding-group>
        <award-group>
          <funding-source>
            <institution-wrap>
              <institution>National Institutes of Health</institution>
              <institution-id institution-id-type="FundRef">http://dx.doi.org/10.13039/100000002</institution-id>
            </institution-wrap>
          </funding-source>
          <award-id>R01GM123456</award-id>
          <award-id>U54CA654321</award-id>
        </award-group>
        <award-group>
          <funding-source>Wellcome Trust</funding-source>
          <funding-source>MRC</funding-source>
          <award-id>WT-998877</award-id>
        </award-group>
      </funding-group>
    </article-meta>
  </front>
  <body>
    <p>Main body paragraph with t(24) = 2.50, p = 0.020.</p>
  </body>
  <back>
    <ref-list>
      <ref id="r1">
        <element-citation>
          <article-title>Cited Reference Title Must Not Overwrite</article-title>
          <pub-id pub-id-type="doi">10.9999/cited.ref</pub-id>
          <pub-id pub-id-type="pmid">11111111</pub-id>
        </element-citation>
      </ref>
    </ref-list>
  </back>
  <sub-article article-type="reviewer-report">
    <front-stub>
      <article-meta>
        <article-id pub-id-type="doi">10.9999/subarticle.doi</article-id>
      </article-meta>
    </front-stub>
    <body><p>Reviewer note.</p></body>
  </sub-article>
</article>"#;

    let cfg_pmc = JatsIngestConfig {
        reject_all_doctype: false,
        ..JatsIngestConfig::default()
    };
    let out = ingest_jats_bytes(xml, &cfg_pmc).expect("standard NLM JATS DOCTYPE must be accepted when reject_all_doctype=false");
    let meta = &out.article_meta;

    assert_eq!(meta.pmcid.as_deref(), Some("PMC10987654"));
    assert_eq!(meta.pmid.as_deref(), Some("38123456"));
    assert_eq!(meta.doi.as_deref(), Some("10.1000/nomad.2024.001"));
    assert_eq!(
        meta.title.as_deref(),
        Some("Single-Pass Extraction of In Vivo R^2 Metrics")
    );
    assert_eq!(meta.submission_date_yyyymmdd, Some(2023_1105));
    assert_eq!(meta.pub_date_yyyymmdd, Some(2024_0417));
    assert_eq!(
        meta.authors,
        vec![
            JatsAuthor {
                surname: "Curie".to_owned(),
                given_names: "Marie S.".to_owned(),
                orcid: "https://orcid.org/0000-0001-2345-6789".to_owned(),
            },
            JatsAuthor {
                surname: "Noether".to_owned(),
                given_names: "Emmy".to_owned(),
                orcid: String::new(),
            },
        ]
    );
    assert_eq!(
        meta.grants,
        vec![
            JatsGrant {
                funder: "National Institutes of Health".to_owned(),
                award_id: "R01GM123456".to_owned(),
            },
            JatsGrant {
                funder: "National Institutes of Health".to_owned(),
                award_id: "U54CA654321".to_owned(),
            },
            JatsGrant {
                funder: "Wellcome Trust; MRC".to_owned(),
                award_id: "WT-998877".to_owned(),
            },
        ]
    );

    // Accepted-date fallback when no received date is present, with default month=1 / day=1
    let xml_fallback = br#"<article><front><article-meta>
      <pub-date pub-type="collection"><year>2022</year></pub-date>
      <history><date date-type="accepted"><year>2021</year><month>09</month></date></history>
    </article-meta></front><body><p>Body.</p></body></article>"#;
    let out_fb = ingest_jats_bytes(xml_fallback, &cfg_pmc).expect("fallback meta");
    assert_eq!(out_fb.article_meta.submission_date_yyyymmdd, Some(2021_0901));
    assert_eq!(out_fb.article_meta.pub_date_yyyymmdd, Some(2022_0101));

    // Hostile DOCTYPE payloads MUST STILL be rejected even with reject_all_doctype = false!
    let hostile_cases: &[&[u8]] = &[
        br#"<!DOCTYPE article [ <!ENTITY x "boom"> ]><article><body><p>&x;</p></body></article>"#,
        br#"<!DOCTYPE article [ <!ELEMENT p (#PCDATA)> ]><article><body><p>hi</p></body></article>"#,
        br#"<!DOCTYPE article SYSTEM "local.dtd"><article><body><p>hi</p></body></article>"#,
        br#"<!DOCTYPE article PUBLIC "-//NLM//DTD JATS//EN" "http://evil.invalid/a.dtd"><article><body><p>hi</p></body></article>"#,
        br#"<!DOCTYPE article PUBLIC "-//NLM//DTD JATS//EN" "https://evil.invalid/a.dtd"><article><body><p>hi</p></body></article>"#,
        br#"<!DOCTYPE article PUBLIC "-//NLM//DTD JATS//EN" "file:///etc/passwd"><article><body><p>hi</p></body></article>"#,
        br#"<!DOCTYPE article PUBLIC "-//NLM//DTD JATS//EN" "JATS-archivearticle1-3.dtd"><article><body><p>&custom_ent;</p></body></article>"#,
    ];
    for (idx, payload) in hostile_cases.iter().enumerate() {
        let err = ingest_jats_bytes(payload, &cfg_pmc).unwrap_err();
        assert!(
            matches!(err, JatsIngestError::UnsafeDtdOrEntity(_)),
            "hostile case {idx} must be rejected with UnsafeDtdOrEntity, got {err:?}"
        );
    }
}
