//! Wave 5 / M9 Direct Oracles for `nomad stream`, `nomad reduce`, pure-Rust PMC `.tar.gz`
//! bundle co-processing, binary `.nssig.zst` shard reduction, and the `PORT` diagonal-reliability
//! CLI guard.

use std::fs::{self, File};
use std::io::{BufReader, Read as _, Write as _};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use flate2::Compression;
use flate2::write::GzEncoder;
use ns_audit::corpus_reuse::decode_reuse_shard_stream;
use ns_audit::prng::engines::{StreamDist, generate_stream};
use ns_core::ids::PrngEngineId;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn unique_temp_dir(tag: &str) -> Result<PathBuf, std::io::Error> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!(
        "ns_cli_m9_{tag}_{}_{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

// ============================================================================
// Pure-Rust TAR.GZ & Synthetic Raster PDF Fixture Builders
// ============================================================================

fn build_tar_gz(entries: &[(&str, &[u8])]) -> Result<Vec<u8>, std::io::Error> {
    let mut tar = Vec::new();
    for &(name, data) in entries {
        let mut hdr = [0u8; 512];
        let nb = name.as_bytes();
        let nlen = nb.len().min(100);
        hdr[..nlen].copy_from_slice(&nb[..nlen]);
        hdr[100..107].copy_from_slice(b"0000644");
        hdr[108..115].copy_from_slice(b"0000000");
        hdr[116..123].copy_from_slice(b"0000000");
        let sz_oct = format!("{:011o}", data.len());
        hdr[124..135].copy_from_slice(sz_oct.as_bytes());
        hdr[136..147].copy_from_slice(b"00000000000");
        for slot in &mut hdr[148..156] {
            *slot = b' ';
        }
        hdr[156] = b'0';
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");
        let csum: u64 = hdr.iter().map(|&b| u64::from(b)).sum();
        let csum_str = format!("{csum:06o}\0 ");
        hdr[148..156].copy_from_slice(csum_str.as_bytes());

        tar.extend_from_slice(&hdr);
        tar.extend_from_slice(data);
        let rem = data.len() % 512;
        if rem != 0 {
            tar.resize(tar.len() + (512 - rem), 0);
        }
    }
    tar.resize(tar.len() + 1024, 0);

    let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
    enc.write_all(&tar)?;
    enc.finish()
}

fn zlib_store_compress(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len() + 16);
    out.push(0x78);
    out.push(0x01);

    let mut pos = 0usize;
    while pos < raw.len() {
        let chunk_len = (raw.len() - pos).min(65_535);
        let is_final = pos + chunk_len >= raw.len();
        out.push(u8::from(is_final));
        let len_u16 = chunk_len as u16;
        out.extend_from_slice(&len_u16.to_le_bytes());
        out.extend_from_slice(&(!len_u16).to_le_bytes());
        out.extend_from_slice(&raw[pos..pos + chunk_len]);
        pos += chunk_len;
    }

    let mut s1 = 1u32;
    let mut s2 = 0u32;
    for &b in raw {
        s1 = (s1 + u32::from(b)) % 65_521;
        s2 = (s2 + s1) % 65_521;
    }
    let adler = (s2 << 16) | s1;
    out.extend_from_slice(&adler.to_be_bytes());
    out
}

fn generate_noisy_micrograph_64x64_rgb() -> Vec<u8> {
    let mut rgb = Vec::with_capacity(64 * 64 * 3);
    let mut rng: u32 = 0x9E37_79B9;
    for y in 0..64u32 {
        for x in 0..64u32 {
            rng = rng.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let n1 = (rng >> 24) as i32;
            rng = rng.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let n2 = (rng >> 24) as i32;
            let struct_val = (((x * 3 + y * 2) as i32) + ((x ^ y) as i32 * 2)) % 180;
            let r = ((struct_val + n1) / 2).clamp(24, 236) as u8;
            let g = ((struct_val + n2) / 2).clamp(24, 236) as u8;
            let b = ((struct_val + ((n1 + n2) / 2)) / 2).clamp(24, 236) as u8;
            rgb.extend_from_slice(&[r, g, b]);
        }
    }
    rgb
}

fn mirror_rgb_horizontal(rgb: &[u8], w: usize, h: usize) -> Vec<u8> {
    let mut out = vec![0u8; w * h * 3];
    for y in 0..h {
        for x in 0..w {
            let src = (y * w + (w - 1 - x)) * 3;
            let dst = (y * w + x) * 3;
            out[dst..dst + 3].copy_from_slice(&rgb[src..src + 3]);
        }
    }
    out
}

fn build_raster_pdf_with_rgb64(title_line: &str, rgb64: &[u8]) -> Vec<u8> {
    let flate_stream = zlib_store_compress(rgb64);
    let content = format!(
        "BT /F1 12 Tf 50 700 Td ({title_line}) Tj ET\n\
         q 200 0 0 200 72 400 cm /Im1 Do Q\n"
    );

    let mut objects: Vec<(u32, Vec<u8>)> = Vec::new();
    objects.push((1, b"<< /Type /Catalog /Pages 2 0 R >>".to_vec()));
    objects.push((2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec()));
    objects.push((
        3,
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] \
          /Resources << /Font << /F1 5 0 R >> /XObject << /Im1 4 0 R >> >> /Contents 6 0 R >>"
            .to_vec(),
    ));

    let mut o4 = format!(
        "<< /Type /XObject /Subtype /Image /Width 64 /Height 64 \
         /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /FlateDecode /Length {} >>\nstream\n",
        flate_stream.len()
    )
    .into_bytes();
    o4.extend_from_slice(&flate_stream);
    o4.extend_from_slice(b"\nendstream");
    objects.push((4, o4));

    objects.push((
        5,
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_vec(),
    ));

    let mut o6 = format!("<< /Length {} >>\nstream\n", content.len()).into_bytes();
    o6.extend_from_slice(content.as_bytes());
    o6.extend_from_slice(b"\nendstream");
    objects.push((6, o6));

    let mut out = b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n".to_vec();
    let max_id = objects.iter().map(|(id, _)| *id).max().unwrap_or(0);
    let mut offsets = vec![0usize; (max_id + 1) as usize];
    for (id, body) in &objects {
        offsets[*id as usize] = out.len();
        out.extend_from_slice(format!("{id} 0 obj\n").as_bytes());
        out.extend_from_slice(body);
        out.extend_from_slice(b"\nendobj\n");
    }
    let xref_pos = out.len();
    out.extend_from_slice(format!("xref\n0 {}\n0000000000 65535 f \n", max_id + 1).as_bytes());
    for off in offsets.iter().skip(1) {
        out.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }
    out.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n",
            max_id + 1
        )
        .as_bytes(),
    );
    out
}

fn build_text_pdf(line: &str) -> Vec<u8> {
    let content = format!("BT /F1 12 Tf 50 700 Td ({line}) Tj ET\n");
    let mut o5 = format!("<< /Length {} >>\nstream\n", content.len()).into_bytes();
    o5.extend_from_slice(content.as_bytes());
    o5.extend_from_slice(b"\nendstream");
    let objects: Vec<(u32, Vec<u8>)> = vec![
        (1, b"<< /Type /Catalog /Pages 2 0 R >>".to_vec()),
        (2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec()),
        (
            3,
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] \
              /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>"
                .to_vec(),
        ),
        (
            4,
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_vec(),
        ),
        (5, o5),
    ];

    let mut out = b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n".to_vec();
    let max_id = objects.iter().map(|(id, _)| *id).max().unwrap_or(0);
    let mut offsets = vec![0usize; (max_id + 1) as usize];
    for (id, body) in &objects {
        offsets[*id as usize] = out.len();
        out.extend_from_slice(format!("{id} 0 obj\n").as_bytes());
        out.extend_from_slice(body);
        out.extend_from_slice(b"\nendobj\n");
    }
    let xref_pos = out.len();
    out.extend_from_slice(format!("xref\n0 {}\n0000000000 65535 f \n", max_id + 1).as_bytes());
    for off in offsets.iter().skip(1) {
        out.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }
    out.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n",
            max_id + 1
        )
        .as_bytes(),
    );
    out
}

fn parse_ndjson_lines(raw: &str) -> Result<Vec<serde_json::Value>, serde_json::Error> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        out.push(serde_json::from_str(trimmed)?);
    }
    Ok(out)
}

fn read_zstd_to_string(path: &std::path::Path) -> Result<String, Box<dyn std::error::Error>> {
    let file = File::open(path)?;
    let mut dec = zstd::stream::read::Decoder::new(BufReader::new(file))?;
    let mut out = String::new();
    dec.read_to_string(&mut out)?;
    Ok(out)
}

// ============================================================================
// Oracle 1: End-to-End PMC `.tar.gz` Bundle (JATS + PDF + Seeded PRNG CSV)
// ============================================================================

#[test]
fn oracle_stream_pmc_targz_bundle_jats_pdf_csv_end_to_end() -> TestResult {
    let dir = unique_temp_dir("pmc_bundle_e2e")?;
    let reg_dir = dir.join("registries");
    let nomad_bin = env!("CARGO_BIN_EXE_nomad");

    // 1. Build offline retraction registry with retraction date 2020-01-15 (BEFORE JATS 2024-06-01)
    let rw_csv = dir.join("rw.csv");
    fs::write(
        &rw_csv,
        "OriginalPaperDOI,RetractionDate,OriginalPaperDate,RetractionNature,Reason,OriginalPaperPubMedID\n\
         10.1234/retracted.demo,2020-01-15,2018-06-01,Retraction,+Fabrication,12345678\n",
    )?;
    let sync_out = Command::new(nomad_bin)
        .args([
            "sync",
            "--registry-dir",
            reg_dir.to_str().ok_or("utf8 reg_dir")?,
            "--retraction-watch",
            rw_csv.to_str().ok_or("utf8 rw_csv")?,
        ])
        .output()?;
    assert!(
        sync_out.status.success(),
        "nomad sync failed: {}",
        String::from_utf8_lossy(&sync_out.stderr)
    );

    // 2. Build JATS .nxml with real NLM DOCTYPE, received=2024-06-01, NIH R01MH123456, and retracted ref
    let jats_nxml = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE article PUBLIC "-//NLM//DTD JATS (Z39.96) Journal Archiving and Interchange DTD v1.2 20190208//EN" "JATS-archivearticle1.dtd">
<article article-type="research-article">
  <front>
    <article-meta>
      <article-id pub-id-type="pmc">PMC7777777</article-id>
      <article-id pub-id-type="pmid">38123456</article-id>
      <article-id pub-id-type="doi">10.5555/demo.2024.001</article-id>
      <title-group>
        <article-title>End-to-End PMC Bundle Co-Processing Verification Study</article-title>
      </title-group>
      <contrib-group>
        <contrib contrib-type="author">
          <name><surname>Curie</surname><given-names>Marie</given-names></name>
        </contrib>
      </contrib-group>
      <pub-date pub-type="epub"><year>2024</year><month>9</month><day>15</day></pub-date>
      <history>
        <date date-type="received"><year>2024</year><month>6</month><day>1</day></date>
      </history>
      <funding-group>
        <award-group>
          <funding-source>National Institutes of Health</funding-source>
          <award-id>R01MH123456</award-id>
        </award-group>
      </funding-group>
    </article-meta>
  </front>
  <body>
    <p>Previous experimental measurements demonstrated strong baseline consistency across cohorts [1].</p>
  </body>
  <back>
    <ref-list>
      <ref id="r1">
        <element-citation publication-type="journal">
          <person-group person-group-type="author">
            <name><surname>Doe</surname><given-names>John</given-names></name>
          </person-group>
          <year>2018</year>
          <article-title>Earlier experimental cohort</article-title>
          <pub-id pub-id-type="doi">10.1234/retracted.demo</pub-id>
        </element-citation>
      </ref>
    </ref-list>
  </back>
</article>"#;

    // 3. Build 64x64 noisy RGB Flate PDF
    let rgb64 = generate_noisy_micrograph_64x64_rgb();
    let pdf_bytes = build_raster_pdf_with_rgb64(
        "End-to-End PMC Bundle Co-Processing Verification Study",
        &rgb64,
    );

    // 4. Build 16-row seeded PRNG CSV supplement (mt19937, seed 42, Uniform)
    let prng_vals = generate_stream(PrngEngineId::PythonMt19937BoxMuller, StreamDist::Uniform, 42, 16)
        .map_err(|e| format!("generate_stream failed: {e}"))?;
    let mut csv_buf = String::from("sample_id,measurement\n");
    for (idx, val) in prng_vals.iter().enumerate() {
        csv_buf.push_str(&format!("S{:02},{val:.6}\n", idx + 1));
    }

    // 5. Pack into valid `.tar.gz` PMC bundle
    let bundle_path = dir.join("PMC7777777.tar.gz");
    let targz = build_tar_gz(&[
        ("PMC7777777/PMC7777777.nxml", jats_nxml.as_bytes()),
        ("PMC7777777/PMC7777777.pdf", &pdf_bytes),
        ("PMC7777777/supp_data.csv", csv_buf.as_bytes()),
    ])?;
    fs::write(&bundle_path, &targz)?;

    // 6. Execute `nomad stream` with `.ndjson.zst`, `.nssig.zst`, and `meta.ndjson`
    let findings_path = dir.join("out.ndjson.zst");
    let sig_path = dir.join("sig.nssig.zst");
    let meta_path = dir.join("meta.ndjson");

    let out = Command::new(nomad_bin)
        .args([
            "stream",
            bundle_path.to_str().ok_or("utf8 bundle_path")?,
            "--registry-dir",
            reg_dir.to_str().ok_or("utf8 reg_dir")?,
            "--findings-out",
            findings_path.to_str().ok_or("utf8 findings_path")?,
            "--signatures-out",
            sig_path.to_str().ok_or("utf8 sig_path")?,
            "--meta-out",
            meta_path.to_str().ok_or("utf8 meta_path")?,
        ])
        .output()?;
    assert!(
        out.status.success(),
        "nomad stream failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 7. Verify decompressed findings NDJSON
    let findings_raw = read_zstd_to_string(&findings_path)?;
    let findings = parse_ndjson_lines(&findings_raw)?;

    let has_class0_retraction = findings.iter().any(|f| {
        f["detector_name"].as_str() == Some("ref_retraction")
            && f["epistemic_class"].as_u64() == Some(0)
            && f["verdict_name"].as_str() == Some("Inconsistent")
    });
    assert!(
        has_class0_retraction,
        "expected Class 0 ref_retraction upgraded via JATS submission date 20240601: {findings:?}"
    );

    let has_class0_prng = findings.iter().any(|f| {
        f["detector_name"].as_str() == Some("prng_seed_match")
            && f["epistemic_class"].as_u64() == Some(0)
            && f["verdict_name"].as_str() == Some("Inconsistent")
    });
    assert!(
        has_class0_prng,
        "expected Class 0 prng_seed_match from CSV supplement: {findings:?}"
    );

    // 8. Verify meta.ndjson
    let meta_raw = fs::read_to_string(&meta_path)?;
    let metas = parse_ndjson_lines(&meta_raw)?;
    assert_eq!(metas.len(), 1, "expected 1 metadata line: {metas:?}");
    let m = &metas[0];
    assert_eq!(m["pmcid"].as_str(), Some("PMC7777777"));
    assert_eq!(m["submission_date"].as_u64(), Some(20240601));
    assert_eq!(m["has_jats"].as_bool(), Some(true));
    assert_eq!(m["has_pdf"].as_bool(), Some(true));
    assert_eq!(m["tabular_count"].as_u64(), Some(1));
    assert!(m["rasters_analyzed"].as_u64().unwrap_or(0) >= 1);
    assert!(m["error"].is_null(), "unexpected meta error: {m:?}");
    let grants = m["grants"].as_array().ok_or("grants must be array")?;
    assert!(
        grants
            .iter()
            .any(|g| g["award_id"].as_str() == Some("R01MH123456")),
        "expected R01MH123456 grant in meta.ndjson: {grants:?}"
    );

    // 9. Verify binary `.nssig.zst` signature shard decodes cleanly with panel signatures present
    let sig_file = File::open(&sig_path)?;
    let shard_records = decode_reuse_shard_stream(BufReader::new(sig_file))?;
    assert_eq!(shard_records.len(), 1);
    assert!(
        !shard_records[0].entry.panel_signatures.is_empty(),
        "expected raster panel_signatures in .nssig.zst shard"
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

// ============================================================================
// Oracle 2: Two Independent `nomad stream` Shards -> `nomad reduce` Cross-Paper Reuse
// ============================================================================

#[test]
fn oracle_stream_two_shards_and_reduce_cross_paper_raster_reuse() -> TestResult {
    let dir = unique_temp_dir("stream_reduce_raster")?;
    let nomad_bin = env!("CARGO_BIN_EXE_nomad");

    let img_a = generate_noisy_micrograph_64x64_rgb();
    let img_b = mirror_rgb_horizontal(&img_a, 64, 64);

    let pdf_a = build_raster_pdf_with_rgb64(
        "Marine Diatom Frustule Microstructure and Silicate Deposition Across Pelagic Zones",
        &img_a,
    );
    let pdf_b = build_raster_pdf_with_rgb64(
        "Ceramic Matrix Composite Fracture Toughness Under High Temperature Thermal Cycling",
        &img_b,
    );

    let bundle_a = dir.join("bundle_a.tar.gz");
    let bundle_b = dir.join("bundle_b.tar.gz");
    fs::write(&bundle_a, build_tar_gz(&[("bundle_a/paper_a.pdf", &pdf_a)])?)?;
    fs::write(&bundle_b, build_tar_gz(&[("bundle_b/paper_b.pdf", &pdf_b)])?)?;

    let shard_a = dir.join("shard_a.nssig.zst");
    let shard_b = dir.join("shard_b.nssig.zst");
    let f_a = dir.join("f_a.ndjson");
    let f_b = dir.join("f_b.ndjson");

    let out_a = Command::new(nomad_bin)
        .args([
            "stream",
            bundle_a.to_str().ok_or("utf8 bundle_a")?,
            "--findings-out",
            f_a.to_str().ok_or("utf8 f_a")?,
            "--signatures-out",
            shard_a.to_str().ok_or("utf8 shard_a")?,
        ])
        .output()?;
    assert!(
        out_a.status.success(),
        "stream A failed: {}",
        String::from_utf8_lossy(&out_a.stderr)
    );

    let out_b = Command::new(nomad_bin)
        .args([
            "stream",
            bundle_b.to_str().ok_or("utf8 bundle_b")?,
            "--findings-out",
            f_b.to_str().ok_or("utf8 f_b")?,
            "--signatures-out",
            shard_b.to_str().ok_or("utf8 shard_b")?,
        ])
        .output()?;
    assert!(
        out_b.status.success(),
        "stream B failed: {}",
        String::from_utf8_lossy(&out_b.stderr)
    );

    let reduced_path = dir.join("reduced.ndjson");
    let red_out = Command::new(nomad_bin)
        .args([
            "reduce",
            shard_a.to_str().ok_or("utf8 shard_a")?,
            shard_b.to_str().ok_or("utf8 shard_b")?,
            "--findings-out",
            reduced_path.to_str().ok_or("utf8 reduced_path")?,
        ])
        .output()?;
    assert!(
        red_out.status.success(),
        "nomad reduce failed: {}",
        String::from_utf8_lossy(&red_out.stderr)
    );

    let reduced_raw = fs::read_to_string(&reduced_path)?;
    let reduced = parse_ndjson_lines(&reduced_raw)?;
    let hit = reduced.iter().find(|f| {
        f["detector_id"].as_u64() == Some(700)
            && f["detector_name"].as_str() == Some("raster_panel_duplication")
            && f["scope_kind"].as_str() == Some("Collection")
            && f["verdict_name"].as_str() == Some("Inconsistent")
    });
    let hit = hit.ok_or_else(|| {
        format!("expected raster_panel_duplication (700, Collection) in reduced.ndjson: {reduced:?}")
    })?;

    let doc_label = hit["doc_label"].as_str().unwrap_or("");
    assert!(
        doc_label.contains("bundle_a.tar.gz")
            && doc_label.contains("bundle_b.tar.gz")
            && doc_label.contains("<->"),
        "expected doc_label linking bundle_a <-> bundle_b: {doc_label:?}"
    );
    let summary = hit["summary"].as_str().unwrap_or("");
    assert!(
        summary.contains("flipH"),
        "expected flipH transform in reduced summary: {summary:?}"
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

// ============================================================================
// Oracle 3: `--stdin` Manifest Streaming + Corrupt Member Isolation
// ============================================================================

#[test]
fn oracle_stream_manifest_stdin_corrupt_member_isolation() -> TestResult {
    let dir = unique_temp_dir("stdin_corrupt_isolation")?;
    let nomad_bin = env!("CARGO_BIN_EXE_nomad");

    let corrupt_path = dir.join("corrupt_archive.tar.gz");
    fs::write(&corrupt_path, b"\x1F\x8B\x08\x00NOT_A_VALID_GZIP_STREAM_GARBAGE")?;

    let valid_pdf_path = dir.join("valid_nhst.pdf");
    let pdf_bytes = build_text_pdf("Results showed a significant difference t(28) = 1.45, p = .012.");
    fs::write(&valid_pdf_path, &pdf_bytes)?;

    let findings_path = dir.join("findings.ndjson");
    let meta_path = dir.join("meta.ndjson");

    let mut child = Command::new(nomad_bin)
        .args([
            "stream",
            "--stdin",
            "--batch-size",
            "1",
            "--findings-out",
            findings_path.to_str().ok_or("utf8 findings_path")?,
            "--meta-out",
            meta_path.to_str().ok_or("utf8 meta_path")?,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    {
        let mut stdin = child.stdin.take().ok_or("missing child stdin")?;
        writeln!(stdin, "{}", corrupt_path.display())?;
        writeln!(stdin, "{}", valid_pdf_path.display())?;
        stdin.flush()?;
    }

    let output = child.wait_with_output()?;
    assert!(
        output.status.success(),
        "nomad stream --stdin must exit 0 despite corrupt archive: stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );

    let metas = parse_ndjson_lines(&fs::read_to_string(&meta_path)?)?;
    assert_eq!(metas.len(), 2, "expected 2 metadata records: {metas:?}");

    let corrupt_meta = metas
        .iter()
        .find(|m| m["bundle_label"].as_str() == Some("corrupt_archive.tar.gz"))
        .ok_or("missing corrupt_archive.tar.gz meta record")?;
    assert!(
        corrupt_meta["error"].as_str().is_some_and(|e| !e.is_empty()),
        "corrupt archive must record non-empty error in meta_out: {corrupt_meta:?}"
    );

    let valid_meta = metas
        .iter()
        .find(|m| m["bundle_label"].as_str() == Some("valid_nhst.pdf"))
        .ok_or("missing valid_nhst.pdf meta record")?;
    assert!(
        valid_meta["error"].is_null() && valid_meta["has_pdf"].as_bool() == Some(true),
        "valid PDF must succeed cleanly after corrupt archive: {valid_meta:?}"
    );

    let findings = parse_ndjson_lines(&fs::read_to_string(&findings_path)?)?;
    let has_nhst_hit = findings.iter().any(|f| {
        f["detector_name"].as_str() == Some("stat_nhst")
            && f["verdict_name"].as_str() == Some("Inconsistent")
    });
    assert!(
        has_nhst_hit,
        "valid PDF must still be audited and emit stat_nhst finding: {findings:?}"
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

// ============================================================================
// Oracle 4: Pre-PMC `PORT` Diagonal-Reliability CLI Guard
// ============================================================================

#[test]
fn oracle_port_diagonal_reliability_guard_suppresses_cronbach_alpha_tables() -> TestResult {
    let dir = unique_temp_dir("port_diag_rel_guard")?;
    let nomad_bin = env!("CARGO_BIN_EXE_nomad");

    // 1. Diagonal reliability values directly in cells (0.84, 0.78, 0.81) with non-PSD off-diagonals
    let diag_vals_xml = dir.join("diag_vals.nxml");
    fs::write(
        &diag_vals_xml,
        r#"<?xml version="1.0" encoding="UTF-8"?>
<article>
  <body>
    <table-wrap id="t1">
      <caption><title>Table 1. Pearson correlation matrix among study constructs.</title></caption>
      <table>
        <thead>
          <tr><th>Construct</th><th>1</th><th>2</th><th>3</th></tr>
        </thead>
        <tbody>
          <tr><td>1. Trust</td><td>0.84</td><td>0.90</td><td>0.90</td></tr>
          <tr><td>2. Affect</td><td>0.90</td><td>0.78</td><td>-0.50</td></tr>
          <tr><td>3. Intent</td><td>0.90</td><td>-0.50</td><td>0.81</td></tr>
        </tbody>
      </table>
    </table-wrap>
  </body>
</article>"#,
    )?;

    // 2. Standard 1.00 diagonal BUT caption explicitly says reliability/alpha on the diagonal
    let diag_caption_xml = dir.join("diag_caption.nxml");
    fs::write(
        &diag_caption_xml,
        r#"<?xml version="1.0" encoding="UTF-8"?>
<article>
  <body>
    <table-wrap id="t1">
      <caption><title>Table 1. Intercorrelations with Cronbach's alpha reliability on the diagonal.</title></caption>
      <table>
        <thead>
          <tr><th>Construct</th><th>1</th><th>2</th><th>3</th></tr>
        </thead>
        <tbody>
          <tr><td>1. Trust</td><td>1.00</td><td>0.90</td><td>0.90</td></tr>
          <tr><td>2. Affect</td><td>0.90</td><td>1.00</td><td>-0.50</td></tr>
          <tr><td>3. Intent</td><td>0.90</td><td>-0.50</td><td>1.00</td></tr>
        </tbody>
      </table>
    </table-wrap>
  </body>
</article>"#,
    )?;

    // 3. True impossible Pearson correlation matrix (1.00 diagonal, no reliability cue) -> MUST fire Class 1
    let true_port_xml = dir.join("true_port.nxml");
    fs::write(
        &true_port_xml,
        r#"<?xml version="1.0" encoding="UTF-8"?>
<article>
  <body>
    <table-wrap id="t1">
      <caption><title>Table 1. Pearson correlation matrix among study variables.</title></caption>
      <table>
        <thead>
          <tr><th>Variable</th><th>1</th><th>2</th><th>3</th></tr>
        </thead>
        <tbody>
          <tr><td>1. X</td><td>1.00</td><td>0.90</td><td>0.90</td></tr>
          <tr><td>2. Y</td><td>0.90</td><td>1.00</td><td>-0.50</td></tr>
          <tr><td>3. Z</td><td>0.90</td><td>-0.50</td><td>1.00</td></tr>
        </tbody>
      </table>
    </table-wrap>
  </body>
</article>"#,
    )?;

    let findings_path = dir.join("port_findings.ndjson");
    let out = Command::new(nomad_bin)
        .args([
            "stream",
            diag_vals_xml.to_str().ok_or("utf8 diag_vals_xml")?,
            diag_caption_xml.to_str().ok_or("utf8 diag_caption_xml")?,
            true_port_xml.to_str().ok_or("utf8 true_port_xml")?,
            "--findings-out",
            findings_path.to_str().ok_or("utf8 findings_path")?,
        ])
        .output()?;
    assert!(
        out.status.success(),
        "nomad stream failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let findings = parse_ndjson_lines(&fs::read_to_string(&findings_path)?)?;

    for suppressed_doc in ["diag_vals.nxml", "diag_caption.nxml"] {
        let false_pos = findings.iter().any(|f| {
            f["doc_label"].as_str() == Some(suppressed_doc)
                && f["detector_name"].as_str() == Some("stat_port_corr_matrix")
                && f["verdict_name"].as_str() == Some("Inconsistent")
        });
        assert!(
            !false_pos,
            "{suppressed_doc} must NOT emit Inconsistent PORT finding: {findings:?}"
        );
        let undecidable = findings.iter().any(|f| {
            f["doc_label"].as_str() == Some(suppressed_doc)
                && f["detector_name"].as_str() == Some("stat_port_corr_matrix")
                && f["verdict_name"].as_str() == Some("Undecidable")
                && f["undecidable_reason_name"].as_str() == Some("NonLatticeEstimator")
        });
        assert!(
            undecidable,
            "{suppressed_doc} must emit Undecidable(NonLatticeEstimator) via CORR_FLAG_DIAGONAL_RELIABILITY: {findings:?}"
        );
    }

    let true_hit = findings.iter().any(|f| {
        f["doc_label"].as_str() == Some("true_port.nxml")
            && f["detector_name"].as_str() == Some("stat_port_corr_matrix")
            && f["epistemic_class"].as_u64() == Some(1)
            && f["verdict_name"].as_str() == Some("Inconsistent")
    });
    assert!(
        true_hit,
        "true_port.nxml must still emit Class 1 Inconsistent stat_port_corr_matrix: {findings:?}"
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
