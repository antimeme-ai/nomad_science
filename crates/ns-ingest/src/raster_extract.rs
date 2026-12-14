//! Pure-Rust raster image decoding, grayscale downscaling, JPEG forensic marker inspection,
//! texture classification (`compute_photo_like`), and recurring boilerplate filtering.

use std::collections::{HashMap, HashSet};

use hayro_interpret::{ImageData, LumaData};
use ns_core::slab::PageRec;

const FNV1A_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV1A_PRIME: u64 = 0x0100_0000_01b3;

const MIN_RASTER_SHORT_SIDE_PX: u32 = 24;
const MIN_RASTER_LONG_SIDE_PX: u32 = 40;
const MIN_RASTER_SIDE_PT: f32 = 36.0;
const FULL_PAGE_AREA_RATIO: f32 = 0.90;
const RECURRING_BOILERPLATE_MIN_PAGES: usize = 3;

/// Standard IJG / ITU-T T.81 Annex K luminance quantization table in JPEG zig-zag order.
const IJG_STD_LUMA_ZIGZAG: [u16; 64] = [
    16, 11, 12, 14, 12, 10, 16, 14,
    13, 14, 18, 17, 16, 19, 24, 40,
    26, 24, 22, 22, 24, 49, 35, 37,
    29, 40, 58, 51, 61, 60, 57, 51,
    56, 55, 64, 72, 92, 78, 64, 68,
    87, 69, 55, 56, 80, 109, 81, 87,
    95, 98, 103, 104, 103, 62, 77, 113,
    121, 112, 100, 120, 92, 101, 103, 99,
];

const EDITOR_MARKERS_LOWER: [&[u8]; 7] = [
    b"photoshop",
    b"gimp",
    b"illustrator",
    b"imagej",
    b"affinity",
    b"canva",
    b"corel",
];

/// Forensic metadata parsed from raw JPEG (`/DCTDecode`) marker segments.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct JpegForensicMeta {
    pub is_jpeg: bool,
    pub has_photoshop_8bim: bool,
    pub has_adobe_app14: bool,
    pub has_gimp_or_editor_comment: bool,
    pub dqt_count: u8,
    pub dqt_hash: u64,
    pub est_quality_luma: u8,
}

/// Decoded, downscaled grayscale raster image with page-space provenance and JPEG metadata.
#[derive(Clone, Debug, PartialEq)]
pub struct ExtractedRaster {
    pub fig_id: u32,
    pub page_idx: u32,
    pub bbox: [f32; 4],
    pub orig_width: u32,
    pub orig_height: u32,
    pub width: u32,
    pub height: u32,
    pub xobj_blake3: [u8; 32],
    pub gray: Vec<u8>,
    pub is_photo_like: bool,
    pub jpeg_meta: JpegForensicMeta,
}

/// Computes aspect-preserving target dimensions capped so `max(w, h) <= max_side`.
#[must_use]
pub fn scaled_dims(w: u32, h: u32, max_side: u32) -> (u32, u32) {
    if w == 0 || h == 0 || max_side == 0 || w.max(h) <= max_side {
        return (w, h);
    }
    let max_u64 = u64::from(max_side);
    if w >= h {
        let dh = ((u64::from(h) * max_u64 + u64::from(w) / 2) / u64::from(w)).clamp(1, max_u64);
        (max_side, dh as u32)
    } else {
        let dw = ((u64::from(w) * max_u64 + u64::from(h) / 2) / u64::from(h)).clamp(1, max_u64);
        (dw as u32, max_side)
    }
}

/// Safely parses JPEG marker segments from raw `/DCTDecode` stream bytes without panicking.
///
/// Inspects SOI (`0xFF 0xD8`), DQT (`0xFF 0xDB`), APP1 EXIF/XMP (`0xFF 0xE1`),
/// APP13 Photoshop/8BIM (`0xFF 0xED`), APP14 Adobe (`0xFF 0xEE`), and COM (`0xFF 0xFE`).
#[must_use]
pub fn parse_jpeg_forensic_meta(raw: &[u8]) -> JpegForensicMeta {
    let mut meta = JpegForensicMeta::default();
    if raw.len() < 2 || raw[0] != 0xFF || raw[1] != 0xD8 {
        return meta;
    }
    meta.is_jpeg = true;

    let mut dqt_hash = FNV1A_OFFSET_BASIS;
    let mut has_dqt_bytes = false;
    let mut pos = 2usize;

    while pos < raw.len() {
        if raw[pos] != 0xFF {
            break;
        }
        while pos < raw.len() && raw[pos] == 0xFF {
            pos += 1;
        }
        let Some(&marker) = raw.get(pos) else {
            break;
        };
        pos += 1;

        // 0x00 is byte stuffing; 0xD9 is EOI; 0xDA is SOS (start of entropy-coded scan).
        if marker == 0x00 || marker == 0xD9 || marker == 0xDA {
            break;
        }
        // Standalone markers without a 2-byte length field: RST0..RST7, SOI, TEM.
        if (0xD0..=0xD8).contains(&marker) || marker == 0x01 {
            continue;
        }

        let (Some(&len_hi), Some(&len_lo)) = (raw.get(pos), raw.get(pos + 1)) else {
            break;
        };
        let seg_len = usize::from(u16::from_be_bytes([len_hi, len_lo]));
        if seg_len < 2 {
            break;
        }
        let payload_start = pos + 2;
        let Some(payload_end) = payload_start.checked_add(seg_len - 2) else {
            break;
        };
        let Some(payload) = raw.get(payload_start..payload_end) else {
            break;
        };
        pos = payload_end;

        match marker {
            0xDB => {
                // DQT: may hold one or more quantization tables back-to-back.
                let mut off = 0usize;
                while let Some(&pq_tq) = payload.get(off) {
                    off += 1;
                    let precision = pq_tq >> 4;
                    let table_id = pq_tq & 0x0F;
                    let entry_bytes = match precision {
                        0 => 64usize,
                        1 => 128usize,
                        _ => break,
                    };
                    let Some(table_end) = off.checked_add(entry_bytes) else {
                        break;
                    };
                    let Some(table_bytes) = payload.get(off..table_end) else {
                        break;
                    };
                    off = table_end;

                    meta.dqt_count = meta.dqt_count.saturating_add(1);
                    fnv1a_update(&mut dqt_hash, &[pq_tq]);
                    fnv1a_update(&mut dqt_hash, table_bytes);
                    has_dqt_bytes = true;

                    if table_id == 0 && meta.est_quality_luma == 0 {
                        meta.est_quality_luma =
                            estimate_ijg_luma_quality(table_bytes, precision == 1);
                    }
                }
            }
            0xED => {
                // APP13: Photoshop IRB / 8BIM metadata.
                if contains_subslice(payload, b"Photoshop 3.0")
                    || contains_subslice(payload, b"8BIM")
                {
                    meta.has_photoshop_8bim = true;
                }
            }
            0xEE => {
                // APP14: Adobe color-transform header.
                if payload.starts_with(b"Adobe") {
                    meta.has_adobe_app14 = true;
                }
            }
            0xE1 | 0xFE if contains_editor_marker_ci(payload) => {
                // APP1 (EXIF/XMP) or COM comment: check known image-editor signatures.
                meta.has_gimp_or_editor_comment = true;
            }
            _ => {}
        }
    }

    if has_dqt_bytes {
        meta.dqt_hash = dqt_hash;
    }
    meta
}

/// Classifies whether a grayscale image has photographic/micrograph texture rather than
/// flat-fill vector-like chart/logo/schematic regions (Handmer's `photo_like` test).
///
/// - For dark fluorescence images (`< 30%` of pixels `>= 16`): requires full-image `std > 4.0`.
/// - Otherwise: excludes near-black pixels (`< 16`) and requires `std > 6.0` and
///   `max_hist_bin < 0.20 * non_black_count`.
#[must_use]
pub fn compute_photo_like(gray: &[u8]) -> bool {
    if gray.is_empty() {
        return false;
    }
    let mut hist = [0u64; 256];
    for &px in gray {
        hist[usize::from(px)] += 1;
    }

    let total = gray.len() as u64;
    let non_black_count: u64 = hist[16..].iter().sum();

    // Dark fluorescence regime: < 30% pixels >= 16.
    if non_black_count.saturating_mul(10) < total.saturating_mul(3) {
        let std = hist_std(&hist, 0, total);
        return std > 4.0;
    }

    let std = hist_std(&hist[16..], 16, non_black_count);
    let max_bin = hist[16..].iter().copied().max().unwrap_or(0);
    std > 6.0 && (max_bin as f64) < 0.20 * (non_black_count as f64)
}

/// Decodes a `hayro_interpret::ImageData` (RGB or Luma, optionally alpha-composited over white
/// `255`) into an 8-bit grayscale buffer, box-area downscaling whenever `max(w, h) > max_side`.
///
/// Returns `None` for tiny icons (`min(w, h) < 24` or `max(w, h) < 40`) or invalid buffers.
#[must_use]
pub fn decode_and_downscale_to_gray(
    img: &ImageData,
    alpha: Option<&LumaData>,
    max_side: u32,
) -> Option<(u32, u32, Vec<u8>)> {
    let w = img.width();
    let h = img.height();
    if max_side == 0 || w.min(h) < MIN_RASTER_SHORT_SIDE_PX || w.max(h) < MIN_RASTER_LONG_SIDE_PX {
        return None;
    }

    let w_usize = usize::try_from(w).ok()?;
    let h_usize = usize::try_from(h).ok()?;
    let npix = w_usize.checked_mul(h_usize)?;

    let src = match img {
        ImageData::Rgb(rgb) => {
            let need = npix.checked_mul(3)?;
            if rgb.data.len() < need {
                return None;
            }
            GraySource::Rgb(&rgb.data[..need])
        }
        ImageData::Luma(luma) => {
            if luma.data.len() < npix {
                return None;
            }
            GraySource::Luma(&luma.data[..npix])
        }
    };

    let alpha_slice = alpha
        .filter(|a| a.width == w && a.height == h && a.data.len() >= npix)
        .map(|a| &a.data[..npix]);

    if w.max(h) <= max_side {
        let mut out = Vec::with_capacity(npix);
        match (src, alpha_slice) {
            (GraySource::Rgb(rgb), None) => {
                for &[r, g, b] in rgb.as_chunks::<3>().0 {
                    out.push(rgb_to_luma(r, g, b));
                }
            }
            (GraySource::Rgb(rgb), Some(a)) => {
                for (&[r, g, b], &av) in rgb.as_chunks::<3>().0.iter().zip(a.iter()) {
                    out.push(composite_over_white(rgb_to_luma(r, g, b), av));
                }
            }
            (GraySource::Luma(l), None) => {
                out.extend_from_slice(l);
            }
            (GraySource::Luma(l), Some(a)) => {
                for (&lv, &av) in l.iter().zip(a.iter()) {
                    out.push(composite_over_white(lv, av));
                }
            }
        }
        return Some((w, h, out));
    }

    let (dst_w, dst_h) = scaled_dims(w, h, max_side);
    let dst_w_usize = usize::try_from(dst_w).ok()?;
    let dst_h_usize = usize::try_from(dst_h).ok()?;
    let dst_npix = dst_w_usize.checked_mul(dst_h_usize)?;
    let mut out = Vec::with_capacity(dst_npix);

    let w_u64 = u64::from(w);
    let h_u64 = u64::from(h);
    let dw_u64 = u64::from(dst_w);
    let dh_u64 = u64::from(dst_h);

    for dy in 0..dst_h {
        let dy_u64 = u64::from(dy);
        let sy0 = (dy_u64 * h_u64 / dh_u64) as usize;
        let sy1 = (((dy_u64 + 1) * h_u64).div_ceil(dh_u64)).min(h_u64) as usize;
        let sy1 = sy1.max(sy0 + 1).min(h_usize);

        for dx in 0..dst_w {
            let dx_u64 = u64::from(dx);
            let sx0 = (dx_u64 * w_u64 / dw_u64) as usize;
            let sx1 = (((dx_u64 + 1) * w_u64).div_ceil(dw_u64)).min(w_u64) as usize;
            let sx1 = sx1.max(sx0 + 1).min(w_usize);

            let mut sum = 0u64;
            let cnt = ((sy1 - sy0) * (sx1 - sx0)) as u64;
            match (src, alpha_slice) {
                (GraySource::Rgb(rgb), None) => {
                    for sy in sy0..sy1 {
                        let row = &rgb[(sy * w_usize + sx0) * 3..(sy * w_usize + sx1) * 3];
                        for &[r, g, b] in row.as_chunks::<3>().0 {
                            sum += u64::from(rgb_to_luma(r, g, b));
                        }
                    }
                }
                (GraySource::Rgb(rgb), Some(a)) => {
                    for sy in sy0..sy1 {
                        let base = sy * w_usize;
                        let row = &rgb[(base + sx0) * 3..(base + sx1) * 3];
                        let arow = &a[base + sx0..base + sx1];
                        for (&[r, g, b], &av) in row.as_chunks::<3>().0.iter().zip(arow.iter()) {
                            sum += u64::from(composite_over_white(rgb_to_luma(r, g, b), av));
                        }
                    }
                }
                (GraySource::Luma(l), None) => {
                    for sy in sy0..sy1 {
                        let row = &l[sy * w_usize + sx0..sy * w_usize + sx1];
                        for &lv in row {
                            sum += u64::from(lv);
                        }
                    }
                }
                (GraySource::Luma(l), Some(a)) => {
                    for sy in sy0..sy1 {
                        let base = sy * w_usize;
                        for (&lv, &av) in l[base + sx0..base + sx1]
                            .iter()
                            .zip(a[base + sx0..base + sx1].iter())
                        {
                            sum += u64::from(composite_over_white(lv, av));
                        }
                    }
                }
            }
            let avg = (sum + cnt / 2).checked_div(cnt).unwrap_or(0) as u8;
            out.push(avg);
        }
    }

    Some((dst_w, dst_h, out))
}

/// Drops tiny page-space icons, full-page scan backgrounds, and recurring journal
/// headers/banners/CC-logos appearing at the same quantized page bbox across `>= 3` pages.
#[must_use]
pub fn filter_recurring_boilerplate_rasters(
    rasters: Vec<ExtractedRaster>,
    pages: &[PageRec],
) -> Vec<ExtractedRaster> {
    if rasters.is_empty() {
        return rasters;
    }

    let mut page_areas: HashMap<u32, f32> = HashMap::with_capacity(pages.len());
    for p in pages {
        let area = (p.width_pt * p.height_pt).max(1.0);
        page_areas.insert(p.page_idx, area);
    }

    let mut bbox_pages: HashMap<(i32, i32, i32, i32), HashSet<u32>> = HashMap::new();
    for r in &rasters {
        let key = quantized_bbox_key(r.bbox);
        bbox_pages.entry(key).or_default().insert(r.page_idx);
    }

    let single_page_doc = pages.len() == 1;
    let mut kept = Vec::with_capacity(rasters.len());

    for r in rasters {
        let bw = (r.bbox[2] - r.bbox[0]).abs();
        let bh = (r.bbox[3] - r.bbox[1]).abs();
        if bw < MIN_RASTER_SIDE_PT || bh < MIN_RASTER_SIDE_PT {
            continue;
        }

        if let Some(&page_area) = page_areas.get(&r.page_idx) {
            let img_area = bw * bh;
            if img_area >= FULL_PAGE_AREA_RATIO * page_area && !(single_page_doc && r.is_photo_like)
            {
                continue;
            }
        }

        let key = quantized_bbox_key(r.bbox);
        let recurring_pages = bbox_pages.get(&key).map_or(0, HashSet::len);
        if recurring_pages >= RECURRING_BOILERPLATE_MIN_PAGES {
            continue;
        }

        kept.push(r);
    }

    kept
}

#[derive(Copy, Clone)]
enum GraySource<'a> {
    Rgb(&'a [u8]),
    Luma(&'a [u8]),
}

#[inline]
fn rgb_to_luma(r: u8, g: u8, b: u8) -> u8 {
    ((77 * u32::from(r) + 150 * u32::from(g) + 29 * u32::from(b) + 128) >> 8) as u8
}

#[inline]
fn composite_over_white(luma: u8, alpha: u8) -> u8 {
    let av = u32::from(alpha);
    ((u32::from(luma) * av + 255 * (255 - av) + 127) / 255) as u8
}

fn quantized_bbox_key(bbox: [f32; 4]) -> (i32, i32, i32, i32) {
    let x0 = bbox[0].min(bbox[2]);
    let y0 = bbox[1].min(bbox[3]);
    let w = (bbox[2] - bbox[0]).abs();
    let h = (bbox[3] - bbox[1]).abs();
    (
        x0.round() as i32,
        y0.round() as i32,
        w.round() as i32,
        h.round() as i32,
    )
}

fn hist_std(slice: &[u64], offset: usize, count: u64) -> f64 {
    if count == 0 {
        return 0.0;
    }
    let n = count as f64;
    let mut sum = 0.0f64;
    for (i, &c) in slice.iter().enumerate() {
        if c > 0 {
            sum += ((offset + i) as f64) * (c as f64);
        }
    }
    let mean = sum / n;
    let mut var_sum = 0.0f64;
    for (i, &c) in slice.iter().enumerate() {
        if c > 0 {
            let d = ((offset + i) as f64) - mean;
            var_sum += (c as f64) * d * d;
        }
    }
    (var_sum / n).sqrt()
}

#[inline]
fn fnv1a_update(hash: &mut u64, bytes: &[u8]) {
    for &b in bytes {
        *hash ^= u64::from(b);
        *hash = hash.wrapping_mul(FNV1A_PRIME);
    }
}

fn estimate_ijg_luma_quality(table_bytes: &[u8], is_16bit: bool) -> u8 {
    let mut vals = [0u16; 64];
    let mut any_nonzero = false;
    let mut all_le_one = true;

    if is_16bit {
        if table_bytes.len() < 128 {
            return 0;
        }
        for (i, slot) in vals.iter_mut().enumerate() {
            let v = u16::from_be_bytes([table_bytes[i * 2], table_bytes[i * 2 + 1]]);
            *slot = v;
            if v != 0 {
                any_nonzero = true;
            }
            if v > 1 {
                all_le_one = false;
            }
        }
    } else {
        if table_bytes.len() < 64 {
            return 0;
        }
        for (i, slot) in vals.iter_mut().enumerate() {
            let v = u16::from(table_bytes[i]);
            *slot = v;
            if v != 0 {
                any_nonzero = true;
            }
            if v > 1 {
                all_le_one = false;
            }
        }
    }

    if !any_nonzero {
        return 0;
    }
    if all_le_one {
        return 100;
    }

    let max_val: u32 = if is_16bit { 32_767 } else { 255 };
    let mut best_q = 1u8;
    let mut best_err = u64::MAX;

    for q in 1u32..=100u32 {
        let scale = if q < 50 { 5000 / q } else { 200 - 2 * q };
        let mut err = 0u64;
        for (&actual, &std_v) in vals.iter().zip(IJG_STD_LUMA_ZIGZAG.iter()) {
            let expected = ((u32::from(std_v) * scale + 50) / 100).clamp(1, max_val);
            err += u64::from(u32::from(actual).abs_diff(expected));
        }
        if err < best_err {
            best_err = err;
            best_q = q as u8;
        }
    }

    best_q
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn contains_editor_marker_ci(haystack: &[u8]) -> bool {
    EDITOR_MARKERS_LOWER.iter().any(|needle| {
        haystack.len() >= needle.len()
            && haystack
                .windows(needle.len())
                .any(|w| w.eq_ignore_ascii_case(needle))
    })
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use flate2::Compression;
    use flate2::write::ZlibEncoder;
    use hayro_interpret::RgbData;

    use super::*;
    use crate::pdf_stream::{PdfIngestConfig, ingest_pdf_bytes};

    fn make_ijg_dqt_bytes(quality: u32) -> [u8; 64] {
        let scale = if quality < 50 {
            5000 / quality.max(1)
        } else {
            200 - 2 * quality.min(100)
        };
        let mut out = [0u8; 64];
        for (dst, &std_v) in out.iter_mut().zip(IJG_STD_LUMA_ZIGZAG.iter()) {
            *dst = ((u32::from(std_v) * scale + 50) / 100).clamp(1, 255) as u8;
        }
        out
    }

    fn push_jpeg_segment(buf: &mut Vec<u8>, marker: u8, payload: &[u8]) {
        buf.push(0xFF);
        buf.push(marker);
        let len = (payload.len() + 2) as u16;
        buf.extend_from_slice(&len.to_be_bytes());
        buf.extend_from_slice(payload);
    }

    #[test]
    fn jpeg_forensic_meta_parses_dqt_app13_app14_com_and_fuzz() {
        let mut jpg = vec![0xFF, 0xD8];

        // DQT table 0 at Q=85 + table 1 at Q=85 in one segment
        let q85 = make_ijg_dqt_bytes(85);
        let mut dqt_payload = Vec::with_capacity(130);
        dqt_payload.push(0x00); // 8-bit, table 0
        dqt_payload.extend_from_slice(&q85);
        dqt_payload.push(0x01); // 8-bit, table 1
        dqt_payload.extend_from_slice(&q85);
        push_jpeg_segment(&mut jpg, 0xDB, &dqt_payload);

        // APP13 with Photoshop 3.0 + 8BIM
        push_jpeg_segment(&mut jpg, 0xED, b"Photoshop 3.0\08BIM\x04\x04\0\0\0\0");

        // APP14 Adobe
        push_jpeg_segment(&mut jpg, 0xEE, b"Adobe\0\x64\0\0\0\0\x01");

        // COM comment mentioning GIMP
        push_jpeg_segment(&mut jpg, 0xFE, b"Created with GIMP 2.10");

        // SOS + dummy entropy data + EOI
        push_jpeg_segment(&mut jpg, 0xDA, &[0x01, 0x01, 0x00, 0x00, 0x3F, 0x00]);
        jpg.extend_from_slice(&[0x12, 0x34, 0xFF, 0xD9]);

        let meta = parse_jpeg_forensic_meta(&jpg);
        assert!(meta.is_jpeg);
        assert!(meta.has_photoshop_8bim);
        assert!(meta.has_adobe_app14);
        assert!(meta.has_gimp_or_editor_comment);
        assert_eq!(meta.dqt_count, 2);
        assert_ne!(meta.dqt_hash, 0);
        assert_eq!(meta.est_quality_luma, 85);

        // APP1 XMP mentioning ImageJ should also trip editor flag
        let mut jpg_xmp = vec![0xFF, 0xD8];
        let q50 = make_ijg_dqt_bytes(50);
        let mut dqt50 = vec![0x00];
        dqt50.extend_from_slice(&q50);
        push_jpeg_segment(&mut jpg_xmp, 0xDB, &dqt50);
        push_jpeg_segment(
            &mut jpg_xmp,
            0xE1,
            b"http://ns.adobe.com/xap/1.0/\0<xmp:CreatorTool>ImageJ 1.54</xmp:CreatorTool>",
        );
        jpg_xmp.extend_from_slice(&[0xFF, 0xD9]);
        let meta_xmp = parse_jpeg_forensic_meta(&jpg_xmp);
        assert!(meta_xmp.is_jpeg);
        assert!(!meta_xmp.has_photoshop_8bim);
        assert!(!meta_xmp.has_adobe_app14);
        assert!(meta_xmp.has_gimp_or_editor_comment);
        assert_eq!(meta_xmp.dqt_count, 1);
        assert_eq!(meta_xmp.est_quality_luma, 50);
        assert_ne!(meta_xmp.dqt_hash, meta.dqt_hash);

        // Non-JPEG returns default
        let non = parse_jpeg_forensic_meta(b"\x89PNG\r\n\x1a\nhello");
        assert!(!non.is_jpeg);
        assert_eq!(non, JpegForensicMeta::default());

        // Truncated / malformed fuzz slices must never panic
        for cut in 0..=jpg.len() {
            let _ = parse_jpeg_forensic_meta(&jpg[..cut]);
        }
        let malformed_cases: &[&[u8]] = &[
            &[],
            &[0xFF],
            &[0xFF, 0xD8],
            &[0xFF, 0xD8, 0xFF],
            &[0xFF, 0xD8, 0xFF, 0xFF, 0xFF],
            &[0xFF, 0xD8, 0xFF, 0xDB, 0x00, 0x00],
            &[0xFF, 0xD8, 0xFF, 0xDB, 0x00, 0x01],
            &[0xFF, 0xD8, 0xFF, 0xDB, 0xFF, 0xFF, 0x00],
            &[0xFF, 0xD8, 0xFF, 0xDB, 0x00, 0x05, 0xF0, 0x01, 0x02],
            &[0xFF, 0xD8, 0x00, 0x01, 0x02],
            &[0xFF, 0xD8, 0xFF, 0x00, 0xFF, 0xDB],
        ];
        for case in malformed_cases {
            let m = parse_jpeg_forensic_meta(case);
            if case.len() >= 2 && case[0] == 0xFF && case[1] == 0xD8 {
                assert!(m.is_jpeg);
            } else {
                assert!(!m.is_jpeg);
            }
        }
    }

    #[test]
    fn compute_photo_like_separates_micrographs_charts_and_fluorescence() {
        // 1. Noisy micrograph-like texture (broad continuous histogram, std >> 6)
        let mut micrograph = Vec::with_capacity(64 * 64);
        let mut rng: u32 = 0x1234_5678;
        for y in 0..64u32 {
            for x in 0..64u32 {
                rng = rng.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                let noise = (rng >> 24) as i32;
                let grad = ((x * 2 + y * 2) as i32).min(200);
                let val = ((grad + noise) / 2).clamp(24, 240) as u8;
                micrograph.push(val);
            }
        }
        assert!(compute_photo_like(&micrograph));

        // 2. Flat-fill bar chart (white background 255 > 70% + 2 flat bar shades)
        let mut flat_chart = vec![255u8; 64 * 64];
        for y in 20..60 {
            for x in 10..22 {
                flat_chart[y * 64 + x] = 80;
            }
            for x in 32..44 {
                flat_chart[y * 64 + x] = 160;
            }
        }
        assert!(!compute_photo_like(&flat_chart));

        // 3. Dark fluorescence image (< 30% bright pixels >= 16, overall std > 4.0)
        let mut fluor = vec![4u8; 64 * 64];
        for y in 20..36 {
            for x in 20..36 {
                // 256 / 4096 = 6.25% bright pixels
                fluor[y * 64 + x] = (140 + ((x + y) * 3) % 100) as u8;
            }
        }
        assert!(compute_photo_like(&fluor));

        // 4. Solid dark frame (all near-black, std == 0) -> false
        assert!(!compute_photo_like(&vec![5u8; 64 * 64]));
        assert!(!compute_photo_like(&[]));
    }

    #[test]
    fn decode_downscale_and_alpha_compositing_work() {
        // 120x60 RGB image with 50% alpha -> downscaled to max_side 60 -> 60x30
        let w = 120u32;
        let h = 60u32;
        let mut rgb = vec![0u8; (w * h * 3) as usize];
        // Pure black RGB (0, 0, 0) composited with alpha=128 over white (255) -> ~127
        let alpha = LumaData {
            data: vec![128u8; (w * h) as usize],
            width: w,
            height: h,
            interpolate: false,
            scale_factors: (1.0, 1.0),
        };
        let img = ImageData::Rgb(RgbData {
            data: rgb.clone(),
            width: w,
            height: h,
            interpolate: false,
            scale_factors: (1.0, 1.0),
        });
        let res = decode_and_downscale_to_gray(&img, Some(&alpha), 60);
        assert!(res.is_some());
        if let Some((dw, dh, gray)) = res {
            assert_eq!((dw, dh), (60, 30));
            assert_eq!(gray.len(), 1800);
            assert!(gray.iter().all(|&v| (126..=128).contains(&v)));
        }

        // Tiny icon rejected (20x20)
        rgb.truncate(20 * 20 * 3);
        let tiny = ImageData::Rgb(RgbData {
            data: rgb,
            width: 20,
            height: 20,
            interpolate: false,
            scale_factors: (1.0, 1.0),
        });
        assert!(decode_and_downscale_to_gray(&tiny, None, 768).is_none());
    }

    #[test]
    fn filter_recurring_boilerplate_drops_headers_and_tiny_icons() {
        let pages: Vec<PageRec> = (0..4)
            .map(|i| PageRec {
                page_idx: i,
                span_start: 0,
                span_end: 0,
                interval_start: 0,
                interval_end: 0,
                page_flags: 0,
                width_pt: 612.0,
                height_pt: 792.0,
                rotation_deg: 0,
                _reserved: 0,
            })
            .collect();

        let mk = |fig_id: u32, page_idx: u32, bbox: [f32; 4], is_photo: bool| ExtractedRaster {
            fig_id,
            page_idx,
            bbox,
            orig_width: 100,
            orig_height: 100,
            width: 100,
            height: 100,
            xobj_blake3: [fig_id as u8; 32],
            gray: vec![128; 100],
            is_photo_like: is_photo,
            jpeg_meta: JpegForensicMeta::default(),
        };

        let input = vec![
            // Recurring header banner across 3 pages -> dropped
            mk(0, 0, [40.0, 720.0, 560.0, 770.0], false),
            mk(1, 1, [40.0, 720.0, 560.0, 770.0], false),
            mk(2, 2, [40.0, 720.0, 560.0, 770.0], false),
            // Tiny icon (< 36pt) -> dropped
            mk(3, 0, [10.0, 10.0, 30.0, 30.0], true),
            // Full-page scan (>= 90% area on multi-page doc) -> dropped
            mk(4, 1, [0.0, 0.0, 612.0, 792.0], true),
            // Genuine figure -> kept
            mk(5, 2, [72.0, 200.0, 420.0, 520.0], true),
        ];

        let kept = filter_recurring_boilerplate_rasters(input, &pages);
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].fig_id, 5);
    }

    fn build_minimal_pdf_with_images(
        img64_rgb: &[u8],
        icon8_rgb: &[u8],
    ) -> Vec<u8> {
        let flate = |data: &[u8]| -> Vec<u8> {
            let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
            let _ = enc.write_all(data);
            enc.finish().unwrap_or_default()
        };

        let im1_stream = flate(img64_rgb);
        let im2_stream = flate(icon8_rgb);
        let content = b"q 200 0 0 200 72 400 cm /Im1 Do Q\nq 16 0 0 16 72 100 cm /Im2 Do Q\n";

        let mut objects: Vec<(u32, Vec<u8>)> = Vec::new();
        objects.push((1, b"<< /Type /Catalog /Pages 2 0 R >>".to_vec()));
        objects.push((2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec()));
        objects.push((
            3,
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] \
              /Resources << /XObject << /Im1 4 0 R /Im2 5 0 R >> >> /Contents 6 0 R >>"
                .to_vec(),
        ));

        let mut o4 = format!(
            "<< /Type /XObject /Subtype /Image /Width 64 /Height 64 \
             /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /FlateDecode /Length {} >>\nstream\n",
            im1_stream.len()
        )
        .into_bytes();
        o4.extend_from_slice(&im1_stream);
        o4.extend_from_slice(b"\nendstream");
        objects.push((4, o4));

        let mut o5 = format!(
            "<< /Type /XObject /Subtype /Image /Width 8 /Height 8 \
             /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /FlateDecode /Length {} >>\nstream\n",
            im2_stream.len()
        )
        .into_bytes();
        o5.extend_from_slice(&im2_stream);
        o5.extend_from_slice(b"\nendstream");
        objects.push((5, o5));

        let mut o6 = format!("<< /Length {} >>\nstream\n", content.len()).into_bytes();
        o6.extend_from_slice(content);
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

    #[test]
    fn end_to_end_pdf_raster_extraction_extracts_64x64_and_skips_8x8_icon() {
        // Construct a 64x64 gradient + pseudo-noise RGB micrograph
        let mut img64 = Vec::with_capacity(64 * 64 * 3);
        let mut rng: u32 = 0xCAFE_BABE;
        for y in 0..64u32 {
            for x in 0..64u32 {
                rng = rng.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                let n = rng >> 24;
                let r = ((x * 3 + n) / 2).clamp(24, 240) as u8;
                let g = ((y * 3 + n) / 2).clamp(24, 240) as u8;
                let b = (((x + y) * 2 + n) / 2).clamp(24, 240) as u8;
                img64.extend_from_slice(&[r, g, b]);
            }
        }
        let icon8 = vec![120u8; 8 * 8 * 3];

        let pdf_bytes = build_minimal_pdf_with_images(&img64, &icon8);
        let res = ingest_pdf_bytes(&pdf_bytes, &PdfIngestConfig::default());
        assert!(res.is_ok());
        if let Ok(out) = res {
            // Both XObjects are recorded in FigureRec, but only the 64x64 raster is extracted
            assert_eq!(out.slab_input.figures.len(), 2);
            assert_eq!(out.extracted_rasters.len(), 1);

            let r = &out.extracted_rasters[0];
            assert_eq!(r.page_idx, 0);
            assert_eq!(r.orig_width, 64);
            assert_eq!(r.orig_height, 64);
            assert_eq!(r.width, 64);
            assert_eq!(r.height, 64);
            assert_eq!(r.gray.len(), 64 * 64);
            assert!(r.is_photo_like);
            assert!(!r.jpeg_meta.is_jpeg);
            let bw = (r.bbox[2] - r.bbox[0]).abs();
            let bh = (r.bbox[3] - r.bbox[1]).abs();
            assert!((bw - 200.0).abs() < 1.0);
            assert!((bh - 200.0).abs() < 1.0);
        }
    }
}
