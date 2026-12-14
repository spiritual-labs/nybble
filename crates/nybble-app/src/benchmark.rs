use std::io::{Seek, SeekFrom, Write};
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use nybble_core::document::create_sparse_file;
use nybble_core::{
    ByteSource, DiffMode, DiffOptions, Document, EditMode, PatchFormat, SearchQuery, SliceSource,
    StringExtractOptions, apply_patch, blake3_bytes, compute_minimap_profile,
    compute_selection_stats, diff_sources, export_patch, extract_strings, search_next,
};
use nybble_formats::{FormatKind, ParseLimits, ParsedDocument};
use tempfile::tempdir;

use crate::hex_grid::{ActivePane, HexGridConfig, HexGridRenderer, HexGridState};
use crate::scrollbar::VirtualScrollMath;

const TEN_GIB: u64 = 10 * 1024 * 1024 * 1024;
const FIVE_GIB: u64 = 5 * 1024 * 1024 * 1024;

/// Verifies headless CPU software rendering and 64-bit scrolling over a 10 GiB sparse file.
pub fn run_headless_check() -> Result<(), String> {
    let dir = tempdir().map_err(|e| e.to_string())?;
    let path = dir.path().join("headless_10gib.bin");

    {
        let mut f = create_sparse_file(&path, TEN_GIB).map_err(|e| e.to_string())?;
        // Write valid PNG signature + IHDR at offset 0
        let mut head = vec![0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
        head.extend_from_slice(&13u32.to_be_bytes());
        head.extend_from_slice(b"IHDR");
        head.extend_from_slice(&1920u32.to_be_bytes());
        head.extend_from_slice(&1080u32.to_be_bytes());
        head.extend_from_slice(&[8, 6, 0, 0, 0]);
        head.extend_from_slice(&0xDEAD_BEEFu32.to_be_bytes());
        f.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
        f.write_all(&head).map_err(|e| e.to_string())?;

        f.seek(SeekFrom::Start(FIVE_GIB))
            .map_err(|e| e.to_string())?;
        f.write_all(b"NYBBLE_5GIB_OK").map_err(|e| e.to_string())?;

        f.seek(SeekFrom::Start(TEN_GIB - 64))
            .map_err(|e| e.to_string())?;
        f.write_all(b"NYBBLE_EOF_OK").map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }

    let t_open = Instant::now();
    let doc = Document::open(&path, true).map_err(|e| e.to_string())?;
    let open_ms = t_open.elapsed().as_secs_f64() * 1000.0;
    if doc.len() != TEN_GIB {
        return Err(format!("unexpected 10 GiB len: {}", doc.len()));
    }

    let parsed = ParsedDocument::parse(&doc, ParseLimits::default());
    if parsed.format != FormatKind::Png {
        return Err(format!("expected PNG format, got {:?}", parsed.format));
    }
    let spans = parsed.collect_spans();

    let config = HexGridConfig::with_scale(16, 60, 1);
    let config_2x = HexGridConfig::with_scale(16, 60, 2);
    let total_rows = doc.len().div_ceil(config.bytes_per_row as u64);
    let mut renderer = HexGridRenderer::new();

    for (label, target_row) in [
        ("start (0x0)", 0u64),
        ("5 GiB", FIVE_GIB / 16),
        ("EOF - 60 rows", total_rows.saturating_sub(60)),
    ] {
        let math = VirtualScrollMath {
            top_row: target_row,
            total_rows,
            visible_rows: 60,
        };
        let (ty, th) = math.thumb_metrics(720.0);
        if !ty.is_finite() || !th.is_finite() {
            return Err(format!("non-finite scrollbar metrics at {label}"));
        }

        let state = HexGridState {
            top_row: target_row,
            cursor: target_row * 16,
            selection: Some((target_row * 16, target_row * 16 + 7)),
            active_pane: ActivePane::Hex,
            nibble_low: false,
            edit_mode: EditMode::Overwrite,
        };
        for cfg in [config, config_2x] {
            let rendered = renderer.render(&doc, &spans, &cfg, &state);
            let pixels = rendered.pixels();
            if pixels.len() != (rendered.width * rendered.height * 4) as usize {
                return Err("pixel buffer size mismatch".to_owned());
            }
            let non_bg = pixels
                .as_chunks::<4>()
                .0
                .iter()
                .filter(|px| px[0] != 0x14 || px[1] != 0x17 || px[2] != 0x1D)
                .count();
            if non_bg < 500 {
                return Err(format!(
                    "expected rich rendered glyphs at {label} ({}x), found {non_bg} non-bg pixels",
                    cfg.render_scale
                ));
            }

            // Verify logical pointer hit-test on first data cell at both 1x and 2x HiDPI
            let hx = (10 + config.hex_byte_col(0) * config.cell_w + 2) as f32;
            let hy = (6 + 20 + 4) as f32;
            let hit = renderer.hit_test(hx, hy, &cfg, target_row, doc.len());
            if hit != Some((target_row * 16, ActivePane::Hex)) {
                return Err(format!(
                    "hit_test mismatch at {label} ({}x): {hit:?}",
                    cfg.render_scale
                ));
            }
        }
    }

    println!(
        "HEADLESS CHECK PASS: 10 GiB sparse file opened in {open_ms:.2} ms, format={}, 60-row RGBA8 grid verified at 1x ({}x{}) & 2x HiDPI ({}x{}) across start, 5 GiB, and EOF.",
        parsed.format.display_name(),
        config.pixel_dimensions().0,
        config.pixel_dimensions().1,
        config_2x.pixel_dimensions().0,
        config_2x.pixel_dimensions().1
    );
    Ok(())
}

/// Runs the full Nybble performance benchmark suite and prints Markdown-ready results.
pub fn run_benchmarks() -> Result<(), String> {
    let dir = tempdir().map_err(|e| e.to_string())?;
    let path = dir.path().join("bench_10gib.bin");

    {
        let mut f = create_sparse_file(&path, TEN_GIB).map_err(|e| e.to_string())?;
        let mut head = vec![0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
        head.extend_from_slice(&13u32.to_be_bytes());
        head.extend_from_slice(b"IHDR");
        head.extend_from_slice(&1920u32.to_be_bytes());
        head.extend_from_slice(&1080u32.to_be_bytes());
        head.extend_from_slice(&[8, 6, 0, 0, 0, 0, 0, 0, 0]);
        f.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
        f.write_all(&head).map_err(|e| e.to_string())?;
        f.seek(SeekFrom::Start(FIVE_GIB))
            .map_err(|e| e.to_string())?;
        f.write_all(&[0x42u8; 4096]).map_err(|e| e.to_string())?;
        f.seek(SeekFrom::Start(TEN_GIB - 4096))
            .map_err(|e| e.to_string())?;
        f.write_all(&[0x99u8; 4096]).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }

    // 1. 10 GiB open latency across 10 iterations
    let mut open_times = Vec::with_capacity(10);
    for _ in 0..10 {
        let t0 = Instant::now();
        let doc = Document::open(&path, true).map_err(|e| e.to_string())?;
        open_times.push(t0.elapsed());
        drop(doc);
    }
    let open_mean_ms = mean_ms(&open_times);
    let open_p99_ms = p99_ms(&mut open_times);

    // 2. Cold & warm paged reads
    let doc = Document::open(&path, true).map_err(|e| e.to_string())?;
    let mut buf = [0u8; 4096];
    let t_cold = Instant::now();
    doc.read_at(FIVE_GIB, &mut buf).map_err(|e| e.to_string())?;
    let cold_read_us = t_cold.elapsed().as_secs_f64() * 1_000_000.0;

    let mut warm_times = Vec::with_capacity(1000);
    for _ in 0..1000 {
        let t0 = Instant::now();
        doc.read_at(FIVE_GIB, &mut buf).map_err(|e| e.to_string())?;
        warm_times.push(t0.elapsed());
    }
    let warm_read_us = mean_us(&warm_times);

    // 3. 60-row x 16-byte CPU RGBA8 grid render (200 frames at 1x and 2x HiDPI)
    let parsed = ParsedDocument::parse(&doc, ParseLimits::default());
    let spans = parsed.collect_spans();
    let config = HexGridConfig::with_scale(16, 60, 1);
    let config_2x = HexGridConfig::with_scale(16, 60, 2);
    let mut renderer = HexGridRenderer::new();
    let mut frame_times = Vec::with_capacity(200);
    let mut frame_times_2x = Vec::with_capacity(200);
    for frame in 0..200u64 {
        let state = HexGridState {
            top_row: frame % 4,
            cursor: (frame % 64) + 8,
            selection: Some((8, 24)),
            active_pane: ActivePane::Hex,
            nibble_low: (frame % 2) == 1,
            edit_mode: EditMode::Overwrite,
        };
        let t0 = Instant::now();
        let _ = renderer.render(&doc, &spans, &config, &state);
        frame_times.push(t0.elapsed());

        let t1 = Instant::now();
        let _ = renderer.render(&doc, &spans, &config_2x, &state);
        frame_times_2x.push(t1.elapsed());
    }
    let frame_mean_ms = mean_ms(&frame_times);
    let frame_p99_ms = p99_ms(&mut frame_times);
    let (grid_w, grid_h) = config.pixel_dimensions();
    let frame_2x_mean_ms = mean_ms(&frame_times_2x);
    let frame_2x_p99_ms = p99_ms(&mut frame_times_2x);
    let (grid_2x_w, grid_2x_h) = config_2x.pixel_dimensions();

    // 4. Format parse latency on current binary (Mach-O/ELF/PE)
    let exe_path = std::env::current_exe().map_err(|e| e.to_string())?;
    let exe_doc = Document::open(&exe_path, true).map_err(|e| e.to_string())?;
    let t_parse = Instant::now();
    let mut exe_parsed = ParsedDocument::parse(&exe_doc, ParseLimits::default());
    for id in exe_parsed.roots.iter().map(|n| n.id).collect::<Vec<_>>() {
        exe_parsed.expand_node(&exe_doc, id);
    }
    let exe_parse_ms = t_parse.elapsed().as_secs_f64() * 1000.0;

    // 5. Streaming search throughput over 64 MiB in-memory buffer
    let mut haystack = vec![0x55u8; 64 * 1024 * 1024];
    let needle = b"NYBBLE_BENCH_TARGET";
    let tail_pos = haystack.len() - needle.len() - 128;
    haystack[tail_pos..tail_pos + needle.len()].copy_from_slice(needle);
    let search_src = SliceSource::from(haystack);
    let cancel = AtomicBool::new(false);
    let t_search = Instant::now();
    let found = search_next(
        &search_src,
        &SearchQuery::Bytes(needle.to_vec()),
        0,
        &cancel,
        |_| {},
    )
    .map_err(|e| e.to_string())?;
    let search_secs = t_search.elapsed().as_secs_f64();
    let search_gbps = (64.0 / 1024.0) / search_secs.max(1e-9);
    assert_eq!(found, Some(tail_pos as u64));

    // 6. Aligned streaming diff throughput (16 MiB) + BPS export/apply roundtrip (1 MiB)
    let diff_left = vec![0x33u8; 16 * 1024 * 1024];
    let mut diff_right = diff_left.clone();
    for off in [1024usize, 512 * 1024, 4 * 1024 * 1024, 15 * 1024 * 1024] {
        diff_right[off..off + 16].fill(0x7A);
    }
    let dl_src = SliceSource::from(diff_left);
    let dr_src = SliceSource::from(diff_right);
    let t_diff = Instant::now();
    let diff_res = diff_sources(
        &dl_src,
        &dr_src,
        DiffOptions {
            mode: DiffMode::Aligned,
            ..DiffOptions::default()
        },
        &cancel,
        |_| {},
    )
    .map_err(|e| e.to_string())?;
    let diff_secs = t_diff.elapsed().as_secs_f64();
    let diff_gbps = (16.0 / 1024.0) / diff_secs.max(1e-9);
    assert_eq!(diff_res.hunks.len(), 4);

    let bps_base: Vec<u8> = (0..(1024 * 1024)).map(|i| (i * 31) as u8).collect();
    let mut bps_target = bps_base.clone();
    bps_target[4096..4128].fill(0xEE);
    bps_target.splice(512 * 1024..512 * 1024, [0xDE, 0xAD, 0xBE, 0xEF]);
    let bb_src = SliceSource::from(bps_base);
    let bt_src = SliceSource::from(bps_target.clone());
    let t_bps = Instant::now();
    let bps_patch =
        export_patch(&bb_src, &bt_src, PatchFormat::Bps, &cancel).map_err(|e| e.to_string())?;
    let bps_applied =
        apply_patch(&bb_src, &bps_patch, PatchFormat::Bps).map_err(|e| e.to_string())?;
    let bps_ms = t_bps.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(bps_applied, bps_target);

    // 7. Pure-Rust BLAKE3 & full multi-digest + 256-bin histogram stats (16 MiB)
    let mut hash_buf = vec![0xA5u8; 16 * 1024 * 1024];
    for i in (0..hash_buf.len()).step_by(4096) {
        hash_buf[i..i + 8].copy_from_slice(b"NYBBLE!\0");
    }
    let t_b3 = Instant::now();
    let b3_digest = blake3_bytes(&hash_buf);
    let b3_secs = t_b3.elapsed().as_secs_f64();
    let b3_gbps = (16.0 / 1024.0) / b3_secs.max(1e-9);
    assert_ne!(b3_digest, [0u8; 32]);

    let hash_src = SliceSource::from(hash_buf);
    let t_stats = Instant::now();
    let stats_res = compute_selection_stats(&hash_src, 0, hash_src.len(), &cancel)
        .map_err(|e| e.to_string())?;
    let stats_secs = t_stats.elapsed().as_secs_f64();
    let stats_gbps = (16.0 / 1024.0) / stats_secs.max(1e-9);
    assert_eq!(stats_res.blake3, b3_digest);

    // 8. Streaming ASCII + UTF-16LE strings extractor (16 MiB)
    let t_strings = Instant::now();
    let (extracted, truncated) = extract_strings(
        &hash_src,
        StringExtractOptions {
            min_len: 4,
            max_results: 50_000,
            max_string_chars: 128,
            ascii: true,
            utf16_le: true,
            utf16_be: false,
        },
        &cancel,
        |_| {},
    )
    .map_err(|e| e.to_string())?;
    let strings_secs = t_strings.elapsed().as_secs_f64();
    let strings_gbps = (16.0 / 1024.0) / strings_secs.max(1e-9);
    assert!(!truncated && extracted.len() == 4096);

    // 9. 10 GiB sparse file overview minimap sampling (256 buckets x 4 KiB)
    let t_mm = Instant::now();
    let mm_buckets =
        compute_minimap_profile(&doc, 256, 4096, &cancel).map_err(|e| e.to_string())?;
    let mm_ms = t_mm.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(mm_buckets.len(), 256);

    println!("# Nybble Benchmark Run");
    println!(
        "- Platform: {}/{}",
        std::env::consts::OS,
        std::env::consts::ARCH
    );
    println!("- 10 GiB sparse file open: mean {open_mean_ms:.3} ms, p99 {open_p99_ms:.3} ms");
    println!("- Cold 4 KiB read @ 5 GiB: {cold_read_us:.1} us");
    println!("- Warm 4 KiB read @ 5 GiB (LRU hit): {warm_read_us:.2} us");
    println!(
        "- 60x16 CPU RGBA8 hex+ASCII grid 1x ({grid_w}x{grid_h}): mean {frame_mean_ms:.3} ms, p99 {frame_p99_ms:.3} ms ({:.0} FPS ceiling)",
        1000.0 / frame_mean_ms.max(0.001)
    );
    println!(
        "- 60x16 CPU RGBA8 hex+ASCII grid 2x HiDPI ({grid_2x_w}x{grid_2x_h}): mean {frame_2x_mean_ms:.3} ms, p99 {frame_2x_p99_ms:.3} ms ({:.0} FPS ceiling)",
        1000.0 / frame_2x_mean_ms.max(0.001)
    );
    println!(
        "- Self-binary ({}) sniff + parse + top expand: {exe_parse_ms:.3} ms ({} nodes)",
        exe_parsed.format.display_name(),
        exe_parsed.total_loaded_nodes()
    );
    println!(
        "- Streaming SIMD search (64 MiB): {search_gbps:.2} GiB/s ({:.2} ms)",
        search_secs * 1000.0
    );
    println!(
        "- Aligned streaming diff (16 MiB): {diff_gbps:.2} GiB/s ({:.2} ms)",
        diff_secs * 1000.0
    );
    println!(
        "- BPS patch export + apply roundtrip (1 MiB): {bps_ms:.2} ms ({} B patch)",
        bps_patch.len()
    );
    println!(
        "- Pure-Rust BLAKE3 hash (16 MiB): {b3_gbps:.2} GiB/s ({:.2} ms)",
        b3_secs * 1000.0
    );
    println!(
        "- Multi-hash + 256-bin histogram stats (16 MiB): {stats_gbps:.2} GiB/s ({:.2} ms)",
        stats_secs * 1000.0
    );
    println!(
        "- Streaming strings extractor (16 MiB): {strings_gbps:.2} GiB/s ({:.2} ms, {} hits)",
        strings_secs * 1000.0,
        extracted.len()
    );
    println!(
        "- 10 GiB minimap sampling ({} buckets x 4 KiB): {mm_ms:.2} ms",
        mm_buckets.len()
    );

    Ok(())
}

fn mean_ms(samples: &[Duration]) -> f64 {
    let sum: f64 = samples.iter().map(|d| d.as_secs_f64() * 1000.0).sum();
    sum / samples.len().max(1) as f64
}

fn mean_us(samples: &[Duration]) -> f64 {
    let sum: f64 = samples.iter().map(|d| d.as_secs_f64() * 1_000_000.0).sum();
    sum / samples.len().max(1) as f64
}

fn p99_ms(samples: &mut [Duration]) -> f64 {
    samples.sort();
    let idx = ((samples.len() as f64) * 0.99).floor() as usize;
    samples[idx.min(samples.len().saturating_sub(1))].as_secs_f64() * 1000.0
}
