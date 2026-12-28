use std::fs::OpenOptions;
use std::io::Write;
use std::sync::atomic::AtomicBool;
use std::time::Instant;

use nybble_core::document::create_sparse_file;
use nybble_core::{
    Adler32, ByteSource, ByteTransform, CompiledRegex, CopyFormat, CoreError, CrcParams, CustomCrc,
    DataInspector, Document, EditMode, Endianness, FillPattern, HexDumpOptions, InspectorField,
    MAX_REGEX_MATCH_BYTES, MAX_TRANSFORM_BYTES, MatchRuns, Md5, PagedFile, PieceTable,
    SaveStrategy, SearchMatch, SearchQuery, Sha1, Sha512, SliceSource, StringEncoding,
    StringExtractOptions, TypedSearchKind, adler32_bytes, compute_custom_crc,
    compute_minimap_profile, compute_selection_stats, concatenate_files, crc32_source,
    extract_strings, for_each_match, format_bytes, format_bytes_at, format_hex_dump,
    format_hex_lower, format_sha256_hex, md5_bytes, parse_hex_pattern, parse_hex_wildcard_pattern,
    parse_typed_search_bytes, search_all, search_all_matches, search_next, search_next_match,
    search_prev, search_prev_match, sha1_bytes, sha256_bytes, sha512_bytes, split_file_chunks,
    write_hex_dump, write_hex_dump_cancellable,
};
use tempfile::tempdir;

/// Matches of `len` bytes at `offsets`, as a search reports them.
fn matches_at(offsets: &[u64], len: usize) -> MatchRuns {
    let mut matches = MatchRuns::default();
    for &offset in offsets {
        assert!(matches.push(SearchMatch { offset, len }));
    }
    matches
}

#[test]
fn piece_table_matches_oracle_across_random_edits() {
    let initial: Vec<u8> = (0..128).map(|i| (i * 7 + 3) as u8).collect();
    let mut oracle = initial.clone();
    let src = nybble_core::SliceSource::from(initial);
    let mut pt = PieceTable::new(src.len());

    let mut state: u64 = 0xDEADBEEF_CAFEBABE;
    let mut next_u64 = || -> u64 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };

    for step in 0..250 {
        let op = next_u64() % 3;
        let cur_len = oracle.len();
        match op {
            0 => {
                // Insert
                let off = if cur_len == 0 {
                    0
                } else {
                    (next_u64() as usize) % (cur_len + 1)
                };
                let ins_len = ((next_u64() % 13) + 1) as usize;
                let data: Vec<u8> = (0..ins_len).map(|i| ((step + i) & 0xFF) as u8).collect();
                oracle.splice(off..off, data.iter().copied());
                pt.insert(off as u64, &data).unwrap();
            }
            1 => {
                // Delete
                if cur_len > 0 {
                    let off = (next_u64() as usize) % cur_len;
                    let max_del = cur_len - off;
                    let del_len = ((next_u64() as usize) % max_del.min(17)) + 1;
                    oracle.drain(off..off + del_len);
                    pt.delete(off as u64, del_len as u64).unwrap();
                }
            }
            _ => {
                // Overwrite (including extending at/near EOF)
                let off = if cur_len == 0 {
                    0
                } else {
                    (next_u64() as usize) % (cur_len + 1)
                };
                let ov_len = ((next_u64() % 9) + 1) as usize;
                let data: Vec<u8> = (0..ov_len).map(|i| ((step * 3 + i) & 0xFF) as u8).collect();
                let replace_end = (off + ov_len).min(oracle.len());
                oracle.splice(off..replace_end, data.iter().copied());
                pt.overwrite(off as u64, &data).unwrap();
            }
        }

        assert_eq!(pt.len(), oracle.len() as u64);
        let mut actual = vec![0u8; oracle.len()];
        let n = pt.read_at(&src, 0, &mut actual).unwrap();
        assert_eq!(n, oracle.len());
        assert_eq!(actual, oracle, "mismatch at step {step}");
    }
}

#[test]
fn piece_table_coalesces_sequential_inserts() {
    let src = nybble_core::SliceSource::from(b"Hello World".as_slice());
    let mut pt = PieceTable::new(src.len());
    for (i, &b) in b"!".iter().enumerate() {
        pt.insert(5 + i as u64, &[b]).unwrap();
    }
    let before_count = pt.piece_count();
    for (i, &b) in b"??".iter().enumerate() {
        pt.insert(6 + i as u64, &[b]).unwrap();
    }
    assert_eq!(pt.piece_count(), before_count);
    assert_eq!(pt.read_at(&src, 0, &mut [0u8; 14]).unwrap(), 14);
}

#[test]
fn document_unlimited_undo_redo_and_dirty_tracking() {
    let mut doc = Document::from_bytes(b"ABCDEFGH".to_vec(), false);
    assert!(!doc.is_dirty());

    for i in 0..120u8 {
        doc.write_byte((i % 8) as u64, b'a' + (i % 26), EditMode::Overwrite)
            .unwrap();
    }
    assert!(doc.is_dirty());
    assert!(doc.can_undo());

    let mut undos = 0usize;
    while doc.undo().is_some() {
        undos += 1;
    }
    assert_eq!(undos, 120);
    assert!(!doc.is_dirty());
    assert_eq!(doc.read_vec(0, 8).unwrap(), b"ABCDEFGH");

    let mut redos = 0usize;
    while doc.redo().is_some() {
        redos += 1;
    }
    assert_eq!(redos, 120);
    assert!(doc.is_dirty());

    // New edit clears redo stack
    assert!(doc.undo().is_some());
    assert!(doc.can_redo());
    doc.insert(0, b"Z").unwrap();
    assert!(!doc.can_redo());
}

#[test]
fn read_only_document_rejects_mutations() {
    let mut doc = Document::from_bytes(b"1234".to_vec(), true);
    assert!(matches!(doc.insert(0, b"x"), Err(CoreError::ReadOnly)));
    assert!(matches!(doc.overwrite(0, b"x"), Err(CoreError::ReadOnly)));
    assert!(matches!(doc.delete(0, 1), Err(CoreError::ReadOnly)));
}

#[test]
fn atomic_save_and_save_as_preserve_contents_and_clear_dirty() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("sample.bin");
    std::fs::write(&path, b"0123456789").unwrap();

    let mut doc = Document::open(&path, false).unwrap();
    doc.overwrite(2, b"ABCD").unwrap();
    doc.insert(10, b"XYZ").unwrap();
    assert!(doc.is_dirty());

    let mut saw_progress = false;
    let strategy = doc
        .save(SaveStrategy::Smart, |p| {
            if p.bytes_written > 0 {
                saw_progress = true;
            }
        })
        .unwrap();
    assert_eq!(strategy, SaveStrategy::AtomicSibling);
    assert!(saw_progress);
    assert!(!doc.is_dirty());
    assert_eq!(std::fs::read(&path).unwrap(), b"01ABCD6789XYZ");

    let copy_path = dir.path().join("copy.bin");
    doc.save_as(&copy_path, |_| {}).unwrap();
    assert_eq!(doc.path(), Some(copy_path.as_path()));
    assert_eq!(std::fs::read(&copy_path).unwrap(), b"01ABCD6789XYZ");
}

/// Returns `true`, after saying why, if `test` must skip its check that creates a 10 GiB file.
///
/// `create_sparse_file` only calls `set_len`, which does not make a sparse file on NTFS, so on
/// Windows each such test writes about 10 GiB to the temp dir and runs for minutes. There
/// they run only with `NYBBLE_BIG_FILE_TESTS=1` (as in CI); other platforms always run them.
fn skip_big_file_test(test: &str) -> bool {
    let requested = std::env::var_os("NYBBLE_BIG_FILE_TESTS").is_some_and(|v| v == "1");
    if cfg!(windows) && !requested {
        eprintln!(
            "{test}: skipping the 10 GiB file check on Windows, where it writes about 10 GiB \
             to the temp dir (NTFS files are not sparse); set NYBBLE_BIG_FILE_TESTS=1 to run it"
        );
        return true;
    }
    false
}

/// These have no length to page through, and used to open as empty documents.
#[cfg(unix)]
#[test]
fn only_regular_files_open_as_documents() {
    let dir = tempdir().unwrap();
    // Opening one waits for a writer, which never comes here.
    let fifo = dir.path().join("fifo");
    let made = std::process::Command::new("mkfifo").arg(&fifo).status();
    assert!(made.expect("run mkfifo").success());
    for path in [std::path::Path::new("/dev/null"), dir.path(), &fifo] {
        let err = Document::open(path, true).unwrap_err().to_string();
        assert!(err.ends_with("is not a regular file"), "{err}");
    }
}

#[test]
fn ten_gib_sparse_file_opens_under_50ms_and_supports_inplace_patch() {
    if skip_big_file_test("ten_gib_sparse_file_opens_under_50ms_and_supports_inplace_patch") {
        return;
    }
    const TEN_GIB: u64 = 10 * 1024 * 1024 * 1024;
    const FIVE_GIB: u64 = 5 * 1024 * 1024 * 1024;

    let dir = tempdir().unwrap();
    let path = dir.path().join("disk_10gib.img");
    {
        let mut f = create_sparse_file(&path, TEN_GIB).unwrap();
        use std::io::{Seek, SeekFrom};
        f.seek(SeekFrom::Start(0)).unwrap();
        f.write_all(b"HEAD_MAGIC").unwrap();
        f.seek(SeekFrom::Start(FIVE_GIB)).unwrap();
        f.write_all(b"MID_SECTOR").unwrap();
        f.seek(SeekFrom::Start(TEN_GIB - 16)).unwrap();
        f.write_all(b"TAIL_MARKER_1234").unwrap();
        f.sync_all().unwrap();
    }

    let t0 = Instant::now();
    let mut doc = Document::open(&path, false).unwrap();
    let open_elapsed = t0.elapsed();
    assert!(
        open_elapsed.as_millis() < 50,
        "10 GiB open took {:?} (expected < 50ms)",
        open_elapsed
    );
    assert_eq!(doc.len(), TEN_GIB);

    assert_eq!(doc.read_vec(0, 10).unwrap(), b"HEAD_MAGIC");
    assert_eq!(doc.read_vec(FIVE_GIB, 10).unwrap(), b"MID_SECTOR");
    assert_eq!(doc.read_vec(TEN_GIB - 16, 16).unwrap(), b"TAIL_MARKER_1234");

    // Patch 4 bytes at 5 GiB and save with Smart -> InPlaceOverwrite
    doc.overwrite(FIVE_GIB + 4, b"PATCH").unwrap();
    assert!(doc.is_overwrite_only());
    let used = doc.save(SaveStrategy::Smart, |_| {}).unwrap();
    assert_eq!(used, SaveStrategy::InPlaceOverwrite);
    assert!(!doc.is_dirty());

    // Reopen independently to verify disk state
    let reopened = PagedFile::open(&path).unwrap();
    assert_eq!(reopened.len(), TEN_GIB);
    assert_eq!(reopened.read_vec(FIVE_GIB, 10).unwrap(), b"MID_PATCHR");
}

#[test]
fn streaming_search_finds_matches_across_page_and_piece_boundaries() {
    // Construct 140 KiB buffer so we cross multiple 64 KiB page boundaries
    let mut raw = vec![0xAAu8; 140 * 1024];
    // Place match straddling the 64 KiB page boundary (65536 - 2 .. + 4)
    let page_boundary = 64 * 1024;
    raw[page_boundary - 2..page_boundary + 4].copy_from_slice(b"NYBBLE");

    let dir = tempdir().unwrap();
    let path = dir.path().join("search.bin");
    std::fs::write(&path, &raw).unwrap();

    let mut doc = Document::open(&path, false).unwrap();
    // Insert "He" before an existing "llo" in original file? Even better: patch at 128 KiB
    doc.overwrite(128 * 1024 - 1, b"ny").unwrap();
    doc.insert(128 * 1024 + 1, b"bble").unwrap();
    // Now "nybble" straddles an Add piece and Original/Add boundaries

    let snap = doc.snapshot();
    let cancel = AtomicBool::new(false);

    let hex = parse_hex_pattern("0x4E 59 42 42 4C 45").unwrap();
    let found_hex = search_next(&snap, &SearchQuery::Bytes(hex), 0, &cancel, |_| {}).unwrap();
    assert_eq!(found_hex, Some((page_boundary - 2) as u64));

    let found_all = search_all(
        &snap,
        &SearchQuery::Utf8 {
            text: "NyBbLe".to_owned(),
            case_sensitive: false,
        },
        0,
        10,
        &cancel,
        |_| {},
    )
    .unwrap();
    assert_eq!(
        found_all,
        vec![(page_boundary - 2) as u64, (128 * 1024 - 1) as u64]
    );

    // Verify cancellation
    cancel.store(true, std::sync::atomic::Ordering::Relaxed);
    let cancelled = search_next(&snap, &SearchQuery::Bytes(vec![0xFF]), 0, &cancel, |_| {});
    assert!(matches!(cancelled, Err(CoreError::Cancelled)));
}

#[test]
fn external_modification_detected_after_truncate() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("ext.bin");
    std::fs::write(&path, b"12345678").unwrap();

    let doc = Document::open(&path, false).unwrap();
    assert!(!doc.check_external_modification().unwrap());

    let mut f = OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(&path)
        .unwrap();
    f.write_all(b"123").unwrap();
    f.sync_all().unwrap();

    assert!(doc.check_external_modification().unwrap());
}

/// Runs everything that hashes, searches or exports all bytes of `source`. Returns what each of
/// them found, or why it failed, after its name.
fn scan_in_every_way(source: &dyn ByteSource) -> Vec<(String, Result<String, String>)> {
    fn show<T: std::fmt::Debug>(result: Result<T, CoreError>) -> Result<String, String> {
        result
            .map(|found| format!("{found:?}"))
            .map_err(|e| e.to_string())
    }
    let len = source.len();
    let no = &AtomicBool::new(false);
    let mut dump = Vec::new();
    let dumped = write_hex_dump(source, 0, len, HexDumpOptions::default(), &mut dump);
    let strings = StringExtractOptions::default();
    let mut results = vec![
        (
            "hashes".to_owned(),
            show(compute_selection_stats(source, 0, len, no)),
        ),
        (
            "custom CRC".to_owned(),
            show(compute_custom_crc(source, 0, len, CrcParams::CRC32C, no)),
        ),
        ("CRC32".to_owned(), show(crc32_source(source, no))),
        (
            "strings".to_owned(),
            show(extract_strings(source, strings, no, |_| {})),
        ),
        ("hex dump".to_owned(), show(dumped.map(|()| dump))),
    ];
    for query in [
        SearchQuery::Bytes(b"ab".to_vec()),
        SearchQuery::MaskedBytes(parse_hex_wildcard_pattern("61 ??").unwrap()),
        SearchQuery::Utf8 {
            text: "\u{e9}".to_owned(),
            case_sensitive: false,
        },
        SearchQuery::Utf16 {
            text: "ab".to_owned(),
            endian: Endianness::Little,
            case_sensitive: false,
        },
        SearchQuery::Regex {
            pattern: "a[bc]".to_owned(),
            case_sensitive: true,
        },
    ] {
        let next = search_next_match(source, &query, 0, no, |_| {});
        let prev = search_prev_match(source, &query, len, no, |_| {});
        let all = search_all_matches(source, &query, 0, usize::MAX, no, |_| {});
        let mut to_replace = Vec::new();
        let each = for_each_match(
            source,
            &query,
            no,
            |_| {},
            |hit| {
                to_replace.push(hit);
                true
            },
        );
        results.extend([
            (format!("next {query:?}"), show(next)),
            (format!("previous {query:?}"), show(prev)),
            (format!("all {query:?}"), show(all)),
            (format!("each {query:?}"), show(each.map(|()| to_replace))),
        ]);
    }
    results
}

#[test]
fn files_cut_short_after_they_were_opened_are_not_hashed_searched_or_dumped() {
    const LEN: usize = 100_000;
    let dir = tempdir().unwrap();
    for cut_to in [0, 50_000] {
        let path = dir.path().join(format!("cut_to_{cut_to}.bin"));
        std::fs::write(&path, vec![1; LEN]).unwrap();
        let doc = Document::open(&path, true).unwrap();
        OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(cut_to as u64)
            .unwrap();

        let error = format!(
            "backing file modified externally (expected {LEN} bytes, found {cut_to} bytes)"
        );
        for (scan, result) in scan_in_every_way(&doc) {
            assert_eq!(result, Err(error.clone()), "{scan}");
        }
        // Bytes that are still there can be hashed.
        let no = AtomicBool::new(false);
        let left = compute_selection_stats(&doc, 0, cut_to as u64, &no).unwrap();
        assert_eq!(left.sha256, sha256_bytes(&vec![1; cut_to]));
    }
}

#[test]
fn sources_with_fewer_bytes_than_their_length_are_scanned_up_to_their_end() {
    /// Has too large a length, like the size that the system reports for files in `/sys`.
    struct Overstated(&'static [u8]);

    impl ByteSource for Overstated {
        fn len(&self) -> u64 {
            4096
        }

        fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, CoreError> {
            self.0.read_at(offset, buf)
        }
    }

    for bytes in [&b""[..], b"abc \xC3\x89 a\0b\0 A\0B\0 ab \xC3\xA9 ac"] {
        assert_eq!(
            scan_in_every_way(&Overstated(bytes)),
            scan_in_every_way(&SliceSource::from(bytes))
        );
    }
}

#[test]
fn data_inspector_and_copy_formats_work_for_both_endiannesses() {
    let bytes = [0x89u8, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
    let le = DataInspector::decode(&bytes, Endianness::Little);
    let be = DataInspector::decode(&bytes, Endianness::Big);

    assert_eq!(le.u8_val, Some(0x89));
    assert_eq!(le.i8_val, Some(-119));
    assert_eq!(le.binary_bits.as_deref(), Some("10001001"));
    assert_eq!(le.u16_val, Some(0x5089));
    assert_eq!(be.u16_val, Some(0x8950));
    assert_eq!(le.u32_val, Some(0x474E5089));
    assert_eq!(be.u32_val, Some(0x89504E47));
    assert_eq!(be.u64_val, Some(0x89504E470D0A1A0A));

    let ascii_bytes = b"A\xC3\xA9"; // 'A' + UTF-8 'é'
    let utf8_res = DataInspector::decode(&ascii_bytes[1..], Endianness::Little);
    assert_eq!(utf8_res.utf8_char, Some('é'));

    let sample = [0x89u8, 0x50, 0x00, 0x41];
    assert_eq!(format_bytes(&sample, CopyFormat::RawHex), "89500041");
    assert_eq!(format_bytes(&sample, CopyFormat::SpacedHex), "89 50 00 41");
    assert_eq!(
        format_bytes(&sample, CopyFormat::CArray),
        "{ 0x89, 0x50, 0x00, 0x41 }"
    );
    assert_eq!(
        format_bytes(&sample, CopyFormat::RustArray),
        "[0x89, 0x50, 0x00, 0x41]"
    );
    assert_eq!(format_bytes(&sample, CopyFormat::AsciiText), ".P.A");
}

#[test]
fn search_prev_and_c_rust_hex_parse_work_across_boundaries() {
    assert_eq!(
        parse_hex_pattern("{ 0x89, 0x50, 0x4E, 0x47 }").unwrap(),
        vec![0x89, 0x50, 0x4E, 0x47]
    );
    assert_eq!(
        parse_hex_pattern("[0xCA, 0xFE, 0xBA, 0xBE]").unwrap(),
        vec![0xCA, 0xFE, 0xBA, 0xBE]
    );

    let mut raw = vec![0x11u8; 160 * 1024];
    raw[100..106].copy_from_slice(b"MARKER");
    raw[65534..65540].copy_from_slice(b"MARKER"); // straddles 64 KiB boundary
    raw[140_000..140_006].copy_from_slice(b"MARKER");

    let dir = tempdir().unwrap();
    let path = dir.path().join("prev_search.bin");
    std::fs::write(&path, &raw).unwrap();
    let doc = Document::open(&path, true).unwrap();
    let snap = doc.snapshot();
    let cancel = AtomicBool::new(false);
    let q = SearchQuery::Utf8 {
        text: "marker".to_owned(),
        case_sensitive: false,
    };

    assert_eq!(
        search_prev(&snap, &q, snap.len(), &cancel, |_| {}).unwrap(),
        Some(140_000)
    );
    assert_eq!(
        search_prev(&snap, &q, 140_000, &cancel, |_| {}).unwrap(),
        Some(65534)
    );
    assert_eq!(
        search_prev(&snap, &q, 65534, &cancel, |_| {}).unwrap(),
        Some(100)
    );
    assert_eq!(search_prev(&snap, &q, 100, &cancel, |_| {}).unwrap(), None);

    // Non-ASCII case-insensitive backward search honors before_offset
    let uni_src = nybble_core::SliceSource::from("CAFÉ .. café .. CAFÉ".as_bytes());
    let uq = SearchQuery::Utf8 {
        text: "café".to_owned(),
        case_sensitive: false,
    };
    let first_off = "CAFÉ .. ".len() as u64;
    assert_eq!(
        search_prev(&uni_src, &uq, first_off + 2, &cancel, |_| {}).unwrap(),
        Some(first_off)
    );
    assert_eq!(
        search_prev(&uni_src, &uq, first_off, &cancel, |_| {}).unwrap(),
        Some(0)
    );
}

#[test]
fn snapshot_streaming_save_cancel_and_replace_range_work() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("stream_save.bin");
    std::fs::write(&path, b"0123456789").unwrap();

    let mut doc = Document::open(&path, false).unwrap();
    doc.replace_range(2, 5, b"XY").unwrap();
    assert_eq!(doc.read_vec(0, 16).unwrap(), b"01XY6789");
    assert!(doc.undo().is_some());
    assert_eq!(doc.read_vec(0, 16).unwrap(), b"0123456789");
    assert!(doc.redo().is_some());
    assert_eq!(doc.read_vec(0, 16).unwrap(), b"01XY6789");

    let epoch = doc.edit_epoch();
    let snap = doc.snapshot();
    let cancel = AtomicBool::new(true);
    let res = snap.write_atomic_to_path(&path, &cancel, |_| {});
    assert!(matches!(res, Err(CoreError::Cancelled)));
    assert_eq!(std::fs::read(&path).unwrap(), b"0123456789");

    let cancel_ok = AtomicBool::new(false);
    snap.write_atomic_to_path(&path, &cancel_ok, |_| {})
        .unwrap();
    // Simulate a raced edit before finalize_saved_file arrives:
    assert!(!doc.finalize_saved_file(path.clone(), epoch + 999).unwrap());
    assert!(doc.is_dirty());
    // Finalizing with the snapshot's epoch rebinds cleanly and clears dirty:
    assert!(doc.finalize_saved_file(path.clone(), epoch).unwrap());
    assert!(!doc.is_dirty());
    assert_eq!(std::fs::read(&path).unwrap(), b"01XY6789");
}

#[test]
fn sha256_nist_vectors_and_selection_stats() {
    assert_eq!(
        format_sha256_hex(&sha256_bytes(b"")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        format_sha256_hex(&sha256_bytes(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        format_sha256_hex(&sha256_bytes(
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
        )),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );

    let data = vec![0x00u8, b'A', b'A', 0xFF];
    let src = SliceSource::from(data);
    let stats = compute_selection_stats(&src, 0, 4, &AtomicBool::new(false)).unwrap();
    assert_eq!(stats.len, 4);
    assert_eq!(stats.min_byte, Some(0x00));
    assert_eq!(stats.max_byte, Some(0xFF));
    assert_eq!(stats.zero_count, 1);
    assert_eq!(stats.printable_ascii_count, 2);
    assert!((stats.entropy - 1.5).abs() < 1e-6);
    assert_eq!(stats.sha256, sha256_bytes(&[0x00, b'A', b'A', 0xFF]));
}

#[test]
fn wildcard_hex_search_forward_backward_all_and_boundaries() {
    let pat = parse_hex_wildcard_pattern("89 ?? 4? 47").unwrap();
    assert_eq!(pat.len(), 4);
    assert!(pat[0].matches(0x89));
    assert!(pat[1].matches(0xAB));
    assert!(pat[2].matches(0x4E));
    assert!(!pat[2].matches(0x5E));
    assert!(parse_hex_wildcard_pattern("89 ?").is_err());

    let mut raw = vec![0x11u8; 160 * 1024];
    raw[10..14].copy_from_slice(&[0x89, 0x01, 0x4E, 0x47]);
    // Straddles 64 KiB boundary
    raw[65535..65539].copy_from_slice(&[0x89, 0xFE, 0x41, 0x47]);
    raw[140_000..140_004].copy_from_slice(&[0x89, 0x99, 0x4F, 0x47]);

    let src = SliceSource::from(raw);
    let q = SearchQuery::MaskedBytes(pat);
    let cancel = AtomicBool::new(false);

    let all = search_all(&src, &q, 0, 100, &cancel, |_| {}).unwrap();
    assert_eq!(all, vec![10, 65535, 140_000]);
    assert_eq!(
        search_next(&src, &q, 11, &cancel, |_| {}).unwrap(),
        Some(65535)
    );
    assert_eq!(
        search_prev(&src, &q, 140_000, &cancel, |_| {}).unwrap(),
        Some(65535)
    );
    assert_eq!(
        search_prev(&src, &q, 65535, &cancel, |_| {}).unwrap(),
        Some(10)
    );

    // Pure nibble-wildcard pattern without any full exact byte
    let q_no_anchor = SearchQuery::MaskedBytes(parse_hex_wildcard_pattern("4? ??").unwrap());
    let small = SliceSource::from(vec![0x10, 0x4A, 0xBB, 0x20, 0x4C, 0xDD]);
    assert_eq!(
        search_all(&small, &q_no_anchor, 0, 10, &cancel, |_| {}).unwrap(),
        vec![1, 4]
    );
    assert_eq!(
        search_prev(&small, &q_no_anchor, 4, &cancel, |_| {}).unwrap(),
        Some(1)
    );
}

#[test]
fn inspector_encode_roundtrips_le_be_hex_float_and_utf8() {
    let b_u32_le =
        DataInspector::encode(InspectorField::U32, "0x1234_5678", Endianness::Little).unwrap();
    assert_eq!(b_u32_le, 0x1234_5678u32.to_le_bytes());

    let b_i16_be = DataInspector::encode(InspectorField::I16, "-1234", Endianness::Big).unwrap();
    assert_eq!(b_i16_be, (-1234i16).to_be_bytes());

    let b_f32 = DataInspector::encode(InspectorField::F32, "3.5", Endianness::Little).unwrap();
    assert_eq!(
        DataInspector::decode(&b_f32, Endianness::Little).f32_val,
        Some(3.5f32)
    );

    let b_utf8 = DataInspector::encode(InspectorField::Utf8, "café", Endianness::Little).unwrap();
    assert_eq!(b_utf8, "café".as_bytes());
    assert!(matches!(
        DataInspector::encode(InspectorField::U8, "999", Endianness::Little),
        Err(CoreError::InvalidInspectorValue(_))
    ));
}

#[test]
fn dirty_ranges_and_replace_occurrences_single_undo() {
    let mut doc = Document::from_bytes(b"aa__aa__aa".to_vec(), false);
    assert!(doc.dirty_ranges_in(0, doc.len()).is_empty());

    let count = doc
        .replace_occurrences(&matches_at(&[0, 4, 8], 2), b"XYZ")
        .unwrap();
    assert_eq!(count, 3);
    assert_eq!(doc.read_vec(0, 32).unwrap(), b"XYZ__XYZ__XYZ");

    let dirty = doc.dirty_ranges_in(0, doc.len());
    assert_eq!(dirty, vec![(0, 3), (5, 8), (10, 13)]);

    // Single undo restores all occurrences atomically
    assert!(doc.undo().is_some());
    assert_eq!(doc.read_vec(0, 32).unwrap(), b"aa__aa__aa");
    assert!(doc.dirty_ranges_in(0, doc.len()).is_empty());
}

#[test]
fn external_modification_detects_atomic_rename_and_acknowledges() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("atomic.bin");
    std::fs::write(&path, b"OLD_DATA").unwrap();

    let mut doc = Document::open(&path, false).unwrap();
    assert!(!doc.check_external_modification().unwrap());

    // Replace via atomic sibling rename (changes inode / mtime even with identical length)
    let tmp = dir.path().join("atomic.bin.tmp");
    std::fs::write(&tmp, b"NEW_DATA").unwrap();
    std::fs::rename(&tmp, &path).unwrap();

    assert!(doc.check_external_modification().unwrap());
    doc.acknowledge_external_modification();
    assert!(!doc.check_external_modification().unwrap());
}

#[test]
fn replace_occurrences_handles_multi_piece_adjacent_and_large_counts() {
    // 1. Multi-piece spanning match + back-to-back adjacent matches + empty deletion
    let mut doc = Document::from_bytes(b"AABBCCDDEE".to_vec(), false);
    doc.insert(3, b"XX").unwrap(); // splits Original piece across "AAB" + "XX" + "BCCDDEE"
    assert_eq!(doc.read_vec(0, 32).unwrap(), b"AABXXBCCDDEE");
    assert!(doc.piece_count() >= 3);

    // Replace "XXBC" (spans pieces [3..5] and [5..7]) AND adjacent "CD" at 7..9 -> single undo
    let replaced = doc
        .replace_occurrences(&matches_at(&[3, 7], 2), b"!")
        .unwrap();
    // [3..5)="XX", [7..9)="CD"
    assert_eq!(replaced, 2);
    assert_eq!(doc.read_vec(0, 32).unwrap(), b"AAB!BC!DEE");

    // Empty replacement deletion of adjacent 2-byte spans "!!" after creating adjacent matches
    let mut adj = Document::from_bytes(b"AAAA__".to_vec(), false);
    assert_eq!(
        adj.replace_occurrences(&matches_at(&[0, 2], 2), b"")
            .unwrap(),
        2
    );
    assert_eq!(adj.read_vec(0, 16).unwrap(), b"__");
    assert!(adj.undo().is_some());
    assert_eq!(adj.read_vec(0, 16).unwrap(), b"AAAA__");

    // 2. Large 5,000-occurrence replacement in O(P + N) with single undo
    let mut large = Vec::with_capacity(5_000 * 4);
    let mut offsets = Vec::with_capacity(5_000);
    for i in 0..5_000u64 {
        offsets.push(i * 4);
        large.extend_from_slice(b"ABCD");
    }
    let mut big_doc = Document::from_bytes(large, false);
    let start = Instant::now();
    let count = big_doc
        .replace_occurrences(&matches_at(&offsets, 2), b"XYZ")
        .unwrap();
    assert_eq!(count, 5_000);
    assert_eq!(big_doc.len(), 5_000 * 5);
    assert!(
        start.elapsed().as_secs_f64() < 1.0,
        "batch replace unexpectedly slow: {:?}",
        start.elapsed()
    );
    assert_eq!(big_doc.read_vec(0, 10).unwrap(), b"XYZCDXYZCD");
    assert!(big_doc.undo().is_some());
    assert_eq!(big_doc.read_vec(0, 8).unwrap(), b"ABCDABCD");
}

#[test]
fn replace_occurrences_fills_blank_areas_and_saves_in_place() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("blank.bin");
    let mut bytes = vec![0u8; 300_000];
    bytes[1_000] = 7;
    std::fs::write(&path, &bytes).unwrap();

    let mut doc = Document::open(&path, false).unwrap();
    let zeros: Vec<u64> = (0..300_000).filter(|&offset| offset != 1_000).collect();
    let count = doc
        .replace_occurrences(&matches_at(&zeros, 1), &[0xFF])
        .unwrap();
    assert_eq!(count, 299_999);
    assert_eq!(
        doc.dirty_ranges_in(990, 1_010),
        [(990, 1_000), (1_001, 1_010)]
    );

    bytes.fill(0xFF);
    bytes[1_000] = 7;
    assert_eq!(doc.read_vec(0, 300_000).unwrap(), bytes);
    doc.save(SaveStrategy::InPlaceOverwrite, |_| {}).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), bytes);

    // Nothing changes if a match lies outside of the document.
    let outside = matches_at(&[0, 299_999], 2);
    assert!(matches!(
        doc.replace_occurrences(&outside, b""),
        Err(CoreError::OutOfBounds { .. })
    ));
    assert!(!doc.is_dirty() && !doc.can_undo());
}

#[test]
fn for_each_match_skips_overlapping_matches_across_search_chunks() {
    let ignoring_case = |text: &str| SearchQuery::Utf8 {
        text: text.to_owned(),
        case_sensitive: false,
    };
    let utf16 = |text: &str| SearchQuery::Utf16 {
        text: text.to_owned(),
        endian: Endianness::Little,
        case_sensitive: false,
    };
    let wildcard =
        |pattern: &str| SearchQuery::MaskedBytes(parse_hex_wildcard_pattern(pattern).unwrap());
    // Each source repeats two bytes past the end of the first 1 MiB chunk that is searched.
    for (unit, query) in [
        (*b"aa", SearchQuery::Bytes(b"aaaaaa".to_vec())),
        (*b"aa", wildcard("61 ?? 61 61 ?? 61")),
        (*b"aa", wildcard("6? 6? 6? 6? 6? 6?")),
        (*b"aa", ignoring_case("AAAAAA")),
        (*b"\xC3\xA4", ignoring_case("ÄÄÄ")),
        (*b"a\0", utf16("AAA")),
        (*b"aa", utf16("\u{6161}\u{6161}\u{6161}")),
        (
            *b"aa",
            SearchQuery::Regex {
                pattern: "a{6}".to_owned(),
                case_sensitive: true,
            },
        ),
    ] {
        let src = SliceSource::from(unit.repeat(530_000));
        let mut matches = MatchRuns::default();
        let cancel = AtomicBool::new(false);
        for_each_match(
            &src,
            &query,
            &cancel,
            |_| {},
            |hit| {
                assert_eq!((hit.offset % 6, hit.len), (0, 6), "{query:?}");
                matches.push(hit)
            },
        )
        .unwrap();
        assert_eq!(matches.count(), 1_060_000 / 6, "{query:?}");
        assert_eq!(matches.runs().len(), 1, "{query:?}");

        // Find All also lists the matches that overlap, except those of a regular expression.
        let step = match query {
            SearchQuery::Regex { .. } => 6,
            _ if unit == *b"aa" => 1,
            _ => 2,
        };
        let all = search_all(&src, &query, 0, 3, &cancel, |_| {}).unwrap();
        assert_eq!(all, [0, step, 2 * step], "{query:?}");
    }
}

#[test]
fn rich_inspector_decodes_and_encodes_all_new_types() {
    // IEEE-754 f16 (1.5 -> 0x3E00, -2.0 -> 0xC000, subnormal 0x0001 -> 2^-24)
    let f16_bytes = DataInspector::encode(InspectorField::F16, "1.5", Endianness::Little).unwrap();
    assert_eq!(f16_bytes, [0x00, 0x3E]);
    assert_eq!(
        DataInspector::decode(&f16_bytes, Endianness::Little).f16_val,
        Some(1.5)
    );
    let sub = DataInspector::decode(&[0x00, 0x01], Endianness::Big)
        .f16_val
        .unwrap();
    assert!((sub - 2.0f32.powi(-24)).abs() < 1e-12);

    // UTF-16LE / BE
    let u16_le = DataInspector::encode(InspectorField::Utf16, "AB", Endianness::Little).unwrap();
    assert_eq!(u16_le, [b'A', 0, b'B', 0]);
    let u16_be = DataInspector::encode(InspectorField::Utf16, "AB", Endianness::Big).unwrap();
    assert_eq!(u16_be, [0, b'A', 0, b'B']);

    // ULEB128 & SLEB128
    let uleb =
        DataInspector::encode(InspectorField::Uleb128, "624485", Endianness::Little).unwrap();
    assert_eq!(uleb, [0xE5, 0x8E, 0x26]);
    assert_eq!(
        DataInspector::decode(&uleb, Endianness::Little).uleb128,
        Some((624_485, 3))
    );
    let sleb =
        DataInspector::encode(InspectorField::Sleb128, "-123456", Endianness::Little).unwrap();
    assert_eq!(sleb, [0xC0, 0xBB, 0x78]);
    assert_eq!(
        DataInspector::decode(&sleb, Endianness::Little).sleb128,
        Some((-123_456, 3))
    );
    // Unterminated / overflow LEB128 returns None safely
    assert_eq!(
        DataInspector::decode(&[0x80; 11], Endianness::Little).uleb128,
        None
    );

    // UnixTime32 & UnixTime64
    let ts32 = DataInspector::encode(
        InspectorField::UnixTime32,
        "2024-02-29T12:34:56Z",
        Endianness::Little,
    )
    .unwrap();
    assert_eq!(
        DataInspector::decode(&ts32, Endianness::Little)
            .unix_time32
            .as_deref(),
        Some("2024-02-29T12:34:56Z")
    );
    let ts64 = DataInspector::encode(
        InspectorField::UnixTime64,
        "1969-12-31T23:59:59Z",
        Endianness::Big,
    )
    .unwrap();
    assert_eq!(ts64, (-1i64).to_be_bytes());
    assert_eq!(
        DataInspector::decode(&ts64, Endianness::Big)
            .unix_time64
            .as_deref(),
        Some("1969-12-31T23:59:59Z")
    );

    // Windows FILETIME (2024-01-02T03:04:05Z)
    let ft = DataInspector::encode(
        InspectorField::FileTime,
        "2024-01-02T03:04:05Z",
        Endianness::Little,
    )
    .unwrap();
    assert_eq!(
        DataInspector::decode(&ft, Endianness::Little)
            .filetime
            .as_deref(),
        Some("2024-01-02T03:04:05Z")
    );

    // DOS DateTime
    let dos = DataInspector::encode(
        InspectorField::DosDateTime,
        "2024-11-05 14:22:10",
        Endianness::Little,
    )
    .unwrap();
    assert_eq!(
        DataInspector::decode(&dos, Endianness::Little)
            .dos_datetime
            .as_deref(),
        Some("2024-11-05 14:22:10")
    );
    // Invalid DOS date (month 13) decodes to None
    assert_eq!(
        DataInspector::decode(&[0x00, 0x00, 0xA1, 0x01], Endianness::Little).dos_datetime,
        None
    );

    // UUID / Microsoft mixed-endian GUID
    let uuid_str = "00112233-4455-6677-8899-aabbccddeeff";
    let uuid_be = DataInspector::encode(InspectorField::Uuid, uuid_str, Endianness::Big).unwrap();
    assert_eq!(
        uuid_be,
        [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff
        ]
    );
    let uuid_le =
        DataInspector::encode(InspectorField::Uuid, uuid_str, Endianness::Little).unwrap();
    assert_eq!(
        uuid_le,
        [
            0x33, 0x22, 0x11, 0x00, 0x55, 0x44, 0x77, 0x66, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff
        ]
    );
    assert_eq!(
        DataInspector::decode(&uuid_le, Endianness::Little)
            .uuid
            .as_deref(),
        Some(uuid_str)
    );

    // RGBA8
    let rgba = DataInspector::encode(InspectorField::Rgba8, "#1A2B3C", Endianness::Little).unwrap();
    assert_eq!(rgba, [0x1A, 0x2B, 0x3C, 0xFF]);
    assert_eq!(
        DataInspector::decode(&rgba, Endianness::Little).rgba8,
        Some([0x1A, 0x2B, 0x3C, 0xFF])
    );

    // Invalid inputs rejected cleanly
    assert!(matches!(
        DataInspector::encode(
            InspectorField::DosDateTime,
            "1979-01-01 00:00:00",
            Endianness::Little
        ),
        Err(CoreError::InvalidInspectorValue(_))
    ));
    assert!(matches!(
        DataInspector::encode(InspectorField::Rgba8, "XYZ", Endianness::Little),
        Err(CoreError::InvalidInspectorValue(_))
    ));
}

#[test]
fn document_fill_insert_and_bitwise_transforms_single_undo() {
    let mut doc = Document::from_bytes(vec![0x10, 0x20, 0x30, 0x40, 0x50, 0x60], false);

    // Fill range with repeating hex pattern
    assert_eq!(
        doc.fill_range(1, 4, &FillPattern::Bytes(vec![0xAA, 0xBB]))
            .unwrap(),
        4
    );
    assert_eq!(
        doc.read_vec(0, 16).unwrap(),
        vec![0x10, 0xAA, 0xBB, 0xAA, 0xBB, 0x60]
    );

    // Repeating-key XOR and inverse XOR
    assert_eq!(
        doc.transform_range(1, 4, &ByteTransform::Xor(vec![0xFF, 0x0F]))
            .unwrap(),
        4
    );
    assert_eq!(
        doc.read_vec(0, 16).unwrap(),
        vec![0x10, 0x55, 0xB4, 0x55, 0xB4, 0x60]
    );
    assert!(doc.undo().is_some());
    assert_eq!(
        doc.read_vec(0, 16).unwrap(),
        vec![0x10, 0xAA, 0xBB, 0xAA, 0xBB, 0x60]
    );

    // ByteSwap32
    assert_eq!(
        doc.transform_range(1, 4, &ByteTransform::ByteSwap32)
            .unwrap(),
        4
    );
    assert_eq!(
        doc.read_vec(0, 16).unwrap(),
        vec![0x10, 0xBB, 0xAA, 0xBB, 0xAA, 0x60]
    );

    // Insert incrementing pattern block
    assert_eq!(
        doc.insert_pattern(2, 4, &FillPattern::Incrementing { start: 1, step: 2 })
            .unwrap(),
        4
    );
    assert_eq!(
        doc.read_vec(0, 16).unwrap(),
        vec![0x10, 0xBB, 1, 3, 5, 7, 0xAA, 0xBB, 0xAA, 0x60]
    );

    // Other transforms (Add/Sub/Shift/Rotate/Not/And/Or/ByteSwap16/ByteSwap64)
    let mut t = Document::from_bytes(vec![0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08], false);
    t.transform_range(0, 7, &ByteTransform::Add(1)).unwrap();
    t.transform_range(0, 7, &ByteTransform::Sub(1)).unwrap();
    t.transform_range(0, 7, &ByteTransform::RotateLeft(3))
        .unwrap();
    t.transform_range(0, 7, &ByteTransform::RotateRight(3))
        .unwrap();
    assert_eq!(t.read_vec(0, 8).unwrap(), vec![1, 2, 3, 4, 5, 6, 7, 8]);
    t.transform_range(0, 7, &ByteTransform::ByteSwap64).unwrap();
    assert_eq!(t.read_vec(0, 8).unwrap(), vec![8, 7, 6, 5, 4, 3, 2, 1]);
    t.transform_range(0, 1, &ByteTransform::ByteSwap16).unwrap();
    assert_eq!(t.read_vec(0, 2).unwrap(), vec![7, 8]);
    t.transform_range(0, 0, &ByteTransform::Not).unwrap();
    t.transform_range(0, 0, &ByteTransform::And(0x0F)).unwrap();
    t.transform_range(0, 0, &ByteTransform::Or(0xA0)).unwrap();
    t.transform_range(0, 0, &ByteTransform::ShiftLeft(1))
        .unwrap();
    t.transform_range(0, 0, &ByteTransform::ShiftRight(1))
        .unwrap();

    // Error guards
    let mut ro = Document::from_bytes(vec![1, 2, 3], true);
    assert!(matches!(
        ro.fill_range(0, 1, &FillPattern::Bytes(vec![0])),
        Err(CoreError::ReadOnly)
    ));
    assert!(matches!(
        doc.insert_pattern(0, MAX_TRANSFORM_BYTES + 1, &FillPattern::Bytes(vec![0])),
        Err(CoreError::TransformError(_))
    ));
    assert!(matches!(
        doc.transform_range(0, 1, &ByteTransform::ShiftLeft(8)),
        Err(CoreError::TransformError(_))
    ));
}

#[test]
fn extended_hashes_adler32_and_custom_crc_vectors() {
    assert_eq!(
        format_hex_lower(&md5_bytes(b"abc")),
        "900150983cd24fb0d6963f7d28e17f72"
    );
    assert_eq!(
        format_hex_lower(&sha1_bytes(b"abc")),
        "a9993e364706816aba3e25717850c26c9cd0d89d"
    );
    assert_eq!(
        format_hex_lower(&sha512_bytes(b"abc")),
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
    );
    assert_eq!(adler32_bytes(b"Wikipedia"), 0x11E6_0398);

    // Check streaming across chunk boundaries for MD5/SHA1/SHA512/Adler32
    let mut md5 = Md5::new();
    let mut sha1 = Sha1::new();
    let mut sha512 = Sha512::new();
    let mut adler = Adler32::new();
    for ch in b"Wikipedia".chunks(2) {
        md5.update(ch);
        sha1.update(ch);
        sha512.update(ch);
        adler.update(ch);
    }
    assert_eq!(md5.finalize(), md5_bytes(b"Wikipedia"));
    assert_eq!(sha1.finalize(), sha1_bytes(b"Wikipedia"));
    assert_eq!(sha512.finalize(), sha512_bytes(b"Wikipedia"));
    assert_eq!(adler.finalize(), 0x11E6_0398);

    // Standard CRC check value for ASCII "123456789"
    let check = SliceSource::from(b"123456789".to_vec());
    let cancel = AtomicBool::new(false);
    assert_eq!(
        compute_custom_crc(&check, 0, 9, CrcParams::CRC16_CCITT_FALSE, &cancel).unwrap(),
        0x29B1
    );
    assert_eq!(
        compute_custom_crc(&check, 0, 9, CrcParams::CRC16_IBM, &cancel).unwrap(),
        0xBB3D
    );
    assert_eq!(
        compute_custom_crc(&check, 0, 9, CrcParams::CRC32_IEEE, &cancel).unwrap(),
        0xCBF4_3926
    );
    assert_eq!(
        compute_custom_crc(&check, 0, 9, CrcParams::CRC32C, &cancel).unwrap(),
        0xE306_9283
    );
    assert_eq!(
        compute_custom_crc(&check, 0, 9, CrcParams::CRC64_ECMA, &cancel).unwrap(),
        0x6C40_DF5F_0B49_7347
    );
    assert_eq!(
        compute_custom_crc(&check, 0, 9, CrcParams::CRC64_XZ, &cancel).unwrap(),
        0x995D_C9BB_DF19_39FA
    );

    // 7-bit CRC-7/MMC ("123456789" -> 0x75) exercises <8-bit width fallback
    let crc7 = CrcParams {
        width: 7,
        poly: 0x09,
        init: 0,
        refin: false,
        refout: false,
        xorout: 0,
    };
    let mut c7 = CustomCrc::new(crc7).unwrap();
    c7.update(b"123456789");
    assert_eq!(c7.finalize(), 0x75);

    let stats = compute_selection_stats(&check, 0, 9, &cancel).unwrap();
    assert_eq!(stats.crc32, 0xCBF4_3926);
    assert_eq!(stats.crc32c, 0xE306_9283);
    assert_eq!(stats.crc16_ccitt, 0x29B1);
    assert_eq!(stats.crc64_xz, 0x995D_C9BB_DF19_39FA);
    assert_eq!(stats.adler32, adler32_bytes(b"123456789"));
    assert_eq!(stats.md5, md5_bytes(b"123456789"));
    assert_eq!(stats.sha1, sha1_bytes(b"123456789"));
    assert_eq!(stats.sha512, sha512_bytes(b"123456789"));
}

#[test]
fn typed_search_utf16_search_and_extract_strings_work() {
    // Typed numeric search bytes
    assert_eq!(
        parse_typed_search_bytes(TypedSearchKind::U32, "0x12345678", Endianness::Little).unwrap(),
        0x1234_5678u32.to_le_bytes()
    );
    assert_eq!(
        parse_typed_search_bytes(TypedSearchKind::F16, "1.5", Endianness::Big).unwrap(),
        [0x3E, 0x00]
    );

    // UTF-16LE / BE forward, backward, case-insensitive, and search_all
    let mut data = vec![0x00u8; 64];
    // Offset 5 (odd alignment): "Hello" in UTF-16LE
    let hello_le: Vec<u8> = "Hello"
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .collect();
    data[5..5 + hello_le.len()].copy_from_slice(&hello_le);
    // Offset 30: "HELLO" in UTF-16LE
    let upper_le: Vec<u8> = "HELLO"
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .collect();
    data[30..30 + upper_le.len()].copy_from_slice(&upper_le);

    let src = SliceSource::from(data);
    let cancel = AtomicBool::new(false);
    let q_ci = SearchQuery::Utf16 {
        text: "hello".to_owned(),
        endian: Endianness::Little,
        case_sensitive: false,
    };
    assert_eq!(
        search_all(&src, &q_ci, 0, 10, &cancel, |_| {}).unwrap(),
        vec![5, 30]
    );
    assert_eq!(
        search_next(&src, &q_ci, 6, &cancel, |_| {}).unwrap(),
        Some(30)
    );
    assert_eq!(
        search_prev(&src, &q_ci, 30, &cancel, |_| {}).unwrap(),
        Some(5)
    );

    let q_cs = SearchQuery::Utf16 {
        text: "Hello".to_owned(),
        endian: Endianness::Little,
        case_sensitive: true,
    };
    assert_eq!(
        search_all(&src, &q_cs, 0, 10, &cancel, |_| {}).unwrap(),
        vec![5]
    );

    // Streaming strings extractor across 1 MiB chunk boundary (ASCII + odd-aligned UTF-16LE + UTF-16BE)
    let mut big = vec![0u8; 1024 * 1024 + 64];
    let boundary_ascii = b"ChunkBoundaryString";
    let b_start = 1024 * 1024 - 6;
    big[b_start..b_start + boundary_ascii.len()].copy_from_slice(boundary_ascii);
    // UTF-16LE at odd offset 3
    let w_le: Vec<u8> = "WideLE"
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .collect();
    big[3..3 + w_le.len()].copy_from_slice(&w_le);
    // UTF-16BE at offset 40
    let w_be: Vec<u8> = "WideBE"
        .encode_utf16()
        .flat_map(|u| u.to_be_bytes())
        .collect();
    big[40..40 + w_be.len()].copy_from_slice(&w_be);

    let big_src = SliceSource::from(big);
    let (extracted, truncated) = extract_strings(
        &big_src,
        StringExtractOptions {
            min_len: 5,
            max_results: 100,
            max_string_chars: 64,
            ascii: true,
            utf16_le: true,
            utf16_be: true,
        },
        &cancel,
        |_| {},
    )
    .unwrap();
    assert!(!truncated);
    assert!(extracted.iter().any(|s| {
        s.offset == 3
            && s.encoding == StringEncoding::Utf16Le
            && s.text == "WideLE"
            && s.byte_len == 12
    }));
    assert!(extracted.iter().any(|s| {
        s.offset == 40
            && s.encoding == StringEncoding::Utf16Be
            && s.text == "WideBE"
            && s.byte_len == 12
    }));
    assert!(extracted.iter().any(|s| {
        s.offset == b_start as u64
            && s.encoding == StringEncoding::Ascii
            && s.text == "ChunkBoundaryString"
    }));
}

#[test]
fn minimap_profile_and_file_split_concat_slice_insert_work() {
    // 1. Minimap sampling over zero, ASCII, and high-entropy buckets
    let mut data = vec![0u8; 3072];
    data[1024..2048].fill(b'A');
    for (i, slot) in data[2048..3072].iter_mut().enumerate() {
        *slot = (i % 256) as u8;
    }
    let src = SliceSource::from(data.clone());
    let cancel = AtomicBool::new(false);
    let buckets = compute_minimap_profile(&src, 3, 1024, &cancel).unwrap();
    assert_eq!(buckets.len(), 3);
    assert!(buckets[0].zero_ratio > 0.99);
    assert!(buckets[0].entropy < 0.01);
    assert!(buckets[1].ascii_ratio > 0.99);
    assert!(buckets[2].entropy > 7.9);

    let empty = SliceSource::from(Vec::new());
    assert!(
        compute_minimap_profile(&empty, 16, 64, &cancel)
            .unwrap()
            .is_empty()
    );

    let cancelled = AtomicBool::new(true);
    assert!(matches!(
        compute_minimap_profile(&src, 3, 1024, &cancelled),
        Err(CoreError::Cancelled)
    ));

    // 2. Write selection range, split, concatenate, and insert file
    let dir = tempdir().unwrap();
    let mut doc = Document::from_bytes(data.clone(), false);
    let slice_path = dir.path().join("slice.bin");
    let written = doc
        .snapshot()
        .write_range_atomic_to_path(1024, 2047, &slice_path, &cancel, |_| {})
        .unwrap();
    assert_eq!(written, 1024);
    assert_eq!(std::fs::read(&slice_path).unwrap(), vec![b'A'; 1024]);

    let split_dir = dir.path().join("parts");
    let parts = split_file_chunks(&src, &split_dir, "blob", 1000, 16, &cancel, |_| {}).unwrap();
    assert_eq!(parts.len(), 4);
    let joined_path = dir.path().join("joined.bin");
    let joined_len = concatenate_files(&parts, &joined_path, &cancel, |_| {}).unwrap();
    assert_eq!(joined_len, data.len() as u64);
    assert_eq!(std::fs::read(&joined_path).unwrap(), data);

    // Insert file at offset 0 with single undo
    let payload_path = dir.path().join("ins.bin");
    std::fs::write(&payload_path, b"HDR!").unwrap();
    assert_eq!(doc.insert_file(0, &payload_path).unwrap(), 4);
    assert_eq!(doc.read_vec(0, 4).unwrap(), b"HDR!");
    assert!(doc.undo().is_some());
    assert_eq!(doc.len(), data.len() as u64);
}

#[test]
fn p0_p1_sweep_edge_cases_work() {
    let dir = tempdir().unwrap();
    let cancel = AtomicBool::new(false);

    // 1. split_file_chunks rejects path traversal and absolute prefixes
    let src = SliceSource::from(vec![1u8, 2, 3, 4]);
    let parts_dir = dir.path().join("split_out");
    for bad in ["../escape", "/tmp/abs", "sub/nested", ".", "..", ""] {
        assert!(
            split_file_chunks(&src, &parts_dir, bad, 2, 16, &cancel, |_| {}).is_err(),
            "expected prefix '{bad}' to be rejected"
        );
    }

    // 2. write_range_atomic_to_path creates missing parent directory
    let doc = Document::from_bytes(vec![10, 20, 30, 40], false);
    let nested_slice = dir.path().join("new_sub/deep/slice.bin");
    let written = doc
        .snapshot()
        .write_range_atomic_to_path(1, 2, &nested_slice, &cancel, |_| {})
        .unwrap();
    assert_eq!(written, 2);
    assert_eq!(std::fs::read(&nested_slice).unwrap(), vec![20, 30]);

    // 3. civil_from_days rejects wrapped 64-bit timestamps and signed year strings
    let wrapped_secs: i64 = 135_536_090_918_400_000;
    let decoded = DataInspector::decode(&wrapped_secs.to_le_bytes(), Endianness::Little);
    assert_eq!(decoded.unix_time64, None);
    assert!(
        DataInspector::encode(
            InspectorField::UnixTime64,
            "+001-01-01T00:00:00Z",
            Endianness::Little
        )
        .is_err()
    );

    // 4. Case-insensitive UTF-8 and UTF-16 search handle context-sensitive Sigma and multi-char 'İ'
    let sigma = "ΑΣ".as_bytes().to_vec();
    let sigma_src = SliceSource::from(sigma);
    assert_eq!(
        search_all(
            &sigma_src,
            &SearchQuery::Utf8 {
                text: "ΑΣ".to_owned(),
                case_sensitive: false,
            },
            0,
            10,
            &cancel,
            |_| {},
        )
        .unwrap(),
        vec![0]
    );
    let sigma_u16: Vec<u8> = "ΑΣ".encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    let sigma_u16_src = SliceSource::from(sigma_u16);
    assert_eq!(
        search_all(
            &sigma_u16_src,
            &SearchQuery::Utf16 {
                text: "ΑΣ".to_owned(),
                endian: Endianness::Little,
                case_sensitive: false,
            },
            0,
            10,
            &cancel,
            |_| {},
        )
        .unwrap(),
        vec![0]
    );

    let dotted_i_u16: Vec<u8> = "İ".encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    let dotted_src = SliceSource::from(dotted_i_u16);
    assert_eq!(
        search_all(
            &dotted_src,
            &SearchQuery::Utf16 {
                text: "İ".to_owned(),
                endian: Endianness::Little,
                case_sensitive: false,
            },
            0,
            10,
            &cancel,
            |_| {},
        )
        .unwrap(),
        vec![0]
    );

    // 5. extract_strings retains earlier-offset UTF-16 even when later ASCII hits max_results in same chunk
    let mut mixed = vec![0u8; 256];
    let wide_hi: Vec<u8> = "WideAtStart"
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .collect();
    mixed[0..wide_hi.len()].copy_from_slice(&wide_hi);
    mixed[64..74].copy_from_slice(b"AsciiFirst");
    mixed[128..139].copy_from_slice(b"AsciiSecond");
    let mixed_src = SliceSource::from(mixed);
    let (ext, trunc) = extract_strings(
        &mixed_src,
        StringExtractOptions {
            min_len: 5,
            max_results: 2,
            max_string_chars: 64,
            ascii: true,
            utf16_le: true,
            utf16_be: false,
        },
        &cancel,
        |_| {},
    )
    .unwrap();
    assert!(trunc);
    assert_eq!(ext.len(), 2);
    assert_eq!(ext[0].offset, 0);
    assert_eq!(ext[0].text, "WideAtStart");
    assert_eq!(ext[1].offset, 64);

    // 6. Document::transform_range validates transform parameters upfront
    let mut doc2 = Document::from_bytes(vec![1, 2, 3, 4], false);
    assert!(
        doc2.transform_range(0, 3, &ByteTransform::Xor(Vec::new()))
            .is_err()
    );
    assert!(
        doc2.transform_range(0, 3, &ByteTransform::ShiftLeft(8))
            .is_err()
    );
}

#[test]
fn multi_format_copy_and_smart_paste_roundtrip() {
    let payload: Vec<u8> = (0u8..=35).collect();

    let py = nybble_core::format_bytes(&payload, CopyFormat::PythonBytes);
    assert!(py.starts_with("b\"\\x00\\x01"));
    assert_eq!(nybble_core::parse_smart_paste(&py).unwrap().0, payload);

    let go = nybble_core::format_bytes(&payload, CopyFormat::GoSlice);
    assert!(go.starts_with("[]byte{0x00, 0x01"));
    assert_eq!(nybble_core::parse_smart_paste(&go).unwrap().0, payload);

    let c_arr = nybble_core::format_bytes(&payload, CopyFormat::CArray);
    let r_arr = nybble_core::format_bytes(&payload, CopyFormat::RustArray);
    assert_eq!(nybble_core::parse_smart_paste(&c_arr).unwrap().0, payload);
    assert_eq!(nybble_core::parse_smart_paste(&r_arr).unwrap().0, payload);

    let b64 = nybble_core::format_bytes(b"Hello!", CopyFormat::Base64);
    assert_eq!(b64, "SGVsbG8h");
    assert_eq!(nybble_core::decode_base64(&b64).unwrap(), b"Hello!");
    assert_eq!(
        nybble_core::parse_smart_paste("SGVsbG8=").unwrap(),
        (b"Hello".to_vec(), "Base64")
    );

    // Intel HEX > 64 KiB boundary (triggers 04 Extended Linear Address) + smart paste
    let ihex_hi = nybble_core::format_bytes_at(&payload, CopyFormat::IntelHex, 0x0001_FFF0);
    assert!(ihex_hi.contains(":020000040001"));
    assert!(ihex_hi.contains(":020000040002"));
    assert_eq!(nybble_core::parse_intel_hex(&ihex_hi).unwrap(), payload);
    assert_eq!(
        nybble_core::parse_smart_paste(&ihex_hi).unwrap(),
        (payload.clone(), "Intel HEX")
    );

    // Motorola S1 / S2 / S3 records + smart paste
    let s1 = nybble_core::format_bytes_at(&payload, CopyFormat::SRecord, 0x0100);
    assert!(s1.starts_with("S1"));
    assert!(s1.ends_with("S9030000FC"));
    assert_eq!(nybble_core::parse_srecord(&s1).unwrap(), payload);

    let s2 = nybble_core::format_bytes_at(&payload, CopyFormat::SRecord, 0x02_0000);
    assert!(s2.starts_with("S2"));
    assert!(s2.contains("S804000000FB"));
    assert_eq!(
        nybble_core::parse_smart_paste(&s2).unwrap(),
        (payload.clone(), "Motorola S-Record")
    );

    let s3 = nybble_core::format_bytes_at(&payload, CopyFormat::SRecord, 0x1000_0000);
    assert!(s3.starts_with("S3"));
    assert!(s3.contains("S70500000000FA"));
    assert_eq!(nybble_core::parse_srecord(&s3).unwrap(), payload);

    // Reject corrupt checksums & excessive address gaps
    assert!(nybble_core::parse_intel_hex(":01000000AA00").is_err());
    assert!(nybble_core::parse_srecord("S1040000AA00").is_err());
    let huge_gap_ihex = ":01000000AA55\n:020000041000EA\n:01000000BB44\n:00000001FF";
    assert!(nybble_core::parse_intel_hex(huge_gap_ihex).is_err());
}

#[test]
fn p2_sweep_copy_paste_and_search_edge_cases() {
    // Base64 strings starting with S0..S9 (e.g. "Key!" -> "S2V5IQ==") must smart-paste as Base64
    for sample in [b"Key!".as_slice(), b"Keep", b"KL", &[0x4B, 0x5D, 0xB7]] {
        let b64 = nybble_core::format_bytes(sample, CopyFormat::Base64);
        assert!(b64.starts_with('S'));
        let (decoded, label) = nybble_core::parse_smart_paste(&b64).unwrap();
        assert_eq!(decoded, sample);
        assert_eq!(label, "Base64");
    }

    // Corrupt S-Record with valid lexical shape must still return an error (not Base64)
    assert!(nybble_core::parse_smart_paste("S1040000AA00").is_err());

    // Unclosed Python bytes & quoted C strings
    assert!(nybble_core::parse_smart_paste(r#"b"\x01\x02"#).is_err());
    assert!(nybble_core::parse_smart_paste(r#"b"\x01\x02";"#).is_err());
    assert_eq!(
        nybble_core::parse_smart_paste(r#""\x89\x50""#).unwrap().0,
        vec![0x89, 0x50]
    );

    // Empty C / Rust / Go array literals
    assert_eq!(
        nybble_core::parse_smart_paste(&nybble_core::format_bytes(&[], CopyFormat::CArray))
            .unwrap()
            .0,
        Vec::<u8>::new()
    );
    assert_eq!(
        nybble_core::parse_smart_paste(&nybble_core::format_bytes(&[], CopyFormat::RustArray))
            .unwrap()
            .0,
        Vec::<u8>::new()
    );
    assert_eq!(
        nybble_core::parse_smart_paste(&nybble_core::format_bytes(&[], CopyFormat::GoSlice))
            .unwrap(),
        (Vec::<u8>::new(), "Go slice")
    );

    // Reject non-canonical Base64 trailing pad bits (RFC 4648)
    assert!(nybble_core::decode_base64("AB==").is_err());
    assert!(nybble_core::decode_base64("AAB=").is_err());

    // Reject invalid non-data S-Record / IHEX lengths
    assert!(nybble_core::parse_srecord("S901FE").is_err());
    assert!(nybble_core::parse_srecord("S7030000FC").is_err());
    assert!(nybble_core::parse_intel_hex(":02000001CAFE33").is_err());

    // >4 GiB and 4 GiB-crossing Intel HEX & S-Record copies yield one visible error line, not
    // records silently relocated to address 0 (and never saturate or over-allocate)
    let cross_payload = vec![0xAAu8; 48];
    for (fmt, base) in [
        (CopyFormat::IntelHex, 0xFFFF_FFF0),
        (CopyFormat::IntelHex, 0x1_0000_0000),
        (CopyFormat::IntelHex, u64::MAX - 7),
        (CopyFormat::SRecord, 0xFFFF_FFF0),
        (CopyFormat::SRecord, 0x1_0000_0000),
        (CopyFormat::SRecord, u64::MAX - 7),
    ] {
        let text = nybble_core::format_bytes_at(&cross_payload, fmt, base);
        assert_eq!(text.lines().count(), 1, "{fmt:?} at {base:#X}: {text}");
        assert!(text.starts_with("ERROR: "), "{text}");
        assert!(text.contains("limited to 32 bits"), "{text}");
        assert!(
            text.contains(&format!("48 byte(s) starting at {base:#X}")),
            "{text}"
        );
        assert!(nybble_core::parse_smart_paste(&text).is_err(), "{text}");
    }
    // Data ending exactly at the last 32-bit address still encodes at its real address
    let top_payload = vec![0xAAu8; 16];
    let ihex_top = nybble_core::format_bytes_at(&top_payload, CopyFormat::IntelHex, 0xFFFF_FFF0);
    assert!(
        ihex_top.starts_with(":02000004FFFFFC\n:10FFF000"),
        "{ihex_top}"
    );
    assert_eq!(
        nybble_core::parse_intel_hex(&ihex_top).unwrap(),
        top_payload
    );
    let srec_top = nybble_core::format_bytes_at(&top_payload, CopyFormat::SRecord, 0xFFFF_FFF0);
    assert!(srec_top.starts_with("S315FFFFFFF0"), "{srec_top}");
    assert_eq!(nybble_core::parse_srecord(&srec_top).unwrap(), top_payload);

    // Single-digit 0xH hex tokens zero-pad rather than merging across tokens
    assert_eq!(
        nybble_core::parse_smart_paste("[]byte{0x1, 0x2}")
            .unwrap()
            .0,
        vec![0x01, 0x02]
    );
    assert_eq!(
        nybble_core::parse_hex_pattern("0x1 0x2 0xA").unwrap(),
        vec![0x01, 0x02, 0x0A]
    );
    assert!(nybble_core::parse_hex_pattern("0x 01").is_err());

    // Case-insensitive UTF-8 non-ASCII search across 1 MiB chunk overlap tail never duplicates
    let mut big = vec![b' '; 1024 * 1024 + 64];
    let pat = "Übers".as_bytes();
    let p1 = 1024 * 1024 - 24;
    let p2 = 1024 * 1024 - 12;
    big[p1..p1 + pat.len()].copy_from_slice(pat);
    big[p2..p2 + pat.len()].copy_from_slice(pat);
    let src = SliceSource::from(big);
    let hits = search_all(
        &src,
        &SearchQuery::Utf8 {
            text: "übers".to_owned(),
            case_sensitive: false,
        },
        0,
        10,
        &AtomicBool::new(false),
        |_| {},
    )
    .unwrap();
    assert_eq!(hits, vec![p1 as u64, p2 as u64]);
}

#[test]
fn blake3_official_vectors_streaming_and_byte_counts() {
    let make_input = |len: usize| -> Vec<u8> { (0..len).map(|i| (i % 251) as u8).collect() };

    let cases: &[(usize, &str)] = &[
        (
            0,
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
        ),
        (
            1,
            "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213",
        ),
        (
            64,
            "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98",
        ),
        (
            1024,
            "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7",
        ),
        (
            1025,
            "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444",
        ),
        (
            2048,
            "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a",
        ),
        (
            2049,
            "5f4d72f40d7a5f82b15ca2b2e44b1de3c2ef86c426c95c1af0b6879522563030",
        ),
        (
            4096,
            "015094013f57a5277b59d8475c0501042c0b642e531b0a1c8f58d2163229e969",
        ),
        (
            8192,
            "aae792484c8efe4f19e2ca7d371d8c467ffb10748d8a5a1ae579948f718a2a63",
        ),
        (
            102400,
            "bc3e3d41a1146b069abffad3c0d44860cf664390afce4d9661f7902e7943e085",
        ),
    ];

    for &(len, expected) in cases {
        let data = make_input(len);
        assert_eq!(
            nybble_core::format_hex_lower(&nybble_core::blake3_bytes(&data)),
            expected,
            "one-shot BLAKE3 mismatch for len={len}"
        );

        // Verify byte-by-byte and multi-chunk streaming match identically (for small/medium len, chunked for large)
        if len <= 4096 {
            let mut h1 = nybble_core::Blake3::new();
            for &b in &data {
                h1.update(&[b]);
            }
            assert_eq!(nybble_core::format_hex_lower(&h1.finalize()), expected);
        }

        let mut h7 = nybble_core::Blake3::new();
        for chunk in data.chunks(137) {
            h7.update(chunk);
        }
        assert_eq!(nybble_core::format_hex_lower(&h7.finalize()), expected);
    }

    // Repeated finalize() and update() after finalize() keep exact digest progression
    let part_a = make_input(1024);
    let part_b = make_input(2049)[1024..].to_vec();
    let mut progressive = nybble_core::Blake3::new();
    progressive.update(&part_a);
    let mid_1 = progressive.finalize();
    let mid_2 = progressive.finalize();
    assert_eq!(mid_1, mid_2);
    assert_eq!(
        nybble_core::format_hex_lower(&mid_1),
        "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7"
    );
    progressive.update(&part_b);
    assert_eq!(
        nybble_core::format_hex_lower(&progressive.finalize()),
        "5f4d72f40d7a5f82b15ca2b2e44b1de3c2ef86c426c95c1af0b6879522563030"
    );

    // Large multi-chunk input verifies Merkle tree merging + ByteStats byte_counts accuracy
    let large = make_input(8192);
    let src = SliceSource::from(large.clone());
    let stats =
        nybble_core::compute_selection_stats(&src, 0, large.len() as u64, &AtomicBool::new(false))
            .unwrap();
    assert_eq!(stats.blake3, nybble_core::blake3_bytes(&large));
    assert_eq!(stats.byte_counts.iter().sum::<u64>(), 8192);
    assert_eq!(stats.byte_counts[0], 33);
    assert_eq!(stats.byte_counts[250], 32);
    assert_eq!(stats.byte_counts[251], 0);
}

#[test]
fn inspector_unix_ms_rgb8_and_utf16_scalar() {
    use nybble_core::{DataInspector, Endianness, InspectorField};

    // UnixTimeMs: decode + encode round-trip (ISO-8601 fractional ms & integer)
    let ms: i64 = 1_700_000_000_456; // 2023-11-14T22:13:20.456Z
    let encoded_ms = DataInspector::encode(
        InspectorField::UnixTimeMs,
        "2023-11-14T22:13:20.456Z",
        Endianness::Little,
    )
    .unwrap();
    assert_eq!(encoded_ms, ms.to_le_bytes().to_vec());
    let decoded_ms = DataInspector::decode(&encoded_ms, Endianness::Little);
    assert_eq!(
        decoded_ms.unix_time_ms.as_deref(),
        Some("2023-11-14T22:13:20.456Z")
    );
    assert_eq!(
        DataInspector::encode(InspectorField::UnixTimeMs, "1700000000456", Endianness::Big)
            .unwrap(),
        ms.to_be_bytes().to_vec()
    );

    // Rgb8: 3-byte decode & encode
    let rgb_bytes =
        DataInspector::encode(InspectorField::Rgb8, "#1A2B3C", Endianness::Little).unwrap();
    assert_eq!(rgb_bytes, vec![0x1A, 0x2B, 0x3C]);
    let decoded_rgb = DataInspector::decode(&rgb_bytes, Endianness::Little);
    assert_eq!(decoded_rgb.rgb8, Some([0x1A, 0x2B, 0x3C]));
    assert!(DataInspector::encode(InspectorField::Rgb8, "#1A2B3C4D", Endianness::Little).is_err());

    // utf16_scalar preserves clean char separately from display string (both BMP and surrogate pair)
    let utf16_a = DataInspector::decode(&[0x41, 0x00], Endianness::Little);
    assert_eq!(utf16_a.utf16_char.as_deref(), Some("'A' (U+0041)"));
    assert_eq!(utf16_a.utf16_scalar, Some('A'));
    let utf16_surrogate = DataInspector::decode(&[0x3D, 0xD8, 0x00, 0xDE], Endianness::Little);
    assert_eq!(utf16_surrogate.utf16_scalar, Some('😀'));
    let utf16_unpaired = DataInspector::decode(&[0x00, 0xD8], Endianness::Little);
    assert_eq!(utf16_unpaired.utf16_scalar, None);
}

#[test]
fn document_slice_window_is_zero_copy_isolated_and_recursive() {
    let mut parent = Document::from_bytes(b"HEADER_PAYLOAD_FOOTER".to_vec(), false);
    parent.overwrite(7, b"custom!").unwrap();

    // Out-of-bounds slices fail cleanly
    assert!(parent.slice_document(100, 1, false).is_err());
    assert!(parent.slice_document(18, 10, false).is_err());

    // Slice captures parent's unsaved edit and isolates against subsequent parent edits
    let mut child = parent.slice_document(7, 7, false).unwrap();
    assert_eq!(child.len(), 7);
    assert_eq!(child.read_vec(0, 16).unwrap(), b"custom!");
    parent.overwrite(7, b"MUTATED").unwrap();
    assert_eq!(child.read_vec(0, 7).unwrap(), b"custom!");

    // Child supports independent edits, undo, and recursive sub-slicing
    child.overwrite(0, b"CUSTOM").unwrap();
    assert_eq!(child.read_vec(0, 7).unwrap(), b"CUSTOM!");
    let grandchild = child.slice_document(1, 5, true).unwrap();
    assert!(grandchild.read_only());
    assert_eq!(grandchild.read_vec(0, 5).unwrap(), b"USTOM");
    assert!(child.undo().is_some());
    assert_eq!(child.read_vec(0, 7).unwrap(), b"custom!");
    assert_eq!(grandchild.read_vec(0, 5).unwrap(), b"USTOM");

    // 10 GiB sparse file slice near 5 GiB works without copying gigabytes
    if skip_big_file_test("document_slice_window_is_zero_copy_isolated_and_recursive") {
        return;
    }
    const TEN_GIB: u64 = 10 * 1024 * 1024 * 1024;
    const FIVE_GIB: u64 = 5 * 1024 * 1024 * 1024;
    let dir = tempfile::tempdir().unwrap();
    let sparse_path = dir.path().join("sparse_slice.bin");
    let mut f = create_sparse_file(&sparse_path, TEN_GIB).unwrap();
    use std::io::{Seek, SeekFrom};
    f.seek(SeekFrom::Start(FIVE_GIB)).unwrap();
    f.write_all(b"SLICE_OK").unwrap();
    f.sync_all().unwrap();
    drop(f);

    let big_doc = Document::open(&sparse_path, true).unwrap();
    let big_slice = big_doc
        .slice_document(FIVE_GIB, 256 * 1024 * 1024, true)
        .unwrap();
    assert_eq!(big_slice.len(), 256 * 1024 * 1024);
    assert_eq!(big_slice.read_vec(0, 8).unwrap(), b"SLICE_OK");
}

#[test]
fn overwrite_spans_applies_multiple_repairs_in_single_undo_step() {
    let mut doc = Document::from_bytes(b"AAA_BBBB_CCC".to_vec(), false);
    let count = doc
        .overwrite_spans(&[
            (9, b"333".to_vec()),
            (0, b"11".to_vec()),
            (4, b"2222".to_vec()),
        ])
        .unwrap();
    assert_eq!(count, 3);
    assert_eq!(doc.read_vec(0, 12).unwrap(), b"11A_2222_333");
    assert!(doc.is_dirty());

    // Single undo reverts all disjoint repairs at once
    assert!(doc.undo().is_some());
    assert_eq!(doc.read_vec(0, 12).unwrap(), b"AAA_BBBB_CCC");
    assert!(!doc.can_undo());

    // Redo restores all repairs at once
    assert!(doc.redo().is_some());
    assert_eq!(doc.read_vec(0, 12).unwrap(), b"11A_2222_333");
}

#[test]
fn overwrite_spans_rejects_overlap_and_oob_without_mutating() {
    let mut doc = Document::from_bytes(b"0123456789".to_vec(), false);
    // Overlap between [1..5) and [4..6)
    let err_overlap = doc.overwrite_spans(&[(1, b"AAAA".to_vec()), (4, b"BB".to_vec())]);
    assert!(err_overlap.is_err());
    assert!(!doc.is_dirty());
    assert_eq!(doc.read_vec(0, 10).unwrap(), b"0123456789");

    // Out-of-bounds span
    let err_oob = doc.overwrite_spans(&[(0, b"XX".to_vec()), (8, b"YYYY".to_vec())]);
    assert!(err_oob.is_err());
    assert!(!doc.is_dirty());
    assert_eq!(doc.read_vec(0, 10).unwrap(), b"0123456789");
}

#[test]
fn document_memory_limits_resize_cache_evicts_and_caps_undo() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("paged_budget.bin");
    let data = vec![0xA5u8; 512 * 1024]; // 8 x 64 KiB pages
    std::fs::write(&path, &data).unwrap();

    // Open with 256 KiB cache (4 pages) and undo limit of 3 steps
    let mut doc = Document::open_with_limits(&path, false, 256 * 1024, Some(3)).unwrap();
    for page in 0..8u64 {
        let _ = doc.read_vec(page * 64 * 1024, 16).unwrap();
    }
    assert_eq!(doc.cached_page_bytes(), 256 * 1024);

    // Shrink live cache limit to 128 KiB -> immediately evicts down to 2 pages
    doc.set_page_cache_bytes(128 * 1024);
    assert_eq!(doc.cached_page_bytes(), 128 * 1024);

    // Explicit cache clear drops heap page cache to 0 bytes
    doc.clear_page_cache();
    assert_eq!(doc.cached_page_bytes(), 0);

    // Slice window shares underlying page cache identity & propagates resize/clear
    let _ = doc.read_vec(0, 16).unwrap();
    let mut win = doc.slice_document(0, 128 * 1024, false).unwrap();
    assert_eq!(win.page_cache_id(), doc.page_cache_id());
    assert!(win.page_cache_id().is_some());
    assert_eq!(win.cached_page_bytes(), doc.cached_page_bytes());
    win.set_page_cache_bytes(64 * 1024);
    assert_eq!(doc.cached_page_bytes(), 64 * 1024);

    // Undo limit caps history to at most 3 steps and trims redo_stack too
    doc.set_max_undo_steps(None);
    for i in 0..5u8 {
        doc.overwrite(u64::from(i), &[i + 1]).unwrap();
    }
    assert!(doc.undo().is_some());
    assert!(doc.undo().is_some());
    assert!(doc.undo().is_some());
    assert!(doc.undo().is_some());
    // Now 4 items sit on redo_stack and 1 on undo_stack; lowering limit to 2 trims both
    doc.set_max_undo_steps(Some(2));
    let mut redone = 0usize;
    while doc.redo().is_some() {
        redone += 1;
    }
    assert_eq!(redone, 2);

    let mut undone = 0usize;
    while doc.undo().is_some() {
        undone += 1;
    }
    assert_eq!(undone, 2);
}

#[test]
fn regex_engine_supports_bytes_classes_lazy_flags_and_linear_time() {
    let re_bin = CompiledRegex::compile(r"\x89PNG[\x00-\xFF]{3}\x0A[A-Z]{4}", true).unwrap();
    let sample = b"prefix\x89PNG\x0D\x0A\x1A\x0AIHDRrest";
    assert_eq!(re_bin.find_in_slice(sample), Some((6, 12)));

    let re_case = CompiledRegex::compile(r"(?i)(magic|hdr)[0-9]+", true).unwrap();
    let hits = re_case.find_all_in_slice(b"MaGiC12--hdr99", 10);
    assert_eq!(hits, vec![(0, 7), (9, 5)]);

    let re_lazy = CompiledRegex::compile(r"(?s)TAG.*?END", true).unwrap();
    assert_eq!(re_lazy.find_in_slice(b"xxTAG11END22END"), Some((2, 8)));

    let re_greedy = CompiledRegex::compile(r"(?s)TAG.*END", true).unwrap();
    assert_eq!(re_greedy.find_in_slice(b"xxTAG11END22END"), Some((2, 13)));

    // Classic ReDoS backtracking bomb must finish almost instantaneously in linear time.
    let bomb = CompiledRegex::compile(r"(a+)+b", true).unwrap();
    let mut bad_input = vec![b'a'; 20_000];
    bad_input.push(b'c');
    let t0 = Instant::now();
    assert_eq!(bomb.find_in_slice(&bad_input), None);
    assert!(
        t0.elapsed().as_millis() < 250,
        "regex scan took {:?}",
        t0.elapsed()
    );

    // Malformed patterns must fail cleanly with InvalidRegexPattern.
    for bad in ["", "(?i)", "[abc", "(abc", r"\xZZ", "a{999}", "^abc", "a**"] {
        assert!(
            matches!(
                CompiledRegex::compile(bad, true),
                Err(CoreError::InvalidRegexPattern(_))
            ),
            "expected error for '{bad}'"
        );
    }
}

#[test]
fn regex_streaming_search_crosses_chunk_boundary_forward_and_backward() {
    // Place matches before, spanning, and after the 1 MiB chunk boundary.
    let size = 1024 * 1024 + 512;
    let mut data = vec![b'.'; size];
    data[128..137].copy_from_slice(b"HDR=0x10;");
    let cross_off = 1024 * 1024 - 4;
    data[cross_off..cross_off + 11].copy_from_slice(b"HDR=0xDEAD;");
    data[size - 20..size - 9].copy_from_slice(b"HDR=0xBEEF;");

    let src = SliceSource::from(data);
    let cancel = AtomicBool::new(false);
    let q = SearchQuery::Regex {
        pattern: r"HDR=0x[0-9a-f]+;".to_owned(),
        case_sensitive: false,
    };

    let all = search_all_matches(&src, &q, 0, 16, &cancel, |_| {}).unwrap();
    assert_eq!(
        all,
        vec![
            SearchMatch {
                offset: 128,
                len: 9
            },
            SearchMatch {
                offset: cross_off as u64,
                len: 11,
            },
            SearchMatch {
                offset: (size - 20) as u64,
                len: 11,
            },
        ]
    );

    let next_from_mid = search_next_match(&src, &q, 200, &cancel, |_| {}).unwrap();
    assert_eq!(
        next_from_mid,
        Some(SearchMatch {
            offset: cross_off as u64,
            len: 11,
        })
    );

    let prev_before_end = search_prev_match(&src, &q, (size - 20) as u64, &cancel, |_| {}).unwrap();
    assert_eq!(
        prev_before_end,
        Some(SearchMatch {
            offset: cross_off as u64,
            len: 11,
        })
    );
}

#[test]
fn regex_group_nesting_is_capped_without_exhausting_a_small_stack() {
    use nybble_core::regex::MAX_REGEX_NESTING;

    let hostile = [
        "(".repeat(10_000) + "a" + &")".repeat(10_000),
        "(".repeat(10_000),
        "(?:".repeat(10_000) + "a" + &")".repeat(10_000),
        "(".repeat(MAX_REGEX_NESTING + 1) + "a" + &")".repeat(MAX_REGEX_NESTING + 1),
    ];
    // Deep or unbalanced groups must fail cleanly, even on a thread with a 256 KiB stack.
    let rejected = std::thread::Builder::new()
        .stack_size(256 * 1024)
        .spawn(move || {
            hostile.map(|pattern| match CompiledRegex::compile(&pattern, true) {
                Err(CoreError::InvalidRegexPattern(msg)) => msg.contains("nesting"),
                _ => false,
            })
        })
        .unwrap()
        .join()
        .unwrap();
    assert_eq!(rejected, [true; 4]);

    // Nesting up to the limit still works, and escaped or bracketed parentheses are not groups.
    let at_limit = "(".repeat(MAX_REGEX_NESTING) + "a" + &")".repeat(MAX_REGEX_NESTING);
    let re = CompiledRegex::compile(&at_limit, true).unwrap();
    assert_eq!(re.find_in_slice(b"xxa"), Some((2, 1)));
    let literal_parens = r"\(".repeat(200) + &"[(]".repeat(200) + r"[^)]";
    assert!(CompiledRegex::compile(&literal_parens, true).is_ok());
}

#[test]
fn regex_finds_bounded_match_hidden_behind_an_overlong_candidate() {
    // `a.*b` from offset 0 only completes beyond the match-length cap, while the other branch
    // has a valid bounded match starting at 100 that ends past 0 + MAX_REGEX_MATCH_BYTES.
    let mut hay = vec![b'.'; 12_000];
    hay[0] = b'a';
    hay[100] = b'x';
    hay[4150] = b'y';
    hay[10_000] = b'b';
    let re = CompiledRegex::compile("a.*b|x[^z]*y", true).unwrap();
    assert_eq!(re.find_in_slice(&hay), Some((100, 4051)));
    assert_eq!(re.find_all_in_slice(&hay, 8), vec![(100, 4051)]);
}

#[test]
fn hex_dump_and_markdown_table_formatting_handles_groups_widths_and_escaping() {
    let bytes = b"Hello|World`\n\x00\xFF\x7FXYZ";
    let plain = format_hex_dump(
        bytes,
        HexDumpOptions {
            bytes_per_row: 16,
            group_size: 2,
            base_address: 0x0010,
            lowercase_hex: false,
            markdown: false,
        },
    );
    let lines: Vec<&str> = plain.lines().collect();
    assert_eq!(lines.len(), 2);
    assert!(
        lines[0]
            .starts_with("00000010: 4865 6C6C 6F7C 576F  726C 6460 0A00 FF7F  |Hello|World`....|")
    );
    assert!(lines[1].starts_with("00000020: 5859 5A"));
    assert!(lines[1].ends_with("|XYZ|"));

    let md = format_bytes_at(&bytes[..8], CopyFormat::MarkdownTable, 0x1_0000_0000);
    assert!(md.starts_with("| Offset | Hex | ASCII |\n| --- | --- | --- |\n"));
    assert!(md.contains("| `0000000100000000` | `48 65 6C 6C 6F 7C 57 6F` | `Hello\\|Wo` |"));

    let src = SliceSource::from(bytes.to_vec());
    let mut streamed = Vec::new();
    write_hex_dump(
        &src,
        5,
        8,
        HexDumpOptions {
            bytes_per_row: 8,
            group_size: 4,
            base_address: 0x20,
            lowercase_hex: true,
            markdown: true,
        },
        &mut streamed,
    )
    .unwrap();
    let streamed_str = String::from_utf8(streamed).unwrap();
    assert!(streamed_str.contains("| `00000020` | `7c576f72 6c64600a` | ``\\|World`.`` |"));
}

#[test]
fn sweep_regex_pikevm_boundary_reverse_overlap_escapes_and_dump_revert() {
    let cancel = AtomicBool::new(false);

    // 1. PikeVM bounded match: a*4096 + b must NOT orphan match (1, 4096) or (4095, 2)
    let mut long_ab = vec![b'a'; MAX_REGEX_MATCH_BYTES];
    long_ab.push(b'b');
    let re_dot = CompiledRegex::compile("a.*b", true).unwrap();
    assert_eq!(
        re_dot.find_in_slice(&long_ab),
        Some((1, MAX_REGEX_MATCH_BYTES))
    );

    // Shorter valid match starting at 0 when greedy would stretch past MAX_REGEX_MATCH_BYTES
    let mut two_bs = vec![b'a'];
    two_bs.extend(std::iter::repeat_n(b'x', 100));
    two_bs.push(b'b');
    two_bs.extend(std::iter::repeat_n(b'x', MAX_REGEX_MATCH_BYTES + 200));
    two_bs.push(b'b');
    assert_eq!(re_dot.find_in_slice(&two_bs), Some((0, 102)));

    // 2. Overlapping / nested reverse search via find_last_in_slice & search_prev_match
    let re_aa = CompiledRegex::compile("aa", true).unwrap();
    assert_eq!(re_aa.find_last_in_slice(b"aaa", 3), Some((1, 2)));

    let re_nest = CompiledRegex::compile("a.+b", true).unwrap();
    assert_eq!(re_nest.find_last_in_slice(b"axxxa1b", 7), Some((4, 3)));
    let prev = search_prev_match(
        &SliceSource::from(b"axxxa1b".to_vec()),
        &SearchQuery::Regex {
            pattern: "a.+b".to_owned(),
            case_sensitive: true,
        },
        7,
        &cancel,
        |_| {},
    )
    .unwrap();
    assert_eq!(prev, Some(SearchMatch { offset: 4, len: 3 }));

    // 3. Invalid regex fails even on empty source
    assert!(matches!(
        search_all_matches(
            &SliceSource::from(Vec::<u8>::new()),
            &SearchQuery::Regex {
                pattern: "[bad".to_owned(),
                case_sensitive: true,
            },
            0,
            10,
            &cancel,
            |_| {},
        ),
        Err(CoreError::InvalidRegexPattern(_))
    ));

    // 4. Reject invalid escapes \x+1 / \b, handle UTF-8 char repetition, consistent (?i)\x61
    for bad in [r"\x+1", r"\x-a", r"\b", r"\1", r"[\x80-\xff]", "[é]"] {
        if bad == r"[\x80-\xff]" {
            assert!(CompiledRegex::compile(bad, true).is_ok());
        } else {
            assert!(
                matches!(
                    CompiledRegex::compile(bad, true),
                    Err(CoreError::InvalidRegexPattern(_))
                ),
                "expected regex error for '{bad}'"
            );
        }
    }
    let re_utf8 = CompiledRegex::compile("é+", true).unwrap();
    assert_eq!(re_utf8.find_in_slice("xxééyy".as_bytes()), Some((2, 4)));

    let re_hex_i = CompiledRegex::compile(r"\x61", false).unwrap();
    let re_cls_i = CompiledRegex::compile(r"[\x61]", false).unwrap();
    assert_eq!(re_hex_i.find_in_slice(b"A"), None);
    assert_eq!(re_cls_i.find_in_slice(b"A"), None);

    // 5. Hex dump odd-half width=18 group=2 never splits a group; Markdown preserves leading/trailing spaces & backticks
    let row18 = vec![0xAAu8; 18];
    let dump18 = format_hex_dump(
        &row18,
        HexDumpOptions {
            bytes_per_row: 18,
            group_size: 2,
            ..Default::default()
        },
    );
    assert!(!dump18.contains("  AAAA"));
    let md_space = format_bytes_at(b" A`B ", CopyFormat::MarkdownTable, 0);
    assert!(md_space.contains("| ``  A`B  `` |"));

    // 6. Cancellable hex dump + wrapped u64::MAX row address
    let wrap_dump = format_bytes_at(&[0x11, 0x22, 0x33], CopyFormat::HexDump, u64::MAX - 1);
    assert!(wrap_dump.starts_with("FFFFFFFFFFFFFFFE:"));
    let cancel_flag = AtomicBool::new(true);
    let mut dummy = Vec::new();
    assert!(matches!(
        write_hex_dump_cancellable(
            &SliceSource::from(vec![0u8; 64]),
            0,
            64,
            HexDumpOptions::default(),
            &mut dummy,
            &cancel_flag,
            |_, _| {}
        ),
        Err(CoreError::Cancelled)
    ));

    // 7. Document::revert_in_memory works cleanly even past max_undo_steps
    let mut mem_doc = Document::from_bytes(b"ORIGIN".to_vec(), false);
    mem_doc.set_max_undo_steps(Some(2));
    for i in 0..5u8 {
        mem_doc.overwrite(0, &[b'0' + i]).unwrap();
    }
    assert!(mem_doc.is_dirty());
    mem_doc.revert_in_memory();
    assert!(!mem_doc.is_dirty());
    assert!(!mem_doc.can_undo());
    assert!(!mem_doc.can_redo());
    assert_eq!(mem_doc.read_vec(0, 6).unwrap(), b"ORIGIN");
}
