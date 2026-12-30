use std::fs::File;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use nybble_core::{
    ByteSource, CoreError, DiffHunk, DiffKind, DiffMode, DiffOptions, DiffResult, Document,
    MAX_PATCH_OUTPUT_BYTES, PagedFile, PatchFormat, SliceSource, apply_patch, apply_patch_auto,
    crc32_bytes, diff_sources, export_patch, export_patch_from_diff,
};
use tempfile::tempdir;

fn no_cancel() -> AtomicBool {
    AtomicBool::new(false)
}

#[test]
fn aligned_diff_handles_identical_chunk_coalescing_tails_truncation_and_cancel() {
    let cancel = no_cancel();
    let a_data = vec![0x11u8; 300 * 1024];
    let a = SliceSource::from(a_data.clone());
    let identical = diff_sources(
        &a,
        &a,
        DiffOptions {
            mode: DiffMode::Aligned,
            ..DiffOptions::default()
        },
        &cancel,
        |_| {},
    )
    .unwrap();
    assert!(identical.is_identical());

    // Span crossing 256 KiB chunk boundary must coalesce into a single Modified hunk
    let mut b_data = a_data.clone();
    let boundary = 256 * 1024;
    b_data[boundary - 16..boundary + 16].fill(0x99);
    let b = SliceSource::from(b_data.clone());
    let coalesced = diff_sources(
        &a,
        &b,
        DiffOptions {
            mode: DiffMode::Aligned,
            ..DiffOptions::default()
        },
        &cancel,
        |_| {},
    )
    .unwrap();
    assert_eq!(coalesced.mode_used, DiffMode::Aligned);
    assert_eq!(coalesced.hunks.len(), 1);
    assert_eq!(coalesced.hunks[0].left_offset, (boundary - 16) as u64);
    assert_eq!(coalesced.hunks[0].left_len, 32);
    assert_eq!(coalesced.differing_bytes, 32);
    assert!(!coalesced.truncated);

    // Trailing insert and trailing delete
    let short = SliceSource::from(vec![1u8, 2, 3, 4]);
    let long = SliceSource::from(vec![1u8, 2, 3, 4, 5, 6, 7]);
    let ins_res = diff_sources(
        &short,
        &long,
        DiffOptions {
            mode: DiffMode::Aligned,
            ..DiffOptions::default()
        },
        &cancel,
        |_| {},
    )
    .unwrap();
    assert_eq!(ins_res.hunks.len(), 1);
    assert_eq!(ins_res.hunks[0].kind, DiffKind::Inserted);
    assert_eq!(ins_res.hunks[0].right_offset, 4);
    assert_eq!(ins_res.hunks[0].right_len, 3);
    assert_eq!(ins_res.differing_bytes, 3);

    let del_res = diff_sources(
        &long,
        &short,
        DiffOptions {
            mode: DiffMode::Aligned,
            ..DiffOptions::default()
        },
        &cancel,
        |_| {},
    )
    .unwrap();
    assert_eq!(del_res.hunks.len(), 1);
    assert_eq!(del_res.hunks[0].kind, DiffKind::Deleted);
    assert_eq!(del_res.hunks[0].left_offset, 4);
    assert_eq!(del_res.hunks[0].left_len, 3);
    assert_eq!(del_res.differing_bytes, 3);

    // max_hunks truncation must still report exact differing_bytes
    let left_m = SliceSource::from(vec![0u8; 20]);
    let right_m = SliceSource::from(vec![
        1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0,
    ]);
    let trunc_res = diff_sources(
        &left_m,
        &right_m,
        DiffOptions {
            mode: DiffMode::Aligned,
            max_hunks: 2,
            ..DiffOptions::default()
        },
        &cancel,
        |_| {},
    )
    .unwrap();
    assert!(trunc_res.truncated);
    assert_eq!(trunc_res.hunks.len(), 2);
    assert_eq!(trunc_res.differing_bytes, 10);

    // Cancellation stops cleanly
    let pre_cancel = AtomicBool::new(true);
    let err = diff_sources(
        &a,
        &b,
        DiffOptions {
            mode: DiffMode::Aligned,
            ..DiffOptions::default()
        },
        &pre_cancel,
        |_| {},
    )
    .unwrap_err();
    assert!(matches!(err, CoreError::Cancelled));
}

#[test]
fn structural_diff_detects_modifies_inserts_deletes_and_auto_threshold() {
    let cancel = no_cancel();
    let base: Vec<u8> = (0..128u8).collect();

    // Middle insertion resynchronizes on tail
    let mut with_ins = base.clone();
    with_ins.splice(40..40, [0xAA, 0xBB, 0xCC, 0xDD]);
    let ins_diff = diff_sources(
        &SliceSource::from(base.clone()),
        &SliceSource::from(with_ins.clone()),
        DiffOptions::default(),
        &cancel,
        |_| {},
    )
    .unwrap();
    assert_eq!(ins_diff.mode_used, DiffMode::Structural);
    assert_eq!(ins_diff.hunks.len(), 1);
    assert_eq!(ins_diff.hunks[0].kind, DiffKind::Inserted);
    assert_eq!(ins_diff.hunks[0].left_offset, 40);
    assert_eq!(ins_diff.hunks[0].left_len, 0);
    assert_eq!(ins_diff.hunks[0].right_len, 4);

    // Middle deletion resynchronizes on tail
    let mut with_del = base.clone();
    with_del.drain(50..56);
    let del_diff = diff_sources(
        &SliceSource::from(base.clone()),
        &SliceSource::from(with_del.clone()),
        DiffOptions::default(),
        &cancel,
        |_| {},
    )
    .unwrap();
    assert_eq!(del_diff.hunks.len(), 1);
    assert_eq!(del_diff.hunks[0].kind, DiffKind::Deleted);
    assert_eq!(del_diff.hunks[0].left_offset, 50);
    assert_eq!(del_diff.hunks[0].left_len, 6);
    assert_eq!(del_diff.hunks[0].right_len, 0);

    // Length-changing replacement
    let mut with_rep = base.clone();
    with_rep.splice(20..24, [0xEE, 0xFF]);
    let rep_diff = diff_sources(
        &SliceSource::from(base.clone()),
        &SliceSource::from(with_rep),
        DiffOptions::default(),
        &cancel,
        |_| {},
    )
    .unwrap();
    assert_eq!(rep_diff.hunks.len(), 1);
    assert_eq!(rep_diff.hunks[0].kind, DiffKind::Modified);
    assert_eq!(rep_diff.hunks[0].left_len, 4);
    assert_eq!(rep_diff.hunks[0].right_len, 2);

    // Completely disjoint inputs
    let disjoint = diff_sources(
        &SliceSource::from(vec![0x11u8; 32]),
        &SliceSource::from(vec![0x22u8; 40]),
        DiffOptions::default(),
        &cancel,
        |_| {},
    )
    .unwrap();
    assert_eq!(disjoint.hunks.len(), 1);
    assert_eq!(disjoint.differing_bytes, 40);

    // Auto falls back to Aligned above structural_max_bytes, explicit Structural rejects
    let big_l = SliceSource::from(vec![1u8; 1024]);
    let big_r = SliceSource::from(vec![2u8; 1024]);
    let auto_res = diff_sources(
        &big_l,
        &big_r,
        DiffOptions {
            mode: DiffMode::Auto,
            max_hunks: 100,
            structural_max_bytes: 512,
        },
        &cancel,
        |_| {},
    )
    .unwrap();
    assert_eq!(auto_res.mode_used, DiffMode::Aligned);

    let err = diff_sources(
        &big_l,
        &big_r,
        DiffOptions {
            mode: DiffMode::Structural,
            max_hunks: 100,
            structural_max_bytes: 512,
        },
        &cancel,
        |_| {},
    )
    .unwrap_err();
    assert!(matches!(err, CoreError::PatchError(_)));
}

#[test]
fn ips_export_and_apply_roundtrips_rle_splitting_eof_offset_truncation_and_limits() {
    let cancel = no_cancel();

    // Test RLE (>=16 identical bytes), splitting (>65535 B), and 0x454F46 ("EOF") offset avoidance
    let src_len = 0x45_5000usize;
    let src = SliceSource::from(vec![0x00u8; src_len]);
    let mut dst_bytes = vec![0x00u8; src_len + 128];
    // Hunk starting exactly at 0x454F46 ("EOF")
    dst_bytes[0x454F46] = 0x77;
    dst_bytes[0x454F47] = 0x88;
    // Large >65535 RLE run
    dst_bytes[0x1000..0x1000 + 70_000].fill(0x5A);
    // Tail extension past original EOF
    dst_bytes[src_len..].fill(0xCD);
    let dst = SliceSource::from(dst_bytes.clone());

    let ips = export_patch(&src, &dst, PatchFormat::Ips, &cancel).unwrap();
    // Ensure record at 0x454F46 was shifted back to 0x454F45 so no false EOF header occurs
    assert_eq!(
        apply_patch_auto(&src, &ips).unwrap(),
        (PatchFormat::Ips, dst_bytes)
    );

    // Truncation footer when target < source
    let full = SliceSource::from(vec![0x42u8; 512]);
    let truncated = SliceSource::from(vec![0x42u8; 200]);
    let ips_trunc = export_patch(&full, &truncated, PatchFormat::Ips, &cancel).unwrap();
    assert_eq!(
        apply_patch(&full, &ips_trunc, PatchFormat::Ips).unwrap(),
        vec![0x42u8; 200]
    );

    // Offset >= 16 MiB must error cleanly
    let over_src = SliceSource::from(vec![0u8; 0x100_0010]);
    let mut over_dst = vec![0u8; 0x100_0010];
    over_dst[0x100_0005] = 0xFF;
    let err = export_patch(
        &over_src,
        &SliceSource::from(over_dst),
        PatchFormat::Ips,
        &cancel,
    )
    .unwrap_err();
    assert!(matches!(err, CoreError::PatchError(_)));

    // Malformed / truncated IPS inputs must never panic
    for bad in [
        b"".as_slice(),
        b"NOPE",
        b"PATCH",
        b"PATCH\x00\x00\x01\x00\x04\x01",
        b"PATCH\x00\x00\x00\x00\x00\x00\x00\xEEEOF",
        b"PATCHEOF1234",
    ] {
        let _ = apply_patch(&full, bad, PatchFormat::Ips);
    }
}

#[test]
fn bps_export_and_apply_roundtrips_and_supports_target_copy_rle() {
    let cancel = no_cancel();
    let base: Vec<u8> = (0..512u32).map(|i| (i.wrapping_mul(37)) as u8).collect();

    // Identical roundtrip
    let identical_bps = export_patch(
        &SliceSource::from(base.clone()),
        &SliceSource::from(base.clone()),
        PatchFormat::Bps,
        &cancel,
    )
    .unwrap();
    assert_eq!(
        apply_patch_auto(&SliceSource::from(base.clone()), &identical_bps).unwrap(),
        (PatchFormat::Bps, base.clone())
    );

    // Mixed overwrite + insert + delete
    let mut target = base.clone();
    target[8..12].copy_from_slice(b"NYBL");
    target.splice(100..100, b"INSERTED_BLOCK".iter().copied());
    target.drain(300..320);
    let bps = export_patch(
        &SliceSource::from(base.clone()),
        &SliceSource::from(target.clone()),
        PatchFormat::Bps,
        &cancel,
    )
    .unwrap();
    assert_eq!(
        apply_patch(&SliceSource::from(base.clone()), &bps, PatchFormat::Bps).unwrap(),
        target
    );

    // Wrong source must fail CRC32 check
    let mut wrong_src = base.clone();
    wrong_src[0] ^= 0xFF;
    assert!(matches!(
        apply_patch(&SliceSource::from(wrong_src), &bps, PatchFormat::Bps),
        Err(CoreError::PatchError(_))
    ));

    // Corrupted patch CRC32 must fail
    let mut bad_bps = bps.clone();
    let last = bad_bps.len() - 1;
    bad_bps[last] ^= 0x01;
    assert!(matches!(
        apply_patch(&SliceSource::from(base.clone()), &bad_bps, PatchFormat::Bps),
        Err(CoreError::PatchError(_))
    ));

    // Hand-constructed BPS with overlapping TargetCopy (cmd=3, offset delta = -1, len = 10 repeating byte)
    let src_tc = b"A".to_vec();
    let dst_tc = vec![b'A'; 11];
    let src_crc = nybble_core::crc32_bytes(&src_tc);
    let dst_crc = nybble_core::crc32_bytes(&dst_tc);
    let mut tc_patch = b"BPS1".to_vec();
    tc_patch.push(0x81); // source_size = 1
    tc_patch.push(0x8B); // target_size = 11
    tc_patch.push(0x80); // meta_size = 0
    // Action 1: TargetRead len=1 (cmd=1, (0<<2)|1 = 1 -> 0x81) literal b'A'
    tc_patch.push(0x81);
    tc_patch.push(b'A');
    // Action 2: TargetCopy len=10 (cmd=3, (9<<2)|3 = 39 = 0x27 -> 0xA7), delta=0 -> 0x80
    tc_patch.push(0xA7);
    tc_patch.push(0x80);
    tc_patch.extend_from_slice(&src_crc.to_le_bytes());
    tc_patch.extend_from_slice(&dst_crc.to_le_bytes());
    let patch_crc = nybble_core::crc32_bytes(&tc_patch);
    tc_patch.extend_from_slice(&patch_crc.to_le_bytes());
    assert_eq!(
        apply_patch(&SliceSource::from(src_tc), &tc_patch, PatchFormat::Bps).unwrap(),
        dst_tc
    );

    // Truncated / malformed BPS must never panic
    for bad in [b"".as_slice(), b"BPS1", b"BPS1\x80\x80\x80"] {
        let _ = apply_patch(&SliceSource::from(base.clone()), bad, PatchFormat::Bps);
    }
}

#[test]
fn unified_hex_export_and_apply_roundtrips_and_validates_context() {
    let cancel = no_cancel();
    let base: Vec<u8> = (0..120u8).collect();
    let mut target = base.clone();
    // > 16 byte multi-line modification + middle insert + delete
    for b in &mut target[10..34] {
        *b ^= 0x55;
    }
    target.splice(60..60, [0xDE, 0xAD, 0xBE, 0xEF]);
    target.drain(95..100);

    let patch = export_patch(
        &SliceSource::from(base.clone()),
        &SliceSource::from(target.clone()),
        PatchFormat::UnifiedHex,
        &cancel,
    )
    .unwrap();
    let (fmt, reconstructed) = apply_patch_auto(&SliceSource::from(base.clone()), &patch).unwrap();
    assert_eq!(fmt, PatchFormat::UnifiedHex);
    assert_eq!(reconstructed, target);

    // Mismatched source byte fails validation
    let mut wrong = base.clone();
    wrong[12] ^= 0xFF;
    assert!(matches!(
        apply_patch(&SliceSource::from(wrong), &patch, PatchFormat::UnifiedHex),
        Err(CoreError::PatchError(_))
    ));

    // Hand-authored Unified-Hex patch without ASCII column or header metadata
    let minimal = b"\
@@ -0x00000002,2 +0x00000002,3 @@
- 02 03
+ AA BB CC
";
    let patched = apply_patch(
        &SliceSource::from(vec![0, 1, 2, 3, 4, 5]),
        minimal,
        PatchFormat::UnifiedHex,
    )
    .unwrap();
    assert_eq!(patched, vec![0, 1, 0xAA, 0xBB, 0xCC, 4, 5]);
}

#[test]
fn document_unsaved_edits_export_and_undoable_replace_all() {
    let cancel = no_cancel();
    let orig = b"0123456789ABCDEF".to_vec();
    let mut doc = Document::from_bytes(orig.clone(), false);
    doc.overwrite(4, b"XXXX").unwrap();
    doc.insert(16, b"_TAIL").unwrap();

    let orig_snap = doc.original_snapshot();
    let mod_snap = doc.snapshot();
    let target = mod_snap.read_vec(0, mod_snap.len() as usize).unwrap();

    for fmt in [PatchFormat::Ips, PatchFormat::Bps, PatchFormat::UnifiedHex] {
        let patch = export_patch(&orig_snap, &mod_snap, fmt, &cancel).unwrap();
        let applied = apply_patch(&orig_snap, &patch, fmt).unwrap();
        assert_eq!(applied, target, "format {fmt:?}");
    }

    // replace_all is a single Ctrl+Z undoable step
    let mut clean_doc = Document::from_bytes(orig.clone(), false);
    let bps = export_patch(&orig_snap, &mod_snap, PatchFormat::Bps, &cancel).unwrap();
    let applied = apply_patch(&clean_doc.snapshot(), &bps, PatchFormat::Bps).unwrap();
    clean_doc.replace_all(&applied).unwrap();
    assert_eq!(
        clean_doc.read_vec(0, clean_doc.len() as usize).unwrap(),
        target
    );
    assert!(clean_doc.undo().is_some());
    assert_eq!(
        clean_doc.read_vec(0, clean_doc.len() as usize).unwrap(),
        orig
    );
}

#[test]
fn bps_vlq_overflow_and_stale_diff_recompute_are_safe() {
    let cancel = no_cancel();
    let base = vec![0xAAu8; 32];
    let src_crc = nybble_core::crc32_bytes(&base);
    // Construct a BPS with a 10-byte overflowing VLQ [0x7F; 9] + [0x80] for source_size
    let mut bad_bps = b"BPS1".to_vec();
    bad_bps.extend_from_slice(&[0x7F; 9]);
    bad_bps.push(0x80);
    bad_bps.push(0x80); // target_size
    bad_bps.push(0x80); // meta_size
    bad_bps.extend_from_slice(&src_crc.to_le_bytes());
    bad_bps.extend_from_slice(&src_crc.to_le_bytes());
    let patch_crc = nybble_core::crc32_bytes(&bad_bps);
    bad_bps.extend_from_slice(&patch_crc.to_le_bytes());

    assert!(matches!(
        apply_patch(&SliceSource::from(base.clone()), &bad_bps, PatchFormat::Bps),
        Err(CoreError::PatchError(_))
    ));

    // Stale mismatched-length DiffResult must be safely recomputed by export_patch_from_diff
    let mut target = base.clone();
    target[4] = 0x55;
    let stale_diff = DiffResult {
        mode_used: DiffMode::Aligned,
        left_len: 1,
        right_len: 1,
        hunks: Vec::new(),
        differing_bytes: 0,
        truncated: false,
    };
    let s_src = SliceSource::from(base);
    let t_src = SliceSource::from(target.clone());
    for fmt in [PatchFormat::Ips, PatchFormat::Bps, PatchFormat::UnifiedHex] {
        let patch = export_patch_from_diff(&s_src, &t_src, &stale_diff, fmt, &cancel).unwrap();
        assert_eq!(apply_patch(&s_src, &patch, fmt).unwrap(), target);
    }
}

#[test]
fn unified_hex_ascii_colon_without_offset_parses_cleanly() {
    let patch = b"\
@@ -0x00000000,7 +0x00000000,7 @@
- 41 42 43 44 45 46 47 | ABCDEFG
+ 68 74 74 70 3A 2F 2F | http://
";
    let patched = apply_patch(
        &SliceSource::from(b"ABCDEFG".to_vec()),
        patch,
        PatchFormat::UnifiedHex,
    )
    .unwrap();
    assert_eq!(patched, b"http://");
}

#[test]
fn structural_anchor_backward_walk_finds_exact_large_insert() {
    let cancel = no_cancel();
    // 200 KiB pseudo-random buffer (> 65_536 so anchor stride > 1)
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut left = Vec::with_capacity(200 * 1024);
    for _ in 0..(200 * 1024) {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        left.push((state >> 32) as u8);
    }

    let mut right = left.clone();
    let inserted = vec![0xA5u8; 300];
    right.splice(100_000..100_000, inserted);

    let res = diff_sources(
        &SliceSource::from(left),
        &SliceSource::from(right),
        DiffOptions {
            mode: DiffMode::Structural,
            ..DiffOptions::default()
        },
        &cancel,
        |_| {},
    )
    .unwrap();
    assert_eq!(res.hunks.len(), 1);
    assert_eq!(res.hunks[0].kind, DiffKind::Inserted);
    assert_eq!(res.hunks[0].left_offset, 100_000);
    assert_eq!(res.hunks[0].left_len, 0);
    assert_eq!(res.hunks[0].right_len, 300);
}

fn pseudo_random_bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed;
    (0..len)
        .map(|_| {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 32) as u8
        })
        .collect()
}

/// Offsets in the shorter file of [`removed_block_pair`] at which one byte differs.
const LATER_DIFFERENCES: [usize; 3] = [150_000, 200_000, 290_000];

/// Returns a file and a copy of it without the `block_len` bytes at 100,000 and with one byte
/// changed in each of three places further on.
fn removed_block_pair(block_len: usize) -> (Vec<u8>, Vec<u8>) {
    let mut short = pseudo_random_bytes(300_000, 1);
    let mut long = short.clone();
    long.splice(100_000..100_000, pseudo_random_bytes(block_len, 2));
    for pos in LATER_DIFFERENCES {
        short[pos] ^= 0xFF;
    }
    (long, short)
}

/// Returns the structural diff of `left` and `right` after checking that its hunks turn one into
/// the other, that swapping the files only mirrors it, and that a limit on the number of hunks only
/// shortens the list.
fn checked_structural_diff(left: &[u8], right: &[u8]) -> DiffResult {
    let options = DiffOptions {
        mode: DiffMode::Structural,
        ..DiffOptions::default()
    };
    let compare = |left: &[u8], right: &[u8], options| {
        diff_sources(
            &SliceSource::from(left),
            &SliceSource::from(right),
            options,
            &no_cancel(),
            |_| {},
        )
        .unwrap()
    };
    let diff = compare(left, right, options);

    let mut rebuilt = Vec::new();
    let mut pos = 0usize;
    for hunk in &diff.hunks {
        let inserted = hunk.right_offset as usize..(hunk.right_offset + hunk.right_len) as usize;
        rebuilt.extend_from_slice(&left[pos..hunk.left_offset as usize]);
        rebuilt.extend_from_slice(&right[inserted]);
        pos = (hunk.left_offset + hunk.left_len) as usize;
    }
    rebuilt.extend_from_slice(&left[pos..]);
    assert!(rebuilt == right, "the hunks do not turn left into right");

    let swapped = compare(right, left, options);
    let mirrored: Vec<DiffHunk> = swapped
        .hunks
        .iter()
        .map(|hunk| DiffHunk {
            left_offset: hunk.right_offset,
            left_len: hunk.right_len,
            right_offset: hunk.left_offset,
            right_len: hunk.left_len,
            kind: match hunk.kind {
                DiffKind::Inserted => DiffKind::Deleted,
                DiffKind::Deleted => DiffKind::Inserted,
                DiffKind::Modified => DiffKind::Modified,
            },
        })
        .collect();
    assert_eq!(swapped.differing_bytes, diff.differing_bytes);
    assert!(mirrored == diff.hunks, "swapping the files moves hunks");

    let max_hunks = 3;
    let limited = compare(
        left,
        right,
        DiffOptions {
            max_hunks,
            ..options
        },
    );
    assert_eq!(limited.differing_bytes, diff.differing_bytes);
    assert_eq!(limited.truncated, diff.hunks.len() > max_hunks);
    assert_eq!(limited.hunks, diff.hunks[..diff.hunks.len().min(max_hunks)]);
    diff
}

#[test]
fn structural_diff_finds_the_next_match_after_a_removed_block_of_any_size() {
    for block_len in [101, 4_095, 4_096, 4_097, 5_000, 100_000] {
        let (long, short) = removed_block_pair(block_len);
        let diff = checked_structural_diff(&long, &short);

        let mut expected = vec![DiffHunk {
            left_offset: 100_000,
            left_len: block_len as u64,
            right_offset: 100_000,
            right_len: 0,
            kind: DiffKind::Deleted,
        }];
        expected.extend(LATER_DIFFERENCES.map(|pos| DiffHunk {
            left_offset: (block_len + pos) as u64,
            left_len: 1,
            right_offset: pos as u64,
            right_len: 1,
            kind: DiffKind::Modified,
        }));
        assert_eq!(diff.hunks, expected, "block of {block_len} bytes");
        assert_eq!(diff.differing_bytes, block_len as u64 + 3);
    }
}

#[test]
fn patches_across_a_large_removed_block_apply_and_hold_only_the_changes() {
    let block_len = 5_000;
    let (long, short) = removed_block_pair(block_len);
    for (source, target, changed) in [(&long, &short, 3), (&short, &long, block_len + 3)] {
        for format in [PatchFormat::Bps, PatchFormat::UnifiedHex] {
            let from = SliceSource::from(source.as_slice());
            let to = SliceSource::from(target.as_slice());
            let patch = export_patch(&from, &to, format, &no_cancel()).unwrap();
            assert!(apply_patch(&from, &patch, format).unwrap() == *target);
            if format == PatchFormat::Bps {
                assert!(patch.len() < changed + 100, "{} bytes", patch.len());
            }
        }
    }
}

#[test]
fn structural_diff_counts_only_the_bytes_written_to_a_blank_area() {
    let mut old = pseudo_random_bytes(20_000, 3);
    old.resize(250_000, 0x00);
    old.extend(pseudo_random_bytes(20_000, 4));
    let mut new = old.clone();
    new[30_000..35_001].fill(0x11);
    new[200_000..200_201].fill(0x22);
    let written = checked_structural_diff(&old, &new);
    assert_eq!(written.hunks.len(), 2);
    assert_eq!(written.differing_bytes, 5_001 + 201);

    // The same with a smaller blank area.
    new.drain(220_000..225_000);
    let written = checked_structural_diff(&old, &new);
    assert_eq!(written.differing_bytes, 5_001 + 201 + 5_000);
}

#[test]
fn structural_diff_of_a_table_counts_only_the_changed_records() {
    const RECORD: usize = 32;
    // A number, a small field and padding, so that different records look alike.
    let old: Vec<u8> = (0..5_000u32)
        .zip(pseudo_random_bytes(5_000, 3))
        .flat_map(|(number, field)| {
            let mut record = [0u8; RECORD];
            record[..4].copy_from_slice(&number.to_le_bytes());
            record[8] = field % 8;
            record
        })
        .collect();
    let mut new = old.clone();
    new[4_000 * RECORD + 8] = 0xEE;
    new.drain(3_000 * RECORD..3_200 * RECORD);
    new.drain(2_000 * RECORD..2_200 * RECORD);
    new[1_000 * RECORD + 8] = 0xEE;
    let diff = checked_structural_diff(&old, &new);
    assert_eq!(diff.hunks.len(), 4);
    assert_eq!(diff.differing_bytes, (400 * RECORD + 2) as u64);
}

#[test]
fn structural_diff_finds_every_match_of_eight_bytes() {
    let left = pseudo_random_bytes(2_000, 3);
    let mut right = pseudo_random_bytes(2_000, 4);
    for at in (92..2_000).step_by(100) {
        right[at..at + 8].copy_from_slice(&left[at..at + 8]);
    }
    right.splice(0..0, pseudo_random_bytes(50, 5));
    let diff = checked_structural_diff(&left, &right);
    assert_eq!(diff.hunks.len(), 20);
    assert_eq!(diff.differing_bytes, 50 + 20 * 92);
}

#[test]
fn structural_diff_does_not_follow_a_short_match_past_a_long_one() {
    // Many small differences, so that there are more common blocks than the diff lines up.
    let many = pseudo_random_bytes(100_000, 3);
    let mut many_changed = many.clone();
    many_changed.iter_mut().step_by(40).for_each(|x| *x ^= 0xFF);
    // Then two removed blocks. The first starts with bytes that also occur further on.
    let common = pseudo_random_bytes(50_000, 4);
    let mut removed = common[3_000..3_020].to_vec();
    removed.extend(pseudo_random_bytes(5_000, 5));
    let (common, tail) = common.split_at(49_000);
    let long = [&many, removed.as_slice(), common, &[0xFF; 300], tail, b"A"].concat();
    let short = [&many_changed, common, tail, b"B"].concat();
    let diff = checked_structural_diff(&long, &short);
    assert_eq!(diff.hunks.len(), 2_500 + 3);
    assert_eq!(diff.differing_bytes, 2_500 + removed.len() as u64 + 300 + 1);

    // The removed block has a few blank bytes, and more of them follow it.
    removed[100..120].fill(0xFF);
    let long = [removed.as_slice(), &[0xFF; 200], common, b"A"].concat();
    let short = [[0xFF; 200].as_slice(), common, b"B"].concat();
    let diff = checked_structural_diff(&long, &short);
    assert_eq!(diff.hunks.len(), 2);
    assert_eq!(diff.differing_bytes, removed.len() as u64 + 1);
}

#[test]
fn structural_diff_of_random_edits_is_the_same_in_both_directions() {
    const LEN: usize = 6_000;
    let two_bits = |seed| -> Vec<u8> {
        let bytes = pseudo_random_bytes(LEN, seed);
        bytes.iter().map(|byte| byte & 3).collect()
    };
    for (seed, base) in [
        (1, pseudo_random_bytes(LEN, 5)),
        (2, two_bits(6)),
        (3, vec![0u8; LEN]),
        (4, (0..LEN).map(|pos| (pos % 251) as u8).collect()),
    ] {
        let numbers = pseudo_random_bytes(20 * 6 * 5, seed);
        for edits in numbers.chunks(6 * 5) {
            let mut edited = base.clone();
            for edit in edits.chunks(5) {
                let at = usize::from(u16::from_le_bytes([edit[0], edit[1]])) % edited.len();
                let len = usize::from(u16::from_le_bytes([edit[2], edit[3]])) % LEN;
                let len = len >> (edit[4] % 13);
                let end = (at + len).min(edited.len());
                let filled = pseudo_random_bytes(len, u64::from(edit[0]));
                match edit[4] / 64 {
                    0 => drop(edited.drain(at..end)),
                    1 => drop(edited.splice(at..at, filled)),
                    _ => drop(edited.splice(at..end, filled)),
                }
            }
            checked_structural_diff(&base, &edited);
        }
    }

    // Either half could be the one that stayed in place.
    let (first, second) = (
        pseudo_random_bytes(LEN / 2, 7),
        pseudo_random_bytes(LEN / 2, 8),
    );
    checked_structural_diff(
        &[first.as_slice(), &second].concat(),
        &[second.as_slice(), &first].concat(),
    );

    // Files with nothing but chance matches in common.
    for len in [50, 100, 200, LEN] {
        let diff = checked_structural_diff(&two_bits(9)[..len], &two_bits(10)[..len]);
        assert!(diff.differing_bytes <= len as u64);
    }
    // The first two hunks already cost as much as the whole files, and one more difference follows.
    let diff = checked_structural_diff(b"123456789abcdefgh0", b"abcd*********efgh1");
    assert_eq!((diff.hunks.len(), diff.differing_bytes), (1, 18));
}

#[test]
fn document_original_document_is_zero_copy_readonly_view() {
    let orig = b"ORIGINAL_BYTES".to_vec();
    let mut doc = Document::from_bytes(orig.clone(), false);
    doc.overwrite(0, b"EDITED__").unwrap();

    let mut ro_orig = doc.original_document();
    assert!(ro_orig.read_only());
    assert_eq!(ro_orig.len(), orig.len() as u64);
    assert_eq!(ro_orig.read_vec(0, orig.len()).unwrap(), orig);
    assert!(matches!(
        ro_orig.overwrite(0, b"X"),
        Err(CoreError::ReadOnly)
    ));
}

#[test]
fn fuzz_seeds_and_adversarial_mutations_never_panic() {
    let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    fn split_seed(raw: &[u8]) -> (&[u8], &[u8]) {
        let pos = raw
            .windows(4)
            .position(|w| w == b"NYB\0")
            .expect("NYB\\0 seed separator");
        (&raw[..pos], &raw[pos + 4..])
    }

    // Valid seeds apply cleanly
    for (rel, fmt) in [
        ("fuzz/seeds/ips/minimal.seed", PatchFormat::Ips),
        ("fuzz/seeds/bps/minimal.seed", PatchFormat::Bps),
        (
            "fuzz/seeds/unified_hex/minimal.seed",
            PatchFormat::UnifiedHex,
        ),
    ] {
        let raw = std::fs::read(manifest_dir.join(rel)).expect(rel);
        let (src_bytes, patch_bytes) = split_seed(&raw);
        let out = apply_patch(&SliceSource::from(src_bytes), patch_bytes, fmt).expect(rel);
        assert_eq!(&out[7..11], b"MODI", "seed {rel}");
    }

    let diff_raw = std::fs::read(manifest_dir.join("fuzz/seeds/diff/minimal.seed")).unwrap();
    let (l_seed, r_seed) = split_seed(&diff_raw);
    let cancel = no_cancel();
    let ls = SliceSource::from(l_seed);
    let rs = SliceSource::from(r_seed);
    let d_res = diff_sources(&ls, &rs, DiffOptions::default(), &cancel, |_| {}).unwrap();
    assert!(!d_res.is_identical());

    // Deterministic adversarial mutation loop across apply_patch and diff_sources
    let mut seeds = Vec::new();
    for rel in [
        "fuzz/seeds/ips/minimal.seed",
        "fuzz/seeds/bps/minimal.seed",
        "fuzz/seeds/unified_hex/minimal.seed",
        "fuzz/seeds/diff/minimal.seed",
    ] {
        seeds.push(std::fs::read(manifest_dir.join(rel)).unwrap());
    }

    let mut rng: u64 = 0xCAFE_BEEF_1234_5678;
    let mut next_u64 = || -> u64 {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };

    for iter in 0..500usize {
        let mut data = seeds[iter % seeds.len()].clone();
        let flips = (next_u64() % 6) + 1;
        for _ in 0..flips {
            if !data.is_empty() {
                let idx = (next_u64() as usize) % data.len();
                data[idx] = match next_u64() % 4 {
                    0 => 0x00,
                    1 => 0xFF,
                    2 => 0x7F,
                    _ => (next_u64() & 0xFF) as u8,
                };
            }
        }
        if next_u64() % 3 == 0 && !data.is_empty() {
            let cut = (next_u64() as usize) % data.len();
            data.truncate(cut);
        }

        let (left, right) = if let Some(pos) = data.windows(4).position(|w| w == b"NYB\0") {
            (&data[..pos], &data[pos + 4..])
        } else {
            let mid = data.len() / 2;
            (&data[..mid], &data[mid..])
        };
        let src = SliceSource::from(left);
        let dst = SliceSource::from(right);

        let _ = apply_patch(&src, right, PatchFormat::Ips);
        let _ = apply_patch(&src, right, PatchFormat::Bps);
        let _ = apply_patch(&src, right, PatchFormat::UnifiedHex);
        let _ = apply_patch_auto(&src, right);
        let _ = diff_sources(
            &src,
            &dst,
            DiffOptions {
                mode: DiffMode::Aligned,
                ..DiffOptions::default()
            },
            &cancel,
            |_| {},
        );
        let _ = diff_sources(
            &src,
            &dst,
            DiffOptions {
                mode: DiffMode::Structural,
                ..DiffOptions::default()
            },
            &cancel,
            |_| {},
        );
    }
}

#[test]
fn bps_huge_declared_target_size_does_not_overallocate() {
    fn encode_vlq(out: &mut Vec<u8>, mut data: u64) {
        loop {
            let x = (data & 0x7F) as u8;
            data >>= 7;
            if data == 0 {
                out.push(0x80 | x);
                break;
            }
            out.push(x);
            data -= 1;
        }
    }

    let mut patch = b"BPS1".to_vec();
    encode_vlq(&mut patch, 0); // source_size = 0
    encode_vlq(&mut patch, MAX_PATCH_OUTPUT_BYTES); // 256 MiB claimed output
    encode_vlq(&mut patch, 0); // metadata_size = 0
    patch.extend_from_slice(&crc32_bytes(&[]).to_le_bytes()); // source_crc
    patch.extend_from_slice(&0u32.to_le_bytes()); // target_crc
    let patch_crc = crc32_bytes(&patch);
    patch.extend_from_slice(&patch_crc.to_le_bytes());

    let err = apply_patch(&SliceSource::from(&[][..]), &patch, PatchFormat::Bps)
        .expect_err("truncated action stream for 256 MiB header must fail cleanly");
    assert!(matches!(err, CoreError::PatchError(_)));
}

#[test]
fn patch_format_human_readable_metadata_is_clear() {
    for fmt in [PatchFormat::Bps, PatchFormat::Ips, PatchFormat::UnifiedHex] {
        assert!(!fmt.display_name().is_empty());
        assert!(!fmt.friendly_name().is_empty());
        assert!(!fmt.button_label().is_empty());
        assert!(!fmt.description().is_empty());
    }
    assert!(PatchFormat::Bps.friendly_name().contains("Recommended"));
    assert!(PatchFormat::Bps.description().contains("CRC32"));
    assert!(PatchFormat::Ips.description().contains("16 MiB"));
    assert!(PatchFormat::UnifiedHex.description().contains("text"));
}

#[test]
fn document_read_only_clone_isolates_snapshot_with_unsaved_edits() {
    let mut doc = Document::from_bytes(b"ABCD".to_vec(), false);
    doc.overwrite(1, b"XY").unwrap();
    let mut cloned = doc.read_only_clone();
    assert!(cloned.read_only());
    assert_eq!(cloned.read_vec(0, 4).unwrap(), b"AXYD");

    // Subsequent edits to the source doc must not mutate the clone
    doc.overwrite(0, b"Z").unwrap();
    assert_eq!(cloned.read_vec(0, 4).unwrap(), b"AXYD");
    assert!(cloned.overwrite(0, b"Q").is_err());
}

#[test]
fn ips_apply_limits_the_total_bytes_its_records_write() {
    // Records at offset 0: an 8-byte RLE record writes up to 65,535 bytes.
    fn rle(patch: &mut Vec<u8>, len: u16) {
        patch.extend_from_slice(&[0, 0, 0, 0, 0]);
        patch.extend_from_slice(&len.to_be_bytes());
        patch.push(0xAA);
    }
    fn data(patch: &mut Vec<u8>, len: u16) {
        patch.extend_from_slice(&[0, 0, 0]);
        patch.extend_from_slice(&len.to_be_bytes());
        patch.extend(std::iter::repeat_n(0x55, usize::from(len)));
    }
    const WRITE_LIMIT: u64 = 4 * MAX_PATCH_OUTPUT_BYTES;
    let full_rle_records = WRITE_LIMIT / 65_535;
    let rest = (WRITE_LIMIT % 65_535) as u16;
    assert_eq!((full_rle_records, rest), (16_384, 16_384));
    let mut at_limit = b"PATCH".to_vec();
    for _ in 0..full_rle_records {
        rle(&mut at_limit, 65_535);
    }
    let source = SliceSource::from(vec![0u8; 4]);

    // Records that write exactly the limit in total still apply.
    let mut patch = at_limit.clone();
    data(&mut patch, rest);
    patch.extend_from_slice(b"EOF");
    let out = apply_patch(&source, &patch, PatchFormat::Ips).unwrap();
    assert_eq!(out.len(), 65_535);
    assert!(out[..usize::from(rest)].iter().all(|&b| b == 0x55));
    assert!(out[usize::from(rest)..].iter().all(|&b| b == 0xAA));

    // One byte more, from a data record or from an RLE record, is refused.
    let mut data_over = at_limit.clone();
    data(&mut data_over, rest + 1);
    data_over.extend_from_slice(b"EOF");
    let mut rle_over = patch[..patch.len() - 3].to_vec();
    rle(&mut rle_over, 1);
    rle_over.extend_from_slice(b"EOF");
    // The shape of the costly patch: nothing but full-length RLE records at one offset.
    let mut rle_only = at_limit;
    for _ in 0..4 {
        rle(&mut rle_only, 65_535);
    }
    rle_only.extend_from_slice(b"EOF");
    for patch in [data_over, rle_over, rle_only] {
        let err = apply_patch(&source, &patch, PatchFormat::Ips)
            .map(|out| out.len())
            .unwrap_err();
        let CoreError::PatchError(msg) = &err else {
            panic!("unexpected error: {err}");
        };
        assert_eq!(
            msg,
            &format!(
                "IPS records write more than {WRITE_LIMIT} bytes in total; \
                 the patch rewrites the same bytes too many times"
            )
        );
    }
}

#[test]
fn files_cut_short_after_they_were_opened_are_not_compared() {
    const LEN: usize = 600 * 1024;
    let dir = tempdir().unwrap();
    let cancel = no_cancel();
    let compare = |left: &dyn ByteSource, right: &dyn ByteSource, mode| {
        let options = DiffOptions {
            mode,
            ..DiffOptions::default()
        };
        diff_sources(left, right, options, &cancel, |_| {})
    };

    for cut_to in [0, 300_000] {
        let path = dir.path().join(format!("cut_to_{cut_to}.bin"));
        std::fs::write(&path, vec![1; LEN]).unwrap();
        let open = || Document::open(&path, false).unwrap();
        let plain = open();
        let mut edited = open();
        edited.insert(0, b"++").unwrap();
        let slice = open().slice_document(100, LEN as u64 - 100, true).unwrap();
        let file = Arc::new(PagedFile::open(&path).unwrap());
        File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(cut_to as u64)
            .unwrap();

        // The error names the lengths of the file, not those of the edited document or slice.
        let assert_cut = |err: CoreError| {
            let CoreError::ExternalModification {
                expected_len,
                actual_len,
            } = err
            else {
                panic!("unexpected error: {err}");
            };
            assert_eq!((expected_len, actual_len), (LEN as u64, cut_to as u64));
        };
        // Equal as far as the file can still be read, and different after that.
        let mut bytes = vec![1; LEN];
        bytes[cut_to..].fill(2);
        let other = SliceSource::from(bytes.clone());
        let other_edited = SliceSource::from([b"++", &bytes[..]].concat());
        let other_slice = SliceSource::from(&bytes[100..]);
        for mode in [DiffMode::Aligned, DiffMode::Structural] {
            for (cut, other) in [
                (&plain, &other),
                (&edited, &other_edited),
                (&slice, &other_slice),
            ] {
                assert_cut(compare(cut, other, mode).unwrap_err());
                assert_cut(compare(other, cut, mode).unwrap_err());
                assert_cut(compare(&cut.snapshot(), other, mode).unwrap_err());
            }
            assert_cut(compare(&file, &other, mode).unwrap_err());
            // Both sides end at the same place.
            assert_cut(compare(&plain, &plain.snapshot(), mode).unwrap_err());
        }
        for format in [PatchFormat::Ips, PatchFormat::Bps, PatchFormat::UnifiedHex] {
            assert_cut(export_patch(&other, &plain, format, &cancel).unwrap_err());
        }
    }
}

#[test]
fn sources_with_fewer_bytes_than_their_length_are_compared_up_to_their_end() {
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

    for mode in [DiffMode::Aligned, DiffMode::Structural] {
        let compare = |left, right| {
            let options = DiffOptions {
                mode,
                ..DiffOptions::default()
            };
            let (left, right) = (Overstated(left), Overstated(right));
            diff_sources(&left, &right, options, &no_cancel(), |_| {}).unwrap()
        };
        assert!(compare(b"1500\n", b"1500\n").is_identical());
        for (short, long) in [(&b""[..], &b"1500\n"[..]), (b"1500", b"1500\n")] {
            let (end, rest) = (short.len() as u64, (long.len() - short.len()) as u64);
            let inserted = compare(short, long);
            assert_eq!(
                inserted.hunks,
                [DiffHunk {
                    left_offset: end,
                    left_len: 0,
                    right_offset: end,
                    right_len: rest,
                    kind: DiffKind::Inserted,
                }]
            );
            let deleted = compare(long, short);
            assert_eq!(
                deleted.hunks,
                [DiffHunk {
                    left_offset: end,
                    left_len: rest,
                    right_offset: end,
                    right_len: 0,
                    kind: DiffKind::Deleted,
                }]
            );
            assert_eq!(
                (inserted.differing_bytes, deleted.differing_bytes),
                (rest, rest)
            );
        }
    }
}
