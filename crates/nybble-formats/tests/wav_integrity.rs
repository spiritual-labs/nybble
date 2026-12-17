//! Regression tests for the pre-save integrity check of WAV RIFF chunk sizes.

use nybble_core::SliceSource;
use nybble_formats::{IntegrityIssue, SchemaRegistry, scan_integrity_issues};

/// Mono 8-bit PCM WAV holding `samples` bytes of audio, with a correct RIFF size.
fn pcm_wav(samples: u32) -> Vec<u8> {
    let mut body = b"WAVE".to_vec();
    body.extend_from_slice(b"fmt ");
    body.extend_from_slice(&16u32.to_le_bytes());
    body.extend_from_slice(&1u16.to_le_bytes()); // PCM
    body.extend_from_slice(&1u16.to_le_bytes()); // mono
    body.extend_from_slice(&8000u32.to_le_bytes());
    body.extend_from_slice(&8000u32.to_le_bytes());
    body.extend_from_slice(&1u16.to_le_bytes());
    body.extend_from_slice(&8u16.to_le_bytes());
    body.extend_from_slice(b"data");
    body.extend_from_slice(&samples.to_le_bytes());
    body.resize(body.len() + samples as usize, 0x80);
    if samples % 2 == 1 {
        body.push(0); // pad byte
    }
    let mut out = b"RIFF".to_vec();
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&body);
    out
}

/// 128-byte ID3v1 tag, as taggers append it to WAV files.
fn id3v1_tag() -> Vec<u8> {
    let mut tag = vec![0u8; 128];
    tag[..3].copy_from_slice(b"TAG");
    tag[3..7].copy_from_slice(b"Song");
    tag
}

fn set_riff_size(wav: &mut [u8], size: u32) {
    wav[4..8].copy_from_slice(&size.to_le_bytes());
}

/// RIFF sub-chunk `id` holding `body`, with its pad byte.
fn chunk(id: &[u8; 4], body: &[u8]) -> Vec<u8> {
    let mut out = id.to_vec();
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(body);
    if body.len() % 2 == 1 {
        out.push(0);
    }
    out
}

/// Asserts that the only issue is the RIFF size, repaired to cover the whole file.
fn assert_riff_size_repaired(wav: &[u8], case: &str) {
    let issues = scan(wav);
    assert_eq!(issues.len(), 1, "{case}");
    assert_eq!(issues[0].label, "WAV RIFF Chunk Size", "{case}");
    assert_eq!(issues[0].offset, 4, "{case}");
    let expected = (wav.len() - 8) as u32;
    assert_eq!(issues[0].expected_bytes, expected.to_le_bytes(), "{case}");
}

fn scan(bytes: &[u8]) -> Vec<IntegrityIssue> {
    scan_integrity_issues(
        &SliceSource::from(bytes.to_vec()),
        None,
        None,
        &SchemaRegistry::new(),
    )
}

#[test]
fn riff_size_followed_by_trailing_data_is_not_flagged() {
    // The verifier's case: RIFF size 40 is right for the chunks; a 128-byte ID3v1 tag follows.
    let mut wav = pcm_wav(4);
    assert_eq!(wav.len(), 48);
    wav.extend_from_slice(&id3v1_tag());
    assert!(scan(&wav).is_empty());

    // Also when the last chunk is odd-sized and the writer left out its pad byte.
    let mut unpadded = pcm_wav(3);
    unpadded.pop();
    let riff_size = (unpadded.len() - 8) as u32;
    set_riff_size(&mut unpadded, riff_size);
    unpadded.extend_from_slice(&id3v1_tag());
    assert!(scan(&unpadded).is_empty());

    // An ID3v1 tag whose short title happens to read as an empty chunk, or an ID3v2 tag.
    let mut short_title = pcm_wav(4);
    let mut tag = id3v1_tag();
    tag[3..7].copy_from_slice(b"A\0\0\0");
    short_title.extend_from_slice(&tag);
    assert!(scan(&short_title).is_empty());
    let mut id3v2 = pcm_wav(4);
    id3v2.extend_from_slice(b"ID3\x03\0\0\0\0\0\x0FTIT2\0\0\0\x05\0\0\0Song");
    assert!(scan(&id3v2).is_empty());

    // A RIFF size that ends inside a chunk (fmt, data, or the tag read as a chunk), or past EOF,
    // is still stale. It is repaired to end where the chunks do, before the tag.
    for stale in [20, 30, 104, 1000] {
        let mut bad = wav.clone();
        set_riff_size(&mut bad, stale);
        let issues = scan(&bad);
        assert_eq!(issues.len(), 1, "RIFF size {stale}");
        assert_eq!(issues[0].label, "WAV RIFF Chunk Size");
        assert_eq!(issues[0].offset, 4);
        assert_eq!(issues[0].expected_bytes, 40u32.to_le_bytes());
    }
    // A RIFF size that covers the tag too is left alone, as before.
    let mut whole = wav.clone();
    set_riff_size(&mut whole, (wav.len() - 8) as u32);
    assert!(scan(&whole).is_empty());
}

/// Asserts that the only issue is the RIFF size, repaired from `stored` to `expected`.
fn assert_riff_size_repaired_to(wav: &[u8], stored: u32, expected: u32, case: &str) {
    let issues = scan(wav);
    assert_eq!(issues.len(), 1, "{case}");
    assert_eq!(issues[0].label, "WAV RIFF Chunk Size", "{case}");
    assert_eq!(issues[0].offset, 4, "{case}");
    assert_eq!(issues[0].current_bytes, stored.to_le_bytes(), "{case}");
    assert_eq!(issues[0].expected_bytes, expected.to_le_bytes(), "{case}");
    assert_eq!(
        issues[0].detail,
        format!("{stored} B (0x{stored:08X}) -> {expected} B (0x{expected:08X})"),
        "{case}"
    );
}

#[test]
fn stale_riff_size_before_a_trailer_is_repaired_to_end_with_the_chunks() {
    // A stale RIFF size in a file that also ends in a 128-byte ID3v1 tag. Repairing it to cover
    // the whole file would pull the tag into the RIFF chunk, so it ends where the chunks do.
    let pcm = pcm_wav(8);
    assert_eq!(pcm.len(), 52);
    let with_tag = |mut wav: Vec<u8>, riff_size: u32| {
        set_riff_size(&mut wav, riff_size);
        wav.extend_from_slice(&id3v1_tag());
        wav
    };
    assert_riff_size_repaired_to(
        &with_tag(pcm.clone(), 20),
        20,
        44,
        "size short of the chunks",
    );
    assert_riff_size_repaired_to(&with_tag(pcm.clone(), 1000), 1000, 44, "size past EOF");
    let mut list = pcm.clone();
    list.extend_from_slice(&chunk(b"LIST", b"INFO"));
    assert_riff_size_repaired_to(
        &with_tag(list, 44),
        44,
        56,
        "LIST left out of the RIFF chunk",
    );

    // An odd-sized data chunk ends with its pad byte, or without it if the writer left it out.
    let padded = pcm_wav(7);
    assert_eq!(padded.len(), 52);
    assert_riff_size_repaired_to(&with_tag(padded.clone(), 20), 20, 44, "padded data chunk");
    let mut unpadded = padded;
    unpadded.pop();
    assert_riff_size_repaired_to(&with_tag(unpadded, 20), 20, 43, "unpadded data chunk");

    // Tags whose first bytes would also read as a chunk that fits: an empty or one-letter title,
    // or an appended ID3v2 tag.
    for title in [&b"\0\0\0\0"[..], b"A\0\0\0"] {
        let mut wav = pcm.clone();
        set_riff_size(&mut wav, 20);
        let mut tag = id3v1_tag();
        tag[3..7].copy_from_slice(title);
        tag[33..39].copy_from_slice(b"Artist");
        wav.extend_from_slice(&tag);
        assert_riff_size_repaired_to(&wav, 20, 44, "ID3v1 tag with a short title");
    }
    let mut id3v2 = pcm.clone();
    set_riff_size(&mut id3v2, 20);
    id3v2.extend_from_slice(b"ID3\x03\0\0\0\0\0\x0FTIT2\0\0\0\x05\0\0\0Song");
    assert_riff_size_repaired_to(&id3v2, 20, 44, "ID3v2 tag");

    // Other trailing bytes that are not a chunk, such as zero padding, end the chunks too.
    for padding in [5, 512] {
        let mut zeros = pcm.clone();
        set_riff_size(&mut zeros, 20);
        zeros.resize(pcm.len() + padding, 0);
        assert_riff_size_repaired_to(&zeros, 20, 44, "zero bytes after the chunks");
    }

    // Where a known chunk is cut short by EOF (a truncated file), or the chunks hold no audio yet
    // (an unfinalized header followed by its audio and a tag), the RIFF chunk still covers the
    // whole file, as it does where the chunks reach EOF.
    let mut truncated = pcm.clone();
    truncated.extend_from_slice(&chunk(b"LIST", &[b'.'; 40])[..20]);
    set_riff_size(&mut truncated, 20);
    assert_riff_size_repaired_to(&truncated, 20, 64, "truncated LIST chunk");
    let mut unfinalized = pcm_wav(0);
    unfinalized.resize(144, 0x80);
    let unfinalized = with_tag(unfinalized, 20);
    assert_riff_size_repaired_to(&unfinalized, 20, 264, "unfinalized header");
}

/// Asserts that applying the only issue's repair leaves nothing to report.
fn assert_repair_settles(wav: &[u8], case: &str) {
    let issues = scan(wav);
    assert_eq!(issues.len(), 1, "{case}");
    let mut repaired = wav.to_vec();
    let at = issues[0].offset as usize;
    repaired[at..at + 4].copy_from_slice(&issues[0].expected_bytes);
    assert!(scan(&repaired).is_empty(), "{case}");
}

#[test]
fn odd_chunk_pad_byte_counts_whatever_its_value() {
    // Readers skip the byte after an odd-sized chunk whatever its value, so a repaired RIFF size
    // keeps it, and the chunks after it, inside the RIFF chunk: at EOF, before a LIST chunk the
    // RIFF chunk leaves out, and before an ID3v1 or ID3v2 tag. A space or a letter as the pad byte
    // also makes a chunk ID of it and the next three bytes.
    let list = chunk(b"LIST", b"INFOINAM\x06\0\0\0Title\0");
    let id3v2_tag = b"ID3\x03\0\0\0\0\0\x0FTIT2\0\0\0\x05\0\0\0Song";
    for pad in [0x00, 0xFF, 0x20, b'L'] {
        let mut wav = pcm_wav(7);
        assert_eq!(wav.len(), 52);
        wav[51] = pad;
        let case = format!("pad byte {pad:#04X}");

        let mut at_eof = wav.clone();
        set_riff_size(&mut at_eof, 36);
        assert_riff_size_repaired_to(&at_eof, 36, 44, &format!("{case} at EOF"));
        assert_repair_settles(&at_eof, &format!("{case} at EOF"));

        let mut before_list = wav.clone();
        before_list.extend_from_slice(&list);
        assert_eq!(before_list.len(), 78);
        for stale in [20, 44] {
            set_riff_size(&mut before_list, stale);
            let case = format!("{case} before a LIST chunk, RIFF size {stale}");
            assert_riff_size_repaired_to(&before_list, stale, 70, &case);
            assert_repair_settles(&before_list, &case);
        }

        for (tag, name) in [(&id3v1_tag()[..], "ID3v1"), (id3v2_tag, "ID3v2")] {
            let mut before_tag = wav.clone();
            before_tag.extend_from_slice(tag);
            set_riff_size(&mut before_tag, 20);
            let case = format!("{case} before an {name} tag");
            assert_riff_size_repaired_to(&before_tag, 20, 44, &case);
            assert_repair_settles(&before_tag, &case);
        }
    }

    // Where the writer left the pad byte out, the next chunk or the tag starts right after the
    // chunk, and the walk still finds it there, even where the byte after the chunk would also
    // start a chunk that fits.
    let mut unpadded = pcm_wav(7);
    unpadded.pop();
    unpadded.extend_from_slice(&list);
    set_riff_size(&mut unpadded, 20);
    let covers_file = (unpadded.len() - 8) as u32;
    assert_riff_size_repaired_to(&unpadded, 20, covers_file, "unpadded data before LIST");
    assert_repair_settles(&unpadded, "unpadded data before LIST");

    let mut list_then_data = pcm_wav(0)[..36].to_vec();
    list_then_data.extend_from_slice(b"LIST\x05\0\0\0INFO!");
    // Read one byte on, the data chunk's header is an "ataB" chunk of size 0.
    list_then_data.extend_from_slice(b"data\x42\0\0\0");
    list_then_data.resize(list_then_data.len() + 0x42, 0);
    let chunks_end = list_then_data.len() as u32;
    list_then_data.extend_from_slice(&id3v1_tag());
    set_riff_size(&mut list_then_data, 20);
    let case = "unpadded LIST before data";
    assert_riff_size_repaired_to(&list_then_data, 20, chunks_end - 8, case);
    assert_repair_settles(&list_then_data, case);

    let mut before_id3v2 = pcm_wav(7);
    before_id3v2.pop();
    before_id3v2.extend_from_slice(id3v2_tag);
    set_riff_size(&mut before_id3v2, 20);
    let case = "unpadded data before an ID3v2 tag";
    assert_riff_size_repaired_to(&before_id3v2, 20, 43, case);
    assert_repair_settles(&before_id3v2, case);

    // Where the bytes after the last chunk are not a chunk either way, a RIFF size that ends right
    // after the chunk, without the pad byte, is right: here it is checked because an earlier chunk
    // also lacks its pad byte, and is not reported.
    let mut both_unpadded = pcm_wav(0)[..36].to_vec();
    both_unpadded.extend_from_slice(b"LIST\x05\0\0\0INFO!data\x07\0\0\0");
    both_unpadded.resize(both_unpadded.len() + 7, 0x80);
    let chunks_end = both_unpadded.len() as u32;
    both_unpadded.resize(both_unpadded.len() + 20, 0xFF);
    set_riff_size(&mut both_unpadded, chunks_end - 8);
    assert!(scan(&both_unpadded).is_empty());
}

#[test]
fn riff_size_that_leaves_out_wave_chunks_is_flagged() {
    // RIFF sizes that end on a chunk boundary but leave chunks or audio outside the RIFF chunk.
    let wav = pcm_wav(100);
    let fmt_end = 12 + 24;

    let mut only_wave_id = wav.clone();
    set_riff_size(&mut only_wave_id, 4);
    assert_riff_size_repaired(&only_wave_id, "RIFF covers only the WAVE id");

    let mut only_fmt = wav.clone();
    set_riff_size(&mut only_fmt, fmt_end - 8);
    assert_riff_size_repaired(&only_fmt, "RIFF covers only the fmt chunk");

    // An unfinalized writer: RIFF size 36 and an empty data chunk, with the audio after them.
    let mut unfinalized = pcm_wav(0);
    assert_eq!(unfinalized.len(), 44);
    unfinalized.resize(144, 0x80);
    assert_riff_size_repaired(&unfinalized, "unfinalized header");

    // A LIST chunk appended after the RIFF chunk without updating its size.
    let mut list_after = wav.clone();
    list_after.extend_from_slice(&chunk(b"LIST", b"INFOINAM\x05\0\0\0Song\0"));
    assert_riff_size_repaired(&list_after, "LIST chunk outside the RIFF chunk");

    // Too many chunks to walk: a size short of EOF is flagged as before, here one that ends
    // inside the data chunk after 600 small chunks.
    let mut many = wav[..fmt_end as usize].to_vec();
    for _ in 0..600 {
        many.extend_from_slice(&chunk(b"junk", b"..."));
    }
    let data_start = many.len() as u32;
    many.extend_from_slice(&chunk(b"data", &[0x80; 100]));
    set_riff_size(&mut many, data_start + 50 - 8);
    assert_riff_size_repaired(&many, "RIFF size past the chunk walk");
}
