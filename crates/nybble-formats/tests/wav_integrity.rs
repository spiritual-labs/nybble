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
    // is still stale and repaired to cover the file as before.
    for stale in [20, 30, 104, 1000] {
        let mut bad = wav.clone();
        set_riff_size(&mut bad, stale);
        let issues = scan(&bad);
        assert_eq!(issues.len(), 1, "RIFF size {stale}");
        assert_eq!(issues[0].label, "WAV RIFF Chunk Size");
        assert_eq!(issues[0].offset, 4);
        assert_eq!(issues[0].expected_bytes, 168u32.to_le_bytes());
    }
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
