#![no_main]

use libfuzzer_sys::fuzz_target;
use nybble_core::SliceSource;
use nybble_formats::{FormatKind, ParseLimits, ParsedDocument};

fuzz_target!(|data: &[u8]| {
    let src_tar = SliceSource::from(data);
    let mut doc_tar =
        ParsedDocument::parse_with_format(&src_tar, FormatKind::Tar, ParseLimits::default());
    doc_tar.expand_to_depth(&src_tar, 4, 256);

    let mut gz = vec![0x1F, 0x8B, 0x08, 0x08, 0, 0, 0, 0, 0, 0x03];
    gz.extend_from_slice(data);
    let src_gz = SliceSource::from(gz);
    let mut doc_gz =
        ParsedDocument::parse_with_format(&src_gz, FormatKind::Gzip, ParseLimits::default());
    doc_gz.expand_to_depth(&src_gz, 4, 256);

    let mut zst = vec![0x28, 0xB5, 0x2F, 0xFD, 0x20];
    zst.extend_from_slice(data);
    let src_zst = SliceSource::from(zst);
    let mut doc_zst =
        ParsedDocument::parse_with_format(&src_zst, FormatKind::Zstd, ParseLimits::default());
    doc_zst.expand_to_depth(&src_zst, 4, 256);
});
