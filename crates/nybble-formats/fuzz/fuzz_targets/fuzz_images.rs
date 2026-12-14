#![no_main]

use libfuzzer_sys::fuzz_target;
use nybble_core::SliceSource;
use nybble_formats::{FormatKind, ParseLimits, ParsedDocument};

fuzz_target!(|data: &[u8]| {
    let mut jpg = vec![0xFF, 0xD8, 0xFF];
    jpg.extend_from_slice(data);
    let src1 = SliceSource::from(jpg);
    let mut doc1 =
        ParsedDocument::parse_with_format(&src1, FormatKind::Jpeg, ParseLimits::default());
    doc1.expand_to_depth(&src1, 4, 256);

    let mut webp = b"RIFF\x20\x00\x00\x00WEBP".to_vec();
    webp.extend_from_slice(data);
    let src2 = SliceSource::from(webp);
    let mut doc2 =
        ParsedDocument::parse_with_format(&src2, FormatKind::Webp, ParseLimits::default());
    doc2.expand_to_depth(&src2, 4, 256);

    let mut gif = b"GIF89a\x01\x00\x01\x00\x00\x00\x00".to_vec();
    gif.extend_from_slice(data);
    let src3 = SliceSource::from(gif);
    let mut doc3 =
        ParsedDocument::parse_with_format(&src3, FormatKind::Gif, ParseLimits::default());
    doc3.expand_to_depth(&src3, 4, 256);
});
