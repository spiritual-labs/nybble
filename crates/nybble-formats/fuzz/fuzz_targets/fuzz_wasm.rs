#![no_main]

use libfuzzer_sys::fuzz_target;
use nybble_core::SliceSource;
use nybble_formats::{FormatKind, ParseLimits, ParsedDocument};

fuzz_target!(|data: &[u8]| {
    let mut buf = b"\0asm\x01\x00\x00\x00".to_vec();
    buf.extend_from_slice(data);
    let src = SliceSource::from(buf);
    let mut doc = ParsedDocument::parse_with_format(&src, FormatKind::Wasm, ParseLimits::default());
    doc.expand_to_depth(&src, 4, 256);
});
