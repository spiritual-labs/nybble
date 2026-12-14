#![no_main]

use libfuzzer_sys::fuzz_target;
use nybble_core::SliceSource;
use nybble_formats::{FormatKind, ParseLimits, ParsedDocument};

fuzz_target!(|data: &[u8]| {
    let src = SliceSource::from(data);
    let mut doc =
        ParsedDocument::parse_with_format(&src, FormatKind::Protobuf, ParseLimits::default());
    doc.expand_to_depth(&src, 6, 512);
});
