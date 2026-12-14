#![no_main]

use libfuzzer_sys::fuzz_target;
use nybble_core::SliceSource;
use nybble_formats::{ParseLimits, ParsedDocument, sniff, sniff_header};

fuzz_target!(|data: &[u8]| {
    let _ = sniff_header(data);
    let src = SliceSource::from(data);
    let _ = sniff(&src);
    let mut doc = ParsedDocument::parse(&src, ParseLimits::default());
    let ids: Vec<u64> = doc.roots.iter().map(|n| n.id).collect();
    for id in ids {
        doc.expand_node(&src, id);
    }
});
