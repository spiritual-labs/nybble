#![no_main]

use std::collections::VecDeque;

use libfuzzer_sys::fuzz_target;
use nybble_core::SliceSource;
use nybble_formats::{ParseLimits, ParsedDocument};

fuzz_target!(|data: &[u8]| {
    let mut buf = vec![0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
    buf.extend_from_slice(data);
    let src = SliceSource::from(buf);
    let mut doc = ParsedDocument::parse(&src, ParseLimits::default());
    let mut q: VecDeque<u64> = doc.roots.iter().map(|n| n.id).collect();
    let mut count = 0;
    while let Some(id) = q.pop_front() {
        if count >= 64 {
            break;
        }
        if doc.expand_node(&src, id) {
            count += 1;
            if let Some(node) = doc.find_node(id) {
                for c in &node.children {
                    q.push_back(c.id);
                }
            }
        }
    }
});
