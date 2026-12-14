#![no_main]

use std::collections::VecDeque;

use libfuzzer_sys::fuzz_target;
use nybble_core::SliceSource;
use nybble_formats::{ParseLimits, ParsedDocument, SchemaSpec};

fuzz_target!(|data: &[u8]| {
    let split = data
        .windows(2)
        .position(|w| w == b"\0\0")
        .unwrap_or(data.len());
    let toml_text = String::from_utf8_lossy(&data[..split]);
    let payload = if split + 2 <= data.len() {
        &data[split + 2..]
    } else {
        data
    };
    if let Ok(spec) = SchemaSpec::from_toml(&toml_text) {
        let src = SliceSource::from(payload);
        let _ = spec.matches(&src);
        let mut doc = ParsedDocument::parse_with_schema(&src, ParseLimits::default(), &spec);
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
    }
});
