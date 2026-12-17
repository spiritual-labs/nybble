//! Heap-usage regression test for lazy schema arrays (one test per binary: the counting allocator
//! is process-wide, so no other test may run concurrently).

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

use nybble_core::SliceSource;
use nybble_formats::{ParseLimits, ParsedDocument, SchemaSpec};

struct CountingAlloc;

static CURRENT: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

// SAFETY: forwards every call to the system allocator unchanged; only adds byte accounting.
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: same contract as the caller's.
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            let now = CURRENT.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
            PEAK.fetch_max(now, Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: same contract as the caller's.
        unsafe { System.dealloc(ptr, layout) };
        CURRENT.fetch_sub(layout.size(), Ordering::Relaxed);
    }
}

#[global_allocator]
static GLOBAL: CountingAlloc = CountingAlloc;

/// Peak extra heap bytes used while parsing `data` with `spec` and expanding the `Outer` array.
fn peak_parse_heap(spec: &SchemaSpec, data: Vec<u8>) -> (usize, usize) {
    let src = SliceSource::from(data);
    let start = CURRENT.load(Ordering::Relaxed);
    PEAK.store(start, Ordering::Relaxed);
    let mut doc = ParsedDocument::parse_with_schema(&src, ParseLimits::default(), spec);
    let outer = doc.roots.iter().find(|n| n.name == "Outer").unwrap().id;
    assert!(doc.expand_node(&src, outer));
    let nodes = doc.total_loaded_nodes();
    drop(doc);
    (PEAK.load(Ordering::Relaxed).saturating_sub(start), nodes)
}

#[test]
fn nested_lazy_arrays_share_item_layouts_and_variables() {
    const LIMIT: usize = 16 * 1024 * 1024;

    // Scaled-down nclone: 1024 outer items, each declaring a lazy inner array whose item is a
    // 1,000-field struct. Deep-copying the item layout per inner node needed ~500 MiB here.
    let fields: Vec<String> = (0..1000)
        .map(|i| format!("{{ name = \"v{i}\", kind = \"u8\" }}"))
        .collect();
    let nclone = SchemaSpec::from_toml(&format!(
        r#"
name = "Nested Clone"
id = "nclone"
[[fields]]
name = "Hdr"
kind = "ascii"
len = 4
[[fields]]
name = "Outer"
kind = "array"
count = 1024
item_fields = [
  {{ name = "t", kind = "u8" }},
  {{ name = "inner", kind = "array", count = 1, item_fields = [ {{ name = "blk", kind = "struct", restore_cursor = true, fields = [ {} ] }} ] }},
]
"#,
        fields.join(", ")
    ))
    .unwrap();
    let mut data = b"NCL1".to_vec();
    data.resize(4 + 2048, 1);
    let (peak, nodes) = peak_parse_heap(&nclone, data);
    assert_eq!(nodes, 3074);
    assert!(peak < LIMIT, "nested arrays used {peak} heap bytes");

    // 1,000 long-named variables in scope: copying them per item and per inner node needed
    // ~250 MiB here.
    let vars: Vec<String> = (0..1000)
        .map(|i| format!("{{ name = \"{}{i}\", kind = \"u8\" }}", "v".repeat(200)))
        .collect();
    let wide_scope = SchemaSpec::from_toml(&format!(
        r#"
name = "Wide Scope"
id = "wide-scope"
[[fields]]
name = "Vars"
kind = "struct"
fields = [ {} ]
[[fields]]
name = "Outer"
kind = "array"
count = 1024
item_fields = [
  {{ name = "t", kind = "u8" }},
  {{ name = "inner", kind = "array", count = 1, item_fields = [ {{ name = "b", kind = "u8" }} ] }},
]
"#,
        vars.join(", ")
    ))
    .unwrap();
    let (peak, nodes) = peak_parse_heap(&wide_scope, vec![1; 1000 + 2048]);
    assert_eq!(nodes, 1 + 1000 + 1 + 3 * 1024);
    assert!(peak < LIMIT, "variable scope used {peak} heap bytes");
}
