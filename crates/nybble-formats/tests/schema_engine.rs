//! Regression tests for the declarative TOML schema engine's resource limits and layout rules.

use nybble_core::SliceSource;
use nybble_formats::{
    ParseLimits, ParsedDocument, SchemaRegistry, SchemaSpec, scan_integrity_issues,
};

const TINY_SCHEMA: &str =
    "name = \"Tiny\"\nid = \"tiny\"\n[[fields]]\nname = \"A\"\nkind = \"u8\"\n";

/// Fresh, empty scratch directory unique to this test process.
fn scratch_dir(tag: &str) -> std::path::PathBuf {
    let dir =
        std::env::temp_dir().join(format!("nybble-schema-engine-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn oversized_schema_files_are_rejected_before_parsing() {
    let dir = scratch_dir("size-cap");
    let ok_path = dir.join("a_ok.toml");
    std::fs::write(&ok_path, TINY_SCHEMA).unwrap();
    // Sparse, so the test never writes megabytes: 1 byte over the 8 MiB cap.
    let big_path = dir.join("b_big.toml");
    std::fs::File::create(&big_path)
        .unwrap()
        .set_len(8 * 1024 * 1024 + 1)
        .unwrap();

    let err = SchemaSpec::from_file(&big_path).unwrap_err().to_string();
    assert!(err.contains("8 MiB"), "unexpected error: {err}");
    assert!(SchemaSpec::from_file(&ok_path).is_ok());
    // Callers that keep the file's text get the bytes that were validated, under the same cap.
    let (spec, text) = SchemaSpec::from_file_with_source(&ok_path).unwrap();
    assert_eq!((spec.id.as_str(), text.as_str()), ("tiny", TINY_SCHEMA));
    let err = SchemaSpec::from_file_with_source(&big_path).unwrap_err();
    assert!(err.to_string().contains("8 MiB"), "unexpected error: {err}");

    // Registry loaders inherit the cap: lenient loading skips and reports the oversized file.
    let mut reg = SchemaRegistry::new();
    let (loaded, errors) = reg.load_dir_lenient(&dir);
    assert_eq!(loaded, 1);
    assert_eq!(errors.len(), 1);
    assert!(errors[0].contains("b_big.toml") && errors[0].contains("8 MiB"));
    assert!(SchemaRegistry::new().load_dir(&dir).is_err());
    assert!(SchemaRegistry::new().load_file(&big_path).is_err());

    let _ = std::fs::remove_dir_all(&dir);
}

/// The verifier's `varw.toml`: a positional field after an array of variable-width records.
const VARW_SCHEMA: &str = r#"
name = "VarWidth"
id = "varw"
endian = "little"
[[magics]]
offset = 0
hex = "56 41 52 31"
[[fields]]
name = "Magic"
kind = "ascii"
len = 4
[[fields]]
name = "Count"
kind = "u8"
[[fields]]
name = "Recs"
kind = "array"
count_from = "Count"
item_fields = [
  { name = "Len", kind = "u8" },
  { name = "Data", kind = "bytes", len_from = "Len" },
]
[[fields]]
name = "Trailer"
kind = "u32"
"#;

#[test]
fn fields_after_variable_width_arrays_decode_at_the_array_end() {
    let spec = SchemaSpec::from_toml(VARW_SCHEMA).unwrap();
    // Two records ("abc", "de") followed by the trailer 0xDEADBEEF at offset 12.
    let src = SliceSource::from(b"VAR1\x02\x03abc\x02de\xEF\xBE\xAD\xDE".to_vec());
    let mut doc = ParsedDocument::parse_with_schema(&src, ParseLimits::default(), &spec);

    let recs = doc.roots.iter().find(|n| n.name == "Recs").unwrap();
    assert_eq!((recs.offset, recs.length), (5, 7));
    let recs_id = recs.id;
    let trailer = doc.roots.iter().find(|n| n.name == "Trailer").unwrap();
    assert_eq!((trailer.offset, trailer.length), (12, 4));
    assert_eq!(trailer.summary, "3735928559");

    // The expanded records agree with the measured extent.
    assert!(doc.expand_node(&src, recs_id));
    let recs = doc.roots.iter().find(|n| n.name == "Recs").unwrap();
    let items: Vec<_> = recs.children.iter().map(|n| (n.offset, n.length)).collect();
    assert_eq!(items, [(5, 4), (9, 3)]);
}

#[test]
fn arrays_past_the_measure_budget_say_so_and_claim_the_rest_of_the_file() {
    // The reviewer's tlv.toml: measuring takes two field evaluations per record, and one parse
    // may spend 16,384 of them.
    let spec = SchemaSpec::from_toml(
        r#"
name = "TLV"
id = "tlv"
endian = "little"
[[fields]]
name = "Count"
kind = "u16"
[[fields]]
name = "Recs"
kind = "array"
count_from = "Count"
item_fields = [
  { name = "Len", kind = "u8" },
  { name = "Data", kind = "bytes", len_from = "Len" },
]
[[fields]]
name = "Trailer"
kind = "u32"
format = "hex"
"#,
    )
    .unwrap();
    let parse = |records: u16| {
        let mut data = records.to_le_bytes().to_vec();
        data.resize(2 + usize::from(records), 0);
        data.extend_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
        let src = SliceSource::from(data);
        let doc = ParsedDocument::parse_with_schema(&src, ParseLimits::default(), &spec);
        doc.roots
            .iter()
            .map(|n| (n.name.clone(), n.offset, n.length, n.summary.clone()))
            .collect::<Vec<_>>()
    };
    let node = |name: &str, offset, length, summary: &str| {
        (name.to_owned(), offset, length, summary.to_owned())
    };

    // 8,192 records use up the budget exactly, and the trailer is found after them.
    assert_eq!(
        parse(8192),
        [
            node("Count", 0, 2, "8192"),
            node("Recs", 2, 8192, "8192 items"),
            node("Trailer", 8194, 4, "0xDEADBEEF"),
        ]
    );
    // One more and the end is unknown: the array says so and the trailer is left out.
    assert_eq!(
        parse(8193),
        [
            node("Count", 0, 2, "8193"),
            node(
                "Recs",
                2,
                8197,
                "8193 items (extent unknown: measure budget)"
            ),
        ]
    );
}

#[test]
fn measured_arrays_ignore_the_display_node_cap() {
    let spec = SchemaSpec::from_toml(
        r#"
name = "Capped"
id = "capped"
[[fields]]
name = "Body"
kind = "struct"
fields = [
  { name = "Count", kind = "u8" },
  { name = "Recs", kind = "array", count_from = "Count", item_fields = [
    { name = "a", kind = "u8" },
    { name = "b", kind = "u8" },
    { name = "s", kind = "cstring" },
  ] },
]
[[fields]]
name = "Trailer"
kind = "u8"
"#,
    )
    .unwrap();
    let src = SliceSource::from(b"\x02ABx\x00CD\x00\x7F\xEE".to_vec());
    // Only two nodes per call are displayed, but each record still spans all three fields.
    let limits = ParseLimits {
        max_nodes_per_expand: 2,
        ..ParseLimits::default()
    };
    let doc = ParsedDocument::parse_with_schema(&src, limits, &spec);
    let body = &doc.roots[0];
    let recs = body.children.iter().find(|n| n.name == "Recs").unwrap();
    assert_eq!((recs.offset, recs.length), (1, 7));
    assert_eq!((body.offset, body.length), (0, 8));
    let trailer = doc.roots.iter().find(|n| n.name == "Trailer").unwrap();
    assert_eq!((trailer.offset, trailer.summary.as_str()), (8, "127"));
}

#[test]
fn arrays_deep_in_the_displayed_tree_are_measured_in_full() {
    // Two array levels put `Arr` at display depth 8 although its schema depth is only 6.
    let spec = SchemaSpec::from_toml(
        r#"
name = "Deep"
id = "deep"
[[fields]]
name = "Outer"
kind = "array"
count = 1
item_fields = [ { name = "Inner", kind = "array", count = 1, item_fields = [
  { name = "S2", kind = "struct", fields = [
    { name = "S3", kind = "struct", fields = [
      { name = "S4", kind = "struct", fields = [
        { name = "S5", kind = "struct", fields = [
          { name = "n", kind = "u8" },
          { name = "Arr", kind = "array", count_from = "n", item_fields = [
            { name = "len", kind = "u8" },
            { name = "data", kind = "bytes", len_from = "len" },
          ] },
          { name = "Fixed", kind = "array", count = 2, item_fields = [
            { name = "p", kind = "u8" },
            { name = "q", kind = "u16" },
          ] },
          { name = "after", kind = "u8" },
        ] },
      ] },
    ] },
  ] },
] } ]
"#,
    )
    .unwrap();
    // n = 2, records "abc" and "z", Fixed = 2 x 3 bytes, after = 0x7F, then unrelated bytes.
    let src = SliceSource::from(b"\x02\x03abc\x01z\x10\x11\x12\x13\x14\x15\x7F\xEE\xEE".to_vec());
    let mut doc = ParsedDocument::parse_with_schema(&src, ParseLimits::default(), &spec);
    assert_eq!(doc.roots[0].length, 14);

    let outer_id = doc.roots[0].id;
    assert!(doc.expand_node(&src, outer_id));
    let inner_id = doc.roots[0].children[0].children[0].id;
    assert!(doc.expand_node(&src, inner_id));
    let mut node = &doc.roots[0].children[0].children[0].children[0];
    for name in ["S2", "S3", "S4", "S5"] {
        node = node.children.iter().find(|n| n.name == name).unwrap();
    }
    let field = |name: &str| node.children.iter().find(|n| n.name == name).unwrap();
    assert_eq!(field("Arr").depth, 8);
    assert_eq!((field("Arr").offset, field("Arr").length), (1, 6));
    assert_eq!((field("Fixed").offset, field("Fixed").length), (7, 6));
    let after = field("after");
    assert_eq!((after.offset, after.summary.as_str()), (13, "127"));
}

#[test]
fn self_covering_verify_ranges_are_rejected() {
    let schema = |fields: &str| format!("name = \"Self\"\nid = \"self\"\n{fields}");
    let rejected = |fields: &str| {
        let err = SchemaSpec::from_toml(&schema(fields))
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("'Crc'") && err.contains("covers the checksum field itself"),
            "unexpected error: {err}"
        );
    };

    // The verifier's case: the range 0..8 contains the checksum at offset 4.
    rejected(
        r#"
[[fields]]
name = "Hdr"
kind = "u32"
[[fields]]
name = "Crc"
kind = "u32"
verify = { algo = "crc32", start = 0, len = 8 }
"#,
    );
    // Inside a struct placed at an absolute offset (the checksum sits at 18).
    rejected(
        r#"
[[fields]]
name = "Box"
kind = "struct"
offset = 16
fields = [
  { name = "Tag", kind = "u16" },
  { name = "Crc", kind = "u32", verify = { algo = "adler32", start = 21, len = 4 } },
]
"#,
    );
    // Inside a switch branch, with the default start of 0 (the checksum sits at 1).
    rejected(
        r#"
[[fields]]
name = "Kind"
kind = "u8"
[[fields]]
name = "Body"
kind = "switch"
switch_on = "Kind"
cases = { "1" = [ { name = "Crc", kind = "u32", verify = { algo = "crc32c", len = 2 } } ] }
"#,
    );

    // Ranges that end where the field starts, start where it ends, or are empty are fine.
    for verify in [
        "start = 0, len = 4",
        "start = 8, len = 4",
        "start = 4, len = 0",
    ] {
        let fields = format!(
            "[[fields]]\nname = \"Hdr\"\nkind = \"u32\"\n[[fields]]\nname = \"Crc\"\nkind = \"u32\"\nverify = {{ algo = \"crc32\", {verify} }}\n"
        );
        assert!(SchemaSpec::from_toml(&schema(&fields)).is_ok(), "{verify}");
    }
}

#[test]
fn self_covering_ranges_found_while_parsing_get_no_repair() {
    // The checksum's position (after a cstring) or its range (from variables) is only known
    // while parsing, so validation accepts these schemas.
    let cases = [
        (
            r#"
name = "AfterCString"
id = "after-cstring"
[[fields]]
name = "Name"
kind = "cstring"
[[fields]]
name = "Crc"
kind = "u32"
verify = { algo = "crc32", start = 0, len = 8 }
"#,
            b"abc\0\xAA\xBB\xCC\xDD".to_vec(),
        ),
        (
            r#"
name = "FromVars"
id = "from-vars"
[[fields]]
name = "Off"
kind = "u8"
[[fields]]
name = "Len"
kind = "u8"
[[fields]]
name = "Crc"
kind = "u32"
verify = { algo = "crc32", start_from = "Off", len_from = "Len" }
"#,
            b"\x00\x06\xAA\xBB\xCC\xDD".to_vec(),
        ),
    ];
    let reg = SchemaRegistry::new();
    for (toml, data) in cases {
        let spec = SchemaSpec::from_toml(toml).unwrap();
        let src = SliceSource::from(data);
        let doc = ParsedDocument::parse_with_schema(&src, ParseLimits::default(), &spec);
        let crc = doc.roots.iter().find(|n| n.name == "Crc").unwrap();
        assert!(
            crc.summary.ends_with(" [UNVERIFIED: range covers field]"),
            "{}",
            crc.summary
        );
        assert!(crc.repair_bytes.is_none());
        // Nothing is offered for repair, so the pre-save check cannot loop on it.
        assert!(scan_integrity_issues(&src, None, Some(&spec), &reg).is_empty());
    }
}

/// The verifier's arr-verify schema: a checksum in each array item and one after the array.
const ARRAY_CRC_SCHEMA: &str = r#"
name = "ArrCrc"
id = "arrcrc"
endian = "little"
[[fields]]
name = "Magic"
kind = "ascii"
len = 4
[[fields]]
name = "N"
kind = "u32"
[[fields]]
name = "Recs"
kind = "array"
count_from = "N"
item_fields = [
  { name = "Off", kind = "u32" },
  { name = "Len", kind = "u32" },
  { name = "Crc", kind = "u32", verify = { algo = "crc32", start_from = "Off", len_from = "Len" } },
]
[[fields]]
name = "TopCrc"
kind = "u32"
verify = { algo = "crc32", start = 0, len = 8 }
"#;

#[test]
fn integrity_scan_reports_verify_fields_inside_arrays() {
    let spec = SchemaSpec::from_toml(ARRAY_CRC_SCHEMA).unwrap();
    let reg = SchemaRegistry::new();
    let mut data = b"ARC1".to_vec();
    for word in [1u32, 0, 8, 0xBAD, 0xBAD] {
        data.extend_from_slice(&word.to_le_bytes());
    }

    let issues = scan_integrity_issues(&SliceSource::from(data.clone()), None, Some(&spec), &reg);
    let found: Vec<_> = issues
        .iter()
        .map(|i| (i.label.as_str(), i.offset))
        .collect();
    assert_eq!(
        found,
        [("Schema: TopCrc", 20), ("Schema: Recs/Item #0/Crc", 16)]
    );

    // Applying the proposed repairs converges.
    for issue in &issues {
        let at = issue.offset as usize;
        data[at..at + issue.expected_bytes.len()].copy_from_slice(&issue.expected_bytes);
    }
    assert!(scan_integrity_issues(&SliceSource::from(data), None, Some(&spec), &reg).is_empty());

    // Items of a long array never crowd out the fields around it.
    let mut data = b"ARC1".to_vec();
    data.extend_from_slice(&1500u32.to_le_bytes());
    for _ in 0..1500 {
        for word in [0u32, 8, 0xBAD] {
            data.extend_from_slice(&word.to_le_bytes());
        }
    }
    data.extend_from_slice(&0xBADu32.to_le_bytes());
    let issues = scan_integrity_issues(&SliceSource::from(data), None, Some(&spec), &reg);
    assert_eq!(issues[0].label, "Schema: TopCrc");
    assert_eq!(issues[1].label, "Schema: Recs/Item #0/Crc");

    // Arrays nested in array items are scanned too.
    let nested = SchemaSpec::from_toml(
        r#"
name = "Nested"
id = "nested"
endian = "little"
[[fields]]
name = "Groups"
kind = "array"
count = 2
item_fields = [
  { name = "N", kind = "u8" },
  { name = "Sums", kind = "array", count_from = "N", item_fields = [
    { name = "Crc", kind = "u32", verify = { algo = "crc32", start = 0, len = 1 } },
  ] },
]
"#,
    )
    .unwrap();
    let mut data = vec![1u8];
    data.extend_from_slice(&0u32.to_le_bytes());
    data.push(2);
    data.extend_from_slice(&[0; 8]);
    let issues = scan_integrity_issues(&SliceSource::from(data), None, Some(&nested), &reg);
    let found: Vec<_> = issues
        .iter()
        .map(|i| (i.label.as_str(), i.offset))
        .collect();
    assert_eq!(
        found,
        [
            ("Schema: Groups/Item #0/Sums/Item #0/Crc", 1),
            ("Schema: Groups/Item #1/Sums/Item #0/Crc", 6),
            ("Schema: Groups/Item #1/Sums/Item #1/Crc", 10),
        ]
    );
}

/// Applies the integrity scan's proposed repairs to `data` until it proposes none, and returns how
/// many rounds of repairs that took.
fn rounds_of_repairs(spec: &SchemaSpec, data: &mut [u8]) -> usize {
    let reg = SchemaRegistry::new();
    for round in 0..8 {
        let source = SliceSource::from(data.to_vec());
        let issues = scan_integrity_issues(&source, None, Some(spec), &reg);
        if issues.is_empty() {
            return round;
        }
        for issue in issues {
            let at = issue.offset as usize;
            data[at..at + issue.expected_bytes.len()].copy_from_slice(&issue.expected_bytes);
        }
    }
    panic!("repairs still change checksums after 8 rounds");
}

/// The verdict at the end of each checksum's summary (without the expected value of a mismatch),
/// and whether a repair is offered for it, for the top-level fields and those of top-level structs.
fn checksum_verdicts(spec: &SchemaSpec, data: &[u8]) -> Vec<(String, String, bool)> {
    let source = SliceSource::from(data.to_vec());
    let doc = ParsedDocument::parse_with_schema(&source, ParseLimits::default(), spec);
    let fields = doc
        .roots
        .iter()
        .flat_map(|root| std::iter::once(root).chain(&root.children));
    fields
        .filter_map(|node| {
            let at = node.summary.find(" [")?;
            let verdict = node.summary[at + 1..].split(" expected").next().unwrap();
            Some((
                node.name.clone(),
                verdict.to_owned(),
                node.repair_bytes.is_some(),
            ))
        })
        .collect()
}

#[test]
fn checksums_that_depend_on_each_other_in_a_loop_are_left_unverified() {
    let crc = |name: &str, start: u64, len: u64| {
        format!(
            "{{ name = \"{name}\", kind = \"u32\", verify = {{ algo = \"crc32\", start = {start}, len = {len} }} }}"
        )
    };
    let peek = |inner: String| {
        format!(
            "{{ name = \"Peek\", kind = \"struct\", restore_cursor = true, fields = [ {inner} ] }}"
        )
    };
    let checked = |name: &str| (name.to_owned(), "[MISMATCH".to_owned(), true);
    let covers = |name: &str| {
        let verdict = "[UNVERIFIED: range covers checksum field]".to_owned();
        (name.to_owned(), verdict, false)
    };
    let overlaps = |name: &str| {
        let verdict = "[UNVERIFIED: overlaps checksum field]".to_owned();
        (name.to_owned(), verdict, false)
    };

    // (what, fields, verdicts on 16 zero bytes, rounds of repairs until the scan finds nothing)
    let cases = [
        (
            "two checksums that cover each other",
            vec![crc("A", 4, 4), crc("B", 0, 4)],
            vec![checked("A"), covers("B")],
            1,
        ),
        (
            "a loop through three checksums",
            vec![crc("A", 4, 4), crc("B", 8, 4), crc("C", 0, 4)],
            vec![checked("A"), checked("B"), covers("C")],
            2,
        ),
        (
            "a loop closed by a checksum that is read last but comes first in the file",
            vec![
                peek(format!(
                    "{{ name = \"Pad\", kind = \"u32\" }}, {}",
                    crc("A", 0, 4)
                )),
                crc("B", 4, 4),
            ],
            vec![checked("A"), covers("B")],
            1,
        ),
        (
            "checksums that share bytes",
            vec![
                crc("A", 8, 4),
                crc("B", 12, 4).replace("kind", "offset = 2, kind"),
            ],
            vec![checked("A"), overlaps("B")],
            1,
        ),
        (
            "checksums at the same offset over different ranges",
            vec![peek(crc("A", 4, 4)), crc("B", 4, 8)],
            vec![checked("A"), overlaps("B")],
            1,
        ),
        (
            "checksums at the same offset in different byte orders",
            vec![
                peek(crc("A", 4, 4).replace("kind", "endian = \"big\", kind")),
                crc("B", 4, 4),
            ],
            vec![checked("A"), overlaps("B")],
            1,
        ),
        (
            "the same checksum read twice",
            vec![peek(crc("A", 4, 4)), crc("A", 4, 4)],
            vec![checked("A"), checked("A")],
            1,
        ),
        (
            "nested checksums, outermost first",
            vec![crc("Outer", 4, 12), crc("Mid", 8, 8), crc("Inner", 12, 4)],
            vec![checked("Outer"), checked("Mid"), checked("Inner")],
            3,
        ),
        (
            "nested checksums, outermost last",
            vec![
                "{ name = \"Hdr\", kind = \"u32\" }".to_owned(),
                crc("Inner", 0, 4),
                crc("Mid", 0, 8),
                crc("Outer", 0, 12),
            ],
            vec![checked("Inner"), checked("Mid"), checked("Outer")],
            3,
        ),
        (
            "a checksum over a header that holds the next checksum",
            vec![crc("Start", 4, 8), crc("Next", 12, 4)],
            vec![checked("Start"), checked("Next")],
            2,
        ),
        (
            "a checksum over no bytes, at an offset inside another checksum",
            vec![
                crc("Empty", 9, 0),
                peek(crc("Next", 8, 4).replace("kind", "offset = 12, kind")),
                "{ name = \"Pad\", kind = \"u32\" }".to_owned(),
                crc("Start", 0, 4),
            ],
            vec![
                ("Empty".to_owned(), "[OK]".to_owned(), false),
                checked("Next"),
                checked("Start"),
            ],
            2,
        ),
    ];
    for (what, fields, verdicts, rounds) in cases {
        let spec = SchemaSpec::from_toml(&format!(
            "name = \"Loops\"\nid = \"loops\"\nendian = \"little\"\nfields = [\n{}\n]\n",
            fields.join(",\n")
        ))
        .unwrap();
        let mut data = vec![0u8; 16];
        assert_eq!(checksum_verdicts(&spec, &data), verdicts, "{what}");
        assert_eq!(rounds_of_repairs(&spec, &mut data), rounds, "{what}");
        // Afterwards the checked fields match, and the others are still left unverified.
        for (name, verdict, _) in checksum_verdicts(&spec, &data) {
            assert!(
                verdict == "[OK]" || verdict.starts_with("[UNVERIFIED: "),
                "{what}: {name} {verdict}"
            );
        }
    }

    // A checksum in an array item and one in an array inside it, each covering the other: the
    // integrity scan checks all items with one budget, so it finds loops across arrays too.
    let spec = SchemaSpec::from_toml(
        r#"
name = "R4856"
id = "r4856"
endian = "big"
fields = [
  { name = "a2", kind = "array", count = 3, item_fields = [ { name = "v1", kind = "struct", fields = [ { name = "v4", kind = "u32", verify = { algo = "crc32", start = 5, len = 7 } } ] }, { name = "v5", kind = "u32" }, { name = "a7", kind = "array", count = 1, item_fields = [ { name = "v8", kind = "u32", enum_values = { "0x0" = "E0", "1" = "E1" }, verify = { algo = "crc32c", start = 1, len = 2 } } ] } ] }
]
"#,
    )
    .unwrap();
    let mut data = vec![
        0x01, 0x04, 0x04, 0x01, 0xA2, 0x02, 0xA8, 0x02, 0xD8, 0x02, 0x02, 0x01, 0x12, 0x00, 0x01,
        0x03,
    ];
    let reg = SchemaRegistry::new();
    let issues = scan_integrity_issues(&SliceSource::from(data.clone()), None, Some(&spec), &reg);
    let found: Vec<_> = issues
        .iter()
        .map(|i| (i.label.as_str(), i.offset))
        .collect();
    assert_eq!(
        found,
        [
            ("Schema: a2/Item #0/v1/v4", 0),
            ("Schema: a2/Item #1/v1/v4", 12)
        ]
    );
    assert_eq!(rounds_of_repairs(&spec, &mut data), 1);
}

#[test]
fn checksums_over_everything_before_them_are_all_checked() {
    // Each record's checksum covers the file up to it, and so every checksum before it: telling
    // whether one closes a loop looks at each of those once, and all of them are checked.
    let spec = SchemaSpec::from_toml(
        r#"
name = "Running"
id = "running"
endian = "little"
[[fields]]
name = "Blocks"
kind = "array"
count = 2
item_fields = [ { name = "Recs", kind = "array", count = 1000, item_fields = [
  { name = "Crc", kind = "u32", verify = { algo = "crc32", start = 0 } },
] } ]
"#,
    )
    .unwrap();
    let source = SliceSource::from(vec![0u8; 2 * 1000 * 4]);
    let issues = scan_integrity_issues(&source, None, Some(&spec), &SchemaRegistry::new());
    // The first checksum covers no bytes, and the CRC-32 of none is the 0 stored there.
    assert_eq!(issues.len(), 2 * 1000 - 1);
    assert_eq!(
        issues[1998].label,
        "Schema: Blocks/Item #1/Recs/Item #999/Crc"
    );
    assert_eq!(issues[1998].detail, "0 [MISMATCH expected 0x9360C7E6]");
}

#[test]
fn oversized_names_references_keys_and_labels_are_rejected() {
    let long = |len: usize| "n".repeat(len);
    let schema = |fields: &str| format!("name = \"Caps\"\nid = \"caps\"\n{fields}");
    let check = |fields: String, ok: bool| {
        let res = SchemaSpec::from_toml(&schema(&fields));
        if ok {
            assert!(res.is_ok(), "{fields}: {:?}", res.err());
        } else {
            let err = res.unwrap_err().to_string();
            assert!(
                err.contains("is longer than") || err.contains("bitfields (at most 64)"),
                "unexpected error: {err}"
            );
            // The error quotes an excerpt, never the whole value.
            assert!(err.len() < 200, "error too long: {} bytes", err.len());
        }
    };

    // Field names, and every variable reference, may be up to 256 bytes long.
    for (len, ok) in [(256, true), (257, false)] {
        let name = long(len);
        check(
            format!("[[fields]]\nname = \"{name}\"\nkind = \"u8\"\n"),
            ok,
        );
        for field in [
            format!("name = \"F\"\nkind = \"u8\"\noffset_from = \"{name}\""),
            format!("name = \"F\"\nkind = \"bytes\"\nlen_from = \"{name}\""),
            format!("name = \"F\"\nkind = \"switch\"\nswitch_on = \"{name}\""),
            format!(
                "name = \"F\"\nkind = \"array\"\ncount_from = \"{name}\"\nitem_fields = [ {{ name = \"b\", kind = \"u8\" }} ]"
            ),
        ] {
            check(format!("[[fields]]\n{field}\n"), ok);
        }
        for reference in ["start_from", "len_from"] {
            check(
                format!(
                    "[[fields]]\nname = \"Crc\"\nkind = \"u32\"\nverify = {{ algo = \"crc32\", {reference} = \"{name}\" }}\n"
                ),
                ok,
            );
        }
        check(
            format!(
                "[[fields]]\nname = \"F\"\nkind = \"u8\"\nbits = [ {{ name = \"{name}\", offset = 0, width = 1 }} ]\n"
            ),
            ok,
        );
    }

    // Enum and case keys may be up to 256 bytes (they still have to parse as integers).
    for (pad, ok) in [(255, true), (256, false)] {
        let key = format!("{}1", " ".repeat(pad));
        check(
            format!(
                "[[fields]]\nname = \"F\"\nkind = \"u8\"\nenum_values = {{ \"{key}\" = \"one\" }}\n"
            ),
            ok,
        );
        check(
            format!(
                "[[fields]]\nname = \"F\"\nkind = \"u8\"\nbits = [ {{ name = \"b\", offset = 0, width = 1, enum_values = {{ \"{key}\" = \"one\" }} }} ]\n"
            ),
            ok,
        );
        check(
            format!(
                "[[fields]]\nname = \"F\"\nkind = \"u8\"\n[[fields]]\nname = \"S\"\nkind = \"switch\"\nswitch_on = \"F\"\ncases = {{ \"{key}\" = [ {{ name = \"x\", kind = \"u8\" }} ] }}\n"
            ),
            ok,
        );
    }

    // Enum labels may be up to 1 KiB.
    for (len, ok) in [(1024, true), (1025, false)] {
        let label = long(len);
        check(
            format!(
                "[[fields]]\nname = \"F\"\nkind = \"u8\"\nenum_values = {{ \"1\" = \"{label}\" }}\n"
            ),
            ok,
        );
        check(
            format!(
                "[[fields]]\nname = \"F\"\nkind = \"u8\"\nbits = [ {{ name = \"b\", offset = 0, width = 1, enum_values = {{ \"1\" = \"{label}\" }} }} ]\n"
            ),
            ok,
        );
    }

    // A field may declare up to 64 bitfields.
    for (count, ok) in [(64, true), (65, false)] {
        let bits: Vec<String> = (0..count)
            .map(|i| format!("{{ name = \"b{i}\", offset = {}, width = 1 }}", i % 64))
            .collect();
        check(
            format!(
                "[[fields]]\nname = \"F\"\nkind = \"u64\"\nbits = [ {} ]\n",
                bits.join(", ")
            ),
            ok,
        );
    }
}

#[test]
fn length_errors_name_the_bitfield_at_fault() {
    let error = |field: &str| {
        SchemaSpec::from_toml(&format!(
            "name = \"Caps\"\nid = \"caps\"\n[[fields]]\nname = \"B\"\nkind = \"u8\"\n{field}\n"
        ))
        .unwrap_err()
        .to_string()
    };
    let key = format!("{}1", " ".repeat(256));
    let label = "n".repeat(1025);
    assert_eq!(
        error(&format!(
            "bits = [ {{ name = \"b\", offset = 0, width = 1, enum_values = {{ \"{key}\" = \"one\" }} }} ]"
        )),
        format!(
            "invalid schema: bitfield 'b' in 'B' enum key '{}...' is longer than 256 bytes",
            " ".repeat(32)
        )
    );
    assert_eq!(
        error(&format!(
            "bits = [ {{ name = \"b\", offset = 0, width = 1, enum_values = {{ \"1\" = \"{label}\" }} }} ]"
        )),
        format!(
            "invalid schema: bitfield 'b' in 'B' enum label '{}...' is longer than 1024 bytes",
            "n".repeat(32)
        )
    );
    // The field's own keys and labels, and its bitfields' names, still name the field.
    assert_eq!(
        error(&format!("enum_values = {{ \"1\" = \"{label}\" }}")),
        format!(
            "invalid schema: field 'B' enum label '{}...' is longer than 1024 bytes",
            "n".repeat(32)
        )
    );
    assert_eq!(
        error(&format!(
            "bits = [ {{ name = \"{}\", offset = 0, width = 1 }} ]",
            "n".repeat(257)
        )),
        format!(
            "invalid schema: field 'B' bitfield name '{}...' is longer than 256 bytes",
            "n".repeat(32)
        )
    );
}

/// `(name, offset, length, summary)` of each top-level node of `data` parsed with `toml`, after
/// expanding the array named `array`.
fn top_level(toml: &str, data: &[u8], array: &str) -> Vec<(String, u64, u64, String)> {
    let spec = SchemaSpec::from_toml(toml).unwrap();
    let src = SliceSource::from(data.to_vec());
    let mut doc = ParsedDocument::parse_with_schema(&src, ParseLimits::default(), &spec);
    let id = doc.roots.iter().find(|n| n.name == array).unwrap().id;
    assert!(doc.expand_node(&src, id));
    // The measured extent agrees with the items shown.
    let node = doc.roots.iter().find(|n| n.name == array).unwrap();
    if !node.summary.contains("extent unknown") {
        let end = node
            .children
            .last()
            .map_or(node.offset, |i| i.offset + i.length);
        assert_eq!(node.offset + node.length, end, "{toml}");
    }
    doc.roots
        .iter()
        .map(|n| (n.name.clone(), n.offset, n.length, n.summary.clone()))
        .collect()
}

fn node(name: &str, offset: u64, length: u64, summary: &str) -> (String, u64, u64, String) {
    (name.to_owned(), offset, length, summary.to_owned())
}

#[test]
fn backward_jumps_inside_restore_cursor_fields_keep_the_array_extent() {
    // The reviewer's peekstruct.toml: each record peeks at the file header from inside a struct
    // that puts the cursor back, so the records still follow each other.
    let records = |peek: &str| {
        format!(
            r#"
name = "PeekStruct"
id = "peekstruct"
[[fields]]
name = "Count"
kind = "u8"
[[fields]]
name = "Recs"
kind = "array"
count_from = "Count"
item_fields = [
  {{ name = "Len", kind = "u8" }},
  {{ name = "Data", kind = "bytes", len_from = "Len" }},
  {peek},
]
[[fields]]
name = "Trailer"
kind = "u32"
format = "hex"
"#
        )
    };
    let data = b"\x02\x02ab\x01c\xEF\xBE\xAD\xDE";
    let expected = [
        node("Count", 0, 1, "2"),
        node("Recs", 1, 5, "2 items"),
        node("Trailer", 6, 4, "0xDEADBEEF"),
    ];
    for peek in [
        r#"{ name = "Peek", kind = "struct", restore_cursor = true, fields = [ { name = "Hdr", kind = "u8", offset = 0 } ] }"#,
        // Also when the jump is nested deeper inside the struct that restores the cursor.
        r#"{ name = "Peek", kind = "struct", restore_cursor = true, fields = [ { name = "In", kind = "struct", fields = [ { name = "Hdr", kind = "u8", offset = 0 } ] } ] }"#,
        // Or inside a switch branch that restores it.
        r#"{ name = "Peek", kind = "switch", switch_on = "Len", restore_cursor = true, default = [ { name = "Hdr", kind = "u8", offset = 0 } ] }"#,
    ] {
        assert_eq!(top_level(&records(peek), data, "Recs"), expected, "{peek}");
    }
    // Without restore_cursor the records really do start inside each other.
    let no_restore = r#"{ name = "Peek", kind = "struct", fields = [ { name = "Hdr", kind = "u8", offset = 0 } ] }"#;
    assert_eq!(
        top_level(&records(no_restore), data, "Recs"),
        [
            node("Count", 0, 1, "2"),
            node("Recs", 1, 9, "2 items (extent unknown)"),
        ]
    );

    // Fields after the jump inside the struct are still walked: here the record's data length is
    // read from offset 1 while peeking.
    let size_peek = r#"
name = "SizePeek"
id = "sizepeek"
[[fields]]
name = "Count"
kind = "u8"
[[fields]]
name = "Recs"
kind = "array"
count_from = "Count"
item_fields = [
  { name = "Tag", kind = "u8" },
  { name = "Peek", kind = "struct", restore_cursor = true, fields = [
    { name = "Hdr", kind = "u8", offset = 0 },
    { name = "Size", kind = "u8" },
  ] },
  { name = "Data", kind = "bytes", len_from = "Size" },
]
[[fields]]
name = "Trailer"
kind = "u32"
format = "hex"
"#;
    assert_eq!(
        top_level(size_peek, b"\x02\x02ab\x09cd\xEF\xBE\xAD\xDE", "Recs"),
        [
            node("Count", 0, 1, "2"),
            node("Recs", 1, 6, "2 items"),
            node("Trailer", 7, 4, "0xDEADBEEF"),
        ]
    );

    // The reviewer's ptrcs.toml: each entry reads a block table in place at offset 1 and leaves
    // it again. The table's own items jump backwards, so its extent is unknown, but that does not
    // move the entries.
    let ptrcs = r#"
name = "PtrCString"
id = "ptrcs"
[[fields]]
name = "Count"
kind = "u8"
[[fields]]
name = "Entries"
kind = "array"
count_from = "Count"
item_fields = [
  { name = "Name", kind = "cstring" },
  { name = "N", kind = "u8" },
  { name = "Blocks", kind = "array", count_from = "N", offset = 1, restore_cursor = true, item_fields = [
    { name = "Tag", kind = "u8" },
    { name = "Back", kind = "u8", offset = 0 },
  ] },
]
[[fields]]
name = "Trailer"
kind = "u32"
format = "hex"
"#;
    let data = b"\x02ab\x00\x01cd\x00\x01\xEF\xBE\xAD\xDE";
    assert_eq!(
        top_level(ptrcs, data, "Entries"),
        [
            node("Count", 0, 1, "2"),
            node("Entries", 1, 8, "2 items"),
            node("Trailer", 9, 4, "0xDEADBEEF"),
        ]
    );
    let spec = SchemaSpec::from_toml(ptrcs).unwrap();
    let src = SliceSource::from(data.to_vec());
    let mut doc = ParsedDocument::parse_with_schema(&src, ParseLimits::default(), &spec);
    let id = doc.roots[1].id;
    assert!(doc.expand_node(&src, id));
    let blocks = doc.roots[1].children[0]
        .children
        .iter()
        .find(|n| n.name == "Blocks")
        .unwrap();
    assert_eq!(blocks.summary, "1 items (extent unknown)");
}

#[test]
fn restore_cursor_arrays_leave_the_measure_pool_to_later_arrays() {
    // The reviewer's peektable.toml: `Index` puts the cursor back after itself, and each of its
    // 8,000 items peeks at the file header. Walking them all takes more field evaluations than
    // one parse may spend measuring, which used to leave none for `Recs`, so the trailer after it
    // was left out. Where `Index` ends only changes its own span.
    let peek_table = r#"
name = "PeekTable"
id = "peektable"
endian = "little"
[[fields]]
name = "Count"
kind = "u16"
[[fields]]
name = "Index"
kind = "array"
count_from = "Count"
restore_cursor = true
item_fields = [
  { name = "Len", kind = "u8" },
  { name = "Peek", kind = "struct", restore_cursor = true, fields = [ { name = "Hdr", kind = "u16", offset = 0 } ] },
  { name = "Data", kind = "bytes", len_from = "Len" },
]
[[fields]]
name = "Recs"
kind = "array"
count = 2
item_fields = [
  { name = "Len", kind = "u8" },
  { name = "Data", kind = "bytes", len_from = "Len" },
]
[[fields]]
name = "Trailer"
kind = "u32"
format = "hex"
"#;
    let mut data = 8000u16.to_le_bytes().to_vec();
    data.extend_from_slice(&[0, 0]);
    data.extend_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
    data.resize(8008, 0);
    assert_eq!(
        top_level(peek_table, &data, "Recs"),
        [
            node("Count", 0, 2, "8000"),
            node(
                "Index",
                2,
                8006,
                "8000 items (extent unknown: measure budget)"
            ),
            node("Recs", 2, 2, "2 items"),
            node("Trailer", 4, 4, "0xDEADBEEF"),
        ]
    );

    // Measuring the items around such an array does not walk it at all: each record here reads
    // a 9,000-entry table at offset 0 and leaves it again, which used to use up the pool while
    // measuring `Recs`.
    let peek_records = r#"
name = "PeekRecords"
id = "peekrecords"
[[fields]]
name = "Count"
kind = "u8"
[[fields]]
name = "Recs"
kind = "array"
count_from = "Count"
item_fields = [
  { name = "Len", kind = "u8" },
  { name = "Data", kind = "bytes", len_from = "Len" },
  { name = "Table", kind = "array", count = 9000, offset = 0, restore_cursor = true, item_fields = [
    { name = "Entry", kind = "u8" },
    { name = "Extra", kind = "bytes", len_from = "Unset" },
  ] },
]
[[fields]]
name = "Trailer"
kind = "u32"
format = "hex"
"#;
    let mut data = b"\x02\x02ab\x01c\xEF\xBE\xAD\xDE".to_vec();
    data.resize(9000, 0);
    assert_eq!(
        top_level(peek_records, &data, "Recs"),
        [
            node("Count", 0, 1, "2"),
            node("Recs", 1, 5, "2 items"),
            node("Trailer", 6, 4, "0xDEADBEEF"),
        ]
    );
}

#[test]
fn arrays_in_restore_cursor_structs_leave_the_measure_pool_to_later_arrays() {
    // The reviewer's wrap.toml: `Index` has no restore_cursor of its own, but sits in a struct or
    // switch that puts the cursor back, so where it ends only changes what is shown inside it.
    // Walking its 9,000 items takes more field evaluations than one parse may spend measuring,
    // which used to leave none for `Recs`, so the trailer after it was left out.
    let wrap = |kind: &str, fields: &str| {
        format!(
            r#"
name = "PeekWrap"
id = "peekwrap"
endian = "little"
[[fields]]
name = "Count"
kind = "u16"
[[fields]]
name = "Wrap"
kind = "{kind}"
restore_cursor = true
{fields} = [
  {{ name = "Index", kind = "array", count_from = "Count", item_fields = [
    {{ name = "Len", kind = "u8" }},
    {{ name = "Data", kind = "bytes", len_from = "Len" }},
  ] }},
]
[[fields]]
name = "Recs"
kind = "array"
count = 2
item_fields = [
  {{ name = "Len", kind = "u8" }},
  {{ name = "Data", kind = "bytes", len_from = "Len" }},
]
[[fields]]
name = "Trailer"
kind = "u32"
format = "hex"
"#
        )
    };
    let mut data = 9000u16.to_le_bytes().to_vec();
    data.extend_from_slice(&[0, 0]);
    data.extend_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
    data.resize(9010, 0);
    for (kind, fields, summary) in [
        ("struct", "fields", "1 fields, 9008 B"),
        (
            "switch",
            "switch_on = \"Count\"\ndefault",
            "case 9000 (9008 B)",
        ),
    ] {
        assert_eq!(
            top_level(&wrap(kind, fields), &data, "Recs"),
            [
                node("Count", 0, 2, "9000"),
                node("Wrap", 2, 9008, summary),
                node("Recs", 2, 2, "2 items"),
                node("Trailer", 4, 4, "0xDEADBEEF"),
            ],
            "{kind}"
        );
    }
    // With fewer items it is measured as before: `Index` and `Recs` read the same two records.
    let wrap = wrap("struct", "fields");
    let mut data = 2u16.to_le_bytes().to_vec();
    data.extend_from_slice(b"\x01a\x00\xEF\xBE\xAD\xDE");
    assert_eq!(
        top_level(&wrap, &data, "Recs"),
        [
            node("Count", 0, 2, "2"),
            node("Wrap", 2, 3, "1 fields, 3 B"),
            node("Recs", 2, 3, "2 items"),
            node("Trailer", 5, 4, "0xDEADBEEF"),
        ]
    );
    let spec = SchemaSpec::from_toml(&wrap).unwrap();
    let doc =
        ParsedDocument::parse_with_schema(&SliceSource::from(data), ParseLimits::default(), &spec);
    let index = &doc.roots[1].children[0];
    assert_eq!(
        (index.offset, index.length, index.summary.as_str()),
        (2, 3, "2 items")
    );
}

#[test]
fn bitfields_draw_on_a_node_budget_of_their_own() {
    // The reviewer's bits64.toml, scaled down: 1,024 records of one u64 with 64 labelled
    // bitfields. Bitfield nodes did not count against anything, so expanding the array built
    // 1,024 x 66 nodes (and with four such fields per record and 1 KiB labels, one click built
    // 267,265 nodes and 583 MiB).
    let bits: Vec<String> = (0..64)
        .map(|i| {
            format!(
                "{{ name = \"b{i}\", offset = {i}, width = 1, enum_values = {{ \"0\" = \"clear\", \"1\" = \"set\" }} }}"
            )
        })
        .collect();
    let spec = SchemaSpec::from_toml(&format!(
        r#"
name = "Bits"
id = "bits"
[[fields]]
name = "Arr"
kind = "array"
count = 1024
item_fields = [ {{ name = "v", kind = "u64", bits = [ {} ] }} ]
"#,
        bits.join(", ")
    ))
    .unwrap();
    let src = SliceSource::from(vec![0x5A; 8 * 1024]);
    let mut doc = ParsedDocument::parse_with_schema(&src, ParseLimits::default(), &spec);
    let id = doc.roots[0].id;
    assert!(doc.expand_node(&src, id));

    // One expansion builds at most 16,384 bitfield nodes: those of the first 256 records. The
    // other records are still shown, with their values, but without their bitfields.
    let items = &doc.roots[0].children;
    assert_eq!(items.len(), 1024);
    for (idx, item) in items.iter().enumerate() {
        let field = &item.children[0];
        if idx < 256 {
            assert_eq!(field.children.len(), 64);
            assert_eq!(field.summary, "6510615555426900570");
        } else {
            assert!(field.children.is_empty());
            assert_eq!(
                field.summary,
                "6510615555426900570 (bitfields not shown: budget)"
            );
        }
    }
    assert_eq!(doc.total_loaded_nodes(), 1 + 2 * 1024 + 256 * 64);
    let first = &items[0].children[0].children;
    assert_eq!(
        (first[1].name.as_str(), first[1].summary.as_str()),
        ("b1 [1]", "set (1)")
    );

    // The reviewer's regmap.toml: 301 registers of 16 bitfields each in one flat struct. Counting
    // bitfields as field evaluations left out the last 60 registers; all of them are shown.
    let bits: Vec<String> = (0..16)
        .map(|i| format!("{{ name = \"b{i}\", offset = {}, width = 2 }}", 2 * i))
        .collect();
    let registers: Vec<String> = (0..301)
        .map(|r| {
            format!(
                "[[fields]]\nname = \"R{r}\"\nkind = \"u32\"\nbits = [ {} ]\n",
                bits.join(", ")
            )
        })
        .collect();
    let spec = SchemaSpec::from_toml(&format!(
        "name = \"RegMap\"\nid = \"regmap\"\n{}",
        registers.concat()
    ))
    .unwrap();
    let src = SliceSource::from(vec![0xE4; 4 * 301]);
    let doc = ParsedDocument::parse_with_schema(&src, ParseLimits::default(), &spec);
    assert_eq!(doc.roots.len(), 301);
    assert_eq!(doc.roots[300].name, "R300");
    assert_eq!(doc.roots[300].offset, 1200);
    for register in &doc.roots {
        assert_eq!(register.children.len(), 16);
        assert_eq!(register.children[1].summary, "1");
    }
}
