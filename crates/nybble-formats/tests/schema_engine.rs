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
