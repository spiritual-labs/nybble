//! Repairing checksums that cover each other leaves none of the repaired ones wrong.

use nybble_core::{ByteSource, Document, adler32_bytes, crc32_bytes};
use nybble_formats::{
    FormatKind, IntegrityIssue, IntegrityReport, SchemaRegistry, SchemaSpec, compute_pe_checksum,
    repair_integrity, scan_integrity,
};

fn schema(fields: &str) -> SchemaSpec {
    SchemaSpec::from_toml(&format!(
        "name = \"Nested\"\nid = \"nested\"\nendian = \"little\"\nfields = [\n{fields}\n]\n"
    ))
    .unwrap()
}

/// A file with a schema for it and, if they are checked too, the format of its built-in checks.
struct File {
    doc: Document,
    schema: SchemaSpec,
    format: Option<FormatKind>,
}

impl File {
    fn new(bytes: Vec<u8>, schema: SchemaSpec) -> Self {
        Self {
            doc: Document::from_bytes(bytes, false),
            schema,
            format: None,
        }
    }

    fn scan(&self) -> IntegrityReport {
        let registry = SchemaRegistry::new();
        scan_integrity(&self.doc, None, self.format, Some(&self.schema), &registry)
    }

    /// Repairs `issues` and returns what is still wrong then.
    fn repair(&mut self, issues: &[IntegrityIssue]) -> Vec<IntegrityIssue> {
        let registry = SchemaRegistry::new();
        let schema = Some(&self.schema);
        let report =
            repair_integrity(&mut self.doc, self.format, schema, &registry, issues).unwrap();
        assert_eq!(report, self.scan());
        report.issues
    }

    fn bytes(&self) -> Vec<u8> {
        self.doc.read_vec(0, usize::MAX).unwrap()
    }
}

/// The names of the fields: the last parts of the labels.
fn names(issues: &[IntegrityIssue]) -> Vec<&str> {
    let labels = issues.iter().map(|issue| &issue.label);
    labels.filter_map(|l| l.rsplit(['/', ' ']).next()).collect()
}

/// Three checksums that each cover the data and the checksums inside them, innermost first in the
/// file, and a file of `data` in which they are right. None is a CRC over data that ends with its
/// own CRC: that would be the same for all data.
fn innermost_first(data: &[u8; 16]) -> (SchemaSpec, Vec<u8>) {
    let schema = schema(
        r#"
{ name = "Data", kind = "bytes", len = 16 },
{ name = "Inner", kind = "u32", verify = { algo = "adler32", len = 16 } },
{ name = "Mid", kind = "u32", endian = "big", verify = { algo = "crc32", len = 20 } },
{ name = "Outer", kind = "u32", verify = { algo = "adler32" } },"#,
    );
    let mut bytes = data.to_vec();
    bytes.extend(adler32_bytes(&bytes).to_le_bytes());
    bytes.extend(crc32_bytes(&bytes).to_be_bytes());
    bytes.extend(adler32_bytes(&bytes).to_le_bytes());
    (schema, bytes)
}

/// Like [`innermost_first`], with the outermost checksum first.
fn outermost_first(data: &[u8; 16]) -> (SchemaSpec, Vec<u8>) {
    let schema = schema(
        r#"
{ name = "Outer", kind = "u32", verify = { algo = "adler32", start = 4, len = 24 } },
{ name = "Mid", kind = "u32", endian = "big", verify = { algo = "crc32", start = 8, len = 20 } },
{ name = "Inner", kind = "u32", verify = { algo = "adler32", start = 12, len = 16 } },
{ name = "Data", kind = "bytes", len = 16 },"#,
    );
    let inner = [&adler32_bytes(data).to_le_bytes()[..], data].concat();
    let mid = [&crc32_bytes(&inner).to_be_bytes()[..], &inner].concat();
    let outer = [&adler32_bytes(&mid).to_le_bytes()[..], &mid].concat();
    (schema, outer)
}

#[test]
fn nested_checksums_are_repaired_from_the_inside_out_in_one_undo_step() {
    for file_of in [innermost_first, outermost_first] {
        let (schema, right) = file_of(&[1; 16]);
        let data_at = right.windows(16).position(|w| w == [1; 16]).unwrap();
        let mut edited = right.clone();
        edited[data_at] = 2;
        let mut file = File::new(edited.clone(), schema);
        let issues = file.scan().issues;
        assert_eq!(issues.len(), 3);

        assert_eq!(file.repair(&issues), []);
        // The file is the same as one written with the edited data in the first place.
        let mut data = [1; 16];
        data[0] = 2;
        assert_eq!(file.bytes(), file_of(&data).1);
        assert!(file.doc.undo().is_some());
        assert_eq!(file.bytes(), edited);
        assert!(!file.doc.can_undo());
    }
}

#[test]
fn only_the_given_issues_are_repaired_and_all_others_are_reported() {
    for file_of in [innermost_first, outermost_first] {
        let (schema, mut edited) = file_of(&[1; 16]);
        let data_at = edited.windows(16).position(|w| w == [1; 16]).unwrap();
        edited[data_at] = 2;
        for ticks in 0..8 {
            let mut file = File::new(edited.clone(), schema.clone());
            let (given, others): (Vec<_>, Vec<_>) = (file.scan().issues.into_iter().enumerate())
                .partition(|(index, _)| ticks & (1 << index) != 0);
            let given: Vec<_> = given.into_iter().map(|(_, issue)| issue).collect();
            let others: Vec<_> = others.into_iter().map(|(_, issue)| issue).collect();

            let left = file.repair(&given);
            // The data was edited, so the others stay wrong. What they should be can be another
            // value than before, if they cover a repaired one.
            assert_eq!(names(&left), names(&others), "{:?}", names(&given));
            for (left, other) in left.iter().zip(&others) {
                assert!(left.is_same_field(other));
                assert_eq!(left.current_bytes, other.current_bytes);
            }
            // Nothing but the given ones was written.
            let mut bytes = file.bytes();
            for issue in &given {
                let at = issue.offset as usize;
                bytes[at..at + 4].copy_from_slice(&edited[at..at + 4]);
            }
            assert_eq!(bytes, edited, "{:?}", names(&given));
            assert_eq!(file.doc.can_undo(), !given.is_empty());
        }
    }
}

#[test]
fn a_checksum_that_a_repair_makes_wrong_is_reported_and_not_changed() {
    // Each checksum covers only the one before it, so a change of the data shows in the first.
    let schema = schema(
        r#"
{ name = "Data", kind = "bytes", len = 16 },
{ name = "Inner", kind = "u32", verify = { algo = "crc32", len = 16 } },
{ name = "Mid", kind = "u32", verify = { algo = "crc32c", start = 16, len = 4 } },
{ name = "Outer", kind = "u32", verify = { algo = "adler32", start = 20, len = 4 } },"#,
    );
    let mut file = File::new(vec![1; 28], schema);
    let issues = file.scan().issues;
    assert_eq!(file.repair(&issues), []);

    file.doc.overwrite(0, &[2]).unwrap();
    let mut before = file.bytes();
    let mut wrong = file.scan().issues;
    for (name, at) in [("Inner", 16), ("Mid", 20), ("Outer", 24)] {
        assert_eq!(names(&wrong), [name]);
        wrong = file.repair(&wrong);
        let after = file.bytes();
        assert_ne!(after[at..at + 4], before[at..at + 4]);
        before[at..at + 4].copy_from_slice(&after[at..at + 4]);
        assert_eq!(after, before);
    }
    assert_eq!(wrong, []);
}

#[test]
fn a_checksum_over_a_damaged_one_is_right_again_once_that_is_repaired() {
    let (schema, right) = innermost_first(&[1; 16]);
    let mut damaged = right.clone();
    damaged[17] ^= 0xFF;
    let mut file = File::new(damaged, schema);
    let issues = file.scan().issues;
    assert_eq!(names(&issues), ["Inner", "Mid", "Outer"]);
    assert_ne!(issues[1].expected_bytes, right[20..24]);
    assert_eq!(file.repair(&issues), []);
    assert_eq!(file.bytes(), right);
}

#[test]
fn a_thousand_levels_are_repaired_at_once() {
    const LEVELS: usize = 1000;
    let schema = schema(
        r#"
{ name = "Records", kind = "array", count = 1000, item_fields = [
  { name = "Start", kind = "u32" },
  { name = "Len", kind = "u32" },
  { name = "Sum", kind = "u32", verify = { algo = "adler32", start_from = "Start", len_from = "Len" } },
] },"#,
    );
    // Each checksum covers all before it or all after it: the innermost comes first or last.
    for covers_all_before in [true, false] {
        let records = (0..LEVELS).map(|n| {
            let at = 12 * n + 8;
            let range = if covers_all_before {
                0..at
            } else {
                at + 4..12 * LEVELS
            };
            (at, range)
        });
        let mut bytes = Vec::new();
        for (_, range) in records.clone() {
            bytes.extend((range.start as u32).to_le_bytes());
            bytes.extend((range.len() as u32).to_le_bytes());
            bytes.extend([0; 4]);
        }
        let mut file = File::new(bytes, schema.clone());
        let issues = file.scan().issues;
        assert_eq!(issues.len(), LEVELS);
        assert_eq!(file.repair(&issues), []);
        let bytes = file.bytes();
        for (at, range) in records {
            let right = adler32_bytes(&bytes[range]);
            assert_eq!(bytes[at..at + 4], right.to_le_bytes());
        }
    }
}

/// The headers of a PE32+ file with a CheckSum that is set, and wrong.
fn pe() -> Vec<u8> {
    let mut pe = vec![0u8; 512];
    pe[..2].copy_from_slice(b"MZ");
    pe[60] = 0x80;
    pe[0x80..0x84].copy_from_slice(b"PE\0\0");
    pe[0x94] = 240; // SizeOfOptionalHeader
    pe[0x98..0x9A].copy_from_slice(&0x020Bu16.to_le_bytes());
    pe[0xD8] = 1;
    pe
}

#[test]
fn a_built_in_check_that_covers_a_schema_checksum_is_right_after_the_repair() {
    // The PE checksum covers the whole file.
    let crc = r#"{ name = "Crc", kind = "u32", offset = 400, verify = { algo = "crc32", start = 256, len = 64 } },"#;
    let mut file = File::new(pe(), schema(crc));
    file.format = Some(FormatKind::Pe);
    let issues = file.scan().issues;
    assert_eq!(names(&issues), ["Crc", "CheckSum"]);
    assert_eq!(file.repair(&issues), []);
    let bytes = file.bytes();
    assert_eq!(bytes[400..404], crc32_bytes(&[0; 64]).to_le_bytes());
    let pe_checksum = compute_pe_checksum(&file.doc, 0xD8).unwrap();
    assert_eq!(bytes[0xD8..0xDC], pe_checksum.to_le_bytes());
}

#[test]
fn a_loop_of_a_schema_checksum_and_a_built_in_check_is_given_up_and_reported() {
    // The schema checksum covers the PE checksum, which covers the whole file.
    let crc = r#"{ name = "Crc", kind = "u32", offset = 400, verify = { algo = "crc32", start = 0, len = 256 } },"#;
    let mut file = File::new(pe(), schema(crc));
    file.format = Some(FormatKind::Pe);
    let before = file.bytes();
    let issues = file.scan().issues;
    assert_eq!(names(&issues), ["Crc", "CheckSum"]);
    let left = file.repair(&issues);
    assert!(!left.is_empty());
    assert!(
        left.iter()
            .all(|l| issues.iter().any(|i| i.is_same_field(l)))
    );
    // Also this is one undo step.
    assert!(file.doc.undo().is_some());
    assert_eq!(file.bytes(), before);
    assert!(!file.doc.can_undo());
}

#[test]
fn a_repair_that_fails_changes_nothing() {
    let (schema, mut bytes) = innermost_first(&[1; 16]);
    bytes[0] = 2;
    let mut file = File::new(bytes.clone(), schema);
    let mut issues = file.scan().issues;
    let registry = SchemaRegistry::new();

    file.doc.set_read_only(true);
    let schema = Some(&file.schema);
    assert!(repair_integrity(&mut file.doc, None, schema, &registry, &issues).is_err());
    file.doc.set_read_only(false);
    issues[2].offset = 100;
    assert!(repair_integrity(&mut file.doc, None, schema, &registry, &issues).is_err());

    assert_eq!(file.bytes(), bytes);
    assert!(!file.doc.can_undo());
}
