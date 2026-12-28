//! The integrity scan covers whole files and reports what it leaves out, so that a file checked
//! only in part is never taken for an intact one.

use std::sync::atomic::AtomicBool;

use nybble_core::{
    ByteSource, CoreError, CrcParams, SliceSource, adler32_bytes, compute_custom_crc, crc32_bytes,
};
use nybble_formats::{
    IntegrityReport, SchemaRegistry, SchemaSpec, compute_pe_checksum, scan_integrity,
};

fn scan(source: &dyn ByteSource, schema: Option<&SchemaSpec>) -> IntegrityReport {
    scan_integrity(source, None, None, schema, &SchemaRegistry::new())
}

/// A report of `checked` right checksums, with `unchecked` left out.
fn no_issues(checked: usize, unchecked: &[&str]) -> IntegrityReport {
    IntegrityReport {
        issues: Vec::new(),
        checked,
        unchecked: unchecked.iter().map(|&s| s.to_owned()).collect(),
    }
}

/// A file of which the byte at `bad` cannot be read, as on a failing disk.
struct Failing {
    bytes: Vec<u8>,
    bad: usize,
}

impl ByteSource for Failing {
    fn len(&self) -> u64 {
        self.bytes.len() as u64
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, CoreError> {
        let start = (offset as usize).min(self.bytes.len());
        let end = (start + buf.len()).min(self.bytes.len());
        if (start..end).contains(&self.bad) {
            return Err(std::io::Error::other("bad sector").into());
        }
        buf[..end - start].copy_from_slice(&self.bytes[start..end]);
        Ok(end - start)
    }
}

/// A slow disk: every read takes 10 ms.
struct Slow(SliceSource);

impl ByteSource for Slow {
    fn len(&self) -> u64 {
        self.0.len()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, CoreError> {
        std::thread::sleep(std::time::Duration::from_millis(10));
        self.0.read_at(offset, buf)
    }
}

/// `head` and then zeros up to `len` bytes, for files too big to build in memory.
struct Big {
    head: Vec<u8>,
    len: u64,
}

impl ByteSource for Big {
    fn len(&self) -> u64 {
        self.len
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, CoreError> {
        let n = self.len.saturating_sub(offset).min(buf.len() as u64) as usize;
        let head = self.head.get(offset as usize..).unwrap_or_default();
        let from_head = head.len().min(n);
        buf[..from_head].copy_from_slice(&head[..from_head]);
        buf[from_head..n].fill(0);
        Ok(n)
    }
}

fn push_png_chunk(png: &mut Vec<u8>, tag: &[u8; 4], data: &[u8]) {
    png.extend_from_slice(&(data.len() as u32).to_be_bytes());
    let covered = [tag, data].concat();
    png.extend_from_slice(&covered);
    png.extend_from_slice(&crc32_bytes(&covered).to_be_bytes());
}

/// A PNG of `chunks` text chunks of 16 bytes each, from offset 8, and an IEND chunk.
fn png(chunks: usize) -> Vec<u8> {
    let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
    for _ in 0..chunks {
        push_png_chunk(&mut png, b"tEXt", b"key\0");
    }
    push_png_chunk(&mut png, b"IEND", &[]);
    png
}

/// A ustar header for a file of `size` bytes, given as in the header's size field.
fn tar_header(size: &[u8; 11]) -> Vec<u8> {
    typed_tar_header(b'0', size)
}

fn typed_tar_header(kind: u8, size: &[u8; 11]) -> Vec<u8> {
    let mut header = vec![0u8; 512];
    header[..4].copy_from_slice(b"file");
    header[124..135].copy_from_slice(size);
    header[148..156].fill(b' ');
    header[156] = kind;
    if kind == b'S' {
        // A sparse file in the format of GNU tar, with a map that goes on after the header.
        header[257..265].copy_from_slice(b"ustar  \0");
        header[482] = 1;
    } else {
        header[257..265].copy_from_slice(b"ustar\x0000");
    }
    let sum: u32 = header.iter().map(|&b| u32::from(b)).sum();
    header[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    header
}

/// The headers of a PE32+ file with `checksum` in the CheckSum field.
fn pe(checksum: u32) -> Vec<u8> {
    let mut pe = vec![0u8; 512];
    pe[..2].copy_from_slice(b"MZ");
    pe[60] = 0x80;
    pe[0x80..0x84].copy_from_slice(b"PE\0\0");
    pe[0x94] = 240; // SizeOfOptionalHeader
    pe[0x98..0x9A].copy_from_slice(&0x020Bu16.to_le_bytes());
    pe[0xD8..0xDC].copy_from_slice(&checksum.to_le_bytes());
    pe
}

#[test]
fn png_chunks_and_tar_entries_past_the_512th_are_checked() {
    let mut png = png(600);
    let mut tar = tar_header(b"00000000000").repeat(600);
    tar.resize(tar.len() + 1024, 0);
    assert_eq!(
        scan(&SliceSource::from(png.clone()), None),
        no_issues(601, &[])
    );
    assert_eq!(
        scan(&SliceSource::from(tar.clone()), None),
        no_issues(600, &[])
    );

    let (png_crc, tar_sum) = (8 + 590 * 16 + 12, 590 * 512 + 148);
    png[png_crc] ^= 0xFF;
    tar[tar_sum] ^= 1;
    for (bytes, bad) in [(png, png_crc), (tar, tar_sum)] {
        let report = scan(&SliceSource::from(bytes), None);
        assert_eq!(report.issues.len(), 1);
        assert_eq!(report.issues[0].offset, bad as u64);
        assert!(report.unchecked.is_empty());
    }
}

#[test]
fn every_tar_header_is_found() {
    let empty = tar_header(b"00000000000");
    let block = |byte: u8| vec![byte; 512];

    // A sparse file whose map goes on in two blocks, before a block of data.
    let mut map = [block(1), block(1)];
    map[1][504] = 0;
    let sparse = [
        typed_tar_header(b'S', b"00000001000"),
        map.concat(),
        block(1),
    ];
    // A size that only the pax records give, as for a file over 8 GiB, and data that looks like the
    // end of the archive.
    let mut records = b"30 mtime=1700000000.123456789\n13 size=1536\n".to_vec();
    records.resize(512, 0);
    let pax = [
        typed_tar_header(b'x', b"00000000053"),
        records,
        typed_tar_header(b'g', b"00000000000"),
        empty.clone(),
        [block(0), block(0), block(1)].concat(),
    ];
    // A directory with a size, but no data.
    let directory = [typed_tar_header(b'5', b"00000001000"), empty.clone()];
    // A lone block of zeros does not end an archive, and another one can follow the end of one.
    let lone_zeros = [empty.clone(), block(0)];
    let joined = [empty.clone(), vec![0u8; 10_240]];

    for (entries, headers) in [
        (sparse.concat(), 1),
        (pax.concat(), 3),
        (directory.concat(), 2),
        (lone_zeros.concat(), 1),
        (joined.concat(), 1),
    ] {
        let mut tar = [&entries[..], &empty, &block(0), &block(0)].concat();
        assert_eq!(
            scan(&SliceSource::from(tar.clone()), None),
            no_issues(headers + 1, &[])
        );
        tar[entries.len()] = b'F';
        let report = scan(&SliceSource::from(tar), None);
        assert_eq!((report.checked, report.unchecked), (headers + 1, vec![]));
        let stale: Vec<u64> = report.issues.iter().map(|issue| issue.offset).collect();
        assert_eq!(stale, [entries.len() as u64 + 148]);
    }

    // A last line after the end of the archive, such as an MD5 sum, is too short for an entry.
    let signed = [empty, block(0), block(0), vec![b'x'; 100]].concat();
    assert_eq!(scan(&SliceSource::from(signed), None), no_issues(1, &[]));
}

#[test]
fn data_that_cannot_be_checked_is_reported() {
    let cut_png = |len: usize| png(2)[..len].to_vec();
    let size_0 = || tar_header(b"00000000000");
    let mut size_too_long = tar_header(b"00000000000");
    size_too_long.extend(tar_header(b"99999999999"));
    size_too_long.extend(tar_header(b"00000000000"));
    let mut no_checksum = tar_header(b"00000000000").repeat(2);
    no_checksum[512 + 148..512 + 156].fill(0);
    let mut not_tar = tar_header(b"00000000000");
    not_tar.resize(1024, b'x');
    let cut_off_tar = [tar_header(b"00000000000"), vec![b'x'; 100]].concat();
    let cut_off_data = [tar_header(b"00000002000"), vec![b'x'; 1000]].concat();
    let cut_off_map = typed_tar_header(b'S', b"00000000000");
    // The length of the record is wrong: it could be the size of the next file.
    let mut damaged_pax = typed_tar_header(b'x', b"00000000015");
    damaged_pax.extend_from_slice(b"73 size=1536\n");
    damaged_pax.resize(1024, 0);
    damaged_pax.extend(tar_header(b"00000000000"));
    // A part of an archive that was lost and reads as zeros, over a header and the data after it.
    let mut hole = [tar_header(b"00000000000"), vec![0; 4096]].concat();
    hole.resize(hole.len() + 512, b'x');
    hole.extend(tar_header(b"00000000000"));
    // Another archive after the end of one, cut off between two of its entries.
    let no_end = [&*size_0(), &[0; 1024], &*size_0()].concat();
    for (bytes, checked, unchecked) in [
        // In the last chunk, before it, and in the data of the one before that.
        (
            cut_png(8 + 2 * 16 + 11),
            2,
            "PNG chunks from #2 at 0x28 (cut off by the end of the file)",
        ),
        (
            cut_png(8 + 2 * 16),
            2,
            "PNG chunks from #2 at 0x28 (cut off by the end of the file)",
        ),
        (
            cut_png(8 + 16 + 14),
            1,
            "PNG chunks from #1 at 0x18 (cut off by the end of the file)",
        ),
        (
            size_too_long,
            2,
            "TAR entries from #2 at 0x400 (the entry before has an invalid size)",
        ),
        (
            no_checksum,
            1,
            "TAR entries from #1 at 0x200 (invalid checksum field)",
        ),
        (
            not_tar,
            1,
            "TAR entries from #1 at 0x200 (not a ustar header)",
        ),
        (
            cut_off_tar,
            1,
            "TAR entries from #1 at 0x200 (cut off by the end of the file)",
        ),
        (
            cut_off_data,
            1,
            "TAR entries from #1 at 0x200 (the entry before runs past the end of the file)",
        ),
        (
            cut_off_map,
            1,
            "TAR entries from #1 at 0x200 (the map of the sparse file before could not be read)",
        ),
        (
            damaged_pax,
            1,
            "TAR entries from #1 at 0x200 (the pax records before could not be read)",
        ),
        (
            hole,
            1,
            "TAR entries from #1 at 0x1200 (not a ustar header)",
        ),
        (
            no_end,
            2,
            "TAR entries from #2 at 0x800 (cut off by the end of the file)",
        ),
    ] {
        let report = scan(&SliceSource::from(bytes), None);
        assert_eq!(report, no_issues(checked, &[unchecked]));
    }

    // In the header, the data and the CRC of a PNG chunk, in a TAR header, and in a PE file.
    let chunk = 8 + 5000 * 16;
    let png_from = "PNG chunks from #5000 at 0x13888 (could not be read)";
    let tar = tar_header(b"00000000000").repeat(200);
    let program = [pe(1), vec![0u8; 1 << 20]].concat();
    for (bytes, bad, checked, unchecked) in [
        (png(6000), chunk + 4, 5000, png_from),
        (png(6000), chunk + 10, 5000, png_from),
        (png(6000), chunk + 13, 5000, png_from),
        (
            tar,
            199 * 512 + 9,
            199,
            "TAR entries from #199 at 0x18E00 (could not be read)",
        ),
        (program, 1 << 19, 0, "PE checksum (could not be read)"),
    ] {
        let report = scan(&Failing { bytes, bad }, None);
        assert_eq!(report, no_issues(checked, &[unchecked]));
    }
}

#[test]
fn what_the_scan_limits_leave_out_is_reported() {
    const MIB: u64 = 1024 * 1024;
    let big = |head: Vec<u8>, len: u64| Big { head, len };

    // A disk that takes 10 ms for each of a thousand reads.
    let tar = tar_header(b"00000000000").repeat(1000);
    for (bytes, entries) in [(png(1000), "PNG chunks"), (tar, "TAR entries")] {
        let report = scan(&Slow(SliceSource::from(bytes)), None);
        let checked = report.checked;
        assert!((1..=200).contains(&checked), "{checked} {entries}");
        let [unchecked] = &report.unchecked[..] else {
            panic!("{report:?}");
        };
        assert!(unchecked.starts_with(&format!("{entries} from #{checked} at 0x")));
        assert!(unchecked.ends_with(" (past the scan limit)"));
    }

    // An image data chunk of 300 MiB, after one that fits.
    let mut png = png(1);
    png.truncate(8 + 16);
    png.extend_from_slice(&(300 * MIB as u32).to_be_bytes());
    png.extend_from_slice(b"IDAT");
    assert_eq!(
        scan(&big(png, 301 * MIB), None),
        no_issues(1, &["PNG chunks from #1 at 0x18 (past the scan limit)"])
    );

    // More issues than are listed, unless the file ends right after the last one listed.
    let mut stale = tar_header(b"00000000000");
    stale[0] = b'F';
    let mut tar = stale.repeat(4096);
    tar.resize(tar.len() + 1024, 0);
    let report = scan(&SliceSource::from(tar.clone()), None);
    assert_eq!((report.issues.len(), report.unchecked), (4096, vec![]));
    tar[4096 * 512..4097 * 512].copy_from_slice(&stale);
    let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
    png.extend(b"\0\0\0\0tEXt\0\0\0\0".repeat(4097));
    for (bytes, unchecked) in [
        (tar, "TAR entries from #4096 at 0x200000"),
        (png, "PNG chunks from #4096 at 0xC008"),
    ] {
        let report = scan(&SliceSource::from(bytes), None);
        assert_eq!((report.issues.len(), report.checked), (4096, 4096));
        let why = "past the limit of 4,096 issues";
        assert_eq!(report.unchecked, [format!("{unchecked} ({why})")]);
    }

    // Without a checksum, there is nothing to leave out.
    assert_eq!(scan(&big(pe(0), 65 * MIB), None), no_issues(0, &[]));
    assert_eq!(
        scan(&big(pe(1), 65 * MIB), None),
        no_issues(0, &["PE checksum (the file is over 64 MiB)"])
    );
    let right = compute_pe_checksum(&SliceSource::from(pe(1)), 0xD8).unwrap();
    assert_eq!(scan(&SliceSource::from(pe(right)), None), no_issues(1, &[]));

    let wav = big(b"RIFF\x01\0\0\0WAVE".to_vec(), 4097 * MIB);
    assert_eq!(
        scan(&wav, None),
        no_issues(0, &["WAV RIFF size (the file is over 4 GiB)"])
    );
}

#[test]
fn built_in_checks_that_a_schema_replaces_are_reported() {
    let toml = "name = \"T\"\nid = \"t\"\nfields = [ { name = \"First\", kind = \"u8\" } ]";
    let spec = SchemaSpec::from_toml(toml).unwrap();
    let tar = [tar_header(b"00000000000"), vec![0; 1024]].concat();
    let wav = b"RIFF\x04\0\0\0WAVE".to_vec();
    for (bytes, name) in [(png(1), "PNG"), (tar, "TAR"), (pe(1), "PE"), (wav, "WAV")] {
        let unchecked = format!("{name} checksums and sizes (a schema replaces the {name} parser)");
        assert_eq!(
            scan(&SliceSource::from(bytes), Some(&spec)),
            no_issues(0, &[&unchecked])
        );
    }
    // The built-in parser has no checks for this format, or there is none.
    for bytes in [&b"GIF89a\x01\0\x01\0\0\0\0;"[..], b"other"] {
        let report = scan(&SliceSource::from(bytes.to_vec()), Some(&spec));
        assert_eq!(report, no_issues(0, &[]));
    }
}

const LEFT_OUT: &str = "schema checksums that are marked UNVERIFIED or could not be reached";

#[test]
fn schema_checksums_left_out_by_a_limit_are_reported_but_other_fields_are_not() {
    // The CRC-32 of nothing is 0, so every checksum in a file of zeros is right.
    let file = SliceSource::from(vec![0u8; 3 * 4096]);
    let word = |verify: &str| format!(r#"{{ name = "Word", kind = "u32"{verify} }}"#);
    let plain = word("");
    let crc = word(r#", verify = { algo = "crc32", start = 0, len = 0 }"#);
    let past_end = word(r#", verify = { algo = "crc32", start = 99999, len = 4 }"#);
    let array = |count: usize, item: &str| {
        format!(r#"{{ name = "Rows", kind = "array", count = {count}, item_fields = [ {item} ] }}"#)
    };
    let nested = |item: &str| (0..5).fold(item.to_owned(), |item, _| array(1, &item));
    let crc_at = |place: &str| {
        word(&format!(
            r#", {place}, verify = {{ algo = "crc32", start = 0, len = 0 }}"#
        ))
    };
    let at = r#"{ name = "At", kind = "u8" }"#;
    let at_end = r#"{ name = "At", kind = "u8", offset = 12288, restore_cursor = true }"#;
    let crc_at_var = crc_at(r#"offset_from = "At""#);
    let peeked_crc = crc_at("restore_cursor = true");
    let wide = |last: &str| {
        let fields = [&*[&*plain; 1024].join(","), last].join(",");
        format!(r#"{{ name = "Wide", kind = "struct", fields = [ {fields} ] }}"#)
    };
    let text = r#"{ name = "Text", kind = "cstring" }"#;
    // Takes more field reads to find the end of than there are for that.
    let long = array(
        9000,
        &format!(r#"{{ name = "S", kind = "struct" }}, {text}"#),
    );
    let long_elsewhere = long.replace("count", "restore_cursor = true, count");
    // Its end is unknown: its items do not follow each other.
    let jumping = array(
        2,
        &format!(r#"{{ name = "Byte", kind = "u8", offset = 0 }}, {text}"#),
    );

    let cases = [
        // Every checksum is checked, whatever the limits leave out of the other fields.
        ([&*crc, &array(1024, &crc)].join(","), 1025, false),
        ([&*crc, &array(1500, &plain)].join(","), 1, false),
        ([&*crc, &nested(&plain)].join(","), 1, false),
        ([&*crc, &[&*plain; 1024].join(",")].join(","), 1, false),
        // The file ends before the array does.
        (
            [&*array(2100, &plain), &array(5000, &crc)].join(","),
            972,
            false,
        ),
        // More items than an expansion shows, and more fields than a level does.
        (array(1500, &crc), 1024, true),
        ([&*[&*plain; 1024].join(","), &crc].join(","), 0, true),
        // Deeper than the tree goes, and in an array past the nodes that a scan visits.
        ([&*crc, &nested(&crc)].join(","), 1, true),
        (
            [&*[&*array(1024, &plain); 2].join(","), &array(2, &crc)].join(","),
            0,
            true,
        ),
        // A range that ends past the end of the file.
        ([&*crc, &past_end].join(","), 1, true),
        // After an array whose end is unknown, only a field with an offset of its own is found.
        ([&*crc, &long, &crc].join(","), 1, true),
        ([&*crc, &jumping, &crc].join(","), 1, true),
        ([&*crc, &long, &array(2, &crc)].join(","), 1, true),
        (array(2, &[&*crc, &long].join(",")), 1, true),
        ([&*crc, &long, &crc_at("offset = 9100")].join(","), 2, false),
        // It does not matter where an array ends if the cursor is put back, nor what is left out of
        // the last item. (Without an `At`, there is no checksum at it.)
        ([&*crc, &long_elsewhere, &crc_at_var].join(","), 1, false),
        (array(1, &[&*crc, &wide(&plain)].join(",")), 1, false),
        // The file ends before or inside a checksum.
        ([&*crc, &crc_at("offset = 12288")].join(","), 1, true),
        ([&*crc, &crc_at("offset = 12286")].join(","), 1, true),
        // The place of a checksum is in a field that was left out.
        ([&*crc, &long, at, &crc_at_var].join(","), 1, true),
        ([&*crc, &wide(at), &crc_at_var].join(","), 1, true),
        ([&*crc, at_end, &array(1, &crc_at_var)].join(","), 1, true),
        // A checksum that is read at the wrong place, as a field before it was left out.
        ([&*crc, &wide(&plain), &crc].join(","), 2, true),
        // The limit is reached in an item, right after a checksum that does not move the cursor.
        (
            array(1000, &[&*peeked_crc, at, at, at, at].join(",")),
            820,
            true,
        ),
    ];
    for (i, (fields, checked, incomplete)) in cases.into_iter().enumerate() {
        let toml = format!("name = \"T\"\nid = \"t\"\nfields = [ {fields} ]");
        let spec = SchemaSpec::from_toml(&toml).unwrap();
        let unchecked: &[&str] = if incomplete { &[LEFT_OUT] } else { &[] };
        assert_eq!(
            scan(&file, Some(&spec)),
            no_issues(checked, unchecked),
            "case {i}"
        );
    }
}

#[test]
fn schema_checksums_that_cannot_be_read_are_reported() {
    /// Zeros that can only be read up to `readable`, as after the file was cut short on disk.
    struct CutShort {
        readable: u64,
    }

    impl ByteSource for CutShort {
        fn len(&self) -> u64 {
            4096
        }

        fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, CoreError> {
            let n = self.readable.saturating_sub(offset).min(buf.len() as u64) as usize;
            buf[..n].fill(0);
            Ok(n)
        }
    }

    let spec = SchemaSpec::from_toml(
        r#"
name = "T"
id = "t"
fields = [
  { name = "First", kind = "u32", verify = { algo = "crc32", start = 0, len = 0 } },
  { name = "Last", kind = "u32", offset = 4092, verify = { algo = "crc32", start = 0, len = 0 } },
]"#,
    )
    .unwrap();
    let scan_up_to = |readable| scan(&CutShort { readable }, Some(&spec));
    assert_eq!(scan_up_to(4096), no_issues(2, &[]));
    assert_eq!(scan_up_to(2048), no_issues(1, &[LEFT_OUT]));

    // The length of a text that cannot be read is unknown, and with it the place of the checksum.
    let spec = SchemaSpec::from_toml(
        r#"
name = "T"
id = "t"
fields = [
  { name = "Text", kind = "cstring" },
  { name = "Crc", kind = "u32", verify = { algo = "crc32", len = 0 } },
]"#,
    )
    .unwrap();
    for (bad, unchecked) in [(300, &[][..]), (200, &[LEFT_OUT])] {
        let bytes = vec![0; 400];
        let report = scan(&Failing { bytes, bad }, Some(&spec));
        assert_eq!(report, no_issues(1, unchecked));
    }
}

#[test]
fn checksums_of_a_file_cut_short_since_it_was_opened_are_not_compared() {
    /// A file that was cut to its first `left` bytes since it was opened.
    struct CutShort {
        bytes: Vec<u8>,
        left: usize,
    }

    impl ByteSource for CutShort {
        fn len(&self) -> u64 {
            self.bytes.len() as u64
        }

        fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, CoreError> {
            self.bytes[..self.left].read_at(offset, buf)
        }

        fn verify_unmodified(&self) -> Result<(), CoreError> {
            Err(CoreError::ExternalModification {
                expected_len: self.len(),
                actual_len: self.left as u64,
            })
        }
    }

    let cut = |bytes: Vec<u8>| CutShort { bytes, left: 700 };
    let pe_file = |checksum| [pe(checksum), vec![7; 500]].concat();
    let right = compute_pe_checksum(&SliceSource::from(pe_file(0)), 0xD8).unwrap();
    let file = SliceSource::from(pe_file(right));
    assert_eq!(scan(&file, None), no_issues(1, &[]));
    assert_eq!(
        scan(&cut(pe_file(right)), None),
        no_issues(0, &["PE checksum (could not be read)"])
    );

    let data = vec![7; 1000];
    let no = AtomicBool::new(false);
    let crc32c = compute_custom_crc(&data, 0, 1000, CrcParams::CRC32C, &no).unwrap() as u32;
    for (algo, sum) in [
        ("crc32", crc32_bytes(&data)),
        ("crc32c", crc32c),
        ("adler32", adler32_bytes(&data)),
    ] {
        let spec = SchemaSpec::from_toml(&format!(
            r#"
name = "T"
id = "t"
fields = [
  {{ name = "Sum", kind = "u32", verify = {{ algo = "{algo}", start = 4, len = 1000 }} }},
]"#
        ))
        .unwrap();
        let bytes = [&sum.to_le_bytes()[..], &data].concat();
        let file = SliceSource::from(bytes.clone());
        assert_eq!(scan(&file, Some(&spec)), no_issues(1, &[]), "{algo}");
        let report = scan(&cut(bytes), Some(&spec));
        assert_eq!(report, no_issues(0, &[LEFT_OUT]), "{algo}");
    }
}

#[test]
fn schema_checksums_missing_from_a_cut_off_file_are_reported() {
    // The CRC-32 of nothing is 0.
    const CRC: &str = r#"{ name = "Crc", kind = "u32", verify = { algo = "crc32", len = 0 } }"#;
    let scan_with = |fields: &[&str], file: &[u8]| {
        let fields = fields.join(",");
        let toml = format!("name = \"T\"\nid = \"t\"\nfields = [ {fields} ]");
        let spec = SchemaSpec::from_toml(&toml).unwrap();
        scan(&SliceSource::from(file.to_vec()), Some(&spec))
    };
    let number = r#"{ name = "N", kind = "u8" }"#;
    let text = r#"{ name = "Text", kind = "ascii", len_from = "N" }"#;
    let body = |cases: &str| {
        format!(r#"{{ name = "Body", kind = "switch", switch_on = "N", cases = {cases} }}"#)
    };
    let in_case_1 = body(&format!(r#"{{ "1" = [ {CRC} ] }}"#));
    let by_default = body(&format!(r#"{{ "1" = [] }}, default = [ {CRC} ]"#));
    let rows = |place: &str| {
        format!(r#"{{ name = "Rows", kind = "array", {place}, item_fields = [ {CRC} ] }}"#)
    };
    let counted_rows = rows(r#"count_from = "N""#);
    let group =
        |fields: &str| format!(r#"{{ name = "Group", kind = "struct", fields = [ {fields} ] }}"#);
    let footer = group(CRC);
    let placed_footer = footer.replace("fields", r#"offset_from = "N", fields"#);
    let flag = r#"{ name = "Flag", kind = "u8" }"#;
    // Items whose length depends on what is in them, or on a byte elsewhere in the file.
    let notes = r#"{ name = "Notes", kind = "array", count_from = "N", item_fields = [
        { name = "Len", kind = "u8" }, { name = "Note", kind = "ascii", len_from = "Len" },
        { name = "Time", kind = "u32" } ] }"#;
    let linked_notes = r#"{ name = "Notes", kind = "array", count_from = "N", item_fields = [
        { name = "At", kind = "u8" },
        { name = "Len", kind = "u8", offset_from = "At", restore_cursor = true },
        { name = "Note", kind = "ascii", len_from = "Len" } ] }"#;
    let len_at_8 = r#"{ name = "Len", kind = "u8", offset = 8, restore_cursor = true }"#;
    let one_note = r#"{ name = "Notes", kind = "array", count = 1, item_fields = [
        { name = "Note", kind = "ascii", len_from = "Len" }, { name = "Mark", kind = "u8" } ] }"#;

    // Whole, these files pass. However much of the end is missing, they do not.
    for (fields, file, checked) in [
        (&[number, &in_case_1][..], &[1, 0, 0, 0, 0][..], 1),
        (&[number, &by_default], &[2, 0, 0, 0, 0], 1),
        (&[number, &counted_rows], &[2, 0, 0, 0, 0, 0, 0, 0, 0], 2),
        (&[number, text, &footer], &[2, b'a', b'b', 0, 0, 0, 0], 1),
        (&[number, &placed_footer], &[2, b'a', 0, 0, 0, 0], 1),
        // The second N replaces the first.
        (&[number, number, &in_case_1], &[0, 1, 0, 0, 0, 0], 1),
        (
            &[number, &group(number), &in_case_1],
            &[0, 1, 0, 0, 0, 0],
            1,
        ),
        (
            &[flag, &group(&[number, &*in_case_1].join(","))],
            &[0, 1, 0, 0, 0, 0],
            1,
        ),
        // Where the array ends is wrong if the file ends in an item, or before the length of one.
        (
            &[number, notes, number, &in_case_1],
            &[1, 1, b'a', 0, 0, 0, 0, 1, 0, 0, 0, 0],
            1,
        ),
        (
            &[number, linked_notes, number, &in_case_1],
            &[1, 8, 0, 1, 0, 0, 0, 0, 1],
            1,
        ),
        (
            &[len_at_8, one_note, number, &in_case_1],
            &[b'a', 0, 1, 0, 0, 0, 0, 0, 1],
            1,
        ),
    ] {
        assert_eq!(scan_with(fields, file), no_issues(checked, &[]));
        for len in 1..file.len() {
            let report = scan_with(fields, &file[..len]);
            assert!(report.checked < checked, "{fields:?}, {len}: {report:?}");
            assert_eq!(report.unchecked, [LEFT_OUT], "{fields:?}, {len}");
        }
    }

    // These have all that their schema asks for: no body, no rows, rows without a body, no checksum
    // as the field that tells where it is does not exist, or an array that goes on to the end of
    // the file, whatever its count.
    let endless_rows = rows("count = 1000");
    let rest = r#"{ name = "Rest", kind = "bytes", len_to_eof = true }"#;
    let rows_with_body = counted_rows.replace(CRC, &in_case_1);
    // The rows are all the same one, and the notes are read from the end of the file, where the
    // third one is cut off.
    let peeked_rows = endless_rows.replace(r#""u32""#, r#""u32", restore_cursor = true"#);
    let peeked_notes = notes.replace(r#"_from = "N""#, " = 3, offset = 4, restore_cursor = true");
    for (fields, file, checked) in [
        (&[CRC, number, &in_case_1][..], &[0; 5][..], 1),
        (&[CRC, number, &counted_rows], &[0; 5], 1),
        (&[CRC, number, &group(&counted_rows)], &[0; 5], 1),
        (&[CRC, number, &group(&group(&in_case_1))], &[0; 5], 1),
        (&[CRC, rest, &placed_footer], &[0; 4], 1),
        (&[number, CRC, &rows_with_body], &[2, 0, 0, 0, 0], 1),
        (&[&peeked_rows], &[0; 6], 1),
        (&[&peeked_notes, CRC], &[0; 16], 1),
        (&[CRC, &endless_rows], &[0; 4], 1),
        (&[CRC, &endless_rows], &[0; 12], 3),
    ] {
        let report = scan_with(fields, file);
        assert_eq!(report, no_issues(checked, &[]), "{fields:?}");
    }
    // But an array that starts past the end of the file is missing.
    let placed_rows = rows(r#"offset_from = "N", count = 1000"#);
    let report = scan_with(&[CRC, number, &placed_rows], &[0, 0, 0, 0, 6]);
    assert_eq!(report, no_issues(1, &[LEFT_OUT]));

    // Only the first item is read of an array whose items jump back.
    let jump = r#"{ name = "Start", kind = "u8", offset = 0 }"#;
    let jumping_rows = format!(
        r#"{{ name = "Rows", kind = "array", count = 2, item_fields = [ {CRC}, {jump} ] }}"#
    );
    let report = scan_with(&[number, number, &jumping_rows], &[0; 10]);
    assert_eq!(report, no_issues(1, &[LEFT_OUT]));
}
