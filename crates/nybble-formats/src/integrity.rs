use std::collections::{BTreeMap, VecDeque};
use std::path::Path;
use std::rc::Rc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use nybble_core::{ByteSource, CoreError, CrcParams, Document};

use crate::parser::{ExpandToken, IdGen, ParseLimits, StructureNode};
use crate::reader::{
    format_ascii_fixed, read_bytes, read_u16_le, read_u32_be, read_u32_le, read_vec_bounded,
};
use crate::schema::{self, CheckedSum, EvalBudget, SchemaRegistry, SchemaSpec};
use crate::sniffer::{FormatKind, sniff};
use crate::tar::{format_tar_name, parse_tar_size, round_up_512};

const PNG_MAGIC: [u8; 8] = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
const MAX_PE_CHECKSUM_BYTES: u64 = 64 * 1024 * 1024;
/// Time after which the scan of a PNG or TAR file stops, as the window waits for it. Reading takes
/// long from a slow disk, and from a document with very many edits.
const MAX_SCAN_TIME: Duration = Duration::from_secs(2);
/// Bytes of PNG chunks one scan may read, as a chunk is read to its end whatever time that takes.
const MAX_PNG_BYTES: u64 = 256 * 1024 * 1024;
/// The most that is read of a TAR entry's pax records: they rarely take more than a few KiB.
const MAX_PAX_BYTES: usize = 1024 * 1024;
/// Issues at which the scan of a PNG or TAR file stops: the checklist lays out a row for each, which
/// takes seconds and over a gigabyte of memory for tens of thousands.
const MAX_ISSUES: usize = 4096;
const MAX_WAV_CHUNKS_SCAN: usize = 512;
const MAX_SCHEMA_NODES_SCAN: usize = 4096;
/// Field evaluations all array expansions of one schema scan may spend together. Each expansion
/// gets as many as expanding the array in the tree would (up to [`schema::MAX_EVAL_STEPS`]), so one
/// array cannot leave the arrays after it empty, while the scan's total work stays bounded.
const MAX_SCHEMA_SCAN_STEPS: usize = 16 * schema::MAX_EVAL_STEPS;
/// Rounds of writing and scanning again after which [`repair_integrity`] gives up. One round gets
/// all schema checksums right, however deep they are nested. It takes more if a built-in check
/// covers them too, as the PE checksum covers the whole file, and never ends if that depends on
/// them in a loop.
const MAX_REPAIR_ROUNDS: usize = 4;

/// Single detected checksum, CRC, or container length mismatch with repair bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntegrityIssue {
    /// Human-readable location/field name (e.g. `"PNG IHDR chunk #0 CRC32"`).
    pub label: String,
    /// Concise before -> after summary shown in the checklist.
    pub detail: String,
    /// Exact byte offset to overwrite when repairing.
    pub offset: u64,
    /// Bytes currently stored at `offset`.
    pub current_bytes: Vec<u8>,
    /// Expected repaired bytes to write at `offset`, unless other issues are repaired as well: see
    /// [`repair_integrity`].
    pub expected_bytes: Vec<u8>,
    /// For a schema checksum, how to compute `expected_bytes` again once other bytes changed.
    checksum: Option<CheckedSum>,
}

impl IntegrityIssue {
    /// `true` if `other` is an issue with the same field, whatever that holds or should hold by now.
    pub fn is_same_field(&self, other: &Self) -> bool {
        self.offset == other.offset && self.label == other.label
    }

    /// The bytes that the field should hold in `source`, where other issues may be repaired.
    fn expected_bytes_in(&self, source: &dyn ByteSource) -> Vec<u8> {
        let checksum = self.checksum.as_ref();
        checksum
            .and_then(|sum| sum.expected_bytes(source))
            .unwrap_or_else(|| self.expected_bytes.clone())
    }
}

/// What [`scan_integrity`] found, and how much of the file that covers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IntegrityReport {
    /// The mismatches found.
    pub issues: Vec<IntegrityIssue>,
    /// Number of checksums and size fields compared, right or wrong.
    pub checked: usize,
    /// What was left unchecked and why: because of the scan's limits, damage to the file, or a
    /// schema that replaces the built-in checks. Unless this is empty, a file without issues is not
    /// known to be intact.
    pub unchecked: Vec<String>,
}

/// Compares the checksums and size fields of one format.
type BuiltInScan = fn(&dyn ByteSource, &mut IntegrityReport);

const CUT_OFF: &str = "cut off by the end of the file";
const SCAN_LIMIT: &str = "past the scan limit";
const ISSUE_LIMIT: &str = "past the limit of 4,096 issues";
const UNREADABLE: &str = "could not be read";

/// The issues found by [`scan_integrity`] in a source without a path. An empty list does not mean
/// that everything was checked: for that, see [`IntegrityReport::unchecked`].
pub fn scan_integrity_issues(
    source: &dyn ByteSource,
    explicit_format: Option<FormatKind>,
    explicit_schema: Option<&SchemaSpec>,
    registry: &SchemaRegistry,
) -> Vec<IntegrityIssue> {
    scan_integrity(source, None, explicit_format, explicit_schema, registry).issues
}

/// Scans `source` for stale CRCs, checksums, container size fields, and schema `verify` failures.
/// `path` lets schemas match by `extensions`.
///
/// Bounded by strict per-format size and node limits so multi-gigabyte files stay responsive.
pub fn scan_integrity(
    source: &dyn ByteSource,
    path: Option<&Path>,
    explicit_format: Option<FormatKind>,
    explicit_schema: Option<&SchemaSpec>,
    registry: &SchemaRegistry,
) -> IntegrityReport {
    let mut report = IntegrityReport::default();

    // 1. Declarative TOML schema verify fields (explicit, override_builtin, or fallback auto-matched).
    let matched_schema = if explicit_schema.is_none() && explicit_format.is_none() {
        registry.find_override_matching(source, path).or_else(|| {
            if sniff(source) == FormatKind::Unknown {
                registry.find_matching_for_path(source, path)
            } else {
                None
            }
        })
    } else {
        None
    };
    let schema = explicit_schema.or(matched_schema.as_deref());
    if let Some(spec) = schema {
        collect_schema_issues(
            source,
            spec,
            EvalBudget::default(),
            MAX_SCHEMA_SCAN_STEPS,
            &mut report,
        );
    }

    // 2. Built-in container integrity checks (unless an explicit or override_builtin schema claimed the format).
    let overridden_by_schema = explicit_format.is_none()
        && (explicit_schema.is_some()
            || matched_schema.as_ref().is_some_and(|s| s.override_builtin));
    let fmt = explicit_format.unwrap_or_else(|| sniff(source));
    let matches_ustar_magic = fmt == FormatKind::Unknown
        && source.len() >= 512
        && matches!(
            read_bytes::<8>(source, 257),
            Some([b'u', b's', b't', b'a', b'r', 0, b'0', b'0'])
                | Some([b'u', b's', b't', b'a', b'r', b' ', b' ', 0])
        );
    let built_in: Option<(&str, BuiltInScan)> = match fmt {
        FormatKind::Png => Some(("PNG", scan_png_issues)),
        FormatKind::Pe => Some(("PE", scan_pe_issues)),
        FormatKind::Wav => Some(("WAV", scan_wav_issues)),
        FormatKind::Tar => Some(("TAR", scan_tar_issues)),
        FormatKind::Unknown if matches_ustar_magic => Some(("TAR", scan_tar_issues)),
        _ => None,
    };
    if let Some((name, scan)) = built_in {
        if overridden_by_schema {
            report.unchecked.push(format!(
                "{name} checksums and sizes (a schema replaces the {name} parser)"
            ));
        } else {
            scan(source, &mut report);
        }
    }

    // Ensure unique non-overlapping, in-bounds repair spans before handing to overwrite_spans.
    let source_len = source.len();
    let mut accepted_ranges: Vec<(u64, u64)> = Vec::new();
    report.issues.retain(|issue| {
        if issue.expected_bytes.is_empty() {
            return false;
        }
        let Some(end) = issue.offset.checked_add(issue.expected_bytes.len() as u64) else {
            return false;
        };
        if end > source_len {
            return false;
        }
        if accepted_ranges
            .iter()
            .any(|&(s, e)| issue.offset < e && s < end)
        {
            return false;
        }
        accepted_ranges.push((issue.offset, end));
        true
    });
    report
}

/// Repairs `issues`, which [`scan_integrity`] found in `doc`, given its path and the same other
/// arguments, in one undo step. Returns what a scan of `doc` finds then. If this fails, `doc` is
/// unchanged.
///
/// Checksums can cover each other, as a checksum over records that carry their own does. Repairing
/// one then changes what those that cover it should be, so each is computed after the ones that it
/// covers, and `doc` is scanned again. That can still find
/// - checksums that are not among `issues`. They are never changed, but the repair makes them wrong
///   if they cover a repaired one;
/// - some of `issues`, if a schema checksum and a built-in check depend on each other in a loop.
pub fn repair_integrity(
    doc: &mut Document,
    explicit_format: Option<FormatKind>,
    explicit_schema: Option<&SchemaSpec>,
    registry: &SchemaRegistry,
    issues: &[IntegrityIssue],
) -> Result<IntegrityReport, CoreError> {
    // All rounds change a copy first, so that they are one undo step of `doc`.
    let mut repaired = doc.read_only_clone();
    repaired.set_read_only(false);
    repaired.set_max_undo_steps(Some(0));

    let mut wrong = issues.to_vec();
    let mut rounds = 0;
    let report = loop {
        for issue in inside_out(wrong) {
            let expected = issue.expected_bytes_in(&repaired);
            repaired.overwrite(issue.offset, &expected)?;
        }
        let report = scan_integrity(
            &repaired,
            repaired.path(),
            explicit_format,
            explicit_schema,
            registry,
        );
        let still_wrong = |found: &&IntegrityIssue| issues.iter().any(|i| i.is_same_field(found));
        wrong = report.issues.iter().filter(still_wrong).cloned().collect();
        rounds += 1;
        if wrong.is_empty() || rounds == MAX_REPAIR_ROUNDS {
            break report;
        }
    };

    // A checksum that was only wrong because of a damaged one it covers is right as it is now.
    let mut patches = Vec::with_capacity(issues.len());
    for issue in issues {
        let bytes = repaired.read_vec(issue.offset, issue.expected_bytes.len())?;
        if bytes != doc.read_vec(issue.offset, bytes.len())? {
            patches.push((issue.offset, bytes));
        }
    }
    doc.overwrite_spans(&patches)?;
    Ok(report)
}

/// Sorts `issues` so that each schema checksum comes after all others that its range covers.
/// Schema checksums never cover each other in a loop: the scan leaves those unverified.
fn inside_out(issues: Vec<IntegrityIssue>) -> Vec<IntegrityIssue> {
    let mut sorted = Vec::with_capacity(issues.len());
    let mut left: BTreeMap<u64, IntegrityIssue> =
        issues.into_iter().map(|i| (i.offset, i)).collect();
    // The way from an issue inwards: each covers the next one.
    let mut way_in = Vec::new();
    while let Some((_, issue)) = left.pop_first() {
        way_in.push(issue);
        while let Some(issue) = way_in.pop() {
            let covered = issue.checksum.as_ref().map(CheckedSum::covered_positions);
            let inner = covered.and_then(|range| left.range(range).next().map(|(&at, _)| at));
            if let Some(inner) = inner.and_then(|at| left.remove(&at)) {
                way_in.extend([issue, inner]);
            } else {
                sorted.push(issue);
            }
        }
    }
    sorted
}

/// Collects schema `verify` mismatches. Arrays stay lazy in the parsed tree, so they are expanded
/// here to reach `verify` fields in their items: only once the nodes around them have been scanned,
/// so array items never crowd out fields the tree shows directly. Past [`MAX_SCHEMA_NODES_SCAN`]
/// nodes, no more arrays are expanded.
///
/// The parse and every expansion share the verify and measure pools of `budget`. Each expansion
/// gets its own field evaluations, as it would in the tree, drawn from `array_steps` in all.
fn collect_schema_issues(
    source: &dyn ByteSource,
    spec: &SchemaSpec,
    mut budget: EvalBudget,
    mut array_steps: usize,
    report: &mut IntegrityReport,
) {
    if !budget.track_verify(&spec.fields) {
        return;
    }
    let limits = ParseLimits::default();
    let mut ids = IdGen::new(0);
    let roots = schema::parse_top(source, spec, &mut ids, &limits, &mut budget);
    let mut stack: Vec<(StructureNode, Option<Rc<str>>)> =
        roots.into_iter().rev().map(|node| (node, None)).collect();
    let mut arrays: VecDeque<(ExpandToken, usize, Rc<str>)> = VecDeque::new();
    let mut visited = 0usize;

    loop {
        let Some((mut node, parent)) = stack.pop() else {
            let Some((token, depth, path)) = arrays.pop_front() else {
                break;
            };
            if let ExpandToken::SchemaArray {
                offset,
                count,
                counted,
                default_endian,
                item_fields,
                vars,
            } = token
            {
                if visited >= MAX_SCHEMA_NODES_SCAN {
                    budget.leave_out(&item_fields, 0);
                    continue;
                }
                budget.refill_steps();
                budget.steps = budget.steps.min(array_steps);
                let given = budget.steps;
                let items = schema::expand_array(
                    source,
                    &mut ids,
                    &limits,
                    offset,
                    count,
                    counted,
                    default_endian,
                    &item_fields,
                    vars.as_ref(),
                    depth + 1,
                    &mut budget,
                );
                array_steps -= given.saturating_sub(budget.steps);
                for item in items.into_iter().rev() {
                    stack.push((item, Some(Rc::clone(&path))));
                }
            }
            continue;
        };
        visited += 1;
        let path: Rc<str> = match parent {
            Some(parent) => format!("{parent}/{}", node.name).into(),
            None => node.name.as_str().into(),
        };
        if let Some(expected_bytes) = node.repair_bytes.take() {
            let current_bytes =
                read_vec_bounded(source, node.offset, expected_bytes.len()).unwrap_or_default();
            report.issues.push(IntegrityIssue {
                label: format!("Schema: {path}"),
                detail: node.summary.clone(),
                offset: node.offset,
                current_bytes,
                expected_bytes,
                checksum: budget.checked_sum(node.offset).cloned(),
            });
        }
        if let Some(token @ ExpandToken::SchemaArray { .. }) = node.expand_token.take() {
            arrays.push_back((token, node.depth, Rc::clone(&path)));
        }
        for child in node.children.into_iter().rev() {
            stack.push((child, Some(Rc::clone(&path))));
        }
    }

    report.checked += budget.verified;
    if budget.unverified {
        report
            .unchecked
            .push("schema checksums that are marked UNVERIFIED or could not be reached".to_owned());
    }
}

fn scan_png_issues(source: &dyn ByteSource, report: &mut IntegrityReport) {
    let file_len = source.len();
    if file_len < 8 || read_bytes::<8>(source, 0) != Some(PNG_MAGIC) {
        return;
    }

    let cancel = AtomicBool::new(false);
    let started = Instant::now();
    let mut budget = MAX_PNG_BYTES;
    let mut offset = 8u64;
    let mut chunks = 0usize;

    let why = loop {
        if report.issues.len() >= MAX_ISSUES {
            break ISSUE_LIMIT;
        }
        // A whole file ends with an IEND chunk.
        if file_len - offset < 12 {
            break CUT_OFF;
        }
        let Some(header) = read_bytes::<8>(source, offset) else {
            break UNREADABLE;
        };
        let payload_len = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
        let chunk_type = [header[4], header[5], header[6], header[7]];
        let type_str = format_ascii_fixed(&chunk_type);

        let crc_span_len = 4 + u64::from(payload_len);
        if file_len - offset < crc_span_len + 8 {
            break CUT_OFF;
        }
        let crc_offset = offset + 4 + crc_span_len;
        if crc_span_len > budget || started.elapsed() >= MAX_SCAN_TIME {
            break SCAN_LIMIT;
        }
        budget -= crc_span_len;

        let Some(stored) = read_u32_be(source, crc_offset) else {
            break UNREADABLE;
        };
        let Ok(expected_u64) = nybble_core::compute_custom_crc(
            source,
            offset + 4,
            crc_span_len,
            CrcParams::CRC32_IEEE,
            &cancel,
        ) else {
            break UNREADABLE;
        };
        report.checked += 1;
        let expected = expected_u64 as u32;
        if stored != expected {
            report.issues.push(IntegrityIssue {
                label: format!("PNG {type_str} chunk #{chunks} CRC32"),
                detail: format!("0x{stored:08X} -> 0x{expected:08X}"),
                offset: crc_offset,
                current_bytes: stored.to_be_bytes().to_vec(),
                expected_bytes: expected.to_be_bytes().to_vec(),
                checksum: None,
            });
        }

        chunks += 1;
        if &chunk_type == b"IEND" {
            return;
        }
        offset = crc_offset + 4;
    };
    report
        .unchecked
        .push(format!("PNG chunks from #{chunks} at 0x{offset:X} ({why})"));
}

fn scan_pe_issues(source: &dyn ByteSource, report: &mut IntegrityReport) {
    let file_len = source.len();
    let Some(dos) = read_bytes::<64>(source, 0) else {
        return;
    };
    if &dos[..2] != b"MZ" {
        return;
    }
    let e_lfanew = u32::from_le_bytes([dos[60], dos[61], dos[62], dos[63]]) as u64;
    if read_bytes::<4>(source, e_lfanew) != Some(*b"PE\0\0") {
        return;
    }

    let Some(coff_off) = e_lfanew.checked_add(4) else {
        return;
    };
    let Some(coff) = read_bytes::<20>(source, coff_off) else {
        return;
    };
    let size_opt = u16::from_le_bytes([coff[16], coff[17]]) as u64;
    if size_opt < 68 {
        return;
    }

    let Some(opt_off) = coff_off.checked_add(20) else {
        return;
    };
    let Some(opt_magic) = read_u16_le(source, opt_off) else {
        return;
    };
    if opt_magic != 0x010B && opt_magic != 0x020B {
        return;
    }

    let Some(checksum_offset) = opt_off.checked_add(64) else {
        return;
    };
    if checksum_offset.saturating_add(4) > file_len {
        return;
    }
    let Some(stored) = read_u32_le(source, checksum_offset) else {
        return;
    };
    // Non-driver PE executables commonly set CheckSum = 0 until signed; only flag stale non-zero values.
    if stored == 0 {
        return;
    }

    if file_len > MAX_PE_CHECKSUM_BYTES {
        report
            .unchecked
            .push("PE checksum (the file is over 64 MiB)".to_owned());
        return;
    }
    let Some(expected) = compute_pe_checksum(source, checksum_offset) else {
        report.unchecked.push(format!("PE checksum ({UNREADABLE})"));
        return;
    };
    report.checked += 1;
    if stored != expected {
        report.issues.push(IntegrityIssue {
            label: "PE Optional Header CheckSum".to_owned(),
            detail: format!("0x{stored:08X} -> 0x{expected:08X}"),
            offset: checksum_offset,
            current_bytes: stored.to_le_bytes().to_vec(),
            expected_bytes: expected.to_le_bytes().to_vec(),
            checksum: None,
        });
    }
}

/// Computes the Windows PE ImageHlp checksum over `source`, skipping the 4-byte checksum slot.
pub fn compute_pe_checksum(source: &dyn ByteSource, checksum_offset: u64) -> Option<u32> {
    let file_len = source.len();
    if file_len > MAX_PE_CHECKSUM_BYTES {
        return None;
    }
    let checksum_end = checksum_offset.checked_add(4)?;
    let mut sum = 0u64;
    let mut odd_byte: Option<u8> = None;
    let mut buf = vec![0u8; 64 * 1024];
    let mut pos = 0u64;

    while pos < file_len {
        let want = ((file_len - pos) as usize).min(buf.len());
        let n = source.read_chunk(pos, &mut buf[..want]).ok()?;
        if n == 0 {
            break;
        }
        for (i, &raw) in buf[..n].iter().enumerate() {
            let abs = pos + i as u64;
            let b = if abs >= checksum_offset && abs < checksum_end {
                0
            } else {
                raw
            };
            if let Some(lo) = odd_byte.take() {
                sum += u16::from_le_bytes([lo, b]) as u64;
            } else {
                odd_byte = Some(b);
            }
        }
        pos += n as u64;
    }

    if let Some(lo) = odd_byte {
        sum += u16::from_le_bytes([lo, 0]) as u64;
    }
    while sum > 0xFFFF {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    Some((sum as u32).wrapping_add(file_len as u32))
}

fn scan_wav_issues(source: &dyn ByteSource, report: &mut IntegrityReport) {
    let file_len = source.len();
    let Some(hdr) = read_bytes::<12>(source, 0) else {
        return;
    };
    if &hdr[..4] != b"RIFF" || &hdr[8..12] != b"WAVE" {
        return;
    }
    let stored = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
    // `riff_size == 0` marks streamed / unknown-length WAV capture headers.
    if stored == 0 {
        return;
    }
    let Ok(covers_file) = u32::try_from(file_len - 8) else {
        report
            .unchecked
            .push("WAV RIFF size (the file is over 4 GiB)".to_owned());
        return;
    };
    report.checked += 1;
    let riff_end = 8 + u64::from(stored);
    // A RIFF chunk that ends before EOF may be followed by trailing data rather than have a stale
    // size.
    if stored == covers_file || (riff_end <= file_len && !riff_size_is_stale(source, riff_end)) {
        return;
    }
    // A stale size is repaired to cover the chunks, which is the whole file unless trailing data
    // follows them: repairing must not pull a tag appended to the file into the RIFF chunk.
    let expected =
        wav_chunks_end_before_trailer(source, riff_end).map_or(covers_file, |end| (end - 8) as u32);
    if expected == stored {
        return;
    }
    report.issues.push(IntegrityIssue {
        label: "WAV RIFF Chunk Size".to_owned(),
        detail: format!("{stored} B (0x{stored:08X}) -> {expected} B (0x{expected:08X})"),
        offset: 4,
        current_bytes: stored.to_le_bytes().to_vec(),
        expected_bytes: expected.to_le_bytes().to_vec(),
        checksum: None,
    });
}

/// IDs of the WAVE sub-chunks that writers commonly put in, or append after, the RIFF chunk.
const WAV_CHUNK_IDS: [&[u8; 4]; 18] = [
    b"data", b"fmt ", b"fact", b"LIST", b"cue ", b"plst", b"smpl", b"inst", b"bext", b"iXML",
    b"axml", b"cart", b"id3 ", b"ID3 ", b"JUNK", b"junk", b"PAD ", b"PEAK",
];

fn is_wav_chunk_id(id: &[u8]) -> bool {
    WAV_CHUNK_IDS.iter().any(|known| id == &known[..])
}

/// Where the chunks of a WAVE file end if trailing data, such as a 128-byte ID3v1 tag, follows
/// them. Walking the chunks from offset 12 stops at the first bytes that are not a chunk: an ID3
/// tag, an ID that is not four printable ASCII characters, or a chunk that does not fit in the file.
/// `None` if the RIFF chunk should cover the whole file instead: the chunks reach EOF, hold no audio
/// (a non-empty `data` chunk; an unfinalized header followed by its audio), end in a known WAVE
/// chunk cut short by EOF (a truncated file), or are more than [`MAX_WAV_CHUNKS_SCAN`].
///
/// Readers skip the byte after an odd-sized chunk, its pad byte, whatever its value, so the walk
/// does too, unless the writer evidently left it out: the walk goes on better without it (see
/// [`wav_walk_resumes_at`]). Where it goes on as well either way, the stored RIFF size decides:
/// ending right after the chunk, it means the pad byte was left out.
fn wav_chunks_end_before_trailer(source: &dyn ByteSource, riff_end: u64) -> Option<u64> {
    let file_len = source.len();
    let mut cursor = 12u64;
    let mut has_audio = false;
    for _ in 0..MAX_WAV_CHUNKS_SCAN {
        if cursor >= file_len {
            return None;
        }
        let Some((id, size, end)) = wav_chunk_at(source, cursor) else {
            let cut_short = read_bytes::<4>(source, cursor).is_some_and(|id| is_wav_chunk_id(&id));
            return (has_audio && !cut_short).then_some(cursor);
        };
        has_audio |= &id == b"data" && size > 0;
        cursor = end;
        if size & 1 == 1 {
            let (unpadded, padded) = (
                wav_walk_resumes_at(source, end),
                wav_walk_resumes_at(source, end + 1),
            );
            if padded > unpadded || (padded == unpadded && end != riff_end) {
                cursor += 1;
            }
        }
    }
    None
}

/// The chunk at `offset` as [`wav_chunks_end_before_trailer`] walks it: its ID, size and end, if
/// its ID is four printable ASCII characters, it is not an ID3v1 tag, and it fits in the file.
fn wav_chunk_at(source: &dyn ByteSource, offset: u64) -> Option<([u8; 4], u64, u64)> {
    if id3v1_tag_at(source, offset) {
        return None;
    }
    let hdr = read_bytes::<8>(source, offset)?;
    let id = [hdr[0], hdr[1], hdr[2], hdr[3]];
    let size = u64::from(u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]));
    let end = offset + 8 + size;
    (id.iter().all(|b| (0x20..=0x7E).contains(b)) && end <= source.len()).then_some((id, size, end))
}

/// `true` if a 128-byte ID3v1 tag that ends the file starts at `offset`.
fn id3v1_tag_at(source: &dyn ByteSource, offset: u64) -> bool {
    source.len().checked_sub(offset) == Some(128)
        && read_bytes::<3>(source, offset) == Some(*b"TAG")
}

/// `true` if an ID3v2 tag that fits in the file starts at `offset`: "ID3", a major version of 2 to
/// 4, and a tag size of four 7-bit bytes.
fn id3v2_tag_at(source: &dyn ByteSource, offset: u64) -> bool {
    read_bytes::<10>(source, offset).is_some_and(|hdr| {
        let size = hdr[6..10].iter().try_fold(0u64, |size, &b| {
            (b < 0x80).then_some(size << 7 | u64::from(b))
        });
        &hdr[..3] == b"ID3"
            && (2..=4).contains(&hdr[3])
            && size.is_some_and(|size| offset + 10 + size <= source.len())
    })
}

/// How well the walk of [`wav_chunks_end_before_trailer`] goes on at `offset`, to tell whether the
/// byte at an odd-sized chunk's end is its pad byte or the start of what follows: 3 at EOF or at an
/// ID3 tag, 2 at a known WAVE chunk, 1 at another chunk the walk accepts, 0 otherwise.
fn wav_walk_resumes_at(source: &dyn ByteSource, offset: u64) -> u8 {
    if offset == source.len() || id3v1_tag_at(source, offset) || id3v2_tag_at(source, offset) {
        return 3;
    }
    match wav_chunk_at(source, offset) {
        Some((id, _, _)) if is_wav_chunk_id(&id) => 2,
        Some(_) => 1,
        None => 0,
    }
}

/// `false` only if a RIFF chunk ending at `riff_end` (at most EOF) is followed by trailing data,
/// such as a 128-byte ID3v1 tag, rather than having a stale size: walking the chunks from offset 12
/// ends exactly on `riff_end` within [`MAX_WAV_CHUNKS_SCAN`] chunks, they include audio (a
/// non-empty `data` chunk), and no further WAVE chunk starts at `riff_end`.
fn riff_size_is_stale(source: &dyn ByteSource, riff_end: u64) -> bool {
    let mut cursor = 12u64;
    let mut has_audio = false;
    for _ in 0..MAX_WAV_CHUNKS_SCAN {
        if cursor > riff_end {
            // The RIFF chunk cuts a chunk short.
            return true;
        }
        if cursor == riff_end {
            return !has_audio || starts_wav_chunk(source, riff_end);
        }
        let Some(hdr) = read_bytes::<8>(source, cursor) else {
            // The RIFF chunk ends inside a truncated chunk header.
            return true;
        };
        let size = u64::from(u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]));
        has_audio |= &hdr[..4] == b"data" && size > 0;
        let end = cursor + 8 + size;
        // Also accepts a final odd-sized chunk whose pad byte the writer left out.
        cursor = if end == riff_end {
            end
        } else {
            end + (size & 1)
        };
    }
    // Too many chunks to tell: flag it, as for any other size that does not cover the file.
    true
}

/// `true` if a known WAVE sub-chunk that fits in the file starts at `offset`.
fn starts_wav_chunk(source: &dyn ByteSource, offset: u64) -> bool {
    read_bytes::<8>(source, offset).is_some_and(|hdr| {
        let size = u64::from(u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]));
        is_wav_chunk_id(&hdr[..4]) && offset + 8 + size <= source.len()
    })
}

fn scan_tar_issues(source: &dyn ByteSource, report: &mut IntegrityReport) {
    let file_len = source.len();
    let started = Instant::now();
    let mut off = 0u64;
    let mut entries = 0usize;
    let mut after_zeros = false;
    let mut size_from_pax = None;

    let why = 'entries: loop {
        if file_len - off < 512 {
            // A whole archive ends with blocks of zeros.
            if after_zeros {
                return;
            }
            break CUT_OFF;
        }
        if started.elapsed() >= MAX_SCAN_TIME {
            break SCAN_LIMIT;
        }
        let Some(hdr) = read_bytes::<512>(source, off) else {
            break UNREADABLE;
        };
        after_zeros = hdr == [0; 512];
        if after_zeros {
            // Another archive can follow the end of one, and zeros in an archive can be a hole.
            off += 512;
            continue;
        }
        if &hdr[257..262] != b"ustar" {
            break "not a ustar header";
        }
        if report.issues.len() >= MAX_ISSUES {
            break ISSUE_LIMIT;
        }

        let Some(stored_sum) = parse_tar_octal_u32(&hdr[148..156]) else {
            break "invalid checksum field";
        };
        let expected_sum: u32 = hdr
            .iter()
            .enumerate()
            .map(|(i, &b)| {
                if (148..156).contains(&i) {
                    u32::from(b' ')
                } else {
                    u32::from(b)
                }
            })
            .sum();

        report.checked += 1;
        if stored_sum != expected_sum && expected_sum <= 0o777_777 {
            let expected_bytes = format!("{expected_sum:06o}\0 ").into_bytes();
            if expected_bytes.len() == 8 {
                let name = format_tar_name(&hdr);
                let label = if name.is_empty() {
                    format!("TAR Entry #{entries} Header Checksum")
                } else {
                    format!("TAR Header Checksum ({name})")
                };
                report.issues.push(IntegrityIssue {
                    label,
                    detail: format!("0{stored_sum:06o} -> 0{expected_sum:06o}"),
                    offset: off + 148,
                    current_bytes: hdr[148..156].to_vec(),
                    expected_bytes,
                    checksum: None,
                });
            }
        }

        entries += 1;
        let kind = hdr[156];
        let mut payload_off = off + 512;
        // The map of a GNU sparse file can go on in blocks of its own, which the size leaves out.
        let mut more_map = kind == b'S' && &hdr[257..265] == b"ustar  \0" && hdr[482] != 0;
        while more_map {
            let map = read_bytes::<512>(source, payload_off);
            let Some(map) = map.filter(|_| started.elapsed() < MAX_SCAN_TIME) else {
                off = payload_off;
                break 'entries "the map of the sparse file before could not be read";
            };
            more_map = map[504] != 0;
            payload_off += 512;
        }
        let mut size = parse_tar_size(&hdr[124..136]);
        // Pax records are about the next file, not about the headers that can come before it.
        if !matches!(kind, b'x' | b'X' | b'g' | b'L' | b'K') {
            size = size_from_pax.take().or(size);
        }
        // Links, devices and directories have no data, whatever their size.
        if matches!(kind, b'1'..=b'6') {
            size = Some(0);
        }
        let next_off = size.and_then(|size| payload_off.checked_add(round_up_512(size)));
        let (Some(size), Some(next_off)) = (size, next_off) else {
            off = payload_off;
            break "the entry before has an invalid size";
        };
        if next_off > file_len {
            off = payload_off;
            break "the entry before runs past the end of the file";
        }
        if matches!(kind, b'x' | b'X') {
            let len = size.min(MAX_PAX_BYTES as u64) as usize;
            let records = read_vec_bounded(source, payload_off, len);
            let Some(given) = records.as_deref().and_then(pax_size) else {
                off = payload_off;
                break "the pax records before could not be read";
            };
            size_from_pax = given;
        }
        off = next_off;
    };
    report
        .unchecked
        .push(format!("TAR entries from #{entries} at 0x{off:X} ({why})"));
}

/// The size of the next file, if the `records` of a pax extended header give it, as for files over
/// 8 GiB. `None` if a record is damaged: that one could be the size. A record is
/// `<length> <key>=<value>\n`, and the length is that of all of it. Zeros can follow the last one.
fn pax_size(mut records: &[u8]) -> Option<Option<u64>> {
    fn number<T: std::str::FromStr>(digits: &[u8]) -> Option<T> {
        std::str::from_utf8(digits).ok()?.parse().ok()
    }
    let mut size = None;
    while records.first().is_some_and(|&b| b != 0) {
        let space = records.iter().position(|&b| b == b' ')?;
        let (record, rest) = records.split_at_checked(number(&records[..space])?)?;
        if let Some(value) = record.get(space + 1..)?.strip_prefix(b"size=") {
            size = Some(number(value.strip_suffix(b"\n")?)?);
        }
        records = rest;
    }
    Some(size)
}

fn parse_tar_octal_u32(field: &[u8]) -> Option<u32> {
    let digits: Vec<u8> = field
        .iter()
        .copied()
        .skip_while(|&b| b == b' ')
        .take_while(|&b| b != 0 && b != b' ')
        .collect();
    if digits.is_empty() {
        return None;
    }
    let mut acc = 0u32;
    for b in digits {
        if !(b'0'..=b'7').contains(&b) {
            return None;
        }
        acc = acc.checked_mul(8)?.checked_add((b - b'0') as u32)?;
    }
    Some(acc)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nybble_core::SliceSource;

    #[test]
    fn the_parse_and_array_verify_fields_share_one_scan_budget() {
        // A checksum before two arrays of three records, each checksumming the same 1 KiB.
        let records = r#"[
  { name = "Off", kind = "u32" },
  { name = "Len", kind = "u32" },
  { name = "Crc", kind = "u32", verify = { algo = "crc32", start_from = "Off", len_from = "Len" } },
]"#;
        let spec = SchemaSpec::from_toml(&format!(
            r#"
name = "Tables"
id = "tables"
endian = "little"
[[fields]]
name = "TopCrc"
kind = "u32"
verify = {{ algo = "crc32", start = 1024, len = 1024 }}
[[fields]]
name = "CountA"
kind = "u32"
[[fields]]
name = "A"
kind = "array"
count_from = "CountA"
item_fields = {records}
[[fields]]
name = "CountB"
kind = "u32"
[[fields]]
name = "B"
kind = "array"
count_from = "CountB"
item_fields = {records}
"#
        ))
        .unwrap();
        let mut data = 0u32.to_le_bytes().to_vec();
        for _ in 0..2 {
            data.extend_from_slice(&3u32.to_le_bytes());
            for _ in 0..3 {
                for word in [1024u32, 1024, 0] {
                    data.extend_from_slice(&word.to_le_bytes());
                }
            }
        }
        data.resize(2048, 0xAB);
        let src = SliceSource::from(data);

        // Room to hash four of them in all: the parse hashes the first, and the arrays share the
        // rest instead of each expansion (or the parse) getting a budget of its own.
        let mut budget = EvalBudget::default();
        budget.verify_bytes = 4 * 1024;
        let mut report = IntegrityReport::default();
        collect_schema_issues(&src, &spec, budget, MAX_SCHEMA_SCAN_STEPS, &mut report);
        let labels: Vec<_> = report.issues.iter().map(|i| i.label.as_str()).collect();
        assert_eq!(
            labels,
            [
                "Schema: TopCrc",
                "Schema: A/Item #0/Crc",
                "Schema: A/Item #1/Crc",
                "Schema: A/Item #2/Crc",
            ]
        );
        assert_eq!((report.checked, report.unchecked.len()), (4, 1));

        let mut report = IntegrityReport::default();
        collect_schema_issues(
            &src,
            &spec,
            EvalBudget::default(),
            MAX_SCHEMA_SCAN_STEPS,
            &mut report,
        );
        assert_eq!(report.issues.len(), 7);
        assert_eq!((report.checked, report.unchecked.len()), (7, 0));
    }

    #[test]
    fn each_array_expansion_in_a_scan_gets_its_own_field_evaluations() {
        // Array A's one item spends more than an expansion's field evaluations on fields that are
        // never placed (their offset variable is unset), then array B holds a stale checksum.
        let dead = vec![r#"{ name = "d", kind = "u8", offset_from = "nope" }"#; 4100];
        let spec = SchemaSpec::from_toml(&format!(
            r#"
name = "ScanSteps"
id = "scansteps"
[[fields]]
name = "A"
kind = "array"
count = 1
item_fields = [ {}, {{ name = "x", kind = "u8" }} ]
[[fields]]
name = "B"
kind = "array"
count = 1
item_fields = [ {{ name = "Crc", kind = "u32", verify = {{ algo = "crc32", start = 0, len = 1 }} }} ]
"#,
            dead.join(", ")
        ))
        .unwrap();
        let src = SliceSource::from(b"\x41\x78\x56\x34\x12".to_vec());
        let scan = |array_steps| {
            let mut report = IntegrityReport::default();
            collect_schema_issues(&src, &spec, EvalBudget::default(), array_steps, &mut report);
            let issues = report.issues.into_iter().map(|i| (i.label, i.detail));
            (issues.collect::<Vec<_>>(), report.unchecked.is_empty())
        };
        let stale = vec![(
            "Schema: B/Item #0/Crc".to_owned(),
            "305419896 [MISMATCH expected 0xD3D99E8B]".to_owned(),
        )];

        // A spends all 4,096 of its expansion's evaluations; B still gets its own.
        assert_eq!(scan(MAX_SCHEMA_SCAN_STEPS), (stale.clone(), true));
        // The scan's total still caps them: none left for B, then one, enough for its checksum.
        assert_eq!(scan(schema::MAX_EVAL_STEPS), (vec![], false));
        assert_eq!(scan(schema::MAX_EVAL_STEPS + 1), (stale, true));
    }
}
