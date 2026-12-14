use std::path::Path;
use std::sync::atomic::AtomicBool;

use nybble_core::{ByteSource, CrcParams};

use crate::parser::{ParseLimits, ParsedDocument, StructureNode};
use crate::reader::{
    format_ascii_fixed, read_bytes, read_u16_le, read_u32_be, read_u32_le, read_vec_bounded,
};
use crate::schema::{SchemaRegistry, SchemaSpec};
use crate::sniffer::{FormatKind, sniff};
use crate::tar::{format_tar_name, parse_tar_size, round_up_512};

const PNG_MAGIC: [u8; 8] = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
const MAX_PE_CHECKSUM_BYTES: u64 = 64 * 1024 * 1024;
const MAX_PNG_CHUNK_CRC_BYTES: u64 = 32 * 1024 * 1024;
const MAX_PNG_CHUNKS_SCAN: usize = 512;
const MAX_TAR_ENTRIES_SCAN: usize = 512;
const MAX_SCHEMA_NODES_SCAN: usize = 4096;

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
    /// Expected repaired bytes to write at `offset`.
    pub expected_bytes: Vec<u8>,
}

/// Scans `source` for stale CRCs, checksums, container size fields, and schema `verify` failures.
///
/// Bounded by strict per-format size and node limits so multi-gigabyte files stay responsive.
pub fn scan_integrity_issues(
    source: &dyn ByteSource,
    explicit_format: Option<FormatKind>,
    explicit_schema: Option<&SchemaSpec>,
    registry: &SchemaRegistry,
) -> Vec<IntegrityIssue> {
    scan_integrity_issues_for_path(source, None, explicit_format, explicit_schema, registry)
}

/// Path-aware variant of [`scan_integrity_issues`] supporting schema `extensions` and `override_builtin`.
pub fn scan_integrity_issues_for_path(
    source: &dyn ByteSource,
    path: Option<&Path>,
    explicit_format: Option<FormatKind>,
    explicit_schema: Option<&SchemaSpec>,
    registry: &SchemaRegistry,
) -> Vec<IntegrityIssue> {
    let mut issues = Vec::new();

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
        collect_schema_issues(source, spec, &mut issues);
    }

    // 2. Built-in container integrity checks (unless an explicit or override_builtin schema claimed the format).
    let overridden_by_schema = explicit_format.is_none()
        && (explicit_schema.is_some()
            || matched_schema.as_ref().is_some_and(|s| s.override_builtin));
    if !overridden_by_schema {
        let fmt = explicit_format.unwrap_or_else(|| sniff(source));
        let matches_ustar_magic = fmt == FormatKind::Unknown
            && source.len() >= 512
            && matches!(
                read_bytes::<8>(source, 257),
                Some([b'u', b's', b't', b'a', b'r', 0, b'0', b'0'])
                    | Some([b'u', b's', b't', b'a', b'r', b' ', b' ', 0])
            );
        match fmt {
            FormatKind::Png => scan_png_issues(source, &mut issues),
            FormatKind::Pe => scan_pe_issues(source, &mut issues),
            FormatKind::Wav => scan_wav_issues(source, &mut issues),
            FormatKind::Tar => scan_tar_issues(source, &mut issues),
            FormatKind::Unknown if matches_ustar_magic => scan_tar_issues(source, &mut issues),
            _ => {}
        }
    }

    // Ensure unique non-overlapping, in-bounds repair spans before handing to overwrite_spans.
    let source_len = source.len();
    let mut accepted_ranges: Vec<(u64, u64)> = Vec::new();
    issues.retain(|issue| {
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
    issues
}

fn collect_schema_issues(
    source: &dyn ByteSource,
    spec: &SchemaSpec,
    out: &mut Vec<IntegrityIssue>,
) {
    let parsed = ParsedDocument::parse_with_schema(source, ParseLimits::default(), spec);
    let mut stack: Vec<(&StructureNode, String)> = parsed
        .roots
        .iter()
        .rev()
        .map(|node| (node, node.name.clone()))
        .collect();
    let mut visited = 0usize;

    while let Some((node, path)) = stack.pop() {
        visited += 1;
        if visited > MAX_SCHEMA_NODES_SCAN {
            break;
        }
        if let Some(expected_bytes) = &node.repair_bytes {
            let current_bytes =
                read_vec_bounded(source, node.offset, expected_bytes.len()).unwrap_or_default();
            out.push(IntegrityIssue {
                label: format!("Schema: {path}"),
                detail: node.summary.clone(),
                offset: node.offset,
                current_bytes,
                expected_bytes: expected_bytes.clone(),
            });
        }
        for child in node.children.iter().rev() {
            stack.push((child, format!("{path}/{}", child.name)));
        }
    }
}

fn scan_png_issues(source: &dyn ByteSource, out: &mut Vec<IntegrityIssue>) {
    let file_len = source.len();
    if file_len < 8 || read_bytes::<8>(source, 0) != Some(PNG_MAGIC) {
        return;
    }

    let cancel = AtomicBool::new(false);
    let mut offset = 8u64;
    let mut chunks = 0usize;

    while offset < file_len && chunks < MAX_PNG_CHUNKS_SCAN {
        let Some(header) = read_bytes::<8>(source, offset) else {
            break;
        };
        let payload_len = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
        let chunk_type = [header[4], header[5], header[6], header[7]];
        let type_str = format_ascii_fixed(&chunk_type);

        let Some(data_offset) = offset.checked_add(8) else {
            break;
        };
        let Some(crc_offset) = data_offset.checked_add(payload_len as u64) else {
            break;
        };
        let Some(total_end) = crc_offset.checked_add(4) else {
            break;
        };
        if total_end > file_len {
            break;
        }

        let crc_span_len = 4u64.saturating_add(payload_len as u64);
        if crc_span_len <= MAX_PNG_CHUNK_CRC_BYTES
            && let Some(stored) = read_u32_be(source, crc_offset)
            && let Ok(expected_u64) = nybble_core::compute_custom_crc(
                source,
                offset + 4,
                crc_span_len,
                CrcParams::CRC32_IEEE,
                &cancel,
            )
        {
            let expected = expected_u64 as u32;
            if stored != expected {
                out.push(IntegrityIssue {
                    label: format!("PNG {type_str} chunk #{chunks} CRC32"),
                    detail: format!("0x{stored:08X} -> 0x{expected:08X}"),
                    offset: crc_offset,
                    current_bytes: stored.to_be_bytes().to_vec(),
                    expected_bytes: expected.to_be_bytes().to_vec(),
                });
            }
        }

        chunks += 1;
        if &chunk_type == b"IEND" {
            break;
        }
        offset = total_end;
    }
}

fn scan_pe_issues(source: &dyn ByteSource, out: &mut Vec<IntegrityIssue>) {
    let file_len = source.len();
    if !(64..=MAX_PE_CHECKSUM_BYTES).contains(&file_len) {
        return;
    }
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

    let Some(expected) = compute_pe_checksum(source, checksum_offset) else {
        return;
    };
    if stored != expected {
        out.push(IntegrityIssue {
            label: "PE Optional Header CheckSum".to_owned(),
            detail: format!("0x{stored:08X} -> 0x{expected:08X}"),
            offset: checksum_offset,
            current_bytes: stored.to_le_bytes().to_vec(),
            expected_bytes: expected.to_le_bytes().to_vec(),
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
        let n = source.read_at(pos, &mut buf[..want]).ok()?;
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

fn scan_wav_issues(source: &dyn ByteSource, out: &mut Vec<IntegrityIssue>) {
    let file_len = source.len();
    if file_len < 12 || file_len > u32::MAX as u64 + 8 {
        return;
    }
    let Some(hdr) = read_bytes::<12>(source, 0) else {
        return;
    };
    if &hdr[..4] != b"RIFF" || &hdr[8..12] != b"WAVE" {
        return;
    }
    let stored = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
    let expected = (file_len - 8) as u32;
    // `riff_size == 0` marks streamed / unknown-length WAV capture headers.
    if stored != 0 && stored != expected {
        out.push(IntegrityIssue {
            label: "WAV RIFF Chunk Size".to_owned(),
            detail: format!("{stored} B (0x{stored:08X}) -> {expected} B (0x{expected:08X})"),
            offset: 4,
            current_bytes: stored.to_le_bytes().to_vec(),
            expected_bytes: expected.to_le_bytes().to_vec(),
        });
    }
}

fn scan_tar_issues(source: &dyn ByteSource, out: &mut Vec<IntegrityIssue>) {
    let file_len = source.len();
    let mut off = 0u64;
    let mut entries = 0usize;

    while off.saturating_add(512) <= file_len && entries < MAX_TAR_ENTRIES_SCAN {
        let Some(hdr) = read_bytes::<512>(source, off) else {
            break;
        };
        if hdr.iter().all(|&b| b == 0) {
            break;
        }
        if &hdr[257..262] != b"ustar" {
            break;
        }

        let Some(stored_sum) = parse_tar_octal_u32(&hdr[148..156]) else {
            break;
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

        if stored_sum != expected_sum && expected_sum <= 0o777_777 {
            let expected_bytes = format!("{expected_sum:06o}\0 ").into_bytes();
            if expected_bytes.len() == 8 {
                let name = format_tar_name(&hdr);
                let label = if name.is_empty() {
                    format!("TAR Entry #{entries} Header Checksum")
                } else {
                    format!("TAR Header Checksum ({name})")
                };
                out.push(IntegrityIssue {
                    label,
                    detail: format!("0{stored_sum:06o} -> 0{expected_sum:06o}"),
                    offset: off + 148,
                    current_bytes: hdr[148..156].to_vec(),
                    expected_bytes,
                });
            }
        }

        let Some(payload_len) = parse_tar_size(&hdr[124..136]) else {
            break;
        };
        let padded_len = round_up_512(payload_len);
        let Some(next_off) = off.checked_add(512).and_then(|v| v.checked_add(padded_len)) else {
            break;
        };
        if next_off <= off {
            break;
        }
        off = next_off;
        entries += 1;
    }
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
