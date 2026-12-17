use nybble_core::ByteSource;

use crate::parser::{ColorTag, ExpandToken, IdGen, ParseLimits, StructureNode};
use crate::reader::{format_ascii_fixed, read_bytes};

pub(crate) fn parse_top(
    source: &dyn ByteSource,
    ids: &mut IdGen,
    limits: &ParseLimits,
) -> Vec<StructureNode> {
    let mut nodes = Vec::new();
    let len = source.len();
    let mut off = 0u64;
    let mut count = 0usize;

    while off + 512 <= len && count < limits.max_nodes_per_expand {
        let Some(hdr) = read_bytes::<512>(source, off) else {
            break;
        };
        if hdr.iter().all(|&b| b == 0) {
            let mut zero_blocks = 1u64;
            while zero_blocks < 64 {
                let next_off = off.saturating_add(zero_blocks * 512);
                let Some(next_blk) = read_bytes::<512>(source, next_off) else {
                    break;
                };
                if next_blk.iter().all(|&b| b == 0) {
                    zero_blocks += 1;
                } else {
                    break;
                }
            }
            let trailer_len = zero_blocks * 512;
            nodes.push(StructureNode::leaf(
                ids,
                "End-of-Archive Zero Blocks",
                format!("{trailer_len} B ({zero_blocks} block(s))"),
                off,
                trailer_len,
                ColorTag::Footer,
                0,
            ));
            break;
        }

        let name = format_tar_name(&hdr);
        let typeflag = hdr[156];
        let payload_len = parse_tar_size(&hdr[124..136]).unwrap_or(0);
        let padded_len = round_up_512(payload_len);
        let payload_offset = off + 512;
        let avail = len.saturating_sub(payload_offset);
        let actual_padded = padded_len.min(avail);
        let truncated = padded_len > avail;
        let total_len = 512u64.saturating_add(actual_padded);

        let color = if matches!(typeflag, b'5') {
            ColorTag::Directory
        } else if matches!(typeflag, b'x' | b'g' | b'L' | b'K') {
            ColorTag::Metadata
        } else if count == 0 {
            ColorTag::Header
        } else {
            ColorTag::Payload
        };

        let trunc_note = if truncated { " (truncated)" } else { "" };
        nodes.push(StructureNode::lazy(
            ids,
            format!("Entry {name}"),
            format!("{}, {payload_len} B{trunc_note}", tar_type_label(typeflag)),
            off,
            total_len,
            color,
            0,
            ExpandToken::TarEntry {
                header_offset: off,
                payload_offset,
                payload_len: payload_len.min(avail),
                padded_len: actual_padded,
            },
        ));

        off = payload_offset.saturating_add(actual_padded);
        count += 1;
        if truncated {
            break;
        }
    }

    nodes
}

pub(crate) fn expand_entry(
    source: &dyn ByteSource,
    ids: &mut IdGen,
    header_offset: u64,
    payload_offset: u64,
    payload_len: u64,
    padded_len: u64,
    depth: usize,
) -> Vec<StructureNode> {
    let mut children = Vec::new();
    let Some(hdr) = read_bytes::<512>(source, header_offset) else {
        return children;
    };

    let name = format_tar_name(&hdr);
    let mode_str = format_ascii_fixed(&hdr[100..108]);
    let magic_str = format_ascii_fixed(&hdr[257..263]);
    let typeflag = hdr[156];
    // `payload_len` is clamped to the bytes present; the field itself shows what was declared.
    let declared_len = parse_tar_size(&hdr[124..136]).unwrap_or(0);
    let size_field = if declared_len > payload_len {
        format!("{declared_len} B (clamped to {payload_len} B available)")
    } else {
        format!("{payload_len} B")
    };

    children.push(StructureNode::leaf(
        ids,
        "TAR Name",
        name,
        header_offset,
        100,
        ColorTag::Metadata,
        depth,
    ));
    children.push(StructureNode::leaf(
        ids,
        "Mode",
        mode_str,
        header_offset + 100,
        8,
        ColorTag::Metadata,
        depth,
    ));
    children.push(StructureNode::leaf(
        ids,
        "Size Field",
        size_field,
        header_offset + 124,
        12,
        ColorTag::Table,
        depth,
    ));
    children.push(StructureNode::leaf(
        ids,
        "Typeflag",
        format!("'{}' ({})", typeflag as char, tar_type_label(typeflag)),
        header_offset + 156,
        1,
        ColorTag::Header,
        depth,
    ));
    children.push(StructureNode::leaf(
        ids,
        "USTAR Magic",
        magic_str,
        header_offset + 257,
        6,
        ColorTag::Signature,
        depth,
    ));

    if payload_len > 0 {
        children.push(StructureNode::leaf(
            ids,
            "Entry Data",
            format!("{payload_len} B"),
            payload_offset,
            payload_len,
            ColorTag::Payload,
            depth,
        ));
    }

    let pad = padded_len.saturating_sub(payload_len);
    if pad > 0 {
        children.push(StructureNode::leaf(
            ids,
            "512B Block Padding",
            format!("{pad} B"),
            payload_offset.saturating_add(payload_len),
            pad,
            ColorTag::Footer,
            depth,
        ));
    }

    children
}

pub(crate) fn format_tar_name(hdr: &[u8; 512]) -> String {
    let name = format_ascii_fixed(&hdr[0..100]);
    let prefix = format_ascii_fixed(&hdr[345..500]);
    if prefix.is_empty() {
        name
    } else if name.is_empty() {
        prefix
    } else {
        format!("{prefix}/{name}")
    }
}

pub(crate) fn parse_tar_size(field: &[u8]) -> Option<u64> {
    if let Some(&first) = field.first()
        && (first & 0x80) != 0
    {
        // GNU base-256 signed big-endian integer; reject negative values or > 64-bit overflow.
        if (first & 0x40) != 0 {
            return None;
        }
        if field.len() != 12 || (first & 0x3F) != 0 || field[1..4] != [0, 0, 0] {
            return None;
        }
        return Some(u64::from_be_bytes([
            field[4], field[5], field[6], field[7], field[8], field[9], field[10], field[11],
        ]));
    }
    let digits: Vec<u8> = field
        .iter()
        .copied()
        .skip_while(|&b| b == b' ')
        .take_while(|&b| b != 0 && b != b' ')
        .collect();
    if digits.is_empty() {
        return Some(0);
    }
    let mut acc = 0u64;
    for b in digits {
        if !(b'0'..=b'7').contains(&b) {
            return None;
        }
        acc = acc.checked_mul(8)?.checked_add((b - b'0') as u64)?;
    }
    Some(acc)
}

pub(crate) fn round_up_512(size: u64) -> u64 {
    let rem = size % 512;
    if rem == 0 {
        size
    } else {
        size.saturating_add(512 - rem)
    }
}

fn tar_type_label(flag: u8) -> &'static str {
    match flag {
        0 | b'0' => "Regular File",
        b'1' => "Hardlink",
        b'2' => "Symlink",
        b'3' => "Char Device",
        b'4' => "Block Device",
        b'5' => "Directory",
        b'6' => "FIFO",
        b'x' => "PAX Extended Header",
        b'g' => "PAX Global Header",
        b'L' => "GNU LongName",
        b'K' => "GNU LongLink",
        _ => "Entry",
    }
}
