use nybble_core::ByteSource;

use crate::parser::{ColorTag, ExpandToken, IdGen, StructureNode};
use crate::reader::{read_bytes, read_u16_le, read_u32_le, read_vec_bounded};

pub(crate) fn parse_top(source: &dyn ByteSource, ids: &mut IdGen) -> Vec<StructureNode> {
    let mut nodes = Vec::new();
    let len = source.len();
    if len < 10 {
        return nodes;
    }

    let Some(hdr10) = read_bytes::<10>(source, 0) else {
        return nodes;
    };
    let flags = hdr10[3];
    let mtime = u32::from_le_bytes([hdr10[4], hdr10[5], hdr10[6], hdr10[7]]);
    let os = hdr10[9];

    let mut pos = 10u64;
    if (flags & 0x04) != 0
        && let Some(xlen) = read_u16_le(source, pos)
    {
        pos = pos.saturating_add(2).saturating_add(xlen as u64).min(len);
    }
    let mut fname_preview = None;
    if (flags & 0x08) != 0
        && pos < len
        && let Some((name, consumed)) = read_nul_string_len(source, pos, 4096)
    {
        if !name.is_empty() {
            fname_preview = Some(name);
        }
        pos = pos.saturating_add(consumed).min(len);
    }
    if (flags & 0x10) != 0
        && pos < len
        && let Some((_, consumed)) = read_nul_string_len(source, pos, 4096)
    {
        pos = pos.saturating_add(consumed).min(len);
    }
    if (flags & 0x02) != 0 && pos + 2 <= len {
        pos += 2;
    }
    let hdr_end = pos.min(len);

    let fname_note = fname_preview
        .as_ref()
        .map(|n| format!(" \"{n}\","))
        .unwrap_or_default();
    nodes.push(StructureNode::lazy(
        ids,
        "GZIP Header",
        format!(
            "Deflate,{fname_note} flags=0x{flags:02X}, mtime={mtime}, OS={}",
            gzip_os_name(os)
        ),
        0,
        hdr_end,
        ColorTag::Header,
        0,
        ExpandToken::GzipHeader { flags, hdr_end },
    ));

    let trailer_start = if len >= hdr_end + 8 { len - 8 } else { len };
    if trailer_start > hdr_end {
        nodes.push(StructureNode::leaf(
            ids,
            "Compressed Deflate Stream",
            format!("{} B", trailer_start - hdr_end),
            hdr_end,
            trailer_start - hdr_end,
            ColorTag::Payload,
            0,
        ));
    }

    if len.saturating_sub(trailer_start) == 8 {
        let crc = read_u32_le(source, trailer_start).unwrap_or(0);
        let isize = read_u32_le(source, trailer_start + 4).unwrap_or(0);
        nodes.push(StructureNode::lazy(
            ids,
            "GZIP Trailer",
            format!("CRC32=0x{crc:08X}, ISIZE={isize} B"),
            trailer_start,
            8,
            ColorTag::Footer,
            0,
            ExpandToken::GzipTrailer {
                offset: trailer_start,
            },
        ));
    }

    nodes
}

pub(crate) fn expand_header(
    source: &dyn ByteSource,
    ids: &mut IdGen,
    flags: u8,
    hdr_end: u64,
    depth: usize,
) -> Vec<StructureNode> {
    let mut children = Vec::new();
    let Some(hdr10) = read_bytes::<10>(source, 0) else {
        return children;
    };
    let mtime = u32::from_le_bytes([hdr10[4], hdr10[5], hdr10[6], hdr10[7]]);
    let xfl = hdr10[8];
    let os = hdr10[9];

    children.push(StructureNode::leaf(
        ids,
        "Signature & Method",
        "1F 8B 08 (Deflate)",
        0,
        3,
        ColorTag::Signature,
        depth,
    ));
    children.push(StructureNode::leaf(
        ids,
        "Flags",
        format!("0x{flags:02X} ({})", format_flags(flags)),
        3,
        1,
        ColorTag::Metadata,
        depth,
    ));
    children.push(StructureNode::leaf(
        ids,
        "MTIME / XFL / OS",
        format!(
            "mtime={mtime}, xfl=0x{xfl:02X}, os={os} ({})",
            gzip_os_name(os)
        ),
        4,
        6,
        ColorTag::Header,
        depth,
    ));

    let mut pos = 10u64;
    if (flags & 0x04) != 0
        && let Some(xlen) = read_u16_le(source, pos)
        && pos + 2 <= hdr_end
    {
        let span = 2u64.saturating_add(xlen as u64).min(hdr_end - pos);
        children.push(StructureNode::leaf(
            ids,
            "FEXTRA",
            format!("{xlen} B extra subfield"),
            pos,
            span,
            ColorTag::Table,
            depth,
        ));
        pos += span;
    }
    if (flags & 0x08) != 0
        && pos < hdr_end
        && let Some((name, consumed)) = read_nul_string_len(source, pos, 4096)
    {
        let span = consumed.min(hdr_end - pos);
        children.push(StructureNode::leaf(
            ids,
            "FNAME",
            format!("\"{name}\""),
            pos,
            span,
            ColorTag::Metadata,
            depth,
        ));
        pos += span;
    }
    if (flags & 0x10) != 0
        && pos < hdr_end
        && let Some((comment, consumed)) = read_nul_string_len(source, pos, 4096)
    {
        let span = consumed.min(hdr_end - pos);
        children.push(StructureNode::leaf(
            ids,
            "FCOMMENT",
            format!("\"{comment}\""),
            pos,
            span,
            ColorTag::Metadata,
            depth,
        ));
        pos += span;
    }
    if (flags & 0x02) != 0 && pos + 2 <= hdr_end {
        let hcrc = read_u16_le(source, pos).unwrap_or(0);
        children.push(StructureNode::leaf(
            ids,
            "FHCRC",
            format!("0x{hcrc:04X}"),
            pos,
            2,
            ColorTag::Footer,
            depth,
        ));
    }

    children
}

pub(crate) fn expand_trailer(
    source: &dyn ByteSource,
    ids: &mut IdGen,
    offset: u64,
    depth: usize,
) -> Vec<StructureNode> {
    let crc = read_u32_le(source, offset).unwrap_or(0);
    let isize = read_u32_le(source, offset + 4).unwrap_or(0);
    vec![
        StructureNode::leaf(
            ids,
            "CRC32",
            format!("0x{crc:08X}"),
            offset,
            4,
            ColorTag::Footer,
            depth,
        ),
        StructureNode::leaf(
            ids,
            "ISIZE (Uncompressed Mod 2^32)",
            format!("{isize} B"),
            offset + 4,
            4,
            ColorTag::Metadata,
            depth,
        ),
    ]
}

fn read_nul_string_len(
    source: &dyn ByteSource,
    offset: u64,
    max_len: usize,
) -> Option<(String, u64)> {
    let raw = read_vec_bounded(source, offset, max_len)?;
    if raw.is_empty() {
        return None;
    }
    let nul_pos = raw.iter().position(|&b| b == 0);
    let str_end = nul_pos.unwrap_or(raw.len());
    let consumed = nul_pos.map(|p| p + 1).unwrap_or(raw.len()) as u64;
    let slice = &raw[..str_end];
    let text = match std::str::from_utf8(slice) {
        Ok(s) => s.to_owned(),
        Err(_) => slice.iter().map(|&b| b as char).collect(),
    };
    Some((text, consumed))
}

fn format_flags(flags: u8) -> String {
    let mut parts = Vec::new();
    if (flags & 0x01) != 0 {
        parts.push("FTEXT");
    }
    if (flags & 0x02) != 0 {
        parts.push("FHCRC");
    }
    if (flags & 0x04) != 0 {
        parts.push("FEXTRA");
    }
    if (flags & 0x08) != 0 {
        parts.push("FNAME");
    }
    if (flags & 0x10) != 0 {
        parts.push("FCOMMENT");
    }
    if parts.is_empty() {
        "none".to_owned()
    } else {
        parts.join("|")
    }
}

fn gzip_os_name(os: u8) -> &'static str {
    match os {
        0 => "FAT",
        3 => "Unix",
        7 => "Macintosh",
        11 => "NTFS",
        19 => "macOS/Darwin",
        255 => "Unknown",
        _ => "Other",
    }
}
